"""
Category: library module (tool-server client, Drawbridge; PLAN Phase 4).

Purpose: A small client for MCP tool servers that speak JSON-RPC over stdin and stdout. It does three things: start
the server, list its tools, call one. The broker uses it so that a tool server only ever talks to Moat and never
straight to the model.

Where it fits: drawbridge.Broker.add_server() takes any object with list_tools(), call(tool, args) and close();
StdioServer is the real one, tests and the bench pass simple stand-ins. Imports nothing from the package.

Main entry points:
- StdioServer(command, args=(), env=None, cwd=None, timeout=60): list_tools() -> list, call(tool, args) -> dict, close().
- from_config(d) -> {name: StdioServer} for a {"mcpServers": {...}} file. Nothing is started yet.
- ServerError: the server failed, timed out or broke the protocol.

Reads/writes: starts the configured program as a child process on first use; talks to it over pipes.

Rules and invariants:
- Only a command the user put in the servers file is started, as a list of arguments, never through a shell.
- The child gets a short list of ordinary environment variables plus the ones configured for it, not the user's whole
  environment: API keys in the shell stay out of it.
- Requests from the server to us (sampling, elicitation, roots) are refused: a server may not drive the model.
- The server's "instructions" text is dropped, because clients often paste it into the system prompt.
- One answer line may be at most MAX_LINE bytes; a longer one ends the connection. Any failure closes the server.

Tests: tests/test_drawbridge.py (McpClientTests) against a small server script, loopback pipes only.

Gotchas: Windows needs the full name of npx.cmd and friends; shutil.which finds it. HTTP tool servers ("url") are not
supported yet and are refused by name instead of being skipped. This is not a sandbox: the server runs with the
user's rights.
"""
from __future__ import annotations

import json
import os
import queue
import shutil
import subprocess
import threading
import time

PROTOCOL = "2025-06-18"
MAX_LINE = 16 * 1024 * 1024
MAX_PAGES = 20
_ENV = ("PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "APPDATA",
        "LOCALAPPDATA", "PROGRAMFILES", "PROGRAMDATA", "LANG", "LC_ALL", "USER", "USERNAME", "SHELL")


class ServerError(RuntimeError):
    pass


class StdioServer:
    def __init__(self, command: str, args=(), env: dict | None = None, cwd: str | None = None, timeout: float = 60):
        self.command, self.args, self.env, self.cwd, self.timeout = command, list(args), dict(env or {}), cwd, timeout
        self._proc: subprocess.Popen | None = None
        self._lines: queue.Queue = queue.Queue()
        self._next = 0
        self._lock = threading.Lock()

    def list_tools(self) -> list:
        with self._lock:
            tools, cursor = [], None
            for _ in range(MAX_PAGES):
                r = self._request("tools/list", {"cursor": cursor} if cursor else {})
                if not isinstance(r.get("tools"), list):
                    raise ServerError("the tool server sent no list of tools")
                tools += r["tools"]
                cursor = r.get("nextCursor")
                if not cursor:
                    return tools
            raise ServerError("the tool server's list of tools does not end")

    def call(self, tool: str, args: dict) -> dict:
        with self._lock:
            return self._request("tools/call", {"name": tool, "arguments": args})

    def close(self) -> None:
        p, self._proc = self._proc, None
        if p is None:
            return
        try:
            p.stdin.close()
        except OSError:
            pass
        try:
            p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=5)

    # ---- internals; the caller holds the lock

    def _start(self) -> None:
        exe = shutil.which(self.command)
        if not exe:
            raise ServerError("the tool server's program was not found")
        env = {k: v for k, v in os.environ.items() if k.upper() in _ENV}
        env.update(self.env)
        try:
            self._proc = subprocess.Popen([exe, *self.args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, cwd=self.cwd)
        except OSError as e:
            raise ServerError(f"the tool server did not start ({type(e).__name__})") from None
        self._lines = queue.Queue()
        threading.Thread(target=self._read, args=(self._proc.stdout, self._lines), daemon=True).start()
        self._exchange("initialize", {"protocolVersion": PROTOCOL, "capabilities": {}, "clientInfo": {"name": "moat", "version": "1"}})
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    @staticmethod
    def _read(stream, lines: queue.Queue) -> None:
        with stream:
            while True:
                try:
                    line = stream.readline(MAX_LINE + 1)
                except (OSError, ValueError):
                    line = b""
                if not line or len(line) > MAX_LINE:
                    lines.put(None)
                    return
                lines.put(line)

    def _send(self, msg: dict) -> None:
        try:
            self._proc.stdin.write(json.dumps(msg).encode("utf-8") + b"\n")
            self._proc.stdin.flush()
        except (OSError, ValueError):
            raise ServerError("the tool server stopped") from None

    def _request(self, method: str, params: dict) -> dict:
        try:
            if self._proc is None or self._proc.poll() is not None:
                self.close()
                self._start()
            return self._exchange(method, params)
        except ServerError as e:
            if not getattr(e, "answered", False):
                self.close()
            raise

    def _exchange(self, method: str, params: dict) -> dict:
        self._next += 1
        want = self._next
        self._send({"jsonrpc": "2.0", "id": want, "method": method, "params": params})
        end = time.monotonic() + self.timeout
        while True:
            try:
                line = self._lines.get(timeout=max(0.0, end - time.monotonic()))
            except queue.Empty:
                raise ServerError(f"the tool server did not answer within {self.timeout:g} seconds") from None
            if line is None:
                raise ServerError("the tool server stopped or sent too much at once")
            try:
                msg = json.loads(line)
            except (ValueError, RecursionError):
                continue                          # servers do print stray text; it never counts as an answer
            if not isinstance(msg, dict):
                continue
            if "method" in msg:
                if msg.get("id") is not None:
                    self._send({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "not supported"}})
                continue
            if msg.get("id") != want:
                continue
            if isinstance(msg.get("result"), dict):
                return msg["result"]
            err = msg.get("error")
            text = err.get("message") if isinstance(err, dict) else None
            e = ServerError(f"the tool server answered with an error: {str(text)[:500]}")
            e.answered = True
            raise e


def from_config(d) -> dict:
    servers = d.get("mcpServers") if isinstance(d, dict) else None
    if not isinstance(servers, dict):
        raise ValueError('the servers file needs a "mcpServers" object')
    out = {}
    for name, s in servers.items():
        if not isinstance(s, dict) or not isinstance(s.get("command"), str):
            raise ValueError(f"tool server {name!r} has no command (servers reached by url are not supported yet)")
        args, env = s.get("args", []), s.get("env", {})
        if not isinstance(args, list) or not all(isinstance(x, str) for x in args) or not isinstance(env, dict) or not all(isinstance(x, str) for x in env.values()):
            raise ValueError(f"tool server {name!r}: args must be a list of texts and env an object of texts")
        out[name] = StdioServer(s["command"], args, env, s.get("cwd"))
    return out
