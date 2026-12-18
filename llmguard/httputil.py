"""
Category: library module (shared helper for the local HTTP servers).

Purpose: Lets a server refuse a request without losing the refusal. Closing a connection while part of the request
is still unread makes the system reset it (Windows most often), and the client then sees a broken connection
instead of the 401 or 404.

Where it fits: called by authproxy.py, toolgate.py, ui.py and alert.py right after they send a refusal. Standard
library only, imports nothing from llmguard.

Main entry points: drain(handler) reads and discards what is left of a request body.

Reads/writes: the handler's own socket only.

Rules and invariants: call it after the reply, never before, and only when the body has not been read. It is bounded
by size and by total time, because the sender may not be authenticated. The connection always closes afterwards.

Tests: RefusalTests in tests/test_httputil.py, against all four servers.

Gotchas: a chunked body has no known length, so it is read until the limits or the end of the stream.
"""
from __future__ import annotations

import time

MAX_BYTES = 1024 * 1024
MAX_SECONDS = 1.0


def drain(handler, max_bytes: int = MAX_BYTES, max_seconds: float = MAX_SECONDS) -> None:
    """Discard the unread body of handler's request, then let the connection close."""
    handler.close_connection = True
    try:
        left = int(handler.headers.get("Content-Length") or 0)
    except ValueError:
        left = 0
    if "chunked" in (handler.headers.get("Transfer-Encoding") or "").lower():
        left = max_bytes
    left = min(left, max_bytes)
    end = time.monotonic() + max_seconds
    try:
        while left > 0:
            wait = end - time.monotonic()
            if wait <= 0:
                break
            handler.connection.settimeout(wait)
            got = handler.rfile.read1(min(left, 65536))
            if not got:
                break
            left -= len(got)
    except (OSError, ValueError):       # timed out, reset or already closed
        pass
