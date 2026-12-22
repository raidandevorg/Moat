"""
Category: package marker.

Purpose: Moat, defence in depth for a local LLM setup: config_audit (runner exposure,
layers 3-4), template_scan (model files and chat templates, layers 1-2), gguf (metadata
reader), probe (behavioural quarantine, layer 1), authproxy (token-auth reverse proxy, layer
4), toolgate (tool-call policy gate, honey tools, encoded-span DLP, persuasion flag, layer 5),
canary (decoy credentials, honey hosts, corrupted token, layer 5), dnsguard (loopback DNS canary
resolver, layer 5), alert (self-owned alert delivery), encoded (base64/base32/hex span decoder
shared by the detectors), ui (local web UI that runs the others as jobs), findings (report
model), plus lora, nest, watcher, channelmeter, netwatch, escapecheck, provenance, canon,
sanitize, drawbridge (`moat bridge`: the broker between a model and its tools) with toolproto, injection, toolpin (`moat pins`)
and mcpclient, harness (`moat scan MODEL`), projectscan (`moat project`), bench and benchcases (`moat bench`). Run with `moat` or `llmguard` (console scripts, pyproject.toml) or `python -m llmguard`.

Where it fits: top of the package; __main__.py is the CLI.
Main entry points: __version__ (keep in step with pyproject.toml and CHANGELOG.md).
Reads/writes: nothing.
Tests: tests/test_*.py, one file per module (668 cases).
Gotchas: standard library only; jinja2 is optional (enables sandboxed template render).
"""
__version__ = "0.1.0"
