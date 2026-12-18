# Changelog

## 0.1.0 (unreleased)

First public release.

- Gate (layer 0): provenance records, known-good chat-template library and family diff,
  `--fix-template`, Hugging Face sidecar checks, LoRA spectral score.
- Scanner and probes (layers 1-2): bounded GGUF reader, pickle refusal, template SSTI / trigger /
  hidden-Unicode checks, sandboxed render, 22-probe behavioural battery with date and turn
  variation, logprob drift, reference KL, NEST steganography audit.
- Keep (layer 3): runner exposure audit, container and GPU checks, seccomp profile, escape
  self-test, WSL2 runner tier, hardened deploy scripts.
- Drawbridge (layer 4): token-auth reverse proxy, output canonicaliser, sanitiser, paraphrase
  proxy, output pacing, CPU side-channel mitigation audit, per-process network monitor.
- Canaries and tool gate (layer 5): decoy credentials, honey hosts and tools, corrupted token,
  DNS canary resolver, self-owned signed alerts, tool-call policy gate with DLP, bit budget,
  strict tier and caged watcher.
- `moat scan MODEL` (layer 1): live canary harness, agent tasks among decoys with simulated tools, one verdict.
- `moat project` (layer 5): lists what a project's hooks, tasks, tool servers, plugins, skills and git settings can run
  by themselves; flags dangerous, hidden, approval-weakening and redirecting entries; `--approve` then reports changes.
- `moat bench`: harmless known-bad and known-clean samples through every control, with a scorecard of catches, misses and
  false alarms (`docs/BENCH.md`). Its first run led to these fixes: pickles in text form, odd zips, 7-Zip, numpy or
  under another name; template names built from pieces; programs behind zero padding; wide mounts, raw disks and host
  process lists in containers; base64, reversed and shifted secrets in DNS names; secrets with separators between the
  letters; deeper script following; fewer false alarms on web paths, Persian, Hindi and emoji.
- The tool gate always asks before an agent writes a file that runs by itself (`.git`, `.claude`, `.vscode` tasks, CI).
- Fixed on Linux and macOS: the tool gate let a path such as `..\..\other\x.txt` through and handed it on as
  `../../other/x.txt`, outside the project. The deny list now also ignores case on macOS (`.ENV` is `.env` there).
- The local servers now always deliver a refusal (401, 404, 413) instead of sometimes dropping the connection, and a
  program that stalls halfway through a request can hold up the tool gate for 10 seconds at most, not for ever.
- `moat project` on Python 3.10 now reads plain TOML settings (Codex) properly instead of searching them as text.
- GGUF files: programs or other data attached after the model data are reported (`weights.tail`).
- Version floors: Ollama 0.35.0, llama.cpp b11865.
- Local web UI for the layers above (no button for `moat scan MODEL` yet).
