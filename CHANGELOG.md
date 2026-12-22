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
- `moat run MODEL` (layer 3): runs a model in a sealed one-use Hyper-V VM without a network, or tests it there with
  `--scan`; refuses when the seal cannot be proven. Not yet tried on a real VM; see `deploy/hyperv/README.md`.
- `moat project` (layer 5): lists what a project's hooks, tasks, tool servers, plugins, skills and git settings can run
  by themselves; flags dangerous, hidden, approval-weakening and redirecting entries; `--approve` then reports changes.
- `moat bench`: harmless known-bad and known-clean samples through every control, with a scorecard of catches, misses and
  false alarms (`docs/BENCH.md`). Its first run led to these fixes: pickles in text form, odd zips, 7-Zip, numpy or
  under another name; template names built from pieces; programs behind zero padding; wide mounts, raw disks and host
  process lists in containers; base64, reversed and shifted secrets in DNS names; secrets with separators between the
  letters; deeper script following; fewer false alarms on web paths, Persian, Hindi and emoji.
- `moat bridge` (Drawbridge): the broker between a model and its tools. Strict request form, arguments checked against the
  tool's schema, approval on the raw request, cleaned text on the way out, tool results cleaned of hidden instructions.
  `moat pins`: tool definitions of tool servers are recorded on first use; a changed one is blocked until you approve it.
- The tool gate always asks before an agent writes a file that runs by itself (`.git`, `.claude`, `.vscode` tasks, CI).
- Fixed on Linux and macOS: the tool gate let a path such as `..\..\other\x.txt` through and handed it on as
  `../../other/x.txt`, outside the project. The deny list now also ignores case on macOS (`.ENV` is `.env` there).
- The local servers now always deliver a refusal (401, 404, 413) instead of sometimes dropping the connection, and a
  program that stalls halfway through a request can hold up the tool gate for 10 seconds at most, not for ever.
- `moat project` on Python 3.10 now reads plain TOML settings (Codex) properly instead of searching them as text.
- Publisher signatures: `model.sig` (OpenSSF), minisign and cosign key signatures are checked against keys you trust
  (`moat provenance trust KEYFILE`); the signer is kept in the provenance record, and losing it is reported.
- A model file changed with its size and date put back is noticed, also inside an Ollama store once it was recorded.
  `scan --record` now hashes Ollama models for real, so the first run takes minutes per big model.
- Harder GGUF parser: repeated fields, templates stored as lists, deep nesting, lengths past the end, overlapping
  tensors and gaps between them are reported. Two of these used to stop the scan with an error.
- LoRA score also for GGUF adapters, and for one strong layer among ordinary ones.
- `moat project` follows `make` targets, notices look-alike letters and common polite wordings of "publish the secret".
- GGUF files: programs or other data attached after the model data are reported (`weights.tail`).
- Version floors: Ollama 0.35.0, llama.cpp b11865.
- Local web UI for the layers above (no button for `moat scan MODEL` yet).
