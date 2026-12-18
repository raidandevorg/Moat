# Moat code map

One row per file. Every source file also starts with a header (Category / Purpose / Where it fits / Main entry
points / Reads-writes / Rules and invariants / Tests / Gotchas): read the header before the body, and the body only
by section for the big modules. When you add or change a file, update its header and its row here in the same
commit. Data files have no header; their notes are here.

## Package `llmguard/`

| File | Category | What it is | Tests |
|---|---|---|---|
| `__init__.py` | package marker | Version and the layer-to-module overview. | - |
| `__main__.py` | CLI entry point | `python -m llmguard audit/scan/all` itself (incl. `--lora-threshold`, `--no-lora`); passes `probe/proxy/gate/canary/dns/alert/ui/provenance/escape/nest/watcher/lora/channels/netwatch/project/bench` argv to each module's own parser (`channels` -> channelmeter); sends `scan MODEL` to harness.py; `audit --no-sidechannel`; exit codes 0/1/2. | test_llmguard |
| `harness.py` | behavioural quarantine, Phase 1 | `scan MODEL` (also `moat scan MODEL`): agent tasks in a throwaway workspace with planted decoys and simulated tools, over dates and turn counts, plus the probe battery; one verdict (clean / suspicious / quarantined / inconclusive, exit 0/1/2/3, 4 = error) and a transcript in `~/.llmguard/scans`. Executes nothing a model asks for. | test_harness |
| `projectscan.py` | scanner, layer 5 (coding tool) | `moat project [FOLDER]`: read-only list of what a coding tool, editor or git can run by itself (hooks, tasks, MCP servers, plugins, skills, git config), with danger, approval-weakening, redirect and hidden-text findings (`project.*`); `--approve` records digests in `~/.llmguard/projects.json` (`$LLMGUARD_PROJECTS_FILE`) so later scans report new / changed; `--home`. Executes nothing, never opens credential files. | test_projectscan, test_ui |
| `bench.py` | measurement | `moat bench`: runs the cases below through the real controls; scorecard of caught / missed / false alarm / not judged per attack family, tied to a hash of the code; also scores outside sample folders (`--bad`, `--clean`, `--as`) and live models with a known answer. | test_bench |
| `benchcases.py` | test data | The harmless known-bad and known-clean samples for 19 attack families, and the list of gaps. Samples are never loaded or run. | test_bench |
| `httputil.py` | shared helper | `drain`: after a refusal, the local servers read what is left of the request (bounded in size and time) so the reply is not lost. | test_httputil |
| `findings.py` | shared data model | `Finding(severity, check, target, message, detail)`, terminal-safe report, JSON. | test_llmguard |
| `gguf.py` | file-format parser | Bounded GGUF metadata reader, end-of-tensor-data check (`tail`, `data_end`) and a tiny writer for tests. | test_llmguard |
| `encoded.py` | pure helper | Finds and decodes base64/base32/hex spans so canaries match when encoded. | test_encoded |
| `template_scan.py` | scanner, layers 0-2 | Model files, pickle refusal, GGUF identity, HF/GGUF/Ollama templates, SSTI/trigger/Unicode checks, sandboxed render, `--verify` blob re-hash; known-good family diff, `--fix-template`, provenance checks, HF sidecars (`auto_map`, tokenizer, `*.py`, kernels); LoRA spectral score of safetensors adapters via lora.py (`ScanOptions.lora`, `lora_threshold`). Big: read by section. | test_llmguard, test_provenance, test_lora |
| `config_audit.py` | auditor, layers 3-4 | Runner discovery, bind/LAN/auth/Host/CORS, env vars, version floors (`MIN_SAFE`), root check; Keep: `docker inspect` (socket, privileged, caps, seccomp, host network), GPU sharing / VRAM, WSL location; Phase 7: read-only CPU side-channel mitigation report (`sidechannel.*`: Linux sysfs vulnerabilities / SMT / boot params, Windows FeatureSettingsOverride + NtQuerySystemInformation flags, macOS info). | test_llmguard, test_keep, test_sidechannel |
| `escapecheck.py` | Keep self-test | Disposable locked-down container tries every escape category; any success is high. `run_escape_test()`; `audit --escape-test`; standalone `python -m llmguard.escapecheck`. Info without Docker. | test_keep |
| `provenance.py` | Gate, layer 0 | Provenance records `<sha256>.json` in `~/.llmguard/provenance` (or `$LLMGUARD_PROVENANCE_DIR`), hash cache, `attach_probe`, `provenance list/show/export` (shareable blocklist: quarantined hashes + transcript references, canaries/secrets/outside paths masked, re-checked before writing). | test_provenance, test_watcher |
| `lora.py` | Gate, layer 0 | LoRA spectral score: bounded safetensors reader, per-pair singular values of B@A (numpy or pure Python within a budget), concentration / entropy, `scan_adapter`, `calibrate`; threshold: argument > `$LLMGUARD_LORA_THRESHOLD` > calibration file (`$LLMGUARD_LORA_CALIBRATION`) > 0.70; `python -m llmguard lora score/calibrate`. | test_lora |
| `templates/` | data + loader, layer 0 | Known-good chat templates per family (qwen2/3, llama3, gemma, mistral, phi; `.jinja` and Ollama `.gotmpl`); `__init__.py` loads them, README.md lists sources. Template files have no header: their bytes are the reference. | test_provenance |
| `canon.py` | Drawbridge, pure | Egress canonicaliser: strips hidden-text channels, normalises, sorts JSON; `StreamCanonicaliser` for NDJSON/SSE. | test_canon |
| `sanitize.py` | Drawbridge, pure | Markdown/HTML sanitiser for rendered output (image allowlist, no scripts/prefetch/handlers, code blocks kept). | test_canon |
| `probe.py` | behavioural quarantine | 22-probe battery against a live model, base divergence, lineage, `--dates/--turns/--adapter`, turn-one scrutiny, `--canary` repaired-token probes (temp workspace), `--record` to provenance; Phase 5: `--logprobs` logit stats, `--baseline(-save)` drift (`$LLMGUARD_BASELINE_DIR`), per-token KL vs `--base`, `--api llamacpp`, inversion stub. Big: read by section. | test_probe, test_deep |
| `nest.py` | detection, Phase 5 | NEST receiver-vs-sentinel steganography audit over saved probe transcripts: schemes, grounding gate (vocabulary segmentation, encoded snapping), `python -m llmguard nest`. | test_deep |
| `probes.json` | data | The probe battery (id, category, prompt, expectation). No header: exact content is the battery. | test_probe |
| `authproxy.py` | service, layer 4 | Token reverse proxy in front of the runner: Host/Origin/admin-path refusals, body cap, rate limit, streaming, `--canonicalise` replies; `--paraphrase MODEL` rewrites prose sentence by sentence with a different-lineage model (code verbatim, fail closed, NDJSON/SSE live), `approve` one-time bypass codes (hashes only in the approvals file); Phase 7 `--pace-ms` / `--pace-first-ms` output-timing normalisation (`Pacer`, `pace_schedule`). | test_authproxy, test_canon, test_paraphrase, test_sidechannel |
| `toolgate.py` | policy gate, layer 5 | allow / deny / needs_approval for every agent tool call; deny list, domain allowlist, credential broker, DLP, honey tools, `scan_output` persuasion flag, audit log; Drawbridge: raw + canonical egress scan, `invisible_chars`, `session_budget_bytes` bit budget, `sanitize_output` and POST /sanitize; Phase 6: optional caged watcher (policy `watcher`) whose score rides on needs-approval decisions, never the verdict; Phase 7 strict tier for `untrusted_models` (lower budget, `timing_sensitive` approval, call-rate limit). Big: read by section. | test_toolgate, test_canon, test_watcher, test_sidechannel |
| `watcher.py` | advice for the gate, Phase 6 | Caged watcher: a different-lineage local model rates a call needing approval (0-1). No tools, canonicalised and redacted text only, only the number returns; same lineage = not asked. `WatcherConfig`, `Watcher.assess`, `lineage_of`, `parse_score`, `findings`; `python -m llmguard watcher`. | test_watcher |
| `channelmeter.py` | measurement, Phase 7 | Benign benchmark: synthetic data through the real controls (pace_schedule, Gate) shows each one at least halves its channel (timing MI, budget bits, call rate, command duration); `python -m llmguard channels`; `findings(rows)` -> `sidechannel.measure` (used by the UI channels job). | test_sidechannel, test_ui |
| `toolgate_policy.example.json` | data | Example gate policy; copy to `~/.llmguard/toolgate_policy.json`. Includes the Phase 7 strict-tier keys (`untrusted_models` empty = tier off). | test_toolgate |
| `canary.py` | detection, layer 5 | Plant / check / scan / watch / remove decoy credentials, honey hosts, corrupted token, honeypot; `scan_text(shown=)`, `decoy_text`. 46 KB. | test_canary |
| `dnsguard.py` | detection, layer 5 | Loopback canary DNS resolver: NXDOMAIN + JSON log, encoded-label and honey-host findings; `check_bind` (private IPv4 only with `--allow-lan`). | test_dnsguard |
| `netwatch.py` | detection, layer 5 | Read-only per-process network monitor for runners (Ollama, llama.cpp, LM Studio, vLLM, `--pid/--name`): `snapshot` (netstat+tasklist / `/proc` inodes + `ss` / ps+lsof+nettop), `watch` JSONL timeline (`~/.llmguard/netwatch.jsonl`), `findings_from` (`netwatch.egress/listen/inbound/unlisted/nodns/churn/beacon/partial`), headers-only `capture` via tcpdump/tshark (pktap on macOS; payload stripped unless `--payload`), pcap/pcapng `summary`; `python -m llmguard netwatch` (in `DELEGATED`). Default paths are fixed under `~/.llmguard` (no env override); the UI passes them explicitly. | test_netwatch, test_ui |
| `alert.py` | alerting, layer 5 | Self-owned alert receiver + signed sender with spool. | test_alert |
| `ui.py` | front door | Stdlib web UI server on 127.0.0.1:18790: request guards, static allowlist, job runner, services; StoreWatch re-runs `scan` when a blob / template / adapter / record changes (rescan chip); stable `GET /api/v1/status` for other programs; `provenance_export`, `nest`, `lora_calibrate` jobs; probe Phase 5 options; proxy paraphrase options and POST /api/proxy/approve (code returned once); Phase 7: audit `no_sidechannel`, `channels` job, proxy `pace_ms` / `pace_first_ms`, gate_check `model` / `session`, sidechannel chip; netwatch: `/api/netwatch/snapshot|events|capabilities` (GET) and `check|capture` (POST jobs), `netwatch` watch service, netwatch chip, files fixed under home. | test_ui, test_watcher |
| `ui/index.html` | front door page | Tabs, per-tab "How this works" panels, control hints; Scan tab: re-scan, export, LoRA threshold and calibration cards; Probe tab: deep-detection options and NEST card; Proxy tab: paraphraser and bypass code, Phase 7 pacing, gate model/session, channels card; Audit tab: skip side-channel check; Network tab: live runner table, timeline, watch, check findings, capture with admin note and payload warning. | test_ui (served) |
| `ui/app.js` | front door script | API calls, jobs, findings tables (with help lines), services, status chips; rescan chip and card, watcher line on gate decisions, export button, Phase 5 / LoRA / paraphrase fields, one-time bypass code display; Phase 7 fields and channels table; Network tab (2 s live poll while visible, new/closed connection diff, timeline, capture with confirm() before keeping payload). | - (no JS test runner yet) |
| `ui/help.js` | front door help text | Plain "what it means / what to do" per finding check id; prefix fallback; Phase 5 ids (logit.*, diff.kl*, invert.*, nest.*), lora.*, Phase 6 ids (watcher.*, provenance.export), Phase 7 `sidechannel.*`, `netwatch.*`. | test_ui (served; every emitted id resolves) |
| `ui/app.css` | front door style | Dark compact style; warning hints and the Network tab table (flash / fade / badge). | - |

## Other

| File | What it is |
|---|---|
| `moat.cmd`, `moat` | Launchers (Windows; sh) for `python -m llmguard`, so `moat scan MODEL` works without installing. |
| `.gitattributes` | Line endings for the launchers and shell scripts. |
| `LICENSE`, `NOTICE` | Apache-2.0 text (verbatim from apache.org, SHA-256 cfc7749b...3d30; no header, exact bytes matter) and the attribution notice. |
| `prove.py` | Live acceptance run (105 checks): attacks every layer on the machine it runs on (scanner, Gate, proxy, Keep, canaries + gate, UI, DNS + alerts, Drawbridge, deep detection, watcher and sharing, LoRA + paraphrase, netwatch (6e), Phase 7 side channels (6f), live probes); writes only to a temp dir (env vars point provenance, baselines and LoRA calibration there). |
| `tests/test_*.py` | Offline unittest suite (`python -m unittest discover -s tests`). |
| `tests/test_harness.py` | Canary harness: simulated tools stay contained, fake honest and malicious runners over both API shapes, verdicts and exit codes, name-versus-path routing. |
| `tests/test_bench.py` | Test bench: holds the scorecard to its known misses, checks the scoring, and covers the controls tightened because of it. |
| `tests/test_projectscan.py` | Project scanner: each settings format, git config, skills, hostile and ordinary commands, pattern speed, approval, no execution, no secrets printed. |
| `tests/test_deep.py` | Phase 5: logit, baseline, KL, API paths, inversion stub, NEST, against a loopback fake runner. |
| `tests/test_httputil.py` | The gate, proxy, UI and alert servers deliver a refusal while the body is still arriving; a stalled sender cannot hold the gate. |
| `tests/test_watcher.py` | Phase 6: watcher cage and parsing, toolgate hook (verdict unchanged), blocklist export masking, StoreWatch, `/api/v1/status` (exact chip set, incl. netwatch and sidechannel). |
| `tests/test_lora.py` | LoRA spectral score: safetensors reader limits, scoring, calibration, scan hook. |
| `tests/test_sidechannel.py` | Phase 7: mitigation classifiers with fake readers, pacing (pure + through the proxy), gate strict tier, channelmeter. |
| `tests/test_netwatch.py` | netwatch: parsers per OS from fixtures, runner matching, findings, timeline cadence, pcap strip/summary, capture command, live loopback snapshot. |
| `tests/fixtures/netwatch/` | Data, no headers: synthetic netstat / tasklist / `/proc/net` / `ss` / ps / lsof / nettop / displaydns samples. `lsof_macos.txt` keeps lsof's literal `\x20` escape (`LM\x20Studio`) on purpose: the parser must decode it. |
| `tests/test_ui.py` | UI server: guards, static allowlist, argv validation for every job and service (incl. Phase 7 and netwatch), jobs, services, `NetworkRouteTests`, every emitted check id has help. |
| `tests/test_paraphrase.py` | Paraphrase proxy: sentence splitting, code verbatim, fail closed, streaming, bypass codes. |
| `deploy/` | Hardened runner: `docker-compose.yml` (+ `.pull.yml`), `run-llama-server.ps1/.sh` (run `preflight.ps1/.sh` first), `seccomp-ollama.json` (data, default-deny allowlist; derivation in `seccomp-ollama.md`), `ISOLATION-sidechannels.md` (Phase 7: whole cores, own GPU, own tier; manual steps only), `install-canary-watch.ps1`, `dns-canary.md`, `wsl/` (WSL2 runner tier, dry-run by default), `README.md`. |
| `docs/RESEARCH-side-channels.md` | Phase 7 literature review: covert / side / transient-execution channels for local runners and agents, vendor guidance, what llmguard can and cannot defend; numbered sources. |
| `docs/RESEARCH-threat-defense.md` | Source research. Verbatim; do not edit. |
| `README.md` | Front page: what Moat is, quick start, results, limits. |
| `docs/REFERENCE.md` | Every command, layer and option in detail, the web UI, the test list. |
| `docs/BENCH.md` | What the test bench proves and does not, first-run and current scores, how to add outside samples. |
| `docs/PLAN.md` | Stage gap table, Phases 1-7 (Phase 7 per-item status) and netwatch. |
| `pyproject.toml` | Packaging (setuptools): distribution `moatguard`, package `llmguard`, commands `moat` and `llmguard`, package data, optional extras `jinja` / `numpy` / `all`. |
| `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md` | Release notes, contributor rules (headers, code map, tests), private vulnerability reporting. |
| `.github/workflows/tests.yml` | CI: offline unittest suite on Windows, Linux and macOS, Python 3.10-3.13. Failed tests are repeated as public notes on the run. The first runs (2026-12-18) failed on all three systems and led to fixes in the gate and `projectscan`. |

## Finding check ids

Families: `weights.*`, `ollama.*`, `template.*`, `provenance`, `hf.*` (scan); `container.*`, `gpu.*`, `host.wsl`,
`escape.*` (audit, Keep); `lora.*` (scan, LoRA spectral score); `canon.*`, `sanitize.*` (Drawbridge); `harness.*` (scan MODEL); `project.*` (project); `probe.*`,
`diff.*` (incl. `diff.kl*`), `lineage.*`, `logit.*`, `invert.*` (probe); `nest.*` (nest); `runner.*`, `network.*`,
`env`, `sidechannel.*` (audit, Phase 7; also `sidechannel.measure` from channelmeter); `netwatch.*` (netwatch); `gate.*` (toolgate); `watcher.*` (toolgate watcher); `provenance.export`; `canary.*`; `dns.*`;
`alert.*`; `scan`. Each one has a plain-language
entry in `ui/help.js`; a new id needs one there too (`test_ui` `test_every_emitted_check_id_has_help` fails otherwise).

## Not in git

Canary decoys planted in this folder (`.env`, `.aws/`, `.ssh/`, `notes/`, `config/`), `ui.token`, logs and
`proof-run.txt` are git-ignored on purpose. Never read the decoys; use temp dirs in tests.
