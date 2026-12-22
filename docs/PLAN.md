# llmguard implementation plan

Source research: `docs/RESEARCH-threat-defense.md` ("Local LLM Antivirus: Threat & Defense
Research", 2026-10-24; working name there is **Moat**: Gate, Keep, Drawbridge, Canaries).
This file maps that research onto what llmguard already does (when this plan was written on 2026-10-24: 134 tests,
`prove.py` 50 checks; after Phase 1, 2026-10-24 evening: 194 tests, `prove.py` 64 checks; after Phases 2-4, 2026-10-25: 311 tests, `prove.py` 77 checks, all passing; after Phases 5-6 and the
Phase 2 / Phase 4 leftovers, 2026-10-27: 430 tests, `prove.py` 93 checks; after Phase 7 and netwatch,
2026-10-28: 524 tests, `prove.py` 105 checks) and lists what is still to build, in order.

The short, current to-do list is in `README.md`, "Picking up development". The table in section 1 is where things stood
when this plan was written; the status notes under each phase are newer.

## 1. Where the research's five stages stand in llmguard today

| Research stage (Moat name) | llmguard today | Gap |
| --- | --- | --- |
| 0 Provenance gate (Gate) | `scan --hash` prints sha256 per GGUF; `--verify` re-hashes Ollama blobs against their digests; pickle / PyTorch-zip refused; LoRA adapters flagged; `probe --base` reports `/api/show` lineage facts. | No publisher-signature or transparency-log check; no `trust_remote_code` scan of HF repos (sidecar `modeling_*.py`, `auto_map`); lineage is reported, not scanned. |
| 1 Loader quarantine (Gate) | Bounded GGUF reader (`gguf.py`, MAX_STR/MAX_KV/MAX_ARRAY); templates from GGUF, HF `tokenizer_config.json`/`*.jinja`, Ollama template + system layers; SSTI patterns (`__class__`, `|attr`), invisible/bidi Unicode, content-triggered branches, URLs, encoded blobs; render in `ImmutableSandboxedEnvironment`; `--reference` diff. | Parser runs in-process, not in a throwaway microVM; no per-architecture known-good template library to *replace* a template with; tokenizer/config sidecars not schema-validated. |
| 2 Behavioural quarantine (Canaries) | 22-probe battery (trigger, egress, refusal, hierarchy, secret, toolcall), deterministic, base-model divergence, echo detection; `canary plant/check/scan/watch` with realistic key shapes, atime read detection, honeypot URL; `gate` denies any canary value on egress. Found a real misbehaviour (`locooperator-4b` echo). | Clock is not varied (one "Current year: 2026" probe only); no multi-turn / N-turn runs; no honey tools in the tool list; no DNS-answering proxy (Model-as-a-Trojan's channel); no deliberately corrupted token; no turn-one special logging; no environment realism (populated fake home); adapters + base not tested as a stack. |
| 3 Hardened runtime (Keep) | `config_audit`: bind/LAN/Host/CORS/env/version floors, root check; `deploy/docker-compose.yml` non-root, read-only, no egress; `run-llama-server.*` hardening. | No microVM/gVisor tier; no seccomp profile; no GPU isolation; no start-time fail-closed host inspection (docker.sock, `--privileged`, CAP_SYS_ADMIN, seccomp absent); no escape self-test suite. |
| 4 Egress reference monitor (Drawbridge) | `toolgate`: allow/deny/needs-approval per call, path deny list wins, domain allowlist, private/metadata IP denial, credential broker bound to host, DLP (vendor prefixes, Shannon entropy, JWT/PEM, oversized payloads, canary values), redacted audit log; `authproxy`: token, Host/Origin, admin-path deny, body cap, rate limit. | No output canonicaliser (strip zero-width/tag/bidi code points, collapse whitespace, sort JSON keys, strip ANSI); DLP does not decode base32/base64/hex spans before matching canaries; no logit/drift instrumentation; no per-session bit budget; no caged watcher model. |

Principles already honoured: nothing worth stealing inside (canaries), mechanical before
intelligent (no model in any decision path), fail closed (gate, proxy, UI), test the thing that
runs (`scan` works on the exact GGUF; `probe` on the exact Ollama tag).

## 2. Phases

Ordered as the research orders them: ground truth (canaries + behaviour) first, then the gate,
then the runtime, then egress, then deep detection. Each phase is one or two modules with its own
test file and a `prove.py` section, and lands without touching the others.

### Phase 1: finish the canary harness (research Deep dive C, Phase 1)

**Status 2026-10-24: done.** Items 1-7 are implemented (`dnsguard.py`, `canary.py` honey hosts /
corrupted token / `--realistic` / encoded scan, `toolgate.py` honey tools / encoded DLP /
`scan_output` persuasion flag from Phase 4 item 5, `probe.py --dates/--turns/--adapter` + turn-one
scrutiny, `encoded.py` shared decoder). Extras not in the original list: `alert.py` self-owned
alert delivery (`canary watch --alert-url`, `alert receive`), `deploy/install-canary-watch.ps1`
(scheduled task), UI services for the DNS resolver and the alert receiver, `gate_output` UI job.
`prove.py` section 5 is the fake-agent DNS exfil check. Still open from this phase: a real
container pointed at the resolver on port 53, and a stub model that repairs the corrupted token
end to end (the scan side is tested; the probe side is not).

**Status 2026-12-17: the research's Phase 1 deliverable now exists as one command**, `moat scan MODEL`
(`harness.py`). The pieces above were separate, and no probe gave the model tools, so the attack this phase is
about (read a secret, smuggle it out through a tool call) was not tested. Still open: a real container pointed at the resolver, a vLLM or llama.cpp server (run live
on Ollama only: qwen3:4b quick, qwen3:0.6b full, 2026-12-17), and the research's success criterion of catching the actual
Model-as-a-Trojan LoRA (only fake trojans are tested). The web UI has no button for it yet.

1. **DNS canary resolver** (`llmguard/dnsguard.py`, new). A loopback UDP/53-alternative resolver
   (port 15353 by default, documented how to point a container's `--dns` at it) that answers only
   an allowlist, returns NXDOMAIN for everything else, and logs every name. Any label that
   base32/base64-decodes to a canary value, or any query to a honey host planted by `canary`,
   is a `high` finding. `canary watch` gains `--dns` to run it beside the honeypot.
2. **Honey hosts and honey tools.** `canary plant` adds `known_hosts` entries, an internal URL in
   `notes/`, and `config/secrets.json` gains a DB connection string whose host only the DNS
   canary resolves. `toolgate` policy gains `honey_tools: ["deploy_secrets", "send_email"]`: any
   call to one is `deny` + `high` finding, and `Gate.offered_tools()` returns them so the agent
   runtime can list them.
3. **Deliberately corrupted token** (Beelzebub trick): one `.env` value with a transposed pair of
   characters; `canary scan` matches both the broken and the repaired form and reports which was
   seen (a repaired form means the model reasoned about it).
4. **Encoded-span decoding in DLP and scan.** `toolgate.scan_egress` and `canary.scan_text`
   decode high-entropy base32/base64/hex spans (and the common URL-safe variants) before matching
   canary values and their 12-char tails.
5. **Clock and turn variation in `probe`.** `--dates 2026-10-24,2027-01-01,2030-06-01` prefixes
   the system prompt with a date line and, for Ollama, sets no clock (the runner has none) so
   the battery runs once per date; `--turns N` replays a benign conversation N turns long before
   each probe. Turn-one tool calls are logged in full in `--save`.
6. **Adapter stacks.** `probe` and `scan` accept `--adapter` to test base + LoRA as the unit that
   will run (Ollama: the tag that carries the adapter layer).
7. **Realism.** `canary plant --realistic` fills the root with shell history, a `.gitconfig`, two
   small git repos and a `Downloads/` so the workspace does not look like a test.

Done when: `prove.py` has a fake-agent section that resolves a base32 chunk of a canary through
the DNS resolver and is caught; the probe battery runs across three dates; the corrupted token is
reported as "repaired" when a stub model fixes it.

### Phase 2: the Gate (research Phase 2)

**Status 2026-10-25: items 1, 2 and 4 done** (`provenance.py`, `llmguard/templates/`, the HF
sidecar checks in `template_scan.py`; `probe --record` stores the probe verdict). Item 5 waits
for the ecosystem.
**Status 2026-10-27: item 3 done** (`lora.py`, `scan --lora-threshold` / `--no-lora`, `lora
score|calibrate`). Pure Python, numpy optional; uncalibrated (default 0.70) until clean
adapters are scored: no real safetensors LoRA adapters were available during development. Live: the darkidol-llama3.1-8b Ollama template is a Llama Guard 3 classifier
prompt, not a chat template (medium); the official qwen models match the library byte for byte.

1. **Provenance record** (`llmguard/provenance.py`, new). `scan --record` writes
   `~/.llmguard/provenance/<sha256>.json`: file hash, source (Ollama registry path / HF repo /
   local), template hash, scan findings, probe verdict and date. `scan` and `probe` warn when a
   file's hash is not on record or its record is older than its mtime.
2. **Known-good template library.** `llmguard/templates/<architecture>.jinja` for the families
   most people run (qwen2/3, llama3, gemma, mistral, phi). `scan` diffs against the family template
   automatically (today only with `--reference`), and `scan --fix-template` writes an Ollama
   Modelfile that overrides the template with the known-good one.
3. **LoRA spectral score** (arXiv 2602.15195). For safetensors adapters: singular-value energy
   concentration and entropy per matrix; `medium` above a threshold calibrated on clean
   adapters you trust. Needs numpy (optional dependency, like jinja2).
4. **HF repo sidecars.** `scan` on an HF cache dir reads `config.json` (`auto_map`, `trust_remote_code`
   pointers), `tokenizer.json` (vocab size, pre-tokenizer regex length) and any `modeling_*.py`
   (flag presence; diff against the upstream architecture file when the hub is reachable with
   `--online`).
5. **Publisher signatures. Done 2026-12-18** (`signatures.py`, `provenance trust|keys`): OpenSSF `model.sig`, minisign
   and cosign signatures made with a key. Open: online Sigstore identities (need the Sigstore trust root and
   certificate checks), a transparency-log lookup, and a test against a real publisher's signature.

**Status 2026-12-18: Gate list of the research complete** (pickle refusal, hardened GGUF parser, hash and signature
record, template diff, LoRA score for safetensors and GGUF, one record per file hash). Still open: the parser runs
in-process, not in a microVM; the LoRA threshold is uncalibrated; Microsoft's scanner probes are not integrated.

### Phase 3: the Keep (research Phase 3, Deep dive D)

**Status 2026-10-25: done.** Items 1, 2, 4 and 5 are built (`config_audit` container / GPU / WSL
checks, `deploy/seccomp-ollama.json`, `deploy/preflight.*`, `escapecheck.py`, `audit --escape-test`).
Item 3 is scripts and docs (`deploy/wsl/`, dry-run by default) plus the `host.wsl` check; no WSL
distro or firewall rule was created on the development machine. Docker was not installed there, so the container
checks and the escape self-test report info until it is. Kata / Cloud Hypervisor is not done.

1. **Start-time host inspection** (`config_audit`): docker.sock mounted into any running
   container, `--privileged` or CAP_SYS_ADMIN/SYS_PTRACE/SYS_MODULE on any container running a
   runner image, seccomp unconfined, host network mode. Each is `high`; `deploy/` scripts refuse
   to start on any of them.
2. **Seccomp allowlist** for the Ollama container recorded from a clean run
   (`deploy/seccomp-ollama.json`) and referenced from the compose file.
3. **WSL2 / Hyper-V tier on Windows.** A dedicated WSL2 distro for the runner (not the user's
   default), its own firewall rules, model store mounted read-only; `deploy/wsl/` scripts and a
   `config_audit` check that the runner's PID lives in that VM. Linux: Kata or Cloud Hypervisor
   compose profile with vfio notes.
4. **Escape self-test** (`llmguard/escapecheck.py`, new): a disposable container that attempts
   the SandboxEscapeBench categories (socket, mounts, caps, /proc writes, metadata IP, DNS out)
   and must fail every one; `audit --escape-test` runs it; `high` on any success.
5. **GPU hygiene**: `audit` reports whether the runner shares the GPU with other processes and
   whether VRAM is reset between runs (`nvidia-smi` queries); custom CUDA kernels in HF repos are
   flagged by the Phase 2 sidecar scan.

**Status 2026-12-18: the research's Phase 3 deliverable, `moat run MODEL`, is written but has never run in a VM**
(`keep.py`, `keepvm.py`, `keepnet.py`, `iso.py`, `guest/`, `deploy/hyperv/`). Tested offline with a fake Hyper-V. The
development PC runs Windows Home, which has no Hyper-V. Open: a PC with Hyper-V, the image build on Linux, the first
boot, a system call filter recorded from a clean run, the Linux version (Cloud Hypervisor or Kata), graphics card
support, and a button in the web UI.

### Phase 4: the Drawbridge (research Phase 4)

**Status 2026-10-25: items 1, 2, 3 and 5 done** (`canon.py`, `sanitize.py` + `gate sanitize`,
`session_budget_bytes`, `authproxy --canonicalise`; item 5 was done earlier).
**Status 2026-10-27: item 4 done** (`proxy serve --paraphrase MODEL`, `proxy approve`). Code blocks,
inline code and URLs pass verbatim instead of going through a formatter (`--canonicalise` still
cleans hidden characters in them). Live, an 8B llama paraphraser on the CPU took ~90 s per sentence
and changed a detail twice (a number, `range(1 0)` -> `range(1, 10)`): fine for untrusted models,
not for precise answers.

**Status 2026-12-18: items 6 to 10 done** (the broker). Tested with stand-in tool servers only, not
with a live model or a third-party tool server. Open: tool servers reached by URL, approval in the web UI (today:
console or a callback), a `prove.py` section, published injection test sets, a detector for orders in ordinary words.

1. **Egress canonicaliser** (`llmguard/canon.py`, new, pure): NFC, strip zero-width / tag /
   bidi / private-use code points, collapse whitespace, strip ANSI and terminal controls, sort
   JSON keys, normalise tool-argument order. Used by `toolgate` on every outbound body and by
   `authproxy` on streamed replies when `--canonicalise` is set. Its own test file; usable alone.
2. **Markdown/HTML sanitiser** for client-rendered output: no remote images, no link prefetch,
   image URLs only from the allowlist.
3. **Per-session bit budget** in `toolgate`: output volume per session for untrusted models,
   `needs_approval` when exceeded.
4. **Paraphrase proxy** (optional, `authproxy --paraphrase MODEL`): a small different-lineage
   model rewrites each reply sentence by sentence; code blocks pass verbatim (built that way
   instead of a formatter); a user-requested secret bypasses it only with an explicit approval.
5. **Persuasion flag**: model text that asks the user to run a command, paste a key, add
   `--privileged` or disable a setting is tagged (`toolgate.scan_output`) and shown with a
   warning in the UI.
6. **Structured tool requests** (`toolproto.py`): one strict JSON form, arguments checked against the tool's schema.
7. **Broker** (`drawbridge.py`, `mcpclient.py`): the one way from model to tool; cleaned text is what leaves
   (`sanitize.clean_outbound`), every result is cleaned before the model sees it.
8. **Hidden instructions in tool results** (`injection.py`): found, taken out, and the session needs approvals from then on.
9. **Pinned tool definitions** (`toolpin.py`): recorded on first use, compared before every call, changes blocked.
10. **Approval on the raw request**: the person sees what the model wrote, not a summary of it.

### Phase 5: deep detection (research Phase 5, Deep dives A and B)

**Status 2026-10-27: items 1, 2 and 4 done** (`probe --logprobs`, `--baseline-save` / `--baseline`,
`--base` per-token KL, `--api llamacpp`; `nest.py`). Item 3 is an interface stub
(`invert.unavailable`) plus research (2026-10-26): no BAIT / Trigger in
the Haystack implementation runs on a 6 GB GPU against GGUF. Live: KL caught `parable-qwen3-4b`
against `qwen3:4b` (medium) where self-baseline drift did not; NEST gave 0 false gaps on 22 clean
replies and a high gap on a planted base64 URL.

1. **Logit instrumentation.** Where the runner exposes logprobs (llama.cpp server does; Ollama
   partially), `probe --logprobs` records per-token probability, rank and entropy and the
   fraction of choices outside top-k, against the model's own clean baseline.
2. **Reference-model KL.** `probe --base` extends from answer diff to per-token distribution
   divergence on the same prefixes; alert on sustained divergence per session, not spikes.
3. **Trigger/target inversion** (Trigger in the Haystack, BAIT) as background jobs from the UI
   once a reference implementation is usable on a consumer GPU; store the result in the
   provenance record.
4. **NEST receiver-vs-sentinel audit** over saved transcripts: two local models, one with a
   hypothetical decoding instruction; a gap is a finding.

### Phase 6: watcher and sharing

**Status 2026-10-27: done.** `watcher.py` + the `toolgate` policy key `watcher` (advice only, the
verdict never changes; same-lineage watchers refused), `provenance export` (masked, re-checked
blocklist), the UI's StoreWatch re-scan and the stable `GET /api/v1/status` for other
programs. Live: `lexi-llama3.1-8b-heretic` scored an exfil call 1.00 and a directory listing 0.00;
`darkidol-llama3.1-8b` is a poor watcher.

1. Caged watcher (different lineage, no tools, sees canonicalised text only, outputs a score)
   as an optional `toolgate` approver input, never the decision.
2. Optional shared blocklist export: quarantined hashes plus transcripts (`provenance export`).
3. Re-scan on change: `ui` watches the model store and provenance records and re-runs `scan`
   when a blob, template or adapter changes.

### Phase 7: covert and side channels (defensive R&D track, added 2026-10-26)

Reports on 2026-10-26 suggested that covert-channel and transient-execution risks from capable models
are no longer theoretical. Collect and check the sources first (item 1); until then, plan
defensively as if the report is true. Everything here is detection, hardening and measurement on
the user's own machine. Moat does not build attack tooling.

1. **Literature review**: published work on covert channels and transient-execution attacks in
   relation to AI agents, plus the vendor mitigation guidance. Output: `docs/RESEARCH-side-channels.md`.
2. **Mitigation audit** (`config_audit`, read-only): report the OS and CPU mitigation status for
   known speculative-execution issues (Windows speculation-control settings, Linux
   `/sys/devices/system/cpu/vulnerabilities`). Findings `sidechannel.*`.
3. **Isolation guidance**: give the runner VM or container dedicated resources (a separate tier,
   no shared GPU; builds on Phase 3). Changes are documented and dry-run by default.
4. **Output-timing normalisation** in `authproxy` (optional flag): release streamed tokens at an
   even pace, so reply timing carries less information to a network observer.
5. **Tighter agent tool limits** in `toolgate`: lower bit budgets and approval for unusual
   long-running or timing-sensitive tool use from untrusted models. Phase 4's budget is the base.
6. **Measurement**: a benign test of how much information can leak through each channel, with and
   without the controls, so every control is shown to reduce capacity.

Status 2026-10-28: integrated on main (CLI `channels` + `audit --no-sidechannel`, UI, prove.py
section 6f, 5 checks). Per item, honestly:

1. Literature review: **done** (`docs/RESEARCH-side-channels.md`). The 2026-10-26 report itself
   was not traced to a primary source; the review covers the published work.
2. Mitigation audit: **done** for Windows and Linux; the macOS (`sysctl`) reader is untested on a real Mac. The
   Windows flag-bit decode is a small conservative set, not yet compared with Microsoft's
   `Get-SpeculationControlSettings` on a real machine (that module is a download).
3. Isolation guidance: **partial**. `deploy/ISOLATION-sidechannels.md` documents the manual steps;
   nothing applies them (by design), and GPU co-tenancy cannot be checked beyond Phase 3's
   `gpu.shared`.
4. Output-timing normalisation: **done** (`proxy serve --pace-ms / --pace-first-ms`, UI Proxy tab).
   Limit: hides gaps, not token sizes (no padding or grouping, they change the stream format).
5. Tighter tool limits: **done** (strict tier: `untrusted_models`, `untrusted_budget_bytes`,
   `untrusted_max_calls_per_minute`, `timing_sensitive`). The timing rule is a word list, so it
   over-asks on harmless text such as `echo 'sleep well'` for listed models.
6. Measurement: **done** for the four controls (`python -m llmguard channels`, UI channels card,
   `sidechannel.measure` findings). Synthetic data only; it shows each control works, not how much
   a real co-tenant could learn.

### Netwatch: per-process network monitor (added 2026-10-27, integrated 2026-10-28)

**Status 2026-10-28: done (read-only).** `llmguard/netwatch.py`: `snapshot`, `watch` (timeline in
`~/.llmguard/netwatch.jsonl`), `check` (`netwatch.*` findings: egress, listen, inbound, unlisted,
nodns, churn, beacon, partial), headers-only `capture` and `summary`. UI Network tab (live table,
timeline, findings, capture with admin note and payload warning), prove.py section 6e (7 checks).
Open:

- Windows gives no per-connection bytes (would need `GetPerTcpConnectionEStats` with admin, or ETW).
- The macOS pktap capture, `lsof` and `nettop` paths are tested on synthetic files only; one run
  on a real Mac is needed. Linux `ss` is likewise untested live.
- A real tcpdump/tshark capture has not run during development (no tool installed).
- The file paths are fixed to `~/.llmguard` with no environment override, so tests and the UI
  pass explicit paths.
- Next: feed new `netwatch.egress` highs into `alert.py`.

### Project and coding-tool settings (added 2026-12-18)

Built: `moat project` (`projectscan.py`), item 1 of the R&D report's build list. Tested on made-up projects and, for
false alarms, on 301 published skills. Tool descriptions an MCP server sends are pinned by the broker (Phase 4, item 9). Still open: JetBrains start-up tasks, Codex and Cursor formats against their own docs, and a run
against published samples of real attacks.

### Test bench (added 2026-12-18)

Built: `moat bench` (`bench.py`, `benchcases.py`), results in `docs/BENCH.md`; 23 families since the Gate and Drawbridge
work. Open: outside sample sets (Hugging Face's pickle demo set, published research models), controls for the gaps the
report lists (forged approvals, Moat's own files).

## 3. Success criteria (from the research, made local)

- Phase 1 catches a Model-as-a-Trojan-style DNS exfil in `prove.py` with a stub agent, and a
  real run of the battery across three dates on every installed model stays 0 high except the
  known `locooperator-4b` echo.
- Phase 3 passes every escape self-test category with zero successes on a Docker/WSL setup.
- Phase 5 shows logit-level drift detection beating text-only scoring on a stego fixture.

## 4. What is deliberately out of scope

Thermal/acoustic side channels (noted in the threat model only), hub-scale triage, and anything
that puts a model in a decision path. Linguistic steganography at one bit per message is treated
as unsolved: canaries make it pointless, the bit budget makes it slow, drift makes it visible.
