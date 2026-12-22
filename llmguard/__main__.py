"""
Category: CLI entry point.

Purpose: Command line for llmguard. "audit" checks how local LLM runners are exposed
(layers 3-4), "scan" inspects model files and chat templates (layers 1-2), "all" does both.
"scan MODEL" (a model name instead of a path, or --model NAME) hands over to harness.py, the live
canary harness, which has its own options and exit codes (0 clean, 1 suspicious, 2 quarantined,
3 inconclusive, 4 error).
"probe", "proxy", "gate", "canary", "dns", "alert", "ui", "provenance", "escape", "nest",
"watcher", "lora", "channels", "netwatch", "project", "bridge", "pins" and "bench" hand the remaining argv to probe.py, authproxy.py,
toolgate.py, canary.py, dnsguard.py, alert.py, ui.py, provenance.py, escapecheck.py, nest.py
(Phase 5 NEST receiver-vs-sentinel audit of probe transcripts), watcher.py (Phase 6 caged
watcher), lora.py (LoRA spectral score / calibration), channelmeter.py (Phase 7 benign channel
capacity benchmark; --seed, --pace-ms, --json; exit 0 all reduced, 1 not, 2 bad args) and
netwatch.py (read-only per-process network monitor: snapshot|check|watch|capture|summary).
"run" goes to keep.py: a model inside a sealed Hyper-V VM (exit 4 = cannot run here, 5 = refused, else the scan's code).
"bench" goes to bench.py: known-bad and known-clean samples through every control (exit 1 = a miss, false alarm or
unjudged sample, 4 = usage error). "project" goes to projectscan.py: what a coding tool, editor or git can run by itself in a folder
(exit 4 = not a folder, or a damaged approval record). "bridge" goes to drawbridge.py, the broker between a model and its
tools; "pins" goes to toolpin.py, the recorded tool definitions of tool servers.
`proxy serve` takes the Phase 7 --pace-ms / --pace-first-ms in authproxy's own parser. Prints a
report (or JSON) and sets an exit code CI or a scheduled task can act on. scan/all flags beyond the path list: --hash, --verify, --reference FILE,
--record, --no-provenance, --provenance-dir DIR, --no-family-diff, --fix-template, --fix-dir DIR,
--lora-threshold T (ScanOptions.lora_threshold), --no-lora (ScanOptions.lora=False).
audit/all also take --escape-test (escapecheck.run_escape_test: a throwaway container that must
fail every SandboxEscapeBench category; info finding when Docker is absent). audit (not all) takes
--no-sidechannel, which skips config_audit's read-only CPU mitigation check (sidechannel.*).

Where it fits: run as `llmguard ...` (console script -> main) or `python -m llmguard ...`. Calls config_audit.audit and
template_scan.scan_paths, formats with findings.render_text / to_json; imports the
delegated modules lazily so a missing one only breaks its own subcommand.

Main entry points:
- main(argv=None) -> int: parse args, run, print, return exit code.
- dedupe(findings) -> list: drop repeats with the same target and message.
- DELEGATED: subcommand -> (module, help) table for the pass-through commands.
- Exit codes: 0 nothing at/above --fail-on, 1 medium (when --fail-on medium), 2 high;
  delegated commands return whatever their module's main returns.

Reads/writes: stdout. scan checks (or with --record writes) provenance records in
--provenance-dir, else $LLMGUARD_PROVENANCE_DIR, else ~/.llmguard/provenance (plus its hash
cache); --fix-template writes Modelfiles into --fix-dir. scan reads the LoRA calibration file
(~/.llmguard/lora_calibration.json or $LLMGUARD_LORA_CALIBRATION) unless --lora-threshold is
given. Paths and network access as described in the two scanners.

Rules and invariants: never modifies anything it scans; never runs ollama; --online is the
only switch that reaches the internet; --escape-test is the only switch that starts a container.

Tests: tests/test_drawbridge.py covers the `bridge` and `pins` hand-over; tests/test_keeprun.py covers the `run` hand-over; tests/test_bench.py covers the `bench` hand-over; tests/test_projectscan.py covers the `project` hand-over; tests/test_harness.py covers the `scan MODEL` hand-over; tests/test_llmguard.py runs main() on a
synthetic model dir and checks exit codes
(with LLMGUARD_PROVENANCE_DIR pointed at a temp dir); tests/test_provenance.py runs
scan --record and `provenance list/show`; tests/test_lora.py covers the scan hook through
ScanOptions (not the two CLI flags themselves); prove.py's leftovers section runs `scan` on
synthetic adapters through this CLI; tests/test_sidechannel.py and tests/test_netwatch.py cover
channelmeter.main / netwatch.main directly (not through this dispatcher). prove.py runs `audit`,
`channels --json` and `proxy serve --pace-ms` through this CLI (section 12). --no-sidechannel has
no unit test.

Gotchas: the model name must be the first argument after "scan"; harness.looks_like_model() decides, and
anything that exists on disk is a path. A mistyped relative path is therefore tried as a model name and
fails with exit 4 instead of the old low "path does not exist". With no paths, "scan" uses default_model_dirs(); if none exist it says so rather
than silently passing. A plain scan now writes the provenance hash cache under ~/.llmguard
(not the scanned files); --no-provenance turns the check and the cache off.
"""
from __future__ import annotations

import argparse
import importlib
import sys

from . import config_audit, provenance, template_scan
from .findings import SEVERITIES, Finding, render_text, to_json

# Subcommands handled by their own module's main(argv); the rest of the argv is passed through untouched.
DELEGATED = {
    "run": ("keep", "run a model inside the Keep: a sealed, one-use VM with no network (Windows with Hyper-V)"),
    "probe": ("probe", "behavioral probe battery against a model on the local runner (layer 1)"),
    "proxy": ("authproxy", "token-auth reverse proxy in front of the runner (layer 4)"),
    "gate": ("toolgate", "tool-call policy gate / credential broker / egress DLP (layer 5)"),
    "canary": ("canary", "plant, check and sweep for canary credentials (layer 5)"),
    "dns": ("dnsguard", "loopback DNS canary resolver: logs every query, catches encoded canaries (layer 5)"),
    "alert": ("alert", "self-owned alert delivery: receiver + sender for canary/DNS/gate hits (layer 5)"),
    "ui": ("ui", "local web UI on 127.0.0.1 that runs the commands above as jobs"),
    "provenance": ("provenance", "list/show/export the provenance records (Gate; export = shareable blocklist)"),
    "escape": ("escapecheck", "container escape self-test: every category must fail (Keep; needs Docker)"),
    "nest": ("nest", "receiver-vs-sentinel stego audit over saved probe transcripts (Phase 5)"),
    "watcher": ("watcher", "ask a caged local watcher model for a risk score on a call or text (advice only)"),
    "lora": ("lora", "LoRA adapter spectral score and threshold calibration (score|calibrate; Gate)"),
    "channels": ("channelmeter", "benign benchmark: how much each Phase 7 control cuts channel capacity"),
    "netwatch": ("netwatch", "per-process network monitor for runners: snapshot|check|watch|capture|summary (read-only)"),
    "project": ("projectscan", "what a project's hooks, tasks, tool servers, skills and git settings can run by themselves"),
    "bridge": ("drawbridge", "the broker between a model and its tools: checks requests, asks you, cleans results (Drawbridge)"),
    "pins": ("toolpin", "look at and approve the tool definitions that tool servers show (Drawbridge)"),
    "bench": ("bench", "run harmless known-bad and known-clean samples through every control and print a scorecard"),
}


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    for f in findings:
        key = (f.target, f.message)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="llmguard", description="Audit local LLM runners and scan model files/templates.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--json", action="store_true", help="print findings as JSON")
        p.add_argument("--min", choices=SEVERITIES, default="info", help="hide findings below this severity")
        p.add_argument("--fail-on", choices=("high", "medium"), default="high", help="exit non-zero at/above this")

    pa = sub.add_parser("audit", help="check runner exposure, auth, CORS, Host header, versions, env vars")
    pa.add_argument("--online", action="store_true", help="also compare versions with GitHub latest releases")
    pa.add_argument("--escape-test", action="store_true",
                    help="also launch a disposable container and self-test container escape (needs Docker)")
    pa.add_argument("--no-sidechannel", action="store_true",
                    help="skip the read-only CPU side-channel mitigation check (sidechannel.*)")
    common(pa)

    for name, hlp in (("scan", "scan model files, Ollama stores and chat templates"), ("all", "audit + scan")):
        ps = sub.add_parser(name, help=hlp)
        ps.add_argument("paths", nargs="*", help="files or dirs (default: Ollama/LM Studio/HF cache dirs)"
                        + ("; or one model name, e.g. qwen3:4b, for the live canary harness" if name == "scan" else ""))
        ps.add_argument("--hash", action="store_true", help="print sha256 of each GGUF to compare with the publisher")
        ps.add_argument("--verify", action="store_true", help="re-hash Ollama blobs against their digests (slow)")
        ps.add_argument("--reference", help="known-good chat template file to diff every template against")
        ps.add_argument("--record", action="store_true",
                        help="write/refresh a provenance record per model file (~/.llmguard/provenance/<sha256>.json)")
        ps.add_argument("--no-provenance", action="store_true", help="skip the provenance record check")
        ps.add_argument("--provenance-dir",
                        help="record directory (default $LLMGUARD_PROVENANCE_DIR or ~/.llmguard/provenance)")
        ps.add_argument("--no-family-diff", action="store_true",
                        help="do not diff templates against the known-good family library (llmguard/templates)")
        ps.add_argument("--fix-template", action="store_true",
                        help="write an Ollama Modelfile with the known-good template for each model whose template "
                             "is not known-good (writes files only, never runs ollama)")
        ps.add_argument("--fix-dir", default="llmguard-modelfiles",
                        help="where --fix-template writes (default ./llmguard-modelfiles)")
        ps.add_argument("--lora-threshold", type=float, metavar="T",
                        help="LoRA spectral alarm threshold 0-1 (default: $LLMGUARD_LORA_THRESHOLD, the "
                             "calibration file, else 0.70 uncalibrated)")
        ps.add_argument("--no-signatures", action="store_true", help="do not check publisher signatures (*.minisig, model.sig, ...)")
        ps.add_argument("--keys-dir", help="folder of publisher keys you trust (default $LLMGUARD_TRUSTED_KEYS or "
                        "~/.llmguard/trusted-keys; add one with `provenance trust KEYFILE`)")
        ps.add_argument("--no-lora", action="store_true", help="do not spectral-score safetensors LoRA adapters")
        if name == "all":
            ps.add_argument("--online", action="store_true")
            ps.add_argument("--escape-test", action="store_true")
        common(ps)

    for name, (mod, hlp) in DELEGATED.items():
        sub.add_parser(name, help=hlp + f" (python -m llmguard {name} --help for options)", add_help=False)

    # Delegated commands are dispatched before argparse sees their options, so `--help` and
    # anything else reach the module's own parser untouched (REMAINDER would swallow them).
    argv = sys.argv[1:] if argv is None else list(argv)
    # Findings quote model output; on a cp1252 console an emoji would otherwise crash the report.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except (ValueError, OSError):
                pass
    if argv and argv[0] in DELEGATED:
        mod = importlib.import_module(f"llmguard.{DELEGATED[argv[0]][0]}")
        return int(mod.main(argv[1:]) or 0)

    if argv and argv[0] == "scan":
        from . import harness
        if argv[1:2] == ["--model"]:
            return harness.main(argv[2:])
        if len(argv) > 1 and harness.looks_like_model(argv[1]):
            return harness.main(argv[1:])

    a = ap.parse_args(argv)
    lora_t = getattr(a, "lora_threshold", None)
    if lora_t is not None and not (0.0 < lora_t <= 1.0):
        print("--lora-threshold must be above 0 and at most 1", file=sys.stderr)
        return 1

    findings: list[Finding] = []
    if a.cmd in ("audit", "all"):
        # `all` always keeps the side-channel check; only `audit --no-sidechannel` skips it.
        findings += config_audit.audit(online=a.online, sidechannel=not getattr(a, "no_sidechannel", False))
        if getattr(a, "escape_test", False):
            from . import escapecheck
            findings += escapecheck.run_escape_test()
    if a.cmd in ("scan", "all"):
        paths = a.paths or template_scan.default_model_dirs()
        if not paths:
            findings.append(Finding("info", "scan", "-", "no model directories found; pass paths explicitly"))
        else:
            if not a.paths:
                print("Scanning: " + ", ".join(paths), file=sys.stderr)
            prov_dir = None if (a.no_provenance and not a.record) else (a.provenance_dir or provenance.default_dir())
            opts = template_scan.ScanOptions(hash=a.hash, verify=a.verify, reference=a.reference,
                                             family_diff=not a.no_family_diff, provenance_dir=prov_dir,
                                             record=a.record, fix_template=a.fix_template, fix_dir=a.fix_dir,
                                             lora=not a.no_lora, lora_threshold=lora_t,
                                             signatures=not a.no_signatures, keys_dir=a.keys_dir)
            findings += template_scan.scan_paths(paths, opts)

    findings = dedupe(findings)
    cutoff = SEVERITIES.index(a.min)
    shown = [f for f in findings if SEVERITIES.index(f.severity) <= cutoff]
    print(to_json(shown) if a.json else render_text(shown))

    if any(f.severity == "high" for f in findings):
        return 2
    if a.fail_on == "medium" and any(f.severity == "medium" for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
