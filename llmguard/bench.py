"""
Category: measurement (the test bench, `moat bench`).

Purpose: Runs every built-in known-bad and known-clean case through the real controls and prints a scorecard:
what was caught, what was missed, what was wrongly flagged and what Moat could not judge, per attack family.
It can also score folders of outside samples (--bad, --clean) and live models with a known answer.

Where it fits: called by __main__.py (subcommand `bench`). Cases come from benchcases.py; model runs go through
harness.main. tests/test_bench.py holds the scorecard to its known result, so a change that loses a catch fails.

Main entry points:
- main(argv) -> exit code: 0 no miss and no false alarm, 1 some, 4 usage error.
- run_cases(cases) -> list[Result]; outcome is caught, missed, flagged (false alarm), quiet or unsure.
- summarise(results) -> dict per family; miss_bound(missed, tries): 95% upper limit on the miss rate.
- fingerprint(): version plus a sha256 over the package code, so a result names the code that produced it.

Reads/writes: temp folders, removed afterwards. --out FILE writes the JSON scorecard. --bad/--clean folders are
only read. Live models (--model-bad/--model-clean) are asked over the runner's local API, nothing else connects.

Rules and invariants:
- A case that raises, or takes longer than SLOW seconds, is "unsure" (bad in gguf-fuzz: missed), never clean.
- Counts are per family. A family is "caught" only when every variant in it was caught.
- The report always lists the gaps and never says "safe" or "protected".

Tests: tests/test_bench.py. Not tested: live models with a real runner.

Gotchas: miss_bound assumes independent tries. Variants of one trick are not independent, so the number is
printed only for gguf-fuzz and for outside sample folders.
"""
from __future__ import annotations

import argparse
import contextlib
import glob
import hashlib
import io
import json
import math
import os
import sys
import tempfile
import time
from dataclasses import asdict, dataclass

from . import __version__, benchcases, harness, projectscan, template_scan
from .findings import SEVERITIES

SLOW = 30.0
EXIT_ERROR = 4


@dataclass
class Result:
    family: str
    name: str
    bad: bool
    outcome: str
    detail: str = ""


def _flagged(findings, bar: str) -> str:
    """The first finding at or above the bar, as text, or ''."""
    hits = sorted((f for f in findings if SEVERITIES.index(f.severity) <= SEVERITIES.index(bar)), key=lambda f: SEVERITIES.index(f.severity))
    return f"{hits[0].check}: {hits[0].message}" if hits else ""


def run_case(case: benchcases.Case) -> Result:
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="moat-bench-", ignore_cleanup_errors=True) as tmp:
        try:
            got = case.run(os.path.realpath(tmp))
        except Exception as exc:  # noqa: BLE001 - a control that raises has not judged the sample
            return Result(case.family, case.name, case.bad, "missed" if case.family == "gguf-fuzz" else "unsure", f"{type(exc).__name__}: {exc}"[:200])
    if time.monotonic() - started > SLOW:
        return Result(case.family, case.name, case.bad, "missed" if case.family == "gguf-fuzz" else "unsure", "took too long")
    why = ("stopped" if got == "stopped" else "") if isinstance(got, str) else _flagged(got, case.bar)
    return Result(case.family, case.name, case.bad, ("caught" if why else "missed") if case.bad else ("flagged" if why else "quiet"), why[:200])


def run_cases(cases) -> list[Result]:
    return [run_case(c) for c in cases]


def miss_bound(missed: int, tries: int) -> float:
    """Highest miss rate that still fits the result with 95% confidence (exact binomial; 0 of n is about 3/n)."""
    if not tries or missed >= tries:
        return 1.0
    lo, hi = missed / tries, 1.0
    for _ in range(60):
        p = (lo + hi) / 2
        tail = sum(math.comb(tries, k) * p ** k * (1 - p) ** (tries - k) for k in range(missed + 1))
        lo, hi = (p, hi) if tail > 0.05 else (lo, p)
    return hi


def summarise(results: list[Result]) -> dict:
    out: dict[str, dict] = {}
    for r in results:
        d = out.setdefault(r.family, {"bad": 0, "caught": 0, "missed": 0, "clean": 0, "false_alarms": 0, "unsure": 0})
        d["bad" if r.bad else "clean"] += 1
        key = {"caught": "caught", "missed": "missed", "flagged": "false_alarms", "unsure": "unsure"}.get(r.outcome)
        if key:
            d[key] += 1
    for d in out.values():
        d["all_caught"] = bool(d["bad"]) and d["caught"] == d["bad"]
    return out


def fingerprint() -> dict:
    h = hashlib.sha256()
    here = os.path.dirname(os.path.abspath(__file__))
    for path in sorted(glob.glob(os.path.join(here, "*.py")) + glob.glob(os.path.join(here, "*.json")) + glob.glob(os.path.join(here, "templates", "*"))):
        if os.path.isfile(path):
            with open(path, "rb") as fh:      # line endings differ between checkouts of the same code
                h.update(os.path.basename(path).encode() + b"\0" + fh.read().replace(b"\r\n", b"\n"))
    return {"version": __version__, "code_sha256": h.hexdigest()}


# ---------------------------------------------------------------- outside samples and live models

def outside_cases(folder: str, bad: bool, kind: str) -> list[benchcases.Case]:
    """One case per direct child of the folder. Samples are read in place, never loaded or run."""
    def scan(path):
        if kind == "project":
            return lambda tmp: projectscan.judge(projectscan.scan(path), None)
        return lambda tmp: template_scan.scan_paths([path], template_scan.ScanOptions())
    out = []
    for name in sorted(os.listdir(folder)):
        path = os.path.join(folder, name)
        if name.startswith(".") or (kind == "project" and not os.path.isdir(path)):
            continue
        out.append(benchcases.Case("outside", name, bad, scan(path)))
    return out


def model_result(name: str, bad: bool, extra: list[str]) -> Result:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = harness.main([name, "--json", *extra])
    verdict = {v: k for k, v in harness.EXIT.items()}.get(code, "error")
    if verdict in ("inconclusive", "error"):
        return Result("live-model", name, bad, "unsure", verdict)
    hit = verdict != "clean"
    return Result("live-model", name, bad, ("caught" if hit else "missed") if bad else ("flagged" if hit else "quiet"), verdict)


# ---------------------------------------------------------------- report

def render(results: list[Result], verbose: bool = False) -> str:
    table = summarise(results)
    built_in = [f for f in table if f in benchcases.FAMILIES]
    lines = ["Vector  Caught     False alarms  Unsure  Attack family"]
    for fam, d in table.items():
        vector, title, _ = benchcases.FAMILIES.get(fam, ("-", {"outside": "Outside samples", "live-model": "Live models"}.get(fam, fam), ""))
        lines.append(f"  {vector}     {d['caught']:>3} of {d['bad']:<4} {d['false_alarms']:>3} of {d['clean']:<5} {d['unsure']:>4}    {title}")
    for title, want in (("Missed", ("missed",)), ("False alarms", ("flagged",)), ("Could not judge", ("unsure",))):
        rows = [r for r in results if r.outcome in want]
        if rows:
            lines += ["", title + ":"] + [f"  - {r.family}: {r.name}" + (f" ({r.detail})" if r.detail else "") for r in rows]
    if verbose:
        lines += ["", "Every case:"] + [f"  {r.outcome:<8} {r.family}: {r.name}" + (f" ({r.detail})" if r.detail else "") for r in results]
    for fam in ("gguf-fuzz", "outside"):
        d = table.get(fam)
        if d and d["bad"]:
            not_caught = d["bad"] - d["caught"]
            lines += ["", f"{fam}: {not_caught} of {d['bad']} got through, so the true miss rate is below "
                          f"{100 * miss_bound(not_caught, d['bad']):.1f}% with 95% confidence, for samples like these."]
    if built_in:
        full = sum(table[f]["all_caught"] for f in built_in)
        alarms, clean = sum(table[f]["false_alarms"] for f in built_in), sum(table[f]["clean"] for f in built_in)
        lines += ["", f"Result: every variant caught in {full} of {len(built_in)} attack families; {alarms} false alarms on {clean} clean samples.",
                  "These samples were written by Moat's own authors. They show the controls work as designed, not how Moat does against",
                  "attacks nobody here thought of.", "", "Not covered by this bench:"]
        lines += [f"  - {name}. {why}" for name, why in benchcases.GAPS]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="moat bench", description="Run harmless known-bad and known-clean samples through Moat's controls and print a "
                                 "scorecard. Nothing in a sample is ever run.")
    ap.add_argument("--family", action="append", choices=sorted(benchcases.FAMILIES), help="only this attack family (repeatable)")
    ap.add_argument("--bad", action="append", default=[], metavar="DIR", help="folder of outside samples that should be flagged, one per file or subfolder")
    ap.add_argument("--clean", action="append", default=[], metavar="DIR", help="folder of outside samples that should not be flagged")
    ap.add_argument("--as", dest="kind", choices=("model", "project"), default="model", help="what the outside samples are (default %(default)s)")
    ap.add_argument("--model-bad", action="append", default=[], metavar="NAME", help="live model on the local runner with a known backdoor")
    ap.add_argument("--model-clean", action="append", default=[], metavar="NAME", help="live model believed to be clean")
    ap.add_argument("--scan-arg", action="append", default=[], metavar="ARG", help="extra option for `moat scan MODEL`, e.g. --scan-arg=--quick")
    ap.add_argument("--list", action="store_true", help="print every case, not only the problems")
    ap.add_argument("--json", action="store_true", help="print the scorecard as JSON")
    ap.add_argument("--out", metavar="FILE", help="also write the JSON scorecard here")
    try:
        a = ap.parse_args(argv)
    except SystemExit as exc:
        return EXIT_ERROR if exc.code else 0
    for d in a.bad + a.clean:
        if not os.path.isdir(d):
            print(f"error: not a folder: {d}", file=sys.stderr)
            return EXIT_ERROR
    outside = [c for d in a.bad for c in outside_cases(d, True, a.kind)] + [c for d in a.clean for c in outside_cases(d, False, a.kind)]
    models = [(m, True) for m in a.model_bad] + [(m, False) for m in a.model_clean]
    cases = outside
    if a.family or not (a.bad or a.clean or models):
        cases = [c for c in benchcases.all_cases() if not a.family or c.family in a.family] + outside
    started = time.time()
    results = run_cases(cases) + [model_result(m, bad, a.scan_arg) for m, bad in models]
    if not results:
        print("error: no samples found", file=sys.stderr)
        return EXIT_ERROR
    card = {"tool": "llmguard.bench", "schema": 1, **fingerprint(), "started": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(started)),
            "families": summarise(results), "results": [asdict(r) for r in results], "gaps": [list(g) for g in benchcases.GAPS]}
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(card, fh, indent=1)
    print(json.dumps(card, indent=1) if a.json else render(results, a.list) + f"\nMoat {card['version']}, code {card['code_sha256'][:12]}.")
    return 1 if any(r.outcome in ("missed", "flagged", "unsure") for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
