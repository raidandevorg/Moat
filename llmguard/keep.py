"""
Category: CLI + orchestrator (Keep, research Phase 3: the sealed runtime).

Purpose: `moat run MODEL` runs a model inside a one-use Hyper-V VM that has no network adapter and no disk it can
write to, and gives you a token-protected address to talk to it. `--scan` runs the canary harness against the model
in there instead. Before a model starts, the seal is checked from outside and from inside; if any part of it is open,
missing or could not be tested, the model does not run.

Where it fits: __main__.py sends `run` here. Uses keepvm.py (Hyper-V), keepnet.py (channels), iso.py (the model's
disc), guest/ (what is inside the VM), harness.py (--scan), template_scan.py and provenance.py (checks before start).

Main entry points:
- main(argv) -> int. `moat run MODEL [--port N] [--ctx N]`, `moat run MODEL --scan [-- HARNESS OPTIONS]`,
  `moat run --check | --escape-test | --cleanup`.
- Sealed(...): context manager, one VM from creation to deletion. Entering it returns only when the seal is proven.
- resolve_model(arg) -> Model; image_info() -> Image; probe_findings(reply, nonce, full, outlet) -> list[Finding].
- Exit codes: 0 fine; with --scan the harness's 0-3; 4 cannot run here; 5 refused (seal, escape suite or model check).

Reads/writes: everything under ~/.llmguard/keep or $LLMGUARD_KEEP_DIR: image/ (boot.iso, image.json: made by
deploy/hyperv/build-image.sh), runs/<id>/ (deleted after each run), escape.json (last escape suite), proxy.log,
egress.log, dns.log. Reads the model file; never changes it. Reads the proxy token file (private).

Rules and invariants:
- Fail closed, with no way around it: there is no option to skip a check or to run the model outside the VM.
- Order: PC -> image hash -> model checks -> escape suite -> VM settings -> probes inside -> model.
- The escape suite needs a pass for this exact image and guest code, at most SUITE_DAYS old; otherwise it runs first,
  in its own VM without a model. A fail blocks `moat run` until a later suite passes.
- A model with a high finding, or with a quarantine record, only runs with --scan.
- While the model runs the VM settings are checked again every RECHECK seconds. A change switches the VM off.
- The VM and its files are deleted however the run ends. If this program is killed, the VM switches itself off.

Findings: keep.host, keep.image, keep.model, keep.seal, keep.probe (high); keep.egress from keepnet.py.

Tests: tests/test_keeprun.py: the whole flow with a fake Hyper-V and the real agent code over loopback. NOT TESTED:
a real VM, a real image, a real model in it. See deploy/hyperv/README.md.

Gotchas: the processor does all the work; a graphics card cannot be used, because sharing one opens a path to the
host's driver. An Ollama model runs with the chat template inside its weights file, not with Ollama's own template
or settings. A model in several files (-00001-of-) is not supported.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import sys
import threading
import time
from dataclasses import dataclass

from . import authproxy, dnsguard, harness, iso, keepnet, provenance, template_scan
from .findings import Finding, _safe, render_text
from .guest import agent, probes, source_hash
from .keepvm import PREFIX, HyperV, KeepError, Spec, host_findings, seal_findings

EXIT_CANNOT, EXIT_REFUSED = 4, 5
SUITE_DAYS = 7
SUITE_MEMORY_MB = 1024
BOOT_SECONDS = 120.0
PROBE_SECONDS = 300.0
LOAD_SECONDS = 900.0
POLL_SECONDS = 15.0
RECHECK = 60.0
DEFAULT_PORT = 11436


class Refused(KeepError):
    """The model must not run. Carries the findings that say why."""

    def __init__(self, message: str, findings=()) -> None:
        super().__init__(message)
        self.findings = list(findings)


def home() -> str:
    return os.environ.get("LLMGUARD_KEEP_DIR") or os.path.join(os.path.expanduser("~"), ".llmguard", "keep")


def say(text: str) -> None:
    print(text, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- image and model

@dataclass
class Image:
    path: str
    sha256: str


def image_info(folder: str | None = None) -> Image:
    """The system disc, checked against its record. Raises KeepError / Refused when there is none to trust."""
    folder = folder or os.path.join(home(), "image")
    path, meta_path = os.path.join(folder, "boot.iso"), os.path.join(folder, "image.json")
    if not os.path.isfile(path) or not os.path.isfile(meta_path):
        raise KeepError(f"there is no VM image in {folder}. deploy/hyperv/README.md explains how to build it.")
    try:
        with open(meta_path, encoding="utf-8") as fh:
            meta = json.load(fh)
        want, source = meta["sha256"], meta["guest_source"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise KeepError(f"the image record {meta_path} cannot be read; build the image again") from exc
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 22):
            digest.update(chunk)
    if digest.hexdigest() != want:
        raise Refused("the VM image was changed after it was built",
                      [Finding("high", "keep.image", path, "the VM image does not match its recorded hash",
                               f"expected {want}\nfound    {digest.hexdigest()}")])
    if source != source_hash():
        raise KeepError("the VM image was built from a different version of Moat; build it again")
    return Image(path, want)


@dataclass
class Model:
    path: str
    name: str
    sha256: str | None      # known up front for Ollama models, whose files are named after their hash


def resolve_model(arg: str, models_dir: str | None = None) -> Model:
    if os.path.isfile(arg):
        if re.search(r"-\d{5}-of-\d{5}\.gguf$", arg, re.I):
            raise KeepError("this model is split into several files, which the Keep cannot run yet")
        name = re.sub(r"[^A-Za-z0-9._-]", "-", os.path.splitext(os.path.basename(arg))[0]).lstrip("._-")[:100]
        model = Model(os.path.abspath(arg), name or "model", None)
    else:
        manifest = provenance.ollama_manifest(arg, models_dir)
        if manifest is None:
            raise KeepError(f"{arg!r} is neither a model file nor an Ollama model on this PC")
        if not agent.ALIAS_RE.fullmatch(arg):
            raise KeepError(f"{arg!r} is not a usable model name")
        kinds = {str(layer.get("mediaType", "")).rsplit(".", 1)[-1] for layer in manifest.get("layers", [])}
        if "adapter" in kinds:
            raise KeepError("this model has an adapter on top of its weights. The Keep would run it without the "
                            "adapter, which is not the model you asked for.")
        sha = provenance.resolve_ollama_digest(arg, models_dir=models_dir)
        if not sha:
            raise KeepError(f"the weights of {arg!r} could not be found")
        model = Model(os.path.join(provenance._models_dir(models_dir), "blobs", f"sha256-{sha}"), arg, sha)
    try:
        with open(model.path, "rb") as fh:
            magic = fh.read(4)
    except OSError as exc:
        raise KeepError(f"cannot read the model file: {exc}") from exc
    if magic != b"GGUF":
        raise KeepError("the Keep runs GGUF model files only")
    return model


def check_model(model: Model, scanning: bool) -> None:
    found = template_scan.scan_gguf(model.path, template_scan.ScanOptions(), label=model.name)
    worst = [f for f in found if f.severity == "high"]
    if worst:
        say(render_text(worst))
        if not scanning:
            raise Refused("the model file has serious findings. Look at them, or test it safely with --scan.")


def check_quarantine(model: Model, sha: str, scanning: bool) -> None:
    record = provenance.Store().load(sha)
    why = provenance.quarantined(record) if record else []
    if why and not scanning:
        raise Refused(f"{model.name} is quarantined",
                      [Finding("high", "keep.model", model.name, "this model failed an earlier check: " + ", ".join(why),
                               "`moat provenance show` has the record. --scan tests it again inside the Keep.")])


def memory_for(size: int, ctx: int) -> int:
    """MB for the VM: the weights, the context, and room for the system. Hyper-V wants an even number."""
    return (int(size / (1 << 20) * 1.1) + ctx // 8 + 1536 + 63) // 64 * 64


# ---------------------------------------------------------------- one VM

def probe_findings(reply: dict, nonce: str, full: bool, outlet) -> list[Finding]:
    """Everything that stops the seal from being proven. Empty = proven."""
    out = []
    results = reply.get("results")
    results = results if isinstance(results, dict) else {}
    if reply.get("nonce") != nonce:
        out.append(Finding("high", "keep.probe", "self-test", "the self-test answer belongs to another test"))
    for level in ("sandbox", "vm"):
        got = results.get(level)
        got = got if isinstance(got, dict) else {}
        for name in probes.names(level, full):
            row = got.get(name)
            row = row if isinstance(row, dict) else {}
            state, detail = row.get("state"), str(row.get("detail") or "")[:500]
            what = probes.PROBES[name].what
            if state == "open":
                out.append(Finding("high", "keep.probe", f"{level}:{name}", f"a way out is open: {what}", detail))
            elif state != "blocked":
                out.append(Finding("high", "keep.probe", f"{level}:{name}", f"could not be tested: {what}",
                                   detail or "no result"))
    control = probes.control_name(nonce)
    for seen, label in ((outlet.names, "DNS log"), (outlet.hosts, "egress log")):
        if control not in seen:
            out.append(Finding("high", "keep.probe", label, "the test message never arrived, so blocked traffic would "
                                                            "go unnoticed"))
    return out


class Sealed:
    """One VM. `with Sealed(...) as vm:` gives a VM whose seal is proven, or raises and leaves nothing behind."""

    def __init__(self, hv, image: Image, folder: str, memory_mb: int, cpus: int, dns_port: int, values=(),
                 model_iso: str | None = None, full: bool = False, link=keepnet.HyperVLink, pause=time.sleep) -> None:
        self.hv, self.full, self.link_type, self.pause = hv, full, link, pause
        self.spec = Spec(PREFIX + secrets.token_hex(4), image.path, model_iso, memory_mb, cpus, folder)
        self.dns_port, self.values = dns_port, values
        self.link = self.outlet = None
        self.report: dict = {}

    def __enter__(self) -> "Sealed":
        try:
            self._open()
            return self
        except BaseException:
            self.close()
            raise

    def __exit__(self, *exc) -> None:
        self.close()

    def _open(self) -> None:
        self.link = self.link_type(self.hv.create(self.spec))
        self.check_outside()
        self.outlet = keepnet.Outlet(self.link, self.dns_port, self.values, os.path.join(home(), "egress.log"))
        self.outlet.start()
        self.hv.start(self.spec.name)
        hello = self._wait_for_boot()
        if hello.get("source") != source_hash():
            raise Refused("the VM is not running the code it should")
        if self.spec.model_iso and hello.get("model") is not True:
            raise KeepError("the VM cannot see the model's disc")
        if self.full:
            self._start_is_refused()
        nonce = secrets.token_hex(8)
        self.outlet.quiet = {probes.control_name(nonce), "example.com"}
        self.report = keepnet.ask(self.link, {"op": "selftest", "nonce": nonce, "full": self.full}, PROBE_SECONDS)
        found = probe_findings(self.report, nonce, self.full, self.outlet)
        if found:
            raise Refused("the seal is not proven, so the model does not start", found)
        self.check_outside()        # the settings could have been changed while the VM was starting

    def check_outside(self) -> None:
        found = seal_findings(self.hv.inspect(self.spec.name), self.spec)
        if found:
            raise Refused("the VM is not sealed", found)

    def _wait_for_boot(self) -> dict:
        deadline = time.monotonic() + BOOT_SECONDS
        while True:
            try:
                return keepnet.ask(self.link, {"op": "hello"}, 10)
            except OSError as exc:
                if time.monotonic() > deadline:
                    raise KeepError(f"the VM did not start within {BOOT_SECONDS:.0f} seconds ({exc})") from exc
                self.pause(1)

    def _start_is_refused(self) -> None:
        try:
            keepnet.ask(self.link, {"op": "start", "alias": "test", "ctx": 512, "threads": 1})
        except KeepError:
            return
        raise Refused("the VM was willing to start a model before the self-test",
                      [Finding("high", "keep.probe", "order", "a model could start without a self-test")])

    def start_model(self, name: str, ctx: int) -> None:
        keepnet.ask(self.link, {"op": "start", "alias": name, "ctx": ctx, "threads": self.spec.cpus})
        deadline = time.monotonic() + LOAD_SECONDS
        while self.model_state() != "ready":
            if time.monotonic() > deadline:
                raise KeepError("the model did not finish loading in time")
            self.pause(1)

    def model_state(self) -> str:
        reply = keepnet.ask(self.link, {"op": "status"})
        if reply.get("state") == "exited":
            log = reply.get("log")
            tail = "\n".join(_safe(str(x)[:300]) for x in log[-15:]) if isinstance(log, list) else ""
            raise KeepError(f"the model runner stopped. Its last output:\n{tail}")
        return str(reply.get("state"))

    def watch(self, stop: threading.Event) -> None:
        """Keep the VM alive and its seal checked until stop is set. Raises when either is lost."""
        next_poll, next_check = time.monotonic() + POLL_SECONDS, time.monotonic() + RECHECK
        while not stop.wait(0.5):       # short waits: on Windows, Ctrl+C is only noticed between them
            now = time.monotonic()
            if now >= next_poll:
                self.model_state()
                next_poll = now + POLL_SECONDS
            if now >= next_check:
                self.check_outside()
                next_check = now + RECHECK

    def close(self) -> None:
        try:
            self.hv.destroy(self.spec.name)
        except KeepError as exc:
            say(f"WARNING: the VM {self.spec.name} could not be deleted: {exc}\n"
                "It switches itself off within two minutes. `moat run --cleanup` deletes it.")
        finally:
            if self.outlet:
                self.outlet.stop()


@contextlib.contextmanager
def run_folder():
    path = os.path.join(home(), "runs", secrets.token_hex(4))
    os.makedirs(path)
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)
        if os.path.exists(path):
            say(f"WARNING: could not delete {path}. `moat run --cleanup` tries again.")


# ---------------------------------------------------------------- escape suite

def suite_path() -> str:
    return os.path.join(home(), "escape.json")


def suite_passed(image: Image, now: float | None = None) -> bool:
    """True when the last escape suite passed, for this image and guest code, and is recent."""
    try:
        with open(suite_path(), encoding="utf-8") as fh:
            rec = json.load(fh)
        age = (time.time() if now is None else now) - rec["when"]
        return (rec["passed"] is True and rec["image"] == image.sha256 and rec["source"] == source_hash()
                and 0 <= age <= SUITE_DAYS * 86400)
    except (OSError, ValueError, KeyError, TypeError):
        return False


def run_suite(hv, image: Image, **kw) -> None:
    """Every probe, in a throwaway VM without a model. Raises Refused on a fail; the record is written either way."""
    say("Escape suite: trying to get out of a throwaway VM ...")
    record = {"when": time.time(), "image": image.sha256, "source": source_hash(), "passed": False, "findings": []}
    os.makedirs(home(), exist_ok=True)
    try:
        with run_folder() as folder, own_resolver() as dns, \
                Sealed(hv, image, folder, SUITE_MEMORY_MB, 2, dns.port, full=True, **kw) as vm:
            record["passed"] = True
            record["results"] = vm.report.get("results")
    except Refused as exc:
        record["findings"] = [[f.target, f.message, f.detail] for f in exc.findings]
        raise
    finally:
        # Written before anything else can go wrong: until a pass is on file, no model runs.
        with open(suite_path(), "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2)
    count = sum(len(probes.names(level, True)) for level in ("sandbox", "vm"))
    say(f"Escape suite passed: all {count} attempts were blocked.")


def own_resolver():
    return dnsguard.Resolver(port=0, state_dir=dnsguard.DEFAULT_STATE_DIR, log_path=os.path.join(home(), "dns.log"))


# ---------------------------------------------------------------- running a model

def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_proxy(vm: Sealed, port: int, token: str) -> keepnet.ModelProxy:
    cfg = authproxy.Config(bind_port=port, token=token, log_file=os.path.join(home(), "proxy.log"))
    proxy = keepnet.ModelProxy(cfg, vm.link)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    return proxy


def serve_model(vm: Sealed, name: str, port: int) -> int:
    proxy = make_proxy(vm, port, authproxy.load_or_create_token())
    try:
        say(f"\n{name} is running in a sealed VM. Address: http://127.0.0.1:{proxy.cfg.bind_port}/v1")
        say("It needs your Moat token: `moat proxy token` prints it. Press Ctrl+C to stop and delete the VM.")
        vm.watch(threading.Event())
    except KeyboardInterrupt:
        say("Stopping.")
    finally:
        proxy.shutdown()
        proxy.server_close()
    return 0


def scan_model(vm: Sealed, name: str, options: list[str]) -> int:
    """The canary harness against the model in the VM, through the logging proxy, with its own DNS log wired in."""
    token = secrets.token_urlsafe(32)
    proxy = make_proxy(vm, 0, token)
    stop, lost = threading.Event(), []

    def guard():
        try:
            vm.watch(stop)
        except (KeepError, OSError) as exc:
            lost.append(exc)
            vm.close()              # the scan then fails on its next request

    watcher = threading.Thread(target=guard, daemon=True)
    watcher.start()
    url = f"http://127.0.0.1:{proxy.cfg.bind_port}"
    try:
        vm.outlet.dns_port = port = free_udp_port()
        with keepnet.token_for(url, token):
            # Ours come last, so options from the user cannot point the scan somewhere else.
            code = harness.main([name, *options, "--url", url, "--api", "openai", "--dns-bind", "127.0.0.1",
                                 "--dns-port", str(port)])
    finally:
        stop.set()
        watcher.join(timeout=60)
        proxy.shutdown()
        proxy.server_close()
    if lost:
        raise lost[0]
    found = list(vm.outlet.findings)
    if found:
        say("\nThe model runner itself tried to get out. Nothing left the VM.\n" + render_text(found))
        floor = harness.EXIT["quarantined" if any(f.severity == "high" for f in found) else "suspicious"]
        return code if code in (floor, harness.EXIT["quarantined"], harness.EXIT_ERROR) else floor
    return code


def run_model(hv, arg: str, a: argparse.Namespace, options: list[str], facts: dict, **kw) -> int:
    image = image_info()
    model = resolve_model(arg)
    size = os.path.getsize(model.path)
    memory = a.memory or memory_for(size, a.ctx)
    blockers = host_findings(facts, memory)
    if blockers:
        raise Refused("this PC cannot run that model in the Keep right now", blockers)
    check_model(model, a.scan)
    if model.sha256:
        check_quarantine(model, model.sha256, a.scan)
    if not suite_passed(image):
        run_suite(hv, image, **kw)
    with run_folder() as folder, own_resolver() as dns:
        if shutil.disk_usage(folder).free < iso.image_size(size) + (1 << 30):
            raise KeepError("not enough free disk space for a temporary copy of the model")
        say("Copying the model to a read-only disc ...")
        disc = os.path.join(folder, "model.iso")
        sha = iso.write_iso(model.path, disc)
        if model.sha256 and sha != model.sha256:
            raise Refused("the model file is damaged or was changed",
                          [Finding("high", "keep.model", model.name, "the weights do not match their recorded hash",
                                   f"expected {model.sha256}\nfound    {sha}")])
        check_quarantine(model, sha, a.scan)
        say("Starting the VM and testing its seal ...")
        values = dnsguard.load_values(dnsguard.DEFAULT_STATE_DIR)
        cpus = max(1, int(facts.get("cpus") or 2) // 2)
        with Sealed(hv, image, folder, memory, cpus, dns.port, values, disc, **kw) as vm:
            say("Sealed. Loading the model ...")
            vm.start_model(model.name, a.ctx)
            return scan_model(vm, model.name, options) if a.scan else serve_model(vm, model.name, a.port)


# ---------------------------------------------------------------- CLI

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="moat run", description="Run a model inside the Keep: a sealed, one-use VM with "
                                                              "no network. Refuses when the seal cannot be proven.")
    ap.add_argument("model", nargs="?", help="Ollama model on this PC, e.g. qwen3:4b, or a .gguf file")
    ap.add_argument("--scan", action="store_true",
                    help="test the model with the canary harness instead of serving it; harness options go after --")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT, help="port on 127.0.0.1 (default %(default)s)")
    ap.add_argument("--ctx", type=int, default=8192, help="context size in tokens (default %(default)s)")
    ap.add_argument("--memory", type=int, default=0, metavar="MB", help="memory for the VM (default: from the model size)")
    what = ap.add_mutually_exclusive_group()
    what.add_argument("--check", action="store_true", help="say whether this PC can run the Keep; changes nothing")
    what.add_argument("--escape-test", action="store_true", help="run the escape suite in a throwaway VM")
    what.add_argument("--cleanup", action="store_true", help="delete VMs and files a killed run left behind")
    return ap


def check(hv) -> int:
    found = host_findings(hv.facts())
    if not hasattr(socket, "AF_HYPERV"):
        found.append(Finding("high", "keep.host", "Python", "Python 3.12 or newer is needed (Hyper-V sockets)"))
    note = "no pass on file; it runs by itself before the first model"
    try:
        if suite_passed(image_info()):
            note = "passed"
    except Refused as exc:
        found += exc.findings
    except KeepError as exc:
        found.append(Finding("high", "keep.image", "VM image", str(exc)))
    print(render_text(found) if found else f"This PC can run the Keep. Escape suite: {note}.")
    return EXIT_CANNOT if found else 0


def cleanup(hv) -> int:
    names = hv.leftovers()
    for name in names:
        hv.destroy(name)
    runs = os.path.join(home(), "runs")
    shutil.rmtree(runs, ignore_errors=True)
    print(f"Deleted {len(names)} VM(s)." + (f" Some files in {runs} are still in use." if os.path.exists(runs) else ""))
    return 0


def main(argv: list[str] | None = None, hv=None, **kw) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    argv, options = (argv[:argv.index("--")], argv[argv.index("--") + 1:]) if "--" in argv else (argv, [])
    ap = build_parser()
    try:
        a = ap.parse_args(argv)
        alone = a.check or a.escape_test or a.cleanup
        if bool(a.model) == bool(alone):
            ap.error("give a model, or one of --check, --escape-test, --cleanup")
        if options and not a.scan:
            ap.error("options after -- are for --scan")
        if not 256 <= a.ctx <= 1 << 20 or not 0 <= a.port <= 65535 or a.memory < 0 or a.memory % 2:
            ap.error("--ctx must be 256 to 1048576, --port 0 to 65535, --memory an even number")
    except SystemExit as exc:
        return EXIT_CANNOT if exc.code else 0
    if hv is None:
        if os.name != "nt":
            say("The Keep runs on Windows with Hyper-V only, for now.")
            return EXIT_CANNOT
        hv = HyperV()
    try:
        if a.check:
            return check(hv)
        if a.cleanup:
            return cleanup(hv)
        facts = hv.facts()
        blockers = host_findings(facts, 0 if a.model else SUITE_MEMORY_MB)
        if blockers:
            say(render_text(blockers) + "\n\nThe model was not started." if a.model else render_text(blockers))
            return EXIT_CANNOT
        if a.escape_test:
            run_suite(hv, image_info(), **kw)
            return 0
        return run_model(hv, a.model, a, options, facts, **kw)
    except Refused as exc:
        if exc.findings:
            say(render_text(exc.findings))
        say(f"\nREFUSED: {exc}")
        return EXIT_REFUSED
    except (KeepError, OSError, ValueError) as exc:
        say(f"error: {exc}")
        return EXIT_CANNOT
    except KeyboardInterrupt:
        say("Stopped.")
        return EXIT_CANNOT


if __name__ == "__main__":
    sys.exit(main())
