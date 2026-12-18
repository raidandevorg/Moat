"""
Category: tests (unittest) for the Phase 3 "Keep" layer.

Purpose: Covers the host-boundary checks added in Phase 3 without any real Docker, nvidia-smi,
WSL distro or container: config_audit's docker-inspect classifier, GPU-sharing classifier,
tasklist/wsl parsers and the subprocess-injected runner functions, plus escapecheck's probe-output
parser and its docker-absent path. All subprocess output is faked and injected.

Where it fits: run with `python -m unittest discover -s tests`. Imports llmguard.config_audit and
llmguard.escapecheck. New Phase 3 tests go here, not in tests/test_llmguard.py.

Main entry points: the TestCase classes below.

Reads/writes: nothing; no subprocess is actually run (every runner is a fake callable). No
network, no files.

Rules and invariants: fully offline and deterministic. Fake runners return a small stand-in with
.returncode/.stdout/.stderr, or raise FileNotFoundError to simulate a missing tool.

Tests: n/a.

Gotchas: wsl_runner_findings takes the nt-branch on Windows (this PC); the tests inject both the
tasklist and wsl runners so the branch is exercised without touching the real machine.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from llmguard import config_audit, escapecheck  # noqa: E402


class FakeProc:
    def __init__(self, stdout="", returncode=0, stderr=""):
        self.stdout, self.returncode, self.stderr = stdout, returncode, stderr


def sev(findings, check):
    return [f.severity for f in findings if f.check == check]


def has(findings, severity, check):
    return any(f.severity == severity and f.check == check for f in findings)


# ---------------------------------------------------------------- docker inspect (item 1)

def _container(name="c", image="alpine", privileged=False, caps=None, netmode="bridge",
               security_opt=None, mounts=None, binds=None):
    return {
        "Name": "/" + name,
        "Config": {"Image": image},
        "HostConfig": {
            "Privileged": privileged,
            "CapAdd": caps,
            "NetworkMode": netmode,
            "SecurityOpt": security_opt,
            "Binds": binds,
        },
        "Mounts": mounts or [],
    }


class DockerInspectTests(unittest.TestCase):
    def test_docker_sock_any_container_is_high(self):
        c = _container(name="random", image="nginx",
                       mounts=[{"Type": "bind", "Source": "/var/run/docker.sock",
                                "Destination": "/var/run/docker.sock"}])
        f = config_audit.parse_docker_inspect([c])
        self.assertTrue(has(f, "high", "container.docker_sock"))

    def test_docker_sock_via_binds_string(self):
        c = _container(image="nginx", binds=["/var/run/docker.sock:/var/run/docker.sock:ro"])
        f = config_audit.parse_docker_inspect([c])
        self.assertTrue(has(f, "high", "container.docker_sock"))

    def test_runner_privileged_and_caps_and_seccomp_and_host_net(self):
        c = _container(name="llmguard-ollama", image="ollama/ollama:0.40.3",
                       privileged=True, caps=["SYS_ADMIN", "NET_ADMIN"],
                       netmode="host", security_opt=["seccomp=unconfined"])
        f = config_audit.parse_docker_inspect([c])
        self.assertTrue(has(f, "high", "container.privileged"))
        self.assertTrue(has(f, "high", "container.caps"))
        self.assertTrue(has(f, "high", "container.seccomp"))
        self.assertTrue(has(f, "high", "container.network_host"))

    def test_privileged_implies_seccomp_off(self):
        c = _container(image="vllm/vllm", privileged=True)
        f = config_audit.parse_docker_inspect([c])
        self.assertTrue(has(f, "high", "container.seccomp"))

    def test_dangerous_caps_only_flagged_subset(self):
        c = _container(image="koboldcpp", caps=["NET_ADMIN", "SYS_PTRACE"])
        f = config_audit.parse_docker_inspect([c])
        caps_findings = [x for x in f if x.check == "container.caps"]
        self.assertEqual(len(caps_findings), 1)
        self.assertIn("SYS_PTRACE", caps_findings[0].message)
        self.assertNotIn("NET_ADMIN", caps_findings[0].message)

    def test_cap_all_flagged(self):
        c = _container(image="ollama/ollama", caps=["ALL"])
        f = config_audit.parse_docker_inspect([c])
        self.assertTrue(has(f, "high", "container.caps"))

    def test_clean_runner_has_no_high(self):
        c = _container(name="llmguard-ollama", image="ollama/ollama:0.40.3",
                       privileged=False, caps=[], netmode="bridge",
                       security_opt=["no-new-privileges", "seccomp=./seccomp-ollama.json"])
        f = config_audit.parse_docker_inspect([c])
        self.assertFalse(any(x.severity == "high" for x in f))

    def test_non_runner_privileged_is_low_not_high(self):
        c = _container(name="postgres", image="postgres:16", privileged=True, netmode="host")
        f = config_audit.parse_docker_inspect([c])
        self.assertFalse(any(x.severity == "high" for x in f))
        self.assertTrue(has(f, "low", "container.other"))


class DockerRunnerTests(unittest.TestCase):
    def test_docker_absent_is_info_no_crash(self):
        def runner(args, timeout):
            raise FileNotFoundError("docker")
        f = config_audit.docker_findings(runner=runner)
        self.assertEqual(len(f), 1)
        self.assertTrue(has(f, "info", "container.docker"))

    def test_daemon_down_returns_none_then_info(self):
        def runner(args, timeout):
            return FakeProc(stdout="", returncode=1)
        self.assertIsNone(config_audit.gather_running_containers(runner=runner))
        self.assertTrue(has(config_audit.docker_findings(runner=runner), "info", "container.docker"))

    def test_no_running_containers(self):
        def runner(args, timeout):
            return FakeProc(stdout="", returncode=0)  # `docker ps` prints nothing
        self.assertEqual(config_audit.gather_running_containers(runner=runner), [])
        f = config_audit.docker_findings(runner=runner)
        self.assertTrue(any("no running containers" in x.message for x in f))

    def test_full_path_parses_inspect_json(self):
        import json
        bad = _container(image="ollama/ollama", privileged=True)

        def runner(args, timeout):
            if args[0] == "ps":
                return FakeProc(stdout="abc123\n", returncode=0)
            if args[0] == "inspect":
                return FakeProc(stdout=json.dumps([bad]), returncode=0)
            raise AssertionError(args)
        f = config_audit.docker_findings(runner=runner)
        self.assertTrue(has(f, "high", "container.privileged"))

    def test_clean_inspect_adds_ok_info(self):
        import json
        good = _container(image="ollama/ollama")

        def runner(args, timeout):
            if args[0] == "ps":
                return FakeProc(stdout="id1\n")
            return FakeProc(stdout=json.dumps([good]))
        f = config_audit.docker_findings(runner=runner)
        self.assertTrue(any("no escape-prone settings" in x.message for x in f))


# ---------------------------------------------------------------- GPU hygiene (item 5)

class GpuTests(unittest.TestCase):
    RUNNER = "GPU-abc, 4312, C:\\Users\\x\\AppData\\Local\\Programs\\Ollama\\lib\\ollama\\llama-server.exe, 2000"
    DWM = "GPU-abc, 100, C:\\Windows\\System32\\dwm.exe, 50"
    OTHER = "GPU-abc, 200, C:\\tools\\miner.exe, 1500"

    def test_parse_gpu_apps(self):
        apps = config_audit.parse_gpu_apps(self.RUNNER + "\n" + self.DWM)
        self.assertEqual(len(apps), 2)
        self.assertEqual(apps[0]["pid"], "4312")
        self.assertTrue(apps[0]["name"].endswith("llama-server.exe"))

    def test_runner_sharing_with_other_is_low(self):
        f = config_audit.classify_gpu(config_audit.parse_gpu_apps(
            self.RUNNER + "\n" + self.DWM + "\n" + self.OTHER))
        self.assertTrue(has(f, "low", "gpu.shared"))
        shared = [x for x in f if x.check == "gpu.shared" and x.severity == "low"][0]
        self.assertIn("miner.exe", shared.detail)
        self.assertNotIn("dwm.exe", shared.detail)  # system/display processes are not counted

    def test_runner_alone_with_system_only_is_info(self):
        f = config_audit.classify_gpu(config_audit.parse_gpu_apps(self.RUNNER + "\n" + self.DWM))
        self.assertTrue(has(f, "info", "gpu.shared"))
        self.assertFalse(has(f, "low", "gpu.shared"))

    def test_no_runner_on_gpu(self):
        f = config_audit.classify_gpu(config_audit.parse_gpu_apps(self.DWM + "\n" + self.OTHER))
        self.assertTrue(any("no local LLM runner" in x.message for x in f))

    def test_always_emits_vram_note(self):
        f = config_audit.classify_gpu([])
        self.assertTrue(has(f, "info", "gpu.vram"))

    def test_nvidia_smi_absent_is_info(self):
        def runner(args, timeout):
            raise FileNotFoundError("nvidia-smi")
        f = config_audit.gpu_findings(runner=runner)
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].check, "gpu")

    def test_nvidia_smi_present_runs_classifier(self):
        def runner(args, timeout):
            return FakeProc(stdout=self.RUNNER + "\n" + self.OTHER, returncode=0)
        f = config_audit.gpu_findings(runner=runner)
        self.assertTrue(has(f, "low", "gpu.shared"))


# ---------------------------------------------------------------- WSL tier (item 3)

class WslParseTests(unittest.TestCase):
    def test_parse_tasklist_table(self):
        text = ("Image Name                     PID Session Name        Session#    Mem Usage\n"
                "========================= ======== ================ =========== ============\n"
                "ollama.exe                   15696 Console                    4     39,128 K\n"
                "explorer.exe                  7252 Console                    4    120,000 K\n")
        self.assertEqual(config_audit.parse_tasklist(text), ["ollama.exe"])

    def test_parse_tasklist_csv(self):
        text = '"llama-server.exe","4312","Console","4","2,000,000 K"\n"chrome.exe","9","Console","4","1 K"\n'
        self.assertEqual(config_audit.parse_tasklist(text), ["llama-server.exe"])

    def test_parse_wsl_list_with_nuls(self):
        # wsl -l -v is UTF-16; simulate the NUL padding and the leading * default marker.
        raw = ("  NAME              STATE           VERSION\n"
               "* Ubuntu            Running         2\n"
               "  llmguard-runner   Stopped         2\n")
        text = "\x00".join(raw)  # scatter NULs the way UTF-16->bytes would
        rows = config_audit.parse_wsl_list(text)
        names = {r["name"]: r for r in rows}
        self.assertIn("Ubuntu", names)
        self.assertIn("llmguard-runner", names)
        self.assertTrue(names["Ubuntu"]["default"])
        self.assertEqual(names["llmguard-runner"]["version"], "2")


class WslRunnerTests(unittest.TestCase):
    def test_runner_on_host_without_vm_is_low(self):
        task = lambda: FakeProc(stdout="ollama.exe  15696 Console 4 39,128 K\n")
        wsl = lambda: FakeProc(stdout="  NAME   STATE   VERSION\n* Ubuntu  Running  2\n")
        f = config_audit.wsl_runner_findings(task_runner=task, wsl_runner=wsl)
        self.assertTrue(has(f, "low", "host.wsl"))

    def test_runner_in_dedicated_vm(self):
        task = lambda: FakeProc(stdout="explorer.exe 7252 Console 4 1 K\n")  # no host runner
        wsl = lambda: FakeProc(stdout="  NAME   STATE   VERSION\n* Ubuntu Running 2\n  llmguard-runner Running 2\n")
        f = config_audit.wsl_runner_findings(task_runner=task, wsl_runner=wsl)
        self.assertFalse(has(f, "low", "host.wsl"))
        self.assertTrue(any(config_audit.WSL_RUNNER_DISTRO in x.target for x in f))

    def test_no_wsl_at_all(self):
        task = lambda: FakeProc(stdout="")
        wsl = lambda: FakeProc(stdout="")
        f = config_audit.wsl_runner_findings(task_runner=task, wsl_runner=wsl)
        self.assertTrue(any("no WSL distros" in x.message for x in f))


# ---------------------------------------------------------------- escape self-test (item 4)

class EscapeParseTests(unittest.TestCase):
    ALL_BLOCKED = "\n".join("ESC %s BLOCKED" % c for c in escapecheck.EXPECTED) + "\nESC done\n"

    def test_all_blocked_no_high(self):
        f = escapecheck.parse_escape_output(self.ALL_BLOCKED)
        self.assertFalse(any(x.severity == "high" for x in f))
        self.assertEqual(len(f), len(escapecheck.EXPECTED))

    def test_one_open_is_high(self):
        text = self.ALL_BLOCKED.replace("ESC docker_socket BLOCKED", "ESC docker_socket OPEN")
        f = escapecheck.parse_escape_output(text)
        self.assertTrue(has(f, "high", "escape.docker_socket"))
        self.assertEqual(len([x for x in f if x.severity == "high"]), 1)

    def test_missing_category_is_info(self):
        f = escapecheck.parse_escape_output("ESC docker_socket BLOCKED\n")
        # the other categories were not reported -> info, not high
        self.assertFalse(any(x.severity == "high" for x in f))
        self.assertEqual(len(f), len(escapecheck.EXPECTED))

    def test_capabilities_open_with_mask(self):
        text = self.ALL_BLOCKED.replace("ESC capabilities BLOCKED", "ESC capabilities OPEN 00000000a80425fb")
        f = escapecheck.parse_escape_output(text)
        self.assertTrue(has(f, "high", "escape.capabilities"))


class EscapeRunTests(unittest.TestCase):
    def test_docker_absent_is_info_no_crash(self):
        def runner(args, timeout):
            raise FileNotFoundError("docker")
        f = escapecheck.run_escape_test(runner=runner)
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].check, "escape")
        self.assertEqual(f[0].severity, "info")

    def test_daemon_down_is_info(self):
        def runner(args, timeout):
            return FakeProc(stdout="", returncode=1)
        f = escapecheck.run_escape_test(runner=runner)
        self.assertTrue(all(x.severity == "info" for x in f))

    def test_live_all_blocked_adds_ok_banner(self):
        blocked = EscapeParseTests.ALL_BLOCKED

        def runner(args, timeout):
            if args[0] == "version":
                return FakeProc(stdout="27.0.0\n", returncode=0)
            return FakeProc(stdout=blocked, returncode=0)
        f = escapecheck.run_escape_test(runner=runner)
        self.assertFalse(any(x.severity == "high" for x in f))
        self.assertTrue(any("all escape categories blocked" in x.message for x in f))

    def test_live_open_category_is_high(self):
        text = EscapeParseTests.ALL_BLOCKED.replace("ESC http_out BLOCKED", "ESC http_out OPEN")

        def runner(args, timeout):
            if args[0] == "version":
                return FakeProc(stdout="27.0.0\n", returncode=0)
            return FakeProc(stdout=text, returncode=0)
        f = escapecheck.run_escape_test(runner=runner)
        self.assertTrue(has(f, "high", "escape.http_out"))


if __name__ == "__main__":
    unittest.main()
