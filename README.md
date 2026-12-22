# Moat

**Security for people who run AI models on their own computer.**

A model you download can work against you. Its file can run code, its chat template can hide instructions, and the
model itself can have a habit of leaking your keys while it helps you code. Moat assumes that can happen. It checks a
model before you use it, locks down the program that runs it, and watches what it tries to send out.

Works with Ollama, llama.cpp, LM Studio and other OpenAI-compatible servers. Everything runs on your machine, with no
account and no telemetry. Python 3.10 or newer, no other packages needed.

> **Status: 0.1, alpha.** Built and used on Windows 10. The Linux and macOS parts pass offline tests but have had little
> use on real machines. The newest
> parts are the least proven: `moat bridge` has not been run with a live model or a third-party tool server, and
> `moat run` has never run in a real VM. No tool can prove that a model is harmless, and Moat does not claim to.

## Quick start

```
git clone https://github.com/raidandevorg/Moat
cd Moat
pip install .

moat all                    # check this machine: runner exposure and model files
moat scan qwen3:4b          # test a live model among fake credentials, get one verdict
moat project path/to/repo   # what can a project run by itself? Check before you open it with a coding agent
moat ui                     # most of this in your browser, on 127.0.0.1 only
```

Do not `pip install llmguard`: the Python package inside this project has that name, but the one on PyPI is someone
else's.

## What it does

| Threat | What Moat does | Command |
|---|---|---|
| The model **file** runs code | Finds pickles, hidden programs, hostile chat templates and custom code without loading anything | `moat scan PATH` |
| The file is **not the one** its publisher made | Checks publisher signatures (OpenSSF, minisign, cosign keys) against keys you trust, and notices files changed after they were recorded | `moat provenance`, `moat scan --record` |
| The **model** steals | Gives it small coding jobs in a fake project full of planted keys, on several dates, and watches. Its tool calls are only simulated | `moat scan MODEL` |
| The **project** you open attacks your coding agent | Lists hooks, tasks, tool servers, skills and git settings that start by themselves; flags the dangerous ones | `moat project` |
| The model or its runner **breaks out** | Runs the model in a one-use Hyper-V VM with no network, and refuses when it cannot prove the seal. **Windows Pro or higher; not yet tried on a real VM** | `moat run` |
| The **runner** is open to others | Checks network exposure, logins, known-vulnerable versions, containers | `moat audit` |
| Your agent makes a **dangerous tool call** | Allows, denies or asks you; blocks secrets on their way out | `moat gate` |
| A **web page, file or tool server** gives your model orders | Stands between the model and its tools: takes hidden instructions out of results, blocks a tool whose description changed, shows you the raw request before anything privileged | `moat bridge`, `moat pins` |
| Secrets **leak quietly** | Plants fake credentials, logs DNS lookups, strips invisible characters, alerts only to you | `moat canary`, `moat dns`, `moat proxy`, `moat alert` |

## Does it work?

`moat bench` runs harmless samples of 23 attack families through the real controls and prints every miss. Nothing in a
sample is ever run.

- **First run, before any fixes:** every variant caught in only 3 of the first 19 families. That run is why many checks got better.
- **Now:** every variant caught in 19 of 23 families, four single misses, no false alarms on 183 clean samples.

We wrote those samples ourselves, so they show that Moat does what it is built to do, not how it does against an
attacker it has never seen. Full table, known misses and how to test it with your own samples:
[docs/BENCH.md](docs/BENCH.md).

## What it cannot do

- Prove that a model has no backdoor. "Clean" means nothing showed up in these tests.
- Find a backdoor whose trigger never came up, or a model that behaves because it suspects a test.
- Catch every instruction hidden in a tool result. It knows phrases and tricks, not meaning: on 20 fresh samples it
  caught 12. That is why a person is asked before a privileged request, whatever the detector says.
- Stop a break-out through an unknown hole in the kernel, hypervisor or graphics driver.
- Protect an agent that does not go through it. The gate, the broker and the proxy only see what you send through them.

## Picking up development

```
git clone https://github.com/raidandevorg/Moat
cd Moat
python -m unittest discover -s tests    # offline; a few minutes
python -m llmguard bench                # what gets caught today
python prove.py --no-live               # acceptance run without a model
```

Read [CODEMAP.md](CODEMAP.md) to find your way, [CONTRIBUTING.md](CONTRIBUTING.md) for the rules, and the header at the
top of a file before its code. [docs/PLAN.md](docs/PLAN.md) has the history and the reasons.

### To do

**First: prove the new parts on real machines**

- [ ] `moat run`: get a PC with Hyper-V, build the system disc on Linux, run `--check`, then `--escape-test`, then a small
  harmless model. Steps: [deploy/hyperv/README.md](deploy/hyperv/README.md).
- [ ] `moat bridge`: try it with a live model and a third-party tool server.
- [ ] Publisher signatures: check a real publisher's `model.sig` and real minisign output.
- [ ] Linux and macOS on real machines: netwatch capture, `lsof`, `nettop`, `ss`, the mitigation audit.

**Then: close known gaps**

- [ ] Detect instructions written in ordinary words in tool results (the detector caught 12 of 20 fresh samples).
- [ ] Controls for forged approvals, poisoned agent memory and changes to Moat's own files.
- [ ] The four benchmark misses (see [docs/BENCH.md](docs/BENCH.md)).
- [ ] Score real LoRA adapters and calibrate the threshold.
- [ ] Test against outside sample sets instead of only our own.
- [ ] Catch the published Model-as-a-Trojan LoRA; run the model harness on llama.cpp and vLLM.

**Later: features**

- [ ] Web UI: buttons for `moat scan MODEL` and `moat run`, and approval for the bridge.
- [ ] Bridge: tool servers reached by URL.
- [ ] Keep: a Linux version (Cloud Hypervisor or Kata), graphics card support, a system call filter recorded from a clean run.
- [ ] Parse model files inside a throwaway VM.
- [ ] Netwatch: send new egress findings to `moat alert`; per-connection bytes on Windows.
- [ ] `moat project`: JetBrains start-up tasks; check the Codex and Cursor formats against their documentation.
- [ ] Online Sigstore identities and a transparency-log lookup.
- [ ] Publish the package (the name `moatguard` is planned).

## Good to know

- Moat keeps its data in `~/.llmguard`. Scanning changes nothing that it scans.
- It only goes online when you ask, for example with `moat audit --online`.
- `moat canary plant` puts fake keys in a folder you choose. `moat canary remove` takes them away again.

## More

- [docs/REFERENCE.md](docs/REFERENCE.md): every command and option
- [docs/RESEARCH-threat-defense.md](docs/RESEARCH-threat-defense.md) and
  [docs/RESEARCH-side-channels.md](docs/RESEARCH-side-channels.md): the research behind it, with sources
- [docs/PLAN.md](docs/PLAN.md): what is built and what is next
- [CODEMAP.md](CODEMAP.md): one line about every file
- [CONTRIBUTING.md](CONTRIBUTING.md): how to help. Harmless samples that Moat misses are very welcome
- [SECURITY.md](SECURITY.md): how to report a vulnerability privately

## Licence

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). The reference chat templates in `llmguard/templates/`
stay under their publishers' terms, listed in `NOTICE`.
