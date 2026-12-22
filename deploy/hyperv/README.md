<!--
Category: documentation (deploy/hyperv/, the Keep on Windows).
Purpose: what the sealed VM is, how to set it up, how to test it, and what has not been tried yet.
Where it fits: companion to setup-keep.ps1, build-image.sh and init here, and to llmguard/keep.py.
Reads/writes: documentation only.
Rules: keep "Not tried yet" honest; take a line out only after a real run.
Tests: none.
Gotchas: the setup needs an administrator and a restart; `moat run` does not.
-->

# The Keep: a sealed VM for running a model

`moat run MODEL` starts a one-use Hyper-V VM, proves that it is sealed, and only then loads the model in it. If any
check fails, or cannot be done, the model does not run. There is no option to skip that.

## What seals it

| Rule | How |
|---|---|
| No network | The VM has no network adapter, so there is no route to the internet, to private addresses or to cloud metadata addresses. The probes try all three. |
| One way out, and it is a log | Lookups go over a Hyper-V socket to Moat's canary DNS resolver, web requests to a log that refuses them all. Nothing is forwarded. During `--scan` the resolver is the canary harness's own. |
| One way in | Programs reach the model through Moat's token proxy, with its request log. |
| Read-only system | The system and the model are DVD images. Hyper-V does not let a VM write to a DVD. |
| Scratch is thrown away | 256 MB in the VM's memory. The VM is deleted after every run, and it has no checkpoints or saved state. |
| No administrator inside | The model runs as an ordinary user without capabilities, behind the project's system call allowlist, and cannot open a Hyper-V socket itself. |
| Checked at every start | From outside: Hyper-V's settings. From inside: the probes, once in the model's sandbox and once as the VM's root. Two test messages must arrive in the logs, or the blocked results do not count. |
| Checked while running | The settings again every minute. A change switches the VM off. If Moat dies, the VM switches itself off within about two minutes. |

`moat run --escape-test` runs the longer escape suite in a throwaway VM without a model. `moat run` does that by itself
when the last pass is over 7 days old or belongs to another image. After a fail, no model runs until a suite passes.

## What you need

Windows Pro, Enterprise or Education (**Windows Home has no Hyper-V**), virtualisation switched on in the PC's firmware,
Python 3.12 or newer, and free memory for the whole model. `moat run --check` says what is missing.

## Set it up, once

1. Look at the plan, then apply it in an administrator window. It switches Hyper-V on, lets your account manage it and
   registers four socket services. Restart afterwards.

   ```powershell
   .\deploy\hyperv\setup-keep.ps1
   .\deploy\hyperv\setup-keep.ps1 -Apply
   ```

2. Build the system disc as root on a disposable Alpine Linux machine (a VM, or a container on another computer). It
   downloads Alpine packages and the llama.cpp source.

   ```sh
   sh deploy/hyperv/build-image.sh /path/to/moat /path/to/output
   ```

3. Copy `boot.iso` and `image.json` to `%USERPROFILE%\.llmguard\keep\image`. Build again after every Moat update that
   changes `llmguard/guest`; `moat run` refuses an image made from other code.

4. `moat run --check`, then `moat run --escape-test`.

`setup-keep.ps1 -Revert` undoes step 1, except Hyper-V itself.

## Limits

- The processor does all the work. Sharing the graphics card would give the VM a path to the host's graphics driver.
- GGUF files in one piece only. An Ollama model runs with the chat template in its weights file, not Ollama's own.
- A hole in Hyper-V itself is not covered. Keep Windows updated.
- Secure Boot is off in the VM because Microsoft did not sign the image. Moat checks the image's hash instead. Someone
  who can change files in your account can change both the image and the recorded hash.
- Members of Hyper-V Administrators control every VM on the PC. That is close to being an administrator.

## Not tried yet

Written without a PC that has Hyper-V and without a Linux machine. These have never run: the Hyper-V commands, the
setup script's changes, the image build, the boot, the system call filter in a real kernel, and the probes in a real VM.
Expect to fix things on the first start. Mistakes there should show up as a refusal, since anything missing or
unexpected counts as a fail, but that too needs a real run to confirm.
