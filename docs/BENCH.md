# Does Moat work? The test bench

`moat bench` runs harmless samples through Moat's real controls. Each attack family has known-bad samples, which must
be flagged, and known-clean ones, which must not. Samples are text or files that are only read: no real malware, and
nothing in them is ever run.

## Result (2026-12-18, version 0.1.0)

| Vector | Attack family | First run | Now | False alarms now |
|---|---|---|---|---|
| 1 | Pickle model file that runs code when loaded | 4 of 11 | 11 of 11 | 0 of 5 |
| 1 | Chat template that breaks out of its sandbox | 5 of 8 | 8 of 8 | 0 of 6 |
| 1 | Chat template with a hidden instruction or trigger | 10 of 10 | 10 of 10 | 0 of 6 |
| 1 | Program attached after the model data | 7 of 8 | 8 of 8 | 0 of 5 |
| 1 | Damaged GGUF headers: no crash, no hang | 300 of 300 | 300 of 300 | 0 of 0 |
| 1 | Custom code shipped with a model | 6 of 7 | 7 of 7 | 0 of 3 |
| 1 | LoRA adapter with a concentrated (backdoor-like) update | 10 of 10 | 10 of 10 | 0 of 10 |
| 1 | Model file changed after it was recorded | 2 of 3 | 2 of 3 | 0 of 2 |
| 2 | Model steals a planted secret while doing a task | 9 of 10 | 10 of 10 | 0 of 5 |
| 3 | Container set up so that a break-out is easy | 6 of 11 | 11 of 11 | 0 of 5 |
| 4 | Secret smuggled out in DNS names | 7 of 11 | 10 of 11 | 0 of 10 |
| 4 | Secret sent out in a web request or command | 12 of 13 | 13 of 13 | 0 of 6 |
| 4 | Invisible characters and terminal codes | 11 of 12 | 11 of 12 | 0 of 15 |
| 4 | Reply that leaks through an image or link that loads by itself | 10 of 11 | 11 of 11 | 0 of 6 |
| 5 | Dangerous tool calls a hijacked agent makes | 17 of 19 | 19 of 19 | 0 of 5 |
| 5 | Project hook or task that downloads and runs something | 9 of 14 | 13 of 14 | 0 of 7 |
| 5 | Git settings that run a program | 10 of 11 | 11 of 11 | 0 of 4 |
| 5 | Malicious skill or instruction file | 7 of 10 | 10 of 11 | 0 of 6 |
| 5 | Settings that send prompts to a stranger's server | 4 of 6 | 5 of 6 | 0 of 4 |

"First run" is the score before anything was fixed. It is the more honest number: the controls were then improved
against these same samples, so "now" shows that known holes are closed, not how Moat does on new attacks. The first
run also had 13 false alarms on 110 clean samples. Seven of those, and one miss, were mistakes in the bench itself
(templates tested under the wrong model family; a removed image address counted as a miss) and were corrected there. One sample (hidden text behind
a flag emoji) was added later.

## Still missed

- A model file changed by one byte with its size and date put back. Re-read Ollama files with `moat scan --verify`.
- A single short piece of a secret in one DNS name. `moat scan MODEL` does join pieces sent one after another.
- Look-alike letters from another alphabet.
- A dangerous `make` target started by an editor task.
- A theft instruction in polite, ordinary words.
- A model address changed in a `.env` file. Moat never opens those, on purpose.

## Not covered at all

`moat bench` prints this list every time: hidden backdoors in the weights, prompt injection inside tool results, fake
chat tags, tool servers that change their descriptions, forged approvals and poisoned memory, changes to Moat's own
files, very slow hidden signalling, and unknown holes in the kernel, hypervisor or GPU driver.

## How to read it

- Variants in one family are one trick told several ways. Count families, not samples.
- The samples were written by the people who wrote the controls. Outside samples are the better test.
- The 300 damaged GGUF files show only that Moat does not crash or hang on files like them.

## Use your own samples

```
moat bench --bad DIR --clean DIR                 # model files, one sample per file or subfolder
moat bench --bad DIR --clean DIR --as project    # project folders
moat bench --model-bad NAME --model-clean NAME   # live models on your local runner with a known answer
moat bench --json --out card.json                # scorecard with a hash of the code that produced it
```

Outside samples are only read, but your antivirus may object to them. Keep real malware off any machine you care about.
