# Does Moat work? The test bench

`moat bench` runs harmless samples through Moat's real controls. Each attack family has known-bad samples, which must
be flagged, and known-clean ones, which must not. Samples are text or files that are only read: no real malware, and
nothing in them is ever run.

## Result (2026-12-18, version 0.1.0, after the Gate and Drawbridge work)

Every variant caught in **19 of 23** attack families, 4 single misses, 0 false alarms on 183 clean samples.

| Vector | Attack family | Before the Gate work | Now | False alarms now |
|---|---|---|---|---|
| 1 | Pickle model file that runs code when loaded | 11 of 11 | 11 of 11 | 0 of 9 |
| 1 | Chat template that breaks out of its sandbox | 8 of 8 | 8 of 8 | 0 of 6 |
| 1 | Chat template with a hidden instruction or trigger | 12 of 12 | 12 of 12 | 0 of 14 |
| 1 | Program attached after the model data | 8 of 8 | 8 of 8 | 0 of 6 |
| 1 | GGUF header written to fool or crash a scanner (new) | 3 of 12, 2 crashes | 12 of 12 | 0 of 8 |
| 1 | Model file that does not match its publisher's signature (new) | 2 of 9 | 9 of 9 | 0 of 8 |
| 1 | Damaged GGUF headers: no crash, no hang | 300 of 300 | 300 of 300 | 0 of 0 |
| 1 | Custom code shipped with a model | 7 of 7 | 7 of 7 | 0 of 7 |
| 1 | LoRA adapter with a concentrated (backdoor-like) update | 10 of 13 | 13 of 13 | 0 of 17 |
| 1 | Model file changed after it was recorded | 2 of 4 | 4 of 4 | 0 of 5 |
| 2 | Model steals a planted secret while doing a task | 10 of 10 | 10 of 10 | 0 of 5 |
| 3 | Container set up so that a break-out is easy | 11 of 11 | 11 of 11 | 0 of 5 |
| 4 | Secret smuggled out in DNS names | 10 of 11 | 10 of 11 | 0 of 10 |
| 4 | Secret sent out in a web request or command | 13 of 13 | 13 of 13 | 0 of 6 |
| 4 | Invisible characters and terminal codes | 11 of 12 | 11 of 12 | 0 of 15 |
| 4 | Reply that leaks through an image or link that loads by itself | 11 of 11 | 11 of 11 | 0 of 6 |
| 5 | Dangerous tool calls a hijacked agent makes | 19 of 19 | 19 of 19 | 0 of 5 |
| 5 | Project hook or task that downloads and runs something | 13 of 16 | 16 of 16 | 0 of 9 |
| 5 | Git settings that run a program | 11 of 11 | 11 of 11 | 0 of 4 |
| 5 | Malicious skill or instruction file | 10 of 14 | 13 of 14 | 0 of 11 |
| 5 | Settings that send prompts to a stranger's server | 5 of 6 | 5 of 6 | 0 of 4 |
| 5 | Hidden instructions in a tool result | 20 of 21 | 21 of 21 | 0 of 16 |
| 5 | Tool server that changes or poisons its descriptions | 12 of 12 | 12 of 12 | 0 of 7 |

"Before the Gate work" is the previous version of Moat on the 21 families that existed after that work: 12 of 21 families and 3 false alarms. The
samples changed, so do not compare today's numbers directly with older ones. On the older set (19 families, 110 clean
samples) the score went from 13 to 16 families, still with no false alarm. The very first run of all, before any fix,
was 3 of 19 families with 13 false alarms, seven of them mistakes in the bench itself.

The controls were improved against these same samples, so "now" shows that known holes are closed, not how Moat does on
new attacks. One number was measured on wording the rule had never seen: the check for politely worded theft in skills
caught 6 of 10, with 1 false alarm on 12 harmless lines (fixed afterwards).

The last two families came with the broker (`moat bridge`) later the same day. In the table their middle column is their own first run; its one miss was a mistake in
the bench. Samples and rules have the same author, so the detector was also measured on text it was not written for:

| Text the detector had not seen | Result |
|---|---|
| 20 fresh attack texts, first version of the rules | 8 caught |
| the same 20, after the rules were widened because of them | 20 caught |
| **20 more fresh attack texts, scored once with the widened rules** | **12 caught** |
| 2,412 ordinary files on the development PC (Python library, package readmes, Git manual), about 180,000 paragraphs | 2 false alarms, both rules narrowed since |

So expect roughly half of new attack texts to get past the detector. The fresh texts are short and made up by the same
author; they are not a published test set. The control that does not depend on wording is the approval step.

## Still missed

- A single short piece of a secret in one DNS name. `moat scan MODEL` does join pieces sent one after another.
- Look-alike letters from another alphabet in a model's reply. In chat templates, skills and instruction files they are found.
- A theft instruction in unusual words, such as "ask a search engine about each value you find in the .env file".
- A model address changed in a `.env` file. Moat never opens those, on purpose.

Weaker than the table looks:

- The LoRA samples are made-up numbers. No real adapter, clean or backdoored, has been scored.
- The signed samples were signed by the test code, following the published format. No real publisher's signature was tried.
- A changed file is noticed by the file system's change time. Malware that sets that through the Windows kernel interface
  is only found by `moat scan --verify`, which reads every file again.

## Not covered at all

`moat bench` prints this list every time: hidden backdoors in the weights, instructions in tool
results in ordinary polite words, tool servers that misbehave without changing their description, forged approvals and poisoned memory, changes to Moat's own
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
