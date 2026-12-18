# Known-good chat templates

Data files for `llmguard/templates/__init__.py` (the library code) and `scan`'s automatic family
diff. Their exact bytes matter, so they carry no header; `.gitattributes` keeps git from
rewriting their line endings.

Naming: `<family>.jinja` / `<family>.gotmpl` is the default for a family,
`<family>.<variant>.jinja|gotmpl` is another published revision of the same family. `.jinja` is
the Hugging Face / GGUF-embedded form (what llama.cpp and LM Studio render); `.gotmpl` is the
Ollama Go-template form (what `scan --fix-template` writes into a Modelfile).

| File | Source |
| --- | --- |
| `qwen2.jinja` | Qwen2.5 Instruct / Qwen2.5-Coder Instruct `tokenizer_config.json` chat_template. Byte-identical to the copy embedded in the official Ollama `qwen2.5-coder:7b-instruct-q4_K_M` GGUF (checked 2026-10-25). |
| `qwen2.gotmpl` | Ollama library `qwen2.5-coder` template layer (official). |
| `qwen3.jinja` | Qwen3 (2504 release, hybrid thinking) chat_template; identical to the official Ollama `qwen3:8b` GGUF. |
| `qwen3.2507-thinking.jinja` | Qwen3-4B-Thinking-2507 chat_template; identical to the official Ollama `qwen3:4b` GGUF. |
| `qwen3.gotmpl`, `qwen3.2507.gotmpl` | Ollama library `qwen3:8b` / `qwen3:4b` template layers. |
| `llama3.jinja` | Meta Llama 3.1 Instruct chat_template (tools, "Cutting Knowledge Date", default date 26 Jul 2024). Bytes taken from a local Llama 3.1 fine-tune GGUF after a line-by-line review against Meta's published template (no difference found). |
| `llama3.llama3-0.jinja` | Meta Llama 3 (original, April 2024) Instruct chat_template. |
| `llama3.gotmpl` | Ollama library `llama3.1` template (the "orginal" typo is upstream). Same review as above. |
| `llama3.llama3-0.gotmpl` | Ollama library `llama3` (original) template. |
| `gemma.jinja` | Gemma 2 Instruct chat_template (no system role). |
| `gemma.gemma3.jinja` | Gemma 3 Instruct chat_template (system text folded into the first user turn). |
| `gemma.gotmpl` | Ollama library `gemma2` / `gemma3` template. |
| `mistral.jinja` | Mistral 7B Instruct v0.1/v0.2 chat_template. |
| `mistral.ministral3-reasoning.jinja` | Ministral 3 Reasoning (v7 tekken, `[SYSTEM_PROMPT]`, `[THINK]`, default "HOW YOU SHOULD THINK AND ANSWER" system prompt). Reviewed by hand line by line; structurally the published Mistral template, not byte-verified against Mistral's repo. |
| `mistral.gotmpl` | Ollama library `mistral` (v0.3, tools) template. |
| `mistral.v7.gotmpl` | Written for llmguard in the published v7 tekken shape (`[SYSTEM_PROMPT]`, `[INST]`, `[TOOL_RESULTS]`); no tool definitions. |
| `phi.jinja` | Phi-3 / Phi-3.5 mini Instruct chat_template (`<\|user\|>` ... `<\|end\|>`). |
| `phi.phi4.jinja` | Phi-4 chat_template (`<\|im_start\|>role<\|im_sep\|>`). |
| `phi.gotmpl`, `phi.phi4.gotmpl` | Ollama library `phi3` / `phi4` templates. `phi.phi4.*` bytes taken from a local Phi-4 fine-tune after review against the published Phi-4 template (no difference found). |

Adding a family: drop the files here, add its `general.architecture` names to `ARCH_FAMILY`
and its role markers to `MARKERS` in `__init__.py`, and add a test in `tests/test_provenance.py`.
Never add a template from a fine-tune or an unknown uploader without reviewing it line by line
against the publisher's own: the point of the library is that the text is the publisher's.
