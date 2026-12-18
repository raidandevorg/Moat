# Contributing

Thanks for helping. A few rules keep the codebase easy to work on, for people and for coding agents.

1. **Standard library only** at runtime. jinja2 and numpy are optional and must stay behind an
   import guard.
2. **Every source file starts with a header** (Category, Purpose, Where it fits, Main entry
   points, Reads/writes, Rules and invariants, Tests, Gotchas). Read the header before the body;
   update it in the same commit when the file's behaviour changes. Data files whose bytes matter
   (templates, fixtures, `LICENSE`, `seccomp-ollama.json`) have no header.
3. **Update `CODEMAP.md`** in the same commit when you add, remove or change what a file does.
4. **Tests are offline.** Use temp dirs and loopback servers; never touch the real home
   directory, the real model store or the network. Run `python -m unittest discover -s tests`
   before sending a pull request.
5. **New finding check ids need help text** in `llmguard/ui/help.js` (`test_ui` fails otherwise).
6. **Fail closed.** A control that cannot decide denies or asks a human; it never allows.
7. **Defensive only.** Moat detects, hardens and measures. Contributions that add attack
   tooling are not accepted.

`python prove.py` is the live acceptance run against the machine you are on (it needs Ollama for
the live sections and writes only to a temp dir). It is not required for a pull request, but
please say if you ran it.

By contributing you agree that your contribution is licensed under the Apache License 2.0.
