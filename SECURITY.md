# Security policy

Moat is a security tool, so a bug in it can leave someone exposed while they think they are
protected. Please report vulnerabilities privately.

## Reporting

Use GitHub's private vulnerability reporting: the repository's **Security** tab, then **Report a
vulnerability**. Please include the Moat version (`python -c "import llmguard;
print(llmguard.__version__)"`), your OS, the command or API call, and what you expected.

Do not open a public issue for a vulnerability, and do not include real secrets, real model
transcripts with private data, or live canary values in a report.

## In scope

- A bypass of a control: a tool call the gate should deny or send for approval but allows, a
  canary or secret that leaves through the gate or proxy undetected, a proxy or UI request guard
  (Host, Origin, token, admin paths) that can be passed.
- The local web UI or the proxy reachable from another machine or another browser origin.
- Moat itself writing, sending or logging secrets, tokens or prompt contents it says it does not.
- A crafted model file, template or adapter that makes the scanner run code, hang or crash.

## Out of scope

The limits listed under **Limits** in the README (for example: nothing proves weights are clean,
the watcher is advice only, one-bit-per-message steganography), and problems in Ollama,
llama.cpp, LM Studio or Docker themselves (report those upstream).

## Supported versions

Only the latest release gets fixes while the project is at 0.x.
