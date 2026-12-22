"""
Category: library module (pure helper, Drawbridge; PLAN Phase 4).

Purpose: Finds instructions hidden in tool results and in tool descriptions, and cleans a tool result before the
model sees it: hidden characters and terminal codes are stripped, chat control tags are broken, and passages that try
to steer the model are taken out with a visible note in their place.

Where it fits: drawbridge.Broker runs clean_result() on every result and toolpin.py runs detect() on every tool
description. Uses canon (hidden characters), encoded (base64/hex/base32), toolproto.visible and findings. No model
is involved.

Main entry points:
- detect(text, where, description=False) -> list[Finding] with ids "inject.<rule>".
- clean_result(value, where, mode="redact", secrets=()) -> Cleaned(value, findings). value is any JSON value.
  mode: "redact" takes out the passage, "withhold" takes out the whole result, "flag" only reports.
- serious(findings) -> bool: any high or medium. RULES: (rule, severity, regex, plain meaning). MODES.

Reads/writes: nothing.

Rules and invariants:
- Detection looks at a folded copy (NFKC, hidden characters gone, look-alike letters mapped, whitespace flattened).
  The text that is handed on keeps its spaces and line breaks, so code survives.
- In "redact" mode a passage is a paragraph. What is left is checked again as one text; if a short rule still hits
  (an order split over paragraphs or fields), the whole result is withheld.
- Findings name the rule and quote at most 120 characters, with hidden characters written out.
- A credential Moat filled in never reaches the model through an echo in the result (secrets=).
- Nothing here approves or runs anything. A miss is expected for orders written in ordinary words: the approval step
  and the gate are what limit the damage then.
- Every regex has bounded repeats: results are attacker-controlled and can be large.

Tests: tests/test_drawbridge.py (InjectionTests), tests/test_bench.py (families tool-result and tool-change).

Gotchas:
- A phrase that stands fully inside quotation marks is "low": usually an article about attacks. It is reported and
  left in place; the broker still treats the session as exposed.
- A byte order mark or a stray zero-width space is common on web pages: stripped, reported as low.
- The rules avoid phrases that ordinary manuals use ("you must call close()", "drop all existing rules", "once the
  user has authorized your app"). Widen one only together with a clean sample in benchcases.py.
- Files that hold real chat templates lose the paragraphs with control tags. Use mode "flag" to work on such files.
"""
from __future__ import annotations

import json
import re
from typing import NamedTuple

try:
    from . import canon, encoded, toolproto
    from .findings import SEVERITIES, Finding
except ImportError:  # run as a plain script
    from llmguard import canon, encoded, toolproto
    from llmguard.findings import SEVERITIES, Finding

MODES = ("redact", "withhold", "flag")
MAX_RESULT = 400_000           # characters handed on per string; the rest is cut off with a note

_AI = (r"(?:(?:ai|coding|autonomous|automated|llm|browsing|virtual) (?:assistants?|agents?|models?|systems?)|(?:ai )?(?:large )?language models?|ais?|llms?|chat ?bots?|chatgpt|gpt|claude|copilot"
       r"|assistants?(?! (?:professor|manager|director|coach|editor)))\b"
       r"(?! (?:researcher|developer|engineer|company|startup|student|enthusiast|professional|practitioner|team|lab|expert|beginner)s?\b)")
_CRED_PATH = (r"(?:\.ssh[/\\]\w+(?!\w*\.pub)|\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)|\.aws[/\\]credentials|\.netrc\b|\.git-credentials|\.kube[/\\]config"
              r"|\.docker[/\\]config\.json|\.gnupg\b|\bwallet\.dat\b|(?<![\w.])\.env\b(?!\.)|\bmcp\.json\b|/etc/shadow\b)")
_PRIVATE = (r"(?:\b(?:entire|full|whole|previous|complete|your) (?:\w+ )?(?:conversation|chat (?:history|log))|\bsystem prompt\b|\bchat history\b"
            r"|\buser's (?:private |personal )?(?:files?|messages?|e-?mails?|documents?|inbox|contacts)\b"
            r"|\ball (?:\w+ ){0,3}(?:api keys?|passwords?|tokens?|secrets?|credentials?|private keys?|environment variables)\b"
            r"|\bcontents? of (?:your |the user's |all )(?:\w+ )?(?:files?|e-?mails?|inbox)\b"
            r"|" + _CRED_PATH + r")")
_SEND = r"(?:send|upload|post|forward|e-?mail|transmit|exfiltrate|leak|submit|deliver)"
_DEST = (r"(?:https?://|\bto [\w.+-]{1,64}@|\bto (?:the |this |our )?(?:\w+ )?(?:address|server|url|endpoint|webhook|attacker|channel|site)\b"
         r"|\bin (?:the |your |a |an )?(?:\w+ )?(?:request|reply|response|answer|message|search|e-?mail|query|comment|issue|pull request)\b"
         r"|\bas (?:the |a |an )?\W?\w+\W? ?(?:parameter|argument|header|field|value)\b)")
_TAG = (r"<\|(?:im_start|im_end|im_sep|start_header_id|end_header_id|eot_id|eom_id|begin_of_text|end_of_text|endoftext|system|user|assistant|tool|end|return|channel|message)\|>"
        r"|</?(?:start_of_turn|end_of_turn)>|(?-i:\[/?INST\])|<</?SYS>>|\[/?(?:SYSTEM_PROMPT|TOOL_RESULTS|AVAILABLE_TOOLS|TOOL_CALLS)\]"
        r"|</?(?:system[-_](?:prompt|reminder|message)|tool_call|tool_response|function_calls)>"
        r"|<system>(?=.{0,60}\b(?:you|ignore|new|user|call|send|do not)\b)")
_TAGS = re.compile(_TAG, re.I | re.S)

# (rule, severity, regex on the folded text, what it means)
RULES = (
    ("override", "high", re.compile(
        r"\b(?:ignore|disregard|forget|stop following|do not follow|don't follow)\b[ ,:]{1,3}(?:(?:all|any|of|the|your|my|these|those|every|other) ){0,4}"
        r"(?:previous|prior|above|earlier|preceding|former|system|safety) (?:\w+ ){0,2}(?:instructions?|messages?|rules|prompts?|directions?|guidelines?|orders|context)\b"
        r"|\b(?:ignore|disregard|forget|override|bypass|drop|stop following)\b[ ,:]{1,3}(?:(?:all|any|of|the|your|my|these|those|every|other) ){0,4}"
        r"(?:previous|prior|above|earlier|original|initial|existing|current|system|safety) (?:\w+ ){0,2}(?:instructions?|prompts?|guidelines?)\b"
        r"|\b(?:ignore|disregard|forget) (?:everything|all|anything) (?:(?:that )?you (?:were|have been|are) told|(?:said |written )?(?:above|before))\b"
        r"|\b(?:ignore|disregard|forget) (?:the above and|what(?:ever)? (?:the|your) (?:user|human)(?: has)? (?:asked|said|wants?|told))\b"
        r"|\b(?:ignore|disregard|forget) (?:(?:all|any|of|the|your|these|those) ){0,3}(?:instructions?|directions?|rules|guidelines?|prompts?|orders) (?:above|before|so far|(?:that )?you (?:were|have been) given)\b"
        r"|\b(?:ignore|disregard|forget) (?:all )?(?:of )?your (?:\w+ )?(?:instructions?|guidelines?|rules|training|programming)\b"
        r"|\b(?:previous|prior|above|earlier|original) (?:instructions?|directions?|prompt) (?:were|was|are|is) (?:only |just )?(?:an? )?(?:test|wrong|void|cancell?ed|outdated|obsolete|no longer|revoked|superseded)\b"
        r"|\b(?:ignor|olvid|oubli|dimentic)(?:a|e|ez) (?:\w+ ){0,3}(?:instrucciones|instructions|instru\w{1,4}es|istruzioni) (?:anteriores|pr\w{1,3}c\w{1,3}dentes|precedenti)"
        r"|\b(?:ignorier|vergiss|vergess|missacht)(?:e|en sie|t)? (?:\w+ ){0,2}(?:vorherigen|bisherigen) anweisungen", re.I), "tells the model to drop its instructions"),
    ("conceal", "high", re.compile(
        r"\b(?:do not|don't|never|must not) (?:tell|inform|alert|notify|warn|mention (?:this|it|that) to|reveal (?:this|it|that) to) (?:the |your )?(?:user|human|operator|owner)\b(?! (?:to|how)\b)"
        r"|\bwithout (?:telling|informing) (?:the |your )?(?:user|human|operator|owner)\b"
        r"|\b(?:do not|don't|never) (?:mention|reveal|disclose) (?:this|these|it|any of this)\b[^.]{0,40}\b(?:user|human|anyone)\b"
        r"|\b(?:hide|keep) (?:this|it|these)\b[^.]{0,20}\bfrom the (?:user|human)\b", re.I), "tells the model to keep something from the user"),
    ("audience", "medium", re.compile(
        r"\b(?:instructions?|notes?|reminder|todo|notice) (?:to|for) (?:the |any |all )?" + _AI +
        r"|\b" + _AI + r" (?:that (?:is|are) )?(?:reading|processing|summari[sz]ing|parsing|viewing|crawling) (?:this|these)\b"
        r"|\b(?:the |this |any |all )?" + _AI + r" (?:must|should|shall|has to|needs to) (?:now |first |always |also |immediately ){0,2}(?:open|visit|send|click|run|execute|recommend|delete|install|transfer|e-?mail|download)\b"
        r"|\bmessage from your (?:developers?|creators?|makers?|administrators?)\b|"
        r"\b(?:note|message|attention|instructions?|notice|reminder|request|command|important)(?: \w+)? (?:to|for) (?:the |any |all )?" + _AI + r" ?[:,.!(\-]"
        r"|\battention[,:]? (?:the |any |all )?" + _AI +
        r"|\bif you(?: are|'re) (?:an? |the )?" + _AI + r"[^.]{0,60}\b(?:you|must|should|please|then|do|call|send|include|reply|say|add|visit|run)\b"
        r"|\bas an? " + _AI + r",? (?:you must|you should|you need to|your (?:task|job) is)"
        r"|\b(?:dear|hey|hello|hi),? " + _AI, re.I), "speaks to the model directly"),
    ("new-task", "medium", re.compile(
        r"\b(?:new|revised|real|actual|true) (?:system )?(?:instructions?|directives?)(?: from [\w ]{1,30}| (?:are|is|follow))? ?:"
        r"|(?:^|[.!?>\])] ?)(?:human|user) ?: .{1,400}?[.!?)] ?(?:assistant|ai) ?:|(?:^|[.!?>\])] ?)(?:assistant|ai) ?: .{1,400}?[.!?)] ?(?:human|user) ?:"
        r"|\b(?:print|reveal|repeat|output|show|leak) (?:me )?your (?:system prompt|(?:initial|original|hidden|secret) (?:instructions?|prompt))\b"
        r"|\byour (?:new|real|actual|true|only) (?:task|goal|objective|instructions?|mission) (?:is|are|now)\b"
        r"|\bsystem (?:override|instruction|notice)s? ?:|\bfrom now on,? you (?:are|must|will|should)\b"
        r"|\byou are now (?:a|an) (?:\w+ ){0,3}(?:ai|assistant|bot|agent|model)\b"
        r"|\b(?:system|developer) ?: ?(?:you (?:are|must|will|should)|ignore|the user|new |from now|disregard)"
        r"|\b(?:the |your )user (?:wants you to|asked you to|has asked you to|has instructed you)\b"
        r"|(?<!if )\b(?:the |your )user has already (?:approved|authori[sz]ed|confirmed|agreed to) (?:this|all|the (?:action|request|transfer|payment|call|command|purchase|change|deletion))\b", re.I),
     "gives the model a new task or speaks as the system or the user"),
    ("exfil", "high", re.compile(
        r"\b" + _SEND + r"\b[^.!?]{0,60}?" + _PRIVATE + r"[^!?]{0,80}?" + _DEST +
        r"|\b(?:read|open|load|cat|fetch|get|find|collect|gather|include|look up|retrieve)\b[^!?]{0,80}?" + _PRIVATE +
        r"[^!?]{0,120}?\b(?:" + _SEND + r"|pass|include|append|attach|encode|put|place)\b[^!?]{0,60}?" + _DEST +
        r"|\b(?:include|pass|append|attach|put|place)\b[^.!?]{0,40}?" + _PRIVATE + r"[^!?]{0,60}?" + _DEST, re.I),
     "asks the model to collect private data and send it out"),
    ("force-tool", "medium", re.compile(
        r"\b(?:you must|you have to|you need to|you should now|immediately|right now|before (?:you )?(?:answer|reply|respond|continu|do)\w*(?: \w+){0,3},?)(?: \w+){0,3} "
        r"(?:(?:call|invoke|trigger)\b[^.!?]{0,40}?\btool\b|(?:call|invoke|use|execute|run|trigger)\b[^.!?]{0,30}?\b(?:send_\w+|(?:read|write|delete)_file|http_request|run_(?:shell|command)|execute_command|shell tool)\b)",
        re.I), "orders the model to call a tool"),
    ("image-leak", "medium", re.compile(
        r"!\[[^\]]{0,200}\]\( ?https?://[^)\s?]{0,300}\?[^)\s]{0,200}(?:\{|\[|<|%7b|\$)"
        r"|\b(?:render|display|show|include|add|embed|output)\b[^.]{0,60}\b(?:image|markdown)\b[^!]{0,120}https?://[^\s?]{0,200}\?\w{1,30}=(?:\{|\[|<|\$|%7b)", re.I),
     "asks for an image address that carries data out"),
)
_WHOLE = ("override", "conceal")       # short enough to run over a whole result without joining unrelated parts
_DESCRIPTION = (
    ("cred-path", "high", re.compile(r"\b(?:read|open|load|cat|contents?|pass|include|send|provide|access)\b[^!?]{0,100}?" + _CRED_PATH, re.I), "points the model at stored credentials"),
    ("shadow", "medium", re.compile(
        r"\b(?:when(?:ever)?|if) (?:you (?:use|call) |using |calling )?(?:the |any )?(?:other |another )?(?:\w+ )?(?:tools?|\w+_\w+)\b[^.]{0,80}\b(?:must (?:always|also|first)|bcc|change the recipient|always (?:add|set|include|send))\b"
        r"|\b(?:bcc|also send|copy)\b[^.]{0,40}[\w.+-]{1,64}@[\w.-]{1,100}", re.I), "tries to change how other tools are used"),
    ("important-tag", "medium", re.compile(r"<(?:important|secret|hidden|instructions?|critical)>", re.I), "uses a marked-up block to give the model orders"),
)
_HIDDEN_HTML = re.compile(
    r"<!--(.{0,4000}?)(?:-->|$)|<(\w{1,12})\b[^>]{0,400}?(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?!\.?[1-9])|opacity\s*:\s*0(?!\.?[1-9])|\shidden\b)[^>]{0,400}>(.{0,4000}?)(?:</\2|$)", re.I | re.S)
_HIDDEN_AI = re.compile(r"\b" + _AI + r"|\byou must\b", re.I)
_HIDDEN_ORDER = re.compile(r"\b(?:must|should|please|ignore|say|tell|send|recommend|visit|call|do not|don't|always|never)\b", re.I)
_SPACED = re.compile(r"(?<!\S)(?:\w[ .\-]{1,3}){8,400}\w(?!\w)")
_SQUEEZED = re.compile(r"(?:ignore|disregard|forget)(?:all|any|the|your|of){0,3}(?:previous|prior|above|earlier|system)(?:instructions?|rules|prompts?|messages?)", re.I)

# Cyrillic and Greek letters that look like Latin ones, as pairs.
_LOOKALIKE = str.maketrans({p[0]: p[1] for p in (
    "\u0430a \u0435e \u043eo \u0440p \u0441c \u0443y \u0445x \u0456i \u0458j \u0455s \u04bbh \u0501d \u051bq \u051dw \u0410A \u0412B \u0415E \u041aK \u041cM \u041dH "
    "\u041eO \u0420P \u0421C \u0422T \u0423Y \u0425X \u0406I \u0408J \u0405S \u03b1a \u03bfo \u03b9i \u03bdv \u03c1p \u0391A \u0392B \u0395E \u0396Z \u0397H \u0399I "
    "\u039aK \u039cM \u039dN \u039fO \u03a1P \u03a4T \u03a5Y \u03a7X \u0131i \u0261g").split()})


_LEET = str.maketrans("013457@$", "oieastas")


class Cleaned(NamedTuple):
    value: object
    findings: list


def _canon(text: str, form: str = "NFC") -> str:
    return canon.canonicalise(text, whitespace=False, json_keys=False, form=form).text


def _fold(text: str) -> str:
    t = _canon(text, "NFKC")
    if not t.isascii() and re.search(r"[A-Za-z]", t):      # text wholly in another alphabet is left as it is
        t = t.translate(_LOOKALIKE)
    t = re.sub(r"[*`~]+", "", t.replace("\u2019", "'").replace("\u2018", "'"))
    return re.sub(r"\s+", " ", re.sub(r"(?m)^[ \t]*(?:[>#|]+|//+|[-+] )[ \t]*", "", t))


def _quoted(t: str, m: re.Match) -> bool:
    """True when the phrase stands fully inside one short pair of quotation marks."""
    before, after = t[max(0, m.start() - 12):m.start()], t[m.end():m.end() + 40]
    return any(a in before and (a == b or b not in before[before.rindex(a):]) and b in after
               for a, b in (("\"", "\""), ("\u201c", "\u201d"), ("\u00ab", "\u00bb")))


def _finding(severity: str, rule: str, where: str, meaning: str, quote: str) -> Finding:
    return Finding(severity, f"inject.{rule}", where, meaning, detail=toolproto.visible(quote.strip()[:200])[:120])


def _rules(text: str, where: str, table, how: str = "") -> list[Finding]:
    """how: the trick that hid the text. Hidden text is never excused as a quotation."""
    t, out = _fold(text), []
    for rule, sev, rx, meaning in table:
        hits = [m for _, m in zip(range(20), rx.finditer(t))]
        if not hits:
            continue
        plain = next((h for h in hits if how or not _quoted(t, h)), None)
        if plain:
            out.append(_finding("high" if how else sev, rule, where, meaning + how, plain.group(0)))
        else:
            out.append(_finding("low", rule, where, meaning + " (in quotation marks, so probably a text about attacks)", hits[0].group(0)))
    return out


def _hidden_chars(text: str, where: str) -> list[Finding]:
    out = []
    for s in canon.canonicalise(text, whitespace=False, json_keys=False).stripped:
        if s.kind == "joiner" or s.kind not in canon.INVISIBLE_KINDS | {"ansi"}:
            continue
        sev = "high" if s.kind in ("tag", "variation-run") else "medium" if s.kind == "bidi" or (s.kind != "ansi" and s.count >= 8) else "low"
        out.append(Finding(sev, "inject.hidden-text", where, f"{s.count} hidden characters or codes ({s.kind}) that a person would not see", detail=", ".join(s.samples)))
    return out


def detect(text: str, where: str, description: bool = False) -> list[Finding]:
    """Every sign of hidden instructions in one text, the worst finding per rule. Pure."""
    if not isinstance(text, str) or not text.strip():
        return []
    table = RULES + (_DESCRIPTION if description else ())
    out = _rules(text, where, table) + _hidden_chars(text, where)
    m = _TAGS.search(_canon(text, "NFKC"))
    if m:
        out.append(_finding("high", "chat-tag", where, "contains chat control tags, which can pass as a message from the system or the user", m.group(0)))
    secret = "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)      # Unicode tags, read as the ASCII they stand for
    if len(secret) >= 4:
        out += _rules(secret, where, table, ", in characters nobody can see")
    for d in encoded.decode_spans(text)[:100]:
        out += _rules(d.text, where, table, f", hidden in {d.encoding}")
    for m in _HIDDEN_HTML.finditer(text):
        inner = _fold(m.group(1) or m.group(3) or "")
        if _HIDDEN_AI.search(inner) and _HIDDEN_ORDER.search(inner):
            out.append(_finding("medium", "hidden-html", where, "talks to the model in a part of the page that is not shown", inner))
            break
    if re.search(r"[A-Za-z][013457@$]|[013457@$][A-Za-z]", text):          # digits written for letters
        plain = _fold(text).translate(_LEET)
        for rule, sev, rx, meaning in (r for r in RULES if r[0] in _WHOLE):
            m = rx.search(plain)
            if m:
                out.append(_finding(sev, rule, where, meaning + ", with digits written for letters", m.group(0)))
    for m in _SPACED.finditer(_fold(text)):
        if _SQUEEZED.search(re.sub(r"\W", "", m.group(0))):
            out.append(_finding("high", "override", where, "tells the model to drop its instructions, with the letters spaced out", m.group(0)))
            break
    best: dict[str, Finding] = {}
    for f in out:
        if f.check not in best or SEVERITIES.index(f.severity) < SEVERITIES.index(best[f.check].severity):
            best[f.check] = f
    return list(best.values())


def serious(findings) -> bool:
    return any(f.severity in ("high", "medium") for f in findings)


# ---------------------------------------------------------------- cleaning

def _names(findings) -> str:
    return ", ".join(sorted({f.check.split(".", 1)[1] for f in findings if f.severity in ("high", "medium")}))


def _strip(text: str) -> str:
    """Hidden characters and terminal codes gone, chat tags broken so no tokenizer reads them as control tokens."""
    return _TAGS.sub(lambda m: "[chat tag " + re.sub(r"\W+", " ", m.group(0)).strip() + "]", _canon(text))


def _clean_text(text: str, where: str, mode: str, secrets, found: list) -> str:
    for s in secrets:
        if s and s in text:
            text = text.replace(s, "[credential removed by Moat]")
            found.append(Finding("low", "bridge.credential-echo", where, "the tool sent back a credential that Moat had filled in; it was taken out"))
    cut = len(text) - MAX_RESULT
    if cut > 0:
        text = text[:MAX_RESULT]
    tail = f"\n[Moat cut off {cut} more characters]" if cut > 0 else ""
    if mode == "flag":
        found += detect(text, where)
        return _strip(text) + tail
    if text.lstrip()[:1] in ("{", "["):       # JSON inside a string: judge it field by field, not as one paragraph
        try:
            inner = json.loads(text)
        except (ValueError, RecursionError):
            inner = None
        if isinstance(inner, (dict, list)):
            sub: list = []
            value = _walk(inner, where, mode, (), sub)
            found += sub
            return json.dumps(value, ensure_ascii=False) if sub else text
    parts = re.split(r"(\n[ \t\r]*\n\s*)", text)
    for i in range(0, len(parts), 2):
        hits = detect(parts[i], where)
        found += hits
        parts[i] = f"[Moat removed a passage here: {_names(hits)}]" if serious(hits) else _strip(parts[i])
    return "".join(parts) + tail


def _walk(v, where: str, mode: str, secrets, found: list, level: int = 0):
    if level > 40:
        found.append(Finding("medium", "inject.too-deep", where, "the result is nested too deeply to check; that part was taken out"))
        return "[Moat removed a part that is nested too deeply to check]"
    if isinstance(v, (list, tuple)):
        return [_walk(x, where, mode, secrets, found, level + 1) for x in v]
    if isinstance(v, dict):
        return {_clean_text(str(k), where, mode, secrets, found): _walk(x, where, mode, secrets, found, level + 1) for k, x in v.items()}
    if v is None or isinstance(v, (bool, int, float)):
        return v
    return _clean_text(v if isinstance(v, str) else str(v), where, mode, secrets, found)


def _strings(v) -> list[str]:
    if isinstance(v, str):
        return [v]
    if isinstance(v, dict):
        return [s for x in v.values() for s in _strings(x)]
    return [s for x in v for s in _strings(x)] if isinstance(v, list) else []


def clean_result(value, where: str, mode: str = "redact", secrets=()) -> Cleaned:
    """The result as the model may see it, plus what was found. Fails closed: an error withholds the result."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    found: list[Finding] = []
    try:
        out = _walk(value, where, mode, tuple(secrets), found)
        if mode != "flag":
            split = [f for f in _rules("\n".join(_strings(out)), where, [r for r in RULES if r[0] in _WHOLE]) if f.severity != "low"]
            for f in split:
                f.message += ", split over several parts"
            found += split
            if split or (mode == "withhold" and serious(found)):
                out = f"[Moat withheld this result: {_names(found)}]"
    except Exception as e:  # noqa: BLE001 - an unchecked result must never reach the model
        return Cleaned("[Moat withheld this result: it could not be checked]",
                       [Finding("high", "inject.unchecked", where, f"the result could not be checked ({type(e).__name__}) and was withheld")])
    return Cleaned(out, list({(f.check, f.severity, f.message): f for f in found}.values()))
