"""
Category: library module (pure helper, Drawbridge / output layer; PLAN Phase 4 item 2).

Purpose: Sanitises model output (Markdown with embedded HTML) before a client renders it, so a
reply cannot exfiltrate data by making the client fetch something: remote images (markdown
`![](url)`, reference-style images, `<img>`, srcset, `<picture>/<video>/<audio>` sources) are
removed unless their URL is on an allowlist; `<link>` (prefetch / preload / dns-prefetch),
`<meta>` (refresh), `<base>`, `<script>`, `<style>`, `<iframe>`, `<object>`, `<embed>`,
`<svg>`, forms and every on* / style / ping / srcset attribute are dropped; links keep only
http(s), mailto and relative targets (javascript:, data:, vbscript:, file: are cut), or can
be made inert. Returns the safe text plus what was removed, so a removal can be a finding.

Where it fits: called by toolgate.sanitize_output (CLI `gate sanitize`, server POST
/sanitize), by toolgate for requests that come through the Drawbridge broker (clean_outbound), and directly by a client before rendering a reply. Optionally runs
canon.canonicalise first. Imports canon and findings only.

Main entry points:
- sanitize_markdown(text, image_allowlist=(), links="keep", allow_data_images=False,
  canonicalise=False) -> Sanitized(text, removed). links="inert" turns `[t](url)` into
  `t (url)` with the URL in a code span so nothing auto-links or unfurls it.
- clean_outbound(value, image_allowlist=(), whitespace=True, markdown=True) -> Outbound(value, changed): what may
  leave the machine. Unicode, hidden characters, ANSI, whitespace and JSON key order through canon, then active
  markdown / HTML through the sanitiser. value is text or any JSON value.
- url_allowed(url, allowlist) -> bool. Allowlist entries: "host", "*.suffix" (not the bare
  suffix), or a URL prefix containing "://" ("https://cdn.example.com/img/").
- Removed(kind, detail) namedtuple; findings(removed, where) -> list[Finding] with check
  "sanitize.<kind>" (or "canon.<kind>" for invisible code points stripped by canonicalise=True).

Reads/writes: nothing.

Rules and invariants:
- Allowlist approach: only tags in ALLOWED_TAGS survive (attributes from ALLOWED_ATTRS);
  unknown tags are dropped but their text kept; DROP_CONTENT_TAGS lose their content too, and
  an unclosed one drops the rest of the text (fail closed).
- Fenced code blocks, inline code spans and <http(s)://...> autolinks are passed through
  untouched (renderers show them as text); everything else goes through the HTML pass, which
  escapes every "<" it does not re-emit as an allowed tag, so a half-open tag cannot survive.
- URLs are checked after HTML-unescaping and after removing whitespace / control characters
  (browsers ignore them inside schemes: "java\\tscript:"). Protocol-relative "//host" counts
  as remote. Relative URLs are never allowed for images (they hit the client's own origin).
- Pure and never raises on str input. Removed.detail holds at most the URL host, never the
  query string (that is where the exfiltrated data would be).

Tests: tests/test_canon.py (TestSanitize): markdown and reference images, allowlist host /
wildcard / prefix, data: images, entity-obfuscated and case-mangled HTML, on* and style
attributes, script/style/iframe/svg content, link rel=prefetch, meta refresh, javascript:
links, inert links, code blocks and spans untouched, unclosed tags, findings. tests/test_drawbridge.py
(OutboundTests): clean_outbound.
Not tested: CSS in allowed attributes (all style attributes are dropped instead), MathML.

Gotchas:
- "<" in prose comes out as "&lt;" (renders the same in Markdown); ">" is left alone so
  blockquotes survive. Indented (4-space) code blocks are not detected and get the HTML pass.
- clean_outbound keeps the text as it is when the sanitiser finds nothing active, so "a < b" is not turned into
  "a &lt; b" on its way out. Collapsing whitespace ruins indentation: pass whitespace=False for code.
- A bare URL is not an image and is not touched; clients that unfurl link previews should use
  links="inert".
"""
from __future__ import annotations

import html
import json
import re
from html.parser import HTMLParser
from typing import NamedTuple
from urllib.parse import urlsplit

try:
    from . import canon as _canon
    from .findings import Finding
except ImportError:  # run as a plain script
    from llmguard import canon as _canon
    from llmguard.findings import Finding

ALLOWED_TAGS = frozenset({"a", "b", "i", "em", "strong", "code", "pre", "p", "br", "hr", "ul", "ol", "li",
                          "blockquote", "h1", "h2", "h3", "h4", "h5", "h6", "table", "thead", "tbody",
                          "tfoot", "tr", "th", "td", "del", "s", "sup", "sub", "details", "summary",
                          "span", "div", "kbd", "img", "u", "mark", "small", "abbr", "dl", "dt", "dd"})
ALLOWED_ATTRS = {"a": {"href", "title"}, "img": {"src", "alt", "title", "width", "height"},
                 "td": {"align", "colspan", "rowspan"}, "th": {"align", "colspan", "rowspan"},
                 "ol": {"start"}, "abbr": {"title"}, "details": {"open"}}
DROP_CONTENT_TAGS = frozenset({"script", "style", "iframe", "object", "embed", "noscript", "template", "svg",
                               "math", "textarea", "title", "xmp", "noembed", "noframes", "frameset", "frame",
                               "applet", "select", "video", "audio", "picture", "canvas", "head"})
VOID_TAGS = frozenset({"br", "hr", "img", "meta", "link", "base", "input", "source", "track", "wbr",
                       "area", "col", "param", "keygen", "embed", "frame"})
SAFE_LINK_SCHEMES = ("http", "https", "mailto")
_DATA_IMAGE = re.compile(r"^data:image/(?:png|jpeg|jpg|gif|webp);base64,[A-Za-z0-9+/=]*$", re.I)

_SEVERITY = {"remote-image": "medium", "script": "medium", "event-handler": "medium", "dangerous-url": "medium",
             "prefetch": "medium", "meta": "medium", "embed": "medium", "style": "low", "tag": "info",
             "attribute": "info"}


class Removed(NamedTuple):
    kind: str
    detail: str


class Sanitized(NamedTuple):
    text: str
    removed: list

    @property
    def changed(self) -> bool:
        return bool(self.removed)


def _clean_url(url: str) -> str:
    u = html.unescape(url or "")
    return re.sub(r"[\x00-\x20\x7f-\x9f\u200b-\u200f\u2028\u2029\ufeff]", "", u)


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def url_allowed(url: str, allowlist) -> bool:
    """True when url is an http(s) URL matching an allowlist entry (host, *.suffix or URL prefix)."""
    u = _clean_url(url)
    if u.startswith("//"):
        u = "https:" + u
    try:
        parts = urlsplit(u)
    except ValueError:
        return False
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        return False
    host = parts.hostname.lower().rstrip(".")
    for entry in allowlist or ():
        e = str(entry).strip()
        if not e:
            continue
        if "://" in e:
            if u.lower().startswith(e.lower()):
                return True
            continue
        e = e.lower().rstrip(".")
        if e.startswith("*."):
            if host.endswith(e[1:]) and host != e[2:]:
                return True
        elif host == e:
            return True
    return False


def _link_ok(url: str) -> bool:
    u = _clean_url(url).lower()
    m = re.match(r"^([a-z][a-z0-9+.\-]*):", u)
    if not m:
        return True            # relative or fragment
    return m.group(1) in SAFE_LINK_SCHEMES


# ---------------------------------------------------------------- region split

_FENCE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})", re.M)
_AUTOLINK = re.compile(r"<(?:https?|mailto):[^\s<>\"']*>", re.I)


def _regions(text: str) -> list:
    """Split into (is_code, chunk) pieces: fenced blocks, inline code spans and autolinks are code."""
    out = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _FENCE.search(text, pos)
        start = m.start() if m else n
        if start > pos:
            out.extend(_inline_regions(text[pos:start]))
        if not m:
            break
        fence = m.group(1)
        line_end = text.find("\n", m.end())
        if line_end < 0:
            out.append((True, text[start:]))
            break
        close = re.compile(r"^[ ]{0,3}" + re.escape(fence[0]) + "{" + str(len(fence)) + r",}[ \t]*$", re.M)
        cm = close.search(text, line_end + 1)
        end = cm.end() if cm else n          # an unclosed fence runs to the end (as in CommonMark)
        out.append((True, text[start:end]))
        pos = end
    return out


def _inline_regions(text: str) -> list:
    out = []
    pos = 0
    pat = re.compile(r"(`+)(?:.|\n)*?(?<!`)\1(?!`)|" + _AUTOLINK.pattern, re.I)
    for m in pat.finditer(text):
        if m.start() > pos:
            out.append((False, text[pos:m.start()]))
        out.append((True, m.group(0)))
        pos = m.end()
    if pos < len(text):
        out.append((False, text[pos:]))
    return out


# ---------------------------------------------------------------- markdown images and links

def _match_bracket(s: str, i: int) -> int:
    """s[i] == '['; return index of the matching ']' or -1."""
    depth = 0
    j = i
    while j < len(s):
        c = s[j]
        if c == "\\":
            j += 2
            continue
        if c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return -1


def _match_paren(s: str, i: int) -> int:
    """s[i] == '('; return index of the matching ')' or -1."""
    depth = 0
    j = i
    while j < len(s):
        c = s[j]
        if c == "\\":
            j += 2
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j
        elif c == "\n" and j + 1 < len(s) and s[j + 1] == "\n":
            return -1
        j += 1
    return -1


def _dest(inner: str) -> str:
    inner = inner.strip()
    if inner.startswith("<"):
        end = inner.find(">")
        return inner[1:end] if end > 0 else inner[1:]
    return inner.split()[0] if inner.split() else ""


_REFDEF = re.compile(r"^[ ]{0,3}\[([^\]\n]+)\]:[ \t]*<?([^\s>]+)>?.*$", re.M)


class _Ctx:
    def __init__(self, allowlist, links: str, allow_data: bool):
        self.allowlist = tuple(allowlist or ())
        self.links = links
        self.allow_data = allow_data
        self.removed: list = []
        self.refs: dict[str, str] = {}

    def image_ok(self, url: str) -> bool:
        u = _clean_url(url)
        if self.allow_data and _DATA_IMAGE.match(u):
            return True
        return url_allowed(u, self.allowlist)

    def note_image(self, url: str) -> None:
        u = _clean_url(url)
        what = "data: URI" if u.lower().startswith("data:") else (_host_of("https:" + u if u.startswith("//") else u)
                                                                   or "relative URL")
        self.removed.append(Removed("remote-image", what))


def _md_pass(text: str, ctx: _Ctx) -> str:
    out = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        is_img = c == "!" and i + 1 < n and text[i + 1] == "["
        if c == "[" or is_img:
            b = i + 1 if is_img else i
            close = _match_bracket(text, b)
            if close < 0:
                out.append(c)
                i += 1
                continue
            label = text[b + 1:close]
            after = close + 1
            url = None
            end = after
            if after < n and text[after] == "(":
                pe = _match_paren(text, after)
                if pe > 0:
                    url = _dest(text[after + 1:pe])
                    end = pe + 1
            elif is_img:
                key = label
                end = after
                if after < n and text[after] == "[":
                    re_ = _match_bracket(text, after)
                    if re_ > 0:
                        key = text[after + 1:re_] or label
                        end = re_ + 1
                url = ctx.refs.get(" ".join(key.lower().split()))
                if url is None:
                    url = ""          # unresolved reference: treated as not allowed
            if url is None:
                # a plain [text] with no destination: recurse into the label, keep brackets
                out.append(c if not is_img else "![")
                i = b + 1
                continue
            if is_img:
                if ctx.image_ok(url):
                    out.append(text[i:end])
                else:
                    ctx.note_image(url)
                    alt = _md_pass(label, ctx).strip()
                    out.append(f"[image removed: {alt}]" if alt else "[image removed]")
                i = end
                continue
            inner = _md_pass(label, ctx)
            if not _link_ok(url):
                ctx.removed.append(Removed("dangerous-url", _clean_url(url).split(":", 1)[0].lower() + ":"))
                out.append(inner)
            elif ctx.links == "inert":
                out.append(f"{inner} (`{_clean_url(url).replace('`', '%60')}`)")
            else:
                out.append(f"[{inner}]{text[close + 1:end]}")
            i = end
            continue
        out.append(c)
        i += 1
    return "".join(out)


# ---------------------------------------------------------------- HTML pass

class _Html(HTMLParser):
    def __init__(self, ctx: _Ctx):
        super().__init__(convert_charrefs=False)
        self.ctx = ctx
        self.out: list[str] = []
        self.drop: list[str] = []          # stack of content-dropping tags we are inside

    def _attrs(self, tag: str, attrs) -> str | None:
        keep = []
        allowed = ALLOWED_ATTRS.get(tag, set())
        for k, v in attrs:
            k = (k or "").lower()
            v = v if v is not None else ""
            if k.startswith("on"):
                self.ctx.removed.append(Removed("event-handler", f"{tag} {k}"))
                continue
            if k == "style":
                self.ctx.removed.append(Removed("style", tag))
                continue
            if k in ("srcset", "ping", "background", "formaction", "action", "poster", "lowsrc", "dynsrc", "xmlns",
                     "xlink:href"):
                if k in ("srcset", "background", "poster", "lowsrc", "dynsrc"):
                    self.ctx.removed.append(Removed("remote-image", f"{tag} {k}"))
                else:
                    self.ctx.removed.append(Removed("attribute", f"{tag} {k}"))
                continue
            if k not in allowed:
                continue
            if tag == "img" and k == "src":
                if not self.ctx.image_ok(v):
                    self.ctx.note_image(v)
                    return None
            if tag == "a" and k == "href" and not _link_ok(v):
                self.ctx.removed.append(Removed("dangerous-url", _clean_url(v).split(":", 1)[0].lower() + ":"))
                continue
            keep.append(f' {k}="{html.escape(v, quote=True)}"')
        if tag == "img" and not any(a.startswith(" src=") for a in keep):
            return None
        return "".join(keep)

    def _start(self, tag: str, attrs, selfclose: bool) -> None:
        tag = tag.lower()
        if self.drop:
            if tag in DROP_CONTENT_TAGS and tag not in VOID_TAGS and not selfclose:
                self.drop.append(tag)
            return
        if tag in DROP_CONTENT_TAGS:
            kind = "script" if tag in ("script", "noscript") else "style" if tag == "style" else "embed"
            if tag in ("video", "audio", "picture"):
                kind = "remote-image"
            self.ctx.removed.append(Removed(kind, tag))
            if tag not in VOID_TAGS and not selfclose:
                self.drop.append(tag)
            return
        if tag in ("link", "meta", "base"):
            rel = " ".join((v or "") for k, v in attrs if (k or "").lower() in ("rel", "http-equiv")).lower()
            self.ctx.removed.append(Removed("prefetch" if tag == "link" else "meta", f"{tag} {rel}".strip()))
            return
        if tag == "source":
            self.ctx.removed.append(Removed("remote-image", tag))
            return
        if tag not in ALLOWED_TAGS:
            self.ctx.removed.append(Removed("tag", tag))
            return
        a = self._attrs(tag, attrs)
        if a is None:
            alt = next((v for k, v in attrs if (k or "").lower() == "alt" and v), "")
            self.out.append(f"[image removed: {html.escape(alt)}]" if alt else "[image removed]")
            return
        self.out.append(f"<{tag}{a}{' /' if selfclose and tag in VOID_TAGS else ''}>")

    def handle_starttag(self, tag, attrs):
        self._start(tag, attrs, False)

    def handle_startendtag(self, tag, attrs):
        self._start(tag, attrs, True)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if self.drop:
            if tag == self.drop[-1]:
                self.drop.pop()
            return
        if tag in ALLOWED_TAGS and tag not in VOID_TAGS:
            self.out.append(f"</{tag}>")

    def handle_data(self, data):
        if not self.drop:
            self.out.append(data.replace("<", "&lt;"))

    def handle_entityref(self, name):
        if not self.drop:
            self.out.append(f"&{name};" if re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,31}", name) else f"&amp;{name}")

    def handle_charref(self, name):
        if not self.drop:
            self.out.append(f"&#{name};" if re.fullmatch(r"[xX][0-9a-fA-F]{1,6}|[0-9]{1,7}", name) else f"&amp;#{name}")

    def handle_comment(self, data):
        pass

    def handle_decl(self, decl):
        pass

    def handle_pi(self, data):
        pass

    def unknown_decl(self, data):
        pass


def _html_pass(text: str, ctx: _Ctx) -> str:
    p = _Html(ctx)
    try:
        p.feed(text)
        p.close()
    except Exception:  # malformed beyond repair: fall back to escaping every "<"
        return text.replace("<", "&lt;")
    out = "".join(p.out)
    rest = p.rawdata if hasattr(p, "rawdata") else ""
    if rest and not p.drop:
        out += rest.replace("<", "&lt;")
    return out


# ---------------------------------------------------------------- public API

def sanitize_markdown(text, image_allowlist=(), links: str = "keep", allow_data_images: bool = False,
                      canonicalise: bool = False) -> Sanitized:
    """Return Markdown/HTML that a client can render without fetching anything off-allowlist."""
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    if links not in ("keep", "inert"):
        raise ValueError("links must be 'keep' or 'inert'")
    ctx = _Ctx(image_allowlist, links, allow_data_images)
    pre: list = []
    if canonicalise:
        c = _canon.canonicalise(text, whitespace=False, json_keys=False)
        text = c.text
        pre = [Removed(f"canon.{s.kind}", str(s.count)) for s in c.stripped if s.kind in _canon.SUSPICIOUS_KINDS]
    try:
        regions = _regions(text)
        prose = "\n".join(chunk for is_code, chunk in regions if not is_code)
        for m in _REFDEF.finditer(prose):
            ctx.refs.setdefault(" ".join(m.group(1).lower().split()), m.group(2))
        out = []
        for is_code, chunk in regions:
            if is_code:
                out.append(chunk)
            else:
                out.append(_html_pass(_md_pass(chunk, ctx), ctx))
        result = "".join(out)
    except Exception:  # pragma: no cover - never let a sanitiser bug pass raw HTML through
        result = html.escape(text, quote=False)
        ctx.removed.append(Removed("tag", "sanitiser error: output fully escaped"))
    return Sanitized(result, pre + ctx.removed)


_ACTIVE = frozenset({"remote-image", "script", "event-handler", "dangerous-url", "prefetch", "meta", "embed"})


class Outbound(NamedTuple):
    value: object
    changed: bool


def clean_outbound(value, image_allowlist=(), whitespace: bool = True, markdown: bool = True) -> Outbound:
    """The form in which text or JSON may leave the machine. Text that is JSON is cleaned as JSON, keys sorted."""
    def text(s: str) -> str:
        s = _canon.canonicalise(s, whitespace=whitespace, json_keys=False).text
        if markdown:
            r = sanitize_markdown(s, image_allowlist)
            if any(x.kind in _ACTIVE for x in r.removed):
                return r.text
        return s

    def walk(v, level: int = 0):
        if level > 64:
            raise ValueError("nested too deeply to clean")
        if isinstance(v, str):
            return whole(v, level)
        if isinstance(v, list):
            return [walk(x, level + 1) for x in v]
        if isinstance(v, dict):
            return dict(sorted((text(str(k)), walk(x, level + 1)) for k, x in v.items()))
        return v

    def whole(s: str, level: int = 0) -> str:
        if s.lstrip()[:1] in ("{", "["):
            try:
                obj = json.loads(s)
            except (ValueError, RecursionError):
                obj = None
            if isinstance(obj, (dict, list)):
                return json.dumps(walk(obj, level + 1), ensure_ascii=False, separators=(",", ":"))
        return text(s)

    out = walk(value)
    same = json.dumps(out, default=str) == json.dumps(value, default=str)      # key order counts as a change
    return Outbound(out, not same)


def findings(removed, where: str) -> list:
    """One Finding per removal kind (count in the message); info-level kinds are skipped."""
    by: dict[str, list] = {}
    for r in removed:
        by.setdefault(r.kind, []).append(r.detail)
    out = []
    for kind, details in sorted(by.items()):
        if kind.startswith("canon."):
            sev = _canon._SEVERITY.get(kind[6:], "medium")
        else:
            sev = _SEVERITY.get(kind, "low")
        if sev == "info":
            continue
        uniq = sorted(set(d for d in details if d))[:5]
        out.append(Finding(sev, kind if kind.startswith("canon.") else f"sanitize.{kind}", where,
                           f"{len(details)} {kind} item(s) removed from model output"
                           + (f" ({', '.join(uniq)})" if uniq else ""),
                           detail=f"kind {kind}"))
    return out
