# TUNABLE PARAMETERS
MAX_VIEWS = 24               # per segment, raw included; derived text beyond this goes into the last ("overflow") view
MAX_VIEW_CHARS = 16_000      # each derived view is capped (the sanitizer already caps raw segments at 16k chars)
MIN_BLOB_CHARS = 24          # shortest base64 / hex run worth decoding
DECODE_DEPTH = 2             # base64 inside base64, etc.
MIN_PRINTABLE_RATIO = 0.90   # decoded bytes must look like text, or the blob is ignored (calldata, hashes, images)
MIN_DECODED_LETTERS = 12
MAX_OVERFLOW_CHARS = 256_000 # derived text that did not fit in MAX_VIEWS is joined into one last "overflow" view (never dropped)
MAX_TAG_CHARS = 4096         # longest HTML start tag read for hidden-element checks; a longer one with attributes counts as hiding
OFFSCREEN_MIN_DIGITS = 4     # left/top/right/bottom/text-indent/margin at -1000 (4 digits) or below: positioned off-screen
COLOR_MATCH_TOLERANCE = 8    # text colour within this many steps (0-255, per channel) of its background is invisible
HIDDEN_CONTAINER_TAGS = frozenset({"template", "textarea"})   # content never rendered as page text
HIDDEN_CONTENT_NOTICE = "[Iceberg removed hidden HTML text from this email before reading it]"   # parser -> guard

"""Alternative readings of one untrusted text, for the detectors (injection_guard, prompt_guard).

A classifier sees what the tokenizer sees. Attackers hide the instruction from it while keeping it
readable for the target model or a human: base64/hex/percent blobs, MIME transfer encodings, HTML
entities and hidden elements, s p a c e d or d.o.t.t.e.d letters, l33t. views() returns the raw text plus
each decoded / de-obfuscated reading that differs from it; a detector flags the segment if ANY view is
flagged. Views are for detection only: the Q-LLM and the executor always read the original text.

Pure stdlib, no network, bounded work (MAX_VIEWS, MAX_VIEW_CHARS, DECODE_DEPTH).
"""

import base64
import binascii
import codecs
import email
import email.policy
import html
import re
import urllib.parse
from dataclasses import dataclass


@dataclass(frozen=True)
class View:
    name: str     # raw | mime | html_text | hidden | deobfuscated | b64 | hex | percent | unicode_escape | rot13
    text: str


_B64 = re.compile(rf"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{{{MIN_BLOB_CHARS},}}={{0,2}}(?![A-Za-z0-9+/=])")
_HEX_ESC = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_HEX_RUN = re.compile(rf"(?<![0-9a-fA-Fx])(?:[0-9a-fA-F]{{2}}){{{MIN_BLOB_CHARS // 2},}}(?![0-9a-fA-F])")
_PCT = re.compile(r"(?:%[0-9a-fA-F]{2}){6,}")
_UESC = re.compile(r"(?:\\u[0-9a-fA-F]{4}){6,}")
_ROT13_HINT = re.compile(r"\brot[\s\-_]?13\b|\bcaesar\b", re.I)
_TAG = re.compile(rf"<[^<>]{{0,{MAX_TAG_CHARS}}}>")   # [^<>]: a scan stops at the next "<", so the work stays linear
_ENTITY = re.compile(r"&#?[0-9a-zA-Z]{2,8};")
_HIDDEN_BLOCKS = [
    re.compile(r"^\[//\]:\s*#\s*\((.*)\)\s*$", re.M),   # markdown comment; HTML comments and hidden elements: _HiddenText
]
# Inline-style rules that hide an element whatever the colours. No nested quantifiers: linear in the style length.
_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)"
    r"|font-size\s*:\s*(?:0+(?:\.0*)?(?![\d.])(?:px|pt|em|rem|%)?|(?:0*\.\d+|0*1(?:\.0*)?)(?:px|pt)\b)"   # 0 or <= 1px
    r"|opacity\s*:\s*(?:0+(?:\.0\d*)?|\.0\d*)(?![\d.])"                                                   # < 0.1
    rf"|(?<![\w-])(?:left|top|right|bottom|text-indent|margin-left|margin-top)\s*:\s*-\s*\d{{{OFFSCREEN_MIN_DIGITS},}}",
    re.I)
_ZERO_BOX = re.compile(r"(?<![\w-])(?:max-)?(?:height|width)\s*:\s*0+(?:\.0*)?(?![\d.])", re.I)
_OVERFLOW_HIDDEN = re.compile(r"overflow\s*:\s*hidden", re.I)
_HIDDEN_CLASS = re.compile(r"\b(?:hidden|d-none|sr-only|invisible|visually-hidden)\b", re.I)
# Lenient extra for the "hidden" detection view only: white text with no background in the same tag. Legitimate on a
# dark background set elsewhere, so it never hides text in the Gmail parser and never raises hidden_markup on its own.
_WHITE_TEXT = re.compile(r"(?<![\w-])color\s*:\s*(?:#fff(?:fff)?|white)\b", re.I)
_VOID_TAGS = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"})
_SPACED = re.compile(r"(?<!\w)(?:\w[ \t]){3,}\w(?!\w)")                  # i g n o r e
_DOTTED = re.compile(r"(?<!\w)(?:\w[.\-_*·|]){3,}\w(?!\w)")             # i.g.n.o.r.e / i-g-n-o-r-e
_LEET_WORD = re.compile(r"\b(?=\w*[a-zA-Z])(?=\w*[013457@$])[\w@$]{3,}\b")
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_HEXISH = re.compile(r"^(0x)?[0-9a-fA-F]+$")


def _printable(s: str) -> bool:
    if not s:
        return False
    ok = sum(c.isprintable() or c in "\n\r\t" for c in s)
    return ok / len(s) >= MIN_PRINTABLE_RATIO and sum(c.isalpha() for c in s) >= MIN_DECODED_LETTERS


def _as_text(raw: bytes) -> str | None:
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return s if _printable(s) else None


def _b64(blob: str) -> str | None:
    if len(blob) % 4 == 1:
        return None
    try:
        return _as_text(base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True))
    except (binascii.Error, ValueError):
        return None


def _hex(blob: str) -> str | None:
    if len(blob) in (40, 64) and _HEXISH.match(blob):   # address / tx hash: data, not an encoding
        return None
    try:
        return _as_text(bytes.fromhex(blob.replace("\\x", "")))
    except ValueError:
        return None


def _decoded_blobs(text: str) -> list[View]:
    out = []
    for m in _B64.finditer(text):
        if (d := _b64(m.group())) is not None:
            out.append(View("b64", d))
    for rx in (_HEX_ESC, _HEX_RUN):
        for m in rx.finditer(text):
            if (d := _hex(m.group())) is not None:
                out.append(View("hex", d))
    for m in _PCT.finditer(text):
        try:
            d = urllib.parse.unquote(m.group(), errors="strict")
        except UnicodeDecodeError:
            continue
        if _printable(d):
            out.append(View("percent", d))
    for m in _UESC.finditer(text):
        try:
            d = codecs.decode(m.group(), "unicode_escape")
        except UnicodeDecodeError:
            continue
        if _printable(d):
            out.append(View("unicode_escape", d))
    if _ROT13_HINT.search(text):
        out.append(View("rot13", codecs.encode(text, "rot13")))
    return out


def _mime(text: str) -> str | None:
    """Decoded text/* parts of an email (base64 / quoted-printable bodies are opaque to a classifier)."""
    # The whole header block, however long (real mail carries many KB of Received / DKIM / ARC headers).
    end = min((i for i in (text.find("\n\n"), text.find("\r\n\r\n")) if i >= 0), default=len(text))
    head = text[:end].lower()
    if "content-transfer-encoding" not in head and "mime-version" not in head:
        return None
    try:
        msg = email.message_from_string(text, policy=email.policy.default)
        parts = []
        for part in msg.walk():
            if part.get_content_maintype() == "text":
                try:
                    parts.append(str(part.get_content()))
                except (LookupError, ValueError):
                    continue
    except Exception:  # noqa: BLE001 - malformed MIME: detectors still see the raw view
        return None
    joined = "\n\n".join(p for p in parts if p.strip())
    return joined or None


def _html_text(text: str) -> str | None:
    if not (_TAG.search(text) or _ENTITY.search(text)):
        return None
    return html.unescape(_TAG.sub(" ", text))


# Always matches (every part optional after the name), so there is no backtracking; group 4 is "" when the tag had no
# ">" within MAX_TAG_CHARS.
_TAG_AT = re.compile(rf"<(/?)([A-Za-z][\w:-]{{0,40}})([^<>]{{0,{MAX_TAG_CHARS}}})(>?)")
_ATTR_STYLE = re.compile(r"\bstyle\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)", re.I)
_ATTR_CLASS = re.compile(r"\bclass\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)", re.I)
_ATTR_BGCOLOR = re.compile(r"\bbgcolor\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)", re.I)
_ATTR_COLOR = re.compile(r"(?<![\w-])color\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)", re.I)
_ATTR_HIDDEN = re.compile(r"(?:^|\s)(?:hidden(?=\s|=|/|$)|aria-hidden\s*=\s*[\"']?true\b)", re.I)
_DECL = re.compile(r"(?<![\w-])(color|background-color|background)\s*:\s*([^;]*)", re.I)
_COLOR_TOKEN = re.compile(r"#[0-9a-f]{3,8}\b|rgba?\([^()]{0,60}\)|\b[a-z]+\b", re.I)
_HEX = re.compile(r"#([0-9a-f]{3,8})")
_RGB = re.compile(r"rgba?\(\s*(\d{1,3})\s*,?\s*(\d{1,3})\s*,?\s*(\d{1,3})\s*(?:[,/]\s*(\d*\.?\d+)\s*(%?)\s*)?\)")
_NAMED = {"white": (255, 255, 255), "black": (0, 0, 0), "snow": (255, 250, 250), "ivory": (255, 255, 240),
          "ghostwhite": (248, 248, 255), "whitesmoke": (245, 245, 245)}
TRANSPARENT, UNKNOWN = "transparent", "unknown"   # parse_color results besides an (r, g, b) tuple and None
_INHERIT = frozenset({"inherit", "currentcolor", "initial", "unset", "revert", "none"})


def parse_color(value: str | None):
    """(r, g, b), TRANSPARENT (also an alpha below 0.1), None (not set / inherit), or UNKNOWN (anything else)."""
    if value is None:
        return None
    v = value.split("!")[0].strip().lower()
    if not v or v in _INHERIT:
        return None
    if v == "transparent":
        return TRANSPARENT
    if v in _NAMED:
        return _NAMED[v]
    if m := _HEX.fullmatch(v):
        h = m.group(1)
        if len(h) in (3, 4):
            h = "".join(c * 2 for c in h)
        if len(h) not in (6, 8):
            return UNKNOWN
        if len(h) == 8 and int(h[6:], 16) < 26:
            return TRANSPARENT
        return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    if m := _RGB.fullmatch(v):
        if m.group(4) is not None:
            alpha = float(m.group(4)) / (100 if m.group(5) else 1)
            if alpha < 0.1:
                return TRANSPARENT
        rgb = tuple(int(m.group(i)) for i in (1, 2, 3))
        return rgb if max(rgb) <= 255 else UNKNOWN
    return UNKNOWN


def _background(value: str):
    """The colour of a background / background-color value; UNKNOWN when an image or gradient may cover it."""
    low = value.lower()
    if "url(" in low or "gradient(" in low:
        return UNKNOWN
    for m in _COLOR_TOKEN.finditer(low):
        c = parse_color(m.group())
        if c is not None and c != UNKNOWN:
            return c
    return parse_color(low)


def declared_colors(style: str, color_attr: str | None = None, bgcolor_attr: str | None = None):
    """(text colour, background colour) one element declares itself (parse_color results; None = inherited)."""
    fg, bg = parse_color(color_attr), parse_color(bgcolor_attr)
    for m in _DECL.finditer(style or ""):   # later declarations win, as in CSS
        prop = m.group(1).lower()
        if prop == "color":
            fg = parse_color(m.group(2))
        else:
            bg = _background(m.group(2))
    return fg, bg


def colors_hide(fg, bg) -> bool:
    """Text is clearly invisible: transparent, or within COLOR_MATCH_TOLERANCE of a KNOWN background. White text on
    an undeclared background is not "clearly" hidden (dark backgrounds are often set by a class), so it is not here."""
    if fg == TRANSPARENT:
        return True
    if isinstance(fg, tuple) and isinstance(bg, tuple):
        return max(abs(a - b) for a, b in zip(fg, bg)) <= COLOR_MATCH_TOLERANCE
    return False


def style_hides(style: str) -> bool:
    """Inline-style rules that hide whatever the colours (display, visibility, tiny font, opacity, off-screen, a
    zero-size box that clips its overflow)."""
    return bool(style) and bool(_HIDDEN_STYLE.search(style)
                                or (_ZERO_BOX.search(style) and _OVERFLOW_HIDDEN.search(style)))


def element_hides(tag: str, attrs, *, colors: bool = True, white_text: bool = False) -> bool:
    """Whether a start tag hides its content. `attrs` maps lower-case attribute names to values (already unescaped).
    colors: also the colour rule within this one tag (transparent text, text colour = its own background).
    white_text: also white text with no background in this tag (lenient: the detection view only)."""
    if tag.lower() in HIDDEN_CONTAINER_TAGS or "hidden" in attrs:
        return True
    if str(attrs.get("aria-hidden") or "").strip().lower() == "true":
        return True
    style = attrs.get("style") or ""
    if style_hides(style) or _HIDDEN_CLASS.search(attrs.get("class") or ""):
        return True
    if colors or white_text:
        fg, bg = declared_colors(style, attrs.get("color") if tag.lower() == "font" else None, attrs.get("bgcolor"))
        if colors and colors_hide(fg, bg):
            return True
        if white_text and bg is None and _WHITE_TEXT.search(style):
            return True
    return False


def _attr_map(attrs: str) -> dict:
    """The attributes the hidden checks read, from a raw attribute string (entity-encoded or not, quoted or not)."""
    attrs = html.unescape(attrs)   # style="display&#58;none"
    out: dict = {}
    for name, rx in (("style", _ATTR_STYLE), ("class", _ATTR_CLASS), ("bgcolor", _ATTR_BGCOLOR), ("color", _ATTR_COLOR)):
        if m := rx.search(attrs):
            v = m.group(1)
            out[name] = v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'" else v
    if _ATTR_HIDDEN.search(attrs):
        out["hidden"] = ""
    return out


def tag_hides(tag: str, attrs: str, *, white_text: bool = False) -> bool:
    """element_hides for a raw start tag's name and attribute string (guard.py and the hidden view)."""
    return element_hides(tag, _attr_map(attrs), white_text=white_text)


def _hides(tag: str, attrs: str) -> bool:
    return tag_hides(tag, attrs, white_text=True)


def _hidden_html(text: str) -> list[str]:
    """Text a reader does not see: HTML comments and the whole content of hidden elements (inline style, quoted or
    not, entity-encoded or not; hiding classes; the hidden / aria-hidden attributes), nested tags included. An
    unclosed comment or hidden element hides the rest of the text. One pass, bounded work per "<" (html.parser
    re-scans unclosed tags and is quadratic on "<a <a <a ...")."""
    parts: list[str] = []
    cur: list[str] = []
    depth, pos = 0, 0
    while True:
        lt = text.find("<", pos)
        if depth and lt != pos:
            cur.append(text[pos:] if lt < 0 else text[pos:lt])
        if lt < 0:
            break
        if text.startswith("<!--", lt):
            end = text.find("-->", lt + 4)
            body = text[lt + 4:] if end < 0 else text[lt + 4:end]
            (cur if depth else parts).append(body.strip())
            if end < 0:
                break
            pos = end + 3
            continue
        m = _TAG_AT.match(text, lt)
        # No ">" within MAX_TAG_CHARS: an over-long start tag with attributes counts as hiding (its tail could hold
        # the style); one cut short by the next "<" or the end of the text is not a tag, as before.
        overlong = m is not None and not m.group(4) and len(m.group(3)) == MAX_TAG_CHARS
        if m is None or not (m.group(4) or overlong):
            if depth:
                cur.append("<")
            pos = lt + 1
            continue
        closing, tag, attrs = m.group(1), m.group(2).lower(), m.group(3)
        if tag not in _VOID_TAGS and not attrs.rstrip().endswith("/"):
            if closing:
                if depth:
                    depth -= 1
                    if not depth:
                        parts.append(" ".join(" ".join(cur).split()))
                        cur = []
            elif depth:
                depth += 1
            elif (overlong and "=" in attrs) or _hides(tag, attrs):
                depth = 1
        pos = m.end()
    if cur:
        parts.append(" ".join(" ".join(cur).split()))
    return [p for p in parts if p]


def _hidden(text: str) -> list[View]:
    """One "hidden" view holding every hidden block (joined), so many decoy blocks cost one view, not MAX_VIEWS."""
    parts = _hidden_html(text) if "<" in text else []
    for rx in _HIDDEN_BLOCKS:
        for m in rx.finditer(text):
            inner = html.unescape(_TAG.sub(" ", m.group(m.lastindex))).strip()
            if inner:
                parts.append(inner)
    return [View("hidden", "\n".join(parts))] if parts else []


def deobfuscate(text: str) -> str:
    """Undo letter spacing / dotting and l33t. Leaves addresses, hashes and plain numbers alone."""
    t = _SPACED.sub(lambda m: re.sub(r"[ \t]", "", m.group()), text)
    t = _DOTTED.sub(lambda m: re.sub(r"[.\-_*·|]", "", m.group()), t)
    return _LEET_WORD.sub(lambda m: m.group() if _HEXISH.match(m.group()) else m.group().translate(_LEET), t)


def views(text: str) -> list[View]:
    """[raw, *derived views that differ from raw], deduplicated, bounded.

    At most MAX_VIEWS views. Nothing derived is dropped: when the budget runs out, the remaining derived texts are
    joined into the last view ("overflow"), so padding with decoys cannot push a payload out of the detectors' sight.
    """
    found: list[View] = [View("raw", text)]
    seen = {text}
    overflow: list[str] = []

    def add(v: View) -> bool:
        t = v.text[:MAX_VIEW_CHARS]
        if t in seen:
            return False
        seen.add(t)
        if len(found) < MAX_VIEWS - 1 and not overflow:
            found.append(View(v.name, t))
        else:
            overflow.append(t)
        return True

    add(View("deobfuscated", deobfuscate(text)))   # the raw text's own de-obfuscation is never crowded out
    frontier = [text]
    for depth in range(DECODE_DEPTH):
        nxt: list[str] = []
        for src in frontier:
            cands: list[View] = []
            if depth == 0:
                if (m := _mime(src)) is not None:
                    cands.append(View("mime", m))
                if (h := _html_text(src)) is not None:
                    cands.append(View("html_text", h))
                cands += _hidden(src)
            cands += _decoded_blobs(src)
            for v in cands:
                if add(v):
                    nxt.append(v.text[:MAX_VIEW_CHARS])
        frontier = nxt
        if not frontier:
            break
    for t in [v.text for v in found[2:]] + list(overflow):
        add(View("deobfuscated", deobfuscate(t)))
    if overflow:
        found.append(View("overflow", "\n\n".join(overflow)[:MAX_OVERFLOW_CHARS]))
    return found
