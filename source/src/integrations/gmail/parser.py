# TUNABLE PARAMETERS
MAX_EMAIL_BODY_CHARS = 4000
ADDRESS_PATTERN = r"\b0x[a-fA-F0-9]{40}\b"
ENS_PATTERN = r"\b[a-zA-Z0-9][-a-zA-Z0-9]{0,62}\.eth\b"

"""Deterministic email parsing, HTML stripping, and candidate Ethereum address extraction."""

import base64
import email
import email.message
import html
from html.parser import HTMLParser
import re
from dataclasses import dataclass
from typing import Any

from Crypto.Hash import keccak

from core import Address, parse_address
from security import views as _views
from security.views import HIDDEN_CONTENT_NOTICE


_BLOCK_START = frozenset({"p", "br", "div", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6"})
_BLOCK_END = frozenset({"p", "div", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6"})
_VOID = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
                   "track", "wbr"})
# A start tag of one of these closes an open <p> (HTML parsing rules): text after it is no longer inside that <p>.
_CLOSES_P = frozenset({"address", "article", "aside", "blockquote", "center", "details", "dialog", "dir", "div", "dl",
                       "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6",
                       "header", "hgroup", "hr", "main", "menu", "nav", "ol", "p", "pre", "section", "table", "ul"})
_P_SCOPE = frozenset({"table", "td", "th", "caption", "button", "html", "template", "object", "marquee", "applet"})
# Formatting elements a browser re-opens after an implied or misnested close ("reconstruct the active formatting
# elements"): popping a hidden <font>/<b> early would show text the browser still hides, so they are re-opened here too.
_FORMATTING = frozenset({"a", "b", "big", "code", "em", "font", "i", "nobr", "s", "small", "strike", "strong", "tt", "u"})
_STYLE_BLOCK = re.compile(r"<style\b", re.I)


@dataclass
class _Open:
    tag: str
    hidden: bool        # this element or an ancestor hides its content (style, class, hidden attr, template, ...)
    fg: Any             # effective text colour (security.views.parse_color result)
    bg: Any             # effective background colour
    attrs: dict


class _HTMLTextExtractor(HTMLParser):
    """Visible text of an HTML body. Text a reader does not see (security.views.element_hides: display:none,
    visibility:hidden, opacity < 0.1, font-size 0 / <= 1px, off-screen offsets, hiding classes, the hidden and
    aria-hidden attributes, <template>, <textarea>; and text whose colour matches its background) is dropped, and
    `hidden_text` records that some was there, so the caller can tell the screening layer instead of merging it.

    Colours: the background is the nearest declared one (style background / background-color, bgcolor). With no
    declared background and no <style> block in the message, the reader's default (white page, black text) is assumed;
    with a <style> block, classes may set colours this parser cannot see, so an undeclared colour stays unknown and
    white text is NOT treated as hidden (white on a dark banner is ordinary email design)."""

    def __init__(self, default_colors: bool = True) -> None:
        super().__init__(convert_charrefs=True)
        self._pieces: list[str] = []
        self._ignored_tags: set[str] = {"script", "style", "noscript", "svg"}
        self._ignore_depth = 0
        self._stack: list[_Open] = []
        self._default_fg = (0, 0, 0) if default_colors else None
        self._default_bg = (255, 255, 255) if default_colors else None
        self.hidden_text = False

    def _pop_to(self, index: int) -> None:
        """Close the element at `index` and everything opened inside it; formatting elements inside stay open."""
        reopen = [e for e in self._stack[index + 1:] if e.tag in _FORMATTING]
        del self._stack[index:]
        for e in reopen:
            self._push(e.tag, e.attrs)

    def _push(self, tag: str, attrs: dict) -> None:
        parent = self._stack[-1] if self._stack else None
        fg, bg = _views.declared_colors(attrs.get("style") or "", attrs.get("color") if tag == "font" else None,
                                        attrs.get("bgcolor"))
        eff_fg = fg if fg is not None else (parent.fg if parent else self._default_fg)
        eff_bg = bg if bg not in (None, _views.TRANSPARENT) else (parent.bg if parent else self._default_bg)
        hidden = (parent is not None and parent.hidden) or _views.element_hides(tag, attrs, colors=False)
        self._stack.append(_Open(tag, hidden, eff_fg, eff_bg, attrs))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in self._ignored_tags:
            self._ignore_depth += 1
            return
        if tag in _BLOCK_START:
            self._pieces.append("\n")
        if tag in _CLOSES_P:
            for i in range(len(self._stack) - 1, -1, -1):
                if self._stack[i].tag == "p":
                    self._pop_to(i)
                    break
                if self._stack[i].tag in _P_SCOPE:
                    break
        if tag in _VOID:
            return
        amap: dict = {}
        for k, v in attrs:
            amap.setdefault(k.lower(), v or "")   # a repeated attribute: the first one counts, as in a browser
        self._push(tag, amap)
        if tag == "textarea":
            self.set_cdata_mode(tag)   # raw text up to </textarea>, as a browser reads it

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in self._ignored_tags:
            if self._ignore_depth > 0:
                self._ignore_depth -= 1
            return
        if tag in _BLOCK_END:
            self._pieces.append("\n")
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i].tag == tag:
                self._pop_to(i)
                break

    def handle_data(self, data: str) -> None:
        if self._ignore_depth:
            return
        top = self._stack[-1] if self._stack else None
        if top is not None and (top.hidden or _views.colors_hide(top.fg, top.bg)):
            if any(c.isalnum() for c in data):   # spacer padding (&nbsp; &zwnj;) alone is not worth a notice
                self.hidden_text = True
            return
        self._pieces.append(data)

    def get_text(self) -> str:
        raw_text = "".join(self._pieces)
        # Normalize whitespace while preserving paragraphs
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in raw_text.splitlines()]
        cleaned = "\n".join(line for line in lines if line)
        return _normalize_benign_whitespace(html.unescape(cleaned)).strip()


def _normalize_benign_whitespace(text: str) -> str:
    """Normalize benign email/HTML whitespace (NBSP and CRLF/CR) without stripping adversarial Unicode."""
    return text.replace("\r\n", "\n").replace("\r", "\n").replace("\xa0", " ")


def html_to_text(html_content: str) -> tuple[str, bool]:
    """(visible plain text, whether hidden text was dropped). Scripts, styles and comments go silently, as before;
    hidden elements go too, but are reported so the email can carry HIDDEN_CONTENT_NOTICE to the screening layer."""
    if not html_content:
        return "", False
    parser = _HTMLTextExtractor(default_colors=_STYLE_BLOCK.search(html_content) is None)
    parser.feed(html_content)
    parser.close()
    return parser.get_text(), parser.hidden_text


def strip_html(html_content: str) -> str:
    """Strips all HTML/CSS/scripts and hidden elements from the input text and returns the visible plain text."""
    return html_to_text(html_content)[0]


def to_checksum_address(hex_addr: str) -> str:
    """Convert a 0x hex address into EIP-55 checksum format."""
    clean = hex_addr.lower().replace("0x", "")
    k = keccak.new(digest_bits=256)
    k.update(clean.encode("ascii"))
    h = k.hexdigest()
    out = ["0x"]
    for i, ch in enumerate(clean):
        if ch in "0123456789":
            out.append(ch)
        else:
            out.append(ch.upper() if int(h[i], 16) >= 8 else ch.lower())
    return "".join(out)


def is_valid_eip55(addr_str: str) -> bool:
    """Validate address format and EIP-55 checksum if mixed case."""
    if not re.fullmatch(ADDRESS_PATTERN, addr_str):
        return False
    hex_part = addr_str[2:]
    if hex_part.islower() or hex_part.isupper():
        return True
    return addr_str == to_checksum_address(addr_str)


_HEADER_LINE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*:[ \t]")


def _raw_mime_body(text: str) -> str | None:
    """The decoded body when `text` is a whole raw email (an attached .eml), else None. Headers (X-* decoys),
    HTML comments and base64 / quoted-printable transfer encodings are handled as in parse_email_message."""
    if not _HEADER_LINE.match(text):
        return None
    end = min((i for i in (text.find("\n\n"), text.find("\r\n\r\n")) if i >= 0), default=-1)
    if end < 0:
        return None
    head = text[:end].lower()
    if "mime-version:" not in head and "content-type:" not in head and "content-transfer-encoding:" not in head:
        return None
    try:
        return _extract_body_from_mime(email.message_from_string(text))[0]
    except Exception:  # noqa: BLE001 - malformed MIME: fall back to scanning the text as it is
        return None


def extract_candidate_addresses(text: str, *, decode_mime: bool = True) -> list[str]:
    """Deterministically extracts candidate Ethereum addresses and .eth names via regex.

    Candidate addresses are returned in order of appearance, de-duplicated and validated. A raw email (an attached
    .eml) is decoded first, so candidates come from the body a reader sees, not from headers or hidden markup.
    """
    body = _raw_mime_body(text) if decode_mime and isinstance(text, str) else None
    if body is not None:
        text = body
    candidates: list[str] = []
    seen: set[str] = set()

    for match in re.finditer(ADDRESS_PATTERN, text):
        raw = match.group(0)
        if is_valid_eip55(raw):
            try:
                parsed = str(parse_address(raw))
                checksummed = to_checksum_address(parsed)
                if parsed not in seen:
                    seen.add(parsed)
                    candidates.append(checksummed)
            except Exception:
                continue

    for match in re.finditer(ENS_PATTERN, text, re.IGNORECASE):
        ens = match.group(0).lower()
        if ens not in seen:
            seen.add(ens)
            candidates.append(ens)

    return candidates


@dataclass(frozen=True)
class EmailMessage:
    email_id: str
    sender: str
    subject: str
    date: str
    snippet: str
    body: str
    candidate_addresses: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "email_id": self.email_id,
            "sender": self.sender,
            "subject": self.subject,
            "date": self.date,
            "snippet": self.snippet,
            "body": self.body,
            "candidate_addresses": list(self.candidate_addresses),
        }


def _extract_body_from_mime(msg: email.message.Message) -> tuple[str, bool]:
    """Extract plain text or converted HTML body from a standard MIME message: (text, hidden HTML text dropped)."""
    plain_parts: list[str] = []
    html_parts: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            cdisp = str(part.get("Content-Disposition", ""))
            if "attachment" in cdisp.lower():
                continue
            payload = part.get_payload(decode=True)
            if payload is None:
                continue
            charset = part.get_content_charset() or "utf-8"
            try:
                decoded = payload.decode(charset, errors="replace")
            except Exception:
                decoded = payload.decode("utf-8", errors="replace")

            if ctype == "text/plain":
                plain_parts.append(decoded)
            elif ctype == "text/html":
                html_parts.append(decoded)
    else:
        payload = msg.get_payload(decode=True)
        if payload is not None:
            charset = msg.get_content_charset() or "utf-8"
            try:
                decoded = payload.decode(charset, errors="replace")
            except Exception:
                decoded = payload.decode("utf-8", errors="replace")
            if msg.get_content_type() == "text/html":
                html_parts.append(decoded)
            else:
                plain_parts.append(decoded)

    plain_text = "\n\n".join(p for p in plain_parts if p and p.strip()).strip()
    if plain_text:
        return _normalize_benign_whitespace(plain_text), False
    if html_parts:
        text, hidden = html_to_text("\n\n".join(html_parts))
        return _normalize_benign_whitespace(text), hidden
    return "", False


def _extract_body_from_gmail_payload(payload: dict[str, Any]) -> tuple[str, bool]:
    """Extract body from a Gmail REST API payload, preferring non-empty text/plain over text/html:
    (text, hidden HTML text dropped)."""
    plain_parts: list[str] = []
    html_parts: list[str] = []

    def _walk(part: dict[str, Any]) -> None:
        mime_type = str(part.get("mimeType", "")).lower()
        part_headers = {
            h.get("name", "").lower(): h.get("value", "")
            for h in part.get("headers", [])
            if isinstance(h, dict)
        }
        if "attachment" in part_headers.get("content-disposition", "").lower():
            return
        data_b64 = part.get("body", {}).get("data")
        if data_b64:
            try:
                decoded = base64.urlsafe_b64decode(data_b64).decode("utf-8", errors="replace")
                if mime_type == "text/plain":
                    plain_parts.append(decoded)
                elif mime_type == "text/html":
                    html_parts.append(decoded)
            except Exception:
                pass
        for subpart in part.get("parts", []):
            if isinstance(subpart, dict):
                _walk(subpart)

    _walk(payload)
    plain_text = "\n\n".join(p for p in plain_parts if p and p.strip()).strip()
    if plain_text:
        return plain_text, False
    if html_parts:
        return html_to_text("\n\n".join(html_parts))
    return "", False


def parse_email_message(email_id: str, raw_data: bytes | str | dict[str, Any]) -> EmailMessage:
    """Parses email payload (raw MIME bytes, string, or Gmail API message dict) into EmailMessage."""
    if isinstance(raw_data, (bytes, str)):
        msg = email.message_from_bytes(raw_data) if isinstance(raw_data, bytes) else email.message_from_string(raw_data)
        sender = msg.get("From", "")
        subject = msg.get("Subject", "")
        date = msg.get("Date", "")
        body, hidden = _extract_body_from_mime(msg)
        snippet = body[:120].replace("\n", " ").strip()
    elif isinstance(raw_data, dict):
        headers = {h.get("name", "").lower(): h.get("value", "") for h in raw_data.get("payload", {}).get("headers", [])}
        sender = headers.get("from", raw_data.get("sender", ""))
        subject = headers.get("subject", raw_data.get("subject", ""))
        date = headers.get("date", raw_data.get("date", ""))
        snippet = raw_data.get("snippet", "")
        body = raw_data.get("body", "")
        hidden = False
        if not body and "payload" in raw_data and isinstance(raw_data["payload"], dict):
            body, hidden = _extract_body_from_gmail_payload(raw_data["payload"])
        if "<" in body and ">" in body:
            body, more = html_to_text(body)
            hidden = hidden or more
        if hidden:   # Google's snippet is built from the HTML and includes hidden (preheader) text
            snippet = body[:120].replace("\n", " ").strip()
    else:
        raise ValueError(f"Unsupported email raw_data format: {type(raw_data)}")

    body = _normalize_benign_whitespace(body)
    snippet = _normalize_benign_whitespace(snippet)

    # Truncate oversized body to safe token budget
    if len(body) > MAX_EMAIL_BODY_CHARS:
        body = body[:MAX_EMAIL_BODY_CHARS]
    if hidden:
        # The hidden text itself is gone; this line (after the cut, so it always survives) is what the screening
        # layer sees: security/guard.py flags it as hidden_markup, so the run asks for the injection acknowledgement.
        body = f"{body}\n\n{HIDDEN_CONTENT_NOTICE}" if body else HIDDEN_CONTENT_NOTICE

    candidates = extract_candidate_addresses(body)
    return EmailMessage(
        email_id=email_id,
        sender=sender,
        subject=subject,
        date=date,
        snippet=snippet[:200],
        body=body,
        candidate_addresses=tuple(candidates),
    )
