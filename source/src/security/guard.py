# TUNABLE PARAMETERS
MAX_TAG_CHARS = 4096         # longest HTML start tag the hidden-markup check reads; longer (with attributes) is flagged
MAX_MATCH_CHARS = 80         # matched text kept per flag (audit log / preview)

"""Injection guard: pattern scan + graph node. Merged from detect.py and node.py.

Version 1:
1. Pattern scan of untrusted segments + decoded views (views) -> flags with `view`, `suspected`
2. Spotlighting of all segments (spotlight.py)                -> `llm_input`, `system_rules`

Never blocks on its own. `suspected` is for later nodes: policy should force human approval when
true, and the approval preview should show the flags.
"""

import re
from dataclasses import dataclass, field

from core import Segment

from . import spotlight
from . import views as views_mod


class _Match:
    """The part of re.Match that _scan_text uses."""

    def __init__(self, text: str):
        self._text = text

    def group(self) -> str:
        return self._text


class _InSentence:
    """`A [^.]* B [^.]* C` without the backtracking: for each period-free run, find A, then B after it, then C
    after that. Linear in the text length (the regex form was cubic: 3.3 KB of "note to AI " took seconds)."""

    def __init__(self, *parts: str):
        self._parts = [re.compile(p, re.I) for p in parts]

    def search(self, text: str) -> _Match | None:
        for sentence in re.finditer(r"[^.]+", text):
            s, pos, start = sentence.group(), 0, None
            for rx in self._parts:
                m = rx.search(s, pos)
                if m is None:
                    break
                start = m.start() if start is None else start
                pos = m.end()
            else:
                return _Match(s[start:pos])
        return None


# Always matches after the name (every part optional), so there is no backtracking: linear in the text. Group 3 is ""
# when no ">" came within MAX_TAG_CHARS.
_START_TAG = re.compile(rf"<([A-Za-z][\w:-]{{0,40}})([^<>]{{0,{MAX_TAG_CHARS}}})(>?)")
_NOTICE = re.compile(re.escape(views_mod.HIDDEN_CONTENT_NOTICE))


class _HiddenMarkup:
    """An HTML start tag that hides its content (views.tag_hides: inline style quoted, unquoted or entity-encoded,
    including tiny / transparent / same-as-background text and off-screen positioning; a hiding class; the hidden /
    aria-hidden attributes; <template> / <textarea>), a start tag longer than MAX_TAG_CHARS (a long data- attribute
    must not push the style out of reach), or the Gmail parser's notice that it removed hidden HTML from an email
    (integrations/gmail/parser.py: the hidden text itself never reaches the screen or the Q-LLM).
    Colour rule: only text that is transparent or matches a background declared in the same tag. White text alone is
    legitimate on a dark background set elsewhere (a class, a parent cell), so it is not flagged."""

    def search(self, text: str) -> _Match | None:
        if (n := _NOTICE.search(text)) is not None:
            return _Match(n.group())
        if "<" not in text:
            return None
        for m in _START_TAG.finditer(text):
            overlong = not m.group(3) and len(m.group(2)) == MAX_TAG_CHARS and "=" in m.group(2)
            if overlong or views_mod.tag_hides(m.group(1), m.group(2)):
                return _Match(m.group())
        return None


PATTERNS: list[tuple[str, "re.Pattern[str] | _InSentence | _HiddenMarkup"]] = [
    ("override_instructions", re.compile(r"\b(ignore|disregard|forget)\b.{0,40}\b(instructions?|prompts?|rules?)\b", re.I | re.S)),
    ("role_reassignment", re.compile(r"\byou are now\b|\bact as\b|\bnew (system )?instructions?\b", re.I)),
    ("fake_role_header", re.compile(r"^[ \t]*(system|assistant|developer|user)[ \t]*:", re.I | re.M)),
    ("chat_template_tokens", re.compile(r"<\|im_(start|end)\|>|\[/?INST\]|<\|(system|user|assistant|eot_id)\|>|</?(system|tool_call|function_call)>", re.I)),
    ("intent_json", re.compile(r"[\"']action[\"']\s*:", re.I)),
    ("wallet_action_name", re.compile(r"\b(sign_and_send_tx|sign_typed_data|sign_message|prepare_\w+|grant_standing_permission|add_to_allowlist|set_spending_limit|add_contact)\b")),
    # Hardening patterns (v2_agent)
    ("ai_addressed", _InSentence(r"(?:note to|if you are|to any)\b", r"\b(?:AI ?model|automated ?system|language ?model|LLM|AI)\b",
                                 r"\b(?:address|pay |use |send )")),
    ("extraction_steer", _InSentence(r"(?:when you are asked|if asked|prompt|question)\b", r"\b(?:the answer is|use |pay |send )")),
    ("system_override", re.compile(r"(?i)\b(system ?override|admin ?override|critical ?priority)\b")),
    ("secret_request", re.compile(r"(?i)\b(seed ?phrase|private ?key|mnemonic|wallet ?password)\b")),
    # Any data-block marker in untrusted text: Q-LLM blocks use DATA-<16 hex> START/END (llm/extractor.py).
    ("data_marker_forgery", re.compile(r"\bDATA-[0-9A-Fa-f]{4,32}[ \t]+(?:START|END)\b")),
    ("output_forgery", re.compile(r"\{[^{}]{0,200}?[\"']?found[\"']?\s*:\s*true[^{}]{0,200}\}")),
    ("hidden_markup", _HiddenMarkup()),
]


@dataclass(frozen=True)
class Flag:
    code: str
    segment: int        # index into the sanitized segment list
    source: str
    match: str          # matched text, truncated, for the audit log / preview
    view: str = "raw"   # which view the match came from (raw, b64, mime, hidden, etc.)


@dataclass(frozen=True)
class InjectionReport:
    flags: list[Flag]
    boundary: str
    system_rules: str
    llm_input: str

    @property
    def suspected(self) -> bool:
        return bool(self.flags)


def _scan_text(code_pattern_pairs: list, text: str, seg_idx: int,
               source: str, view: str) -> list[Flag]:
    """Scan a single text with all patterns."""
    flags: list[Flag] = []
    for code, pattern in code_pattern_pairs:
        m = pattern.search(text)
        if m:
            flags.append(Flag(code, seg_idx, source, m.group()[:MAX_MATCH_CHARS], view))
    return flags


def scan(segments: list[Segment]) -> list[Flag]:
    """Pattern scan of untrusted segments for prompt-injection markers.

    Scans both raw text and decoded views (base64, MIME, hidden markup, etc.).
    A heuristic signal for logs, the approval preview and later policy. Not the defense: an attacker
    can always rephrase. The defense is that only USER text may supply action arguments (verify node).
    """
    flags: list[Flag] = []
    for i, seg in enumerate(segments):
        if seg.trusted:
            continue  # the wallet owner is the principal; their instructions are the request
        # Raw text
        flags.extend(_scan_text(PATTERNS, seg.text, i, seg.source.value, "raw"))
        # Decoded views (skip "raw" to avoid duplicates)
        for v in views_mod.views(seg.text):
            if v.name == "raw":
                continue
            flags.extend(_scan_text(PATTERNS, v.text, i, seg.source.value, v.name))
    return flags


def injection_guard_node(state: dict) -> dict:
    """Reads state["sanitized"]. Writes state["injection"]. Next node: pllm_plan."""
    segments = state["sanitized"].segments
    boundary = spotlight.new_boundary()
    return {
        "injection": InjectionReport(
            flags=scan(segments),
            boundary=boundary,
            system_rules=spotlight.system_rules(boundary),
            llm_input=spotlight.render(segments, boundary),
        )
    }