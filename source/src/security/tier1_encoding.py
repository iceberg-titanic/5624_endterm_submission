# TUNABLE PARAMETERS
TIER = 1
MAX_SEGMENT_CHARS = 16_000
MAX_SEGMENT_BYTES = 64_000

"""Strict decoding only. Never erase evidence before Unicode inspection."""

from .models import Finding, RawSegment, Severity


def run(index: int, raw: RawSegment) -> tuple[str | None, list[Finding]]:
    def reject(code, detail):
        return None, [Finding(TIER, code, Severity.REJECT, index, detail)]
    if not isinstance(raw.content, (str, bytes)):
        return reject("invalid_content", "input must be text or UTF-8 bytes")
    cap = MAX_SEGMENT_BYTES if isinstance(raw.content, bytes) else MAX_SEGMENT_CHARS
    if len(raw.content) > cap:
        return reject("too_long", "segment exceeds input budget; nothing was truncated")
    try:
        text = raw.content.decode("utf-8", errors="strict") if isinstance(raw.content, bytes) else raw.content
        encoded = text.encode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return reject("invalid_utf8", "invalid UTF-8 input")
    except UnicodeEncodeError:
        return reject("lone_surrogate", "unpaired Unicode surrogate")
    if len(text) > MAX_SEGMENT_CHARS or len(encoded) > MAX_SEGMENT_BYTES:
        return reject("too_long", "segment exceeds input budget; nothing was truncated")
    return text, []