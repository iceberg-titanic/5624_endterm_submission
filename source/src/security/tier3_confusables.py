# TUNABLE PARAMETERS
TIER = 3
MIN_HEX_DIGITS = 4

"""Tier 3: reject address/hash-like tokens containing any non-ASCII look-alike.

Defense in depth for GlyphGuard's GG-CONF-*: a spoofed address is the highest-impact Unicode attack,
so this check does not depend on GlyphGuard's confusable tables. Detect only, never rewrite.
"""

import re
import unicodedata

from .models import Finding, Severity

# Look-alikes of hex chars, "x" and the leading "0" (Cyrillic, Greek). NFKC runs first, so number forms
# (Roman numerals such as U+217D/U+217E/U+2169) and fullwidth forms are already ASCII. Used only to recognize
# that a token is *trying* to look like hex; any non-ASCII char in such a token rejects.
_HEX_LOOKALIKES = str.maketrans({
    "а": "a", "е": "e", "с": "c", "х": "x", "Х": "X", "А": "A", "В": "B", "Е": "E",
    "С": "C", "ԁ": "d", "ь": "b", "Ь": "b",
    "α": "a", "Α": "A", "Β": "B", "Ε": "E", "χ": "x",
    # O / o look-alikes stand for the digit 0 (the "0" of "0x" or a 0 inside the hex part)
    "о": "0", "О": "0", "ο": "0", "Ο": "0",
})
_HEX_TOKEN = re.compile(rf"0[xX][0-9a-fA-F]{{{MIN_HEX_DIGITS},}}")


def run(index: int, text: str) -> list[Finding]:
    for tok in text.split():
        if not tok.isascii() and _HEX_TOKEN.search(unicodedata.normalize("NFKC", tok).translate(_HEX_LOOKALIKES)):
            return [Finding(TIER, "spoofed_hex", Severity.REJECT, index,
                            "non-ASCII address-like token; correct and resubmit")]
    return []
