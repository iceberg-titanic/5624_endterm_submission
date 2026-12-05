"""Single source of truth for Unicode, invisible char, and homoglyph checks."""
from security import tier3_confusables
from security.tier2 import inspect_text


def check_text_safety(segment_index: int, text: str) -> list:
    """Delegate text/Unicode/confusable inspection to security.tier2 and tier3."""
    return [*inspect_text(segment_index, text), *tier3_confusables.run(segment_index, text)]
