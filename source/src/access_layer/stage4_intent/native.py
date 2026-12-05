"""Stage 4 native plan intent check (delegates to verify.checks)."""
from verify.checks import verify as check_native_intent

__all__ = ["check_native_intent"]
