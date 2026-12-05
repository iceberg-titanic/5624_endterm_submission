# TUNABLE PARAMETERS
TOOL_SOURCE_INDEX = 0   # index used for the one-segment scan of a tool result
REQUEST_ONLY_CODES = frozenset({"no_user_segment"})   # findings about the request as a whole, not this text

"""Screen text that arrives at runtime (an email body from read_email) before the Q-LLM reads it.

Request segments pass sanitize -> injection_guard -> Prompt Guard before planning. A tool result is fetched
later, inside the executor, so it never went through those gates (audit V-02). This runs the same three on it:
the admission policy (sanitize), the regex scan (fed to Prompt Guard as assist/block codes, as for segments),
and Prompt Guard's extract_block decision. Returns a reason to refuse, or None.

The regex findings of each screened text are also kept on the returned callable (`screen.flags`): they never
change the refuse/pass decision, but the executor node merges them into state["injection"] so the approval
step asks for the injection_suspected acknowledgement when a fetched email or document tripped the scan.
"""

from collections.abc import Callable

from .guard import Flag, scan
from .models import RawSegment, Severity, Source
from .pipeline import sanitize


def make_tool_screen(guard) -> Callable[[str], str | None]:
    """guard: a PromptGuard, or None when the graph runs without one (then only sanitize applies, as for
    segments when state["prompt_guard"] is None). The callable's `.flags` lists the scan findings so far."""
    flags: list[Flag] = []

    def screen(text: str) -> str | None:
        result = sanitize([RawSegment(Source.TOOL, text)])
        blocking = sorted({f.code for f in result.findings
                           if f.severity >= Severity.CLARIFY and f.code not in REQUEST_ONLY_CODES})
        if blocking:
            return f"the email failed input screening ({', '.join(blocking[:3])})"
        seg = result.segments[0]
        found = scan([seg])
        flags.extend(f for f in found if f not in flags)
        if guard is None:
            return None
        codes = [f.code for f in found]
        report = guard.scan([seg], {TOOL_SOURCE_INDEX: codes})
        reason = report.extract_block(TOOL_SOURCE_INDEX, seg.text)
        return None if reason is None else reason.replace(f"segment {TOOL_SOURCE_INDEX}", "the email")

    screen.flags = flags
    return screen
