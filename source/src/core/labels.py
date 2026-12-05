# TUNABLE PARAMETERS

"""Provenance labels. Every value in the interpreter carries the set of places it was derived from.

Labels only grow: any operation's result carries the union of its inputs' labels (plus guard labels).
One exception: search_emails' result does not carry the user/system/planner label of its query and limit. They pick
which emails come back; the content is the senders' (executor/tools.py, search_emails).
Policy decides by checking a value's labels against an allowed set, so one untrusted input anywhere
in a value's history is enough to block it.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Any

from .segments import Source

class Label(str, Enum):
    USER = "user"                  # span of a USER segment (typed by the wallet owner)
    PASTED = "pasted"              # span of an untrusted segment
    DOCUMENT = "document"
    WEB = "web"
    TOOL = "tool"
    SYSTEM = "system"              # supplied by our code, e.g. the wallet's own address
    ADDRESS_BOOK = "address_book"  # address resolved from the local contact list
    BALANCE_SELF = "balance_self"  # get_balance result for the wallet's own address
    BALANCE_OTHER = "balance_other"  # get_balance result for any other address
    PLLM = "pllm"                  # written by the planner model itself (only small ints via const)
    QLLM = "qllm"                  # extracted by the quarantined model (v2)
    UNTRUSTED_EMAIL = "untrusted_email"  # read from Gmail or derived from untrusted email content


_SOURCE_LABEL = {
    Source.USER: Label.USER,
    Source.PASTED: Label.PASTED,
    Source.DOCUMENT: Label.DOCUMENT,
    Source.WEB: Label.WEB,
    Source.TOOL: Label.TOOL,
}


def label_for_source(source: Source) -> Label:
    return _SOURCE_LABEL[source]


@dataclass(frozen=True)
class Labeled:
    value: Any
    labels: frozenset[Label]
    # Which USER amount tokens a Wei value was built from, as (segment, start, end). Lets the executor
    # flag `x + x` (doubling one written amount) while still allowing `a + b` of two different ones.
    # A sorted tuple, not a frozenset: the approval checkpoint (msgpack) cannot rebuild a frozenset of tuples.
    tokens: tuple[tuple[int, int, int], ...] = ()

    def __post_init__(self) -> None:
        # Accept any iterable of (segment, start, end); after a checkpoint the inner tuples arrive as lists.
        object.__setattr__(self, "tokens", tuple(sorted({tuple(t) for t in self.tokens})))

    def token_set(self) -> frozenset[tuple[int, int, int]]:
        return frozenset(self.tokens)

    def plus(self, extra: frozenset[Label]) -> "Labeled":
        return Labeled(self.value, self.labels | extra, self.tokens)


def union(*values: Labeled) -> frozenset[Label]:
    out: frozenset[Label] = frozenset()
    for v in values:
        out |= v.labels
    return out