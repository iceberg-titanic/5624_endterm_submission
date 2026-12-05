"""Core primitives: types, labels, and segments. Zero dependencies on other iceberg packages."""

from .labels import Label, Labeled, label_for_source, union
from .segments import (
    Finding, Flag, PlanError, RawSegment, SanitizationResult, Segment, Severity, Source, StepRecord,
    ToolCall,
)
from .types import (
    Address, MAX_WHOLE_DIGITS, MAX_WEI, TypeErrorInPlan, UNIT_DECIMALS, Wei,
    format_wei, parse_address, parse_amount,
)

__all__ = [
    "Address", "Finding", "Flag", "Label", "Labeled", "MAX_WHOLE_DIGITS", "MAX_WEI", "UNIT_DECIMALS",
    "label_for_source", "PlanError", "RawSegment", "SanitizationResult", "Segment", "Severity",
    "Source", "StepRecord", "ToolCall", "TypeErrorInPlan", "Wei", "format_wei",
    "parse_address", "parse_amount", "union",
]