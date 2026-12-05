# TUNABLE PARAMETERS
TIER = 0

"""Mandatory admission gate; accepted text remains unchanged after strict UTF-8 decoding."""

from collections.abc import Sequence
from typing import Literal

from . import secret_scan, tier1_encoding, tier3_confusables, tier4_provenance, unicode_policy as policy
from .tier2 import inspect_text, startup_check, visible_text
from .models import Finding, RawSegment, SanitizationResult, Segment, Severity, Source


def sanitize(raw_segments: Sequence[RawSegment]) -> SanitizationResult:
    if (len(raw_segments) > policy.MAX_SEGMENTS or
        any(not isinstance(s.content, (str, bytes)) for s in raw_segments) or
        sum(len(s.content) for s in raw_segments) > policy.MAX_TOTAL_BYTES):
        return SanitizationResult([], [Finding(TIER, "input_budget", Severity.REJECT, -1, "invalid input or input budget exceeded")])
    segments, findings = [], []
    for i, raw in enumerate(raw_segments):
        if not isinstance(raw.source, Source):
            return SanitizationResult([], [Finding(TIER, "invalid_source", Severity.REJECT, i, "invalid source label")])
        text, f = tier1_encoding.run(i, raw)
        findings.extend(f)
        segments.append(Segment(raw.source, text if text is not None else "", format=raw.format))
        if sum(len(s.text) for s in segments) > policy.MAX_TOTAL_CHARS:
            return SanitizationResult(segments, [Finding(TIER, "input_budget", Severity.REJECT, i, "total character budget exceeded")])
        if text is not None:
            findings.extend(inspect_text(i, text))
            findings.extend(tier3_confusables.run(i, text))  # spoofed-hex defense in depth
            findings.extend(secret_scan.run(i, text))        # private keys / seed phrases never reach a model
        if len(findings) > policy.MAX_FINDINGS:
            findings = [Finding(TIER, "finding_budget", Severity.REJECT, i, "finding budget exceeded")]
            break
    findings.extend(tier4_provenance.run(segments))
    return SanitizationResult(segments, findings, policy.POLICY_VERSION, policy.GLYPHGUARD_VERSION, policy.UNICODE_VERSION)


def sanitize_node(state: dict) -> dict:
    return {"sanitized": sanitize(state["raw_input"])}


def route_after_sanitize(state: dict) -> Literal["injection_guard", "respond"]:
    return "injection_guard" if state["sanitized"].decision == "pass" else "respond"