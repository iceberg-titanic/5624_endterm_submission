"""Shared types for the stage-organized access layer."""
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class CheckResult:
    id: str
    stage: str
    status: str
    message: str
    code: str | None = None


@dataclass(frozen=True)
class StageReport:
    stage: str
    verdict: str
    checks: tuple[CheckResult, ...] = ()
    flags: tuple[str, ...] = ()
    data: dict[str, Any] = field(default_factory=dict)
