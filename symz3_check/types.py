"""Structured verdict & report types for symz3-check."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    VALID = "VALID"
    CONDITIONAL = "CONDITIONAL"
    INVALID = "INVALID"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class Counterexample:
    assignment: dict[str, str]
    lhs_value: str | None = None
    rhs_value: str | None = None
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "assignment": dict(self.assignment),
            "lhs_value": self.lhs_value,
            "rhs_value": self.rhs_value,
            "summary": self.summary,
        }


@dataclass(frozen=True)
class StepResult:
    step_index: int
    line_no: int
    raw: str
    verdict: Verdict
    engine: str  # "sympy" | "z3" | "domain-audit" | "parser" | "sandbox"
    message: str
    missing_conditions: tuple[str, ...] = field(default_factory=tuple)
    counterexample: Counterexample | None = None
    took_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "line_no": self.line_no,
            "raw": self.raw,
            "verdict": self.verdict.value,
            "engine": self.engine,
            "message": self.message,
            "missing_conditions": list(self.missing_conditions),
            "counterexample": self.counterexample.to_dict() if self.counterexample else None,
            "took_ms": round(self.took_ms, 2),
        }


@dataclass(frozen=True)
class VerificationReport:
    ok: bool
    overall_verdict: Verdict
    assumptions: tuple[str, ...]
    steps: tuple[StepResult, ...]
    warnings: tuple[str, ...] = field(default_factory=tuple)
    took_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        counts = {v.value: 0 for v in Verdict}
        for s in self.steps:
            counts[s.verdict.value] += 1
        return {
            "ok": self.ok,
            "overall_verdict": self.overall_verdict.value,
            "assumptions": list(self.assumptions),
            "counts": counts,
            "steps": [s.to_dict() for s in self.steps],
            "warnings": list(self.warnings),
            "took_ms": round(self.took_ms, 2),
        }
