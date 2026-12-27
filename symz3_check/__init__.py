"""symz3-check: Sandboxed SymPy + Z3 SMT mathematical derivation verifier."""

from .safe_parser import ParseSyntaxError, UnsafeInputError, parse_assumptions_line, parse_statement_line
from .sandbox import verify_in_sandbox
from .types import Counterexample, StepResult, Verdict, VerificationReport
from .verifier import verify_derivation

__all__ = [
    "Counterexample",
    "ParseSyntaxError",
    "StepResult",
    "UnsafeInputError",
    "Verdict",
    "VerificationReport",
    "parse_assumptions_line",
    "parse_statement_line",
    "verify_derivation",
    "verify_in_sandbox",
]
