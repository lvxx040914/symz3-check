"""Comprehensive pytest suite (>= 55 tests) for symz3-check."""

from __future__ import annotations

import json
import os
import tempfile

import pytest
import sympy as sp

from symz3_check import (
    UnsafeInputError,
    Verdict,
    parse_statement_line,
    verify_derivation,
    verify_in_sandbox,
)
from symz3_check.cli import main as cli_main


# ---------- 1. Safe Parser & Algebraic Identities (14 tests) ----------

def test_valid_binomial_expansion():
    rep = verify_derivation(r"(x + y)^2 = x^2 + 2xy + y^2")
    assert rep.overall_verdict == Verdict.VALID


def test_valid_difference_of_squares():
    rep = verify_derivation(r"a^2 - b^2 = (a - b)(a + b)")
    assert rep.overall_verdict == Verdict.VALID


def test_valid_cubic_factorization():
    rep = verify_derivation(r"x^3 - 1 = (x - 1)(x^2 + x + 1)")
    assert rep.overall_verdict == Verdict.VALID


def test_valid_chained_equation_splitting():
    rep = verify_derivation(r"(x + 1)^2 - 1 = x^2 + 2x = x(x + 2)")
    assert len(rep.steps) == 2
    assert rep.overall_verdict == Verdict.VALID


def test_valid_fraction_addition_with_assumption():
    rep = verify_derivation(
        "assume: x != 0, y != 0\n"
        r"\frac{1}{x} + \frac{1}{y} = \frac{x + y}{xy}"
    )
    assert rep.overall_verdict == Verdict.VALID


def test_conditional_fraction_without_nonzero_assumption():
    rep = verify_derivation(r"\frac{1}{x} + \frac{1}{y} = \frac{x + y}{xy}")
    assert rep.overall_verdict == Verdict.CONDITIONAL
    assert any("x != 0" in c or "y != 0" in c for c in rep.steps[0].missing_conditions)


def test_valid_trig_pythagorean():
    rep = verify_derivation(r"\sin^2 x + \cos^2 x = 1")
    assert rep.overall_verdict == Verdict.VALID


def test_valid_trig_double_angle():
    rep = verify_derivation(r"\sin(2x) = 2\sin x \cos x")
    assert rep.overall_verdict == Verdict.VALID


def test_valid_trig_cos_double_angle():
    rep = verify_derivation(r"\cos(2x) = 2\cos^2 x - 1")
    assert rep.overall_verdict == Verdict.VALID


def test_valid_exp_law():
    rep = verify_derivation(r"\exp(a + b) = \exp(a) \cdot \exp(b)")
    assert rep.overall_verdict == Verdict.VALID


def test_valid_implicit_multiplication_and_greek():
    rep = verify_derivation(r"(\alpha + \beta)^2 = \alpha^2 + 2\alpha\beta + \beta^2")
    assert rep.overall_verdict == Verdict.VALID


def test_valid_delimiters_stripped():
    rep = verify_derivation(r"$$\displaystyle \left(x + 2\right)^2 = x^2 + 4x + 4$$")
    assert rep.overall_verdict == Verdict.VALID


def test_valid_abs_identity():
    rep = verify_derivation(r"\operatorname{abs}(x)^2 = x^2")
    assert rep.overall_verdict == Verdict.VALID


def test_valid_multi_step_linear_solve():
    rep = verify_derivation(
        "assume: 2x + 3 = 11\n"
        "2x = 8\n"
        "x = 4"
    )
    assert rep.overall_verdict == Verdict.VALID


# ---------- 2. Calculus (Differentiation & Integration) Tests (7 tests) ----------

def test_valid_derivative_polynomial():
    rep = verify_derivation(r"\frac{d}{dx}(x^3 + 2x^2 - 5x + 1) = 3x^2 + 4x - 5")
    assert rep.overall_verdict == Verdict.VALID


def test_valid_derivative_product_rule():
    rep = verify_derivation(r"\frac{d}{dx}(x \sin x) = \sin x + x \cos x")
    assert rep.overall_verdict == Verdict.VALID


def test_valid_derivative_exp_chain():
    rep = verify_derivation(r"\frac{d}{dx}(e^{2x}) = 2 e^{2x}")
    assert rep.overall_verdict == Verdict.VALID


def test_invalid_derivative_caught():
    rep = verify_derivation(r"\frac{d}{dx}(x^3) = 2x^2")
    assert rep.overall_verdict == Verdict.INVALID


def test_valid_indefinite_integral_power():
    rep = verify_derivation(r"\int x^2 dx = \frac{x^3}{3}")
    assert rep.overall_verdict == Verdict.VALID


def test_valid_indefinite_integral_trig():
    rep = verify_derivation(r"\int \cos(2x) dx = \frac{\sin(2x)}{2}")
    assert rep.overall_verdict == Verdict.VALID


def test_invalid_indefinite_integral_caught():
    rep = verify_derivation(r"\int \sin x dx = \cos x")
    assert rep.overall_verdict == Verdict.INVALID


# ---------- 3. Domain Auditing & Classic Mathematical Fallacies (12 tests) ----------

def test_fallacy_1_equals_2_division_by_zero():
    src = (
        "assume: a = b, a != 0\n"
        "a^2 = a b\n"
        "a^2 - b^2 = a b - b^2\n"
        "(a - b)(a + b) = b(a - b)\n"
        "a + b = b\n"
        "2 b = b\n"
        "2 = 1"
    )
    rep = verify_derivation(src)
    assert rep.overall_verdict == Verdict.INVALID
    # Step 4 (`a + b = b`) cancels (a - b) which is identically 0 under a = b!
    step_cancel = [s for s in rep.steps if "a + b = b" in s.raw][0]
    assert step_cancel.verdict == Verdict.INVALID
    assert "除零" in step_cancel.message or "0" in step_cancel.message


def test_conditional_factor_cancellation_without_nonzero():
    src = (
        "assume: x(x - 1) = 0\n"
        "x - 1 = 0"
    )
    rep = verify_derivation(src)
    assert rep.steps[0].verdict in (Verdict.CONDITIONAL, Verdict.INVALID)


def test_valid_factor_cancellation_with_nonzero():
    src = (
        "assume: x != 0, x(y - 2) = 0\n"
        "y - 2 = 0"
    )
    rep = verify_derivation(src)
    assert rep.overall_verdict == Verdict.VALID


def test_radical_sqrt_x2_conditional_without_assumption():
    rep = verify_derivation(r"\sqrt{x^2} = x")
    assert rep.overall_verdict == Verdict.CONDITIONAL
    assert any("x >= 0" in c for c in rep.steps[0].missing_conditions)


def test_radical_sqrt_x2_valid_with_assumption():
    rep = verify_derivation("assume: x >= 0\n" + r"\sqrt{x^2} = x")
    assert rep.overall_verdict == Verdict.VALID


def test_radical_sqrt_x2_equals_abs_always_valid():
    rep = verify_derivation(r"\sqrt{x^2} = |x|")
    assert rep.overall_verdict == Verdict.VALID


def test_log_product_conditional_without_positivity():
    rep = verify_derivation(r"\ln(a b) = \ln(a) + \ln(b)")
    assert rep.overall_verdict == Verdict.CONDITIONAL
    assert len(rep.steps[0].missing_conditions) >= 1


def test_log_product_valid_with_positivity():
    rep = verify_derivation("assume: a > 0, b > 0\n" + r"\ln(a b) = \ln(a) + \ln(b)")
    assert rep.overall_verdict == Verdict.VALID


def test_squaring_forward_valid():
    rep = verify_derivation("assume: a = b\na^2 = b^2")
    assert rep.overall_verdict == Verdict.VALID


def test_squaring_reverse_extraneous_root_caught():
    rep = verify_derivation("assume: x^2 = y^2\nx = y")
    assert rep.steps[0].verdict in (Verdict.CONDITIONAL, Verdict.INVALID)
    assert rep.steps[0].counterexample is not None


def test_inequality_multiply_without_sign_caught():
    rep = verify_derivation("assume: a < b\nc a < c b")
    assert rep.steps[0].verdict in (Verdict.CONDITIONAL, Verdict.INVALID)
    assert rep.steps[0].counterexample is not None


def test_inequality_multiply_negative_without_flip_invalid():
    rep = verify_derivation("assume: a < b, c < 0\nc a < c b")
    assert rep.steps[0].verdict in (Verdict.INVALID, Verdict.CONDITIONAL)
    ce = rep.steps[0].counterexample
    assert ce is not None


# ---------- 4. Z3 SMT Inequality Proofs & Concrete Counterexamples (9 tests) ----------

def test_z3_valid_am_gm_two_vars():
    rep = verify_derivation(r"x^2 + y^2 \ge 2 x y")
    assert rep.overall_verdict == Verdict.VALID
    assert rep.steps[0].engine == "z3"


def test_z3_valid_square_nonneg():
    rep = verify_derivation(r"(x - 3)^2 + 1 > 0")
    assert rep.overall_verdict == Verdict.VALID


def test_z3_valid_cauchy_schwarz_2d():
    rep = verify_derivation(r"(a^2 + b^2)(c^2 + d^2) \ge (a c + b d)^2")
    assert rep.overall_verdict == Verdict.VALID


def test_z3_valid_transitive_inequality():
    rep = verify_derivation("assume: a < b, b < c\na < c")
    assert rep.overall_verdict == Verdict.VALID


def test_z3_valid_inequality_flip_on_negative():
    rep = verify_derivation("assume: a < b, c < 0\nc a > c b")
    assert rep.overall_verdict == Verdict.VALID


def test_z3_invalid_inequality_concrete_counterexample_verifiable():
    rep = verify_derivation("x^2 > x")
    assert rep.overall_verdict == Verdict.INVALID
    ce = rep.steps[0].counterexample
    assert ce is not None and "x" in ce.assignment
    # Independently substitute the Z3 witness into x^2 > x and verify it really falsifies!
    x_val = sp.Rational(ce.assignment["x"])
    assert not (x_val**2 > x_val)


def test_z3_invalid_triangle_wrong_direction():
    rep = verify_derivation("assume: x > 0, y > 0\nx + y < x")
    assert rep.overall_verdict == Verdict.INVALID
    assert rep.steps[0].counterexample is not None


def test_z3_invalid_false_quadratic_identity():
    rep = verify_derivation("(x + y)^2 = x^2 + y^2")
    assert rep.overall_verdict == Verdict.INVALID
    ce = rep.steps[0].counterexample
    assert ce is not None and "x" in ce.assignment and "y" in ce.assignment
    xv, yv = sp.Rational(ce.assignment["x"]), sp.Rational(ce.assignment["y"])
    assert (xv + yv) ** 2 != xv**2 + yv**2


def test_z3_real_domain_declaration_ignored_gracefully():
    rep = verify_derivation(r"assume: x \in \mathbb{R}, x > 0" + "\n" + r"x + \frac{1}{x} \ge 2")
    assert rep.overall_verdict == Verdict.VALID


# ---------- 5. Security, RCE Rejection, DoS & Sandbox Isolation Tests (13 tests) ----------

@pytest.mark.parametrize(
    "payload",
    [
        "__import__('os').popen('id').read() = 0",
        "eval('1+1') = 2",
        "exec('import os') = 0",
        "open('/etc/passwd').read() = 0",
        "(lambda x: x)(1) = 1",
        "x.__class__.__mro__ = 0",
        "globals() = 0",
        "subprocess.run(['id']) = 0",
        "os.system('id') = 0",
        r"\write18{id} = 0",
    ],
)
def test_security_rce_payloads_rejected(payload):
    rep = verify_derivation(payload)
    assert rep.overall_verdict == Verdict.INVALID
    assert rep.steps[0].engine == "parser"


def test_security_huge_exponent_dos_blocked():
    rep = verify_derivation("(x + 1)^{999999} = x^{999999}")
    assert rep.overall_verdict == Verdict.INVALID
    assert "exceeds safe cap" in rep.steps[0].message


def test_security_excessive_length_blocked():
    huge = "x + " * 1500 + "1 = 0"
    rep = verify_derivation(huge)
    assert rep.overall_verdict == Verdict.INVALID


def test_sandbox_valid_and_malicious_isolated_execution():
    res_ok = verify_in_sandbox("assume: x >= 0\n" + r"\sqrt{x^2} = x", total_timeout_s=5.0)
    assert res_ok["ok"] is True
    assert res_ok["overall_verdict"] == "VALID"

    res_rce = verify_in_sandbox("__import__('os').popen('id').read() = 0", total_timeout_s=5.0)
    assert res_rce["overall_verdict"] == "INVALID"


def test_cli_verify_json_and_strict(capsys):
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tf:
        tf.write("assume: x >= 0\n\\sqrt{x^2} = x\n")
        path = tf.name
    try:
        rc = cli_main(["verify", path, "--json", "--strict", "--no-sandbox"])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["overall_verdict"] == "VALID"
    finally:
        os.remove(path)
