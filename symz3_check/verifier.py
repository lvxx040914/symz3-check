"""Two-tier SymPy + Z3 SMT mathematical derivation verifier with domain auditing."""

from __future__ import annotations

import re
import time
from typing import Any

import sympy as sp
import z3

from .safe_parser import (
    MAX_STEPS,
    ParseSyntaxError,
    ParsedRel,
    UnsafeInputError,
    check_security,
    parse_assumptions_line,
    parse_statement_line,
)
from .types import Counterexample, StepResult, Verdict, VerificationReport


def _sympy_to_z3(expr: sp.Expr, z3_vars: dict[str, Any]) -> Any | None:
    """Translates polynomial/rational/abs SymPy expressions to Z3 Real AST. Returns None if unsupported (e.g. trig/log)."""
    if expr.is_Integer:
        return z3.IntVal(int(expr))
    if expr.is_Rational:
        return z3.Q(int(expr.p), int(expr.q))
    if expr.is_Float:
        r = sp.nsimplify(expr, rational=True)
        if r.is_Rational:
            return z3.Q(int(r.p), int(r.q))
        return None
    if isinstance(expr, sp.Symbol):
        if expr.name not in z3_vars:
            z3_vars[expr.name] = z3.Real(expr.name)
        return z3_vars[expr.name]
    if isinstance(expr, sp.Add):
        parts = [_sympy_to_z3(a, z3_vars) for a in expr.args]
        if any(p is None for p in parts):
            return None
        res = parts[0]
        for p in parts[1:]:
            res = res + p
        return res
    if isinstance(expr, sp.Mul):
        parts = [_sympy_to_z3(a, z3_vars) for a in expr.args]
        if any(p is None for p in parts):
            return None
        res = parts[0]
        for p in parts[1:]:
            res = res * p
        return res
    if isinstance(expr, sp.Pow):
        base = _sympy_to_z3(expr.base, z3_vars)
        if base is None:
            return None
        if expr.exp.is_Integer:
            k = int(expr.exp)
            if k == 0:
                return z3.RealVal(1)
            if 1 <= k <= 12:
                acc = base
                for _ in range(k - 1):
                    acc = acc * base
                return acc
            if -6 <= k <= -1:
                acc = base
                for _ in range((-k) - 1):
                    acc = acc * base
                return z3.RealVal(1) / acc
        if expr.exp == sp.Rational(1, 2):
            # Model sqrt(u) as fresh non-negative witness s with s >= 0 and s*s == u handled at rel level?
            # Simple direct case: sqrt(v^2) == |v|
            if isinstance(expr.base, sp.Pow) and expr.base.exp == sp.Integer(2):
                inner = _sympy_to_z3(expr.base.base, z3_vars)
                if inner is not None:
                    return z3.If(inner >= 0, inner, -inner)
            return None
        return None
    if isinstance(expr, sp.Abs):
        inner = _sympy_to_z3(expr.args[0], z3_vars)
        if inner is None:
            return None
        return z3.If(inner >= 0, inner, -inner)
    return None


def _rel_to_z3(rel: ParsedRel, z3_vars: dict[str, Any]) -> Any | None:
    lhs = _sympy_to_z3(rel.lhs, z3_vars)
    rhs = _sympy_to_z3(rel.rhs, z3_vars)
    if lhs is None or rhs is None:
        return None
    if rel.op == "=":
        return lhs == rhs
    if rel.op == "!=":
        return lhs != rhs
    if rel.op == "<":
        return lhs < rhs
    if rel.op == "<=":
        return lhs <= rhs
    if rel.op == ">":
        return lhs > rhs
    if rel.op == ">=":
        return lhs >= rhs
    return None


def _z3_model_to_counterexample(model: z3.ModelRef, z3_vars: dict[str, Any], rel: ParsedRel) -> Counterexample:
    assign_str: dict[str, str] = {}
    subs_map: dict[sp.Symbol, sp.Expr] = {}

    for name, zv in sorted(z3_vars.items()):
        val = model.eval(zv, model_completion=True)
        txt = val.as_decimal(4).rstrip("?") if hasattr(val, "as_decimal") else str(val)
        if hasattr(val, "numerator_as_long") and hasattr(val, "denominator_as_long"):
            num = val.numerator_as_long()
            den = val.denominator_as_long()
            subs_map[sp.Symbol(name, real=True)] = sp.Rational(num, den)
            txt = str(num) if den == 1 else f"{num}/{den}"
        else:
            try:
                subs_map[sp.Symbol(name, real=True)] = sp.Integer(int(str(val)))
            except Exception:
                pass
        assign_str[name] = txt

    lhs_v: str | None = None
    rhs_v: str | None = None
    try:
        lv = sp.simplify(rel.lhs.subs(subs_map))
        rv = sp.simplify(rel.rhs.subs(subs_map))
        lhs_v = str(lv)
        rhs_v = str(rv)
    except Exception:
        pass

    assign_desc = ", ".join(f"{k}={v}" for k, v in assign_str.items())
    summary = f"反例 {assign_desc}"
    if lhs_v is not None and rhs_v is not None:
        summary += f" 时，左侧={lhs_v}，右侧={rhs_v}，不满足 {rel.op}"
    return Counterexample(assignment=assign_str, lhs_value=lhs_v, rhs_value=rhs_v, summary=summary)


def _z3_check_implication(
    premises: list[ParsedRel],
    target: ParsedRel,
    extra_divisors: list[sp.Expr],
    timeout_ms: int = 1200,
) -> tuple[str, Counterexample | None]:
    """Checks (Premises => Target) via Z3. Returns ('unsat'|'sat'|'unknown', counterexample)."""
    z3_vars: dict[str, Any] = {}
    t_z3 = _rel_to_z3(target, z3_vars)
    if t_z3 is None:
        return "unknown", None

    s = z3.Solver()
    s.set("timeout", timeout_ms)

    for pr in premises:
        pz = _rel_to_z3(pr, z3_vars)
        if pz is not None:
            s.add(pz)

    # Divisors appearing explicitly in premises or target cannot be zero in well-defined states
    for div in extra_divisors:
        dz = _sympy_to_z3(div, z3_vars)
        if dz is not None:
            s.add(dz != 0)

    s.add(z3.Not(t_z3))
    res = s.check()
    if res == z3.unsat:
        return "unsat", None
    if res == z3.sat:
        return "sat", _z3_model_to_counterexample(s.model(), z3_vars, target)
    return "unknown", None


def _z3_can_be_zero(premises: list[ParsedRel], expr: sp.Expr, timeout_ms: int = 800) -> tuple[bool, bool, dict[str, str]]:
    """Checks whether `expr == 0` is (always_zero, possibly_zero, witness_assignment) under premises."""
    z3_vars: dict[str, Any] = {}
    ez = _sympy_to_z3(expr, z3_vars)
    if ez is None:
        return False, True, {}

    # 1. Check if expr == 0 is satisfiable (possibly zero)
    s1 = z3.Solver()
    s1.set("timeout", timeout_ms)
    for pr in premises:
        pz = _rel_to_z3(pr, z3_vars)
        if pz is not None:
            s1.add(pz)
    s1.add(ez == 0)
    if s1.check() != z3.sat:
        return False, False, {}

    m = s1.model()
    witness = {}
    for name, zv in sorted(z3_vars.items()):
        val = m.eval(zv, model_completion=True)
        if hasattr(val, "numerator_as_long") and hasattr(val, "denominator_as_long"):
            num, den = val.numerator_as_long(), val.denominator_as_long()
            witness[name] = str(num) if den == 1 else f"{num}/{den}"
        else:
            witness[name] = str(val)

    # 2. Check if expr != 0 is UNSAT (meaning premises FORCE expr == 0!)
    s2 = z3.Solver()
    s2.set("timeout", timeout_ms)
    for pr in premises:
        pz = _rel_to_z3(pr, z3_vars)
        if pz is not None:
            s2.add(pz)
    s2.add(ez != 0)
    always_zero = s2.check() == z3.unsat
    return always_zero, True, witness


def _z3_is_implied_nonneg(premises: list[ParsedRel], expr: sp.Expr, strict: bool = False, timeout_ms: int = 800) -> bool:
    z3_vars: dict[str, Any] = {}
    ez = _sympy_to_z3(expr, z3_vars)
    if ez is None:
        return False
    s = z3.Solver()
    s.set("timeout", timeout_ms)
    for pr in premises:
        pz = _rel_to_z3(pr, z3_vars)
        if pz is not None:
            s.add(pz)
    s.add(ez <= 0 if strict else ez < 0)
    return s.check() == z3.unsat


def _detect_cancelled_factor(prev: ParsedRel, curr: ParsedRel) -> sp.Expr | None:
    """Detects algebraic factor cancellation from prev (F*A = F*B) to curr (A = B)."""
    if prev.op != "=" or curr.op != "=":
        return None
    d_prev = sp.expand(prev.lhs - prev.rhs)
    d_curr = sp.expand(curr.lhs - curr.rhs)
    if d_curr == 0 or d_prev == 0:
        return None
    try:
        q, rem = sp.div(d_prev, d_curr)
        if rem == 0 and not q.is_number:
            return sp.factor(q)
    except Exception:
        pass
    return None


def _check_symbolic_identity(lhs: sp.Expr, rhs: sp.Expr) -> bool:
    """Checks algebraic/trig identity under generic positive/symbolic rules safely."""
    diff = lhs - rhs
    if diff == 0:
        return True
    try:
        if sp.simplify(diff) == 0:
            return True
    except Exception:
        pass
    try:
        if sp.trigsimp(diff) == 0:
            return True
    except Exception:
        pass
    try:
        if sp.expand(diff) == 0:
            return True
    except Exception:
        pass
    return False


def _audit_sqrt_domain(rel: ParsedRel, premises: list[ParsedRel]) -> tuple[bool, list[str]]:
    r"""Checks `\sqrt{u^2} = u` style identities that require `u >= 0`."""
    if rel.op != "=" or not rel.has_sqrt_sq:
        return False, []
    # If already unconditionally identical (e.g. \sqrt{x^2} = |x|), it is unconditionally VALID!
    if _check_symbolic_identity(rel.lhs, rel.rhs):
        return True, []
    missing: list[str] = []

    def strip_abs_from_sqrt(e: sp.Expr) -> sp.Expr:
        def _repl(node: sp.Expr) -> sp.Expr:
            if isinstance(node, sp.Abs):
                inner = node.args[0]
                if not _z3_is_implied_nonneg(premises, inner, strict=False):
                    missing.append(f"{inner} >= 0")
                return inner
            if isinstance(node, sp.Pow) and node.exp == sp.Rational(1, 2):
                b = node.base
                if isinstance(b, sp.Pow) and b.exp == sp.Integer(2):
                    if not _z3_is_implied_nonneg(premises, b.base, strict=False):
                        missing.append(f"{b.base} >= 0")
                    return b.base
            return node
        return e.replace(lambda n: isinstance(n, sp.Abs) or (isinstance(n, sp.Pow) and n.exp == sp.Rational(1, 2)), _repl)

    lhs_pos = strip_abs_from_sqrt(rel.lhs)
    rhs_pos = strip_abs_from_sqrt(rel.rhs)
    if _check_symbolic_identity(lhs_pos, rhs_pos):
        return True, sorted(set(missing))
    return False, []


def _audit_log_domain(rel: ParsedRel, premises: list[ParsedRel]) -> tuple[bool, list[str]]:
    """Checks log identities like ln(a*b) = ln(a) + ln(b) requiring positivity of log arguments."""
    if rel.op != "=" or not rel.has_log_ops:
        return False, []
    # Check identity with positive symbols
    syms = sorted(rel.lhs.free_symbols | rel.rhs.free_symbols, key=lambda s: s.name)
    pos_subs = {s: sp.Symbol(s.name, positive=True) for s in syms}
    try:
        diff_pos = sp.expand_log((rel.lhs - rel.rhs).subs(pos_subs), force=True)
        if sp.simplify(diff_pos) == 0:
            missing = []
            for arg in rel.log_args:
                if not _z3_is_implied_nonneg(premises, arg, strict=True):
                    missing.append(f"{arg} > 0")
            # Also check individual factors inside ln(a*b)
            for arg in rel.log_args:
                if isinstance(arg, sp.Mul):
                    for f in arg.args:
                        if not f.is_number and not _z3_is_implied_nonneg(premises, f, strict=True):
                            missing.append(f"{f} > 0")
            return True, sorted(set(missing))
    except Exception:
        pass
    return False, []


def verify_step(
    rel: ParsedRel,
    step_idx: int,
    premises: list[ParsedRel],
    prev_rel: ParsedRel | None,
    step_timeout_ms: int = 1500,
) -> StepResult:
    t0 = time.perf_counter()

    def done(
        verdict: Verdict,
        engine: str,
        msg: str,
        missing: list[str] | None = None,
        ce: Counterexample | None = None,
    ) -> StepResult:
        return StepResult(
            step_index=step_idx,
            line_no=rel.line_no,
            raw=rel.raw,
            verdict=verdict,
            engine=engine,
            message=msg,
            missing_conditions=tuple(missing or ()),
            counterexample=ce,
            took_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    # 1. Indefinite integral verification via differentiation: d/dx(RHS) == integrand
    if rel.has_integral and rel.integral_integrand is not None and rel.integral_var is not None and rel.integral_rhs is not None:
        deriv = sp.diff(rel.integral_rhs, rel.integral_var)
        if _check_symbolic_identity(deriv, rel.integral_integrand):
            return done(Verdict.VALID, "sympy", "原函数求导与被积函数恒等（忽略积分常数 C）")
        return done(
            Verdict.INVALID,
            "sympy",
            f"原函数求导得 {sp.simplify(deriv)}，与被积函数 {rel.integral_integrand} 不一致",
        )

    # 2. Check division-by-zero / factor cancellation trap (e.g. a=b => (a-b)(a+b)=b(a-b) => a+b=b)
    if prev_rel is not None:
        cancelled = _detect_cancelled_factor(prev_rel, rel)
        if cancelled is not None:
            always_zero, maybe_zero, witness = _z3_can_be_zero(premises, cancelled, timeout_ms=min(800, step_timeout_ms))
            if always_zero:
                ce = Counterexample(
                    assignment=witness,
                    summary=f"被消去因式 {cancelled} 在当前前提下恒为 0（除零谬误）",
                )
                return done(
                    Verdict.INVALID,
                    "domain-audit",
                    f"非法消去恒零因式 ({cancelled}) = 0，导致除零谬误",
                    ce=ce,
                )
            if maybe_zero:
                return done(
                    Verdict.CONDITIONAL,
                    "domain-audit",
                    f"两边同除因式 ({cancelled}) 缺少非零前提",
                    missing=[f"{cancelled} != 0"],
                )
            return done(Verdict.VALID, "sympy", f"前提保证 {cancelled} != 0，因式消去严谨成立")

    # 3. Radical domain audit: \sqrt{x^2} = x
    if rel.has_sqrt_sq:
        ok_pos, missing_sq = _audit_sqrt_domain(rel, premises)
        if ok_pos:
            if not missing_sq:
                return done(Verdict.VALID, "sympy", "在当前非负前提下，根式化简严格成立")
            return done(
                Verdict.CONDITIONAL,
                "domain-audit",
                "根式化简缺少非负前提（实数域上 √(x²) = |x|）",
                missing=missing_sq,
            )

    # 4. Logarithm domain audit: \ln(ab) = \ln(a) + \ln(b)
    if rel.has_log_ops:
        ok_log, missing_log = _audit_log_domain(rel, premises)
        if ok_log:
            if not missing_log:
                return done(Verdict.VALID, "sympy", "在当前正性前提下，对数恒等变形严格成立")
            return done(
                Verdict.CONDITIONAL,
                "domain-audit",
                "对数变形缺少定义域正性前提",
                missing=missing_log,
            )

    # 5. Pure symbolic identity (for equations)
    if rel.op == "=" and _check_symbolic_identity(rel.lhs, rel.rhs):
        # Check if explicit divisors need non-zero conditions
        missing_div: list[str] = []
        for d in rel.divisors:
            if not d.is_number:
                always_z, maybe_z, witness = _z3_can_be_zero(premises, d, timeout_ms=500)
                if always_z:
                    return done(
                        Verdict.INVALID,
                        "domain-audit",
                        f"分母 {d} 在前提下恒为 0",
                        ce=Counterexample(assignment=witness, summary=f"分母 {d} = 0"),
                    )
                if maybe_z:
                    missing_div.append(f"{d} != 0")
        if missing_div:
            return done(Verdict.CONDITIONAL, "domain-audit", "符号恒等成立，但需补充非零分母条件", missing=sorted(set(missing_div)))
        return done(Verdict.VALID, "sympy", "SymPy 符号恒等化简验证通过")

    # 6. Z3 SMT formal implication check: (Assumptions + Previous valid steps => Current step)
    all_divs = list(rel.divisors)
    for pr in premises:
        all_divs.extend(pr.divisors)
    z3_status, ce = _z3_check_implication(premises, rel, all_divs, timeout_ms=step_timeout_ms)
    if z3_status == "unsat":
        return done(Verdict.VALID, "z3", "Z3 SMT 形式化证明在全部实数域前提下恒成立 (UNSAT)")
    if z3_status == "sat":
        # Check if this is an inequality multiplication lacking sign condition (prev: a < b, curr: c*a < c*b)
        if prev_rel is not None and prev_rel.op in ("<", "<=", ">", ">=") and rel.op == prev_rel.op:
            try:
                q, rem = sp.div(sp.expand(rel.lhs - rel.rhs), sp.expand(prev_rel.lhs - prev_rel.rhs))
                if rem == 0 and not q.is_number:
                    return done(
                        Verdict.CONDITIONAL,
                        "z3",
                        f"不等式同乘因式 ({q}) 缺少正负号前提（乘以负数需变号）",
                        missing=[f"{q} > 0"],
                        ce=ce,
                    )
            except Exception:
                pass
        # Check squaring reverse / extraneous root (prev: A^2 = B^2, curr: A = B)
        if prev_rel is not None and prev_rel.op == "=" and rel.op == "=":
            if _check_symbolic_identity(sp.expand(prev_rel.lhs - prev_rel.rhs), sp.expand(rel.lhs**2 - rel.rhs**2)):
                return done(
                    Verdict.CONDITIONAL,
                    "z3",
                    f"由平方等式推出 {rel.lhs} = {rel.rhs} 忽略了异号分支（可能引入增根或漏解）",
                    missing=[f"{rel.lhs} * {rel.rhs} >= 0"],
                    ce=ce,
                )
        return done(
            Verdict.INVALID,
            "z3",
            f"Z3 SMT 检出推导不成立：{ce.summary if ce else '存在反例'}",
            ce=ce,
        )

    # 7. Fallback: numerical spot-check for transcendental identities when Z3 cannot encode trig/exp
    syms = sorted(rel.lhs.free_symbols | rel.rhs.free_symbols, key=lambda s: s.name)
    if rel.op == "=" and syms:
        for trial in (0.37, 1.13, -0.71):
            sub = {s: sp.Float(trial + idx * 0.19) for idx, s in enumerate(syms)}
            try:
                lv = complex(rel.lhs.subs(sub).evalf())
                rv = complex(rel.rhs.subs(sub).evalf())
                if abs(lv - rv) > 1e-6:
                    ce_num = Counterexample(
                        assignment={s.name: f"{float(sub[s]):.2f}" for s in syms},
                        lhs_value=f"{lv.real:.4f}",
                        rhs_value=f"{rv.real:.4f}",
                        summary=f"数值抽检发现左右不相等（差值 {abs(lv - rv):.4g}）",
                    )
                    return done(Verdict.INVALID, "sympy", "数值反例检验不成立", ce=ce_num)
            except Exception:
                pass

    return done(Verdict.UNKNOWN, "sympy", "超出当前符号/SMT 判定能力或求解超时")


def verify_derivation(
    source: str,
    assumptions: list[str] | None = None,
    step_timeout_ms: int = 1500,
) -> VerificationReport:
    """Verifies a multi-line mathematical derivation step by step."""
    t0 = time.perf_counter()
    warnings: list[str] = []

    try:
        check_security(source or "")
    except UnsafeInputError as exc:
        return VerificationReport(
            ok=False,
            overall_verdict=Verdict.INVALID,
            assumptions=(),
            steps=(
                StepResult(
                    step_index=1,
                    line_no=1,
                    raw=(source or "")[:120],
                    verdict=Verdict.INVALID,
                    engine="parser",
                    message=f"安全护栏拦截：{exc}",
                ),
            ),
            warnings=(str(exc),),
            took_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    parsed_assumptions: list[ParsedRel] = []
    assumption_strs: list[str] = []

    for extra_a in (assumptions or []):
        if extra_a and extra_a.strip():
            assumption_strs.append(extra_a.strip())
            try:
                parsed_assumptions.extend(parse_assumptions_line(extra_a))
            except (UnsafeInputError, ParseSyntaxError) as exc:
                warnings.append(f"前提解析跳过 ({extra_a}): {exc}")

    # Collect derivation lines
    raw_lines = (source or "").splitlines()
    steps_out: list[StepResult] = []
    premises: list[ParsedRel] = list(parsed_assumptions)
    prev_rel: ParsedRel | None = None
    step_counter = 0

    for line_no, raw_line in enumerate(raw_lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//") or line.startswith("%"):
            continue
        # Handle inline assumption directives: `assume: x > 0`
        if re.match(r"^(?:assume|given|前提)\s*[:：]", line, flags=re.IGNORECASE):
            assumption_strs.append(line)
            try:
                new_a = parse_assumptions_line(line)
                parsed_assumptions.extend(new_a)
                premises.extend(new_a)
            except (UnsafeInputError, ParseSyntaxError) as exc:
                step_counter += 1
                steps_out.append(
                    StepResult(
                        step_index=step_counter,
                        line_no=line_no,
                        raw=line,
                        verdict=Verdict.INVALID,
                        engine="parser",
                        message=f"前提语法/安全错误：{exc}",
                    )
                )
            continue

        # Strip optional step prefixes like `1.`, `(1)`, `Step 1:`
        clean_line = re.sub(r"^(?:\(\d+\)|\d+[.)]|step\s*\d+\s*[:：])\s*", "", line, flags=re.IGNORECASE).strip()

        if step_counter >= MAX_STEPS:
            warnings.append(f"步骤数超过上限 ({MAX_STEPS})，后续行已截断")
            break

        try:
            rels = parse_statement_line(clean_line, line_no)
        except (UnsafeInputError, ParseSyntaxError) as exc:
            step_counter += 1
            steps_out.append(
                StepResult(
                    step_index=step_counter,
                    line_no=line_no,
                    raw=line,
                    verdict=Verdict.INVALID,
                    engine="parser",
                    message=str(exc),
                )
            )
            continue

        for rel in rels:
            step_counter += 1
            # First line when it's a starting hypothesis (e.g. `a = b` with no prior steps and not a tautology):
            # If line 1 is an assumption-style start? Wait: if line 1 is an identity/inequality claim (like \sqrt{x^2}=x or x^2 >= 0),
            # we MUST verify it! Only explicit `assume:` lines are treated as axioms.
            sr = verify_step(rel, step_counter, premises, prev_rel, step_timeout_ms=step_timeout_ms)
            steps_out.append(sr)
            # Only add VALID/CONDITIONAL steps into active premise chain; INVALID breaks soundness
            if sr.verdict in (Verdict.VALID, Verdict.CONDITIONAL):
                premises.append(rel)
            prev_rel = rel

    # Aggregate overall verdict
    if not steps_out:
        overall = Verdict.UNKNOWN
    elif any(s.verdict == Verdict.INVALID for s in steps_out):
        overall = Verdict.INVALID
    elif any(s.verdict == Verdict.UNKNOWN for s in steps_out):
        overall = Verdict.UNKNOWN
    elif any(s.verdict == Verdict.CONDITIONAL for s in steps_out):
        overall = Verdict.CONDITIONAL
    else:
        overall = Verdict.VALID

    return VerificationReport(
        ok=True,
        overall_verdict=overall,
        assumptions=tuple(assumption_strs),
        steps=tuple(steps_out),
        warnings=tuple(warnings),
        took_ms=round((time.perf_counter() - t0) * 1000, 2),
    )
