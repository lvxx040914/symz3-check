"""Whitelist-only recursive-descent LaTeX/math parser producing safe SymPy ASTs.

SECURITY INVARIANT:
- NEVER calls sympy.sympify(), eval(), exec(), or compile().
- Rejects forbidden identifiers/tokens (__, import, eval, exec, lambda, open, etc.) at lex time.
- Enforces hard caps on total source length, line length, nesting depth, and numeric exponents.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
import re
from typing import Any

import sympy as sp

MAX_TOTAL_LEN = 4096
MAX_LINE_LEN = 400
MAX_STEPS = 40
MAX_AST_DEPTH = 32
MAX_EXPONENT = 128
MAX_FACTORIAL = 20

FORBIDDEN_SUBSTRINGS = (
    "__",
    "import",
    "eval",
    "exec",
    "lambda",
    "compile",
    "open(",
    "globals",
    "locals",
    "getattr",
    "setattr",
    "delattr",
    "builtins",
    "subprocess",
    "os.",
    "sys.",
    "popen",
    "system(",
    "shutil",
    "__class__",
)

LAYOUT_CMDS = frozenset({
    "displaystyle", "textstyle", "scriptstyle",
    "left", "right", "big", "Big", "bigg", "Bigg",
    "bigl", "bigr", "Bigl", "Bigr", "limits", "nolimits",
    "quad", "qquad", ",", "!", ";", ":", " ",
})

ALLOWED_FUNCS = frozenset({
    "sin", "cos", "tan", "cot", "sec", "csc",
    "arcsin", "arccos", "arctan",
    "sinh", "cosh", "tanh",
    "ln", "log", "exp", "abs",
})

GREEK_VARS = frozenset({
    "alpha", "beta", "gamma", "delta", "epsilon", "varepsilon", "theta",
    "lambda", "mu", "nu", "xi", "rho", "sigma", "tau", "phi", "varphi", "omega",
})

REL_CMDS: dict[str, str] = {
    "le": "<=", "leq": "<=", "leqslant": "<=",
    "ge": ">=", "geq": ">=", "geqslant": ">=",
    "ne": "!=", "neq": "!=",
    "implies": "=>", "Rightarrow": "=>",
    "iff": "<=>", "Leftrightarrow": "<=>",
}

OP_CMDS: dict[str, str] = {
    "times": "*", "cdot": "*", "ast": "*",
    "div": "/",
}


class UnsafeInputError(ValueError):
    """Raised when input violates whitelist security or resource limits."""


class ParseSyntaxError(ValueError):
    """Raised on syntactically invalid math expressions."""


@dataclass(frozen=True)
class Tok:
    kind: str  # NUM, IDENT, CMD, OP, REL, LPAREN, RPAREN, LBRACE, RBRACE, LBRACK, RBRACK, CARET, UNDERSCORE, PIPE, COMMA, EOF
    val: str
    pos: int


@dataclass(frozen=True)
class ParsedRel:
    op: str  # "=", "!=", "<", "<=", ">", ">="
    lhs: sp.Expr
    rhs: sp.Expr
    raw: str
    line_no: int
    has_sqrt_sq: bool = False
    has_log_ops: bool = False
    has_integral: bool = False
    integral_integrand: sp.Expr | None = None
    integral_var: sp.Symbol | None = None
    integral_rhs: sp.Expr | None = None
    divisors: tuple[sp.Expr, ...] = ()
    log_args: tuple[sp.Expr, ...] = ()
    sqrt_args: tuple[sp.Expr, ...] = ()


def check_security(text: str) -> None:
    if len(text) > MAX_TOTAL_LEN:
        raise UnsafeInputError(f"Input exceeds maximum allowed length ({MAX_TOTAL_LEN} chars)")
    low = text.lower()
    for bad in FORBIDDEN_SUBSTRINGS:
        # Allow \lambda in LaTeX (preceded by backslash), reject bare 'lambda'
        if bad == "lambda":
            if re.search(r"(?<!\\)\blambda\b", low):
                raise UnsafeInputError("Forbidden keyword 'lambda' rejected by security filter")
            continue
        if bad in low:
            raise UnsafeInputError(f"Forbidden token {bad!r} rejected by security filter")


def strip_delims(s: str) -> str:
    s = s.strip()
    if s.startswith("$$") and s.endswith("$$") and len(s) >= 4:
        s = s[2:-2].strip()
    elif s.startswith("$") and s.endswith("$") and len(s) >= 2:
        s = s[1:-1].strip()
    elif s.startswith("\\[") and s.endswith("\\]") and len(s) >= 4:
        s = s[2:-2].strip()
    elif s.startswith("\\(") and s.endswith("\\)") and len(s) >= 4:
        s = s[2:-2].strip()
    return s


def lex(expr_str: str) -> list[Tok]:
    s = strip_delims(expr_str)
    if len(s) > MAX_LINE_LEN:
        raise UnsafeInputError(f"Line exceeds max length ({MAX_LINE_LEN} chars)")
    check_security(s)

    n = len(s)
    i = 0
    toks: list[Tok] = []
    while i < n:
        ch = s[i]
        if ch.isspace():
            i += 1
            continue

        if ch == "\\":
            start = i
            i += 1
            if i >= n:
                raise ParseSyntaxError(f"Trailing backslash at {start}")
            if s[i].isalpha():
                j = i
                while j < n and s[j].isalpha():
                    j += 1
                cmd = s[i:j]
                i = j
            else:
                cmd = s[i]
                i += 1

            if cmd in LAYOUT_CMDS:
                continue
            if cmd in ("dfrac", "tfrac"):
                toks.append(Tok("CMD", "frac", start))
                continue
            if cmd == "operatorname":
                # Parse \operatorname{abs}
                while i < n and s[i].isspace():
                    i += 1
                if i < n and s[i] == "{":
                    end_b = s.find("}", i + 1)
                    if end_b == -1:
                        raise ParseSyntaxError("Unclosed \\operatorname{...}")
                    name = s[i + 1 : end_b].strip()
                    i = end_b + 1
                    if name in ALLOWED_FUNCS:
                        toks.append(Tok("CMD", name, start))
                        continue
                    raise UnsafeInputError(f"Unsupported operatorname {name!r}")
                raise ParseSyntaxError("Expected '{' after \\operatorname")
            if cmd in ("mathrm", "mathbf", "mathit"):
                # Unwrap simple \mathrm{d}
                while i < n and s[i].isspace():
                    i += 1
                if i < n and s[i] == "{":
                    end_b = s.find("}", i + 1)
                    if end_b != -1:
                        inner = s[i + 1 : end_b].strip()
                        i = end_b + 1
                        if len(inner) == 1 and inner.isalpha():
                            toks.append(Tok("IDENT", inner, start))
                            continue
                raise ParseSyntaxError(f"Unsupported \\{cmd} wrapper")
            if cmd in REL_CMDS:
                toks.append(Tok("REL", REL_CMDS[cmd], start))
                continue
            if cmd in OP_CMDS:
                toks.append(Tok("OP", OP_CMDS[cmd], start))
                continue
            if cmd in ("frac", "sqrt", "int", "pi", "infty") or cmd in ALLOWED_FUNCS or cmd in GREEK_VARS:
                toks.append(Tok("CMD", cmd, start))
                continue
            raise UnsafeInputError(f"Unsupported or disallowed LaTeX command '\\{cmd}'")

        if ch.isdigit() or (ch == "." and i + 1 < n and s[i + 1].isdigit()):
            start = i
            dot = ch == "."
            i += 1
            while i < n and (s[i].isdigit() or (s[i] == "." and not dot)):
                if s[i] == ".":
                    dot = True
                i += 1
            toks.append(Tok("NUM", s[start:i], start))
            continue

        if ch.isalpha():
            start = i
            j = i
            while j < n and s[j].isalpha():
                j += 1
            word = s[i:j]
            # Recognize plain-text function names like sin(x), cos(x), ln(x), sqrt(x), abs(x), pi
            if word in ALLOWED_FUNCS or word in ("sqrt", "pi", "diff", "int"):
                toks.append(Tok("CMD", word, start))
                i = j
            else:
                # Split into single-character math variables (implicit multiplication: ab -> a * b, dx -> d * x)
                for k, c in enumerate(word):
                    toks.append(Tok("IDENT", c, start + k))
                i = j
            continue

        if i + 1 < n:
            two = s[i : i + 2]
            if two in ("<=", ">=", "!=", "=>"):
                toks.append(Tok("REL", two, i))
                i += 2
                continue
            if two == "**":
                toks.append(Tok("CARET", "^", i))
                i += 2
                continue

        if ch in ("+", "-", "*", "/", "!"):
            toks.append(Tok("OP", ch, i))
        elif ch in ("=", "<", ">"):
            toks.append(Tok("REL", ch, i))
        elif ch == "(":
            toks.append(Tok("LPAREN", "(", i))
        elif ch == ")":
            toks.append(Tok("RPAREN", ")", i))
        elif ch == "{":
            toks.append(Tok("LBRACE", "{", i))
        elif ch == "}":
            toks.append(Tok("RBRACE", "}", i))
        elif ch == "[":
            toks.append(Tok("LBRACK", "[", i))
        elif ch == "]":
            toks.append(Tok("RBRACK", "]", i))
        elif ch == "^":
            toks.append(Tok("CARET", "^", i))
        elif ch == "_":
            toks.append(Tok("UNDERSCORE", "_", i))
        elif ch == "|":
            toks.append(Tok("PIPE", "|", i))
        elif ch == ",":
            toks.append(Tok("COMMA", ",", i))
        else:
            uni_rel = {"≤": "<=", "≥": ">=", "≠": "!="}
            uni_op = {"×": "*", "·": "*", "÷": "/", "−": "-"}
            if ch in uni_rel:
                toks.append(Tok("REL", uni_rel[ch], i))
            elif ch in uni_op:
                toks.append(Tok("OP", uni_op[ch], i))
            elif ch == "π":
                toks.append(Tok("CMD", "pi", i))
            else:
                raise UnsafeInputError(f"Disallowed character {ch!r} at pos {i}")
        i += 1

    toks.append(Tok("EOF", "", n))
    return toks


class _ExprParser:
    def __init__(self, tokens: list[Tok]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.depth = 0
        self.divisors: list[sp.Expr] = []
        self.log_args: list[sp.Expr] = []
        self.sqrt_args: list[sp.Expr] = []
        self.has_integral = False
        self.integral_spec: tuple[sp.Expr, sp.Symbol] | None = None

    def peek(self, off: int = 0) -> Tok:
        idx = self.pos + off
        if 0 <= idx < len(self.tokens):
            return self.tokens[idx]
        return self.tokens[-1]

    def advance(self) -> Tok:
        t = self.peek()
        if self.pos < len(self.tokens) - 1:
            self.pos += 1
        return t

    def expect(self, kind: str, val: str | None = None) -> Tok:
        t = self.peek()
        if t.kind != kind or (val is not None and t.val != val):
            raise ParseSyntaxError(f"Expected {kind} {val or ''} at pos {t.pos}, got {t.kind}({t.val!r})")
        return self.advance()

    def _enter(self) -> None:
        self.depth += 1
        if self.depth > MAX_AST_DEPTH:
            raise UnsafeInputError(f"Expression nesting exceeds max depth ({MAX_AST_DEPTH})")

    def _exit(self) -> None:
        self.depth = max(0, self.depth - 1)

    def _can_implicit_mul(self, tok: Tok) -> bool:
        return tok.kind in ("NUM", "IDENT", "CMD", "LPAREN", "LBRACE")

    def parse_chain(self) -> tuple[list[sp.Expr], list[str]]:
        """Parses an expression or chained relation `A = B = C` or `A <= B`."""
        exprs: list[sp.Expr] = [self.parse_add()]
        ops: list[str] = []
        while self.peek().kind == "REL":
            op = self.advance().val
            if op in ("=>", "<=>"):
                raise ParseSyntaxError(f"Put each implication step on its own line (found {op})")
            ops.append(op)
            exprs.append(self.parse_add())
        if self.peek().kind != "EOF":
            raise ParseSyntaxError(f"Unexpected trailing token {self.peek().val!r} at pos {self.peek().pos}")
        return exprs, ops

    def parse_add(self) -> sp.Expr:
        self._enter()
        try:
            left = self.parse_mul()
            while self.peek().kind == "OP" and self.peek().val in ("+", "-"):
                op = self.advance().val
                right = self.parse_mul()
                left = sp.Add(left, right) if op == "+" else sp.Add(left, sp.Mul(sp.Integer(-1), right))
            return left
        finally:
            self._exit()

    def parse_mul(self) -> sp.Expr:
        self._enter()
        try:
            left = self.parse_unary()
            while True:
                t = self.peek()
                if t.kind == "OP" and t.val == "*":
                    self.advance()
                    left = sp.Mul(left, self.parse_unary())
                elif t.kind == "OP" and t.val == "/":
                    self.advance()
                    den = self.parse_unary()
                    self.divisors.append(den)
                    left = sp.Mul(left, sp.Pow(den, sp.Integer(-1)))
                elif self._can_implicit_mul(t):
                    # Special case: \frac{d}{dx} followed by expression -> differentiate
                    left = sp.Mul(left, self.parse_unary())
                else:
                    break
            return left
        finally:
            self._exit()

    def parse_unary(self) -> sp.Expr:
        self._enter()
        try:
            t = self.peek()
            if t.kind == "OP" and t.val == "+":
                self.advance()
                return self.parse_unary()
            if t.kind == "OP" and t.val == "-":
                self.advance()
                return sp.Mul(sp.Integer(-1), self.parse_unary())
            return self.parse_power()
        finally:
            self._exit()

    def parse_power(self) -> sp.Expr:
        self._enter()
        try:
            base = self.parse_primary()
            while True:
                t = self.peek()
                if t.kind == "CARET":
                    self.advance()
                    exp = self.parse_script_arg()
                    self._check_safe_exponent(exp)
                    base = sp.Pow(base, exp)
                elif t.kind == "OP" and t.val == "!":
                    self.advance()
                    if base.is_Integer and int(base) > MAX_FACTORIAL:
                        raise UnsafeInputError(f"Factorial argument exceeds limit ({MAX_FACTORIAL})")
                    base = sp.factorial(base)
                else:
                    break
            return base
        finally:
            self._exit()

    def _check_safe_exponent(self, exp: sp.Expr) -> None:
        if exp.is_number:
            try:
                val = abs(float(exp.evalf()))
                if val > MAX_EXPONENT:
                    raise UnsafeInputError(f"Numeric exponent {val:g} exceeds safe cap ({MAX_EXPONENT})")
            except UnsafeInputError:
                raise
            except Exception:
                pass

    def parse_script_arg(self) -> sp.Expr:
        t = self.peek()
        if t.kind == "LBRACE":
            self.advance()
            inner = self.parse_add()
            self.expect("RBRACE")
            return inner
        if t.kind == "OP" and t.val == "-":
            self.advance()
            return sp.Mul(sp.Integer(-1), self.parse_script_arg())
        return self.parse_primary()

    def parse_primary(self) -> sp.Expr:
        self._enter()
        try:
            t = self.peek()
            if t.kind == "NUM":
                self.advance()
                if "." in t.val:
                    d = Decimal(t.val)
                    sign, digits, exp = d.as_tuple()
                    int_val = int("".join(str(x) for x in digits) or "0")
                    if sign:
                        int_val = -int_val
                    if exp < 0:
                        return sp.Rational(int_val, 10 ** (-exp))
                    return sp.Integer(int_val * (10 ** exp))
                if len(t.val) > 18:
                    raise UnsafeInputError("Integer literal too large")
                return sp.Integer(int(t.val))

            if t.kind == "IDENT":
                self.advance()
                if t.val == "e" and self.peek().kind == "CARET":
                    return sp.E
                name = t.val
                if self.peek().kind == "UNDERSCORE":
                    self.advance()
                    sub_t = self.peek()
                    if sub_t.kind in ("NUM", "IDENT"):
                        self.advance()
                        name = f"{name}_{sub_t.val}"
                    elif sub_t.kind == "LBRACE":
                        self.advance()
                        parts = []
                        while self.peek().kind not in ("RBRACE", "EOF"):
                            parts.append(self.advance().val)
                        self.expect("RBRACE")
                        name = f"{name}_{''.join(parts)}"
                return sp.Symbol(name, real=True)

            if t.kind == "LPAREN":
                self.advance()
                expr = self.parse_add()
                self.expect("RPAREN")
                return expr

            if t.kind == "LBRACE":
                self.advance()
                expr = self.parse_add()
                self.expect("RBRACE")
                return expr

            if t.kind == "PIPE":
                self.advance()
                expr = self.parse_add()
                self.expect("PIPE")
                return sp.Abs(expr)

            if t.kind == "CMD":
                return self.parse_cmd()

            raise ParseSyntaxError(f"Unexpected token {t.kind}({t.val!r}) at pos {t.pos}")
        finally:
            self._exit()

    def parse_cmd(self) -> sp.Expr:
        t = self.advance()
        cmd = t.val

        if cmd == "pi":
            return sp.pi
        if cmd == "infty":
            return sp.oo
        if cmd in GREEK_VARS:
            canon = cmd[3:] if cmd.startswith("var") and len(cmd) > 3 else cmd
            return sp.Symbol(canon, real=True)

        if cmd == "frac":
            # Detect derivative operator \frac{d}{dx} <expr>
            saved = self.pos
            if self._try_parse_deriv_prefix():
                var_sym = self._consume_deriv_var()
                target = self.parse_primary() if self.peek().kind in ("LPAREN", "LBRACE") else self.parse_unary()
                return sp.diff(target, var_sym)
            self.pos = saved

            num = self.parse_script_arg()
            den = self.parse_script_arg()
            self.divisors.append(den)
            return sp.Mul(num, sp.Pow(den, sp.Integer(-1)))

        if cmd == "diff":
            # diff(expr, x)
            self.expect("LPAREN")
            target = self.parse_add()
            self.expect("COMMA")
            var_sym = self.parse_primary()
            self.expect("RPAREN")
            if not isinstance(var_sym, sp.Symbol):
                raise ParseSyntaxError("diff() second argument must be a variable")
            return sp.diff(target, var_sym)

        if cmd == "sqrt":
            idx: sp.Expr | None = None
            if self.peek().kind == "LBRACK":
                self.advance()
                idx = self.parse_add()
                self.expect("RBRACK")
            rad = self.parse_script_arg() if self.peek().kind == "LBRACE" else self.parse_primary()
            if idx is None or idx == sp.Integer(2):
                self.sqrt_args.append(rad)
                return sp.sqrt(rad)
            return sp.Pow(rad, sp.Pow(idx, sp.Integer(-1)))

        if cmd == "int":
            lower: sp.Expr | None = None
            upper: sp.Expr | None = None
            for _ in range(2):
                if self.peek().kind == "UNDERSCORE":
                    self.advance()
                    lower = self.parse_script_arg()
                elif self.peek().kind == "CARET":
                    self.advance()
                    upper = self.parse_script_arg()
            # Parse integrand factors while stopping cleanly at differential `d <var>`
            factors: list[sp.Expr] = []
            diff_var: sp.Symbol | None = None
            while True:
                t0, t1 = self.peek(0), self.peek(1)
                if t0.kind == "IDENT" and t0.val == "d" and t1.kind == "IDENT":
                    self.advance()  # consume 'd'
                    v_tok = self.advance()
                    diff_var = sp.Symbol(v_tok.val, real=True)
                    break
                if t0.kind == "OP" and t0.val == "*":
                    self.advance()
                    continue
                if t0.kind == "OP" and t0.val == "/":
                    self.advance()
                    den = self.parse_unary()
                    self.divisors.append(den)
                    if factors:
                        factors[-1] = sp.Mul(factors[-1], sp.Pow(den, sp.Integer(-1)))
                    else:
                        factors.append(sp.Pow(den, sp.Integer(-1)))
                    continue
                if self._can_implicit_mul(t0) or (t0.kind == "OP" and t0.val == "-" and not factors):
                    factors.append(self.parse_unary())
                else:
                    break
            integrand = sp.Mul(*factors) if factors else sp.Integer(1)
            if lower is not None and upper is not None and diff_var is not None:
                return sp.integrate(integrand, (diff_var, lower, upper))
            if diff_var is not None:
                self.has_integral = True
                self.integral_spec = (integrand, diff_var)
                return sp.Integral(integrand, diff_var)
            raise ParseSyntaxError("Integral missing differential variable (e.g. dx)")

        if cmd in ALLOWED_FUNCS:
            pwr: sp.Expr | None = None
            if self.peek().kind == "CARET":
                self.advance()
                pwr = self.parse_script_arg()
                self._check_safe_exponent(pwr)
            arg = self.parse_primary() if self.peek().kind in ("LPAREN", "LBRACE") else self.parse_unary()
            fn_map: dict[str, Any] = {
                "sin": sp.sin, "cos": sp.cos, "tan": sp.tan,
                "cot": sp.cot, "sec": sp.sec, "csc": sp.csc,
                "arcsin": sp.asin, "arccos": sp.acos, "arctan": sp.atan,
                "sinh": sp.sinh, "cosh": sp.cosh, "tanh": sp.tanh,
                "ln": sp.log, "log": sp.log, "exp": sp.exp, "abs": sp.Abs,
            }
            if cmd in ("ln", "log"):
                self.log_args.append(arg)
            res = fn_map[cmd](arg)
            if pwr is not None:
                res = sp.Pow(res, pwr)
            return res

        raise UnsafeInputError(f"Disallowed command {cmd!r}")

    def _try_parse_deriv_prefix(self) -> bool:
        """Checks if upcoming tokens are `{d}{dx}`."""
        t0, t1, t2 = self.peek(0), self.peek(1), self.peek(2)
        t3, t4, t5, t6 = self.peek(3), self.peek(4), self.peek(5), self.peek(6)
        return (
            t0.kind == "LBRACE" and t1.kind == "IDENT" and t1.val == "d" and t2.kind == "RBRACE"
            and t3.kind == "LBRACE" and t4.kind == "IDENT" and t4.val == "d"
            and t5.kind == "IDENT" and t6.kind == "RBRACE"
        )

    def _consume_deriv_var(self) -> sp.Symbol:
        for _ in range(5):
            self.advance()
        v_tok = self.advance()
        self.expect("RBRACE")
        return sp.Symbol(v_tok.val, real=True)


def _extract_sympy_diff(body: sp.Expr) -> tuple[sp.Expr, sp.Symbol | None]:
    """Splits `integrand * d * x` into `(integrand, x)`."""
    d_sym = sp.Symbol("d", real=True)
    if isinstance(body, sp.Mul):
        args = list(body.args)
        if d_sym in args:
            args.remove(d_sym)
            # Prefer x/t/u/y as differential variable if present among symbol factors
            sym_factors = [a for a in args if isinstance(a, sp.Symbol)]
            preferred = [s for s in sym_factors if s.name in ("x", "t", "u", "y", "s", "z")]
            diff_v = preferred[-1] if preferred else (sym_factors[-1] if sym_factors else None)
            if diff_v is not None:
                args.remove(diff_v)
                integrand = sp.Mul(*args) if args else sp.Integer(1)
                return integrand, diff_v
    return body, None


def _has_sqrt_of_square(expr: sp.Expr, sqrt_args: list[sp.Expr] | None = None) -> bool:
    for arg in (sqrt_args or ()):
        if isinstance(arg, sp.Pow) and arg.exp.is_Integer and int(arg.exp) % 2 == 0:
            return True
        if isinstance(arg, sp.Mul):
            if any(isinstance(a, sp.Pow) and a.exp.is_Integer and int(a.exp) % 2 == 0 for a in arg.args):
                return True
    for node in sp.preorder_traversal(expr):
        if isinstance(node, sp.Pow) and node.exp == sp.Rational(1, 2):
            base = node.base
            if isinstance(base, sp.Pow) and base.exp.is_Integer and int(base.exp) % 2 == 0:
                return True
    return False


def parse_statement_line(line: str, line_no: int) -> list[ParsedRel]:
    """Parses a single derivation line into 1+ ParsedRel steps (splits chained A = B = C)."""
    toks = lex(line)
    p = _ExprParser(toks)
    exprs, ops = p.parse_chain()
    if not ops:
        raise ParseSyntaxError(f"Line {line_no} must contain a relation (=, <, <=, >, >=, !=)")

    rels: list[ParsedRel] = []
    for idx, op in enumerate(ops):
        lhs, rhs = exprs[idx], exprs[idx + 1]
        sub_raw = line.strip() if len(ops) == 1 else f"{sp.latex(lhs)} {op} {sp.latex(rhs)}"
        has_sq = _has_sqrt_of_square(lhs, p.sqrt_args) or _has_sqrt_of_square(rhs, p.sqrt_args)
        is_int_step = (
            p.has_integral
            and p.integral_spec is not None
            and op == "="
            and isinstance(lhs, sp.Integral)
        )
        rels.append(
            ParsedRel(
                op=op,
                lhs=lhs,
                rhs=rhs,
                raw=sub_raw,
                line_no=line_no,
                has_sqrt_sq=has_sq,
                has_log_ops=bool(p.log_args),
                has_integral=is_int_step,
                integral_integrand=p.integral_spec[0] if is_int_step and p.integral_spec else None,
                integral_var=p.integral_spec[1] if is_int_step and p.integral_spec else None,
                integral_rhs=rhs if is_int_step else None,
                divisors=tuple(p.divisors),
                log_args=tuple(p.log_args),
                sqrt_args=tuple(p.sqrt_args),
            )
        )
    return rels


def parse_assumptions_line(text: str) -> list[ParsedRel]:
    """Parses `assume: x > 0, y != 0` into assumption ParsedRels."""
    body = re.sub(r"^\s*(?:assume|given|前提)\s*[:：]\s*", "", text, flags=re.IGNORECASE).strip()
    if not body:
        return []
    out: list[ParsedRel] = []
    for chunk in body.split(","):
        part = chunk.strip()
        if not part:
            continue
        # Ignore benign domain declaration `x \in \mathbb{R}` since all symbols default to real
        if re.search(r"\\in\s*\\mathbb\{R\}|in\s+R$", part):
            continue
        out.extend(parse_statement_line(part, 0))
    return out
