# symz3-check

**Sandboxed SymPy + Z3 SMT Line-by-Line Mathematical Derivation Verifier** — pure whitelist recursive-descent parsing (zero `sympify`/`eval`/`exec`), algebraic & domain-trap auditing, formal Z3 counterexamples, and subprocess resource isolation.

## Why symz3-check?

Symbolic algebra tools blindly simplify expressions without flagging lost domain assumptions, while untrusted calls to `sympy.sympify()` expose arbitrary code execution (`eval`). `symz3-check` combines:

1. **Whitelist Recursive-Descent Parser (`symz3_check/safe_parser.py`)**
   - Never calls `sympify()`, `eval()`, or `exec()`.
   - Lexically rejects `__`, `import`, `eval`, `exec`, `lambda`, `open(`, `os.`, `sys.`, `subprocess`, etc.
   - Enforces hard caps on total length (`4096` chars), line length (`400`), step count (`40`), nesting depth (`32`), and numeric exponents (`<= 128`) to prevent polynomial expansion DoS.
2. **Two-Tier Hybrid Verifier (`symz3_check/verifier.py`)**
   - **SymPy Symbolic & Domain Audit Layer**: verifies algebraic/trig/exp identities, derivatives (`\frac{d}{dx}`), indefinite integrals (`\int f\,dx = F`), and explicitly catches classic pitfalls:
     - **Division-by-zero cancellation** (e.g., `a = b ⇒ (a-b)(a+b) = b(a-b) ⇒ a+b = b ⇒ 2 = 1`)
     - **Missing radical non-negativity** (`\sqrt{x^2} = x` → `CONDITIONAL`, missing `x >= 0`)
     - **Missing logarithm positivity** (`\ln(ab) = \ln a + \ln b` → `CONDITIONAL`, missing `a > 0, b > 0`)
     - **Squaring extraneous roots** (`x^2 = y^2 ⇒ x = y` → `CONDITIONAL` with counterexample)
     - **Inequality sign-flip omission** (`a < b ⇒ ca < cb` without `c > 0`)
   - **Z3 SMT Formal Layer**: encodes `Assumptions ∧ Prev ∧ ¬Curr` into Z3 Real arithmetic; `UNSAT` proves `VALID`, `SAT` extracts a concrete numeric **counterexample witness** with evaluated LHS/RHS values.
3. **Subprocess Sandbox (`symz3_check/sandbox.py`)**
   - Executes inside an isolated child process with `RLIMIT_AS` virtual memory cap, CPU limit, and wall-clock `SIGKILL` timeout (default `2s` per step, `6s` total).

## Four-State Line Verdicts

| Verdict | Meaning |
| :--- | :--- |
| `VALID` | Formally proven under active assumptions (`SymPy` identity or `Z3 UNSAT`). |
| `CONDITIONAL` | Symbolically valid only after adding explicit missing side-conditions (e.g., `x >= 0`, `x != 0`). |
| `INVALID` | False step or illegal zero division; includes concrete Z3 counterexample witness when available. |
| `UNKNOWN` | Beyond SMT/symbolic decidability or hit sandbox timeout. |

## Test Suite & Verification Metrics

- **56 / 56 `pytest` cases passing in `0.83 s`**:
  - 14 algebraic, trigonometric, exponential, and chained-equation identity checks
  - 7 calculus differentiation & integration checks
  - 12 classic mathematical fallacy & domain-trap audits (`1=2`, `\sqrt{x^2}=x`, `\ln(ab)`, extraneous roots, inequality sign-flip)
  - 9 Z3 SMT inequality proofs & independently verified numeric counterexamples
  - 14 security RCE rejection, huge-exponent DoS guardrail, subprocess sandbox & CLI tests

## Quickstart

```bash
pip install -e .
pytest -v

# Verify from CLI
printf 'assume: x >= 0\n\\sqrt{x^2} = x\n' | symz3-check verify - --strict --json
```

```python
from symz3_check import verify_in_sandbox

report = verify_in_sandbox(
    "assume: a = b, a != 0\n"
    "a^2 = a b\n"
    "(a - b)(a + b) = b(a - b)\n"
    "a + b = b\n"
)
print(report["overall_verdict"])  # INVALID (division by zero on step 3)
```

## License

MIT
