"""Isolated subprocess worker invoked by sandbox.py."""

from __future__ import annotations

import json
import os
import resource
import sys

from .verifier import verify_derivation


def _apply_limits(mem_limit_mb: int, cpu_limit_s: int) -> None:
    # Apply strict virtual memory cap on Linux where RLIMIT_AS works reliably with libz3.so
    if sys.platform.startswith("linux") and mem_limit_mb > 0:
        mem_bytes = int(mem_limit_mb) * 1024 * 1024
        try:
            resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        except (ValueError, OSError):
            pass
    if cpu_limit_s > 0:
        try:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit_s, cpu_limit_s))
        except (ValueError, OSError):
            pass


def main() -> int:
    try:
        raw = sys.stdin.read()
        req = json.loads(raw) if raw.strip() else {}
        mem_mb = int(req.get("mem_limit_mb") or 768)
        cpu_s = int(req.get("cpu_limit_s") or 6)
        _apply_limits(mem_mb, cpu_s)

        source = str(req.get("source") or "")
        assumptions = req.get("assumptions") if isinstance(req.get("assumptions"), list) else []
        step_timeout_ms = int(req.get("step_timeout_ms") or 1500)

        rep = verify_derivation(source, assumptions=assumptions, step_timeout_ms=step_timeout_ms)
        sys.stdout.write(json.dumps(rep.to_dict(), ensure_ascii=False))
        sys.stdout.flush()
        return 0
    except MemoryError:
        sys.stdout.write(
            json.dumps(
                {
                    "ok": False,
                    "overall_verdict": "UNKNOWN",
                    "assumptions": [],
                    "counts": {"VALID": 0, "CONDITIONAL": 0, "INVALID": 0, "UNKNOWN": 1},
                    "steps": [
                        {
                            "step_index": 1,
                            "line_no": 1,
                            "raw": "",
                            "verdict": "UNKNOWN",
                            "engine": "sandbox",
                            "message": "沙箱内存超限，已安全中止",
                            "missing_conditions": [],
                            "counterexample": None,
                            "took_ms": 0.0,
                        }
                    ],
                    "warnings": ["memory limit exceeded"],
                    "took_ms": 0.0,
                },
                ensure_ascii=False,
            )
        )
        return 0
    except Exception as exc:
        sys.stdout.write(
            json.dumps(
                {
                    "ok": False,
                    "overall_verdict": "INVALID",
                    "assumptions": [],
                    "counts": {"VALID": 0, "CONDITIONAL": 0, "INVALID": 1, "UNKNOWN": 0},
                    "steps": [
                        {
                            "step_index": 1,
                            "line_no": 1,
                            "raw": "",
                            "verdict": "INVALID",
                            "engine": "sandbox",
                            "message": f"解析/求解拦截：{exc}",
                            "missing_conditions": [],
                            "counterexample": None,
                            "took_ms": 0.0,
                        }
                    ],
                    "warnings": [str(exc)],
                    "took_ms": 0.0,
                },
                ensure_ascii=False,
            )
        )
        return 0


if __name__ == "__main__":
    os.environ.setdefault("OMP_NUM_THREADS", "1")
    sys.exit(main())
