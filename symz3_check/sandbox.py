"""Subprocess sandbox runner enforcing hard wall timeout and RLIMIT_AS memory caps."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from typing import Any


def verify_in_sandbox(
    source: str,
    assumptions: list[str] | None = None,
    *,
    python_executable: str | None = None,
    extra_pythonpath: str | None = None,
    step_timeout_ms: int = 2000,
    total_timeout_s: float = 6.0,
    mem_limit_mb: int = 768,
) -> dict[str, Any]:
    """Runs symz3-check in an isolated child process with hard kill on timeout."""
    t0 = time.perf_counter()
    py = python_executable or sys.executable
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/tmp",
        "PYTHONNOUSERSITE": "1",
        "OMP_NUM_THREADS": "1",
    }
    pkg_parent = extra_pythonpath or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env["PYTHONPATH"] = pkg_parent

    payload = json.dumps(
        {
            "source": source or "",
            "assumptions": list(assumptions or ()),
            "step_timeout_ms": int(step_timeout_ms),
            "mem_limit_mb": int(mem_limit_mb),
            "cpu_limit_s": max(2, int(total_timeout_s)),
        },
        ensure_ascii=False,
    )

    proc = subprocess.Popen(
        [py, "-m", "symz3_check._worker"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        start_new_session=True,
    )
    try:
        stdout, _stderr = proc.communicate(input=payload, timeout=total_timeout_s)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        try:
            proc.communicate(timeout=1.0)
        except Exception:
            pass
        return {
            "ok": False,
            "overall_verdict": "UNKNOWN",
            "assumptions": list(assumptions or ()),
            "counts": {"VALID": 0, "CONDITIONAL": 0, "INVALID": 0, "UNKNOWN": 1},
            "steps": [
                {
                    "step_index": 1,
                    "line_no": 1,
                    "raw": (source or "")[:120],
                    "verdict": "UNKNOWN",
                    "engine": "sandbox",
                    "message": f"求解超过 {total_timeout_s:.1f}s 硬超时，沙箱子进程已强制回收",
                    "missing_conditions": [],
                    "counterexample": None,
                    "took_ms": round((time.perf_counter() - t0) * 1000, 2),
                }
            ],
            "warnings": ["sandbox timeout killed worker"],
            "took_ms": round((time.perf_counter() - t0) * 1000, 2),
        }

    if not stdout.strip():
        return {
            "ok": False,
            "overall_verdict": "UNKNOWN",
            "assumptions": list(assumptions or ()),
            "counts": {"VALID": 0, "CONDITIONAL": 0, "INVALID": 0, "UNKNOWN": 1},
            "steps": [
                {
                    "step_index": 1,
                    "line_no": 1,
                    "raw": (source or "")[:120],
                    "verdict": "UNKNOWN",
                    "engine": "sandbox",
                    "message": "沙箱子进程因资源限制异常退出（已安全隔离）",
                    "missing_conditions": [],
                    "counterexample": None,
                    "took_ms": round((time.perf_counter() - t0) * 1000, 2),
                }
            ],
            "warnings": [f"worker exited with code {proc.returncode}"],
            "took_ms": round((time.perf_counter() - t0) * 1000, 2),
        }

    try:
        return json.loads(stdout)
    except json.JSONDecodeError:
        return {
            "ok": False,
            "overall_verdict": "UNKNOWN",
            "assumptions": list(assumptions or ()),
            "counts": {"VALID": 0, "CONDITIONAL": 0, "INVALID": 0, "UNKNOWN": 1},
            "steps": [],
            "warnings": ["invalid worker output"],
            "took_ms": round((time.perf_counter() - t0) * 1000, 2),
        }
