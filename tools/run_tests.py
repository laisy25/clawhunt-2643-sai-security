#!/usr/bin/env python
"""跑测试并把结果写成 UTF-8（PowerShell 的 `>` 会产出 UTF-16，Node 读不到 passed）。

    python tools/run_tests.py                       # 写 evidence/tests.txt
    python tools/run_tests.py --out evidence/baseline-tests.txt --insecure

不加 -q：汇总行要完整（"258 passed in 11.04s"）。
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="evidence/tests.txt")
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args(argv)

    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["SAI_INSECURE"] = "1" if args.insecure else "0"
    proc = subprocess.run([sys.executable, "-m", "pytest", "-p", "no:cacheprovider"],
                          cwd=str(ROOT), env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    output = (proc.stdout or "") + (proc.stderr or "")
    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = ROOT / out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(output, encoding="utf-8", newline="\n")
    summary = (re.findall(r"=+ .*(?:passed|failed).* =+", output) or [""])[-1].strip()
    print(f"exit={proc.returncode} | {summary}")
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
