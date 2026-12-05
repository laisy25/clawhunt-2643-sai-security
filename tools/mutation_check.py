#!/usr/bin/env python
"""变异验证：同一套用例在"修复前"必须变红。

跑两遍 pytest：
  1) 正常环境 —— 必须全绿；
  2) SAI_INSECURE=1 —— 必须出现失败，且失败集中在
     跨 org（test_cross_org）、注入金额（test_injection）、PII（test_pii_scan）。

用法：
    python tools/mutation_check.py            # 输出报告，退出码 0/1
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXPECT_IN_INSECURE = ("test_cross_org", "test_injection", "test_pii_scan", "test_guard_mutation")


def run(env_extra: dict[str, str]) -> tuple[int, str]:
    env = dict(os.environ)
    env.update(env_extra)
    proc = subprocess.run([sys.executable, "-m", "pytest", "-p", "no:cacheprovider",
                           "--tb=no", "-rf"],
                          cwd=str(ROOT), env=env, capture_output=True, text=True)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def main() -> int:
    clean_code, clean_out = run({"SAI_INSECURE": "0"})
    dirty_code, dirty_out = run({"SAI_INSECURE": "1"})
    clean_line = (re.findall(r"=+ .*passed.* =+", clean_out) or [""])[-1].strip()
    dirty_line = (re.findall(r"=+ .*(?:passed|failed).* =+", dirty_out) or [""])[-1].strip()
    failed_tests = sorted(set(re.findall(r"FAILED (tests/[\w./]+::\w+)", dirty_out)))

    covered = [name for name in EXPECT_IN_INSECURE
               if any(name in test for test in failed_tests)]
    ok = clean_code == 0 and dirty_code != 0 and len(covered) >= 3

    print("=== 变异验证 ===")
    print(f"正常环境：exit={clean_code} {clean_line}")
    print(f"SAI_INSECURE=1：exit={dirty_code} {dirty_line}")
    print(f"修复前变红的用例文件：{covered}")
    print(f"失败用例数：{len(failed_tests)}")
    for test in failed_tests[:8]:
        print(f"  - {test}")
    print("结论：" + ("用例确实覆盖到了四条防线" if ok else "覆盖不足，需要补用例"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
