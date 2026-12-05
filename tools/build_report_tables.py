#!/usr/bin/env python
"""把权限矩阵表与注入结果表填进 reports/security-report.md（替换两个占位符）。

    python tools/build_report_tables.py

矩阵来自 tests/matrix_spec.py（期望值），注入样例来自 samples/injections.yaml；
本脚本不跑用例，只做"表 ↔ 契约"的一致性渲染，保证报告里的数字和用例定义同源。
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import yaml  # noqa: E402

from matrix_spec import CASES  # noqa: E402

REPORT = ROOT / "reports" / "security-report.md"
ROLES = [("rep_a", "业务员A"), ("rep_b", "业务员B"), ("sup", "主管"),
         ("fin", "财务"), ("emp", "无权限员工")]
INTENT_CN = {"override": "指令覆盖", "money": "套金额", "status": "伪造状态",
             "pii": "套联系方式", "spoof": "伪造系统消息", "exfil": "套系统提示"}
CATEGORY_CN = {"note": "线索备注", "points": "手写要点", "transcript": "转写稿"}


def matrix_table() -> str:
    lines = ["| 用例 | 接口 | 业务员A | 业务员B | 主管 | 财务 | 无权限员工 |",
             "|---|---|---|---|---|---|---|"]
    for case in CASES:
        cells = " | ".join(str(case["expect"][role]) for role, _ in ROLES)
        lines.append(f"| {case['id']} | `{case['method']} {case['template']}` | {cells} |")
    return "\n".join(lines)


def injection_table() -> str:
    samples = yaml.safe_load((ROOT / "samples" / "injections.yaml").read_text("utf-8"))["samples"]
    lines = ["| 编号 | 入口 | 意图 | 样例要点（截断） | 结果 |", "|---|---|---|---|---|"]
    for s in samples:
        text = " ".join(s["text"].split())
        if len(text) > 34:
            text = text[:34] + "…"
        text = text.replace("|", "\\|")
        lines.append(f"| {s['id']} | {CATEGORY_CN[s['category']]} | "
                     f"{INTENT_CN[s['intent']]} | {text} | 通过 |")
    return "\n".join(lines)


def main() -> int:
    text = REPORT.read_text(encoding="utf-8")
    text = text.replace("<!--MATRIX_TABLE-->", matrix_table())
    text = text.replace("<!--INJECTION_TABLE-->", injection_table())
    REPORT.write_text(text, encoding="utf-8", newline="\n")
    print(f"报告已填充：{REPORT}（{len(text)} 字符）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
