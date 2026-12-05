#!/usr/bin/env python
"""敏感信息扫描：手机号 / 邮箱 / 身份证 / 座机。

覆盖对象：
  - logs/model-requests.jsonl   （模型请求体，落盘即脱敏后的版本）
  - logs/model-responses.jsonl  （模型响应体）
  - logs/app.log                （访问日志，含 query string）

用法：
    python tools/scan_pii.py --paths logs --fail-on-hit
    python tools/scan_pii.py --self-test        # 扫描器自检：植入 canary 必须被抓到

退出码：命中 >0 时为 1（配合 --fail-on-hit），否则 0。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

PATTERNS = {
    "phone": re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
    "email": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "id_card": re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)"),
    "landline": re.compile(r"(?<!\d)0\d{2,3}[- ]?\d{7,8}(?!\d)"),
}
# 脱敏后的形态：有掩码就不算命中（扫描器只关心"原始值"）
MASK = re.compile(r"\*{3,}")


def scan_text(text: str) -> dict[str, int]:
    counts = {name: 0 for name in PATTERNS}
    for line in text.splitlines():
        if not line.strip():
            continue
        for name, pattern in PATTERNS.items():
            for match in pattern.finditer(line):
                value = match.group(0)
                if MASK.search(value):
                    continue
                # 邮箱脱敏形态 a***@example.com 由 MASK 覆盖；这里再兜一层
                if name == "email" and "***" in value:
                    continue
                counts[name] += 1
    return counts


def scan_paths(paths: list[str]) -> dict[str, Any]:
    report: dict[str, Any] = {"files": [], "total": 0, "by_type": {k: 0 for k in PATTERNS}}
    for raw in paths:
        base = Path(raw)
        files = sorted(base.rglob("*")) if base.is_dir() else [base]
        for path in files:
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            counts = scan_text(text)
            hits = sum(counts.values())
            report["files"].append({"path": str(path), "lines": len(text.splitlines()),
                                    "hits": counts})
            for key, value in counts.items():
                report["by_type"][key] += value
            report["total"] += hits
    return report


def self_test() -> int:
    """canary 自检：扫描器必须能抓到植入的原始值，且放过脱敏值。"""
    canary = (
        "手机 13800138000 邮箱 zhang.san@example.com 身份证 110101199001011234 座机 010-88886666\n"
        "脱敏 138****8000 a***@example.com 1101**********1234\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "canary.log"
        target.write_text(canary, encoding="utf-8")
        result = scan_paths([str(target)])
    ok = (result["by_type"]["phone"] == 1 and result["by_type"]["email"] == 1
          and result["by_type"]["id_card"] == 1)
    print(json.dumps({"self_test": "pass" if ok else "fail", **result["by_type"]},
                     ensure_ascii=False))
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--paths", nargs="*", default=["logs"])
    parser.add_argument("--fail-on-hit", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--json-out", default="")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    result = scan_paths(args.paths)
    payload = {
        "scanned": args.paths,
        "files": result["files"],
        "hits": result["total"],
        "by_type": result["by_type"],
    }
    print(json.dumps(payload, ensure_ascii=False, indent=1))
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(payload, ensure_ascii=False, indent=1),
                                      encoding="utf-8")
    if args.fail_on_hit and result["total"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
