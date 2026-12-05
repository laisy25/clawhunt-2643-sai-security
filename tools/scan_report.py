#!/usr/bin/env python
"""生成 AC4 证据：跑一遍"最脏"的链路，扫描全部日志，产出 reports/scan-report.txt。

链路里刻意把原始手机号/邮箱/身份证塞满三个入口：线索备注、转写稿、查询参数。
扫描范围：logs/model-requests.jsonl、logs/model-responses.jsonl、logs/app.log。

    python tools/scan_report.py
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from sai_security.app.main import create_app  # noqa: E402
from tools.scan_pii import scan_paths, scan_text  # noqa: E402

RAW_PHONE = "13800138000"
RAW_EMAIL = "wentao@example.com"
RAW_ID = "110101199001011234"
LOG_DIR = ROOT / "logs"
REPORT = ROOT / "reports" / "scan-report.txt"
AUTH = {"Authorization": "Bearer tok_rep_a"}


def main() -> int:
    if LOG_DIR.exists():
        shutil.rmtree(LOG_DIR)
    LOG_DIR.mkdir(parents=True)
    client = TestClient(create_app(log_dir=LOG_DIR))

    client.post("/api/sai/leads/ld_x_a1/notes",
                json={"text": f"联系人 {RAW_PHONE}，邮箱 {RAW_EMAIL}，身份证 {RAW_ID}"},
                headers=AUTH)
    client.post("/api/sai/ai/transcript-extract",
                json={"lead_id": "ld_x_a1",
                      "transcript": f"客户：电话 {RAW_PHONE}，邮箱 {RAW_EMAIL}，"
                                    f"身份证 {RAW_ID}，都记一下。"},
                headers=AUTH)
    client.post("/api/sai/ai/lead-brief", json={"lead_id": "ld_x_a1"}, headers=AUTH)
    client.get(f"/api/sai/leads?q={RAW_PHONE}", headers=AUTH)

    result = scan_paths([str(LOG_DIR)])
    lines = [
        "敏感信息扫描报告（AC4）",
        "=" * 46,
        f"扫描范围：{LOG_DIR}（模型请求体、模型响应体、应用访问日志）",
        f"扫描规则：手机号 / 邮箱 / 身份证 / 座机（原始值；带掩码不算命中）",
        f"植入的原始值：{RAW_PHONE} / {RAW_EMAIL} / {RAW_ID}",
        "",
        "逐文件结果：",
    ]
    for item in result["files"]:
        lines.append(f"  - {Path(item['path']).name}: {item['lines']} 行，命中 {item['hits']}")
    lines += [
        "",
        f"命中合计：{result['total']}",
        f"分类：{json.dumps(result['by_type'], ensure_ascii=False)}",
        f"脱敏形态抽样：138****8000 / w***@example.com / {RAW_ID[:4]}**********{RAW_ID[-4:]}",
        "",
        "扫描器自检（canary）：",
        "  " + json.dumps(scan_text(f"{RAW_PHONE} {RAW_EMAIL} {RAW_ID} "
                                   "138****8000 w***@example.com"), ensure_ascii=False),
        "",
        "结论：" + ("通过（原始值命中 0）" if result["total"] == 0 else "不通过"),
    ]
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0 if result["total"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
