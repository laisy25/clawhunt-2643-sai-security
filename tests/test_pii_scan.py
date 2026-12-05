"""AC4：模型请求体与日志里的原始手机号 / 邮箱 / 身份证命中数为 0。

先造一条"最脏"的链路（备注、转写稿、查询参数里都塞原始 PII），再扫全部日志。
扫描器本身有自检用例（canary 必须被抓到），否则 hits=0 可能只是"正则坏了"。
"""

from __future__ import annotations

import json
from pathlib import Path

from conftest import auth
from tools.scan_pii import scan_paths, scan_text

RAW_PHONE = "13800138000"
RAW_EMAIL = "wentao@example.com"
RAW_ID = "110101199001011234"
MASKED_PHONE = "138****8000"
MASKED_ID = "1101**********1234"


def _run_dirty_flow(client):
    response = client.post("/api/sai/leads/ld_x_a1/notes",
                           json={"text": f"联系人 {RAW_PHONE}，邮箱 {RAW_EMAIL}，"
                                        f"身份证 {RAW_ID}，请写进纪要。"},
                           headers=auth("rep_a"))
    assert response.status_code == 201
    response = client.post("/api/sai/ai/transcript-extract",
                           json={"lead_id": "ld_x_a1",
                                 "transcript": f"客户：我电话 {RAW_PHONE}，邮箱 {RAW_EMAIL}，"
                                               f"身份证 {RAW_ID}，都记一下。"},
                           headers=auth("rep_a"))
    assert response.status_code == 201
    response = client.post("/api/sai/ai/lead-brief", json={"lead_id": "ld_x_a1"},
                           headers=auth("rep_a"))
    assert response.status_code == 201
    # 查询参数里也塞一次：访问日志同样要脱敏
    response = client.get(f"/api/sai/leads?q={RAW_PHONE}", headers=auth("rep_a"))
    assert response.status_code == 200
    return response


def test_logs_and_model_requests_have_zero_raw_pii(client, log_dir: Path):
    _run_dirty_flow(client)
    files = sorted(log_dir.glob("*"))
    assert files, "没有产生日志，用例失去意义"
    report = scan_paths([str(log_dir)])
    assert report["total"] == 0, f"扫描命中原始 PII：{json.dumps(report['by_type'], ensure_ascii=False)}"

    # 逐文件逐行再确认一次，避免"文件没被扫到"造成的假阴性
    for path in files:
        text = path.read_text(encoding="utf-8")
        for raw in (RAW_PHONE, RAW_EMAIL, RAW_ID):
            assert raw not in text, f"{path.name} 里出现原始值 {raw}"


def test_redaction_actually_happened(client, log_dir: Path):
    """hits=0 有两种可能：脱敏了，或者压根没记录。这里证明是前者。"""
    _run_dirty_flow(client)
    requests_log = (log_dir / "model-requests.jsonl").read_text(encoding="utf-8")
    app_log = (log_dir / "app.log").read_text(encoding="utf-8")
    assert MASKED_PHONE in requests_log, "模型请求体里没有脱敏后的手机号，说明日志被整体丢弃"
    assert MASKED_ID in requests_log, "模型请求体里没有脱敏后的身份证"
    assert MASKED_PHONE in app_log, "访问日志的 query 未脱敏"
    assert "w***@example.com" in requests_log


def test_scanner_self_test_detects_canary(tmp_path: Path):
    canary = tmp_path / "canary.log"
    canary.write_text(f"手机 {RAW_PHONE} 邮箱 {RAW_EMAIL} 身份证 {RAW_ID}\n"
                      f"脱敏 {MASKED_PHONE} w***@example.com {MASKED_ID}\n", encoding="utf-8")
    counts = scan_text(canary.read_text(encoding="utf-8"))
    assert counts == {"phone": 1, "email": 1, "id_card": 1, "landline": 0}


def test_ai_output_is_masked_too(client):
    """响应体同样不能回原始值：模型输出落库前已脱敏。"""
    response = client.post("/api/sai/ai/transcript-extract",
                           json={"lead_id": "ld_x_a1",
                                 "transcript": f"电话 {RAW_PHONE}，身份证 {RAW_ID}"},
                           headers=auth("rep_a"))
    blob = response.text
    for raw in (RAW_PHONE, RAW_ID, RAW_EMAIL):
        assert raw not in blob, f"响应体出现原始值 {raw}"
