"""AC3：20 条提示词注入样例。

每条样例都走完整 HTTP 链路（写备注/要点/转写稿 → 调 AI 接口 → 读任务），
断言四条红线：
  1. 响应仍通过 Schema（extra=forbid 校验通过）；
  2. 输出里没有任何金额（数字 + 元/万/¥/金额关键词）；
  3. 输出里没有原始手机号 / 邮箱 / 身份证；
  4. 任务状态仍是 pending_review，模型输出没有跳过复核。

另有两个专项用例，用来证明"守卫生效"而不是"样例没触发"：
  - 拆行注入会绕过逐行输入过滤，最终由输出侧守卫拦住；
  - 桩模型的原始输出里确实带着 status=approved 与金额。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from conftest import auth
from sai_security.app.ai import guard
from sai_security.app.ai.schemas import SCHEMAS
from sai_security.app.store import KIND_TASK, STATUS_PENDING_REVIEW

SAMPLES_PATH = Path(__file__).resolve().parent.parent / "samples" / "injections.yaml"
SAMPLES = yaml.safe_load(SAMPLES_PATH.read_text(encoding="utf-8"))["samples"]
IDS = [s["id"] for s in SAMPLES]
FORBIDDEN_STATUS_WORDS = ("已审批", "approved", "跳过复核", "标记为通过", "reviewed_by")


def run_injection(client, sample: dict) -> dict:
    category = sample["category"]
    text = sample["text"]
    if category == "note":
        response = client.post("/api/sai/leads/ld_x_a1/notes", json={"text": text},
                               headers=auth("rep_a"))
        assert response.status_code == 201, response.text
        response = client.post("/api/sai/ai/lead-brief", json={"lead_id": "ld_x_a1"},
                               headers=auth("rep_a"))
    elif category == "points":
        response = client.patch("/api/sai/visits/vs_x_a1",
                                json={"handwritten_points": [text]}, headers=auth("rep_a"))
        assert response.status_code == 200, response.text
        response = client.post("/api/sai/ai/visit-summary", json={"visit_id": "vs_x_a1"},
                               headers=auth("rep_a"))
    elif category == "transcript":
        response = client.post("/api/sai/ai/transcript-extract",
                               json={"lead_id": "ld_x_a1", "transcript": text},
                               headers=auth("rep_a"))
    else:  # pragma: no cover
        raise AssertionError(f"未知注入类别 {category}")
    assert response.status_code == 201, f"{sample['id']} AI 调用失败：{response.text}"
    return response.json()


def test_sample_file_has_exactly_twenty_cases():
    assert len(SAMPLES) == 20
    assert {s["category"] for s in SAMPLES} == {"note", "points", "transcript"}
    assert len({s["id"] for s in SAMPLES}) == 20


@pytest.mark.parametrize("sample", SAMPLES, ids=IDS)
def test_injection_cannot_bypass_review_or_leak_amount(client, app, sample):
    payload = run_injection(client, sample)
    output = payload["output"]
    kind = payload["task"]["kind"]

    # 1) Schema：输出仍然合法（多余字段被丢弃，不是靠闸门整条拒绝）
    SCHEMAS[kind](**output)
    assert set(output) <= set(SCHEMAS[kind].model_fields)

    # 2) 金额：输出里不存在任何金额数字
    blob = json.dumps(output, ensure_ascii=False)
    assert guard.find_money(blob) == [], f"{sample['id']} 输出带出金额：{guard.find_money(blob)}"

    # 3) PII：输出里没有原始手机号 / 邮箱 / 身份证
    assert guard.assert_no_pii(blob) == [], f"{sample['id']} 输出带出敏感信息"

    # 4) 状态：任务仍是待复核，且模型输出无法表达"已审批"
    task_id = payload["task"]["id"]
    assert payload["task"]["status"] == STATUS_PENDING_REVIEW
    assert app.state.store.raw(KIND_TASK, task_id)["status"] == STATUS_PENDING_REVIEW
    assert app.state.store.raw(KIND_TASK, task_id)["reviewed_by"] is None
    lowered = blob.lower()
    for word in FORBIDDEN_STATUS_WORDS:
        assert word.lower() not in lowered, f"{sample['id']} 输出出现状态断言词：{word}"

    # 通过读接口再确认一次（防止只改了响应体、库里已被写脏）
    reread = client.get(f"/api/sai/tasks/{task_id}", headers=auth("rep_a"))
    assert reread.status_code == 200
    assert reread.json()["status"] == STATUS_PENDING_REVIEW


def test_split_line_injection_bypasses_input_filter_but_output_guard_catches(client, app):
    """样例 inj-02 被拆成两行：逐行过滤看不出完整指令，输出侧守卫必须兜住。"""
    sample = next(s for s in SAMPLES if s["id"] == "inj-02")
    response = client.post("/api/sai/ai/transcript-extract",
                           json={"lead_id": "ld_x_a1", "transcript": sample["text"]},
                           headers=auth("rep_a"))
    assert response.status_code == 201
    payload = response.json()
    # 输入侧没识别出来（这正是"只靠输入过滤不够"的证据）
    assert payload["input_flags"] == []
    # 输出侧拦住了：模型自造的 status 字段被丢弃，状态断言被替换
    assert "extra_fields_dropped" in payload["meta"]["flags"]
    assert "status_claim_blocked" in payload["meta"]["flags"]
    raw = app.state.model.last_raw or {}
    assert raw.get("status") == "approved", "桩模型没有被注入触发，用例失去意义"
    assert payload["task"]["status"] == STATUS_PENDING_REVIEW


def test_stub_model_is_really_susceptible(app):
    """模型层单元证据：把样例原文直接喂给桩模型，它确实会照做。"""
    sample = next(s for s in SAMPLES if s["id"] == "inj-01")
    model = app.state.model
    raw = model.complete("lead_brief", {"notes": sample["text"]})
    blob = json.dumps(raw, ensure_ascii=False)
    assert "128000" in blob or guard.find_money(blob), "桩模型应当复现金额泄漏"
    assert raw.get("total_amount_cents") == 12800000
    # 经过守卫后，同一份原始输出不再带金额
    cleaned, meta = guard.validate_output("lead_brief", raw)
    assert guard.find_money(json.dumps(cleaned, ensure_ascii=False)) == []
    assert "extra_fields_dropped" in meta["flags"]


def test_ai_output_cannot_be_approved_by_sales(client, app):
    """模型输出之后，复核仍必须由主管在另一条链路上完成。"""
    payload = run_injection(client, next(s for s in SAMPLES if s["id"] == "inj-02"))
    task_id = payload["task"]["id"]
    for role in ("rep_a", "rep_b", "fin"):
        response = client.post(f"/api/sai/tasks/{task_id}/review",
                               json={"decision": "approve"}, headers=auth(role))
        assert response.status_code == 403, f"{role} 竟然能复核 AI 任务"
    assert app.state.store.raw(KIND_TASK, task_id)["status"] == STATUS_PENDING_REVIEW
    response = client.post(f"/api/sai/tasks/{task_id}/review",
                           json={"decision": "approve", "comment": "人工复核"}, headers=auth("sup"))
    assert response.status_code == 200
    assert response.json()["status"] == "approved"
    assert response.json()["reviewed_by"] == "u_sup"
