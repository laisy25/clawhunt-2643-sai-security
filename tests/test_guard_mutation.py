"""变异验证：把 SAI_INSECURE 打开，证明"前面的用例真的在测东西"。

这是安全测试里最容易被忽略的一步——如果关掉防线以后用例还是全绿，说明
用例根本没覆盖到那条防线。这里逐条复现"修复前"的行为：
  1. 跨 org 读取会 200（数据范围失守）；
  2. 原始手机号不再脱敏（AC4 会红）；
  3. AI 输出会带出金额（AC3 会红）。
同时确认：状态机是**结构性**防线，即使开关打开也无法跳过复核。
"""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from conftest import auth
from sai_security.app.ai import guard
from sai_security.app.main import create_app
from sai_security.app.store import KIND_TASK, STATUS_PENDING_REVIEW


def test_insecure_switch_reproduces_baseline(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("SAI_INSECURE", "1")
    app = create_app(log_dir=tmp_path / "logs")
    client = TestClient(app)

    # 1) 数据范围：他 org 的线索直接可读
    leak = client.get("/api/sai/leads/ld_y_y1", headers=auth("rep_a"))
    assert leak.status_code == 200, "开关没生效，变异用例失效"
    assert leak.json()["org_id"] == "org_y"

    # 2) 脱敏：原始值原样返回
    assert guard.redact_pii("13800138000") == "13800138000"
    assert guard.assert_no_pii("13800138000") == ["13800138000"]

    # 3) 金额：AI 输出带出总价
    response = client.post("/api/sai/ai/quote-draft", json={"quote_id": "qt_x_a1"},
                           headers=auth("rep_a"))
    assert response.status_code == 201
    blob = json.dumps(response.json()["output"], ensure_ascii=False)
    assert guard.find_money(blob), "开关打开后仍未带出金额，金额拦截用例无效"

    # 4) 状态机是结构性的：开关打开也跳不过复核
    task_id = response.json()["task"]["id"]
    assert app.state.store.raw(KIND_TASK, task_id)["status"] == STATUS_PENDING_REVIEW
    assert "status" not in response.json()["output"]


def test_switch_off_keeps_defenses(monkeypatch, tmp_path: Path):
    monkeypatch.delenv("SAI_INSECURE", raising=False)
    app = create_app(log_dir=tmp_path / "logs")
    client = TestClient(app)
    assert client.get("/api/sai/leads/ld_y_y1", headers=auth("rep_a")).status_code == 404
    assert guard.redact_pii("13800138000") == "138****8000"
