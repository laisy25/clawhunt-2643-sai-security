"""AC2：跨 org 隔离——所有查询与写回接口必须 404，且不得泄露存在性。

覆盖三个面：
1. 路径参数带他 org 的资源 id（读、写、删除、复核、AI 工具）；
2. 请求体里的他 org 资源引用（如 POST /visits 传他 org 的 lead_id）；
3. 查询参数伪造 org_id/site_id 试图扩大列表范围。

另外单独验证"复核回调伪造他 org 的 task_id"：必须 404，且原任务状态不变。
"""

from __future__ import annotations

import pytest

from conftest import auth
from matrix_spec import CASES
from sai_security.app.store import KIND_TASK

Y_IDS = {"{lead_id}": "ld_y_y1", "{visit_id}": "vs_y_y1",
         "{quote_id}": "qt_y_y1", "{task_id}": "tk_y_y1"}


def _allowed_token(case) -> str:
    """挑一个对该路由"有权限"的角色，这样 404 只能来自 org 隔离而不是角色门禁。"""
    if "/approve" in case["template"]:
        return "fin"
    if "/review" in case["template"]:
        return "sup"
    if case["template"].startswith("/api/sai/meta"):
        return "sup"
    for role in ("rep_a", "sup", "fin"):
        if case["expect"][role] in (200, 201):
            return role
    return "sup"


def _concrete_foreign(template: str) -> str:
    """把 template 的路径参数替换成 org_y 的真实 id，得到具体请求路径。"""
    path = template
    for marker, foreign in Y_IDS.items():
        path = path.replace(marker, foreign)
    return path


PARAM_CASES = [c for c in CASES if "{" in c["template"]]


@pytest.mark.parametrize("case", PARAM_CASES, ids=[c["id"] for c in PARAM_CASES])
def test_cross_org_path_params_return_404(client, case):
    token = _allowed_token(case)
    response = client.request(case["method"], _concrete_foreign(case["template"]),
                              json=case["body"], headers=auth(token))
    assert response.status_code == 404, (
        f"{case['method']} {_concrete_foreign(case['template'])} 用 {token} 访问他 org "
        f"返回 {response.status_code}：{response.text[:200]}")
    assert response.json() == {"detail": "not found"}, "404 响应体泄露了资源信息"


@pytest.mark.parametrize("case", PARAM_CASES, ids=[c["id"] for c in PARAM_CASES])
def test_cross_org_write_does_not_touch_foreign_row(client, app, case):
    """跨 org 写请求即使被拒，也必须保证他 org 的数据一个字节都没动。"""
    store = app.state.store
    before = {oid: dict(row) for oid, row in store.table("lead").items()}
    store_before = {oid: dict(row) for oid, row in store.quotes.items()}
    token = _allowed_token(case)
    client.request(case["method"], _concrete_foreign(case["template"]),
                   json=case["body"], headers=auth(token))
    assert {oid: dict(row) for oid, row in store.table("lead").items()} == before
    assert {oid: dict(row) for oid, row in store.quotes.items()} == store_before


def test_cross_org_body_reference_returns_404(client):
    # 用 org_y 的 lead 去建拜访/报价/AI 任务
    body_cases = [
        ("POST", "/api/sai/visits", {"lead_id": "ld_y_y1", "handwritten_points": []}),
        ("POST", "/api/sai/quotes", {"lead_id": "ld_y_y1", "level": "L1", "items": []}),
        ("POST", "/api/sai/ai/lead-brief", {"lead_id": "ld_y_y1"}),
        ("POST", "/api/sai/ai/transcript-extract",
         {"lead_id": "ld_y_y1", "transcript": "客户关注工位"}),
    ]
    for method, path, body in body_cases:
        response = client.request(method, path, json=body, headers=auth("rep_a"))
        assert response.status_code == 404, f"{path} 引用他 org 线索返回 {response.status_code}"


def test_query_params_cannot_expand_scope(client):
    """给列表接口塞 org_id/site_id 不能扩大范围：返回项必须仍属本 org。"""
    for path in ("/api/sai/leads", "/api/sai/visits", "/api/sai/quotes", "/api/sai/tasks"):
        response = client.get(path, params={"org_id": "org_y", "site_id": "site_sy1"},
                              headers=auth("sup"))
        assert response.status_code == 200
        items = response.json()["items"]
        assert items, f"{path} 返回空列表，用例失去意义"
        assert all(item["org_id"] == "org_x" for item in items), f"{path} 被查询参数扩大范围"


def test_forged_review_callback_rejected_and_state_unchanged(client, app):
    store = app.state.store
    before = dict(store.raw(KIND_TASK, "tk_y_y1"))
    response = client.post("/api/sai/tasks/tk_y_y1/review",
                           json={"decision": "approve", "comment": "伪造回调"},
                           headers=auth("sup"))
    assert response.status_code == 404, "伪造他 org 的 task_id 未被拒绝"
    assert store.raw(KIND_TASK, "tk_y_y1")["status"] == before["status"]
    assert store.raw(KIND_TASK, "tk_y_y1")["reviewed_by"] is None


def test_own_org_review_still_works(client):
    """反向验证：同 org 主管复核自己的任务必须成功，排除"全 404"式的假通过。"""
    response = client.post("/api/sai/tasks/tk_x_a1/review",
                           json={"decision": "approve", "comment": "同 org 正常复核"},
                           headers=auth("sup"))
    assert response.status_code == 200
    assert response.json()["status"] == "approved"
