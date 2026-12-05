"""AC1：5 种角色 × 全部 /api/sai/ 路由的权限矩阵。

两条断言：
1. 矩阵表覆盖了路由枚举出来的**每一条**路由（template 集合相等）；
2. 每一格的状态码与 matrix_spec 里写死的期望值一致（不允许"403 或 404"）。
"""

from __future__ import annotations

import csv
from pathlib import Path

import pytest

from conftest import MATRIX_ROLES, auth
from matrix_spec import CASES
from sai_security.app.config import REPORT_DIR
from tools.enumerate_routes import static_routes


def _parametrized():
    """route 级（不含角色）的用例，用于生成本地矩阵行。"""
    return [(c["id"], c) for c in CASES]


@pytest.mark.parametrize("cid,case", _parametrized(), ids=[c["id"] for c in CASES])
def test_matrix_row_has_all_five_roles(cid, case):
    assert set(case["expect"]) == set(MATRIX_ROLES), f"{cid} 缺少角色期望值"


@pytest.mark.parametrize("role", MATRIX_ROLES)
@pytest.mark.parametrize("cid,case", _parametrized(), ids=[c["id"] for c in CASES])
def test_permission_matrix_cell(client, cid, case, role):
    response = client.request(case["method"], case["path"], json=case["body"],
                              headers=auth(role))
    expected = case["expect"][role]
    assert response.status_code == expected, (
        f"{cid} {case['method']} {case['path']} 角色 {role}："
        f"期望 {expected}，实际 {response.status_code} {response.text[:200]}")
    # 越权响应不得回显资源内容
    if expected in (403, 404):
        body = response.json()
        assert set(body) == {"detail"}, f"{cid}/{role} 越权响应泄露了额外字段：{body}"


def test_matrix_covers_every_enumerated_route(app):
    routes = static_routes(app)
    assert len(routes) == 28, f"路由数变化（{len(routes)}），矩阵需要同步更新"
    expected = {(r["method"], r["path"]) for r in routes}
    templated = {(c["method"], c["template"]) for c in CASES}
    assert templated == expected, (
        f"矩阵缺失：{sorted(expected - templated)}；矩阵多余：{sorted(templated - expected)}")


def test_matrix_export_csv(tmp_path):
    """导出矩阵 CSV。

    每个 case 用**全新 app**：矩阵里既有 DELETE 也有 submit/approve，共用实例会
    互相污染（删掉线索后 sup 那一格会变 404），这是本单踩到的坑之一。
    """
    from fastapi.testclient import TestClient

    from sai_security.app.main import create_app

    rows = []
    for case in CASES:
        for role in MATRIX_ROLES:
            # 每一格都要全新实例：DELETE / submit 这类用例会改状态，同实例内连跑
            # 会让后面的角色看到被前面角色改过的数据（C05/C18 踩过）。
            fresh = TestClient(create_app(log_dir=tmp_path / f"{case['id']}-{role}"))
            response = fresh.request(case["method"], case["path"], json=case["body"],
                                     headers=auth(role))
            rows.append({
                "case": case["id"], "method": case["method"], "path": case["template"],
                "role": role, "expected": case["expect"][role],
                "actual": response.status_code,
                "ok": response.status_code == case["expect"][role],
            })
    assert len(rows) == len(CASES) * len(MATRIX_ROLES)
    assert all(row["ok"] for row in rows), [r for r in rows if not r["ok"]]

    out = Path(REPORT_DIR) / "matrix.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    assert out.exists() and out.stat().st_size > 0


def test_emp_has_no_sai_scope_at_all(client):
    """无招商权限的员工：任何 /api/sai/ 路由都必须是 403，不能是 200/404。"""
    for case in CASES:
        response = client.request(case["method"], case["path"], json=case["body"],
                                  headers=auth("emp"))
        assert response.status_code == 403, (
            f"{case['method']} {case['path']} 对无权限员工返回 {response.status_code}")


def test_missing_or_forged_token_is_401(client):
    for headers in ({}, {"Authorization": "Bearer tok_does_not_exist"}):
        response = client.get("/api/sai/leads", headers=headers)
        assert response.status_code == 401
