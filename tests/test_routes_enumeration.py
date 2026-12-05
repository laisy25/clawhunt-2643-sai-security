"""路由枚举三方一致（AC1 的口径来源）。

静态扫描（含 _IncludedRouter 递归）== OpenAPI == 404 探测，且伪造路由必须 404。
历史坑：直接遍历 app.routes 在 FastAPI 0.141 上只能看到 6 条，/api/sai/ 一条都不剩。
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from sai_security.app.main import create_app
from tools.enumerate_routes import build, openapi_routes, static_routes


def test_static_and_openapi_are_identical(app):
    static = static_routes(app)
    spec = openapi_routes(app)
    assert len(static) == len(spec) == 28
    assert {(r["method"], r["path"]) for r in static} == {(r["method"], r["path"]) for r in spec}
    assert all(r["path"].startswith("/api/sai/") for r in static)


def test_every_route_has_a_method_and_unique_key(app):
    keys = [(r["method"], r["path"]) for r in static_routes(app)]
    assert len(keys) == len(set(keys)), "存在重复注册的路由"


def test_ghost_route_is_404(client):
    assert client.get("/api/sai/definitely-not-a-route").status_code == 404


def test_probe_known_routes_are_reachable():
    data = build(create_app())
    assert data["probe"]["probed"] == 28
    assert data["probe"]["unexpected_404"] == [], "已知路由出现了业务 404"
    assert data["probe"]["ghost_route_status"] == 404


def test_enumerated_routes_all_require_auth(app):
    client = TestClient(app)
    for item in static_routes(app):
        path = item["path"]
        for marker, value in (("{lead_id}", "ld_x_a1"), ("{visit_id}", "vs_x_a1"),
                              ("{quote_id}", "qt_x_a1"), ("{task_id}", "tk_x_a1")):
            path = path.replace(marker, value)
        response = client.request(item["method"], path,
                                  json={} if item["method"] in {"POST", "PATCH"} else None)
        assert response.status_code == 401, (
            f"{item['method']} {item['path']} 无令牌返回 {response.status_code}")
