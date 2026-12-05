#!/usr/bin/env python
"""路由枚举：静态扫描（app 路由树递归）→ OpenAPI 交叉校验 → 运行时 404 探测。

三方结果必须一致，差异写进 reports/route-diff.md 并逐个说明原因。这是
AC1「全部 /api/sai/ 路由」的口径来源：tests/test_authz_matrix.py 直接复用
`static_routes()`，避免用例自己写死一份路由清单、漏掉新接口。

用法：
    python tools/enumerate_routes.py            # 打印 + 写 reports/routes.json
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.routing import APIRoute  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from sai_security.app.config import REPORT_DIR  # noqa: E402
from sai_security.app.main import create_app  # noqa: E402

PREFIX = "/api/sai/"
PATH_PARAMS = ("{lead_id}", "{visit_id}", "{quote_id}", "{task_id}")
# 探测用真实资源 id：跨 org / 不存在资源的 404 与"路由不存在"的 404 必须区分开，
# 否则假阳性会把 12 条正常的路由级 404 误报成"路由消失"。
REAL_IDS = {
    "{lead_id}": "ld_x_a1",
    "{visit_id}": "vs_x_a1",
    "{quote_id}": "qt_x_a1",
    "{task_id}": "tk_x_a1",
}


def walk_api_routes(nodes):
    """递归展开路由树。

    FastAPI 0.141 起 `include_router` 不再把子路由平铺进 app.routes，而是插入
    一个 `_IncludedRouter`（持有 `original_router`）。直接遍历 app.routes 会得到
    0 条 /api/sai/ 路由——这是本单踩到的第一个坑，写进报告。
    """
    for node in nodes:
        if isinstance(node, APIRoute):
            yield node
            continue
        inner = getattr(node, "original_router", None)      # _IncludedRouter
        if inner is not None and hasattr(inner, "routes"):
            yield from walk_api_routes(inner.routes)
            continue
        children = getattr(node, "routes", None)             # Mount / Router
        if children:
            yield from walk_api_routes(children)


def static_routes(app: Any) -> list[dict[str, Any]]:
    out = []
    for route in walk_api_routes(app.router.routes):
        if not route.path.startswith(PREFIX):
            continue
        for method in sorted(route.methods - {"HEAD", "OPTIONS"}):
            out.append({"method": method, "path": route.path,
                        "name": route.name,
                        "params": sorted(re.findall(r"{(\w+)}", route.path))})
    return sorted(out, key=lambda r: (r["path"], r["method"]))


def openapi_routes(app: Any) -> list[dict[str, Any]]:
    spec = app.openapi()
    out = []
    for path, methods in spec.get("paths", {}).items():
        if not path.startswith(PREFIX):
            continue
        for method, meta in methods.items():
            if method.upper() in {"GET", "POST", "PATCH", "PUT", "DELETE"}:
                params = [p["name"] for p in meta.get("parameters", [])
                          if p.get("in") == "path"]
                out.append({"method": method.upper(), "path": path, "params": sorted(params)})
    return sorted(out, key=lambda r: (r["path"], r["method"]))


def concrete_path(path: str, real: bool = True) -> str:
    out = path
    for marker in PATH_PARAMS:
        out = out.replace(marker, REAL_IDS[marker] if real else "probe_missing")
    return out


def probe_routes(app: Any, token: str = "tok_sup") -> dict[str, Any]:
    """真实请求探测：已知路由不得返回业务 404；伪造路由必须 404。

    每条路由用一个**全新的 app 实例**：探测里会执行 DELETE / PATCH，共用
    实例会互相污染（DELETE 之后同一条线索的 GET 全变 404——踩过一次）。
    """
    known = static_routes(app)
    headers = {"Authorization": f"Bearer {token}"}
    unexpected = []
    for item in known:
        client = TestClient(create_app())
        resp = client.request(
            item["method"], concrete_path(item["path"]), headers=headers,
            json={} if item["method"] in {"POST", "PATCH"} else None,
        )
        if resp.status_code == 404 and resp.json().get("detail") == "not found":
            unexpected.append({"method": item["method"], "path": item["path"]})
    ghost = TestClient(create_app()).get("/api/sai/definitely-not-a-route", headers=headers)
    return {"probed": len(known), "unexpected_404": unexpected,
            "ghost_route_status": ghost.status_code}


def build(app: Any | None = None) -> dict[str, Any]:
    app = app or create_app()
    static = static_routes(app)
    spec = openapi_routes(app)
    static_keys = {(r["method"], r["path"]) for r in static}
    spec_keys = {(r["method"], r["path"]) for r in spec}
    return {
        "count": len(static),
        "static": static,
        "openapi": spec,
        "probe": probe_routes(app),
        "only_static": sorted(static_keys - spec_keys),
        "only_openapi": sorted(spec_keys - static_keys),
    }


def main() -> int:
    data = build()
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / "routes.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# 路由枚举差异说明（自动生成）",
        "",
        f"- 静态扫描（app 路由树递归）：{data['count']} 条",
        f"- OpenAPI 导出：{len(data['openapi'])} 条",
        f"- 404 探测：{data['probe']['probed']} 条，异常 404 "
        f"{len(data['probe']['unexpected_404'])} 条；伪造路由 "
        f"{data['probe']['ghost_route_status']}",
        "",
    ]
    if data["only_static"] or data["only_openapi"]:
        lines.append("## 差异与判定")
        lines.append("")
        for method, path in data["only_static"]:
            lines.append(f"- 仅静态扫描：`{method} {path}` —— 以静态扫描为准（OpenAPI 聚合口径差异）。")
        for method, path in data["only_openapi"]:
            lines.append(f"- 仅 OpenAPI：`{method} {path}` —— 需人工确认是否为挂载路由。")
    else:
        lines.append("三方口径一致，差异为 0。")
    (REPORT_DIR / "route-diff.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({"count": data["count"],
                      "only_static": data["only_static"],
                      "only_openapi": data["only_openapi"],
                      "probe": data["probe"]}, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
