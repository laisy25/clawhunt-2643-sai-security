"""应用装配：路由、访问日志（脱敏）、错误响应。

`create_app()` 每次调用都会拿到独立的 Store / Principal 表 / 模型桩，
测试之间互不干扰；生产装配见 scripts/serve.py（同一份代码，换成 PG 仓储）。
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .ai.model import StubModelClient
from .config import LOG_DIR, ensure_dirs
from .routes import router
from .store import Principal, Store, seed


def create_app(store: Store | None = None,
               principals: dict[str, Principal] | None = None,
               model: StubModelClient | None = None,
               log_dir: Path | None = None) -> FastAPI:
    ensure_dirs()
    if store is None or principals is None:
        seeded_store, seeded_principals = seed()
        store = store if store is not None else seeded_store
        principals = principals if principals is not None else seeded_principals
    log_path = Path(log_dir or LOG_DIR)

    app = FastAPI(title="会员空间平台 · 招商 AI（安全测试靶场）", version="1.0.0")
    app.state.store = store
    app.state.sai_principals = principals
    app.state.model = model or StubModelClient(log_path)
    app.state.log_dir = log_path
    app.include_router(router)

    @app.middleware("http")
    async def access_log(request: Request, call_next):  # type: ignore[no-untyped-def]
        started = time.perf_counter()
        response = await call_next(request)
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        record: dict[str, Any] = {
            "at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "method": request.method,
            "path": request.url.path,
            "query": str(request.url.query or ""),
            "status": response.status_code,
            "ms": elapsed_ms,
            "client": request.client.host if request.client else "-",
        }
        # 访问日志同样过脱敏：query 里可能带手机号（客户常这么搜）
        from .ai.guard import redact_deep
        record = redact_deep(record)
        log_path.mkdir(parents=True, exist_ok=True)
        with (log_path / "app.log").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        return response

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception) -> JSONResponse:
        # 500 不回显异常细节（避免栈里带出连接串/密钥）
        return JSONResponse(status_code=500, content={"detail": "internal error"})

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()
