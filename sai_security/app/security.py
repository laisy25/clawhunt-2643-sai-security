"""身份识别与数据范围依赖。

令牌到主体的映射由种子数据提供；真实环境换成 S2-IAM 的 JWT 解析，只需
替换 `principal_from_token`（README「对接点」）。
"""

from __future__ import annotations

from fastapi import Depends, Header, HTTPException, Request

from .store import SAI_ROLES, Principal

# 每个 app 实例持有自己的主体表：测试之间互不污染
PRINCIPALS_ATTR = "sai_principals"


def principal_from_token(request: Request, token: str) -> Principal | None:
    table: dict[str, Principal] = getattr(request.app.state, PRINCIPALS_ATTR, {})
    return table.get(token)


def build_principal_dep():
    """返回一个 FastAPI 依赖：解析 Bearer，401 与 403 分开。"""

    def dep(request: Request, authorization: str | None = Header(default=None)) -> Principal:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="missing bearer token")
        token = authorization.split(" ", 1)[1].strip()
        principal = principal_from_token(request, token)
        if principal is None:
            raise HTTPException(status_code=401, detail="invalid token")
        return principal

    return dep


def build_sai_scope_dep(principal_dep):
    """招商 AI 路由的统一入口闸门：无招商权限的员工一律 403。"""

    def dep(principal: Principal = Depends(principal_dep)) -> Principal:
        if principal.role not in SAI_ROLES:
            raise HTTPException(status_code=403, detail="role has no access to /api/sai/")
        return principal

    return dep
