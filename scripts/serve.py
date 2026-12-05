#!/usr/bin/env python
"""本地起服务（仅用于联调；跑用例不需要它）。

    python scripts/serve.py            # 默认 127.0.0.1:8000
    SAI_PORT=8080 python scripts/serve.py

生产部署时把 create_app() 里的 Store 换成 PG 仓储、把 StubModelClient 换成
真实模型客户端（见 README「对接点」），其余代码不用动。
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import uvicorn  # noqa: E402

from sai_security.app.main import create_app  # noqa: E402


def main() -> None:
    host = os.getenv("SAI_HOST", "127.0.0.1")
    port = int(os.getenv("SAI_PORT", "8000"))
    uvicorn.run(create_app(), host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
