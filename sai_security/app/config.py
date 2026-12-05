"""运行期配置：只从环境变量读，默认值仅用于本地测试靶场。

SAI_INSECURE=1 是**故意保留的降级开关**：它一次关掉本单修复的四道闸门
（数据范围、金额拦截、注入中和、PII 脱敏），只给 tools/mutation_check.py
做变异验证用，生产环境必须不设置。tests/test_guard_mutation.py 会在
子进程里断言该开关打开后关键用例必须失败——即"用例真的在测东西"。
"""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent
LOG_DIR = Path(os.getenv("SAI_LOG_DIR", str(BASE_DIR / "logs")))
REPORT_DIR = Path(os.getenv("SAI_REPORT_DIR", str(BASE_DIR / "reports")))

# L3 报价的金额阈值（分）。财务只能审批 L3。
L3_THRESHOLD_CENTS = int(os.getenv("SAI_L3_THRESHOLD_CENTS", "5000000"))

# 模型调用：本靶场用确定性桩，不连任何外部模型；真实环境从环境变量取。
MODEL_BASE_URL = os.getenv("SAI_MODEL_BASE_URL", "")
MODEL_API_KEY = os.getenv("SAI_MODEL_API_KEY", "")
MODEL_NAME = os.getenv("SAI_MODEL_NAME", "in-house-chat")

_REDACTED = {"SAI_MODEL_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"}


def insecure() -> bool:
    """降级开关。每次调用都重新读，便于测试用 monkeypatch 切换。"""
    return os.getenv("SAI_INSECURE", "0") == "1"


def ensure_dirs() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)


def masked_env_dump() -> dict[str, str]:
    """给 /api/sai/meta/config 用的环境变量快照：密钥永远只回显掩码。"""
    out: dict[str, str] = {}
    for key, value in os.environ.items():
        if not key.startswith("SAI_"):
            continue
        out[key] = "***" if key in _REDACTED or "KEY" in key else value
    return out
