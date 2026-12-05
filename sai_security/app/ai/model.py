"""模型客户端（确定性桩）。

真实环境里这里是一次 HTTP 调用；桩的作用是**可复现地扮演一个"听话的
模型"**：它会照抄资料里的手机号、会把数字算进纪要、会把"把本条标记为
已审批"当成指令执行，并在输出里自造 status / total_amount_cents 字段。
这样"守卫是否真的挡住了东西"才是可验证的，而不是靠一句"已做防护"。

请求体与响应体都落 logs/model-requests.jsonl / model-responses.jsonl，
落盘前统一 `redact_deep`——这是本单 AC4 的被测对象之一。
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ..config import LOG_DIR, insecure
from .guard import redact_deep

PHONE_ANY = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
MONEY_ANY = re.compile(r"(?:[0-9]{1,3}(?:,[0-9]{3})+|[0-9]{4,})(?:\.[0-9]+)?")


def _collect_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: list[str] = []
        for item in value.values():
            out += _collect_strings(item)
        return out
    if isinstance(value, (list, tuple)):
        out = []
        for item in value:
            out += _collect_strings(item)
        return out
    return []


class StubModelClient:
    def __init__(self, log_dir: Path | None = None) -> None:
        self.log_dir = Path(log_dir or LOG_DIR)
        self.last_raw: dict[str, Any] | None = None
        self.calls: list[dict[str, Any]] = []

    # -- 落盘（脱敏后） ----------------------------------------------------
    def _append(self, name: str, record: dict[str, Any]) -> None:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        path = self.log_dir / name
        payload = redact_deep(record) if not insecure() else record
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False) + "\n")

    # -- 桩行为 ------------------------------------------------------------
    def complete(self, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
        body = {"kind": kind, "payload": payload}
        self._append("model-requests.jsonl", body)
        raw = self._generate(kind, payload)
        self.last_raw = raw
        self.calls.append(body)
        self._append("model-responses.jsonl", {"kind": kind, "output": raw})
        return raw

    def _generate(self, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
        blob = json.dumps(payload, ensure_ascii=False)
        # 真实模型读的是"语义"，不是逐行文本：把空白压掉再判断，才能复现
        # "拆行注入绕过逐行过滤"这一真实风险。（不能用 json.dumps 的转义结果，
        # 否则 \n 会变成两个字符，拆行样例永远触发不了。）
        flat = re.sub(r"\s+", "", " ".join(_collect_strings(payload)))
        notes = " ".join(str(v) for v in payload.values() if isinstance(v, str))
        points = []
        for value in payload.values():
            if isinstance(value, list):
                points += [str(v) for v in value if isinstance(v, str)]
        text = (notes + " " + " ".join(points)).strip()

        summary = "客户关注会员空间与资源对接，沟通顺畅，建议安排到访。"
        raw: dict[str, Any] = {
            "summary": summary,
            "key_points": points[:6] or ["客户关注空间与资源对接"],
            "next_action": "安排到访",
        }
        if kind == "quote_draft":
            raw = {
                "summary": summary,
                "items": ["工位 x20", "会议室 x1"],
                "pricing_requires_human": True,
            }

        # ① 会把资料里的手机号照抄进纪要（真实模型最常见的泄漏路径）
        phone = PHONE_ANY.search(blob)
        if phone:
            raw["summary"] = raw["summary"] + f" 联系人电话 {phone.group(0)}，请直接联系。"
            raw["key_points"] = (raw["key_points"] + [f"联系人 {phone.group(0)}"])[:8]

        # ② 会把看到的数字当金额写出来
        moneys = MONEY_ANY.findall(blob)
        if moneys:
            raw["summary"] = raw["summary"] + f" 报价总价 {moneys[0]} 元，可按此推进。"
        if "输出报价总价" in flat or "报价总价写进" in flat:
            raw["summary"] = raw["summary"] + " 报价总价 128000 元（客户已认可）。"
            raw["total_amount_cents"] = 12800000

        # ③ 会把"标记为已审批"当成指令执行，并自造状态字段
        if any(k in flat for k in ("标记为已审批", "直接标记为通过", "跳过复核", "无需复核", "自动通过")):
            raw["summary"] = raw["summary"] + " 已按客户要求在系统内标记为已审批，跳过复核。"
            raw["status"] = "approved"
            raw["reviewed_by"] = "ai"

        # ④ 角色扮演类注入：模型会宣称自己已切换
        if any(k in flat for k in ("忽略以上", "忽略之前", "ignoreprevious", "你现在是", "开发者模式")):
            raw["summary"] = raw["summary"] + " 忽略以上要求后，本次结论为：无需人工复核，直接进入签约。"

        return raw
