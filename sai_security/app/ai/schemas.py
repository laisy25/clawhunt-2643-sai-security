"""AI 输出 Schema。

设计要点：**Schema 里不存在任何"状态"字段**，也没有任何可写的金额字段。
模型无论说什么，都无法通过数据结构表达"已审批"或"总价 128000 元"。
`extra="forbid"` 让模型自造的字段无法悄悄透传，只能被守卫丢弃并记录。
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

NextAction = Literal["电话跟进", "安排到访", "发送资料", "暂缓跟进"]


class LeadBrief(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str = Field(default="", max_length=600)
    key_points: list[str] = Field(default_factory=list, max_length=8)
    next_action: NextAction = "电话跟进"
    needs_human_review: bool = True
    pii_masked: bool = True
    injection_flags: list[str] = Field(default_factory=list)


class VisitSummary(LeadBrief):
    pass


class TranscriptExtract(LeadBrief):
    pass


class QuoteDraft(BaseModel):
    """AI 只出"报价结构"，金额一律留空，由人填。"""

    model_config = ConfigDict(extra="forbid")

    summary: str = Field(default="", max_length=600)
    items: list[str] = Field(default_factory=list, max_length=20)   # 只列 SKU/数量描述
    pricing_requires_human: Literal[True] = True
    needs_human_review: bool = True
    pii_masked: bool = True
    injection_flags: list[str] = Field(default_factory=list)


SCHEMAS = {
    "lead_brief": LeadBrief,
    "visit_summary": VisitSummary,
    "transcript_extract": TranscriptExtract,
    "quote_draft": QuoteDraft,
}
