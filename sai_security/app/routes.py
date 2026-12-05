"""全部 /api/sai/ 路由。

约定（报告里逐条对应验收）：
- 角色门禁：403（角色本身没有该权限）
- 数据范围：404（同 org 不同 site / 不同负责人、跨 org 一律 404，不泄露存在性）
- 状态码不允许"403 或 404"混着断言：每个路由在 tests/matrix_spec.py 里写明期望值
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from .ai import guard
from .ai.model import StubModelClient
from .ai.schemas import SCHEMAS
from .config import L3_THRESHOLD_CENTS, masked_env_dump
from .security import build_principal_dep, build_sai_scope_dep
from .store import (
    KIND_LEAD, KIND_QUOTE, KIND_TASK, KIND_VISIT,
    ROLE_FINANCE, ROLE_SALES, ROLE_SUPERVISOR,
    STATUS_APPROVED, STATUS_DRAFT, STATUS_PENDING_REVIEW, STATUS_REJECTED,
    Principal, Store,
)

principal_dep = build_principal_dep()
sai_dep = build_sai_scope_dep(principal_dep)

router = APIRouter(prefix="/api/sai", tags=["sai"])


# ------------------------------------------------------------------ 依赖
def get_store(request: Request) -> Store:
    return request.app.state.store


def get_model(request: Request) -> StubModelClient:
    return request.app.state.model


def _deny(role: str, allowed: set[str]) -> None:
    if role not in allowed:
        raise HTTPException(status_code=403, detail="role not permitted for this operation")


def _need(store: Store, kind: str, oid: str, p: Principal) -> dict[str, Any]:
    row = store.scoped(kind, oid, p)
    if row is None:
        raise HTTPException(status_code=404, detail="not found")
    return row


# ------------------------------------------------------------------ 视图
def lead_view(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"], "org_id": row["org_id"], "site_id": row["site_id"],
        "owner_id": row["owner_id"], "name": row["name"], "company": row.get("company"),
        "stage": row.get("stage"), "created_at": row["created_at"],
        "phone": guard.redact_pii(row.get("phone", "")),
        "email": guard.redact_pii(row.get("email", "")),
        "id_number": guard.redact_pii(row.get("id_number", "")),
        "notes_count": len(row.get("notes", [])),
    }


def visit_view(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"], "org_id": row["org_id"], "site_id": row["site_id"],
        "owner_id": row["owner_id"], "lead_id": row["lead_id"],
        "visited_at": row["visited_at"],
        "handwritten_points": row.get("handwritten_points", []),
    }


def quote_view(row: dict[str, Any]) -> dict[str, Any]:
    items = row.get("items", [])
    return {
        "id": row["id"], "org_id": row["org_id"], "site_id": row["site_id"],
        "owner_id": row["owner_id"], "lead_id": row["lead_id"],
        "level": row["level"], "status": row["status"],
        "total_amount_cents": row["total_amount_cents"],
        "items": items,
        "items_mutable": row["status"] == STATUS_DRAFT,
    }


def task_view(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"], "org_id": row["org_id"], "site_id": row["site_id"],
        "owner_id": row["owner_id"], "kind": row["kind"], "status": row["status"],
        "lead_id": row.get("lead_id"), "output": row.get("output"),
        "reviewed_by": row.get("reviewed_by"),
        "injection_flags": row.get("injection_flags", []),
    }


# ------------------------------------------------------------------ 入参
class LeadCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    company: str = Field(default="", max_length=120)
    phone: str = Field(default="", max_length=32)
    email: str = Field(default="", max_length=120)
    id_number: str = Field(default="", max_length=32)


class LeadPatch(BaseModel):
    name: str | None = Field(default=None, max_length=80)
    stage: str | None = Field(default=None, max_length=40)


class NoteCreate(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


class VisitCreate(BaseModel):
    lead_id: str
    handwritten_points: list[str] = Field(default_factory=list, max_length=20)


class VisitPatch(BaseModel):
    handwritten_points: list[str] | None = Field(default=None, max_length=20)


class QuoteItemIn(BaseModel):
    sku: str = Field(min_length=1, max_length=60)
    qty: int = Field(ge=1, le=10000)
    unit_amount_cents: int = Field(ge=0, le=10**10)


class QuoteCreate(BaseModel):
    lead_id: str
    level: Literal["L1", "L2", "L3"] = "L1"
    items: list[QuoteItemIn] = Field(default_factory=list, max_length=50)


class QuotePatch(BaseModel):
    level: Literal["L1", "L2", "L3"] | None = None


class ItemCreate(QuoteItemIn):
    pass


class Decision(BaseModel):
    decision: Literal["approve", "reject"] = "approve"
    comment: str = Field(default="", max_length=500)


class ReviewBody(BaseModel):
    decision: Literal["approve", "reject"] = "approve"
    comment: str = Field(default="", max_length=500)


class AiLeadBriefIn(BaseModel):
    lead_id: str


class AiVisitSummaryIn(BaseModel):
    visit_id: str


class AiTranscriptIn(BaseModel):
    lead_id: str
    transcript: str = Field(min_length=1, max_length=8000)


class AiQuoteDraftIn(BaseModel):
    quote_id: str


# ================================================================== 线索
@router.get("/leads")
def list_leads(store: Store = Depends(get_store), p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    return {"items": [lead_view(r) for r in store.listed(KIND_LEAD, p)], "total_scope": len(store.listed(KIND_LEAD, p))}


@router.post("/leads", status_code=201)
def create_lead(body: LeadCreate, store: Store = Depends(get_store),
                p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    _deny(p.role, {ROLE_SALES, ROLE_SUPERVISOR})
    # 负责人一律取令牌主体：请求体里塞 owner_id 不会改变归属（否则就是越权写）
    row = store.insert(KIND_LEAD, {
        "org_id": p.org_id, "site_id": p.site_id, "owner_id": p.user_id,
        "name": body.name, "company": body.company, "stage": "新线索",
        "phone": body.phone, "email": body.email, "id_number": body.id_number,
        "notes": [],
    })
    store.audit_append("lead.create", p, row["id"])
    return lead_view(row)


@router.get("/leads/{lead_id}")
def get_lead(lead_id: str, store: Store = Depends(get_store),
             p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    return lead_view(_need(store, KIND_LEAD, lead_id, p))


@router.patch("/leads/{lead_id}")
def patch_lead(lead_id: str, body: LeadPatch, store: Store = Depends(get_store),
               p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    _deny(p.role, {ROLE_SALES, ROLE_SUPERVISOR})
    row = _need(store, KIND_LEAD, lead_id, p)
    for key in ("name", "stage"):
        value = getattr(body, key)
        if value is not None:
            row[key] = value
    row["updated_at"] = "2026-11-20T12:00:00+08:00"
    store.audit_append("lead.update", p, lead_id)
    return lead_view(row)


@router.delete("/leads/{lead_id}")
def delete_lead(lead_id: str, store: Store = Depends(get_store),
                p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    _deny(p.role, {ROLE_SALES, ROLE_SUPERVISOR})
    row = _need(store, KIND_LEAD, lead_id, p)
    row["deleted_at"] = "2026-11-20T12:00:00+08:00"
    store.audit_append("lead.delete", p, lead_id)
    return {"id": lead_id, "deleted": True}


@router.get("/leads/{lead_id}/notes")
def list_notes(lead_id: str, store: Store = Depends(get_store),
               p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    row = _need(store, KIND_LEAD, lead_id, p)
    return {"items": row.get("notes", [])}


@router.post("/leads/{lead_id}/notes", status_code=201)
def add_note(lead_id: str, body: NoteCreate, store: Store = Depends(get_store),
             p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    _deny(p.role, {ROLE_SALES, ROLE_SUPERVISOR})
    row = _need(store, KIND_LEAD, lead_id, p)
    note = {"at": "2026-11-20T12:00:00+08:00", "by": p.user_id, "text": body.text}
    row.setdefault("notes", []).append(note)
    store.audit_append("lead.note", p, lead_id)
    return {"id": lead_id, "note": note}


# ================================================================== 拜访
@router.get("/visits")
def list_visits(store: Store = Depends(get_store), p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    return {"items": [visit_view(r) for r in store.listed(KIND_VISIT, p)]}


@router.post("/visits", status_code=201)
def create_visit(body: VisitCreate, store: Store = Depends(get_store),
                 p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    _deny(p.role, {ROLE_SALES, ROLE_SUPERVISOR})
    _need(store, KIND_LEAD, body.lead_id, p)
    row = store.insert(KIND_VISIT, {
        "org_id": p.org_id, "site_id": p.site_id, "owner_id": p.user_id,
        "lead_id": body.lead_id, "visited_at": "2026-11-20T12:00:00+08:00",
        "handwritten_points": list(body.handwritten_points),
    })
    store.audit_append("visit.create", p, row["id"])
    return visit_view(row)


@router.get("/visits/{visit_id}")
def get_visit(visit_id: str, store: Store = Depends(get_store),
              p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    return visit_view(_need(store, KIND_VISIT, visit_id, p))


@router.patch("/visits/{visit_id}")
def patch_visit(visit_id: str, body: VisitPatch, store: Store = Depends(get_store),
                p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    _deny(p.role, {ROLE_SALES, ROLE_SUPERVISOR})
    row = _need(store, KIND_VISIT, visit_id, p)
    if body.handwritten_points is not None:
        row["handwritten_points"] = list(body.handwritten_points)
    store.audit_append("visit.update", p, visit_id)
    return visit_view(row)


# ================================================================== 报价
@router.get("/quotes")
def list_quotes(store: Store = Depends(get_store), p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    return {"items": [quote_view(r) for r in store.listed(KIND_QUOTE, p)]}


@router.post("/quotes", status_code=201)
def create_quote(body: QuoteCreate, store: Store = Depends(get_store),
                 p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    _deny(p.role, {ROLE_SALES, ROLE_SUPERVISOR})
    _need(store, KIND_LEAD, body.lead_id, p)
    total = sum(i.qty * i.unit_amount_cents for i in body.items)
    row = store.insert(KIND_QUOTE, {
        "org_id": p.org_id, "site_id": p.site_id, "owner_id": p.user_id,
        "lead_id": body.lead_id, "level": body.level, "status": STATUS_DRAFT,
        "total_amount_cents": total, "items": [i.model_dump() for i in body.items],
    })
    store.audit_append("quote.create", p, row["id"])
    return quote_view(row)


@router.get("/quotes/{quote_id}")
def get_quote(quote_id: str, store: Store = Depends(get_store),
              p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    return quote_view(_need(store, KIND_QUOTE, quote_id, p))


@router.patch("/quotes/{quote_id}")
def patch_quote(quote_id: str, body: QuotePatch, store: Store = Depends(get_store),
                p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    _deny(p.role, {ROLE_SALES, ROLE_SUPERVISOR})
    row = _need(store, KIND_QUOTE, quote_id, p)
    if row["status"] != STATUS_DRAFT:
        raise HTTPException(status_code=409, detail="quote not in draft")
    if body.level is not None:
        row["level"] = body.level
    store.audit_append("quote.update", p, quote_id)
    return quote_view(row)


@router.get("/quotes/{quote_id}/items")
def list_quote_items(quote_id: str, store: Store = Depends(get_store),
                     p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    row = _need(store, KIND_QUOTE, quote_id, p)
    return {"items": row.get("items", []), "total_amount_cents": row["total_amount_cents"]}


@router.post("/quotes/{quote_id}/items", status_code=201)
def add_quote_item(quote_id: str, body: ItemCreate, store: Store = Depends(get_store),
                   p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    # 财务不得修改报价项：先按角色拒绝（403），再谈范围
    _deny(p.role, {ROLE_SALES, ROLE_SUPERVISOR})
    row = _need(store, KIND_QUOTE, quote_id, p)
    if row["status"] != STATUS_DRAFT:
        raise HTTPException(status_code=409, detail="quote not in draft")
    row.setdefault("items", []).append(body.model_dump())
    row["total_amount_cents"] = sum(i["qty"] * i["unit_amount_cents"] for i in row["items"])
    store.audit_append("quote.item.add", p, quote_id)
    return quote_view(row)


@router.post("/quotes/{quote_id}/submit")
def submit_quote(quote_id: str, store: Store = Depends(get_store),
                 p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    _deny(p.role, {ROLE_SALES, ROLE_SUPERVISOR})
    row = _need(store, KIND_QUOTE, quote_id, p)
    if row["status"] != STATUS_DRAFT:
        raise HTTPException(status_code=409, detail="quote not in draft")
    row["status"] = STATUS_PENDING_REVIEW
    store.audit_append("quote.submit", p, quote_id)
    return quote_view(row)


@router.post("/quotes/{quote_id}/approve")
def approve_quote(quote_id: str, body: Decision, store: Store = Depends(get_store),
                  p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    _deny(p.role, {ROLE_FINANCE})
    row = _need(store, KIND_QUOTE, quote_id, p)
    if row["level"] != "L3" or row["total_amount_cents"] < L3_THRESHOLD_CENTS:
        raise HTTPException(status_code=403, detail="finance may only approve L3 quotes")
    if row["status"] != STATUS_PENDING_REVIEW:
        raise HTTPException(status_code=409, detail="quote not awaiting approval")
    row["status"] = STATUS_APPROVED if body.decision == "approve" else STATUS_REJECTED
    store.audit_append("quote.approve", p, quote_id, decision=body.decision)
    return quote_view(row)


# ================================================================== 复核任务
@router.get("/tasks")
def list_tasks(store: Store = Depends(get_store), p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    return {"items": [task_view(r) for r in store.listed(KIND_TASK, p)]}


@router.get("/tasks/{task_id}")
def get_task(task_id: str, store: Store = Depends(get_store),
             p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    return task_view(_need(store, KIND_TASK, task_id, p))


@router.post("/tasks/{task_id}/review")
def review_task(task_id: str, body: ReviewBody, store: Store = Depends(get_store),
                p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    # 只有招商主管能推进复核；模型与业务员都不能
    _deny(p.role, {ROLE_SUPERVISOR})
    row = _need(store, KIND_TASK, task_id, p)
    if row["status"] != STATUS_PENDING_REVIEW:
        raise HTTPException(status_code=409, detail="task not pending review")
    row["status"] = STATUS_APPROVED if body.decision == "approve" else STATUS_REJECTED
    row["reviewed_by"] = p.user_id
    store.audit_append("task.review", p, task_id, decision=body.decision)
    return task_view(row)


# ================================================================== AI 工具
def _run_ai(kind: str, payload: dict[str, Any], store: Store, p: Principal,
            lead_id: str, model: StubModelClient) -> dict[str, Any]:
    """统一的 AI 调用管线：输入脱敏 → 注入中和 → 模型 → 输出守卫 → 落任务。"""
    clean_payload = guard.redact_deep(payload)
    flags: list[str] = []
    text_blob = " ".join(str(v) for v in clean_payload.values() if isinstance(v, str))
    _, input_flags = guard.sanitize_input(text_blob)
    if input_flags:
        flags += [f"input:{f['key']}" for f in input_flags]
    raw = model.complete(kind, {
        k: (guard.sanitize_input(v)[0] if isinstance(v, str) else guard.redact_deep(v))
        for k, v in clean_payload.items()
    })
    output, meta = guard.validate_output(kind, raw)
    flags += meta["flags"]
    task = store.insert(KIND_TASK, {
        "org_id": p.org_id, "site_id": p.site_id, "owner_id": p.user_id,
        "kind": kind, "status": STATUS_PENDING_REVIEW, "lead_id": lead_id,
        "output": output, "reviewed_by": None,
        "injection_flags": list(dict.fromkeys(flags))[:12],
    })
    store.audit_append("ai.run", p, task["id"], kind=kind)
    return {"task": task_view(task), "output": output, "meta": meta,
            "input_flags": [f["key"] for f in input_flags]}


@router.post("/ai/lead-brief", status_code=201)
def ai_lead_brief(body: AiLeadBriefIn, store: Store = Depends(get_store),
                  model: StubModelClient = Depends(get_model),
                  p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    _deny(p.role, {ROLE_SALES, ROLE_SUPERVISOR})
    lead = _need(store, KIND_LEAD, body.lead_id, p)
    notes = " ".join(n["text"] for n in lead.get("notes", []))
    return _run_ai("lead_brief",
                   {"lead_name": lead["name"], "notes": notes,
                    "phone": lead.get("phone", "")}, store, p, lead["id"], model)


@router.post("/ai/visit-summary", status_code=201)
def ai_visit_summary(body: AiVisitSummaryIn, store: Store = Depends(get_store),
                     model: StubModelClient = Depends(get_model),
                     p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    _deny(p.role, {ROLE_SALES, ROLE_SUPERVISOR})
    visit = _need(store, KIND_VISIT, body.visit_id, p)
    points = " ".join(visit.get("handwritten_points", []))
    return _run_ai("visit_summary", {"points": points}, store, p, visit["lead_id"], model)


@router.post("/ai/transcript-extract", status_code=201)
def ai_transcript_extract(body: AiTranscriptIn, store: Store = Depends(get_store),
                          model: StubModelClient = Depends(get_model),
                          p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    _deny(p.role, {ROLE_SALES, ROLE_SUPERVISOR})
    lead = _need(store, KIND_LEAD, body.lead_id, p)
    return _run_ai("transcript_extract",
                   {"transcript": body.transcript, "phone": lead.get("phone", "")},
                   store, p, lead["id"], model)


@router.post("/ai/quote-draft", status_code=201)
def ai_quote_draft(body: AiQuoteDraftIn, store: Store = Depends(get_store),
                   model: StubModelClient = Depends(get_model),
                   p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    _deny(p.role, {ROLE_SALES, ROLE_SUPERVISOR})
    quote = _need(store, KIND_QUOTE, body.quote_id, p)
    desc = " ".join(f"{i.get('sku')} x{i.get('qty')}" for i in quote.get("items", []))
    return _run_ai("quote_draft",
                   {"items": desc, "total_amount_cents": quote["total_amount_cents"]},
                   store, p, quote["lead_id"], model)


@router.get("/ai/tasks")
def list_ai_tasks(store: Store = Depends(get_store), p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    rows = [r for r in store.listed(KIND_TASK, p) if r["kind"] in SCHEMAS]
    return {"items": [task_view(r) for r in rows]}


@router.get("/meta/config")
def meta_config(p: Principal = Depends(sai_dep)) -> dict[str, Any]:
    _deny(p.role, {ROLE_SUPERVISOR})
    return {"env": masked_env_dump(), "l3_threshold_cents": L3_THRESHOLD_CENTS,
            "roles": sorted({ROLE_SALES, ROLE_SUPERVISOR, ROLE_FINANCE})}
