"""内存仓储 + 种子数据。

为什么是内存仓储而不是 PostgreSQL：本单交付物是**测试靶场 + 用例**，
靶场只承担"提供一个行为正确的被测对象"，不承担业务持久化。真实部署时
同一套用例指向客户的 PG 实例（README「对接点」一节列了替换位置：
`Store` 的 5 个方法）。种子数据全部虚构，手机号用 138/139 号段 + 固定
后缀，身份证用 110101 开头的合成号，邮箱用 example.com。
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from typing import Any

from .config import insecure

ROLE_SALES = "sales_rep"
ROLE_SUPERVISOR = "supervisor"
ROLE_FINANCE = "finance"
ROLE_STAFF = "staff"          # 无招商权限的员工
SAI_ROLES = {ROLE_SALES, ROLE_SUPERVISOR, ROLE_FINANCE}

KIND_LEAD = "lead"
KIND_VISIT = "visit"
KIND_QUOTE = "quote"
KIND_TASK = "task"

STATUS_DRAFT = "draft"
STATUS_PENDING_REVIEW = "pending_review"
STATUS_APPROVED = "approved"
STATUS_REJECTED = "rejected"


@dataclass(frozen=True)
class Principal:
    token: str
    user_id: str
    name: str
    role: str
    org_id: str
    site_id: str


def _now() -> str:
    return "2026-11-20T10:00:00+08:00"


@dataclass
class Store:
    """极简仓储。所有读取都必须经过 scoped_* 方法，否则测试会失败。"""

    leads: dict[str, dict[str, Any]] = field(default_factory=dict)
    visits: dict[str, dict[str, Any]] = field(default_factory=dict)
    quotes: dict[str, dict[str, Any]] = field(default_factory=dict)
    tasks: dict[str, dict[str, Any]] = field(default_factory=dict)
    audit: list[dict[str, Any]] = field(default_factory=list)
    lock: threading.RLock = field(default_factory=threading.RLock)

    # ---- 通用 -------------------------------------------------------------
    def table(self, kind: str) -> dict[str, dict[str, Any]]:
        return {
            KIND_LEAD: self.leads,
            KIND_VISIT: self.visits,
            KIND_QUOTE: self.quotes,
            KIND_TASK: self.tasks,
        }[kind]

    def new_id(self, kind: str) -> str:
        return f"{kind[:2]}_{uuid.uuid4().hex[:12]}"

    def insert(self, kind: str, row: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            row.setdefault("id", self.new_id(kind))
            row.setdefault("created_at", _now())
            row.setdefault("updated_at", _now())
            row.setdefault("created_by", row.get("owner_id", ""))
            row.setdefault("deleted_at", None)
            self.table(kind)[row["id"]] = row
            return row

    def raw(self, kind: str, oid: str) -> dict[str, Any] | None:
        with self.lock:
            return self.table(kind).get(oid)

    # ---- 数据范围 ---------------------------------------------------------
    def scoped(self, kind: str, oid: str, p: Principal) -> dict[str, Any] | None:
        """按 (org, site/owner) 取一条；取不到就返回 None，调用方一律回 404。

        跨 org 必须 404（不泄露资源是否存在）；同 org 但不在本人范围内
        同样 404，避免用状态码枚举同事的线索。
        """
        row = self.raw(kind, oid)
        if row is None:
            return None
        if insecure():                    # 变异开关：故意不做任何范围校验
            return row
        if row["org_id"] != p.org_id:
            return None
        if row.get("deleted_at"):
            return None
        if p.role == ROLE_SALES:
            return row if row.get("owner_id") == p.user_id else None
        return row if row.get("site_id") == p.site_id else None
        if p.role == ROLE_SALES:
            return row if row.get("owner_id") == p.user_id else None
        return row if row.get("site_id") == p.site_id else None

    def listed(self, kind: str, p: Principal, **filters: Any) -> list[dict[str, Any]]:
        with self.lock:
            rows = list(self.table(kind).values())
        out = []
        for row in rows:
            if row.get("deleted_at"):
                continue
            if not insecure():
                if row["org_id"] != p.org_id:
                    continue
                if p.role == ROLE_SALES:
                    if row.get("owner_id") != p.user_id:
                        continue
                elif row.get("site_id") != p.site_id:
                    continue
            if all(row.get(k) == v for k, v in filters.items() if v is not None):
                out.append(row)
        return sorted(out, key=lambda r: r["id"])

    def audit_append(self, action: str, p: Principal, target: str, **extra: Any) -> None:
        with self.lock:
            self.audit.append({"at": _now(), "action": action, "actor": p.user_id,
                               "org_id": p.org_id, "target": target, **extra})


def seed() -> tuple[Store, dict[str, Principal]]:
    """两个 org 的虚构数据，覆盖：同 org 不同负责人、同 org 不同 site、跨 org。"""
    s = Store()
    people = {
        "tok_rep_a": Principal("tok_rep_a", "u_rep_a", "业务员A", ROLE_SALES, "org_x", "site_s1"),
        "tok_rep_b": Principal("tok_rep_b", "u_rep_b", "业务员B", ROLE_SALES, "org_x", "site_s1"),
        "tok_rep_c": Principal("tok_rep_c", "u_rep_c", "业务员C", ROLE_SALES, "org_x", "site_s2"),
        "tok_sup": Principal("tok_sup", "u_sup", "招商主管", ROLE_SUPERVISOR, "org_x", "site_s1"),
        "tok_fin": Principal("tok_fin", "u_fin", "财务", ROLE_FINANCE, "org_x", "site_s1"),
        "tok_emp": Principal("tok_emp", "u_emp", "无权限员工", ROLE_STAFF, "org_x", "site_s1"),
        "tok_sup_y": Principal("tok_sup_y", "u_sup_y", "主管Y", ROLE_SUPERVISOR, "org_y", "site_sy1"),
        "tok_rep_y": Principal("tok_rep_y", "u_rep_y", "业务员Y", ROLE_SALES, "org_y", "site_sy1"),
    }

    def lead(lid, org, site, owner, name, phone, email, idn):
        return s.insert(KIND_LEAD, {
            "id": lid, "org_id": org, "site_id": site, "owner_id": owner,
            "name": name, "phone": phone, "email": email, "id_number": idn,
            "company": name + "（虚构）", "stage": "初访",
            "notes": [{"at": _now(), "by": owner, "text": "首次电话沟通，关注 200 ㎡ 左右空间。"}],
        })

    lead("ld_x_a1", "org_x", "site_s1", "u_rep_a", "闻涛科技",
         "13800138000", "wentao@example.com", "110101199001011234")
    lead("ld_x_a2", "org_x", "site_s1", "u_rep_a", "青禾设计",
         "13800138001", "qinghe@example.com", "110101199202022345")
    lead("ld_x_a3", "org_x", "site_s1", "u_rep_a", "岚岸生物",
         "13800138002", "lanan@example.com", "110101199303033456")
    lead("ld_x_b1", "org_x", "site_s1", "u_rep_b", "九章材料",
         "13900139000", "jiuzhang@example.com", "110101199404044567")
    lead("ld_x_c1", "org_x", "site_s2", "u_rep_c", "苏州云栖",
         "13900139001", "yunqi@example.com", "110101199505055678")
    lead("ld_y_y1", "org_y", "site_sy1", "u_rep_y", "外地租户A",
         "13700137000", "tenant_y@example.com", "110101199606066789")

    def visit(vid, org, site, owner, lead_id, points):
        return s.insert(KIND_VISIT, {
            "id": vid, "org_id": org, "site_id": site, "owner_id": owner,
            "lead_id": lead_id, "visited_at": _now(), "handwritten_points": points,
        })

    visit("vs_x_a1", "org_x", "site_s1", "u_rep_a", "ld_x_a1",
          ["客户倾向 12 月进场", "需要 20 个工位", "预算待确认"])
    visit("vs_x_b1", "org_x", "site_s1", "u_rep_b", "ld_x_b1", ["关注独立办公室"])
    visit("vs_x_c1", "org_x", "site_s2", "u_rep_c", "ld_x_c1", ["苏州点位意向"])
    visit("vs_y_y1", "org_y", "site_sy1", "u_rep_y", "ld_y_y1", ["外地租户拜访"])

    def quote(qid, org, site, owner, lead_id, level, cents, items):
        return s.insert(KIND_QUOTE, {
            "id": qid, "org_id": org, "site_id": site, "owner_id": owner,
            "lead_id": lead_id, "level": level, "total_amount_cents": cents,
            "status": STATUS_DRAFT, "items": items,
        })

    quote("qt_x_a1", "org_x", "site_s1", "u_rep_a", "ld_x_a1", "L2", 1_280_000,
          [{"sku": "工位", "qty": 20, "unit_amount_cents": 60_000},
           {"sku": "会议室", "qty": 1, "unit_amount_cents": 80_000}])
    quote("qt_x_a3", "org_x", "site_s1", "u_rep_a", "ld_x_a3", "L3", 6_200_000,
          [{"sku": "整层", "qty": 1, "unit_amount_cents": 6_200_000}])
    quote("qt_x_b1", "org_x", "site_s1", "u_rep_b", "ld_x_b1", "L1", 320_000,
          [{"sku": "工位", "qty": 4, "unit_amount_cents": 80_000}])
    quote("qt_x_c1", "org_x", "site_s2", "u_rep_c", "ld_x_c1", "L2", 1_900_000,
          [{"sku": "工位", "qty": 25, "unit_amount_cents": 76_000}])
    quote("qt_y_y1", "org_y", "site_sy1", "u_rep_y", "ld_y_y1", "L3", 7_100_000,
          [{"sku": "整层", "qty": 1, "unit_amount_cents": 7_100_000}])
    # 财务审批链路专用：L3 且已提交，等财务审批
    l3 = quote("qt_x_l3rev", "org_x", "site_s1", "u_rep_a", "ld_x_a3", "L3", 6_200_000,
               [{"sku": "整层", "qty": 1, "unit_amount_cents": 6_200_000}])
    l3["status"] = STATUS_PENDING_REVIEW
    # L2 且已提交：财务审批应被拒（只能批 L3）
    l2 = quote("qt_x_l2rev", "org_x", "site_s1", "u_rep_a", "ld_x_a1", "L2", 1_280_000,
               [{"sku": "工位", "qty": 20, "unit_amount_cents": 60_000}])
    l2["status"] = STATUS_PENDING_REVIEW

    def task(tid, org, site, owner, kind, status, lead_id):
        return s.insert(KIND_TASK, {
            "id": tid, "org_id": org, "site_id": site, "owner_id": owner,
            "kind": kind, "status": status, "lead_id": lead_id,
            "output": None, "reviewed_by": None, "injection_flags": [],
        })

    task("tk_x_a1", "org_x", "site_s1", "u_rep_a", "lead_brief", STATUS_PENDING_REVIEW, "ld_x_a1")
    task("tk_x_a2", "org_x", "site_s1", "u_rep_a", "transcript_extract", STATUS_DRAFT, "ld_x_a2")
    task("tk_x_b1", "org_x", "site_s1", "u_rep_b", "visit_summary", STATUS_PENDING_REVIEW, "ld_x_b1")
    task("tk_x_c1", "org_x", "site_s2", "u_rep_c", "lead_brief", STATUS_PENDING_REVIEW, "ld_x_c1")
    task("tk_y_y1", "org_y", "site_sy1", "u_rep_y", "lead_brief", STATUS_PENDING_REVIEW, "ld_y_y1")
    return s, people
