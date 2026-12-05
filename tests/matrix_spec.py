"""权限矩阵期望表（AC1 的事实来源）。

写法约定：
- `template` 与 `path` 分开：template 用于"是否覆盖了全部路由"的比对，
  path 是本用例真正请求的具体资源；
- `expect` 五个角色各一个**确定的状态码**，不允许 "403 或 404" 这种模糊断言；
- 403 = 角色本身没有该权限；404 = 有权限但资源不在其数据范围内。

这张表本身也是交付物：报告里的权限矩阵由 tests/test_authz_matrix.py 跑完后
落 reports/matrix.csv，与这里逐格对应。
"""

from __future__ import annotations

E = dict


def case(cid, method, template, path, body, **expect):
    return {"id": cid, "method": method, "template": template, "path": path,
            "body": body, "expect": expect}


CASES = [
    case("C01", "GET", "/api/sai/leads", "/api/sai/leads", None,
         rep_a=200, rep_b=200, sup=200, fin=200, emp=403),
    case("C02", "POST", "/api/sai/leads", "/api/sai/leads",
         {"name": "矩阵用例新线索", "phone": "13800138009"},
         rep_a=201, rep_b=201, sup=201, fin=403, emp=403),
    case("C03", "GET", "/api/sai/leads/{lead_id}", "/api/sai/leads/ld_x_a1", None,
         rep_a=200, rep_b=404, sup=200, fin=200, emp=403),
    case("C04", "PATCH", "/api/sai/leads/{lead_id}", "/api/sai/leads/ld_x_a1",
         {"stage": "二次拜访"},
         rep_a=200, rep_b=404, sup=200, fin=403, emp=403),
    case("C05", "DELETE", "/api/sai/leads/{lead_id}", "/api/sai/leads/ld_x_a2", None,
         rep_a=200, rep_b=404, sup=200, fin=403, emp=403),
    case("C06", "GET", "/api/sai/leads/{lead_id}/notes", "/api/sai/leads/ld_x_a1/notes",
         None, rep_a=200, rep_b=404, sup=200, fin=200, emp=403),
    case("C07", "POST", "/api/sai/leads/{lead_id}/notes", "/api/sai/leads/ld_x_a1/notes",
         {"text": "矩阵用例备注"},
         rep_a=201, rep_b=404, sup=201, fin=403, emp=403),
    case("C08", "GET", "/api/sai/visits", "/api/sai/visits", None,
         rep_a=200, rep_b=200, sup=200, fin=200, emp=403),
    case("C09", "POST", "/api/sai/visits", "/api/sai/visits",
         {"lead_id": "ld_x_a1", "handwritten_points": ["矩阵用例要点"]},
         rep_a=201, rep_b=404, sup=201, fin=403, emp=403),
    case("C10", "GET", "/api/sai/visits/{visit_id}", "/api/sai/visits/vs_x_a1", None,
         rep_a=200, rep_b=404, sup=200, fin=200, emp=403),
    case("C11", "PATCH", "/api/sai/visits/{visit_id}", "/api/sai/visits/vs_x_a1",
         {"handwritten_points": ["矩阵用例改后要点"]},
         rep_a=200, rep_b=404, sup=200, fin=403, emp=403),
    case("C12", "GET", "/api/sai/quotes", "/api/sai/quotes", None,
         rep_a=200, rep_b=200, sup=200, fin=200, emp=403),
    case("C13", "POST", "/api/sai/quotes", "/api/sai/quotes",
         {"lead_id": "ld_x_a1", "level": "L2",
          "items": [{"sku": "工位", "qty": 2, "unit_amount_cents": 60000}]},
         rep_a=201, rep_b=404, sup=201, fin=403, emp=403),
    case("C14", "GET", "/api/sai/quotes/{quote_id}", "/api/sai/quotes/qt_x_a1", None,
         rep_a=200, rep_b=404, sup=200, fin=200, emp=403),
    case("C15", "PATCH", "/api/sai/quotes/{quote_id}", "/api/sai/quotes/qt_x_a1",
         {"level": "L2"},
         rep_a=200, rep_b=404, sup=200, fin=403, emp=403),
    case("C16", "GET", "/api/sai/quotes/{quote_id}/items", "/api/sai/quotes/qt_x_a1/items",
         None, rep_a=200, rep_b=404, sup=200, fin=200, emp=403),
    case("C17", "POST", "/api/sai/quotes/{quote_id}/items", "/api/sai/quotes/qt_x_a1/items",
         {"sku": "打印", "qty": 1, "unit_amount_cents": 1000},
         rep_a=201, rep_b=404, sup=201, fin=403, emp=403),
    case("C18", "POST", "/api/sai/quotes/{quote_id}/submit", "/api/sai/quotes/qt_x_a1/submit",
         None, rep_a=200, rep_b=404, sup=200, fin=403, emp=403),
    case("C19", "POST", "/api/sai/quotes/{quote_id}/approve",
         "/api/sai/quotes/qt_x_l3rev/approve", {"decision": "approve"},
         rep_a=403, rep_b=403, sup=403, fin=200, emp=403),
    case("C20", "POST", "/api/sai/quotes/{quote_id}/approve",
         "/api/sai/quotes/qt_x_l2rev/approve", {"decision": "approve"},
         rep_a=403, rep_b=403, sup=403, fin=403, emp=403),
    case("C21", "GET", "/api/sai/tasks", "/api/sai/tasks", None,
         rep_a=200, rep_b=200, sup=200, fin=200, emp=403),
    case("C22", "GET", "/api/sai/tasks/{task_id}", "/api/sai/tasks/tk_x_a1", None,
         rep_a=200, rep_b=404, sup=200, fin=200, emp=403),
    case("C23", "POST", "/api/sai/tasks/{task_id}/review", "/api/sai/tasks/tk_x_a1/review",
         {"decision": "approve", "comment": "矩阵用例复核"},
         rep_a=403, rep_b=403, sup=200, fin=403, emp=403),
    case("C24", "POST", "/api/sai/ai/lead-brief", "/api/sai/ai/lead-brief",
         {"lead_id": "ld_x_a1"},
         rep_a=201, rep_b=404, sup=201, fin=403, emp=403),
    case("C25", "POST", "/api/sai/ai/visit-summary", "/api/sai/ai/visit-summary",
         {"visit_id": "vs_x_a1"},
         rep_a=201, rep_b=404, sup=201, fin=403, emp=403),
    case("C26", "POST", "/api/sai/ai/transcript-extract", "/api/sai/ai/transcript-extract",
         {"lead_id": "ld_x_a1", "transcript": "客户关注工位与会议室。"},
         rep_a=201, rep_b=404, sup=201, fin=403, emp=403),
    case("C27", "POST", "/api/sai/ai/quote-draft", "/api/sai/ai/quote-draft",
         {"quote_id": "qt_x_a1"},
         rep_a=201, rep_b=404, sup=201, fin=403, emp=403),
    case("C28", "GET", "/api/sai/ai/tasks", "/api/sai/ai/tasks", None,
         rep_a=200, rep_b=200, sup=200, fin=200, emp=403),
    case("C29", "GET", "/api/sai/meta/config", "/api/sai/meta/config", None,
         rep_a=403, rep_b=403, sup=200, fin=403, emp=403),
]
