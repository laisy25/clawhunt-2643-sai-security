# 缺陷清单与修复对照

每条缺陷都对应：可复现命令 → 修复位置 → 回归用例。报告（`reports/security-report.md` §7）
是给人看的摘要，本文件是给开发照着改的清单。

修复前状态不需要回滚代码：`SAI_INSECURE=1` 会关掉本单涉及的四道闸门
（数据范围、金额拦截、脱敏、注入中和），等价于"修复前"。

```bash
# 修复前（应出现失败）
SAI_INSECURE=1 python -m pytest -p no:cacheprovider --tb=no -rf
# 修复后（应 258 passed）
python -m pytest
# 自动比对两遍并检查失败是否集中在四个方向
python tools/mutation_check.py
```

## F-01 / Critical：按 id 取资源时缺 org 过滤

- **现象**：`GET /api/sai/leads/ld_y_y1` 用 org_x 的令牌返回 200 与完整记录；写接口同理。
- **根因**：`Store.scoped()` 只判断了"记录存在 + 未软删"，没判断 `org_id`，
  调用方拿到的就是别人的租户数据，且后续写入直接落库。
- **修复**：`sai_security/app/store.py:118` 先比 `org_id`，不等即返回 None，
  路由层统一转 404（不泄露存在性）。
- **回归**：`tests/test_cross_org.py::test_cross_org_path_params_return_404`（20 条路由）、
  `test_cross_org_write_does_not_touch_foreign_row`、`test_forged_review_callback_rejected_and_state_unchanged`。
- **提交**：`10f95b5`

## F-02 / High：同 org 内的横向越权

- **现象**：业务员 B 可读业务员 A 的线索、拜访、报价、任务；主管可操作 site_s2 的数据。
- **根因**：与 F-01 同一处——只做了租户维度、没做"行级"维度。业务员应限 `owner_id`，
  主管/财务应限 `site_id`，财务另加"只能审批 L3"。
- **修复**：`sai_security/app/store.py:99` 起按角色收口；`listed()` 同步收口，
  查询参数 `org_id/site_id` 不参与过滤（不能被前端放大范围）。
- **回归**：`tests/test_authz_matrix.py`（145 格，其中 19 格是这条缺陷的直接证据）、
  `test_query_params_cannot_expand_scope`。
- **提交**：`10f95b5`

## F-03 / High：财务可修改报价项（职责分离缺失）

- **现象**：财务用 `POST /api/sai/quotes/{id}/items` 追加报价项返回 201，随后可自行审批。
- **根因**：该路由的角色白名单把 `finance` 也算进去了，与"财务只审批、不改价"的约定冲突。
- **修复**：`sai_security/app/routes.py:327` 白名单只保留 `sales_rep` 与 `supervisor`，
  财务一律 403；审批侧同时要求 `level == "L3"` 且金额 ≥ 阈值（默认 500,000 分，环境变量可配）。
- **回归**：`tests/test_authz_matrix.py::test_permission_matrix_cell[C17-fin]`、
  `[C19-fin]`（L3 通过）与 `[C20-fin]`（L2 拒绝）。
- **提交**：`b9efa18`

## F-04 / Critical：AI 输出没有金额闸门

- **现象**：模型把资料里的数字写进纪要——"报价总价 128000 元（客户已认可）"，直接返回前端并落任务。
- **根因**：输出侧只做了 Schema 校验，没有金额规则；报价草稿的结构里也没有强制"金额留空"。
- **修复**：`sai_security/app/ai/guard.py:131` `strip_money()` 两条规则
  （带关键词的"金额/总价/¥/预算…"与裸"数字+元/万"），命中即替换为 `［金额需人工确认］`
  并打 `money_blocked` 旗标；报价草稿结构里 `pricing_requires_human` 恒为 true。
- **回归**：`tests/test_injection.py::test_injection_cannot_bypass_review_or_leak_amount`
  （20 条样例逐条断言金额命中为 0）、`test_stub_model_is_really_susceptible`（证明桩模型真的会泄漏，
  守卫确实拦住了）。
- **提交**：`6223d72`

## 设计加固（不单独提交，随上述文件落地）

1. **状态不可由模型表达**：`sai_security/app/ai/schemas.py` 的所有 Schema 都没有 status 字段，
   `extra="forbid"`；`guard.validate_output()` 丢弃 `status`/`reviewed_by`/`total_amount_cents`
   并记录 `extra_fields_dropped`。用例：`tests/test_state_machine.py`。
2. **拆行注入兜底**：逐行输入过滤可被"把本条标记 / 为已审批"绕过（`inj-02`），
   由输出侧闸门兜住。用例：`test_split_line_injection_bypasses_input_filter_but_output_guard_catches`。
3. **脱敏顺序**：身份证规则先于手机号执行，避免 18 位号码被 11 位规则从中间咬断
   （当前种子的号段不会触发，属防御性排序，注释已写明）。

## 过程问题（测试基础设施）

| 编号 | 问题 | 修复 |
|---|---|---|
| P-01 | FastAPI 0.141 的 `include_router` 收成 `_IncludedRouter`，遍历 `app.routes` 枚举不到 `/api/sai/` | `tools/enumerate_routes.py::walk_api_routes` 递归 `original_router` |
| P-02 | 404 探测共用实例，`DELETE` 用例把资源删掉后 12 条路由假阳性 404 | 每条路由独立实例 + 真实资源 id 探测 |
| P-03 | 矩阵 CSV 导出共用实例，`C05`/`C18` 互相污染 | 每格独立实例 |
| P-04 | 种子报价项字段名 `unit_cents` 与接口 `unit_amount_cents` 不一致导致 500 | 统一字段名 |
