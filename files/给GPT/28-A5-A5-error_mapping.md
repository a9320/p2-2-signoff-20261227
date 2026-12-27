# A5 · 6 类故障 → 账本状态 / 异常 / billing_state 映射

> 来源：`adapters/model_gateway.py`（FaultType）+ `tests/test_model_gateway_ledger.py::TestFaultInjection`。
> **由现有测试整理，不重复实现测试。**

## 映射表

| # | fault_type | 账本 status | 抛出异常 | billing_state | cost | 自动重发 |
|---|------------|-------------|----------|---------------|------|----------|
| 1 | `structured_output_invalid` | `FAILED` | 无（返回 ModelResponse，parsed=None） | `""` | 0.0 | 否（由上层决定） |
| 2 | `timeout` | `UNKNOWN` | `ModelCallUnknownError` | `possibly_billed` | 0.0 | **禁止** |
| 3 | `response_lost` | `UNKNOWN` | `ModelCallUnknownError` | `possibly_billed` | 0.0 | **禁止** |
| 4 | `rate_limited` | `RATE_LIMITED` | `RuntimeError` | `""` | 0.0 | 否（由上层退避后手动新 attempt） |
| 5 | `quota_exceeded` | `QUOTA_EXCEEDED` | `RuntimeError` | `""` | 0.0 | 否 |
| 6 | `port_unavailable` | `FAILED` | `ConnectionError` | `""` | 0.0 | 否 |

## UNKNOWN 语义（timeout / response_lost）

- 账本行**保留**（write-ahead），`status="UNKNOWN"`、`billing_state="possibly_billed"`。
- **不记零费用**：`cost` 字段可为 `0.0`，但 **不得用 cost=0.0 证明无费用**；费用汇总须把 UNKNOWN 视作未知（Q-D 口径）。
- 抛 `ModelCallUnknownError(request_id, attempt, operation_id)`。
- **禁止自动重发**：同 request_id 再调必须是新的显式 attempt（`TestFaultInjection.test_unknown_not_retried_automatically`）。

## F3 degraded_reason

| 项 | P2-2 状态 |
|----|-----------|
| 常量 `MODEL_CALL_UNKNOWN = "model_call_unknown"` | **已定义**（contracts.py） |
| 常量级测试（值正确、不在 other/tool_fail/FAILED） | **已测**（`TestF3DegradedReason`，2 项） |
| 三情形（发送后超时 / 响应丢失 / 无法确认执行状态）→ `model_call_unknown` **完整映射** | **NOT TESTED / DEFERRED P2-3** |

**必须如实写**：`TestF3DegradedReason` 仅常量级（常量值 + 不在 other/tool_fail/FAILED）。
**常量测试 ≠ 映射测试。** 完整映射是 **P2-3 验收前置条件**（至少覆盖发送后超时、响应丢失、无法确认执行状态三种情形，并检查账本、Journal、最终报告的原因标识一致）。不得把常量测试描述为完整映射测试。

## 对应测试名

- `tests/test_model_gateway_ledger.py::TestFaultInjection::test_response_lost_is_unknown`
- `tests/test_model_gateway_ledger.py::TestFaultInjection::test_timeout_is_unknown`
- `tests/test_model_gateway_ledger.py::TestFaultInjection::test_rate_limited`
- `tests/test_model_gateway_ledger.py::TestFaultInjection::test_quota_exceeded`
- `tests/test_model_gateway_ledger.py::TestFaultInjection::test_port_unavailable`
- `tests/test_model_gateway_ledger.py::TestFaultInjection::test_structured_output_invalid`
- `tests/test_model_gateway_ledger.py::TestFaultInjection::test_unknown_not_retried_automatically`
- `tests/test_model_gateway_ledger.py::TestF3DegradedReason`（仅常量级）
