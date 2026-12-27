"""P2-2 Mock 网关调用账本测试（R3 §4.4 + F2/F3 + M9 + D/I/L 验收项）。

覆盖：三身份与重试账本 / 每 attempt 一条 / 6 类故障注入 / UNKNOWN+possibly_billed
不记零费用 / 不自动重发 / F2 满额拒绝 + 构造 fail-closed / 429/额度耗尽/端口不可用路径。
"""
from __future__ import annotations

import unittest

from agent.analysis.contracts import (
    MODEL_CALL_UNKNOWN,
    ModelCallRequest,
    require_finite_model_call_capacity,
)
from agent.analysis.ports import BudgetSnapshot, ModelCallUnknownError
from adapters.model_gateway import FaultType, MockModelGateway


def _gw(max_calls: int = 100, **kw) -> MockModelGateway:
    """测试用网关：显式有限容量（F2 不允许默认无限）。"""
    return MockModelGateway(max_model_calls_per_run=max_calls, **kw)


def _make_call(request_id="req1", attempt=1, stage="scout", **kw):
    return ModelCallRequest(
        request_id=request_id, attempt=attempt,
        operation_id=f"{request_id}:a{attempt}",
        stage=stage, messages=[{"role": "user", "content": "hello"}], **kw,
    )


class TestThreeIdentities(unittest.TestCase):
    def test_request_id_stable_across_attempts(self):
        gw = _gw()
        r1 = gw.complete(_make_call(attempt=1))
        r2 = gw.complete(_make_call(attempt=2))
        self.assertEqual(r1.request_id, r2.request_id)
        self.assertEqual(r1.attempt, 1)
        self.assertEqual(r2.attempt, 2)

    def test_operation_id_unique_per_attempt(self):
        gw = _gw()
        r1 = gw.complete(_make_call(attempt=1))
        r2 = gw.complete(_make_call(attempt=2))
        self.assertNotEqual(r1.operation_id, r2.operation_id)
        self.assertEqual(r1.operation_id, "req1:a1")
        self.assertEqual(r2.operation_id, "req1:a2")

    def test_ledger_one_entry_per_attempt(self):
        gw = _gw()
        gw.complete(_make_call(attempt=1))
        gw.complete(_make_call(attempt=2))
        self.assertEqual(len(gw.ledger), 2)
        self.assertEqual(gw.ledger[0].attempt, 1)
        self.assertEqual(gw.ledger[1].attempt, 2)


class TestLedgerFields(unittest.TestCase):
    def test_requested_fields(self):
        gw = _gw()
        gw.complete(_make_call())
        e = gw.ledger[0]
        self.assertEqual(e.status, "SUCCEEDED")
        self.assertEqual(e.request_id, "req1")
        self.assertEqual(e.stage, "scout")
        self.assertTrue(e.prompt_hash)
        self.assertTrue(e.request_sha256)

    def test_deterministic_response(self):
        gw = _gw()
        r1 = gw.complete(_make_call())
        gw.clear_faults()
        r2 = gw.complete(_make_call())
        self.assertEqual(r1.content, r2.content)


class TestFaultInjection(unittest.TestCase):
    def test_response_lost_is_unknown(self):
        gw = _gw()
        gw.inject_fault("req1", FaultType.RESPONSE_LOST)
        with self.assertRaises(ModelCallUnknownError):
            gw.complete(_make_call())
        e = gw.ledger[0]
        self.assertEqual(e.status, "UNKNOWN")
        self.assertEqual(e.billing_state, "possibly_billed")
        self.assertEqual(e.cost, 0.0)  # 不记零费用（cost=0 但 billing_state 非空）

    def test_timeout_is_unknown(self):
        gw = _gw()
        gw.inject_fault("scout", FaultType.TIMEOUT)
        with self.assertRaises(ModelCallUnknownError):
            gw.complete(_make_call(stage="scout"))
        self.assertEqual(gw.ledger[0].status, "UNKNOWN")

    def test_rate_limited(self):
        gw = _gw()
        gw.inject_fault("req1", FaultType.RATE_LIMITED)
        with self.assertRaises(RuntimeError):
            gw.complete(_make_call())
        self.assertEqual(gw.ledger[0].status, "RATE_LIMITED")

    def test_quota_exceeded(self):
        gw = _gw()
        gw.inject_fault("req1", FaultType.QUOTA_EXCEEDED)
        with self.assertRaises(RuntimeError):
            gw.complete(_make_call())
        self.assertEqual(gw.ledger[0].status, "QUOTA_EXCEEDED")

    def test_port_unavailable(self):
        gw = _gw()
        gw.inject_fault("req1", FaultType.PORT_UNAVAILABLE)
        with self.assertRaises(ConnectionError):
            gw.complete(_make_call())
        self.assertEqual(gw.ledger[0].status, "FAILED")

    def test_structured_output_invalid(self):
        gw = _gw()
        gw.inject_fault("req1", FaultType.STRUCTURED_OUTPUT_INVALID)
        resp = gw.complete(_make_call())
        self.assertIsNone(resp.parsed)
        self.assertEqual(gw.ledger[0].status, "FAILED")

    def test_unknown_not_retried_automatically(self):
        """UNKNOWN 后再调（同 request_id）是新 attempt，不是自动重发。"""
        gw = _gw()
        gw.inject_fault("req1", FaultType.RESPONSE_LOST)
        with self.assertRaises(ModelCallUnknownError):
            gw.complete(_make_call(attempt=1))
        gw.clear_faults()
        r = gw.complete(_make_call(attempt=2))  # 手动新 attempt
        self.assertEqual(r.attempt, 2)
        self.assertEqual(len(gw.ledger), 2)


class TestF2Capacity(unittest.TestCase):
    def test_quota_exhausted_rejects(self):
        gw = _gw(max_calls=2)
        gw.complete(_make_call(attempt=1))
        gw.complete(_make_call(attempt=2))
        with self.assertRaises(RuntimeError):
            gw.complete(_make_call(attempt=3))
        self.assertEqual(len(gw.ledger), 2)  # 不产生新请求

    def test_old_records_preserved_on_reject(self):
        gw = _gw(max_calls=1)
        gw.complete(_make_call(attempt=1))
        with self.assertRaises(RuntimeError):
            gw.complete(_make_call(attempt=2))
        self.assertEqual(len(gw.ledger), 1)
        self.assertEqual(gw.ledger[0].status, "SUCCEEDED")

    def test_unknown_records_preserved(self):
        gw = _gw(max_calls=2)
        gw.inject_fault("req1", FaultType.RESPONSE_LOST)
        with self.assertRaises(ModelCallUnknownError):
            gw.complete(_make_call(request_id="req1", attempt=1))
        gw.clear_faults()
        gw.complete(_make_call(request_id="req2", attempt=1))
        with self.assertRaises(RuntimeError):
            gw.complete(_make_call(request_id="req3", attempt=1))
        self.assertEqual(len(gw.unknown_calls()), 1)
        self.assertEqual(gw.ledger[0].billing_state, "possibly_billed")

    # ── B-F2 构造 fail-closed（替换原 test_no_limit_means_unlimited）──

    def test_default_unconfigured_rejected(self):
        """未配置/默认 → 拒绝（不再存在 0=不限）。"""
        with self.assertRaises(ValueError):
            MockModelGateway()
        with self.assertRaises(ValueError):
            MockModelGateway(max_model_calls_per_run=None)

    def test_zero_capacity_rejected(self):
        with self.assertRaises(ValueError):
            MockModelGateway(max_model_calls_per_run=0)

    def test_negative_capacity_rejected(self):
        with self.assertRaises(ValueError):
            MockModelGateway(max_model_calls_per_run=-1)

    def test_non_int_capacity_rejected(self):
        for bad in (True, False, 1.5, "10", [], {}, object()):
            with self.assertRaises(ValueError):
                MockModelGateway(max_model_calls_per_run=bad)

    def test_explicit_positive_int_works(self):
        gw = MockModelGateway(max_model_calls_per_run=3)
        for i in range(3):
            gw.complete(_make_call(request_id=f"r{i}", attempt=1))
        self.assertEqual(gw.call_count, 3)
        with self.assertRaises(RuntimeError):
            gw.complete(_make_call(request_id="r3", attempt=1))

    def test_require_finite_helper(self):
        self.assertEqual(require_finite_model_call_capacity(5), 5)
        for bad in (0, -1, None, True, False, 1.0, "1"):
            with self.assertRaises(ValueError):
                require_finite_model_call_capacity(bad)


class TestBudgetCheck(unittest.TestCase):
    def test_zero_budget_rejects(self):
        gw = MockModelGateway(
            max_model_calls_per_run=10, budget=BudgetSnapshot(remaining=0)
        )
        with self.assertRaises(RuntimeError):
            gw.complete(_make_call())


class TestF3DegradedReason(unittest.TestCase):
    def test_model_call_unknown_constant(self):
        self.assertEqual(MODEL_CALL_UNKNOWN, "model_call_unknown")

    def test_unknown_maps_to_model_call_unknown(self):
        """三情形统一映射到 MODEL_CALL_UNKNOWN（经 journal 报告层验证）。

        【NOT TESTED】F3 三情形→model_call_unknown 的完整映射在 P2-2 未实现
        （仅常量级）；完整映射是 P2-3 验收前置条件。
        """
        self.assertEqual(MODEL_CALL_UNKNOWN, "model_call_unknown")
        # 不映射为普通 FAILED / other / tool_fail
        self.assertNotIn(MODEL_CALL_UNKNOWN, ("other", "tool_fail", "FAILED"))


if __name__ == "__main__":
    unittest.main()
