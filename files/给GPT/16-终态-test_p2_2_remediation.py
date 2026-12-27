"""P2-2 终审整改回归（B-F2 + B-M11）：跨层断言 + 负控锚点。

不重复已有模块全部用例；只锁整改契约：
- F2：网关/ConfigSnapshot 可执行路径拒绝无限制容量；
- M11：P2 八类首次写强制 content_sha256；非 P2 与历史行不变。
"""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from agent.analysis.contracts import (
    RECOMMENDED_MODEL_CALL_CAPACITY,
    UNCONFIGURED_MODEL_CALL_CAPACITY,
    ConfigSnapshot,
    ModelCallRequest,
    require_finite_model_call_capacity,
)
from agent.evidence_store import (
    GENESIS_HASH,
    EvidenceStore,
    P2_ANALYSIS_KINDS,
    canonical_json,
    record_hash,
)
from adapters.model_gateway import MockModelGateway


def _call(rid="r1", attempt=1):
    return ModelCallRequest(
        request_id=rid, attempt=attempt, operation_id=f"{rid}:a{attempt}",
        stage="scout", messages=[{"role": "user", "content": "hi"}],
    )


class TestF2FailClosed(unittest.TestCase):
    def test_unlimited_capacity_form_absent(self):
        """不存在 0=不限 可用形态（B-F2 核心）。"""
        self.assertEqual(UNCONFIGURED_MODEL_CALL_CAPACITY, 0)
        with self.assertRaises(ValueError):
            MockModelGateway(max_model_calls_per_run=UNCONFIGURED_MODEL_CALL_CAPACITY)
        with self.assertRaises(ValueError):
            MockModelGateway()

    def test_config_and_gateway_share_validator(self):
        for bad in (0, -1, None, True, 2.5, "3"):
            with self.assertRaises(ValueError):
                require_finite_model_call_capacity(bad)
            with self.assertRaises(ValueError):
                ConfigSnapshot(max_model_calls_per_run=bad).model_call_capacity()
            with self.assertRaises(ValueError):
                MockModelGateway(max_model_calls_per_run=bad)

    def test_recommended_capacity_is_finite_positive(self):
        self.assertIsInstance(RECOMMENDED_MODEL_CALL_CAPACITY, int)
        self.assertGreater(RECOMMENDED_MODEL_CALL_CAPACITY, 0)
        self.assertEqual(
            require_finite_model_call_capacity(RECOMMENDED_MODEL_CALL_CAPACITY),
            RECOMMENDED_MODEL_CALL_CAPACITY,
        )

    def test_exhaust_rejects_before_send_keeps_ledger(self):
        gw = MockModelGateway(max_model_calls_per_run=1)
        gw.complete(_call(attempt=1))
        with self.assertRaises(RuntimeError):
            gw.complete(_call(attempt=2))
        self.assertEqual(len(gw.ledger), 1)


class TestB11P2MandatoryHash(unittest.TestCase):
    def test_all_p2_kinds_enforced(self):
        self.assertEqual(len(P2_ANALYSIS_KINDS), 8)
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            for i, kind in enumerate(sorted(P2_ANALYSIS_KINDS)):
                with self.assertRaises(ValueError):
                    store.append({"operation_id": f"o{i}", "kind": kind})

    def test_integrity_chain_ok_when_hash_present(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            data = {"operation_id": "o1", "kind": "analysis_run", "body": 1}
            excluded = {k: v for k, v in data.items()
                       if k not in ("summary", "parent_evidence_ids")}
            data["content_sha256"] = hashlib.sha256(
                canonical_json(excluded).encode("utf-8")).hexdigest()
            store.append(data)
            rep = store.verify_integrity()
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["count"], 1)

    def test_non_p2_still_allows_missing_hash(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            r = store.append({"operation_id": "t1", "kind": "tool_result"})
            self.assertIn("evidence_id", r)

    def test_r1_no_opid_p2_kind_rejected(self):
        """R-1：无 operation_id 的 P2 八类首写缺 hash 同样拒绝。"""
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            for kind in sorted(P2_ANALYSIS_KINDS):
                with self.assertRaises(ValueError):
                    store.append({"kind": kind})


if __name__ == "__main__":
    unittest.main()
