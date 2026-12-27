"""P2-2 EvidenceStore 冲突检测测试（M11 四支 + K 验收项 + B-M11 首次写强制 hash）。

覆盖：同 (operation_id, kind) + content_sha256 同 → 幂等；不同 → 抛
EvidenceConflictError；P2 八类首次写缺 content_sha256 → 拒绝；历史行缺 →
保持现状（JSONL 种子）；summary/parent_evidence_ids 不参与内容哈希。
"""
from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from agent.evidence_store import (
    GENESIS_HASH,
    EvidenceConflictError,
    EvidenceStore,
    canonical_json,
    record_hash,
)


def _content_hash(data: dict) -> str:
    excluded = {k: v for k, v in data.items()
                if k not in ("summary", "parent_evidence_ids")}
    return hashlib.sha256(canonical_json(excluded).encode("utf-8")).hexdigest()


def _make_item(op_id="op1", kind="analysis_run", **extra):
    d = {"operation_id": op_id, "kind": kind, "detail": "some data"}
    d.update(extra)
    d["content_sha256"] = _content_hash(d)
    return d


def _seed_legacy_row(path: Path, op_id: str, kind: str, detail: str = "old",
                     seq: int = 1) -> dict:
    """直接向 JSONL 写入无 content_sha256 的历史行（模拟修复前写入）。

    B-M11 起首次 append 不再允许伪造历史行；测试必须种子化。
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    row = {
        "operation_id": op_id, "kind": kind, "detail": detail,
        "seq": seq, "evidence_id": f"ev-{seq:06d}", "status": "recorded",
    }
    without = {k: v for k, v in row.items() if k != "integrity"}
    row["integrity"] = {
        "sha256": record_hash(without),
        "prev_hash": GENESIS_HASH if seq == 1 else "f" * 64,
    }
    with open(path, "a", encoding="utf-8", newline="") as f:
        f.write(canonical_json(row) + "\n")
    return row


class TestConflictDetection(unittest.TestCase):
    def test_same_content_idempotent(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            item = _make_item()
            r1 = store.append(item)
            r2 = store.append(item)
            self.assertEqual(r1["evidence_id"], r2["evidence_id"])

    def test_different_content_raises_conflict(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            item1 = _make_item(detail="data A")
            item2 = _make_item(detail="data B")
            store.append(item1)
            with self.assertRaises(EvidenceConflictError) as ctx:
                store.append(item2)
            self.assertEqual(ctx.exception.operation_id, "op1")
            self.assertEqual(ctx.exception.kind, "analysis_run")

    def test_new_item_missing_content_sha256_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            item = _make_item()
            store.append(item)
            bad = {"operation_id": "op1", "kind": "analysis_run", "detail": "x"}
            with self.assertRaises(ValueError):
                store.append(bad)

    def test_legacy_row_no_hash_returns_existing(self):
        """历史行缺 content_sha256 → 保持现状返回既有行 + audit。

        【B-M11 改写】历史行改为直接 JSONL 种子（首次 append 无 hash 已拒绝）。
        """
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "ev.jsonl"
            _seed_legacy_row(path, "op1", "analysis_run", detail="old")
            audits = []
            store = EvidenceStore(path,
                                  audit_fn=lambda ev, data: audits.append((ev, data)))
            item_with_hash = _make_item(detail="new data")
            r2 = store.append(item_with_hash)
            self.assertEqual(r2["evidence_id"], "ev-000001")
            # M-3：audit 记 evidence_legacy_no_hash
            self.assertTrue(any(a[0] == "evidence_legacy_no_hash" for a in audits))

    def test_legacy_audit_includes_op_id_and_kind(self):
        """【B-M11 改写】历史行改为直接 JSONL 种子。"""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "ev.jsonl"
            _seed_legacy_row(path, "opX", "k", detail="x")
            audits = []
            store = EvidenceStore(path,
                                  audit_fn=lambda ev, data: audits.append((ev, data)))
            store.append(_make_item(op_id="opX", kind="k"))
            self.assertEqual(len(audits), 1)
            self.assertEqual(audits[0][0], "evidence_legacy_no_hash")
            self.assertEqual(audits[0][1]["operation_id"], "opX")
            self.assertEqual(audits[0][1]["kind"], "k")

    def test_conflict_error_fields(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            store.append(_make_item(detail="A"))
            try:
                store.append(_make_item(detail="B"))
                self.fail("should raise")
            except EvidenceConflictError as e:
                self.assertEqual(e.operation_id, "op1")
                self.assertEqual(e.kind, "analysis_run")
                self.assertTrue(e.existing_sha256)
                self.assertTrue(e.incoming_sha256)
                self.assertNotEqual(e.existing_sha256, e.incoming_sha256)


class TestB11FirstWriteMandatoryHash(unittest.TestCase):
    """B-M11：P2 八类分析证据首次写入必须非空 content_sha256。"""

    P2_KINDS = (
        "analysis_run", "analysis_agent0_finding", "analysis_hypothesis",
        "analysis_tool_call", "analysis_verification", "analysis_attack_chain",
        "analysis_node_error", "analysis_final_report",
    )

    def test_p2_kind_first_write_without_hash_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            for i, kind in enumerate(self.P2_KINDS):
                with self.assertRaises(ValueError):
                    store.append({
                        "operation_id": f"op-{i}", "kind": kind, "detail": "x",
                    })

    def test_p2_kind_first_write_empty_or_none_hash_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            for bad in ("", None, 123, b"abc"):
                with self.assertRaises(ValueError):
                    store.append({
                        "operation_id": "op-bad", "kind": "analysis_run",
                        "detail": "x", "content_sha256": bad,
                    })

    def test_p2_kind_first_write_with_hash_ok(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            item = _make_item(op_id="op-ok", kind="analysis_run", detail="d")
            r = store.append(item)
            self.assertIn("evidence_id", r)
            rep = store.verify_integrity()
            self.assertTrue(rep["ok"])

    def test_non_p2_kind_first_write_without_hash_allowed(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            for kind in ("tool_result", "claim", "verification",
                         "submission_result", "submission_proof"):
                r = store.append({
                    "operation_id": f"op-{kind}", "kind": kind, "detail": "x",
                })
                self.assertIn("evidence_id", r)

    def test_legacy_seeded_row_still_compatible(self):
        """历史行缺 hash 经种子后：幂等返回 + audit，不改写、不拒绝。"""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "ev.jsonl"
            _seed_legacy_row(path, "legacy1", "analysis_run")
            audits = []
            store = EvidenceStore(path,
                                  audit_fn=lambda ev, data: audits.append((ev, data)))
            r = store.append(_make_item(op_id="legacy1", kind="analysis_run"))
            self.assertEqual(r["evidence_id"], "ev-000001")
            self.assertEqual(r["detail"], "old")
            self.assertTrue(any(a[0] == "evidence_legacy_no_hash" for a in audits))


class TestB11NoOperationId(unittest.TestCase):
    """R-1：P2 八类无 operation_id 首次写同样强制 content_sha256。

    复现 ZCode 探针 BM11.p2_kind_no_opid_missing_hash_rejected。
    """

    P2_KINDS = (
        "analysis_run", "analysis_agent0_finding", "analysis_hypothesis",
        "analysis_tool_call", "analysis_verification", "analysis_attack_chain",
        "analysis_node_error", "analysis_final_report",
    )

    def test_p2_no_opid_missing_hash_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            for kind in self.P2_KINDS:
                with self.assertRaises(ValueError):
                    store.append({"kind": kind, "detail": "x"})

    def test_p2_no_opid_empty_or_non_str_hash_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            for bad in ("", None, 7, b"x"):
                with self.assertRaises(ValueError):
                    store.append({
                        "kind": "analysis_run", "detail": "x",
                        "content_sha256": bad,
                    })

    def test_p2_no_opid_with_hash_ok(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            item = {"kind": "analysis_run", "detail": "d"}
            item["content_sha256"] = _content_hash(item)
            r = store.append(item)
            self.assertIn("evidence_id", r)
            rep = store.verify_integrity()
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["count"], 1)

    def test_non_p2_no_opid_missing_hash_allowed(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            r = store.append({"kind": "tool_result", "detail": "x"})
            self.assertIn("evidence_id", r)


class TestSummaryNotInHash(unittest.TestCase):
    def test_summary_change_no_conflict(self):
        """summary 变化不触发冲突（不参与内容哈希）。"""
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            item1 = _make_item(summary="original")
            item2 = _make_item(summary="changed")
            r1 = store.append(item1)
            r = store.append(item2)
            self.assertEqual(r["evidence_id"], r1["evidence_id"])

    def test_parent_ids_change_no_conflict(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            item1 = _make_item(parent_evidence_ids=["a"])
            item2 = _make_item(parent_evidence_ids=["b"])
            r1 = store.append(item1)
            r = store.append(item2)
            self.assertEqual(r["evidence_id"], r1["evidence_id"])


class TestExistingBehaviorUnchanged(unittest.TestCase):
    def test_first_append_no_op_id(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            item = {"detail": "no op id"}
            r = store.append(item)
            self.assertIn("evidence_id", r)

    def test_different_kinds_not_conflict(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.jsonl")
            r1 = store.append(_make_item(kind="analysis_run"))
            r2 = store.append(_make_item(kind="analysis_node_error"))
            self.assertNotEqual(r1["evidence_id"], r2["evidence_id"])


if __name__ == "__main__":
    unittest.main()
