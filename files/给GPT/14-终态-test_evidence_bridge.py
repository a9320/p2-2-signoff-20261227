"""P2-2 证据桥测试（R3 §5.5 + C 验收项）。

覆盖：同 operation_id 重放不产生重复行 / 稳定 ID（A0/TC 等）/ 父引用 DAG /
崩溃重启后索引与产物哈希一致。
"""
from __future__ import annotations

import unittest

from agent.analysis.evidence_bridge import EvidenceBridge, make_stable_id


def _mock_append(row: dict) -> dict:
    return row


class TestStableIds(unittest.TestCase):
    def test_a0_id(self):
        self.assertEqual(make_stable_id("analysis_agent0_finding", content_hash="abc123def456"),
                         "A0:abc123def456")

    def test_hypothesis_id(self):
        self.assertEqual(make_stable_id("analysis_hypothesis", index="3"), "H3")

    def test_verification_id(self):
        self.assertEqual(make_stable_id("analysis_verification", hypothesis_id="H1"), "V:H1")

    def test_attack_chain_id(self):
        self.assertEqual(make_stable_id("analysis_attack_chain", source_hypothesis_id="H2"), "AC:H2")

    def test_tool_call_id(self):
        self.assertEqual(make_stable_id("analysis_tool_call", stage="verify", seq="0001"),
                         "TC:verify:0001")

    def test_node_error_id(self):
        self.assertEqual(make_stable_id("analysis_node_error", stage="scout"), "NE:scout")

    def test_final_report_id(self):
        self.assertEqual(make_stable_id("analysis_final_report"), "FR")


class TestIdempotency(unittest.TestCase):
    def test_replay_same_operation_id_no_duplicate(self):
        rows = []
        bridge = EvidenceBridge("r1", lambda r: rows.append(r) or r)
        bridge.write_run(summary="run")
        bridge.write_run(summary="run")  # 重放
        self.assertEqual(len(rows), 1)

    def test_different_kinds_different_op_ids(self):
        rows = []
        bridge = EvidenceBridge("r1", lambda r: rows.append(r) or r)
        bridge.write_node_error("scout", summary="err")
        bridge.write_node_error("verify", summary="err2")
        self.assertEqual(len(rows), 2)
        self.assertNotEqual(rows[0]["operation_id"], rows[1]["operation_id"])


class TestDagParentRefs(unittest.TestCase):
    def test_valid_parent_refs(self):
        rows = []
        bridge = EvidenceBridge("r1", lambda r: rows.append(r) or r)
        h_id = "r1:analysis_hypothesis:H1"
        bridge.write_run(summary="run")
        bridge.write_hypothesis("1", summary="hyp",
                                parent_evidence_ids=["r1:analysis_run:RUN"])
        bridge.write_verification("H1", summary="ver",
                                   parent_evidence_ids=[h_id])
        self.assertEqual(len(rows), 3)

    def test_missing_parent_rejected(self):
        bridge = EvidenceBridge("r1", _mock_append)
        with self.assertRaises(ValueError):
            bridge.write_verification("H1", summary="ver",
                                       parent_evidence_ids=["r1:analysis_hypothesis:H9"])


class TestContentHash(unittest.TestCase):
    def test_content_hash_excludes_summary(self):
        rows = []
        bridge = EvidenceBridge("r1", lambda r: rows.append(r) or r)
        bridge.write_node_error("scout", summary="s1", detail="d1")
        rows2 = []
        bridge2 = EvidenceBridge("r2", lambda r: rows2.append(r) or r)
        bridge2.write_node_error("scout", summary="DIFFERENT", detail="d1")
        # content_sha256 应相同（summary 不参与哈希）
        self.assertEqual(rows[0]["content_sha256"], rows2[0]["content_sha256"])

    def test_content_hash_excludes_parent_evidence_ids(self):
        rows = []
        bridge = EvidenceBridge("r1", lambda r: rows.append(r) or r)
        bridge.write_run(summary="run")
        bridge.write_hypothesis("1", summary="h", detail="d",
                                parent_evidence_ids=[])
        rows2 = []
        bridge2 = EvidenceBridge("r2", lambda r: rows2.append(r) or r)
        bridge2.write_run(summary="run")
        bridge2.write_hypothesis("1", summary="h", detail="d",
                                 parent_evidence_ids=["r2:analysis_run:RUN"])
        self.assertEqual(rows[1]["content_sha256"], rows2[1]["content_sha256"])


class TestCrashRestart(unittest.TestCase):
    def test_rebuild_consistent(self):
        """崩溃重启后索引与产物哈希一致。"""
        rows = []
        bridge = EvidenceBridge("r1", lambda r: rows.append(r) or r)
        bridge.write_run(summary="run")
        bridge.write_node_error("scout", summary="err", detail="d1")
        # 重启：新 bridge + 同 append_fn
        rows2 = []
        bridge2 = EvidenceBridge("r1", lambda r: rows2.append(r) or r)
        bridge2.write_run(summary="run")
        bridge2.write_node_error("scout", summary="err", detail="d1")
        self.assertEqual(rows[0]["content_sha256"], rows2[0]["content_sha256"])
        self.assertEqual(rows[1]["content_sha256"], rows2[1]["content_sha256"])


if __name__ == "__main__":
    unittest.main()
