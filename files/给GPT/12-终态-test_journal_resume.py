"""P2-2 阶段日志与崩溃恢复测试（R3 §4.7 + §5.4 + F5 + M5）。

覆盖：10 事件字段 / M5 write-ahead+fsync 时序 / 崩溃恢复（requested 无 settled →
UNKNOWN 不重发；tool_call_started 无 completed → interrupted_unknown）/
resume 默认关闭 / run_persisted 唯一完成标记 / ResumeState。
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from agent.analysis.contracts import JOURNAL_EVENTS
from adapters.analysis_journal import (
    AnalysisRunJournal, ResumeState, RecoveryView,
)


class TestJournalEvents(unittest.TestCase):
    def test_ten_events_defined(self):
        self.assertEqual(len(JOURNAL_EVENTS), 10)
        for ev in ("run_started", "stage_started", "stage_completed",
                    "model_call_requested", "model_call_settled",
                    "tool_call_started", "tool_call_completed",
                    "stage_artifact_written", "run_finished", "run_persisted"):
            self.assertIn(ev, JOURNAL_EVENTS)

    def test_append_valid_event(self):
        with tempfile.TemporaryDirectory() as td:
            j = AnalysisRunJournal(td, "r1")
            j.append("run_started", {"run_id": "r1", "task_id": "t1"})
            j.close()
            lines = j.path.read_text().strip().splitlines()
            self.assertEqual(len(lines), 1)
            rec = json.loads(lines[0])
            self.assertEqual(rec["event"], "run_started")
            self.assertEqual(rec["seq"], 1)

    def test_append_invalid_event_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            j = AnalysisRunJournal(td, "r1")
            with self.assertRaises(ValueError):
                j.append("bad_event", {})

    def test_all_ten_events_appendable(self):
        with tempfile.TemporaryDirectory() as td:
            j = AnalysisRunJournal(td, "r1")
            for ev in JOURNAL_EVENTS:
                j.append(ev, {"run_id": "r1"})
            j.close()
            lines = j.path.read_text().strip().splitlines()
            self.assertEqual(len(lines), 10)
            events = [json.loads(l)["event"] for l in lines]
            self.assertEqual(events, list(JOURNAL_EVENTS))


class TestWriteAheadFsync(unittest.TestCase):
    def test_append_calls_fsync(self):
        """M5：append(model_call_requested) 期间调用 os.fsync。"""
        from unittest import mock
        with tempfile.TemporaryDirectory() as td:
            j = AnalysisRunJournal(td, "r1")
            with mock.patch("os.fsync") as mf:
                j.append("model_call_requested", {"request_id": "r", "attempt": 1})
                mf.assert_called()
            j.close()

    def test_tool_call_started_calls_fsync(self):
        """M5：append(tool_call_started) 期间调用 os.fsync。"""
        from unittest import mock
        with tempfile.TemporaryDirectory() as td:
            j = AnalysisRunJournal(td, "r1")
            with mock.patch("os.fsync") as mf:
                j.append("tool_call_started", {"tool_call_id": "tc1", "tool": "pitax"})
                mf.assert_called()
            j.close()

    def test_fsync_not_called_without_append(self):
        """负控：不 append 时不调 fsync。"""
        from unittest import mock
        with tempfile.TemporaryDirectory() as td:
            j = AnalysisRunJournal(td, "r1")
            with mock.patch("os.fsync") as mf:
                pass  # 不 append
            mf.assert_not_called()
            j.close()


class TestCrashRecovery(unittest.TestCase):
    def test_requested_without_settled_is_unknown(self):
        with tempfile.TemporaryDirectory() as td:
            j = AnalysisRunJournal(td, "r1")
            j.append("run_started", {"run_id": "r1"})
            j.append("model_call_requested", {
                "request_id": "req1", "attempt": 1,
                "operation_id": "req1:a1", "stage": "scout",
            })
            j.close()
            view = AnalysisRunJournal.recover_view(td, "r1")
            self.assertEqual(len(view.unknown_model_calls), 1)
            self.assertEqual(view.unknown_model_calls[0]["operation_id"], "req1:a1")
            self.assertFalse(view.run_persisted)

    def test_settled_call_not_unknown(self):
        with tempfile.TemporaryDirectory() as td:
            j = AnalysisRunJournal(td, "r1")
            j.append("model_call_requested", {
                "request_id": "req1", "attempt": 1,
                "operation_id": "req1:a1", "stage": "scout",
            })
            j.append("model_call_settled", {
                "request_id": "req1", "attempt": 1,
                "operation_id": "req1:a1", "status": "ok",
            })
            j.close()
            view = AnalysisRunJournal.recover_view(td, "r1")
            self.assertEqual(len(view.unknown_model_calls), 0)

    def test_tool_started_without_completed_is_interrupted(self):
        with tempfile.TemporaryDirectory() as td:
            j = AnalysisRunJournal(td, "r1")
            j.append("tool_call_started", {
                "tool_call_id": "tc1", "stage": "agent0", "tool": "pitax",
            })
            j.close()
            view = AnalysisRunJournal.recover_view(td, "r1")
            self.assertEqual(len(view.interrupted_tools), 1)
            self.assertEqual(view.interrupted_tools[0]["tool_call_id"], "tc1")

    def test_completed_tool_not_interrupted(self):
        with tempfile.TemporaryDirectory() as td:
            j = AnalysisRunJournal(td, "r1")
            j.append("tool_call_started", {"tool_call_id": "tc1", "stage": "agent0", "tool": "pitax"})
            j.append("tool_call_completed", {"tool_call_id": "tc1", "status": "ok"})
            j.close()
            view = AnalysisRunJournal.recover_view(td, "r1")
            self.assertEqual(len(view.interrupted_tools), 0)

    def test_run_persisted_is_unique_completion(self):
        with tempfile.TemporaryDirectory() as td:
            j = AnalysisRunJournal(td, "r1")
            j.append("run_finished", {"result_sha256": "abc", "status": "ok"})
            j.close()
            view = AnalysisRunJournal.recover_view(td, "r1")
            self.assertFalse(view.run_persisted)
            j2 = AnalysisRunJournal(td, "r1")
            j2.append("run_persisted", {"persisted_at": "now"})
            j2.close()
            view2 = AnalysisRunJournal.recover_view(td, "r1")
            self.assertTrue(view2.run_persisted)


class TestResumeState(unittest.TestCase):
    def test_resume_default_disabled(self):
        with tempfile.TemporaryDirectory() as td:
            j = AnalysisRunJournal(td, "r1")
            self.assertFalse(j.is_resume_enabled())
            j.close()

    def test_resume_state_shape(self):
        """M-1：ResumeState 形状照 R3 §4.7。"""
        state = ResumeState(run_id="r1")
        d = state.to_dict()
        self.assertIn("run_id", d)
        self.assertIn("journal_ref", d)
        self.assertIn("completed_stages", d)
        self.assertIn("model_calls", d)
        self.assertIn("tool_calls", d)

    def test_resume_state_completed_stages_shape(self):
        state = ResumeState(run_id="r1")
        state.completed_stages = [{"stage": "scout", "output_ref": "sha", "sha256": "sha"}]
        d = state.to_dict()
        self.assertEqual(d["completed_stages"][0]["stage"], "scout")

    def test_recover_returns_new_shape(self):
        """M-1：recover 返回 R3 §4.7 形状。"""
        with tempfile.TemporaryDirectory() as td:
            j = AnalysisRunJournal(td, "r1")
            j.append("run_started", {"run_id": "r1"})
            j.append("stage_completed", {"stage": "agent0", "output_sha256": "abc"})
            j.close()
            state = AnalysisRunJournal.recover(td, "r1")
            self.assertEqual(state.run_id, "r1")
            self.assertTrue(state.journal_ref.get("sha256"))
            self.assertEqual(len(state.completed_stages), 1)
            self.assertEqual(state.completed_stages[0]["stage"], "agent0")
            self.assertIsInstance(state.model_calls, list)
            self.assertIsInstance(state.tool_calls, list)

    def test_recover_view_separate(self):
        """辅助视图 RecoveryView 独立于 ResumeState。"""
        with tempfile.TemporaryDirectory() as td:
            j = AnalysisRunJournal(td, "r1")
            j.append("run_persisted", {"persisted_at": "now"})
            j.close()
            view = AnalysisRunJournal.recover_view(td, "r1")
            self.assertTrue(view.run_persisted)
            state = AnalysisRunJournal.recover(td, "r1")
            self.assertFalse(hasattr(state, "run_persisted"))

    def test_recover_empty_run(self):
        state = AnalysisRunJournal.recover("/nonexistent", "r0")
        self.assertEqual(state.model_calls, [])
        self.assertEqual(state.tool_calls, [])
        self.assertEqual(state.completed_stages, [])


class TestSeqContinuation(unittest.TestCase):
    def test_reopen_continues_seq(self):
        """M-2：重开后 seq 续号，不归 1。"""
        with tempfile.TemporaryDirectory() as td:
            j = AnalysisRunJournal(td, "r1")
            j.append("run_started", {"run_id": "r1"})
            j.append("stage_started", {"stage": "agent0"})
            j.close()
            # 重开
            j2 = AnalysisRunJournal(td, "r1")
            self.assertEqual(j2._seq, 2)  # 续号从 2 开始
            j2.append("stage_completed", {"stage": "agent0"})
            j2.close()
            lines = j2.path.read_text().strip().splitlines()
            seqs = [json.loads(l)["seq"] for l in lines]
            self.assertEqual(seqs, [1, 2, 3])  # 不是 [1, 2, 1]


if __name__ == "__main__":
    unittest.main()
