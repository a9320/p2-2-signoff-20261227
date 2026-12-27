"""P2-1 契约不变量测试（R3.1 C: INV-1 至 8 / 枚举 / 派生 / 字段归属）。

只放不涉及主项目 schemas 的部分（M15 等价验证待调查 06）。
每条不变量至少 1 正例 + ≥1 反例；正例断言 violations == []，
反例断言出现对应 "INV-x" 违规。stdlib only。
"""
from __future__ import annotations

import unittest

from agent.analysis.contracts import (
    CANONICAL_STAGES,
    AnalysisError,
    AnalysisResult,
    CompletionState,
    ErrorKind,
    ErrorStage,
    InputManifestEntry,
    ModelCallRequest,
    ModelResponse,
    StageDetail,
    StageStatus,
    StopDetail,
    StopReason,
    SubmissionPayload,
    TaskInput,
    ConfigSnapshot,
    compute_input_hash,
)

# ── 校验器：INV-1 至 8 可判定规则 ────────────────────────────────────

_VALID_RESULT_STATUS = {"ok", "degraded", "stopped"}
_VALID_STAGE_STATUS = {"ok", "degraded", "skipped"}
_VALID_STOP_REASON = {"deadline", "budget_hard", "cancelled", None}
_VALID_STOP_DETAIL = {
    "external", "platform_settled", "platform_expired",
    "platform_inconsistent", "internal", "fatal", "operator_dev",
}


def _invariant_violations(result: AnalysisResult) -> list[str]:
    """检查 INV-1 至 8，返回违规列表（空 = 全部通过）。"""
    v: list[str] = []
    sd = result.stage_details
    stages_set = [s.stage for s in sd]
    ok_stages = [s for s in sd if s.status == "ok"]
    degraded_stages = [s for s in sd if s.status == "degraded"]
    skipped_stages = [s for s in sd if s.status == "skipped"]
    all_ok = len(ok_stages) == len(sd) == 7
    has_degraded = len(degraded_stages) > 0
    has_skipped = len(skipped_stages) > 0
    no_stop = result.stop_reason is None and result.stop_detail is None

    # ── INV-8 枚举约束（先查，因为后续判断依赖合法枚举）──
    if result.status not in _VALID_RESULT_STATUS:
        v.append("INV-8: invalid result.status")
    for s in sd:
        if s.status not in _VALID_STAGE_STATUS:
            v.append(f"INV-8: invalid stage status {s.status!r}")
    if result.stop_reason not in _VALID_STOP_REASON:
        v.append(f"INV-8: invalid stop_reason {result.stop_reason!r}")
    if result.stop_detail is not None:
        if result.stop_reason != "cancelled":
            v.append("INV-8: stop_detail non-null without cancelled")
        elif result.stop_detail not in _VALID_STOP_DETAIL:
            v.append(f"INV-8: invalid stop_detail {result.stop_detail!r}")

    # ── INV-7 派生一致 + 7 阶段恰各一次 ──
    expected_names = list(CANONICAL_STAGES)
    if len(sd) != 7:
        v.append(f"INV-7: stage_details length {len(sd)} != 7")
    if stages_set != expected_names:
        if sorted(stages_set) != sorted(expected_names):
            v.append("INV-7: stage names != CANONICAL_STAGES")
        else:
            v.append("INV-7: stage order != canonical")
    derived_completed = [s.stage for s in sd if s.status in ("ok", "degraded")]
    derived_skipped = [s.stage for s in sd if s.status == "skipped"]
    derived_degraded = [s.stage for s in sd if s.status == "degraded"]
    if result.stages_completed != derived_completed:
        v.append("INV-7: stages_completed mismatch")
    if result.stages_skipped != derived_skipped:
        v.append("INV-7: stages_skipped mismatch")
    if result.stages_degraded != derived_degraded:
        v.append("INV-7: stages_degraded mismatch")

    # ── INV-1: complete ↔ ok ↔ 无停止 ──
    if result.status == "ok":
        if result.completion_state != "complete":
            v.append("INV-1: ok but completion_state != complete")
        if not all_ok:
            v.append("INV-1: ok but not all stages ok")
        if not no_stop:
            v.append("INV-1: ok but stop_reason/stop_detail non-null")
    if result.completion_state == "complete":
        if result.status != "ok":
            v.append("INV-1: complete but status != ok")
        if not no_stop:
            v.append("INV-1: complete but stop_reason/stop_detail non-null")
    if all_ok and no_stop:
        if result.status != "ok" or result.completion_state != "complete":
            v.append("INV-1: all-ok+no-stop but not ok/complete")

    # ── INV-2: partial ↔ degraded ↔ 无停止 ──
    if result.status == "degraded":
        if result.completion_state != "partial":
            v.append("INV-2: degraded but completion_state != partial")
        if not no_stop:
            v.append("INV-2: degraded but stop_reason/stop_detail non-null")
        if has_skipped:
            v.append("INV-2: degraded but has skipped stage")
        if not has_degraded:
            v.append("INV-2: degraded but no degraded stage")
    if result.completion_state == "partial":
        if result.status != "degraded":
            v.append("INV-2: partial but status != degraded")
    if no_stop and has_degraded and not has_skipped:
        if result.status != "degraded" or result.completion_state != "partial":
            v.append("INV-2: degraded-conditions but not degraded/partial")

    # ── INV-3: stopped_early ↔ stopped ──
    if result.status == "stopped":
        if result.completion_state != "stopped_early":
            v.append("INV-3: stopped but completion_state != stopped_early")
        if result.stop_reason is None:
            v.append("INV-3: stopped but stop_reason is None")
        if not has_skipped:
            v.append("INV-3: stopped but no skipped stage")
    if result.completion_state == "stopped_early":
        if result.status != "stopped":
            v.append("INV-3: stopped_early but status != stopped")
        if result.stop_reason is None:
            v.append("INV-3: stopped_early but stop_reason is None")

    # ── INV-4: complete 不得被改写（complete ⇒ 无停止）──
    if result.completion_state == "complete" and result.stop_reason is not None:
        v.append("INV-4: complete but stop_reason set (should not be rewritten)")

    # ── INV-5: 降级必须可追溯 ──
    for s in sd:
        if s.status == "degraded":
            has_reason = s.reason is not None and s.reason != ""
            has_trace = (
                s.stage in result.node_errors
                or any(s.stage in n for n in result.degradation_notes)
            )
            if not has_reason:
                v.append(f"INV-5: degraded {s.stage} but reason empty")
            if not has_trace:
                v.append(f"INV-5: degraded {s.stage} but no trace")

    # ── INV-6: ok 的 reason 为 null ──
    for s in sd:
        if s.status == "ok" and s.reason is not None:
            v.append(f"INV-6: ok {s.stage} but reason non-null")

    return v


# ── 测试辅助 ──────────────────────────────────────────────────────────


def _make_stages(statuses: dict[str, str] | None = None) -> list[StageDetail]:
    statuses = statuses or {}
    result = []
    for s in CANONICAL_STAGES:
        st = statuses.get(s, "ok")
        reason = None if st == "ok" else f"{s} {st}"
        result.append(StageDetail(stage=s, status=st, reason=reason))
    return result


def _derive(stages: list[StageDetail]) -> tuple[list[str], list[str], list[str]]:
    completed = [s.stage for s in stages if s.status in ("ok", "degraded")]
    skipped = [s.stage for s in stages if s.status == "skipped"]
    degraded = [s.stage for s in stages if s.status == "degraded"]
    return completed, skipped, degraded


def _make_result(**kwargs) -> AnalysisResult:
    stages = kwargs.pop("stage_details", _make_stages())
    completed, skipped, degraded = _derive(stages)
    defaults = dict(
        stage_details=stages,
        stages_completed=completed,
        stages_skipped=skipped,
        stages_degraded=degraded,
    )
    defaults.update(kwargs)
    return AnalysisResult(**defaults)


# ── INV-1 ─────────────────────────────────────────────────────────────


class TestINV1(unittest.TestCase):
    def test_positive_all_ok(self):
        r = _make_result()
        self.assertEqual(_invariant_violations(r), [])

    def test_negative_complete_with_stop_reason(self):
        r = _make_result(stop_reason="deadline")
        v = _invariant_violations(r)
        self.assertTrue(any("INV-1" in x for x in v), v)
        self.assertTrue(any("INV-4" in x for x in v), v)

    def test_negative_ok_with_skipped(self):
        stages = _make_stages({"scout": "skipped"})
        r = _make_result(
            stage_details=stages,
            status="ok", completion_state="complete",
        )
        v = _invariant_violations(r)
        self.assertTrue(any("INV-1" in x for x in v), v)


# ── INV-2 ─────────────────────────────────────────────────────────────


class TestINV2(unittest.TestCase):
    def test_positive_one_degraded(self):
        stages = _make_stages({"scout": "degraded"})
        r = _make_result(
            stage_details=stages,
            status="degraded", completion_state="partial",
            node_errors={"scout": "timeout"},
            degradation_notes=["scout: timeout"],
        )
        self.assertEqual(_invariant_violations(r), [])

    def test_negative_degraded_with_skipped(self):
        stages = _make_stages({"scout": "degraded", "deepen": "skipped"})
        r = _make_result(
            stage_details=stages,
            status="degraded", completion_state="partial",
            node_errors={"scout": "timeout"},
        )
        v = _invariant_violations(r)
        self.assertTrue(any("INV-2" in x for x in v), v)

    def test_negative_degraded_with_stop_reason(self):
        stages = _make_stages({"scout": "degraded"})
        r = _make_result(
            stage_details=stages,
            status="degraded", completion_state="partial",
            stop_reason="cancelled", stop_detail="internal",
            node_errors={"scout": "timeout"},
        )
        v = _invariant_violations(r)
        self.assertTrue(any("INV-2" in x for x in v), v)


# ── INV-3 ─────────────────────────────────────────────────────────────


class TestINV3(unittest.TestCase):
    def test_positive_stopped(self):
        stages = _make_stages({"deepen": "skipped", "arbiter": "skipped", "report": "skipped"})
        r = _make_result(
            stage_details=stages,
            status="stopped", completion_state="stopped_early",
            stop_reason="deadline",
        )
        self.assertEqual(_invariant_violations(r), [])

    def test_negative_stopped_without_skipped(self):
        stages = _make_stages()  # 全 ok
        r = _make_result(
            stage_details=stages,
            status="stopped", completion_state="stopped_early",
            stop_reason="deadline",
        )
        v = _invariant_violations(r)
        self.assertTrue(any("INV-3" in x for x in v), v)

    def test_negative_stopped_without_stop_reason(self):
        stages = _make_stages({"deepen": "skipped"})
        r = _make_result(
            stage_details=stages,
            status="stopped", completion_state="stopped_early",
            stop_reason=None,
        )
        v = _invariant_violations(r)
        self.assertTrue(any("INV-3" in x for x in v), v)


# ── INV-4 ─────────────────────────────────────────────────────────────


class TestINV4(unittest.TestCase):
    def test_positive_complete_untouched(self):
        r = _make_result()
        self.assertEqual(_invariant_violations(r), [])

    def test_negative_complete_rewritten(self):
        r = _make_result(stop_reason="cancelled", stop_detail="internal")
        v = _invariant_violations(r)
        self.assertTrue(any("INV-4" in x for x in v), v)


# ── INV-5 ─────────────────────────────────────────────────────────────


class TestINV5(unittest.TestCase):
    def test_positive_degraded_with_node_errors(self):
        stages = _make_stages({"verify": "degraded"})
        r = _make_result(
            stage_details=stages,
            status="degraded", completion_state="partial",
            node_errors={"verify": "model timeout"},
        )
        self.assertEqual(_invariant_violations(r), [])

    def test_positive_degraded_with_degradation_notes(self):
        stages = _make_stages({"verify": "degraded"})
        r = _make_result(
            stage_details=stages,
            status="degraded", completion_state="partial",
            degradation_notes=["verify: model timeout"],
        )
        self.assertEqual(_invariant_violations(r), [])

    def test_negative_degraded_without_trace(self):
        stages = _make_stages({"verify": "degraded"})
        r = _make_result(
            stage_details=stages,
            status="degraded", completion_state="partial",
            node_errors={}, degradation_notes=[],
        )
        v = _invariant_violations(r)
        self.assertTrue(any("INV-5" in x for x in v), v)

    def test_negative_degraded_without_reason(self):
        stages = [StageDetail("verify", "degraded", None)]
        # 手动构造（_make_stages 会填 reason）
        completed, skipped, degraded = _derive(stages)
        r = AnalysisResult(
            stage_details=stages,
            stages_completed=completed, stages_skipped=skipped,
            stages_degraded=degraded,
            status="degraded", completion_state="partial",
            node_errors={"verify": "x"},
        )
        v = _invariant_violations(r)
        self.assertTrue(any("INV-5" in x and "reason" in x for x in v), v)


# ── INV-6 ─────────────────────────────────────────────────────────────


class TestINV6(unittest.TestCase):
    def test_positive_ok_reason_none(self):
        r = _make_result()
        self.assertEqual(_invariant_violations(r), [])

    def test_negative_ok_with_reason(self):
        stages = [
            StageDetail("agent0", "ok", None),
            StageDetail("quarantine", "ok", "should be null"),
            StageDetail("scout", "ok", None),
            StageDetail("verify", "ok", None),
            StageDetail("deepen", "ok", None),
            StageDetail("arbiter", "ok", None),
            StageDetail("report", "ok", None),
        ]
        completed, skipped, degraded = _derive(stages)
        r = AnalysisResult(
            stage_details=stages,
            stages_completed=completed, stages_skipped=skipped,
            stages_degraded=degraded,
        )
        v = _invariant_violations(r)
        self.assertTrue(any("INV-6" in x for x in v), v)


# ── INV-7 ─────────────────────────────────────────────────────────────


class TestINV7(unittest.TestCase):
    def test_positive_derivation(self):
        stages = _make_stages({"scout": "degraded", "deepen": "skipped"})
        r = _make_result(
            stage_details=stages,
            status="stopped", completion_state="stopped_early",
            stop_reason="deadline",
            node_errors={"scout": "x"},
        )
        self.assertEqual(_invariant_violations(r), [])

    def test_positive_seven_stages_each_once(self):
        r = _make_result()
        self.assertEqual(_invariant_violations(r), [])

    def test_negative_wrong_derivation(self):
        stages = _make_stages({"scout": "degraded"})
        r = _make_result(
            stage_details=stages,
            status="degraded", completion_state="partial",
            stages_completed=["wrong"],
            node_errors={"scout": "x"},
        )
        v = _invariant_violations(r)
        self.assertTrue(any("INV-7" in x and "completed" in x for x in v), v)

    def test_negative_missing_stage(self):
        stages = _make_stages()[:-1]  # 缺 report
        completed, skipped, degraded = _derive(stages)
        r = AnalysisResult(
            stage_details=stages,
            stages_completed=completed, stages_skipped=skipped,
            stages_degraded=degraded,
        )
        v = _invariant_violations(r)
        self.assertTrue(any("INV-7" in x for x in v), v)

    def test_negative_duplicate_stage(self):
        stages = _make_stages()
        stages.append(StageDetail("scout", "ok", None))
        completed, skipped, degraded = _derive(stages)
        r = AnalysisResult(
            stage_details=stages,
            stages_completed=completed, stages_skipped=skipped,
            stages_degraded=degraded,
        )
        v = _invariant_violations(r)
        self.assertTrue(any("INV-7" in x for x in v), v)


# ── INV-8 ─────────────────────────────────────────────────────────────


class TestINV8(unittest.TestCase):
    def test_positive_valid_enums(self):
        r = _make_result()
        self.assertEqual(_invariant_violations(r), [])

    def test_negative_invalid_status(self):
        r = AnalysisResult(status="invalid")
        v = _invariant_violations(r)
        self.assertTrue(any("INV-8" in x and "status" in x for x in v), v)

    def test_negative_invalid_stage_status(self):
        stages = [StageDetail("scout", "invalid", None)]
        completed, skipped, degraded = _derive(stages)
        r = AnalysisResult(
            stage_details=stages,
            stages_completed=completed, stages_skipped=skipped,
            stages_degraded=degraded,
        )
        v = _invariant_violations(r)
        self.assertTrue(any("INV-8" in x and "stage" in x for x in v), v)

    def test_negative_invalid_stop_reason(self):
        r = _make_result(stop_reason="invalid")
        v = _invariant_violations(r)
        self.assertTrue(any("INV-8" in x and "stop_reason" in x for x in v), v)

    def test_negative_stop_detail_without_cancelled(self):
        r = _make_result(stop_reason="deadline", stop_detail="internal")
        v = _invariant_violations(r)
        self.assertTrue(any("INV-8" in x and "stop_detail" in x for x in v), v)

    def test_stop_detail_only_when_cancelled(self):
        r = _make_result(stop_reason="cancelled", stop_detail="internal")
        # cancelled + valid detail：INV-8 不报；但整体组合可能报 INV-1/3（取决于 stages）
        v = _invariant_violations(r)
        self.assertFalse(any("INV-8" in x for x in v), v)

    def test_error_kind_enum(self):
        valid = {k.value for k in ErrorKind}
        self.assertEqual(valid, {"input_limit", "contract", "internal", "port_unavailable"})
        self.assertNotIn("input", valid)

    def test_error_stage_enum(self):
        valid = {s.value for s in ErrorStage}
        self.assertEqual(valid, {
            "input", "agent0", "quarantine", "scout", "verify",
            "deepen", "arbiter", "report", "port",
        })

    def test_analysis_error_fields(self):
        e = AnalysisError(stage="input", kind="contract", message="bad path")
        self.assertEqual(e.stage, "input")
        self.assertEqual(e.kind, "contract")

    def test_stop_reason_and_detail_enums(self):
        sr = {s.value for s in StopReason}
        sd = {s.value for s in StopDetail}
        self.assertEqual(sr, {"deadline", "budget_hard", "cancelled"})
        self.assertEqual(sd, {
            "external", "platform_settled", "platform_expired",
            "platform_inconsistent", "internal", "fatal", "operator_dev",
        })


# ── 字段归属（R3.1 B 硬规则）─────────────────────────────────────────


class TestFieldOwnership(unittest.TestCase):
    """R3.1 B 字段归属——只验证本批真实拥有的 AnalysisResult 字段。

    task.stop_reason 跨层映射与 platform_expired 归一化属 TaskRunner 集成阶段，
    本批无 task 对象，明确标 NOT TESTED，不冒充已覆盖。
    """

    def test_analysis_result_has_stop_reason_field(self):
        """AnalysisResult 有 stop_reason / stop_detail 字段且在 to_dict 中。"""
        r = AnalysisResult()
        d = r.to_dict()
        self.assertIn("stop_reason", d)
        self.assertIn("stop_detail", d)
        self.assertIsNone(d["stop_reason"])
        self.assertIsNone(d["stop_detail"])

    def test_analysis_result_stop_reason_enum_via_validator(self):
        """AnalysisResult.stop_reason 合法值 = {deadline, budget_hard, cancelled, null}。"""
        for val in ("deadline", "budget_hard", "cancelled"):
            r = AnalysisResult(stop_reason=val)
            v = _invariant_violations(r)
            self.assertFalse(any("INV-8" in x and "stop_reason" in x for x in v),
                             f"valid stop_reason {val!r} flagged: {v}")
        # 非法值被 INV-8 拦
        r = AnalysisResult(stop_reason="none")
        v = _invariant_violations(r)
        self.assertTrue(any("INV-8" in x and "stop_reason" in x for x in v), v)

    def test_analysis_result_stop_detail_only_cancelled(self):
        """stop_detail 仅 cancelled 时合法；其他情况 INV-8 报。"""
        r = AnalysisResult(stop_reason="cancelled", stop_detail="internal")
        v = _invariant_violations(r)
        self.assertFalse(any("INV-8" in x and "stop_detail" in x for x in v), v)
        r2 = AnalysisResult(stop_reason="deadline", stop_detail="internal")
        v2 = _invariant_violations(r2)
        self.assertTrue(any("INV-8" in x and "stop_detail" in x for x in v2), v2)

    def test_task_stop_reason_cross_layer_mapping_not_tested(self):
        """NOT TESTED：task.stop_reason 跨层映射（R3.1 B 表 10 场景）待 TaskRunner 集成阶段验证。"""
        self.skipTest("task.stop_reason 跨层映射待 TaskRunner 集成阶段（P2-4）")

    def test_platform_expired_normalization_not_tested(self):
        """NOT TESTED：platform_expired 归一化（task=platform_settled / ledger=expired）待 TaskRunner 集成阶段。"""
        self.skipTest("platform_expired 归一化待 TaskRunner 集成阶段（P2-4）")


# ── M1 InputManifest ─────────────────────────────────────────────────


class TestInputManifest(unittest.TestCase):
    def test_entry_fields(self):
        e = InputManifestEntry(path="a.py", size=100, sha256="abc123", included=True)
        d = e.to_dict()
        for k in ("path", "size", "sha256", "included", "reason"):
            self.assertIn(k, d)

    def test_skipped_reason_field_saved(self):
        """描述性：reason 字段被保存与序列化（非强制约束验证）。"""
        e = InputManifestEntry(
            path="big.bin", size=1_000_000, sha256="def456",
            included=False, reason="file_too_large",
        )
        self.assertFalse(e.included)
        self.assertEqual(e.reason, "file_too_large")
        self.assertEqual(e.to_dict()["reason"], "file_too_large")

    def test_compute_input_hash_deterministic(self):
        entries = [
            InputManifestEntry("a.py", 10, "aa", True),
            InputManifestEntry("b.py", 20, "bb", False, "file_too_large"),
        ]
        h1 = compute_input_hash(entries)
        h2 = compute_input_hash(entries)
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 64)

    def test_input_hash_order_sensitive(self):
        """同两条记录正序/倒序哈希不同（canonical_json 保序）。"""
        a = InputManifestEntry("a.py", 10, "aa", True)
        b = InputManifestEntry("b.py", 20, "bb", False, "file_too_large")
        fwd = compute_input_hash([a, b])
        rev = compute_input_hash([b, a])
        self.assertNotEqual(fwd, rev)


# ── M4 ConfigSnapshot ────────────────────────────────────────────────


class TestConfigSnapshot(unittest.TestCase):
    def test_has_max_rendered_prompt_bytes(self):
        cs = ConfigSnapshot(max_rendered_prompt_bytes=65536)
        self.assertEqual(cs.max_rendered_prompt_bytes, 65536)
        self.assertIn("max_rendered_prompt_bytes", cs.to_dict())

    def test_config_hash_deterministic(self):
        cs = ConfigSnapshot(prompt_version="v1")
        self.assertEqual(cs.config_hash(), cs.config_hash())

    # ── B-F2：0=未配置 sentinel；可执行路径必须有限正整数 ──
    # 【diff 理由】两处既有 ConfigSnapshot(...) 构造不改：option (a) 保留
    # sentinel 0 供纯序列化/哈希场景；本测试不进可执行模型调用，无需容量。

    def test_default_capacity_is_unconfigured_sentinel(self):
        cs = ConfigSnapshot()
        self.assertEqual(cs.max_model_calls_per_run, 0)

    def test_model_call_capacity_rejects_unconfigured(self):
        cs = ConfigSnapshot()
        with self.assertRaises(ValueError):
            cs.model_call_capacity()

    def test_model_call_capacity_rejects_zero_negative(self):
        for bad in (0, -5):
            with self.assertRaises(ValueError):
                ConfigSnapshot(max_model_calls_per_run=bad).model_call_capacity()

    def test_model_call_capacity_rejects_non_int(self):
        for bad in (None, True, False, 1.5, "8"):
            with self.assertRaises(ValueError):
                ConfigSnapshot(max_model_calls_per_run=bad).model_call_capacity()

    def test_model_call_capacity_accepts_positive_int(self):
        cs = ConfigSnapshot(max_model_calls_per_run=16)
        self.assertEqual(cs.model_call_capacity(), 16)
        self.assertEqual(cs.to_dict()["max_model_calls_per_run"], 16)


# ── 三身份 ────────────────────────────────────────────────────────────


class TestModelCallIdentity(unittest.TestCase):
    def test_request_identity_fields(self):
        mcr = ModelCallRequest(
            request_id="run-abc:verify:H3", attempt=1,
            operation_id="run-abc:verify:H3:a1", stage="verify",
        )
        self.assertEqual(mcr.request_id, "run-abc:verify:H3")
        self.assertNotIn(":a", mcr.request_id)

    def test_response_identity(self):
        mr = ModelResponse(
            request_id="r", attempt=2, operation_id="op",
            usage={"model_reported": {}, "gateway_measured": {}},
        )
        self.assertEqual(mr.attempt, 2)


# ── SubmissionPayload ────────────────────────────────────────────────


class TestSubmissionPayload(unittest.TestCase):
    def test_envelope_fields(self):
        sp = SubmissionPayload(task_id="t1", run_id="r1", payload_kind="analysis")
        d = sp.to_dict()
        for k in ("schema_version", "task_id", "run_id", "payload_kind",
                   "body", "evidence_refs", "provenance", "created_at"):
            self.assertIn(k, d)


if __name__ == "__main__":
    unittest.main()
