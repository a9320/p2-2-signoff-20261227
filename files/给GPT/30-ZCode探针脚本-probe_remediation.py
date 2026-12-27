# -*- coding: utf-8 -*-
"""probe_remediation.py — ZCode 独立探针：P2-2 终审整改（B-F2 / B-M11 / A5 语义 / 回归）。"""
import dataclasses
import hashlib
import json
import sys
import tempfile
from pathlib import Path

ARENA = Path(r"D:/desk-top/NVIDIA DGX Spark黑客松/Overflow/agent-arena")
sys.path.insert(0, str(ARENA))

from agent.analysis import contracts as C
from agent.analysis.ports import BudgetSnapshot, ModelCallUnknownError
from agent.analysis.evidence_bridge import EvidenceBridge
from adapters.model_gateway import FaultType, MockModelGateway
from agent.evidence_store import (
    EvidenceStore, EvidenceConflictError, P2_ANALYSIS_KINDS, canonical_json,
)

results = []


def chk(name, cond, extra=""):
    results.append((name, bool(cond), str(extra)[:180]))
    print(("PASS " if cond else "FAIL ") + name + (" | " + str(extra)[:140] if extra else ""))


def call(rid="r1", att=1):
    return C.ModelCallRequest(request_id=rid, attempt=att, operation_id=f"{rid}:a{att}",
                              stage="scout", messages=[{"role": "user", "content": "hi"}])


# ---------- B-F2 ----------
chk("BF2.sentinel_zero", C.UNCONFIGURED_MODEL_CALL_CAPACITY == 0)
chk("BF2.recommended_positive_int",
    isinstance(C.RECOMMENDED_MODEL_CALL_CAPACITY, int) and not isinstance(C.RECOMMENDED_MODEL_CALL_CAPACITY, bool)
    and C.RECOMMENDED_MODEL_CALL_CAPACITY > 0, C.RECOMMENDED_MODEL_CALL_CAPACITY)

for bad, tag in [(0, "zero"), (-1, "neg"), (None, "none"), (True, "true"), (False, "false"),
                 (1.5, "float"), ("3", "str"), ([], "list")]:
    try:
        C.require_finite_model_call_capacity(bad)
        ok = False
    except ValueError:
        ok = True
    chk("BF2.helper_reject_" + tag, ok)
chk("BF2.helper_accept_positive", C.require_finite_model_call_capacity(7) == 7)

cs0 = C.ConfigSnapshot()
chk("BF2.config_default_is_sentinel", cs0.max_model_calls_per_run == 0)
try:
    cs0.model_call_capacity()
    ok = False
except ValueError:
    ok = True
chk("BF2.config_default_capacity_rejected", ok)
chk("BF2.config_positive_capacity_ok", C.ConfigSnapshot(max_model_calls_per_run=12).model_call_capacity() == 12)
for bad, tag in [(0, "zero"), (-5, "neg"), (None, "none"), (True, "bool"), (1.0, "float"), ("8", "str")]:
    try:
        C.ConfigSnapshot(max_model_calls_per_run=bad).model_call_capacity()
        ok = False
    except ValueError:
        ok = True
    chk("BF2.config_capacity_reject_" + tag, ok)

gw_defaults = []
for kw, tag in [({}, "no_arg"), ({"max_model_calls_per_run": None}, "none"),
                ({"max_model_calls_per_run": 0}, "zero"), ({"max_model_calls_per_run": -1}, "neg"),
                ({"max_model_calls_per_run": True}, "bool"),
                ({"max_model_calls_per_run": 2.0}, "float"),
                ({"max_model_calls_per_run": "2"}, "str")]:
    try:
        MockModelGateway(**kw)
        oks = False
    except ValueError:
        oks = True
    chk("BF2.gateway_reject_" + tag, oks)

gw = MockModelGateway(max_model_calls_per_run=2)
gw.complete(call("a", 1))
gw.complete(call("b", 1))
try:
    gw.complete(call("c", 1))
    rej = False
except RuntimeError:
    rej = True
chk("BF2.cap_rejects_before_send", rej and len(gw.ledger) == 2 and gw.call_count == 2)
chk("BF2.old_records_preserved", gw.ledger[0].status == "SUCCEEDED" and gw.ledger[1].status == "SUCCEEDED")

gw2 = MockModelGateway(max_model_calls_per_run=2)
gw2.inject_fault("u1", FaultType.RESPONSE_LOST)
try:
    gw2.complete(call("u1", 1))
    unk = False
except ModelCallUnknownError:
    unk = True
gw2.clear_faults()
gw2.complete(call("ok", 1))
try:
    gw2.complete(call("x", 1))
    cap = False
except RuntimeError:
    cap = True
chk("BF2.unknown_preserved_and_cap", unk and cap and len(gw2.unknown_calls()) == 1
    and gw2.unknown_calls()[0].billing_state == "possibly_billed" and len(gw2.ledger) == 2)
# F2: no "0 = unlimited" branch text/semantics in gateway source
src = (ARENA / "adapters/model_gateway.py").read_text(encoding="utf-8")
chk("BF2.no_zero_unlimited_branch", "or 0" not in src and "> 0 and" not in src)

# ledger size sample (rationale sanity)
e0 = gw2.ledger[0].to_dict()
chk("BF2.ledger_serializable", len(canonical_json(e0).encode("utf-8")) > 100,
    "canonical bytes=%d" % len(canonical_json(e0).encode("utf-8")))

# ---------- B-M11 ----------
P2 = {"analysis_run", "analysis_agent0_finding", "analysis_hypothesis", "analysis_tool_call",
      "analysis_verification", "analysis_attack_chain", "analysis_node_error", "analysis_final_report"}
chk("BM11.kinds_exact_8", set(P2_ANALYSIS_KINDS) == P2)

with tempfile.TemporaryDirectory() as td:
    st = EvidenceStore(Path(td) / "ev.jsonl")
    all_rej = True
    for i, k in enumerate(sorted(P2)):
        try:
            st.append({"operation_id": "o%d" % i, "kind": k, "detail": "x"})
            all_rej = False
        except ValueError:
            pass
    chk("BM11.p2_kinds_missing_hash_rejected", all_rej and st._seq == 0)

with tempfile.TemporaryDirectory() as td:
    st = EvidenceStore(Path(td) / "ev.jsonl")
    bad_all_rej = True
    for bad in ("", None, 123, b"abc", ["x"]):
        try:
            st.append({"operation_id": "bad", "kind": "analysis_run", "content_sha256": bad})
            bad_all_rej = False
        except ValueError:
            pass
    chk("BM11.empty_none_nonstr_rejected", bad_all_rej)

with tempfile.TemporaryDirectory() as td:
    st = EvidenceStore(Path(td) / "ev.jsonl")
    r = st.append({"operation_id": "ok1", "kind": "analysis_run", "detail": "d",
                   "content_sha256": "a" * 64})
    rep = st.verify_integrity()
    chk("BM11.hash_present_ok_and_chain", bool(r.get("evidence_id")) and rep["ok"] and rep["count"] == 1)

with tempfile.TemporaryDirectory() as td:
    st = EvidenceStore(Path(td) / "ev.jsonl")
    ok_non = True
    for kind in ("tool_result", "claim", "verification", "submission_result", "submission_proof"):
        try:
            st.append({"operation_id": "op-" + kind, "kind": kind, "detail": "x"})
        except Exception:
            ok_non = False
    chk("BM11.non_p2_no_hash_allowed", ok_non and len(st.verify_integrity()["errors"]) == 0)

with tempfile.TemporaryDirectory() as td:
    path = Path(td) / "ev.jsonl"
    legacy = {"seq": 1, "evidence_id": "ev-000001", "status": "recorded",
              "operation_id": "leg1", "kind": "analysis_run", "detail": "old"}
    path.write_text(canonical_json(legacy) + "\n", encoding="utf-8")
    audits = []
    st = EvidenceStore(path, audit_fn=lambda ev, data: audits.append((ev, data)))
    r = st.append({"operation_id": "leg1", "kind": "analysis_run", "detail": "new",
                   "content_sha256": "b" * 64})
    chk("BM11.legacy_seeded_compatible", r.get("detail") == "old" and r.get("evidence_id") == "ev-000001"
        and any(a[0] == "evidence_legacy_no_hash" for a in audits))

with tempfile.TemporaryDirectory() as td:
    st = EvidenceStore(Path(td) / "ev.jsonl")
    it = {"operation_id": "idem", "kind": "analysis_run", "detail": "x", "content_sha256": "c" * 64}
    r1 = st.append(dict(it))
    r2 = st.append(dict(it))
    chk("BM11.same_hash_idempotent", r1["evidence_id"] == r2["evidence_id"])

with tempfile.TemporaryDirectory() as td:
    st = EvidenceStore(Path(td) / "ev.jsonl")
    a = {"operation_id": "conf", "kind": "analysis_run", "detail": "A", "content_sha256": "d" * 64}
    b = {"operation_id": "conf", "kind": "analysis_run", "detail": "B", "content_sha256": "e" * 64}
    st.append(a)
    try:
        st.append(b)
        conf_ok = False
    except EvidenceConflictError as e:
        conf_ok = (e.operation_id == "conf" and e.kind == "analysis_run"
                   and e.existing_sha256 == "d" * 64 and e.incoming_sha256 == "e" * 64)
    chk("BM11.diff_hash_conflict_fields", conf_ok)

# existing no-op-id non-P2 unchanged
with tempfile.TemporaryDirectory() as td:
    st = EvidenceStore(Path(td) / "ev.jsonl")
    r = st.append({"detail": "no op id"})
    chk("BM11.no_opid_non_p2_allowed", "evidence_id" in r)

# LOOPHOLE probe: P2 kind, no operation_id, no hash
with tempfile.TemporaryDirectory() as td:
    st = EvidenceStore(Path(td) / "ev.jsonl")
    try:
        r = st.append({"kind": "analysis_run", "detail": "no-opid-no-hash"})
        rejected = False
        detail = "ALLOWED evidence_id=%s" % r.get("evidence_id")
    except ValueError:
        rejected = True
        detail = "rejected"
    chk("BM11.p2_kind_no_opid_missing_hash_rejected", rejected, detail)

# ---------- evidence_bridge integration (all 8 kinds through real EvidenceStore) ----------
with tempfile.TemporaryDirectory() as td:
    st = EvidenceStore(Path(td) / "ev.jsonl")
    b = EvidenceBridge(run_id="run1", append_fn=st.append)
    b.write_run(summary="run")
    b.write_agent0_finding(content_hash="a" * 16, summary="a0")
    a0_op = "run1:analysis_agent0_finding:A0:" + ("a" * 16)
    b.write_hypothesis(index="1", parent_evidence_ids=[a0_op], summary="h")
    b.write_verification(hypothesis_id="H1", parent_evidence_ids=["run1:analysis_hypothesis:H1"], summary="v")
    b.write_attack_chain(source_hypothesis_id="H1", parent_evidence_ids=["run1:analysis_verification:V:H1"], summary="ac")
    b.write_tool_call(stage="scout", seq="0001", summary="tc")
    b.write_node_error(stage="scout", summary="ne")
    b.write_final_report(parent_evidence_ids=["run1:analysis_run:RUN"], summary="fr")
    rep = st.verify_integrity()
    kinds = sorted(set(r.get("kind") for r in [json.loads(x) for x in st.path.read_text(encoding="utf-8").splitlines() if x.strip()]))
    chk("BRIDGE.all_8_kinds_through_store", rep["ok"] and rep["count"] == 8 and kinds == sorted(P2),
        "count=%d kinds=%d" % (rep["count"], len(kinds)))
    # replay with a new bridge instance (same run_id/content) -> idempotent (no new rows)
    b2 = EvidenceBridge(run_id="run1", append_fn=st.append)
    b2.write_run(summary="run")
    chk("BRIDGE.replay_idempotent", st.verify_integrity()["count"] == 8)

# ---------- M-1 ~ M-4 regression quick checks ----------
from adapters.analysis_journal import AnalysisRunJournal, ResumeState
rs_fields = [f.name for f in dataclasses.fields(ResumeState)]
chk("M1.ResumeState_shape",
    rs_fields == ["run_id", "journal_ref", "completed_stages", "model_calls", "tool_calls"], rs_fields)
with tempfile.TemporaryDirectory() as td:
    j = AnalysisRunJournal(td, "r1")
    jp = j.path
    j.append("run_started", {"run_id": "r1"})
    j.append("stage_started", {"stage": "scout"})
    j.close()
    j2 = AnalysisRunJournal(td, "r1")
    j2.append("stage_completed", {"stage": "scout"})
    seqs = [json.loads(x)["seq"] for x in jp.read_text(encoding="utf-8").splitlines() if x.strip()]
    chk("M2.seq_continues_after_reopen", seqs == [1, 2, 3], seqs)
    j2.close()

nfail = sum(1 for _, ok, _ in results if not ok)
print("\nPROBE TOTAL %d PASS %d FAIL %d" % (len(results), len(results) - nfail, nfail))
sys.exit(1 if nfail else 0)
