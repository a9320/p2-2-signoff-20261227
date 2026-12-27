# -*- coding: utf-8 -*-
"""negctl_remediation.py — ZCode 负控（P2-2 终审整改）：temp copy 改坏 → 对应测试必须红。"""
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

W = pathlib.Path(r"D:/desk-top/NVIDIA DGX Spark黑客松")
ARENA = W / "Overflow" / "agent-arena"
D = pathlib.Path(__file__).resolve().parent


def run_case(copy_root, rel, old, new, modules, tag):
    p = copy_root / rel
    orig = p.read_text(encoding="utf-8")
    assert old in orig, f"pattern not found for {tag}"
    p.write_text(orig.replace(old, new, 1), encoding="utf-8")
    r = subprocess.run([sys.executable, "-m", "unittest", *modules], cwd=str(copy_root),
                       capture_output=True, timeout=600)
    txt = (r.stdout + r.stderr).decode("utf-8", "replace")
    p.write_text(orig, encoding="utf-8")
    tail = [ln for ln in txt.splitlines() if ln.startswith(("Ran ", "OK", "FAILED", "ERRORS"))]
    print(f"[{tag}] rc={r.returncode} | {tail[-3:]}", flush=True)
    return {"tag": tag, "modules": modules, "rc": r.returncode, "tail": tail[-3:]}


def main():
    out = []
    with tempfile.TemporaryDirectory() as td:
        copy_root = pathlib.Path(td) / "arena"
        shutil.copytree(ARENA, copy_root, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        print("copy ok", flush=True)

        # NC-F2（整改后语义）：恢复 0=不限 + 去构造拒绝
        out.append(run_case(
            copy_root, "adapters/model_gateway.py",
            '        if max_model_calls_per_run is None:\n            raise ValueError(\n                "max_model_calls_per_run is required (finite positive int); "\n                "unlimited capacity is forbidden (fail-closed)"\n            )\n        # F2：构造即 fail-closed（0/负/bool/非 int 全拒）\n        self._max_calls = require_finite_model_call_capacity(max_model_calls_per_run)',
            '        self._max_calls = max_model_calls_per_run or 0  # NEGCTL: 0=unlimited',
            ["tests.test_model_gateway_ledger", "tests.test_p2_2_remediation"], "NC_F2_constructor_failclosed_removed"))
        # NC-F2b：构造校验保留但满额检查去掉
        out.append(run_case(
            copy_root, "adapters/model_gateway.py",
            "        if self._call_count >= self._max_calls:",
            "        if False:  # NEGCTL",
            ["tests.test_model_gateway_ledger", "tests.test_p2_2_remediation"], "NC2_F2_cap_removed"))
        # NC-M11：去首次写 hash 校验
        out.append(run_case(
            copy_root, "agent/evidence_store.py",
            "        if kind in P2_ANALYSIS_KINDS:",
            "        if False:  # NEGCTL",
            ["tests.test_evidence_store_conflict", "tests.test_p2_2_remediation"], "NC_M11_first_write_hash_removed"))
        # NC1：M11 冲突检测去掉
        out.append(run_case(
            copy_root, "agent/evidence_store.py",
            "                if existing_sha == incoming_sha:\n                    return existing\n                raise EvidenceConflictError(\n                    op_id, kind, existing_sha, incoming_sha\n                )",
            "                return existing  # NEGCTL",
            ["tests.test_evidence_store_conflict"], "NC1_M11_conflict_removed"))
        # NC3：UNKNOWN 的 billing_state 去掉
        out.append(run_case(
            copy_root, "adapters/model_gateway.py",
            '        if fault == FaultType.RESPONSE_LOST:\n            entry.status = "UNKNOWN"\n            entry.billing_state = "possibly_billed"\n            # 不记零费用：cost 保持 0 但 billing_state 标注\n            raise ModelCallUnknownError(request_id, attempt, operation_id)',
            '        if fault == FaultType.RESPONSE_LOST:\n            entry.status = "UNKNOWN"\n            entry.billing_state = ""  # NEGCTL\n            raise ModelCallUnknownError(request_id, attempt, operation_id)',
            ["tests.test_model_gateway_ledger"], "NC3_UNKNOWN_billing_removed"))
        # NC4：去 append 内 os.fsync
        out.append(run_case(
            copy_root, "adapters/analysis_journal.py",
            "        self._fh.write(line)\n        self._fh.flush()\n        os.fsync(self._fh.fileno())\n\n    def flush(self) -> None:",
            "        self._fh.write(line)\n        self._fh.flush()\n        pass  # NEGCTL fsync removed\n\n    def flush(self) -> None:",
            ["tests.test_journal_resume"], "NC4_fsync_removed"))
        # NC5：破 write-ahead
        out.append(run_case(
            copy_root, "adapters/analysis_journal.py",
            "        self._fh.write(line)\n        self._fh.flush()\n        os.fsync(self._fh.fileno())\n\n    def flush(self) -> None:",
            "        self._fh.write(line)\n\n    def flush(self) -> None:",
            ["tests.test_journal_resume"], "NC5_writeahead_broken"))

    (D / "negctl_result.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("DONE")


if __name__ == "__main__":
    main()
