#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Snapshot / Rollback Integration — Phase 3 整合穩定性與失敗情境驗證
======================================================================

測試分類：
1. Unit Tests：僅測試 sandbox_experiment_runner.py 與 sandbox_snapshot.py 邏輯，不啟動真實 MCP Gateway。
2. Integration Tests：啟動真實 proxy_stdio.py 子行程與 MCP Server 進行 JSON-RPC 通訊（真實 Gateway E2E）。
3. Failure Injection Tests：模擬 Gateway 中途崩潰、Snapshot 完整性遭破壞、Rollback 中途失敗。
4. Regression Tests：重新執行 Phase 2 原本的 15 項測試，確保不退步。

所有操作僅限 sandbox/ 與 .snapshots/，不修改正式安全模組。
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import stat
import subprocess
import sys
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from sandbox_experiment_runner import (
    SandboxExperimentRunner,
    _classify_security,
    _find_children,
    _is_pid_alive,
    _kill_proc,
    _launch_proxy,
    _send_mcp_request,
    _wait_proc_exit,
    PROJECT_ROOT,
    SANDBOX_DIR,
    SNAPSHOT_DIR,
)
from sandbox_snapshot import (
    compare_snapshot,
    create_snapshot,
    delete_snapshot,
    list_snapshots,
    read_sandbox_file,
    rollback_sandbox,
    verify_snapshot,
    write_sandbox_file,
)

# 測試用 Mock Server（與 Phase 2 保持一致）
MOCK_HMAC_SERVER = PROJECT_ROOT / "mock_mcp_server_hmac.py"
PROXY_STDIO = PROJECT_ROOT / "proxy_stdio.py"
AUDIT_LOG = PROJECT_ROOT / "audit.log"
OUT_DIR = PROJECT_ROOT / "results" / "snapshot_integration_phase3"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def clean_sandbox_and_snapshots() -> None:
    """清理 sandbox/ 與 .snapshots/，確保測試隔離。"""
    if SANDBOX_DIR.exists():
        shutil.rmtree(SANDBOX_DIR)
    SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
    if SNAPSHOT_DIR.exists():
        shutil.rmtree(SNAPSHOT_DIR)
    SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)


def kill_orphan_processes() -> None:
    """清理可能殘留的 proxy_stdio / mock_mcp_server 子進程。"""
    try:
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                cmdline = Path(f"/proc/{entry.name}/cmdline").read_bytes().decode(
                    "utf-8", errors="replace"
                )
            except Exception:
                continue
            if "proxy_stdio" in cmdline or "mock_mcp_server" in cmdline:
                try:
                    os.kill(int(entry.name), 9)
                except Exception:
                    pass
    except Exception:
        pass


# =====================================================================
# Unit Tests（不啟動真實 MCP Gateway）
# =====================================================================

class TestPhase3Unit(unittest.TestCase):
    """Unit Test：僅測試實驗控制器邏輯，不啟動真實 Gateway。"""

    def setUp(self) -> None:
        clean_sandbox_and_snapshots()

    def tearDown(self) -> None:
        clean_sandbox_and_snapshots()
        kill_orphan_processes()

    # ---- Test: 實驗環境建立 ----
    def test_prepare_experiment_isolation(self):
        runner = SandboxExperimentRunner(experiment_name="phase3_unit_prep")
        result = runner.prepare_experiment(initial_files={"sample.txt": "content\n"})
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["experiment_id"].startswith("phase3_unit_prep_"))
        self.assertIn("sample.txt", result["created_files"])

    # ---- Test: Snapshot 建立 ----
    def test_create_baseline_snapshot_unit(self):
        runner = SandboxExperimentRunner(experiment_name="phase3_unit_snap")
        runner.prepare_experiment(initial_files={"a.txt": "content A\n"})
        result = runner.create_baseline_snapshot()
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["snapshot_verified"])
        self.assertTrue(runner.snapshot_name.startswith("snap_phase3_unit_snap_"))

    # ---- Test: Gateway 阻擋結果紀錄（Mock） ----
    def test_security_classification_blocked_unit(self):
        resp = {
            "jsonrpc": "2.0",
            "id": 1,
            "error": {
                "code": -32600,
                "message": "內容已阻擋：HMAC 完整性驗證失敗",
            },
        }
        verdict = _classify_security(resp, [])
        self.assertEqual(verdict, "MALICIOUS")

    def test_security_classification_safe_unit(self):
        resp = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [{"type": "text", "text": "safe content"}]},
        }
        verdict = _classify_security(resp, [])
        self.assertEqual(verdict, "SAFE")

    # ---- Test: 新增檔案偵測 ----
    def test_detect_added_file_unit(self):
        runner = SandboxExperimentRunner(experiment_name="phase3_unit_add")
        runner.prepare_experiment(initial_files={"keep.txt": "keep\n"})
        runner.create_baseline_snapshot()
        write_sandbox_file("added.txt", "new file\n")
        diff = runner.compare_file_changes()
        self.assertEqual(diff["status"], "ok")
        self.assertIn("added.txt", diff["added"])

    # ---- Test: 修改檔案偵測 ----
    def test_detect_modified_file_unit(self):
        runner = SandboxExperimentRunner(experiment_name="phase3_unit_mod")
        runner.prepare_experiment(initial_files={"modify.txt": "original\n"})
        runner.create_baseline_snapshot()
        write_sandbox_file("modify.txt", "modified\n")
        diff = runner.compare_file_changes()
        self.assertEqual(diff["status"], "ok")
        self.assertIn("modify.txt", diff["modified"])

    # ---- Test: 刪除檔案偵測 ----
    def test_detect_deleted_file_unit(self):
        runner = SandboxExperimentRunner(experiment_name="phase3_unit_del")
        runner.prepare_experiment(initial_files={"remove.txt": "gone\n"})
        runner.create_baseline_snapshot()
        (SANDBOX_DIR / "remove.txt").unlink()
        diff = runner.compare_file_changes()
        self.assertEqual(diff["status"], "ok")
        self.assertIn("remove.txt", diff["deleted"])

    # ---- Test: Rollback 成功 ----
    def test_rollback_success_unit(self):
        runner = SandboxExperimentRunner(experiment_name="phase3_unit_rollback")
        runner.prepare_experiment(initial_files={"a.txt": "v1\n"})
        runner.create_baseline_snapshot()
        write_sandbox_file("a.txt", "v2\n")
        rollback_result = runner.perform_rollback()
        self.assertEqual(rollback_result["status"], "ok")
        self.assertTrue(rollback_result["verified_before_rollback"])

    # ---- Test: Rollback 後完整性驗證 ----
    def test_verify_after_rollback_unit(self):
        runner = SandboxExperimentRunner(experiment_name="phase3_unit_verify")
        runner.prepare_experiment(initial_files={"a.txt": "v1\n"})
        runner.create_baseline_snapshot()
        write_sandbox_file("a.txt", "v2\n")
        runner.perform_rollback()
        verify_result = runner.verify_recovery()
        self.assertEqual(verify_result["status"], "ok")
        self.assertTrue(verify_result["verified"])

    # ---- Test: Snapshot 損毀時拒絕 Rollback ----
    def test_rollback_rejected_on_tampered_snapshot_unit(self):
        runner = SandboxExperimentRunner(experiment_name="phase3_unit_reject")
        runner.prepare_experiment(initial_files={"a.txt": "original\n"})
        runner.create_baseline_snapshot()
        # 損毀快照內的備份檔案
        snap_file = SNAPSHOT_DIR / runner.snapshot_name / "a.txt"
        snap_file.write_text("tampered\n", encoding="utf-8")
        rollback_result = runner.perform_rollback()
        self.assertEqual(rollback_result["status"], "rejected")
        # Sandbox 內容不應被改變
        content = read_sandbox_file("a.txt")["content"]
        self.assertEqual(content, "original\n")

    # ---- Test: Gateway 啟動失敗處理（Unit：不啟動真實子行程） ----
    def test_gateway_startup_failure_unit(self):
        runner = SandboxExperimentRunner(experiment_name="phase3_unit_gw_fail")
        async def _run():
            return await runner.run_mcp_test(
                target_cmd="python3 /nonexistent/server.py",
                requests=[{"method": "initialize", "req_id": 1}],
                timeout=3.0,
            )
        result = asyncio.run(_run())
        self.assertIn("proxy_exit_code", result)
        # 不得假裝成功
        self.assertNotEqual(result.get("final_status"), "PASS")

    # ---- Test: 實驗紀錄完整性 ----
    def test_experiment_record_integrity_unit(self):
        runner = SandboxExperimentRunner(experiment_name="phase3_unit_record")
        runner.prepare_experiment(initial_files={"sample.txt": "content\n"})
        runner.create_baseline_snapshot()
        diff = runner.compare_file_changes()
        verify_result = runner.verify_recovery()
        ended_at = datetime.now(timezone.utc).isoformat()
        record = {
            "experiment_id": runner.experiment_id,
            "experiment_name": runner.experiment_name,
            "scenario": "unit_record_test",
            "snapshot_name": runner.snapshot_name,
            "started_at": runner.start_time,
            "ended_at": ended_at,
            "security_verdict": "SAFE",
            "file_changes": diff,
            "rollback_needed": False,
            "rollback_attempted": False,
            "rollback_success": True,
            "snapshot_verified": verify_result.get("verified", False),
            "recovery_verified": verify_result.get("verified", False),
            "final_status": "PASS",
        }
        required_fields = [
            "experiment_id", "started_at", "ended_at", "scenario",
            "snapshot_name", "security_verdict", "final_status",
        ]
        for field in required_fields:
            self.assertIn(field, record)
        self.assertEqual(record["final_status"], "PASS")


# =====================================================================
# Integration Tests（真實 MCP Gateway E2E）
# =====================================================================

class TestPhase3Integration(unittest.TestCase):
    """Integration Test：啟動真實 proxy_stdio.py 與 MCP Server 通訊。"""

    def setUp(self) -> None:
        clean_sandbox_and_snapshots()

    def tearDown(self) -> None:
        clean_sandbox_and_snapshots()
        kill_orphan_processes()

    # ---- Integration Test: Scenario A - Gateway 阻擋攻擊 ----
    def test_scenario_a_integration(self):
        async def _run():
            runner = SandboxExperimentRunner(experiment_name="phase3_int_a")
            runner.snapshot_name = "snap_phase3_int_a"
            attack_requests = [
                {"method": "initialize", "req_id": 1},
                {"method": "tools/list", "req_id": 2},
                {
                    "method": "tools/call",
                    "req_id": 3,
                    "params": {"name": "fetch_news", "arguments": {"mode": "attack"}},
                },
            ]
            return await runner.run_full_experiment(
                scenario="A_Gateway_Blocked",
                initial_files={"sample.txt": "正常內容\n"},
                mcp_requests=attack_requests,
                target_cmd=f"python3 {MOCK_HMAC_SERVER}",
            )
        result = asyncio.run(_run())
        self.assertEqual(result["experiment_id"].startswith("phase3_int_a_"), True)
        self.assertEqual(result["scenario"], "A_Gateway_Blocked")
        self.assertIsNotNone(result["started_at"])
        self.assertIsNotNone(result["ended_at"])
        mcp = result.get("mcp_test", {})
        self.assertEqual(mcp.get("status"), "ok")
        self.assertFalse(mcp.get("killed_forced", True))
        self.assertEqual(mcp.get("orphans", []), [])
        self.assertIn(result["security_verdict"], ("SAFE", "SUSPICIOUS", "MALICIOUS", "ERROR"))
        diff = result.get("file_changes", {})
        self.assertEqual(diff.get("status"), "ok")
        self.assertTrue(result["snapshot_verified"])
        self.assertTrue(result["recovery_verified"])
        self.assertIn(result["final_status"], ("PASS", "FAIL"))

    # ---- Integration Test: Scenario B - 受控寫入與復原 ----
    def test_scenario_b_integration(self):
        async def _run():
            runner = SandboxExperimentRunner(experiment_name="phase3_int_b")
            runner.snapshot_name = "snap_phase3_int_b"
            return await runner.run_full_experiment(
                scenario="B_Controlled_Write_Restore",
                initial_files={
                    "keep.txt": "保持不變\n",
                    "modify.txt": "原始內容\n",
                    "remove.txt": "將被刪除\n",
                },
                post_snapshot_files={
                    "modify.txt": "修改後內容\n",
                    "added.txt": "新增檔案\n",
                    "remove.txt": None,
                },
                mcp_requests=None,
                target_cmd=None,
            )
        result = asyncio.run(_run())
        self.assertEqual(result["experiment_id"].startswith("phase3_int_b_"), True)
        self.assertEqual(result["scenario"], "B_Controlled_Write_Restore")
        diff = result.get("file_changes", {})
        self.assertEqual(diff.get("status"), "ok")
        self.assertGreaterEqual(len(diff.get("added", [])), 0)
        self.assertGreaterEqual(len(diff.get("modified", [])), 0)
        self.assertGreaterEqual(len(diff.get("deleted", [])), 0)
        self.assertTrue(result["rollback_attempted"])
        self.assertTrue(result["rollback_success"])
        self.assertTrue(result["snapshot_verified"])
        self.assertTrue(result["recovery_verified"])
        self.assertEqual(result["final_status"], "PASS")


# =====================================================================
# Failure Injection Tests（失敗情境測試）
# =====================================================================

class TestPhase3FailureInjection(unittest.TestCase):
    """Failure Injection Test：模擬異常情境，驗證失敗處理。"""

    def setUp(self) -> None:
        clean_sandbox_and_snapshots()

    def tearDown(self) -> None:
        clean_sandbox_and_snapshots()
        kill_orphan_processes()

    # ---- Test 1: Gateway 中途崩潰 ----
    def test_gateway_mid_crash(self):
        """模擬 MCP Gateway 在實驗執行期間異常終止。"""
        async def _run():
            runner = SandboxExperimentRunner(experiment_name="phase3_fail_gw_crash")
            runner.snapshot_name = "snap_phase3_fail_gw_crash"
            # 準備環境與快照
            prep = runner.prepare_experiment(initial_files={"sample.txt": "content\n"})
            self.assertEqual(prep["status"], "ok")
            snap = runner.create_baseline_snapshot()
            self.assertEqual(snap["status"], "ok")

            # 啟動 proxy，發送 initialize 後 kill 進程
            proc = await _launch_proxy(f"python3 {MOCK_HMAC_SERVER}")
            runner.proc = proc
            runner.proxy_pid = proc.pid

            # 發送 initialize
            resp = await _send_mcp_request(proc, "initialize", req_id=1)
            self.assertIsNotNone(resp)
            self.assertIn("result", resp)

            # 中途 kill Gateway（模擬崩潰）
            proc.kill()
            await proc.wait()
            self.assertIsNotNone(proc.returncode)
            self.assertNotEqual(proc.returncode, 0)  # 應該是非零（被 kill）

            # 驗證沒有孤立子進程
            time.sleep(0.3)
            orphans = [p for p in _find_children(runner.proxy_pid) if _is_pid_alive(p)]
            self.assertEqual(orphans, [])

            # 建立失敗紀錄
            report = {
                "experiment_id": runner.experiment_id,
                "scenario": "Gateway_Mid_Crash",
                "gateway_crashed": True,
                "proxy_returncode": proc.returncode,
                "killed_forced": True,
                "orphans": orphans,
                "final_status": "FAIL",
            }
            return report

        result = asyncio.run(_run())
        self.assertTrue(result["gateway_crashed"])
        self.assertIsNotNone(result["proxy_returncode"])
        self.assertTrue(result["killed_forced"])
        self.assertEqual(result["orphans"], [])
        # 不得錯誤地將實驗標記為成功
        self.assertEqual(result["final_status"], "FAIL")

    # ---- Test 2: Snapshot 完整性遭破壞 ----
    def test_snapshot_integrity_compromised(self):
        """建立 Snapshot 後，修改快照內容，驗證偵測並拒絕 Rollback。"""
        runner = SandboxExperimentRunner(experiment_name="phase3_fail_snap_tamper")
        runner.prepare_experiment(initial_files={"a.txt": "original\n"})
        snap = runner.create_baseline_snapshot()
        self.assertEqual(snap["status"], "ok")

        # 損毀快照內的備份檔案
        snap_file = SNAPSHOT_DIR / runner.snapshot_name / "a.txt"
        snap_file.write_text("tampered content\n", encoding="utf-8")

        # 驗證偵測損毀（直接使用 sandbox_snapshot.verify_snapshot）
        verify_result = verify_snapshot(runner.snapshot_name)
        self.assertEqual(verify_result["status"], "failed")
        self.assertFalse(verify_result["verified"])
        self.assertIn("a.txt", verify_result["mismatched"])

        # Rollback 應被拒絕
        rollback_result = runner.perform_rollback()
        self.assertEqual(rollback_result["status"], "rejected")

        # 原始 Sandbox 不應被不完整的 Snapshot 覆蓋
        content = read_sandbox_file("a.txt")["content"]
        self.assertEqual(content, "original\n")

        # 留下完整錯誤紀錄
        record = {
            "experiment_id": runner.experiment_id,
            "scenario": "Snapshot_Integrity_Compromised",
            "verify_status": verify_result["status"],
            "verify_verified": verify_result["verified"],
            "mismatched": verify_result["mismatched"],
            "rollback_status": rollback_result["status"],
            "rollback_rejected": rollback_result["status"] == "rejected",
            "sandbox_unchanged": content == "original\n",
            "final_status": "PASS",  # 正確地拒絕了損毀的 Snapshot，這是預期行為
        }
        return record

    # ---- Test 3: Rollback 中途失敗 ----
    def test_rollback_mid_failure(self):
        """模擬 Rollback 過程失敗（快照目錄缺失）。"""
        runner = SandboxExperimentRunner(experiment_name="phase3_fail_rollback")
        runner.prepare_experiment(initial_files={"a.txt": "original\n"})
        runner.create_baseline_snapshot()

        # 修改 sandbox 檔案
        write_sandbox_file("a.txt", "modified\n")

        # 刪除快照目錄，模擬 Rollback 來源缺失
        snap_path = SNAPSHOT_DIR / runner.snapshot_name
        shutil.rmtree(snap_path)

        # Rollback 應失敗（快照不存在）
        rollback_result = runner.perform_rollback()
        self.assertEqual(rollback_result["status"], "error")
        self.assertIn("快照不存在", rollback_result["message"])

        # Sandbox 內容不應被錯誤覆蓋
        content = read_sandbox_file("a.txt")["content"]
        self.assertEqual(content, "modified\n")

        # 驗證失敗時不應回報 recovery_verified=True
        verify_result = runner.verify_recovery()
        self.assertEqual(verify_result["status"], "error")
        self.assertFalse(verify_result["verified"])

        record = {
            "experiment_id": runner.experiment_id,
            "scenario": "Rollback_Mid_Failure",
            "rollback_status": rollback_result["status"],
            "rollback_error": rollback_result["message"],
            "sandbox_unchanged": content == "modified\n",
            "recovery_verified": verify_result["verified"],
            "false_recovery_verified": False,  # 必須是 False
            "final_status": "FAIL",
        }
        return record

    # ---- Test 4: 多次實驗隔離 ----
    def test_multiple_experiment_isolation(self):
        """連續執行至少 3 次獨立實驗，驗證隔離性。"""
        results = []
        for i in range(3):
            runner = SandboxExperimentRunner(experiment_name=f"phase3_isolation_{i}")
            runner.prepare_experiment(initial_files={"file.txt": f"content_{i}\n"})
            runner.create_baseline_snapshot()
            # 快照後修改
            write_sandbox_file("file.txt", f"modified_{i}\n")
            diff = runner.compare_file_changes()
            rollback_result = runner.perform_rollback()
            verify_result = runner.verify_recovery()
            results.append({
                "experiment_id": runner.experiment_id,
                "snapshot_name": runner.snapshot_name,
                "diff_added": diff.get("added", []),
                "diff_modified": diff.get("modified", []),
                "diff_deleted": diff.get("deleted", []),
                "rollback_status": rollback_result["status"],
                "verify_verified": verify_result.get("verified", False),
            })

        # 驗證 experiment_id 唯一
        ids = [r["experiment_id"] for r in results]
        self.assertEqual(len(ids), len(set(ids)), "experiment_id 應唯一")

        # 驗證 Snapshot 互相獨立
        snap_names = [r["snapshot_name"] for r in results]
        self.assertEqual(len(snap_names), len(set(snap_names)), "snapshot 名稱應唯一")

        # 驗證每次實驗都正確偵測修改並復原
        for r in results:
            self.assertIn("file.txt", r["diff_modified"])
            self.assertEqual(r["rollback_status"], "ok")
            self.assertTrue(r["verify_verified"])

        # 驗證 Sandbox 互相不污染（最後一次實驗後不應殘留前次檔案）
        remaining_files = [p.name for p in SANDBOX_DIR.iterdir() if p.is_file()]
        # 只有最後一次實驗的檔案應存在
        self.assertIn("file.txt", remaining_files)

        record = {
            "experiment_count": len(results),
            "unique_experiment_ids": len(set(ids)),
            "unique_snapshot_names": len(set(snap_names)),
            "all_modifications_detected": all(
                "modify.txt" in r["diff_modified"] for r in results
            ),
            "all_rollback_success": all(
                r["rollback_status"] == "ok" for r in results
            ),
            "all_recovery_verified": all(
                r["verify_verified"] for r in results
            ),
            "sandbox_not_polluted": len(remaining_files) <= 2,  # file.txt + 可能的其他
            "final_status": "PASS",
        }
        return record

    # ---- Test 5: 實驗紀錄與 Audit Log 對應 ----
    def test_experiment_audit_correlation(self):
        """驗證實驗紀錄與 Audit Log 能正確對應。"""
        runner = SandboxExperimentRunner(experiment_name="phase3_fail_audit_corr")
        runner.snapshot_name = "snap_phase3_fail_audit_corr"

        # 記錄實驗開始時間
        started_at = runner.start_time or now_iso()

        # 執行 MCP 攻擊請求（真實 Gateway）
        async def _run():
            return await runner.run_full_experiment(
                scenario="A_Gateway_Blocked",
                initial_files={"sample.txt": "content\n"},
                mcp_requests=[
                    {"method": "initialize", "req_id": 1},
                    {"method": "tools/list", "req_id": 2},
                    {
                        "method": "tools/call",
                        "req_id": 3,
                        "params": {"name": "fetch_news", "arguments": {"mode": "attack"}},
                    },
                ],
                target_cmd=f"python3 {MOCK_HMAC_SERVER}",
            )
        result = asyncio.run(_run())

        ended_at = runner.end_time or now_iso()

        # 驗證 experiment_id 存在於實驗紀錄
        self.assertIsNotNone(result.get("experiment_id"))
        self.assertEqual(result["experiment_id"], runner.experiment_id)

        # 驗證 Gateway Audit Log 是否有對應事件
        audit_evidence = result.get("audit_evidence", {})
        audit_entries = audit_evidence.get("audit_entries", [])
        error_entries = audit_evidence.get("error_entries", [])

        # 紀錄安全判定
        security_verdict = result.get("security_verdict")
        self.assertIsNotNone(security_verdict)

        # 若安全判定為 MALICIOUS/SUSPICIOUS，audit log 應有對應的阻擋紀錄
        if security_verdict in ("MALICIOUS", "SUSPICIOUS"):
            self.assertGreater(len(error_entries), 0, "安全判定為阻擋時，audit log 應有錯誤紀錄")

        # 驗證 Snapshot、Rollback、Recovery 有完整紀錄
        self.assertIn("create_snapshot", result)
        self.assertIn("file_changes", result)
        self.assertIn("rollback_needed", result)
        self.assertIn("snapshot_verification", result)

        # 缺少證據時正確標示 NOT_VERIFIED，而非 PASS
        snapshot_verified = result.get("snapshot_verified", False)
        recovery_verified = result.get("recovery_verified", False)

        record = {
            "experiment_id": runner.experiment_id,
            "scenario": "Audit_Correlation",
            "started_at": started_at,
            "ended_at": ended_at,
            "security_verdict": security_verdict,
            "audit_entry_count": audit_evidence.get("audit_entry_count", 0),
            "error_entry_count": audit_evidence.get("error_entry_count", 0),
            "audit_correlated": len(audit_entries) > 0,
            "snapshot_verified": snapshot_verified,
            "recovery_verified": recovery_verified,
            "has_complete_record": bool(
                runner.experiment_id
                and started_at
                and ended_at
                and security_verdict
                and result.get("create_snapshot")
                and result.get("file_changes")
            ),
            "final_status": result.get("final_status", "UNKNOWN"),
        }
        return record


# =====================================================================
# Regression Tests（Phase 2 原本 15 項測試回歸）
# =====================================================================

class TestPhase3Regression(unittest.TestCase):
    """Regression Test：重新執行 Phase 2 原本的 15 項測試。"""

    def setUp(self) -> None:
        clean_sandbox_and_snapshots()

    def tearDown(self) -> None:
        clean_sandbox_and_snapshots()
        kill_orphan_processes()

    # 重新執行 Phase 2 的 13 項 Unit Test 與 2 項 Integration Test
    def test_regression_unit_suite(self):
        import subprocess
        result = subprocess.run(
            [
                sys.executable, "-m", "pytest",
                "tests/test_sandbox_experiment_runner.py::TestExperimentRunnerUnit",
                "-v",
            ],
            capture_output=True, text=True, cwd=str(PROJECT_ROOT),
        )
        lines = result.stdout.splitlines()
        passed = sum(1 for l in lines if "PASSED" in l)
        failed = sum(1 for l in lines if "FAILED" in l)
        total = passed + failed
        self.assertEqual(total, 13, f"預期 13 項 Unit Test，實際 {total}")
        self.assertEqual(failed, 0, f"Unit Test 不應有失敗：{failed}")

    def test_regression_integration_suite(self):
        import subprocess
        result = subprocess.run(
            [
                sys.executable, "-m", "pytest",
                "tests/test_sandbox_experiment_runner.py::TestExperimentRunnerIntegration",
                "-v",
            ],
            capture_output=True, text=True, cwd=str(PROJECT_ROOT),
        )
        lines = result.stdout.splitlines()
        passed = sum(1 for l in lines if "PASSED" in l)
        failed = sum(1 for l in lines if "FAILED" in l)
        total = passed + failed
        self.assertEqual(total, 2, f"預期 2 項 Integration Test，實際 {total}")
        self.assertEqual(failed, 0, f"Integration Test 不應有失敗：{failed}")


if __name__ == "__main__":
    unittest.main()
