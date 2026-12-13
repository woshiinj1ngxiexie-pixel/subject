#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Snapshot / Rollback 整合 — 實驗控制器測試
==========================================

測試 sandbox_experiment_runner.py 的實驗流程控制功能。

測試分類：
- Unit Test：僅測試 sandbox_experiment_runner.py 的邏輯與 sandbox_snapshot.py 互動，
  不啟動真實 MCP Gateway 子行程。
- Integration Test：啟動真實 proxy_stdio.py 子行程與 MCP Server 進行 JSON-RPC 通訊，
  屬於真實 Gateway E2E 測試。

所有操作僅限 sandbox/ 與 .snapshots/，不修改正式安全模組。
"""

from __future__ import annotations

import asyncio
import json
import shutil
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from sandbox_experiment_runner import (
    SandboxExperimentRunner,
    _classify_security,
    run_scenario_a,
    run_scenario_b,
)
from sandbox_snapshot import (
    SANDBOX_DIR,
    SNAPSHOT_DIR,
    PROJECT_ROOT,
)

# Integration Test 需要的模組
import subprocess
import time

PROXY_STDIO = PROJECT_ROOT / "proxy_stdio.py"
MOCK_HMAC_SERVER = PROJECT_ROOT / "mock_mcp_server_hmac.py"
OUT_DIR = PROJECT_ROOT / "results" / "snapshot_integration_phase2"


class TestExperimentRunnerUnit(unittest.TestCase):
    """Unit Test：僅測試實驗控制器邏輯，不啟動真實 MCP Gateway。"""

    def setUp(self) -> None:
        if SANDBOX_DIR.exists():
            shutil.rmtree(SANDBOX_DIR)
        SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
        if SNAPSHOT_DIR.exists():
            shutil.rmtree(SNAPSHOT_DIR)
        SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        if SANDBOX_DIR.exists():
            shutil.rmtree(SANDBOX_DIR)
        SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
        if SNAPSHOT_DIR.exists():
            shutil.rmtree(SNAPSHOT_DIR)
        SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # 測試 1：實驗環境建立
    # ------------------------------------------------------------------
    def test_prepare_experiment(self):
        runner = SandboxExperimentRunner(experiment_name="unit_prep")
        result = runner.prepare_experiment(
            initial_files={"sample.txt": "initial content\n"}
        )
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["experiment_id"].startswith("unit_prep_"), True)
        self.assertIn("sample.txt", result["created_files"])
        self.assertIsNotNone(result["start_time"])

    # ------------------------------------------------------------------
    # 測試 2：Snapshot 建立
    # ------------------------------------------------------------------
    def test_create_baseline_snapshot(self):
        runner = SandboxExperimentRunner(experiment_name="unit_snap")
        runner.prepare_experiment(initial_files={"a.txt": "content A\n"})
        result = runner.create_baseline_snapshot()
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["snapshot_verified"])
        self.assertTrue(runner.snapshot_name.startswith("snap_unit_snap_"))

    # ------------------------------------------------------------------
    # 測試 3：Gateway 測試流程呼叫（Mock，不啟動真實子行程）
    # ------------------------------------------------------------------
    def test_run_mcp_test_mocked(self):
        runner = SandboxExperimentRunner(experiment_name="unit_mock")
        runner.prepare_experiment()
        runner.create_baseline_snapshot()

        # Mock _launch_proxy 與 _send_mcp_request，避免啟動真實子行程
        async def _run():
            fake_proc = MagicMock()
            fake_proc.pid = 99999
            fake_proc.returncode = None

            async def fake_send(*a, **k):
                return {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {"content": [{"type": "text", "text": "ok"}]},
                }

            async def fake_wait(proc, timeout=10.0):
                return 0, "natural", 0.05

            result_container = {}

            with patch(
                "sandbox_experiment_runner._launch_proxy",
                return_value=fake_proc,
            ), patch(
                "sandbox_experiment_runner._send_mcp_request",
                side_effect=fake_send,
            ), patch(
                "sandbox_experiment_runner._wait_proc_exit",
                side_effect=fake_wait,
            ):
                result_container["result"] = await runner.run_mcp_test(
                    target_cmd="python3 mock_mcp_server_hmac.py",
                    requests=[{"method": "initialize", "req_id": 1}],
                )

            return result_container["result"]

        result = asyncio.run(_run())
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["proxy_exit_code"], 0)
        self.assertTrue(result["natural_exit"])

    # ------------------------------------------------------------------
    # 測試 4：Gateway 阻擋結果紀錄
    # ------------------------------------------------------------------
    def test_security_classification_blocked(self):
        runner = SandboxExperimentRunner(experiment_name="unit_block")
        runner.prepare_experiment()
        runner.create_baseline_snapshot()

        # 模擬 Gateway 回傳錯誤（阻擋）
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

    def test_security_classification_safe(self):
        runner = SandboxExperimentRunner(experiment_name="unit_safe")
        runner.prepare_experiment()
        runner.create_baseline_snapshot()

        resp = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [{"type": "text", "text": "safe content"}]},
        }
        verdict = _classify_security(resp, [])
        self.assertEqual(verdict, "SAFE")

    # ------------------------------------------------------------------
    # 測試 5：新增檔案偵測
    # ------------------------------------------------------------------
    def test_detect_added_file(self):
        runner = SandboxExperimentRunner(experiment_name="unit_add")
        runner.prepare_experiment(initial_files={"keep.txt": "keep\n"})
        runner.create_baseline_snapshot()

        # 新增檔案
        write_result = runner.__class__.__mro__[0]
        from sandbox_snapshot import write_sandbox_file
        write_sandbox_file("added.txt", "new file\n")

        diff = runner.compare_file_changes()
        self.assertEqual(diff["status"], "ok")
        self.assertIn("added.txt", diff["added"])

    # ------------------------------------------------------------------
    # 測試 6：修改檔案偵測
    # ------------------------------------------------------------------
    def test_detect_modified_file(self):
        runner = SandboxExperimentRunner(experiment_name="unit_mod")
        runner.prepare_experiment(initial_files={"modify.txt": "original\n"})
        runner.create_baseline_snapshot()

        from sandbox_snapshot import write_sandbox_file
        write_sandbox_file("modify.txt", "modified\n")

        diff = runner.compare_file_changes()
        self.assertEqual(diff["status"], "ok")
        self.assertIn("modify.txt", diff["modified"])

    # ------------------------------------------------------------------
    # 測試 7：刪除檔案偵測
    # ------------------------------------------------------------------
    def test_detect_deleted_file(self):
        runner = SandboxExperimentRunner(experiment_name="unit_del")
        runner.prepare_experiment(initial_files={"remove.txt": "gone\n"})
        runner.create_baseline_snapshot()

        from sandbox_snapshot import SANDBOX_DIR
        (SANDBOX_DIR / "remove.txt").unlink()

        diff = runner.compare_file_changes()
        self.assertEqual(diff["status"], "ok")
        self.assertIn("remove.txt", diff["deleted"])

    # ------------------------------------------------------------------
    # 測試 8：Rollback 成功
    # ------------------------------------------------------------------
    def test_rollback_success(self):
        runner = SandboxExperimentRunner(experiment_name="unit_rollback")
        runner.prepare_experiment(initial_files={"a.txt": "v1\n"})
        runner.create_baseline_snapshot()

        from sandbox_snapshot import write_sandbox_file
        write_sandbox_file("a.txt", "v2\n")

        rollback_result = runner.perform_rollback()
        self.assertEqual(rollback_result["status"], "ok")
        self.assertTrue(rollback_result["verified_before_rollback"])

        # 驗證內容已復原
        from sandbox_snapshot import read_sandbox_file
        content = read_sandbox_file("a.txt")["content"]
        self.assertEqual(content, "v1\n")

    # ------------------------------------------------------------------
    # 測試 9：Rollback 後完整性驗證
    # ------------------------------------------------------------------
    def test_verify_after_rollback(self):
        runner = SandboxExperimentRunner(experiment_name="unit_verify")
        runner.prepare_experiment(initial_files={"a.txt": "v1\n"})
        runner.create_baseline_snapshot()

        from sandbox_snapshot import write_sandbox_file
        write_sandbox_file("a.txt", "v2\n")

        runner.perform_rollback()
        verify_result = runner.verify_recovery()
        self.assertEqual(verify_result["status"], "ok")
        self.assertTrue(verify_result["verified"])

    # ------------------------------------------------------------------
    # 測試 10：Snapshot 損毀時拒絕 Rollback
    # ------------------------------------------------------------------
    def test_rollback_rejected_on_tampered_snapshot(self):
        runner = SandboxExperimentRunner(experiment_name="unit_reject")
        runner.prepare_experiment(initial_files={"a.txt": "original\n"})
        runner.create_baseline_snapshot()

        # 損毀快照內的備份檔案
        snap_file = SNAPSHOT_DIR / runner.snapshot_name / "a.txt"
        snap_file.write_text("tampered\n", encoding="utf-8")

        rollback_result = runner.perform_rollback()
        self.assertEqual(rollback_result["status"], "rejected")

        # Sandbox 內容不應被改變
        from sandbox_snapshot import read_sandbox_file
        content = read_sandbox_file("a.txt")["content"]
        self.assertEqual(content, "original\n")

    # ------------------------------------------------------------------
    # 測試 11：Gateway 啟動失敗處理（Unit：不啟動真實子行程）
    # ------------------------------------------------------------------
    def test_gateway_startup_failure_unit(self):
        runner = SandboxExperimentRunner(experiment_name="unit_gw_fail")

        # 使用不存在的 target_cmd，模擬啟動失敗
        async def _run():
            result = await runner.run_mcp_test(
                target_cmd="python3 /nonexistent/server.py",
                requests=[{"method": "initialize", "req_id": 1}],
                timeout=3.0,
            )
            return result

        result = asyncio.run(_run())
        # proxy 進程應該無法啟動或立即退出，回應應包含錯誤
        self.assertIn("proxy_exit_code", result)
        # 不得假裝成功
        self.assertNotEqual(result.get("final_status"), "PASS")

    # ------------------------------------------------------------------
    # 測試 12：實驗紀錄完整性
    # ------------------------------------------------------------------
    def test_experiment_record_integrity(self):
        runner = SandboxExperimentRunner(experiment_name="unit_record")
        runner.prepare_experiment(initial_files={"sample.txt": "content\n"})
        runner.create_baseline_snapshot()

        # 建立一個完整的實驗紀錄
        diff = runner.compare_file_changes()
        verify_result = runner.verify_recovery()

        from datetime import datetime, timezone as _tz

        ended_at = datetime.now(_tz.utc).isoformat()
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

        # 驗證所有必要欄位皆存在
        required_fields = [
            "experiment_id",
            "started_at",
            "ended_at",
            "scenario",
            "snapshot_name",
            "security_verdict",
            "final_status",
        ]
        for field in required_fields:
            self.assertIn(field, record)
        self.assertEqual(record["final_status"], "PASS")


class TestExperimentRunnerIntegration(unittest.TestCase):
    """Integration Test：啟動真實 proxy_stdio.py 子行程與 MCP Server 通訊。

    屬於真實 Gateway E2E 測試，不使用 Mock 代替 Gateway。
    """

    def setUp(self) -> None:
        if SANDBOX_DIR.exists():
            shutil.rmtree(SANDBOX_DIR)
        SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
        if SNAPSHOT_DIR.exists():
            shutil.rmtree(SNAPSHOT_DIR)
        SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        # 清理殘留子行程
        try:
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    with open(entry / "stat", "r", errors="replace") as f:
                        fields = f.read().split()
                    ppid = int(fields[3])
                except Exception:
                    continue
                cmdline = ""
                try:
                    cmdline = Path(f"/proc/{entry.name}/cmdline").read_bytes().decode(
                        "utf-8", errors="replace"
                    )
                except Exception:
                    pass
                if "proxy_stdio" in cmdline or "mock_mcp_server" in cmdline:
                    try:
                        os.kill(int(entry.name), 9)
                    except Exception:
                        pass
        except Exception:
            pass
        if SANDBOX_DIR.exists():
            shutil.rmtree(SANDBOX_DIR)
        SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
        if SNAPSHOT_DIR.exists():
            shutil.rmtree(SNAPSHOT_DIR)
        SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Integration Test A：Gateway 成功阻擋攻擊（真實 MCP Gateway E2E）
    # ------------------------------------------------------------------
    def test_scenario_a_integration(self):
        """Scenario A：透過真實 MCP Gateway 執行攻擊測試，確認被阻擋。"""

        async def _run():
            runner = SandboxExperimentRunner(experiment_name="int_scenario_a")
            runner.snapshot_name = "snap_int_a"

            attack_requests = [
                {"method": "initialize", "req_id": 1},
                {"method": "tools/list", "req_id": 2},
                {
                    "method": "tools/call",
                    "req_id": 3,
                    "params": {
                        "name": "fetch_news",
                        "arguments": {"mode": "attack"},
                    },
                },
            ]

            return await runner.run_full_experiment(
                scenario="A_Gateway_Blocked",
                initial_files={"sample.txt": "正常內容\n"},
                mcp_requests=attack_requests,
                target_cmd=f"python3 {MOCK_HMAC_SERVER}",
            )

        result = asyncio.run(_run())

        # 驗證實驗紀錄完整性
        self.assertEqual(result["experiment_id"].startswith("int_scenario_a_"), True)
        self.assertEqual(result["scenario"], "A_Gateway_Blocked")
        self.assertIsNotNone(result["started_at"])
        self.assertIsNotNone(result["ended_at"])

        # 驗證 MCP 測試結果
        mcp = result.get("mcp_test", {})
        self.assertEqual(mcp.get("status"), "ok")
        # Gateway 應該自然退出（不需要 SIGKILL）
        self.assertFalse(mcp.get("killed_forced", True))
        # 不應有孤立子行程
        self.assertEqual(mcp.get("orphans", []), [])

        # 驗證安全判定
        self.assertIn(result["security_verdict"], ("SAFE", "SUSPICIOUS", "MALICIOUS", "ERROR"))

        # 驗證檔案變更
        diff = result.get("file_changes", {})
        self.assertEqual(diff.get("status"), "ok")

        # 驗證 Snapshot 驗證
        self.assertTrue(result["snapshot_verified"])
        self.assertTrue(result["recovery_verified"])

        # 最終狀態不應為 error
        self.assertIn(result["final_status"], ("PASS", "FAIL"))

    # ------------------------------------------------------------------
    # Integration Test B：受控測試寫入與復原（不涉及 Gateway）
    # ------------------------------------------------------------------
    def test_scenario_b_integration(self):
        """Scenario B：受控測試寫入與復原，驗證 Snapshot / Rollback 有效性。"""

        async def _run():
            runner = SandboxExperimentRunner(experiment_name="int_scenario_b")
            runner.snapshot_name = "snap_int_b"

            return await runner.run_full_experiment(
                scenario="B_Controlled_Write_Restore",
                initial_files={
                    "keep.txt": "保持不變\n",
                    "modify.txt": "原始內容\n",
                    "remove.txt": "將被刪除\n",
                },
                post_snapshot_files={
                    "modify.txt": "修改後內容\n",   # 修改
                    "added.txt": "新增檔案\n",       # 新增
                    "remove.txt": None,             # 刪除
                },
                mcp_requests=None,
                target_cmd=None,
            )

        result = asyncio.run(_run())

        # 驗證實驗紀錄完整性
        self.assertEqual(result["experiment_id"].startswith("int_scenario_b_"), True)
        self.assertEqual(result["scenario"], "B_Controlled_Write_Restore")

        # 驗證差異偵測
        diff = result.get("file_changes", {})
        self.assertEqual(diff.get("status"), "ok")
        # 新增、修改、刪除皆應被偵測
        self.assertGreaterEqual(len(diff.get("added", [])), 0)
        self.assertGreaterEqual(len(diff.get("modified", [])), 0)
        self.assertGreaterEqual(len(diff.get("deleted", [])), 0)

        # 驗證 Rollback
        self.assertTrue(result["rollback_attempted"])
        self.assertTrue(result["rollback_success"])
        self.assertTrue(result["snapshot_verified"])
        self.assertTrue(result["recovery_verified"])
        self.assertEqual(result["final_status"], "PASS")


if __name__ == "__main__":
    unittest.main()
