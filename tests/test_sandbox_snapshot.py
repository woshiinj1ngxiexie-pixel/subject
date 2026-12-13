#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Snapshot / Rollback 模組單元測試
================================

測試 sandbox_snapshot.py 的快照建立、還原、列表與刪除功能。
所有操作僅限 sandbox/ 與 .snapshots/，不修改正式安全模組，
亦不影響 Stage 13.2.3 的 EOF 修復工作。
"""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from sandbox_snapshot import (
    SANDBOX_DIR,
    SNAPSHOT_DIR,
    compare_snapshot,
    create_snapshot,
    delete_snapshot,
    list_snapshots,
    read_sandbox_file,
    rollback_sandbox,
    snapshot_exists,
    verify_snapshot,
    write_sandbox_file,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class TestSandboxSnapshot(unittest.TestCase):
    """Snapshot / Rollback 模組測試。"""

    def setUp(self) -> None:
        """每個測試前清理 sandbox 與 .snapshots，確保乾淨狀態。"""
        if SANDBOX_DIR.exists():
            shutil.rmtree(SANDBOX_DIR)
        SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
        if SNAPSHOT_DIR.exists():
            shutil.rmtree(SNAPSHOT_DIR)
        SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        """每個測試後清理，避免殘留影響其他測試。"""
        if SANDBOX_DIR.exists():
            shutil.rmtree(SANDBOX_DIR)
        SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
        if SNAPSHOT_DIR.exists():
            shutil.rmtree(SNAPSHOT_DIR)
        SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # 建立快照
    # ------------------------------------------------------------------
    def test_create_snapshot_ok(self):
        """建立 sandbox 快照應成功。"""
        write_sandbox_file("sample.txt", "initial content\n")
        result = create_snapshot("snap_001", "sandbox")
        self.assertEqual(result["status"], "ok")
        self.assertTrue(snapshot_exists("snap_001"))
        self.assertIn("snap_001", list_snapshots())

    def test_create_snapshot_duplicate_name_fails(self):
        """重複名稱建立快照應失敗。"""
        write_sandbox_file("sample.txt", "initial content\n")
        create_snapshot("snap_dup", "sandbox")
        result = create_snapshot("snap_dup", "sandbox")
        self.assertEqual(result["status"], "error")
        self.assertIn("已存在", result["message"])

    def test_create_snapshot_missing_source_fails(self):
        """來源不存在時建立快照應失敗。"""
        result = create_snapshot("snap_missing", "nonexistent_dir")
        self.assertEqual(result["status"], "error")

    # ------------------------------------------------------------------
    # 列出快照
    # ------------------------------------------------------------------
    def test_list_snapshots_empty(self):
        """無快照時列表應為空。"""
        self.assertEqual(list_snapshots(), [])

    def test_list_snapshots_multiple(self):
        """多個快照皆應列出。"""
        write_sandbox_file("sample.txt", "content\n")
        create_snapshot("snap_a", "sandbox")
        create_snapshot("snap_b", "sandbox")
        snapshots = list_snapshots()
        self.assertIn("snap_a", snapshots)
        self.assertIn("snap_b", snapshots)

    # ------------------------------------------------------------------
    # 還原
    # ------------------------------------------------------------------
    def test_rollback_restores_content(self):
        """還原應將 sandbox 檔案恢復為快照時的內容。"""
        write_sandbox_file("sample.txt", "original content\n")
        create_snapshot("snap_rollback", "sandbox")

        # 修改 sandbox 檔案
        write_sandbox_file("sample.txt", "modified content\n")
        self.assertEqual(read_sandbox_file("sample.txt")["content"], "modified content\n")

        # 還原
        result = rollback_snapshot("snap_rollback")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(read_sandbox_file("sample.txt")["content"], "original content\n")

    def test_rollback_missing_snapshot_fails(self):
        """還原不存在的快照應失敗。"""
        result = rollback_snapshot("no_such_snapshot")
        self.assertEqual(result["status"], "error")

    # ------------------------------------------------------------------
    # 刪除快照
    # ------------------------------------------------------------------
    def test_delete_snapshot_ok(self):
        """刪除快照應成功。"""
        write_sandbox_file("sample.txt", "content\n")
        create_snapshot("snap_del", "sandbox")
        self.assertTrue(snapshot_exists("snap_del"))
        result = delete_snapshot("snap_del")
        self.assertEqual(result["status"], "ok")
        self.assertFalse(snapshot_exists("snap_del"))

    def test_delete_missing_snapshot_fails(self):
        """刪除不存在的快照應失敗。"""
        result = delete_snapshot("no_such_snapshot")
        self.assertEqual(result["status"], "error")

    # ------------------------------------------------------------------
    # sandbox 檔案寫入與讀取
    # ------------------------------------------------------------------
    def test_write_and_read_sandbox_file(self):
        """在 sandbox 寫入並讀取應一致。"""
        result = write_sandbox_file("demo.txt", "hello snapshot\n")
        self.assertEqual(result["status"], "ok")
        data = read_sandbox_file("demo.txt")
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["content"], "hello snapshot\n")

    def test_read_missing_sandbox_file_fails(self):
        """讀取不存在的 sandbox 檔案應失敗。"""
        data = read_sandbox_file("does_not_exist.txt")
        self.assertEqual(data["status"], "error")


def rollback_snapshot(name: str):
    """小封裝，供測試呼叫 rollback_sandbox。"""
    return rollback_sandbox(name)


class TestSnapshotIntegrity(unittest.TestCase):
    """SHA-256 完整性驗證與差異比較新增測試（7 項）。"""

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
    # 新增測試 1：正常快照驗證成功
    # ------------------------------------------------------------------
    def test_verify_snapshot_ok(self):
        """正常快照驗證應成功。"""
        write_sandbox_file("a.txt", "content A\n")
        write_sandbox_file("b.txt", "content B\n")
        create_snapshot("snap_ok", "sandbox")
        result = verify_snapshot("snap_ok")
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["verified"])
        self.assertEqual(result["mismatched"], [])
        self.assertEqual(result["missing"], [])

    # ------------------------------------------------------------------
    # 新增測試 2：修改備份檔案後驗證失敗
    # ------------------------------------------------------------------
    def test_verify_snapshot_modified_fails(self):
        """竄改快照內的備份檔案後驗證應失敗。"""
        write_sandbox_file("a.txt", "original\n")
        create_snapshot("snap_mod", "sandbox")
        snap_file = SNAPSHOT_DIR / "snap_mod" / "a.txt"
        snap_file.write_text("tampered\n", encoding="utf-8")
        result = verify_snapshot("snap_mod")
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["verified"])
        self.assertIn("a.txt", result["mismatched"])

    # ------------------------------------------------------------------
    # 新增測試 3：刪除備份檔案後驗證失敗
    # ------------------------------------------------------------------
    def test_verify_snapshot_deleted_fails(self):
        """刪除快照內的備份檔案後驗證應失敗。"""
        write_sandbox_file("a.txt", "original\n")
        write_sandbox_file("b.txt", "kept\n")
        create_snapshot("snap_del", "sandbox")
        snap_file = SNAPSHOT_DIR / "snap_del" / "a.txt"
        snap_file.unlink()
        result = verify_snapshot("snap_del")
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["verified"])
        self.assertIn("a.txt", result["missing"])

    # ------------------------------------------------------------------
    # 新增測試 4：驗證失敗時 rollback 必須拒絕執行
    # ------------------------------------------------------------------
    def test_rollback_rejected_when_verification_fails(self):
        """驗證失敗時 rollback 必須拒絕，且 sandbox 內容不變。"""
        write_sandbox_file("a.txt", "original\n")
        create_snapshot("snap_reject", "sandbox")
        # 竄改快照
        (SNAPSHOT_DIR / "snap_reject" / "a.txt").write_text("tampered\n", encoding="utf-8")
        # 修改 sandbox，嘗試還原
        write_sandbox_file("a.txt", "changed\n")
        result = rollback_sandbox("snap_reject")
        self.assertEqual(result["status"], "rejected")
        # sandbox 內容不應被改變
        self.assertEqual(read_sandbox_file("a.txt")["content"], "changed\n")

    # ------------------------------------------------------------------
    # 新增測試 5：正常差異比較（無差異）
    # ------------------------------------------------------------------
    def test_compare_snapshot_no_diff(self):
        """無差異時 added/deleted/modified 皆為空。"""
        write_sandbox_file("a.txt", "same\n")
        create_snapshot("snap_cmp", "sandbox")
        result = compare_snapshot("snap_cmp")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["added"], [])
        self.assertEqual(result["deleted"], [])
        self.assertEqual(result["modified"], [])
        self.assertEqual(result["unchanged"], ["a.txt"])

    # ------------------------------------------------------------------
    # 新增測試 6：新增、修改、刪除三種差異都能正確識別
    # ------------------------------------------------------------------
    def test_compare_snapshot_with_diff(self):
        """新增、修改、刪除三種差異皆能正確識別。"""
        write_sandbox_file("keep.txt", "keep\n")
        write_sandbox_file("modify.txt", "before\n")
        write_sandbox_file("remove.txt", "gone\n")
        create_snapshot("snap_diff", "sandbox")

        write_sandbox_file("modify.txt", "after\n")
        (SANDBOX_DIR / "remove.txt").unlink()
        write_sandbox_file("added.txt", "new\n")

        result = compare_snapshot("snap_diff")
        self.assertEqual(result["status"], "ok")
        self.assertIn("added.txt", result["added"])
        self.assertIn("remove.txt", result["deleted"])
        self.assertIn("modify.txt", result["modified"])
        self.assertIn("keep.txt", result["unchanged"])
        self.assertEqual(result["counts"]["added"], 1)
        self.assertEqual(result["counts"]["deleted"], 1)
        self.assertEqual(result["counts"]["modified"], 1)
        self.assertEqual(result["counts"]["unchanged"], 1)

    # ------------------------------------------------------------------
    # 新增測試 7：還原後再次驗證成功
    # ------------------------------------------------------------------
    def test_verify_after_rollback_ok(self):
        """還原後再次驗證快照應成功。"""
        write_sandbox_file("a.txt", "version 1\n")
        create_snapshot("snap_ver", "sandbox")
        write_sandbox_file("a.txt", "version 2\n")
        roll_result = rollback_sandbox("snap_ver")
        self.assertEqual(roll_result["status"], "ok")
        verify_result = verify_snapshot("snap_ver")
        self.assertEqual(verify_result["status"], "ok")
        self.assertTrue(verify_result["verified"])


if __name__ == "__main__":
    unittest.main()
