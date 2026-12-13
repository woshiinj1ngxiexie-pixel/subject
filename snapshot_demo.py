#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Snapshot / Rollback 模組 Demo（含 SHA-256 完整性驗證與差異比較）
===================================================================

演示流程：
1. 在 sandbox/ 建立/確認檔案
2. 為 sandbox/ 建立快照（存至 .snapshots/，含 SHA-256 manifest）
3. 驗證快照完整性（應成功）
4. 比較 sandbox 與快照（無差異）
5. 修改 sandbox/ 中的檔案
6. 比較差異（應偵測到 modified）
7. 竄改快照備份檔案，驗證應失敗
8. 驗證失敗時 rollback 應被拒絕
9. 恢復 sandbox，從快照還原（驗證通過後）
10. 讀取還原後內容（應與步驟 1 相同）
11. 還原後再次驗證快照（應成功）
12. 列出所有快照

此 Demo 僅操作 sandbox/ 與 .snapshots/，不修改 proxy_stdio.py
或任何正式安全模組，亦不影響 Stage 13.2.3 的 EOF 修復工作。
"""

from __future__ import annotations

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

SNAPSHOT_NAME = "demo_snapshot_001"


def main() -> None:
    print("=== Snapshot / Rollback Demo 開始 ===\n")

    # 步驟 1：建立 sandbox 檔案（初始內容）
    print("[步驟 1] 建立 sandbox 檔案（初始內容）")
    result = write_sandbox_file("sample.txt", "初始內容：這是 Snapshot Demo 的範例檔案。\n")
    print(f"  結果：{result['status']} - {result.get('message')}")
    content_before = read_sandbox_file("sample.txt")["content"]
    print(f"  初始內容：{content_before.strip()}\n")

    # 步驟 2：建立快照（含 SHA-256 manifest）
    print(f"[步驟 2] 建立快照 '{SNAPSHOT_NAME}'（儲存至 .snapshots/，含 SHA-256 manifest）")
    snap_result = create_snapshot(SNAPSHOT_NAME, "sandbox")
    print(f"  結果：{snap_result['status']} - {snap_result.get('message')}")
    print(f"  快照路徑：{snap_result.get('snapshot_path')}\n")

    # 步驟 3：驗證快照完整性（應成功）
    print(f"[步驟 3] 驗證快照完整性 '{SNAPSHOT_NAME}'")
    verify_result = verify_snapshot(SNAPSHOT_NAME)
    print(f"  結果：{verify_result['status']} - verified={verify_result.get('verified')}")
    print(f"  訊息：{verify_result.get('message')}\n")

    # 步驟 4：比較 sandbox 與快照（無差異）
    print(f"[步驟 4] 比較 sandbox 與快照 '{SNAPSHOT_NAME}'")
    cmp_result = compare_snapshot(SNAPSHOT_NAME)
    print(f"  結果：{cmp_result['status']}")
    print(f"  added={cmp_result.get('added')}, deleted={cmp_result.get('deleted')}")
    print(f"  modified={cmp_result.get('modified')}, unchanged={cmp_result.get('unchanged')}\n")

    # 步驟 5：修改 sandbox 檔案
    print("[步驟 5] 修改 sandbox/sample.txt（模擬實驗變更）")
    result = write_sandbox_file(
        "sample.txt",
        "已修改內容：這是在建立快照之後、還原之前的變更。\n",
    )
    print(f"  結果：{result['status']} - {result.get('message')}")
    content_modified = read_sandbox_file("sample.txt")["content"]
    print(f"  修改後內容：{content_modified.strip()}\n")

    # 步驟 6：比較差異（應偵測到 modified）
    print(f"[步驟 6] 比較差異（修改後）'{SNAPSHOT_NAME}'")
    cmp_result2 = compare_snapshot(SNAPSHOT_NAME)
    print(f"  結果：{cmp_result2['status']}")
    print(f"  added={cmp_result2.get('added')}, deleted={cmp_result2.get('deleted')}")
    print(f"  modified={cmp_result2.get('modified')}, unchanged={cmp_result2.get('unchanged')}\n")

    # 步驟 7：竄改快照備份檔案，驗證應失敗
    print(f"[步驟 7] 竄改快照備份檔案，驗證應失敗 '{SNAPSHOT_NAME}'")
    from pathlib import Path

    tampered_file = Path("/home/codespace/mcp-security-proxy/.snapshots") / SNAPSHOT_NAME / "sample.txt"
    tampered_file.write_text("竄改內容：這不應該被還原。\n", encoding="utf-8")
    verify_tampered = verify_snapshot(SNAPSHOT_NAME)
    print(f"  結果：{verify_tampered['status']} - verified={verify_tampered.get('verified')}")
    print(f"  mismatched={verify_tampered.get('mismatched')}\n")

    # 步驟 8：驗證失敗時 rollback 應被拒絕
    print(f"[步驟 8] 驗證失敗時 rollback 應被拒絕 '{SNAPSHOT_NAME}'")
    roll_reject = rollback_sandbox(SNAPSHOT_NAME)
    print(f"  結果：{roll_reject['status']} - {roll_reject.get('message')}")
    content_after_reject = read_sandbox_file("sample.txt")["content"]
    print(f"  sandbox 內容未變：{content_after_reject.strip()}\n")

    # 步驟 9：恢復快照備份檔案，從快照還原（驗證通過後）
    print(f"[步驟 9] 恢復快照備份檔案，從快照還原 '{SNAPSHOT_NAME}'")
    tampered_file.write_text(content_before, encoding="utf-8")
    verify_restored = verify_snapshot(SNAPSHOT_NAME)
    print(f"  恢復後驗證：{verify_restored['status']} - verified={verify_restored.get('verified')}")
    roll_result = rollback_sandbox(SNAPSHOT_NAME)
    print(f"  還原結果：{roll_result['status']} - {roll_result.get('message')}\n")

    # 步驟 10：讀取還原後內容
    print("[步驟 10] 讀取還原後的 sandbox/sample.txt")
    content_after = read_sandbox_file("sample.txt")["content"]
    print(f"  還原後內容：{content_after.strip()}\n")

    # 步驟 11：驗證還原結果與再次驗證快照
    print("[步驟 11] 驗證還原結果與再次驗證快照")
    if content_before == content_after:
        print("  驗證通過：還原後內容與初始內容一致。")
    else:
        print("  驗證失敗：還原後內容與初始內容不一致。")
        print(f"    初始：{content_before!r}")
        print(f"    還原後：{content_after!r}")
    verify_final = verify_snapshot(SNAPSHOT_NAME)
    print(f"  快照再次驗證：{verify_final['status']} - verified={verify_final.get('verified')}\n")

    # 步驟 12：列出快照
    print("[步驟 12] 列出所有快照")
    snapshots = list_snapshots()
    for s in snapshots:
        print(f"  - {s}")

    # 步驟 13：清理 Demo 快照
    print(f"\n[步驟 13] 刪除 Demo 快照 '{SNAPSHOT_NAME}'")
    del_result = delete_snapshot(SNAPSHOT_NAME)
    print(f"  結果：{del_result['status']} - {del_result.get('message')}")

    print("\n=== Snapshot / Rollback Demo 結束 ===")


if __name__ == "__main__":
    main()
