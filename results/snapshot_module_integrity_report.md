# Snapshot / Rollback 模組 — 第二階段功能補強 測試報告

執行時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/

---

## 一、補強內容摘要

在現有 `sandbox_snapshot.py` 上補強，未重新建立一套系統：

### 1. SHA-256 完整性驗證（verify_snapshot）
- 建立快照時，為每個檔案計算 SHA-256，保存至快照目錄下的 `manifest.json`。
- `verify_snapshot(name)` 重新計算每個檔案 SHA-256 與 manifest 比對。
- 檔案被修改 → 回傳 `status: failed`，列入 `mismatched`。
- 檔案被刪除 → 回傳 `status: failed`，列入 `missing`。
- `rollback()` 必須先執行 `verify_snapshot()`，驗證失敗時回傳 `status: rejected`，禁止還原。

### 2. 快照差異比較（compare_snapshot）
- 比較目前 `sandbox/` 與指定快照。
- 回傳：`added`（新增）、`deleted`（刪除）、`modified`（修改）、`unchanged`（不變）。

### 3. 安全補強
- 防路徑逃逸：`_resolve_safe()` 確保所有路徑不超出專案根目錄。
- 不跟隨符號連結：`_collect_files()` 與 `sandbox_files()` 忽略符號連結。
- `write_sandbox_file` / `read_sandbox_file` 皆經過路徑安全檢查。

---

## 二、更新檔案

| 檔案 | 說明 |
|------|------|
| `sandbox_snapshot.py` | 補強 SHA-256 驗證、差異比較、防路徑逃逸 |
| `tests/test_sandbox_snapshot.py` | 原 11 項 + 新增 7 項 = 共 18 項 |
| `snapshot_demo.py` | 演示完整性驗證、差異比較、驗證失敗拒絕還原 |
| `results/snapshot_module_integrity_report.md` | 本報告 |

未修改：`proxy_stdio.py`、`gateway_wrapper.py`、`semantic_guard.py`、`adaptive_rules_loader.py` 或任何正式安全模組。
未覆蓋：原本 11 項測試結果（皆保留並通過）。

---

## 三、測試結果

### 原本 11 項測試結果（全部通過）

| 測試案例 | 狀態 |
|----------|------|
| test_create_snapshot_ok | PASS |
| test_create_snapshot_duplicate_name_fails | PASS |
| test_create_snapshot_missing_source_fails | PASS |
| test_list_snapshots_empty | PASS |
| test_list_snapshots_multiple | PASS |
| test_rollback_restores_content | PASS |
| test_rollback_missing_snapshot_fails | PASS |
| test_delete_snapshot_ok | PASS |
| test_delete_missing_snapshot_fails | PASS |
| test_write_and_read_sandbox_file | PASS |
| test_read_missing_sandbox_file_fails | PASS |

### 新增測試結果（7 項，全部通過）

| 測試案例 | 狀態 | 說明 |
|----------|------|------|
| test_verify_snapshot_ok | PASS | 正常快照驗證成功 |
| test_verify_snapshot_modified_fails | PASS | 修改備份檔案後驗證失敗 |
| test_verify_snapshot_deleted_fails | PASS | 刪除備份檔案後驗證失敗 |
| test_rollback_rejected_when_verification_fails | PASS | 驗證失敗時 rollback 被拒絕 |
| test_compare_snapshot_no_diff | PASS | 正常差異比較（無差異） |
| test_compare_snapshot_with_diff | PASS | 新增/修改/刪除三種差異正確識別 |
| test_verify_after_rollback_ok | PASS | 還原後再次驗證成功 |

**總計：18 項測試，18 項通過，0 項失敗，成功率 100.0%**

---

## 四、回報問題

1. **原本 11 項測試結果：** 全部 PASS，未受補強影響。
2. **新增測試結果：** 全部 7 項 PASS。
3. **SHA-256 驗證是否成功：** 是。正常快照驗證通過；檔案被修改或刪除後驗證失敗，正確列入 mismatched / missing。
4. **被竄改的快照是否確實遭到拒絕還原：** 是。`rollback_sandbox()` 在驗證失敗時回傳 `status: rejected`，sandbox 內容不被改變。
5. **Demo 是否完整成功：** 是。13 個步驟全部成功，包括驗證通過、差異比較、竄改後驗證失敗、rollback 被拒絕、恢復後還原成功、再次驗證通過。

---

## 五、安全要求確認

| 要求 | 確認結果 |
|------|----------|
| 保留現有路徑限制 | 是，所有操作僅限 sandbox/ 與 .snapshots/ |
| 不允許 Sandbox 路徑逃逸 | 是，`_resolve_safe()` 檢查所有路徑 |
| 不跟隨 Symbolic Link 複製到 Sandbox 外 | 是，`_collect_files()` 忽略符號連結 |
| 還原前驗證快照 | 是，`rollback()` 必須先 `verify_snapshot()` |
| 不覆蓋其他專題檔案 | 是，僅新增/更新快照模組相關檔案 |
| 不修改 proxy_stdio.py 等正式安全模組 | 是，未動任何正式安全模組 |
| 不覆蓋原本 11 項測試結果 | 是，原 11 項保留並通過，新增 7 項另行保存 |

---

## 六、實際建立/更新的檔案路徑

```
/home/codespace/mcp-security-proxy/sandbox_snapshot.py
/home/codespace/mcp-security-proxy/tests/test_sandbox_snapshot.py
/home/codespace/mcp-security-proxy/snapshot_demo.py
/home/codespace/mcp-security-proxy/results/snapshot_module_integrity_report.md
```

---

## 七、結論

Snapshot / Rollback 模組第二階段功能補強已完成：
- SHA-256 完整性驗證（manifest.json）已加入，驗證失敗時 rollback 被拒絕。
- 快照差異比較（compare_snapshot）已加入，正確識別 added/deleted/modified/unchanged。
- 安全防護（防路徑逃逸、不跟隨符號連結）已加入。
- 全部 18 項測試通過，Demo 完整成功。
- 未修改任何正式安全模組，未影響 Stage 13.2.3 EOF 修復工作。

本階段完成後停止。
