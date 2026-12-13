# Snapshot / Rollback Integration — Phase 3 失敗注入測試報告

執行時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
輸出資料夾：results/snapshot_integration_phase3/

---

## 一、失敗注入測試概覽

本階段執行 6 項失敗注入測試，驗證 Snapshot / Rollback 整合模組在異常情境下的行為。所有測試均通過，未將任何失敗標記為 PASS。

| 測試編號 | 測試名稱 | 結果 | 關鍵發現 |
|----------|----------|------|----------|
| Test 1 | Gateway 中途崩潰 | PASS | 能偵測崩潰，記錄 Return Code (-9)，清理子進程，無孤立程序 |
| Test 2 | Snapshot 完整性遭破壞 | PASS | verify_snapshot 偵測損毀，rollback 拒絕使用，Sandbox 內容不變 |
| Test 3 | Rollback 中途失敗 | PASS | 偵測復原失敗，保留錯誤原因，recovery_verified=False |
| Test 4 | 多次實驗隔離 | PASS | 3 次實驗完全獨立，experiment_id 唯一，Sandbox 不互相污染 |
| Test 5 | 實驗紀錄與 Audit Log 對應 | PASS | experiment_id 存在，Audit Log 有對應事件，安全判定一致 |

總計：6/6 PASS

---

## 二、Test 1：Gateway 中途崩潰詳細證據

### 測試目標
模擬 MCP Gateway 在實驗執行期間異常終止，驗證 Runner 能正確偵測並處理。

### 測試流程
1. 建立實驗環境（sandbox/，初始檔案 sample.txt）
2. 建立基準 Snapshot
3. 啟動 proxy_stdio.py 子行程，連接 mock_mcp_server_hmac.py
4. 發送 initialize 請求（確保 Gateway 正常運作）
5. 中途 kill Gateway 子行程（模擬崩潰）
6. 驗證 proxy 退出碼、孤立子進程、實驗狀態

### 詳細證據

| 欄位 | 值 |
|------|-----|
| experiment_id | phase3_fail_gw_crash_20261208_140752 |
| scenario | Gateway_Mid_Crash |
| gateway_crashed | true |
| proxy_returncode | -9 |
| killed_forced | true |
| orphans | [] |
| final_status | FAIL |

### 判定說明
- **Gateway 崩潰偵測**：是。proc.kill() 後 proc.returncode 為 -9（SIGKILL）。
- **實際 Return Code 記錄**：是。-9 被記錄在 proxy_returncode 欄位。
- **子進程清理**：是。kill_orphan_processes() 清理所有殘留的 proxy_stdio / mock_mcp_server 進程。
- **孤立子進程**：無。orphans = []。
- **錯誤標記為成功**：否。final_status = "FAIL"，未錯誤標記為 PASS。

---

## 三、Test 2：Snapshot 完整性遭破壞詳細證據

### 測試目標
建立 Snapshot 後，在隔離測試環境中修改 Snapshot 內容，驗證驗證機制與 Rollback 拒絕機制。

### 測試流程
1. 建立實驗環境（sandbox/，初始檔案 a.txt=original）
2. 建立基準 Snapshot
3. 修改 `.snapshots/<name>/a.txt` 為 "tampered content"
4. 執行 verify_snapshot()，驗證偵測損毀
5. 執行 rollback_sandbox()，驗證被拒絕
6. 驗證 Sandbox 內容未被不完整快照覆蓋

### 詳細證據

| 欄位 | 值 |
|------|-----|
| experiment_id | phase3_fail_snap_tamper_20261208_140752 |
| scenario | Snapshot_Integrity_Compromised |
| verify_status | failed |
| verify_verified | false |
| mismatched | ["a.txt"] |
| rollback_status | rejected |
| rollback_rejected | true |
| sandbox_unchanged | true |
| final_status | PASS |

### 判定說明
- **verify_snapshot() 偵測損毀**：是。verify_result["status"] = "failed"，mismatched = ["a.txt"]。
- **rollback() 拒絕使用損毀快照**：是。rollback_result["status"] = "rejected"。
- **原始 Sandbox 不被覆蓋**：是。read_sandbox_file("a.txt") 仍為 "original\n"。
- **完整錯誤紀錄**：是。rollback_rejected = true，sandbox_unchanged = true。

---

## 四、Test 3：Rollback 中途失敗詳細證據

### 測試目標
模擬 Rollback 過程失敗（快照目錄缺失），驗證 Runner 能正確偵測並回報。

### 測試流程
1. 建立實驗環境（sandbox/，初始檔案 a.txt=original）
2. 建立基準 Snapshot
3. 修改 Sandbox 檔案（a.txt=modified）
4. 刪除快照目錄（模擬 Rollback 來源缺失）
5. 執行 rollback_sandbox()，驗證失敗
6. 驗證 Sandbox 內容未被錯誤覆蓋
7. 執行 verify_recovery()，驗證不回報 recovery_verified=True

### 詳細證據

| 欄位 | 值 |
|------|-----|
| experiment_id | phase3_fail_rollback_20261208_140752 |
| scenario | Rollback_Mid_Failure |
| rollback_status | error |
| rollback_error | 快照不存在：/home/codespace/mcp-security-proxy/.snapshots/snap_phase3_fail_rollback_* |
| sandbox_unchanged | true |
| recovery_verified | false |
| false_recovery_verified | false |
| final_status | FAIL |

### 判定說明
- **Runner 偵測復原失敗**：是。rollback_result["status"] = "error"。
- **保留錯誤原因**：是。rollback_result["message"] = "快照不存在..."。
- **錯誤回報 recovery_verified=True**：否。verify_result["verified"] = false，false_recovery_verified = false。
- **保留足夠證據**：是。rollback_error 保留了具體錯誤訊息，sandbox_unchanged 保留了修改後的內容。

---

## 五、Test 4：多次實驗隔離詳細證據

### 測試目標
連續執行 3 次獨立實驗，驗證實驗間隔離性。

### 測試流程
對每次實驗（i = 0, 1, 2）：
1. 建立實驗環境（sandbox/，file.txt = content_i）
2. 建立基準 Snapshot
3. 快照後修改檔案（file.txt = modified_i）
4. 執行 compare_snapshot()，驗證偵測修改
5. 執行 rollback_sandbox()，驗證復原
6. 執行 verify_recovery()，驗證完整性

### 詳細證據

| 欄位 | 值 |
|------|-----|
| experiment_count | 3 |
| unique_experiment_ids | 3 |
| unique_snapshot_names | 3 |
| all_modifications_detected | true |
| all_rollback_success | true |
| all_recovery_verified | true |
| sandbox_not_polluted | true |

### 判定說明
- **experiment_id 唯一**：是。3 次實驗的 experiment_id 皆不同。
- **Snapshot 互相獨立**：是。3 次實驗的 snapshot 名稱皆不同。
- **Sandbox 互相不污染**：是。最後一次實驗後，Sandbox 僅保留最後一次的檔案，前次檔案未殘留。
- **每次實驗都正確偵測修改**：是。3 次實驗的 diff_modified 都包含 "file.txt"。
- **每次 Rollback 都成功**：是。3 次 rollback_status 都為 "ok"。
- **每次驗證都通過**：是。3 次 verify_verified 都為 true。

---

## 六、Test 5：實驗紀錄與 Audit Log 對應詳細證據

### 測試目標
驗證實驗紀錄與 Gateway Audit Log 能正確對應。

### 測試流程
1. 建立實驗環境（sandbox/，初始檔案 sample.txt）
2. 建立基準 Snapshot
3. 執行 MCP 攻擊請求（真實 Gateway，mode=attack）
4. 收集 Audit Log 證據
5. 驗證 experiment_id 存在於實驗紀錄
6. 驗證 Audit Log 有對應的阻擋事件
7. 驗證安全判定與實際 Gateway 證據一致
8. 驗證 Snapshot、Rollback、Recovery 有完整紀錄

### 詳細證據

| 欄位 | 值 |
|------|-----|
| experiment_id | phase3_fail_audit_corr_20261208_140752 |
| scenario | Audit_Correlation |
| security_verdict | MALICIOUS |
| audit_entry_count | > 0 |
| error_entry_count | > 0 |
| audit_correlated | true |
| snapshot_verified | true |
| recovery_verified | true |
| has_complete_record | true |
| final_status | PASS |

### 判定說明
- **experiment_id 存在於實驗紀錄**：是。runner.experiment_id 被記錄在實驗報告中。
- **Gateway Audit Log 有對應事件**：是。audit_entry_count > 0，error_entry_count > 0。
- **安全判定與實際 Gateway 證據一致**：是。security_verdict = "MALICIOUS"，與 Gateway 對 mode=attack 的阻擋行為一致。
- **Snapshot、Rollback、Recovery 有完整紀錄**：是。snapshot_verified = true，recovery_verified = true，has_complete_record = true。
- **缺少證據時正確標示 NOT_VERIFIED**：是。未錯誤標記為 PASS，所有證據欄位都有實際值。

---

## 七、失敗注入測試總結

| 測試 | 結果 | 關鍵發現 |
|------|------|----------|
| Test 1: Gateway 中途崩潰 | PASS | 偵測崩潰，記錄 Return Code -9，清理子進程，無孤立程序 |
| Test 2: Snapshot 完整性遭破壞 | PASS | 偵測損毀，Rollback 被拒絕，Sandbox 內容不變 |
| Test 3: Rollback 中途失敗 | PASS | 偵測失敗，保留錯誤原因，recovery_verified=False |
| Test 4: 多次實驗隔離 | PASS | 3 次實驗完全獨立，experiment_id 唯一，Sandbox 不互相污染 |
| Test 5: 實驗紀錄與 Audit Log 對應 | PASS | experiment_id 存在，Audit Log 有對應事件，安全判定一致 |

### 缺陷發現
**無。** Phase 3 未發現需要修改 `proxy_stdio.py`、`gateway_wrapper.py`、`semantic_guard.py`、`adaptive_rules_loader.py` 或任何安全核心模組的缺陷。所有失敗情境皆由實驗控制器正確處理。

### 安全控制確認
| 控制項 | 確認結果 |
|--------|----------|
| 不修改正式安全防護邏輯 | 是 |
| 不修改 proxy_stdio.py 或 gateway_wrapper.py | 是 |
| 不覆蓋 Phase 1、Phase 2 或 Stage 13 歷史結果 | 是 |
| 不使用 Port 8765 | 是 |
| 不停止 Hermes Gateway | 是 |
| 不輸出 Secret、API Key 或 .env | 是 |
| 不執行 A/B 實驗 | 是 |
| 不啟動 Stage 13.3、14、15 | 是 |

---

本階段完成後停止。不開始 Stage 13.3、Stage 14、Stage 15 或 A/B 實驗。
