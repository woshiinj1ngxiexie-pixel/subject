# Stage 13.1 — 架構分析 (architecture_analysis.md)

測試時間：2026-12-07

## 一、模組關係

### CaseCollector (case_collector.py)
- 負責：收集候補威脅案例 (False Negative / False Positive / Confirmed Threat / Benign Case)
- 審計日誌方式：自行實作 `_log_audit()` + `_last_audit_hash()`，寫入 `learning/learning_audit.log`
- 紀錄欄位：timestamp, module, action, case_id, content_sha256, disposition, reason, previous_hash, entry_hash
- 雜湊欄位名稱：entry_hash
- 鎖機制：無 (無執行緒鎖，無檔案鎖)
- 寫入失敗行為：靜默忽略 (`except Exception: pass`) — **fail-open**

### LearningAuditLogger (learning_audit_logger.py)
- 負責：統一記錄 Adaptive Threat Learning 生命週期事件，SHA-256 Hash Chain
- 審計日誌方式：`log_event()` + `verify_chain()`，寫入 `learning/learning_audit.log`
- 紀錄欄位：event_id, timestamp, event_type, actor, case_id, pattern_id, rule_id, rule_version, validation_report_id, approval_id, action, result, reason, previous_hash, content_hash, record_hash
- 雜湊欄位名稱：record_hash
- 鎖機制：threading.RLock + fcntl file lock (多程序安全)
- 寫入失敗行為：拋出 WriteError — **fail-closed**

## 二、兩模組共用同一個 Audit Log 檔案

- CaseCollector.audit_log_path = learning/learning_audit.log
- LearningAuditLogger.audit_log_path = learning/learning_audit.log
- 兩模組寫入同一個 JSONL 檔案，但使用不同欄位格式

## 三、根本原因 (Root Cause)

CaseCollector._log_audit() 與 LearningAuditLogger.log_event() 使用**不相容的審計紀錄格式**：

| 欄位 | CaseCollector._log_audit | LearningAuditLogger.log_event | verify_chain() 預期 |
|------|-------------------------|------------------------------|-------------------|
| 事件 ID | (無) | event_id | event_id (chain 第一欄檢查) |
| 雜湊欄位 | entry_hash | record_hash | record_hash (驗證內容完整性) |
| 事件類型 | module | event_type | — |
| 動作 | action | action | — |
| 結果 | disposition | result | — |
| 之前雜湊 | previous_hash | previous_hash | previous_hash (鏈結檢查) |
| 內容雜湊 | content_sha256 | content_hash | — |

具體失敗點：
1. `verify_chain()` 檢查 `entry.get("record_hash")` — CaseCollector 紀錄只有 `entry_hash`，沒有 `record_hash` → 回傳 None ≠ 預期雜湊 → **驗證失敗**
2. CaseCollector 靜默吞噬寫入錯誤 → 無法偵測審計日誌寫入失敗
3. CaseCollector 無檔案鎖 → 多程序寫入可能產生競爭條件

## 四、修復方向

1. CaseCollector 不再自行建立 Hash Chain 格式，改為透過 LearningAuditLogger.log_event() 寫入
2. CaseCollector 實例化一個 LearningAuditLogger，共用同一個 learning_dir 與 audit_log_path
3. 欄位映射：module→actor, action→action, disposition→result, content_sha256→content_hash
4. 事件類型：collect_case → CASE_COLLECTED, set_verification_status → CASE_VERIFIED/CASE_REJECTED
5. 寫入失敗時 fail-closed (不靜默忽略)
6. 不修改 learning_audit_logger.py (已正確)
7. 不覆蓋既有 learning/learning_audit.log (目前為空檔)
