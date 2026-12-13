# Stage 13.1 — 根本原因分析 (root_cause_analysis.md)

測試時間：2026-12-07

## 一、問題描述

Stage 13 類別 E 測試 E-E-9 (Audit Hash Chain 是否完整) 失敗：
- `LearningAuditLogger.verify_chain()` 回傳 `valid=False`
- 錯誤訊息：`第 1 筆 record_hash 不符（event_id=None）`
- `event_id=None` 表示 CaseCollector 寫入的紀錄沒有 `event_id` 欄位

## 二、根本原因

### 1. 紀錄欄位不相容

CaseCollector._log_audit() 寫入的 JSON 紀錄格式：
```json
{
  "timestamp": "...",
  "module": "case_collector",
  "action": "collect_case",
  "case_id": "...",
  "content_sha256": "...",
  "disposition": "...",
  "reason": "...",
  "previous_hash": "...",
  "entry_hash": "..."
}
```

LearningAuditLogger.verify_chain() 預期的格式：
```json
{
  "event_id": "...",
  "timestamp": "...",
  "event_type": "...",
  "actor": "...",
  "case_id": "...",
  "action": "...",
  "result": "...",
  "reason": "...",
  "previous_hash": "...",
  "content_hash": "...",
  "record_hash": "..."
}
```

差異：
- CaseCollector 使用 `entry_hash`，LearningAuditLogger 使用 `record_hash`
- CaseCollector 沒有 `event_id` 欄位
- CaseCollector 使用 `module` / `disposition`，LearningAuditLogger 使用 `actor` / `result`

### 2. verify_chain() 驗證邏輯

`verify_chain()` 對每筆紀錄執行兩項檢查：
1. `entry.get("previous_hash") == previous_hash` (鏈結檢查)
2. `entry.get("record_hash") == 計算出的雜湊` (內容完整性檢查)

對於 CaseCollector 寫入的紀錄：
- `entry.get("record_hash")` 回傳 `None` (欄位不存在)
- 計算出的雜湊是非空字串
- `None != 非空字串` → **驗證失敗**

### 3. 寫入失敗靜默忽略

CaseCollector._log_audit() 使用 `except Exception: pass`，寫入失敗時不拋出異常，不記錄錯誤，導致審計日誌可能缺失而不被察觉 (fail-open)。

### 4. 無並發保護

CaseCollector._log_audit() 沒有執行緒鎖或檔案鎖，多程序同時寫入同一個 `learning/learning_audit.log` 時可能產生競爭條件，導致 Hash Chain 斷鏈。

## 三、歷史紀錄狀態

- `learning/learning_audit.log`：空檔 (SHA-256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855)
- `learning/case_index.json`：`{}` (SHA-256: ca3d163bab055381827226140568f3bef7eaac187cebd76878e0b63e9e442356)
- 無歷史紀錄需要保護，檔案為空

## 四、修復方案

1. CaseCollector 透過 `LearningAuditLogger.log_event()` 寫入審計紀錄
2. CaseCollector 實例化 `LearningAuditLogger`，共用 `learning_dir` 與 `audit_log_path`
3. 欄位映射：module→actor, action→action, disposition→result, content_sha256→content_hash
4. 事件類型：collect_case → CASE_COLLECTED, set_verification_status → CASE_VERIFIED
5. 寫入失敗時 fail-closed (拋出異常，不靜默忽略)
6. 保留 CaseCollector 原有案例收集功能不變
7. 不修改 learning_audit_logger.py
8. 不覆蓋既有 learning/learning_audit.log
