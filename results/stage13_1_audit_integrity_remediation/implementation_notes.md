# Stage 13.1 — 實作說明 (implementation_notes.md)

測試時間：2026-12-07T07:27:00+00:00

## 修復摘要

修復 CaseCollector 與 LearningAuditLogger 的 Audit Hash Chain 格式不相容問題。

## 修改的檔案

### case_collector.py (已修改)

1. 新增匯入 `LearningAuditLogger` 與 `threading`
2. 新增模組層級寫入鎖 `_CASE_COLLECTOR_WRITE_LOCK` (threading.RLock)，跨 CaseCollector 實例序列化
3. 在 `__init__` 中實例化 `LearningAuditLogger`，共用 `learning_dir` 與 `audit_log_path`
4. 替換 `_log_audit()`：不再自行建立 Hash Chain 格式，改為委派給 `LearningAuditLogger.log_event()`
5. 移除 `_last_audit_hash()` 方法 (不再需要)
6. 將 `collect_case()` 的關鍵區段（索引讀取、重複檢查、案例寫入、索引寫入、審計日誌寫入）包入 `_CASE_COLLECTOR_WRITE_LOCK`，確保多執行緒原子性
7. `_write_index()` 與 `_write_case()` 使用模組層級鎖，防止 tmp 檔案競爭
8. 審計日誌寫入改為 fail-closed：LearningAuditLogger.log_event() 寫入失敗時拋出異常，不靜默忽略

### learning_audit_logger.py (未修改)

已正確實作 Hash Chain，無需變更。

## 測試架構

- 使用全新隔離測試目錄 (tempfile.mkdtemp)，不碰觸正式 learning/
- 測試項目 A-K 涵蓋：單筆寫入、Hash Chain 驗證、多筆連接、竄改偵測、刪除偵測、previous_hash 篡改偵測、格式錯誤拒絕、並發寫入、原有功能保留、Learning Pipeline 相容、舊日誌不變
- 回歸測試：Stage 10.2 (10/10 PASS)、Stage 10.8 (15/16 PASS，Test 16 與本次修復無關)

## 歷史紀錄保護

- 正式 `learning/learning_audit.log` 為空檔 (SHA-256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855)，未遭修改
- 正式 `learning/case_index.json` 為 `{}` (SHA-256: ca3d163bab055381827226140568f3bef7eaac187cebd76878e0b63e9e442356)，未遭修改
- 備份檔案：case_collector.py.bak.stage13_1, learning_audit_logger.py.bak.stage13_1
