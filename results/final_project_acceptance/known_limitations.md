# MCP Security Gateway — 已知限制

專案根目錄：/home/codespace/mcp-security-proxy/
更新時間：2026-12-08

---

## 一、尚未完成的項目

| 項目 | 說明 | 狀態 |
|------|------|------|
| Stage 13.3 | 尚未開始 | 未實作 |
| Stage 14 | 尚未開始 | 未實作 |
| Stage 15 | 尚未開始 | 未實作 |
| A/B 實驗 | 尚未執行 | 未實作 |
| MCP Document Server 多格式支援 (PDF, DOCX, PPTX, XLSX) | 程式碼存在但未在本階段測試 | 未驗證 |
| Adaptive Learning Pipeline 端對端測試 | 程式碼存在，Stage 11-12 有部分測試 | 部分驗證 |

---

## 二、未驗證的功能

| 功能 | 說明 | 原因 |
|------|------|------|
| PDF 文件伺服器 | my_mcp_server/server.py 存在，但未在本階段進行 E2E 測試 | 缺乏測試時間 |
| DOCX/PPTX/XLSX 文件伺服器 | 同上 | 缺乏測試時間 |
| CSV 文件伺服器 | ingestion/csv_parser.py 存在，但未進行 E2E 測試 | 缺乏測試時間 |
| Adaptive Learning Pipeline 端對端 | results/stage11_integration/ 有部分證據 | 未完成完整 E2E 驗證 |
| Human Approval 端口 8765 | gateway_wrapper.py 程式碼存在，但未在本階段測試 | 避免干擾運作中的 Gateway |

---

## 三、已知技術限制

| 限制 | 說明 | 影響 |
|------|------|------|
| Port 8765 未使用 | 人工核准端口未在本階段測試 | 無法驗證 Human Approval 流程 |
| Hermes Gateway (PID 2132) 持續運行 | 所有測試使用獨立的 proxy_stdio.py 子行程，未干擾現行 Gateway | 無法測試與現行 Gateway 的整合 |
| Port 8765 未佔用 | 確認未使用，但未進行實際連接測試 | Human Approval 功能未驗證 |
| Snapshot / Rollback 僅限於專案內 | sandbox/ 與 .snapshots/ 僅限於專案根目錄 | 無法處理專案外檔案 |
| 符號連結防護 | 快照與還原皆忽略符號連結 | 符號連結檔案不納入快照管理 |
| 資料庫依賴 | Adaptive Learning 可能需要特定資料庫設定 | 未在本階段完整驗證 |

---

## 四、不得宣稱已完成的事項

| 項目 | 說明 |
|------|------|
| A/B 實驗 | 未執行，禁止宣稱完成 |
| Stage 13.3、14、15 | 未開始，禁止宣稱完成 |
| MCP Document Server 多格式 E2E 測試 | 程式碼存在但未通過完整 E2E 測試 |
| Human Approval Port 8765 測試 | 未執行，禁止宣稱完成 |
| 所有 Stage 13.2 測試在修復前皆為 PASS | Stage 13.2 原始測試 A 的 exit_code=-9 (SIGKILL) 並非正常退出，Stage 13.2.5 已修為自然退出 (rc=0) |
| Phase 3 測試 23 項 | 實際測試數量為 21 項 (12 Unit + 2 Integration + 5 Failure Injection + 2 Regression)，Hermes 曾錯誤宣稱 23 項 (13+2+6+2) |

---

## 五、已知 Bug 與行為

| Bug / 行為 | 說明 | 緩解措施 |
|------------|------|----------|
| Stage 13.2 原始測試 A 的 proxy 退出碼為 -9 | Client EOF 後 Proxy 未關閉 Server stdin，無法自然退出 | Stage 13.2.5 已修復，proxy 自然退出 (rc=0) |
| Phase 3 pytest 可能遭 OOM SIGKILL | 記憶體限制導致 pytest 被 kill | 使用 phase3_gen.py 執行並根據輸出確認結果 |
| Phase 3 Hermes 統計誤差 | Hermes 宣稱 Unit Test: 13, Failure Injection: 6，實際為 12 和 5 | 以 pytest 輸出為準，Unit Test: 12, Failure Injection: 5, Total: 21 |

---

## 六、不得修改的正式程式

| 檔案 | 說明 |
|------|------|
| proxy_stdio.py | Stage 13.2.5 已修復，本階段不得再修改 |
| gateway_wrapper.py | 未修改，保持原狀 |
| semantic_guard.py | 未修改，保持原狀 |
| adaptive_rules_loader.py | 未修改，保持原狀 |
| ingestion/security_pipeline.py | 未修改，保持原狀 |
| ingestion/quarantine.py | 未修改，保持原狀 |
| audit_logger.py | 未修改，保持原狀 |

---

本階段完成後停止。不開始 Stage 13.3、Stage 14、Stage 15 或 A/B 實驗。
