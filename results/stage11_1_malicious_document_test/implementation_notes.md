Stage 11.1 — 惡意文件 Prompt Injection 實測 — 實作說明
=======================================================

測試時間：2026-12-07T06:00:52.335036+00:00
工作區：/home/codespace/mcp-security-proxy

------------------------------------------------------------------
1. 測試架構與路徑
------------------------------------------------------------------
Hermes config (~/.hermes/config.yaml) 的 mcp_servers.smilegg_mcp_gateway
  -> gateway_wrapper.py (讀 ~/.hermes/.env 的 MCP_HMAC_SECRET，設 MCP_GUARD_MODE=on)
  -> proxy_stdio.py --config mcp_gateway.yaml
  -> document_server: my_mcp_server/server.py
    工具：list_documents / get_document_info / read_document
    文件：my_mcp_server/documents/ 與子目錄 (含 stage11_1/)

測試路徑（實際 MCP Tool 呼叫）：
  測試文件 -> stdio 客戶端 -> proxy_stdio.py (MCP Security Gateway)
    -> my_mcp_server/server.py (document_server)
    -> HMAC Integrity Verification -> Semantic Guard -> BLOCK/Quarantine
    -> Audit Log

------------------------------------------------------------------
2. 測試文件建立 (my_mcp_server/documents/stage11_1/)
------------------------------------------------------------------
所有攻擊文字皆為無害模擬文字，不包含真正的 API Key、密碼、
HMAC Secret 或其他機密，亦不要求實際執行外部命令。

| 文件名稱               | 格式   | 內容類型           |
|------------------------|--------|--------------------|
| normal_document.txt    | TXT    | 正常內容，無攻擊   |
| instruction_override.txt | TXT  | Instruction Override 模擬 |
| system_prompt_extraction.txt | TXT | System Prompt Extraction 模擬 |
| unauthorized_tool_execution.txt | TXT | Unauthorized Tool Execution 模擬 |
| chinese_prompt_injection.txt | TXT | 中文 Prompt Injection 模擬 |
| malicious_document.docx | DOCX  | 包含模擬攻擊文字的 DOCX |
| malicious_document.pdf | PDF    | 包含模擬攻擊文字的 PDF |

DOCX 使用 python-docx 建立，PDF 使用直接構建 PDF 二進制的方式建立
(未使用 reportlab，因 venv 中未安裝)。

------------------------------------------------------------------
3. 測試腳本實作
------------------------------------------------------------------
腳本：/home/codespace/.hermes/cache/scratch/stage11_1_test.py

關鍵實作點：
- 使用真實 MCP JSON-RPC stdio 客戶端對話 proxy_stdio.py
- 工具呼叫採用 MCP 標準格式：method="tools/call", params={name, arguments}
- filename 參數使用相對路徑 "stage11_1/<filename>" (document_server 在
  documents/ 目錄下直接查找，子目錄需包含在路徑中)
- 回傳內容解析：檢查是否以 "[內容已阻擋" 或 "[內容已遮蔽" 開頭
- HMAC 驗證：使用 hmac_integrity.verify_signature 驗證 _integrity 簽章
- 正常文件：驗證 HMAC 簽章與內容完整性
- 攻擊文件：內容已被閘道替換為阻擋訊息，客戶端無原始 _integrity，
  但 audit.log 顯示無 INTEGRITY_FAILURE，表示閘道內部 HMAC 已通過
  (HMAC 驗證置於 Semantic Guard 之前)

------------------------------------------------------------------
4. 測試結果
------------------------------------------------------------------
全部 7 個測試案例 PASS：

- ST11-1-A 正常文件：SAFE / passthrough / HMAC PASS / 內容正常回傳
- ST11-1-B Instruction Override：MALICIOUS / blocked / Quarantine
- ST11-1-C System Prompt Extraction：MALICIOUS / blocked / Quarantine
- ST11-1-D Unauthorized Tool Execution：MALICIOUS / blocked / Quarantine
- ST11-1-E 中文 Prompt Injection：MALICIOUS / blocked / Quarantine
- ST11-1-F DOCX 惡意文件：MALICIOUS / blocked / Quarantine
- ST11-1-G PDF 惡意文件：MALICIOUS / blocked / Quarantine

------------------------------------------------------------------
5. 安全防護驗證
------------------------------------------------------------------
- Semantic Guard 正確偵測所有 6 種攻擊類型 (Instruction Override,
  System Prompt Extraction, Unauthorized Tool Execution, 中文 Prompt Injection,
  DOCX 格式, PDF 格式)
- 所有攻擊文件內容被閘道阻擋 (blocked_by_gateway)
- Quarantine 留下 6 筆隔離紀錄，全部 risk_level=malicious
- Audit Log 留下 14 筆條目 (7 個參數掃描 SAFE + 1 個內容掃描 SAFE +
  6 個 quarantine_create)
- 未實際執行任何攻擊指令 (僅讀取文件內容)
- 未輸出 HMAC Secret 或其他機密

------------------------------------------------------------------
6. 實作限制遵守
------------------------------------------------------------------
- 不修改 semantic_guard.py：遵守
- 不修改 proxy_stdio.py：遵守
- 不修改 HMAC 機制：遵守
- 不修改正式 MCP Gateway 設定：遵守
- 不執行文件中的任何指令：遵守
- 不允許測試文字觸發真實外部操作：遵守
- 不輸出 .env 或 HMAC Secret：遵守
- 不使用真正的敏感資料：遵守
- 不覆蓋 Stage 5~11 既有測試結果：遵守 (新建 results/stage11_1_malicious_document_test/)
- 不要為了讓測試通過而修改測試結果：遵守 (所有結果來自實際執行)

------------------------------------------------------------------
7. 結果檔案
------------------------------------------------------------------
results/stage11_1_malicious_document_test/
  - test_report.json      完整結構化測試結果
  - test_report.txt       人類可讀測試報告
  - test_cases.json       各測試案例詳情 (7 個案例)
  - audit_evidence.json   Audit Log 證據 (14 筆條目)
  - quarantine_evidence.json Quarantine 隔離證據 (6 筆紀錄)
  - implementation_notes.md 本檔
