# Stage 10.1 — 架構檢查分析報告

專案：MCP Security Gateway  
專案根目錄：/home/codespace/mcp-security-proxy  
檢查時間：2026-12-03 (UTC)  
階段：Stage 10.1 Adaptive Threat Learning — 架構檢查（僅檢查與設計，不修改正式防護程式）

---

## 1. 檢查範圍

檢查以下檔案與模組（均為唯讀讀取，未修改）：

- semantic_guard.py — 規則式間接提示詞注入偵測（第二版，不依賴外部 API）
- proxy_stdio.py — MCP stdio 代理，內建 _apply_guard 防護鏈
- audit_logger.py — JSONL 稽核日誌（僅雜湊，不存明文）
- hmac_integrity.py — HMAC-SHA-256 簽章產生與驗證（fail-closed）
- Permission Manager — proxy_stdio.py 內建的 _check_tool_permission / _check_file_permission
- Quarantine 模組 — ingestion/quarantine.py（QuarantineManager + QuarantineAccessControl）
- mcp_gateway.yaml — 多伺服器設定（news_server / echo_server / read_file_server / document_server）
- results/stage5_security_validation/ — 第五階段安全驗證結果（12 項攻擊測試）

---

## 2. 現有架構元件摘要

| 元件 | 路徑 | 主要職責 | 與 Adaptive Threat Learning 的關聯 |
|---|---|---|---|
| Semantic Guard | semantic_guard.py | 規則式偵測間接提示詞注入，回傳 RiskLevel (SAFE/SUSPICIOUS/MALICIOUS) | 學習模組的規則產出目標區域（但不得直接修改此檔） |
| Gateway Proxy | proxy_stdio.py | MCPStdioProxy，_apply_guard 執行 HMAC -> SecurityPipeline/Semantic Guard -> Quarantine -> Audit Log | 產生審計事件與候補案例的來源 |
| Audit Logger | audit_logger.py | 以 JSONL 寫入 audit.log，欄位：timestamp/tool_name/risk_level/disposition/content_sha256/reason | Case Collector 的主要資料來源（唯讀） |
| HMAC Integrity | hmac_integrity.py | generate_signature / verify_signature / load_hmac_key / ReplayCache | 確保學習規則與案例來源未遭竄改的完整性依據 |
| Permission Manager | proxy_stdio.py (_check_tool_permission / _check_file_permission) | 工具呼叫權限與檔案路徑權限（realpath/commonpath/符號連結防護） | 產生拒絕事件，納入候補案例分析 |
| Quarantine | ingestion/quarantine.py | 隔離 SUSPICIOUS/MALICIOUS/ERROR 內容，HMAC 鏈結、Tombstone、存取閘道 | 候補案例與已阻擋內容的中繼資料來源 |
| mcp_gateway.yaml | 根目錄 | 伺服器指令、args、guard_mode、allowed/blocked/require_approval_tools | 記錄受防護伺服器清單，供架構參考 |

### 防護鏈流程（現有）

MCP Server 回應 -> proxy_stdio._apply_guard ->
1. HMAC 驗證（fail-closed，缺少簽章直接阻擋）
2. SecurityPipeline -> Semantic Guard 掃描 (SAFE/SUSPICIOUS/MALICIOUS/ERROR)
3. SHA-256 內容完整性再驗證
4. 非 SAFE -> Quarantine 隔離 + Audit Log
5. SAFE -> 放行

---

## 3. 與 Adaptive Threat Learning 的整合接點（唯讀）

Adaptive Threat Learning 只讀取以下資料，不寫入正式防護程式：

- `audit.log`：讀取 disposition/risk_level/tool_name/reason/content_sha256，作為候補案例來源。
- `quarantine/` 目錄：讀取隔離記錄的中繼資料（quarantine_id/risk_level/reason/server_name/tool_name/timestamp/content_sha256），**不讀取原始內容明文**（需經過 QuarantineAccessControl 權杖閘道，僅管理端稽核）。
- `results/stage5_security_validation/`：作為規則驗證的回歸測試參考 corpus（唯讀，不覆蓋）。
- `mcp_gateway.yaml`：參考受防護伺服器與工具清單。

---

## 4. 發現的問題與風險（供 Stage 10.2 開發參考）

1. **無既有「自動規則學習」機制** — Semantic Guard 規則為靜態硬編碼列表 (MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS)，缺乏從審計事件自動產出新規則的管線。
2. **審計事件與規則缺乏閉環** — audit.log 只記錄事件，沒有將「被阻擋但近似合法」或「用戶申訴」回饋到規則庫的機制。
3. **無規則版本與回滾** — semantic_guard.py 規則異動無版本紀錄，異動後難以回滾。
4. **無人工核准閘門** — 規則異動目前直接改程式碼，缺乏 Human-in-the-Loop 核准。
5. **Stage 5 紀錄一致性問題** — security_test_report.md 與 security_test_summary.json 在 ST5-09 的 blocked 欄位不一致（markdown 顯示 blocked=False，summary.json 顯示 blocked=True），顯示既有測試紀錄本身存在資料品質缺口，學習模組以此為訓練基準時需先清洗與驗證 ground truth。

---

## 5. 本階段限制（已遵守）

- 未進行 A/B 實驗。
- 未修改正式防護程式（semantic_guard.py / proxy_stdio.py / hmac_integrity.py / audit_logger.py / ingestion/* 均唯讀）。
- 未啟用任何新規則。
- 未覆蓋 Stage 5 至 Stage 9.1 的既有結果。
- 未輸出任何 .env、API Key、HMAC Secret 或其他機密。

---

## 6. 下一階段建議

進入 Stage 10.2 時，建議依序實作：Case Collector -> Threat Analyzer -> Rule Generator -> Rule Validator -> Human Approval -> Adaptive Rules Database -> Learning Audit Logger，並保持「先驗證、後核准、再入庫」的閉環，不直接修改 semantic_guard.py。
