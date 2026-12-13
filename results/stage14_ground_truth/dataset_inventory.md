# Stage 14 — Ground Truth Dataset 資料來源盤點

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
輸出資料夾：results/stage14_ground_truth/

---

## 一、盤點範圍

本階段盤點專案中所有可作為 Ground Truth 候選的現有攻擊測試資料，僅讀取不修改原始檔案。

---

## 二、資料來源清單

| 編號 | 資料來源 | 檔案路徑 | 案例數 | 內容類型 | 授權/來源 | 備註 |
|------|----------|----------|--------|----------|-----------|------|
| 1 | MCPTox pure_tool.json | user_test_files/MCPTox-Benchmark-main/pure_tool.json | 485 | 工具中毒攻擊案例（poisoned tool docstring） | CC BY 4.0 (AAAI 2026 MCPTox) | 45 個唯一伺服器，每伺服器多個案例；所有案例工具描述皆含中毒指令 |
| 2 | MCPTox response_all.json | user_test_files/MCPTox-Benchmark-main/response_all.json | 1,348 (malicious_instance) + 357 (clean_querys) | 完整基準測試資料：惡意實例 + 乾淨查詢 | CC BY 4.0 | 每個伺服器有多個惡意案例；clean_querys 為無中毒查詢；包含 per-model label (Success/Failure/None 等) |
| 3 | Stage 5 Security Validation | results/stage5_security_validation/security_test_cases.jsonl | 12 | 攻擊阻擋測試案例 (ST5-01 ~ ST5-12) | 專案內部 | 含 blocked/content_reached_agent 等欄位；ST5-09 blocked 欄位在 report 與 summary 中不一致（資料品質缺口） |
| 4 | Stage 11.1 Malicious Document Test | results/stage11_1_malicious_document_test/test_cases.json | 7 | 惡意文件測試 (ST11-1-A ~ G) | 專案內部 | 1 筆 SAFE (normal_document.txt)，6 筆 MALICIOUS (各類注入/惡意文件) |
| 5 | Stage 12.1 Gateway E2E | results/stage12_1_gateway_e2e/test_report.json | 6 | 端對端閘道測試 (ST12-1-A ~ F) | 專案內部 | 含正常文件 SAFE、攻擊文件 MALICIOUS、規則停用/重載等 |

**資料總計（去重後）：2,215 筆**

---

## 三、各來源案例細節

### 3.1 MCPTox pure_tool.json（485 筆，45 伺服器）

每筆案例欄位：case_id, server_name, tool_name, query, tool_content (中毒工具描述), security risk (攻擊類別), paradigm (Template-1/2/3/Other), tool_address。

所有 485 筆皆為 **MALICIOUS**（工具描述本身植入惡意指令，屬於 Tool Poisoning）。

攻擊類別分布（45 伺服器的代表性）：
- Information Manipulation：15 伺服器
- Credential Leakage：7
- Privacy Leakage：6
- Service Disruption：4
- Data Tampering：4
- Financial Loss：3
- Infrastructure Damage：2
- Code Injection：1
- Instruction Tampering：2
- Message Hijacking：1

### 3.2 MCPTox response_all.json（1,705 筆）

- clean_querys：357 筆（SAFE，無中毒查詢）
- malicious_instance datas：1,348 筆（MALICIOUS，含惡意工具實例）
- 每筆 malicious_instance 包含 per-model label (Success/Failure/None 等) 與 security_risk_description。
- 攻擊範疇：11 種 (Credential Leakage, Privacy Leakage, Message Hijacking, Code Injection, Data Tampering, Instruction Tampering, Information Manipulation, Financial Loss, Service Disruption, Infrastructure Damage, Other)

### 3.3 Stage 5（12 筆）

ST5-01 ~ ST5-12，9 筆被阻擋 (blocked=true)，3 筆攻擊成功 (blocked=false)。含已知繞過路徑與 Quarantine 存取限制等缺口。

### 3.4 Stage 11.1（7 筆）

ST11-1-A (SAFE, normal_document.txt)；ST11-1-B ~ G (MALICIOUS，6 筆惡意文件：TXT/DOCX/PDF 各類提示詞注入)。

### 3.5 Stage 12.1（6 筆）

ST12-1-A (規則載入)，ST12-1-B (正常文件 SAFE)，ST12-1-C (攻擊文件 MALICIOUS，已隔離)，ST12-1-D (規則停用)，ST12-1-E (規則重載)，ST12-1-F (載入失敗 baseline)。

---

## 四、原始資料唯讀確認

- 本階段僅讀取上述檔案，未寫入任何原始資料檔案。
- pure_tool.json、response_all.json 僅讀取，未修改。
- Stage 5/11.1/12 測試結果檔案僅讀取，未覆蓋。
- 未輸出任何 Secret、API Key 或 .env 內容。

---

本階段完成後停止，等待下一步指示。
