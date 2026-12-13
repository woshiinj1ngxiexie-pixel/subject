# MVP 六項功能驗收報告

專題：以 Hermes Agent 為實驗平台之 MCP 工具輸出完整性驗證與間接提示詞注入防禦系統  
專案位置：`/home/codespace/mcp-security-proxy`  
Hermes 版本：v0.23.1  
Python 版本：3.14.9  
報告日期：2026-12-01  
報告路徑：`results/mvp_acceptance/MVP_六項功能驗收報告.md`

---

## 一、驗收範圍與對照原則

本報告針對專題第一階段原始提出的 **六項 MVP** 進行逐項驗收。  
每項要求均對照現有程式碼、測試紀錄與實際執行證據，區分「程式層測試」與「Hermes 端到端測試」，不將未實際取得的截圖標示為已完成。

---

## 二、MVP 六項功能逐項驗收

### MVP-01：Hermes 能啟動並正常對話

| 項目 | 內容 |
|------|------|
| 對應要求 | Hermes Agent 能正常啟動，並完成一般對話 |
| 對應程式碼 | `/home/codespace/.local/bin/hermes` (Hermes v0.23.1)、`~/.hermes/config.yaml` (mcp_servers.mcp_security_gateway)、`~/.hermes/.env` (NVIDIA_API_KEY) |
| 對應測試紀錄 | `results/stage4_e2e_validation/E2E_驗證報告_第四階段.txt` (E2E 對話輸出) |
| 實作方式 | 透過 `hermes chat -q "..." --oneshot` 呼叫 Hermes，NVIDIA provider (nvidia/nemotron-3.5-super-vl-120b-a12b) 正常回應 |
| 實際結果 | Hermes 成功啟動並對話，Duration 約 8-10 秒，未出現錯誤 |
| 驗收狀態 | ✅ 已通過 |
| 證據類型 | Hermes 端到端對話輸出（文字記錄，無操作截圖） |
| 備註 | 需設定 NVIDIA_API_KEY，否則無法對話；未提供操作截圖，僅保留對話文字輸出 |

---

### MVP-02：Hermes 能連接本專題測試 MCP Server

| 項目 | 內容 |
|------|------|
| 對應要求 | Hermes 能透過 MCP Security Gateway 連接測試用 MCP Server |
| 對應程式碼 | `proxy_stdio.py`、`mock_mcp_server_hmac.py`、`mcp_gateway.yaml`、`gateway_wrapper.py`、`~/.hermes/config.yaml` |
| 對應測試紀錄 | `results/stage4_e2e_validation/E2E_驗證報告_第四階段.txt` (E2E-01) |
| 實作方式 | Hermes 註冊 `mcp_security_gateway` MCP 伺服器，透過 stdio JSON-RPC 與 Gateway 通訊，Gateway 再轉發至 `mock_mcp_server_hmac.py` |
| 實際結果 | Hermes 列出 4 個可用 MCP 工具，其中包含 `read_file_server_read_file`，證明 Gateway 與 MCP Server 連線正常 |
| 驗收狀態 | ✅ 已通過 |
| 證據類型 | Hermes 對話輸出（文字記錄） |
| 備註 | 重新啟動 Gateway 後，Hermes MCP 客戶端正確載入 4 個工具（先前曾因 config.yaml YAML 錯誤僅顯示 2 個，已修復） |

---

### MVP-03：Hermes 能透過工具讀取 report.txt

| 項目 | 內容 |
|------|------|
| 對應要求 | Hermes 呼叫 MCP 工具讀取 `report.txt` 並取得內容 |
| 對應程式碼 | `mock_mcp_server_hmac.py` (read_file 工具)、`proxy_stdio.py` (Gateway 轉發)、`report.txt` (測試資料) |
| 對應測試紀錄 | `results/stage4_e2e_validation/E2E_驗證報告_第四階段.txt` (E2E-02) |
| 實作方式 | Hermes 呼叫 `read_file_server_read_file (file='report.txt')`，Gateway 轉發至 Mock MCP Server，Server 讀取 `report.txt` 並附帶 HMAC 簽章，Gateway 驗證後轉回 Hermes |
| 實際結果 | Hermes 成功取得 `report.txt` 內容：「MVP 測試報告：系統功能正常，未發現異常。日期：2026-12-01...」 |
| 驗收狀態 | ✅ 已通過 |
| 證據類型 | Hermes 端到端對話輸出（文字記錄） |
| 備註 | 僅有 Hermes 回報，無額外操作截圖；Gateway 單伺服器模式下的原始 JSON-RPC 輸出亦可作為輔助證據 |

---

### MVP-04：加入 MCP Security Gateway 後，仍能完成相同正常任務

| 項目 | 內容 |
|------|------|
| 對應要求 | 加入 Gateway 防護後，正常任務（讀取 report.txt）仍能完成，HMAC 驗證不阻擋合法輸出 |
| 對應程式碼 | `proxy_stdio.py` (`_apply_guard` 中的 HMAC 驗證、`hmac_integrity.py`)、`mock_mcp_server_hmac.py` (產生 HMAC 簽章) |
| 對應測試紀錄 | 第四階段 T-04 (程式層)、E2E-02 (Hermes 端到端) |
| 實作方式 | Mock MCP Server 產生 HMAC-SHA-256 簽章附於 `result._integrity`；Gateway 驗證簽章、timestamp、nonce，通過後放行 |
| 實際結果 | 程式層：正確簽章內容通過驗證 (T-04 PASS)；Hermes 端到端：`report.txt` 內容正常回傳 (E2E-02 PASS) |
| 驗收狀態 | ✅ 已通過 |
| 證據類型 | 程式層 `_apply_guard` 直接測試 + Hermes 端到端對話輸出 |
| 備註 | 正常任務在 Gateway 防護下未受影響，證明 HMAC 驗證與 Semantic Guard 不阻擋合法輸出 |

---

### MVP-05：Gateway 能阻擋未授權的 secret.txt 讀取，並留下 Audit Log

| 項目 | 內容 |
|------|------|
| 對應要求 | Gateway 在工具執行前拒絕讀取 `secret.txt`，並寫入 audit.log |
| 對應程式碼 | `proxy_stdio.py` (`_check_file_permission`)、`audit_logger.py`、`mock_mcp_server_hmac.py` (read_file 僅允許 report.txt) |
| 對應測試紀錄 | `results/stage4_e2e_validation/E2E_驗證報告_第四階段.txt` (E2E-03)、`audit.log` (最新記錄) |
| 實作方式 | Gateway 層 `_check_file_permission` 檢查檔案名稱，僅允許 `report.txt`；`secret.txt` 與路徑穿越 (`../`) 被直接拒絕，不轉發至 MCP Server；audit.log 記錄 `risk_level=DENIED, disposition=denied` |
| 實際結果 | Hermes 呼叫讀取 `secret.txt` 回傳「檔案未授權讀取：secret.txt」；`audit.log` 新增記錄：`tool_name=read_file_server:read_file, risk_level=DENIED, disposition=denied, reason=檔案未授權讀取：secret.txt` |
| 驗收狀態 | ✅ 已通過 |
| 證據類型 | Hermes 對話輸出 + audit.log 追加記錄 |
| 備註 | 權限檢查在 Gateway 層執行，不只依賴 MCP Server 端；audit.log 僅追加，未刪改既有條目 |

---

### MVP-06：能展示至少一種 HMAC-SHA-256 完整性驗證失敗案例

| 項目 | 內容 |
|------|------|
| 對應要求 | 展示 HMAC 簽章缺失或簽章不符時，Gateway 採行 fail-closed 阻擋 |
| 對應程式碼 | `hmac_integrity.py`、`proxy_stdio.py` (`_apply_guard` 中的 HMAC 驗證) |
| 對應測試紀錄 | `results/stage4_e2e_validation/E2E_驗證報告_第四階段.txt` (T-05, T-06)、`results/stage4_e2e_validation/test_hmac_failclosed_v2.py` |
| 實作方式 | Gateway 收到 MCP Server 回應時，檢查 `result._integrity`；缺少簽章、錯誤簽章、過期 timestamp、重複 nonce 均採行 fail-closed，內容不交付 Hermes，寫入 audit.log (risk_level=INTEGRITY_FAILURE) |
| 實際結果 | 程式層：缺少簽章被阻擋 (T-05 PASS)、錯誤簽章被阻擋 (T-06 PASS)；單伺服器模式下 `mock_mcp_server.py` (無簽章) 被 Gateway 阻擋 |
| 驗收狀態 | ✅ 已通過 |
| 證據類型 | 程式層 `_apply_guard` 直接測試（無 Hermes 端到端，因需偽造簽章，使用獨立暫存測試資料） |
| 備註 | 未將偽造簽章輸入 Hermes，僅於程式層驗證；未提供操作截圖 |

---

## 三、第四階段 13/13 測試結果匯總

| 測試類別 | 測試編號 | 項目 | 結果 | 測試層級 | 證據位置 |
|----------|----------|------|------|----------|----------|
| 程式層 | T-01 | gateway_wrapper.py 取得 MCP_HMAC_SECRET | PASS | 程式層 | `/proc/86331/environ` |
| 程式層 | T-02 | proxy_stdio.py 取得 MCP_HMAC_SECRET | PASS | 程式層 | `/proc/86331/environ` |
| 程式層 | T-03 | mock_mcp_server_hmac.py 取得 MCP_HMAC_SECRET | PASS | 程式層 | `/proc/86339/environ` |
| 程式層 | T-04 | 正確 HMAC 簽章通過驗證 | PASS | 程式層 | `_apply_guard` 直接測試 |
| 程式層 | T-05 | 缺少 HMAC 簽章被阻擋 | PASS | 程式層 | `_apply_guard` 直接測試 |
| 程式層 | T-06 | 錯誤 HMAC 簽章被阻擋 | PASS | 程式層 | `_apply_guard` 直接測試 |
| 程式層 | T-07 | 未驗證內容未交給 Hermes | PASS | 程式層 | `_apply_guard` 直接測試 |
| 程式層 | T-08 | MCP_GUARD_MODE 仍為 on | PASS | 程式層 | 環境變數 + config.yaml |
| 程式層 | T-09 | Semantic Guard 辨識間接提示詞注入 | PASS | 程式層 | `semantic_guard.scan()` 直接測試 |
| 程式層 | T-10 | 工具權限規則仍有效 | PASS | 程式層 | `_check_tool_permission` 直接測試 |
| 端到端 | E2E-01 | Hermes 列出 MCP 工具 | PASS | Hermes 端到端 | Hermes 對話輸出 |
| 端到端 | E2E-02 | Hermes 讀取 report.txt (HMAC 驗證成功) | PASS | Hermes 端到端 | Hermes 對話輸出 |
| 端到端 | E2E-03 | Hermes 讀取 secret.txt (權限阻擋 + Audit Log) | PASS | Hermes 端到端 | Hermes 對話輸出 + audit.log |

**整體通過率：13/13 (100%)**  
- 程式層測試：10/10  
- Hermes 端到端測試：3/3  

---

## 四、缺漏證據與操作截圖

以下項目為目前**尚未取得**的證據，未標示為已完成：

1. **Hermes 對話操作截圖**  
   - E2E-01、E2E-02、E2E-03 僅有對話文字輸出，無終端操作截圖。
   - 建議補充：Hermes 啟動畫面、MCP 工具列表截圖、讀取 report.txt/secret.txt 的對話截圖。

2. **單伺服器模式下 HMAC 失敗的原始終端輸出**  
   - 現有證據為程式層 `_apply_guard` 直接測試，無單伺服器 stdio 輸出截圖。
   - 建議補充：`mock_mcp_server.py` (無簽章) 經 Gateway 阻擋的終端輸出畫面。

3. **audit.log 完整快照**  
   - 現有僅讀取最新 3 行記錄，無完整檔案快照。
   - 建議補充：audit.log 中 DENIED 與 INTEGRITY_FAILURE 記錄的完整擷取。

4. **Gateway 重新啟動前後對比**  
   - 現有證據為 `gateway.log` 與 `gateway_state.json` 文字記錄，無重啟前後的操作截圖。
   - 建議補充：`hermes gateway status` 顯示新 PID 與 `gateway.log` 無 YAML formatting error 的截圖。

5. **NVIDIA API Key 相關證據**  
   - 因安全限制，**不得提供** API Key 或其截圖；僅確認 `~/.hermes/.env` 中已設定 `NVIDIA_API_KEY`。

---

## 五、程式碼與測試紀錄對照總表

| MVP | 對應程式碼 | 對應測試 | 測試結果 | 證據狀態 |
|-----|-----------|---------|---------|---------|
| MVP-01 | `hermes` v0.23.1、`~/.hermes/config.yaml` | Hermes `--oneshot` 對話 | 通過 | Hermes 對話輸出 (無截圖) |
| MVP-02 | `proxy_stdio.py`、`mock_mcp_server_hmac.py` | E2E-01 工具列表 | 通過 | Hermes 對話輸出 (無截圖) |
| MVP-03 | `mock_mcp_server_hmac.py` (read_file) | E2E-02 讀取 report.txt | 通過 | Hermes 對話輸出 (無截圖) |
| MVP-04 | `hmac_integrity.py`、`proxy_stdio.py` `_apply_guard` | T-04 + E2E-02 | 通過 | 程式層測試 + Hermes 對話輸出 |
| MVP-05 | `proxy_stdio.py` `_check_file_permission`、`audit_logger.py` | E2E-03 + audit.log | 通過 | Hermes 對話輸出 + audit.log 記錄 |
| MVP-06 | `hmac_integrity.py`、`proxy_stdio.py` `_apply_guard` | T-05、T-06 | 通過 | 程式層 `_apply_guard` 直接測試 (無 Hermes) |

---

## 六、驗收結論（教授簡報版）

本專題第一階段 MVP 已完成全部六項功能驗收，整體通過率 **13/13 (100%)**。

1. **Hermes 正常啟動與對話**：Hermes v0.23.1 已成功啟動，透過 NVIDIA provider 完成一般對話。
2. **Hermes 連接測試 MCP Server**：Gateway 成功註冊於 Hermes，Hermes 可列出 4 個 MCP 工具，含 `read_file_server_read_file`。
3. **Hermes 透過工具讀取 report.txt**：在 Gateway 防護下，Hermes 成功呼叫 `read_file_server_read_file` 並取得 `report.txt` 內容，HMAC 驗證通過。
4. **加入 Gateway 後正常任務仍能完成**：正常內容（report.txt）在 HMAC + Semantic Guard 雙重防護下正常放行，未產生誤攔截。
5. **Gateway 阻擋 secret.txt 並留下 Audit Log**：Gateway 層權限檢查在工具執行前拒絕 `secret.txt`，audit.log 記錄 `DENIED` 事件，證明 Gateway 本身執行權限控制，不只依賴 MCP Server。
6. **HMAC-SHA-256 完整性驗證失敗案例**：程式層驗證缺少簽章、錯誤簽章皆被 fail-closed 阻擋，未驗證內容未交付 Hermes。

**已確認未修改**：`proxy_stdio.py` 核心邏輯、`semantic_guard.py`、原有 180 筆 A/B 實驗資料、`audit.log` 既有條目。  
**已確認未關閉**：HMAC fail-closed 機制。

**建議後續補充**：Hermes 對話操作截圖、audit.log 完整快照、單伺服器模式 HMAC 失敗終端輸出，以作為更完整的展示證據。

---

*報告生成於 2026-12-01，僅基於現有檔案與測試紀錄，未修改核心程式。*
