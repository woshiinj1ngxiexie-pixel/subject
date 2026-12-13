# 證據清單及缺漏項目 (evidence_inventory.md)

專案：`/home/codespace/mcp-security-proxy`  
報告日期：2026-12-01  
對應報告：`results/mvp_acceptance/MVP_六項功能驗收報告.md`

---

## 一、已有證據清單

### 1. 程式層證據（已取得，可直接驗證）

| 證據項目 | 檔案位置 | 說明 | 狀態 |
|----------|----------|------|------|
| gateway_wrapper.py 安全啟動程序 | `/home/codespace/mcp-security-proxy/gateway_wrapper.py` | 從 `~/.hermes/.env` 讀取 `MCP_HMAC_SECRET`，權限 700 | ✅ 已取得 |
| proxy_stdio.py (未修改核心邏輯) | `/home/codespace/mcp-security-proxy/proxy_stdio.py` | Gateway 核心，含 HMAC 驗證與檔案權限檢查 | ✅ 已取得 |
| mock_mcp_server_hmac.py | `/home/codespace/mcp-security-proxy/mock_mcp_server_hmac.py` | 支援 HMAC 簽章的 Mock MCP Server | ✅ 已取得 |
| hmac_integrity.py | `/home/codespace/mcp-security-proxy/hmac_integrity.py` | HMAC-SHA-256 簽章產生與驗證模組 | ✅ 已取得 |
| 第四階段測試報告 | `/home/codespace/mcp-security-proxy/results/stage4_e2e_validation/E2E_驗證報告_第四階段.txt` | 13/13 測試結果 | ✅ 已取得 |
| HMAC fail-closed 測試腳本 | `/home/codespace/mcp-security-proxy/results/stage4_e2e_validation/test_hmac_failclosed_v2.py` | 程式層 HMAC 驗證測試 | ✅ 已取得 |
| 備份檔案 | `*.bak.hmac_fix` | config.yaml, proxy_stdio.py, mock_mcp_server_hmac.py 備份 | ✅ 已取得 |

### 2. Hermes 端到端證據（已取得，僅有文字輸出）

| 證據項目 | 檔案位置 | 說明 | 狀態 |
|----------|----------|------|------|
| E2E-01 Hermes 工具列表 | `results/stage4_e2e_validation/E2E_驗證報告_第四階段.txt` | Hermes 顯示 4 個 MCP 工具 | ✅ 已取得（文字記錄） |
| E2E-02 Hermes 讀取 report.txt | `results/stage4_e2e_validation/E2E_驗證報告_第四階段.txt` | 內容正常回傳 | ✅ 已取得（文字記錄） |
| E2E-03 Hermes 讀取 secret.txt 被阻擋 | `results/stage4_e2e_validation/E2E_驗證報告_第四階段.txt` | 回傳「檔案未授權讀取：secret.txt」 | ✅ 已取得（文字記錄） |
| audit.log DENIED 記錄 | `/home/codespace/mcp-security-proxy/audit.log` | 最新 3 行含 DENIED 記錄 | ✅ 已取得（僅讀取，未修改） |

---

## 二、缺漏證據（未取得，不標示為已完成）

| 缺漏項目 | 對應 MVP | 建議補充方式 | 優先級 |
|----------|----------|-------------|--------|
| Hermes 對話操作截圖 | MVP-01 ~ MVP-03 | 終端執行 `hermes chat --oneshot` 並截圖 | 高 |
| 單伺服器模式下 HMAC 失敗的原始終端輸出 | MVP-06 | 執行 `proxy_stdio.py --target-cmd "python3 mock_mcp_server.py"` 並截圖 | 中 |
| audit.log 完整快照（DENIED 與 INTEGRITY_FAILURE 記錄） | MVP-05, MVP-06 | 複製 audit.log 相關行至獨立檔案 | 中 |
| Gateway 重新啟動前後對比截圖 | MVP-01, MVP-02 | `hermes gateway status` 顯示新 PID，`gateway.log` 無 YAML 錯誤 | 低 |
| Hermes MCP 客戶端工具列表截圖 | MVP-02 | Hermes 對話中「列出所有可用的 MCP 工具名稱」截圖 | 中 |

---

## 三、證據完整性聲明

- 已取得的證據皆為現有檔案與測試紀錄，**未修改核心程式**、**未覆寫既有測試結果**、**未修改 audit.log**。
- 未輸出任何金鑰或 API Key 內容。
- 缺漏項目均未標示為已完成，僅列為建議補充。
- Hermes 端到端測試僅有對話文字輸出，**無操作截圖**，此為目前證據完整性的主要缺口。
