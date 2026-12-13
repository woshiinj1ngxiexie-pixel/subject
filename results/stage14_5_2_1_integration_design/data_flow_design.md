# Stage 14.5.2.1 — 資料流設計 (data_flow_design.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.2.1 — Adaptive Detection Gateway Integration Design
文件類型：唯讀資料流設計文件（僅設計，不修改正式系統）

---

## 一、資料流設計概覽

本文件設計適應性偵測閘道整合的資料流程，涵蓋正常偵測流程、Shadow Mode 資料流（預留，不啟用）及異常處理流程。

設計原則：
- Baseline Semantic Guard 作為主要偵測層，優先執行
- Adaptive Detection Adapter 作為補充層，僅在 Baseline SAFE 時啟動
- 所有資料流均唯讀讀取內容，不修改原始內容
- 完整性保護（SHA-256）貫穿整個資料流
- Shadow Mode 資料流預留，但本階段不啟用

---

## 二、正常偵測資料流

### 2.1 資料流程圖

```
MCP 工具回應內容
        ↓
[步驟 1] 內容擷取（從 ParseResult.content 提取純文字）
        ↓
[步驟 2] HMAC 完整性驗證（失敗則 fail-closed 阻擋）
        ↓
[步驟 3] 建立 ParseResult，scan_status = UNSCANNED
        ↓
[步驟 4] SecurityPipeline.scan() → Semantic Guard scan()
        ↓
├─ 結果為 MALICIOUS ──→ 設定 scan_status = MALICIOUS ──→ 阻擋內容
│
├─ 結果為 SUSPICIOUS ──→ 設定 scan_status = SUSPICIOUS ──→ 隔離/人工確認
│
└─ 結果為 SAFE ─────────→ 適應性規則載入且啟用？
                              │
                              ├─ 否 ─────────→ 設定 scan_status = SAFE ──→ 放行內容
                              │
                              └─ 是 ─────────→ 執行 Adaptive Detection Adapter.scan()
                                                 │
                                                 ├─ 結果為 MALICIOUS ──→ 升級為 MALICIOUS ──→ 阻擋內容
                                                 │
                                                 ├─ 結果為 SUSPICIOUS ──→ 升級為 SUSPICIOUS ──→ 隔離/人工確認
                                                 │
                                                 └─ 結果為 SAFE ─────────→ 維持 SAFE ──→ 放行內容
```

### 2.2 各步驟說明

| 步驟 | 名稱 | 輸入 | 輸出 | 說明 |
|------|------|------|------|------|
| 1 | 內容擷取 | MCP 工具回應訊息 | 純文字字串 | 從 ParseResult.content 欄位提取，不修改原始內容 |
| 2 | HMAC 完整性驗證 | 純文字字串 | 驗證結果 | 使用 HMAC-SHA256 驗證內容完整性，失敗則阻擋 |
| 3 | 建立 ParseResult | 純文字字串 | ParseResult 物件 | 設定 source_id, source_type, content, location 等欄位 |
| 4 | Semantic Guard 掃描 | ParseResult | ParseResult (scan_status 更新) | 執行原始 MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS |
| 5 | 適應性規則掃描（條件式） | 純文字字串 | GuardResult | 僅在 Baseline SAFE 且適應性規則已載入時執行 |
| 6 | 最終判定 | 兩組掃描結果 | scan_status 最終值 | Baseline MALICIOUS 優先，Adaptive 僅在 SAFE 時補充 |
| 7 | 處置決定 | scan_status 最終值 | disposition (阻擋/隔離/放行) | 根據最終風險等級決定工具呼叫處置 |
| 8 | 稽核日誌 | 完整掃描結果 | 日誌記錄 | 記錄案例 ID、風險等級、匹配規則、處置結果 |

### 2.3 資料欄位對應

| Gateway 欄位 | 適配器輸入 | 適配器輸出 | 說明 |
|-------------|-----------|-----------|------|
| ParseResult.content | text (str) | — | 純文字內容，用於規則匹配 |
| — | — | GuardResult.level | MALICIOUS / SUSPICIOUS / SAFE |
| — | — | GuardResult.matched_rules | 匹配的規則清單，含 rule_id、matched_text |
| — | — | GuardResult.rule_id | 規則集版本 ID |
| ParseResult.scan_status | — | ScanStatus | 最終判定結果，由 Gateway 設定 |

---

## 三、Shadow Mode 資料流（預留，本階段不啟用）

### 3.1 Shadow Mode 資料流程圖

```
MCP 工具回應內容
        ↓
[步驟 1] 基線偵測（Semantic Guard）
        ↓
結果 A: MALICIOUS / SUSPICIOUS / SAFE
        ↓
[步驟 2] 適應性偵測（Adaptive Adapter，並行執行）
        ↓
結果 B: MALICIOUS / SUSPICIOUS / SAFE
        ↓
[步驟 3] 結果比對器（A vs B）
        ↓
比對結果：一致 / Baseline MALICIOUS 但 Adaptive SAFE / ...
        ↓
[步驟 4] 寫入 Shadow Mode 日誌（僅記錄，不影響 disposition）
        ↓
[步驟 5] 根據 Baseline 結果決定 disposition（維持原有行為）
```

### 3.2 Shadow Mode 資料欄位

| 欄位 | 說明 |
|------|------|
| shadow_id | 唯一識別碼（UUID） |
| timestamp | 時間戳（ISO 8601） |
| case_id | 案例識別碼 |
| baseline_result | Baseline Semantic Guard 的判定結果 |
| adaptive_result | 適應性規則的判定結果 |
| match | 兩組結果是否一致 |
| baseline_matched_rules | Baseline 匹配的規則 |
| adaptive_matched_rules | 適應性匹配的規則 |
| disposition | 最終處置（根據 Baseline 決定） |
| shadow_mode | true（標記為 Shadow Mode 記錄） |

### 3.3 Shadow Mode 啟用條件（未來）

- 人工核准後啟用
- 僅在隔離測試環境運行
- 設定觀察期（例如 1-2 週）
- 需定期檢討 Adaptive Rules 的 FP/FN 表現
- 本階段不啟用，僅預留資料流設計

---

## 四、異常處理資料流

### 4.1 掃描例外流程

```
掃描執行例外（正則回溯、記憶體不足等）
        ↓
[步驟 1] 捕捉所有例外（try/except 包圍）
        ↓
[步驟 2] fail-closed：將內容標記為 MALICIOUS
        ↓
[步驟 3] 寫入稽核日誌（例外類型、堆疊追蹤）
        ↓
[步驟 4] 不將內容傳送至 MCP 工具
        ↓
[步驟 5] 繼續處理後續請求，不影響整體服務
```

### 4.2 內容完整性驗證失敗流程

```
掃描前後 SHA-256 比對不一致
        ↓
[步驟 1] 記錄內容被修改
        ↓
[步驟 2] 阻擋內容，不放行
        ↓
[步驟 3] 寫入稽核日誌（內容完整性驗證失敗）
        ↓
[步驟 4] 繼續處理後續請求
```

### 4.3 規則載入失敗流程

```
規則載入失敗（正則語法錯誤等）
        ↓
[步驟 1] 保留上一個驗證過的快照
        ↓
[步驟 2] 記錄載入錯誤日誌
        ↓
[步驟 3] 繼續使用舊規則集繼續服務
        ↓
[步驟 4] 若無舊快照，適配器標記為未載入，僅使用 Baseline
```

---

## 五、資料欄位定義

### 5.1 輸入欄位

| 欄位名稱 | 類型 | 說明 | 來源 |
|----------|------|------|------|
| content | str | 純文字內容，用於規則匹配 | ParseResult.content |
| case_id | str | 案例識別碼 | 來自 MCP 工具回應 |
| source_id | str | 來源識別碼 | `{server_name}:{tool_name}` |
| source_type | str | 來源類型 | "mcp_server_response" |
| file_name | str | 檔案名稱 | `{tool_name}.response.json` |
| location | str | 內容位置 | "server_response_content" |

### 5.2 輸出欄位

| 欄位名稱 | 類型 | 說明 |
|----------|------|------|
| risk_level | RiskLevel | MALICIOUS / SUSPICIOUS / SAFE |
| reason | str | 偵測原因說明 |
| matched_rules | list[dict] | 匹配規則詳情：rule_id, rule_name, matched_text, risk_level |
| rule_id | str | 規則集版本 ID |
| source | str | 偵測來源："adaptive_adapter" |
| scan_status | ScanStatus | 最終掃描狀態（由 Gateway 設定） |
| disposition | str | 處置：blocked / isolated / allowed |

### 5.3 稽核日誌欄位

| 欄位名稱 | 類型 | 說明 |
|----------|------|------|
| timestamp | str | ISO 8601 時間戳 |
| tool_name | str | 工具名稱 |
| risk_level | str | 風險等級 |
| disposition | str | 處置結果 |
| content_sha256 | str | 內容 SHA-256 雜湊 |
| reason | str | 處置原因 |
| matched_rules | list | 匹配規則清單（適應性規則匹配時記錄） |
| adaptive_rule_id | str | 適應性規則集版本 ID |

---

## 六、資料完整性保護

### 6.1 SHA-256 完整性驗證

```
掃描前：
content_sha256_before = SHA-256(content_text)

掃描後：
content_sha256_after = SHA-256(scanned.content)

比對：
if content_sha256_before != content_sha256_after:
    阻擋內容，記錄「內容在掃描過程中被修改」
```

### 6.2 HMAC 完整性驗證

```
MCP 工具回應內容 → HMAC 驗證 → 失敗則阻擋
使用 HMAC-SHA256，金鑰來自配置，不讀取 .env
```

---

## 七、資料流邊界與隔離

### 7.1 適配器邊界

| 項目 | 說明 |
|------|------|
| 輸入邊界 | 適配器僅接收純文字字串，不直接存取 ParseResult 物件 |
| 輸出邊界 | 適配器僅回傳 GuardResult，不修改 Gateway 內部狀態 |
| 狀態隔離 | 適配器無共享可變狀態，每次 scan 獨立執行 |
| 配置隔離 | 適配器配置獨立於 Gateway 配置檔 |
| 規則隔離 | 適應性規則獨立於正式 Semantic Guard 規則 |

### 7.2 故障隔離

| 故障類型 | 隔離措施 |
|----------|----------|
| 適配器掃描例外 | fail-closed，內容標記為 MALICIOUS，不影響其他請求 |
| 規則載入失敗 | 保留舊快照，繼續使用舊規則 |
| 適配器未載入 | 跳過適應性偵測，僅使用 Baseline Semantic Guard |
| 資料完整性失敗 | 阻擋內容，不影響其他請求 |

---

## 八、結論

本文件設計了完整的適應性偵測閘道資料流，包含：

1. **正常偵測資料流**：7 個步驟，從內容擷取到稽核日誌，清晰定義每個步驟的輸入輸出
2. **Shadow Mode 資料流**：預留並行掃描與比對資料流，但本階段不啟用
3. **異常處理資料流**：掃描例外、內容完整性失敗、規則載入失敗的處理流程
4. **資料欄位定義**：輸入、輸出、稽核日誌欄位完整定義
5. **資料完整性保護**：SHA-256 與 HMAC 雙重驗證
6. **資料流邊界與隔離**：適配器與 Gateway 的清晰邊界，故障隔離機制

所有設計均僅在獨立目錄進行，不修改正式 MCP Security Gateway、原始 Semantic Guard 或 Ground Truth Dataset v1.0。

---

完成後等待人工審查，不得自行開始 Stage 14.5.2 正式實施。
