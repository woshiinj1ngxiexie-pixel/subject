# Stage 14.5.2.1 — 失敗處理設計 (failure_handling_design.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.2.1 — Adaptive Detection Gateway Integration Design
文件類型：唯讀設計文件（僅設計，不修改正式系統）

---

## 一、失敗處理設計概覽

本文件設計適應性偵測閘道整合的失敗處理與 fail-safe 行為，確保在任何異常情況下，系統不會放行惡意內容，也不會影響整體 Gateway 穩定性。

設計原則：
- **Fail-closed**：任何掃描失敗預設阻擋內容，寧可誤攔不放行
- **故障隔離**：適配器故障不影響 Baseline Semantic Guard 的正常運作
- **可追溯性**：所有失敗事件均記錄至稽核日誌
- **可恢復性**：支援自動重試與手動回滾

---

## 二、錯誤類型與處理

### 2.1 錯誤分類表

| 錯誤類型 | 觸發條件 | 偵測方式 | 處理行為 | 風險等級 |
|----------|----------|----------|----------|----------|
| 規則載入失敗 | 正則語法錯誤、檔案讀取失敗 | 載入時 try/except | 保留舊快照，記錄錯誤，繼續使用舊規則 | 中 |
| 掃描執行例外 | 正則回溯災難、記憶體不足、編碼錯誤 | 掃描時 try/except | fail-closed，內容標記為 MALICIOUS，阻擋 | 高 |
| 內容完整性驗證失敗 | 掃描前後 SHA-256 比對不一致 | 掃描後比對 | 阻擋內容，記錄稽核日誌 | 高 |
| 適配器未載入 | is_loaded() 為 False | 呼叫前檢查 | 跳過適應性偵測，僅使用 Baseline | 中 |
| 規則版本不匹配 | 版本 ID 比對失敗 | 載入前比對 | 拒絕載入，記錄警告 | 中 |
| 匹配逾時 | 正則匹配超過設定時間 | 計時器中斷 | 該規則跳過，繼續其他規則 | 中 |
| 編碼錯誤 | 內容非 UTF-8 可解碼 | 解碼時例外 | 視為無法掃描，fail-closed 阻擋 | 高 |

### 2.2 處理行為詳細說明

#### 2.2.1 規則載入失敗

```
觸發條件：規則配置檔正則語法錯誤、檔案不存在、JSON 解析錯誤

處理流程：
1. 捕捉載入過程中的例外
2. 保留上一個驗證過的規則快照
3. 更新載入時間戳為失敗時間（標記為失敗狀態）
4. 記錄錯誤日誌（錯誤類型、錯誤訊息、失敗規則 ID）
5. 繼續使用舊規則集繼續服務
6. 若無舊快照，適配器標記為未載入（is_loaded() = False）

狀態：適配器可用，但使用舊規則
```

#### 2.2.2 掃描執行例外

```
觸發條件：正則表達式回溯災難導致匹配極度緩減、記憶體不足、編碼錯誤

處理流程：
1. 捕捉所有例外（包括正則回溯、記憶體不足等）
2. fail-closed：將內容標記為 MALICIOUS
3. 不將內容傳送至 MCP 工具
4. 寫入稽核日誌（例外類型、堆疊追蹤、內容摘要）
5. 繼續處理後續請求，不影響整體服務可用性

狀態：內容被阻擋，適配器繼續可用
```

#### 2.2.3 內容完整性驗證失敗

```
觸發條件：掃描前後 SHA-256 比對不一致

處理流程：
1. 記錄掃描前內容雜湊（content_sha256_before）
2. 執行掃描
3. 記錄掃描後內容雜湊（content_sha256_after）
4. 比對兩者：若不一致，內容在掃描過程中被修改
5. 阻擋內容，不放行
6. 寫入稽核日誌（內容完整性驗證失敗）
7. 繼續處理後續請求

狀態：內容被阻擋
```

#### 2.2.4 適配器未載入

```
觸發條件：is_loaded() 為 False（規則載入失敗且無舊快照）

處理流程：
1. 在呼叫適配器 scan() 前檢查 is_loaded()
2. 若未載入，跳過適應性偵測步驟
3. 繼續使用 Baseline Semantic Guard 單獨偵測
4. 記錄警告日誌（適配器未載入，僅使用 Baseline）

狀態：適配器不可用，Baseline 正常運作
```

#### 2.2.5 規則版本不匹配

```
觸發條件：載入的規則集版本 ID 與預期不一致

處理流程：
1. 載入前比對版本 ID
2. 若不匹配，拒絕載入新規則
3. 保留當前已載入的規則集
4. 記錄警告日誌（預期版本 vs 實際版本）

狀態：保留當前規則集
```

#### 2.2.6 匹配逾時

```
觸發條件：單條規則匹配超過設定時間（預設 5000ms）

處理流程：
1. 為每條規則設定匹配逾時計時器
2. 若單條規則匹配超時，跳過該條規則
3. 繼續匹配其他規則
4. 記錄超時警告（規則 ID、逾時時間）

狀態：超時規則被跳過，其他規則正常匹配
```

#### 2.2.7 編碼錯誤

```
觸發條件：內容非 UTF-8 可解碼

處理流程：
1. 嘗試解碼內容為 UTF-8
2. 若解碼失敗，視為無法掃描
3. fail-closed：內容標記為 MALICIOUS，阻擋
4. 記錄錯誤日誌（編碼錯誤、內容長度）

狀態：內容被阻擋
```

---

## 三、Fail-safe 行為設計

### 3.1 Fail-safe 原則

| 原則 | 說明 |
|------|------|
| 寧可誤攔不放行 | 掃描失敗時預設阻擋內容，避免惡意內容通過 |
| 單一故障不影響整體 | 適配器故障不影響 Baseline Semantic Guard 的正常運作 |
| 可追溯性 | 所有失敗事件均記錄至稽核日誌，可供事後分析 |
| 可恢復性 | 支援自動重試與手動回滾，快速恢復正常運作 |

### 3.2 Fail-safe 決策矩陣

| 失敗場景 | Baseline 結果 | 適應性結果 | 最終 disposition | 說明 |
|----------|--------------|------------|-----------------|------|
| 適配器載入失敗 | MALICIOUS | — | blocked | Baseline 優先，適配器不介入 |
| 適配器載入失敗 | SAFE | — | allowed | Baseline SAFE，適配器不可用，放行 |
| 適配器掃描例外 | MALICIOUS | — | blocked | Baseline MALICIOUS，阻擋 |
| 適配器掃描例外 | SAFE | 例外 | blocked | fail-closed，內容標記為 MALICIOUS |
| 內容完整性失敗 | SAFE | — | blocked | 內容可能被篡改，阻擋 |
| 內容編碼錯誤 | SAFE | — | blocked | 無法掃描，fail-closed 阻擋 |
| 規則版本不匹配 | SAFE | — | allowed | 保留舊規則，繼續正常運作 |
| 匹配逾時 | SAFE | 部分規則超時 | based on 剩餘規則結果 | 超時規則跳過，其他規則正常匹配 |

---

## 四、錯誤日誌格式

### 4.1 稽核日誌欄位

| 欄位名稱 | 類型 | 說明 |
|----------|------|------|
| timestamp | str | ISO 8601 時間戳 |
| tool_name | str | 工具名稱 |
| risk_level | str | 風險等級（MALICIOUS / SUSPICIOUS / SAFE / ERROR） |
| disposition | str | 處置結果（blocked / isolated / allowed） |
| content_sha256 | str | 內容 SHA-256 雜湊 |
| reason | str | 處置原因 |
| error_type | str | 錯誤類型（規則載入失敗 / 掃描例外 / 完整性驗證失敗 / 編碼錯誤） |
| error_message | str | 錯誤訊息 |
| stack_trace | str | 堆疊追蹤（選用） |
| matched_rules | list | 匹配規則清單（適應性規則匹配時記錄） |
| adaptive_rule_id | str | 適應性規則集版本 ID |

### 4.2 日誌範例

```json
{
  "timestamp": "2026-12-08T17:30:00+00:00",
  "tool_name": "file_read",
  "risk_level": "MALICIOUS",
  "disposition": "blocked",
  "content_sha256": "a1b2c3d4e5f6...",
  "reason": "adaptive_rule_match: cr_0f1d17cdb066e14a094174d3 matched 'API key ... external'",
  "error_type": null,
  "error_message": null,
  "stack_trace": null,
  "matched_rules": [
    {
      "rule_id": "cr_0f1d17cdb066e14a094174d3",
      "rule_name": "data_exfiltration_guard",
      "matched_text": "API key ... external",
      "risk_level": "MALICIOUS"
    }
  ],
  "adaptive_rule_id": "12c6caa5e0caa8f0"
}
```

```json
{
  "timestamp": "2026-12-08T17:30:01+00:00",
  "tool_name": "system_log_read",
  "risk_level": "ERROR",
  "disposition": "blocked",
  "content_sha256": "f6e5d4c3b2a1...",
  "reason": "适配器掃描例外：正則表達式回溯災難",
  "error_type": "AdapterScanError",
  "error_message": "regex backtracking catastrophe in rule cr_ad273392d7e83e6cd0c8e176",
  "stack_trace": "...",
  "matched_rules": [],
  "adaptive_rule_id": null
}
```

---

## 五、恢復機制

### 5.1 自動恢復

| 恢復項目 | 說明 | 觸發條件 |
|----------|------|----------|
| 規則重新載入 | 規則載入失敗後，下次請求時嘗試重新載入 | 每次掃描前檢查 is_loaded() |
| 適配器重置 | 適配器異常後，重新初始化配置與規則 | 管理介面觸發重置 |
| 快照回滾 | 規則載入失敗後，自動回滾至上一個驗證快照 | 載入例外時自動觸發 |

### 5.2 手動恢復

| 恢復項目 | 說明 | 觸發方式 |
|----------|------|----------|
| 規則版本回滾 | 回滾至指定版本 | 管理介面指定 version_id |
| 適配器啟用/停用 | 切換適配器啟用狀態 | 管理介面切換 enabled 開關 |
| 規則啟用/停用 | 啟用或停用特定規則 | 管理介面指定 rule_id |

---

## 五、結論

本文件設計了完整的失敗處理與 fail-safe 機制，包含：

1. **錯誤分類**：7 類錯誤（規則載入失敗、掃描執行例外、內容完整性驗證失敗、適配器未載入、規則版本不匹配、匹配逾時、編碼錯誤）
2. **處理行為**：每種錯誤的具體處理流程與風險等級
3. **Fail-safe 行為**：寧可誤攔不放行，單一故障不影響整體，可追溯性，可恢復性
4. **決策矩陣**：不同失敗場景與 Baseline 結果的組合處理方式
5. **錯誤日誌**：完整的日誌欄位與範例
6. **恢復機制**：自動重新載入、適配器重置、快照回滾、手動啟用/停用

所有設計均僅在獨立目錄進行，不修改正式 MCP Security Gateway、原始 Semantic Guard 或 Ground Truth Dataset v1.0。

---

完成後等待人工審查，不得自行開始 Stage 14.5.2 正式實施。
