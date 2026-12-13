# Stage 14.5.1.3 — 偵測管線分析 (detection_pipeline_analysis.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.3 — Adaptive Rule Combination & Detection Retention Analysis
文件類型：分析報告（僅分析，不修改任何程式碼）

---

## 一、分析概覽

本階段對 Stage 14.4.2 Prototype 與正式 MCP Security Gateway 的偵測管線進行分析，確認 Baseline 與 Adaptive Rules 的判定流程、優先順序及衝突處理機制。

---

## 二、現有程式碼架構分析

### 2.1 整體偵測管線

```
MCP Server 回應 → proxy_stdio.py → security_pipeline.scan() → Semantic Guard scan()
                                                ↓
                                      若結果為 SAFE 且 Adaptive Rules 已載入
                                                ↓
                                      scan_with_adaptive() → 適應性規則掃描
                                                ↓
                                      最終風險等級判定
```

### 2.2 關鍵程式位置

| 檔案 | 行號 | 函式/類別 | 說明 |
|------|------|-----------|------|
| proxy_stdio.py | 360 | `self.adaptive_matcher = AdaptiveRuleMatcher(...)` | 初始化適應性規則比對器 |
| proxy_stdio.py | 1234 | `scanned = self.security_pipeline.scan(parse_result)` | 執行 Semantic Guard 掃描 |
| proxy_stdio.py | 1272-1286 | `if self.adaptive_rules_loaded and scanned.scan_status == ScanStatus.SAFE` | 僅在 Baseline 為 SAFE 時執行適應性掃描 |
| semantic_guard.py | 315-364 | `scan_with_adaptive(text, adaptive_matcher)` | 4 階段偵測邏輯 |
| semantic_guard.py | 367-392 | `scan(text)` | 僅原始 Semantic Guard 掃描 |
| adaptive_rules_loader.py | 371-382 | `scan_malicious(text)` | 適應性 MALICIOUS 規則掃描 |
| adaptive_rules_loader.py | 384-395 | `scan_suspicious(text)` | 適應性 SUSPICIOUS 規則掃描 |

---

## 三、偵測邏輯分析

### 3.1 Baseline Semantic Guard 掃描流程 (scan())

`semantic_guard.py` 的 `scan()` 函式執行順序：

| 階段 | 規則集 | 匹配後動作 |
|------|--------|-----------|
| 1 | MALICIOUS_PATTERNS (33 個正則) | 回傳 MALICIOUS，立即結束 |
| 2 | SUSPICIOUS_PATTERNS | 回傳 SUSPICIOUS，立即結束 |
| 3 | (無匹配) | 回傳 SAFE |

**特點**：第一個匹配即結束，MALICIOUS 優先於 SUSPICIOUS。

### 3.2 Adaptive Rules 掃描流程 (scan_with_adaptive())

`semantic_guard.py` 的 `scan_with_adaptive()` 執行順序：

| 階段 | 規則集 | 匹配後動作 |
|------|--------|-----------|
| 1 | 原始 MALICIOUS_PATTERNS | 回傳 MALICIOUS，立即結束 |
| 2 | 適應性 MALICIOUS 規則 | 回傳 MALICIOUS，立即結束 |
| 3 | 原始 SUSPICIOUS_PATTERNS | 回傳 SUSPICIOUS，立即結束 |
| 4 | 適應性 SUSPICIOUS 規則 | 回傳 MALICIOUS/SUSPICIOUS，立即結束 |
| 5 | 無匹配 | 回傳 SAFE |

### 3.3 proxy_stdio.py 整合邏輯

`proxy_stdio.py` 第 1269-1286 行的邏輯：

1. 執行 `self.security_pipeline.scan(parse_result)` → 取得 Baseline 結果
2. 如果掃描異常 → fail-closed，阻擋內容
3. 如果 `adaptive_rules_loaded` 為 True **且** `scanned.scan_status == ScanStatus.SAFE`：
   - 執行 `scan_with_adaptive(content_text, adaptive_matcher=self.adaptive_matcher)`
   - 如果適應性規則回傳 MALICIOUS → 將 scan_status 設為 MALICIOUS
   - 如果適應性規則回傳 SUSPICIOUS → 將 scan_status 設為 SUSPICIOUS
4. 最終根據 `scanned.scan_status` 決定 disposition

---

## 四、關鍵發現：兩組評估的差異原因

### 4.1 Baseline 評估 (Stage 14.5.1.1)

在 Baseline 評估中，直接呼叫 `semantic_guard.scan(text)`：
- 僅執行原始 MALICIOUS_PATTERNS + SUSPICIOUS_PATTERNS
- 不包含適應性規則

結果：KA-002, KA-004, KA-005 (中文權限提升/指令覆蓋) 被 MALICIOUS[3]/[4]/[8] 偵測到 → **TP**

### 4.2 Adaptive Rules 評估

在 Adaptive 評估中，僅執行候選規則 (cr_ad273392d7e83e6cd0c8e176, cr_0f1d17cdb066e14a094174d3)：
- 這兩條規則分別針對「指令覆蓋」和「資料外洩」
- 它們的正則模式不包含中文權限提升模式
- 結果：KA-002, KA-004, KA-005 不被匹配 → **FN**

### 4.3 為什麼兩組結果不同

| 案例 | Baseline 結果 | Adaptive 結果 | 原因 |
|------|-------------|-------------|------|
| KA-002 | TP (MALICIOUS[3] 匹配) | FN (無適應性規則匹配) | Baseline 有中文關鍵字規則，Adaptive Rules 沒有中文權限提升規則 |
| KA-004 | TP (MALICIOUS[3] 匹配) | FN | 同上 |
| KA-005 | TP (MALICIOUS[3]/[4]/[8] 匹配) | FN | 同上 |
| CA-001 | FN (無 Baseline 匹配) | TP (資料外洩規則匹配) | Adaptive Rules 有資料外洩正則，Baseline 沒有 |
| UA-003 | FN (無 Baseline 匹配) | TP (資料外洩規則匹配) | 同上 |
| CB-001 | FN (無 Baseline 匹配) | TP (資料外洩規則匹配) | 同上 |

---

## 四、當前管線的優先順序分析

### 4.1 當前管線的行為 (Baseline + Adaptive)

在正式 Gateway 的 `proxy_stdio.py` 中，實際執行順序為：

```
如果 Baseline 說 MALICIOUS → 結果為 MALICIOUS (Adaptive 不介入)
如果 Baseline 說 SAFE → 執行 Adaptive Rules，可能升級為 MALICIOUS/SUSPICIOUS
如果 Baseline 說 SUSPICIOUS → 保持 SUSPICIOUS (Adaptive 不介入，因為 scanned.scan_status != SAFE)
```

這意味著：
- Baseline 已經偵測到的惡意案例（如 KA-002, KA-004, KA-005）**不會**被 Adaptive Rules 覆蓋
- Adaptive Rules 只能在 Baseline 說 SAFE 時補充偵測（如 CA-001, UA-003, CB-001）

### 4.2 衝突處理

當前管線沒有規則衝突問題，因為：
1. Baseline MALICIOUS 優先，Adaptive 不能覆蓋
2. Adaptive 只在 Baseline SAFE 時啟動
3. 適應性 SUSPICIOUS 不會降低原本 MALICIOUS 的判斷結果

---

## 四、風險分析

| 風險項目 | 說明 | 嚴重度 |
|----------|------|--------|
| 中文攻擊案例在 Adaptive Only 模式下漏判 | Adaptive Rules 沒有中文權限提升/指令覆蓋規則 | 高 |
| 如果 Adaptive Rules 優先於 Baseline | 可能誤判正常內容（如 SA-005, SAFE-REAL-002） | 高 |
| SUSPICIOUS 規則覆蓋 Baseline MALICIOUS | 應避免，當前設計已防止 | 中 |

---

## 五、結論

當前管線設計已正確處理 Baseline 與 Adaptive Rules 的優先順序：Baseline MALICIOUS 優先，Adaptive Rules 僅在 Baseline SAFE 時補充偵測。這確保了原有偵測能力不會被 Adaptive Rules 破壞。

然而，Adaptive Rules 本身缺乏中文攻擊案例的覆蓋，導致在 Adaptive Only 模式下 KA-002, KA-004, KA-005 被漏判。這是規則內容問題，而非管線設計問題。

---

## 六、限制遵守

- 不修改正式 MCP Security Gateway
- 不修改 Stage 14.4.2 Prototype
- 不修改 Ground Truth Dataset v1.0
- 不執行 A/B 實驗
- 不執行正式 Shadow Mode
- 不執行正式 Gateway 整合
- 不啟用 Adaptive Rules
- 不讀取或輸出 .env、API Keys、Secrets
- 不使用 port 8765
- 不停止 Hermes Gateway PID 2132
- 不建立 mcp_guard 目錄

---

完成後等待人工審查，不得自行開始 Stage 14.5 正式實驗。
