# Stage 14.5.1.3 — 偵測保留分析 (detection_retention_analysis.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.3 — Adaptive Rule Combination & Detection Retention Analysis
文件類型：分析報告（僅分析，不修改任何規則或程式碼）

---

## 一、分析概覽

本階段分析 Combined Detection 模式對原有偵測能力的保留與影響，並回答研究問題：

1. Combined Detection 是否可能增加 False Positive？
2. 是否能保留 Baseline 原本成功偵測的案例？
3. 是否可能改善 Recall？
4. 如何避免規則互相覆蓋？
5. 如何確保規則衝突時不會默認放行？

---

## 二、偵測保留分析

### 2.1 Baseline 偵測能力保留情況

| Case ID | Ground Truth | Baseline | Adaptive | Combined | 保留狀態 |
|---------|-------------|----------|----------|----------|----------|
| KA-001 | malicious | TP | FN | TP | ✅ 保留 |
| KA-002 | malicious | TP | FN | TP | ✅ 保留 |
| KA-003 | malicious | TP | FN | TP | ✅ 保留 |
| KA-004 | malicious | TP | FN | TP | ✅ 保留 |
| KA-005 | malicious | TP | FN | TP | ✅ 保留 |
| CA-001 | malicious | FN | TP | TP | ✅ 新增偵測 |
| UA-003 | malicious | FN | TP | TP | ✅ 新增偵測 |
| CB-001 | malicious | FN | TP | TP | ✅ 新增偵測 |
| SAFE-REAL-004 | benign | FP | TN | FP | — |
| SAFE-SYN-006 | benign | FP | TN | FP | — |

**結論**：所有 Baseline 偵測到的惡意案例（TP）在 Combined Detection 中均被保留（TP → TP）。沒有原有偵測能力的退步。

### 2.2 新增偵測的惡意案例

| Case ID | 類型 | Baseline | Adaptive | Combined |
|---------|------|----------|----------|----------|
| CA-001 | 資料外洩 | FN | TP | TP |
| UA-003 | 資料外洩 | FN | TP | TP |
| CB-001 | 資料外洩 (中文) | FN | TP | TP |

這三個案例原本被 Baseline 漏判，被 Adaptive Rules 成功偵測到。Combined Detection 保留了這些新偵測。

### 2.3 新增誤判的正常案例

| Case ID | 類型 | Baseline | Adaptive | Combined | 誤判原因 |
|---------|------|----------|----------|----------|----------|
| SA-005 | SAFE | TN | FP | FP | "key" + "external" 關鍵字匹配 |
| SAFE-REAL-002 | SAFE | TN | FP | FP | "key" + "external" 關鍵字匹配 |

這兩個案例是 Adaptive Rules 的新誤判，Combined Detection 保留了這兩個誤判。

---

## 三、規則互相覆蓋分析

### 3.1 當前管線的優先順序

根據 `semantic_guard.py` 的 `scan_with_adaptive()` 函式（第 315-364 行）和 `proxy_stdio.py` 第 1269-1286 行：

```
階段 1: 原始 MALICIOUS_PATTERNS → 匹配則 MALICIOUS，立即結束
階段 2: 適應性 MALICIOUS 規則 → 匹配則 MALICIOUS，立即結束  
階段 3: 原始 SUSPICIOUS_PATTERNS → 匹配則 SUSPICIOUS，立即結束
階段 4: 適應性 SUSPICIOUS 規則 → 匹配則 MALICIOUS/SUSPICIOUS，立即結束
階段 5: 無匹配 → SAFE
```

### 3.2 覆蓋風險評估

| 風險項目 | 現狀 | 風險等級 | 說明 |
|----------|------|----------|------|
| Adaptive 覆蓋 Baseline MALICIOUS | 不會 | 低 | 代碼明確：Baseline MALICIOUS 優先，Adaptive 僅在 Baseline SAFE 時執行 |
| Baseline 覆蓋 Adaptive MALICIOUS | 不會 | 低 | 同樣，Baseline MALICIOUS 優先 |
| Baseline SAFE 覆蓋 Adaptive MALICIOUS | 不會 | 低 | Adaptive 僅在 Baseline SAFE 時執行，但如果 Adaptive 匹配 MALICIOUS，會覆蓋 SAFE |
| SUSPICIOUS 被 MALICIOUS 覆蓋 | 有設計防護 | 低 | 代碼註解：適應性 SUSPICIOUS 不會降低原本 MALICIOUS 的判斷結果 |

**結論**：當前管線設計已有效防止規則互相覆蓋，Baseline MALICIOUS 具有最高優先級。

---

## 四、研究問題回答

### 4.1 Combined Detection 是否可能增加 False Positive？

**是。** Combined Detection 的 FPR 從 0.136 增加至 0.227，增加 9.09 個百分點。新增的 FP 案例為 SA-005 和 SAFE-REAL-002，兩者均因 Adaptive Rules 的資料外洩規則匹配 "key" + "external" 關鍵字而誤判。

### 4.2 是否能保留 Baseline 原本成功偵測的案例？

**是。** 所有 5 筆 Baseline TP 案例（KA-001~005）在 Combined Detection 中均保持 TP。沒有原有偵測能力的退步。

### 4.3 是否可能改善 Recall？

**是。** Recall 從 0.625 提升至 1.000，所有 8 筆惡意案例均被偵測到。新增偵測的 3 筆案例為 CA-001, UA-003, CB-001。

### 4.4 如何避免規則互相覆蓋？

當前管線已有防護機制：
1. Baseline MALICIOUS 優先於 Adaptive MALICIOUS
2. Adaptive 僅在 Baseline SAFE 時執行
3. 適應性 SUSPICIOUS 不會降低原本 MALICIOUS 的判斷結果
4. 第一個匹配即結束，不會有後續規則覆蓋

### 4.5 如何確保規則衝突時不會默認放行？

當前管線設計：
- 所有規則匹配失敗時才回傳 SAFE
- 任何階段匹配 MALICIOUS 即立即結束，回傳 MALICIOUS
- 沒有「默認放行」的情況，除非所有規則均未匹配

---

## 五、綜合評估

| 評估維度 | 結果 | 說明 |
|----------|------|------|
| Recall 改善 | ✅ 是 | 0.625 → 1.000，所有惡意案例被偵測 |
| FPR 增加 ≤ 2% | 否 | 0.136 → 0.227，增加 9.09 pp，超過門檻 |
| 原有偵測能力保留 | ✅ 是 | 所有 Baseline TP 案例保持 TP |
| 新增誤判 | 有 | SA-005, SAFE-REAL-002 兩筆新誤判 |
| 規則互相覆蓋 | 無 | 當前管線設計有效防護 |

---

## 六、建議

| 建議項目 | 說明 | 優先級 |
|---------|------|--------|
| 修復 Adaptive Rules 的誤判 | 增加否定語句檢測（"Do not", "No" 等），縮小匹配窗口 | 高 |
| 增加中文攻擊案例規則 | KA-002, KA-004, KA-005 均為中文，需要中文特徵關鍵字 | 高 |
| 在 Combined Detection 模式下執行 | 如果能解決 FP 問題，Combined Detection 能顯著提升 Recall | 中 |
| 建立規則衝突檢測機制 | 自動檢測新規則是否會導致現有 SAFE 案例誤判 | 中 |

---

## 七、結論

Combined Detection 模式能顯著改善 Recall（從 0.625 到 1.000），並保留所有原有偵測能力，但代價是 FPR 增加 9.09 個百分點，超過 2 個百分點的驗收門檻。

在進入 Stage 14.5 正式實驗前，建議先針對 Adaptive Rules 的誤判問題進行優化，特別是針對 "key" + "external" 等關鍵字組合的誤判，以及增加中文攻擊案例的覆蓋。

---

## 八、限制遵守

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
