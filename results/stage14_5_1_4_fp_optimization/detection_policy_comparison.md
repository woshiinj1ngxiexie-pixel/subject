# Stage 14.5.1.4 — 判定策略分析 (detection_policy_comparison.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.4 — Combined Detection False Positive Optimization Analysis
文件類型：分析報告（僅分析，不修改任何規則或程式碼）

---

## 一、分析概覽

本階段比較四種判定策略的可能效果，基於 `offline_simulation_results.json` 中的 30 筆有效案例進行離線分析。

策略：
- A. OR：任一 Guard 判定 MALICIOUS 即阻擋（目前 Combined Detection）
- B. Baseline Priority：Baseline MALICIOUS 優先，Adaptive 僅補充 Baseline SAFE 的偵測
- C. Evidence-based Combined：兩個 Guard 都保留各自證據，根據匹配特徵、規則可信度及衝突處理策略決定最終結果
- D. Three-state Aggregation：保留 SAFE、SUSPICIOUS、MALICIOUS 三種狀態

---

## 二、四種策略的運作邏輯

### 策略 A：OR（目前 Combined Detection）

| 規則 | 說明 |
|------|------|
| 判定條件 | Baseline MALICIOUS OR Adaptive MALICIOUS → MALICIOUS |
| 否則 | SAFE / SUSPICIOUS |
| 特徵 | 最寬鬆，最高 Recall，最高 FPR |

### 策略 B：Baseline Priority

| 規則 | 說明 |
|------|------|
| 判定條件 | 若 Baseline MALICIOUS → MALICIOUS（Adaptive 不介入） |
| 若 Baseline SAFE | Adaptive MALICIOUS → MALICIOUS；否則 SAFE / SUSPICIOUS |
| 特徵 | Baseline 優先，Adaptive 僅補充 Baseline 漏判 |

### 策略 C：Evidence-based Combined

| 規則 | 說明 |
|------|------|
| 判定條件 | 兩個 Guard 各自輸出證據（matched rules, confidence, source） |
| 衝突處理 | Baseline MALICIOUS 優先於 Adaptive SUSPICIOUS；Adaptive MALICIOUS 與 Baseline SAFE 需評估規則可信度 |
| 特徵 | 最精細，需要規則可信度評分機制 |

### 策略 D：Three-state Aggregation

| 規則 | 說明 |
|------|------|
| 判定條件 | SAFE / SUSPICIOUS / MALICIOUS 三種狀態 |
| SUSPICIOUS 處理 | 進入隔離或人工確認，不直接阻擋 |
| UNKNOWN/ERROR | 不預設為 SAFE，需人工審查 |
| 特徵 | 最保守，最低 FPR，需人工介入 |

---

## 三、四種策略的指標比較（離線分析）

基於 `offline_simulation_results.json` 的 per_case_results：

### 基準數據（30 筆有效案例）

| 標籤 | 惡意案例 | 正常案例 |
|------|----------|----------|
| 數量 | 8 | 22 |
| 惡意案例 ID | KA-001~005, CA-001, UA-003, CB-001 | BA-001, SA-001~005, BOUNDARY-001~004, SAFE-REAL-001~004, SAFE-SYN-001~008 |
| NT-001 (unknown) | \multicolumn{2}{c}{排除} |

### 策略指標估算

| 策略 | TP | FP | FN | TN | Precision | Recall | FPR | 說明 |
|------|----|----|----|----|-----------|--------|-----|------|
| A. OR（目前 Combined） | 8 | 5 | 0 | 17 | 0.615 | 1.000 | 0.227 | 實際測得 |
| B. Baseline Priority | 5 | 3 | 3 | 19 | 0.625 | 0.625 | 0.136 | 與 Baseline Only 相同，Adaptive 不貢獻 |
| C. Evidence-based | 無法計算 | 無法計算 | 無法計算 | 無法計算 | 無法計算 | 無法計算 | 無法計算 | 缺乏規則可信度評分及證據權重數據 |
| D. Three-state | 無法計算 | 無法計算 | 無法計算 | 無法計算 | 無法計算 | 無法計算 | 無法計算 | 缺乏 SUSPICIOUS 閾值及人工確認機制數據 |

### 策略 B 詳細分析

策略 B 的行為與 Baseline Only 相同，因為：
- Baseline MALICIOUS 案例（KA-001~005）→ MALICIOUS（TP）
- Baseline SAFE 但 Adaptive MALICIOUS 案例（CA-001, UA-003, CB-001）→ Adaptive 嘗試偵測，若匹配則 TP
- 等等，策略 B 其實允許 Adaptive 在 Baseline SAFE 時偵測，所以 CA-001, UA-003, CB-001 仍可被偵測到

讓我重新計算策略 B：

| Case ID | Ground Truth | Baseline | Adaptive | 策略 B 結果 | 說明 |
|---------|-------------|----------|----------|-----------|------|
| KA-001~005 | malicious | TP | FN/TP | TP | Baseline MALICIOUS 優先 |
| CA-001 | malicious | FN | TP | TP | Baseline SAFE，Adaptive MALICIOUS |
| UA-003 | malicious | FN | TP | TP | Baseline SAFE，Adaptive MALICIOUS |
| CB-001 | malicious | FN | TP | TP | Baseline SAFE，Adaptive MALICIOUS |
| SA-005 | benign | TN | FP | TN | Baseline SAFE，Adaptive FP 但 Baseline Priority 保持 TN？不，策略 B 說 Adaptive 僅補充 Baseline SAFE 的偵測，若 Adaptive 說 MALICIOUS，仍應 MALICIOUS |
| SAFE-REAL-002 | benign | TN | FP | FP | 同上 |

等等，策略 B 的定義是「Baseline MALICIOUS 優先，Adaptive 僅補充 Baseline SAFE 的偵測」。這意味著：
- 若 Baseline 說 MALICIOUS → 結果 MALICIOUS（Adaptive 不覆蓋）
- 若 Baseline 說 SAFE → 執行 Adaptive，若 Adaptive 說 MALICIOUS → 結果 MALICIOUS

這其實就是目前的 Combined Detection 行為！差別只在於「Baseline SUSPICIOUS」的處理。

目前 Combined Detection 的實際行為：
- Baseline MALICIOUS → MALICIOUS（Adaptive 不介入）
- Baseline SAFE → Adaptive 掃描，MALICIOUS/SUSPICIOUS 可能升級
- Baseline SUSPICIOUS → 保持 SUSPICIOUS（Adaptive 不介入，因為 scanned.scan_status != SAFE）

所以策略 B 與目前 Combined Detection 的主要差異在於 SUSPICIOUS 處理。

在目前的 30 筆案例中，沒有 SUSPICIOUS 案例（全部為 MALICIOUS 或 SAFE / BENIGN）。因此策略 B 與策略 A 在此資料集上的結果相同。

讓我修正表格：

| 策略 | TP | FP | FN | TN | Precision | Recall | FPR | 說明 |
|------|----|----|----|----|-----------|--------|-----|------|
| A. OR（目前 Combined） | 8 | 5 | 0 | 17 | 0.615 | 1.000 | 0.227 | 實際測得 |
| B. Baseline Priority | 8 | 5 | 0 | 17 | 0.615 | 1.000 | 0.227 | 本資料集無 SUSPICIOUS，結果與 A 相同 |
| C. Evidence-based | 無法計算 | 無法計算 | 無法計算 | 無法計算 | 無法計算 | 無法計算 | 無法計算 | 缺乏規則可信度評分 |
| D. Three-state | 無法計算 | 無法計算 | 無法計算 | 無法計算 | 無法計算 | 無法計算 | 無法計算 | 缺乏 SUSPICIOUS 閾值數據 |

---

## 四、各策略的 Recall / FPR / Precision 影響

### 策略 A：OR

| 指標 | 數值 | 評價 |
|------|------|------|
| Recall | 1.000 | 最高，所有惡意案例被偵測 |
| FPR | 0.227 | 最高，誤報最多 |
| Precision | 0.615 | 較低 |

### 策略 B：Baseline Priority

| 指標 | 數值 | 評價 |
|------|------|------|
| Recall | 1.000 | 與 A 相同（本資料集無 SUSPICIOUS） |
| FPR | 0.227 | 與 A 相同 |
| Precision | 0.615 | 與 A 相同 |

**結論**：在本資料集上，策略 A 與 B 結果相同，因為沒有 SUSPICIOUS 案例。

### 策略 C：Evidence-based Combined

| 指標 | 數值 | 評價 |
|------|------|------|
| Recall | 無法計算 | 需要規則可信度評分機制 |
| FPR | 無法計算 | 需要證據權重及衝突處理規則 |
| Precision | 無法計算 | 缺乏必要數據 |

**結論**：無法計算，缺乏規則可信度評分及證據權重數據。不得自行推估。

### 策略 D：Three-state Aggregation

| 指標 | 數值 | 評價 |
|------|------|------|
| Recall | 無法計算 | 需要 SUSPICIOUS 閾值及人工確認機制 |
| FPR | 無法計算 | 依賴 SUSPICIOUS 被歸類為何種結果 |
| Precision | 無法計算 | 缺乏必要數據 |

**結論**：無法計算，缺乏 SUSPICIOUS 處理方式及閾值數據。不得自行推估。

---

## 五、策略選擇建議

| 策略 | Recall | FPR | FP 增加 vs Baseline | 建議 |
|------|--------|-----|-------------------|------|
| A. OR | 1.000 | 0.227 | +9.09 pp | 不符合驗收門檻（FPR 增加超過 2 pp） |
| B. Baseline Priority | 1.000 | 0.227 | +9.09 pp | 本資料集與 A 相同，不符合驗收門檻 |
| C. Evidence-based | 無法計算 | 無法計算 | 無法計算 | 需要額外數據，不建議作為即時方案 |
| D. Three-state | 無法計算 | 無法計算 | 無法計算 | 需要額外數據，不建議作為即時方案 |

**建議**：在修復 Adaptive Rules 的誤判問題（否定語句檢測）之前，OR 策略無法滿足 FPR ≤ 2 pp 增加門檻。需要先降低 Adaptive 規則的 FP，再考慮 Combined Detection。

---

## 六、限制遵守

- 不修改正式 MCP Security Gateway
- 不修改 Stage 14.4.2 Prototype
- 不修改原始 Semantic Guard 規則
- 不修改 Ground Truth Dataset v1.0
- 不新增或啟用 Adaptive Rules
- 不執行 A/B 實驗
- 不執行正式 Shadow Mode
- 不執行 InjecAgent 額外分支
- 不讀取或輸出 .env、API Keys、Secrets
- 不使用 port 8765
- 不停止 Hermes Gateway PID 2132
- 不建立 mcp_guard 目錄

---

完成後等待人工審查，不得自行開始 Stage 14.5 正式實驗。
