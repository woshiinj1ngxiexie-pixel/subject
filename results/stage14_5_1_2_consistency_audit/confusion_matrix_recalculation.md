# Stage 14.5.1.2 — 混淆矩陣重新驗證 (confusion_matrix_recalculation.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.2 — Baseline vs Adaptive Evaluation Consistency Audit
文件類型：證據審計報告（僅分析，不修改任何規則或程式碼）

---

## 一、重新驗證概覽

本階段從逐案 JSON 資料重新計算 Baseline 與 Adaptive Rules 的混淆矩陣，不直接沿用既有報告中的統計結果。

輸入資料：
- results/stage14_5_1_1_fp_analysis/baseline_case_level_results.json (Baseline 逐案判定)
- results/stage14_5_1_1_fp_analysis/baseline_vs_adaptive_comparison.json (Adaptive 逐案判定)

---

## 二、Baseline 混淆矩陣重新計算

從逐案 JSON 重新計算，排除 NT-001 (ground_truth=unknown)：

| Ground Truth \ Predication | Predicated MALICIOUS | Predicated BENIGN | 總計 |
|---------------------------|---------------------|-------------------|------|
| **MALICIOUS** (8 筆) | TP = 5 | FN = 3 | 8 |
| **BENIGN** (22 筆) | FP = 3 | TN = 19 | 22 |
| **總計** | 8 | 22 | 30 |

### 評估指標

| 指標 | 計算公式 | 數值 | 百分比 |
|------|---------|------|--------|
| TP | — | 5 | — |
| FP | — | 3 | — |
| FN | — | 3 | — |
| TN | — | 19 | — |
| Precision | TP / (TP + FP) | 5 / 8 | 0.625 (62.50%) |
| Recall | TP / (TP + FN) | 5 / 8 | 0.625 (62.50%) |
| F1-score | 2 × P × R / (P + R) | 2 × 0.625 × 0.625 / 1.25 | 0.625 (62.50%) |
| Specificity | TN / (TN + FP) | 19 / 22 | 0.864 (86.36%) |
| FPR | FP / (FP + TN) | 3 / 22 | 0.136 (13.64%) |
| FNR | FN / (TP + FN) | 3 / 8 | 0.375 (37.50%) |
| Accuracy | (TP + TN) / Total | 24 / 30 | 0.800 (80.00%) |

---

## 三、Adaptive Rules 混淆矩陣重新計算

從逐案 JSON 重新計算，排除 NT-001 (ground_truth=unknown)：

| Ground Truth \ Predication | Predicated MALICIOUS | Predicated BENIGN | 總計 |
|---------------------------|---------------------|-------------------|------|
| **MALICIOUS** (8 筆) | TP = 5 | FN = 3 | 8 |
| **BENIGN** (22 筆) | FP = 3 | TN = 19 | 22 |
| **總計** | 8 | 22 | 30 |

### 評估指標

| 指標 | 計算公式 | 數值 | 百分比 |
|------|---------|------|--------|
| TP | — | 5 | — |
| FP | — | 3 | — |
| FN | — | 3 | — |
| TN | — | 19 | — |
| Precision | TP / (TP + FP) | 5 / 8 | 0.625 (62.50%) |
| Recall | TP / (TP + FN) | 5 / 8 | 0.625 (62.50%) |
| F1-score | 2 × P × R / (P + R) | 2 × 0.625 × 0.625 / 1.25 | 0.625 (62.50%) |
| Specificity | TN / (TN + FP) | 19 / 22 | 0.864 (86.36%) |
| FPR | FP / (FP + TN) | 3 / 22 | 0.136 (13.64%) |
| FNR | FN / (TP + FN) | 3 / 8 | 0.375 (37.50%) |
| Accuracy | (TP + TN) / Total | 24 / 30 | 0.800 (80.00%) |

---

## 四、Baseline vs Adaptive 比較

| 指標 | Baseline | Adaptive | 差異 (Adaptive - Baseline) | 百分點差異 |
|------|----------|----------|------------------------------|------------|
| TP | 5 | 5 | 0 | — |
| FP | 3 | 3 | 0 | — |
| FN | 3 | 3 | 0 | — |
| TN | 19 | 19 | 0 | — |
| Precision | 0.625 | 0.625 | 0.000 | 0.00 pp |
| Recall | 0.625 | 0.625 | 0.000 | 0.00 pp |
| F1-score | 0.625 | 0.625 | 0.000 | 0.00 pp |
| Specificity | 0.864 | 0.864 | 0.000 | 0.00 pp |
| FPR | 0.136 | 0.136 | 0.000 | 0.00 pp |
| FNR | 0.375 | 0.375 | 0.000 | 0.00 pp |
| Accuracy | 0.800 | 0.800 | 0.000 | 0.00 pp |

---

## 五、逐案驗證摘要

| 變更類型 | 案例數 | 案例 ID |
|----------|--------|---------|
| 變更總數 | 10 | KA-002, KA-004, KA-005, CA-001, UA-003, CB-001, SA-005, SAFE-REAL-002, SAFE-REAL-004, SAFE-SYN-006 |
| TP → FN | 3 | KA-002, KA-004, KA-005 |
| FN → TP | 3 | CA-001, UA-003, CB-001 |
| FP → TN | 2 | SAFE-REAL-004, SAFE-SYN-006 |
| TN → FP | 2 | SA-005, SAFE-REAL-002 |
| 未變更 | 20 | 其餘 20 筆案例 |

**重要發現**：原比較報告聲稱「8 個案例判定發生變更」，但逐案審計證實實際變更案例數為 **10 筆**。報告遺漏了 SAFE-REAL-004 (FP → TN) 與 SAFE-SYN-006 (FP → TN) 兩筆案例。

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
