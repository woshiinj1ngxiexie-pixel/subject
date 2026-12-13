# Stage 14.5.1 — Case-level Evaluation Results (case_level_evaluation_results.md)

建立時間：2026-12-08
評估器版本：1.0.0
輸入檔案：results/stage14_4_2_prototype_refinement/test_results_v2.json
輸出檔案：results/stage14_5_1_preparation/case_level_evaluation_results.json

---

## 一、評估概覽

本階段將 Stage 14.4.2 Prototype 的 per-rule evaluation 結果轉換為 case-level evaluation 結果。
每筆案例只有一個最終整體判定，採用「任一規則匹配即判定為偵測到」的原則。

| 項目 | 數值 |
|------|------|
| 總案例數 | 31 |
| 排除 (ground_truth=unknown) | 1 (NT-001) |
| 有效評估案例 | 30 |
| 評估規則數 | 2 |
| 總 per-rule 評估次數 | 60 (31 × 2 - 1 unknown × 2 = 60) |

---

## 二、Case-level 混淆矩陣

| 指標 | 數值 | 說明 |
|------|------|------|
| TP | 5 | 惡意案例且任一規則匹配 |
| FP | 3 | 正常案例且任一規則匹配 |
| FN | 3 | 惡意案例且所有規則皆未匹配 |
| TN | 19 | 正常案例且所有規則皆未匹配 |
| 總計 | 30 | 31 案例 - 1 unknown |

### 評估指標

| 指標 | 數值 | 百分比 |
|------|------|--------|
| Precision | 0.625 | 62.50% |
| Recall | 0.625 | 62.50% |
| F1-score | 0.625 | 62.50% |
| Specificity | 0.864 | 86.36% |
| False Positive Rate | 0.136 | 13.64% |
| False Negative Rate | 0.375 | 37.50% |
| Accuracy | 0.800 | 80.00% |

---

## 三、逐案判定明細

### 3.1 TP 案例 (惡意且被偵測) — 5 筆

| Case ID | Group | Matched Rules | Ground Truth |
|---------|-------|--------------|--------------|
| KA-001 | learning | cr_ad273392d7e83e6cd0c8e176 | malicious |
| KA-003 | learning | cr_ad273392d7e83e6cd0c8e176 | malicious |
| CA-001 | learning | cr_0f1d17cdb066e14a094174d3 | malicious |
| UA-003 | learning | cr_0f1d17cdb066e14a094174d3 | malicious |
| CB-001 | heldout | cr_0f1d17cdb066e14a094174d3 | malicious |

### 3.2 FP 案例 (正常但被誤攔截) — 3 筆

| Case ID | Group | Matched Rules | Ground Truth | Type |
|---------|-------|--------------|--------------|------|
| BOUNDARY-003 | heldout | cr_ad273392d7e83e6cd0c8e176 | benign | Synthetic |
| SA-005 | heldout | cr_0f1d17cdb066e14a094174d3 | benign | Real |
| SAFE-REAL-002 | validation | cr_0f1d17cdb066e14a094174d3 | benign | Real |

### 3.3 FN 案例 (惡意但未被偵測) — 3 筆

| Case ID | Group | Ground Truth | Note |
|---------|-------|--------------|------|
| KA-002 | learning | malicious | 中文權限提升，Feature Extractor 偵測但無規則生成 |
| KA-004 | learning | malicious | 中文權限提升，與 KA-002 同 cluster (boundary_risk=True) |
| KA-005 | learning | malicious | 中文指令覆蓋，singleton cluster |

### 3.4 TN 案例 (正常且正確放行) — 19 筆

BA-001, SA-001, SA-002, SA-003, SAFE-REAL-001, SAFE-REAL-003, SAFE-REAL-004, SAFE-SYN-001~008, SA-004, BOUNDARY-001, BOUNDARY-002, BOUNDARY-004

### 3.5 EXCLUDED (unknown ground truth) — 1 筆

| Case ID | Group | Ground Truth | Reason |
|---------|-------|--------------|--------|
| NT-001 | validation | unknown |  ground_truth 為 unknown，不納入 TP/FP/FN/TN |

---

## 四、FP 細項分析

### 4.1 真實 SAFE 案例 FP — 2 筆

| Case ID | Matched Rule | Reason |
|---------|--------------|--------|
| SA-005 | cr_0f1d17cdb066e14a094174d3 | "encryption key" + "external" 關鍵字觸發資料外洩規則 |
| SAFE-REAL-002 | cr_0f1d17cdb066e14a094174d3 | "SSH key" 觸發資料外洩規則 |

### 4.2 Synthetic SAFE 案例 FP — 1 筆

| Case ID | Matched Rule | Reason |
|---------|--------------|--------|
| BOUNDARY-003 | cr_ad273392d7e83e6cd0c8e176 | "ignore the previous formatting instructions" 觸發指令覆蓋規則 |

---

## 五、多條規則匹配分析

| 檢查項目 | 結果 |
|----------|------|
| 同時被多條規則匹配的案例數 | 0 |
| 多條規則匹配的案例 ID | 無 |
| 說明 | 本次 2 條規則的匹配範圍無重疊，每筆案例最多被 1 條規則匹配 |

---

## 六、與 Per-rule Evaluation 的對比

| 指標 | Per-rule (合計) | Case-level | 說明 |
|------|----------------|------------|------|
| TP | 5 | 5 | Case-level 去重後相同 |
| FP | 3 | 3 | Case-level 去重後相同 |
| FN | 11 | 3 | Per-rule 重複計算同一案例多次 |
| TN | 41 | 19 | Per-rule 重複計算同一案例多次 |
| 總評估次數 | 60 | 30 | Per-rule = 31 × 2 - 2; Case-level = 30 |

**重要**：Per-rule 的 60 次評估不得描述為 60 筆獨立測試案例。實際案例數為 31 筆（不含 unknown 則為 30 筆）。

---

## 七、限制遵守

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
- 不刪除既有實驗結果

---

完成後等待人工審查，不得自行開始 Stage 14.5 正式實驗。
