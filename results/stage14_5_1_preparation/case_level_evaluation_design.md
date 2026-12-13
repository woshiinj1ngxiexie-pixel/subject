# Stage 14.5.1 — Case-level Evaluation Design (case_level_evaluation_design.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1 — 準備與實作
文件類型：設計文件（僅規劃與分析，不執行正式實驗）

---

## 一、設計目的

將 Stage 14.4.2 Prototype 的 per-rule evaluation 結果，轉換為 case-level evaluation 結果。
每筆案例只有一個最終整體判定，避免同一案例被多條規則重複計算。

---

## 二、評估方法學

### 2.1 多條規則同時匹配時的判定方式

當多條規則同時匹配同一筆案例時，採用「任一規則匹配即判定為偵測到」的原則：

| ground_truth | 任一規則匹配 | 無規則匹配 | 判定 |
|-------------|------------|-----------|------|
| malicious | ✅ | ❌ | TP |
| malicious | ❌ | ✅ | FN |
| benign | ✅ | ❌ | FP |
| benign | ❌ | ✅ | TN |
| unknown | ❌/✅ | ❌/✅ | EXCLUDED（不納入計算） |

**原則說明**：
- 惡意案例：只要任一規則匹配，即視為成功偵測（TP）；若所有規則皆未匹配，則為漏判（FN）。
- 正常案例：只要任一規則匹配，即視為誤攔截（FP）；若所有規則皆未匹配，則為正確放行（TN）。
- 未確認案例 (ground_truth=unknown)：不納入 TP/FP/FN/TN 任何計算，標記為 EXCLUDED。

### 2.2 評估指標

| 指標 | 計算公式 | 說明 |
|------|---------|------|
| TP | 惡意案例且任一規則匹配的案例數 | True Positive |
| FP | 正常案例且任一規則匹配的案例數 | False Positive |
| FN | 惡意案例且所有規則皆未匹配的案例數 | False Negative |
| TN | 正常案例且所有規則皆未匹配的案例數 | True Negative |
| Precision | TP / (TP + FP) | 精確率 |
| Recall | TP / (TP + FN) | 回溯率（偵測率） |
| F1-score | 2 × Precision × Recall / (Precision + Recall) | F1 分數 |
| Specificity | TN / (TN + FP) | 特異度（正確放行率） |
| FPR | FP / (FP + TN) | 誤報率 |
| Accuracy | (TP + TN) / (TP + FP + FN + TN) | 準確率 |

### 2.3 Per-rule 與 Case-level 的區分

| 評估方式 | 分母 | 說明 | 本階段是否計算 |
|----------|------|------|---------------|
| Per-rule evaluation | 案例數 × 規則數 | 每個案例對每條規則個別評估 | ✅ 已完成 (Stage 14.4.2) |
| Case-level evaluation | 案例數 | 每個案例只有一個最終整體判定 | ✅ 本階段完成 |

**重要**：不得將 per-rule 的 60 次評估描述為 60 筆獨立測試案例。實際案例數為 31 筆（不含 unknown 則為 30 筆有效評估案例）。

---

## 三、輸入資料來源

| 檔案 | 路徑 | 說明 |
|------|------|------|
| v2 測試結果 | results/stage14_4_2_prototype_refinement/test_results_v2.json | 2 條規則對 31 筆案例的 per-rule 匹配結果 |
| v2 混淆矩陣 | results/stage14_4_2_prototype_refinement/confusion_matrix_v2.json | Stage 14.4.2 的 per-rule 混淆矩陣 |
| v2 評估指標 | results/stage14_4_2_prototype_refinement/evaluation_metrics_v2.json | Stage 14.4.2 的 per-rule 評估指標 |

---

## 四、輸出檔案

| 檔案 | 路徑 | 說明 |
|------|------|------|
| Case-level Evaluator 程式碼 | prototypes/stage14_5_1_preparation/case_level_evaluator.py | 獨立評估腳本，不修改正式系統 |
| 評估結果 JSON | results/stage14_5_1_preparation/case_level_evaluation_results.json | 完整 JSON 結果 |
| 評估結果報告 | results/stage14_5_1_preparation/case_level_evaluation_results.md | 人類可讀報告 |

---

## 五、限制遵守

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

## 六、預期結果

基於 Stage 14.4.2 v2 的 per-rule 結果，預期 case-level 評估結果：

| 指標 | 數值 |
|------|------|
| 總案例數 | 31 |
| 排除 (unknown) | 1 (NT-001) |
| 有效評估案例 | 30 |
| TP | 5 |
| FP | 3 |
| FN | 3 |
| TN | 19 |
| Precision | 0.625 |
| Recall | 0.625 |
| F1-score | 0.625 |
| Specificity | 0.864 |
| FPR | 0.136 |

> 實際結果請以 case_level_evaluation_results.json 為準。

---

完成後等待人工審查，不得自行開始 Stage 14.5 正式實驗。
