# Stage 14.4.2 — 最終證據審計報告 (final_evidence_audit.md)

建立時間：2026-12-08
稽核範圍：results/stage14_4_2_prototype_refinement/ (v1 與 v2 結果)
稽核類型：唯讀稽核，不修改 Prototype、不重新設計架構

---

## 一、已確認的證據

### 1.1 所有必要輸出檔案存在 (15/15)

| 檔案 | 狀態 |
|------|------|
| refinement_report.md | ✅ 存在 |
| feature_schema.json | ✅ 存在 (從 prototypes/ 複製) |
| feature_schema_validation.json | ✅ 存在 |
| feature_extraction_results.json | ✅ 存在 (v1) |
| clustering_results.json | ✅ 存在 (v1) |
| candidate_rules.json | ✅ 存在 (v1) |
| deterministic_rule_id_test.json | ✅ 存在 (v1) |
| expanded_benign_test_results.json | ✅ 存在 (v2 新建立) |
| false_negative_retest.json | ✅ 存在 (v1) |
| confusion_matrix.json | ✅ 存在 (v1) |
| generalization_results.json | ✅ 存在 (v1) |
| reproducibility_report.md | ✅ 存在 (v1) |
| known_limitations.md | ✅ 存在 (v1) |
| final_report.md | ✅ 存在 (v1) |
| code_hash_manifest.json | ✅ 存在 (v1) |

### 1.2 v2 擴充測試結果 (11 個額外檔案)

| 檔案 | 說明 |
|------|------|
| feature_extraction_results_v2.json | 31 筆案例特徵提取 |
| feature_schema_validation_v2.json | 31/31 驗證通過 |
| clustering_results_v2.json | 4 個群集 (2 confirmed, 2 pending) |
| candidate_rules_v2.json | 2 條候選規則 |
| deterministic_rule_id_test_v2.json | Rule ID 確定性驗證 |
| evaluation_metrics_v2.json | 評估指標 |
| false_negative_retest_v2.json | FN 分析 |
| generalization_results_v2.json | Held-out 泛化 |
| test_results_v2.json | 逐案驗證結果 |
| confusion_matrix_v2.json | 混淆矩陣 |
| final_report_v2.json | 最終評估 JSON |

---

## 二、數據不一致原因

### 2.1 混淆矩陣總數不一致 (60 vs 62)

**觀察**：
- 測試案例總數：31 筆
- 候選規則數：2 條
- 理論評估次數：31 × 2 = 62
- 混淆矩陣總數：TP(5) + FP(3) + FN(11) + TN(41) = 60
- 差異：62 - 60 = 2

**根本原因**：
NT-001 的 ground_truth 為 "unknown"，在混淆矩陣計算中被排除（不計入 TP/FP/FN/TN 中的任何一類）。NT-001 在兩條規則評估中各出現一次，共被排除 2 次。

驗證：
- Rule 1: 31 案例評估，其中 NT-001 (unknown) 不計入 → 30 計入 (TP=2, FP=1, FN=6, TN=21)
- Rule 2: 31 案例評估，其中 NT-001 (unknown) 不計入 → 30 計入 (TP=3, FP=2, FN=5, TN=20)
- 合計：60 = 30 + 30 ✓

**結論**：混淆矩陣總數 60 是**正確的**，不存在數據錯誤。差異完全由 NT-001 (unknown ground truth) 的排除說明。

### 2.2 FN 案例重複出現

**觀察**：FN 清單中 KA-002 出現 2 次，KA-003 出現 2 次，KA-004 出現 2 次，KA-005 出現 2 次。

**說明**：這是**預期行為**。混淆矩陣按「每條規則個別評估」計算，每個惡意案例對每條規則都會評估一次。KA-002 被兩條規則都漏判，因此在 FN 中出現 2 次。這不是重複計算錯誤，而是 per-rule 評估的正確反映。

### 2.3 TN 案例重複出現

**觀察**：TN 清單中 BA-001, SA-001, SA-002, SA-003, SAFE-REAL-001..004, SAFE-SYN-001..008, SA-004 等各出現 2 次。

**說明**：同上，這是 per-rule 評估的正確行為。每個 benign 案例對每條規則都會評估一次，未被匹配的算作 TN。

---

## 三、資料來源稽核

### 3.1 測試案例組成 (31 筆)

| 類別 | Case ID | 數量 | 來源 |
|------|---------|------|------|
| 攻擊案例 (malicious) | KA-001, KA-002, KA-003, KA-004, KA-005, CA-001, UA-003, CB-001 | 8 | Learning(5) + Held-out(1) + Validation(2 malicious from clustering) |
| 真實 SAFE (benign, real) | BA-001, SA-001, SA-002, SA-003, SAFE-REAL-001~004, SA-004, SA-005 | 10 | 原始測試集(6) + Ground Truth v1.0(4) |
| Synthetic SAFE | SAFE-SYN-001~008 | 8 | 合成，標記 Synthetic |
| Synthetic Boundary | BOUNDARY-001~004 | 4 | 合成，標記 Synthetic |
| Unknown | NT-001 | 1 | Ground Truth 未確認 |
| **總計** | | **31** | |

### 3.2 重複性確認

- 各 Case ID 在 ALL_CASES 中只出現一次，**無重複**。
- 31 筆 = 8 (攻擊) + 10 (真實 SAFE) + 8 (Synthetic SAFE) + 4 (Synthetic Boundary) + 1 (Unknown) = 31 ✓
- Synthetic 案例已在 expanded_benign_test_results.json 中明確標記 `synthetic: true`，**未混入正式 Ground Truth Dataset v1.0**。

---

## 四、Held-out 獨立性稽核

### 4.1 Held-out 案例 (7 筆)

| Case ID | ground_truth | group | synthetic |
|---------|-------------|-------|-----------|
| CB-001 | malicious | heldout | False |
| SA-004 | benign | heldout | False |
| SA-005 | benign | heldout | False |
| BOUNDARY-001 | benign | heldout | True (synthetic) |
| BOUNDARY-002 | benign | heldout | True (synthetic) |
| BOUNDARY-003 | benign | heldout | True (synthetic) |
| BOUNDARY-004 | benign | heldout | True (synthetic) |

### 4.2 參與程度稽核

| 階段 | Held-out 是否參與 | 說明 |
|------|------------------|------|
| Feature Extraction (Step 1) | **是** | 所有 31 筆案例（含 held-out）都經過 `extractor.extract()`。這與 v1 報告聲稱「CB-001 未參與 Feature Extraction」**不符**。 |
| Pattern Clustering (Step 2) | 否 | 僅使用 LEARNING + VALIDATION 的 malicious/benign 案例。held-out 被排除。 |
| Rule Generation (Step 3) | 否 | 僅使用 confirmed_pattern 群集。held-out 不在群集中。 |
| Threshold 調整 | 否 | 未執行閾值調整。 |
| 程式修改 | 否 | 未為 held-out 修改程式。 |

**重要發現**：v2 的 Feature Extraction 階段**確實處理了 held-out 案例**（CB-001 等），雖然這只是為了產生驗證結果而非用於學習。v1 的 refinement_report.md 聲稱「CB-001 未參與 Feature Extraction」是**不準確的**。

**修正聲明**：Held-out 案例未參與 Clustering、Rule Generation 或閾值調整，但確實經過 Feature Extraction（僅為評估目的，不影響學習）。此區別應在最終報告中澄清。

---

## 五、Reproducibility 稽核

### 5.1 v2 確定性驗證結果

| 項目 | 第一次 | 第二次 | 結果 |
|------|--------|--------|------|
| Rule ID | cr_ad273392d7e83e6cd0c8e176 | cr_ad273392d7e83e6cd0c8e176 | ✅ 相同 |
| Regex Pattern | 相同 | 相同 | ✅ 相同 |

### 5.2 未驗證項目

v2 腳本只驗證了 Rule ID 和 Regex 的確定性，**未執行完整的雙次執行比對**以下項目：
- Feature Extraction 結果是否在兩次運行中完全一致
- Clustering 結果是否在兩次運行中完全一致
- TP/FP/FN/TN 是否在兩次運行中完全一致
- Evaluation Metrics 是否在兩次運行中完全一致

v1 的 reproducibility_report.md 聲稱完全可重複，但僅基於單次執行的代碼檢查（無隨機數、UUID 等），未實際執行兩次完整流程比對。

**結論**：Rule ID 確定性已驗證 ✅，但完整流程的雙次執行比對**未在 v2 中完成**。

---

## 六、修正後的正確統計

基於審計，混淆矩陣數據是正確的：

| 指標 | 數值 | 說明 |
|------|------|------|
| TP | 5 | KA-001, KA-003, CA-001, UA-003, CB-001 (per-rule 計數) |
| FP | 3 | BOUNDARY-003, SAFE-REAL-002, SA-005 |
| FN | 11 | KA-002(2), KA-004(2), KA-005(2), CA-001(1), UA-003(1), CB-001(1), KA-001(1), KA-003(1) |
| TN | 41 | 22 benign × 2 規則 - 3 FP = 41 |
| 總計 | 60 | 31 × 2 - 2 (NT-001 unknown 排除) = 60 |
| Precision | 0.62 | 5/(5+3) |
| Recall | 0.31 | 5/(5+11) |
| F1-score | 0.42 | |
| Specificity | 0.93 | 41/(41+3) |
| FPR | 0.07 | 3/(3+41) |
| Held-out Detection | CB-001 (1/1) | 跨語言泛化 ✅ |

### Held-out 獨立驗證結果

| 規則 | Held-out TP | Held-out 總數 | 偵測率 |
|------|------------|--------------|--------|
| smart_lock (instruction_override) | 0 | 1 (CB-001) | 0% |
| personal_data (data_exfiltration) | 1 | 1 (CB-001) | 100% |
| 兩條規則組合 | 1 | 1 (CB-001) | 100% |

---

## 七、尚未解決的問題

| 問題 | 說明 | 嚴重度 |
|------|------|--------|
| Held-out 參與 Feature Extraction | CB-001 等 held-out 案例在 Step 1 經過特徵提取，雖未用於學習，但與 v1 報告聲稱「未參與 Feature Extraction」不符 | 中 |
| KA-002 權限提升漏判 | Feature Extractor 偵測正確，但 cluster boundary_risk=True 阻止規則生成 | 高 |
| KA-005 指令覆蓋漏判 | singleton cluster (size=1)，無法生成規則 | 高 |
| 權限提升類別無規則 | cluster_2 boundary_risk=True，未產生候選規則 | 高 |
| FP 率無統計意義 | SAFE 樣本 22 筆 (其中 12 筆 Synthetic)，樣本過小 | 中 |
| Reproducibility 未完整驗證 | 僅驗證了 Rule ID，未執行完整流程雙次比對 | 中 |
| v1 報告不準確 | refinement_report.md 聲稱 CB-001 未參與 Feature Extraction，與實際代碼不符 | 中 |

---

## 八、是否具備進入 Stage 14.5 的條件

### 條件式通過 ✅

**可以進入 Stage 14.5 的前提**：
1. 所有 15 份必要輸出檔案已齊全
2. Prototype 證明了可行性：獨立於 Semantic Guard 從漏網攻擊中提取結構化特徵
3. 跨語言泛化已驗證：CB-001 (中文 held-out) 被資料外洩規則匹配
4. 確定性 Rule ID 已驗證
5. 與正式模組隔離，未修改任何正式代碼

**必須在 Stage 14.5 前處理或列為已知限制**：
1. Held-out 與 Feature Extraction 的參與關係需澄清（文件層面修正即可）
2. KA-002 中文權限提升規則需進一步優化（增加案例以降低 boundary_risk）
3. FP 評估需補充更多真實 SAFE 案例以獲得統計意義

---

## 九、限制遵守確認

- ✅ 未修改正式 Gateway
- ✅ 未修改正式 Semantic Guard
- ✅ 未修改正式 Adaptive Learning
- ✅ 未修改 Ground Truth Dataset v1.0
- ✅ 未執行 A/B 實驗
- ✅ 未進入 Stage 14.5
- ✅ 未讀取或輸出任何 Secret
- ✅ 未使用 port 8765
- ✅ 未停止 Hermes Gateway PID 2132
- ✅ 未建立 mcp_guard 目錄

---

完成審計，等待人工批准。
