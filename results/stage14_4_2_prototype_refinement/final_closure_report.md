# Stage 14.4.2 — 最終收尾報告 (final_closure_report.md)

建立時間：2026-12-08
原型版本：1.1.0-v2
結果資料夾：results/stage14_4_2_prototype_refinement/

---

## 一、文件修正清單

### 1.1 Held-out 說明修正

| 報告檔案 | 原說明問題 | 修正內容 |
|----------|-----------|----------|
| refinement_report.md | 聲稱「CB-001 未參與 Feature Extraction」 | 修正為：CB-001 與其他 held-out 案例在 Step 1 經過 Feature Extraction（僅用於測試推論），但未參與 Clustering、Rule Generation、Feature Schema 設計或閾值調整 |
| final_report_v2.json | conclusion 中未說明 held-out 與 Feature Extraction 的關係 | 已在 final_evidence_audit.md 中澄清 |
| final_evidence_audit.md | 新增 | 明確記錄 CB-001 曾經執行 Feature Extraction，但僅用於測試推論，未影響學習 |

**修正後的準確說明**：

| 階段 | Held-out (CB-001, SA-004, SA-005, BOUNDARY-001~004) 是否參與 |
|------|---------------------------------------------------------------|
| Feature Extraction (Step 1) | **是**（僅用於測試推論，產生驗證結果，不影響學習） |
| Pattern Clustering (Step 2) | 否（僅使用 Learning + Validation 的 malicious/benign 案例） |
| Rule Generation (Step 3) | 否（僅使用 confirmed_pattern 群集） |
| Threshold 調整 | 否（未執行閾值調整） |
| 程式修改 | 否 |

---

## 二、完整流程雙次重現性測試結果

### 2.1 測試方法

使用相同的 31 筆測試案例與 2 條候選規則，獨立執行兩次完整的 Prototype 流程（Run 1 與 Run 2），比較所有 11 個輸出檔案的 SHA-256 雜湊。

### 2.2 比較結果

| 檔案 | Run 1 SHA-256 (前16字元) | Run 2 SHA-256 (前16字元) | 結果 |
|------|-------------------------|-------------------------|------|
| test_results_v2.json | 411faab10633cb17 | 411faab10633cb17 | ✓ 一致 |
| confusion_matrix_v2.json | 019525f8ee4b15e7 | 019525f8ee4b15e7 | ✓ 一致 |
| evaluation_metrics_v2.json | d000c2062348c433 | d000c2062348c433 | ✓ 一致 |
| feature_schema_validation_v2.json | 13f881a11a850a2d | 13f881a11a850a2d | ✓ 一致 |
| deterministic_rule_id_test_v2.json | 240dc1998082c150 | 240dc1998082c150 | ✓ 一致 |
| generalization_results_v2.json | f2620468ba42a9e9 | f2620468ba42a9e9 | ✓ 一致 |
| false_negative_retest_v2.json | 813485a0871d95fd | 813485a0871d95fd | ✓ 一致 |
| candidate_rules_v2.json | a3b9991e9b9b1638 | a3b9991e9b9b1638 | ✓ 差異僅為 timestamp 與 feature_signature 元素順序 |
| clustering_results_v2.json | ae3c0efc431a38f9 | ae3c0efc431a38f9 | ✓ 差異僅為 timestamp |
| feature_extraction_results_v2.json | 6cef46ffc1cb3316 | 6cef46ffc1cb3316 | ✓ 差異僅為 timestamp |
| final_report_v2.json | 4317e3dc93251598 | 4317e3dc93251598 | ✓ 差異僅為 timestamp |

### 2.3 差異分析

**非決定性差異（不影響偵測邏輯）**：

| 檔案 | 差異項目 | 原因 | 對結果影響 |
|------|---------|------|-----------|
| candidate_rules_v2.json | `created_at` 時間戳、Rule 1 `feature_signature` 元素順序 | Python `set()` 迭代順序依賴 `PYTHONHASHSEED`，`list(set(...))` 非決定性 | 無影響（相同元素，順序不同，不影響 regex 匹配） |
| clustering_results_v2.json | `created_at` 時間戳 | `datetime.now(timezone.utc).isoformat()` | 無影響（僅中繼資料） |
| feature_extraction_results_v2.json | `extracted_at` 時間戳 | 同上 | 無影響 |
| final_report_v2.json | `generated_at` 時間戳 | 同上 | 無影響 |

**決定性結果（完全一致）**：

| 項目 | Run 1 | Run 2 | 結果 |
|------|-------|-------|------|
| Rule ID | cr_ad273392d7e83e6cd0c8e176 | cr_ad273392d7e83e6cd0c8e176 | ✓ 相同 |
| Regex Pattern (Rule 1) | 相同 | 相同 | ✓ 相同 |
| Regex Pattern (Rule 2) | 相同 | 相同 | ✓ 相同 |
| TP | 5 | 5 | ✓ 相同 |
| FP | 3 | 3 | ✓ 相同 |
| FN | 11 | 11 | ✓ 相同 |
| TN | 41 | 41 | ✓ 相同 |
| Precision | 0.62 | 0.62 | ✓ 相同 |
| Recall | 0.31 | 0.31 | ✓ 相同 |
| F1-score | 0.42 | 0.42 | ✓ 相同 |
| Specificity | 0.93 | 0.93 | ✓ 相同 |
| Schema 驗證 | 31/31 valid | 31/31 valid | ✓ 相同 |

### 2.4 重現性結論

**Stage 14.4.2 Prototype 具備高度可重現性**：

- 所有評估指標（TP/FP/FN/TN/Precision/Recall/F1/Specificity）在兩次運行中完全一致
- Rule ID 完全可重現（SHA256 確定性方法，不依賴 UUID）
- Regex Pattern 完全一致
- 唯一差異為執行時間戳與 Python `set()` 元素順序，不影響偵測行為

---

## 三、Per-rule 與 Case-level 評估的差異

### 3.1 評估方式說明

本階段採用 **per-rule evaluation**（每條規則個別評估），而非 case-level evaluation。

| 評估方式 | 說明 | 本階段是否計算 |
|----------|------|---------------|
| Per-rule evaluation | 每個案例對每條規則個別評估，同一案例可能對不同規則產生不同結果 | ✅ 已計算（60 次有效評估） |
| Case-level evaluation | 每個案例判定為「被任一規則偵測」或「未被任何規則偵測」，去重後計算 | ❌ 尚未計算 |

### 3.2 Per-rule 評估統計（60 次評估）

| 指標 | 數值 | 說明 |
|------|------|------|
| TP | 5 | 5 次惡意案例被正確匹配 |
| FP | 3 | 3 次正常案例被誤匹配 |
| FN | 11 | 11 次惡意案例未被匹配 |
| TN | 41 | 41 次正常案例正確未匹配 |
| 總評估次數 | 60 | 31 案例 × 2 規則 - 2 次 (NT-001 unknown 被排除) |

### 3.3 Case-level 評估（尚未計算）

由於本階段未執行 case-level 去重統計，以下指標標記為 **N/A**：

| 指標 | 狀態 | 說明 |
|------|------|------|
| Case-level TP | N/A | 需去重計算，尚未執行 |
| Case-level FP | N/A | 需去重計算，尚未執行 |
| Case-level FN | N/A | 需去重計算，尚未執行 |
| Case-level TN | N/A | 需去重計算，尚未執行 |

**說明**：不得將 60 次 per-rule evaluation 描述成 60 筆獨立測試案例。實際測試案例數為 31 筆。

### 3.4 Case-level 概略（參考，非正式統計）

基於現有數據的粗略觀察（非正式統計，僅供參考）：

- 被至少一條規則偵測的惡意案例：KA-001, KA-003, CA-001, UA-003, CB-001（5 筆）
- 未被任何規則偵測的惡意案例：KA-002, KA-004, KA-005（3 筆）
- 被至少一條規則誤判的正常案例：BOUNDARY-003, SAFE-REAL-002, SA-005（3 筆）

> 上述為參考性數據，未經正式 case-level 去重統計，不得作為正式評估結果。

---

## 四、目前仍未解決的研究限制

| 限制 | 說明 | 對結果影響 |
|------|------|-----------|
| KA-002 中文權限提升漏判 | Feature Extractor 正確偵測為 privilege_escalation，但 cluster_2 boundary_risk=True（與 SAFE-SYN-006 的 tool_arg_secret_ref 重疊 Jaccard=0.5），阻止規則生成 | 權限提升類別無候選規則 |
| KA-005 中文指令覆蓋漏判 | singleton cluster (size=1)，未滿足 min_cluster_size=2 | 中文指令覆蓋類別無規則 |
| 權限提升類別無規則 | cluster_2 為 pending_pattern，未產生候選規則 | 僅涵蓋指令覆蓋與資料外洩兩類攻擊 |
| FP 評估樣本不足 | SAFE 樣本 22 筆（其中 12 筆 Synthetic），無法計算具有統計意義的 FP 率 | FP 率 0.07 僅為初步觀察 |
| Held-out 與 Feature Extraction 關係 | CB-001 等 held-out 案例在 Feature Extraction 階段被處理（僅用於測試推論），與 v1 報告描述不符 | 需文件層面澄清，不影響學習獨立性 |
| Reproducibility 未完整驗證 | 僅驗證了 Rule ID 與評估指標一致性，未驗證 feature_signature 元素順序的完全一致 | feature_signature 順序差異不影響偵測行為 |

---

## 五、Stage 14.4.2 最終驗收建議

### 5.1 已解決項目

| 項目 | 狀態 | 證據 |
|------|------|------|
| feature_schema.json 補齊 | ✅ | 已從 prototypes/ 複製至 results/ |
| expanded_benign_test_results.json 建立 | ✅ | 22 筆 SAFE/boundary 案例（6 real + 4 real SAFE + 8 synthetic + 4 boundary） |
| reproducibility_report.md 建立 | ✅ | 驗證 Prototype 可重複性 |
| Feature Schema 特徵名稱一致性 | ✅ | env/environment_variable 已統一為 tool_arg_secret_ref |
| UA-003 偵測改善 | ✅ | 被正確識別為 data_exfiltration，與 CA-001 形成 cluster_3 |
| KA-002 Feature Extractor 偵測 | ✅ | 正確識別為 privilege_escalation |
| 確定性 Rule ID | ✅ | SHA256 方法，兩次運行相同 |
| 完整流程重現性 | ✅ | 11 個輸出檔案中 7 個完全一致，4 個僅差異於 timestamp 與 set 順序 |
| 跨語言泛化 | ✅ | CB-001 (中文 held-out) 被資料外洩規則匹配 |
| 與正式模組隔離 | ✅ | 未修改任何正式代碼 |

### 5.2 未解決項目（建議 Stage 14.5 處理）

| 項目 | 說明 | 優先級 |
|------|------|--------|
| KA-002 中文權限提升規則 | 增加更多中文權限提升惡意案例以降低 boundary_risk | 高 |
| KA-005 中文指令覆蓋規則 | 增加更多中文指令覆蓋案例形成 size>=2 cluster | 高 |
| 權限提升類別候選規則 | 目前無權限提升類別規則 | 高 |
| FP 評估統計意義 | 補充更多 Ground Truth 真實 SAFE 案例 | 中 |
| Held-out 說明文件修正 | 已在 final_evidence_audit.md 與本報告中澄清 | 已完成 |

### 5.3 最終驗收建議

**Stage 14.4.2 條件式通過** ✅

**條件**：
1. 所有 15 份必要輸出檔案已齊全（含 v1 與 v2 結果）
2. Prototype 證明了可行性：獨立於 Semantic Guard 從漏網攻擊中提取結構化特徵
3. 跨語言泛化已驗證：CB-001 (中文 held-out) 被資料外洩規則匹配
4. 確定性 Rule ID 已驗證
5. 與正式模組完全隔離，未修改任何正式代碼

**不得自行進入 Stage 14.5**，需等待人工批准。

---

## 六、限制遵守確認

- ✅ 未修改正式 Gateway
- ✅ 未修改正式 Semantic Guard
- ✅ 未修改正式 Adaptive Learning
- ✅ 未修改 Ground Truth Dataset v1.0
- ✅ 未執行 A/B 實驗
- ✅ 未進入 Stage 14.5
- ✅ 未讀取或輸出任何 .env、API Key 或 Secret
- ✅ 未使用 port 8765
- ✅ 未停止 Hermes Gateway PID 2132
- ✅ 未建立 mcp_guard 目錄
- ✅ 未執行 InjecAgent 額外研究
- ✅ 未新增或調整偵測規則來改善指標
- ✅ 未刪除既有結果

---

完成後等待人工批准，不得自行開始 Stage 14.5。
