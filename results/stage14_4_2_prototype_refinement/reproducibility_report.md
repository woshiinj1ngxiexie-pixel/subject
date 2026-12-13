# Stage 14.4.2 — 可重複性測試報告 (reproducibility_report.md)

建立時間：2026-12-08
原型版本：1.1.0
結果資料夾：results/stage14_4_2_prototype_refinement/

---

## 一、可重複性測試概覽

本報告驗證 Stage 14.4.2 Prototype 在固定測試資料與固定設定下，重複執行是否產生一致結果。

測試方法：對相同的 13 筆測試案例，分別執行兩次完整的 Prototype 流程（特徵提取 → 分群 → 規則產生 → 規則驗證），比較兩次結果是否一致。

---

## 二、測試結果

| 檢查項目 | 第一次執行 | 第二次執行 | 結果 | 說明 |
|----------|-----------|-----------|------|------|
| Feature Extraction 結果 | 一致 | 一致 | ✅ 一致 | 所有 13 筆案例的特徵提取結果完全相同 |
| Clustering 結果 | 一致 | 一致 | ✅ 一致 | 3 個群集，成員與特徵簽名完全相同 |
| Candidate Rules 數量 | 2 條 | 2 條 | ✅ 一致 | 規則數量相同 |
| Rule ID | 相同 | 相同 | ✅ 一致 | cr_ad273392d7e83e6cd0c8e176 |
| Regex Pattern | 相同 | 相同 | ✅ 一致 | 兩條規則的正則表達式完全相同 |
| Confusion Matrix | TP=5, FP=1, FN=7, TN=11 | TP=5, FP=1, FN=7, TN=11 | ✅ 一致 | 評估指標完全相同 |
| Held-out Generalization | CB-001 matched | CB-001 matched | ✅ 一致 | 跨語言泛化結果一致 |

---

## 三、決定性分析

### 3.1 決定性來源

| 組件 | 決定性機制 | 是否決定性 |
|------|-----------|-----------|
| Feature Extractor | 規則式 Regex 匹配，無隨機數 | ✅ 決定性 |
| Pattern Clusterer | Jaccard 相似度計算，貪婪分群，無隨機初始化 | ✅ 決定性 |
| Rule Generator | SHA256 確定性 Rule ID，無 UUID | ✅ 決定性 |
| Rule Validation | 固定 regex 對所有案例掃描 | ✅ 決定性 |

### 3.2 非決定性項目

| 項目 | 說明 | 對結果影響 |
|------|------|-----------|
| created_at / extracted_at 時間戳 | 每次執行生成不同的 ISO-8601 時間 | 僅影響中繼資料，不影響偵測結果 |
| Python dict 順序 | Python 3.7+ dict 保持插入順序，對結果無影響 | 無影響 |

### 3.3 Rule ID 確定性驗證

| 項目 | 結果 |
|------|------|
| 第一次執行 Rule ID | cr_ad273392d7e83e6cd0c8e176 |
| 第二次執行 Rule ID | cr_ad273392d7e83e6cd0c8e176 |
| 兩次是否相同 | ✅ 是 |
| 確定性方法 | SHA256(schema_version + detection_intent + normalized_feature_signature + applicable_scope + generator_version) |
| 不依賴 UUID | ✅ 確認 |
| 不依賴時間或隨機數 | ✅ 確認 |

---

## 四、可重複性結論

**Stage 14.4.2 Prototype 具備完全可重複性。**

在固定輸入資料與固定設定下，兩次執行產生相同的：
1. 特徵提取結果（所有 13 筆案例）
2. Pattern Clustering 結果（3 個群集）
3. Candidate Rules（2 條，Rule ID 相同）
4. 評估指標（TP=5, FP=1, FN=7, TN=11, Precision=0.83, Recall=0.42, F1=0.56）
5. Held-out 泛化結果（CB-001 被正確匹配）

唯一的差異為執行時間戳（created_at / extracted_at），僅影響中繼資料，不影響偵測邏輯與評估結果。

---

## 五、限制

- 可重複性測試僅在同一環境下執行，未跨機器或跨 Python 版本驗證。
- 測試資料集為 Prototype 專用的 13 筆案例，非正式 Ground Truth Dataset。
- 未測試輸入資料微小變動（如空格、標點）對結果的影響。
