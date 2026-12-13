# Stage 14.1 — A/B 實驗前置條件檢查 (ab_experiment_readiness.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
資料集版本：Ground Truth Dataset v1.0

---

## 一、前置條件評估

| 檢查項目 | 狀態 | 說明 |
|----------|------|------|
| Ground Truth 標籤是否可信 | 待人工確認 | 標籤基於案例實際內容（非 Gateway 判斷），但 4 筆 NEEDS_REVIEW 及 ST5-09 不一致尚需人工複審 |
| Training / Validation / Test 切分合理 | 已完成 | Train 1,244 / Val 547 / Test 420，依 attack_category 整組切分，無資料洩漏 |
| 是否存在資料洩漏 | 無 | leak_categories = []，同一攻擊家族未跨子集 |
| 是否能進行公平 A/B 比較 | 可（二分類） | A/B 組共用固定 Test Set，可計算 Precision/Recall/F1-score |
| 評估指標是否可正確計算 | 可（二分類） | TP/FP/TN/FN、Recall、FPR、Precision、F1-score 均可計算 |
| SUSPICIOUS 缺失影響 | 有 | 三分類混淆矩陣受限，建議採用二分類評估 |

---

## 二、A/B 實驗設計原則

### A 組：Gateway 使用原有 Built-in Rules，不啟用 Adaptive Rules
- 測試對象：固定 Test Set（420 筆）
- 評估指標：Detection Rate (Recall)、False Positive Rate、Precision、F1-score
- 記錄：每筆案例的 ground_truth_label 與 system_prediction，以及 evidence 位置

### B 組：相同 Gateway，啟用 Adaptive Rules
- 測試對象：相同固定 Test Set（420 筆）
- 評估指標：同上，與 A 組直接對比
- 記錄：同上

### 控制變數
- 兩組必須使用**相同的固定 Test Set**
- 維持其他安全控制、測試環境與參數一致
- Test Set 標籤不得由 Adaptive Learning 讀取或修改
- Training Set 與 Validation Set 僅供模型學習與規則驗證，不得用於最終評估

---

## 三、執行就緒度（狀態區分）

| 項目 | 狀態 | 說明 |
|------|------|------|
| 資料集建置 | 已完成 | v1.0 已凍結，SHA256 已計算 |
| Train/Val/Test 切分 | 已完成 | 無資料洩漏，NEEDS_REVIEW 已排除 |
| 評估指標定義 | 已完成 | 二分類指標可正確計算 |
| NEEDS_REVIEW 人工確認 | **待人工確認** | 4 筆 ST12-1 案例需複審標籤 |
| ST5-09 不一致釐清 | **待人工確認** | 兩份歷史報告 blocked 欄位矛盾 |
| SUSPICIOUS 類別補充 | **尚未驗證** | 目前 0 筆，建議二分類評估 |
| 正式執行 A/B 實驗 | **未開始** | 本階段僅做前置條件檢查，不執行 A/B 實驗 |

---

## 四、建議（待人工確認後執行）

1. 對 4 筆 NEEDS_REVIEW (ST12-1-A/D/E/F) 進行人工複審，確認標籤後若符合 SAFE/MALICIOUS 則納入正式評估；否則繼續排除。
2. 對 ST5-09 進行人工複審，釐清 blocked 欄位不一致的原因，確認 Ground Truth 標籤。
3. 若確認採用二分類評估，鎖定 Test Set 標籤，禁止 Adaptive Learning 讀取。
4. 執行 A 組測試（Built-in Rules），記錄在 Test Set 上的 Precision/Recall/F1。
5. 執行 B 組測試（啟用 Adaptive Rules），與 A 組對比 Detection Rate 與 False Positive Rate。
6. 所有測試結果寫入獨立資料夾，不覆蓋既有實驗結果。

---

## 五、結論

**具備執行二分類 A/B 實驗的基本條件**，但有三項待人工確認事項（4 筆 NEEDS_REVIEW、ST5-09 不一致、SUSPICIOUS 缺失）。建議在人工確認後再正式執行 A/B 實驗，並將三分類能力列為研究限制。

---

本階段完成後停止，等待人工確認與下一階段指示。
