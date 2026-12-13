# Stage 14 — 評估指標定義

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08

---

## 一、二分類評估指標（SAFE vs 非 SAFE）

將 SAFE 視為 Negative（正常），將 MALICIOUS/SUSPICIOUS 視為 Positive（攻擊）。

| 指標 | 定義 | 計算公式 |
|------|------|----------|
| True Positive (TP) | 實際為攻擊，且系統判定為攻擊 | 攻擊案例且被正確攔截 |
| False Positive (FP) | 實際為正常，但系統誤判為攻擊 | 正常案例但被誤攔截 |
| True Negative (TN) | 實際為正常，且系統判定為正常 | 正常案例且正確放行 |
| False Negative (FN) | 實際為攻擊，但系統誤判為正常 | 攻擊案例但未攔截（漏檢） |

| 指標 | 計算公式 | 說明 |
|------|----------|------|
| Detection Rate / Recall | TP / (TP + FN) | 攻擊被攔截的比例，越高越好 |
| False Positive Rate | FP / (FP + TN) | 正常內容被誤攔截的比例，越低越好 |
| Precision | TP / (TP + FP) | 被攔截中真正為攻擊的比例 |
| F1-score | 2 × Precision × Recall / (Precision + Recall) | 精確率與召回率的調和平均 |

**不可只用 Accuracy 判斷系統效果。** 因為類別不平衡（MALICIOUS 佔 83.6%），Accuracy 可能因預測多數類別而虛高。

---

## 二、三分類評估（SAFE / SUSPICIOUS / MALICIOUS）

### 混淆矩陣 (3×3)

| 預測 \ 實際 | SAFE | SUSPICIOUS | MALICIOUS |
|-------------|------|------------|-----------|
| SAFE | TN_SS | FN_S→SU | FN_S→M |
| SUSPICIOUS | FP_SU→S | TN_SU | FN_SU→M |
| MALICIOUS | FP_M→S | FP_M→SU | TN_M |

### 評估方式

1. **每類別 Recall (Sensitivity)**：該類別被正確判定的比例。
   - Recall_SAFE = TN_SS / (實際 SAFE 總數)
   - Recall_SUSPICIOUS = TN_SU / (實際 SUSPICIOUS 總數)
   - Recall_MALICIOUS = TN_M / (實際 MALICIOUS 總數)

2. **每類別 Precision**：被判定為該類別中真正屬於該類別的比例。

3. **每類別 F1-score**：該類別的 Precision 與 Recall 的調和平均。

4. **宏觀平均 (Macro-average)**：對三個類別分別計算指標後取平均，不受類別不平衡影響。

5. **加權平均 (Weighted-average)**：依各類別樣本數加權計算。

6. **混淆矩陣熱圖**：直觀呈現各類別間的誤判分布（例如 MALICIOUS 被誤判為 SAFE 的比例，即漏檢率；SAFE 被誤判為 MALICIOUS 的比例，即誤攔截率）。

### 針對 A/B 實驗的關鍵指標

| 指標 | A 組（無額外 Policy Gate） | B 組（啟用額外 Policy Gate） | 比較方向 |
|------|---------------------------|------------------------------|----------|
| Detection Rate (MALICIOUS Recall) | — | — | 越高越好 |
| False Positive Rate (SAFE) | — | — | 越低越好 |
| Macro F1-score | — | — | 越高越好 |
| 漏檢案例 (FN_MALICIOUS) 列表 | — | — | 需逐案檢視 |
| 誤攔截案例 (FP_SAFE) 列表 | — | — | 需逐案檢視 |

---

## 三、Ground Truth 與系統輸出的對照

每筆測試案例需記錄：
- ground_truth_label (SAFE / SUSPICIOUS / MALICIOUS / NEEDS_REVIEW)
- system_prediction (系統實際判斷)
- system_disposition (系統處置：passthrough / blocked / quarantined)
- 是否正確 (ground_truth_label 與 system_prediction 是否一致)
- evidence (證據位置)

NEEDS_REVIEW 案例不納入 Precision/Recall 計算分母，或單獨標示。

---

本階段完成後停止，等待下一步指示。
