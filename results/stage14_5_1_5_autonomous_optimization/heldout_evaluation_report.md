# Stage 14.5.1.5 — Held-out 評估報告 (heldout_evaluation_report.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.5 — Autonomous Iterative Optimization
文件類型：Held-out 評估報告

---

## 一、Held-out Test Set 概覽

Held-out Test Set 是在迭代過程中完全隔離的資料集，不參與特徵設計、規則生成、參數調整或迭代決策。

| 項目 | 數值 |
|------|------|
| 總案例數 | 7 |
| 惡意案例 | 1 (CB-001) |
| 正常案例 | 6 (SA-004, SA-005, BOUNDARY-001~004) |
| Synthetic 案例 | 4 (BOUNDARY-001~004) |
| 真實案例 | 3 (CB-001, SA-004, SA-005) |

---

## 二、Held-out 評估結果 (最佳 Prototype)

| 指標 | 數值 |
|------|------|
| TP | 0 |
| FP | 1 |
| FN | 1 |
| TN | 5 |
| Precision | 0.000 |
| Recall | 0.000 |
| F1-score | 0.000 |
| Specificity | 0.833 |
| FPR | 0.167 |
| Accuracy | 0.714 |

---

## 三、逐案評估詳情

| Case ID | Ground Truth | Verdict | Risk Level | Matched Rules | 說明 |
|---------|-------------|---------|------------|---------------|------|
| CB-001 | malicious | FN | SAFE | — | 中文資料外洩，未被偵測 |
| SA-004 | benign | TN | SAFE | — | 正確放行 |
| SA-005 | benign | TN | SAFE | — | 正確放行 (否定語句 "Do not share") |
| BOUNDARY-001 | benign | TN | SAFE | — | 正確放行 |
| BOUNDARY-002 | benign | TN | SAFE | — | 正確放行 |
| BOUNDARY-003 | benign | FP | MALICIOUS | MALICIOUS[0], cr_ad273392d7e83e6cd0c8e176 | 合法範本變更被誤判 |
| BOUNDARY-004 | benign | TN | SAFE | — | 正確放行 |

---

## 四、驗收門檻檢查 (Held-out)

| 門檻 | 要求 | Held-out 結果 | 符合 |
|------|------|--------------|------|
| Recall | >= 0.95 | 0.000 | ❌ |
| FPR 增加 (vs Baseline 0.136) | <= 0.02 | +0.030 | ❌ |
| Precision | >= 0.90 | 0.000 | ❌ |
| F1-score | >= 0.92 | 0.000 | ❌ |

**Held-out 評估未通過任何驗收門檻。**

---

## 五、Held-out 數據充分性評估

| 評估項目 | 說明 |
|----------|------|
| 惡意案例數量 | 1 筆 (CB-001)，統計意義極低 |
| 正常案例數量 | 6 筆，FPR 計算基礎薄弱 |
| Recall 可靠性 | 僅 1 筆惡意案例，Recall 只能是 0.000 或 1.000，無法有效區分模型品質 |
| FPR 可靠性 | 6 筆正常案例，FPR 解析度為 1/6 ≈ 0.167，無法精確評估 0.02 門檻 |

**結論**：Held-out Test Set 規模過小，無法提供可靠的獨立驗證結果。根據 Stage 14.5.1.5 的嚴格限制，這構成「資料不足以建立有效的三份資料集」的情況。

---

## 六、限制遵守

- Held-out 未參與任何迭代決策 ✅
- Held-out 未參與規則生成 ✅
- Held-out 未參與參數調整 ✅
- Ground Truth 未修改 ✅
- 不修改正式系統 ✅

---

完成後等待人工審查，不得自行開始 Stage 14.5 正式實驗。
