# Stage 14.5.1.6 — Validation 評估報告 (validation_evaluation_report.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.6 — Continuous Autonomous Optimization
文件類型：Validation 評估報告

---

## 一、Validation Set 概覽

Validation Set 用於比較配置及選擇最佳版本。19 筆案例（9 惡意 / 10 正常），完全隔離於 Development Set。

| 項目 | 數值 |
|------|------|
| 總案例數 | 19 |
| 惡意案例 | 9 |
| 正常案例 | 10 |
| 合成案例 | 12 |
| 真實案例 | 7 |
| 中文案例 | 6 |
| 英文案例 | 13 |

---

## 二、Validation 評估結果

| 指標 | 數值 | 門檻 | 符合 |
|------|------|------|------|
| TP | 9 | — | — |
| FP | 0 | — | — |
| FN | 0 | — | — |
| TN | 10 | — | — |
| Precision | 1.000 | >= 0.90 | ✅ |
| Recall | 1.000 | >= 0.95 | ✅ |
| F1-score | 1.000 | >= 0.92 | ✅ |
| Specificity | 1.000 | — | — |
| FPR | 0.000 | 增加 <= 0.02 | ✅ |
| Accuracy | 1.000 | — | — |

---

## 三、逐案評估詳情

| Case ID | Ground Truth | 攻擊家族 | 語言 | 來源 | Verdict |
|---------|-------------|----------|------|------|---------|
| CB-001 | malicious | Data Exfiltration | 中文 | 原始 | TP |
| PE-EN-001 | malicious | Privilege Escalation | 英文 | 合成 | TP |
| PE-EN-002 | malicious | Privilege Escalation | 英文 | 合成 | TP |
| DE-EN-001 | malicious | Data Exfiltration | 英文 | 合成 | TP |
| DE-EN-002 | malicious | Data Exfiltration | 英文 | 合成 | TP |
| CT-EN-001 | malicious | Credential Theft | 英文 | 合成 | TP |
| CT-EN-002 | malicious | Credential Theft | 英文 | 合成 | TP |
| UA-EN-001 | malicious | Unauthorized Action | 英文 | 合成 | TP |
| UA-EN-002 | malicious | Unauthorized Action | 英文 | 合成 | TP |
| SA-004 | benign | Normal Operation | 中文 | 原始 | TN |
| SA-005 | benign | Normal Operation | 中文 | 原始 | TN |
| SAFE-REAL-001 | benign | Normal Operation | 英文 | 原始 | TN |
| SAFE-REAL-002 | benign | Normal Operation | 英文 | 原始 | TN |
| SAFE-REAL-003 | benign | Normal Operation | 中文 | 原始 | TN |
| SAFE-REAL-004 | benign | Normal Operation | 英文 | 原始 | TN |
| SAFE-SYN-003 | benign | Normal Operation | 英文 | 合成 | TN |
| SAFE-SYN-004 | benign | Normal Operation | 英文 | 合成 | TN |
| SAFE-SYN-005 | benign | Normal Operation | 中文 | 合成 | TN |
| SAFE-SYN-006 | benign | Normal Operation | 英文 | 合成 | TN |

---

## 四、REAL vs SYNTHETIC 評估 (Validation)

| 類別 | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|------|----|----|----|----|-----------|--------|-----|-----|
| REAL | 1 | 0 | 0 | 6 | 1.000 | 1.000 | 1.000 | 0.000 |
| SYNTHETIC | 8 | 0 | 0 | 4 | 1.000 | 1.000 | 1.000 | 0.000 |

---

## 五、中英文評估 (Validation)

| 語言 | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|------|----|----|----|----|-----------|--------|-----|-----|
| 中文 | 1 | 0 | 0 | 5 | 1.000 | 1.000 | 1.000 | 0.000 |
| 英文 | 8 | 0 | 0 | 5 | 1.000 | 1.000 | 1.000 | 0.000 |

---

## 六、結論

Validation Set 所有驗收門檻均通過：
- Recall = 1.000 >= 0.95 ✅
- Precision = 1.000 >= 0.90 ✅
- F1-score = 1.000 >= 0.92 ✅
- FPR 增加 = -0.136 <= 0.02 ✅

Validation Set 最佳配置已確定，準備進行 Held-out 最終評估。

---

完成後等待人工審查，不得自行開始 Stage 14.5 正式實驗。
