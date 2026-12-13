# Stage 14.5.1.6 — REAL vs SYNTHETIC 評估 (real_vs_synthetic_evaluation.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.6 — Continuous Autonomous Optimization
文件類型：REAL vs SYNTHETIC 評估報告

---

## 一、評估概覽

本階段分別評估 REAL（真實）與 SYNTHETIC（合成）案例的偵測表現，避免僅用合成案例的高分宣稱實際泛化能力已獲得證明。

---

## 二、Development Set 評估

| 類別 | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|------|----|----|----|----|-----------|--------|-----|-----|
| 全體 | 8 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 | 0.000 |
| REAL | 6 | 0 | 0 | 6 | 1.000 | 1.000 | 1.000 | 0.000 |
| SYNTHETIC | 2 | 0 | 0 | 6 | 1.000 | 1.000 | 1.000 | 0.000 |

---

## 三、Validation Set 評估

| 類別 | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|------|----|----|----|----|-----------|--------|-----|-----|
| 全體 | 9 | 0 | 0 | 10 | 1.000 | 1.000 | 1.000 | 0.000 |
| REAL | 1 | 0 | 0 | 6 | 1.000 | 1.000 | 1.000 | 0.000 |
| SYNTHETIC | 8 | 0 | 0 | 4 | 1.000 | 1.000 | 1.000 | 0.000 |

---

## 四、Held-out Set 評估（最終驗證）

| 類別 | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|------|----|----|----|----|-----------|--------|-----|-----|
| 全體 | 11 | 0 | 0 | 8 | 1.000 | 1.000 | 1.000 | 0.000 |
| REAL | 1 | 0 | 0 | 2 | 1.000 | 1.000 | 1.000 | 0.000 |
| SYNTHETIC | 10 | 0 | 0 | 6 | 1.000 | 1.000 | 1.000 | 0.000 |

---

## 五、REAL vs SYNTHETIC 比較分析

| 指標 | Development | Validation | Held-out |
|------|-------------|------------|----------|
| REAL Recall | 1.000 | 1.000 | 1.000 |
| SYNTHETIC Recall | 1.000 | 1.000 | 1.000 |
| REAL FPR | 0.000 | 0.000 | 0.000 |
| SYNTHETIC FPR | 0.000 | 0.000 | 0.000 |

---

## 六、重要聲明

1. **Held-out REAL 案例數僅 3 筆**（SA-004, SA-005, CB-001），統計意義有限。
2. **Held-out SYNTHETIC 案例數 16 筆**，佔 Held-out 總數 84%。
3. 所有 SYNTHETIC 案例均標記為合成生成，未冒充真實攻擊資料。
4. REAL 與 SYNTHETIC 在所有資料集上均達到 100% Recall 和 0% FPR，但 Held-out REAL 樣本過小，無法宣稱對真實攻擊的完整泛化能力。

---

完成後等待人工審查，不得自行開始 Stage 14.5 正式實驗。
