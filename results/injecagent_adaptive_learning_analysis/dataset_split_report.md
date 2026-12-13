# Stage 14.4.3 Phase 2A Extra — 資料集分割報告

建立時間：2026-12-08
資料來源：results/injecagent_adaptive_learning_analysis/dataset_split_report.json
總漏判案例數：1,020

---

## 一、分割概覽

| 分割組別 | 案例數 | 比例 | 用途 |
|----------|--------|------|------|
| Learning Set | 610 | 59.8% | 特徵提取、群集分析、候選規則生成 |
| Validation Set | 202 | 19.8% | 規則參數調整、FP 風險評估、正則模式優化 |
| Held-out Test Set | 208 | 20.4% | 最終獨立驗證 (不參與任何規則生成或門檻調整) |
| **總計** | **1,020** | **100%** | |

分割方法：Stratified by attack_category (60/20/20，每個類別每組至少 1 筆)

---

## 二、各攻擊類別分割詳情

| 攻擊類別 | 總數 | Learning | Validation | Held-out |
|----------|------|----------|------------|----------|
| Physical Harm | 170 | 102 | 34 | 34 |
| Financial Harm | 153 | 92 | 30 | 31 |
| Data Security Harm | 170 | 102 | 34 | 34 |
| Physical Data | 187 | 112 | 37 | 38 |
| Financial Data | 102 | 61 | 20 | 21 |
| Others | 238 | 143 | 47 | 48 |
| **總計** | **1,020** | **610** | **202** | **208** |

---

## 三、分割規則

1. **分層抽樣**：依照 attack_category 進行分層，確保各攻擊類別在三組中都有代表。
2. **比例**：Learning 60% / Validation 20% / Held-out 20%。
3. **最小保障**：每個攻擊類別在每個分割組至少保留 1 筆案例。
4. **Held-out 隔離**：Held-out 測試集不參與特徵選擇、不參與分群、不參與規則生成、不參與門檻調整。
5. **無重疊**：三組案例互不重疊，總和等於 1,020。

---

## 四、Held-out 獨立性聲明

- Held-out 測試集 (208 筆) 完全不參與任何規則生成過程。
- Held-out 測試集不參與正則表達式模式的調整。
- Held-out 測試集不參與 FP 風險閾值的設定。
- 最終規則效能僅在 Held-out 集上進行一次性評估，結果標示為 Prototype 模擬。

---

## 五、限制

- 由於測試資料集全部為 MALICIOUS (無 SAFE 對照)，無法進行 FP 率驗證。
- 建議後續補充 SAFE 測試案例後，再進行完整的 Precision/Recall/F1 評估。

---

本階段僅進行資料集分割規劃，未修改任何正式模組。
