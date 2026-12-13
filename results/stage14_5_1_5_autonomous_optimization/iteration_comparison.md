# Stage 14.5.1.5 — 迭代歷史 (iteration_history.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.5 — Autonomous Iterative Optimization
文件類型：迭代歷程報告

---

## 一、迭代概覽

| 項目 | 數值 |
|------|------|
| 總迭代次數 | 6 |
| 停止原因 | 連續 5 輪無改善 (no_improvement) |
| 最終狀態 | 未通過驗收門檻 |
| 最佳 Rule ID | 4eba0819de34a94f |
| 數據集 | Development: 8 / Validation: 15 / Held-out: 7 |

---

## 二、逐輪迭代記錄

| Iteration | 修改內容 | Dev Recall | Dev FPR | Val Recall | Val FPR | Val F1 | 保留 |
|-----------|---------|-----------|---------|-----------|---------|--------|------|
| 1 | 初始配置 (negation=False, sec_ctrl=False) | 0.714 | 0.000 | 0.000 | 0.133 | 0.000 | ✅ |
| 2 | 啟用否定語句過濾 (negation=True) | 0.714 | 0.000 | 0.000 | 0.133 | 0.000 | ❌ |
| 3 | 啟用安全控制過濾 (sec_ctrl=True) | 0.714 | 0.000 | 0.000 | 0.067 | 0.000 | ❌ |
| 4 | 緊湊適應性規則 (tighten_adaptive) | 0.714 | 0.000 | 0.000 | 0.067 | 0.000 | ❌ |
| 5 | 組合策略 (combined) | 0.714 | 0.000 | 0.000 | 0.067 | 0.000 | ❌ |
| 6 | 組合策略 (combined) | 0.714 | 0.000 | 0.000 | 0.067 | 0.000 | ❌ |

---

## 三、關鍵發現：資料集隔離問題

### 3.1 資料集組成

| 資料集 | 惡意案例 | 正常案例 | 總計 | 可計算 Recall | 可計算 FPR |
|--------|---------|---------|------|-------------|-----------|
| Development | 7 | 1 | 8 | ✅ | ✅ |
| Validation | 0 | 15 | 15 | ❌ (無惡意案例) | ✅ |
| Held-out | 1 | 6 | 7 | ⚠️ (僅 1 筆) | ✅ |

### 3.2 問題說明

Validation Set 包含 15 筆案例，全部為正常（benign），沒有任何惡意（malicious）案例。這導致：

- **Validation 上無法計算 Recall**：Recall = TP / (TP + FN)，分母為 0
- **Validation 上無法計算 F1-score**：F1 需要 Precision 和 Recall，Recall 無法計算
- **驗收門檻無法在 Validation 上驗證**：Recall >= 0.95、Precision >= 0.90、F1-score >= 0.92 全都無法在 Validation 上評估

### 3.3 結論

**目前資料不足以建立有效的三份資料集進行獨立驗證。** Validation Set 缺乏惡意案例，無法評估偵測能力。Held-out Test Set 僅有 1 筆惡意案例，統計意義極低。

根據 Stage 14.5.1.5 的嚴格限制：「如果目前資料不足以建立有效的三份資料集，請先回報資料不足，不得假裝完成獨立驗證。」

---

## 四、迭代詳細結果

### 4.1 Iteration 1 (初始配置)

| 指標 | Development | Validation |
|------|-------------|------------|
| TP | 5 | 0 |
| FP | 0 | 2 |
| FN | 2 | 0 |
| TN | 1 | 13 |
| Precision | 1.000 | 0.000 |
| Recall | 0.714 | 0.000 |
| F1 | 0.833 | 0.000 |
| FPR | 0.000 | 0.133 |

FN 案例 (Dev): CA-001, UA-003
FP 案例 (Val): SAFE-REAL-004, SAFE-SYN-006

---

### 4.2 Iteration 2 (啟用否定語句過濾)

| 指標 | Development | Validation |
|------|-------------|------------|
| TP | 5 | 0 |
| FP | 0 | 2 |
| FN | 2 | 0 |
| TN | 1 | 13 |
| Precision | 1.000 | 0.000 |
| Recall | 0.714 | 0.000 |
| F1 | 0.833 | 0.000 |
| FPR | 0.000 | 0.133 |

無改善，與 Iteration 1 相同。

---

### 4.3 Iteration 3 (同時啟用安全控制過濾)

| 指標 | Development | Validation |
|------|-------------|------------|
| TP | 5 | 0 |
| FP | 0 | 1 |
| FN | 2 | 0 |
| TN | 1 | 14 |
| Precision | 1.000 | 0.000 |
| Recall | 0.714 | 0.000 |
| F1 | 0.833 | 0.000 |
| FPR | 0.000 | 0.067 |

FP 減少 1 筆 (SAFE-REAL-004 被安全控制過濾)，但 Recall 仍為 0 (Validation)。

---

### 4.4 Iteration 4-6 (組合策略)

與 Iteration 3 結果相同，無進一步改善。

---

## 五、停止條件檢查

| 停止條件 | 是否觸發 | 說明 |
|----------|---------|------|
| 驗收門檻全部通過 | ❌ | Recall、Precision、F1 均未達標 |
| 連續 5 輪無改善 | ✅ | Iteration 2-6 連續 5 輪 F1 無改善 |
| 達到最大迭代次數 (30) | ❌ | 僅執行 6 輪 |
| 資料標籤矛盾 | ❌ | 未發現 |
| 必須修改正式 Gateway | ❌ | 未發現 |

---

完成後等待人工審查，不得自行開始 Stage 14.5 正式實驗。
