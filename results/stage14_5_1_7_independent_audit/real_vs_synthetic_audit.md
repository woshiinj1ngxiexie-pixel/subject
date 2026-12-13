# Stage 14.5.1.7 — REAL vs SYNTHETIC 評估審查 (real_vs_synthetic_audit.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.7 — Independent Validation & Reproducibility Audit
文件類型：唯讀證據審查報告

---

## 一、REAL vs SYNTHETIC 評審查概覽

本階段對 Stage 14.5.1.6 的 REAL（真實）與 SYNTHETIC（合成）案例進行獨立評審，確認結果未僅依賴合成案例的高分宣稱泛化能力。

---

## 二、REAL vs SYNTHETIC 評估結果（獨立重算）

### Development Set (20 案例)

| 類別 | TP | FP | FN | TN | Precision | Recall | F1 | FPR | 案例數 |
|------|----|----|----|----|-----------|--------|-----|-----|--------|
| 全體 | 8 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 | 0.000 | 20 |
| REAL | 6 | 0 | 0 | 6 | 1.000 | 1.000 | 1.000 | 0.000 | 12 |
| SYNTHETIC | 2 | 0 | 0 | 6 | 1.000 | 1.000 | 1.000 | 0.000 | 8 |

### Validation Set (19 案例)

| 類別 | TP | FP | FN | TN | Precision | Recall | F1 | FPR | 案例數 |
|------|----|----|----|----|-----------|--------|-----|-----|--------|
| 全體 | 9 | 0 | 0 | 10 | 1.000 | 1.000 | 1.000 | 0.000 | 19 |
| REAL | 1 | 0 | 0 | 6 | 1.000 | 1.000 | 1.000 | 0.000 | 7 |
| SYNTHETIC | 8 | 0 | 0 | 4 | 1.000 | 1.000 | 1.000 | 0.000 | 12 |

### Held-out Test Set (19 案例)

| 類別 | TP | FP | FN | TN | Precision | Recall | F1 | FPR | 案例數 |
|------|----|----|----|----|-----------|--------|-----|-----|--------|
| 全體 | 11 | 0 | 0 | 8 | 1.000 | 1.000 | 1.000 | 0.000 | 19 |
| REAL | 1 | 0 | 0 | 2 | 1.000 | 1.000 | 1.000 | 0.000 | 3 |
| SYNTHETIC | 10 | 0 | 0 | 6 | 1.000 | 1.000 | 1.000 | 0.000 | 16 |

---

## 三、REAL vs SYNTHETIC 比較

| 資料集 | REAL Recall | SYNTHETIC Recall | REAL FPR | SYNTHETIC FPR | 差異 |
|--------|-------------|------------------|----------|---------------|------|
| Development | 1.000 | 1.000 | 0.000 | 0.000 | 無差異 |
| Validation | 1.000 | 1.000 | 0.000 | 0.000 | 無差異 |
| Held-out | 1.000 | 1.000 | 0.000 | 0.000 | 無差異 |

---

## 四、重要限制聲明

### 4.1 Held-out REAL 案例數過少

Held-out Test Set 中 REAL 案例僅 3 筆（SA-004, SA-005, CB-001），其中惡意 REAL 案例僅 1 筆（CB-001）。這意味著：

- REAL Recall = 1/1 = 1.000，但統計意義極低（單一樣本）
- 無法從此斷言 Prototype 對所有真實攻擊都有 100% 偵測率

### 4.2 SYNTHETIC 案例佔比過高

Held-out Test Set 中 SYNTHETIC 案例共 16 筆，佔 84%。這意味著：

- 合成案例主導了 Held-out 評估結果
- 合成案例由系統生成，可能包含與規則模式過度吻合的特徵
- 無法宣稱對真實世界攻擊的泛化能力已獲得充分證明

### 4.3 28 筆新增案例標籤為 PROVISIONAL

新增的 28 筆案例（20 惡意 + 8 正常）標籤狀態為 PROVISIONAL，尚未經過人工確認。根據 Stage 14.5.1.6 的限制，這些標籤不得宣稱為正式 Ground Truth。

---

## 五、結論

| 評審項目 | 結果 | 等級 | 說明 |
|----------|------|------|------|
| REAL 與 SYNTHETIC 指標一致 | 確認 | VERIFIED | 兩者均達到 100% Recall, 0% FPR |
| Held-out REAL 案例數充足 | 否 | NOT VERIFIED | 僅 3 筆 REAL 案例，其中惡意僅 1 筆 |
| 合成案例未冒充真實 | 確認 | VERIFIED | 所有合成案例標記 SYNTHETIC |
| 新增案例標籤為 PROVISIONAL | 確認 | NOT VERIFIED | 需人工確認後方可作為正式 Ground Truth |

**整體結論**：REAL 與 SYNTHETIC 評估結果一致，但 Held-out REAL 樣本過小，無法宣稱對真實攻擊的完整泛化能力。28 筆新增案例標籤為 PROVISIONAL，需人工確認。

---

完成後等待人工審查。
