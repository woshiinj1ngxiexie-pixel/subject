# Stage 14.5.1.7 — 可重現性審查 (reproducibility_audit.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.7 — Independent Validation & Reproducibility Audit
文件類型：唯讀證據審查報告

---

## 一、可重現性審查概覽

本階段對 Stage 14.5.1.6 的評估結果進行獨立可重現性審查，確認在不修改任何 Prototype 或資料的前提下，重新執行評估能得到一致的結果。

---

## 二、可重復性測試方法

使用獨立 Python 腳本 (`independent_audit.py`)，不依賴原本 Prototype 的內部評估結果，重新從規則模式匹配計算所有指標。測試兩次獨立執行，比較結果是否一致。

---

## 三、可重復性測試結果

### 3.1 兩次獨立執行比較

| 資料集 | 第一次執行 | 第二次執行 | 結果一致 |
|--------|-----------|-----------|----------|
| Development | TP=8, FP=0, FN=0, TN=12, P=1.000, R=1.000, F1=1.000, FPR=0.000 | TP=8, FP=0, FN=0, TN=12, P=1.000, R=1.000, F1=1.000, FPR=0.000 | ✅ VERIFIED |
| Validation | TP=9, FP=0, FN=0, TN=10, P=1.000, R=1.000, F1=1.000, FPR=0.000 | TP=9, FP=0, FN=0, TN=10, P=1.000, R=1.000, F1=1.000, FPR=0.000 | ✅ VERIFIED |
| Held-out | TP=11, FP=0, FN=0, TN=8, P=1.000, R=1.000, F1=1.000, FPR=0.000 | TP=11, FP=0, FN=0, TN=8, P=1.000, R=1.000, F1=1.000, FPR=0.000 | ✅ VERIFIED |

### 3.2 與原報告比較

| 資料集 | 原報告 Recall | 獨立重算 Recall | 原報告 FPR | 獨立重算 FPR | 結果一致 |
|--------|--------------|----------------|-----------|-------------|----------|
| Development | 1.000 | 1.000 | 0.000 | 0.000 | ✅ VERIFIED |
| Validation | 1.000 | 1.000 | 0.000 | 0.000 | ✅ VERIFIED |
| Held-out | 1.000 | 1.000 | 0.000 | 0.000 | ✅ VERIFIED |

---

## 四、程式版本與資料雜湊

| 項目 | 說明 |
|------|------|
| 獨立評估腳本 | `prototypes/stage14_5_1_6_continuous_optimization/independent_audit.py` |
| 資料集檔案 | `merged_experimental_dataset.jsonl` (58 筆) |
| Development 檔案 | `development_set.jsonl` (20 筆) |
| Validation 檔案 | `validation_set.jsonl` (19 筆) |
| Held-out 檔案 | `heldout_set.jsonl` (19 筆) |
| Prototype 配置 | `optimized_v6` (rule_id: 12c6caa5e0caa8f0) |
| 規則數量 | 惡意模式 7 條，適應性規則 12 條 |

---

## 五、可重復性結論

| 審查項目 | 結果 | 等級 |
|----------|------|------|
| 兩次獨立執行結果一致 | 確認 | VERIFIED |
| 與原報告結果一致 | 確認 | VERIFIED |
| 所有指標可重現 | 確認 | VERIFIED |

**整體結論**：Stage 14.5.1.6 的評估結果可重現，獨立重算與原報告完全一致。

---

完成後等待人工審查。
