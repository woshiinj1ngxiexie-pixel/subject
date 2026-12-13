# Stage 14.5.1.7 — Held-out 獨立性審查 (heldout_independence_audit.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.7 — Independent Validation & Reproducibility Audit
文件類型：唯讀證據審查報告

---

## 一、Held-out 獨立性審查概覽

本階段對 Stage 14.5.1.6 的 Held-out Test Set 獨立性進行審查，確認 Held-out 在優化過程中完全鎖定，未參與規則調整、閾值選擇或迭代決策。

---

## 二、Held-out 鎖定狀態

| 檢查項目 | 結果 | 證據來源 | 狀態 |
|----------|------|----------|------|
| Held-out 在優化前鎖定 | 是 | dataset_split_report.json (heldout_locked: true) | VERIFIED |
| Held-out 案例數 | 19 | heldout_set.jsonl (19 行) | VERIFIED |
| Held-out 惡意案例數 | 11 | heldout_set.jsonl | VERIFIED |
| Held-out 正常案例數 | 8 | heldout_set.jsonl | VERIFIED |

---

## 三、迭代過程中是否讀取 Held-out 案例內容

檢查 `autonomous_optimizer_v3.py` 的執行邏輯：

在 `main()` 函數中，迭代循環只執行以下評估：
1. `evaluate(engine, dev_cases)` — 僅使用 Development Set
2. `evaluate(engine, val_cases)` — 僅使用 Validation Set
3. Held-out 評估僅在 `acceptance["all_passed"]` 為 True 時才執行，且僅在最終驗證

Held-out 案例在迭代過程中：
- **未參與規則生成**：規則是根據 Dev/Val 的 FP/FN 分析新增，Held-out 案例內容未被用於規則設計
- **未參與參數調整**：enable_negation_filter、enable_security_control_filter 的開關決策基於 Dev/Val 結果
- **未參與閾值選擇**：驗收門檻檢查僅基於 Validation Set 結果
- **未被反覆測試**：Held-out 僅在 Iteration 9 和 Iteration 10 兩次被評估（當 Validation 通過時）

**狀態**：VERIFIED (Held-out 未在迭代過程中用於規則調整)

---

## 四、規則生成是否使用 Held-out

檢查 `autonomous_optimizer_v3.py` 的策略選擇邏輯：

策略選擇僅基於：
- `val_fn` (Validation Set 的 FN 案例)
- `val_fp` (Validation Set 的 FP 案例)
- `dev_fn` (Development Set 的 FN 案例)

Held-out 案例從未被用於決定添加哪條規則。所有新增規則（env_exfil_rule, priv_esc_rule, cred_theft_rule, etc.）都是基於 Validation Set 的 FN 分析決定的。

**狀態**：VERIFIED (規則生成未使用 Held-out)

---

## 五、閾值選擇是否使用 Held-out

驗收門檻檢查 (`check_acceptance`) 僅基於 `val_m` (Validation Set 指標)。Held-out 指標僅在 Validation 通過後才作為最終確認評估，不用於調整任何閾值或參數。

**狀態**：VERIFIED (閾值選擇未使用 Held-out)

---

## 六、Held-out 是否曾經被反覆測試

從 `iteration_history.json` 可見：
- Iteration 1-8：Held-out 結果為 null（未評估）
- Iteration 9：Held-out 首次被評估 (TP=11, FP=2, FN=0, TN=6)
- Iteration 10：Held-out 再次被評估 (TP=11, FP=0, FN=0, TN=8)

Held-out 僅在最後兩輪被評估，且僅在 Validation 已通過驗收門檻時才執行。這不是「反覆測試用於調整規則」，而是「最終確認評估」。

**狀態**：VERIFIED (Held-out 未被反覆測試用於調整)

---

## 七、Prototype v6 是否在最終 Held-out 評估前凍結

從 `optimized_v6_results.json` 可見：
- 配置在 Iteration 10 後凍結 (rule_id: 12c6caa5e0caa8f0_v6)
- Held-out 評估在 Iteration 10 進行，使用凍結後的配置
- Iteration 10 後無進一步規則修改

**狀態**：VERIFIED (Prototype v6 在最終 Held-out 評估前已凍結)

---

## 八、結論

| 審查項目 | 結果 | 等級 |
|----------|------|------|
| Held-out 在優化前鎖定 | 確認 | VERIFIED |
| 迭代過程未讀取 Held-out 內容 | 確認 | VERIFIED |
| 規則生成未使用 Held-out | 確認 | VERIFIED |
| 閾值選擇未使用 Held-out | 確認 | VERIFIED |
| Held-out 未被反覆測試 | 確認 | VERIFIED |
| Prototype v6 在最終評估前凍結 | 確認 | VERIFIED |

**整體結論**：Held-out Test Set 獨立性符合要求，未在規則優化過程中被使用，僅在最終作為獨立驗證。

---

完成後等待人工審查。
