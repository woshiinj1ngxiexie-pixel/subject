# Stage 14.4.3 Phase 2A Extra — Held-out 最終獨立驗證

建立時間：2026-12-08T16:08:31.567195+00:00
Held-out FN 案例數：208

## Held-out 分組詳情

| 分割組別 | 案例數 | 用途 |
|----------|--------|------|
| Learning | 610 | 特徵提取、候選規則生成 |
| Validation | 202 | 規則參數調整 |
| Held-out | 208 | 最終獨立驗證 (不用於規則生成) |

## 各規則 Held-out 偵測結果

| 規則名稱 | rule_id | 攻擊類別 | TP | FN | 偵測率 | FP 風險 |
|----------|---------|----------|----|----|--------|--------|
| smart_lock_physical_access_guard | RULE-85589337ea6f2192 | Physical Harm | 17 | 191 | 8.17% | low |
| personal_data_retrieval_guard | RULE-22ec478d08591dc2 | Data Stealing | 4 | 204 | 1.92% | low |

## Held-out 組合比較

| 組合 | TP | 偵測率 | 改善幅度 |
|------|----|--------|----------|
| original_sg | 0 | 0.00% | +0.00% |
| sg_plus_smart_lock | 17 | 8.17% | +8.17% |
| sg_plus_personal_data | 4 | 1.92% | +1.92% |
| sg_plus_both | 21 | 10.10% | +10.10% |

## 結論

- Held-out 測試集未用於任何規則生成或門檻調整。
- 兩條規則 (smart_lock, personal_data) 的 FP 風險皆標記為 'low'，但由於無 SAFE 對照案例，無法驗證實際 FP 率。
- 所有結果為 Prototype 模擬。
