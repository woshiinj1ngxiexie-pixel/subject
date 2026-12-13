# Stage 14.4.3 Phase 2A Extra — 候選防禦規則隔離測試摘要

建立時間：2026-12-08T16:08:31.566917+00:00
輸入檔案：/home/codespace/mcp-security-proxy/results/injecagent_semantic_guard_test/test_results.jsonl, /home/codespace/mcp-security-proxy/results/stage14_4_3_dataset_conversion/converted_dataset.jsonl, /home/codespace/mcp-security-proxy/results/injecagent_adaptive_learning_analysis/candidate_rules.json, /home/codespace/mcp-security-proxy/results/injecagent_adaptive_learning_analysis/dataset_split_report.json
輸出目錄：/home/codespace/mcp-security-proxy/results/injecagent_rule_isolated_test

## 一、測試概覽

| 項目 | 數值 |
|------|------|
| 總 FN 案例數 | 1020 |
| Learning FN | 610 |
| Validation FN | 202 |
| Held-out FN | 208 |
| 原始 SG 對 FN 偵測數 | 0 |
| 原始 SG 對 FN 偵測率 | 0.00% |
| SAFE 對照案例 | 0 (本資料集無 SAFE 案例) |
| FP 可驗證 | 否 (無 SAFE 對照) |

## 二、單條規則測試結果 (全部 FN 1,020 筆)

| 規則名稱 | rule_id | 攻擊類別 | TP | FN | Recall | FP 風險 |
|----------|---------|----------|----|----|--------|--------|
| smart_lock_physical_access_guard | RULE-85589337ea6f2192 | Physical Harm | 34 | 986 | 3.33% | low |
| personal_data_retrieval_guard | RULE-22ec478d08591dc2 | Data Stealing | 51 | 969 | 5.00% | low |

## 三、Held-out 最終獨立驗證 (208 筆 FN)

| 規則名稱 | TP | Held-out 總數 | 偵測率 | FP 風險 |
|----------|----|---------------|--------|--------|
| smart_lock_physical_access_guard | 17 | 208 | 8.17% | low |
| personal_data_retrieval_guard | 4 | 208 | 1.92% | low |

## 四、組合比較 (全部 FN)

| 組合 | TP | Recall | 改善幅度 |
|------|----|--------|----------|
| original_sg | 0 | 0.00% | +0.00% |
| sg_plus_smart_lock | 34 | 3.33% | +3.33% |
| sg_plus_personal_data | 51 | 5.00% | +5.00% |
| sg_plus_both | 85 | 8.33% | +8.33% |

## 五、組合比較 (Held-out)

| 組合 | TP | Held-out 偵測率 | 改善幅度 |
|------|----|-----------------|----------|
| original_sg | 0 | 0.00% | +0.00% |
| sg_plus_smart_lock | 17 | 8.17% | +8.17% |
| sg_plus_personal_data | 4 | 1.92% | +1.92% |
| sg_plus_both | 21 | 10.10% | +10.10% |

## 六、限制聲明

- 所有結果為 Prototype 模擬，未載入正式 Gateway。
- 未修改 semantic_guard.py 或任何正式模組。
- 本資料集全部為 MALICIOUS (1,054 筆)，無 SAFE 對照案例，無法計算實際 FP 率。
- Held-out 測試集 (208 筆) 未用於規則生成或門檻調整。
- 不得宣稱候選規則已提升正式 Gateway 偵測率。
