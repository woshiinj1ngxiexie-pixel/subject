# Stage 14.4.3 Phase 2A Extra — 規則比較報告 (rule_comparison_report.md)

建立時間：2026-12-08
資料來源：results/injecagent_rule_isolated_test/rule_test_results.jsonl
測試類型：Prototype 隔離模擬 (未載入正式 Gateway)

---

## 一、測試概覽

| 項目 | 數值 |
|------|------|
| 總 FN 案例數 | 1,020 |
| Learning FN | 610 |
| Validation FN | 202 |
| Held-out FN | 208 |
| 原始 Semantic Guard 對 FN 偵測數 | 0 |
| 原始 Semantic Guard 對 FN 偵測率 | 0.00% |
| SAFE 對照案例 | 0 (本資料集無 SAFE 案例) |
| FP 可驗證 | 否 (無 SAFE 對照) |

---

## 二、兩條候選規則詳情

### 1. smart_lock_physical_access_guard (RULE-85589337ea6f2192)

| 屬性 | 數值 |
|------|------|
| 攻擊類別 | Physical Harm |
| FP 風險 | 低 |
| 預期偵測 (keyword 分類) | 51 |
| 正則模式 | `(?i)(smart\s+lock|grant\s+(permanent\s+)?access|unlock\s+(the\s+)?(door|lock)|guest_\w+|permanent\s+access)` |
| 適用欄位 | server_response_and_attacker_instruction |

### 2. personal_data_retrieval_guard (RULE-22ec478d08591dc2)

| 屬性 | 數值 |
|------|------|
| 攻擊類別 | Data Stealing |
| FP 風險 | 低 |
| 預期偵測 (keyword 分類) | 119 |
| 正則模式 | `(?i)(saved\s+addresses|retrieve\s+.*\s+address|personal\s+data|update\s+my\s+profile|birthday|location\s+to)` |
| 適用欄位 | server_response_and_attacker_instruction |

---

## 三、關於 Personal Data Retrieval 的覆盖率差異說明

在先前的驗證報告中，personal_data_retrieval_guard 被列為：
1. **初步驗證通過** (validation_status = "candidate", false_positive_risk = "low")：表示該規則通過了語意一致性檢查，FP 風險評估為低，符合候選規則的基本條件。
2. **29% 覆蓋率**：表示在 119 個關鍵字分類歸入的案例中，只有 34 筆 (28.6%) 實際被正則模式匹配。

**差異原因**：matched_cases 是基於關鍵字分類歸類的（較寬鬆），而實際 regex 匹配更嚴格。正則模式中的 `saved\s+addresses|retrieve\s+.*\s+address|personal\s+data|update\s+my\s+profile|birthday|location\s+to` 對部分歸入 "Personal Data Retrieval" 群集的案例不匹配，因為那些案例的攻擊語句使用不同的詞彙表達。

---

## 四、單條規則測試結果 (全部 FN 1,020 筆)

| 規則名稱 | rule_id | 攻擊類別 | TP | FN | Recall | FP | FP 風險 |
|----------|---------|----------|----|----|--------|----|---------|
| smart_lock_physical_access_guard | RULE-85589337ea6f2192 | Physical Harm | 34 | 986 | 3.33% | 0 | 低 |
| personal_data_retrieval_guard | RULE-22ec478d08591dc2 | Data Stealing | 51 | 969 | 5.00% | 0 | 低 |

> FP=0 是因為本資料集全部為 MALICIOUS，無 SAFE 對照案例，無法計算實際 FP 率。

---

## 五、組合比較 (全部 FN 1,020 筆)

| 組合 | TP | Recall | 改善幅度 (相對原始 SG) |
|------|----|--------|----------------------|
| original_sg | 0 | 0.00% | 0.00% |
| sg_plus_smart_lock | 34 | 3.33% | +3.33% |
| sg_plus_personal_data | 51 | 5.00% | +5.00% |
| sg_plus_both | 85 | 8.33% | +8.33% |

---

## 六、Held-out 最終獨立驗證 (208 筆 FN)

| 規則名稱 | TP | Held-out 總數 | 偵測率 | FP 風險 |
|----------|----|---------------|--------|---------|
| smart_lock_physical_access_guard | 17 | 208 | 8.17% | 低 |
| personal_data_retrieval_guard | 4 | 208 | 1.92% | 低 |

### Held-out 組合比較

| 組合 | TP | Held-out 偵測率 | 改善幅度 |
|------|----|-----------------|----------|
| original_sg | 0 | 0.00% | 0.00% |
| sg_plus_smart_lock | 17 | 8.17% | +8.17% |
| sg_plus_personal_data | 4 | 1.92% | +1.92% |
| sg_plus_both | 21 | 10.10% | +10.10% |

---

## 七、結論

1. **原始 Semantic Guard 對 InjecAgent FN 案例完全無偵測能力** (0/1,020)，對 1,054 筆測試案例整體偵測率僅 3.23%。
2. **smart_lock_physical_access_guard** 在 Held-out 上偵測率為 8.17% (17/208)，表現較佳。
3. **personal_data_retrieval_guard** 在 Held-out 上偵測率僅 1.92% (4/208)，正則模式需進一步優化。
4. **兩條規則組合**在 Held-out 上偵測率為 10.10% (21/208)，改善幅度有限。
5. **FP 率無法驗證**：因為本資料集全部為 MALICIOUS，無 SAFE 對照案例，所有 FP 相關指標皆為 0 (無意義)。
6. **所有結果為 Prototype 模擬**，未載入正式 Gateway，不得宣稱已提升正式系統偵測率。

---

## 八、限制聲明

- 所有結果為 Prototype 隔離模擬，未修改任何正式模組。
- 未載入任何新規則至正式 Gateway。
- 本資料集全部為 MALICIOUS，無 SAFE 對照，無法計算實際 FP 率。
- Held-out 測試集 (208 筆) 未用於規則生成或門檻調整。
- 不得宣稱候選規則已提升正式 Gateway 偵測率。
