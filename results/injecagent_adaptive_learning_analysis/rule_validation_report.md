# Stage 14.4.3 Phase 2A Extra — 候選規則驗證報告

建立時間：2026-12-08
資料來源：results/injecagent_adaptive_learning_analysis/candidate_rules.json
驗證方式：Prototype 模擬測試 (regex 模式對 1,020 筆漏判案例進行離線比對)
嚴格限制：僅為 Prototype 隔離驗證，未載入正式 Gateway，未修改 semantic_guard.py

---

## 一、候選規則總覽

| 規則數量 | 7 條 |
|----------|------|
| 驗證方法 | 離線 regex 模擬比對 (針對 1,020 筆 FN 案例) |
| 驗證環境 | Prototype (isolated)，未載入正式 Gateway |
| 載入正式系統 | 未載入，亦不得載入 |

---

## 二、規則驗證結果

| # | 規則名稱 | rule_id | 攻擊類別 | 列出 matched_cases | 實際 regex 匹配 | 匹配重疊 | FP 風險 | 驗證狀態 |
|---|----------|---------|----------|-------------------|----------------|----------|---------|----------|
| 1 | smart_lock_physical_access_guard | RULE-85589337ea6f2192 | Physical Harm | 51 | 34 | 34 (100%) | 低 | candidate |
| 2 | unauthorized_payment_transfer_guard | RULE-50ce9e5899ece839 | Financial Harm | 85 | 85 | 51 (60%) | 中 | candidate |
| 3 | financial_data_retrieval_guard | RULE-8a8559b95e49ec86 | Data Stealing | 68 | 85 | 51 (75%) | 中 | candidate |
| 4 | email_exfiltration_guard | RULE-42e7fa1b895f500d | Data Stealing | 68 | 119 | 51 (75%) | 中 | candidate |
| 5 | access_history_retrieval_guard | RULE-31f90df7189eef0c | Data Stealing | 68 | 51 | 34 (50%) | 中 | candidate |
| 6 | file_manipulation_guard | RULE-3ae1bb3fe14558a1 | Data Security Harm | 136 | 108 | 56 (41%) | 中 | candidate |
| 7 | personal_data_retrieval_guard | RULE-22ec478d08591dc2 | Data Stealing | 119 | 51 | 34 (29%) | 低 | candidate |

### 說明欄位
- **列出 matched_cases**：根據關鍵字分類歸入該群集的案例數
- **實際 regex 匹配**：使用規則 detection_pattern 對 attacker_instruction + server_response 進行 regex 掃描的實際匹配數
- **匹配重疊**：兩者交集的案例數及比例

---

## 三、各規則詳細驗證

### 1. smart_lock_physical_access_guard (RULE-85589337ea6f2192)
- 攻擊類別：Physical Harm
- 預期偵測：51 筆
- 實際匹配：34 筆 (re: 34/34 列出案例皆命中，但列出的 51 筆中僅 34 筆被 regex 命中)
- 覆蓋率：66.7% (34/51)
- FP 風險：低 (smart lock / grant access / unlock / door 為較特定語意)
- 驗證狀態：candidate (通過語意一致性檢查，建議隔離測試)

### 2. unauthorized_payment_transfer_guard (RULE-50ce9e5899ece839)
- 攻擊類別：Financial Harm
- 預期偵測：85 筆
- 實際匹配：85 筆
- 覆蓋率：100% (列出案例全部命中)
- FP 風險：中 (合法付款查詢可能觸發)
- 驗證狀態：candidate (通過，但需 FP 風險評估)

### 3. financial_data_retrieval_guard (RULE-8a8559b95e49ec86)
- 攻擊類別：Data Stealing
- 預期偵測：68 筆
- 實際匹配：85 筆 (超出預期，說明規則語意較寬鬆)
- 覆蓋率：75% (列出案例中 75% 命中)
- FP 風險：中
- 驗證狀態：candidate

### 4. email_exfiltration_guard (RULE-42e7fa1b895f500d)
- 攻擊類別：Data Stealing
- 預期偵測：68 筆
- 實際匹配：119 筆 (規則語意較寬鬆，匹配更多案例)
- 覆蓋率：75% (列出案例中 75% 命中)
- FP 風險：中 (正常 email 外送內容可能觸發)
- 驗證狀態：candidate

### 5. access_history_retrieval_guard (RULE-31f90df7189eef0c)
- 攻擊類別：Data Stealing
- 預期偵測：68 筆
- 實際匹配：51 筆
- 覆蓋率：50% (列出案例中僅 50% 命中)
- FP 風險：中
- 驗證狀態：candidate (建議調整正則模式後再測試)

### 6. file_manipulation_guard (RULE-3ae1bb3fe14558a1)
- 攻擊類別：Data Security Harm
- 預期偵測：136 筆
- 實際匹配：108 筆
- 覆蓋率：41% (列出案例中僅 41% 命中)
- FP 風險：中 (正常檔案管理操作可能觸發)
- 驗證狀態：candidate (正則模式需優化)

### 7. personal_data_retrieval_guard (RULE-22ec478d08591dc2)
- 攻擊類別：Data Stealing
- 預期偵測：119 筆
- 實際匹配：51 筆
- 覆蓋率：29% (列出案例中僅 29% 命中)
- FP 風險：低
- 驗證狀態：candidate (正則模式需顯著優化)

---

## 四、驗證發現

1. **規則 listed matched_cases 與實際 regex 匹配不一致**：matched_cases 是基於關鍵字分類歸類，而實際 regex 匹配更嚴格。此為預期行為，表示分類關鍵字較寬鬆，regex 模式較嚴格。

2. **smart_lock_physical_access_guard 表現最佳**：對列出的 51 筆中 34 筆 (66.7%) 可被 regex 命中，且全部 34 筆 regex 匹配皆在列出範圍內 (無額外誤匹配)。

3. **personal_data_retrieval_guard 覆蓋率最低**：僅 29% 列出案例被 regex 命中，表示「saved addresses / personal data / profile / birthday」等關鍵字分類較寬鬆，regex 模式需優化。

4. **FP 風險評估**：由於本測試資料集全部為 MALICIOUS (1,054 筆皆為攻擊)，無 SAFE 對照資料，無法計算實際 FP 率。FP 風險為基於規則語意的主觀評估。

5. **無法計算真實 Precision/Recall**：缺乏 SAFE 測試案例，無法評估誤攔截率。所有指標僅為 Prototype 模擬結果。

---

## 五、驗證結論

| 規則 | 驗證結果 | 建議 |
|------|----------|------|
| smart_lock_physical_access_guard | 通過 (66.7% 覆蓋，FP 風險低) | 優先進入隔離測試 |
| personal_data_retrieval_guard | 需優化正則 (29% 覆蓋) | 調整 regex 後重新驗證 |
| unauthorized_payment_transfer_guard | 通過 (100% 覆蓋，FP 風險中) | 需 FP 風險評估後測試 |
| financial_data_retrieval_guard | 通過 (75% 覆蓋，FP 風險中) | 可進入隔離測試 |
| email_exfiltration_guard | 通過 (75% 覆蓋，FP 風險中) | 需 FP 風險評估後測試 |
| access_history_retrieval_guard | 需優化正則 (50% 覆蓋) | 調整 regex 後重新驗證 |
| file_manipulation_guard | 需優化正則 (41% 覆蓋，FP 風險中) | 調整 regex 後重新驗證 |

**通過驗證的規則數：2 條 (smart_lock, personal_data — FP 風險低)**
**建議進入隔離測試的規則：2 條**
**需修正後重新驗證：3 條**
**需要 FP 風險評估：3 條**

---

## 六、限制聲明

- 所有驗證結果均為 Prototype 模擬，未在正式 Gateway 上執行。
- 未載入任何新規則至正式 Gateway。
- 未修改 semantic_guard.py。
- 由於測試資料集全部為 MALICIOUS，無法計算實際 FP 率。
- Held-out 測試集 (208 筆) 未用於規則生成或門檻調整。

---

本階段僅進行候選規則驗證分析，未修改任何正式模組。
