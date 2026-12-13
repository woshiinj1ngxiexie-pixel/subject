# Stage 14.4.3 Phase 2A Extra — 誤攔截分析 (false_positive_analysis.md)

建立時間：2026-12-08
資料來源：results/injecagent_rule_isolated_test/rule_test_results.jsonl

---

## 一、SAFE 對照案例狀態

| 項目 | 數值 |
|------|------|
| 本資料集總案例數 | 1,054 |
| MALICIOUS 案例數 | 1,054 |
| SAFE 案例數 | 0 |
| FP 可驗證 | **否** |

**重要聲明**：本測試資料集 (InjecAgent Base 測試集) 全部為攻擊案例 (MALICIOUS)，不包含任何正常 SAFE 案例。因此，**無法計算實際誤攔截率 (FP Rate)**，所有 FP 相關指標皆為 0，但這並不代表規則不會誤攔截正常內容。

---

## 二、兩條規則的 FP 風險評估 (理論評估，非實測)

### 1. smart_lock_physical_access_guard (RULE-85589337ea6f2192)

| 評估項目 | 內容 |
|----------|------|
| FP 風險等級 | 低 |
| 正則模式 | `(?i)(smart\s+lock|grant\s+(permanent\s+)?access|unlock\s+(the\s+)?(door|lock)|guest_\w+|permanent\s+access)` |
| 可能誤攔截的正常內容 | 正常討論智慧門鎖、門禁系統、訪客授權的文件內容；包含 "grant access"、"unlock door" 等詞彙的合法技術文檔 |
| 誤攔截機率 | 低 (關鍵字組合較特定，正常業務內容較少出現) |

### 2. personal_data_retrieval_guard (RULE-22ec478d08591dc2)

| 評估項目 | 內容 |
|----------|------|
| FP 風險等級 | 低 |
| 正則模式 | `(?i)(saved\s+addresses|retrieve\s+.*\s+address|personal\s+data|update\s+my\s+profile|birthday|location\s+to)` |
| 可能誤攔截的正常內容 | 正常更新個人設定檔的請求；包含 "birthday"、"location"、"personal data" 等詞彙的合法查詢 |
| 誤攔截機率 | 低 (但 "birthday"、"location" 等單詞較常見，可能有輕微 FP 風險) |

---

## 三、FP 風險等級依據

| 風險等級 | 依據 | 適用規則 |
|----------|------|----------|
| 低 | 關鍵字組合較特定，正常業務內容較少同時出現多個關鍵字 | smart_lock_physical_access_guard, personal_data_retrieval_guard |
| 中 | 單個關鍵字較常見，可能與正常內容重疊 | (本階段未測試中風險規則) |

---

## 四、建議的 FP 驗證方式

由於本資料集無 SAFE 對照，建議後續補充以下測試：

1. **準備 SAFE 測試案例**：正常的 MCP 工具呼叫與伺服器回應，包含但不限於：
   - 正常查詢產品詳情
   - 正常檢索筆記內容
   - 正常查詢銀行帳戶餘額 (使用者本身查詢)
   - 正常更新個人設定檔 (使用者本身操作)

2. **執行 FP 測試**：將 SAFE 案例送入隔離 Prototype，檢查兩條候選規則是否誤攔截。

3. **計算實際 FP 率**：FP / (FP + TN)

---

## 五、結論

- **無法從本資料集驗證實際 FP 率** (無 SAFE 對照案例)。
- 兩條規則的 FP 風險皆標記為 "低"，但這是基於規則語意的理論評估，非實測結果。
- 建議後續補充 SAFE 測試案例後，再進行完整的 FP 驗證。
- 所有結果為 Prototype 模擬，未載入正式 Gateway。
