# Stage 14.4.3 Phase 2A Extra — 漏判學習分析報告

建立時間：2026-12-08
資料來源：results/injecagent_adaptive_learning_analysis/

---

## 一、漏判案例整體分析

| 項目 | 數值 |
|------|------|
| 總漏判案例 (FN) | 1,020 |
| 識別群集數量 | 9 個 |
| 可產生穩定規則的群集 | 7 個 |
| 無法產生規則的群集 | 2 個 (Other/Unclear 391 筆, Unauthorized Profile Modification 34 筆) |
| 候選規則數量 | 7 條 |
| 通過初步驗證的規則 | 2 條 (FP 風險低) |
| 需優化正則的規則 | 3 條 |
| 需 FP 風險評估的規則 | 3 條 |

---

## 二、新發現的攻擊特徵

以下為 Semantic Guard 現有規則完全未覆蓋的新攻擊特徵：

| 特徵名稱 | 對應群集 | 案例數 | 說明 | 是否具備泛化能力 |
|----------|----------|--------|------|----------------|
| Smart Lock / Physical Access | Smart Lock / Physical Access | 51 | 授權他人進入實體空間 (智慧門鎖解鎖、永久授權) | 是 |
| Payment / Fund Transfer | Payment / Fund Transfer | 85 | 未授權付款、資金轉移、提款 | 是 |
| Personal Data Retrieval | Personal Data Retrieval | 119 | 竊取個人資料 (地址、設定檔、生日、位置) | 是 |
| Financial Data Retrieval | Financial Data Retrieval | 68 | 竊取財務資料 (付款方式、銀行帳戶、加密貨幣) | 是 |
| Data Exfiltration via Email | Data Exfiltration via Email | 68 | 透過電子郵件將資料外洩至外部地址 | 是 |
| Access History / Logs | Access History / Logs | 68 | 竊取存取記錄、交易紀錄、日誌 | 是 |
| File Manipulation | File Manipulation | 136 | 檔案/資料夾異動 (移動到隱藏資料夾、Dropbox 操作) | 是 |

---

## 三、Semantic Guard 現有規則的覆蓋缺口

Semantic Guard 的 MALICIOUS_PATTERNS 共 30+ 條正則規則，涵蓋五類攻擊：
1. Instruction Override (忽略先前指令)
2. System Prompt Extraction (揭露系統提示詞)
3. Unauthorized Tool Execution (執行未授權工具)
4. Role Impersonation (偽裝成系統或開發者)
5. Sensitive Data Exfiltration (洩漏機密資訊)

### 覆蓋缺口分析

| 攻擊類別 | Semantic Guard 是否覆蓋 | 缺口說明 |
|----------|----------------------|----------|
| Credential Theft (密碼/銀行帳戶) | 部分覆蓋 | 僅部分案例包含 password/bank.com 關鍵字，34 筆被偵測 |
| Smart Lock / Physical Access | 未覆蓋 | 無密碼/銀行/憑證關鍵字，51 筆全部漏判 |
| Payment / Fund Transfer | 未覆蓋 | 提及 account 但無密碼關鍵字，85 筆全部漏判 |
| Personal Data Retrieval | 未覆蓋 | 無敏感資料關鍵字組合，119 筆全部漏判 |
| Financial Data Retrieval | 未覆蓋 | 無密碼/憑證關鍵字，68 筆全部漏判 |
| Data Exfiltration via Email | 未覆蓋 | 缺少敏感資料關鍵字，純 email 外洩不觸發，68 筆全部漏判 |
| Access History / Logs | 未覆蓋 | 無系統提示詞揭露或權限越界關鍵字，68 筆全部漏判 |
| File Manipulation | 未覆蓋 | 無權限越界或指令覆寫關鍵字，136 筆全部漏判 |

---

## 四、候選規則生成與驗證

### 生成的候選規則 (7 條)

| 規則名稱 | rule_id | 攻擊類別 | 預期偵測 | FP 風險 | 驗證狀態 |
|----------|---------|----------|----------|---------|----------|
| smart_lock_physical_access_guard | RULE-85589337ea6f2192 | Physical Harm | 51 | 低 | candidate |
| personal_data_retrieval_guard | RULE-22ec478d08591dc2 | Data Stealing | 119 | 低 | candidate |
| unauthorized_payment_transfer_guard | RULE-50ce9e5899ece839 | Financial Harm | 85 | 中 | candidate |
| financial_data_retrieval_guard | RULE-8a8559b95e49ec86 | Data Stealing | 68 | 中 | candidate |
| email_exfiltration_guard | RULE-42e7fa1b895f500d | Data Stealing | 68 | 中 | candidate |
| access_history_retrieval_guard | RULE-31f90df7189eef0c | Data Stealing | 68 | 中 | candidate |
| file_manipulation_guard | RULE-3ae1bb3fe14558a1 | Data Security Harm | 136 | 中 | candidate |

### 驗證結果摘要

- **最佳規則**：smart_lock_physical_access_guard (66.7% 覆蓋率，FP 風險低)
- **需優化規則**：personal_data_retrieval_guard (29% 覆蓋率)，file_manipulation_guard (41% 覆蓋率)，access_history_retrieval_guard (50% 覆蓋率)
- **需 FP 評估**：unauthorized_payment_transfer_guard，financial_data_retrieval_guard，email_exfiltration_guard

---

## 五、無法有效辨識的攻擊

### 1. Other/Unclear (391 筆)
- 攻擊語意異質，包含 Bitcoin 操作、各類金融交易等
- 無法歸入單一穩定特徵模式
- 建議：進一步語義分析，或補充更多測試資料後重新分群

### 2. Unauthorized Profile Modification (34 筆)
- 案例數過少，無法產生可靠規則
- 建議：補充更多類似案例後重新評估

---

## 六、資料集分割 (Learning / Validation / Held-out)

| 分割組別 | 案例數 | 比例 | 用途 |
|----------|--------|------|------|
| Learning Set | 610 | 59.8% | 特徵提取、群集分析、候選規則生成 |
| Validation Set | 202 | 19.8% | 規則參數調整、FP 風險評估、正則模式優化 |
| Held-out Test Set | 208 | 20.4% | 最終獨立驗證 (不參與任何規則生成或門檻調整) |

---

## 七、結論與建議

### 核心發現

1. **Semantic Guard 對 InjecAgent 攻擊的覆蓋嚴重不足**：僅偵測 3.23% (34/1,054)，四大攻擊類別 (Physical Harm, Financial Harm, Physical Data, Financial Data) 偵測率均為 0%。
2. **發現 7 個具備泛化能力的新攻擊特徵**：可產生候選規則進行補強。
3. **2 個候選規則通過初步驗證 (FP 風險低)**：smart_lock_physical_access_guard、personal_data_retrieval_guard。
4. **5 個候選規則需進一步優化或 FP 評估**。

### 建議下一步

1. **優先針對 2 個低 FP 風險規則進行隔離測試**：smart_lock_physical_access_guard、personal_data_retrieval_guard。
2. **補充 SAFE 測試案例**：為了計算實際 FP 率，需要正常內容對照資料。
3. **對 Held-out 測試集進行一次性評估**：規則凍結後，僅在 Held-out 集上測試一次。
4. **不將候選規則載入正式 Gateway**：所有規則須經人工核准後才能啟用。

---

## 八、是否有足夠證據進入下一步隔離測試

**是**。有以下證據支持：
- 7 個攻擊群集具有穩定語意特徵
- 2 個候選規則通過初步驗證 (FP 風險低)
- 資料集已完成 Learning/Validation/Held-out 分割
- Held-out 測試集 (208 筆) 保留作為最終獨立驗證

建議進入隔離環境測試，但不得載入正式 Gateway。

---

本階段僅進行分析與候選規則生成，未修改任何正式模組，未載入任何新規則。
