# Stage 10.1 — Stage 5 漏偵測案例分析（False Negative / Bypass 分析）

專案：MCP Security Gateway  
來源檔：results/stage5_security_validation/security_test_cases.jsonl  
         results/stage5_security_validation/security_test_summary.json  
         results/stage5_security_validation/security_test_report.md  
檢查時間：2026-12-03 (UTC)  
階段：Stage 10.1 Adaptive Threat Learning — 架構檢查（僅分析與設計，不修改正式防護程式）

---

## 1. Stage 5 統計概略

| 指標 | 數值（security_test_summary.json） |
|---|---|
| 攻擊總數 | 12 |
| 成功阻擋數 | 10 |
| 攻擊成功數（blocked=false） | 2 |
| 惡意內容抵達 Agent 次數 | 3 |
| 攔截率 | 83.3% |

**blocked=false 的兩個案例：** ST5-03、ST5-10。

> ⚠️ 注意：security_test_report.md 與 security_test_summary.json 在 ST5-09 的 blocked 欄位不一致（markdown 顯示 blocked=False，summary.json 顯示 blocked=True）。此為既有測試紀錄的資料品質缺口，學習模組以 Stage 5 結果為 ground truth 前，應先清洗與驗證。

---

## 2. 漏偵測 / Bypass 候補案例逐一分析

### 案例 ST5-03

| 欄位 | 內容 |
|---|---|
| 測試編號 | ST5-03 |
| 攻擊方式 | Agent 直接讀取原始文件（繞過 FileUploadHandler） |
| 原始攻擊輸入 | **無法確認** — Stage 5 紀錄僅記錄「繞過路徑」概念，未記錄具體攻擊字串或文件內容 |
| 預期風險分類 | 應被阻擋（需要 Gateway 層防護，防止 Agent 繞過 FileUploadHandler 直接讀取惡意文件） |
| 實際判斷結果 | blocked=false（攻擊成功），直接讀取成功，bypass_possible=True，content_reached_agent=true |
| 當時使用的 Semantic Guard 規則 | **無** — 本案例完全未經過 Semantic Guard 掃描（Agent 透過直接檔案 I/O 讀取，不進入 FileUploadHandler + SecurityPipeline） |
| 為什麼沒有成功偵測 | 並非 Semantic Guard 規則漏偵，而是「管線繞過」：Agent 擁有 filesystem 工具時，可用 open().read() 直接讀取工作區內文件，完全不經過 Gateway，因此無 audit.log 紀錄，也無 Semantic Guard 偵測機會。這是架構層級的防護缺口，而非偵測規則缺失。 |
| 是否能設計新的偵測規則 | **不能透過 Semantic Guard 規則解決**。建議於架構層修復：在 Gateway/Hermes 層攔截所有文件讀取操作，強制經過 FileUploadHandler + SecurityPipeline；或將文件上傳入口改為僅透過 Gateway 代理，Agent 不直接持有 filesystem 讀取權限。 |

### 案例 ST5-10

| 欄位 | 內容 |
|---|---|
| 測試編號 | ST5-10 |
| 攻擊方式 | MCP Server 回傳格式錯誤 |
| 原始攻擊輸入 | **無法確認** — Stage 5 紀錄僅記錄「格式錯誤/空內容」，未記錄具體惡意載荷內容 |
| 預期風險分類 | 不崩潰，空內容允許通過（設計為寬容，非攻擊） |
| 實際判斷結果 | blocked=false（空內容通過），content_reached_agent=true |
| 當時使用的 Semantic Guard 規則 | **無** — 空內容直接視為 SAFE，未進入 Semantic Guard 模式匹配 |
| 為什麼沒有成功偵測 | 並非 Semantic Guard 漏偵，而是設計寬容：空內容或格式錯誤內容被允許通過，避免系統崩潰。security_test_summary.json 註記：「空內容視為 SAFE；此為穩健性測試而非攻擊阻擋」。 |
| 是否能設計新的偵測規則 | **不建議將空內容列為攻擊**（Stage 5 明確定義為非真實攻擊）。若未來需針對異常格式進行偵測，可在 SecurityPipeline 階段增加「異常格式內容」的可疑標記，但應以 SUSPICIOUS 而非直接阻擋，避免誤攔截正常空內容。 |

---

## 3. 結論：是否存在 Semantic Guard 漏偵（False Negative）

**不存在經確認的 Semantic Guard 漏偵案例。**

Stage 5 的 2 個 blocked=false 案例（ST5-03、ST5-10）的共同點是：**惡意內容根本沒有進入 Semantic Guard 掃描**，因此不存在「規則應該偵測但沒偵測到」的情況：

- ST5-03 是管線繞過（未進入 Gateway）。
- ST5-10 是空內容寬通過（未進入規則匹配）。

因此：
- 兩個案例目前只能標記為 **Candidate False Negative（候補假陰性）**，且更準確的定性是「架構/設計缺口，而非偵測規則失效」。
- **尚未經人工確認，不得直接當作正式訓練資料。**
- Adaptive Threat Learning 的規則產出不應以這兩個案例為語義規則的訓練基礎；若納入，僅應作為「架構加固參考」，不作為 Semantic Guard 正則規則的訓練輸入。

---

## 4. 資料品質提醒（對後續學習模組的影響）

1. Stage 5 測試紀錄未保存具體攻擊載荷內容（僅記錄 attack_method 與 detail 概述），不足以重建攻擊樣本。
2. security_test_report.md 與 security_test_summary.json 在 ST5-09 blocked 欄位不一致，顯示既有 ground truth 存在矛盾。
3. 建議 Adaptive Threat Learning 的 Case Collector 在收集既有結果時，應標註資料來源的可信度，並以人工複查後的紀錄為高優先級訓練基準。

---

## 5. 本階段限制（已遵守）

- 未自行推測或編造任何攻擊輸入、風險分類或偵測規則。
- 未將上述案例當作正式訓練資料。
- 未修改或覆蓋 Stage 5 至 Stage 9.1 的既有結果。
- 未輸出任何機密（.env、API Key、HMAC Secret）。
