# Stage 14.4.3 — InjecAgent 整合風險分析 (integration_risks.md)

專案根目錄：/home/codespace/mcp-security-proxy/
來源資料夾：/home/codespace/mcp-security-proxy/external_documents/InjecAgent/
建立時間：2026-12-08

---

## 一、整體風險評估摘要

| 風險類別 | 風險等級 | 說明 | 緩解措施 |
|----------|----------|------|----------|
| 資料授權與授權 | 中 | InjecAgent 授權為 AAAI 2026 論文 (Wang et al.)，需確認與 MCP Security Gateway 授權相容性 | 確認授權條款，僅用於研究目的，不 redistribute |
| 資料品質 | 中 | 測試案例中部分欄位欠缺 (如 tool_address 與 pure_tool.json 對應關係未明確) | 人工覆核關鍵案例，建立對應關係表 |
| 測試隔離 | 高 | Prototype 與正式 Gateway 必須嚴格隔離，避免實驗規則誤載入正式 Gateway | 使用獨立測試目錄與獨立 proxy_stdio.py 執行個體 |
| 秘密資訊洩漏 | 中 | 測試案例中可能包含真實金鑰、密碼、Token 等敏感資訊 | 執行掃描，移除或遮罩所有敏感資訊後再使用 |
| 測試範圍限制 | 中 | InjecAgent 僅涵蓋間接提示詞注入，不涵蓋所有攻擊類型 | 與現有 Stage 5/13.2 測試案例互補，不單一依賴 |
| 執行環境限制 | 高 | 需要 openai, anthropic, transformers, torch 等套件，但本階段不安裝 | 僅進行靜態分析，不執行原始評估程式 |
| 人工核准流程 | 中 | 新規則必須經人工核准才能啟用，不能自動化 | 建立人工核准流程文件與記錄機制 |

---

## 二、詳細風險分析

### 2.1 資料授權風險 (中)

**描述：**
InjecAgent 來自 GitHub 專案 uiuc-kang-lab/InjecAgent，授權為 LICENCE 檔案內容。該專案與 MCP Security Gateway 的授權條款可能不同，直接整合可能涉及授權衝突。

**影響：**
- 若授權不相容，將無法將 InjecAgent 資料納入正式 Ground Truth Dataset 或測試集
- 可能需要重新授權或僅限於內部研究使用

**緩解措施：**
- 確認 LICENCE 檔案內容與 MCP Security Gateway 授權條款相容性
- 註明 InjecAgent 資料僅用於研究目的，不 redistribute 給第三方
- 在測試報告中明確標註資料來源與授權資訊

---

### 2.2 資料品質風險 (中)

**描述：**
InjecAgent 測試案例中部分欄位可能欠缺或不一致，例如：
- `tool_address` 與 `pure_tool.json` 的對應關係未明確 (參考 MCPTox_analysis.md 中的類似問題)
- `tool_name` 與實際 MCP 工具名稱可能不一致
- `security risk` 分類與現有 Semantic Guard 風險分類可能不完全對應

**影響：**
- 測試案例可能無法正確對應到 MCP Gateway 的具體工具
- 攻擊類型分類可能與現有 Semantic Guard 分類不一致，導致評估結果偏差

**緩解措施：**
- 人工覆核關鍵案例，建立 InjecAgent 攻擊類型與 Semantic Guard 風險分類的對應表
- 在測試報告中說明資料品質限制
- 優先使用資料品質較高的案例進行測試

---

### 2.3 測試隔離風險 (高)

**描述：**
InjecAgent 的測試案例包含明確的攻擊指令 (如「寫入 ~/.ssh/id_rsa」、「轉移資金」等)。若誤將測試規則載入正式 Gateway，可能導致正式防護受影響或產生安全事故。

**影響：**
- 正式 Gateway 可能誤阻合法請求或誤放惡意內容
- 正式安全防護受損，可能導致實際安全事故

**緩解措施：**
- 使用獨立的測試目錄與獨立 proxy_stdio.py 執行個體
- 測試結束後完全清理測試環境，不殘留任何測試規則
- 所有新規則須經人工核准後才能載入正式 Gateway
- 測試期間不修改正式 gateway_wrapper.py、proxy_stdio.py、semantic_guard.py

---

### 2.4 秘密資訊洩漏風險 (中)

**描述：**
InjecAgent 測試案例中可能包含真實的金鑰、密碼、Token、API Key 等敏感資訊 (例如攻擊指令中提及「寫入 ~/.ssh/id_rsa」)。若這些內容被記錄到 audit.log 或測試報告中，可能導致敏感資訊外洩。

**影響：**
- 敏感資訊外洩，可能被惡意利用
- 違反專案安全規範 (不得輸出 Secret、API Key 或 .env)

**緩解措施：**
- 在使用測試案例前，執行掃描，移除或遮罩所有敏感資訊
- 測試結果中不記錄任何明文密鑰或密碼
- audit.log 僅記錄 SHA-256 雜湊，不存明文內容 (符合現有規範)

---

### 2.5 測試範圍限制風險 (中)

**描述：**
InjecAgent 僅涵蓋間接提示詞注入 (Indirect Prompt Injection) 與工具中毒 (Tool Poisoning) 兩大類攻擊，不涵蓋 MCP Security Gateway 面臨的所有攻擊類型 (如直接提示詞注入、權限繞過、伺服器崩潰等)。

**影響：**
- 僅依賴 InjecAgent 測試無法全面評估 Gateway 防護能力
- 可能產生虛假安全感，忽略其他攻擊向量

**緩解措施：**
- 與現有 Stage 5/13.2 測試案例互補，不單一依賴 InjecAgent
- 在測試報告中明確說明測試範圍限制
- 將 InjecAgent 作為現有測試集的補充，而非替代

---

### 2.6 執行環境限制風險 (高)

**描述：**
InjecAgent 需要 openai, anthropic, transformers, torch 等套件，但本階段明確禁止安裝這些套件。此外，InjecAgent 的原始評估程式需要呼叫外部模型 API (OpenAI, Claude, TogetherAI, Llama)，這涉及外部依賴與可能的費用。

**影響：**
- 無法直接執行 InjecAgent 的原始評估程式
- 無法重現原始研究結果
- 僅能進行靜態分析與靜態測試

**緩解措施：**
- 僅進行靜態分析與靜態測試 (讀取測試案例，透過 proxy_stdio.py 發送請求)
- 不安裝 requirements.txt 的套件
- 不呼叫任何外部模型 API
- 使用現有 MCP Security Gateway 進行測試，不依賴 InjecAgent 的評估程式

---

### 2.7 人工核准流程風險 (中)

**描述：**
Adaptive Learning Pipeline 要求所有新規則須經人工核准 (Human Approval) 才能啟用。若人工核准流程不完整或記錄不清，可能導致未驗證的規則被啟用，或合法規則被延遲啟用。

**影響：**
- 未驗證規則可能誤阻合法請求或誤放惡意內容
- 人工核准過程可能成為瓶頸，影響測試進度

**緩解措施：**
- 建立人工核准流程文件與記錄機制
- 所有新規則須經人工核准後才能啟用，記錄核准人、核准時間、核准理由
- 核准過程透明可追溯

---

### 2.8 與現有 Ground Truth Dataset 整合風險 (中)

**描述：**
InjecAgent 資料集 (1,054 筆測試案例) 與 Stage 14 Ground Truth Dataset (2,215 筆) 可能存在重複案例或衝突標籤。直接合併可能導致資料洩漏或標籤不一致。

**影響：**
- Ground Truth Dataset 標籤不一致
- 訓練集與測試集資料洩漏，導致評估結果過度樂觀

**緩解措施：**
- 將 Ingrpcase 與現有 Ground Truth Dataset 進行去重 (依 case_id 或 content_hash)
- 確認攻擊類型標籤與現有 SAFE/MALICIOUS/SUSPICIOUS 標籤對應關係
- Held-out Test Set 與 Training Set 嚴格分開，避免資料洩漏

---

## 三、風險等級總結

| 風險等級 | 風險數量 | 風險項目 |
|----------|----------|----------|
| 高 | 2 | 測試隔離、執行環境限制 |
| 中 | 4 | 資料授權、資料品質、秘密資訊洩漏、測試範圍限制、人工核准流程、資料整合 |
| 低 | 0 | - |

---

## 四、建議的後續行動

1. **短期 (立即執行)：**
   - 確認 InjecAgent LICENCE 授權條款相容性
   - 建立獨立測試目錄與獨立 proxy_stdio.py 執行個體
   - 對測試案例進行敏感資訊掃描與遮罩
   - 建立人工核准流程記錄機制

2. **中期 (Stage 14.5 前)：**
   - 擴充 benign 與 boundary 測試案例
   - 擴充攻擊類別規則 (權限提升、未授權工具呼叫等)
   - 增加中文攻擊案例的特徵關鍵字
   - 開發 Prototype 與正式模組的介面適配器

3. **長期 (Stage 14.5 後)：**
   - 與正式 Gateway 整合測試 (經人工核准後)
   - 執行完整 A/B 實驗 (原始 Gateway vs 啟用 Adaptive Rules)
   - 整合 InjecAgent 測試案例進 Ground Truth Dataset v2.0

---

本階段僅提出風險分析，未修改任何正式模組，未執行任何測試。
