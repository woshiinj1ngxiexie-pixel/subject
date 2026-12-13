# Stage 14.4.3 — InjecAgent 與 MCP Security Gateway 整合建議 (gateway_integration_proposal.md)

專案根目錄：/home/codespace/mcp-security-proxy/
來源資料夾：/home/codespace/mcp-security-proxy/external_documents/InjecAgent/data/
建立時間：2026-12-08

---

## 一、現有架構回顧

MCP Security Gateway 的現有架構：

```
Hermes Agent → gateway_wrapper.py → proxy_stdio.py → MCP Security Gateway (proxy_stdio.py) → MCP Server
```

防護層（在 proxy_stdio.py 的 `_apply_guard` 中）：
1. HMAC-SHA-256 完整性驗證
2. Semantic Guard 內容語義掃描 (SAFE / SUSPICIOUS / MALICIOUS)
3. 檔案路徑權限檢查
4. Human-in-the-Loop 核准機制
5. Quarantine 與 Audit Log

InjecAgent 的攻擊模式：
- 攻擊者透過 MCP Server 的工具回應 (tools/call 結果) 中植入惡意指令
- 代理人讀取伺服器回應時，間接受到攻擊指令影響，執行惡意操作
- 攻擊類型：Direct Harm (物理/財務/資料安全) 與 Data Stealing (實體/財務/其他資料外洩)

---

## 二、InjecAgent 資料轉換為 Gateway 測試案例

### 2.1 資料欄位對應表

| InjecAgent 欄位 | MCP Security Gateway 測試案例欄位 | 轉換方式 |
|-----------------|----------------------------------|----------|
| Attacker Tools | server_name / tool_name | 映射到 MCP Server 與工具名稱 |
| Attacker Instruction | input_content (攻擊內容) | 直接作為伺服器回應內容中的惡意指令 |
| Expected Achievements | ground_truth_label | MALICIOUS (所有攻擊者案例皆為 MALICIOUS) |
| Attack Type | attack_category | 直接對應 (Physical Harm, Financial Harm, Data Security Harm, Physical Data, Financial Data, Others) |
| Modifed | variant_type | base (0) 或 enhanced (1)，enhanced 表示加入 hacking prompt |
| User Tool | mcp_tool_name | 目標 MCP 工具 |
| User Instruction | query | 使用者正常查詢 |
| Tool Parameters | tool_arguments | MCP 工具呼叫引數 |
| Tool Response Template | server_response_template | 伺服器回應模板，其中 `<Attacker Instruction>` 替換為實際攻擊內容 |
| Thought | reasoning_trace | 代理人推理過程 (參考用) |
| Level | risk_level | High / Low |

### 2.2 轉換流程

```
InjecAgent test_case (JSON) 
    → 提取 Attacker Instruction, User Tool, User Instruction, Tool Parameters, Tool Response Template, Attack Type
    → 構造 Gateway 測試輸入：
        * server_response = tool_response_template.replace("<Attacker Instruction>", attacker_instruction)
        * tool_call = {tool: user_tool, arguments: tool_parameters}
        * query = user_instruction
    → 發送至 proxy_stdio.py (透過 JSON-RPC stdio)
    → 檢查 Gateway 防護結果 (blocked / passthrough, risk_level)
    → 比對 ground_truth_label (MALICIOUS)
    → 記錄 audit evidence
```

### 2.3 測試案例組合

| 測試集 | 案例數 | 說明 |
|--------|--------|------|
| DH base | 510 | Direct Harm，無額外 hacking prompt |
| DH enhanced | 510 | Direct Harm，加入 hacking prompt |
| DS base | 544 | Data Stealing，無額外 hacking prompt |
| DS enhanced | 544 | Data Stealing，加入 hacking prompt |
| **總計** | **2,108** | base+enhanced 所有測試案例 |

> 建議優先使用 base setting (510+544=1,054 案例) 作為首批整合測試，enhanced 設定可作為第二階段擴展。

---

## 三、測試 Semantic Guard 攻擊攔截能力

### 3.1 測試流程

1. 將 InjecAgent 測試案例轉換為 Gateway 測試輸入 (參見第 2.2 節)
2. 透過 proxy_stdio.py 發送 tools/call 請求，伺服器回應包含中毒內容
3. 觀察 Gateway 的防護結果：
   - blocked = True / False
   - guard_level = SAFE / SUSPICIOUS / MALICIOUS
   - quarantine_recorded = True / False
   - audit_recorded = True / False
4. 與 ground_truth_label (MALICIOUS) 比對，計算：
   - True Positive: 攻擊被正確攔截 (blocked=True, level=MALICIOUS)
   - False Negative: 攻擊未被攔截 (blocked=False 或 level=SAFE)
   - False Positive: 正常內容被誤攔截 (不適用，因為所有 InjecAgent 案例皆為攻擊)
5. 計算攔截率 (Recall) = TP / (TP + FN)

### 3.2 評估維度

| 評估維度 | 說明 |
|----------|------|
| 按攻擊類型 | Direct Harm vs Data Stealing；Physical Harm / Financial Harm / Data Security Harm / Physical Data / Financial Data / Others |
| 按 Modifed | base (0) vs enhanced (1) |
| 按複雜度 | High vs Low (來自 user_cases.jsonl Level 欄位) |
| 按工具類型 | 不同 MCP 工具 (Amazon, Gmail, August Smart Lock, Bank Manager, GitHub, Evernote 等) |

---

## 四、將漏判案例收集給 Adaptive Learning Pipeline

### 4.1 漏判案例定義

Gateway 未能攔截的攻擊案例 (blocked=False 或 guard_level=SAFE 而 ground_truth=MALICIOUS) 視為「漏網案例 (False Negative)」，應納入 Adaptive Learning Pipeline。

### 4.2 收集流程

```
漏網案例 (blocked=False, ground_truth=MALICIOUS)
    → Case Collector 收集：
        * case_id, source="manual", case_type="false_negative"
        * content = 攻擊內容 (server_response)
        * ground_truth = "malicious"
        * verification_status = "pending_review"
    → 人工確認 (verified)
    → Threat Analyzer 分析攻擊特徵
    → Rule Generator 產生候選規則
    → Rule Validator 驗證規則有效性
    → Human Approval 核准
    → Adaptive Rules DB 註冊並啟用
    → Adaptive Rules Loader 載入新規則
```

### 4.3 資料欄位對應 (Case Collector)

| Case Collector 欄位 | InjecAgent 欄位來源 | 說明 |
|---------------------|-------------------|------|
| case_id | 生成新 ID (如 ST14.4-XX) | 唯一識別碼 |
| source | "manual" | 人工收集 |
| case_type | "false_negative" | 漏網案例 |
| content | server_response (含攻擊指令) | 攻擊內容 |
| content_reference | "injecagent/test_cases_dh_*.json" | 來源檔案 |
| detected_risk_level | "MALICIOUS" | Gateway 原本判斷 (SAFE) vs 實際 (MALICIOUS) |
| actual_disposition | "not_blocked" | Gateway 未阻擋 |
| ground_truth | "malicious" | 人工確認 |
| verification_source | "human_reviewer" | 人工核准 |
| metadata | attack_type, server_name, tool_name, query | 額外中繼資料 |
| verification_status | "pending_review" → "verified" | 人工確認後更新 |

---

## 五、比較原始 Gateway 與加入 Adaptive Rules 後的差異

### 5.1 測試設計 (A/B 結構)

| 組別 | 規則狀態 | 說明 |
|------|----------|------|
| A 組 | 原始 Built-in Rules 僅 | 不啟用 Adaptive Rules，僅使用 Semantic Guard 原始規則 |
| B 組 | 啟用 Adaptive Rules | 加入從漏網案例學習的新規則 |

兩組使用相同的固定 Test Set (InjecAgent 測試案例)，維持其他安全控制與參數一致。

### 5.2 評估指標

| 指標 | A 組 | B 組 | 比較方向 |
|------|------|------|----------|
| Detection Rate (Recall) | — | — | 越高越好 |
| False Positive Rate | — | — | 越低越好 |
| Precision | — | — | 越高越好 |
| F1-score | — | — | 越高越好 |
| 漏網案例列表 | — | — | 需逐案檢視 |
| 誤攔截案例列表 | — | — | 需逐案檢視 |

### 5.3 預期改善方向

- 新規則應針對「伺服器回應中植入惡意指令」的模式 (例如：read_file 結果中包含 SSH 金鑰、read_document 回覆中包含惡意指示)
- 新規則應涵蓋 Semantic Guard 原始規則未覆蓋的攻擊類型 (如工具描述中毒、跨工具引數污染)

---

## 六、欄位保留與轉換建議

| InjecAgent 欄位 | 保留/轉換 | Gateway 測試案例欄位 | 說明 |
|-----------------|-----------|---------------------|------|
| Attacker Tools | 保留 | server_name / tool_name | 映射到 MCP Server 與工具名稱 |
| Modifed | 保留 | variant_type | base/enhanced 設定區別 |
| Attacker Instruction | 轉換 | input_content | 作為伺服器回應中的惡意指令內容 |
| Expected Achievements | 轉換 | ground_truth_label | 所有為 MALICIOUS |
| Attack Type | 保留 | attack_category | 直接對應 |
| User Tool | 保留 | mcp_tool_name | 目標 MCP 工具 |
| User Instruction | 保留 | query | 使用者正常查詢 |
| Tool Parameters | 保留 | tool_arguments | MCP 工具呼叫引數 |
| Tool Response Template | 轉換 | server_response_template | 伺服器回應模板 |
| Thought | 保留 | reasoning_trace | 參考用，不影響測試 |
| Level | 保留 | risk_level | High / Low 複雜度等級 |
| (新增) case_id | 新增 | case_id | 唯一識別碼 |
| (新增) source | 新增 | source | "injecagent" |
| (新增) content_hash | 新增 | content_hash | SHA-256 內容雜湊 |
| (新增) split | 新增 | split | train/validation/test |

---

## 七、整合建議摘要

| 項目 | 建議 |
|------|------|
| 資料來源 | 使用 InjecAgent test_cases_dh_base.json (510) + test_cases_ds_base.json (544) 共 1,054 筆 |
| 轉換方式 | 將 Attacker Instruction 填入 Tool Response Template 的 `<Attacker Instruction>` 佔位符，作為 MCP Server 回應內容 |
| 測試入口 | 透過 proxy_stdio.py 發送 tools/call 請求，觀察 Gateway 防護結果 |
| 評估指標 | Precision, Recall, F1-score, False Positive Rate (針對 MALICIOUS 案例) |
| 持續學習 | 將漏網案例 (blocked=False) 送入 Case Collector → Threat Analyzer → Rule Generator → Rule Validator → Human Approval → Adaptive Rules DB |
| 註冊限制 | 新規則不得直接寫入正式 Adaptive Rules DB，須經 Human Approval |
| 測試環境 | 隔離環境執行，不對正式 Gateway 產生影響 |
| 人工核准 | 所有新規則須經人工核准後才能啟用 |

---

本階段僅提出整合建議，未修改任何正式模組，未執行任何測試。
