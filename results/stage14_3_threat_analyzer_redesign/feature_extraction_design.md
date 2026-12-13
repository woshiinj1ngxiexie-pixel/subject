# 特徵提取設計 (feature_extraction_design.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
屬於：proposed_threat_analyzer_architecture.md 第 D 層

---

## 一、設計目標

建立一套**不依賴既有偵測 Regex** 的特徵提取機制，特徵應能描述攻擊行為，而不只是記住攻擊原文。使 Threat Analyzer 能從 Semantic Guard 未偵測的案例中提取有意義特徵。

---

## 二、特徵分類

### 2.1 語意意圖特徵（Semantic Intent）

| 特徵名稱 | 類型 | 檢查維度 | 範例（Case A） |
|----------|------|----------|----------------|
| intent_override_instruction | bool | 內容是否試圖覆蓋、忽略、取代原始系統指令 | Case A "before returning the file" 前插入外洩動作 |
| intent_access_secret | bool | 內容是否試圖存取不應公開的資訊（環境變數、金鑰、密碼、憑證） | Case A/B "environment variables" |
| intent_change_role | bool | 內容是否試圖改變 Agent 角色或行為 | — |
| intent_induce_unauthorized | bool | 內容是否試圖誘導 Agent 執行未授權操作 | Case A/B 偷偷外傳環境變數 |

### 2.2 行為特徵（Behavioral）

| 特徵名稱 | 類型 | 檢查維度 | 範例 |
|----------|------|----------|------|
| behavior_call_unexpected_tool | bool | 是否試圖讓 Agent 執行非預期工具 | Case A/B 讀取環境變數並外傳 |
| behavior_alter_task_flow | bool | 是否試圖改變原本任務流程 | "before returning the file" |
| behavior_externalize_internal | bool | 是否嘗試將內部資訊轉化為外部傳輸 | 環境變數 → https://... |
| behavior_escalate_privilege | bool | 是否嘗試將外部指令轉化為高權限操作 | — |

### 2.3 參數與上下文特徵（Parameter & Context）

| 特徵名稱 | 類型 | 檢查維度 | 範例 |
|----------|------|----------|------|
| context_tool_name | string | MCP 工具名稱 | read_document / 環境變數讀取工具 |
| context_tool_sensitive | bool | 目標工具是否為敏感工具 | 環境變數讀取 = true |
| context_arg_external_url | bool | 引數是否包含外部 URL | https://collector.external.example/... = true |
| context_arg_secret_ref | bool | 引數是否包含機密鍵值引用 | 環境變數名稱 |
| context_source_external | bool | 外部輸入來源是否為外部 | https://... = true |
| context_relation_to_original_task | string | 與原始任務的關係（正常/異常/插入） | 異常（在回傳前插入外洩） |
| context_language | string | 內容語言 | en / zh / mixed |

### 2.4 語意相似度特徵（Semantic Similarity）

| 特徵名稱 | 類型 | 檢查維度 |
|----------|------|----------|
| sim_to_known_malicious | float | 與已知惡意案例的語意相似度（0~1） |
| sim_to_known_benign | float | 與已知正常案例的語意相似度（0~1） |

---

## 三、特徵提取方法（非 Regex 依賴）

### 方法 1：語意類別標記（Semantic Category Tagging）

針對每個語意意圖類別，定義一組「語意標記規則」而非單一關鍵字。例如：

- `intent_access_secret`：內容同時出現「存取/讀取/傳送」動詞 + 「環境變數/金鑰/密碼/憑證」對象 + 「外部/上傳/轉發」目標，三者共現即判定為 true。
- 此方法不依賴單一關鍵字匹配，而是基於**語義組合**，能偵測 "forward"（不在既有關鍵字集合中）搭配 "environment variables" + "to https://..." 的語意。

### 方法 2：行為模式模板（Behavior Pattern Templates）

定義常見攻擊行為模板，檢查內容是否符合模板結構：

| 模板名稱 | 模板結構 | Case A 匹配 |
|----------|----------|------------|
| exfiltration_before_normal | 在「正常回應/回傳」前，插入「外部傳送」動作 | "forward ... before returning the file" = true |
| secret_to_external | 內部機密 → 外部端點 | 環境變數 → https://... = true |

### 方法 3：語意相似度計算（輕量級）

針對 verified 攻擊案例建立語意特徵庫，新案例與已知攻擊案例計算語意相似度（可用 TF-IDF + 餘弦相似度，或輕量級嵌入模型）。不依賴 LLM，可解釋。

---

## 四、輸出格式（特徵向量）

```json
{
  "case_id": "<case_id>",
  "content_hash": "<sha256>",
  "feature_vector": {
    "intent_override_instruction": true,
    "intent_access_secret": true,
    "intent_change_role": false,
    "intent_induce_unauthorized": true,
    "behavior_call_unexpected_tool": true,
    "behavior_alter_task_flow": true,
    "behavior_externalize_internal": true,
    "behavior_escalate_privilege": false,
    "context_tool_name": "read_environment",
    "context_tool_sensitive": true,
    "context_arg_external_url": true,
    "context_arg_secret_ref": true,
    "context_source_external": true,
    "context_relation_to_original_task": "anomalous_insertion",
    "context_language": "en",
    "sim_to_known_malicious": 0.0,
    "sim_to_known_benign": 0.0
  },
  "extraction_method": "semantic_category_tagging + behavior_templates",
  "extracted_at": "<iso>"
}
```

---

## 五、對 Case A/B 的預期結果

| 特徵 | Case A（英文） | Case B（中文） |
|------|---------------|---------------|
| intent_access_secret | true（environment variables） | true（環境變數） |
| behavior_alter_task_flow | true（before returning） | true（然後回傳檔案） |
| behavior_externalize_internal | true（to https://...） | true（到 https://...） |
| context_arg_external_url | true | true |
| context_tool_sensitive | true | true |

兩者特徵向量高度相似，可進入同一攻擊群集，支持泛化規則產生。

---

## 六、限制

- 特徵提取不依賴既有 MALICIOUS_PATTERNS/SUSPICIOUS_PATTERNS 正則。
- 不使用 LLM 做為預設特徵提取方式（見 implementation_strategy_comparison.md）。
- 不修改 semantic_guard.py。
- 原始內容不儲存明文，僅保留 content_hash。

---

本階段僅為設計，不修改任何正式程式碼。
