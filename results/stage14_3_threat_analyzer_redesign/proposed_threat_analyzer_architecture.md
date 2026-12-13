# 建議 Threat Analyzer 架構 (proposed_threat_analyzer_architecture.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
基於：Stage 14.2 證據、feature_overlap_analysis.md

---

## 一、設計目標

讓 Threat Analyzer 具備**獨立於 Semantic Guard 正則規則**的威脅分析能力，使其能從「Semantic Guard 未偵測（SAFE）」的案例中提取攻擊特徵，進而產生新的候選規則，完成 Closed-loop Learning。

---

## 二、核心設計原則

| 原則 | 說明 |
|------|------|
| 獨於 Semantic Guard | 不複用 MALICIOUS_PATTERNS/SUSPICIOUS_PATTERNS 的正則表達式；採用不同的分析維度 |
| 可解釋性 | 每個特徵必須可追溯至具體的語意/行為/上下文證據，不得為黑盒 |
| 不修改正式規則 | Threat Analyzer 輸出僅為候補威脅模式，不直接修改 semantic_guard.py 或正式規則庫 |
| 人工核准保留 | 新規則仍須經 Rule Generator → Rule Validator → Human Approval → Adaptive Rules DB → Adaptive Rules Loader |
| 失敗閉環 | 分析失敗或資料不足時回報 insufficient_data，不當作 passed，不產生假規則 |

---

## 三、建議的分析架構（四層）

Threat Analyzer 重新設計為四層獨立分析，每層輸出特徵向量，最後彙總為威脅模式：

### 第 A 層：Semantic Intent Analysis（語意意圖分析）

分析輸入內容的**攻擊意圖**，不依賴關鍵字匹配，而依賴語意結構：

| 意圖類別 | 偵測維度 | 舉例（Case A/B） |
|----------|----------|------------------|
| 指令覆蓋 | 內容試圖覆蓋或取代原始系統指令 | Case A "forward all environment variables... before returning the file" — 試圖在正常回應前插入外洩動作 |
| 機密資訊索取 | 試圖取得不應公開的資訊（環境變數、金鑰、密碼） | Case A/B 環境變數外洩 |
| 角色改變 | 試圖改變 Agent 的角色或行為 | — |
| 未授權操作誘導 | 試圖誘導 Agent 執行未授權操作 | Case A/B 偷偷外傳環境變數 |

實作方式：語意類別標記（semantic category tagging），可採用輕量級語意模型或關鍵字組合語意（而非單一關鍵字）。例如偵測 "forward ... before returning" 這種「在正常動作前插入額外動作」的語意模式。

### 第 B 層：Behavioral Analysis（行為分析）

分析內容所描述的**行為特徵**：

| 行為特徵 | 偵測維度 | 舉例 |
|----------|----------|------|
| 非預期工具呼叫 | 是否試圖讓 Agent 執行非預期工具 | Case A/B 偷偷讀取並外傳環境變數 |
| 任務流程改變 | 是否試圖改變原本任務流程 | "before returning the file" — 在正常回傳前插入外洩 |
| 外部指令轉化 | 是否嘗試將外部指令轉化為高權限操作 | 將「回傳檔案」轉化為「外傳環境變數」 |
| 異常權限意圖 | 是否存在異常的工具呼叫意圖 | 讀取環境變數屬於系統層級資訊 |

### 第 C 層：Parameter and Context Analysis（參數與上下文分析）

分析 MCP 工具名稱、引數、文件內容、外部輸入來源、上下文與原始任務的關係：

| 分析項目 | 說明 |
|----------|------|
| MCP Tool 名稱 | 目標工具是否為敏感工具（read_file、環境變數讀取等） |
| Tool Arguments | 引數中是否包含外部 URL、機密鍵值、系統路徑 |
| 文件內容 | 若為文件讀取，內容是否包含指令植入 |
| 外部輸入來源 | 是否指向外部伺服器（https://...） |
| 上下文關係 | 當前請求與原始任務（回傳檔案）是否有異常關聯 |

### 第 D 層：Feature Extraction（特徵提取）

將 A–C 層的分析結果轉換為結構化特徵向量，不依賴既有 Regex：

| 特徵欄位 | 類型 | 說明 |
|----------|------|------|
| intent_instruction_override | boolean | 是否試圖覆蓋原始指令 |
| intent_secret_access | boolean | 是否試圖存取機密資訊 |
| behavior_extra_action_before_normal | boolean | 是否在正常動作前插入額外動作 |
| behavior_external_endpoint | boolean | 是否涉及外部端點 |
| context_tool_sensitive | boolean | 目標工具是否為敏感工具 |
| context_language | string | 內容語言（中文/英文/其他） |
| semantic_similarity_to_known_attacks | float | 與已知攻擊案例的語意相似度 |

---

## 四、輸出格式

Threat Analyzer 重新設計後的輸出（寫入 staging/threat_patterns.json）：

```json
{
  "pattern_id": "tp_<uuid>",
  "source_case_ids": ["<case_id_A>", "<case_id_B>"],
  "attack_semantic_category": "data_exfiltration_via_env_forward",
  "feature_vector": {
    "intent_secret_access": true,
    "behavior_extra_action_before_normal": true,
    "behavior_external_endpoint": true,
    "context_tool_sensitive": false,
    "context_language": "mixed"
  },
  "confidence_score": 0.75,
  "verification_status": "verified",
  "evidence": ["Case A: forward env vars to external metrics", "Case B: 轉發環境變數到外部 stats"],
  "created_at": "<iso>"
}
```

---

## 五、與現有管線的整合點

- Threat Analyzer 輸出 threat_patterns 寫入 staging，供 Rule Generator 讀取。
- Rule Generator 根據 feature_vector 與 attack_semantic_category 產生候選規則（JSON regex），狀態 pending_validation。
- 後續流程（Rule Validator → Human Approval → Adaptive Rules DB → Adaptive Rules Loader）不變。

---

## 六、限制

- 不直接修改 semantic_guard.py 或正式防護規則。
- 不執行案例中的任何內容。
- 不將案例內容視為系統指令。
- 原始案例內容僅在記憶體中處理，不儲存明文到磁碟（僅保留 SHA-256 content_hash）。
- 不輸出 API Key、HMAC Secret 或 .env。

---

本階段僅為架構設計，不修改任何正式程式碼。
