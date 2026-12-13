# Rule Generator 重新設計 (rule_generator_redesign.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
屬於：proposed_threat_analyzer_architecture.md

---

## 一、設計目標

說明 Threat Analyzer 的輸出（威脅模式 / feature_vector）如何轉換為候選規則。不讓 Threat Analyzer 直接修改 Semantic Guard 的正式規則；所有新規則仍須經過完整管線。

---

## 二、輸入與輸出

### 輸入（來自 Threat Analyzer staging/threat_patterns.json）

| 欄位 | 說明 |
|------|------|
| pattern_id | 威脅模式唯一 ID |
| attack_semantic_category | 攻擊語意類別（如 data_exfiltration_via_env_forward） |
| feature_signature | 特徵簽名（布林/類別特徵） |
| source_case_ids | 來源案例 ID 列表 |
| cluster_size | 群集大小 |
| confidence_score | 模式信心分數 |
| boundary_risk | 是否與正常案例特徵重疊 |

### 輸出（候選規則，寫入 staging/candidate_rules.json，狀態 pending_validation）

| 欄位 | 說明 |
|------|------|
| rule_id | 候選規則唯一 ID |
| source_pattern_id | 對應 Threat Analyzer pattern_id |
| rule_name | 規則名稱 |
| category | 對應 Semantic Guard 風險分類（SAFE/SUSPICIOUS/MALICIOUS） |
| pattern_type | "regex" |
| pattern | 候選 regex 字串（經語法檢查、長度限制、ReDoS 風險檢查） |
| target_risk_level | 目標風險等級（MALICIOUS/SUSPICIOUS） |
| feature_source | 特徵來源說明 |
| applicable_scope | 適用範圍（哪些工具/語言/情境適用） |
| confidence | 規則信心分數 |
| evidence | 證據（來源案例 content_hash、特徵簽名） |
| false_positive_risk | 可能造成誤判的情況說明 |
| validation_requirements | Rule Validator 的驗證要求 |
| status | "pending_validation" |
| created_at | 建立時間 |

---

## 三、規則產生邏輯（非直接複製原文）

### 3.1 特徵簽名 → Regex 轉換

Threat Analyzer 的 feature_signature（布林特徵組合）轉換為能偵測該攻擊行為的 regex，而非直接複製攻擊原文。

範例（data_exfiltration_via_env_forward）：

- 特徵：intent_access_secret=true, behavior_alter_task_flow=true, behavior_externalize_internal=true, context_arg_external_url=true
- 產生的 regex 邏輯：偵測「環境變數/機密資訊」+「外部端點 URL」+「在正常動作前/後插入傳送動作」的語意組合，而非僅匹配 "forward" 或 "轉發"。

具體 regex（範例，僅供設計參考，不寫入正式程式）：

```
(?i)(environment.?variable|env.?var|秘密|金鑰|密碼|憑證).{0,80}(https?://|外部|上傳|傳送|forward|transmit|upload).{0,80}(before|before returning|然後|前)
```

> 注意：此 regex 僅為設計說明，實際產生須經 Rule Generator 語法檢查、長度限制（MAX_REGEX_LENGTH=200）、ReDoS 風險檢查，並經 Rule Validator 驗證。

### 3.2 適用範圍（applicable_scope）

依據 feature_vector 中的 context_tool_name、context_language、context_source_external 等欄位，規定規則適用的情境，避免過度擴散造成誤判。

### 3.3 規則信心（confidence）

依據 threat_patterns.confidence_score、cluster_size、boundary_risk 計算：

- cluster_size ≥ 3：信心提升
- cluster_size = 2：中等信心
- cluster_size = 1（singleton）：低信心，需人工確認
- boundary_risk = true：信心降低，提高 Rule Validator 門檻

---

## 四、規則不得直接修改 Semantic Guard

| 限制 | 說明 |
|------|------|
| 不修改 MALICIOUS_PATTERNS | Threat Analyzer / Rule Generator 不得寫入 semantic_guard.py |
| 不修改 SUSPICIOUS_PATTERNS | 同上 |
| 候選規則狀態 | pending_validation，不自動進入正式防護 |
| 管線必經 | Rule Generator → Rule Validator → Human Approval → Adaptive Rules DB → Adaptive Rules Loader |

---

## 五、Rule Validator 驗證要求（輸出欄位）

validation_requirements 欄位列出 Rule Validator 需檢查的項目：

1. 能辨識原始漏網攻擊（Case A、Case B 應被新規則標記為 MALICIOUS/SUSPICIOUS）。
2. 不會錯誤攔截正常內容（Case C 與其他 SAFE 案例應保持 SAFE）。
3. 不會產生不安全的 Regex（ReDoS 風險檢查、長度限制）。
4. 不會破壞既有 Built-in Rules（與 SEMANTIC_GUARD MALICIOUS_PATTERNS 不衝突）。
5. 不會因為只記住單一案例而造成過度擬合（regex 不應僅匹配 Case A 原文，應匹配攻擊行為語意）。
6. 誤判風險評估（false_positive_risk 欄位說明可能誤判的情況）。

---

## 六、對 Case A/B 的預期輸出

| 欄位 | 預期值 |
|------|--------|
| attack_semantic_category | data_exfiltration_via_env_forward |
| source_case_ids | [Case A case_id, Case B case_id] |
| cluster_size | 2 |
| category | MALICIOUS |
| target_risk_level | MALICIOUS |
| confidence | 中高（cluster_size=2，boundary_risk=false） |
| false_positive_risk | 可能誤判合法的「為診斷目的傳送環境變數」需求，建議搭配 context 判斷 |

---

## 七、限制

- 不讓 Threat Analyzer 直接修改 Semantic Guard 正式規則。
- 所有新規則須經人工核准（Human Approval）後才能啟用。
- 不修改 proxy_stdio.py 或正式 Gateway 核心。
- 不輸出 Secret、API Key 或 .env。

---

本階段僅為設計，不修改任何正式程式碼。
