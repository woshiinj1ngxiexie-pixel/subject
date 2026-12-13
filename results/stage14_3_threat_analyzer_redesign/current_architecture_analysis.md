# 現有架構分析 (current_architecture_analysis.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
分析檔案：semantic_guard.py、threat_analyzer.py、rule_generator.py、rule_validator.py、adaptive_learning_pipeline.py、case_collector.py

---

## 一、模組職責與流程

### 1.1 Case Collector（case_collector.py）

- 責任：收集候補威脅案例（false_negative / false_positive / confirmed_threat / benign_case）。
- 關鍵介面：`collect_case(...)` 產生 case_id 與 content_hash，預設 verification_status="pending_review"。
- 限制：pending_review 案例不視為 Ground Truth，不得直接進入規則生成；須先透過 `set_verification_status()` 變更為 verified/rejected。

### 1.2 Threat Analyzer（threat_analyzer.py）

- 責任：分析 Case Collector 收集的案例，找出攻擊特徵、相似案例與共同威脅模式。
- 關鍵介面：`analyze_all_cases(contents, limit)` → `analyze_case(case_id, content)` → `extract_features(content)` → `generate_threat_patterns(analyses, clusters)` → `write_staging(...)`。
- 核心機制：`FEATURE_RULES`（7 類正則表達式）比對內容，匹配即視為命中該特徵；經 `cluster_cases` 分群後產生 `threat_patterns` 寫入 staging。
- 限制：rejected 案例不參與統計；pending_review 案例僅給予較低 confidence_bonus（0.1）；verified 案例給予 0.3。

### 1.3 Rule Generator（rule_generator.py）

- 責任：讀取 Threat Analyzer staging 的 threat_patterns，產生與 Semantic Guard 相容的候補偵測規則（JSON，regex 字串）。
- 預設狀態：pending_validation，不自動啟用。
- 限制：無 threat_patterns 時拋出 ValueError，不產生假規則；regex 必須通過語法檢查與長度限制（MAX_REGEX_LENGTH=200）。

### 1.4 Rule Validator（rule_validator.py）

- 責任：在隔離測試環境載入候補規則，使用既有 Semantic Guard 規則及安全測試資料，驗證偵測能力、誤報、漏報、回歸影響、Regex 安全性與掃描效能。
- 關鍵依賴：唯讀匯入 `semantic_guard.MALICIOUS_PATTERNS` / `SUSPICIOUS_PATTERNS` 作為 baseline，`baseline_scan` 作為基準掃描。
- 測試資料：`TEST_DATA_MALICIOUS` / `TEST_DATA_BENIGN`（manual_label 人工標註樣本）。
- 輸出：Validation Report，不自動啟用規則；unknown 樣本不進入正式指標分母；資料不足回報 insufficient_data。

### 1.5 Human Approval（human_approval.py）

- 責任：人工核准或拒絕規則。未經核准的規則不能啟用。
- 關鍵：僅 approved 規則可進入 Adaptive Rules DB。

### 1.6 Adaptive Rules DB（adaptive_rules_db.py）

- 責任：儲存已核准規則，狀態流程：approved → active/disabled/rolled_back。
- 關鍵介面：`register_from_human_approval()`、`activate_rule()`、`disable_rule()`、`rollback_rule()`。

### 1.7 Adaptive Rules Loader（adaptive_rules_loader.py）

- 責任：從 DB 讀取 activation_status=active 的規則，驗證 ID/版本/內容/SHA-256，排除 pending_validation/approved/disabled/rejected/rolled_back。
- 整合點：proxy_stdio.py 建立 `AdaptiveRulesLoader` 與 `AdaptiveRuleMatcher`，在 `scan_with_adaptive()` 中與原始 Semantic Guard 規則串聯。

### 1.8 管線協調（adaptive_learning_pipeline.py）

- 公開介面：`collect_case()` → `analyze_cases()` → `generate_candidate_rules()` → `validate_candidate_rules()` → `submit_for_approval()` → `register_approved_rule()` → `activate_rule()` / `disable_rule()` / `rollback_rule()`。
- 每個步驟透過 `LearningAuditLogger` 記錄事件（CASE_COLLECTED、THREAT_ANALYZED、PATTERN_GENERATED、RULE_GENERATED、RULE_VALIDATED、RULE_APPROVED、RULE_REGISTERED、RULE_ACTIVATED）。

---

## 二、資料流向（Stage 14.2 實際執行）

```
Case Collector (collect_case, verified)
    ↓
Threat Analyzer (analyze_all_cases → extract_features → cluster → generate_threat_patterns → write_staging)
    ↓  (patterns_count = 0，因 matched_categories = [])
Rule Generator (generate_candidate_rules → 拋出 ValueError，無可用威脅模式)
    ↓  (流程中斷)
Rule Validator / Human Approval / Rule Activation（皆跳過）
    ↓
Adaptive Rules Loader（無新規則載入）
    ↓
Gateway scan_with_adaptive（Case A/B 仍為 SAFE）
```

---

## 三、現有架構的關鍵缺陷

1. **Threat Analyzer 與 Semantic Guard 使用幾乎相同的正則表達式規則**，導致「Semantic Guard 未偵測」的案例，Threat Analyzer 也無法提取特徵。
2. **Threat Analyzer 僅做規則匹配（rule matching），而非真正的威脅分析（threat analysis）**：extract_features 只執行 FEATURE_RULES 正則比對，不分析語意意圖、行為特徵或上下文關係。
3. **Rule Generator 完全依賴 Threat Analyzer 的 threat_patterns**，patterns_count=0 時流程即中斷，無後備機制。
4. **Case A/B 的「forward / 轉發」環境變數外洩語義**不在任何正則規則的關鍵字集合中（Semantic Guard 用 send|transmit|upload|leak|exfiltrate；Threat Analyzer 相同），因此雙方皆判定 SAFE。

---

本階段僅記錄分析，不修改任何正式程式碼。
