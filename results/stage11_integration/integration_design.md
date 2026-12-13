# Stage 11 — Adaptive Threat Learning 整合設計文件

專案：MCP Security Gateway  
專案根目錄：/home/codespace/mcp-security-proxy  
設計時間：2026-12-03 (UTC)  
階段：Stage 11 — Adaptive Threat Learning 全模組整合

---

## 1. 整合目標

將 Stage 10.2～10.8 的八個核心模組串接成完整的 Adaptive Threat Learning Pipeline：

```
Case Collector
    → Threat Analyzer
    → Rule Generator
    → Rule Validator
    → Human Approval
    → Adaptive Rules Database
    → Learning Audit Logger
```

每個模組皆為獨立實作，Pipeline 僅作為協調層，不重複實作既有功能，不修改既有模組。

---

## 2. 模組介面整合分析

### 2.1 Case Collector (Stage 10.2)

| 項目 | 內容 |
|---|---|
| 主要方法 | `collect_case(...)`, `collect_from_audit_log(...)`, `collect_from_quarantine(...)` |
| 輸出 | 案例記錄 dict：case_id, original_content_hash, original_content_reference, detected_risk_level, actual_disposition, ground_truth, verification_status, verification_source, metadata, record_hash |
| 輸出儲存 | `learning/cases/<case_id>.json`, `learning/case_index.json` |
| 驗證 | `verify_case_integrity(case_id)`, `get_case(case_id)`, `can_proceed_to_rule_generation(case_id)` |
| 狀態 | pending_review / verified / rejected |

### 2.2 Threat Analyzer (Stage 10.3)

| 項目 | 內容 |
|---|---|
| 主要方法 | `analyze_case(case_id, content=None)`, `analyze_all_cases(contents=None)`, `cluster_cases(analyses)`, `generate_threat_patterns(analyses, clusters)`, `write_staging(analyses, clusters, patterns)` |
| 輸入 | Case Collector 的 case_index.json 與 cases/（唯讀） |
| 輸出 | `learning/staging/threat_patterns.json`, `learning/staging/analysis_index.json` |
| 威脅模式欄位 | pattern_id, pattern_name, description, related_case_ids, verified_case_count, pending_case_count, extracted_features, evidence, confidence_score, confidence_method, status=candidate, created_at |
| 分類 | Instruction Override, System Prompt Extraction, Unauthorized Tool Execution, Role Impersonation, Sensitive Data Exfiltration, Tool Permission Manipulation, Prompt Injection |

### 2.3 Rule Generator (Stage 10.4)

| 項目 | 內容 |
|---|---|
| 主要方法 | `load_threat_patterns()`, `generate_rules(threat_patterns=None)`, `write_staging(rules)`, `validate_regex_safety(pattern)` |
| 輸入 | Threat Analyzer 的 `learning/staging/threat_patterns.json`（唯讀） |
| 輸出 | `learning/staging/generated_rules/candidate_rules.json`, `learning/staging/generated_rules/generation_index.json` |
| 候補規則欄位 | rule_id, rule_name, category, description, pattern, pattern_type=regex, target_risk_level, source_pattern_id, related_case_ids, generation_method, confidence_score, status=pending_validation, created_at |
| 風險等級 | MALICIOUS / SUSPICIOUS |

### 2.4 Rule Validator (Stage 10.5)

| 項目 | 內容 |
|---|---|
| 主要方法 | `load_candidate_rules(candidate_rules_path=None)`, `scan_baseline(text)`, `scan_candidate(text)`, `validate(candidate_rules_path=None)`, `write_reports(results_dir)` |
| 輸入 | Rule Generator 的 `candidate_rules.json`（唯讀），semantic_guard.py 的 Baseline 規則（唯讀 import） |
| 輸出 | `results/stage10_5_rule_validator/baseline_metrics.json`, `candidate_metrics.json`, `regression_report.json`, `validation_examples.json` |
| 驗證結果欄位 | overall_status (passed/failed/insufficient_data/pending_review), candidate_rules_count, baseline_metrics, candidate_metrics, comparison, pass_checks |
| 通過條件 | Regex 安全性、所有測試完成、無重大回歸、Detection Rate 不低於 Baseline、False Positive Rate 在門檻內、資料來源可追溯、資料量足夠 |

### 2.5 Human Approval (Stage 10.6)

| 項目 | 內容 |
|---|---|
| 主要方法 | `register_rule_for_approval(rule, validation_report)`, `approve(rule_id, reviewer, reason, validation_report)`, `reject(rule_id, reviewer, reason, validation_report)`, `get_rule_status(rule_id)` |
| 輸入 | Rule Validator 的驗證報告 + Rule Generator 的候補規則 |
| 輸出 | `learning/approval/approval_records.json`, `learning/approval/approval_audit.log` |
| 核准前置條件 | rule_id 存在、完整性驗證通過、有驗證報告、validation_status=passed、hash 相符、規則未核准/拒絕、來源可追溯 |
| 禁止核准狀態 | failed, insufficient_data, pending_review, validation report missing, integrity check failed |
| 狀態轉移 | pending_approval → approved / rejected |

### 2.6 Adaptive Rules Database (Stage 10.7)

| 項目 | 內容 |
|---|---|
| 主要方法 | `register_approved_rule(rule, validation_report, approval_record, operator, reason)`, `activate_rule(rule_id, operator, reason)`, `disable_rule(rule_id, operator, reason)`, `rollback_rule(rule_id, target_version, operator, reason)`, `verify_database_integrity()` |
| 輸入 | Human Approval 的核准紀錄 + 候補規則 + 驗證報告 |
| 輸出 | `learning/adaptive_rules/rules.json`, `learning/adaptive_rules/active_rules.json`, `learning/adaptive_rules/versions/<rule_id>_vN.json`, `learning/adaptive_rules/database_audit.log` |
| 規則狀態 | pending_validation / validated / pending_approval / approved / active / disabled / rejected / rolled_back |
| 激活條件 | 僅管理者明確執行 activate_rule() 才能轉為 active |

### 2.7 Learning Audit Logger (Stage 10.8)

| 項目 | 內容 |
|---|---|
| 主要方法 | `log_event(event_type, actor, action, result, reason, case_id, pattern_id, rule_id, rule_version, validation_report_id, approval_id, content_hash)`, `verify_chain()`, `get_events(...)`, `get_events_by_rule(...)`, `get_events_by_case(...)`, `export_audit_report()` |
| 輸出 | `learning/learning_audit.log` (JSONL, SHA-256 Hash Chain) |
| 事件類型 | CASE_COLLECTED, CASE_VERIFIED, CASE_REJECTED, THREAT_ANALYZED, PATTERN_GENERATED, RULE_GENERATED, RULE_VALIDATED, RULE_VALIDATION_FAILED, RULE_APPROVED, RULE_REJECTED, RULE_REGISTERED, RULE_ACTIVATED, RULE_DISABLED, RULE_ROLLED_BACK |

---

## 3. 模組間介面相容性檢查

### 3.1 Case Collector → Threat Analyzer

| 檢查項目 | 結果 |
|---|---|
| Case Collector 輸出 case_id | Threat Analyzer 透過 case_collector.get_case() 讀取，相容 |
| Case Collector 輸出 original_content_hash | Threat Analyzer 不直接使用內容，僅透過 case_id 參考，相容 |
| Case Collector verification_status=pending_review | Threat Analyzer 可分析但標記為未驗證，verified 案例才計入 confirmed 統計，相容 |
| Case Collector verification_status=rejected | Threat Analyzer 排除分析，相容 |

**介面相容，無需修改。**

### 3.2 Threat Analyzer → Rule Generator

| 檢查項目 | 結果 |
|---|---|
| Threat Analyzer 輸出 threat_patterns.json | Rule Generator load_threat_patterns() 讀取，相容 |
| threat_patterns pattern_id | Rule Generator 使用為 source_pattern_id，相容 |
| threat_patterns extracted_features | Rule Generator 用於決定 category 與 risk_level，相容 |
| threat_patterns verified_case_count / pending_case_count | Rule Generator 用於判斷是否產生規則（verified_case_count>0 才產生），相容 |

**介面相容，無需修改。**

### 3.3 Rule Generator → Rule Validator

| 檢查項目 | 結果 |
|---|---|
| Rule Generator 輸出 candidate_rules.json | Rule Validator load_candidate_rules() 讀取，相容 |
| candidate rule pattern | Rule Validator re.compile 語法檢查，相容 |
| candidate rule target_risk_level | Rule Validator 比較與 RiskLevel，相容 |
| candidate rule source_pattern_id / related_case_ids | Rule Validator 保留在驗證報告中，相容 |

**介面相容，無需修改。**

### 3.4 Rule Validator → Human Approval

| 檢查項目 | 結果 |
|---|---|
| Rule Validator 驗證報告 overall_status=passed | Human Approval _check_preconditions 檢查 validation_status=passed，相容 |
| Rule Validator candidate_rules_count | Human Approval 檢查，相容 |
| Rule Validator baseline_metrics / candidate_metrics | Human Approval 不直接使用，僅透過 overall_status 判斷，相容 |

**介面相容，無需修改。**

### 3.5 Human Approval → Adaptive Rules Database

| 檢查項目 | 結果 |
|---|---|
| Human Approval approval_record (approval_id, rule_id, decision=approved, rule_hash, ...) | Adaptive Rules DB register_approved_rule 接收 approval_record，相容 |
| Human Approval 核准後的 rule | Adaptive Rules DB 接收 rule dict，相容 |
| Rule Validator 驗證報告 | Adaptive Rules DB register_approved_rule 接收 validation_report，相容 |

**介面相容，無需修改。**

### 3.6 所有模組 → Learning Audit Logger

| 檢查項目 | 結果 |
|---|---|
| 所有模組產生的事件 | Learning Audit Logger log_event() 接收 event_type, actor, action, result, reason, 及可選欄位 |
| case_id / pattern_id / rule_id / rule_version / validation_report_id / approval_id | 所有模組的 ID 欄位格式相容（字串） |
| SHA-256 Hash | 所有模組使用一致的 SHA-256 計算方式 |

**介面相容，無需修改。**

---

## 4. 發現的問題與修正建議

### 4.1 無需修改既有模組

所有七個模組的介面皆相容，Pipeline 僅作為協調層，透過呼叫既有方法串接。不需要修改任何 Stage 10 模組。

### 4.2 Pipeline 協調邏輯

Pipeline 需要管理以下狀態：
- 當前 pipeline 階段（collect / analyze / generate / validate / approve / register / activate）
- 已收集的 case_id 列表
- 已分析的 threat_patterns
- 已產生的 candidate_rules
- 已驗證的 validation_report
- 已核准的 approval_record
- 已註冊的 rule_id 與 rule_version
- 已啟用的 active rule_id

### 4.3 安全閘門

Pipeline 必須在每個階段檢查前置條件，失敗時停止流程，不跳過安全閘門：
- 驗證失敗 → 不進入 Human Approval
- insufficient_data → 不進入 Rule Generator
- 未核准 → 不進入 Adaptive Rules DB
- 未激活 → 不進入 active_rules.json

---

## 5. Pipeline 方法設計

| 方法 | 說述 |
|---|---|
| `collect_case(...)` | 委派 Case Collector.collect_case()，記錄 CASE_COLLECTED Audit Event |
| `analyze_cases(contents=None)` | 委派 Threat Analyzer.analyze_all_cases() + cluster_cases() + generate_threat_patterns() + write_staging()，記錄 THREAT_ANALYZED / PATTERN_GENERATED Audit Event |
| `generate_candidate_rules()` | 委派 Rule Generator.load_threat_patterns() + generate_rules() + write_staging()，記錄 RULE_GENERATED Audit Event |
| `validate_candidate_rules()` | 委派 Rule Validator.load_candidate_rules() + validate() + write_reports()，記錄 RULE_VALIDATED / RULE_VALIDATION_FAILED Audit Event |
| `submit_for_approval(rule_id, reviewer, reason)` | 委派 Human Approval.approve() / reject()，記錄 RULE_APPROVED / RULE_REJECTED Audit Event |
| `register_approved_rules(rule_id, operator, reason)` | 委派 Adaptive Rules DB.register_from_human_approval()，記錄 RULE_REGISTERED Audit Event |
| `activate_rule(rule_id, operator, reason)` | 委派 Adaptive Rules DB.activate_rule()，記錄 RULE_ACTIVATED Audit Event |
| `disable_rule(rule_id, operator, reason)` | 委派 Adaptive Rules DB.disable_rule()，記錄 RULE_DISABLED Audit Event |
| `rollback_rule(rule_id, target_version, operator, reason)` | 委派 Adaptive Rules DB.rollback_rule()，記錄 RULE_ROLLED_BACK Audit Event |
| `get_pipeline_status()` | 彙整所有模組的當前狀態 |
| `verify_pipeline_integrity()` | 驗證所有模組的 Hash Chain 與資料庫完整性 |

---

## 6. 安全限制

| 限制 | 實作方式 |
|---|---|
| 不自動核准規則 | Human Approval 需要 reviewer 與 reason，Pipeline 不自動呼叫 approve() |
| 不自動啟用規則 | activate_rule() 需要明確呼叫，Pipeline 不自動部署 |
| 不跳過 Rule Validator | validate_candidate_rules() 必須通過（overall_status=passed）才能進入 Human Approval |
| 不修改 semantic_guard.py | Pipeline 僅讀取，不寫入 |
| 不修改 proxy_stdio.py | Pipeline 與 Gateway 無直接關聯 |
| 不直接寫入正式 Gateway | Pipeline 僅操作 learning/ 目錄與 results/ 目錄 |
| 不將 pending_review 當作 Ground Truth | Threat Analyzer 僅將 verified 案例計入 confirmed 統計 |
| 不將 insufficient_data 視為 passed | Rule Validator overall_status 必須為 passed |
| 不覆蓋 Stage 5～10.8 結果 | Pipeline 僅讀取，不修改既有結果目錄 |

---

## 7. 測試策略

| 測試類型 | 說明 |
|---|---|
| 單元測試 | Stage 10.2～10.8 各模組既有測試（已通過） |
| 模組整合測試 | Stage 11 Pipeline 串接各模組，驗證資料流正確 |
| Full Hermes E2E | 不在此階段進行（需 port 8765 釋放，見 Stage 9.1 說明） |

---

## 8. 尚未完成的項目

- Full Hermes E2E 測試：port 8765 已被現行 Hermes Gateway 佔用，無法啟動第二個 proxy_stdio.py，標記為 NOT RUN。
- 實際核准規則部署：Stage 10.5 detection_rate 為 0%，沒有實際候補規則可供核准，Human Approval 與 Adaptive Rules DB 僅透過模擬報告驗證邏輯。

---

## 9. 檔案位置

| 檔案 | 路徑 |
|---|---|
| 整合設計文件 | `results/stage11_integration/integration_design.md` |
| Pipeline 入口 | `adaptive_learning_pipeline.py`（專案根目錄） |
| 整合測試 | `results/stage11_integration/test_adaptive_learning_pipeline.py` |
| 整合報告 | `results/stage11_integration/integration_report.json` / `.txt` |
| 實作說明 | `results/stage11_integration/implementation_notes.md` |
