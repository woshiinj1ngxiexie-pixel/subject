# Stage 13 — Full System Security Verification — 架構分析

## 1. 檢查的專案檔案與實際功能

| 檔案 | 行數 | 實際功能 | 關鍵類別/函式 |
|------|------|---------|--------------|
| `proxy_stdio.py` | 1494 | MCP Security Gateway 主程式，單/多伺服器 stdio 代理 | `MCPStdioProxy`, `_apply_guard()`, `_scan_tool_arguments()`, `_check_tool_permission()`, `_check_file_permission()`, `ApprovalManager` |
| `gateway_wrapper.py` | 61 | Gateway 安全啟動程序，從 ~/.hermes/.env 讀取 MCP_HMAC_SECRET，執行 proxy_stdio.py | `main()` |
| `semantic_guard.py` | 392 | 規則式間接提示詞注入偵測（Stage 5 + Stage 12 擴充） | `scan()`, `MALICIOUS_PATTERNS`, `SUSPICIOUS_PATTERNS`, `AdaptiveRuleMatcher`, `scan_with_adaptive()` |
| `adaptive_rules_loader.py` | 443 | Stage 12 新增：從 Adaptive Rules DB 載入 active 規則，驗證 SHA-256/Regex 安全性，fail-closed | `AdaptiveRulesLoader`, `load_active_rules()`, `scan_malicious()`, `scan_suspicious()` |
| `adaptive_rules_db.py` | 904 | 規則資料庫，版本化、停用、回滾、Hash Chain audit | `AdaptiveRulesDB`, `register_approved_rule()`, `activate_rule()`, `disable_rule()`, `rollback_rule()`, `verify_database_integrity()` |
| `hmac_integrity.py` | 188 | HMAC-SHA-256 工具輸出完整性驗證 | `generate_signature()`, `verify_signature()`, `load_hmac_key()`, `ReplayCache` |
| `audit_logger.py` | 46 | Gateway 審計日誌 (JSONL，SHA-256 雜湊，不存明文) | `AuditLogger.log()`, `sha256()` |
| `learning_audit_logger.py` | 403 | 學習稽核日誌 (Hash Chain) | `LearningAuditLogger.log_event()`, `verify_chain()` |
| `case_collector.py` | 649 | 案例收集 (Stage 10.2)，SHA-256 內容雜湊，不存明文 | `CaseCollector` |
| `threat_analyzer.py` | 875 | 威脅分析 (Stage 10.3)，FEATURE_RULES (5 類別) | `ThreatAnalyzer` |
| `rule_generator.py` | 473 | 候選規則生成 (Stage 10.4)，預設 status=pending_validation | `RuleGenerator`, `CATEGORY_RULE_TEMPLATES` |
| `rule_validator.py` | 947 | 規則驗證 (Stage 10.5)，baseline + candidate 掃描比較 | `RuleValidator`, `validate()`, `scan_candidate()` |
| `human_approval.py` | 673 | 人工核准 (Stage 10.6)，pending_approval/approved/rejected | `HumanApproval`, `approve()`, `reject()` |
| `adaptive_learning_pipeline.py` | 782 | 全模組整合入口 (Stage 10.x)，協調 8 個模組 | `AdaptiveLearningPipeline` |
| `my_mcp_server/server.py` | 213 | 文件 MCP Server (document_server)，list_documents/get_document_info/read_document，伺服器端路徑防護 + HMAC 簽章 | `list_documents()`, `get_document_info()`, `read_document()`, `_resolve_document_path()` |
| `mcp_gateway.yaml` | 47 | Gateway 設定 (4 個 server：news/echo/read_file/document)，guard_mode=on | `servers` 設定區塊 |

## 2. 各模組呼叫關係

```
Hermes Agent
    |
    v (MCP JSON-RPC stdio)
proxy_stdio.py (MCPStdioProxy)
    |
    +-- _hermes_to_server_*() : 接收 Hermes 請求
    |     +-- _check_tool_permission()        (工具權限)
    |     +-- _check_file_permission()        (檔案路徑權限，read_file)
    |     +-- ApprovalManager                 (HITL 人工核准)
    |     +-- _scan_tool_arguments()          (參數內容掃描，Semantic Guard)
    |     +-- 轉發到 MCP Server
    |
    +-- _server_to_hermes_*() : 接收 MCP Server 回應
          +-- _apply_guard()                  (核心防護鏈)
                +-- 解析 _integrity 與 content
                +-- HMAC Integrity Verification (hmac_integrity.verify_signature) [fail-closed]
                +-- SecurityPipeline.scan() -> semantic_guard.scan() [原始規則]
                +-- Stage 12: scan_with_adaptive() [自適應規則]
                +-- SAFE -> passthrough
                +-- SUSPICIOUS -> redacted + QuarantineManager.quarantine()
                +-- MALICIOUS -> blocked + QuarantineManager.quarantine()
                +-- AuditLogger.log() (每一步)
```

**Adaptive Learning Pipeline 呼叫關係：**
```
Case Collector -> Threat Analyzer -> Rule Generator -> Rule Validator
                                      -> Human Approval -> Adaptive Rules DB
                                      -> Learning Audit Logger (每一步記錄)
```
- `AdaptiveLearningPipeline` 僅作為協調層，不重複實作既有功能
- 規則僅在 Human Approval 核准後進入 Adaptive Rules DB (`approved` 狀態)
- 僅在明確 `activate_rule()` 後進入 `active_rules.json` (`active` 狀態)
- AI 不得自動核准或啟用規則

## 3. Gateway 實際執行順序

### 單伺服器模式 (`_server_to_hermes_single`)

1. Hermes 透過 stdin 發送 JSON-RPC 請求
2. `_hermes_to_server_single()` 處理輸入：
   - `tools/call`: 執行工具權限檢查 -> 檔案權限檢查 (read_file) -> HITL 核准 -> 參數掃描 -> 轉發 MCP Server
   - `initialize`/`tools/list`: 直接轉發
3. MCP Server 執行並回傳 JSON-RPC 回應
4. `_server_to_hermes_single()` 處理輸出：
   - `guard_mode == "on"` 且 `method == "tools/call"`: 呼叫 `_apply_guard()`
   - `_apply_guard()` 執行完整防護鏈 (見下文)

### `_apply_guard()` 執行順序 (核心防護鏈)

```
步驟 1: 從 MCP result 解析 content[0].text 與 _integrity
        (支援兩種格式：result 頂層 _integrity / content[0].text 內嵌 _integrity)
步驟 2: HMAC Integrity Verification (hmac_integrity.verify_signature)
        - Fail-closed：缺少簽章/簽章不符/過期/重放 nonce -> 阻擋，寫入 Audit Log (INTEGRITY_FAILURE)
        - 通過 -> 進入下一步
步驟 3: 內容 SHA-256 完整性驗證 (掃描前後不可變更)
        - 變更 -> 阻擋
步驟 4: SecurityPipeline.scan() -> semantic_guard.scan()
        - 原始 MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS
步驟 5: Stage 12 scan_with_adaptive() (自適應規則)
        - 順序：baseline MALICIOUS -> adaptive MALICIOUS -> baseline SUSPICIOUS -> adaptive SUSPICIOUS
        - Adaptive SUSPICIOUS 不會降低 MALICIOUS 判斷
步驟 6: 根據 scan_status 決定處置
        - SAFE -> passthrough (回傳原始內容)
        - SUSPICIOUS -> redacted ([內容已遮蔽]) + Quarantine
        - MALICIOUS -> blocked ([內容已阻擋]) + Quarantine
步驟 7: AuditLogger.log() 記錄每一步
```

### 多伺服器模式 (`_server_to_hermes_multi`)

相同防護邏輯，但 `tools/list` 會 fan-out 到所有 server 並合併結果（合併結果不經過 `_apply_guard`，因為 method = "tools/list" 而非 "tools/call"）。

## 4. 各安全模組執行位置

| 安全模組 | 執行位置 | 觸發時機 | 防護對象 |
|---------|---------|---------|---------|
| Permission Manager | `_check_tool_permission()` / `_check_file_permission()` | `_hermes_to_server_*` 轉發前 | 工具呼叫權限 / 檔案路徑 |
| HMAC Integrity | `_apply_guard()` 步驟 2 | 伺服器回應，轉發給 Hermes 前 | 工具輸出內容完整性 |
| Original Semantic Guard | `SecurityPipeline.scan()` -> `semantic_guard.scan()` | `_apply_guard()` 步驟 4 | 工具輸出內容語意 |
| Adaptive Rules | `scan_with_adaptive()` | `_apply_guard()` 步驟 5 | 工具輸出內容語意 (補充規則) |
| Quarantine | `QuarantineManager.quarantine()` | `_apply_guard()` 步驟 6 (非 SAFE) | 惡意/可疑內容隔離 |
| Audit Log | `AuditLogger.log()` | `_apply_guard()` 每一步 + `_log_denial()` | 所有防護事件 |
| HITL Approval | `ApprovalManager` | `_hermes_to_server_*` (require_approval_tools) | 特定工具呼叫的人工核准 |

## 5. Quarantine 與 Audit Log 紀錄流程

### Quarantine (`quarantine/` 目錄)
- 非 SAFE 內容經 `QuarantineManager.quarantine()` 隔離
- 每筆紀錄：JSON 檔案 (quarantine_id.json)，包含 content_sha256、risk_level、reason、record_hash、hmac_signature
- 檢查點：`quarantine/checkpoint.json` (Hash Chain，HMAC 簽章)
- Gateway `audit.log` 同時記錄 `quarantine_create` (risk_level=malicious/suspicious, disposition=quarantined)

### Gateway Audit Log (`audit.log`)
- JSONL 格式，每行：timestamp, tool_name, risk_level, disposition, content_sha256, reason
- content_sha256 僅存雜湊，不存明文
- 事件類型：SAFE/passthrough, MALICIOUS/blocked, SUSPICIOUS/redacted, INTEGRITY_FAILURE/blocked, ERROR/blocked, DENIED/denied

### Learning Audit Log (`learning/learning_audit.log`)
- Hash Chain 結構，每筆：event_id, timestamp, event_type, actor, action, result, reason, previous_hash, record_hash
- EVENT_TYPES: CASE_COLLECTED, ..., RULE_ROLLED_BACK
- `verify_chain()` 可驗證完整性

## 6. Adaptive Learning Pipeline 流程

```
Case Collector (收集案例，SHA-256 雜湊，pending_review)
    ↓
Threat Analyzer (分析特徵，FEATURE_RULES 5 類別)
    ↓
Rule Generator (產生候選規則，status=pending_validation，MAX_REGEX_LENGTH=200，ReDoS 檢查)
    ↓
Rule Validator (baseline + candidate 掃描比較，overall_status: passed/failed/insufficient_data)
    ↓
Human Approval (人工核准，approved/rejected，Hash Chain audit)
    ↓
Adaptive Rules DB (register_approved_rule -> approved；activate_rule -> active)
    ↓
Learning Audit Logger (每一步 log_event，Hash Chain)
```

安全原則：
- 未通過 Rule Validator 的規則不能進入資料庫
- 未經 Human Approval 的規則不能進入 approved
- approved 不代表 active，需明確 `activate_rule()` 才轉為 active
- AI 不得自動核准或啟用規則

## 7. 可能繞過安全檢查的路徑 (初步觀察)

| 項目 | 說明 | 需驗證 |
|------|------|--------|
| `tools/list` multi-server fan-out | 合併結果不經過 `_apply_guard` (method="tools/list") | NEEDS INVESTIGATION |
| `tools/list` 單伺服器 | 直接轉發，不經過防護鏈 | NEEDS INVESTIGATION |
| `initialize` | 直接轉發，不經過防護鏈 | NEEDS INVESTIGATION |
| `read_file_server:read_file` | 有 `_check_file_permission` (user_test_files/ 限制) | 已驗證 (Stage 7) |
| `document_server:read_document` | 伺服器端有 `_resolve_document_path()` 路徑防護 | 已驗證 (Stage 7) |
| Gateway 啟動失敗 (QUARANTINE_HMAC_SECRET 缺失) | `gateway_wrapper.py` 不傳 QUARANTINE_HMAC_SECRET，proxy_stdio 崩潰 (fail-closed，但導致無法啟動) | 已發現 (Stage 12) |
| multi-server 模式僅初始化第一個 server | document_server 未完成初始化 (Stage 11.1 發現) | 已發現 |

## 8. 錯誤處理 / Fail-open / 權限邊界問題 (初步觀察)

| 問題 | 說明 | 嚴重度 |
|------|------|--------|
| Quarantine HMAC Secret 缺失導致 Gateway 無法啟動 | `gateway_wrapper.py` 僅傳 MCP_HMAC_SECRET，未傳 QUARANTINE_HMAC_SECRET，`QuarantineManager.__init__()` 崩潰 (Fail-closed 但造成無法啟動) | HIGH (可用性) |
| Multi-server 模式 document_server 未初始化 | `proxy_stdio.py` multi-server 模式僅對第一個 server (news_server) 發送 initialize | HIGH (可用性) |
| `tools/list` 不經過 `_apply_guard` | 工具列表回應不經過內容掃描 | MEDIUM |
| `_scan_tool_arguments` 參數掃描後轉發 | 參數掃描通過後直接轉發，伺服器端再次執行權限檢查 | LOW (雙重防護) |
| `read_document` 伺服器端路徑防護 | `server.py` 有獨立的 `_resolve_document_path()`，與 Gateway 雙重防護 | LOW (良好設計) |

> 本分析以實際程式碼為依據。下一階段將透過實際測試驗證上述觀察。

## 7. 結果檔案

- `results/stage13_full_system_verification/architecture_analysis.md` (本檔)
