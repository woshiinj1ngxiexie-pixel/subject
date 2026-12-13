# Stage 12 — Adaptive Rules Gateway Integration — 架構分析

## 1. 檢查的現有檔案與架構確認

| 檔案 | 主要職責 | 關鍵發現 |
|------|---------|---------|
| `semantic_guard.py` | 規則式間接提示詞注入偵測 | 內建 `MALICIOUS_PATTERNS` / `SUSPICIOUS_PATTERNS`（`re.compile` 列表），`scan(text)` 回傳 `GuardResult(level, reason)`，MALICIOUS 優先於 SUSPICIOUS |
| `adaptive_rules_db.py` | 規則資料庫（版本化、停用、回滾） | `AdaptiveRulesDB` 類別，`rules.json` / `active_rules.json` / `versions/` / `database_audit.log`；狀態：pending_validation/validated/pending_approval/approved/active/disabled/rejected/rolled_back；公開 `get_rule()`、`list_rules()`、`get_rule_versions()`、`activate_rule()`、`disable_rule()`、`rollback_rule()` |
| `rule_validator.py` | 規則驗證 | `RuleValidator` 類別，驗證候補規則，產生 validation report (`overall_status: passed/failed/insufficient_data`) |
| `human_approval.py` | 人工核准 | `HumanApproval` 類別，`approve()`/`reject()`，狀態：pending_approval/approved/rejected |
| `learning_audit_logger.py` | 學習稽核日誌 | `LearningAuditLogger` 類別，hash chain，事件類型含 `RULE_ACTIVATED` / `RULE_DISABLED` / `RULE_ROLLED_BACK` 等 |
| `proxy_stdio.py` | MCP Security Gateway | `MCPStdioProxy` 類別，`_apply_guard()` 方法：HMAC 驗證 → `SecurityPipeline.scan()` → SAFE/SUSPICIOUS/MALICIOUS → block/redact/passthrough |
| `mcp_gateway.yaml` | Gateway 設定 | `document_server` guard_mode=on，allowed_tools: list_documents/get_document_info/read_document |
| `ingestion/security_pipeline.py` | 安全掃描管線 | `SecurityPipeline.sparse(parse_result)` 呼叫 `semantic_guard.scan(content)`，回傳 `ParseResult` with `scan_status` |
| `ingestion/parser.py` | 解析器基礎 | `ParseResult`、`ScanStatus` (UNSCANNED/SAFE/SUSPICIOUS/MALICIOUS/ERROR) |

### 確認項目

1. **Adaptive Rules Database 資料結構**：`rules.json` (rule_id → 中繼資料)，`active_rules.json` (rule_id → active 資訊)，`versions/` (rule_id_vN.json 完整版本紀錄，含 `rule` 內容與 `rule_hash`)。
2. **規則狀態**：只有 `status=active` 且 `is_active=True` 的規則才可載入。`pending_validation`、`pending_approval`、`approved`（未 activate）、`disabled`、`rejected`、`rolled_back` 均不載入。
3. **Semantic Guard 現有載入方式**：`SecurityPipeline.sparse()` 呼叫 `semantic_guard.scan(text)`，僅使用內建 `MALICIOUS_PATTERNS` / `SUSPICIOUS_PATTERNS`。
4. **Gateway 呼叫 Semantic Guard 位置**：`proxy_stdio.py._apply_guard()`，HMAC 驗證後，`SecurityPipeline.scan()` 掃描伺服器回傳內容。
5. **MALICIOUS / SUSPICIOUS 分類**：已支援，`ScanStatus` 與 `RiskLevel` 均有此兩種等級。
6. **版本控制、停用與 Rollback**：`adaptive_rules_db.py` 已支援 `activate_rule()` / `disable_rule()` / `rollback_rule()` / `verify_database_integrity()`，版本以 `v1`, `v2`... 編號，SHA-256 驗證。

## 2. 整合架構設計

### 整合路徑

```
MCP Request / Response
        ↓
HMAC Integrity Verification (proxy_stdio.py _apply_guard)
        ↓
Original Semantic Guard Rules (SecurityPipeline → semantic_guard.scan)
        ↓
Adaptive Rules Loader (單次載入，Gateway 啟動時執行，非每次呼叫)
        ↓
Adaptive Rules Detection (AdaptiveRuleMatcher → scan_with_adaptive)
        ↓
SAFE / SUSPICIOUS / MALICIOUS (取最高風險等級)
        ↓
ALLOW / BLOCK / QUARANTINE
        ↓
Audit Log
```

### 修改的模組

1. **`adaptive_rules_loader.py` (新建)**：從 `AdaptiveRulesDB` 讀取 active 規則，驗證 SHA-256、Regex 安全性、路徑穿越、重複載入，編譯為 `re.Pattern` 物件，提供 `scan_malicious()` / `scan_suspicious()` 方法。載入失敗時 fail-closed，保留最後快照。
2. **`semantic_guard.py` (修改)**：新增 `AdaptiveRuleMatcher` 類別與 `scan_with_adaptive()` 函式。不修改原有 `MALICIOUS_PATTERNS` / `SUSPICIOUS_PATTERNS`，保留原有 `scan(text)` API 不變。
3. **`proxy_stdio.py` (修改)**：`__init__` 初始化 `AdaptiveRulesLoader` / `AdaptiveRuleMatcher`；`start()` 呼叫 `_load_adaptive_rules()`；`_apply_guard()` 在 HMAC 驗證後、SecurityPipeline 掃描後加入 adaptive rules 掃描，取最高風險等級。

### 安全設計原則

- 原始內建規則不被刪除或覆蓋。
- 原始 MALICIOUS 規則優先判斷。
- Adaptive MALICIOUS 規則可正常攔截攻擊。
- Adaptive SUSPICIOUS 規則不降低原本 MALICIOUS 判斷（僅在未偵測到 MALICIOUS 時才考慮）。
- Adaptive Rules 不直接執行程式碼，無 `eval`/`exec`。
- Regex 安全性檢查：語法有效、長度≤200、無高風險 ReDoS 結構（參考 `rule_validator.py` 的 `REDOS_RISK_PATTERNS`）。
- 載入失敗時不啟用任何未驗證規則，且不影響原有安全檢查。
- 不輸出 HMAC Secret、API Key 或 `.env`。

## 3. 規則可載入與拒絕條件

### 可載入 (activation_status = active)

- `status == active` 且 `is_active == True`
- `target_risk_level ∈ {MALICIOUS, SUSPICIOUS}`
- `pattern_type == regex`
- `pattern` 非空、無路徑穿越
- SHA-256 完整性驗證通過（與版本紀錄比對）
- Regex 安全性檢查通過（語法、長度、ReDoS）

### 會被拒絕 (fail-closed)

- `pending_validation`、`validated`、`pending_approval`、`approved`（未 activate）
- `disabled`、`rejected`、`rolled_back`
- SHA256 不一致（rule_hash 與版本紀錄不符）
- 無效 Regex（語法錯誤、超長、高風險 ReDoS）
- 重複載入相同 rule_id

## 4. 版本與 Rollback 機制

- 查詢目前載入版本：`loader.get_ruleset_version()`、`loader.get_loaded_rules()`
- 查詢啟用的 Adaptive Rules：`db.list_rules(status='active')`、`db.get_rule(rule_id)` (`is_active` 欄位)
- 重新載入：`loader.reload()`（失敗時保留最後快照）
- 停用規則：`db.disable_rule(rule_id, operator, reason)`（資料庫層）+` loader.disable_rule(rule_id)`（記憶體層）
- Rollback：`db.rollback_rule(rule_id, target_version, operator, reason)`，建立新版本記錄，規則從 active 移除，需重新 `activate_rule()` 部署
- 所有管理操作需 operator 與 reason，遵循人工作業與授權機制

## 5. Audit Log 事件

- `ADAPTIVE_RULES_LOADED`：Gateway 啟動載入 active 規則時記錄
- `ADAPTIVE_RULES_LOAD_FAILED`：載入失敗時記錄
- `ADAPTIVE_RULE_MATCHED`：适应性規則命中時記錄（透過 `_apply_guard` 的 audit log）
- `ADAPTIVE_RULE_DISABLED`：規則停用時記錄
- `ADAPTIVE_RULES_RELOADED`：重新載入時記錄
- `ADAPTIVE_RULES_ROLLED_BACK`：回滾時記錄
- 資料庫層：`register_approved_rule`、`activate_rule`、`disable_rule`、`rollback_rule`、`verify_database_integrity` 皆寫入 `database_audit.log`（hash chain）

記錄欄位：timestamp, rule_id, rule_version, rule_category, risk_level, action, result, reason, gateway_session, ruleset_version。不記錄 HMAC Secret、API Key。
