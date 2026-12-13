# Stage 10.7 — Adaptive Rules Database 實作說明

專案：MCP Security Gateway  
專案根目錄：/home/codespace/mcp-security-proxy  
實作時間：2026-12-03 (UTC)  
階段：Stage 10.7 Adaptive Threat Learning — Adaptive Rules Database 實作

---

## 1. 新增與修改的檔案

### 新增（本階段）
| 路徑 | 說明 |
|---|---|
| `adaptive_rules_db.py` | Adaptive Rules Database 主模組：版本化規則庫、狀態管理、Rollback、完整性驗證 |
| `learning/adaptive_rules/rules.json` | 當前規則狀態資料庫 |
| `learning/adaptive_rules/active_rules.json` | 目前 active 規則 |
| `learning/adaptive_rules/versions/` | 規則版本紀錄目錄 |
| `learning/adaptive_rules/database_audit.log` | 資料庫稽核日誌（JSONL，SHA-256 Hash Chain） |
| `results/stage10_7_adaptive_rules_db/test_adaptive_rules_db.py` | 獨立測試程式（16 項驗收測試） |
| `results/stage10_7_adaptive_rules_db/test_report.json` | JSON 測試報告 |
| `results/stage10_7_adaptive_rules_db/test_report.txt` | TXT 測試報告 |
| `results/stage10_7_adaptive_rules_db/version_examples.json` | 版本範例 |
| `results/stage10_7_adaptive_rules_db/rollback_examples.json` | 回滾範例 |
| `results/stage10_7_adaptive_rules_db/implementation_notes.md` | 本說明文件 |

### 未修改（正式防護程式，均唯讀）
- `semantic_guard.py`
- `proxy_stdio.py`
- `hmac_integrity.py`
- `audit_logger.py`
- `ingestion/quarantine.py`
- `mcp_gateway.yaml`
- `case_collector.py`（Stage 10.2，唯讀依賴）
- `threat_analyzer.py`（Stage 10.3，唯讀依賴）
- `rule_generator.py`（Stage 10.4，唯讀依賴）
- `rule_validator.py`（Stage 10.5，唯讀依賴）
- `human_approval.py`（Stage 10.6，唯讀依賴）
- `results/stage5_*` ~ `results/stage10_6_*` 既有結果

---

## 2. 資料庫設計

| 檔案 | 說明 |
|---|---|
| `rules.json` | 所有規則的當前狀態與中繼資料（rule_id -> 規則） |
| `active_rules.json` | 目前處於 active 狀態的規則（僅部署後才放入） |
| `versions/<rule_id>_vN.json` | 每個版本的獨立紀錄，不可覆寫 |
| `database_audit.log` | 所有資料庫操作的 append-only Hash Chain 日誌 |

---

## 3. 規則狀態管理

| 狀態 | 說明 |
|---|---|
| pending_validation | 等待 Rule Validator 驗證 |
| validated | 驗證通過 |
| pending_approval | 等待 Human Approval 核准 |
| approved | 已核准，未部署 |
| active | 已部署（僅管理端明確執行） |
| disabled | 已停用 |
| rejected | 已拒絕（終端狀態） |
| rolled_back | 已回滾（需重新部署） |

### 允許的狀態轉移
- pending_validation → validated
- validated → pending_approval
- pending_approval → approved / rejected
- approved → active
- active → disabled / rolled_back
- disabled → active / rolled_back

### 禁止的操作
- rejected 規則不能直接啟用（必須重新走完整流程）
- approved → pending_validation
- failed / insufficient_data → approved
- 未核准版本不能 Rollback 啟用
- 候補規則不得直接進入 active_rules.json

---

## 4. 版本管理

每次 `register_approved_rule()` 都會建立不可覆寫的版本紀錄：
- rule_id + rule_version（v1, v2, v3...）
- 完整規則內容
- SHA-256 Hash（rule_hash）
- 驗證報告識別碼（validation_report_id）
- 人工核准識別碼（approval_id）
- 建立時間
- 版本變更原因（change_reason）

舊版本絕不被覆蓋，每個版本都有獨立的檔案 `versions/<rule_id>_vN.json`。

---

## 5. Rollback 機制

`rollback_rule(rule_id, target_version, operator, reason)`：

1. 目標版本必須存在，否則拒絕
2. 回滾前驗證目標版本完整性（SHA-256 Hash）
3. 目標版本必須具有有效的驗證與核准紀錄（approval_id、validation_report_id）
4. 回滾必須產生新的操作紀錄（新版本 vN+1，狀態為 rolled_back）
5. 不得刪除目前版本或歷史版本
6. 回滾後若該規則目前為 active，會從 active_rules.json 移除（需重新部署）
7. 任何回滾操作都必須由管理端明確觸發（operator 不可為空）

---

## 6. 每項測試實際結果（16/16 全部通過）

| 測試 | 結果 | 說明 |
|---|---|---|
| 1. 已核准規則成功加入資料庫 | PASS | 規則註冊後狀態為 approved，可查詢 |
| 2. 未核准規則無法加入 | PASS | decision=rejected 時拋出 AdaptiveRulesDBError |
| 3. 未通過驗證的規則無法加入 | PASS | validation_status=failed 時拋出 AdaptiveRulesDBError |
| 4. 規則版本建立正確 | PASS | 產生 v1 版本，狀態為 approved |
| 5. 舊版本不會被覆蓋 | PASS | 保留 v1 與 v2 兩個版本，hash 不同 |
| 6. SHA-256 Hash 驗證正確 | PASS | verify_database_integrity 通過，hash 長度 64 |
| 7. 修改規則內容可以被偵測 | PASS | 竊改後 valid=False，偵測到 Hash 不符 |
| 8. Rollback 成功 | PASS | 狀態為 rolled_back，從 active_rules 移除 |
| 9. Rollback 目標版本不存在時拒絕 | PASS | v99 不存在時拋出 AdaptiveRulesDBError |
| 10. 未核准版本不能 Rollback 啟用 | PASS | 無 approval_id 的版本拒絕回滾 |
| 11. 未授權使用者不能部署 | PASS | operator 為空時拋出 UnauthorizedError |
| 12. rejected 規則不能直接啟用 | PASS | activate_rule 拋出 InvalidTransitionError |
| 13. active_rules.json 僅包含合法 active 規則 | PASS | 未 activate 時為空，activate 後包含，disable 後移除 |
| 14. Audit Log Hash Chain 驗證正確 | PASS | verify_database_integrity 通過，audit log 存在 |
| 15. 資料庫寫入不會產生半套狀態 | PASS | 原子寫入，完整性通過 |
| 16. 不會修改正式防護程式 | PASS | semantic_guard.py 與 proxy_stdio.py mtime 為舊日期 |

---

## 7. 未通過的測試

無。16 項驗收測試全部通過。

---

## 8. 是否修改既有正式防護程式

否。本階段僅新增 `adaptive_rules_db.py` 與 `learning/adaptive_rules/` 目錄，以及 `results/stage10_7_adaptive_rules_db/` 測試結果。`semantic_guard.py`、`proxy_stdio.py`、`hmac_integrity.py`、`audit_logger.py`、`ingestion/quarantine.py`、`mcp_gateway.yaml`、`case_collector.py`、`threat_analyzer.py`、`rule_generator.py`、`rule_validator.py`、`human_approval.py` 及 Stage 5～10.6 既有結果均未修改、未覆蓋。

---

## 9. 資料庫安全

| 安全要求 | 實作方式 |
|---|---|
| 原子寫入 | 使用 .tmp 檔案 + rename，避免中途失敗造成資料損壞 |
| 防止重複 rule_id/version | 相同版本號拋出 DuplicateError |
| SHA-256 Hash 驗證 | 每個版本都有 rule_hash，verify_database_integrity 驗證所有版本 |
| 防止路徑穿越 | _has_path_traversal() 檢查 pattern |
| 防止未授權修改 | 所有狀態變更操作都要求 operator 身分 |
| Audit Log Hash Chain | database_audit.log 使用 append-only + entry_hash + previous_hash |
| 不輸出機密 | _sanitize() 遮罩 API Key / Secret / Token 等 |
| 候補規則不進入 active | 只有 activate_rule() 才能放入 active_rules.json |
| 未核准規則不載入 | register_approved_rule 要求 approval_record decision=approved |
| 不修改正式程式 | 僅讀取 semantic_guard.py 與 proxy_stdio.py |

---

## 10. 管理端操作介面

| 方法 | 說明 |
|---|---|
| list_rules() | 列出所有規則中繼資料 |
| get_rule() | 取得單個規則目前狀態 |
| get_rule_versions() | 取得規則所有版本中繼資料 |
| register_approved_rule() | 註冊已核准規則（狀態 approved） |
| activate_rule() | 將 approved 規則部署為 active |
| disable_rule() | 停用 active 規則 |
| rollback_rule() | 回滾到指定版本（狀態 rolled_back） |
| verify_database_integrity() | 驗證所有版本 Hash 與 active_rules 一致性 |

所有會改變狀態的操作都要求 operator（管理者身分）與 reason（操作原因）。

---

## 11. 重要注意事項

Stage 10.5 的實際驗證結果顯示：candidate_rules_count = 0，detection_rate = 0.00%（所有 malicious 樣本皆漏檢）。這表示目前**沒有實際候補規則可供註冊到 Adaptive Rules Database**。Stage 10.7 的資料庫模組已準備就緒，但實際註冊規則前，必須先有通過 Rule Validator 驗證（validation_status=passed）且經 Human Approval 核准（decision=approved）的候補規則。

---

## 12. Stage 10 整體完成摘要

| 階段 | 模組 | 測試結果 |
|---|---|---|
| 10.1 | 架構檢查與設計 | 4 份設計文件 |
| 10.2 | Case Collector | 10/10 通過 |
| 10.3 | Threat Analyzer | 12/12 通過 |
| 10.4 | Rule Generator | 16/16 通過 |
| 10.5 | Rule Validator | 16/16 通過 |
| 10.6 | Human Approval | 16/16 通過 |
| 10.7 | Adaptive Rules Database | 16/16 通過 |

Adaptive Threat Learning 的全部六個核心模組已實作完成。所有模組均為獨立實作，不修改正式防護程式，不自動部署規則，所有規則變更都經過人工核准與版本管理。
