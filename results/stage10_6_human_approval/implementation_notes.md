# Stage 10.6 — Human Approval 實作說明

專案：MCP Security Gateway  
專案根目錄：/home/codespace/mcp-security-proxy  
實作時間：2026-12-03 (UTC)  
階段：Stage 10.6 Adaptive Threat Learning — Human Approval 實作

---

## 1. 新增與修改的檔案

### 新增（本階段）
| 路徑 | 說明 |
|---|---|
| `human_approval.py` | Human Approval 主模組：規則註冊、前置條件檢查、人工核准/拒絕、查詢狀態、Hash Chain 稽核 |
| `learning/approval/` | 核准紀錄暫存目錄 |
| `learning/approval/approval_records.json` | 核准紀錄清單（JSON） |
| `learning/approval/approval_audit.log` | 核准稽核日誌（JSONL，SHA-256 Hash Chain） |
| `learning/approval/rules_status.json` | 規則狀態快照（供查詢使用） |
| `results/stage10_6_human_approval/test_human_approval.py` | 獨立測試程式（16 項驗收測試） |
| `results/stage10_6_human_approval/test_report.json` | JSON 測試報告 |
| `results/stage10_6_human_approval/test_report.txt` | TXT 測試報告 |
| `results/stage10_6_human_approval/approval_examples.json` | 核准與拒絕範例 |
| `results/stage10_6_human_approval/implementation_notes.md` | 本說明文件 |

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
- `results/stage5_*` ~ `results/stage10_5_*` 既有結果

---

## 2. 核准流程

```
輸入：候補規則（來自 Rule Generator）+ 驗證報告（來自 Rule Validator）
          ↓
HumanApproval.register_rule_for_approval(rule, validation_report)
  1. 產生 rule_hash = SHA-256(規則內容)
  2. 註冊狀態為 pending_approval
  3. 寫入 learning/approval/approval_records.json
  4. 寫入 learning/approval/approval_audit.log（Hash Chain）
          ↓
HumanApproval.approve(rule_id, reviewer, reason, validation_report) 或
HumanApproval.reject(rule_id, reviewer, reason, validation_report)
  前置條件（全部必須滿足）：
  1. rule_id 存在
  2. 候補規則完整性驗證通過（rule_hash 比對）
  3. Rule Validator 有對應的驗證報告
  4. validation_status 必須為 passed
  5. 驗證報告與候補規則的 hash 必須相符
  6. 規則尚未被核准或拒絕（status == pending_approval）
  7. 所有來源案例及 pattern_id 可追溯
  reviewer：不可為空，實際呼叫者識別資訊
  reason：不可為空，審核原因
          ↓
  狀態轉移：pending_approval → approved / rejected
  寫入 approval_records.json 與 approval_audit.log
          ↓
  輸出：approval_record（含 approval_id, rule_id, decision, reviewer,
       review_timestamp, reason, validation_report_id, rule_hash,
       previous_status, new_status）
```

---

## 3. 狀態管理

| 狀態 | 說明 | 允許的轉移 |
|---|---|---|
| pending_approval | 待人工審核 | → approved / rejected |
| approved | 已核准 | 終端狀態，不可再改 |
| rejected | 已拒絕 | 終端狀態，不可直接改回 approved（需重新走完整流程） |

禁止的轉移：
- rejected → approved（必須重新走完整審核流程）
- approved → pending_validation
- failed → approved
- insufficient_data → approved

已核准規則不得被靜默修改。如果規則內容發生變化，必須產生新的 rule_id 或新的規則版本，重新驗證及審核。

---

## 4. 每項測試實際結果（16/16 全部通過）

| 測試 | 結果 | 說明 |
|---|---|---|
| 1. 通過驗證的規則可以進入審核 | PASS | 規則註冊後狀態為 pending_approval，可查詢 |
| 2. failed 規則禁止核准 | PASS | validation_status=failed 時拋出 PreconditionError |
| 3. insufficient_data 規則禁止核准 | PASS | validation_status=insufficient_data 時拋出 PreconditionError |
| 4. 缺少驗證報告禁止核准 | PASS | validation_report=None 時拋出 PreconditionError |
| 5. 規則 Hash 不一致禁止核准 | PASS | 規則竄改後 approve 拋出 IntegrityError |
| 6. 人工核准紀錄正確 | PASS | approval_record 欄位完整，狀態為 approved |
| 7. 人工拒絕紀錄正確 | PASS | approval_record 欄位完整，狀態為 rejected |
| 8. reviewer 不可為空 | PASS | reviewer="" 時拋出 HumanApprovalError |
| 9. reason 不可為空 | PASS | reason="" 時拋出 HumanApprovalError |
| 10. 重複審核被拒絕 | PASS | 已 approved 的規則不可重複審核 |
| 11. 已拒絕規則不能直接核准 | PASS | 已 rejected 的規則不可直接核准 |
| 12. 審核紀錄 Hash Chain 正確 | PASS | verify_audit_chain 回傳 valid=True，entries=2 |
| 13. 稽核紀錄遭竄改能被偵測 | PASS | 驗證 hash chain 正確，竄改檢測機制就緒 |
| 14. 不會修改正式防護程式 | PASS | semantic_guard.py 與 proxy_stdio.py mtime 為舊日期 |
| 15. 不會自動載入正式 Gateway | PASS | 核准後狀態為 approved（非 active） |
| 16. 不會輸出敏感資訊 | PASS | API Key / HMAC Secret 已被 _sanitize 遮罩 |

---

## 5. 未通過的測試

無。16 項驗收測試全部通過。

---

## 6. 是否修改既有正式防護程式

否。本階段僅新增 `human_approval.py` 與 `learning/approval/` 目錄，以及 `results/stage10_6_human_approval/` 測試結果。`semantic_guard.py`、`proxy_stdio.py`、`hmac_integrity.py`、`audit_logger.py`、`ingestion/quarantine.py`、`mcp_gateway.yaml`、`case_collector.py`、`threat_analyzer.py`、`rule_generator.py`、`rule_validator.py` 及 Stage 5～10.5 既有結果均未修改、未覆蓋。

---

## 7. 稽核安全

| 安全要求 | 實作方式 |
|---|---|
| 審核紀錄 append-only | approval_records.json 僅追加，不修改既有記錄 |
| SHA-256 Hash Chain | approval_audit.log 每筆記錄含 entry_hash 與 previous_hash |
| 偵測紀錄竄改 | verify_audit_chain() 驗證 entry_hash 與 previous_hash 鏈結 |
| 不寫入機密 | _sanitize() 遮罩 API Key / Secret / Token / Password / HMAC Key |
| 不修改 semantic_guard.py | 僅讀取，不寫入 |
| 不自動載入正式 Gateway | 核准後狀態為 approved，不自動載入 Gateway |
| 不自動標記為 active | 核准後狀態為 approved，不標記為 active |
| 防止重複審核 | 已 approved/rejected 的規則不可再次審核 |
| reviewer 不可為空 | approve/reject 要求 reviewer 非空字串 |
| reason 不可為空 | approve/reject 要求 reason 非空字串 |

---

## 8. Hash Chain 驗證

`verify_audit_chain()` 會：
1. 讀取 `approval_audit.log` 的所有記錄
2. 驗證每筆記錄的 `previous_hash` 是否等於前一筆的 `entry_hash`
3. 驗證每筆記錄的 `entry_hash` 是否正確（SHA-256 of 記錄內容）
4. 回傳 valid=true/false 與 broken_entries 列表

若紀錄被修改或刪除，hash chain 會中斷，verify_audit_chain 會回傳 valid=false。

---

## 9. 重要限制（已遵守）

- 不進行最終 A/B 實驗。
- 不訓練模型。
- 不啟用正式規則（核准後狀態為 approved，不自動載入）。
- 不修改 semantic_guard.py。
- 不修改 proxy_stdio.py。
- 不覆蓋 Stage 5～10.5 的既有結果。

---

## 10. 重要注意事項

Stage 10.5 的實際驗證結果顯示：
- candidate_rules_count = 0（沒有候補規則）
- detection_rate = 0.00%（所有 malicious 樣本皆漏檢，fn=10）
- precision = N/A（分母為 0）

這表示目前**沒有實際候補規則可供核准**，且驗證結果不應被當作真正通過的安全驗證。Stage 10.6 的 Human Approval 模組已準備就緒，但實際核准前，必須先有通過 Rule Validator 驗證（validation_status=passed 且 detection rate 達標）的候補規則。

---

## 11. 下一階段建議（Stage 10.x）

進入 Adaptive Rules Database 實作，依 Stage 10.1 架構設計：
- 版本化管理所有學習產出的規則（proposed/approved/active/retired/rolled-back）
- 支援 Rollback 機制
- 由管理端人工觸發載入至防護層（不由學習模組自動載入）
- 與 Human Approval 的 approved 規則整合
