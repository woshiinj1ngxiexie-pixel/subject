# Stage 10.2 — Case Collector 實作說明

專案：MCP Security Gateway  
專案根目錄：/home/codespace/mcp-security-proxy  
實作時間：2026-12-03 (UTC)  
階段：Stage 10.2 Adaptive Threat Learning — Case Collector 實作

---

## 1. 新增及修改的檔案

### 新增（本階段）
| 路徑 | 說明 |
|---|---|
| `case_collector.py` | Case Collector 主模組：案例收集、重複檢查、完整性驗證、驗證狀態變更、從 audit.log/quarantine 唯讀匯入、學習稽核日誌 |
| `learning/case_schema.json` | 案例記錄 JSON Schema（case_id/content_hash/驗證狀態等欄位定義） |
| `learning/case_index.json` | 案例索引（case_id -> 中繼資料，空初始） |
| `learning/cases/` | 單筆案例 JSON 檔案儲存目錄（每筆案例一個 `<case_id>.json`） |
| `learning/learning_audit.log` | 學習稽核日誌（JSONL，SHA-256 鏈結，僅存雜湊） |
| `results/stage10_2_case_collector/test_case_collector.py` | 獨立測試程式（10 項驗收測試） |
| `results/stage10_2_case_collector/test_report.json` | JSON 測試報告 |
| `results/stage10_2_case_collector/test_report.txt` | TXT 測試報告 |

### 未修改（正式防護程式，均唯讀）
- `semantic_guard.py`
- `proxy_stdio.py`
- `hmac_integrity.py`
- `audit_logger.py`
- `ingestion/quarantine.py`
- `mcp_gateway.yaml`
- `results/stage5_*` ~ `results/stage9_1_*` 既有結果

---

## 2. Case Collector 資料流程

```
輸入來源（唯讀）
  ├─ audit.log        (timestamp/tool_name/risk_level/disposition/content_sha256/reason)
  ├─ quarantine/      (QuarantineManager.list_quarantined() 中繼資料，不取得原始內容)
  ├─ HITL 決策        (127.0.0.1:8765 /api/pending /approve /deny，同步狀態)
  └─ 人工回饋         (管理端輸入：false_positive / false_negative / confirmed_threat / benign_case)
          ↓
CaseCollector.collect_case()
  1. 驗證 source/case_type/ground_truth/verification_status 欄位
  2. 檢查 content_reference 路徑穿越（.. / 絕對路徑 / URL 編碼穿越）→ 拒絕
  3. 計算 content = SHA-256(內容)
  4. 重複檢查：若 content_hash 已在 case_index 中 → 拋出 DuplicateCaseError
  5. 遮罩敏感資訊（API Key / Secret / Token / Password / HMAC Key）→ [REDACTED]
  6. 產生 case_id = SHA-256(content_hash:source:verification_source:uuid)[:32]
  7. 撰寫案例 JSON（learning/cases/<case_id>.json），含 record_hash（完整性鏈）
  8. 更新 case_index.json
  9. 寫入 learning_audit.log（JSONL，僅雜湊，previous_hash 鏈結）
          ↓
輸出：正規化候補案例記錄（verification_status 預設 pending_review）

後續狀態變更（set_verification_status）：
  pending_review -> verified / rejected 僅允許單向變更
  已 verified/rejected 不得再改，防止資料污染

規則生成進入閘門（can_proceed_to_rule_generation）：
  僅 verification_status == verified 且完整性驗證通過才回傳 True
  未確認案例（pending_review）不得進入後續規則生成流程
```

---

## 3. 每項測試實際結果（10/10 全部通過）

| 測試 | 結果 | 說明 |
|---|---|---|
| 1. 正常案例成功收集 | PASS | 案例寫入、欄位完整、內容雜湊正確、檔案存在 |
| 2. 疑似攻擊案例成功收集 | PASS | case_type=false_negative、ground_truth=unknown、status=pending_review |
| 3. 重複案例能被識別 | PASS | 相同 content_hash 第二次收集拋出 DuplicateCaseError |
| 4. 未確認案例不會被標記為 verified | PASS | 預設 status=pending_review，讀取後仍為 pending_review |
| 5. 未確認案例不能進入規則生成流程 | PASS | can_proceed_to_rule_generation() 回傳 False |
| 6. 惡意內容不會被執行 | PASS | 案例檔案不含惡意內容明文，僅儲存 SHA-256 雜湊 |
| 7. 路徑穿越被拒絕 | PASS | content_reference 含 `../` 拋出 PathTraversalError |
| 8. 敏感資訊不會被寫入日誌 | PASS | 案例參考與 learning_audit.log 不含金鑰明文（已遮罩） |
| 9. 案例雜湊可正確驗證 | PASS | verify_content_hash() 回傳 True |
| 10. 案例資料遭修改時能被發現 | PASS | 竄改後 verify_case_integrity() 回傳 False，get_case() 回傳 None |

---

## 4. 未通過的測試

無。10 項驗收測試全部通過。

---

## 5. 是否修改既有正式防護程式

否。本階段僅新增 `case_collector.py` 與 `learning/` 目錄，以及 `results/stage10_2_case_collector/` 測試結果。`semantic_guard.py`、`proxy_stdio.py`、`hmac_integrity.py`、`audit_logger.py`、`ingestion/quarantine.py`、`mcp_gateway.yaml` 及 Stage 5～9.1 既有結果均未修改、未覆蓋。

---

## 6. 安全遵守摘要

| 安全要求 | 實作方式 |
|---|---|
| 每筆案例唯一 ID | case_id = SHA-256(content_hash:source:verification_source:uuid)[:32] |
| SHA-256 內容雜湊 | compute_content_hash() / verify_content_hash() |
| 防止重複案例 | content_hash 去重，重複拋出 DuplicateCaseError |
| 防止路徑穿越 | content_reference 檢查 `..` / 絕對路徑 / URL 編碼穿越 |
| 原始內容不執行 | 僅儲存雜湊，不寫入內容明文，不執行內容 |
| 內容不作為系統指令 | 案例內容不進入任何規則/提示詞生成 |
| 未確認不當訓練資料 | verification_status 預設 pending_review，不可進入規則生成 |
| 來源與驗證者留痕 | source / verification_source / verified_by / verified_at 欄位 |
| 不儲存機密 | SECRET_PATTERNS 遮罩 API Key / Secret / Token 等，日誌僅存雜湊 |
| 不修改正式規則庫 | 不觸碰 semantic_guard.py 與正式規則庫 |
| 完整性可驗證 | 每筆案例含 record_hash，竄改即偵測 |

---

## 7. 下一階段建議（Stage 10.3）

進入 Threat Analyzer 實作，依 Stage 10.1 架構設計：
- 讀取 Case Collector 產出的候補案例（僅雜湊與中繼資料）
- 模式分析與相似度叢集，產出候補規則建議（含信心分）
- 候補規則寫入 staging 區，不進入正式規則庫
- 所有案例維持 verification_status=pending_review，待人工核准後才視為可信
