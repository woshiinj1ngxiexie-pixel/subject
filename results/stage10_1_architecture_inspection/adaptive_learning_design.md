# Stage 10.1 — Adaptive Threat Learning 架構設計

專案：MCP Security Gateway  
專案根目錄：/home/codespace/mcp-security-proxy  
設計時間：2026-12-03 (UTC)  
階段：Stage 10.1 Adaptive Threat Learning — 架構檢查（僅設計，不實作，不修改正式防護程式）

---

## 1. 設計原則（安全優先）

1. 學習模組**不允許直接修改** `semantic_guard.py`。
2. 新規則必須先通過安全測試（Rule Validator），才能進入正式規則庫。
3. 必須保留**人工核准機制**（Human Approval），任何規則進入正式庫前需人工審核。
4. 必須防止惡意輸入污染學習資料（Case Collector 進行來源驗證、內容雜湊化、頻率限制）。
5. 所有規則變更必須有**版本紀錄與 Rollback 機制**（Adaptive Rules Database）。
6. 不得輸出 `.env`、API Key、HMAC Secret 或其他機密；學習日誌僅存雜湊，不存明文。
7. 不得修改或覆蓋 Stage 5 至 Stage 9.1 的既有結果。

---

## 2. 整體資料流向（單向閉環）

```
Case Collector (讀取 audit.log / quarantine / HITL 決策，唯讀)
      ↓ (候補案例，內容僅存 SHA-256 雜湊)
Threat Analyzer (模式分析、相似度叢集、候補規則產出)
      ↓ (候補規則建議，含信心分與證據)
Rule Generator (產出與 semantic_guard.py 相容的規則定義檔，不寫入該檔)
      ↓ (待驗證規則)
Rule Validator (回歸測試 / 誤攔截檢查 / ReDoS 效能檢查)
      ↓ (驗證報告：通過/拒絕)
Human Approval (人工審核與核准/拒絕)
      ↓ (核准的規則)
Adaptive Rules Database (版本化規則庫：proposed/approved/active/retired/rolled-back)
      ↓ (未來由管理端人工審閱後，選擇性載入，不由學習模組自動寫入 semantic_guard.py)
Learning Audit Logger (全程不可篡改的 SHA-256 鏈結稽核日誌)
```

---

## 3. 各模組設計

### 3.1 Case Collector（案例收集器）

**功能**：從既有審計與隔離系統收集候補威脅案例，作為規則學習的原料。不存取原始內容明文，僅存 SHA-256 雜湊與中繼資料。

**輸入**：
- `audit.log`（唯讀）：timestamp、tool_name、risk_level、disposition、content_sha256、reason
- `quarantine/` 目錄中繼資料（唯讀，經 QuarantineAccessControl 權杖閘道）：quarantine_id、risk_level、reason、server_name、tool_name、timestamp、content_sha256
- HITL 核准/拒絕決策（唯讀）：request_id、tool_name、decision
- 人工標記的誤報/漏報回饋（管理端輸入）

**輸出**：正規化的候補案例記錄（JSONL，寫入學習暫存區，不寫入 audit.log）：
- case_id、source（audit/quarantine/hitl/manual）、tool_name、risk_level、disposition、content_sha256、reason、timestamp、confidence_hint、trust_level

**與現有系統整合**：
- 唯讀開啟 `audit.log`（append-only 檔案，不鎖定寫入）。
- 透過 `QuarantineManager.list_quarantined()` 讀取隔離中繼資料（不取得原始內容）。
- 與現有 Hermes HITL HTTP 端點 (127.0.0.1:8765 /api/pending, /api/approve/{id}, /api/deny/{id}) 同步決策狀態。

**安全控制**：
- 內容一律以 SHA-256 雜湊代表，不儲存明文。
- 對單一來源的案例提交頻率進行限制，防止惡意大量提交污染。
- 候補案例進入暫存區後，需經 Threat Analyzer 人工複查前不視為可信資料。

---

### 3.2 Threat Analyzer（威脅分析器）

**功能**：對候補案例進行模式分析與相似度叢集，產出候補偵測規則建議（正則表達式樣態或關鍵字），並評估信心分。

**輸入**：
- Case Collector 輸出的候補案例記錄（唯讀）
- 既有 Semantic Guard 規則樣態（參考，不修改）
- 回歸測試參考 corpus（results/stage5_security_validation/，唯讀）

**輸出**：候補規則建議：
- rule_id、建議樣態（regex/關鍵字）、建議風險等級（SAFE/SUSPICIOUS/MALICIOUS）、信心分（0~1）、證據案例 ID 列表（content_sha256）、建議來源、建議時間、預期誤報率評估

**與現有系統整合**：
- 僅讀取 `semantic_guard.py` 的 MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS 作為參考模板，不寫入。
- 分析結果寫入 Adaptive Rules Database 的 staging 區（status=proposed）。

**安全控制**：
- 分析過程不接觸原始內容明文，僅處理雜湊與規則樣態。
- 對異常高頻或異常分佈的案例（疑似中毒資料）降低 trust_level，標記為需人工複查。

---

### 3.3 Rule Generator（規則產生器）

**功能**：將 Threat Analyzer 的候補規則建議轉換為與 `semantic_guard.py` 相容的規則定義格式（編譯後的 re.Pattern 結構描述、中英文混合支援、re.DOTALL 標示），但不寫入 `semantic_guard.py`。

**輸入**：
- Threat Analyzer 輸出的候補規則建議（唯讀）

**輸出**：規則定義檔（寫入 Adaptive Rules Database staging 區）：
- rule_id、rule_pattern（JSON 序列化的正則表達式說明）、risk_level、metadata（source_case_ids、confidence、suggested_action：block/redact/pass）、version、status=proposed、created_at

**與現有系統整合**：
- 規則定義格式參考 `semantic_guard.py` 的 `re.compile(pattern, re.DOTALL)` 結構，以便未來由管理端人工審閱後，透過設定或介面載入，而非由學習模組直接修改程式碼。

**安全控制**：
- 產生的規則本身需經過語法檢查（re.compile 不得拋出異常），失敗則直接標記為 invalid。
- 規則樣態不得包含任何機密字串或金鑰。

---

### 3.4 Rule Validator（規則驗證器）

**功能**：對待入庫規則執行安全測試，只有通過者才能提交人工核准。採 fail-closed：任何驗證失敗均拒絕。

**輸入**：
- Rule Generator 輸出的待驗證規則（唯讀）
- 驗證 corpus：既有安全測試樣本（Stage 5-9.1 之攻擊樣本與正常樣本，唯讀）
- 誤攔截基準：已知安全內容樣本（唯讀）

**輸出**：驗證報告：
- rule_id、validation_id、通過/拒絕、偵測率（攻擊樣本）、誤報率（正常樣本）、效能（單筆掃描延遲上限，例如 < 5ms，防 ReDoS）、失敗原因、驗證時間、驗證者（自動化）

**與現有系統整合**：
- 以獨立程序載入 `semantic_guard.py` 的 `scan()` 函式（唯讀 import）與候補規則，分別在攻擊樣本與正常樣本上執行，比對預期風險等級。
- 驗證報告寫入 Adaptive Rules Database 與 Learning Audit Logger。

**安全控制**：
- 驗證過程在沙盒/獨立程序執行，候補規則不得直接載入正式 `semantic_guard.py`。
- 若任何一個攻擊樣本未被偵測（false negative）或任一正常樣本被誤攔截（false positive 且超過設定閾值），規則直接拒絕。

---

### 3.5 Human Approval（人工核准）

**功能**：人工審核通過 Rule Validator 的規則，決定核准或拒絕，並記錄審核人、時間、理由。這是規則進入正式庫前的最後閘門。

**輸入**：
- Rule Validator 輸出的驗證報告與候補規則（唯讀）
- 審核人身分與核准/拒絕決定（管理端輸入）

**輸出**：核准決議記錄：
- rule_id、decision（approved/rejected）、reviewer、review_timestamp、reason、條件（若有）

**與現有系統整合**：
- 可複用既有 Hermes HITL HTTP 端點 (127.0.0.1:8765 /api/approve/{id}, /api/deny/{id})，或建立獨立管理介面；決策記錄寫入 Adaptive Rules Database 與 Learning Audit Logger。
- 核准後，規則 status 從 proposed 變更為 approved，仍不自動進入正式防護，需管理端另行決定載入時機。

**安全控制**：
- 核准需雙人或單人管理端確認（依部署政策），不得由學習模組自動核准。
- 所有核准/拒絕操作皆留下不可篡改的稽核痕跡。

---

### 3.6 Adaptive Rules Database（自適應規則資料庫）

**功能**：版本化管理所有學習產出的規則，支援 proposed/approved/active/retired/rolled-back 狀態，並提供回滾機制。不直接修改 `semantic_guard.py`。

**輸入**：
- Rule Generator 產出的規則定義（status=proposed）
- Human Approval 的核准決議
- 管理端的載入/退役/回滾指令

**輸出**：
- 規則版本紀錄（rule_id、version、rule_pattern、risk_level、status、source_case_ids、validation_report_id、approver、created_at、activated_at、retired_at、rollback_reason）
- 規則包匯出（供未來管理端人工審閱後載入至防護層，不由學習模組自動寫入 semantic_guard.py）

**與現有系統整合**：
- 規則庫儲存於獨立目錄（例如 `results/stage10_1_.../adaptive_rules/` 或專門的規則資料庫檔），與 `semantic_guard.py` 分離。
- 未來防護層可透過設定檔選擇性載入 approved 規則，由管理端人工觸發。

**安全控制**：
- 每筆規則變更記錄版本號與前一版 hash，形成不可篡改的版本鏈。
- 支援 Rollback：將任一 active 規則退回 retired，並記錄 rollback_reason 與 rollback_at；回滾後正式防護層應停用該規則版本（由管理端執行）。
- 規則內容不得包含機密；所有變更皆寫入 Learning Audit Logger。

---

### 3.7 Learning Audit Logger（學習稽核日誌）

**功能**：記錄 Adaptive Threat Learning 全程的所有活動，不可篡改，僅存雜湊不存明文。

**輸入**：
- 各模組產生的事件（案例收集、分析、規則產生、驗證、核准、啟用、退役、回滾）
- 事件來源模組名稱、操作者、時間、content_sha256（若涉及內容）

**輸出**：JSONL 稽核日誌（獨立於現有 `audit.log`，避免混淆）：
- timestamp、module（case_collector/threat_analyzer/rule_generator/rule_validator/human_approval/adaptive_rules_db/learning_audit_logger）、action、rule_id/case_id、disposition、content_sha256、reason、previous_hash（鏈結）

**與現有系統整合**：
- 參考現有 `audit_logger.py` 設計（欄位與 SHA-256 雜湊），但寫入獨立檔案，不汙染既有 `audit.log`。
- 與 `audit.log` 互補：audit.log 記錄防護事件，Learning Audit Logger 記錄學習本身的變更。

**安全控制**：
- 採 SHA-256 鏈結（previous_hash），防止日誌被竄改。
- 不記錄任何明文內容、API Key、HMAC Secret。

---

## 4. 安全要求對應矩陣

| 安全要求 | 對應模組與機制 |
|---|---|
| 不得直接修改 semantic_guard.py | 規則儲存在 Adaptive Rules Database，僅以獨立定義檔形式存在；由管理端人工審閱後載入 |
| 新規則須通過安全測試才能進入正式庫 | Rule Validator fail-closed 驗證（偵測率、誤報率、效能） |
| 必須保留人工核准機制 | Human Approval 閘門，核准決議記錄 |
| 防止惡意輸入污染學習資料 | Case Collector 頻率限制、trust_level、內容僅存 SHA-256、異常案例降級複查 |
| 規則變更須有版本紀錄與 Rollback | Adaptive Rules Database 版本鏈 + retired/rolled-back 狀態 + rollback_reason |
| 不得輸出機密 | Learning Audit Logger 僅存雜湊；所有模組禁止輸出 .env/金鑰 |
| 不得覆蓋 Stage 5-9.1 既有結果 | 所有輸出寫入 `results/stage10_1_architecture_inspection/`；既有結果唯讀 |

---

## 5. 本階段限制（已遵守）

- 不進行 A/B 實驗。
- 不修改正式防護程式（semantic_guard.py / proxy_stdio.py / hmac_integrity.py / audit_logger.py / ingestion/* 均唯讀）。
- 不啟用任何新規則。
- 不覆蓋舊測試資料。

---

## 6. 下一階段實作順序（建議）

1. Case Collector：實作唯讀讀取 audit.log 與 quarantine 中繼資料，產出候補案例 JSONL。
2. Threat Analyzer：實作模式分析與候補規則建議產出。
3. Rule Generator：實作規則定義檔產生（不寫入 semantic_guard.py）。
4. Rule Validator：實作回歸測試與誤報率檢查（fail-closed）。
5. Human Approval：實作人工核准介面（可複用 Hermes HITL 端點）。
6. Adaptive Rules Database：實作版本化規則庫與 Rollback。
7. Learning Audit Logger：實作不可篡改的學習稽核日誌。
8. 最後由管理端人工審閱 approved 規則，決定是否載入至防護層（不由學習模組自動載入）。
