# Stage 10.1 — 實作順序建議（Implementation Plan）

專案：MCP Security Gateway  
專案根目錄：/home/codespace/mcp-security-proxy  
規劃時間：2026-12-03 (UTC)  
階段：Stage 10.1 Adaptive Threat Learning — 架構檢查（僅規劃，不實作）

---

## 1. 現狀摘要

- Stage 5 完成 12 項攻擊測試，阻擋 10 / 攻擊成功 2（ST5-03 管線繞過、ST5-10 空內容寬通過；兩者皆非 Semantic Guard 漏偵）。
- Stage 5~9.1 既有結果完整保留，位於 results/stage5_security_validation ... results/stage9_1_gateway_integration。
- 現有防護鏈：MCP Server 回應 -> proxy_stdio._apply_guard (HMAC -> SecurityPipeline/Semantic Guard -> Quarantine -> Audit Log)。
- Semantic Guard 規則為靜態硬編碼，缺乏自動學習與版本回滾。
- 本階段僅做架構檢查、案例分析與設計，**不實作、不修改正式防護程式、不啟用新規則、不覆蓋舊資料**。

---

## 2. 實作原則（強制遵守）

| 原則 | 說明 |
|---|---|
| 不修改 semantic_guard.py | 學習產出的規則儲存在獨立規則庫，不寫入 semantic_guard.py |
| 新規則須先通過安全測試 | Rule Validator fail-closed 驗證（偵測率、誤報率、效能/ReDoS） |
| 必須人工核准 | Human Approval 閘門，核准決議留痕 |
| 防止資料污染 | 內容僅存 SHA-256 雜湊、頻率限制、trust_level、異常案例降級 |
| 版本與回滾 | Adaptive Rules Database 版本鏈 + retired/rolled-back 狀態 |
| 不輸出機密 | 所有日誌僅存雜湊，不輸出 .env/金鑰/HMAC Secret |
| 不覆蓋既有結果 | 所有輸出寫入 results/stage10_*/，既有 results/stage5_*~stage9_1_* 唯讀 |

---

## 3. 實作順序（建議七步）

### 步驟 1：Case Collector（案例收集器）

目標：從現有審計與隔離系統收集候補威脅案例，作為規則學習原料。

主要工作：
- 唯讀開啟 `audit.log`，解析 timestamp/tool_name/risk_level/disposition/content_sha256/reason。
- 唯讀讀取 `quarantine/` 目錄中繼資料（透過 QuarantineManager.list_quarantined()，不取得原始內容明文）。
- 同步 Hermes HITL 決策（127.0.0.1:8765 /api/pending, /api/approve/{id}, /api/deny/{id}）。
- 將候補案例正規化為 JSONL，寫入學習暫存區（不寫入 audit.log）。
- 內容僅以 SHA-256 雜湊代表；對單一來源提交頻率進行限制。

驗收標準：
- 能夠讀取 audit.log 與 quarantine 中繼資料而不報錯。
- 輸出案例欄位完整（case_id/source/tool_name/risk_level/disposition/content_sha256/reason/timestamp/trust_level）。
- 不儲存任何內容明文。

---

### 步驟 2：Threat Analyzer（威脅分析器）

目標：對候補案例進行模式分析與相似度叢集，產出候補規則建議。

主要工作：
- 僅讀取 Case Collector 輸出（唯讀）。
- 分析重複出現的風險模式（regex 樣態或關鍵字），參考現有 Semantic Guard 規則結構（不修改 semantic_guard.py）。
- 評估每個建議規則的信心分（0~1）與預期誤報率。
- 將建議寫入 Adaptive Rules Database staging 區（status=proposed）。

驗收標準：
- 產出候補規則包含 rule_id/建議樣態/建議風險等級/信心分/證據案例 ID/建議來源/建議時間。
- 分析過程不接觸原始內容明文。
- 異常高頻案例標記為需人工複查（trust_level 降低）。

---

### 步驟 3：Rule Generator（規則產生器）

目標：將候補規則建議轉換為與 semantic_guard.py 相容的規則定義格式，不寫入該檔。

主要工作：
- 將 Threat Analyzer 建議轉為 JSON 序列化的正則表達式說明（re.compile(pattern, re.DOTALL) 相容結構）。
- 輸出規則定義檔：rule_id/rule_pattern/risk_level/metadata/version/status=proposed/created_at。
- 規則樣態本身先經過 re.compile 語法檢查，失敗則標記 invalid。

驗收標準：
- 規則定義格式與 semantic_guard.py 的 MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS 結構相容。
- 不寫入 semantic_guard.py，僅寫入 Adaptive Rules Database staging 區。

---

### 步驟 4：Rule Validator（規則驗證器）

目標：對待入庫規則執行安全測試，fail-closed，通過者才能提交人工核准。

主要工作：
- 在獨立程序（沙盒）中載入 semantic_guard.py scan()（唯讀 import）與候補規則。
- 使用既有安全測試樣本（results/stage5_security_validation ... results/stage9_1_gateway_integration，唯讀）作為回歸 corpus。
- 計算偵測率（攻擊樣本）、誤報率（正常樣本）、單筆掃描延遲（上限建議 < 5ms，防 ReDoS）。
- 任何攻擊樣本未偵測或正常樣本誤攔截超過閾值，直接拒絕。
- 輸出驗證報告寫入 Adaptive Rules Database 與 Learning Audit Logger。

驗收標準：
- fail-closed：驗證失敗一律拒絕，不誤入正式庫。
- 驗證報告完整（rule_id/validation_id/通過或拒絕/偵測率/誤報率/效能/失敗原因/時間）。

---

### 步驟 5：Human Approval（人工核准）

目標：人工審核通過驗證的規則，決定核准或拒絕。

主要工作：
- 複用既有 Hermes HITL HTTP 端點 (127.0.0.1:8765 /api/approve/{id}, /api/deny/{id})，或建立獨立管理介面。
- 審核人檢視驗證報告與候補規則，作出 approved/rejected 決定並填寫理由。
- 核准決議記錄：rule_id/decision/reviewer/review_timestamp/reason/條件。
- 核准後規則 status 從 proposed 變更為 approved，仍不自動載入防護層。

驗收標準：
- 所有核准/拒絕操作留下不可篡改稽核痕跡。
- 學習模組不得自動核准。

---

### 步驟 6：Adaptive Rules Database（自適應規則資料庫）

目標：版本化管理所有學習產出規則，支援回滾。

主要工作：
- 建立獨立規則庫檔案（與 semantic_guard.py 分離），欄位：rule_id/version/rule_pattern/risk_level/status/source_case_ids/validation_report_id/approver/created_at/activated_at/retired_at/rollback_reason。
- 支援狀態：proposed / approved / active / retired / rolled-back。
- 支援 Rollback：active -> retired，記錄 rollback_reason 與 rollback_at。
- 規則包匯出供管理端人工審閱後載入至防護層（不由學習模組自動寫入 semantic_guard.py）。

驗收標準：
- 每筆變更記錄版本號與前一版 hash（版本鏈）。
- 可執行回滾並記錄原因。
- 規則內容不含機密。

---

### 步驟 7：Learning Audit Logger（學習稽核日誌）

目標：記錄 Adaptive Threat Learning 全程活動，不可篡改，僅存雜湊。

主要工作：
- 獨立於現有 `audit.log`，寫入獨立 JSONL 檔案（避免混淆）。
- 記錄各模組事件：案例收集、分析、規則產生、驗證、核准、啟用、退役、回滾。
- 欄位：timestamp/module/action/rule_id或case_id/disposition/content_sha256/reason/previous_hash（鏈結）。
- 採 SHA-256 鏈結防止日誌竄改。

驗收標準：
- 日誌不可篡改（鏈結驗證通過）。
- 不記錄任何內容明文或機密。

---

## 4. 里程碑與驗收

| 里程碑 | 產出 | 驗收方式 |
|---|---|---|
| M1 Case Collector | 學習暫存區候補案例 JSONL | 唯讀讀取測試、無明文儲存 |
| M2 Threat Analyzer | 候補規則建議（staging） | 信心分與證據完整 |
| M3 Rule Generator | 規則定義檔（staging） | re.compile 語法檢查通過、未寫入 semantic_guard.py |
| M4 Rule Validator | 驗證報告 | fail-closed 拒絕失敗規則、偵測/誤報/效能指標 |
| M5 Human Approval | 核准決議記錄 | 人工簽核留痕、未自動核准 |
| M6 Adaptive Rules Database | 版本化規則庫 | 版本鏈驗證、回滾測試通過 |
| M7 Learning Audit Logger | 學習稽核日誌 | 鏈結驗證通過、無明文 |

---

## 5. 風險與緩衝措施

| 風險 | 緩衝措施 |
|---|---|
| 惡意輸入污染學習資料 | Case Collector 頻率限制、trust_level、內容僅存 SHA-256、異常案例降級人工複查 |
| 規則誤攔截正常內容 | Rule Validator 誤報率閾值拒絕、Human Approval 人工複查 |
| ReDoS 效能攻擊 | RuleValidator 單筆掃描延遲上限（< 5ms）、正則表達式複雜度檢查 |
| 規則竄改或誤載入 | Adaptive Rules Database 版本鏈、Rollback、管理端人工載入（不自動寫入 semantic_guard.py） |
| 既有 Stage 5-9.1 結果被覆蓋 | 所有 Stage 10 輸出寫入 results/stage10_*/，既有結果唯讀 |

---

## 6. 本階段限制（已遵守，並將持續遵守）

- 不進行 A/B 實驗。
- 不修改正式防護程式（semantic_guard.py / proxy_stdio.py / hmac_integrity.py / audit_logger.py / ingestion/* 均唯讀）。
- 不啟用任何新規則。
- 不覆蓋舊測試資料（results/stage5_* ~ results/stage9_1_* 完整保留）。

---

## 7. 下一步（Stage 10.2 建議）

進入 Stage 10.2 時，依上述七步順序實作，並由管理端人工審閱 approved 規則後，決定是否載入至防護層。載入動作由管理端執行，不由學習模組自動完成。
