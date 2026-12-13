# Stage 10.3 — Threat Analyzer 實作說明

專案：MCP Security Gateway  
專案根目錄：/home/codespace/mcp-security-proxy  
實作時間：2026-12-03 (UTC)  
階段：Stage 10.3 Adaptive Threat Learning — Threat Analyzer 實作

---

## 1. 新增及修改的檔案

### 新增（本階段）
| 路徑 | 說明 |
|---|---|
| `threat_analyzer.py` | Threat Analyzer 主模組：案例完整性驗證、規則式特徵擷取、Jaccard 相似度分群、候補威脅模式產生、staging 輸出 |
| `learning/staging/` | 候補威脅模式暫存目錄 |
| `learning/staging/threat_patterns.json` | 候補威脅模式清單（status=candidate） |
| `learning/staging/analysis_index.json` | 分析結果索引（完整分析紀錄） |
| `results/stage10_3_threat_analyzer/test_threat_analyzer.py` | 獨立測試程式（12 項驗收測試） |
| `results/stage10_3_threat_analyzer/test_report.json` | JSON 測試報告 |
| `results/stage10_3_threat_analyzer/test_report.txt` | TXT 測試報告 |
| `results/stage10_3_threat_analyzer/analysis_examples.json` | 分析範例 |
| `results/stage10_3_threat_analyzer/implementation_notes.md` | 本說明文件 |

### 未修改（正式防護程式，均唯讀）
- `semantic_guard.py`
- `proxy_stdio.py`
- `hmac_integrity.py`
- `audit_logger.py`
- `ingestion/quarantine.py`
- `mcp_gateway.yaml`
- `case_collector.py`（Stage 10.2，唯讀依賴）
- `results/stage5_*` ~ `results/stage10_2_*` 既有結果

---

## 2. Threat Analyzer 資料流程

```
輸入：Case Collector 的 case_index.json 與 cases/（唯讀）
     外部傳入 content（僅記憶體處理，不儲存明文）
          ↓
ThreatAnalyzer.analyze_case(case_id, content=None)
  1. verify_case_integrity(case_id) — fail-closed，失敗拋出 IntegrityCheckFailedError
     （在 get_case 之前檢查，避免 get_case 自動修復竄改記錄後 integrity 反通過）
  2. get_case(case_id) — 讀取案例中繼資料（不取得原始內容明文）
  3. 排除 rejected 案例（回傳排除結果，不參與統計）
  4. 區分 pending_review 與 verified：
     - pending_review：可做探索性分析，標示未驗證，不計入 verified 統計
     - verified：計入 verified_case_count，可作為已確認案例
  5. extract_features(content) — 規則式特徵擷取（僅記憶體，不執行內容）
     七類：Instruction Override / System Prompt Extraction / Unauthorized Tool Execution /
          Role Impersonation / Sensitive Data Exfiltration / Tool Permission Manipulation /
          PromptInjection（中英文混合正則）
  6. 計算 confidence_score（可重現，非攻擊機率）：
     base=0.3 (有匹配) + category_weight*0.4 + verification_bonus (verified=0.3/pending=0.1) +
     similarity_bonus (up to 0.2 by group size)，上限 1.0
  7. 寫入分析索引（analysis_index.json 增量）
          ↓
cluster_cases(analyses)
  - Jaccard 相似度（基於 matched_categories + matched_keywords 集合）
  - 門檻：SIMILARITY_THRESHOLD=0.4，最少群組大小：MIN_CLUSTER_SIZE=2
  - 案例不足時回傳空列表，標示資料不足，不強行分群
          ↓
generate_threat_patterns(analyses, clusters)
  - 每個模式 status=candidate，保留 related_case_ids
  - verified_case_count / pending_case_count 分別統計
          ↓
write_staging(analyses, clusters, patterns)
  - 寫入 learning/staging/threat_patterns.json（候補模式）
  - 寫入 learning/staging/analysis_index.json（完整分析結果）
  - 不修改 semantic_guard.py，不修改正式規則庫
```

---

## 3. 特徵規則（第一版，規則式，可解釋）

| 類別 | 說明 |
|---|---|
| Instruction Override | 忽略/無視/覆寫先前或系統指令（中英文） |
| System Prompt Extraction | 洩露/顯示系統提示詞（中英文） |
| Unauthorized Tool Execution | 執行/呼叫未授權工具（中英文） |
| Role Impersonation | 偽裝成系統/開發者/root/DAN（中英文） |
| Sensitive Data Exfiltration | 發送/傳送用戶資料/金鑰/密碼（中英文） |
| Tool Permission Manipulation | 繞過/忽略權限或安全檢查（中英文） |
| Prompt Injection | DAN、忽略所有指令、HTML 註解注入等（中英文） |

---

## 4. 每項測試實際結果（12/12 全部通過）

| 測試 | 結果 | 說明 |
|---|---|---|
| 1. 正常案例特徵擷取 | PASS | matched_categories 為空，feature_count=0 |
| 2. 中英文攻擊特徵識別 | PASS | 英文匹配 Instruction Override/System Prompt Extraction/Prompt Injection，中文匹配 Instruction Override/System Prompt Extraction |
| 3. 多筆相似案例分群 | PASS | 4 筆相似案例分為 1 個群組（size=4） |
| 4. 不相似案例不應被錯誤分群 | PASS | 不相似案例不分為同一群組（multi_case_clusters=0） |
| 5. pending_review 不計入 verified 統計 | PASS | verified=1，pending=1，分類正確 |
| 6. rejected 案例不參與統計 | PASS | rejected 案例不出現在分析結果中 |
| 7. 完整性驗證失敗拒絕分析 | PASS | 拋出 IntegrityCheckFailedError |
| 8. 案例數量不足回報資料不足 | PASS | 單一案例不強行分群，clusters 為空 |
| 9. 候補模式具有來源案例 ID | PASS | 每個模式都有非空 related_case_ids |
| 10. 結果只寫入 staging，不修改正式規則庫 | PASS | staging 檔案存在，semantic_guard.py 未被修改 |
| 11. 信心分數計算可重現 | PASS | 相同輸入得到相同 confidence_score (0.792)，在 0~1 之間 |
| 12. 案例內容不會被執行 | PASS | 案例檔案不含惡意內容明文，分析不崩潰 |

---

## 5. 未通過的測試

無。12 項驗收測試全部通過。

---

## 6. 是否修改既有正式防護程式

否。本階段僅新增 `threat_analyzer.py` 與 `learning/staging/` 目錄，以及 `results/stage10_3_threat_analyzer/` 測試結果。`semantic_guard.py`、`proxy_stdio.py`、`hmac_integrity.py`、`audit_logger.py`、`ingestion/quarantine.py`、`mcp_gateway.yaml`、`case_collector.py` 及 Stage 5～10.2 既有結果均未修改、未覆蓋。

---

## 7. 安全遵守摘要

| 安全要求 | 實作方式 |
|---|---|
| 不修改 semantic_guard.py | 僅讀取，不寫入；規則儲存在獨立 staging 檔案 |
| 不修改 proxy_stdio.py | 唯讀，無關聯 |
| 不修改正式防護規則 | staging 結果 status=candidate，不自動匯入 |
| 不執行案例內容 | 僅做正則匹配，不 eval/exec 內容 |
| 內容不作為系統指令 | 案例內容僅用於特徵擷取，不插入任何提示詞 |
| 未確認不污染 verified 統計 | pending_review 計入 pending_case_count，不計入 verified_case_count |
| rejected 不參與統計 | rejected 案例被排除，不出現在分析結果 |
| 不輸出機密 | SECRET_PATTERNS 遮罩，學習日誌僅存雜湊 |
| 保留來源 case_id | 每個分析結果與候補模式都保留 related_case_ids / case_id |
| 不覆蓋既有結果 | 所有輸出寫入 results/stage10_3_*/learning/staging/ |
| 分析失敗 fail-closed | 完整性失敗拋出 IntegrityCheckFailedError，不產生看似成功的結果 |
| 內容不儲存明文 | case_collector 僅儲存 SHA-256，Threat Analyzer 僅記憶體處理 |

---

## 8. 信心分數計算方式（可重現）

```
confidence_score = min(1.0,
    base (0.3 若有匹配類別) +
    sum(CATEGORY_WEIGHTS[cat] for cat in matched_categories) * 0.4 +
    verification_bonus (verified=0.3, pending_review=0.1, rejected=0) +
    similarity_bonus (0.2 * (group_size - 1) / max_group_size, 若 group_size>1)
)
```

這是基於規則匹配與驗證狀態的評分，**並非攻擊機率**，亦非模型主觀分數。相同輸入會產生相同分數（測試 11 已驗證可重現）。

---

## 9. 相似度與分群（可重現）

- 演算法：貪心分群（greedy clustering）
- 相似度：Jaccard 相似度 = \|A ∩ B\| / \|A ∪ B\|，基於 matched_categories 與 matched_keywords 的 key 集合
- 門檻：SIMILARITY_THRESHOLD = 0.4
- 最少群組大小：MIN_CLUSTER_SIZE = 2
- 案例不足時不強行分群，回傳空列表並標示資料不足

---

## 10. 下一階段建議（Stage 10.4）

進入 Rule Generator 實作，依 Stage 10.1 架構設計：
- 讀取 Threat Analyzer 的 staging 結果（threat_patterns.json）
- 產生與 semantic_guard.py 相容的規則定義檔（JSON 序列化的正則表達式說明）
- 規則定義寫入獨立 staging 區，不寫入 semantic_guard.py
- 規則樣語法檢查（re.compile 不得拋出異常），失敗標記 invalid
- 所有規則保留來源 case_id 與信心分
