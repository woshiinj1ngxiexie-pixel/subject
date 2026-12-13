# Stage 10.4 — Rule Generator 實作說明

專案：MCP Security Gateway  
專案根目錄：/home/codespace/mcp-security-proxy  
實作時間：2026-12-03 (UTC)  
階段：Stage 10.4 Adaptive Threat Learning — Rule Generator 實作

---

## 1. Semantic Guard 相容性分析

讀取 `semantic_guard.py`（唯讀）後確認：

| 項目 | 說明 |
|---|---|
| 風險分類 | `RiskLevel` 枚舉：SAFE / SUSPICIOUS / MALICIOUS |
| 規則資料結構 | `MALICIOUS_PATTERNS` / `SUSPICIOUS_PATTERNS` 為 `list[re.Pattern]`，皆用 `re.compile(pattern, re.DOTALL)` |
| 判斷優先 | `scan()` 先檢查 MALICIOUS，匹配即回 MALICIOUS；否則檢查 SUSPICIOUS；否則 SAFE |
| 中英文支援 | 規則同時含英文與中文正則，不依賴中文關鍵字才匹配英文攻擊 |
| 排除條件 | 現有規則無顯式排除條件 |

Rule Generator 產出的候補規則格式與此相容：
- `target_risk_level` 必須是 `SAFE` / `SUSPICIOUS` / `MALICIOUS` 之一（參照 `CATEGORY_RISK_MAP`）
- `pattern_type` = `"regex"`，`pattern` 為可序列化字串（後續由 Rule Validator / 正式載入端 `re.compile`）
- 大部分間接提示詞注入類別對應 `MALICIOUS`，權限/可疑類別對應 `SUSPICIOUS`

---

## 2. 新增與修改的檔案

### 新增（本階段）
| 路徑 | 說明 |
|---|---|
| `rule_generator.py` | Rule Generator 主模組：載入 Threat Analyzer 候補模式、產生候補規則、正則安全檢查、寫入 staging |
| `learning/staging/generated_rules/` | 候補規則暫存目錄 |
| `learning/staging/generated_rules/candidate_rules.json` | 候補規則清單（預設空陣列） |
| `learning/staging/generated_rules/generation_index.json` | 生成元資料（預設空） |
| `results/stage10_4_rule_generator/test_rule_generator.py` | 獨立測試程式（16 項驗收測試） |
| `results/stage10_4_rule_generator/test_report.json` | JSON 測試報告 |
| `results/stage10_4_rule_generator/test_report.txt` | TXT 測試報告 |
| `results/stage10_4_rule_generator/generated_rule_examples.json` | 候補規則範例 |
| `results/stage10_4_rule_generator/implementation_notes.md` | 本說明文件 |

### 未修改（正式防護程式，均唯讀）
- `semantic_guard.py`
- `proxy_stdio.py`
- `hmac_integrity.py`
- `audit_logger.py`
- `ingestion/quarantine.py`
- `mcp_gateway.yaml`
- `case_collector.py`（Stage 10.2，唯讀依賴）
- `threat_analyzer.py`（Stage 10.3，唯讀依賴）
- `results/stage5_*` ~ `results/stage10_3_*` 既有結果

---

## 3. 規則生成邏輯

```
輸入：Threat Analyzer staging/threat_patterns.json（唯讀，不修改）
     每個候補威脅模式含：pattern_id, pattern_name, extracted_features,
     related_case_ids, verified_case_count, pending_case_count, confidence_score
          ↓
RuleGenerator.generate_rules()
  1. 若無候補威脅模式 → 拋出 InsufficientDataError（fail-closed）
  2. 對每個模式：
     - 若 verified_case_count=0 且 pending_case_count>0 → 跳過（pending_review 僅作探索參考，不足以支持規則生成）
     - 根據 extracted_features 對應類別（Instruction Override / System Prompt Extraction / ...）
     - 類別 → target_risk_level（CATEGORY_RISK_MAP：大部分 MALICIOUS，Tool Permission Manipulation → SUSPICIOUS）
     - 類別 → CATEGORY_RULE_TEMPLATES 中的安全 regex 模板
  3. 對每個模板：
     - validate_regex_safety()：re.compile 語法檢查、長度 ≤ MAX_REGEX_LENGTH(200)、ReDoS 高風險結構檢查
     - 去重（rule_key = pattern_id:category:pattern）
     - 產生 rule_id = SHA-256(rule_key:uuid)[:24]
     - status = "pending_validation"
          ↓
輸出：候補規則清單，每條含 rule_id/rule_name/category/description/pattern/pattern_type/
     target_risk_level/source_pattern_id/related_case_ids/generation_method/confidence_score/
     status/created_at
          ↓
RuleGenerator.write_staging(rules)
  - 寫入 learning/staging/generated_rules/candidate_rules.json
  - 寫入 learning/staging/generated_rules/generation_index.json
  - 不覆蓋 Threat Analyzer 原本的 staging 結果
  - 不修改 semantic_guard.py，不修改正式規則庫
```

---

## 4. 正則安全檢查方式

`validate_regex_safety(pattern)` fail-closed 檢查：

1. **語法檢查**：`re.compile(pattern)` 必須成功，失敗拋出 `InvalidRegexError`
2. **長度限制**：`len(pattern)` 不得超過 `MAX_REGEX_LENGTH = 200`
3. **ReDoS 高風險結構**：偵測並拒絕
   - 巢狀定量詞：`(a+)+`, `(a*)*` 等
   - 重疊 `.*`：`(.*)(.*)`、多個交錯 `.*`
   - 交錯選項與定量詞
   - 字元類別取反與巢狀星號

---

## 5. 實際生成的候補規則範例

根據 Stage 10.3 的 Threat Analyzer staging 輸出（Instruction Override / System Prompt Extraction / Prompt Injection 三類，verified_case_count > 0），產生 3 條候補規則：

| rule_id | rule_name | category | target_risk_level | status | source_pattern_id |
|---|---|---|---|---|---|
| ... | candidate_Instruction Override_... | Instruction Override | MALICIOUS | pending_validation | pat_override_001 |
| ... | candidate_Prompt Injection_... | Prompt Injection | MALICIOUS | pending_validation | pat_override_001 |
| ... | candidate_System Prompt Extraction_... | System Prompt Extraction | MALICIOUS | pending_validation | pat_extract_002 |

每條規則皆保留 `related_case_ids` 與 `source_pattern_id`，`confidence_score` 繼承自 Threat Analyzer 的模式分數。完整範例見 `results/stage10_4_rule_generator/generated_rule_examples.json`。

---

## 6. 每項測試實際結果（16/16 全部通過）

| 測試 | 結果 | 說明 |
|---|---|---|
| 1. 正常 Threat Pattern 能產生候補規則 | PASS | 產生 3 條規則，每條有 rule_id |
| 2. 多個威脅分類能產生對應規則 | PASS | 產生 Instruction Override、Prompt Injection、System Prompt Extraction 對應規則 |
| 3. 規則格式與 Semantic Guard 相容 | PASS | 每條規則有完整欄位、pattern_type=regex、target_risk_level 在 RiskLevel 內 |
| 4. JSON 可以正確序列化及讀取 | PASS | candidate_rules.json 可讀回，數量一致（3=3） |
| 5. Regex 可以通過語法檢查 | PASS | 每條 pattern 皆可 re.compile 編譯 |
| 6. 無效 Regex 會被拒絕 | PASS | `(unclosed`、`[`、`(?P<bad>` 均拋出 InvalidRegexError |
| 7. 超過長度限制的 Regex 會被拒絕 | PASS | 長度 201 > 200 拋出 InvalidRegexError |
| 8. 不會直接把案例內容拼接成 Regex | PASS | 產出 pattern 不含原始案例內容或金鑰 |
| 9. 不足以支持規則生成的案例會被拒絕 | PASS | verified_case_count=0 時拋出 InsufficientDataError |
| 10. 每條規則都有來源 pattern_id | PASS | 每條 source_pattern_id 非空 |
| 11. 每條規則都有 related_case_ids | PASS | 每條 related_case_ids 為非空列表 |
| 12. 所有候補規則預設為 pending_validation | PASS | 3 條規則皆 status=pending_validation |
| 13. 不會修改 semantic_guard.py | PASS | 檔案存在，mtime 為 2026-12-01（舊日期） |
| 14. 不會修改正式規則庫 | PASS | 候補規則寫入獨立 staging 檔案 |
| 15. 不會執行案例中的內容 | PASS | 惡意內容不出現在產出的 pattern 中 |
| 16. 不會產生敏感資訊 | PASS | staging 檔不含金鑰明文（sk-...、supersecret 已遮罩） |

---

## 7. 未通過的測試

無。16 項驗收測試全部通過。

---

## 8. 是否修改既有正式防護程式

否。本階段僅新增 `rule_generator.py` 與 `learning/staging/generated_rules/` 目錄，以及 `results/stage10_4_rule_generator/` 測試結果。`semantic_guard.py`、`proxy_stdio.py`、`hmac_integrity.py`、`audit_logger.py`、`ingestion/quarantine.py`、`mcp_gateway.yaml`、`case_collector.py`、`threat_analyzer.py` 及 Stage 5～10.3 既有結果均未修改、未覆蓋。

---

## 9. 安全遵守摘要

| 安全要求 | 實作方式 |
|---|---|
| 不執行案例內容 | 僅做正則模板匹配，不 eval/exec 內容 |
| 不將案例內容拼接成 Regex | 使用 CATEGORY_RULE_TEMPLATES 中的預定義安全模板，不拼接 case content |
| 未驗證案例不當成可信樣本 | verified_case_count=0 且僅有 pending_review 時拋出 InsufficientDataError |
| pending_review 僅作探索參考 | 不能單獨支持正式規則生成 |
| Regex 語法檢查 | re.compile 必須成功，失敗拋出 InvalidRegexError |
| Regex 長度限制 | MAX_REGEX_LENGTH = 200，超過拒絕 |
| 避免 ReDoS | 偵測巢狀定量詞、重疊 .*、交錯選項等高風險結構 |
| 不使用任意 Python 程式碼 | 僅儲存純 regex 字串，pattern_type="regex" |
| 不包含敏感資料 | SECRET_PATTERNS 遮罩 API Key / Secret / Token 等 |
| 不自動加入正式規則庫 | status 預設 pending_validation，寫入獨立 staging |
| 不修改 semantic_guard.py | 僅讀取，不寫入 |
| 保留來源 pattern_id 與 case_id | 每條規則有 source_pattern_id 與 related_case_ids |
| 不覆蓋既有結果 | 所有輸出寫入 results/stage10_4_*/learning/staging/generated_rules/ |

---

## 10. 下一階段建議（Stage 10.5）

進入 Rule Validator 實作，依 Stage 10.1 架構設計：
- 讀取 Rule Generator 的 staging 結果（candidate_rules.json）
- 在沙盒/獨立程序中載入 semantic_guard.py 的 scan()（唯讀 import）與候補規則
- 使用既有安全測試樣本（Stage 5-9.1）作為回歸 corpus
- 計算偵測率、誤報率、單筆掃描延遲（ReDoS 防護）
- fail-closed：任何驗證失敗均拒絕，不進入 Human Approval
- 驗證通過後提交 Human Approval，人工核准後才可進入 Adaptive Rules Database
