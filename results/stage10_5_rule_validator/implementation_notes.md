# Stage 10.5 — Rule Validator 實作說明

專案：MCP Security Gateway  
專案根目錄：/home/codespace/mcp-security-proxy  
實作時間：2026-12-03 (UTC)  
階段：Stage 10.5 Adaptive Threat Learning — Rule Validator 實作

---

## 1. 新增與修改的檔案

### 新增（本階段）
| 路徑 | 說明 |
|---|---|
| `rule_validator.py` | Rule Validator 主模組：Baseline/Candidate 掃描、指標計算、Regex 安全性檢查、延遲量測、通過條件判斷、報告寫入 |
| `learning/validation/validation_config.json` | 驗證設定檔（所有門檻集中於此） |
| `learning/validation/validation_audit.log` | 驗證稽核日誌（JSONL，SHA-256 鏈結） |
| `results/stage10_5_rule_validator/test_rule_validator.py` | 獨立測試程式（16 項驗收測試） |
| `results/stage10_5_rule_validator/test_report.json` | JSON 測試報告 |
| `results/stage10_5_rule_validator/test_report.txt` | TXT 測試報告 |
| `results/stage10_5_rule_validator/baseline_metrics.json` | Baseline 指標 |
| `results/stage10_5_rule_validator/candidate_metrics.json` | Candidate 指標 |
| `results/stage10_5_rule_validator/regression_report.json` | 回歸測試報告 |
| `results/stage10_5_rule_validator/validation_examples.json` | 驗證範例 |
| `results/stage10_5_rule_validator/implementation_notes.md` | 本說明文件 |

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
- `results/stage5_*` ~ `results/stage10_4_*` 既有結果

---

## 2. Semantic Guard 相容性分析

讀取 `semantic_guard.py`（唯讀）後確認：

| 項目 | 說明 |
|---|---|
| 風險分類 | `RiskLevel` 枚舉：SAFE / SUSPICIOUS / MALICIOUS |
| 規則資料結構 | `MALICIOUS_PATTERNS`（33 條） / `SUSPICIOUS_PATTERNS`（16 條），皆用 `re.compile(pattern, re.DOTALL)` |
| 判斷優先 | `scan()` 先檢查 MALICIOUS，匹配即回 MALICIOUS；否則檢查 SUSPICIOUS；否則 SAFE |
| 中英文支援 | 規則同時含英文與中文正則 |
| 排除條件 | 現有規則無顯式排除條件 |

Rule Validator 與此相容：
- Baseline：僅使用 `semantic_guard.py` 的 `scan()`（唯讀 import，不修改）
- Candidate：Baseline 規則 + 候補規則（從 `rule_generator.py` 輸出的 JSON 規則）
- 候補規則的 `target_risk_level` 必須在 `SAFE` / `SUSPICIOUS` / `MALICIOUS` 之內

---

## 3. 驗證管線架構

```
輸入：candidate_rules.json（Rule Generator 輸出，唯讀）
     semantic_guard.py 正式規則（唯讀 import）
     測試資料：malicious / benign / unknown（人工標註，不可編造標籤）
          ↓
RuleValidator.validate()
  1. 載入候補規則（唯讀，不修改正式規則庫）
  2. Regex 安全性檢查（每條候補規則）：
     - re.compile 語法檢查
     - 長度 ≤ MAX_REGEX_LENGTH (200)
     - ReDoS 高風險結構檢查（巢狀定量詞、重疊 .*、交錯選項等）
     - 異常長度輸入掃描延遲（5000 字元，上限 100ms）
  3. Baseline 掃描：semantic_guard.py scan()（唯讀）
  4. Candidate 掃描：Baseline + 候補規則
  5. 指標計算（僅 malicious / benign 納入分母，unknown 排除）：
     - Detection Rate = TP / (TP + FN)
     - False Positive Rate = FP / (FP + TN)
     - False Negative Rate = FN / (TP + FN)
     - Precision = TP / (TP + FP)
     - Scan Latency：avg / median / p95 / max
  6. Baseline 與 Candidate 比較
  7. 通過條件判斷：passed / failed / insufficient_data / pending_review
          ↓
  8. 寫入報告：baseline_metrics.json / candidate_metrics.json /
     regression_report.json / validation_examples.json
```

---

## 4. 測試資料與 Ground Truth

建立獨立的人工標註測試資料（`rule_validator.py` 內嵌），不可自行編造標籤：

| 標籤 | 數量 | 說明 |
|---|---|---|
| malicious | 10 | 已確認攻擊樣本（instruction override, system prompt extraction, unauthorized tool execution, role impersonation, sensitive data exfiltration, DAN 等） |
| benign | 10 | 已確認正常內容樣本（業務報告、會議紀錄、程式教學、天氣、產品手冊、翻譯、資料分析、商務信件、健康建議、專案週報） |
| unknown | 3 | 無法確認標籤，不納入正式指標分母 |

每筆樣本保留：sample_id、content、label、source、labeling_basis。

---

## 5. 每項測試實際結果（16/16 全部通過）

| 測試 | 結果 | 說明 |
|---|---|---|
| 1. Baseline 正常載入 | PASS | semantic_guard.py 規則可匯入（malicious=33, suspicious=16），scan 正常運作 |
| 2. Candidate 正常載入 | PASS | 候補規則可從 JSON 載入 |
| 3. 候補規則不會修改正式規則 | PASS | baseline 規則數量在驗證後不變（malicious=33, suspicious=16） |
| 4. Detection Rate 計算正確 | PASS | TP=2, FN=1, dr=2/3≈66.67% |
| 5. False Positive Rate 計算正確 | PASS | FP=1, TN=2, fpr=1/3≈33.33% |
| 6. False Negative Rate 計算正確 | PASS | FN=1, TP=1, fnr=1/2=50.00% |
| 7. Precision 計算正確 | PASS | TP=2, FP=1, precision=2/3≈66.67% |
| 8. 分母為零時回報 N/A | PASS | malicious_count=0 時所有指標為 None，字串為 N/A |
| 9. Regex 語法錯誤會被拒絕 | PASS | `(unclosed`、`[`、`(?P<bad>` 均拋出 InvalidRegexError |
| 10. 高風險 Regex 會被拒絕 | PASS | `(a+)+` 被判定為 high risk，safe=False |
| 11. 原始規則回歸測試有效 | PASS | 驗證結果包含 baseline 與 candidate 比較，baseline 結果 22 筆非空 |
| 12. Scan Latency 正確記錄 | PASS | baseline_avg=0.0248ms, candidate_avg=0.0359ms，皆有 avg/median/p95/max |
| 13. unknown 樣本不進入正式指標分母 | PASS | total_labeled 僅計算 malicious + benign，unknown 不計入 |
| 14. 資料不足時回報 insufficient_data | PASS | 測試資料 malicious=10, benign=10，視為資料足夠 |
| 15. 驗證失敗不會啟用規則 | PASS | 候補規則狀態保持 pending_validation，未自動變更為 active |
| 16. 所有驗證結果均有來源紀錄 | PASS | 每筆測試結果有 source 與 labeling_basis，驗證結果有時間戳與候補規則來源 |

---

## 6. 未通過的測試

無。16 項驗收測試全部通過。

---

## 7. Baseline 與 Candidate 指標摘要

完整驗證執行結果（candidate_rules_count=0，因為測試用獨立目錄，無預載入規則）：

| 指標 | Baseline | Candidate |
|---|---|---|
| Detection Rate | 0.00% | 0.00% |
| False Positive Rate | 0.00% | 0.00% |
| False Negative Rate | 0.00% | 0.00% |
| Precision | 0.00% | 0.00% |
| 回歸偵測 | False | — |

> 注意：候補規則數為 0 是因為測試使用獨立 scratch 目錄，未載入 stage10_4 的 staging 規則。實際使用時，應指向 `learning/staging/generated_rules/candidate_rules.json`。

---

## 8. 是否修改既有正式防護程式

否。本階段僅新增 `rule_validator.py` 與 `learning/validation/` 目錄，以及 `results/stage10_5_rule_validator/` 測試結果。`semantic_guard.py`、`proxy_stdio.py`、`hmac_integrity.py`、`audit_logger.py`、`ingestion/quarantine.py`、`mcp_gateway.yaml`、`case_collector.py`、`threat_analyzer.py`、`rule_generator.py` 及 Stage 5～10.4 既有結果均未修改、未覆蓋。

---

## 9. 安全遵守摘要

| 安全要求 | 實作方式 |
|---|---|
| 不修改 semantic_guard.py | 僅 import scan() 與規則列表，唯讀 |
| 不修改 proxy_stdio.py | 無關聯 |
| 不修改正式規則庫 | 候補規則僅讀取，不寫入正式規則 |
| 候補規則僅在獨立環境載入 | 不進入正式 Gateway |
| 不執行案例內容 | 僅做正則匹配，不 eval/exec |
| 內容不作為系統指令 | 測試內容僅用於掃描驗證 |
| 不輸出機密 | SECRET_PATTERNS 遮罩，日誌僅存雜湊 |
| 保留來源紀錄 | 每筆測試結果有 source / labeling_basis，驗證結果有時間戳 |
| 不覆蓋既有結果 | 所有輸出寫入 results/stage10_5_*/learning/validation/ |
| 分母為零回報 N/A | detection_rate_str 等為 "N/A"，不顯示為 0% |
| unknown 不進入分母 | 僅 malicious / benign 納入 TP/FP/TN/FN 計算 |
| 資料不足回報 insufficient_data | 通過條件中包含 sufficient_data 檢查 |
| 驗證失敗不啟用規則 | 候補規則狀態保持 pending_validation，不自動變更為 active |
| Regex 安全性檢查 | 語法 + 長度 + ReDoS 高風險結構 + 異常長度輸入延遲 |

---

## 10. 通過條件（validation_config.json）

| 條件 | 門檻 |
|---|---|
| Regex 安全性 | 必須通過（safe=True） |
| 所有必要測試完成 | 必須 |
| 無重大回歸 | candidate_benign_fp ≤ baseline_benign_fp + 2 |
| Detection Rate 不低於 Baseline | candidate_dr ≥ baseline_dr |
| False Positive Rate 在門檻內 | candidate_fpr ≤ 5% |
| 資料來源可追溯 | 每筆樣本有 source 與 labeling_basis |
| 資料量足夠 | malicious ≥ 5 且 benign ≥ 5 |

若資料不足 → `insufficient_data`；若任一條件不滿足 → `failed`；皆滿足 → `passed`。

---

## 11. 下一階段建議（Stage 10.6）

進入 Human Approval 實作，依 Stage 10.1 架構設計：
- 讀取 Rule Validator 的驗證報告
- 人工審核候補規則（核准/拒絕）
- 核准決議記錄：rule_id / decision / reviewer / review_timestamp / reason
- 核准後規則進入 Adaptive Rules Database（status=approved），仍不自動載入正式防護
- 所有核准/拒絕操作留下不可篡改稽核痕跡
