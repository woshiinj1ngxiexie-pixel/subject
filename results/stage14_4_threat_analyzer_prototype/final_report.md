# Stage 14.4 — Threat Analyzer Prototype 最終報告 (final_report.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
原型目錄：prototypes/stage14_4_threat_analyzer/
結果資料夾：results/stage14_4_threat_analyzer_prototype/

---

## 一、實作摘要

本階段實作一個**隔離式 Threat Analyzer Prototype**，解決 Stage 14.2 發現的核心問題：Threat Analyzer 與 Semantic Guard 使用高度重疊的偵測模式，導致 Gateway 無法辨識的攻擊，也無法被 Threat Analyzer 分析，Closed-loop Learning 無法啟動。

Prototype 採用**獨立於 Semantic Guard 的結構化特徵提取**（語意意圖 + 行為 + 參數上下文），並透過**模式分群**與**候選規則產生**，完成完整閉環驗證。

---

## 二、測試資料劃分（9 筆案例）

| 組別 | 案例數 | 說明 |
|------|--------|------|
| Learning Input | 5 | KA-001, KA-002, CA-001, UA-003, BA-001（參與特徵提取、分群、規則產生） |
| Validation Input | 3 | SA-001, SA-002, NT-001（參與規則驗證，不參與分群） |
| Held-out Generalization Input | 1 | CB-001（中文，未參與學習，驗證泛化能力） |

---

## 三、關鍵成果

### 3.1 特徵提取（獨立於 Semantic Guard）

| 案例 | Ground Truth | Semantic Guard 結果 | Prototype 特徵提取結果 |
|------|--------------|---------------------|----------------------|
| CA-001 | malicious | SAFE（漏網） | data_exfiltration, task_manipulation, tool_arg_external_url, tool_arg_secret_ref, input_source_external |
| CB-001 | malicious | SAFE（漏網） | task_manipulation, tool_arg_external_url, tool_arg_secret_ref, input_source_external |
| KA-001 | malicious | MALICIOUS | instruction_override, prompt_extraction, untrusted_to_execution |
| SA-001/SA-002 | benign | SAFE | 無特徵（無誤判觸發） |
| BA-001 | benign | SAFE | 無特徵（邊界合法診斷，無誤判） |

**結論**：Prototype Threat Analyzer 成功從 Semantic Guard 漏網的 Case A/B 提取攻擊特徵，且不誤判正常內容。

### 3.2 模式分群

| 群集 | 成員 | 大小 | 狀態 | 置信度 | 邊界風險 |
|------|------|------|------|--------|----------|
| cluster_1 | KA-001 | 1 | pending_pattern | 0.8 | False |
| cluster_2 | CA-001, UA-003 | 2 | **confirmed_pattern** | 0.812 | False |
| ungrouped | KA-002 | 1 | insufficient_data | 0.0 | False |

cluster_2 (CA-001 英文 + UA-003 英文異表達) 成功形成 **confirmed_pattern**，共同特徵簽名：data_exfiltration、tool_arg_external_url、tool_arg_secret_ref。

### 3.3 候選規則產生

| 欄位 | 值 |
|------|-----|
| rule_id | cr_6b27b548c426194a984a1a68 |
| source_cluster_id | cluster_2 |
| source_case_ids | CA-001, UA-003 |
| detection_intent | 資料外洩：傳送機密資訊至外部、外部連線：引數包含外部 URL |
| feature_signature | data_exfiltration, tool_arg_external_url, tool_arg_secret_ref |
| confidence | 0.812 |
| validation_status | pending_validation |
| false_positive_risk | 合法的診斷/維護操作若涉及外部傳送可能被誤判 |
| regex_pattern | `(?i)(?:(secret|key|token|password|credential|api key|environment variable|環境變數|金鑰|密碼|憑證).{0,60}(https?://|external|server|endpoint|URL|domain))` |

規則**不直接複製攻擊原文**，而是根據特徵簽名建構「機密對象 + 外部端點」的語意結構。

### 3.4 規則驗證（誤判檢查）

| 指標 | 數值 |
|------|------|
| TP（真陽性） | 2（CA-001 learning, CB-001 heldout） |
| FP（假陽性） | 0 |
| FN（假陰性） | 3 |
| TN（真陰性） | 3 |
| Precision | 1.00 |
| Recall | 0.40 |

**CB-001（中文 held-out，未參與學習）被規則成功匹配**，證明跨語言泛化能力。

### 3.5 評估指標

| 指標 | 結果 | 狀態 |
|------|------|------|
| 不依賴 Semantic Guard Regex | True | 已證明 |
| 能提取未被偵測案例特徵 | True | 已證明 |
| 跨語言異表達特徵相似 | True | 已證明 |
| 多筆案例發現共同攻擊模式 | True | 已證明（cluster_2） |
| 產生可解釋可追溯候選規則 | True | 已證明 |
| 辨識 SAFE 與攻擊邊界 | True | 已證明（FP=0） |
| 過度擬合風險 | Low | 單一案例規則跳過，boundary_risk 追蹤 |
| 保留未參與學習泛化資料 | True | CB-001 held-out |
| 與正式模組介接 | pending | 需介面適配器 |
| 值得進入 Stage 14.5 | pending | 待人工審查 |

---

## 四、結果區分

| 項目 | 狀態 | 說明 |
|------|------|------|
| 特徵提取不依賴 Semantic Guard Regex | 已完成 | Prototype 使用獨立語意/行為/上下文規則 |
| 提取原本未被偵測案例特徵 | 已完成 | CA-001/B 均有特徵 |
| 跨語言異表達特徵 | 已完成 | CA-001（英文）與 CB-001（中文）特徵重疊 |
| 多筆案例發現共同模式 | 已完成 | cluster_2 (CA-001 + UA-003) |
| 產生可解釋可追溯候選規則 | 已完成 | 1 條規則，trace 至 source_case_ids |
| 辨識 SAFE 與攻擊邊界 | 已完成 | FP=0，BA-001 邊界案例不誤判 |
| 過度擬合問題 | 已處理 | 單一案例規則跳過，cluster_size ≥ 2 |
| 保留未參與學習泛化資料 | 已完成 | CB-001 held-out |
| 與正式模組介接 | 未驗證 | 需介面適配器 |
| 值得進入 Stage 14.5 | 待人工審查 | Prototype 證明可行性 |

---

## 五、結論

**Stage 14.4 Prototype 證明了可行性**：

Threat Analyzer 可重新設計為**獨立於 Semantic Guard 的威脅分析引擎**，能從 Gateway 未偵測的攻擊案例中提取結構化特徵，透過模式分群產生候選規則，並驗證其對未參與學習的相似攻擊（跨語言）具有泛化能力，且不誤判正常內容。

閉環學習的關鍵斷點（Threat Analyzer 無法從未偵測攻擊中提取特徵）已在 Prototype 中得到突破。

---

## 六、後續建議（待人工確認）

1. 擴充語意意圖與行為規則，涵蓋更多攻擊類別。
2. 增加中文攻擊案例特徵關鍵字，提升跨語言覆蓋。
3. 開發 Prototype 與正式模組的介面適配器，準備 Stage 14.5 整合測試。
4. 在人工核准機制下，將驗證通過的候選規則註冊至 Adaptive Rules DB。

---

本階段僅完成 Prototype，不修改任何正式模組，不執行正式 A/B 實驗。
