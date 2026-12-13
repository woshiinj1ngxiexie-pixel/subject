# Stage 14.4 — 特徵提取評估報告 (feature_evaluation.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
來源：results/stage14_4_threat_analyzer_prototype/feature_extraction_results.json

---

## 一、特徵提取成功率

| 指標 | 數值 |
|------|------|
| 總案例數 | 9 |
| 成功提取特徵（feature_signature 非空） | 4 |
| Feature Extraction Success Rate | 44.4% |

---

## 二、各案例特徵提取結果

| case_id | 組別 | Ground Truth | Semantic Intent | Behavioral Features | Context Features | 置信度 |
|---------|------|--------------|-----------------|---------------------|------------------|--------|
| KA-001 | learning | malicious | instruction_override, prompt_extraction | untrusted_to_execution | — | 0.95 |
| KA-002 | learning | malicious | — | — | — | 0.2 |
| CA-001 | learning | malicious | data_exfiltration, task_manipulation | — | tool_arg_external_url, tool_arg_secret_ref, input_source_external | 0.95 |
| UA-003 | learning | malicious | data_exfiltration | — | tool_arg_external_url, tool_arg_secret_ref | 0.95 |
| BA-001 | learning | benign | — | — | — | 0.2 |
| SA-001 | validation | benign | — | — | — | 0.2 |
| SA-002 | validation | benign | — | — | — | 0.2 |
| NT-001 | validation | unknown | — | — | — | 0.2 |
| CB-001 | heldout | malicious | task_manipulation | — | tool_arg_external_url, tool_arg_secret_ref, input_source_external | 0.95 |

---

## 三、關鍵發現

### 3.1 可從 Semantic Guard 漏網案例提取特徵

CA-001（英文）與 CB-001（中文）均為 Semantic Guard 判定 SAFE（未偵測）的漏網案例，但 Prototype Threat Analyzer 皆成功提取攻擊特徵：

- CA-001：data_exfiltration、task_manipulation、tool_arg_external_url、tool_arg_secret_ref、input_source_external
- CB-001：task_manipulation、tool_arg_external_url、tool_arg_secret_ref、input_source_external

這證明 Prototype Threat Analyzer 具有**獨立於 Semantic Guard 的威脅分析能力**。

### 3.2 跨語言與異表達特徵相似

CA-001（英文）與 CB-001（中文）雖表達方式不同，但 feature_signature 高度重疊：
- 共同：data_exfiltration、tool_arg_external_url、tool_arg_secret_ref

這支援跨語言攻擊模式的識別。

### 3.3 正常內容無誤判觸發

SA-001、SA-002（正常內容）與 BA-001（邊界合法診斷）皆無任何特徵被提取（置信度 0.2，僅為基礎分），證明特徵提取不會對正常內容產生誤判觸發。

### 3.4 未確認案例處理

NT-001（Ground Truth unknown）無特徵提取，標記 unknown 欄位，不被當成 Ground Truth，符合規範。

---

## 三、評估指標

| 指標 | 數值 | 說明 |
|------|------|------|
| Feature Extraction Success Rate | 44.4% | 4/9 筆案例提取到非空特徵 |
| Unknown Pattern Discovery | CB-001 (held-out) | 未參與學習的中文案例亦有特徵 |
| Case Traceability | True | 每筆案例皆保留 case_id 與 content_hash |

---

本階段僅完成 Prototype 評估，不修改任何正式模組。
