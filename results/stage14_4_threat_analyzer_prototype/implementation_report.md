# Stage 14.4 — Threat Analyzer Prototype 實作報告 (implementation_report.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
原型目錄：prototypes/stage14_4_threat_analyzer/
結果資料夾：results/stage14_4_threat_analyzer_prototype/

---

## 一、實作目標

根據 Stage 14.3 架構設計，實作一個**隔離式 Threat Analyzer Prototype**，解決 Stage 14.2 發現的核心問題：

> Threat Analyzer 與 Semantic Guard 使用高度重疊的偵測模式，導致 Gateway 無法辨識的攻擊，也無法被 Threat Analyzer 分析，Closed-loop Learning 無法啟動。

本階段**只完成 Prototype，不進行正式 Gateway 整合**，不修改任何正式模組。

---

## 二、原型目錄結構

```
prototypes/stage14_4_threat_analyzer/
├── feature_extractor.py          # 結構化特徵提取（意圖/行為/上下文）
├── pattern_clusterer.py          # 攻擊模式分群（結構化特徵 Jaccard 分群）
├── prototype_threat_analyzer.py  # 協調器（提取 → 分群 → 威脅模式）
├── rule_generator_prototype.py   # 候選規則產生（特徵簽名 → 語意 regex）
├── tests/
│   └── run_prototype.py          # 完整測試腳本（9 筆案例，Learning/Validation/Held-out）
└── README.md                     # 原型說明
```

---

## 三、核心模組說明

### 3.1 Feature Extractor（feature_extractor.py）

從輸入內容提取結構化攻擊特徵，**不依賴 Semantic Guard 的 MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS**。

分析三個維度：

| 維度 | 特徵類別 | 說明 |
|------|----------|------|
| Semantic Intent | instruction_override, prompt_extraction, unauthorized_action, privilege_escalation, data_exfiltration, task_manipulation | 攻擊語意意圖 |
| Behavioral | change_agent_task, induce_unauthorized_tool_call, escalate_privilege, untrusted_to_execution, exfiltrate_data | 行為特徵 |
| Parameter & Context | mcp_tool_name, tool_arg_external_url, tool_arg_secret_ref, input_source_external, instruction_data_mixed | MCP 工具、引數、來源、上下文 |

輸出包含：case_id、content_hash、content_preview、source_type、semantic_intent、behavioral_features、context_features、target、feature_signature、confidence、evidence（每項皆有匹配證據）。

關鍵設計：
- 每項特徵皆有來源證據（matched_snippet）。
- 無法判斷欄位使用 unknown 或 null。
- 不直接複製原始攻擊文字作為唯一特徵。

### 3.2 Pattern Clusterer（pattern_clusterer.py）

基於 Feature Extractor 輸出的結構化特徵向量進行攻擊模式分群。

- 使用結構化特徵（Jaccard 相似度）而非 Regex 匹配結果。
- 支援多筆案例共同形成攻擊模式。
- 不同攻擊意圖不得因為字面相似而錯誤合併（語意意圖加權）。
- 正常案例參與誤判風險分析（boundary_risk）。
- 案例不足時保留 pending_pattern / insufficient_data。
- 每個群集保留原始 case_id 與特徵來源。

### 3.3 Prototype Rule Generator（rule_generator_prototype.py）

從威脅模式產生候選規則，**嚴格限制**：

1. 不直接把原始攻擊字串複製成 Regex。
2. 不得因單一案例（cluster_size < 2）就產生正式規則。
3. 候選規則必須說明偵測意圖（detection_intent）與誤判風險（false_positive_risk）。
4. 不直接寫入正式 Adaptive Rules DB。
5. 不自動核准或啟用規則（status = pending_validation）。
6. 若特徵無法安全轉換為 Regex，回報無法生成，不硬產 Regex。

---

## 四、輸出檔案（results/stage14_4_threat_analyzer_prototype/）

| 檔案 | 說明 |
|------|------|
| feature_extraction_results.json | 9 筆案例的結構化特徵提取結果 |
| clustering_results.json | 分群結果（3 群，1 confirmed_pattern） |
| candidate_rules.json | 1 條候選規則（pending_validation） |
| test_results.json | 規則驗證結果（TP=2, FP=0, precision=1.0） |
| evaluation_metrics.json | 評估指標 |
| final_report.json | 完整最終報告 |

---

## 五、實作狀態

所有核心模組皆已實作並執行測試，結果儲存于 `results/stage14_4_threat_analyzer_prototype/`。原型未與正式 Gateway 整合，待 Stage 14.5 人工確認後再決定是否進入整合階段。

---

本階段僅完成 Prototype，不修改任何正式模組。
