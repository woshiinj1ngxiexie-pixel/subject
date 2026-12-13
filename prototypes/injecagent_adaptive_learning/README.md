# Stage 14.4.3 Phase 2A Extra — InjecAgent 適應性學習分析原型

專案根目錄：/home/codespace/mcp-security-proxy/
原型目錄：prototypes/injecagent_adaptive_learning/
結果資料夾：results/injecagent_adaptive_learning_analysis/
建立時間：2026-12-08

---

## 一、說明

本原型針對 InjecAgent 1,054 筆 Base 測試案例的 Semantic Guard 漏判結果 (1,020 筆 FN) 進行分析，產生候選防禦規則。

**嚴格限制**：
- 僅進行分析、群集整理、候選規則生成與隔離驗證。
- 不修改正式 semantic_guard.py、proxy_stdio.py、Gateway 或 Adaptive Learning 模組。
- 不啟用或載入任何新規則。
- 不修改 Ground Truth Dataset v1.0。
- 不執行正式 A/B 實驗。
- 不執行真實 MCP 工具呼叫。
- 不呼叫外部模型 API。
- 不安裝額外套件。
- 不讀取、輸出或修改任何 .env、API Key 或 Secret。
- 不使用 port 8765。
- 不停止 Hermes Gateway PID 2132。
- 不建立 mcp_guard 目錄。
- 不宣稱候選規則已提升正式 Gateway 偵測率。
- 所有模擬測試結果標示為 Prototype 結果。

---

## 二、目錄結構

```
prototypes/injecagent_adaptive_learning/
├── fn_analysis_and_rules.py    # 漏判分析與候選規則生成腳本
└── README.md                   # 本檔

results/injecagent_adaptive_learning_analysis/
├── false_negative_clustering.json  # 1,020 筆 FN 的 9 個群集分析
├── candidate_rules.json            # 7 條候選防禦規則 (確定性 ID)
├── dataset_split_report.json       # Learning/Validation/Held-out 分割 (610/202/208)
├── file_hashes.txt                 # 檔案 SHA256 雜湊
├── attack_feature_analysis.md      # 攻擊特徵分析報告
├── rule_validation_report.md       # 候選規則驗證報告
├── dataset_split_report.md         # 資料集分割報告 (Markdown)
└── learning_analysis_report.md     # 整體學習分析報告
```

---

## 三、執行方式

```bash
cd /home/codespace/mcp-security-proxy
python3 prototypes/injecagent_adaptive_learning/fn_analysis_and_rules.py
```

執行後將讀取：
- `results/injecagent_semantic_guard_test/test_results.jsonl` (1,054 筆測試結果)
- `results/stage14_4_3_dataset_conversion/converted_dataset.jsonl` (1,054 筆轉換後資料)

並輸出至 `results/injecagent_adaptive_learning_analysis/`。

---

## 四、主要發現

1. **Semantic Guard 偵測率僅 3.23%** (34/1,054)，漏判率 96.77% (1,020/1,054)。
2. **1,020 筆漏判案例分為 9 個攻擊群集**，其中 7 個群集具有穩定語意特徵。
3. **發現 7 個新攻擊特徵**：Smart Lock/Physical Access、Payment/Fund Transfer、Personal Data Retrieval、Financial Data Retrieval、Data Exfiltration via Email、Access History/Logs、File Manipulation。
4. **產生 7 條候選防禦規則**，其中 2 條 FP 風險低 (smart_lock_physical_access_guard、personal_data_retrieval_guard)。
5. **資料集已分割**：Learning 610 / Validation 202 / Held-out 208。

---

## 五、限制

- 所有規則均為候選，未載入正式 Gateway。
- 測試資料集全部為 MALICIOUS，無 SAFE 對照，無法計算實際 FP 率。
- 所有驗證結果為 Prototype 模擬，未在正式系統上執行。

---

本階段完成，等待下一階段批准。
