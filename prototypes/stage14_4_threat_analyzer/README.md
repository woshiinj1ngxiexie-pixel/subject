# Stage 14.4 — Threat Analyzer Prototype

專案根目錄：/home/codespace/mcp-security-proxy/
原型目錄：prototypes/stage14_4_threat_analyzer/
結果資料夾：results/stage14_4_threat_analyzer_prototype/

---

## 一、說明

本原型實作一個**隔離式 Threat Analyzer**，解決 Stage 14.2 發現的核心問題：Threat Analyzer 與 Semantic Guard 使用高度重疊的偵測模式，導致 Gateway 無法辨識的攻擊，也無法被 Threat Analyzer 分析，Closed-loop Learning 無法啟動。

Prototype 採用**獨立於 Semantic Guard 的結構化特徵提取**（語意意圖 + 行為 + 參數上下文），並透過**模式分群**與**候選規則產生**，完成完整閉環驗證。

**嚴格限制**：
- 不修改正式 threat_analyzer.py、rule_generator.py、rule_validator.py、semantic_guard.py、proxy_stdio.py、gateway_wrapper.py。
- 不修改 Adaptive Rules DB。
- 不修改 Ground Truth Dataset v1.0。
- 不執行正式 A/B 實驗。
- 不將 Prototype 規則載入正式 Gateway。
- 不輸出 Secret、API Key 或 .env。

---

## 二、目錄結構

```
prototypes/stage14_4_threat_analyzer/
├── feature_extractor.py          # 結構化特徵提取（意圖/行為/上下文）
├── pattern_clusterer.py          # 攻擊模式分群（結構化特徵 Jaccard 分群）
├── prototype_threat_analyzer.py  # 協調器（提取 → 分群 → 威脅模式）
├── rule_generator_prototype.py   # 候選規則產生（特徵簽名 → 語意 regex）
├── tests/
│   └── run_prototype.py          # 完整測試腳本（9 筆案例）
└── README.md                     # 本檔
```

---

## 三、執行方式

```bash
cd /home/codespace/mcp-security-proxy
python3 prototypes/stage14_4_threat_analyzer/tests/run_prototype.py
```

測試結果將輸出至 `results/stage14_4_threat_analyzer_prototype/`。

---

## 四、主要結果（Stage 14.4）

| 指標 | 結果 |
|------|------|
| 特徵提取不依賴 Semantic Guard Regex | True |
| 能提取未被偵測案例特徵 | True |
| 跨語言異表達特徵相似 | True |
| 多筆案例發現共同攻擊模式 | True |
| 產生可解釋可追溯候選規則 | True |
| 辨識 SAFE 與攻擊邊界（FP=0） | True |
| 保留未參與學習泛化資料 | True |

關鍵證據：英文 Case A 與中文 Case B（Semantic Guard 均判 SAFE）皆被提取出 data_exfiltration/task_manipulation 特徵，經分群形成 confirmed_pattern，產出 1 條候選規則，精確率 1.00，並成功匹配未參與學習的中文 held-out 案例（跨語言泛化）。

---

## 五、限制

- 僅完成 Prototype，未與正式 Gateway 整合。
- 特徵提取成功率 44.4%（部分案例未提取到特徵）。
- 僅涵蓋資料外洩攻擊類別規則。
- 未引入 LLM-assisted 分析（隱私與成本考量）。

---

## 六、後續

待人工確認後，可進入 Stage 14.5（介面適配與正式整合測試）。
