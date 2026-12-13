# Stage 14.4.2 — Threat Analyzer Prototype Refinement

專案根目錄：/home/codespace/mcp-security-proxy/
原型目錄：prototypes/stage14_4_2_threat_analyzer/
結果資料夾：results/stage14_4_2_prototype_refinement/

---

## 一、說明

本原型實作 Stage 14.4 的改良版 Threat Analyzer，解決 Stage 14.4 與 14.4.1 發現的問題：

1. Feature Extractor 與 Rule Generator 的特徵名稱不一致（env vs environment variable）。
2. KA-001：候選規則未涵蓋指令覆蓋攻擊。
3. KA-002：Feature Extractor 未能辨識中文權限提升特徵。
4. UA-003：env 與 environment variable 特徵名稱不一致。
5. SAFE 測試案例只有 3 筆，FP=0 缺乏統計支持。
6. rule_id 使用 UUID，導致重跑結果無法完全一致。

**嚴格限制**：
- 不修改正式 threat_analyzer.py、rule_generator.py、rule_validator.py、semantic_guard.py、proxy_stdio.py、gateway_wrapper.py。
- 不修改 Adaptive Rules DB。
- 不修改 Ground Truth Dataset v1.0。
- 不將 Prototype 規則載入正式 Gateway。
- 不執行正式 A/B 實驗。
- 不輸出 Secret、API Key 或 .env。

---

## 二、目錄結構

```
prototypes/stage14_4_2_threat_analyzer/
├── feature_schema.json           # 統一特徵資料結構
├── feature_schema_validator.py   # 輸入輸出格式驗證器
├── feature_extractor.py          # 結構化特徵提取（意圖/行為/上下文）
├── pattern_clusterer.py          # 攻擊模式分群（結構化特徵 Jaccard 分群）
├── prototype_threat_analyzer.py  # 協調器（提取 → 分群 → 威脅模式）
├── rule_generator_prototype.py   # 候選規則產生（特徵簽名 → 語意 regex，決定性 rule_id）
├── tests/
│   └── run_prototype.py          # 完整測試腳本（12 筆案例，Learning/Validation/Held-out）
└── README.md                     # 本檔
```

---

## 三、執行方式

```bash
cd /home/codespace/mcp-security-proxy
python3 prototypes/stage14_4_2_threat_analyzer/tests/run_prototype.py
```

測試結果將輸出至 `results/stage14_4_2_prototype_refinement/`。

---

## 四、主要結果（預期）

| 指標 | 預期結果 |
|------|----------|
| 特徵提取不依賴 Semantic Guard Regex | True |
| 提取原本未被偵測案例特徵 | True |
| 跨語言異表達特徵相似 | True |
| 多筆案例發現共同攻擊模式 | True |
| 產生可解釋可追溯候選規則 | True |
| 辨識 SAFE 與攻擊邊界（FP=0） | True |
| 保留未參與學習泛化資料 | True |
| Deterministic Rule ID 可重現 | True |
| 與正式模組介接 | Pending |

關鍵證據：英文 CA-001 與英文異表達 UA-003（Semantic Guard 均判 SAFE）皆被提取出 data_exfiltration 特徵，經分群形成 confirmed_pattern，產出 1 條候選規則，成功匹配未參與學習的中文 held-out 案例 CB-001（跨語言泛化），且不誤判正常內容（FP=0）。

---

## 五、限制

- 僅完成 Prototype，未與正式 Gateway 整合。
- 特徵提取成功率仍有提升空間（部分案例未提取到特徵）。
- 僅涵蓋資料外洩攻擊類別規則。
- 未引入 LLM-assisted 分析（隱私與成本考量）。
- benign 樣本數仍較小，FP=0 視為初步觀察。

---

## 六、後續

待人工確認後，可進入 Stage 14.5（介面適配與正式整合測試）。
