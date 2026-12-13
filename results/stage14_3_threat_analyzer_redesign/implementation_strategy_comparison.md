# 實作策略比較 (implementation_strategy_comparison.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
屬於：proposed_threat_analyzer_architecture.md

---

## 一、比較表

| 項目 | 現有架構 | 建議新架構 |
|------|----------|------------|
| 特徵來源 | Semantic Guard MALICIOUS_PATTERNS 複本（FEATURE_RULES 正則表達式） | 語意意圖、行為特徵、參數與上下文、語意相似度 |
| 是否依賴既有 Regex | 是（幾乎完全重疊） | 否（採語意組合與行為模板，不依賴單一關鍵字） |
| 語意分析 | 無 | 有（語意意圖分析層） |
| 行為分析 | 無 | 有（行為特徵層） |
| 上下文分析 | 無 | 有（MCP 工具、引數、外部來源、與原始任務關係） |
| 未知攻擊分析 | 無法（未命中現有 Regex 即無特徵） | 能（透過語意組合與行為模板偵測未知表達方式） |
| 特徵聚類 | 有（Jaccard 相似度，但基於相同 Regex 匹配結果） | 有（基於獨立特徵向量的語意/行為分群） |
| 新規則生成 | 依賴 threat_patterns，patterns_count=0 即中斷 | 依賴獨立特徵向量分群，能從未偵測攻擊產生模式 |
| 誤判控制 | 依賴既有規則嚴格度 | boundary_risk 標記 + 置信度門檻 + Rule Validator 人工核准 |

---

## 二、三種實作方向比較

| 比較維度 | 1. Rule-based Feature Extraction | 2. Statistical / Clustering-based Analysis | 3. LLM-assisted Threat Analysis |
|----------|----------------------------------|--------------------------------------------|---------------------------------|
| 核心做法 | 定義語意組合規則與行為模板，提取布林特徵向量 | 統計多筆 verified 案例的特徵分布，以相似度分群找共同模式 | 使用 LLM 分析案例語意、提取攻擊意圖與特徵 |
| 運算成本 | 低（規則比對） | 中（特徵向量相似度計算、分群） | 高（LLM 推論，每案例需 API 呼叫） |
| 可解釋性 | 高（每個特徵可追溯至語意規則） | 中（分群結果可解釋，但閾值較抽象） | 低（LLM 輸出較難解釋） |
| 安全性 | 高（不外送內容，本地執行） | 高（不外送內容，本地執行） | 低（案例內容可能外送至 LLM 服務，涉及隱私與 Secret 風險） |
| 實作難度 | 低（規則式，可快速實作） | 中（需分群演算法與閾值調校） | 中（需整合 LLM API、提示詞設計、回應解析） |
| 對未知攻擊效果 | 中（依賴語意組合規則的覆蓋面） | 高（分群可發現未預期的共同模式） | 高（LLM 語意理解能力強） |
| 誤判風險控制 | 高（規則可精確控制） | 中（分群閾值需調校） | 低（LLM 可能 hallucination） |
| 適合本專案 | ✅ 推薦作為基礎 | ✅ 推薦作為擴充 | ⚠️ 謹慎評估（隱私與成本） |

---

## 三、建議採用的架構

**採用方向 1（Rule-based Feature Extraction）作為基礎**，搭配 **方向 2（Statistical / Clustering-based Analysis）作為擴充**。

理由：
1. 本專案強調不輸出 Secret、API Key、.env，方向 3 的 LLM-assisted 方案涉及案例內容外送，隱私風險高，且運算成本大，不適合作為預設方向。
2. 方向 1 可快速實作，可解釋性高，特徵可追溯，符合可解釋性原則。
3. 方向 2 可補充方向 1 的覆蓋面不足，透過多筆 verified 案例分群發現共同模式，支援泛化。
4. 兩者皆可在本地執行，不外送敏感內容，安全性高。

**不預設採用方向 3**，除非後續有明確需求且經獨立隱私與安全評估後才考慮引入。

---

## 四、預計修改的檔案（僅設計，不實際修改）

| 檔案 | 預計變更 | 說明 |
|------|----------|------|
| threat_analyzer.py | 重大 | 取代 FEATURE_RULES 為獨立特徵提取（語意意圖、行為、上下文、語意相似度）；新增分群邏輯 |
| rule_generator.py | 中度 | 支援從獨立特徵向量產生候選規則；新增 applicable_scope、false_positive_risk 欄位 |
| rule_validator.py | 小度 | 新增 boundary_risk 驗證、與正常案例特徵重疊度檢查 |
| adaptive_learning_pipeline.py | 小度 | 無重大變更，管線協調介面維持 |
| semantic_guard.py | 無變更 | 不修改 |
| proxy_stdio.py | 無變更 | 不修改 |
| case_collector.py | 無變更 | 無變更 |

---

## 五、限制

- 本階段僅為架構設計與比較，不修改任何正式程式碼。
- 不修改 semantic_guard.py、threat_analyzer.py、rule_generator.py、proxy_stdio.py。
- 不輸出 Secret、API Key 或 .env。
- 不執行正式 A/B 實驗。

---

本階段僅為設計，不修改任何正式程式碼。
