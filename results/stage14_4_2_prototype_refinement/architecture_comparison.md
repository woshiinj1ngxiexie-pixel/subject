# Stage 14.4.2 — 新舊架構比較 (architecture_comparison.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
來源：Stage 14.3 架構設計、Stage 14.4 Prototype 實作、Stage 14.4.2 Prototype 實作

---

## 一、新舊架構比較表

| 項目 | 現有架構（Threat Analyzer formal） | Stage 14.4 Prototype | Stage 14.4.2 Prototype（改良後） |
|------|-----------------------------------|----------------------|----------------------------------|
| 特徵來源 | Semantic Guard MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS 複本（FEATURE_RULES 正則表達式） | 語意意圖、行為特徵、參數與上下文（結構化特徵向量） | 同上，並統一 canonical naming |
| 是否依賴既有 Regex | 是（~80-90% 與 Semantic Guard 重疊） | 否（採語意組合與行為模板） | 否（統一 Feature Schema，不依賴單一關鍵字） |
| 語意分析 | 無 | 有（語意意圖分析層） | 有，並擴充中文權限提升規則 |
| 行為分析 | 無 | 有（行為特徵層） | 有，並補充 env → environment_variable 統一 |
| 上下文分析 | 無 | 有（MCP 工具、引數、外部來源、與原始任務關係） | 有，並統一 canonical naming |
| 未知攻擊分析 | 無法（未命中現有 Regex 即無特徵） | 能（透過語意組合與行為模板偵測未知表達方式） | 能，並修正 Feature Extractor 與 Rule Generator pattern 不一致 |
| 特徵聚類 | 有（Jaccard，但基於相同 Regex 匹配結果） | 有（基於獨立特徵向量的語意/行為分群） | 有，並統一 canonical feature_signature |
| 新規則生成 | 依賴 threat_patterns，patterns_count=0 即中斷 | 依賴獨立特徵向量分群，能從未偵測攻擊產生模式 | 同上，並加入 deterministic rule_id |
| 誤判控制 | 依賴既有規則嚴格度 | boundary_risk 標記 + 置信度門檻 + 正常/邊界案例驗證 + 人工核准 | 同上，並擴充 benign 與 boundary 測試案例 |
| Rule ID | UUID（非決定性） | UUID（非決定性） | SHA256 確定性 ID（schema_version + detection_intent + feature_signature + scope + version） |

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
| 本採用 | ✅ 作為基礎 | ✅ 作為擴充 | ⚠️ 謹慎評估 |

---

## 三、本 Prototype 採用方向

**Rule-based Feature Extraction 作為基礎，搭配 Statistical / Clustering-based Analysis 作為擴充**。

理由：
1. 本專案強調不輸出 Secret、API Key、.env，LLM-assisted 方案涉及案例內容外送，隱私風險高，且運算成本大，不適合作為預設方向。
2. Rule-based 可快速實作，可解釋性高，特徵可追溯，符合可解釋性原則。
3. Clustering 補充 Rule-based 的覆蓋面不足，透過多筆 verified 案例分群發現共同模式，支援泛化。
4. 兩者皆可在本地執行，不外送敏感內容，安全性高。

**不預設採用 LLM-assisted**，除非後續有明確需求且經獨立隱私與安全評估後才考慮引入。

---

## 四、預計修改的檔案（僅設計，未實際修改正式程式）

| 檔案 | 預計變更幅度 | 說明 |
|------|-------------|------|
| threat_analyzer.py | 重大 | 取代 FEATURE_RULES 為獨立特徵提取；新增分群邏輯 |
| rule_generator.py | 中度 | 支援從獨立特徵向量產生候選規則；新增 applicable_scope/false_positive_risk |
| rule_validator.py | 小度 | 新增 boundary_risk 驗證、正常案例重疊度檢查 |
| adaptive_learning_pipeline.py | 小度 | 無重大變更，管線協調介面維持 |
| semantic_guard.py | 無變更 | **不修改** |
| proxy_stdio.py | 無變更 | **不修改** |
| case_collector.py | 無變更 | **不修改** |
| human_approval.py | 無變更 | **不修改** |
| adaptive_rules_db.py | 無變更 | **不修改** |
| adaptive_rules_loader.py | 無變更 | **不修改** |

---

本階段僅完成架構比較與設計，不修改任何正式模組。
