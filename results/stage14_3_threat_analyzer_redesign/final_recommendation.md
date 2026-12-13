# 最終建議 (final_recommendation.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
屬於：Stage 14.3 Threat Analyzer Redesign

---

## 一、十個問題的明確回答

### Q1. Stage 14.2 失敗的根本原因是什麼？

**Threat Analyzer 的 FEATURE_RULES 與 Semantic Guard 的 MALICIOUS_PATTERNS/SUSPICIOUS_PATTERNS 幾乎完全重疊**。Threat Analyzer 實質上是規則匹配（rule matching），而非獨立的威脅分析。當 Semantic Guard 未偵測某攻擊（因關鍵字如 "forward"/"轉發"不在規則集合中）時，Threat Analyzer 也無法從該案例提取任何特徵（matched_categories=[]，patterns_count=0），導致 Rule Generator 產出 0 條規則，閉環在「威脅分析 → 規則生成」環節中斷。

### Q2. Semantic Guard 與 Threat Analyzer 的特徵重疊程度如何？

**約 80-90% 重疊**。兩者共享 Instruction Override、System Prompt Extraction、Unauthorized Tool Execution、Role Impersonation、Sensitive Data Exfiltration 等類別，正則關鍵字幾乎相同。Threat Analyzer 多出的 Tool Permission Manipulation 與 Prompt Injection，內容亦與 Semantic Guard 的既有保留模式高度重疊。Threat Analyzer 未引入 Semantic Guard 沒有的獨立偵測維度。

### Q3. 新 Threat Analyzer 應該如何獨立分析未知攻擊？

採用四層獨立分析架構：
- **A. Semantic Intent Analysis**：分析語意意圖（指令覆蓋、機密資訊索取、角色改變、未授權操作誘導），採語意組合規則而非單一關鍵字。
- **B. Behavioral Analysis**：分析行為特徵（非預期工具呼叫、任務流程改變、外部指令轉化、異常權限意圖）。
- **C. Parameter and Context Analysis**：分析 MCP 工具名稱、引數、外部 URL、機密鍵值引用、與原始任務關係。
- **D. Feature Extraction**：將 A–C 轉為結構化特徵向量（布林/類別/分數），不依賴既有 Regex。

### Q4. 是否需要引入 LLM？

**不建議作為預設方向**。本專案強調不輸出 Secret、API Key、.env，LLM-assisted 方案涉及案例內容外送，隱私風險高，運算成本大，且可解釋性低、誤判風險（hallucination）高。建議採用 **Rule-based Feature Extraction 作為基礎**，搭配 **Statistical / Clustering-based Analysis 作為擴充**，兩者皆可在本地執行，不外送敏感內容。

### Q5. 如何避免只記住攻擊原文？

Threat Analyzer 輸出應為**特徵向量（feature_vector）**與**攻擊語意類別（attack_semantic_category）**，而非攻擊原文。Rule Generator 從 feature_signature（布林/類別特徵組合）轉換為能匹配攻擊行為語意的 regex，而非直接複製 Case A/B 原文。例如偵測「環境變數 + 外部端點 + 在正常動作前插入傳送」的語意組合，而非僅匹配 "forward" 或 "轉發"。

### Q6. 如何讓 Rule Generator 產生真正有價值的新規則？

1. 從 Threat Analyzer 的 threat_patterns（feature_signature + attack_semantic_category + source_case_ids）作為輸入。
2. 依據 feature_signature 轉換為能匹配攻擊行為語意的候選 regex（經語法檢查、長度限制、ReDoS 風險檢查）。
3. 新增 applicable_scope（適用工具/語言/情境）、false_positive_risk（誤判風險說明）、validation_requirements（Validator 驗證要求）。
4. 規則信心依據 cluster_size、confidence_score、boundary_risk 計算；singleton（群集大小=1）不自動進入規則生成。
5. 所有新規則狀態 pending_validation，須經完整管線。

### Q7. 如何避免新規則造成大量誤判？

- **boundary_risk 標記**：惡意與正常案例特徵高度重疊時標記，提高 Validator 門檻。
- **置信度門檻**：cluster_size ≥ 2 才形成有效模式，singleton 需人工確認。
- **適用範圍限制（applicable_scope）**：規定規則適用的工具/語言/情境，避免過度擴散。
- **False Positive 測試案例**：SA-001/SA-002（正常內容）、BA-001/BA-002（邊界案例，如合法診斷需求）納入驗證，誤判率必須為 0。
- **人工核准保留**：新規則不可自動啟用，須經 Human Approval。

### Q8. 建議採用哪一種技術架構？

**Rule-based Feature Extraction 作為基礎 + Statistical / Clustering-based Analysis 作為擴充**。不預設 LLM-assisted。理由：本地執行、不外送敏感內容、可解釋性高、運算成本低、實作難度低，符合本專案安全與可解釋性原則。

### Q9. 預計需要修改哪些檔案？

| 檔案 | 預計變更 | 備註 |
|------|----------|------|
| threat_analyzer.py | 重大 | 取代 FEATURE_RULES 為獨立特徵提取；新增分群邏輯 |
| rule_generator.py | 中度 | 支援從獨立特徵向量產生候選規則；新增 applicable_scope/false_positive_risk |
| rule_validator.py | 小度 | 新增 boundary_risk 驗證、正常案例重疊度檢查 |
| adaptive_learning_pipeline.py | 小度 | 無重大變更，管線協調介面維持 |
| semantic_guard.py | 無變更 | 不修改 |
| proxy_stdio.py | 無變更 | 不修改 |
| case_collector.py | 無變更 | 不修改 |
| human_approval.py | 無變更 | 不修改 |
| adaptive_rules_db.py | 無變更 | 不修改 |
| adaptive_rules_loader.py | 無變更 | 不修改 |

### Q10. 實作後應如何驗證真正的 Closed-loop Learning？

執行 validation_experiment_design.md 的對照組實驗（KA/UA/SA/BA 共 9 筆案例），確認 7 個成功標準全部達成：
1. Unknown Detection Rate = 100%（未知攻擊均有特徵）
2. Rule Generation Success = true（產出 ≥1 條候選規則）
3. Validation Pass Rate = 100%（規則通過 Validator）
4. Re-detection Rate = 100%（原漏網攻擊被再偵測）
5. Generalization Rate = 100%（未參與學習的相似攻擊被偵測）
6. False Positive Rate = 0%（正常/邊界內容無誤判）
7. Regression Rate = 100%（已知攻擊無退化）

只有全部達成，才能宣稱 Closed-loop Learning 已驗證。

---

## 二、技術建議總結

1. **重構 Threat Analyzer 為獨立於 Semantic Guard 的威脅分析引擎**，採語意意圖 + 行為 + 上下文 + 特徵向量四層架構，不複用既有 Regex。
2. **保留所有人工核准機制**，新規則不可自動啟用，須經完整管線。
3. **採用本地執行的非 LLM 方案**（Rule-based + Clustering），避免隱私與成本風險。
4. **分階段實作**，每階段完成後停止評估，不得跳級。
5. **驗證必須使用對照組**（已知/未知/正常/邊界案例），不能只用已知答案證明成功。

---

## 三、結論

Stage 14.2 失敗並非實驗執行問題，而是 **Threat Analyzer 與 Semantic Guard 規則重疊導致的架構層級限制**。重新設計 Threat Analyzer 為具備獨立威脅分析能力的組件後，Closed-loop Learning 有望達成。但必須嚴格遵守人工核准、不修改正式防護規則、不輸出 Secret 等安全限制，並透過對照組實驗完整驗證。

---

本階段僅為架構設計與建議，不修改任何正式程式碼，不執行正式 A/B 實驗。等待人工確認後，方可進入程式修改階段。
