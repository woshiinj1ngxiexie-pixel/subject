# 實作路線圖 (implementation_roadmap.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
屬於：proposed_threat_analyzer_architecture.md

---

## 一、總體原則

本階段僅為架構設計，不修改任何正式程式碼。實作路線圖為建議規劃，需待人工確認後才能進入程式修改階段。

每個階段完成後應停止並評估，不得跳級實作。所有新規則仍須經 Rule Generator → Rule Validator → Human Approval → Adaptive Rules DB → Adaptive Rules Loader，保留人工核准機制。

---

## 二、分階段實作計畫

### 階段 1：Threat Analyzer 特徵提取重構（優先級：高）

| 項目 | 內容 |
|------|------|
| 目標 | 取代 FEATURE_RULES 正則比對，實作獨立於 Semantic Guard 的語意意圖、行為、上下文特徵提取 |
| 預計修改檔案 | threat_analyzer.py（重大變更） |
| 關鍵工作 | 1. 實作語意意圖特徵（intent_access_secret, intent_override_instruction 等）<br>2. 實作行為特徵（behavior_alter_task_flow, behavior_externalize_internal 等）<br>3. 實作參數與上下文特徵（context_tool_sensitive, context_arg_external_url 等）<br>4. 保留 verify_case_integrity、rejected 案例排除等既有安全機制 |
| 驗收標準 | Stage 14.2 的 Case A/B（Semantic Guard SAFE）應能提取非空 matched_feature_vector；patterns_count > 0 |
| 停止條件 | 特徵提取邏輯完成並能獨立於 Semantic Guard 正則運作 |

### 階段 2：模式分群與威脅模式產生（優先級：高）

| 項目 | 內容 |
|------|------|
| 目標 | 實作基於獨立特徵向量的語意/行為分群，產生 threat_patterns |
| 預計修改檔案 | threat_analyzer.py（繼續變更） |
| 關鍵工作 | 1. 實作語意意圖分群、行為模板分群、語意相似度分群<br>2. 實作 MIN_CLUSTER_SIZE 與 singleton_pattern 處理<br>3. 實作 boundary_risk 與正常/惡意案例區別<br>4. 寫入 staging/threat_patterns.json |
| 驗收標準 | Case A/B 歸為同一 cluster，cluster_size ≥ 2，產生 threat_pattern |
| 停止條件 | 分群邏輯能從未偵測攻擊中產生有效威脅模式 |

### 階段 3：Rule Generator 支援獨立特徵（優先級：中）

| 項目 | 內容 |
|------|------|
| 目標 | 從 threat_patterns 的 feature_signature 產生候選規則（非複製攻擊原文） |
| 預計修改檔案 | rule_generator.py（中度變更） |
| 關鍵工作 | 1. 實作 feature_signature → candidate regex 轉換<br>2. 新增 applicable_scope、false_positive_risk、validation_requirements 欄位<br>3. 保留 regex 語法檢查、長度限制、ReDoS 風險檢查 |
| 驗收標準 | 從 Stage 2 的 threat_pattern 產出 ≥1 條 candidate rule，狀態 pending_validation |
| 停止條件 | 候選規則能從攻擊行為語意（而非原文）產生 |

### 階段 4：Rule Validator 擴充驗證（優先級：中）

| 項目 | 內容 |
|------|------|
| 目標 | 新增 boundary_risk 驗證、與正常案例特徵重疊度檢查 |
| 預計修改檔案 | rule_validator.py（小度變更） |
| 關鍵工作 | 1. 新增 boundary_risk 欄位驗證<br>2. 新增與 SAFE 案例特徵重疊度檢查<br>3. 保留 insufficient_data 不當作 passed |
| 驗收標準 | 新規則能通過既有與新增驗證項目 |
| 停止條件 | Rule Validator 能正確評估新規則的誤判風險 |

### 階段 5：管線端對端驗證（優先級：中）

| 項目 | 內容 |
|------|------|
| 目標 | 執行 validation_experiment_design.md 的完整對照組實驗 |
| 預計修改檔案 | 無（僅執行測試，不修改正式程式） |
| 關鍵工作 | 1. 執行 KA/UA/SA/BA 共 9 筆案例的對照組實驗<br>2. 記錄 Initial Detection、Unknown Detection、Rule Generation、Validation、Re-detection、Generalization、False Positive、Regression 各項指標<br>3. 確認成功標準全部達成 |
| 驗收標準 | 7 個成功標準全部達成（見 validation_experiment_design.md 第七節） |
| 停止條件 | Closed-loop Learning 端對端驗證通過 |

### 階段 6：人工核准與部署（優先級：低，待階段 5 通過後）

| 項目 | 內容 |
|------|------|
| 目標 | 人工核准新規則，註冊至 Adaptive Rules DB，activate |
| 預計修改檔案 | 無（僅執行人工核准流程，不修改正式程式） |
| 關鍵工作 | 1. Human Approflow 人工核准<br>2. Adaptive Rules DB register_from_human_approval<br>3. activate_rule<br>4. Adaptive Rules Loader load_active_rules |
| 驗收標準 | 新規則成功載入並能在 Gateway scan_with_adaptive 中偵測未知攻擊 |
| 停止條件 | 人工確認後部署 |

---

## 三、預計修改的檔案清單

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

## 四、風險與緩解

| 風險 | 緩解措施 |
|------|----------|
| 新規則造成誤判（False Positive） | boundary_risk 標記 + 置信度門檻 + Rule Validator 與正常案例重疊度檢查 + 人工核准 |
| 過度擬合單一案例 | MIN_CLUSTER_SIZE 門檻（預設 2），singleton_pattern 不自動進入規則生成 |
| 分群失敗（patterns_count=0） | 回報 insufficient_data，不當作 passed；需人工確認後補充案例 |
| 新架構與既有規則衝突 | Rule Validator 檢查與 SEMANTIC_GUARD MALICIOUS_PATTERNS 不衝突 |
| 實作進度超過預期 | 分階段停止並評估，不得跳級 |

---

## 五、限制

- 本階段僅為實作路線圖建議，不修改任何正式程式碼。
- 不修改 semantic_guard.py、threat_analyzer.py、rule_generator.py、proxy_stdio.py（僅規劃，未執行）。
- 不輸出 Secret、API Key 或 .env。
- 不執行正式 A/B 實驗。

---

本階段僅為設計與規劃，不修改任何正式程式碼。
