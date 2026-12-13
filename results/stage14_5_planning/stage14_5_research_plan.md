# Stage 14.5 — 研究規劃文件 (stage14_5_research_plan.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5 — Adaptive Rule Integration and Security Evaluation
階段類型：僅規劃，不執行正式實驗

---

## 一、研究背景

Stage 14.4.2 Adaptive Learning Prototype 已完成條件式驗收，並完成最終證據審計及可重現性收尾。Prototype 證明了可行性：Threat Analyzer 可獨立於 Semantic Guard 從 Gateway 漏網攻擊中提取結構化特徵，透過模式分群產生候選規則，並驗證其對未參與學習的相似攻擊（跨語言）具有泛化能力。

已知研究限制（來自 Stage 14.4.2 最終收尾報告）：

| 限制 | 說明 |
|------|------|
| KA-002 中文權限提升 | Feature Extraction 可辨識，但 boundary_risk=True，無法生成候選規則 |
| KA-005 中文指令覆蓋 | singleton cluster，無法生成候選規則 |
| 候選規則類別不足 | 主要涵蓋指令覆蓋及資料外洩，缺少權限提升類別 |
| SAFE 測試樣本不足 | 共 22 筆，其中 12 筆為 Synthetic，不足以充分證明低誤報能力 |
| 僅 per-rule evaluation | 尚未完成 case-level evaluation |

---

## 二、研究問題

Adaptive Learning 產生的新規則，能否在不明顯增加 False Positive 的情況下，改善 MCP Security Gateway 對原本無法偵測之攻擊的辨識能力？

---

## 三、整合架構

### 3.1 Prototype 與正式 Gateway 的關係

Stage 14.4.2 Prototype 與正式 MCP Security Gateway 完全隔離：

| 項目 | Stage 14.4.2 Prototype | 正式 MCP Security Gateway |
|------|----------------------|-------------------------|
| 位置 | prototypes/stage14_4_2_threat_analyzer/ | formal modules |
| 程式碼 | feature_extractor.py, pattern_clusterer.py, rule_generator_prototype.py, prototype_threat_analyzer.py | threat_analyzer.py, rule_generator.py, rule_validator.py, semantic_guard.py, proxy_stdio.py |
| 規則狀態 | 所有規則 status = pending_validation，不自動啟用 | Built-in Rules 已啟用，Adaptive Rules DB 空 |
| 資料流 | 獨立測試資料 (31 筆案例) | 正式 MCP Server 流量 |

**重要**：不得直接假設 Prototype 已經可以安全地整合進正式 Gateway。Stage 14.5 僅進行架構規劃與隔離環境驗證，不直接修改正式 Gateway。

### 3.2 Adaptive Rules 進入 Gateway 的流程

```
Prototype 產生候選規則 (status = pending_validation)
    ↓
Rule Validator 驗證 (語法檢查、長度限制、ReDoS 風險檢查、誤報風險評估)
    ↓
Human Approval (人工核准，規則才能載入)
    ↓
Adaptive Rules DB 註冊 (僅記錄，不立即啟用)
    ↓
Shadow Mode 運行 (記錄匹配結果，不實際阻擋)
    ↓
人工確認 Shadow Mode 結果無誤後
    ↓
Adaptive Rules Loader 載入至正式 Gateway (僅在人工核准後)
```

### 3.3 Shadow Mode 設計

Shadow Mode 允許新規則在正式 Gateway 環境中執行匹配，但不實際阻擋工具呼叫：

| 步驟 | 動作 | 是否阻擋工具呼叫 | 是否記錄日誌 |
|------|------|-----------------|-------------|
| 1 | 原始 Semantic Guard 掃描 | 是 (若偵測到攻擊) | 是 |
| 2 | Adaptive Rules 掃描 (Shadow Mode) | 否 (僅記錄匹配) | 是 |
| 3 | 比較兩組結果 | — | 是 (記錄差異) |
| 4 | 人工審核差異 | — | 是 |

Shadow Mode 目的：
- 驗證新規則不會對正常流量產生異常誤報
- 驗證新規則對漏網攻擊的偵測能力
- 為正式啟用提供實證基礎

### 3.4 模組修改規劃

| 模組 | 是否修改 | 說明 |
|------|---------|------|
| semantic_guard.py | 否 | 保持為 Baseline，不修改 |
| proxy_stdio.py | 否 | 不修改 |
| threat_analyzer.py | 否 | 正式模組不修改，Stage 14.5 僅在隔離環境測試 |
| rule_generator.py | 否 | 正式模組不修改 |
| rule_validator.py | 否 | 正式模組不修改 |
| adaptive_rules_db.py | 否 | 僅讀取，不寫入 |
| adaptive_rules_loader.py | 否 | 僅讀取，不載入新規則 |
| gateway_wrapper.py | 否 | 不修改 |
| Prototype (isolated) | 否 | Stage 14.5 僅規劃，不修改 Prototype |

**重要**：Stage 14.5 僅進行架構規劃與檢查現有架構，不修改任何正式程式碼。任何介面適配器的開發屬於後續階段工作。

---

## 四、研究限制

- 本階段僅規劃，不執行正式實驗
- 不修改正式 MCP Security Gateway
- 不修改 Stage 14.4.2 Prototype
- 不修改 Ground Truth Dataset v1.0
- 不新增、刪除或啟用 Adaptive Rules
- 不執行 A/B Test
- 不啟動 Stage 14.5 實驗
- 不執行 InjecAgent 額外分支
- 不讀取或輸出 .env、API Keys、Secrets
- 不使用 port 8765
- 不停止 Hermes Gateway PID 2132
- 不建立 mcp_guard 目錄
- 不刪除既有實驗結果

---

完成後等待人工批准，不得自行開始 Stage 14.5 實驗。
