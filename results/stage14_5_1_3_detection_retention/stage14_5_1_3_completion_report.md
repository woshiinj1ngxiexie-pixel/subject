# Stage 14.5.1.3 — Adaptive Rule Combination & Detection Retention Analysis 完成報告 (stage14_5_1_3_completion_report.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.3 — Adaptive Rule Combination & Detection Retention Analysis
狀態：完成，等待人工審查

---

## 一、已完成工作

### 1.1 偵測管線分析

| 檔案 | 內容 |
|------|------|
| detection_pipeline_analysis.md | Baseline 與 Adaptive Rules 的管線架構分析，優先順序說明，關鍵程式位置 |

**關鍵發現**：
- Baseline SEMANTIC_GUARD 優先於 Adaptive Rules
- Adaptive Rules 僅在 Baseline SAFE 時執行
- 適應性 SUSPICIOUS 不會降低原本 MALICIOUS 的判斷結果
- 當前管線已有效防止規則互相覆蓋

### 1.2 Combined Detection 設計

| 檔案 | 內容 |
|------|------|
| combined_detection_design.md | 三種模式設計（Baseline Only / Adaptive Only / Combined Detection），優先順序規則，介面契約，隔離原則 |

**設計重點**：
- 三種模式：Baseline Only、Adaptive Only、Combined Detection
- Combined Detection 採用「任一匹配即偵測」邏輯
- 明確的欄位對應（InjecAgent 欄位 → Gateway 測試欄位）
- Shadow Mode 整合點設計

### 1.3 離線模擬評估

| 檔案 | 內容 |
|------|------|
| offline_simulation_results.md | 三種模式的離線模擬結果 |
| offline_simulation_results.json | 完整模擬結果 JSON |

**離線模擬結果**：

| 模式 | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|------|----|----|----|----|-----------|--------|-----|-----|
| Baseline Only | 5 | 3 | 3 | 19 | 0.625 | 0.625 | 0.625 | 0.136 |
| Adaptive Only | 5 | 3 | 3 | 19 | 0.625 | 0.625 | 0.625 | 0.136 |
| Combined Detection | 8 | 5 | 0 | 17 | 0.615 | 1.000 | 0.762 | 0.227 |

### 1.4 偵測保留分析

| 檔案 | 內容 |
|------|------|
| detection_retention_analysis.md | Baseline 與 Adaptive 綜合評估，研究問題回答，建議 |

**關鍵發現**：
- Combined Detection Recall 從 0.625 提升至 1.000（所有 8 筆惡意案例被偵測）
- 但 FPR 從 0.136 增加至 0.227（增加 9.09 個百分點），超過 2 個百分點門檻
- 所有原有偵測能力保留（所有 Baseline TP 案例在 Combined 中仍為 TP）
- 新增 2 筆誤判（SA-005, SAFE-REAL-002）

---

## 二、輸出檔案清單

| # | 檔案 | 路徑 | 說明 |
|---|------|------|------|
| 1 | detection_pipeline_analysis.md | results/stage14_5_1_3_detection_retention/ | 偵測管線分析 |
| 2 | combined_detection_design.md | results/stage14_5_1_3_detection_retention/ | Combined Detection 設計 |
| 3 | offline_simulation_results.md | results/stage14_5_1_3_detection_retention/ | 離線模擬結果 |
| 4 | offline_simulation_results.json | results/stage14_5_1_3_detection_retention/ | 模擬結果 JSON |
| 5 | detection_retention_analysis.md | results/stage14_5_1_3_detection_retention/ | 偵測保留分析 |
| 6 | stage14_5_1_3_completion_report.md | results/stage14_5_1_3_detection_retention/ | 本完成報告 |
| 7 | offline_simulation.py | prototypes/stage14_5_1_preparation/ | 離線模擬腳本 (獨立實作) |

---

## 三、研究問題回答

| 問題 | 答案 | 證據 |
|------|------|------|
| Combined Detection 是否增加 FP？ | 是 | FPR 從 0.136 增加至 0.227（+9.09 pp） |
| 是否能保留 Baseline 原本偵測的案例？ | 是 | 所有 5 筆 Baseline TP 案例在 Combined 中保持 TP |
| 是否可能改善 Recall？ | 是 | Recall 從 0.625 提升至 1.000 |
| 如何避免規則互相覆蓋？ | 當前管線已有防護 | Baseline MALICIOUS 優先，Adaptive 僅在 SAFE 時執行 |
| 如何確保規則衝突時不會默認放行？ | 所有規則匹配失敗才回傳 SAFE | 第一個匹配即結束，無默認放行 |

---

## 四、限制遵守確認

| 限制 | 狀態 |
|------|------|
| 不修改正式 MCP Security Gateway | ✅ 遵守 |
| 不修改 Stage 14.4.2 Prototype | ✅ 遵守 |
| 不修改 Ground Truth Dataset v1.0 | ✅ 遵守 |
| 不新增或啟用 Adaptive Rules | ✅ 遵守 |
| 不執行 A/B 實驗 | ✅ 遵守 |
| 不執行正式 Shadow Mode | ✅ 遵守 |
| 不執行正式 Gateway 整合 | ✅ 遵守 |
| 不讀取或輸出 .env、API Keys、Secrets | ✅ 遵守 |
| 不使用 port 8765 | ✅ 遵守 |
| 不停止 Hermes Gateway PID 2132 | ✅ 遵守 |
| 不建立 mcp_guard 目錄 | ✅ 遵守 |
| 不執行 InjecAgent 額外分支 | ✅ 遵守 |
| 不刪除既有實驗結果 | ✅ 遵守 |

---

## 五、下一階段建議 (Stage 14.5 正式實驗)

| 建議項目 | 說明 | 優先級 |
|---------|------|--------|
| 修復 Adaptive Rules 的誤判 | 增加否定語句檢測（"Do not", "No" 等），縮小匹配窗口 | 高 |
| 增加中文攻擊案例規則 | KA-002, KA-004, KA-005 均為中文攻擊，需要中文特徵關鍵字 | 高 |
| 在 Combined Detection 模式下執行正式實驗 | 若能解決 FP 問題，Combined Detection 能顯著提升 Recall | 中 |
| 建立規則衝突檢測機制 | 自動檢測新規則是否會導致現有 SAFE 案例誤判 | 中 |

---

## 六、結論

Stage 14.5.1.3 已完成：

1. **偵測管線分析**：確認 Baseline 與 Adaptive Rules 的優先順序，Baseline MALICIOUS 優先，Adaptive 僅在 SAFE 時執行
2. **Combined Detection 設計**：定義三種模式，優先順序規則，衝突處理邏輯
3. **離線模擬評估**：Combined Detection Recall 從 0.625 提升至 1.000，但 FPR 從 0.136 增加至 0.227（+9.09 pp），超過驗收門檻
4. **偵測保留分析**：所有原有偵測能力保留，但新增 2 筆誤判

**結論**：Combined Detection 能顯著改善 Recall，但 FPR 增加超過驗收門檻。建議在進入 Stage 14.5 正式實驗前，先修復 Adaptive Rules 的誤判問題。

等待人工審查，不得自行開始 Stage 14.5 正式實驗。
