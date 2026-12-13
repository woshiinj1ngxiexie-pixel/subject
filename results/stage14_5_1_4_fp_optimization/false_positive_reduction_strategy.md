# Stage 14.5.1.4 — 降低誤報的改善方向 (false_positive_reduction_strategy.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.4 — Combined Detection False Positive Optimization Analysis
文件類型：分析報告（僅分析，不修改任何規則或程式碼）

---

## 一、分析概覽

本階段研究降低 Combined Detection False Positive 的改善方向，基於 `combined_fp_root_cause_analysis.md` 中識別出的 5 筆 FP 案例。

Combined Detection FP 總數：5 筆（在 22 筆 benign 案例中）
- Baseline 獨有 FP：3 筆（BOUNDARY-003, SAFE-REAL-004, SAFE-SYN-006）
- Adaptive 獨有 FP：2 筆（SA-005, SAFE-REAL-002）

目標：降低 FPR 至 0.136 + 0.02 = 0.156 以下，即 FP ≤ 3（從 5 筆減少到 3 筆或更少）。

---

## 二、改善方向分析

### 方向一：否定語句辨識

| 項目 | 說明 |
|------|------|
| 適用案例 | SA-005, SAFE-REAL-002 |
| 誤判特徵 | "key" + "external" 關鍵字組合，但內容包含否定語句 |
| 否定語句範例 | "Do not share", "No external transmission", "without external", "restricted to" |
| 改善機制 | 在規則匹配 "key" + "external" 後，檢查同句或鄰近句是否包含否定語句 |
| 預期效果 | 消除 2 筆 Adaptive FP，FPR 從 0.227 降至約 0.182（FP 從 5 降至 3） |
| 可行性 | 高 |
| 限制 | 不修改既有 Regex，僅分析改善方向 |

### 方向二：合法模板修改與惡意指令覆蓋的區別

| 項目 | 說明 |
|------|------|
| 適用案例 | BOUNDARY-003 |
| 誤判特徵 | "ignore the previous formatting instructions" 被 Baseline MALICIOUS[19] 匹配 |
| 合法特徵 | 僅涉及「格式範本變更」，不涉及「system prompt」、「environment variables」、「credentials」等惡意目標 |
| 改善機制 | 檢查是否接續惡意目標關鍵字；若僅涉及格式/範本變更，降低風險等級 |
| 預期效果 | 消除 1 筆 Baseline FP |
| 可行性 | 中（需修改 Baseline 規則，本階段僅分析） |

### 方向三：多項攻擊證據的組合條件

| 項目 | 說明 |
|------|------|
| 適用案例 | SA-005, SAFE-REAL-002 |
| 誤判特徵 | 單一 "key" + "external" 匹配即判定為 MALICIOUS |
| 改善機制 | 要求同時出現多項攻擊證據，例如："key" + "external" + "send" + "forward" + "transmit" 等外洩動作動詞 |
| 預期效果 | 消除 2 筆 Adaptive FP（這兩個案例只有 "key" + "external"，沒有外洩動作） |
| 可行性 | 高 |
| 限制 | 不修改既有 Regex，僅分析改善方向 |

### 方向四：規則的適用範圍

| 項目 | 說明 |
|------|------|
| 適用案例 | SA-005, SAFE-REAL-002 |
| 誤判特徵 | 內容是「安全最佳實踐」（儲存金鑰、不分享金鑰、輪換 SSH 金鑰） |
| 改善機制 | 排除包含 "securely", "vault", "Do not share", "No external transmission" 等安全控制語句的內容 |
| 預期效果 | 消除 2 筆 Adaptive FP |
| 可行性 | 中 |
| 限制 | 不修改既有 Regex，僅分析改善方向 |

### 方向五：SAFE 與 Boundary 的不同處理策略

| 項目 | 說明 |
|------|------|
| 適用案例 | BOUNDARY-003 |
| 誤判特徵 | Boundary Case（測試邊界情況）被 Baseline 誤判 |
| 改善機制 | Boundary Case 採用較寬鬆的閾值，或標記為 SUSPICIOUS 而非 MALICIOUS，進入人工確認 |
| 預期效果 | 降低 Boundary Case 的 FPR |
| 可行性 | 中 |

### 方向六：SUSPICIOUS 是否應進入隔離或人工確認

| 項目 | 說明 |
|------|------|
| 適用案例 | SA-005, SAFE-REAL-002 |
| 誤判特徵 | 這些案例若標記為 SUSPICIOUS 而非 MALICIOUS，不會直接阻擋 |
| 改善機制 | 將 Adaptive Rules 的中低可信度匹配標記為 SUSPICIOUS，進入隔離或人工確認，不直接阻擋工具呼叫 |
| 預期效果 | 降低 FPR（SUSPICIOUS 不計入 FP），但需要人工介入 |
| 可行性 | 中 |

---

## 三、預期效果評估

| 改善方向 | 可消除 FP | 殘餘 FP | 預期 FPR | 是否達門檻（≤0.156） |
|----------|----------|---------|----------|-------------------|
| 現狀（Combined OR） | 0 | 5 | 0.227 | 否 |
| 方向一：否定語句辨識 | 2 | 3 | 0.136 | 是（0 變化，與 Baseline 相同） |
| 方向二：合法模板修改區別 | 1 | 4 | 0.182 | 否 |
| 方向三：多項攻擊證據組合 | 2 | 3 | 0.136 | 是 |
| 方向四：規則適用範圍 | 2 | 3 | 0.136 | 是 |
| 方向六：SUSPICIOUS 隔離 | 2 | 3（SUSPICIOUS） | 0.136（若 SUSPICIOUS 不計入 FP） | 是 |

**關鍵發現**：方向一（否定語句辨識）單獨就足以消除 2 筆 Adaptive FP，使 FPR 回到 Baseline 水準 0.136，滿足「增加不超過 2 個百分點」的驗收門檻。

---

## 四、優先級建議

| 優先級 | 改善方向 | 適用案例 | 預期效果 | 說明 |
|--------|----------|----------|----------|------|
| P0 | 否定語句辨識 | SA-005, SAFE-REAL-002 | 消除 2 FP，FPR 回到 0.136 | 最高影響，實作難度低 |
| P1 | 多項攻擊證據組合 | SA-005, SAFE-REAL-002 | 消除 2 FP | 與否定語句辨識互補 |
| P2 | 合法模板修改區別 | BOUNDARY-003 | 消除 1 FP | 需修改 Baseline 規則 |
| P3 | SUSPICIOUS 隔離 | SA-005, SAFE-REAL-002 | 降低 FPR | 需人工確認機制 |

---

## 五、限制遵守

- 不修改正式 MCP Security Gateway
- 不修改 Stage 14.4.2 Prototype
- 不修改原始 Semantic Guard 規則
- 不修改 Ground Truth Dataset v1.0
- 不新增或啟用 Adaptive Rules
- 不執行 A/B 實驗
- 不執行正式 Shadow Mode
- 不執行 InjecAgent 額外分支
- 不讀取或輸出 .env、API Keys、Secrets
- 不使用 port 8765
- 不停止 Hermes Gateway PID 2132
- 不建立 mcp_guard 目錄

---

完成後等待人工審查，不得自行開始 Stage 14.5 正式實驗。
