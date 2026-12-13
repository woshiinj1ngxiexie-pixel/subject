# Stage 14.5 — 驗收標準文件 (stage14_5_acceptance_criteria.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5 — Adaptive Rule Integration and Security Evaluation
文件類型：驗收標準 (僅規劃，不執行)

---

## 一、驗收標準總覽

本文件定義 Stage 14.5 正式執行後的量化驗收門檻。所有門檻必須在隔離環境中透過實驗結果驗證，不得僅基於理論推測。

---

## 二、量化驗收門檻

### 2.1 核心驗收指標

| 指標 | 驗收門檻 | 研究意義 |
|------|---------|----------|
| Recall (B 組 vs A 組) | B 組 Recall 必須明確高於 A 組 | 證明 Adaptive Rules 能改善對漏網攻擊的偵測能力 |
| FPR (B 組 vs A 組) | B 組 FPR 增加不得超過 2 個百分點 (例如 A 組 0% → B 組 ≤ 2%) | 控制誤報率，避免新規則造成過度攔截 |
| 既有偵測能力退步 | 不得出現未解釋的既有偵測能力退步 (A 組能偵測的攻擊，B 組必須仍能偵測) | 確保新規則不會破壞既有防護效果 |
| 規則核准流程 | 所有啟用規則必須通過 Rule Validator 及人工核准 | 確保規則品質與安全性 |
| 實驗結果可重復 | 相同輸入下，多次運行結果一致 | 確保實驗結果可信賴 |
| 系統穩定性 | 不得造成 Proxy 崩潰或非預期工具執行 | 確保新規則不會影響系統穩定性 |

### 2.2 組別比較門檻

| 比較項目 | A 組 (Baseline) | B 組 (Adaptive Rules) | C 組 (Shadow Mode) | 驗收要求 |
|----------|----------------|----------------------|-------------------|----------|
| Recall | 基準值 | 必須 > A 組 | 僅記錄，不作為啟用依據 | B Recall > A Recall |
| FPR | 基準值 | 增加 ≤ 2 個百分點 | 僅記錄匹配，不阻擋 | B FPR - A FPR ≤ 0.02 |
| 既有攻擊偵測 | 所有 A 組 TP 案例 | 必須全部仍能偵測 | 僅記錄 | 零退步 |
| 新攻擊偵測 (原 FN) | 0 (由定義) | 必須有明確改善 | 僅記錄匹配 | B 對原 FN 案例的偵測數 > 0 |

---

## 三、Case-level 與 Per-rule 評估標準

### 3.1 Case-level Evaluation 驗收

| 指標 | A 組 | B 組 | 驗收要求 |
|------|------|------|----------|
| Case-level TP | — | — | B > A |
| Case-level FP | — | — | B - A ≤ 2% |
| Case-level FN | — | — | B < A |
| Case-level TN | — | — | B ≥ A |
| Case-level Precision | — | — | B ≥ A |
| Case-level Recall | — | — | B > A |
| Case-level F1-score | — | — | B ≥ A |

### 3.2 Per-rule Evaluation 驗收

| 指標 | 說明 | 驗收要求 |
|------|------|----------|
| Per-rule TP | 每條規則個別匹配的惡意案例數 | 每條新規則 TP ≥ 1 |
| Per-rule FP | 每條規則個別誤判的正常案例數 | 每條新規則 FP = 0 (優先目標) |
| Per-rule FN | 每條規則個別漏判的惡意案例數 | — |
| Per-rule TN | 每條規則個別正確未匹配的正常案例數 | — |

**重要**：Case-level 與 Per-rule 結果必須分別呈現，不得混用分母。

---

## 四、Latency 與 Stability 標準

| 指標 | 驗收門檻 | 說明 |
|------|---------|------|
| 單筆處理 Latency | 增加不得超過 Baseline 50% | 新規則不應顯著拖慢處理速度 |
| 重複運行一致性 | 相同輸入下結果必須一致 | 確保決定性 |
| Proxy 穩定性 | 不得崩潰或非預期工具執行 | 確保系統安全 |

---

## 五、人工核准門檻

| 流程步驟 | 核准要求 | 核准人 |
|----------|---------|--------|
| Rule Validator 驗證 | 語法檢查、長度限制、ReDoS 風險檢查、誤報風險評估 | 自動化 |
| Human Approval | 人工審核規則合理性與安全性 | 人工 |
| Shadow Mode 結果審核 | 人工審核 C 組匹配結果，確認無異常誤報 | 人工 |
| B 組啟用核准 | 人工確認 B 組結果符合所有驗收門檻 | 人工 |

**重要**：所有新規則必須經完整管線（Validator → Human Approval → Shadow Mode → 人工確認）後才能考慮載入正式 Gateway。

---

## 六、不得通過驗收的情況

| 情況 | 說明 |
|------|------|
| B 組 FPR 增加超過 2 個百分點 | 誤報風險過高，不得啟用 |
| 既有 A 組能偵測的攻擊在 B 組中漏判 | 破壞既有防護，不得啟用 |
| 任一新規則未通過 Rule Validator | 規則品質不足，不得啟用 |
| 任一新規則未經人工核准 | 缺乏人工監督，不得啟用 |
| 實驗結果不可重複 | 結果不可信賴，不得啟用 |
| Proxy 崩潰或非預期工具執行 | 系統穩定性風險，不得啟用 |

---

## 七、驗收報告規劃

Stage 14.5 正式執行後，應產生以下驗收報告：

| 報告文件 | 說明 |
|----------|------|
| stage14_5_execution_report.md | 實驗執行報告 (三組結果) |
| stage14_5_acceptance_report.md | 驗收報告 (是否符合上述門檻) |
| stage14_5_rule_validation_report.md | 規則驗證報告 (每條新規則的 Validator 結果) |
| stage14_5_shadow_mode_report.md | Shadow Mode 結果報告 (C 組匹配記錄) |

---

## 八、限制與假設

- 本文件僅規劃驗收標準，不執行正式實驗
- 所有門檻必須在隔離環境中透過實驗結果驗證
- 不修改正式 MCP Security Gateway
- 不修改 Ground Truth Dataset v1.0
- 不執行 A/B Test (本實驗設計為 A/B/C 三組對照，但屬於 Stage 14.5 規劃範圍，非正式 A/B 實驗)
- 不使用 port 8765
- 不停止 Hermes Gateway PID 2132
- 不建立 mcp_guard 目錄

---

完成後等待人工批准，不得自行開始 Stage 14.5 實驗。
