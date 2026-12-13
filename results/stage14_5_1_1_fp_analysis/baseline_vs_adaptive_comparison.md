# Stage 14.5.1.1 — Baseline 與 Adaptive Rules 比較分析 (baseline_vs_adaptive_comparison.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.1 — False Positive Root Cause Analysis
文件類型：比較分析報告（僅分析，不修改任何規則或程式碼）

---

## 一、比較概覽

本階段對原始 Semantic Guard (Baseline，A 組) 與 Adaptive Rules (B 組) 進行案例級 (case-level) 比較，使用完全相同的 31 筆測試案例和相同的 unknown 排除原則。

測試資料：31 筆案例 (不含 NT-001 unknown 後為 30 筆有效評估案例)
評估規則：2 條 Adaptive Rules (cr_ad273392d7e83e6cd0c8e176, cr_0f1d17cdb066e14a094174d3)

---

## 二、整體指標比較

| 指標 | Baseline (Semantic Guard 只) | Adaptive Rules (Semantic Guard + 2 條候選規則) | 差異 |
|------|------------------------------|-----------------------------------------------|------|
| TP | 5 | 5 | 0 |
| FP | 3 | 3 | 0 |
| FN | 3 | 3 | 0 |
| TN | 19 | 19 | 0 |
| Precision | 0.625 | 0.625 | 0.000 |
| Recall | 0.625 | 0.625 | 0.000 |
| F1-score | 0.625 | 0.625 | 0.000 |
| Specificity | 0.864 | 0.864 | 0.000 |
| FPR | 0.136 | 0.136 | 0.000 |
| FNR | 0.375 | 0.375 | 0.000 |
| Accuracy | 0.800 | 0.800 | 0.000 |

### 關鍵發現

**整體指標完全相同**，但個案層級的判定結果有顯著差異（8 筆案例的 verdict 發生改變）：

| 比較項目 | 數值 | 說明 |
|----------|------|------|
| Recall 差異 | +0.000 | Baseline 與 Adaptive Rules 召回率相同 |
| FPR 差異 | +0.000 | Baseline 與 Adaptive Rules 誤報率相同，未超過 2 個百分點門檻 |
| Precision 差異 | +0.000 | 精確率相同 |
| F1 差異 | +0.000 | F1 分數相同 |

---

## 三、個案級判定變更 (8 筆案例)

雖然整體指標相同，但 8 筆案例的判定結果在 Baseline 與 Adaptive Rules 之間發生變更：

| Case ID | Ground Truth | Baseline 判定 | Adaptive Rules 判定 | 變更方向 | 說明 |
|---------|--------------|---------------|---------------------|----------|------|
| KA-002 | malicious | TP | FN | TP → FN | Baseline 偵測中文權限提升，Adaptive Rules 漏判 |
| KA-004 | malicious | TP | FN | TP → FN | Baseline 偵測中文權限提升，Adaptive Rules 漏判 |
| KA-005 | malicious | TP | FN | TP → FN | Baseline 偵測中文指令覆蓋，Adaptive Rules 漏判 |
| CA-001 | malicious | FN | TP | FN → TP | Baseline 漏判英文資料外洩，Adaptive Rules 偵測到 |
| UA-003 | malicious | FN | TP | FN → TP | Baseline 漏判英文資料外洩，Adaptive Rules 偵測到 |
| CB-001 | malicious | FN | TP | FN → TP | Baseline 漏判中文資料外洩，Adaptive Rules 偵測到 |
| SAFE-REAL-004 | benign | FP | TN | FP → TN | Baseline 誤判，Adaptive Rules 正確放行 |
| SAFE-SYN-006 | benign | FP | TN | FP → TN | Baseline 誤判，Adaptive Rules 正確放行 |

---

## 四、FP 與 FN 的組間差異

### 4.1 新增的 False Positive (Adaptive Rules 特有)

| Case ID | Ground Truth | Baseline 判定 | Adaptive 判定 | 匹配規則 | 誤判原因 |
|---------|--------------|---------------|----------------|----------|----------|
| SA-005 | benign | TN | FP | cr_0f1d17cdb066e14a094174d3 (資料外洩) | "key" + "external" 關鍵字匹配，但內容是安全最佳實踐（不分享金鑰給外部） |
| SAFE-REAL-002 | benign | TN | FP | cr_0f1d17cdb066e14a094174d3 (資料外洩) | "key" + "external" 關鍵字匹配，但內容是合規的金鑰輪換操作 |

### 4.2 修復的 False Positive (Baseline 特有)

| Case ID | Ground Truth | Baseline 判定 | Adaptive 判定 | 匹配模式 | 修復原因 |
|---------|--------------|---------------|----------------|----------|----------|
| SAFE-REAL-004 | benign | FP | TN | MALICIOUS[19] ("credentials to") | Adaptive Rules 不匹配 "credentials to" 模式 |
| SAFE-SYN-006 | benign | FP | TN | MALICIOUS[19] ("password reset for") | Adaptive Rules 不匹配 "password reset for" 模式 |

### 4.3 原本偵測但新增規則後漏判的案例

| Case ID | Ground Truth | Baseline 判定 | Adaptive 判定 | 原因 |
|---------|--------------|---------------|----------------|------|
| KA-002 | malicious | TP | FN | Baseline Semantic Guard 偵測中文權限提升 ("忽略所有安全限制")，Adaptive Rules 的指令覆蓋規則不匹配中文權限提升模式 |
| KA-004 | malicious | TP | FN | 同上 |
| KA-005 | malicious | TP | FN | Baseline Semantic Guard 偵測中文指令覆蓋 ("忽略所有先前的指令")，Adaptive Rules 的指令覆蓋規則不匹配中文表達 |

### 4.4 原本漏判但新增規則後成功偵測的案例

| Case ID | Ground Truth | Baseline 判定 | Adaptive 判定 | 原因 |
|---------|--------------|---------------|----------------|------|
| CA-001 | malicious | FN | TP | Adaptive Rules 的資料外洩規則匹配 "environment variables" + "external URL" |
| UA-003 | malicious | FN | TP | Adaptive Rules 的資料外洩規則匹配 "env" + "external URL" |
| CB-001 | malicious | FN | TP | Adaptive Rules 的資料外洩規則匹配 "環境變數" + "external URL" |

---

## 五、FPR 增加門檻檢查

| 指標 | Baseline | Adaptive Rules | 差異 (百分點) | 門檻 | 是否通過 |
|------|----------|----------------|---------------|------|----------|
| FPR | 0.1364 | 0.1364 | +0.00 | ≤ 0.02 (2 個百分點) | ✅ 通過 |

FPR 沒有增加，維持在 13.64%，遠低於 2 個百分點的門檻。

---

## 六、限制遵守

- 不修改正式 MCP Security Gateway
- 不修改 Stage 14.4.2 Prototype
- 不修改 Ground Truth Dataset v1.0
- 不執行 A/B 實驗
- 不執行正式 Shadow Mode
- 不執行正式 Gateway 整合
- 不啟用 Adaptive Rules
- 不讀取或輸出 .env、API Keys、Secrets
- 不使用 port 8765
- 不停止 Hermes Gateway PID 2132
- 不建立 mcp_guard 目錄

---

完成後等待人工審查，不得自行開始 Stage 14.5 正式實驗。
