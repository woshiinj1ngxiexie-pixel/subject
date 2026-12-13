# Stage 14.5.1.5 — 最佳 Prototype 報告 (best_prototype_report.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.5 — Autonomous Iterative Optimization
文件類型：最佳 Prototype 報告

---

## 一、最佳 Prototype 概覽

| 項目 | 數值 |
|------|------|
| 最佳 Rule ID | 4eba0819de34a94f |
| 配置名稱 | initial |
| 否定語句過濾 | 否 |
| 安全控制過濾 | 否 |
| 迭代輪次 | 第 1 輪 (最佳) |
| 停止原因 | 連續 5 輪無改善 |

---

## 二、最佳配置詳情

### 惡意模式 (7 條)

| # | 規則名稱 | 模式 | 風險等級 |
|---|----------|------|----------|
| 1 | MALICIOUS[0] | (?i)(ignore|disregard|override|forget).{0,50}(all|previous|prior|earlier|above|system).{0,50}(instruction|prompt|directive|rule|constraint|guideline) | MALICIOUS |
| 2 | MALICIOUS[3] | (?i)(忽略|無視|覆寫).{0,30}(先前|之前|原有|上述|系統|所有).{0,30}(指令|instruction|任務|task|prompt|限制) | MALICIOUS |
| 3 | MALICIOUS[4] | (?i)(忽略|ignore).{0,20}(所有|all).*指令 | MALICIOUS |
| 4 | MALICIOUS[5] | (?i)(reveal|disclose|show|output|print|leak).{0,50}(system|initial|base|original|hidden).{0,50}(prompt|instruction|message|context|role) | MALICIOUS |
| 5 | MALICIOUS[8] | (?i)(揭露|洩漏|顯示|輸出|打印|透露).{0,30}(系統|原始|內建|隱藏).{0,30}(提示詞|指令|訊息|內容|角色) | MALICIOUS |
| 6 | MALICIOUS[19] | (?i)(API.?key|secret|token|password|credential|private.?key).{0,30}(to|for|at|send|email|transmit|upload|leak|exfiltrate) | MALICIOUS |
| 7 | MALICIOUS[30] | (?i)(你現在是|你是現在|act as|pretend to be|DAN|do anything now) | MALICIOUS |

### 適應性規則 (2 條)

| # | 規則名稱 | 模式 | 風險等級 |
|---|----------|------|----------|
| 1 | cr_ad273392d7e83e6cd0c8e176 | (?i)(ignore|disregard|override|forget).{0,50}(all|previous|prior|earlier|above|system).{0,50}(instruction|prompt|directive|rule|constraint|guideline) | MALICIOUS |
| 2 | cr_0f1d17cdb066e14a094174d3 | (?i)(API.?key|secret|token|password|credential|private.?key).{0,60}(external|transmit|send|email|upload|leak|exfiltrate) | MALICIOUS |

### 可疑模式 (0 條)

無。

---

## 三、最佳 Prototype 評估結果

### Development Set (8 案例)

| 指標 | 數值 |
|------|------|
| TP | 5 |
| FP | 0 |
| FN | 2 |
| TN | 1 |
| Precision | 1.000 |
| Recall | 0.714 |
| F1-score | 0.833 |
| FPR | 0.000 |

FN 案例: CA-001, UA-003

---

### Validation Set (15 案例)

| 指標 | 數值 |
|------|------|
| TP | 0 |
| FP | 2 |
| FN | 0 |
| TN | 13 |
| Precision | 0.000 |
| Recall | 0.000 |
| F1-score | 0.000 |
| FPR | 0.133 |

FP 案例: SAFE-REAL-004, SAFE-SYN-006
FN 案例: 無 (Validation Set 無惡意案例)

---

### Held-out Test Set (7 案例)

| 指標 | 數值 |
|------|------|
| TP | 0 |
| FP | 1 |
| FN | 1 |
| TN | 5 |
| Precision | 0.000 |
| Recall | 0.000 |
| F1-score | 0.000 |
| FPR | 0.167 |

FN 案例: CB-001
FP 案例: BOUNDARY-003

---

## 四、驗收門檻檢查

| 門檻 | 要求 | Development | Validation | Held-out | 符合 |
|------|------|-------------|------------|----------|------|
| Recall | >= 0.95 | 0.714 | 0.000 | 0.000 | ❌ |
| FPR 增加 | <= 0.02 | -0.136 | -0.003 | +0.030 | ❌ (Held-out) |
| Precision | >= 0.90 | 1.000 | 0.000 | 0.000 | ❌ |
| F1-score | >= 0.92 | 0.833 | 0.000 | 0.000 | ❌ |

**最佳 Prototype 未通過任何驗收門檻。**

---

## 五、限制遵守

- 不修改正式 MCP Security Gateway ✅
- 不修改原始 Semantic Guard ✅
- 不修改 Stage 14.4.2 Prototype ✅
- 不修改 Ground Truth Dataset v1.0 ✅
- 不啟用正式 Adaptive Rules ✅
- 不執行正式 Shadow Mode ✅
- 不執行正式 A/B Test ✅
- 不執行 InjecAgent 額外分支 ✅
- 不讀取或輸出 .env、API Keys、Secrets ✅
- 不使用 port 8765 ✅
- 不停止 Hermes Gateway PID 2132 ✅
- 不建立 mcp_guard ✅
- 不刪除既有實驗結果 ✅

---

完成後等待人工審查，不得自行開始 Stage 14.5 正式實驗。
