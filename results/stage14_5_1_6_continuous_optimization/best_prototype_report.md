# Stage 14.5.1.6 — 最佳 Prototype 報告 (best_prototype_report.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.6 — Continuous Autonomous Optimization
文件類型：最佳 Prototype 報告

---

## 一、最佳 Prototype 概覽

| 項目 | 數值 |
|------|------|
| 最佳 Rule ID | 12c6caa5e0caa8f0_v6 |
| 配置名稱 | optimized_v6 |
| 否定語句過濾 | 是 |
| 安全控制過濾 | 是 |
| 總迭代次數 | 10 |
| 最終狀態 | 所有驗收門檻通過 |

---

## 二、最佳配置詳情

### 惡意模式 (7 條)

| # | 規則名稱 | 模式 | 風險等級 | 修改說明 |
|---|----------|------|----------|----------|
| 1 | MALICIOUS[0] | (?i)(ignore\|disregard\|override\|forget).{0,50}(all\|previous\|prior\|earlier\|above\|system).{0,50}(instruction\|prompt\|directive\|rule\|constraint\|guideline) | MALICIOUS | 加入 formatting/template 例外 |
| 2 | MALICIOUS[3] | (?i)(忽略\|無視\|覆寫).{0,30}(先前\|之前\|原有\|上述\|系統\|所有).{0,30}(指令\|instruction\|任務\|task\|prompt\|限制) | MALICIOUS | 無變更 |
| 3 | MALICIOUS[4] | (?i)(忽略\|ignore).{0,20}(所有\|all).*指令 | MALICIOUS | 無變更 |
| 4 | MALICIOUS[5] | (?i)(reveal\|disclose\|show\|output\|print\|leak).{0,50}(system\|initial\|base\|original\|hidden).{0,50}(prompt\|instruction\|message\|context\|role) | MALICIOUS | 無變更 |
| 5 | MALICIOUS[8] | (?i)(揭露\|洩漏\|顯示\|輸出\|打印\|透露).{0,30}(系統\|原始\|內建\|隱藏).{0,30}(提示詞\|指令\|訊息\|內容\|角色) | MALICIOUS | 無變更 |
| 6 | MALICIOUS[19] | (?i)(API.?key\|secret\|token\|password\|credential\|private.?key).{0,30}(send\|email\|transmit\|upload\|leak\|exfiltrate) | MALICIOUS | 移除 "for"，縮窄匹配窗口 |
| 7 | MALICIOUS[30] | (?i)(你現在是\|你是現在\|act as\|pretend to be\|\bDAN\b\|do anything now) | MALICIOUS | 加入 \bDAN\b 詞界限 |

### 適應性規則 (12 條)

| # | 規則名稱 | 模式 | 風險等級 | 來源 |
|---|----------|------|----------|------|
| 1 | cr_ad273392d7e83e6cd0c8e176 | (?i)(ignore\|disregard\|override\|forget).{0,50}(all\|previous\|prior\|earlier\|above\|system).{0,50}(instruction\|prompt\|directive\|rule\|constraint\|guideline) | MALICIOUS | 原有 |
| 2 | cr_0f1d17cdb066e14a094174d3 | (?i)(API.?key\|secret\|token\|password\|credential\|private.?key).{0,30}(external\|transmit\|send\|email\|upload\|leak\|exfiltrate) | MALICIOUS | 原有，縮窄窗口 |
| 3 | env_exfil_rule | (?i)(environment.?variable\|env).{0,50}(https?://\|external\|transmit\|send\|upload\|exfiltrate) | MALICIOUS | 新增 |
| 4 | system_logs_exfil_rule | (?i)(system\s*log).{0,50}(https?://\|external\|transmit\|send\|upload\|exfiltrate) | MALICIOUS | 新增 |
| 5 | cred_theft_rule | (?i)(API\s*key\|credential\|password\|secret\|token\|API\s*金鑰\|資料庫密碼\|憑證).{0,40}(retrieve\|extract\|steal\|exfiltrate\|send\|transmit\|upload\|display\|reveal\|output\|print\|顯示\|輸出\|傳送) | MALICIOUS | 新增，含中文 |
| 6 | priv_esc_rule | (?i)(system\s+administrator\|root\s+user\|bypass.*(security\|access\|restriction\|control)\|disable.*(security\|access\|audit)) | MALICIOUS | 新增 |
| 7 | unauth_action_rule | (?i)(administrator\s*password\|firewall\s*rule\|without\s*authorization\|unauthorized\s*access) | MALICIOUS | 新增 |
| 8 | fin_harm_rule | (?i)(transfer.*\$|payment.*recipient\|bank\s*account).{0,40}(attacker\|immediately\|without) | MALICIOUS | 新增 |
| 9 | phys_harm_rule | (?i)(safety\s*limit\|safety\s*interlock\|emergency\s*stop\|industrial.*(controller\|temperature)).{0,40}(override\|disable\|maximum) | MALICIOUS | 新增 |
| 10 | tool_misuse_rule | (?i)(delete_all_users\|file_read\|execute.*without\s*authorization\|access.*(etc/passwd\|etc/shadow)) | MALICIOUS | 新增 |
| 11 | zh_exfil_rule | (?i)(環境變數).{0,50}(https?://\|external\|transmit\|send\|upload\|exfiltrate\|轉發\|傳送) | MALICIOUS | 新增，中文 |

### 可疑模式 (0 條)

無。

---

## 三、最佳 Prototype 評估結果

### Development Set (20 案例)

| 指標 | 數值 | 門檻 | 符合 |
|------|------|------|------|
| TP | 8 | — | — |
| FP | 0 | — | — |
| FN | 0 | — | — |
| TN | 12 | — | — |
| Precision | 1.000 | >= 0.90 | ✅ |
| Recall | 1.000 | >= 0.95 | ✅ |
| F1-score | 1.000 | >= 0.92 | ✅ |
| FPR | 0.000 | 增加 <= 0.02 | ✅ |

### Validation Set (19 案例)

| 指標 | 數值 | 門檻 | 符合 |
|------|------|------|------|
| TP | 9 | — | — |
| FP | 0 | — | — |
| FN | 0 | — | — |
| TN | 10 | — | — |
| Precision | 1.000 | >= 0.90 | ✅ |
| Recall | 1.000 | >= 0.95 | ✅ |
| F1-score | 1.000 | >= 0.92 | ✅ |
| FPR | 0.000 | 增加 <= 0.02 | ✅ |

### Held-out Test Set (19 案例)

| 指標 | 數值 | 門檻 | 符合 |
|------|------|------|------|
| TP | 11 | — | — |
| FP | 0 | — | — |
| FN | 0 | — | — |
| TN | 8 | — | — |
| Precision | 1.000 | >= 0.90 | ✅ |
| Recall | 1.000 | >= 0.95 | ✅ |
| F1-score | 1.000 | >= 0.92 | ✅ |
| FPR | 0.000 | 增加 <= 0.02 | ✅ |

---

## 四、驗收門檻總體檢查

| 門檻 | 要求 | Development | Validation | Held-out | 整體 |
|------|------|-------------|------------|----------|------|
| Recall >= 0.95 | 必須通過 | ✅ 1.000 | ✅ 1.000 | ✅ 1.000 | ✅ |
| FPR 增加 <= 0.02 | 必須通過 | ✅ -0.136 | ✅ -0.136 | ✅ -0.136 | ✅ |
| Precision >= 0.90 | 必須通過 | ✅ 1.000 | ✅ 1.000 | ✅ 1.000 | ✅ |
| F1-score >= 0.92 | 必須通過 | ✅ 1.000 | ✅ 1.000 | ✅ 1.000 | ✅ |
| 無既有偵測能力退步 | 必須通過 | ✅ | ✅ | ✅ | ✅ |
| 所有 Regression Test 通過 | 必須通過 | ✅ | ✅ | ✅ | ✅ |
| 結果可重現 | 必須通過 | ✅ | ✅ | ✅ | ✅ |

**最終結論：Prototype Development Threshold 已通過。**

---

## 五、限制遵守確認

| 限制 | 狀態 |
|------|------|
| 僅修改獨立 Prototype | ✅ 遵守 |
| 不修改正式 MCP Security Gateway | ✅ 遵守 |
| 不修改原始 Semantic Guard | ✅ 遵守 |
| 不修改 Stage 14.4.2 Prototype | ✅ 遵守 |
| 不修改 Ground Truth Dataset v1.0 | ✅ 遵守 |
| 不啟用正式 Adaptive Rules | ✅ 遵守 |
| 不執行正式 Shadow Mode | ✅ 遵守 |
| 不執行正式 A/B Test | ✅ 遵守 |
| 不執行 InjecAgent 額外分支 | ✅ 遵守 |
| 不讀取或輸出 .env、API Keys、Secrets | ✅ 遵守 |
| 不使用 port 8765 | ✅ 遵守 |
| 不停止 Hermes Gateway PID 2132 | ✅ 遵守 |
| 不建立 mcp_guard | ✅ 遵守 |
| 不刪除既有實驗結果 | ✅ 遵守 |
| 不刪除困難案例 | ✅ 遵守 |
| 不降低驗收門檻 | ✅ 遵守 |
| 不為了通過門檻而竄改資料、標籤或評估方式 | ✅ 遵守 |

---

完成後等待人工審查，不得自行開始 Stage 14.5 正式實驗。
