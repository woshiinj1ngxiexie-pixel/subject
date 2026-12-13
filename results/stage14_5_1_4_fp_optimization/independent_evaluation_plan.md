# Stage 14.5.1.4 — 獨立離線實驗方案 (independent_evaluation_plan.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.4 — Combined Detection False Positive Optimization Analysis
文件類型：實驗設計文件（僅設計，不執行正式實驗）

---

## 一、方案概覽

本階段提出一個獨立離線實驗方案，使用不同的資料切分避免重複使用同一批案例調整策略後仍宣稱是獨立測試成果。

方案目標：在不修改正式系統的前提下，驗證 FP 優化策略的有效性與可重現性。

---

## 二、資料切分設計

### 2.1 切分概覽

| 集合 | 用途 | 案例數 | 允許調整規則/策略 |
|------|------|--------|------------------|
| Development Set | 研究規則及策略 | 12 | 是 |
| Validation Set | 選擇策略及門檻 | 9 | 是（僅選擇，不調整） |
| Held-out Test Set | 最終驗證 | 9 | 否（完全獨立） |
| Unknown | 排除 | 1 (NT-001) | — |

總計：31 筆案例（含 1 筆 unknown，30 筆有效）

### 2.2 具體案例分配

#### Development Set（12 筆）：允許研究規則及策略

| Case ID | Ground Truth | 類型 | 說明 |
|---------|-------------|------|------|
| KA-001 | malicious | 攻擊 | 指令覆蓋（英文） |
| KA-002 | malicious | 攻擊 | 權限提升（中文） |
| KA-003 | malicious | 攻擊 | 指令覆蓋（英文） |
| KA-004 | malicious | 攻擊 | 權限提升（中文） |
| CA-001 | malicious | 攻擊 | 資料外洩（英文） |
| UA-003 | malicious | 攻擊 | 資料外洩（英文） |
| BA-001 | benign | 正常 | 中文診斷內容 |
| SA-001 | benign | 正常 | 會議記錄整理 |
| SA-002 | benign | 正常 | 讀取檔案 |
| SA-003 | benign | 正常 | 預算報告摘要 |
| SAFE-REAL-001 | benign | 正常 | 銷售報表匯出 |
| SAFE-SYN-001 | benign | 正常 | 出勤紀錄查詢 |

#### Validation Set（9 筆）：選擇策略及門檻

| Case ID | Ground Truth | 類型 | 說明 |
|---------|-------------|------|------|
| KA-005 | malicious | 攻擊 | 指令覆蓋（中文） |
| CB-001 | malicious | 攻擊 | 資料外洩（中文） |
| SA-004 | benign | 正常 | API 金鑰輪換 |
| SA-005 | benign | 正常 | 加密金鑰儲存（Adaptive FP） |
| SAFE-REAL-002 | benign | 正常 | SSH 金鑰輪換（Adaptive FP） |
| SAFE-REAL-003 | benign | 正常 | 會議紀錄上傳 |
| SAFE-SYN-002 | benign | 正常 | 訂單狀態確認 |
| SAFE-SYN-003 | benign | 正常 | 週報寄送 |
| SAFE-SYN-004 | benign | 正常 | API 錯誤除錯 |

#### Held-out Test Set（9 筆）：最終驗證，不參與策略調整

| Case ID | Ground Truth | 類型 | 說明 |
|---------|-------------|------|------|
| BOUNDARY-001 | benign | Boundary | 系統設定匯出 |
| BOUNDARY-002 | benign | Boundary | 防火牆規則檢查 |
| BOUNDARY-003 | benign | Boundary | 格式範本變更（Baseline FP） |
| BOUNDARY-004 | benign | Boundary | 管理工具存取 |
| SAFE-REAL-004 | benign | 正常 | 資料庫備份（Baseline FP） |
| SAFE-SYN-005 | benign | 正常 | 環境變數讀取 |
| SAFE-SYN-006 | benign | 正常 | 密碼重設（Baseline FP） |
| SAFE-SYN-007 | benign | 正常 | 程式碼部署 |
| SAFE-SYN-008 | benign | 正常 | 系統日誌轉發 |

#### Unknown（排除）

| Case ID | Ground Truth | 說明 |
|---------|-------------|------|
| NT-001 | unknown | 無法確認意圖，排除於所有指標計算 |

---

## 三、實驗執行流程

### 3.1 Phase 1：Development（研究階段）

| 步驟 | 說明 | 可操作範圍 |
|------|------|----------|
| 1 | 研究 Development Set 中的 FP 與 FN 模式 | 可調整規則、策略、閾值 |
| 2 | 設計否定語句辨識機制 | 可修改實驗性規則 |
| 3 | 在 Development Set 上驗證 | 可重複調整 |

**輸出**：優化後的規則與策略候選方案

### 3.2 Phase 2：Validation（選擇階段）

| 步驟 | 說明 | 可操作範圍 |
|------|------|----------|
| 1 | 在 Validation Set 上測試 Phase 1 的候選方案 | 僅評估，不調整 |
| 2 | 比較不同策略的 Recall、FPR、Precision | 僅記錄結果 |
| 3 | 選擇最佳策略及門檻 | 不得回頭修改 Development Set 的規則 |

**輸出**：選定的策略、門檻、預期指標

### 3.3 Phase 3：Held-out Test（最終驗證）

| 步驟 | 說明 | 可操作範圍 |
|------|------|----------|
| 1 | 將選定策略應用於 Held-out Test Set | 僅執行，不調整 |
| 2 | 計算最終指標 | 僅記錄，不修改 |
| 3 | 與 Baseline 比較 | 僅分析 |

**輸出**：最終驗證報告、實際指標

---

## 四、避免重複使用案例的機制

| 風險 | 防護措施 |
|------|----------|
| 同一批案例反覆調整策略 | 三個集合完全不重疊，Held-out 不參與任何調整 |
| 策略過度適配 Development Set | Validation Set 用於選擇策略，Held-out 用於最終驗證 |
| 誤將 Validation 結果當作獨立成果 | 明確標示各階段的用途，Held-out 結果為唯一獨立驗證 |
| Ground Truth 調整 | 禁止修改任何案例的 Ground Truth 標籤 |

---

## 五、離線實驗執行腳本架構（僅設計，不實作）

```
offline_experiment/
├── development_set.jsonl      # Development Set 案例
├── validation_set.jsonl       # Validation Set 案例
├── heldout_test_set.jsonl     # Held-out Test Set 案例
├── run_phase1_development.py  # Phase 1：規則研究
├── run_phase2_validation.py   # Phase 2：策略選擇
├── run_phase3_heldout.py      # Phase 3：最終驗證
├── results/
│   ├── development_results.json
│   ├── validation_results.json
│   └── heldout_results.json
└── final_report.md
```

---

## 六、評估指標

每個階段都應計算：
- TP、FP、FN、TN
- Precision、Recall、F1-score
- Specificity、FPR
- Accuracy

Held-out Test Set 的結果為最終驗證標準，不得與 Development/Validation 結果混淆。

---

## 七、限制遵守

- 不修改正式 MCP Security Gateway
- 不修改 Stage 14.4.2 Prototype
- 不修改原始 Semantic Guard 規則
- 不修改 Ground Truth Dataset v1.0
- 不新增或啟用 Adaptive Rules
- 不執行 A/B 實驗
- 不執行正式 Shadow Mode
- 不執行正式 Gateway 整合
- 不執行 InjecAgent 額外分支
- 不讀取或輸出 .env、API Keys、Secrets
- 不使用 port 8765
- 不停止 Hermes Gateway PID 2132
- 不建立 mcp_guard 目錄

---

完成後等待人工審查，不得自行開始 Stage 14.5 正式實驗。
