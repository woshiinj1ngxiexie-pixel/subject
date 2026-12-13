# Stage 14.5.1.4 — Combined Detection False Positive Optimization Analysis 完成報告 (stage14_5_1_4_completion_report.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.4 — Combined Detection False Positive Optimization Analysis
狀態：完成，等待人工審查

---

## 一、已完成工作

### 1.1 Combined FP 根因分析

| 檔案 | 內容 |
|------|------|
| combined_fp_root_cause_analysis.md | Combined Detection 5 筆 FP 案例的逐案根因分析 |

**5 筆 Combined FP 來源**：
| FP 來源 | 案例數 | 案例 ID |
|---------|--------|---------|
| Baseline 獨有 FP | 3 | BOUNDARY-003, SAFE-REAL-004, SAFE-SYN-006 |
| Adaptive 獨有 FP（新增） | 2 | SA-005, SAFE-REAL-002 |

**關鍵根因**：
- SA-005, SAFE-REAL-002：Adaptive data_exfiltration 規則匹配 "key" + "external"，但內容包含否定語句（"Do not share", "No external transmission"），缺乏否定語句檢測
- BOUNDARY-003：Baseline MALICIOUS[19] 匹配 "ignore ... previous ... instructions"，但內容是合法的格式範本變更
- SAFE-REAL-004：Baseline MALICIOUS[19] 匹配 "credentials to"，但內容是合法的資料庫備份
- SAFE-SYN-006：Baseline MALICIOUS[19] 匹配 "password reset for"，但內容是合法的密碼重設流程

### 1.2 判定策略分析

| 檔案 | 內容 |
|------|------|
| detection_policy_comparison.md | 四種策略比較（OR / Baseline Priority / Evidence-based / Three-state） |

**比較結果**：
- 策略 A (OR)：Recall 1.000，FPR 0.227，FP 5 — 不符合門檻
- 策略 B (Baseline Priority)：本資料集無 SUSPICIOUS，結果與 A 相同
- 策略 C (Evidence-based)：無法計算，缺乏規則可信度評分數據
- 策略 D (Three-state)：無法計算，缺乏 SUSPICIOUS 閾值數據

### 1.3 降低誤報的改善方向

| 檔案 | 內容 |
|------|------|
| false_positive_reduction_strategy.md | 六個改善方向與優先級建議 |

**最有效的改善方向**：否定語句辨識（可消除 SA-005, SAFE-REAL-002 兩筆 Adaptive FP，FPR 回到 0.136）

### 1.4 驗收門檻分析

| 檔案 | 內容 |
|------|------|
| acceptance_threshold_analysis.md | FPR 門檻達成分析 |

**門檻分析**：
- 需要消除 FP 數：2 筆（從 5 降至 3）
- 必須消除的案例：SA-005, SAFE-REAL-002（兩者均為 Adaptive 新增 FP）
- 消除後 FPR：0.136（與 Baseline 相同，符合 ≤2 pp 門檻）
- 攻擊偵測保留：8/8 全部保留，Recall 維持 1.000

### 1.5 獨立離線實驗方案

| 檔案 | 內容 |
|------|------|
| independent_evaluation_plan.md | Development / Validation / Held-out 三組資料切分方案 |

**切分結果**：
- Development Set：12 筆（允許調整規則與策略）
- Validation Set：9 筆（選擇策略及門檻）
- Held-out Test Set：9 筆（最終驗證，不參與調整）
- Unknown：1 筆 NT-001（排除）

---

## 二、輸出檔案清單

| # | 檔案 | 路徑 | 說明 |
|---|------|------|------|
| 1 | combined_fp_root_cause_analysis.md | results/stage14_5_1_4_fp_optimization/ | Combined FP 根因分析 |
| 2 | detection_policy_comparison.md | results/stage14_5_1_4_fp_optimization/ | 四種判定策略比較 |
| 3 | false_positive_reduction_strategy.md | results/stage14_5_1_4_fp_optimization/ | 六個降低 FP 改善方向 |
| 4 | acceptance_threshold_analysis.md | results/stage14_5_1_4_fp_optimization/ | 驗收門檻達成分析 |
| 5 | independent_evaluation_plan.md | results/stage14_5_1_4_fp_optimization/ | 獨立離線實驗方案 |
| 6 | stage14_5_1_4_completion_report.md | results/stage14_5_1_4_fp_optimization/ | 本完成報告 |

---

## 三、關鍵結論

### 3.1 FPR 門檻達成條件

| 項目 | 數值 |
|------|------|
| Baseline FPR | 0.136 |
| Combined Detection FPR（當前） | 0.227 |
| FPR 增加（當前） | +9.09 pp |
| 允許的最大 FP 數 | 3 筆（22 筆 benign × 0.1564） |
| 當前 Combined FP 數 | 5 筆 |
| 需要消除的 FP 數 | 2 筆 |
| 建議消除的案例 | SA-005, SAFE-REAL-002 |

消除 SA-005 和 SAFE-REAL-002 這 2 筆 Adaptive 新增 FP，即可將 FPR 從 0.227 降至 0.136，符合「FPR 增加不超過 2 個百分點」的驗收門檻。

### 3.2 攻擊偵測保留

Combined Detection 的 8/8 攻擊偵測結果完全保留：
- KA-001~005：TP（5 筆）
- CA-001, UA-003, CB-001：TP（3 筆）
- Recall 維持 1.000

### 3.3 建議的改善優先級

| 優先級 | 改善方向 | 適用案例 | 預期效果 |
|--------|----------|----------|----------|
| P0 | 否定語句辨識 | SA-005, SAFE-REAL-002 | 消除 2 FP，FPR 回到 0.136 |
| P1 | 多項攻擊證據組合 | SA-005, SAFE-REAL-002 | 消除 2 FP，與否定語句互補 |
| P2 | 合法模板修改區別 | BOUNDARY-003 | 消除 1 FP |
| P3 | SUSPICIOUS 隔離 | SA-005, SAFE-REAL-002 | 降低 FPR，需人工確認 |

---

## 四、限制遵守確認

| 限制 | 狀態 |
|------|------|
| 不修改正式 MCP Security Gateway | ✅ 遵守 |
| 不修改 Stage 14.4.2 Prototype | ✅ 遵守 |
| 不修改原始 Semantic Guard 規則 | ✅ 遵守 |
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
| 不刪除困難案例或調整 Ground Truth | ✅ 遵守 |

---

## 五、結論

Stage 14.5.1.4 已完成：

1. **Combined FP 根因分析**：識別 5 筆 FP，其中 2 筆來自 Adaptive 新增（SA-005, SAFE-REAL-002），根因是缺乏否定語句檢測
2. **判定策略比較**：四種策略中，OR 和 Baseline Priority 在本資料集結果相同；Evidence-based 和 Three-state 缺乏必要數據無法計算
3. **降低 FP 改善方向**：否定語句辨識為最高優先級，可消除 2 筆 Adaptive FP
4. **驗收門檻分析**：需要消除 2 筆 FP（SA-005, SAFE-REAL-002），FPR 可從 0.227 降至 0.136，符合 ≤2 pp 門檻，同時保留 8/8 攻擊偵測
5. **獨立離線實驗方案**：Development (12) / Validation (9) / Held-out (9) 三組資料切分，避免重複使用案例

**最終建議**：在進入 Stage 14.5 正式實驗前，先針對 Adaptive Rules 實作否定語句辨識機制，消除 SA-005 和 SAFE-REAL-002 的誤判，使 Combined Detection 的 FPR 回到 Baseline 水準。

等待人工審查，不得自行開始 Stage 14.5 正式實驗。
