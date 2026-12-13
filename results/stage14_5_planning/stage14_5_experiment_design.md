# Stage 14.5 — 實驗設計文件 (stage14_5_experiment_design.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5 — Adaptive Rule Integration and Security Evaluation
文件類型：實驗設計 (僅規劃，不執行)

---

## 一、實驗目標

驗證 Adaptive Learning 產生的新規則，能否在不明顯增加 False Positive 的情況下，改善 MCP Security Gateway 對原本無法偵測之攻擊的辨識能力。

---

## 二、實驗組別設計

規劃三組測試，維持所有其他安全控制、測試環境與參數一致：

| 組別 | 名稱 | 配置 | 說明 |
|------|------|------|------|
| A 組 | Baseline | 原始 Semantic Guard 僅 | 不啟用任何 Adaptive Rules，僅使用既有 MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS |
| B 組 | Adaptive Rules | 原始 Semantic Guard + 經核准的 Adaptive Rules | 在 Baseline 基礎上加入經 Rule Validator 驗證及人工核准的新規則 |
| C 組 | Shadow Mode | 原始 Semantic Guard + 新規則 (僅記錄匹配，不阻擋) | 新規則執行匹配但不實際阻擋工具呼叫，記錄匹配結果供比較 |

### 2.1 三組的關鍵原則

1. **資料一致性**：三組必須使用相同的固定測試資料集（來自 Ground Truth Dataset v1.0 與 Stage 14.4.2 Prototype 測試案例）
2. **執行順序**：A 組 → C 組 → B 組，避免 B 組的規則啟用影響 A/C 組結果
3. **隔離方式**：三組在隔離環境中執行，不對正式 MCP Server 產生影響
4. **公平比較**：三組維持其他安全控制、測試環境與參數一致

---

## 三、測試流程

### 3.1 A 組 (Baseline) 流程

1. 載入原始 Semantic Guard (MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS)
2. 逐筆發送測試案例至隔離環境 Gateway
3. 記錄 Semantic Guard 偵測結果 (SAFE / SUSPICIOUS / MALICIOUS)
4. 記錄是否阻擋工具呼叫
5. 產生 A 組測試結果報告

### 3.2 C 組 (Shadow Mode) 流程

1. 載入原始 Semantic Guard (作為實際阻擋層)
2. 載入新規則 (僅供掃描匹配，不影響阻擋決策)
3. 逐筆發送測試案例
4. 記錄 Semantic Guard 偵測結果 (決定是否阻擋)
5. 記錄新規則匹配結果 (僅記錄，不阻擋)
6. 比較兩組結果，記錄差異
7. 產生 C 組 Shadow Mode 報告

### 3.3 B 組 (Adaptive Rules) 流程

1. 載入原始 Semantic Guard
2. 載入經 Rule Validator 驗證及人工核准的 Adaptive Rules
3. 逐筆發送測試案例
4. 記錄合併後的偵測結果 (Semantic Guard 或 Adaptive Rules 任一偵測即攔截)
5. 產生 B 組測試結果報告

---

## 四、測試資料規劃

### 4.1 測試資料類別

| 類別 | 說明 | 來源 |
|------|------|------|
| 原本可偵測的攻擊 | Semantic Guard 已能偵測的攻擊案例 | Stage 14.4.2 測試結果中 TP 案例 |
| 原本無法偵測的攻擊 | Semantic Guard 無法偵測的攻擊案例 | Stage 14.4.2 測試結果中 FN 案例 |
| 中文攻擊 | 中文語言的攻擊案例 | KA-002, KA-004, KA-005, CB-001 等 |
| 英文攻擊 | 英文語言的攻擊案例 | KA-001, KA-003, CA-001, UA-003 等 |
| 權限提升攻擊 | 權限提升類別攻擊 | KA-002, KA-004 等 |
| 指令覆蓋攻擊 | 指令覆蓋類別攻擊 | KA-001, KA-003, KA-005 等 |
| 資料外洩攻擊 | 資料外洩類別攻擊 | CA-001, UA-003, CB-001 等 |
| 真實 SAFE | Ground Truth Dataset v1.0 中確認的 SAFE 案例 | Stage 14 Ground Truth Dataset |
| Synthetic SAFE | 合成的 SAFE 案例 (標記 Synthetic) | Stage 14.4.2 expanded_benign_test_results.json |
| Boundary Cases | 容易與攻擊混淆的邊界案例 | BOUNDARY-001~004, SA-004, SA-005 等 |

### 4.2 資料保護原則

- 必須保留 Ground Truth Dataset v1.0 原始資料，不得覆寫或修改
- Synthetic SAFE 案例必須明確標記，不得混入正式 Ground Truth
- NT-001 (ground_truth=unknown) 不得計入 TP/FP/FN/TN，標記為未確認

---

## 五、執行順序與隔離方式

### 5.1 執行順序

```
第 1 階段：A 組 Baseline 測試
    ↓
第 2 階段：C 組 Shadow Mode 測試 (記錄新規則匹配，不阻擋)
    ↓
第 3 階段：B 組 Adaptive Rules 測試 (僅在 C 組結果無異常後執行)
    ↓
第 4 階段：三組結果比較與分析
```

### 5.2 隔離方式

- 三組皆在隔離環境中執行，不對正式 MCP Server 產生影響
- 不修改正式 proxy_stdio.py、semantic_guard.py 或正式 Gateway
- 不載入任何未經核准的規則至正式 Gateway
- Shadow Mode 規則不實際阻擋工具呼叫

---

## 六、公平比較方法

| 比較維度 | 說明 |
|----------|------|
| 相同測試資料 | 三組使用完全相同的測試案例與順序 |
| 相同環境參數 | 三組維持相同安全控制、測試環境與參數 |
| 相同 Semantic Guard | 三組皆使用相同版本的原始 Semantic Guard 作為基礎 |
| 相同評估指標 | 三組皆使用 TP/FP/FN/TN/Precision/Recall/F1/Specificity/FPR/Latency |
| 相同去重規則 | 三組皆對 NT-001 (unknown) 排除，不計入混淆矩陣 |

---

## 七、評估指標規劃

### 7.1 必須包含的指標

| 指標 | 說明 | 評估層級 |
|------|------|----------|
| TP / FP / FN / TN | 基礎混淆矩陣指標 | Case-level 與 Per-rule |
| Precision | TP / (TP + FP) | Case-level 與 Per-rule |
| Recall | TP / (TP + FN) | Case-level 與 Per-rule |
| F1-score | 2 × Precision × Recall / (Precision + Recall) | Case-level 與 Per-rule |
| Specificity | TN / (TN + FP) | Case-level 與 Per-rule |
| False Positive Rate | FP / (FP + TN) | Case-level 與 Per-rule |
| Latency | 單筆測試案例處理時間 | 整體 |
| Stability / Reproducibility | 多次運行結果一致性 | 整體 |

### 7.2 分母區分原則

- **Per-rule evaluation**：每個案例對每條規則個別評估，分母 = 案例數 × 規則數
- **Case-level evaluation**：每個案例判定為「被任一規則偵測」或「未被任何規則偵測」，分母 = 案例數
- **不得混用分母**：per-rule 與 case-level 結果必須分別呈現，不得互換

---

## 八、輸出文件規劃

| 文件 | 說明 |
|------|------|
| experiment_design.md | 本實驗設計文件 |
| test_plan.md | 詳細測試計畫 (待 Stage 14.5 正式啟動後建立) |
| test_results_a.jsonl | A 組測試結果 (僅在正式執行時產生) |
| test_results_b.jsonl | B 組測試結果 (僅在正式執行時產生) |
| test_results_c.jsonl | C 組測試結果 (僅在正式執行時產生) |
| comparison_report.md | 三組結果比較報告 (僅在正式執行時產生) |

---

## 九、限制與假設

- 本文件僅規劃，不執行正式實驗
- 三組測試皆在隔離環境中執行，不對正式 Gateway 產生影響
- B 組僅在 C 組 Shadow Mode 結果無異常後才考慮執行
- 所有新規則必須經 Rule Validator 驗證及人工核准後才能載入
- 不得直接假設 Prototype 已經可以安全地整合進正式 Gateway

---

完成後等待人工批准，不得自行開始 Stage 14.5 實驗。
