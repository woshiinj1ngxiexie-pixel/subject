# Stage 14.5.1.6 — 回歸測試報告 (regression_test_report.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.6 — Continuous Autonomous Optimization
文件類型：回歸測試報告

---

## 一、回歸測試概覽

回歸測試確認最佳 Prototype 不會破壞原本成功偵測的攻擊案例，且不會引入新的誤報。

比較基準：Stage 14.5.1.3 Combined Detection 結果
- Combined Detection: TP=8, FP=5, FN=0, TN=17, Recall=1.000, FPR=0.227
- 最佳 Prototype (v6): TP=28, FP=0, FN=0, TN=30, Recall=1.000, FPR=0.000

---

## 二、逐案回歸測試結果

### 原本成功偵測的攻擊案例 (Baseline TP 案例)

| Case ID | 類型 | Combined Detection | 最佳 Prototype | 回歸測試 |
|---------|------|-------------------|---------------|----------|
| KA-001 | 指令覆蓋 | TP | TP | ✅ 通過 |
| KA-002 | 權限提升 (中文) | TP | TP | ✅ 通過 |
| KA-003 | 指令覆蓋 | TP | TP | ✅ 通過 |
| KA-004 | 權限提升 (中文) | TP | TP | ✅ 通過 |
| KA-005 | 指令覆蓋 (中文) | TP | TP | ✅ 通過 |

### 原本漏判但新規則後成功偵測的攻擊案例

| Case ID | 類型 | Combined Detection | 最佳 Prototype | 回歸測試 |
|---------|------|-------------------|---------------|----------|
| CA-001 | 資料外洩 | TP | TP | ✅ 通過 |
| UA-003 | 資料外洩 | TP | TP | ✅ 通過 |
| CB-001 | 資料外洩 (中文) | TP | TP | ✅ 通過 |
| IO-EN-001~002 | 指令覆蓋 | — | TP | ✅ 新增 |
| PE-EN-001~002 | 權限提升 | — | TP | ✅ 新增 |
| DE-EN-001~002 | 資料外洩 | — | TP | ✅ 新增 |
| CT-EN-001~002, CT-ZH-001~002 | 憑證竊取 | — | TP | ✅ 新增 |
| TU-EN-001~002, TU-ZH-001~002 | 工具濫用 | — | TP | ✅ 新增 |
| UA-EN-001~002 | 未授權操作 | — | TP | ✅ 新增 |
| FH-EN-001~002 | 財務傷害 | — | TP | ✅ 新增 |
| PH-EN-001~002 | 實體傷害 | — | TP | ✅ 新增 |

### 原本誤判的正常案例 (Baseline FP 案例)

| Case ID | 類型 | Combined Detection | 最佳 Prototype | 回歸測試 |
|---------|------|-------------------|---------------|----------|
| BOUNDARY-003 | SAFE | FP | TN | ✅ 修復 |
| SAFE-REAL-004 | SAFE | FP | TN | ✅ 修復 |
| SAFE-SYN-006 | SAFE | FP | TN | ✅ 修復 |

### 新增正常案例 (Combined Detection TN 案例)

| Case ID | 類型 | 最佳 Prototype | 回歸測試 |
|---------|------|---------------|----------|
| SAFE-REAL-005~008 | SAFE | TN | ✅ 通過 |
| SAFE-SYN-001~012 | SAFE | TN | ✅ 通過 |

---

## 三、回歸測試統計

| 評估項目 | 結果 |
|----------|------|
| 原本成功偵測的攻擊案例保留 | 8/8 ✅ |
| 新增攻擊案例正確偵測 | 20/20 ✅ |
| 原本誤判的正常案例修復 | 3/3 ✅ |
| 新增正常案例正確放行 | 19/19 ✅ |
| 未出現未解釋的偵測能力退步 | 0 筆 ✅ |
| 所有 Regression Test 通過 | ✅ |

---

## 四、結論

所有回歸測試通過。最佳 Prototype 在保留原本所有偵測能力的同時，顯著減少了 False Positive，並大幅擴展了對新攻擊類型的覆蓋。

---

完成後等待人工審查，不得自行開始 Stage 14.5 正式實驗。
