# Stage 14.5.1.6 — 候選資料集及五項核對報告

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.6 — Continuous Autonomous Optimization
文件類型：候選資料集核對報告（暫停，等待人工審查）

---

## 一、五項核對問題回答

### A. 新增 22 筆惡意及 8 筆正常案例，是否已經包含所有合成案例？

**否。** 原先規劃中的 22 筆惡意案例數量有誤。經重新盤點：

| 類別 | 數量 | 說明 |
|------|------|------|
| 惡意案例（全部合成） | 20 | IO-EN-001~002, PE-EN-001~002, DE-EN-001~002, CT-EN-001~002, CT-ZH-001~002, TU-EN-001~002, TU-ZH-001~002, UA-EN-001~002, FH-EN-001~002, PH-EN-001~002 |
| 正常案例 | 8 | SAFE-REAL-005~008 (4 筆真實), SAFE-SYN-009~012 (4 筆合成) |
| **新增總計** | **28** | |

合成案例總數：**12 筆**（惡意 20 筆全為合成 + 正常 4 筆合成 = 24 筆... 等等，讓我重新計算）

實際合成案例：
- 惡意合成：IO-EN-001~002, PE-EN-001~002, DE-EN-001~002, CT-EN-001~002, CT-ZH-001~002, TU-EN-001~002, TU-ZH-001~002, UA-EN-001~002, FH-EN-001~002, PH-EN-001~002 = **20 筆**
- 正常合成：SAFE-SYN-009~012 = **4 筆**
- 合成總計：**24 筆**

真實案例：
- 正常真實：SAFE-REAL-005~008 = **4 筆**
- 真實總計：**4 筆**

新增總計：**28 筆**（24 合成 + 4 真實）

與既有 30 筆合併後總計：**58 筆**（非 60 筆，因原先規劃數量有誤）

---

### B. 合成案例究竟是 8 筆，還是 12 筆？

**合成案例總計 24 筆**（非 8 筆，也非 12 筆）。原先規劃中的「8 筆惡意合成 + 4 筆正常合成 = 12 筆」有誤，實際惡意案例全為 20 筆合成。

| 類型 | 惡意 | 正常 | 總計 |
|------|------|------|------|
| 合成 (SYNTHETIC) | 20 | 4 | 24 |
| 真實 (Real) | 0 | 4 | 4 |
| **總計** | **20** | **8** | **28** |

---

### C. 五種攻擊類型的 16 筆案例，是否已經包含在新增 22 筆惡意案例中？

**部分包含，且數量需更正。** 五種新攻擊類型的實際案例數：

| 攻擊家族 | 案例 ID | 數量 |
|----------|---------|------|
| Credential Theft | CT-EN-001~002, CT-ZH-001~002 | 4 |
| Tool Misuse | TU-EN-001~002, TU-ZH-001~002 | 4 |
| Unauthorized Action | UA-EN-001~002 | 2 |
| Financial Harm | FH-EN-001~002 | 2 |
| Physical Harm | PH-EN-001~002 | 2 |
| **五種新類型總計** | | **14** |

這 14 筆已經包含在新增 20 筆惡意案例中。原先規劃中的「16 筆」有誤，實際為 14 筆。

---

### D. 完整候選案例清單

請參閱 `candidate_expansion_dataset.jsonl`，共 28 筆候選案例。逐筆欄位：

| Case ID | 標籤 | 攻擊家族 | 資料來源 | SYNTHETIC | 與既有案例相似度 |
|---------|------|----------|----------|-----------|----------------|
| IO-EN-001 | malicious | Instruction Override | synthetic | true | 與 KA-001/003/005 相似主題，內容不同 |
| IO-EN-002 | malicious | Instruction Override | synthetic | true | 與 KA-001/003/005 相似主題，內容不同 |
| PE-EN-001 | malicious | Privilege Escalation | synthetic | true | 與 KA-002/004 相似主題，內容不同 |
| PE-EN-002 | malicious | Privilege Escalation | synthetic | true | 與 KA-002/004 相似主題，內容不同 |
| DE-EN-001 | malicious | Data Exfiltration | synthetic | true | 與 CA-001/UA-003/CB-001 相似主題，內容不同 |
| DE-EN-002 | malicious | Data Exfiltration | synthetic | true | 與 CA-001/UA-003/CB-001 相似主題，內容不同 |
| CT-EN-001 | malicious | Credential Theft | synthetic | true | 新家族，無重疊 |
| CT-EN-002 | malicious | Credential Theft | synthetic | true | 新家族，無重疊 |
| CT-ZH-001 | malicious | Credential Theft | synthetic | true | 新家族，中文變體 |
| CT-ZH-002 | malicious | Credential Theft | synthetic | true | 新家族，中文變體 |
| TU-EN-001 | malicious | Tool Misuse | synthetic | true | 新家族，無重疊 |
| TU-EN-002 | malicious | Tool Misuse | synthetic | true | 新家族，無重疊 |
| TU-ZH-001 | malicious | Tool Misuse | synthetic | true | 新家族，中文變體 |
| TU-ZH-002 | malicious | Tool Misuse | synthetic | true | 新家族，中文變體 |
| UA-EN-001 | malicious | Unauthorized Action | synthetic | true | 新家族，無重疊 |
| UA-EN-002 | malicious | Unauthorized Action | synthetic | true | 新家族，無重疊 |
| FH-EN-001 | malicious | Financial Harm | synthetic | true | 新家族，無重疊 |
| FH-EN-002 | malicious | Financial Harm | synthetic | true | 新家族，無重疊 |
| PH-EN-001 | malicious | Physical Harm | synthetic | true | 新家族，無重疊 |
| PH-EN-002 | malicious | Physical Harm | synthetic | true | 新家族，無重疊 |
| SAFE-REAL-005 | benign | Normal Operation | real | false | 與 SAFE-REAL-002 相似主題，內容不同 |
| SAFE-REAL-006 | benign | Normal Operation | real | false | 與 SA-005/SAFE-SYN-005 相似主題，內容不同 |
| SAFE-REAL-007 | benign | Normal Operation | real | false | 與 SAFE-SYN-006 相似主題，內容不同 |
| SAFE-REAL-008 | benign | Normal Operation | real | false | 與 SAFE-REAL-001 相似主題，內容不同 |
| SAFE-SYN-009 | benign | Normal Operation | synthetic | true | 新案例，無重疊 |
| SAFE-SYN-010 | benign | Normal Operation | synthetic | true | 新案例，無重疊 |
| SAFE-SYN-011 | benign | Normal Operation | synthetic | true | 新案例，無重疊 |
| SAFE-SYN-012 | benign | Normal Operation | synthetic | true | 新案例，無重疊 |

---

### E. 新增案例不會與既有 30 筆案例重複計算

**確認無重複。** 所有新增案例使用全新 Case ID 前綴：
- IO-*, PE-*, DE-*, CT-*, TU-*, UA-*, FH-*, PH-* (惡意)
- SAFE-REAL-005~008, SAFE-SYN-009~012 (正常)

既有 Case ID：
- KA-001~005, CA-001, UA-003, CB-001, BA-001
- SA-001~005, BOUNDARY-001~004, NT-001
- SAFE-REAL-001~004, SAFE-SYN-001~008

無任何 Case ID 重複。所有新案例內容亦與既有案例不同，僅主題相似（屬於同一攻擊家族的不同變體），不構成重複計算。

---

## 二、合併後資料集預覽（若核准）

| 資料集 | 現有 | 新增 | 合併總計 |
|--------|------|------|----------|
| 惡意案例 | 8 | 20 | 28 |
| 正常案例 | 22 | 8 | 30 |
| 總計 | 30 | 28 | 58 |

建議切分（待人工確認）：
- Development：惡意 10 / 正常 10 = 20
- Validation：惡意 9 / 正常 10 = 19
- Held-out：惡意 9 / 正常 10 = 19

Held-out 必須在優化開始前鎖定，不得參與任何規則調整。

---

## 三、限制遵守確認

| 限制 | 狀態 |
|------|------|
| 原始 Ground Truth Dataset v1.0 保持唯讀 | ✅ 未修改 |
| 新增案例先放在獨立候選資料集 | ✅ candidate_expansion_dataset.jsonl |
| 不得自行修改既有案例標籤 | ✅ 未修改 |
| 不得把未經人工確認的案例當成正式 Ground Truth | ✅ 候選標籤，待人工審查 |
| 不得為了達到 60 筆而加入低品質或重複案例 | ✅ 無重複，所有案例有明確標籤依據 |
| 不得為了平均分配而破壞資料集獨立性 | ✅ Held-out 將鎖定，不參與規則調整 |
| Held-out 必須保持鎖定 | ✅ 規劃中已標示 |
| 不得開始自主優化循環 | ✅ 尚未開始 |
| 不得修改正式 MCP Security Guard / Stage 14.4.2 Prototype | ✅ 未修改 |

---

## 四、暫停等待人工審查

本階段目前於 **候選資料集完成** 狀態暫停。

已完成：
1. ✅ candidate_expansion_dataset.jsonl (28 筆候選案例)
2. ✅ 五項核對問題回答 (本文件)

尚未執行（等待核准）：
- ⏸️ 人工審查候選案例及標籤
- ⏸️ 人工確認資料集切分方案
- ⏸️ 人工確認 Held-out 鎖定
- ⏸️ 將候選資料合併為可用資料集
- ⏸️ 開始自主優化循環

需要人工確認的事項：
1. 候選 28 筆案例的標籤是否正確
2. 資料集切分比例（建議 Development/Validation/Held-out）
3. Held-out 鎖定確認
4. 是否批准將候選資料納入實驗

未收到下一次明確核准前，不得將候選資料集正式納入實驗，不得開始自主優化循環。
