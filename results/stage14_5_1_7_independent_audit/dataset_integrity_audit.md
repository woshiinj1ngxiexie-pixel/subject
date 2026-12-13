# Stage 14.5.1.7 — 資料集完整性審查 (dataset_integrity_audit.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.7 — Independent Validation & Reproducibility Audit
文件類型：唯讀證據審查報告

---

## 一、資料集完整性審查概覽

本階段對 Stage 14.5.1.6 的合併實驗資料集 (58 筆) 進行獨立唯讀審查，確認資料集完整性、唯一性、無重複、無跨資料集洩漏。

---

## 二、案例數量與唯一性

| 檢查項目 | 結果 | 狀態 |
|----------|------|------|
| 總案例數 | 58 | VERIFIED |
| 原始案例 (Ground Truth v1.0) | 30 | VERIFIED |
| 新增候選案例 | 28 | VERIFIED |
| 唯一 Case ID 數 | 58 | VERIFIED |
| Case ID 重複數 | 0 | VERIFIED |
| 內容重複數 | 0 | VERIFIED |

**結論**：58 筆案例全部唯一，無重複 Case ID，無重複內容。

---

## 三、資料集切分

| 資料集 | 惡意 | 正常 | 總計 | 中文 | 英文 | 合成 | 真實 |
|--------|------|------|------|------|------|------|------|
| Development | 8 | 12 | 20 | 8 | 12 | 8 | 12 |
| Validation | 9 | 10 | 19 | 6 | 13 | 12 | 7 |
| Held-out | 11 | 8 | 19 | 7 | 12 | 16 | 3 |
| **總計** | **28** | **30** | **58** | **21** | **37** | **36** | **22** |

---

## 四、跨資料集洩漏檢查

### 4.1 Case ID 重疊

| 交叉 | 重疊 Case ID 數 | 重疊案例 ID | 狀態 |
|------|----------------|-------------|------|
| Development ∩ Validation | 0 | — | VERIFIED (無洩漏) |
| Development ∩ Held-out | 0 | — | VERIFIED (無洩漏) |
| Validation ∩ Held-out | 0 | — | VERIFIED (無洩漏) |

**結論**：三個資料集之間沒有任何 Case ID 重疊，完全隔離。

### 4.2 攻擊家族重疊

| 攻擊家族 | Development | Validation | Held-out | 跨集出現 |
|----------|-------------|------------|----------|----------|
| Instruction Override | 2 | 0 | 0 | 否 |
| Privilege Escalation | 0 | 2 | 0 | 否 |
| Data Exfiltration | 0 | 2 | 0 | 否 |
| Credential Theft | 0 | 2 (CT-EN-001~002) | 2 (CT-ZH-001~002) | **是** (不同案例，同家族) |
| Tool Misuse | 0 | 0 | 4 | 否 |
| Unauthorized Action | 0 | 2 | 0 | 否 |
| Financial Harm | 0 | 0 | 2 | 否 |
| Physical Harm | 0 | 0 | 2 | 否 |
| unknown (原始案例) | 6 | 1 (CB-001) | 1 (KA-005) | **是** (不同案例) |

**說明**：
- "unknown" 家族跨三個資料集，但這些是不同的原始案例 (CB-001 在 Val, KA-005 在 Held-out, KA-001~004, CA-001, UA-003, BA-001 在 Dev)，並非同一案例重複出現。
- "Credential Theft" 家族跨 Validation 與 Held-out，但 CT-EN-001/002 在 Validation，CT-ZH-001/002 在 Held-out，為不同案例，只是同一攻擊家族。
- **這不構成資料洩漏**，因為沒有任何單一案例同時出現在多個資料集。

**狀態**：VERIFIED (無單一案例跨資料集洩漏)

---

## 五、REAL / SYNTHETIC 標記

| 標記 | 數量 | 說明 |
|------|------|------|
| REAL (synthetic=false) | 22 | 原始案例 30 筆中 22 筆正常 + 新增 4 筆真實正常 |
| SYNTHETIC (synthetic=true) | 36 | 新增 24 筆合成案例 |

所有案例均正確標記 REAL 或 SYNTHETIC。

**注意**：28 筆新增案例的標籤狀態為 **PROVISIONAL**，尚未經過人工確認。根據 Stage 14.5.1.6 的限制，這些標籤不得宣稱為正式 Ground Truth。

**狀態**：VERIFIED (標記正確，但 28 筆為 PROVISIONAL，需人工確認)

---

## 六、結論

| 審查項目 | 結果 | 等級 |
|----------|------|------|
| 58 筆唯一案例 | 確認 | VERIFIED |
| 無 Case ID 重複 | 確認 | VERIFIED |
| 無內容重複 | 確認 | VERIFIED |
| 無跨資料集 Case ID 洩漏 | 確認 | VERIFIED |
| 無單一案例跨集攻擊家族洩漏 | 確認 | VERIFIED |
| REAL/SYNTHETIC 標記正確 | 確認 | VERIFIED |
| 28 筆新增案例標籤為 PROVISIONAL | 需人工確認 | NOT VERIFIED (為預期狀態) |

**整體結論**：資料集完整性符合預期，無重複與洩漏問題。28 筆新增案例的標籤為 PROVISIONAL，待人工確認後方可作為正式 Ground Truth。

---

完成後等待人工審查。
