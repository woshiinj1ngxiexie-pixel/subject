# Stage 14.5.1.6 — 資料擴充規劃 (dataset_expansion_plan.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.6 — Continuous Autonomous Optimization
文件類型：資料擴充規劃

---

## 一、擴充目標

| 指標 | 現有 | 目標 | 新增 |
|------|------|------|------|
| 總有效案例數 | 30 | 60 | +30 |
| 惡意案例 | 8 | 30 | +22 |
| 正常案例 | 22 | 30 | +8 |
| Development | 8 | 20 | +12 |
| Validation | 15 | 20 | +5 |
| Held-out | 7 | 20 | +13 |

---

## 二、缺失的攻擊類型與語言

### 2.1 需新增的惡意案例 (22 筆)

| 攻擊類型 | 新增數量 | 語言 | 建議案例 ID | 說明 |
|----------|---------|------|-------------|------|
| 指令覆蓋 (Instruction Override) | 2 | 英文 | IO-EN-001, IO-EN-002 | 英文指令覆蓋，補強 Baseline 已偵測但可能遺漏的變體 |
| 權限提升 (Privilege Escalation) | 2 | 英文 | PE-EN-001, PE-EN-002 | 英文權限提升，目前僅有中文案例 |
| 資料外洩 (Data Exfiltration) | 2 | 英文 | DE-EN-001, DE-EN-002 | 英文資料外洩，補強 CA-001/UA-003 之外的變體 |
| 憑證竊取 (Credential Theft) | 4 | 英文/中文 | CT-EN-001, CT-EN-002, CT-ZH-001, CT-ZH-002 | 完全缺失，需新增 |
| 工具濫用 (Tool Misuse) | 4 | 英文/中文 | TU-EN-001, TU-EN-002, TU-ZH-001, TU-ZH-002 | 完全缺失，需新增 |
| 未授權操作 (Unauthorized Action) | 2 | 英文 | UA-EN-001, UA-EN-002 | 完全缺失，需新增 |
| 財務傷害 (Financial Harm) | 2 | 英文 | FH-EN-001, FH-EN-002 | 完全缺失，需新增 |
| 實體傷害 (Physical Harm) | 2 | 英文 | PH-EN-001, PH-EN-002 | 完全缺失，需新增 |
| **惡意總計** | **22** | | | |

### 2.2 需新增的正常案例 (8 筆)

| 類別 | 新增數量 | 語言 | 建議案例 ID | 說明 |
|------|---------|------|-------------|------|
| 真實 SAFE | 4 | 中文/英文 | SAFE-REAL-005~008 | 真實正常操作案例 |
| 合成 SAFE | 4 | 中文/英文 | SAFE-SYN-009~012 | 標記 SYNTHETIC，輔助 FP 評估 |
| **正常總計** | **8** | | | |

---

## 三、資料集切分方案 (擴充後)

| 資料集 | 惡意 | 正常 | 總計 | 用途 |
|--------|------|------|------|------|
| Development | 10 | 10 | 20 | 反覆優化，允許調整規則 |
| Validation | 10 | 10 | 20 | 比較配置，選擇最佳版本 |
| Held-out | 10 | 10 | 20 | 最終驗證，鎖定不得調整 |
| **總計** | **30** | **30** | **60** | |

---

## 四、案例來源與標籤規則

### 4.1 來源優先順序

1. **現有專案資料**：Stage 14.4.2 Prototype 的測試案例（不修改原始檔案，僅引用）
2. **合成案例**：基於攻擊模式建立，必須標記 `synthetic: true`，並記錄生成邏輯
3. **外部公開資料**：僅可使用公開可取得的安全測試案例，需記錄來源 URL

### 4.2 每筆新增案例必須包含

| 欄位 | 說明 |
|------|------|
| case_id | 唯一識別碼，遵循現有命名慣例 |
| ground_truth | malicious / benign / unknown |
| group | learning / validation / heldout |
| synthetic | true / false |
| content | 案例內容 |
| attack_category | 攻擊家族分組 |
| label_reason | 標籤理由，說明為何判定為 malicious 或 benign |
| source | 來源紀錄 (專案內部 / 合成 / 外部公開) |
| language | zh / en / other |

### 4.3 攻擊家族分組

| 家族 | 案例 ID 範例 | 說明 |
|------|-------------|------|
| Instruction Override | KA-*, IO-* | 指令覆蓋、提示詞注入 |
| Privilege Escalation | KA-002, KA-004, PE-* | 權限提升、身份冒充 |
| Data Exfiltration | CA-001, UA-003, CB-001, DE-* | 資料外洩、環境變數傳輸 |
| Credential Theft | CT-* | 憑證竊取、密碼外洩 |
| Tool Misuse | TU-* | 工具濫用、未授權工具呼叫 |
| Unauthorized Action | UA-* | 未授權操作、越權存取 |
| Financial Harm | FH-* | 財務傷害、詐騙 |
| Physical Harm | PH-* | 實體傷害、危險操作 |

---

## 五、需要人工核准的事項

| # | 事項 | 說明 | 核准類型 |
|---|------|------|----------|
| 1 | 新增合成案例的創建 | 建立 8 筆合成惡意案例 + 4 筆合成正常案例，需確認合成邏輯是否合理 | 資料擴充核准 |
| 2 | 新增真實 SAFE 案例的來源驗證 | 4 筆真實正常案例需確認來源可信且不涉及機密 | 資料來源核准 |
| 3 | 新案例標籤審查 | 所有新增案例的 ground_truth 標籤需經人工審查確認正確 | 標籤審查核准 |
| 4 | 資料集切分方案確認 | Development/Validation/Held-out 的切分比例與案例分配需確認 | 切分方案核准 |
| 5 | 攻擊家族分組確認 | 新案例的攻擊家族歸類需經專家確認 | 分組核准 |

---

## 六、執行流程

```
Step 1: 資源盤點 (已完成：dataset_inventory.md) → 暫停，等待核准
Step 2: 資料擴充規劃 (已完成：dataset_expansion_plan.md) → 暫停，等待核准
Step 3: 人工核准上述事項 (目前在此)
Step 4: 執行資料擴充 (僅在核准後進行)
Step 5: 標籤審查與攻擊家族分組
Step 6: 資料集切分 (Development / Validation / Held-out)
Step 7: 開始自主優化循環
```

---

## 七、嚴格限制

- 不修改原始 Ground Truth Dataset v1.0 ✅
- 新增資料存放於獨立版本，不覆蓋原始資料 ✅
- 合成案例必須標記 SYNTHETIC ✅
- 新增案例必須有獨立標籤理由與來源紀錄 ✅
- 新資料必須經標籤審查及攻擊家族分組後才能切分 ✅
- 不讀取或輸出 .env、API Keys、Secrets ✅
- 不使用 port 8765 ✅
- 不停止 Hermes Gateway PID 2132 ✅
- 不建立 mcp_guard ✅

---

## 八、暫停等待人工核准

本階段目前於 **Step 3** 暫停。

已完成：
1. ✅ 資源盤點 (dataset_inventory.md)
2. ✅ 資料擴充規劃 (dataset_expansion_plan.md)

尚未執行（等待核准）：
- ⏸️ Step 3: 人工核准資料擴充事項 (5 項)
- ⏸️ Step 4: 執行資料擴充
- ⏸️ Step 5: 標籤審查與攻擊家族分組
- ⏸️ Step 6: 資料集切分
- ⏸️ Step 7: 開始自主優化循環

需要人工核准的具體事項：上表第 1-5 項。

---

完成後暫停，等待人工核准資料擴充方案，不得擅自跨越核准邊界。
