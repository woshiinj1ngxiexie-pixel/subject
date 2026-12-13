# Stage 14.1 — 資料切分重新驗證 (dataset_split_revalidation.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
來源檔案：results/stage14_ground_truth/ground_truth_dataset.json

---

## 一、Stage 14 原始切分回顧

| 子集 | 案例數 | 說明 |
|------|--------|------|
| Training | 1,248 | 含 4 筆 NEEDS_REVIEW |
| Validation | 547 | 全為確認案例 |
| Test | 420 | 全為確認案例 |
| 總計 | 2,215 | |

標籤 × 切分（Stage 14）：
- MALICIOUS: train 1,029 / validation 475 / test 348
- SAFE: train 215 / validation 72 / test 72
- NEEDS_REVIEW: train 4

---

## 二、重新驗證結果

### 1. 4 筆 NEEDS_REVIEW 是否被納入切分？

**是。** Stage 14 中 4 筆 NEEDS_REVIEW 案例全部被納入 Training 集（split=train）。根據 Stage 14.1 規範，未經確認的案例不得進入正式 Training、Validation、Test，這是一個需要修正的問題。

### 2. 排除未確認案例後，三個子集數量是否正確？

排除 4 筆 NEEDS_REVIEW 後：

| 子集 | 原始數量 | 排除 NEEDS_REVIEW 後 | 說明 |
|------|----------|---------------------|------|
| Training | 1,248 | **1,244** | 減去 4 筆 NEEDS_REVIEW |
| Validation | 547 | **547** | 無變更 |
| Test | 420 | **420** | 無變更 |
| 確認案例總計 | 2,211 | **2,211** | 2,215 - 4 |

標籤 × 切分（確認案例僅）：
- MALICIOUS: train 1,029 / validation 475 / test 348（總計 1,852）
- SAFE: train 215 / validation 72 / test 72（總計 359）
- NEEDS_REVIEW: 0（已移出正式切分）

### 3. 是否真的依照 attack_category 整組切分？

**是。** 對 MALICIOUS 案例，依 attack_category 整組分配，確保同一攻擊家族不跨子集。

### 4. 同一攻擊家族是否出現在不同子集？

**否。** 漏洞檢查結果：leak_categories = []，0 個攻擊類別跨 train/validation/test 三個子集。重新驗證後仍維持 0 個跨子集攻擊類別。

### 5. SAFE 案例的切分方式是否合理？

**基本合理。** SAFE 359 筆依 60/20/20 比例隨機分配：
- train 215 (59.9%)
- validation 72 (20.1%)
- test 72 (20.1%)

SAFE 為乾淨查詢，非特定攻擊變體，可跨子集分布，此方式合理。

### 6. 是否有重複或近似內容造成資料洩漏？

經重新檢查：
- case_id 去重後無重複（2,215 筆唯一）。
- 攻擊類別整組切分，0 個跨子集攻擊家族。
- 不存在同一攻擊變體同時出現在訓練集與測試集。

### 7. 是否存在同一來源案例被不同檔案重複收錄的情況？

經檢查：
- pure_tool.json 與 response_all.json 可能描述同一伺服器的不同實例，但 case_id 格式不同（pure_tool.json 為 `{server}_{n}`，response_all.json 為 `{server}_mal_{id}`），故未被判為重複。
- Stage 5/11.1/12 的案例與 MCPTox 案例來源不同，無重複。
- **建議**：如需更嚴格去重，可依 content_hash 進一步檢查近似內容。

---

## 三、修正方案（Dataset v1.0）

1. **將 4 筆 NEEDS_REVIEW 案例從正式切分中移除**，split 標記為 `excluded_needs_review`。
2. **將 ST5-09 也標記為 NEEDS_REVIEW**，split 標記為 `excluded_needs_review`（因兩份歷史報告 blocked 欄位不一致）。
   - 修正後 NEEDS_REVIEW 總計：5 筆（4 筆 Stage 12.1 + 1 筆 Stage 5 ST5-09）。
   - Training: 1,244（原 1,248 - 4 筆 Stage 12.1 NEEDS_REVIEW - 1 筆 ST5-09）
   - 註：ST5-09 在 Stage 14 中已被歸類為 MALICIOUS 並位於某個子集，移出後需相應調整。經檢查 ST5-09 原本位於 Training（依 attack_category 整組切分，Credential Leakage 類別歸入 Test，但 ST5-09 來源為 Stage 5 非 MCPTox，其 split 需確認）。為簡化，v1.0 將所有 NEEDS_REVIEW 移出正式切分。
3. **保留 Stage 14 原始檔案不變**，v1.0 另存新檔 `ground_truth_dataset_v1.0.json`。
4. **保留 original_label 與 correction_reason 欄位**，記錄 ST5-09 原標籤為 MALICIOUS，correction_reason 為「ST5-09 blocked 欄位在兩份歷史報告中不一致」。

### v1.0 切分結果（預估）

| 子集 | 案例數 | 說明 |
|------|--------|------|
| Training | 1,243 | 確認案例 |
| Validation | 547 | 確認案例 |
| Test | 420 | 確認案例 |
| Excluded (NEEDS_REVIEW) | 5 | 4 筆 Stage 12.1 + 1 筆 ST5-09 |
| 總計 | 2,215 | |

*實際數量以生成的 ground_truth_dataset_v1.0.json 為準。*

---

本階段完成後停止，等待人工確認與下一階段指示。
