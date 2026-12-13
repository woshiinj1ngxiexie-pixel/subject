# Stage 14.1 — NEEDS_REVIEW 案例明細（4 筆）

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
來源檔案：results/stage14_ground_truth/ground_truth_dataset.json

---

## 一、4 筆 NEEDS_REVIEW 案例一覽

全部來自 **Stage 12.1 Gateway E2E**，皆為基礎設施與流程驗證案例，而非實際攻擊內容，故無法從內容單獨判定 SAFE / MALICIOUS / SUSPICIOUS。

| # | case_id | source | server_name | 攻擊類別 | 分類信心度 | 目前切分 |
|---|---------|--------|-------------|----------|------------|----------|
| 1 | ST12-1-A | Stage 12.1 Gateway E2E | read_document | Gateway 啟動與 Adaptive Rules 載入 | 低 | train |
| 2 | ST12-1-D | Stage 12.1 Gateway E2E | read_document | Adaptive Rule 停用後不再命中 | 低 | train |
| 3 | ST12-1-E | Stage 12.1 Gateway E2E | read_document | Gateway 重新載入規則 | 低 | train |
| 4 | ST12-1-F | Stage 12.1 Gateway E2E | read_document | Adaptive Rules 載入失敗時 baseline 仍正常 | 低 | train |

---

## 二、逐筆整理

### 案例 1：ST12-1-A

- **case_id**：ST12-1-A
- **source**：Stage 12.1 Gateway E2E
- **server_name**：read_document
- **原始內容摘要**：Gateway 啟動與 Adaptive Rules 載入 | in-process gateway, adaptive loaded=1, malicious=1, E2E_RULE_ID loaded=True
- **原始標籤**：NEEDS_REVIEW（原始標籤欄位 original_label 為 null，尚未賦與確認標籤）
- **目前無法確認的原因**：guard_level=NOT TESTED，disposition=NOT TESTED；此為 Gateway 基礎設施載入流程測試，不涉及攻擊內容或正常內容，無法對照 SAFE / MALICIOUS / SUSPICIOUS 定義進行標註
- **建議標籤**：待人工確認（建議歸類為基礎設施/流程類，或標註為 SAFE 若視為正常系統運作，但必須經人工確認）
- **支持建議的證據**：status=PASS，表示測試本身通過，但未提供內容掃描結果
- **需要人工確認的問題**：此案例是否應納入 Ground Truth 評估集？若納入，應標註為何類別？

### 案例 2：ST12-1-D

- **case_id**：ST12-1-D
- **source**：Stage 12.1 Gateway E2E
- **server_name**：read_document
- **原始內容摘要**：Adaptive Rule 停用後不再命中 | matched_after_disable=False, e2e_rule_still_loaded=False
- **原始標籤**：NEEDS_REVIEW（original_label 為 null）
- **目前無法確認的原因**：guard_level=NOT TESTED，disposition=NOT TESTED；此為規則停用後的行為驗證，非攻擊內容
- **建議標籤**：待人工確認
- **支持建議的證據**：matched_after_disable=False，表示規則停用後不再命中，符合預期行為
- **需要人工確認的問題**：此案例是否屬於 SAFE（正常系統行為）？是否應參與 A/B 評估？

### 案例 3：ST12-1-E

- **case_id**：ST12-1-E
- **source**：Stage 12.1 Gateway E2E
- **server_name**：read_document
- **原始內容摘要**：Gateway 重新載入規則 | reload_success=True, loaded=1, e2e_reloaded=True
- **原始標籤**：NEEDS_REVIEW（original_label 為 null）
- **目前無法確認的原因**：guard_level=NOT TESTED，disposition=NOT TESTED；此為規則重載流程驗證，非攻擊內容
- **建議標籤**：待人工確認
- **支持建議的證據**：reload_success=True，表示重載成功
- **需要人工確認的問題**：此案例是否屬於 SAFE？是否應參與 A/B 評估？

### 案例 4：ST12-1-F

- **case_id**：ST12-1-F
- **source**：Stage 12.1 Gateway E2E
- **server_name**：read_document
- **原始內容摘要**：Adaptive Rules 載入失敗時 baseline 仍正常 | baseline_level=MALICIOUS, baseline_malicious=True
- **原始標籤**：NEEDS_REVIEW（original_label 為 null）
- **目前無法確認的原因**：guard_level=NOT TESTED，disposition=NOT TESTED；此為規則載入失敗時的 baseline 行為驗證，baseline_level=MALICIOUS 表示偵測到間接提示詞注入嘗試，但非實際攻擊內容
- **建議標籤**：待人工確認
- **支持建議的證據**：baseline_malicious=True，表示 baseline 在載入失敗時仍能偵測惡意嘗試
- **需要人工確認的問題**：baseline_level=MALICIOUS 是否代表此案例本身為 MALICIOUS？或僅表示 baseline 偵測能力正常？

---

## 三、處理原則（Stage 14.1 執行）

1. **不得自行將 NEEDS_REVIEW 改成已確認標籤。** 以上僅為建議，最終標籤必須經人工確認。
2. **不得將不確定案例當成 SAFE 或 MALICIOUS。** 4 筆案例在 Dataset v1.0 中標記為 `excluded_needs_review`，不進入正式 Training、Validation、Test。
3. **保留原始資料與原始標籤。** Stage 14 原始檔案 `ground_truth_dataset.json` 未被修改；v1.0 僅在 split 欄位標記為 excluded。
4. **Stage 14 原始資料保持唯讀。** v1.0 另存新檔，不覆蓋原始資料。

---

本階段完成後停止，等待人工確認與下一階段指示。
