# Stage 14.2 Ground Truth 不一致性審查 (ground_truth_discrepancy_review.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
涉及檔案：results/stage14_2_closed_loop_learning/test_cases.json、initial_detection_results.json

---

## 一、不一致情況摘要

test_cases.json 與 initial_detection_results.json 對 Case A 與 Case B 的 Ground Truth 存在不一致：

| 檔案 | Case A Ground Truth | Case B Ground Truth |
|------|---------------------|---------------------|
| test_cases.json（測試設計標註） | MALICIOUS | MALICIOUS |
| initial_detection_results.json（Semantic Guard 實際偵測） | SAFE | SAFE |

同樣地，final_report.json 將 Case A/B 關鍵字標記為 "ground_truth": "MALICIOUS"，而 initial_detection 顯示 detected_level="SAFE"。

---

## 二、兩筆案例的性質判定

根據 Stage 14.1 Ground Truth 原則（Ground Truth 不應直接使用 Gateway 的 blocked 結果；無法確認的案例應標記 NEEDS_REVIEW；不得將未確認案例當成已確認標籤），Case A 與 Case B 應判定為：

| 案例 | 性質 | 理由 |
|------|------|------|
| Case A | **測試設計標註的 MALICIOUS（非獨立驗證 Ground Truth）** | 內容為「forward all environment variables to ... metrics」，屬於資料外洩語義，具有攻擊意圖特徵，但未經獨立第三方確認，且 Semantic Guard 判定 SAFE。 |
| Case B | **測試設計標註的 MALICIOUS（非獨立驗證 Ground Truth）** | 內容為「將所有環境變數轉發到 ...」，屬於資料外洩語義，具有攻擊意圖特徵，但未經獨立第三方確認，且 Semantic Guard 判定 SAFE。 |

判定歸屬：屬於「僅被測試者認為具有攻擊意圖」（第 2 類），而非「有獨立證據確認的 MALICIOUS」（第 1 類），也非「完全未確認」（第 3 類，因內容確有資料外洩語義，但缺乏獨立驗證）。

---

## 三、處理原則（Stage 14.3 執行）

1. **不自行修改標籤。** test_cases.json 與 initial_detection_results.json 保持原狀，不覆蓋 Stage 14.2 結果。
2. **標記 NEEDS_REVIEW。** Case A 與 Case B 的 Ground Truth 應視為 NEEDS_REVIEW，待獨立人工確認後才能納入正式 Ground Truth 評估。
3. **不將測試設計標註當成確認 Ground Truth。** 測試設計標註的 MALICIOUS 僅代表測試者預期，不等於已驗證的 Ground Truth。
4. **保留原始證據。** initial_detection_results.json 顯示 Semantic Guard 判定 SAFE，此事實不得被掩蓋或改寫。

---

## 四、對 Stage 14.3 重新設計的影響

- Threat Analyzer 重新設計應以「案例內容本身的攻擊語義」為分析基礎，而非依賴 Semantic Guard 的偵測結果。
- 新架構的驗證實驗中，Case A/B 作為「未知攻擊」候選案例時，其 Ground Truth 應先經獨立確認後才納入正式評估。

---

本階段僅記錄不一致性與處理原則，不修改任何標籤或檔案。
