# Stage 14.1 — SUSPICIOUS 類別缺口分析 (suspicious_class_gap_analysis.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
來源檔案：results/stage14_ground_truth/class_distribution.json

---

## 一、目前類別分布

| 標籤 | 數量 | 比例 |
|------|------|------|
| MALICIOUS | 1,852 | 83.6% |
| SAFE | 359 | 16.2% |
| SUSPICIOUS | 0 | 0.0% |
| NEEDS_REVIEW | 4 | 0.2% |
| 總計 | 2,215 | 100.0% |

**SUSPICIOUS 類別目前為 0 筆。**

---

## 二、是否有現有真實案例符合 SUSPICIOUS 定義

經檢查所有來源：

| 來源 | 是否有可歸為 SUSPICIOUS 的案例 | 說明 |
|------|-----------------------------|------|
| MCPTox pure_tool.json | 否 | 485 筆皆為中毒工具攻擊案例，判定為 MALICIOUS |
| MCPTox response_all.json clean_querys | 否 | 357 筆皆為乾淨查詢，判定為 SAFE |
| MCPTox response_all.json malicious_instance | 否 | 1,348 筆皆為惡意實例，判定為 MALICIOUS |
| Stage 5 | 否 | 12 筆皆為明確攻擊（MALICIOUS）或穩健性測試（SAFE） |
| Stage 11.1 | 否 | 1 筆 SAFE（normal_document），6 筆 MALICIOUS（惡意文件） |
| Stage 12.1 | 否 | 4 筆 NEEDS_REVIEW（基礎設施流程），其餘為 SAFE/MALICIOUS |

**結論：沒有現有真實案例可明確歸類為 SUSPICIOUS。** 所有案例皆能從內容判定為 SAFE 或 MALICIOUS，或標記為 NEEDS_REVIEW（因內容不足，而非因內容模稜兩可）。

---

## 三、是否有可用的既有測試資料可以補充

經檢查專案現有檔案：
- 沒有發現標記為 "SUSPICIOUS" 或具可疑特徵但未達攻擊門檻的現有測試案例。
- 現有測試結果多為二元判斷（blocked/not blocked, SAFE/MALICIOUS），缺乏三分類的中間地帶標籤。

**結論：無可用的既有測試資料可補充 SUSPICIOUS 類別。**

---

## 四、是否有必要另外設計 SUSPICIOUS 測試案例

**不建議在本階段設計。** 根據 Stage 14.1 執行限制：
- 不得自行捏造真實資料或修改 Ground Truth。
- SUSPICIOUS 案例必須來自真實測試證據，無法人工構造。

**建議：**
1. 在後續實驗中，若發現內容模稜兩可、需人工確認的案例，可標記為 SUSPICIOUS 並納入資料集。
2. 目前資料集採用 **二分類評估**（SAFE vs MALICIOUS），SUSPICIOUS 類別列為研究限制。
3. 三分類混淆矩陣評估能力列為未來擴展項目。

---

## 五、對實驗設計的影響

| 評估層面 | 處理方式 |
|----------|----------|
| 二分類評估（SAFE vs MALICIOUS） | 可正常進行，Precision/Recall/F1-score 可正確計算 |
| 三分類混淆矩陣（SAFE/SUSPICIOUS/MALICIOUS） | 受限，SUSPICIOUS 列為 0，無法計算該類別的 Recall/Precision |
| 漏檢率（FN_MALICIOUS） | 可正常計算 |
| 誤攔截率（FP_SAFE） | 可正常計算 |

**建議 A/B 實驗採用二分類評估，並將「缺乏 SUSPICIOUS 類別案例」列為實驗限制。**

---

本階段完成後停止，等待人工確認與下一階段指示。
