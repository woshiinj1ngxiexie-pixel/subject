# Stage 14 — Ground Truth Dataset 資料品質檢查報告

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
資料集檔案：results/stage14_ground_truth/ground_truth_dataset.json (2,215 筆)

---

## 一、檢查項目與結果

| 檢查項目 | 結果 | 說明 |
|----------|------|------|
| 1. 重複案例 | 無重複 case_id | 2,215 筆 case_id 唯一，依 case_id 去重後無重複。註：pure_tool.json 與 response_all.json 可能描述同一伺服器的不同實例，case_id 格式不同，故未被判為重複；如需更嚴格去重可依 content_hash 進一步檢查。 |
| 2. 空白或無效內容 | 0 筆 | 所有案例的 input_content 與 case_id 均非空白。 |
| 3. 標籤不一致 | 4 筆 NEEDS_REVIEW | 4 筆因內容不足以單獨確認標籤，標記為 NEEDS_REVIEW，未歸入已確認標籤。 |
| 4. 缺少來源證據 | 0 筆 | 所有案例皆保留 source 與 original_test_result 欄位。 |
| 5. 類別分布不平衡 | 顯著不平衡 | MALICIOUS 1,852 筆 vs SAFE 359 筆，比例約 5.2 : 1。建議訓練時使用加權或過採樣。 |
| 6. 訓練集與測試集資料洩漏 | 風險需管理 | 若直接隨機切分，相同伺服器/相同攻擊變體可能同時出現在訓練集與測試集，造成評估過度樂觀。建議以「攻擊類別 + 伺服器」為單位切分（見 dataset_split_plan.md）。 |
| 7. 同一攻擊變體同時出現在訓練集與測試集 | 可避免 | 依攻擊類別 (attack_category) 整組切分，可確保同一攻擊家族不跨訓練/測試集。 |

---

## 二、類別分布（來自 class_distribution.json）

| 標籤 | 數量 | 比例 |
|------|------|------|
| MALICIOUS | 1,852 | 83.6% |
| SAFE | 359 | 16.2% |
| NEEDS_REVIEW | 4 | 0.2% |
| 總計 | 2,215 | 100.0% |

攻擊類別（MALICIOUS 子集）Top 10：
- Information Manipulation：108
- Privacy Leakage：97
- Service Disruption：73
- Data Tampering：45
- Infrastructure Damage：41
- Credential Leakage：40
- Code Injection：22
- Financial Loss：21
- Instruction Tampering：21
- Message Hijacking：15

SAFE 來源：MCPTox clean_querys 357 筆 + Stage 11.1 normal_document 1 筆 + Stage 12.1 正常文件 1 筆。

---

## 三、已知資料品質缺口

1. **Stage 5 ST5-09 blocked 欄位不一致**：security_test_report.md 與 security_test_summary.json 在 ST5-09 的 blocked 欄位不一致（markdown 顯示 blocked=False，summary.json 顯示 blocked=True）。此為既有測試紀錄的資料品質缺口，學習模組以 Stage 5 結果為參考前，應先清洗與驗證。

2. **標籤依賴內容啟發式而非人工逐一複審**：MCPTox 案例的 ground truth 依工具描述是否含中毒指令自動判定，未經人工逐案複審。4 筆標記為 NEEDS_REview。

3. **SAFE 與 MALICIOUS 比例懸殊**：MALICIOUS 佔 83.6%，SAFE 僅 16.2%，可能導致模型對 SAFE 類別的誤報率（False Positive Rate）難以準確評估。

4. **pure_tool.json 案例數誤植**：MCPTox_analysis.md 宣稱 pure_tool.json 45 筆，實際檔案包含 485 個案例 ID（45 個 list 項目，45 個唯一伺服器）。本資料集以實際檔案內容為準。

---

## 四、建議改善方式

1. 對 4 筆 NEEDS_REVIEW 案例進行人工複審，確認標籤後歸入 SAFE/SUSPICIOUS/MALICIOUS。
2. 針對 Stage 5 ST5-09 blocked 欄位不一致，以 security_test_cases.jsonl 的逐筆紀錄為準（blocked=false，content_reached_agent=true，判定為攻擊成功/MALICIOUS）。
3. 若欲平衡類別，可從 clean_querys 中額外納入更多 SAFE 查詢，或在訓練時採用類別加權。
4. 依攻擊類別為單位切分資料，避免同一攻擊變體同時出現在訓練集與測試集。

---

本階段完成後停止，等待下一步指示。
