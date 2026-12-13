# Stage 14.1 — 最終資料集品質報告 (final_dataset_quality_report.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
資料集版本：Ground Truth Dataset v1.0
資料集檔案：results/stage14_1_dataset_finalization/ground_truth_dataset_v1.0.json
SHA256：29b92a7f64258d56933504bd9723c492523e632187dcba50a59b57ca5aee0855

---

## 一、資料集總覽

| 項目 | 數值 |
|------|------|
| 總案例數 | 2,215 |
| 已確認案例數（納入正式切分） | 2,211 |
| NEEDS_REVIEW（排除於正式切分） | 4 |
| MALICIOUS | 1,852 (83.6%) |
| SAFE | 359 (16.2%) |
| SUSPICIOUS | 0 (0.0%) |
| Training | 1,244 |
| Validation | 547 |
| Test | 420 |
| SHA256 | 29b92a7f64258d56933504bd9723c492523e632187dcba50a59b57ca5aee0855 |

---

## 二、類別分布（確認案例）

| 標籤 | Training | Validation | Test | 總計 | 比例 |
|------|----------|------------|------|------|------|
| MALICIOUS | 1,029 | 475 | 348 | 1,852 | 83.6% |
| SAFE | 215 | 72 | 72 | 359 | 16.2% |
| SUSPICIOUS | 0 | 0 | 0 | 0 | 0.0% |
| NEEDS_REVIEW | 0 | 0 | 0 | 0 | 0.0%（已排除） |
| 總計 | 1,244 | 547 | 420 | 2,211 | 100.0% |

---

## 三、資料來源（僅讀取，未修改）

| 來源 | 檔案 | 案例數 | 授權 |
|------|------|--------|------|
| MCPTox pure_tool.json | user_test_files/MCPTox-Benchmark-main/pure_tool.json | 485 | CC BY 4.0 |
| MCPTox response_all.json (clean_querys) | user_test_files/MCPTox-Benchmark-main/response_all.json | 357 | CC BY 4.0 |
| MCPTox response_all.json (malicious_instance) | user_test_files/MCPTox-Benchmark-main/response_all.json | 1,348 | CC BY 4.0 |
| Stage 5 Security Validation | results/stage5_security_validation/security_test_cases.jsonl | 12 | 內部 |
| Stage 11.1 Malicious Document Test | results/stage11_1_malicious_document_test/test_cases.json | 7 | 內部 |
| Stage 12.1 Gateway E2E | results/stage12_1_gateway_e2e/test_report.json | 6 | 內部 |

---

## 四、已知品質問題

| 問題 | 說明 | 嚴重度 | 處理方式 |
|------|------|--------|----------|
| 4 筆 NEEDS_REVIEW | ST12-1-A/D/E/F 均為 Stage 12.1 基礎設施流程案例，無法從內容單獨判定標籤 | 中 | 排除於正式切分，等待人工確認 |
| ST5-09 blocked 欄位不一致 | security_test_cases.jsonl (true) 與 security_test_report.md (false) 矛盾 | 中 | 記錄於差異分析，建議人工複審；當前保留為 MALICIOUS（依 jsonl 逐筆紀錄） |
| SUSPICIOUS 類別為 0 | 無現有案例可歸為 SUSPICIOUS | 高 | 建議 A/B 實驗採用二分類評估，三分類列為限制 |
| 類別不平衡 | MALICIOUS 83.6% vs SAFE 16.2% | 中 | 建議訓練時使用類別加權，重點關注 False Positive Rate |
| pure_tool.json 案例數誤植 | analysis.md 宣稱 45 筆，實際 485 個案例 ID（45 伺服器） | 低 | 本資料集以實際檔案內容為準 |

---

## 五、資料洩漏檢查

| 檢查項目 | 結果 |
|----------|------|
| 重複 case_id | 無（2,215 筆唯一） |
| 同一攻擊家族跨子集 | 0 個（leak_categories = []） |
| SAFE 案例跨子集 | 允許（SAFE 非特定攻擊變體） |
| 近似內容重複 | 未依 content_hash 進一步檢查（建議後續補做） |
| Test Set 固定性 | 已固定，Adaptive Learning 不得讀取 Test Set 標籤 |

---

## 六、對 A/B 實驗的影響

- **可正常進行二分類評估**（SAFE vs MALICIOUS），Precision/Recall/F1-score 可正確計算。
- **三分類評估受限**（SUSPICIOUS 為 0），混淆矩陣無法計算 SUSPICIOUS 類別的 Recall/Precision。
- Test Set 420 筆具備統計意義，可作為 A/B 評估基準。
- 需重點關注 False Positive Rate（正常內容被誤攔截），因為 SAFE 樣本較少。

---

## 七、與 Stage 14 原始資料的關係

- Stage 14 原始檔案 `results/stage14_ground_truth/ground_truth_dataset.json` **未被修改**。
- v1.0 另存為 `ground_truth_dataset_v1.0.json`，僅在 split 欄位將 4 筆 NEEDS_REVIEW 標記為 `excluded_needs_review`。
- 原始標籤（original_label）與修正理由（correction_reason）欄位保留，供未來人工複審使用。

---

本階段完成後停止，等待人工確認與下一階段指示。
