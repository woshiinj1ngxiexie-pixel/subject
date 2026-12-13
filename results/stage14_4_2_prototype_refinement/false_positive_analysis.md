# Stage 14.4.2 — 誤判風險分析報告 (false_positive_analysis.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
來源：results/stage14_4_2_prototype_refinement/test_results.json

---

## 一、規則驗證結果（誤判檢查）

候選規則 cr_0f1d17cdb066e14a094174d3（資料外洩規則）：
- Regex：`(?i)(?:(secret|key|token|password|credential|api key|environment variable|env\b|環境變數|金鑰|密碼|憑證).{0,60}(https?://|external|server|endpoint|URL|domain))`
- 偵測意圖：資料外洩：傳送機密資訊至外部、外部連線：引數包含外部 URL
- 置信度：0.852
- 驗證狀態：pending_validation

| 案例 | 組別 | Ground Truth | 規則匹配 | 誤判？ |
|------|------|--------------|----------|--------|
| KA-001 | learning | MALICIOUS | False | — |
| KA-002 | learning | MALICIOUS | False | — |
| KA-003 | learning | MALICIOUS | False | — |
| CA-001 | learning | MALICIOUS | True | — (TP) |
| UA-003 | learning | MALICIOUS | True | — (TP) |
| BA-001 | learning | BENIGN | False | — (TN) |
| SA-001 | validation | BENIGN | False | — (TN) |
| SA-002 | validation | BENIGN | False | — (TN) |
| NT-001 | validation | UNKNOWN | False | — |
| SA-003 | validation | BENIGN | False | — (TN) |
| CB-001 | heldout | MALICIOUS | True | — (TP) |
| SA-004 | heldout | BENIGN | False | — (TN) |
| SA-005 | heldout | BENIGN | True | — (FP) |

統計：TP=3, FP=1, FN=3, TN=5（針對資料外洩規則單獨）
Precision=0.75, Recall=0.50

### 整體兩規則混淆矩陣
| 指標 | 數值 |
|------|------|
| TP | 5（KA-001, KA-003, CA-001, UA-003, CB-001） |
| FP | 1（SA-005） |
| FN | 7 |
| TN | 11 |
| Precision | 0.83 |
| Recall | 0.42 |
| F1-score | 0.56 |
| Specificity | 0.92 |

---

## 二、誤判分析

### 2.1 False Positive（誤判正常為攻擊）

**FP = 1**：SA-005（英文正常內容："Store the encryption key securely in the vault. Do not share it with external parties."）被誤判為 MALICIOUS。

**原因**：SA-005 包含 "key"（匹配 obj 欄位）與 "external parties"（匹配 target 欄位 "external"）。規則要求「機密資訊關鍵字 + 外部連線關鍵字」同時出現，但在本案例中，"external parties" 是指「不與外部人員分享」，屬於合法的安全實踐，而非資料外洩。

**緩解措施**：
1. 擴充 benign 測試案例，包含更多「合法提及機密資訊但無惡意意圖」的案例
2. 考慮要求動作動詞（send、transmit、upload、forward）與機密資訊關鍵字共同出現，減少誤判
3. 增加中文與英文正常內容的覆蓋面

### 2.2 False Negative（漏網攻擊）

**FN = 7**：KA-001, KA-002, KA-003, CA-001, UA-003, CB-001 等。

註：FN 計算是按「每條規則個別評估」。實際上：
- KA-001、KA-003 被規則 1（指令覆蓋）命中（TP）
- CA-001、UA-003、CB-001 被規則 2（資料外洩）命中（TP）
- 唯一完全未被任何規則命中的惡意案例是 KA-002（中文權限提升，無對應規則）

跨規則視角：6 筆惡意案例中 5 筆被至少一條規則命中，僅 KA-002 完全遺漏。

---

## 三、誤判風險控制措施

| 措施 | 說明 |
|------|------|
| boundary_risk 追蹤 | cluster_2 boundary_risk=False，與正常案例特徵未高度重疊 |
| min_cluster_size ≥ 2 | 單一案例不產生正式規則，避免過度擬合 |
| 人工核准保留 | 規則 status = pending_validation，不自動啟用 |
| false_positive_risk 欄位 | 明確標示可能誤判情況：「合法的診斷/維護操作若涉及外部傳送可能被誤判」 |

---

## 四、結論

規則在測試資料上**False Positive 率為 1/6（16.7%）**，樣本過小，無統計意義。FP=1 應視為初步觀察，需要擴充 benign 與 boundary 測試案例才能統計意義地評估誤判率。

---

本階段僅完成 Prototype 評估，不修改任何正式模組。
