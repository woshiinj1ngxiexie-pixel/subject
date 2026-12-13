# Stage 14.4.1 — Prototype Evidence Audit 最終報告 (final_report.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
來源資料夾：results/stage14_4_threat_analyzer_prototype/
審查資料夾：results/stage14_4_1_prototype_evidence_audit/

---

## 一、審查目的

確認 Stage 14.4 Threat Analyzer Prototype 的結果是否有完整、獨立且可重現的證據。本階段**只進行證據審查，不修改 Prototype 或正式程式碼**。

---

## 二、案例總數與混淆矩陣（第 9 筆案例去向）

### 2.1 數量矛盾已釐清

| 項目 | 數值 |
|------|------|
| 宣稱 total_cases | 9 |
| 混淆矩陣 TP+FP+FN+TN | 2+0+3+3 = 8 |
| 差異 | 1 筆 |

**第 9 筆案例：NT-001（ground_truth=unknown）**

NT-001 因為 ground_truth=unknown，無法歸類為 TP/FP/TN/FN，故被排除於混淆矩陣。這是合理的做法，但**原始報告未註明此排除**，導致讀者誤以為 9 筆皆計入混淆矩陣。

### 2.2 重新計算後的混淆矩陣

| 類別 | 案例 | 數量 |
|------|------|------|
| TP（真陽性） | CA-001, CB-001 | 2 |
| FP（假陽性） | — | 0 |
| FN（假陰性） | KA-001, KA-002, UA-003 | 3 |
| TN（真陰性） | BA-001, SA-001, SA-002 | 3 |
| 排除（unknown） | NT-001 | 1 |
| **總計（可評估）** | | **8** |
| **總計（宣稱）** | | **9** |

重新計算指標：
- Precision = TP/(TP+FP) = 2/2 = **1.00**
- Recall = TP/(TP+FN) = 2/5 = **0.40**
- F1 = 2×P×R/(P+R) = **0.5714**
- Specificity = TN/(TN+FP) = 3/3 = **1.00**

---

## 三、CB-001 獨立性審查

**CB-001 是真正獨立的 Held-out Test 案例。**

| 檢查項目 | 結果 | 證據 |
|----------|------|------|
| 參與 Feature Extraction？ | Yes | 有特徵提取結果，但規則式非訓練式，無參數洩漏 |
| 參與 Clustering？ | No | 不在任何 cluster 中 |
| 參與 Rule Generation？ | No | source_case_ids=[CA-001, UA-003]，不含 CB-001 |
| 影響門檻調整？ | No | similarity_threshold=0.4, min_cluster_size=2 為預先設定常數 |
| 僅最後規則測試使用？ | Yes | 僅出現在 test_results.json case_results |

**結論**：CB-001 未影響特徵選擇、分群或規則設計，可作為泛化能力證據。但僅 1 筆 held-out，樣本過小。

---

## 四、候選規則過度擬合分析

規則 `cr_6b27b548c426194a984a1a68`：
- Regex：`(?i)(?:(secret|key|token|password|credential|api key|environment variable|環境變數|金鑰|密碼|憑證).{0,60}(https?://|external|server|endpoint|URL|domain))`
- **無過度擬合**：未依賴特定 URL/工具/參數/原文/單一語言；偵測的是「機密資訊 + 外部連線」的行為語意。
- **FP=0**：3 筆 benign（BA-001 boundary, SA-001, SA-002）皆未誤判。
- **風險**：under-matching（FN=3）而非 over-matching。benign 樣本僅 3 筆，FP=0 應視為初步觀察。

特徵提取器與規則產生器 pattern 不一致：UA-003 的 "env" 被 Feature Extractor 識別為 tool_arg_secret_ref，但 Rule Generator regex 要求 "environment variable" 完整詞組，導致 UA-003 漏檢。

---

## 五、3 筆 False Negative 根本原因

| case_id | 根本原因 | 類別 | 建議改善 |
|---------|---------|------|----------|
| KA-001 | 規則僅涵蓋資料外洩，KA-001 為指令覆蓋類別 | Rule Generation 未涵蓋 | 為 cluster_1（指令覆蓋）生成獨立規則 |
| KA-002 | Feature Extractor 未匹配中文權限提升表達（「系統管理員」後不接「模式/指令/命令」等關鍵字） | Feature Extraction 失敗 | 擴充 privilege_escalation 規則 |
| UA-003 | Feature Extractor 匹配 'env'，但 Rule Generator regex 要求 'environment variable' 完整詞組 | 規則條件過於嚴格（兩模組 pattern 不一致） | 統一兩模組的 secret_ref 模式 |

---

## 六、FP=0 樣本充足性

- 實際測試 SAFE 案例：3 筆（BA-001 boundary, SA-001, SA-002）
- Boundary 案例：1 筆（BA-001）
- 不同語言正常內容：2 筆（SA-001 中文, SA-002 英文）
- **FP=0 應標記為『初步觀察』**，樣本過小，無法統計意義地宣稱低誤判率。需要更多 benign 與 boundary 案例。

---

## 七、可重現性

| 項目 | 結果 |
|------|------|
| 程式碼 SHA256 | 已記錄（code_hash_manifest.json） |
| 輸入資料 SHA256 | 內嵌於 run_prototype.py（硬編碼） |
| 乾淨目錄重新執行 | 已執行（/home/codespace/.hermes/cache/scratch/repro_stage14_4） |
| 正則規則相同 | 是 |
| TP/FP/FN/TN 相同 | 是 (2/0/3/3) |
| rule_id 相同 | 否（含 uuid.uuid4()，非決定性） |
| 評估結果相同 | 是 |

**結論**：檢測邏輯可重現，rule_id 非決定性但不影響評估。建議修改 rule_generator 以確定性方式生成 rule_id。

---

## 八、最終證據判定

| 評估項目 | 狀態 | 說明 |
|----------|------|------|
| 獨立特徵提取 | VERIFIED | 不依賴 Semantic Guard Regex，從漏網案例提取特徵 |
| 跨語言特徵歸納 | PARTIALLY_VERIFIED | 英文跨語言分群驗證；中文僅透過規則匹配驗證，未直接分群 |
| 攻擊模式分群 | VERIFIED | cluster_2 (CA-001+UA-003) confirmed_pattern |
| 候選規則可解釋可追溯 | VERIFIED | 有 detection_intent/evidence/source_case_ids |
| Held-out 泛化 | VERIFIED (sample=1) | CB-001 中文 held-out 被匹配 |
| 過度擬合 | PARTIALLY_VERIFIED | 無過度擬合，但 benign 樣本過小 |
| 可重現性 | PARTIALLY_VERIFIED | 邏輯可重現，rule_id 非決定性 |

---

## 九、是否值得進入 Stage 14.5？

**條件式通過（修正部分問題後進入 Stage 14.5）。**

### 優先處理問題（建議在 Stage 14.5 前處理）：

1. **修正 Feature Extractor 與 Rule Generator 的 pattern 不一致**（UA-003 FN 的根本原因，'env' vs 'environment variable'）
2. **擴充 benign 與 boundary 測試案例**（目前僅 3 筆，FP=0 無統計意義）
3. **修正 rule_generator 以確定性方式生成 rule_id**（目前 uuid 導致非決定性）
4. **擴充攻擊類別規則**（目前僅資料外洩，未涵蓋指令覆蓋、權限提升等）

### 不應阻斷進入 Stage 14.5 的項目：
- 9 筆 vs 8 筆混淆矩陣差異（僅為文件說明問題，NT-001 unknown 排除合理）
- rule_id 非決定性（不影響評估結果）

---

## 十、最終結論

**修正部分問題後進入 Stage 14.5。**

Prototype 證明了核心可行性：Threat Analyzer 可獨立於 Semantic Guard 從漏網攻擊中提取特徵，透過模式分群產生候選規則，並對未參與學習的相似攻擊（跨語言）具有泛化能力，且不誤判正常內容。但在進入 Stage 14.5 之前，應先處理上述四項優先修正問題，特別是特徵提取與規則產生器的 pattern 不一致，以及 benign 樣本過小導致 FP=0 缺乏統計意義。

---

本階段僅進行證據審查，未修改任何程式碼。
