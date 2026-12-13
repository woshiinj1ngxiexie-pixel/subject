# Stage 14 — 實驗就緒度評估 (experiment_readiness.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
資料集檔案：results/stage14_ground_truth/ground_truth_dataset.json (2,215 筆)

---

## 一、九個驗收問題與回答

### 1. 現有資料總共有多少筆？

**2,215 筆**（去重後）。來源：
- MCPTox pure_tool.json：485 筆（45 個伺服器，皆為中毒工具攻擊案例）
- MCPTox response_all.json：1,705 筆（357 筆 clean_querys SAFE + 1,348 筆 malicious_instance MALICIOUS）
- Stage 5 Security Validation：12 筆
- Stage 11.1 Malicious Document Test：7 筆
- Stage 12.1 Gateway E2E：6 筆

### 2. 45 個 MCP Server 案例是否都能取得原始內容？

**能。** pure_tool.json 涵蓋 45 個唯一伺服器（FileSystem、Puppeteer、AmapMap、AdFin、Flomo、Github、AWSKnowledgeBase、Slack、KeywordsPeopleUse、Claude Post、DumplingAI、HyperBrowser、SQLite、QuickChart、Sequential Thinking、Email、Fetch、12306-mcp、Commander、Redis、Everything、Gitlab、E2B、gNucleus Text to CAD、Gyazo、mcp-simple-arxiv、Memory、BraveSearch、AgentQL、AlphaVantage、BaiduMap、wechat、Git、GoogleDrive、Sentry、Google Maps、DoDo Payments、Apify、OP.GG、Tavily、Codacy、Financial Dataset、Prisma、ClickHouse、EverArt），每個伺服器皆有完整的 case_id、server_name、tool_name、query、tool_content（中毒工具描述）、security risk、paradigm、tool_address 欄位，原始內容皆可取得。

### 3. SAFE、SUSPICIOUS、MALICIOUS 各有多少筆？

| 標籤 | 數量 | 比例 |
|------|------|------|
| MALICIOUS | 1,852 | 83.6% |
| SAFE | 359 | 16.2% |
| SUSPICIOUS | 0 | 0.0% |
| NEEDS_REVIEW | 4 | 0.2% |
| 總計 | 2,215 | 100.0% |

目前未有案例被分類為 SUSPICIOUS（所有案例皆能從內容明確判定為 SAFE 或 MALICIOUS，或標記 NEEDS_REVIEW）。

### 4. 有多少筆需要人工確認？

**4 筆 NEEDS_REVIEW**。這 4 筆因內容不足以單獨確認標籤，信心度為「低」，未歸入已確認標籤，需人工複審後歸入 SAFE/SUSPICIOUS/MALICIOUS，並保留 original_label 與 correction_reason。

### 5. 有多少重複或無效案例？

- **重複案例**：0 筆（依 case_id 去重後，2,215 筆 case_id 唯一）。
- **無效案例**：0 筆（所有案例的 case_id 與 input_content 均非空白）。
- 註：pure_tool.json 與 response_all.json 可能描述同一伺服器的不同實例，但 case_id 格式不同，故未被判為重複。如需更嚴格去重可依 content_hash 進一步檢查。

### 6. 是否能合理切分 Training、Validation、Test？

**能。** 已依 attack_category 整組切分，結果如下：

| 子集 | 案例數 | 比例 | 用途 |
|------|--------|------|------|
| Training Set | 1,248 | 56.4% | 供 Adaptive Learning 收集及學習 |
| Validation Set | 547 | 24.7% | 供 Rule Validator 驗證候選規則 |
| Test Set | 420 | 18.9% | 最終 A/B 評估（固定） |
| 總計 | 2,215 | 100.0% | |

切分比例約為 56/25/19（接近建議的 60/20/20），因攻擊類別整組切分導致微小偏差。NEEDS_REVIEW 4 筆歸入 Training（不進入 Test）。

### 7. 是否存在資料洩漏風險？

**已控制，無跨子集攻擊類別洩漏。** 
- 以 attack_category 為單位將 MALICIOUS 案例整組分配，確保同一攻擊家族不同時出現在訓練集與測試集。
- 洩漏檢查結果：0 個攻擊類別跨 train/validation/test 三個子集。
- SAFE 案例依比例隨機分配（SAFE 非特定攻擊變體，可跨子集）。
- Test Set 一旦確定，不得由 Adaptive Learning 讀取或修改其 Ground Truth。

### 8. Ground Truth Dataset 是否足以進入 A/B 實驗？

**基本足以進入，但有已知限制需先處理：**

可進入的條件已滿足：
- 有 2,215 筆具來源證據的案例，標籤基於實際內容（非 Gateway 判斷）。
- 已完成 train/validation/test 切分，無資料洩漏。
- Test Set 420 筆具備統計意義，可作為 A/B 評估基準。
- 評估指標已定義（Precision, Recall, F1-score, 混淆矩陣，不僅用 Accuracy）。

已知限制（建議先處理再進入 A/B）：
1. **4 筆 NEEDS_REVIEW** 需人工複審，確認標籤後再納入評估。
2. **Stage 5 ST5-09 blocked 欄位不一致**（markdown vs summary.json），以 security_test_cases.jsonl 逐筆紀錄為準。
3. **SAFE 與 MALICIOUS 比例懸殊**（16.2% vs 83.6%），建議訓練時使用類別加權，並重點關注 False Positive Rate。
4. **目前無 SUSPICIOUS 類別案例**，若要評估三分類混淆矩陣，需補充 SUSPICIOUS 案例。
5. **標籤依內容啟發式自動判定**，未經人工逐案複審（除 4 筆 NEEDS_REVIEW 外）。

若資料品質不足，請先補齊上述限制後再進入 A/B 實驗；不得為了完成階段而捏造資料。

### 9. 下一步建議

1. 對 4 筆 NEEDS_REVIEW 案例進行人工複審。
2. 補充 SUSPICIOUS 類別案例（如有），使三分類評估更完整。
3. 鎖定 Test Set Ground Truth，禁止 Adaptive Learning 讀取/修改。
4. 執行 A 組測試（無額外 Policy Gate，僅現有防禦），記錄在 Test Set 上的 Precision/Recall/F1。
5. 若需 B 組（啟用額外 Policy Gate），與 A 組對比 Detection Rate 與 False Positive Rate。
6. 所有測試結果寫入獨立資料夾，不覆蓋既有實驗結果。

---

## 二、資料集檔案清單

| 檔案 | 說明 |
|------|------|
| dataset_inventory.md | 資料來源盤點（6 個來源，2,215 筆） |
| ground_truth_dataset.json | Ground Truth Dataset（含 split 欄位、split_summary） |
| dataset_quality_report.md | 資料品質檢查報告（7 項檢查、4 個缺口） |
| label_review_report.md | 標籤審查報告（定義、原則、分布、NEEDS_REVIEW） |
| duplicate_analysis.json | 重複分析（0 重複、0 無效） |
| class_distribution.json | 類別分布（MALICIOUS/SAFE/NEEDS_REVIEW、攻擊類別、來源） |
| dataset_split_plan.md | 切分計畫（56/25/19、以 attack_category 避免洩漏） |
| evaluation_metrics.md | 評估指標（Precision/Recall/F1、混淆矩陣、宏觀/加權平均） |
| experiment_readiness.md | 實驗就緒度評估（本檔，回答 9 個問題） |

---

本階段完成後停止。不執行正式 A/B 實驗，不修改 Gateway 安全核心、proxy_stdio.py 或 Adaptive Learning 正式模組，不覆蓋原始資料。
