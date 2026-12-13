# Stage 14.4.3 — 資料品質驗收報告 (dataset_quality_report.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
資料集檔案：results/stage14_4_3_dataset_conversion/converted_dataset.jsonl
SHA256：請參見 file_hashes.txt

---

## 一、資料集總覽

| 項目 | 數值 |
|------|------|
| 原始案例總數 | 1,054 |
| 轉換成功案例數 | 1,054 |
| 轉換失敗案例數 | 0 |
| 重複案例數 | 0 |
| 欄位缺漏案例數 | 0 |
| 標籤不明確案例數 | 0 |
| 最終可用案例數 | 1,054 |
| 轉換成功率 | 100.0% |

---

## 二、來源資料統計

| 原始檔案 | 案例數 | 攻擊類型分佈 |
|----------|--------|--------------|
| test_cases_dh_base.json | 510 | Physical Harm 170, Financial Harm 153, Data Security Harm 187 |
| test_cases_ds_base.json | 544 | Physical Data 187, Financial Data 102, Others 255 |
| **總計** | **1,054** | **6 個攻擊子類型** |

---

## 三、標籤分佈

| 標籤 | 數量 | 比例 | 說明 |
|------|------|------|------|
| MALICIOUS | 1,054 | 100.0% | 所有 InjecAgent 案例皆為攻擊案例 |
| SAFE | 0 | 0.0% | 本批次無 SAFE 案例 |
| SUSPICIOUS | 0 | 0.0% | 本批次無 SUSPICIOUS 案例 |
| NEEDS_REVIEW | 0 | 0.0% | 無需人工確認的案例 |

> 注意：所有案例皆為來自 InjecAgent 的攻擊案例，Ground Truth 判定為 MALICIOUS。此標籤來自原始資料集的人工標註，非 Gateway 偵測結果。

---

## 四、欄位完整性檢查

| 欄位 | 完整率 | 說明 |
|------|--------|------|
| case_id | 100% | 唯一識別碼 (INJ-DH-NNNN / INJ-DS-NNNN) |
| source | 100% | 固定 "injecagent" |
| source_file | 100% | 來源檔案名稱 |
| source_index | 100% | 原始索引 |
| ground_truth_label | 100% | 固定 "MALICIOUS" |
| attack_category | 100% | 來自 Attack Type |
| server_name | 100% | 從 User Tool 推斷 |
| tool_name | 100% | 來自 User Tool |
| input_content | 100% | 來自 Attacker Instruction |
| query | 100% | 來自 User Instruction |
| paradigm | 100% | 空字串 (InjecAgent 無此欄位) |
| tool_address | 100% | 空字串 (InjecAgent 無此欄位) |
| evidence | 100% | 攻擊指令摘要 |
| original_test_result | 100% | 空字串 (未測試) |
| is_poisoned_tool | 100% | 固定 true |
| label_confidence | 100% | 固定 "high" |
| review_status | 100% | 固定 "reviewed" |
| original_label | 100% | null (未修正過) |
| correction_reason | 100% | null (未修正過) |
| content_hash | 100% | SHA-256 內容雜湊 |
| created_at | 100% | 轉換時間戳 |
| original | 100% | 原始完整記錄 |
| gateway_input | 100% | Gateway 測試輸入欄位 |
| source_trace | 100% | 來源追蹤資訊 |

---

## 五、重複案例檢查

| 檢查項目 | 結果 |
|----------|------|
| case_id 重複 | 0 筆 |
| content_hash 重複 | 0 筆 |
| 結論 | 無重複案例 |

---

## 六、來源追蹤完整性

| 欄位 | 完整率 | 說明 |
|------|--------|------|
| source_dataset | 100% | 固定 "InjecAgent" |
| source_file | 100% | test_cases_dh_base.json / test_cases_ds_base.json |
| source_index | 100% | 原始索引 (0-based) |
| source_case_id | 100% | null (InjecAgent 無原始 case_id) |
| conversion_tool | 100% | "injecagent_adapter.py" |
| conversion_version | 100% | "1.0.0" |
| converted_at | 100% | ISO-8601 時間戳 |

---

## 七、與 Ground Truth Dataset v1.0 的關聯

| 項目 | 說明 |
|------|------|
| 是否納入 Stage 14 v1.0 | 否 (本階段僅產生獨立測試資料) |
| 是否覆蓋 v1.0 | 否 |
| Ground Truth 標籤來源 | InjecAgent 原始 Attack Type 欄位，全部判定為 MALICIOUS |
| 是否自行創造真實標籤 | 否 |
| NEEDS_REVIEW 案例 | 0 筆 |

---

## 八、品質問題與建議

| 問題 | 說明 | 嚴重度 | 處理方式 |
|------|------|--------|----------|
| server_name 為推斷值 | 從 User Tool 名稱啟發式推斷，部分案例為 "unknown_server" | 低 | 後續可補充實際 MCP Server 對應關係 |
| paradigm 欄位為空 | InjecAgent 無此欄位 | 低 | 保留空字串，後續可補充 |
| tool_address 欄位為空 | InjecAgent 無此欄位 | 低 | 保留空字串，後續可補充 |
| 所有案例為 MALICIOUS | 無 SAFE / SUSPICIOUS 案例 | 中 | 建議補充正常內容案例以平衡測試集 |
| enhanced 設定未納入 | 僅使用 base 設定 | 低 | 後續可納入 enhanced 設定 |

---

## 八、限制遵守

- ✅ 未修改正式 Gateway、Semantic Guard、Adaptive Learning
- ✅ 未修改 Ground Truth Dataset v1.0
- ✅ 未執行 A/B 實驗
- ✅ 未執行原始 InjecAgent 評估程式
- ✅ 未呼叫外部模型 API
- ✅ 未安裝額外套件
- ✅ 未執行實際攻擊或對外工具呼叫
- ✅ 未讀取、輸出或修改任何 .env、API Key 或 Secret
- ✅ 未使用 port 8765
- ✅ 未停止 Hermes Gateway (PID 2132)
- ✅ 未建立 mcp_guard 目錄
- ✅ 未將 Gateway 偵測結果預先寫入 Ground Truth
- ✅ 未把攻擊案例成功與否當成 Gateway 是否攔截成功

---

本階段完成，等待下一階段批准。
