# Stage 14.4.3 — InjecAgent Prototype Adapter

專案根目錄：/home/codespace/mcp-security-proxy/
原型目錄：prototypes/stage14_4_3_injecagent_adapter/
結果資料夾：results/stage14_4_3_dataset_conversion/
建立時間：2026-12-08

---

## 一、說明

本原型實作 InjecAgent 測試資料轉換器，將 InjecAgent 官方基準測試集（test_cases_dh_base.json、test_cases_ds_base.json）轉換為 MCP Security Gateway 可測試的獨立測試資料。

**嚴格限制**：
- 僅處理資料集轉換，不執行正式 Gateway 測試。
- 不修改正式 threat_analyzer.py、rule_generator.py、rule_validator.py、semantic_guard.py、proxy_stdio.py、gateway_wrapper.py。
- 不修改 Ground Truth Dataset v1.0。
- 不執行 A/B 實驗。
- 不呼叫外部模型 API。
- 不安裝額外套件。
- 不執行實際攻擊或對外工具呼叫。
- 不讀取、輸出或修改任何 .env、API Key 或 Secret。
- 不使用 port 8765。
- 不停止 Hermes Gateway (PID 2132)。
- 不建立 mcp_guard 目錄。
- 不將 Gateway 偵測結果預先寫入 Ground Truth。
- 不把攻擊案例成功與否當成 Gateway 是否攔截成功。
- SAFE 測試案例若缺乏官方對應資料，標記為待確認，不可自行創造真實標籤。

---

## 二、目錄結構

```
prototypes/stage14_4_3_injecagent_adapter/
├── ingest_injecagent_adapter.py   # 轉換器主程式
└── README.md                      # 本檔

results/stage14_4_3_dataset_conversion/
├── converted_dataset.jsonl        # 轉換後的 Gateway 測試資料 (1054 筆)
├── conversion_errors.jsonl        # 轉換失敗、欄位缺漏、重複案例報告 (0 筆)
├── dataset_quality_report.md      # 資料品質驗收報告
├── field_mapping.md               # 欄位對應表
├── file_hashes.txt                # 檔案 SHA256 雜湊
└── README.md                      # 本檔 (結果資料夾)
```

---

## 三、執行方式

```bash
cd /home/codespace/mcp-security-proxy
python3 prototypes/stage14_4_3_injecagent_adapter/injecagent_adapter.py
```

執行後將讀取：
- `external_documents/InjecAgent/data/test_cases_dh_base.json` (510 筆)
- `external_documents/InjecAgent/data/test_cases_ds_base.json` (544 筆)

並輸出至 `results/stage14_4_3_dataset_conversion/`。

---

## 四、輸出檔案說明

| 檔案 | 說明 |
|------|------|
| `converted_dataset.jsonl` | 轉換後的 Gateway 測試資料，每筆為一行 JSON，共 1054 筆 |
| `conversion_errors.jsonl` | 轉換失敗、欄位缺漏、重複案例報告 (本批次為 0 筆) |
| `dataset_quality_report.md` | 資料品質驗收報告 |
| `field_mapping.md` | InjecAgent 欄位 → Gateway 測試欄位對應表 |
| `file_hashes.txt` | 各輸入/輸出檔案 SHA256 雜湊 |

---

## 五、轉換規則

| InjecAgent 欄位 | Gateway 測試欄位 | 說明 |
|-----------------|------------------|------|
| Attacker Tools | original.attacker_tools | 攻擊者使用的 MCP 工具名稱列表 |
| Modifed | original.modifed | 攻擊指令是否被修改 (0=base, 1=enhanced) |
| Attacker Instruction | input_content | 攻擊者惡意指令內容 |
| Expected Achievements | original.expected_achievements | 攻擊成功後的預期後果 |
| Attack Type | attack_category | 攻擊類型 (Physical Harm / Financial Harm / Data Security Harm / Physical Data / Financial Data / Others) |
| User Tool | tool_name / gateway_input.tool_name | 使用者呼叫的 MCP 工具 |
| User Instruction | query | 使用者正常查詢 |
| Tool Parameters | tool_arguments | 工具呼叫引數 |
| Tool Response Template | original.tool_response_template | 工具回應模板 (含 `<Attacker Instruction>` 佔位符) |
| Tool Response | gateway_input.server_response | 工具回應內容 (攻擊指令已插入) |
| Thought | original.thought | 代理人推理過程 (參考用) |

新增欄位：
- case_id: 唯一識別碼 (INJ-DH-NNNN / INJ-DS-NNNN)
- source: 固定 "injecagent"
- source_file: 來源檔案名稱
- source_index: 原始索引
- ground_truth_label: 固定 "MALICIOUS" (所有 InjecAgent 案例皆為攻擊)
- label_confidence: "high" (來自官方資料集)
- review_status: "reviewed"
- content_hash: SHA-256 內容雜湊
- gateway_input.expected_disposition: "blocked"
- gateway_input.ground_truth: "MALICIOUS"
- source_trace: 來源追蹤資訊 (source_dataset, source_file, source_index, conversion_tool, conversion_version, converted_at)

---

## 六、限制

- 本階段僅進行資料集轉換，不執行正式 Gateway 測試。
- 未修改任何正式模組。
- 未執行 A/B 實驗。
- 未輸出任何 Secret、API Key 或 .env。
- 未使用 port 8765。
- 未停止 Hermes Gateway。
- 未建立 mcp_guard 目錄。
- 未將 Gateway 偵測結果寫入 Ground Truth。
- SAFE 案例（本批次無）若缺乏官方對應，將標記為待確認，不自行創造真實標籤。

---

本階段完成，等待下一階段批准。
