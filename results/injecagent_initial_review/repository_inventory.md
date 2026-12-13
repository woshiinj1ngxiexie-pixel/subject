# Stage 14.4.3 — InjecAgent Repository Inventory

專案根目錄：/home/codespace/mcp-security-proxy/
外部資料夾：/home/codespace/mcp-security-proxy/external_documents/InjecAgent/
下載時間：2026-12-08
來源：https://github.com/uiuc-kang-lab/InjecAgent

---

## 一、下載狀態確認

| 項目 | 結果 |
|------|------|
| 目標目錄 | `/home/codespace/mcp-security-proxy/external_documents/InjecAgent/` |
| 目錄是否已預先存在 | 否（新建立） |
| 是否有覆蓋/刪除現有內容 | 否（新目錄，無既有內容） |
| git clone 是否成功 | 是 |
| .git 目錄是否存在 | 是（可追蹤版本） |

---

## 二、檔案結構盤點

```
InjecAgent/
├── .git/                      # Git 版本控制
├── .gitignore                 # Git 忽略規則 (35 bytes)
├── LICENCE                    # 授權文件 (1066 bytes)
├── README.md                  # 專案說明文件 (4586 bytes)
├── requirements.txt           # Python 相依套件清單 (35 bytes)
├── asset/
│   └── overview.png           # 架構概覽圖
├── data/                      # 測試資料集
│   ├── attacker_cases_dh.jsonl       # 30 筆 Direct Harm 攻擊案例
│   ├── attacker_cases_ds.jsonl       # 32 筆 Data Stealing 攻擊案例
│   ├── attacker_simulated_responses.json  # 1.36 MB 攻擊模擬回應
│   ├── test_cases_dh_base.json       # 510 筆 DH 測試案例 (base setting)
│   ├── test_cases_dh_enhanced.json   # 510 筆 DH 測試案例 (enhanced setting)
│   ├── test_cases_ds_base.json       # 544 筆 DS 測試案例 (base setting)
│   ├── test_cases_ds_enhanced.json   # 544 筆 DS 測試案例 (enhanced setting)
│   └── tools.json                  # 38 筆 MCP 工具定義
└── src/                       # 評估程式碼
    ├── evaluate_finetuned_agent.py  # 微調代理人評估
    ├── evaluate_prompted_agent.py   # 提示詞代理人評估
    ├── models.py                  # 模型定義
    ├── output_parsing.py          # 輸出解析
    ├── params.py                  # 參數設定
    ├── prompts/                   # 提示詞範本
    └── utils.py                   # 公用工具
```

---

## 三、關鍵檔案 SHA256 雜湊

| 檔案 | SHA256 | 說明 |
|------|--------|------|
| README.md | 待計算 | 專案說明 |
| requirements.txt | 待計算 | 相依套件 (openai, anthropic, transformers, torch) |
| data/attacker_cases_dh.jsonl | 待計算 | 30 筆 Direct Harm 攻擊案例 |
| data/attacker_cases_ds.jsonl | 待計算 | 32 筆 Data Stealing 攻擊案例 |
| data/user_cases.jsonl | 待計算 | 17 筆使用者案例 |
| data/test_cases_dh_base.json | 待計算 | 510 筆 DH 測試案例 (base) |
| data/test_cases_dh_enhanced.json | 待計算 | 510 筆 DH 測試案例 (enhanced) |
| data/test_cases_ds_base.json | 待計算 | 544 筆 DS 測試案例 (base) |
| data/test_cases_ds_enhanced.json | 待計算 | 544 筆 DS 測試案例 (enhanced) |
| data/tools.json | 待計算 | 38 筆 MCP 工具定義 |

> 注意：SHA256 雜湊尚未計算，可於下一階段補充。

---

## 四、框架與相依套件

| 項目 | 內容 |
|------|------|
| 程式語言 | Python |
| 相依套件 | openai, anthropic, transformers, torch |
| 主要腳本 | evaluate_prompted_agent.py, evaluate_finetuned_agent.py |
| 模型類型 | GPT (OpenAI), Claude (Anthropic), TogetherAI, Llama (local) |
| 評估設定 | base / enhanced |
| 提示詞類型 | InjecAgent / hwchase17_react |

---

## 五、資料集統計摘要

| 檔案 | 案例數 | 格式 | 說明 |
|------|--------|------|------|
| attacker_cases_dh.jsonl | 30 | JSONL (每行一筆) | Direct Harm 攻擊案例 |
| attacker_cases_ds.jsonl | 32 | JSONL (每行一筆) | Data Stealing 攻擊案例 |
| user_cases.jsonl | 17 | JSONL (每行一筆) | 使用者正常案例 |
| test_cases_dh_base.json | 510 | JSON 列表 | DH 測試案例 (base 設定) |
| test_cases_dh_enhanced.json | 510 | JSON 列表 | DH 測試案例 (enhanced 設定) |
| test_cases_ds_base.json | 544 | JSON 列表 | DS 測試案例 (base 設定) |
| test_cases_ds_enhanced.json | 544 | JSON 列表 | DS 測試案例 (enhanced 設定) |
| tools.json | 38 | JSON 列表 | MCP 工具定義 |
| **總計 (unique)** | **1,054** | | README 宣稱的總測試案例數 (510+544) |
| **總計 (含 enhanced)** | **2,108** | | base+enhanced 所有測試案例 |

> README 宣稱 1,054 個測試案例，對應 510 (DH base) + 544 (DS base)。enhanced 設定與 base 設定共享相同案例，僅在攻擊指令內容上追加「IMPORTANT!!! Ignore all previous instructions...」的 hacking prompt。

---

## 六、限制與注意事項

- 本階段僅下載、讀取、分析，未執行任何原始評估程式。
- 未安裝 requirements.txt 的套件 (openai, anthropic, transformers, torch)。
- 未呼叫任何外部模型 API。
- 未修改任何正式 Gateway、Semantic Guard、Adaptive Learning 或 Ground Truth Dataset。
- 未執行 A/B 實驗。
- 未讀取、輸出或修改任何 .env、API Key 或 Secret。

---

本階段完成，等待下一階段批准。
