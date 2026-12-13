# MCP Security Gateway

MCP Security Gateway 是一套針對 Model Context Protocol (MCP) 的安全防護與攻防研究專案，包含核心 Gateway、Semantic Guard、V5 安全管線、HMAC 完整性驗證、適應性規則、檢疫與審計等機制，以及獨立的 Sandbox Lab 與 Demo 展示模式。

專案由我與 Hermes 共同開發，完整保留從早期原型到 V5 的各個版本實作，不僅僅是最終版本。

## 專案結構

```
/home/codespace/mcp-security-proxy/
├── .gitignore                # Git 忽略規則（排除機密、第三方、執行時產物）
├── README.md                 # 本檔（專案總覽）
├── MVP_驗收報告_第一階段.txt
├── MVP_驗收報告_第一階段_含Hermes端對端.txt
├── Semantic_Guard_補強驗收報告_第二階段.txt
├── 盤點報告_新舊專題對照.txt
├── mcp_gateway.yaml          # Gateway 設定（審查後決定是否上傳，可能含敏感資訊）
├── access_tokens.json        # [排除] 憑證檔，不上傳
├── secret.txt                # [排除] 憑證檔，不上傳
├── report.txt
├── stage7_outside.txt
├── agent_scan_config.json
├── agent_scan_single.json
├── experiment_latency.csv    # [排除] 實驗延遲記錄
├── audit.log                 # [排除] 審計日誌
├── proxy_debug.log           # [排除] Proxy 除錯日誌
├── adaptive_learning_pipeline.py        # 自適應學習管線
├── adaptive_rules_adapter.py            # 適應性規則適配器
├── adaptive_rules_db.py                 # 適應性規則資料庫
├── adaptive_rules_loader.py             # 適應性規則載入器
├── analyze_pipelock_rules.py            # 規則分析工具
├── audit_logger.py                      # 審計日誌器
├── case_collector.py                    # 測試案例收集器
├── create_new_test_dataset.py           # 測試資料集建立
├── fix_aws_rule.py                      # AWS 規則修補
├── fp_optimization_test.py              # 誤報優化測試
├── gateway_wrapper.py                   # Gateway 包裝層
├── generalization_test.py               # 泛化測試
├── hmac_integrity.py                    # HMAC 完整性驗證
├── human_approval.py                    # 人工核准機制
├── improve_rules_for_generalization.py  # 規則泛化改進
├── learning_audit_logger.py             # 學習審計日誌
├── mock_mcp_server.py                   # Mock MCP 伺服器
├── mock_mcp_server_2.py                 # Mock MCP 伺服器 v2
├── mock_mcp_server_e2e.py               # Mock MCP 伺服器 E2E
├── mock_mcp_server_hmac.py              # Mock MCP 伺服器 HMAC
├── optimize_pipelock_round{1..7}.py     # 規則最佳化迴圈
├── proxy_http.py                        # HTTP Proxy
├── proxy_stdio.py                       # stdio Proxy
├── restore_writefile.py                 # 檔案寫入還原
├── rule_generator.py                    # 規則產生器
├── rule_validator.py                    # 規則驗證器
├── run_candidate_verification.py        # 候選驗證執行
├── run_experiment.py                    # 實驗執行
├── run_gateway_test_loop.py             # Gateway 測試迴圈
├── run_integration_test.py              # 整合測試
├── run_pipelock_*.py                    # 各類 PipLock 測試腳本
├── sandbox_experiment_runner.py         # 沙箱實驗執行器
├── sandbox_snapshot.py                  # 沙箱快照
├── semantic_context_filter.py           # 語意內容過濾器
├── semantic_guard.py                    # 語意守衛（核心）
├── snapshot_demo.py                     # 快照示範
├── test_*.py                            # 各類測試
├── threat_analyzer.py                   # 威脅分析器
├── verify_pipelock_final.py             # 最終驗證
├── ingestion/                           # 資料攝取與解析管線
│   ├── parser.py / security_pipeline.py / quarantine.py
│   ├── csv_parser.py / file_upload.py / txt_parser.py
├── integration_candidate/               # 整合候選版本（V4 級）
│   ├── src/ (semantic_guard, proxy_stdio, hmac_integrity, audit_logger, semantic_context_filter, proxy_http)
│   ├── security_test/
│   ├── test_cases/
│   └── backup/ (歷史備份)
├── integration_candidate_v5/            # V5 版本
│   └── src/ (semantic_guard_v5, semantic_context_filter_v5, adaptive_rules_db_v5, adaptive_rules_loader_v5)
├── integration_candidate_v5_integration/# V5 整合版本
│   └── src/ (proxy_stdio_v5, v5_security_pipeline, semantic_guard_v5, hmac_integrity_v5, ...)
├── sandbox_lab/                         # 獨立 MCP Security Sandbox Lab
│   ├── controller/sandbox_controller.py # 沙箱控制器
│   ├── gateway/v5_gateway_server.py     # V5 Gateway（獨立副本）
│   ├── gateway/lib/                     # V5 防護函式庫（semantic_guard, hmac_integrity, audit_logger, adaptive_rules_db, ingestion, ...）
│   ├── mock_servers/                    # Mock File / Database / API Server
│   ├── sandbox_llm/sandbox_llm_server.py# 獨立本地模型服務
│   ├── agents/                          # Attack / Normal / Evaluator Agent
│   ├── demo/                            # Demo 展示模式與操作手冊
│   ├── tests/scenarios.json             # 15 筆測試案例
│   ├── data/synthetic/                  # 合成測試資料
│   ├── Dockerfile / docker-compose.yaml # 容器隔離
│   ├── start.sh / stop.sh / status.sh / run_test.sh / report.sh
│   └── README.md
├── prototypes/                          # 各階段原型（stage14_* 等）
├── tests/                               # 單元測試與整合測試
├── learning/                            # 適應性規則版本快照與學習資料
├── results/                             # 實驗報告、測試結果、Ground Truth 資料集
├── backups/                             # 歷史備份（本地參考，不上傳）
├── pipelock-repo/                       # [第三方] Pipelock 專案（不上傳）
├── agentdojo_repo/                      # [第三方] AgentDojo Benchmark（不上傳）
├── mcptox_repo/                         # [第三方] MCPTox Benchmark（不上傳）
├── aeg-bench/                           # [第三方] AEG Benchmark（不上傳）
├── agent-scan-repo/                     # [第三方] Agent Scan（不上傳）
├── my_mcp_server/                       # Mock MCP 伺服器（server.py 為自行撰寫，.venv 為第三方套件，不上傳）
├── user_test_files/                     # 測試用檔案（含 secret.txt，不上傳）
├── quarantine/                          # [排除] 檢疫區（執行時產物）
├── .pytest_cache/ / .snapshots/ / .hermes/  # [排除] 快取與本地設定
└── *.pyc / __pycache__/                 # [排除] Python 編譯產物
```

## 核心模組

| 模組 | 說明 |
|------|------|
| `semantic_guard.py` | 語意守衛，規則式間接提示詞注入偵測（MALICIOUS / SUSPICIOUS / SAFE） |
| `semantic_context_filter.py` | 語意內容過濾器，僅降級不升級，第二層防護 |
| `hmac_integrity.py` | HMAC-SHA-256 工具輸出完整性驗證，防重放，fail-closed |
| `proxy_stdio.py` / `proxy_http.py` | MCP stdio / HTTP Proxy，Agent 與 MCP Server 之間的唯一入口 |
| `gateway_wrapper.py` | Gateway 包裝層 |
| `adaptive_rules_db.py` / `adaptive_rules_loader.py` / `adaptive_rules_adapter.py` | 適應性規則資料庫、載入器、適配器 |
| `adaptive_learning_pipeline.py` | 自適應學習管線 |
| `ingestion/` | 資料攝取、解析、安全掃描、檢疫管線 |
| `quarantine.py` / `audit_logger.py` | 檢疫區、審計日誌 |
| `rule_generator.py` / `rule_validator.py` | 規則產生器、驗證器 |
| `integration_candidate_v5_integration/src/v5_security_pipeline.py` | V5 增強安全管線（Base64、外洩 URL、敏感檔案、指令覆蓋等） |

## Sandbox Lab（獨立沙箱）

位於 `sandbox_lab/`，可與正式 Gateway 完全隔離運行：

- `./sandbox_lab/start.sh` — 啟動全部沙箱（Gateway 9101, LLM 9102）
- `./sandbox_lab/stop.sh` — 停止全部沙箱（不影響正式 Gateway）
- `./sandbox_lab/status.sh` — 查看狀態
- `./sandbox_lab/run_test.sh` — 執行攻防測試
- `./sandbox_lab/report.sh` — 產生測試報告
- `./sandbox_lab/demo/demo.sh` — Demo 展示模式（5 筆代表性案例）

## 執行方式

### 正式 Gateway（本地）
```
python3 proxy_stdio.py --target-cmd 'python3 mock_mcp_server.py'
```

### Sandbox Lab
```
cd sandbox_lab
./start.sh
./run_test.sh
./report.sh
./stop.sh
```

### Demo 展示
```
cd sandbox_lab
./demo/demo.sh
```

## Git 上傳準備

本專案尚未初始化 Git 版本庫。上傳前請執行：

```bash
cd /home/codespace/mcp-security-proxy
git init
git remote add origin <GitHub Repository URL>
git branch -m main
```

然後檢查 `.gitignore` 後，再執行 `git add` 與 `git commit`。

## 機密資料保護

以下檔案絕對不得上傳（已列入 `.gitignore`）：
- `.env`、`*.env`
- `access_tokens.json`、`access_tokens.json.*`
- `secret.txt`、`**/secret.txt`
- 任何真實憑證或可用來連線正式服務的秘密資料

## 授權與第三方

- `pipelock-repo/`、`agentdojo_repo/`、`mcptox_repo/`、`aeg-bench/`、`agent-scan-repo/` 為第三方外部專案，已排除於上傳清單。
- `my_mcp_server/.venv/` 為第三方 Python 套件，已排除。
- 若有自行修改第三方程式，請記錄來源及修改內容後再上傳。
