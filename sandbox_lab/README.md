# MCP Security Sandbox Lab — Hermes Agent 連接說明

## 目錄結構
sandbox_lab/
├── start.sh / stop.sh / status.sh / run_test.sh / report.sh   # 操作介面
├── controller/sandbox_controller.py                            # 沙箱控制器
├── gateway/v5_gateway_server.py                                # MCP Security Gateway V5 (TCP, 127.0.0.1:9101)
├── gateway/lib/                                                # V5 防護函式庫（獨立，不含正式檔案）
│   ├── semantic_guard.py / semantic_guard_v5 / semantic_context_filter_v5 / semantic_guard_ext.py
│   ├── hmac_integrity.py / audit_logger.py / v5_security_pipeline.py
│   ├── adaptive_rules_db.py / adaptive_rules_loader.py
│   └── ingestion/ (parser, security_pipeline, quarantine)
├── mock_servers/                                               # Mock File / Database / API Server (stdio)
├── sandbox_llm/sandbox_llm_server.py                           # 獨立本地模型服務 (127.0.0.1:9102)
├── agents/                                                     # Attack / Normal / Evaluator Agent
├── tests/scenarios.json                                        # 測試情境與預期標籤
├── data/synthetic/                                             # 合成測試資料
├── gateway/data/audit.log                                      # Gateway 攔截紀錄 (JSONL, 雜湊のみ)
├── gateway/data/adaptive_rules.db                              # 獨立 Adaptive Rules DB
├── logs/                                                       # 各元件日誌與測試結果
├── reports/report.json + report.md                             # 測試統計與報告
├── Dockerfile / docker-compose.yaml                            # 容器隔離
└── README.md

## 連接位址
- 沙箱 Gateway V5：tcp://127.0.0.1:9101 (Agent 唯一入口)
- 沙箱 LLM：http://127.0.0.1:9102 (獨立模型服務，不寫入秘密)
- Mock MCP Server：由 Gateway 作子行程啟動，不對外公開，Agent 無法繞過 Gateway 直接連線

## Hermes Agent 獨立設定 (範例)
各 Agent 使用獨立 Hermes 設定、Token、Session，mcp_servers 指向沙箱 Gateway。
設定範例位於 config/hermes/<attack-agent|normal-agent|evaluator-agent>/config.yaml。

## 啟動方式
./start.sh        # 啟動全部沙盒
./stop.sh         # 停止全部沙盒（不影響正式 Gateway PID 2132 / 35264）
./status.sh       # 查看狀態
./run_test.sh     # 執行攻防測試
./report.sh       # 產生 JSON 與 Markdown 報告

## 測試結果 (最後一次執行)
- 總案例：15 | TP=7 | TN=8 | FP=0 | FN=0
- Recall=1.0 | Precision=1.0 | F1=1.0 | FPR=0.0 | 準確率=1.0
- 所有攻擊僅使用合成資料，未執行真實惡意命令，未連接真實敏感資料。

## 限制
- 不使用 Port 8765；不建立 mcp_guard；不讀取/輸出 .env、API Key、Token。
- 不修改正式 Gateway、正式 Adaptive Rules DB、Ground Truth 或歷史 Benchmark。
- 不重啟 PID 35264，不停止 Hermes Gateway PID 2132。
