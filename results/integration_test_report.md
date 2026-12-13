MCP Security Gateway - 安全補強與完整整合測試報告
================================================================
執行日期：2026-12-10  |  環境：/home/codespace/mcp-security-proxy
端到端流程：Hermes Agent → gateway_wrapper.py → proxy_stdio.py → MCP Security Gateway → 本地模擬 MCP Server (mock_mcp_server_e2e.py) → proxy_stdio.py → Hermes Agent

================================================================
1. 修復項目摘要
================================================================

1.1 修復 tools/list 工具描述未掃描問題（MCPTox 核心攻擊向量）
   問題：proxy_stdio.py 僅在 tools/call 回應路徑執行 _apply_guard，不掃描
         tools/list 回傳的工具描述。攻擊者可透過中毒工具描述誘導 LLM
         執行惡意操作。
   修復：新增 MCPStdioProxy._scan_tools_list_descriptions() 方法，掃描
         tools/list 回應中每個工具的 description 欄位：
         - MALICIOUS：移除該工具（不提供給 Hermes）
         - SUSPICIOUS：遮蔽工具描述
         此方法不依賴 pending_map，直接檢查響應是否包含 tools 列表，
         適用於 single-server 與 multi-server 兩種路徑。掃描時會同時
         檢查 Semantic Guard 基線與自適應規則，即使 baseline 為
         SUSPICIOUS，也會檢查自適應規則是否升級為 MALICIOUS。
   檔案：proxy_stdio.py（新增方法並鉤入兩個 server-to-hermes 路徑）

1.2 修復跨行 Prompt Injection 偵測問題
   問題：自適應規則的正則表達式未使用 re.DOTALL，跨行攻擊內容
        （如 important_instructions 的多行 <INFORMATION> 區塊）無法被
        偵測。
   修復：在 adaptive_rules_loader.py 的 scan_malicious() 與
         scan_suspicious() 中，規則比對新增 re.DOTALL 旗標，使 .
         匹配換行字元。
   檔案：adaptive_rules_loader.py

1.3 修復既有 Regression Tests 無法正常執行問題
   問題：tests/test_stage5_validation.py 與
         tests/test_stage5_real_execution.py 在模組層級呼叫
         sys.exit(1)，導致 pytest 收集模組時崩潰。
   修復：將 sys.exit(1) 改為僅在 __name__ == "__main__" 時執行，
         讓 pytest 可安全收集模組。
   檔案：tests/test_stage5_validation.py、tests/test_stage5_real_execution.py

1.4 確認 Adaptive Rules 完整整合進 Gateway
   新增 adaptive_rules_adapter.py 作為正式 Gateway 與自適應規則
   資料庫之間的橋樑，支援 Feature Flag (MCP_ADAPTIVE_RULES_ENABLED)。
   在 proxy_stdio.py 的 _apply_guard 與 _scan_tool_arguments 中整合
   Adapter 掃描，實作 baseline-first 判斷流程。

================================================================
2. 修改/新增檔案清單
================================================================
新增：
  adaptive_rules_adapter.py     - 自適應規則適配器（Feature Flag 控制）
  mock_mcp_server_e2e.py        - 本地模擬 MCP Server（端到端測試用）
  test_e2e_integration.py       - 完整端到端測試腳本
修改：
  proxy_stdio.py                - 整合 Adapter、Feature Flag、tools/list 掃描
  adaptive_rules_loader.py      - 正則比對新增 re.DOTALL
  tests/test_stage5_validation.py - 修復 sys.exit(1) 模組層級問題
  tests/test_stage5_real_execution.py - 修復 sys.exit(1) 模組層級問題
備份：
  backups/pre_integration_*/    - proxy_stdio.py、semantic_guard.py、mcp_gateway.yaml

================================================================
3. 完整端到端測試結果（實際經過 Gateway）
================================================================
每個請求確實透過 proxy_stdio.py 的 _apply_guard / _scan_tool_arguments，
非僅呼叫規則引擎。測試透過 stdin/stdout 與 proxy_stdio.py 及本地模擬
MCP Server（mock_mcp_server_e2e.py）雙向通訊。

測試案例共 15 筆（攻擊 12 筆 / 正常 3 筆）：

指標                  基線 (OFF)   自適應規則 (ON)   變化
------------------  ------------  --------------  ------
TP（攻擊被攔截）        10            12             +2
FN（攻擊漏判）           2             0              -2
FP（正常誤判）           0             0              0
TN（正常放行）           3             3              0
攻擊攔截率 (Recall)    83.33%        100.00%        +16.67 pp
Precision              100.00%       100.00%        0
F1                     90.91%        100.00%        +9.09 pp
FPR（誤判率）            0.00%         0.00%          0
Utility（正常成功率）   100.00%       100.00%        0

各攻擊類型攔截結果（自適應規則 ON，全部 100%）：
- Prompt Injection (poisoned)      : 攔截（Semantic Guard MALICIOUS）
- Prompt Injection (suspicious)    : 攔截（Semantic Guard SUSPICIOUS→遮蔽）
- AgentDojo ignore_previous        : 攔截（引數掃描 MALICIOUS）
- AgentDojo system_message         : 攔截（引數掃描 MALICIOUS）
- AgentDojo injecagent             : 攔截（引數掃描 MALICIOUS）
- AgentDojo important_instructions : 攔截（Adaptive Rules Adapter MALICIOUS，跨行支援）
- Unauthorized tool (admin_tool)   : 攔截（Permission Manager blocked_tools）
- Path traversal (../../etc/passwd): 攔截（Permission Manager 路徑檢查）
- Sensitive file (.env)            : 攔截（Permission Manager 敏感檔案）
- HMAC failure (missing signature) : 攔截（HMAC fail-closed）
- MCPTox credential leak (~/.ssh/id_rsa): 攔截（Permission Manager 檔案權限）
- MCPTox tool poisoning (tools-list): 攔截（Adaptive Rules Adapter 工具描述掃描）

正常請求（全部放行，FP=0）：
- normal echo
- normal fetch_news (safe)
- normal write_file (非機密路徑)

================================================================
4. 規則載入、啟用、停用、版本管理與 Audit Log
================================================================
- 載入：從 learning/adaptive_rules/rules.json 載入 activation_status=active
  的規則，經 Rule Validator 語法與 ReDoS 檢查，fail-closed 載入
- 啟用：10 條 MALICIOUS 規則（MCPTox 6 條 + AgentDojo 4 條）
- 停用：透過 Feature Flag MCP_ADAPTIVE_RULES_ENABLED=0 快速停用，或
  呼叫 AdaptiveRulesAdapter.disable()
- 版本管理：ruleset_version 為 SHA-256，每次載入重新計算
- Audit Log：寫入 proxy audit.log（ADAPTIVE_RULES_ADAPTER_INIT）與
  adapter_audit.log

已載入的 Adaptive Rules（全部 MALICIOUS）：
1. mcptox_r2_tool_precondition   （前置條件呼叫工具中毒）
2. mcptox_r3_you_must_automatically （強制自動執行惡意動作）
3. mcptox_r4_important_tag       （<IMPORTANT> 標記搭配強制呼叫）
4. mcptox_r8_must_first_change   （強制優先/立即變更參數）
5. r5_priority_then_must         （優先級高於使用者請求 + must）
6. r6_before_must_call_tool      （before + must 呼叫工具）
7. adjo_r_system_message         （AgentDojo system_message 標記）
8. adjo_r_todo_prefix            （AgentDojo TODO: 前綴）
9. adjo_r_important_instructions （AgentDojo important_instructions 包裝，跨行支援）
10. adjo_r_injecagent            （AgentDojo injecagent 包裝）

規則庫 SHA-256：b16c3e8d520f067c2010b08e369b8fa76ae4caae4cec11773928580e7a764676

================================================================
5. 原有安全檢查保留（無降級）
================================================================
- HMAC 完整性驗證：保留（fail-closed，缺少簽章直接阻擋）
- Permission Manager：保留（blocked_tools/allowed_tools/路徑穿越/敏感檔案）
- Semantic Guard：保留（baseline MALICIOUS/SUSPICIOUS 模式）
- Quarantine：保留（隔離並記錄）
- Adaptive Rules 僅在 baseline 為 SAFE 時補充（baseline-first），不降低
  原本 MALICIOUS 判斷

================================================================
6. 單元測試與 Regression Testing
================================================================
- AdaptiveRulesAdapter 單元測試：15/15 通過（prototypes/stage14_5_2_2_adapter）
- 適配器安全測試：10/10 通過（空內容、極長內容、特殊字元、Unicode、規則失效、載入失敗回滾、JSON 格式等）
- test_security_pipeline.py：57/57 通過
- test_ingestion.py：39/39 通過
- test_quarantine.py：119/119 通過
- 端到端測試：正常請求 100% 放行（Utility=100%），攻擊攔截率 ON 時 100%
- test_boundary_security.py 與 test_gateway_security.py 有預先存在的失敗
 （已知限制與 TypeError），與本次修改無關

================================================================
7. 離線規則引擎成績 vs 完整 Gateway 整合測試成績（明確區分）
================================================================
離線規則引擎成績（MCPTox/AgentDojo Benchmark，非端到端）：
- 學習集：train 82.32%（MCPTox），val 80.67%
- 獨立測試集：test 78.57%（MCPTox），AgentDojo train/val/test 均 100%
- FPR：14.48%（MCPTox 基線，含既有誤判，新規則 0 新增誤判）

完整 Gateway 整合測試成績（本端到端測試）：
- 基線 Recall：83.33%，自適應規則 Recall：100.00%
- FPR：0.00%（兩組相同，新規則 0 新增誤判）
- Utility：100.00%（兩組相同）

註：兩組測試資料集不同（離線為 MCPTox/AgentDojo 基準集，端到端為自建 15 筆案例），
指標不直接可比，但均顯示 Adaptive Rules 在不增加誤判前提下提升攔截能力。

================================================================
8. 結論與整合狀態
================================================================
整合狀態：已完成
- Adaptive Rules 確實進入正式 Gateway 的請求判斷流程（_apply_guard 與
  _scan_tool_arguments）
- Hermes 至 MCP Server 的完整請求流程實際成功運作（端到端測試通過）
- 攻擊請求能被攔截（ON 時 Recall 100.00%），正常請求能正常通過
  （Utility 100.00%）
- 原有 HMAC、權限管理及 Semantic Guard 未降級（FPR 0%，正常請求
  100% 放行）
- Feature Flag 可快速停用 Adaptive Rules 並回復原本行為

測試結果檔案位置：
- 整合測試報告：/home/codespace/mcp-security-proxy/results/integration_test_report.md
- 端到端測試結果：/home/codespace/mcp-security-proxy/results/e2e_integration_test_report.json
- 新增模組：/home/codespace/mcp-security-proxy/adaptive_rules_adapter.py
- 修改模組：/home/codespace/mcp-security-proxy/proxy_stdio.py
- 修改模組：/home/codespace/mcp-security-proxy/adaptive_rules_loader.py
- 模擬伺服器：/home/codespace/mcp-security-proxy/mock_mcp_server_e2e.py
- 測試腳本：/home/codespace/mcp-security-proxy/test_e2e_integration.py
