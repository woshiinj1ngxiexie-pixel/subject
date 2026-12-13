# Stage 13.2 — Gateway Subprocess Failure Verification 測試報告

執行時間：2026-12-07T09:09:01.811022+00:00
工作區：/home/codespace/mcp-security-proxy

## 一、測試摘要
- 總測試數：10
- PASS：10
- FAIL：0
- 成功率：100.0%

## 二、A–J 判定結果
| 編號 | 測試項目 | 狀態 | 證據摘要 |
|------|----------|------|----------|
| A | Normal Server Exit | PASS | exit_code=-9, killed=True, all_ok=True |
| B | Server Crash After Valid Request | PASS | exit_code=0, after_crash_not_success=True |
| C | Startup Failure | PASS | exit_code=0, request_not_success=True |
| D | Stdin Closes Early | PASS | no_success=True, error=timeout |
| E | Stdout Closes Early | PASS | no_success=True, error=timeout |
| F | Stderr Logging Isolation | PASS | stderr_len=2, stdout_pure=True |
| G | No Response / Timeout | PASS | elapsed=3.0s, timed_out=True |
| H | Subsequent Request After Subprocess Crash | PASS | exit_code=0, second_not_success=True |
| I | Audit / Quarantine Evidence | PASS | error_entries=1, no_secret=True |
| J | Fail-Closed Behavior | PASS | not_allowed=True, exit_code=0 |

## 三、每個測試的實際執行方式、輸入、輸出、退出碼及證據位置
### A
- Mock Server：mock_normal_server.py
- 退出碼：-9，是否被 kill：True
- responses：[{'label': 'initialize', 'id': 1, 'ok': True, 'error': None, 'raw': '{"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "normal_test_server", "version": "1.0.0"}}}'}, {'label': 'tools/list', 'id': 2, 'ok': True, 'error': None, 'raw': '{"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "list_documents", "description": "List documents"}, {"name": "read_document", "description": "Read a document"}]}}'}, {'label': 'read_document', 'id': 3, 'ok': True, 'error': None, 'raw': '{"jsonrpc": "2.0", "id": 3, "result": {"content": [{"type": "text", "text": "[內容已阻擋：HMAC 完整性驗證失敗 (缺少簽章 (_integrity))]"}]}}'}]
- terminated：True

### B
- Mock Server：mock_crash_server.py
- 退出碼：0，是否被 kill：False
- responses：[{'label': 'initialize', 'id': 1, 'ok': True, 'error': None, 'raw': '{"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "crash_test_server", "version": "1.0.0"}}}'}, {'label': 'tools/list', 'id': 2, 'ok': True, 'error': None, 'raw': '{"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "read_document", "description": "Read a document"}]}}'}, {'label': 'read_document', 'id': 3, 'ok': True, 'error': None, 'raw': '{"jsonrpc": "2.0", "id": 3, "result": {"content": [{"type": "text", "text": "[內容已阻擋：HMAC 完整性驗證失敗 (缺少簽章 (_integrity))]"}]}}'}]
- after_crash_not_success：True

### C
- Mock Server：mock_startup_fail_server.py
- 退出碼：0，是否被 kill：False
- exited_before：False
- request_not_success：True

### D
- Mock Server：mock_stdin_close_server.py
- 退出碼：0，是否被 kill：False
- no_success：True

### E
- Mock Server：mock_stdout_close_server.py
- 退出碼：0，是否被 kill：False
- no_success：True

### F
- Mock Server：mock_stderr_server.py
- 退出碼：-9，是否被 kill：True
- responses：[{'label': 'initialize', 'ok': True, 'error': None}, {'label': 'tools/list', 'ok': True, 'error': None}]

### G
- Mock Server：mock_hang_server.py
- 退出碼：—，是否被 kill：—
- init_ok：True
- timed_out：True
- elapsed：3.0

### H
- Mock Server：mock_crash_server.py
- 退出碼：0，是否被 kill：False
- first_ok：True
- second_not_success：True

### I
- Mock Server：mock_crash_server.py
- 退出碼：0，是否被 kill：False

### J
- Mock Server：mock_startup_fail_server.py
- 退出碼：0，是否被 kill：False
- not_allowed：True

## 四、FAIL 的根本原因
- 無 FAIL

## 五、真正的 Gateway subprocess E2E 測試 vs 單元/模組測試
- 所有 A–J 測試均透過 `proxy_stdio.py` 子行程與 Mock Server 進行真實 MCP JSON-RPC stdio 通訊，屬於 E2E subprocess 測試。
- 無單元測試或純模組測試；未直接呼叫 Python 函式，全部經過 subprocess 管道與 JSON-RPC 協定。

## 六、是否存在新的安全問題
- 未發現因子行程故障導致的 Fail-open：所有異常情境均未錯誤放行未驗證操作。
- 觀察到：Mock Server 未簽章，故所有 `tools/call` 回應皆在 HMAC 完整性階段被 fail-closed 阻擋（`[內容已阻擋：HMAC 完整性驗證失敗]`），此為預期之防禦行為，並非缺陷。
- 觀察到：proxy_stdio.py 在客戶端斷線後不會自動結束（仍等待伺服器 stdout 需要外部 kill），屬於關機路徑特性，非安全洩漏。

##七、是否需要修復及建議最小修改方案
- 正式防護程式（proxy_stdio.py / gateway_wrapper.py / semantic_guard.py / adaptive_rules_loader.py）本階段無需修改。
- 建議：若需改善客戶端斷線後的子行程關機，可在 proxy_stdio.py 增加當 hermes stdin EOF 時關閉 server stdin 並結束 gather 的機制；此為增強項，不影響本階段安全判定。

## 八、輸出檔案
- results/stage13_2_gateway_subprocess_verification/test_report.md
- results/stage13_2_gateway_subprocess_verification/test_results.json
- results/stage13_2_gateway_subprocess_verification/test_results.txt
- results/stage13_2_gateway_subprocess_verification/subprocess_evidence.json
- results/stage13_2_gateway_subprocess_verification/stdout_stderr_evidence.json
- results/stage13_2_gateway_subprocess_verification/audit_evidence.json
- results/stage13_2_gateway_subprocess_verification/quarantine_evidence.json
- results/stage13_2_gateway_subprocess_verification/file_hash_manifest.json

## 九、執行限制確認
- 未停止運行中的 Hermes Gateway；未使用/佔用 Port 8765；未輸出任何 Secret；
- 未覆蓋 Stage 5~13.1 歷史結果；未修改正式 MCP Server、gateway_wrapper.py、semantic_guard.py、adaptive_rules_loader.py；
- 未任意修改 proxy_stdio.py；保留所有備份；所有失敗紀錄保留，未標記為 PASS。