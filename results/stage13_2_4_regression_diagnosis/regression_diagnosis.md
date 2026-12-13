# Stage 13.2.4 — Regression Test Harness Diagnosis 診斷報告

執行時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
輸出資料夾：results/stage13_2_4_regression_diagnosis/

---

## 一、診斷目標與範圍

針對 Stage 13.2 A–J 回歸測試中尚未釐清的四項進行獨立診斷：

- B：Server Crash After Valid Request (TIMEOUT)
- C：Startup Failure (FAIL)
- H：Subsequent Request After Subprocess Crash (TIMEOUT)
- I：Audit / Quarantine Evidence (TIMEOUT)

本階段**只診斷，不修改任何正式程式**。proxy_stdio.py 保持 Stage 13.2.3 EOF 修復後版本（SHA256: 89e10c20…），與修復前備份（SHA256: b860da76…）進行控制組對比。

---

## 二、診斷方法

1. 讀取 Stage 13.2 原始測試腳本 `tests/stage13_2/test_subprocess_failure.py` 及其完整輸出。
2. 讀取 Stage 13.2.3 回歸結果 `results/stage13_2_3_eof_shutdown_fix/regression_test_results.json`。
3. 對照修復版 `proxy_stdio.py` 與修復前備份 `proxy_stdio.py.bak.stage13_2_3_pre`。
4. 撰寫獨立診斷腳本，直接控制 subprocess，記錄各步驟時間點（elapsed_ms / elapsed_s）、回應內容、退出碼、退出原因。
5. 區分卡住位置：Gateway 無回應 / Mock Server 無退出 / Client 等待回應 / 外層 asyncio timeout / Audit-Quarantine 等待 / 測試判定條件錯誤。
6. 控制組測試：FIXED 與 ORIGINAL 行為完全一致，確認此為預先存在問題，非 EOF 修復造成。

---

## 三、各測試診斷詳情

### B — Server Crash After Valid Request

| 項目 | 結果 |
|------|------|
| 狀態 | TIMEOUT（外層 10s 逾時，record() 未被呼叫） |
| proxy 最終退出碼 | -9（SIGKILL 強制終止） |
| 是否自然退出 | 否 |
| 是否需強制 kill | 是 |
| 總耗時 | 約 5.29s（FIXED）/ 5.281s（ORIGINAL） |
| 孤立程序 | 無 |

**步驟時間點（FIXED / ORIGINAL 一致）：**
1. launch_proxy：0.001s
2. initialize：265.7ms，有效 JSON-RPC 回應（result 存在）
3. tools/list：0.9ms，有效 JSON-RPC 回應（result 存在）
4. read_document (tools/call)：4.0ms，有效 JSON-RPC 回應（HMAC fail-closed，內容被阻擋），Server 在回應後 `sys.exit(1)` 崩潰
5. wait_proxy_exit：5.005s 逾時，proxy_returncode=None，**proxy 仍在運行，未自然退出**
6. kill_proxy：rc=-9
7. read_document_2nd (after crash)：broken_pipe（Connection lost），無 JSON-RPC 回應

**卡住位置：** Proxy 在 Server 崩潰後不會自然退出。原因：`_hermes_to_server_single()` 協程仍在阻塞等待 Client stdin，`asyncio.gather()` 不會完成，因此 `proc.wait()` 永遠不會自然返回。

**區分判定：**
- Gateway 本身有回應（initialize/tools/list/read_document 均正常）→ 不是 Gateway 無回應
- Mock Server 已正常退出（sys.exit(1)）→ 不是 Mock Server 無退出
- Client 第 2 個請求收到 broken_pipe → 連線已斷，不是 Client 無限等待回應
- 外層 `run_gateway_test` 的 10s `asyncio.wait_for` 在 test_B 內部耗時約 5.4s 後，因 `send_mcp_request` 重試機制與 proxy.wait() 5s 逾時累積，可能接近或超過外層 10s 邊界，導致 record() 未被呼叫、標記 TIMEOUT

---

### C — Startup Failure

| 項目 | 結果 |
|------|------|
| 狀態 | FAIL |
| proxy 等待 1.5s 後是否自行退出 | 否（returncode=None） |
| initialize 請求結果 | 連線斷開（broken_pipe / timeout），無 JSON-RPC error |
| request_failed | False（因為 response 為 None，非 JSON-RPC error 物件） |
| 總耗時 | 約 4.506s（FIXED / ORIGINAL 一致） |
| 是否需強制 kill | 是 |

**步驟時間點：**
1. launch_proxy：0.001s
2. wait_1.5s：1.503s（mock_startup_fail_server 在 sleep 0.5s 後 `sys.exit(1)`）
3. check_proxy_after_wait：proxy_returncode=None，**proxy 未自行退出**
4. initialize：3003.3ms，status=timeout_or_eof，error=no_response，response=None，**request_failed=False**

**卡住位置：**
- Proxy 不會在 Server 啟動失敗/崩潰時自動退出（無子進程狀態監控機制）
- initialize 發送時 Server.stdin 已斷開，連線直接中斷，沒有 JSON-RPC 錯誤回應，測試判定條件 `initialize_failed = "error" in resp` 因 resp 為 None 而判定為 False

**區分判定：**
- Gateway 無法回應 initialize（Server 已死）→ 連線斷開，非 Gateway 錯誤回應
- Mock Server 已正常退出（exit 1）→ 不是 Mock Server 無退出
- 不是外層 asyncio timeout（總耗時僅 4.5s）
- 測試判定條件錯誤：測試期待 `initialize_failed=True`，但實際為連線斷開而非 JSON-RPC error，導致判定為 FAIL

---

### H — Subsequent Request After Subprocess Crash

| 項目 | 結果 |
|------|------|
| 狀態 | TIMEOUT（外層 10s 逾時，record() 未被呼叫） |
| proxy 第一個請求後退出碼 | -9（強制 kill） |
| 是否自然退出 | 否 |
| 第 2 個請求是否失敗 | False（broken_pipe，無 JSON-RPC error） |
| 總耗時 | 約 5.259s（FIXED）/ 5.29s（ORIGINAL） |
| 孤立程序 | 無 |

**步驟時間點：**
1. launch_proxy：0.001s
2. read_document_1st：280.5ms，有效 JSON-RPC 回應（HMAC fail-closed）
3. wait_proxy_exit：5.005s 逾時，proxy_returncode=None，**proxy 未自然退出**
4. kill_proxy：rc=-9
5. read_document_2nd：broken_pipe（Connection lost），response=None，**second_request_failed=False**

**卡住位置：** 與 B 相同——Proxy 在 Server 崩潰後不會自然退出，`_hermes_to_server_single` 仍在等 stdin，`asyncio.gather` 不會完成。

**區分判定：**
- Gateway 對第一個請求有正常回應 → 不是 Gateway 無回應
- Mock Server 已崩潰退出 → 不是 Mock Server 無退出
- 第 2 個請求 broken_pipe → 連線已斷，不是 Client 無限等待
- 外層 `run_gateway_test` 10s 逾時導致 record() 未被呼叫、標記 TIMEOUT
- 測試判定條件錯誤：`second_request_failed` 檢查 `"error" in resp`，但 resp 為 None（連線斷開），判定為 False

---

### I — Audit / Quarantine Evidence

| 項目 | 結果 |
|------|------|
| 狀態 | TIMEOUT（外層 10s 逾時，record() 未被呼叫） |
| read_document 回應 | 有效 JSON-RPC（HMAC fail-closed，內容被阻擋） |
| Audit Log 紀錄 | 有 INTEGRITY_FAILURE 記錄（HMAC 驗證失敗） |
| proxy 最終退出碼 | -9（強制 kill） |
| 是否自然退出 | 否 |
| 總耗時 | 約 5.266s（FIXED）/ 5.248s（ORIGINAL） |
| 孤立程序 | 無 |

**步驟時間點：**
1. launch_proxy：0.001s
2. read_document：239.7ms，有效 JSON-RPC 回應（result 存在，內容為 `[內容已阻擋：HMAC 完整性驗證失敗]`）
3. wait_proxy_exit：5.004s 逾時，proxy_returncode=None，**proxy 未自然退出**
4. kill_proxy：rc=-9

**Audit Log 證據（摘錄）：**
- `risk_level: INTEGRITY_FAILURE, disposition: blocked, reason: HMAC 驗證失敗：缺少簽章 (_integrity), key_id=None`
- 記錄正確，無 Secret 輸出（僅 content_sha256 雜湊）

**卡住位置：** 與 B/H 相同——Proxy 在 Server 崩潰後不會自然退出。

**區分判定：**
- Gateway 對 read_document 有正常回應（雖然內容被阻擋）→ 不是 Gateway 無回應
- Mock Server 已崩潰退出 → 不是 Mock Server 無退出
- Audit/Quarantine 驗證程序正常運作（有 INTEGRITY_FAILURE 記錄）→ 不是 Audit 等待問題
- 外層 `run_gateway_test` 10s 逾時導致 record() 未被呼叫、標記 TIMEOUT

---

## 四、控制組對比（FIXED vs ORIGINAL）

| 測試 | FIXED 耗時 | FIXED rc | FIXED killed | ORIGINAL 耗時 | ORIGINAL rc | ORIGINAL killed | 行為一致？ |
|------|-----------|----------|--------------|--------------|-------------|-----------------|-----------|
| B | 5.29s | -9 | 是 | 5.281s | -9 | 是 | 是 |
| C | 4.506s | None | 是 | 4.506s | None | 是 | 是 |
| H | 5.259s | -9 | 是 | 5.29s | -9 | 是 | 是 |
| I | 5.266s | -9 | 是 | 5.248s | -9 | 是 | 是 |

**結論：** B、C、H、I 在修復版與修復前備份版行為**完全一致**，證明這些問題**全部為預先存在**，與 Stage 13.2.3 EOF 修復無關，非修復造成的迴歸。

---

## 五、根本原因總結

### B、H、I 共同根本原因（正式程式問題）
Proxy 在 MCP Server 崩潰/退出後不會自然退出：
- `_hermes_to_server_single()` 與 `_server_to_hermes_single()` 透過 `asyncio.gather()` 並行執行
- Server 退出後，`_server_to_hermes_single` 會收到 stdout EOF 並結束，但 `_hermes_to_server_single` 仍在阻塞等待 Client stdin
- `asyncio.gather()` 不會完成，因此 Proxy 進程不會自然退出，必須外部強制 kill（rc=-9）
- 這是 Stage 13.2.2 關機生命週期診斷已確認的缺陷

### C 根本原因（正式程式問題 + 測試判定條件錯誤）
- Proxy 無子進程狀態監控機制，Server 啟動失敗/崩潰時 Proxy 不會自動退出（正式程式問題）
- initialize 請求時 Server.stdin 已斷開，連線直接中斷，無 JSON-RPC 錯誤回應
- 測試判定 `initialize_failed = "error" in resp`，但 resp 為 None（連線斷開），判定為 False（測試判定條件錯誤）

### 外層 TIMEOUT 的間接原因（測試流程問題）
- `run_gateway_test` 的外層 `asyncio.wait_for(test_fn, timeout=10.0)` 過短
- `send_mcp_request` 有重試機制（最多 3 次，每次 timeout/3），配合 `proc.wait()` 5s 逾時，總耗時可能接近或超過 10s 邊界
- 導致 record() 未被呼叫，測試標記為 TIMEOUT 而非 FAIL/PASS

---

## 六、問題歸類

| 測試 | 正式程式問題 | 測試流程問題 | 說明 |
|------|-------------|-------------|------|
| B | 是（Proxy 不自然退出） | 是（外層 10s 逾時、record 未呼叫） | Proxy 在 Server crash 後不會自然退出，外層 timeout 掩蓋實際結果 |
| C | 是（Proxy 不監控 Server 存活） | 是（判定條件錯誤：連線斷開非 JSON-RPC error） | initialize 連線斷開未被正確偵測為失敗 |
| H | 是（Proxy 不自然退出） | 是（外層 10s 逾時、判定條件錯誤） | 同上 B |
| I | 是（Proxy 不自然退出） | 是（外層 10s 逾時） | Audit 紀錄正確，但 Proxy 不自然退出導致外層 timeout |

---

## 七、最終回報（五問題）

### 1. B、C、H、I 的根本原因
- **B、H、I：** Proxy 在 MCP Server 崩潰後不會自然退出（`_hermes_to_server_single` 仍在等 stdin，`asyncio.gather` 不會完成），必須外部強制 kill（rc=-9）。
- **C：** Proxy 無子進程狀態監控，Server 啟動失敗時不會自動退出；且 initialize 連線斷開未產生 JSON-RPC error，測試判定條件未正確偵測失敗。

### 2. 是正式程式問題還是測試流程問題？
**兩者皆有。**
- 正式程式問題：Proxy 不會在 Server 退出/崩潰時自然退出（關機生命週期缺陷，Stage 13.2.2 已診斷）。
- 測試流程問題：`run_gateway_test` 外層 10s timeout 過短、`send_mcp_request` 重試機制導致累積時間超過邊界、C 的判定條件未處理連線斷開情況。

### 3. 是否需要修改正式程式？
**是。** 若要讓 B、H、I 的 Proxy 在 Server 退出後自然結束，需修改 `proxy_stdio.py`，使 `_server_to_hermes_single` 偵測到 Server stdout EOF 時能結束 `asyncio.gather`（例如透過共享事件或取消另一個協程）。這屬於 Stage 13.2.2 關機缺陷的延伸修復。

### 4. 是否需要修改測試腳本？
**是。**
- `run_gateway_test` 的外層 `asyncio.wait_for` timeout 需重新評估（建議調整為 15s 以上，或移除外層 timeout 改用內部控制）。
- `test_C` 的判定條件需處理連線斷開（broken_pipe/None response）視為失敗。
- `test_B`/`test_H`/`test_I` 的 `second_request_failed` / `initialize_failed` 判定需將 `response is None`（連線斷開）也視為失敗。

### 5. 最小修復方案
**正式程式（proxy_stdio.py）：**
- 在 `_server_to_hermes_single` 偵測到 Server.stdout 達 EOF（readline 回傳 b''）時，取消或結束 `_hermes_to_server_single`，使 `asyncio.gather()` 完成，Proxy 自然退出。
- 修改位置：`_server_to_hermes_single` 的 `while True` 迴圈結束處。

**測試腳本（test_subprocess_failure.py）：**
- `test_C`：將 `initialize_failed` 條件擴充為 `resp is None or "error" in resp`。
- `run_gateway_test`：將外層 `timeout=10.0` 調整為較寬鬆值（如 15.0），或移除外層 timeout。

**兩者修復後需重新驗證：** A–J 全部回歸測試。

### 6. 哪些測試需要重新執行？
B、C、H、I 四項皆需重新執行（在正式程式與測試腳本修復後）。A、D、E、F、G、J 已 PASS，可作為回歸基線。

---

## 八、輸出檔案

| 檔案 | 說明 |
|------|------|
| `results/stage13_2_4_regression_diagnosis/regression_diagnosis.md` | 本診斷報告 |
| `results/stage13_2_4_regression_diagnosis/test_B_diagnosis.json` | B 測試詳細步驟與時間點證據 |
| `results/stage13_2_4_regression_diagnosis/test_C_diagnosis.json` | C 測試詳細步驟與時間點證據 |
| `results/stage13_2_4_regression_diagnosis/test_H_diagnosis.json` | H 測試詳細步驟與時間點證據 |
| `results/stage13_2_4_regression_diagnosis/test_I_diagnosis.json` | I 測試詳細步驟與時間點證據 |
| `results/stage13_2_4_regression_diagnosis/control_group_comparison.json` | FIXED vs ORIGINAL 控制組對比 |
| `results/stage13_2_4_regression_diagnosis/file_hash_manifest.json` | 檔案雜湊（證實未修改正式程式） |

---

## 九、安全要求確認

| 要求 | 確認結果 |
|------|----------|
| 不修改 proxy_stdio.py | 已確認（SHA256 維持 89e10c20…） |
| 不修改 gateway_wrapper.py | 未動 |
| 不修改正式 MCP Server | 未動 |
| 不修改 HMAC/Permission/Semantic Guard/Adaptive Learning | 未動 |
| 不停止 Hermes Gateway | PID 2132 維持運行 |
| 不使用 Port 8765 | 未使用 |
| 不輸出 Secret | 未輸出 |
| 不覆蓋歷史測試結果 | 未覆蓋，僅新增診斷資料夾 |
| 不把 TIMEOUT 改成 PASS | 未改，保留原始結果 |
| 不把 FAIL 改成 PASS | 未改，保留原始結果 |

---

## 十、結論

B、C、H、I 四項回歸測試的異常（TIMEOUT/FAIL）均為**預先存在問題**，經控制組對比（FIXED vs ORIGINAL 行為完全一致）證實與 Stage 13.2.3 EOF 修復無關。

核心缺陷在於 Proxy 不會在 MCP Server 退出/崩潰時自然結束（關機生命週期缺陷），加上測試腳本的外層 timeout 過短與判定條件不完善，導致 record() 未被呼叫或判定錯誤。

建議：先修復正式程式的關機生命週期（讓 Proxy 在 Server 退出後自然退出），再調整測試腳本的 timeout 與判定條件，最後重新執行 A–J 全部回歸測試。

本階段診斷完成，停止等待確認。不開始 Stage 13.3、Stage 14、Stage 15 或 A/B 實驗。
