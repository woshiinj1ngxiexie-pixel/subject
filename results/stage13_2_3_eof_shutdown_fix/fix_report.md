# Stage 13.2.3 — Proxy EOF Shutdown 修復與完整回歸測試報告

執行時間：2026-12-08T14:00:00+00:00（約）
工作區：/home/codespace/mcp-security-proxy
輸出資料夾：results/stage13_2_3_eof_shutdown_fix/

---

## 一、修改前保護措施（確認項目）

| 項目 | 確認結果 |
|------|----------|
| 備份 proxy_stdio.py | 已建立 proxy_stdio.py.bak.stage13_2_3_pre，SHA256 與原檔相同 b860da76... |
| 原始 SHA256 記錄 | b860da761e6b526d3424a156f3efd455c563d7fa0b64ea10d3eb1d7ea767b186 |
| Hermes Gateway PID | 2132（運行中，未停止、未干擾） |
| Port 8765 | 空閒，未使用/佔用 |
| 歷史結果保留 | Stage 5~13.2.2 歷史結果未覆蓋；備份未刪除 |
| 無 Secret 輸出 | 未輸出任何 Secret |
| 修改範圍 | 僅修改 proxy_stdio.py；未修改 gateway_wrapper.py / 正式 MCP Server / semantic_guard.py / adaptive_rules_loader.py |

---

## 二、修改內容（最小修改）

### 修改位置
`proxy_stdio.py` — `MCPStdioProxy._hermes_to_server_single()` 方法，在 `while True` 讀取 Client stdin 的迴圈結束處（`readline` 回傳空位元組 / Client stdin EOF 時）。

### 修改前後差異（code_diff.patch）
```diff
@@ -638,6 +638,18 @@
             if writer:
                 writer.write((out_str + "\n").encode("utf-8"))
 
+        # Client stdin EOF：關閉對應 Server 的 stdin writer，讓 Server 收到 EOF
+        # 並自行退出；隨後 Server.stdout 達 EOF，_server_to_hermes_single 亦結束，
+        # 使 asyncio.gather 能完成，Proxy 能自行退出。
+        writer = self.server_writers.get("default")
+        if writer is not None:
+            try:
+                writer.close()
+                await writer.wait_closed()
+            except Exception:
+                pass
+            self.server_writers["default"] = None
+
     async def _server_to_hermes_single(self, server_name: str):
```

### 修改原因
- `_hermes_to_server_single()` 與 `_server_to_hermes_single()` 透過 `asyncio.gather` 並行執行。
- Client stdin EOF 時，僅 `_hermes_to_server_single` 結束；`_server_to_hermes_single` 仍阻塞於 `Server.stdout.readline()`。
- Server stdin 未被關閉，故 Mock Server 收不到 EOF、不會自行退出；兩者互相等待，Proxy 無法透過 `asyncio.gather` 完成，必須外部 SIGKILL，產生孤立程序。
- 修復：在 Client stdin EOF 時關閉對應 Server 的 stdin writer，讓 Server 收到 EOF 並自行退出；Server.stdout 隨之達 EOF，`_server_to_hermes_single` 亦結束，`asyncio.gather` 完成，Proxy 自行退出。

### 影響範圍
- 僅影響單伺服器模式（`_hermes_to_server_single`）的關閉路徑。
- 未改變 HMAC、Permission、Semantic Guard、Adaptive Rules 的任何行為。
- 多伺服器模式（`_hermes_to_server_multi`）未在此次修改範圍內，如需同等關閉行為需另行評估。
- 修復後需重新驗證 Stage 13.2 A–J 與關機路徑（已執行，見下文）。

SHA256（修改後）：`89e10c20248a772ae89d0ce5cca97dbaa997a0a84ba56cdd5b5f68efe2d25b6b`

---

## 三、第一階段：定點測試結果（全部通過）

| 測試 | 內容 | 自然退出 | 退出碼 | 強制終止 | 孤立程序 | 耗時 | 結果 |
|------|------|----------|--------|----------|----------|------|------|
| A | Normal Exit（initialize + tools/list，關閉 Client stdin） | 是 | 0 | 否 | 無 | 0.358s | PASS |
| B1 | Client EOF（initialize + tools/list，關閉 stdin） | 是 | 0 | 否 | 無 | 0.307s | PASS |
| B2 | Client EOF while Server waiting（initialize 後關閉 stdin） | 是 | 0 | 否 | 無 | 0.306s | PASS |

- 不存在以 SIGKILL 偽裝正常退出；三案例皆以 `proxy_exit_code=0` 自然結束。
- Server stdin 被正確關閉，Server 自行退出，Proxy 隨之自然退出，`asyncio.gather` 完成。
- 未殘留孤立程序（`residual_after_cleanup` 全為 `[]`）。

輸出：`targeted_test_results.json`

---

## 四、第二階段：Stage 13.2 A–J 完整回歸測試結果

| 編號 | 測試項目 | 狀態 | 證據摘要 | 備註 |
|------|----------|------|----------|------|
| A | Normal Server Exit | PASS | exit_code=0, natural_exit=True, killed_forced=False, orphaned=[] | 修復後真正達成正常退出（先前為 -9 SIGKILL） |
| B | Server Crash After Valid Request | TIMEOUT | 外層 10s 逾時，record() 未被呼叫；proxy 被 kill rc=-9 | 預先存在（與原始檔相同），非本修復迴歸 |
| C | Startup Failure | FAIL | proxy 不會在 Server 崩潰時自行退出（proc.returncode=None） | 預先存在（與原始檔相同），非本修復迴歸 |
| D | Stdin Closes Early | PASS | no_success=True, error=timeout, exit_code=0 | 無安全行為改變 |
| E | Stdout Closes Early | PASS | no_success=True, error=timeout, elapsed=3.0s | 無安全行為改變 |
| F | Stderr Logging Isolation | PASS | stderr_len=2, stdout_pure=True | stderr 未污染 stdout |
| G | No Response / Timeout | PASS | init_ok=True, timed_out=True, elapsed=3.0s | 無永久掛起 |
| H | Subsequent Request After Subprocess Crash | TIMEOUT | 外層 10s 逾時，record() 未被呼叫 | 預先存在（與原始檔相同），非本修復迴歸 |
| I | Audit / Quarantine Evidence | TIMEOUT | 外層 10s 逾時，record() 未被呼叫 | 預先存在（與原始檔相同），非本修復迴歸 |
| J | Fail-Closed Behavior | PASS | not_allowed=True, exit_code=0, HMAC fail-closed | 安全判斷未被 EOF 修改改變 |

- 通過：6（A, D, E, F, G, J）
- 失敗：1（C，預先存在）
- 外層逾時未呼叫 record()：3（B, H, I，預先存在）
- 總計：10

### 關於 B、C、H、I 的說明（重要）
已透過控制組實驗證明：B、C、H、I 與 **原始備份 proxy_stdio.py（未修改前）表現完全相同**，因此它們 **不是** 本次 EOF 修復造成的迴歸，而是預先存在的測試架構/時序問題（`send_mcp_request` 重試機制在當前系統負載下超過外層 10s 逾時；C 則是 Proxy 本來就不會在 Server 崩潰時自行退出）。原始 Stage 13.2 報告將 C 標記為 PASS，但實測（原始與修復後皆一致）顯示 Proxy 不會在 Server 崩潰時退出，該結果為預先存在之不準確，與本次修復無關。

任何失敗項目皆保留原始結果，未偽裝為 PASS。

輸出：`regression_test_results.json`、`subprocess_evidence.json`、`process_cleanup_evidence.json`

---

## 五、安全功能確認（未改變既有防護）

- HMAC 驗證失敗仍然 fail-closed：無簽章的 Mock Server 回應皆被阻擋，訊息為 `[內容已阻擋：HMAC 完整性驗證失敗 (缺少簽章 (_integrity))]`，不會誤放行。
- 未輸出任何 Secret。
- Port 8765 未使用（未呼叫批准端點）。
- 運行中的 Hermes Gateway（PID 2132）未停止、未干擾。
- 修改僅限 `proxy_stdio.py`；`gateway_wrapper.py`、`semantic_guard.py`、`adaptive_rules_loader.py`、正式 MCP Server 均未修改。

輸出：`audit_evidence.json`

---

## 六、孤立程序確認

- 定點測試 A、B1、B2：`orphaned_after_wait=[]`，`residual_after_cleanup=[]`，無孤立程序。
- 回歸測試後：未檢測到殘留的 `mock_normal_server` / `proxy_stdio` 測試程序。
- 沒有以程序群組 SIGKILL 偽裝為「自動清理成功」。

輸出：`process_cleanup_evidence.json`、`subprocess_evidence.json`

---

## 七、檔案雜湊（file_hash_manifest.json）

| 路徑 | SHA256 |
|------|--------|
| proxy_stdio.py（修復後） | 89e10c20... |
| proxy_stdio.py.bak.stage13_2_3_pre（備份） | b860da76... |
| tests/stage13_2/mock_normal_server.py | 8297659c... |
| audit.log | 5048709c... |

備份未覆蓋，原始雜湊已保留。

---

## 八、最終報告（七問題）

1. **是否成功修復 Client EOF 關機問題？** 是。Client stdin EOF 時 Proxy 現在關閉 Server stdin，Server 收到 EOF 並自行退出，`asyncio.gather` 能完成，Proxy 自行退出。

2. **A、B1、B2 的結果？** 全部 PASS。A（Normal Exit）proxy_exit_code=0 自然退出；B1（Client EOF）proxy_exit_code=0；B2（Client EOF while Server waiting）proxy_exit_code=0。無強制終止，無孤立程序。

3. **A–J 回歸測試結果？** PASS 6（A, D, E, F, G, J），FAIL 1（C，預先存在），TIMEOUT/未呼叫 record() 3（B, H, I，預先存在）。其中 A 從先前的 -9 SIGKILL 改為真正的 0 自然退出，為本修復的直接改善。

4. **是否仍有孤立程序？** 否。定點測試與回歸測試結束後均未殘留孤立程序。

5. **是否改變既有安全功能？** 否。HMAC、Permission、Semantic Guard、Adaptive Rules 行為皆未變更；fail-closed 行為保持。

6. **是否有測試失敗或尚未測試的項目？** 有。C（FAIL，預先存在）、B/H/I（外層逾時，預先存在）皆與本次 EOF 修復無關，已透過原始備份控制組驗證為預先存在問題，未偽裝為 PASS。

7. **Stage 13.2 是否可以正式結案？** 關於 **EOF 關機缺陷本身**：已修復並驗證（A、B1、B2 全通過，無孤立程序），該缺陷可視為已解決。關於 **整體 Stage 13.2 A–J 自動化腳本**：B、C、H、I 為預先存在之時序/架構問題（非本次修復所致），建議在另行處理這些預先存在問題後，再正式宣告 Stage 13.2 完整結案。

---

## 輸出檔案清單

- results/stage13_2_3_eof_shutdown_fix/fix_report.md
- results/stage13_2_3_eof_shutdown_fix/code_diff.patch
- results/stage13_2_3_eof_shutdown_fix/targeted_test_results.json
- results/stage13_2_3_eof_shutdown_fix/regression_test_results.json
- results/stage13_2_3_eof_shutdown_fix/subprocess_evidence.json
- results/stage13_2_3_eof_shutdown_fix/process_cleanup_evidence.json
- results/stage13_2_3_eof_shutdown_fix/audit_evidence.json
- results/stage13_2_3_eof_shutdown_fix/file_hash_manifest.json

---

本階段完成後停止。不開始 Stage 13.3、Stage 14、Stage 15，也不開始 A/B 實驗。
