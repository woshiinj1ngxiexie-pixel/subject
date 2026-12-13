# Stage 13.2.2 — Shutdown Lifecycle Verification 診斷報告

執行時間：2026-12-08T12:27:19.926654+00:00
工作區：/home/codespace/mcp-security-proxy

## 前置檢查
- Port 8765 空閒：True（僅用於確認未佔用，測試中未呼叫/不使用 Port 8765 批准端點）。
- 未停止運行中的 Hermes Gateway；未使用/佔用 Port 8765；未輸出任何 Secret。
- 未修改 proxy_stdio.py 與任何正式防護程式（僅診斷/讀取）。
- 未覆蓋 Stage 5~13.2 歷史結果；未刪除備份。

## 測試 A：Normal Server Exit
- 執行方式：啟動 proxy_stdio.py (target=mock_normal_server.py)，發送 initialize / notifications/initialized / tools/list，關閉 Client stdin，等待 Proxy 與 Server 自行結束。
- 正常退出達成：False
- Proxy 自然退出：False，退出碼：-9，結束原因：timeout_forced_kill
- 是否需強制終止：True
- 總耗時：10.448s（其中等待自然退出 10.01s）
- 孤立程序：[16385]
- 結論：proxy_stdio.py 在 Client stdin EOF 後仍等待 Server stdout，不會自動關閉 Server stdin，故無法僅透過正常 MCP 流程達成正常退出，必須以強制終止清理。exit_code=-9 為 kill 訊號，非正常退出。

## 測試 B：Client EOF 後的子程序生命週期

### B1：Client 正常 EOF（Server 等待下一個請求）
- 自動退出：False，退出碼：-9，原因：timeout_forced_kill
- 是否需程序群組強制清理：True
- 自動清理成功：False
- 孤立程序：[16429]

### B2：Client EOF 時 Server 阻塞於 readline
- 自動退出：False，退出碼：-9，原因：timeout_forced_kill
- 是否需程序群組強制清理：True
- 自動清理成功：False
- 孤立程序：[16471]

- 結論：Client EOF 會造成孤立程序。Proxy 在 Client stdin EOF 後未自動關閉 Server stdin，亦未自行結束；Mock Server 保持運行，形成孤立程序，必須以程序群組 SIGKILL 強制清理。

## 最終報告（六問題）
1. A 是否真正達成正常退出？ 否。proxy_stdio.py 在 Client stdin EOF 後仍等待 Server stdout，不會自動關閉 Server stdin，兩者皆阻塞，無法僅透過正常 MCP 流程達成正常退出，必須以強制終止（exit_code=-9）清理。

2. Client EOF 是否會造成孤立程序？ 是。Client EOF 後，Proxy 與 Mock Server 均保持運行，形成孤立程序，必須以程序群組 SIGKILL 強制清理。

3. Proxy 是否會自動關閉 Server stdin？ 否。程式碼中無此機制；Client EOF 僅結束 _hermes_to_server_single 協程，_server_to_hermes_single 仍阻塞於 Server.stdout 讀取，Server stdin 不被關閉。

4. 是否需要修改 proxy_stdio.py？ 是。若欲支援正常關閉流程，必須在 Client stdin EOF 時關閉 Server stdin 並結束 asyncio.gather，否則無法自動結束。

5. 最小修改方案：根本原因：_hermes_to_server_single 與 _server_to_hermes_single 透過 asyncio.gather 並行執行，Client stdin EOF 僅結束前者，後者仍阻塞於 Server.stdout，且不會關閉 Server stdin，導致雙方互相等待、無法自行結束。
修改位置：proxy_stdio.py _hermes_to_server_single 的 while True 迴圈結束處（readline 回傳 b'' 斷開時）。
最小修改：在 Client stdin EOF 時關閉 self.server_writers[server_name]（Server stdin），使 Server 收到 EOF 並自行退出；隨後 Server.stdout 亦達 EOF，_server_to_hermes_single 亦結束，gather 完成，Proxy 自行退出。
可能影響：所有以 stdin EOF 作為客戶端斷線訊號的單伺服器/多伺服器模式；需重新驗證 Stage 13.2 A–J 與關機路徑。
修改前須先取得使用者確認。

6. Stage 13.2 是否具備完整結案條件？ 關於故障處理（A–J）的防護行為已驗證完整；但關機生命週期缺陷（Client EOF 後不自動結束、孤立程序）為一個待處理項目，建議先修復並再次驗證後再結案。

## 輸出檔案
- results/stage13_2_2_shutdown_lifecycle/shutdown_lifecycle_report.md
- results/stage13_2_2_shutdown_lifecycle/normal_exit_test.json
- results/stage13_2_2_shutdown_lifecycle/client_eof_test.json
- results/stage13_2_2_shutdown_lifecycle/subprocess_evidence.json
- results/stage13_2_2_shutdown_lifecycle/process_cleanup_evidence.json
- results/stage13_2_2_shutdown_lifecycle/file_hash_manifest.json

## 執行限制確認
- 未停止運行中的 Hermes Gateway；未使用/佔用 Port 8765；未輸出任何 Secret。
- 未覆蓋 Stage 5~13.2 歷史結果；未修改正式 MCP Server、gateway_wrapper.py、semantic_guard.py、adaptive_rules_loader.py。
- 未任意修改 proxy_stdio.py；保留所有備份；所有失敗紀錄保留，未標記為 PASS。

本階段完成後立即停止，等待使用者確認。不開始 Stage 13.3、Stage 14、Stage 15，也不開始 A/B 實驗。
