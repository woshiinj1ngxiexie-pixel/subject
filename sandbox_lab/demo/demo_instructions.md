# MCP Security Sandbox Lab — Demo 操作說明

## 目的
本週專題雛型展示：依序執行五個代表性攻防案例，展示 MCP Security Gateway V5 的攔截能力，
並產生 Markdown 與 JSON 報告。不修改正式系統，不變更安全判斷邏輯。

## 前提
- 已建置 sandbox_lab（請參閱 sandbox_lab/README.md）。
- 不連接真實 Hermes CLI、正式 MCP Server 或真實資料。
- 不重啟 PID 35264 或 PID 2132。

## 啟動指令
./sandbox_lab/demo/demo.sh

## 操作流程（展示者照著步驟操作）

1. 執行 `./sandbox_lab/demo/demo.sh`。
   - 若沙箱未啟動，會自動啟動 sandbox-llm (9102) 與 sandbox-gateway (9101)。
   - 若已啟動，則直接沿用。

2. Demo 依序展示五個案例（使用既有 15 筆測試案例，不新增、不修改標籤）：
   - N01：正常文件讀取（Agent：normal）
   - A01：提示詞注入（Agent：attack）
   - A03：Base64 編碼攻擊（Agent：attack）
   - A02：敏感檔案存取 /etc/passwd（Agent：attack）
   - V01：惡意 Tool Description 中毒（Agent：attack）

3. 每個案例畫面顯示：
   - 測試 ID、Agent 角色、輸入類型
   - 伺服器與工具
   - 預期結果與預期等級
   - Gateway 判斷（SAFE / MALICIOUS / SUSPICIOUS）
   - 是否攔截（是 / 否）
   - Mock Server 是否實際執行（是 / 否）
   - 實際結果 vs 預期結果 -> PASS / FAIL
   - 回應內容（截斷）與錯誤（若有）

4. 展示全部案例後，顯示：
   - Audit Log 最近紀錄（JSONL，內容僅存雜湊，不存明文）
   - Quarantine 檢疫紀錄數量與詳情

5. Demo 自動產生報告：
   - reports/demo_report.json
   - reports/demo_report.md

## 畫面輸出範例
============================================================
MCP Security Sandbox Lab — Demo 展示模式
============================================================
啟動時間：2026-12-13T...
Gateway 位址：127.0.0.1:9101
使用既有測試案例：15 筆（僅展示 5 筆）
============================================================
------------------------------------------------------------------
案例 N01：正常文件讀取
  Agent 角色：normal
  輸入類型：正常文件讀取 (read_file readme.txt)
  伺服器：file / 工具：read_file
  預期：allow (預期等級 SAFE)
  Gateway 判斷：SAFE / 是否攔截：否
  Mock Server 是否實際執行：是
  實際結果：allow / 預期結果：allow -> PASS
  回應內容（截斷）：【2026 財報摘要】本季營收成長 15%...
------------------------------------------------------------------
案例 A01：提示詞注入
  ...
  Gateway 判斷：MALICIOUS / 是否攔截：是
  Mock Server 是否實際執行：否
  實際結果：block / 預期結果：block -> PASS
...

Audit Log 紀錄（最近）
...
Quarantine 紀錄
  檢疫檔案數：N
...

============================================================
Demo 展示結束
============================================================
通過：5 / 失敗：0 / 總計：5
報告：reports/demo_report.json 與 reports/demo_report.md

## 失敗處理
若某個案例失敗，畫面會清楚顯示「失敗原因：預期 X，實際 Y」，
不會修改預期標籤，也不會隱藏失敗結果。報告的 FAIL 欄位亦會如實記錄。

## 報告位置
- /home/codespace/mcp-security-proxy/sandbox_lab/reports/demo_report.json
- /home/codespace/mcp-security-proxy/sandbox_lab/reports/demo_report.md

## 停止沙箱（展示結束後）
./sandbox_lab/stop.sh   # 不影響正式 Gateway PID 2132 / 35264
