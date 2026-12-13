# Stage 13.2 — 根本原因分析 (root_cause_analysis.md)

測試時間：2026-12-07

## 一、問題描述

Stage 13.2 Gateway Subprocess Failure 測試全部失敗 (4 PASS / 6 FAIL)，且測試過程中多次超時。

## 二、已確認原因

### 原因 1：Mock Server `sys.stdout.write()` 類型錯誤 (CRITICAL)

**證據：**
```
TypeError: write() argument must be str, not bytes
  File "/home/codespace/mcp-security-proxy/tests/stage13_2/mock_normal_server.py", line 44
    writer.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
```

**詳細分析：**
- `writer = sys.stdout` 獲得的是文本流對象
- `sys.stdout.write()` 期望 `str` 參數
- 代碼調用了 `.encode("utf-8")`，將結果轉為 `bytes`
- Python 3.14 中 `sys.stdout.write(bytes)` 拋出 `TypeError`

**影響：**
- Mock Server 在發送第一個 JSON-RPC 回應時立即崩潰
- 退出碼為 1
- 所有需要 Mock Server 正常回應的測試 (A, B, F, G, H, I) 無法執行
- proxy_stdio.py 轉發請求到 Mock Server 後，收不到回應，導致測試超時

**已確認：是。** 通過直接測試獨立 Mock Server 重現此錯誤。

## 三、推測原因（需進一步驗證）

### 推測 2：proxy_stdio.py 與 Mock Server 之間的 asyncio 管道互動問題

**推測依據：**
- proxy_stdio.py 使用 `asyncio.create_subprocess_exec` 建立子行程
- 使用 `asyncio.StreamReader` 與 `loop.connect_read_pipe` 讀取 `sys.stdin`
- Mock Server 同樣使用 `asyncio.StreamReader` 與 `loop.connect_read_pipe` 讀取 `sys.stdin`
- 雙方都在事件循環中讀寫管道，可能存在緩衝或事件循環競爭

**驗證狀態：未驗證。** 由於 Mock Server 本身已崩潰，無法區分是 proxy_stdio.py 的管道問題還是 Mock Server 的問題。

**修復 Mock Server 後應重新驗證。**

## 四、已排除的原因

| 排除項目 | 理由 |
|----------|------|
| proxy_stdio.py 缺少 AdaptiveRulesDB import | 已修復，Gateway 可正常啟動 |
| Hermes Gateway (PID 2079) 佔用 port 8765 | 測試不使用 port 8765，使用獨立子行程 |
| QUARANTINE_HMAC_SECRET 未設定 | 測試腳本已設置此環境變數 |
| MCP_HMAC_SECRET 未設定 | 測試腳本已從 .env 讀取並設置 |

## 五、結論

Stage 13.2 測試失敗的**唯一已確認根本原因**是 Mock Server 的 `TypeError: write() argument must be str, not bytes`。這是測試輔助程式的 bug，不是正式防護程式的問題。

修復 Mock Server 後，應重新執行 Stage 13.2 測試以確認 proxy_stdio.py 的子行程故障處理是否正常。
