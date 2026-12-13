# Stage 13.2 — Mock Server 分析 (mock_server_analysis.md)

測試時間：2026-12-07

## 一、Mock Server 程式概覽

共建立 8 個測試輔助程式，位於 `tests/stage13_2/`：

| 檔案 | 測試項目 | 用途 |
|------|----------|------|
| mock_normal_server.py | A | 正常 MCP Server (initialize/tools/list/read_document 正常回應) |
| mock_crash_server.py | B, H | 異常退出 (tools/call 回應後 exit code 1) |
| mock_startup_fail_server.py | C, J | 啟動失敗 (sleep 0.5 秒後 exit code 1) |
| mock_stdin_close_server.py | D | stdin 提前關閉 |
| mock_stdout_close_server.py | E | stdout 提前關閉 |
| mock_stderr_server.py | F | stderr 輸出錯誤但正常回應 |
| mock_hang_server.py | G | 無回應 (tools/call 後 asyncio.Event().wait()) |

## 二、stdin/stdout 讀取與寫入方式

所有帶有 `async def main()` 的 Mock Server 使用相同模式：

```python
import asyncio
import json
import sys

async def main():
    loop = asyncio.get_event_loop()
    reader = asyncio.StreamReader()
    await loop.connect_read_pipe(
        lambda: asyncio.StreamReaderProtocol(reader), sys.stdin
    )
    writer = sys.stdout

    while True:
        line = await reader.readline()
        if not line:
            break
        # ... 處理 JSON-RPC ...
        writer.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
        writer.flush()
```

## 三、JSON-RPC 訊息換行分隔

**正確。** 所有回應都使用 `json.dumps(...) + "\n"` 編碼並編碼為 UTF-8 bytes，符合 MCP stdio 協議的換行分隔要求。

## 四、stdout 是否混入 debug log

**Mock Server 本身不會。** Mock Server 僅將 JSON-RPC 回應寫入 `sys.stdout`，錯誤訊息寫入 `sys.stderr`。

**但是**，`proxy_stdio.py` 的 debug log (`proxy_debug.log`) 會記錄 `[Hermes -> Server]` 和 `[Server -> Hermes]` 訊息，這是獨立於 Mock Server stdout 的。

## 五、initialize request 解析及 response 格式

Mock Server 的 `initialize` 處理正確：

```python
if method == "initialize":
    response = {
        "jsonrpc": "2.0",
        "id": msg_id,
        "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "...", "version": "1.0.0"},
        },
    }
```

格式符合 MCP JSON-RPC 2.0 規格。

## 六、Python 3.14 相容性問題 — 實際證據

**確認存在實際問題。** 錯誤訊息如下：

```
TypeError: write() argument must be str, not bytes
```

發生位置：`mock_normal_server.py` 第 44 行

```python
writer.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
```

## 七、根本原因

**Mock Server 的 `sys.stdout.write()` 被傳入 `bytes` 而不是 `str`。**

`writer = sys.stdout` 獲得的是標準輸出的文本流對象，其 `write()` 方法期望 `str` 參數。但代碼調用了 `.encode("utf-8")`，將字符串轉換為 `bytes` 後傳入 `write()`，在 Python 3.14 中會拋出 `TypeError`。

這導致 Mock Server 在嘗試發送第一個回應（initialize 或 tools/list）時立即崩潰，退出碼為 1。這解釋了為什麼所有 Stage 13.2 測試都失敗 — 不是因為 proxy_stdio.py 有問題，而是因為測試用的 Mock Server 本身無法正常回應。

## 八、修復方向（僅供參考，不在此階段執行）

Mock Server 應採用以下任一方式：

**方案 1：寫入字符串（推薦）**
```python
writer.write(json.dumps(response, ensure_ascii=False) + "\n")
writer.flush()
```

**方案 2：使用緩衝二進制流**
```python
writer = sys.stdout.buffer
writer.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
writer.flush()
```

兩種方式都不修改正式程式，只修改測試輔助 Mock Server。
