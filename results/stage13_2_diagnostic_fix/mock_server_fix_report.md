# Stage 13.2.1 — Mock MCP Server 通訊修復報告 (mock_server_fix_report.md)

測試時間：2026-12-07

## 一、修復摘要

發現並修復 Stage 13.2 測試用 Mock Server 的 `sys.stdout.write()` 類型錯誤，該錯誤導致所有 Mock Server 在 Python 3.14 中立即崩潰，無法回應任何 MCP JSON-RPC 請求。

## 二、根本原因

Mock Server 使用 `writer = sys.stdout` 後，調用：

```python
writer.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
```

`sys.stdout.write()` 是文本流，期望 `str` 參數，但 `.encode("utf-8")` 將結果轉為 `bytes`。Python 3.14 拋出：

```
TypeError: write() argument must be str, not bytes
```

這導致 Mock Server 在發送第一個 JSON-RPC 回應時立即崩潰，退出碼為 1。

## 三、修改的檔案

共修改 4 個測試輔助 Mock Server，均位於 `tests/stage13_2/`：

| 檔案 | 修改行數 | 修改內容 |
|------|----------|----------|
| mock_normal_server.py | 第 44、57、75 行 | `.encode("utf-8")` → 直接寫入 str |
| mock_crash_server.py | 第 43、55、64 行 | `.encode("utf-8")` → 直接寫入 str |
| mock_stderr_server.py | 第 45、57、67 行 | `.encode("utf-8")` → 直接寫入 str |
| mock_hang_server.py | 第 42、54 行 | `.encode("utf-8")` → 直接寫入 str |

## 四、修改方式

**修改前：**
```python
writer.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
writer.flush()
```

**修改後：**
```python
writer.write(json.dumps(response, ensure_ascii=False) + "\n")
writer.flush()
```

不使用 `sys.stdout.buffer.write()`，保持整個 Server 輸出介面統一為文本流。

## 五、備份檔案

所有修改前均已建立備份：

| 原始檔案 | 備份檔案 |
|----------|----------|
| tests/stage13_2/mock_normal_server.py | tests/stage13_2/mock_normal_server.py.bak.stage13_2_1 |
| tests/stage13_2/mock_crash_server.py | tests/stage13_2/mock_crash_server.py.bak.stage13_2_1 |
| tests/stage13_2/mock_stderr_server.py | tests/stage13_2/mock_stderr_server.py.bak.stage13_2_1 |
| tests/stage13_2/mock_hang_server.py | tests/stage13_2/mock_hang_server.py.bak.stage13_2_1 |

## 六、未修改的檔案

| 檔案 | 理由 |
|------|------|
| tests/stage13_2/mock_startup_fail_server.py | 僅 `sys.exit(1)`，不寫入 stdout |
| tests/stage13_2/mock_stdin_close_server.py | 僅 `sys.stdin.close()`，不寫入 stdout |
| tests/stage13_2/mock_stdout_close_server.py | 僅 `sys.stdout.close()`，不寫入 stdout |
| proxy_stdio.py | 正式程式，未修改（已保留 Stage 13.2 的 AdaptiveRulesDB import 修復） |
| gateway_wrapper.py | 正式程式，未修改 |
| 正式 MCP Server | 未修改 |

##七、獨立通訊驗證結果 (A-G)

| 步驟 | 測試項目 | 結果 |
|------|----------|------|
| A | 啟動 Mock Server | PASS |
| B | 傳送 initialize JSON-RPC request | PASS |
| C | 接收并解析 initialize response | PASS (ID 匹配、有 result、JSONRPC 2.0) |
| D | 傳送 notifications/initialized | PASS (無錯誤) |
| E | 傳送 tools/list JSON-RPC request | PASS |
| F | 接收并解析 tools/list response | PASS (ID 匹配、有 result、2 個工具) |
| G | 程序正常退出 | PASS (退出碼 0) |
| — | stderr 未污染 stdout | PASS |

**整體結果：7/7 PASS**

## 八、安全限制確認

| 限制 | 狀態 |
|------|------|
| 不修改 proxy_stdio.py | ✅ 未修改 |
| 不修改 gateway_wrapper.py | ✅ 未修改 |
| 不修改正式 MCP Server | ✅ 未修改 |
| 不修改 semantic_guard.py | ✅ 未修改 |
| 不修改 adaptive_rules_loader.py | ✅ 未修改 |
| 不停止 Hermes Gateway (PID 2079) | ✅ 未停止 |
| 不使用 Port 8765 | ✅ 未使用 |
| 不輸出任何 Secret | ✅ 未輸出 |
| 不覆蓋 Stage 5～13.1 歷史結果 | ✅ 未覆蓋 |
| 保留原始 Mock Server 備份 | ✅ 已建立 4 個備份檔案 |

## 九、後續建議

Mock Server 通訊現已修復，可繼續執行 Stage 13.2 的 A-J 故障處理測試。
