# Stage 13.2 — 建議修復方案 (recommended_fix.md)

測試時間：2026-12-07

## 重要聲明

本文檔僅記錄建議的修復方案，**未執行任何正式程式修改**。根據 Stage 13.2 驗收標準，發現正式程式缺陷時應先記錄證據，提出最小修復方案，未經確認不得大幅重構。

## 一、已確認需要修復的項目

### 項目 1：Mock Server `sys.stdout.write()` 類型錯誤 (CRITICAL)

**影響檔案：**
- `tests/stage13_2/mock_normal_server.py` 第 44 行
- `tests/stage13_2/mock_crash_server.py` 第 44 行（和 65 行）
- `tests/stage13_2/mock_stderr_server.py` 第 44 行（和 46、68 行）
- `tests/stage13_2/mock_hang_server.py` 第 44 行（和 46 行）

**問題：**
```python
writer = sys.stdout
writer.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
```
`sys.stdout.write()` 期望 `str`，但傳入了 `.encode("utf-8")` 後的 `bytes`。

**建議修復（方案 A：寫入字符串）：**
```python
writer = sys.stdout
writer.write(json.dumps(response, ensure_ascii=False) + "\n")
writer.flush()
```

**建議修復（方案 B：使用緩衝二進制流）：**
```python
writer = sys.stdout.buffer
writer.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
writer.flush()
```

**風險評估：**
- 這些都是測試輔助 Mock Server，不是正式防護程式
- 修復不會影響正式 Gateway 功能
- 修復後應重新執行 Stage 13.2 全部測試

## 二、無需修復的項目

| 項目 | 理由 |
|------|------|
| `proxy_stdio.py` 新增 `from adaptive_rules_db import AdaptiveRulesDB` | 已正確修復，Gateway 可正常啟動 |
| Hermes Gateway (PID 2079) | 測試不使用 port 8765，不影響 |
| `gateway_wrapper.py` | 未修改，無需修改 |

## 三、修復後應重新驗證的測試項目

| 測試項目 | 當前狀態 | 修復後預期 |
|----------|----------|------------|
| A. MCP Server 正常退出 | FAIL (Mock Server 崩潰) | 應 PASS |
| B. MCP Server 異常退出 | FAIL (Mock Server 崩潰) | 應 PASS |
| C. MCP Server 啟動失敗 | PASS | 維持 PASS |
| D. MCP Server stdin 提前關閉 | PASS | 維持 PASS |
| E. MCP Server stdout 提前關閉 | PASS | 維持 PASS |
| F. MCP Server stderr 輸出錯誤 | FAIL (Mock Server 崩潰) | 應 PASS |
| G. MCP Server 無回應 | FAIL (Mock Server 崩潰) | 應 PASS |
| H. 子行程中斷後再次請求 | FAIL (Mock Server 崩潰) | 應 PASS |
| I. Quarantine 與 Audit Log | FAIL (Mock Server 崩潰) | 應 PASS |
| J. Fail-closed 驗證 | PASS | 維持 PASS |

## 四、輸出檔案清單

修復完成後，應在 `results/stage13_2_gateway_subprocess_verification/` 建立以下檔案：

- architecture_analysis.md
- test_plan.md
- test_report.json
- test_report.txt
- subprocess_execution_evidence.json
- gateway_failure_evidence.json
- fail_closed_evidence.json
- audit_evidence.json
- process_cleanup_evidence.json
- implementation_notes.md
- file_hash_manifest.json

## 五、驗收標準

1. 子行程正常退出能正確處理 (PASS)
2. 子行程異常退出能正確辨識 (PASS)
3. 啟動失敗不會錯誤放行 (PASS)
4. stdin/stdout 中斷不會錯誤放行 (PASS)
5. timeout 不會永久掛起 (PASS)
6. 子行程異常後不會錯誤使用舊程序 (PASS)
7. Audit Log 能留下適當錯誤紀錄 (PASS)
8. 不存在因子行程故障造成的 Fail-open (PASS)
9. 不影響正在使用的 Hermes Gateway (PASS)
10. 測試程序全部清理完成 (PASS)
