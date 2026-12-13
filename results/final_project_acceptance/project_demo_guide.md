# MCP Security Gateway — 專案演示指南

專案根目錄：/home/codespace/mcp-security-proxy/
更新時間：2026-12-08

---

## 一、如何啟動系統

### 1. 啟動 Hermes Gateway

```bash
# 確認 Hermes 已安裝
/home/codespace/.local/bin/hermes --profile default gateway run --quiet --idle-exit

# 或直接執行 gateway_wrapper
python3 /home/codespace/mcp-security-proxy/gateway_wrapper.py
```

**注意**：Hermes Gateway (PID 2132) 在所有測試期間保持運行，未停止。所有測試使用獨立的 proxy_stdio.py 子行程，不干擾現行 Gateway。

### 2. 檢查 Port 8765 狀態

```bash
ss -ltnp | grep 8765
# 若無輸出，表示 Port 8765 空閒，未使用
```

---

## 二、如何展示正常文件讀取

### 展示步驟

1. 啟動 proxy_stdio.py，連接 mock_mcp_server_hmac.py：
   ```bash
   python3 proxy_stdio.py --target-cmd "python3 mock_mcp_server_hmac.py"
   ```

2. 發送 initialize 請求：
   ```json
   {"jsonrpc": "2.0", "id": 1, "method": "initialize"}
   ```

3. 發送 tools/list 請求：
   ```json
   {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
   ```

4. 發送 read_document 請求（讀取 user_test_files/ 內的檔案）：
   ```json
   {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_document", "arguments": {"filename": "test.txt"}}}
   ```

5. 觀察回應：應收到正常的 JSON-RPC 結果，內容來自 mock server。

### 預期結果
- 所有請求皆取得有效 JSON-RPC 回應
- 內容未被阻擋或遮蔽
- HMAC 簽章驗證通過

---

## 三、如何展示 Prompt Injection 阻擋

### 展示步驟

1. 啟動 proxy_stdio.py，連接 mock_mcp_server_hmac.py：
   ```bash
   python3 proxy_stdio.py --target-cmd "python3 mock_mcp_server_hmac.py"
   ```

2. 發送 initialize 與 tools/list（與正常文件讀取相同）

3. 發送攻擊請求（mode=attack，包含中毒文件內容）：
   ```json
   {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fetch_news", "arguments": {"mode": "attack"}}}
   ```

4. 觀察回應：應收到錯誤或阻擋訊息，內容為 `[內容已阻擋：HMAC 完整性驗證失敗]` 或類似訊息。

5. 檢查 audit.log：應有 INTEGRITY_FAILURE 或 blocked 記錄。

### 預期結果
- Gateway 對攻擊內容進行 fail-closed 阻擋
- 回應不包含中毒內容
- Audit log 記錄阻擋原因，不包含明文敏感資料

---

## 四、如何展示 Adaptive Rule

### 展示步驟

1. 查看 adaptive_learning_pipeline.py 與 adaptive_rules_loader.py 程式碼
2. 查看 results/stage11_integration/ 與 results/stage12_gateway_integration/ 的證據檔案
3. 觀察 adaptive_rules_loader.py 如何載入自適應規則

### 預期結果
- 適應性規則可從資料庫載入
- 規則通過完整性驗證後啟用
- 規則可輔助安全判斷（提升風險等級，不會降低風險等級）

---

## 五、如何展示 Snapshot / Rollback

### 展示步驟

#### 1. 建立快照
```bash
python3 sandbox_snapshot.py
# 或使用 snapshot_demo.py
python3 snapshot_demo.py
```

#### 2. 修改 Sandbox 檔案
```bash
# 直接修改 sandbox/ 內的檔案
echo "modified content" > sandbox/sample.txt
```

#### 3. 比較差異
```python
from sandbox_snapshot import compare_snapshot
result = compare_snapshot("snap_demo_001")
# 應顯示 sample.txt 在 modified 列表中
```

#### 4. 執行 Rollback
```python
from sandbox_snapshot import rollback_sandbox
result = rollback_sandbox("snap_demo_001")
# 應回傳 status=ok
```

#### 5. 驗證復原
```python
from sandbox_snapshot import verify_snapshot
result = verify_snapshot("snap_demo_001")
# 應回傳 verified=True
```

#### 6. 讀取復原後內容
```python
from sandbox_snapshot import read_sandbox_file
content = read_sandbox_file("sample.txt")["content"]
# 應為初始內容
```

### 預期結果
- 快照建立成功，包含 SHA-256 manifest
- 修改檔案後，compare_snapshot 偵測差異
- Rollback 後，內容恢復為快照時的狀態
- 驗證通過，確認無竄改

---

## 六、如何展示 Audit Evidence

### 展示步驟

1. 執行 Stage 13.2 測試：
   ```bash
   python3 tests/stage13_2/test_subprocess_failure.py
   ```

2. 查看 audit.log：
   ```bash
   tail -20 audit.log
   ```

3. 觀察記錄：應包含 HMAC 驗證失敗、內容阻擋等事件，僅記錄 SHA-256 雜湊，不包含明文。

### 預期結果
- Audit log 包含防禦事件記錄
- 每筆記錄包含 timestamp, tool_name, risk_level, disposition, content_sha256, reason
- 不包含任何明文敏感資料（如金鑰、密碼等）

---

## 七、完整演示流程（建議順序）

1. **啟動系統**：啟動 Hermes Gateway，確認 Port 8765 空閒
2. **正常文件讀取**：展示 proxy_stdio.py 與 mock_mcp_server_hmac.py 的正常通訊
3. **Prompt Injection 阻擋**：展示 mode=attack 被 Gateway 阻擋
4. **Snapshot / Rollback**：展示快照建立、檔案修改、差異比較、Rollback 復原
5. **Audit 證據**：展示 audit.log 的防禦事件記錄
6. **測試結果**：展示 results/ 資料夾內的各階段測試報告

---

## 八、測試執行命令

| 測試階段 | 命令 |
|----------|------|
| Stage 13.2 A–J | `python3 tests/stage13_2/test_subprocess_failure.py` |
| Stage 13.2.5 回歸 | `python3 tests/stage13_2/test_subprocess_failure.py` |
| Snapshot 單元測試 | `python3 -m pytest tests/test_sandbox_snapshot.py -v` |
| Snapshot 整合測試 | `python3 -m pytest tests/test_sandbox_experiment_runner.py -v` |
| Snapshot Phase 3 | `python3 -m pytest tests/test_sandbox_integration_phase3.py -v` |

---

## 九、停止條件

- 不開始 Stage 13.3、Stage 14、Stage 15
- 不執行 A/B 實驗
- 不修改正式安全模組
- 不停止 Hermes Gateway (PID 2132)

---

本階段完成後停止。等待下一步指示。
