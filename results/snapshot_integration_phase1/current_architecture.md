# Snapshot / Rollback 模組 — 現有架構說明

專案根目錄：/home/codespace/mcp-security-proxy/
檢查時間：2026-12-08

---

## 一、模組檔案清單

| 檔案 / 目錄 | 路徑 | 說明 |
|-------------|------|------|
| Snapshot 模組主程式 | `sandbox_snapshot.py` | 快照建立、SHA-256 驗證、差異比較、受保護 Rollback |
| Demo 腳本 | `snapshot_demo.py` | 完整快照/還原流程演示 |
| 單元測試 | `tests/test_sandbox_snapshot.py` | 18 項測試（全部通過） |
| Sandbox 目錄 | `sandbox/` | 實驗用檔案放置處（目前空） |
| 快照備份目錄 | `.snapshots/` | 快照外部備份（目前空） |

---

## 二、sandbox_snapshot.py 核心函數

| 函數 | 功能 | 安全機制 |
|------|------|----------|
| `create_snapshot(name, source="sandbox")` | 建立快照，為每個檔案計算 SHA-256 保存至 manifest.json | 路徑逃逸檢查、不跟隨符號連結 |
| `verify_snapshot(name)` | 驗證快照內各檔案 SHA-256 與 manifest 比對 | 偵測修改/刪除，回傳 mismatched/missing |
| `rollback(name, target="sandbox")` | 還原前先驗證，驗證失敗回傳 `rejected`，禁止還原 | 驗證先行、路徑逃逸檢查 |
| `compare_snapshot(name)` | 比較 sandbox/ 與快照，回傳 added/deleted/modified/unchanged | SHA-256 雜湊比對 |
| `delete_snapshot(name)` | 刪除指定快照 | — |
| `write_sandbox_file(rel_path, content)` | 在 sandbox/ 寫入檔案 | 路徑安全檢查、拒絕路徑逃逸 |
| `read_sandbox_file(rel_path)` | 讀取 sandbox/ 檔案 | 拒絕符號連結檔案 |
| `list_snapshots()` | 列出所有快照名稱 | — |

---

## 三、安全防護機制

### 1. 路徑逃逸防護
`_resolve_safe(path, base)` 確保所有解析後的路徑不超出指定的 base 目錄（專案根目錄或 sandbox 目錄）。任何嘗試存取超出範圍的路徑都會拋出 `ValueError`。

### 2. 符號連結防護
- `_collect_files()` 遍歷時跳過 `is_symlink()` 的檔案，不列入快照。
- `read_sandbox_file()` 若目標是符號連結，回傳錯誤，不讀取內容。
- `_safe_copy_tree()` 使用 `symlinks=False`，不複製符號連結本身。

### 3. 快照防竄改
`rollback()` 必須先執行 `verify_snapshot()`。若驗證失敗（mismatched 或 missing 不為空），回傳 `status: rejected`，禁止還原，sandbox 內容不變。

### 4. Manifest 隔離
快照內的 `manifest.json` 不參與檔案雜湊計算（`files_hash.pop(MANIFEST_NAME, None)`），也不被還原回 sandbox（還原後會刪除 manifest.json）。

---

## 四、MCP Security Gateway 架構

### 啟動鏈
```
Hermes Agent -> gateway_wrapper.py -> proxy_stdio.py (--config mcp_gateway.yaml) -> Mock MCP Server
```

- `gateway_wrapper.py` 從 `~/.hermes/.env` 讀取 `MCP_HMAC_SECRET`，設定 `MCP_GUARD_MODE=on`，再 `os.execv` 執行 `proxy_stdio.py`。
- `proxy_stdio.py` 單伺服器模式啟動目標 MCP Server，透過 `asyncio.gather()` 並行執行 `_hermes_to_server_single()`（Client -> Server）與 `_server_to_hermes_single()`（Server -> Client）。

### 安全防護層（現有，不修改）
1. **HMAC 完整性驗證**：Server 回應必須攜帶 `_integrity` 簽章，否則 fail-closed 阻擋。
2. **Semantic Guard**：掃描 Server 回應內容，SUSPICIOUS 遮蔽，MALICIOUS 阻擋。
3. **Adaptive Rules**：動態規則提升風險等級。
4. **Quarantine**：非 SAFE 內容隔離，僅記錄 SHA-256，不存明文。
5. **Audit Log**：JSONL 格式，記錄所有防禦事件，不存明文。

---

## 四、現有 MCP 攻擊測試

| 測試腳本 | 路徑 | 說明 |
|----------|------|------|
| Stage 13.2 子行程失敗驗證 | `tests/stage13_2/test_subprocess_failure.py` | A-J 共 10 項測試，涵蓋正常退出、伺服器崩潰、啟動失敗、stdin/stdout 提前關閉、stderr 隔離、timeout、後續請求、audit/quarantine、fail-closed |
| Mock Server 正常 | `tests/stage13_2/mock_normal_server.py` | 正常回應 initialize/tools/list/read_document |
| Mock Server 崩潰 | `tests/stage13_2/mock_crash_server.py` | 回應後 `sys.exit(1)` |
| Mock Server 啟動失敗 | `tests/stage13_2/mock_startup_fail_server.py` | 睡眠 0.5s 後 `sys.exit(1)` |
| Mock Server HMAC | `mock_mcp_server_hmac.py` | 帶 HMAC 簽章的 Mock MCP Server |

### 測試執行方式
```bash
cd /home/codespace/mcp-security-proxy
python3 tests/stage13_2/test_subprocess_failure.py
```

---

## 五、已確認可重用元件

| 元件 | 路徑 | 在整合中的角色 | 是否需修改 |
|------|------|---------------|-----------|
| Snapshot 模組 | `sandbox_snapshot.py` | 快照/驗證/比較/還原核心引擎 | 否 |
| Demo 腳本 | `snapshot_demo.py` | 整合測試參考範例 | 否 |
| 單元測試 | `tests/test_sandbox_snapshot.py` | 回歸測試基線 | 否 |
| MCP stdio Proxy | `proxy_stdio.py` | MCP 通訊代理，提供安全判定與 audit log | 否 |
| Gateway 啟動程序 | `gateway_wrapper.py` | Gateway 啟動與 HMAC 金鑰注入 | 否 |
| HMAC Mock Server | `mock_mcp_server_hmac.py` | 攻擊測試的目標 MCP Server | 否 |
| Stage 13.2 測試 | `tests/stage13_2/test_subprocess_failure.py` | A-J 回歸測試範本 | 否 |
| 安全管線 | `ingestion/security_pipeline.py` | 內容掃描引擎 | 否 |
| 隔離引擎 | `ingestion/quarantine.py` | 內容隔離引擎 | 否 |

---

本階段僅做檢查與架構規劃，未修改任何正式程式。
