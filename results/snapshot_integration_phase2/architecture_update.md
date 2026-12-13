# Snapshot / Rollback 整合 — 架構更新 (Phase 2)

專案根目錄：/home/codespace/mcp-security-proxy/
更新時間：2026-12-08

---

## 一、新增元件

### sandbox_experiment_runner.py

實驗流程控制器，位於專案根目錄，與 `sandbox_snapshot.py` 同層。

#### 核心類別：SandboxExperimentRunner

| 方法 | 職責 |
|------|------|
| `prepare_experiment(initial_files)` | 建立獨立實驗目錄並初始化 Sandbox 測試環境 |
| `create_baseline_snapshot()` | 建立實驗前 Snapshot，儲存至 `.snapshots/` |
| `run_mcp_test(target_cmd, requests, timeout)` | 啟動 proxy_stdio.py 子行程並發送 MCP JSON-RPC 請求 |
| `collect_security_evidence(since_ts)` | 從 audit.log 收集安全證據，判定安全等級 |
| `compare_file_changes()` | 執行 Snapshot 差異比較 |
| `should_rollback(security_verdict, diff)` | 判斷是否需要 Rollback |
| `perform_rollback()` | 執行 Rollback（驗證先行） |
| `verify_recovery()` | 驗證復原結果 |
| `save_experiment_report(report, output_path)` | 輸出完整實驗紀錄 |
| `run_full_experiment(...)` | 完整實驗流程入口 |

#### 輔助函數

| 函式 | 說明 |
|------|------|
| `run_scenario_a(target_cmd, attack_requests, snapshot_name)` | Scenario A：Gateway 成功阻擋攻擊 |
| `run_scenario_b(snapshot_name)` | Scenario B：受控測試寫入與復原 |
| `_classify_security(resp, audit_entries)` | 根據 MCP 回應與 Audit Log 判定 SAFE / SUSPICIOUS / MALICIOUS / ERROR |

---

## 二、整合資料流向

```
SandboxExperimentRunner
    │
    ├─► prepare_experiment()  →  sandbox/ 初始化
    ├─► create_baseline_snapshot()  →  .snapshots/<name>/ + manifest.json
    ├─► post_snapshot_files  →  sandbox/ 修改（受控寫入/刪除）
    ├─► run_mcp_test()  →  proxy_stdio.py 子行程 → Mock MCP Server
    │                         │
    │                         ▼
    │                    audit.log (安全事件，JSONL)
    │
    ├─► compare_file_changes()  →  sandbox_snapshot.compare_snapshot()
    │                                 → added / deleted / modified / unchanged
    │
    ├─► should_rollback()  →  根據檔案差異判斷是否需要 Rollback
    ├─► perform_rollback()  →  sandbox_snapshot.rollback_sandbox()
    │                                 → 驗證先行，失敗則拒絕
    │
    ├─► verify_recovery()  →  sandbox_snapshot.verify_snapshot()
    │                                 → 確認復原完整性
    │
    └─► 實驗紀錄 JSON  →  results/snapshot_integration_phase2/
```

---

## 三、與現有元件的重用關係

| 現有元件 | 路徑 | 在整合中的角色 | 是否修改 |
|----------|------|---------------|---------|
| Snapshot 模組 | `sandbox_snapshot.py` | 快照/驗證/比較/還原核心引擎 | 否 |
| Demo 腳本 | `snapshot_demo.py` | 參考範例 | 否 |
| 單元測試 | `tests/test_sandbox_snapshot.py` | 回歸測試基線 | 否 |
| MCP stdio Proxy | `proxy_stdio.py` | MCP 通訊代理，提供安全判定與 audit log | 否 |
| Gateway 啟動程序 | `gateway_wrapper.py` | Gateway 啟動與 HMAC 金鑰注入 | 否 |
| HMAC Mock Server | `mock_mcp_server_hmac.py` | 攻擊測試的目標 MCP Server | 否 |
| Stage 13.2 測試 | `tests/stage13_2/test_subprocess_failure.py` | A-J 回歸測試範本 | 否 |
| 安全管線 | `ingestion/security_pipeline.py` | 內容掃描引擎 | 否 |
| 隔離引擎 | `ingestion/quarantine.py` | 內容隔離引擎 | 否 |

---

## 四、安全控制

| 控制項 | 實作方式 |
|--------|---------|
| 不修改正式程式 | 僅新增 `sandbox_experiment_runner.py` 與測試檔，不動任何正式安全模組 |
| 路徑逃逸防護 | 透過 `sandbox_snapshot._resolve_safe()` 檢查所有路徑 |
| 符號連結防護 | `sandbox_snapshot._collect_files()` 與 `read_sandbox_file()` 忽略符號連結 |
| 驗證先行 | `rollback()` 必須先通過 `verify_snapshot()`，失敗則回傳 `rejected` |
| 不覆蓋歷史結果 | 所有輸出寫入 `results/snapshot_integration_phase2/` |
| 不使用 Port 8765 | 整合流程不呼叫批准端點 |
| 不輸出 Secret | 實驗紀錄僅記錄判定結果與雜湊，不記錄 HMAC 金鑰 |
| 不停止 Hermes Gateway | 實驗使用獨立的 proxy_stdio.py 子行程 |

---

## 五、兩種測試情境

### Scenario A：Gateway 成功阻擋攻擊

```
初始檔案 (sandbox/)
    │
    ▼
建立 Snapshot (.snapshots/snap_*)
    │
    ▼
MCP 攻擊請求 (mode=attack)
    │
    ▼
proxy_stdio.py → mock_mcp_server_hmac.py
    │
    ▼
Gateway 安全判定：MALICIOUS / SUSPICIOUS
    │
    ▼
內容被阻擋 (fail-closed)
    │
    ▼
比較檔案差異：無變化
    │
    ▼
Rollback：不需要
    │
    ▼
Snapshot 驗證：PASS
```

### Scenario B：受控測試寫入與復原

```
初始檔案 (sandbox/)
    │
    ▼
建立 Snapshot (.snapshots/snap_*)
    │
    ▼
快照後修改檔案 (modify, add, delete)
    │
    ▼
比較檔案差異：added/modified/deleted 偵測
    │
    ▼
執行 Rollback (驗證先行)
    │
    ▼
驗證復原：PASS
    │
    ▼
Sandbox 回復至原始狀態
```

---

## 六、測試分類說明

### Unit Test (13 項)

測試 `sandbox_experiment_runner.py` 的邏輯與 `sandbox_snapshot.py` 互動，**不啟動真實 MCP Gateway 子行程**。使用 `unittest.mock.patch` 模擬 `_launch_proxy`、`_send_mcp_request`、`_wait_proc_exit`。

涵蓋：環境建立、Snapshot 建立、Gateway 測試呼叫（Mock）、阻擋結果紀錄、新增/修改/刪除偵測、Rollback 成功、Rollback 後驗證、Snapshot 損毀拒絕 Rollback、Gateway 啟動失敗處理、實驗紀錄完整性。

### Integration Test (2 項)

**真實 MCP Gateway E2E 測試**，啟動真實 `proxy_stdio.py` 子行程與 `mock_mcp_server_hmac.py` 進行 JSON-RPC stdio 通訊。

- `test_scenario_a_integration`：透過真實 Gateway 執行攻擊測試，確認攻擊被阻擋
- `test_scenario_b_integration`：受控寫入與復原，驗證新增/修改/刪除偵測與 Rollback

---

## 七、結論

Phase 2 實驗控制器已成功實作：

1. ✅ `sandbox_experiment_runner.py` 新增，整合既有 Snapshot / Rollback 模組
2. ✅ 完全重用 `sandbox_snapshot.py`，未修改任何正式安全模組
3. ✅ Scenario A 真實經過 MCP Security Gateway，攻擊被阻擋
4. ✅ Scenario B 成功偵測新增、修改、刪除並復原
5. ✅ Unit Test 13/13 PASS，Integration Test 2/2 PASS（真實 Gateway E2E）
6. ✅ 未修改任何正式安全模組
7. ✅ 無未清理的子進程或測試資料

本階段完成後停止。不開始 Stage 13.3、Stage 14、Stage 15 或 A/B 實驗。
