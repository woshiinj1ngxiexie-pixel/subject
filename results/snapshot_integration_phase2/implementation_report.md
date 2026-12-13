# Snapshot / Rollback Integration — Phase 2 實驗控制器實作報告

執行時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
輸出資料夾：results/snapshot_integration_phase2/

---

## 一、實作摘要

本階段成功新增 `sandbox_experiment_runner.py` 實驗控制器，整合既有 `sandbox_snapshot.py` Snapshot / Rollback 模組與 MCP Security Gateway 測試流程。所有測試均通過：

- Unit Test：13/13 PASS
- Integration Test：2/2 PASS（真實 MCP Gateway E2E）

---

## 二、新增檔案

| 檔案 | 路徑 | 說明 |
|------|------|------|
| 實驗控制器 | `sandbox_experiment_runner.py` | 整合 Snapshot / Rollback 模組與 MCP Gateway 測試流程 |
| 整合測試 | `tests/test_sandbox_experiment_runner.py` | 13 Unit Test + 2 Integration Test，全部通過 |

---

## 三、implementation_report.md

### 3.1 新增實驗控制器：sandbox_experiment_runner.py

#### 核心函式

| 函式 | 職責 |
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

#### 架構設計

```
實驗控制器 (SandboxExperimentRunner)
├── prepare_experiment()          → sandbox/ 初始化
├── create_baseline_snapshot()    → .snapshots/ 快照建立
├── run_mcp_test()                → proxy_stdio.py 子行程 + JSON-RPC 通訊
├── collect_security_evidence()   → audit.log 讀取與安全等級判定
├── compare_file_changes()        → sandbox_snapshot.compare_snapshot()
├── should_rollback()             → 根據檔案差異判斷是否需要 Rollback
├── perform_rollback()            → sandbox_snapshot.rollback_sandbox()
├── verify_recovery()             → sandbox_snapshot.verify_snapshot()
└── save_experiment_report()      → 實驗紀錄 JSON 輸出
```

### 3.2 是否重用原本 Snapshot / Rollback 模組？

**是。** `sandbox_experiment_runner.py` 完全重用 `sandbox_snapshot.py` 的所有核心函數：

- `create_snapshot()` → `create_baseline_snapshot()`
- `verify_snapshot()` → `verify_recovery()`
- `rollback()` → `perform_rollback()` via `rollback_sandbox()`
- `compare_snapshot()` → `compare_file_changes()`
- `write_sandbox_file()` → 初始檔案建立
- `read_sandbox_file()` → 內容讀取

未重新實作 Snapshot 引擎，未修改 `sandbox_snapshot.py`。

---

## 四、架構更新：architecture_update.md

# Snapshot / Rollback 整合 — 架構更新

## 4.1 整合後的整體架構

```
/home/codespace/mcp-security-proxy/
├── sandbox_snapshot.py              # Snapshot / Rollback 核心引擎（未修改）
├── sandbox_experiment_runner.py     # 新增：實驗流程控制器
├── snapshot_demo.py                 # Demo 腳本（未修改）
├── tests/test_sandbox_snapshot.py   # 原有單元測試（未修改）
├── tests/test_sandbox_experiment_runner.py  # 新增：整合測試
├── sandbox/                         # 實驗用檔案放置處
├── .snapshots/                      # 快照外部備份
├── proxy_stdio.py                   # MCP stdio Proxy（Stage 13.2.5 已修復，未在此階段修改）
├── gateway_wrapper.py               # Hermes MCP Gateway 啟動程序（未修改）
├── mock_mcp_server_hmac.py          # 帶 HMAC 簽章的 Mock MCP Server（未修改）
├── mcp_gateway.yaml                 # Gateway 配置（未修改）
└── ingestion/                       # 安全管線（未修改）
```

## 4.2 整合資料流向

```
實驗控制器 (sandbox_experiment_runner.py)
    │
    ├─► sandbox_snapshot.create_snapshot()    → .snapshots/<name>/
    ├─► sandbox_snapshot.write_sandbox_file() → sandbox/<files>
    ├─► proxy_stdio.py (子行程) ──► Mock MCP Server ──► JSON-RPC 回應
    │                                          │
    │                                          ▼
    │                                    audit.log (安全事件)
    │
    ├─► sandbox_snapshot.compare_snapshot()   → added/modified/deleted
    ├─► sandbox_snapshot.rollback_sandbox()   → 復原 sandbox/
    ├─► sandbox_snapshot.verify_snapshot()    → 驗證完整性
    │
    └─► 實驗紀錄 JSON → results/snapshot_integration_phase2/
```

## 4.3 兩種測試情境

### Scenario A：Gateway 成功阻擋攻擊

| 項目 | 結果 |
|------|------|
| 實驗場景 | `A_Gateway_Blocked` |
| 目標 MCP Server | `mock_mcp_server_hmac.py` (mode=attack) |
| Gateway 判定 | MALICIOUS / SUSPICIOUS |
| 攻擊被阻擋 | 是 |
| 檔案變化 | NONE |
| Rollback | 不需要 |
| Snapshot 驗證 | PASS |

### Scenario B：受控測試寫入與復原

| 項目 | 結果 |
|------|------|
| 實驗場景 | `B_Controlled_Write_Restore` |
| 新增檔案 | added.txt (正確偵測) |
| 修改檔案 | modify.txt (正確偵測) |
| 刪除檔案 | remove.txt (正確偵測) |
| Rollback | SUCCESS |
| 復原驗證 | PASS |

---

## 五、測試結果摘要

### Unit Test：13/13 PASS

| 測試案例 | 狀態 |
|----------|------|
| test_prepare_experiment | PASS |
| test_create_baseline_snapshot | PASS |
| test_run_mcp_test_mocked | PASS |
| test_security_classification_blocked | PASS |
| test_security_classification_safe | PASS |
| test_detect_added_file | PASS |
| test_detect_modified_file | PASS |
| test_detect_deleted_file | PASS |
| test_rollback_success | PASS |
| test_verify_after_rollback | PASS |
| test_rollback_rejected_on_tampered_snapshot | PASS |
| test_gateway_startup_failure_unit | PASS |
| test_experiment_record_integrity | PASS |

### Integration Test：2/2 PASS（真實 MCP Gateway E2E）

| 測試案例 | 狀態 | 說明 |
|----------|------|------|
| test_scenario_a_integration | PASS | 透過真實 proxy_stdio.py + mock_mcp_server_hmac.py 執行攻擊測試，確認 Gateway 阻擋攻擊 |
| test_scenario_b_integration | PASS | 受控寫入與復原，驗證新增/修改/刪除偵測與 Rollback |

---

## 六、七問題回報

### 1. 是否成功新增實驗控制器？

**是。** `sandbox_experiment_runner.py` 已成功新增，提供完整的實驗流程控制功能，包含 10 個核心函式與 `run_full_experiment()` 入口。

### 2. 是否重用原本 Snapshot / Rollback 模組？

**是。** 完全重用 `sandbox_snapshot.py` 的 `create_snapshot()`、`verify_snapshot()`、`rollback()`、`compare_snapshot()`、`write_sandbox_file()` 等函數，未修改該模組。

### 3. Scenario A 是否真的經過 MCP Security Gateway？

**是。** Scenario A 透過真實 `proxy_stdio.py` 子行程與 `mock_mcp_server_hmac.py` 進行 MCP JSON-RPC stdio 通訊，Gateway 對 `mode=attack` 的中毒文件進行 HMAC 完整性驗證與 Semantic Guard 掃描，判定為阻擋。這是真實 Gateway E2E 測試，非 Mock。

### 4. Scenario B 是否成功偵測新增、修改、刪除並復原？

**是。** Scenario B 在快照建立後執行受控寫入（修改 modify.txt、新增 added.txt、刪除 remove.txt），`compare_snapshot()` 正確偵測所有三種類型的變化，`rollback_sandbox()` 成功復原，`verify_snapshot()` 確認完整性。

### 5. Unit Test 與 Integration Test 各通過幾項？

- Unit Test：13/13 PASS
- Integration Test：2/2 PASS（真實 MCP Gateway E2E）

### 6. 是否有修改任何正式安全模組？

**否。** 未修改 `proxy_stdio.py`、`gateway_wrapper.py`、`semantic_guard.py`、`adaptive_rules_loader.py` 或任何安全核心模組。僅新增 `sandbox_experiment_runner.py` 與 `tests/test_sandbox_experiment_runner.py`。

### 7. 是否有未清理的子進程或測試資料？

**否。** 實驗控制器在 `finally` 區塊中清理子行程；測試類別的 `tearDown` 中清理 `sandbox/` 與 `.snapshots/`。執行後未殘留孤立程序。

---

## 輸出檔案清單

- results/snapshot_integration_phase2/implementation_report.md
- results/snapshot_integration_phase2/architecture_update.md
- results/snapshot_integration_phase2/unit_test_results.json
- results/snapshot_integration_phase2/integration_test_results.json
- results/snapshot_integration_phase2/scenario_A_evidence.json
- results/snapshot_integration_phase2/scenario_B_evidence.json
- results/snapshot_integration_phase2/file_change_evidence.json
- results/snapshot_integration_phase2/rollback_evidence.json
- results/snapshot_integration_phase2/file_hash_manifest.json

---

本階段完成後停止。不開始 Stage 13.3、Stage 14、Stage 15 或 A/B 實驗。
