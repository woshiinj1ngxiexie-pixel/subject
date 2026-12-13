# Stage Snapshot / Rollback Integration — Phase 1 整合盤點報告

執行時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
輸出資料夾：results/snapshot_integration_phase1/

---

## 一、執行摘要

本階段僅進行檢查與架構規劃，**未修改任何正式程式**。經評估，現有 Snapshot / Rollback 模組已具備整合進 MCP Security Gateway 的基礎條件，核心功能（快照建立、SHA-256 完整性驗證、差異比較、受驗證保護的 Rollback、路徑逃逸與符號連結防護）皆已通過 18 項單元測試與 Demo 驗證。

整合的關鍵缺口在於：缺乏一個「實驗流程控制器」來串接 Snapshot 模組與既有 MCP 攻擊測試流程，以及缺乏將 Snapshot 還原結果與 Gateway 安全判定（SAFE / SUSPICIOUS / MALICIOUS）聯動的機制。建議新增 `sandbox_experiment_runner.py` 作為整合控制器。

---

## 二、檢查項目確認

| 檢查項目 | 確認結果 | 證據 |
|----------|----------|------|
| Snapshot 能正確建立檔案快照 | 是 | `create_snapshot()` 已通過 18 項單元測試 |
| SHA-256 完整性驗證正常 | 是 | `verify_snapshot()` 偵測修改/刪除，回傳 `failed` 與 mismatched/missing 清單 |
| `compare_snapshot` 辨識新增/刪除/修改 | 是 | 已分別識別 added / deleted / modified / unchanged |
| Rollback 能正確復原 | 是 | `rollback_sandbox()` 在驗證通過後復原內容，驗證失敗時回傳 `rejected` |
| 路徑限制避免越界 | 是 | `_resolve_safe()` 檢查所有路徑不超出專案根目錄 |
| Symlink 攻擊防護 | 是 | `_collect_files()` 與 `read_sandbox_file()` 忽略符號連結 |
| 現有 MCP 攻擊測試可在 sandbox 執行 | 需整合 | 現有測試（test_subprocess_failure.py）直接呼叫 proxy_stdio.py，尚未與 sandbox 綁定 |

---

## 二、current_architecture.md

# 現有架構說明

## 2.1 Snapshot / Rollback 模組（sandbox_snapshot.py）

### 核心函數
| 函數 | 功能 | 回傳 |
|------|------|------|
| `create_snapshot(name, source="sandbox")` | 建立快照，為每個檔案計算 SHA-256 保存至 manifest.json | `{status, name, snapshot_path, file_count, timestamp}` |
| `verify_snapshot(name)` | 驗證快照內各檔案 SHA-256 與 manifest 比對 | `{status, verified, mismatched, missing, timestamp}` |
| `rollback(name, target="sandbox")` | 還原前先驗證，驗證失敗回傳 `rejected`，禁止還原 | `{status, verified_before_rollback, timestamp}` |
| `compare_snapshot(name)` | 比較 sandbox/ 與快照，回傳 added/deleted/modified/unchanged | `{status, added, deleted, modified, unchanged, counts, timestamp}` |
| `delete_snapshot(name)` | 刪除指定快照 | `{status, name, timestamp}` |
| `write_sandbox_file(rel_path, content)` | 在 sandbox/ 寫入檔案（經路徑安全檢查） | `{status, path}` |
| `read_sandbox_file(rel_path)` | 讀取 sandbox/ 檔案（拒絕符號連結） | `{status, path, content}` |
| `list_snapshots()` | 列出所有快照名稱 | `list[str]` |

### 安全機制
- **路徑逃逸防護**：`_resolve_safe()` 確保所有路徑不超出專案根目錄或 sandbox 目錄。
- **符號連結防護**：`_collect_files()` 不跟隨符號連結；`read_sandbox_file()` 拒絕符號連結檔案。
- **快照防竄改**：`rollback()` 必須先 `verify_snapshot()`，驗證失敗時禁止還原。
- **Manifest 隔離**：快照內的 `manifest.json` 不參與檔案雜湊計算，也不被還原回 sandbox。

### 目錄結構
```
/home/codespace/mcp-security-proxy/
├── sandbox_snapshot.py          # 模組主程式
├── snapshot_demo.py             # Demo 腳本
├── tests/test_sandbox_snapshot.py  # 18 項單元測試（全部通過）
├── sandbox/                     # 實驗用檔案放置處（目前空）
├── .snapshots/                  # 快照外部備份（目前空）
├── proxy_stdio.py               # MCP stdio Proxy（Stage 13.2.5 已修復）
├── gateway_wrapper.py           # Hermes MCP Gateway 啟動程序
├── mock_mcp_server_hmac.py      # 帶 HMAC 簽章的 Mock MCP Server
└── ingestion/                   # 安全管線（security_pipeline, quarantine, parser）
```

## 2.2 MCP Security Gateway 架構

### 啟動鏈
```
Hermes Agent -> gateway_wrapper.py -> proxy_stdio.py (--config mcp_gateway.yaml) -> mock_mcp_server_hmac.py
```

- `gateway_wrapper.py` 從 `~/.hermes/.env` 讀取 `MCP_HMAC_SECRET`，設定 `MCP_GUARD_MODE=on`，再 `os.execv` 執行 `proxy_stdio.py`。
- `proxy_stdio.py` 單伺服器模式啟動目標 MCP Server，透過 `asyncio.gather()` 並行執行 `_hermes_to_server_single()`（Client -> Server）與 `_server_to_hermes_single()`（Server -> Client）。

### 安全防護層
1. **HMAC 完整性驗證**：Server 回應必須攜帶 `_integrity` 簽章，否則 fail-closed 阻擋。
2. **Semantic Guard**：掃描 Server 回應內容，SUSPICIOUS 遮蔽，MALICIOUS 阻擋。
3. **Adaptive Rules**：動態規則提升風險等級。
4. **Quarantine**：非 SAFE 內容隔離，僅記錄 SHA-256，不存明文。
5. **Audit Log**：JSONL 格式，記錄所有防禦事件，不存明文。

---

## 三、proposed_architecture.md

# 建議整合架構

## 3.1 整合目標
將 Snapshot / Rollback 模組納入 MCP Security Gateway 的實驗流程，形成完整的「建立快照 -> 執行攻擊 -> 安全判定 -> 比較差異 -> 必要時 Rollback -> 驗證復原」的閉環。

## 3.2 新增元件：sandbox_experiment_runner.py

建議新增 `sandbox_experiment_runner.py` 作為實驗流程控制器，職責如下：

| 職責 | 說明 |
|------|------|
| 建立實驗環境 | 在 sandbox/ 準備測試檔案 |
| 建立快照 | 呼叫 `create_snapshot()` 儲存至 .snapshots/ |
| 執行 MCP 攻擊測試 | 調用既有 `test_subprocess_failure.py` 或專用攻擊腳本，目標指向 sandbox 內的 Mock Server |
| 收集安全判定 | 讀取 proxy_stdio.py 回應與 audit.log，判定 SAFE / SUSPICIOUS / MALICIOUS |
| 比較差異 | 呼叫 `compare_snapshot()` 偵測攻擊造成的檔案變化 |
| 執行 Rollback | 若檔案遭非預期修改，呼叫 `rollback_sandbox()`（先驗證） |
| 驗證復原 | 再次 `verify_snapshot()` 確認復原結果 |
| 儲存實驗紀錄 | 將完整流程結果寫入 JSON 報告 |

### 整合流程圖
```
[建立實驗環境] -> [建立 Snapshot] -> [執行 MCP 攻擊測試]
                                          |
                                          v
                                  [Security Gateway 判定]
                                  (SAFE / SUSPICIOUS / MALICIOUS)
                                          |
                                          v
                                  [比較攻擊前後檔案差異]
                                          |
                                          v
                                  [檔案遭非預期修改？]
                                  是 -> [執行 Rollback] -> [驗證復原]
                                  否 -> [保持現狀]
                                          |
                                          v
                                  [儲存完整實驗紀錄]
```

## 3.3 與既有元件的重用關係

| 既有元件 | 在整合架構中的角色 | 是否需修改 |
|----------|-------------------|-----------|
| `sandbox_snapshot.py` | 快照/驗證/比較/還原的核心引擎 | 否 |
| `snapshot_demo.py` | 參考範例，可作為整合測試的模板 | 否 |
| `tests/test_sandbox_snapshot.py` | 回歸測試基線 | 否 |
| `proxy_stdio.py` | MCP 通訊代理，提供安全判定與 audit log | 否 |
| `gateway_wrapper.py` | Gateway 啟動與 HMAC 金鑰注入 | 否 |
| `mock_mcp_server_hmac.py` | 攻擊測試的目標 MCP Server | 否 |
| `tests/stage13_2/test_subprocess_failure.py` | A-J 回歸測試，可作為攻擊測試範本 | 否 |
| `ingestion/security_pipeline.py` | 內容掃描引擎 | 否 |
| `ingestion/quarantine.py` | 內容隔離引擎 | 否 |

---

## 四、integration_gaps.json

```json
{
  "generated_at": "2026-12-08T13:52:00+00:00",
  "project_root": "/home/codespace/mcp-security-proxy",
  "assessment_summary": {
    "snapshot_module_ready": true,
    "unit_tests_passed": 18,
    "demo_verified": true,
    "integration_gaps_count": 4
  },
  "gaps": [
    {
      "id": "GAP-001",
      "category": "流程控制器",
      "description": "缺乏串接 Snapshot 模組與 MCP 攻擊測試的實驗流程控制器",
      "impact": "無法自動執行「建立快照 -> 執行攻擊 -> 比較差異 -> Rollback」的完整閉環",
      "suggested_fix": "新增 sandbox_experiment_runner.py 作為整合控制器",
      "priority": "高"
    },
    {
      "id": "GAP-002",
      "category": "安全判定聯動",
      "description": "Snapshot 差異結果與 Gateway 安全判定（SAFE/SUSPICIOUS/MALICIOUS）未聯動",
      "impact": "無法根據安全風險等級自動決定是否執行 Rollback",
      "suggested_fix": "在 sandbox_experiment_runner.py 中讀取 audit.log 與 proxy 回應，將判定結果與 compare_snapshot 結果關聯",
      "priority": "高"
    },
    {
      "id": "GAP-003",
      "category": "攻擊腳本綁定",
      "description": "現有 MCP 攻擊測試（test_subprocess_failure.py）直接呼叫 proxy_stdio.py，尚未綁定 sandbox/ 作為實驗環境",
      "impact": "攻擊測試無法在隔離的 sandbox 中執行，可能誤修改正式檔案",
      "suggested_fix": "新增針對 sandbox 的攻擊測試腳本，或將既有測試的 target_cmd 指向 sandbox 內的 Mock Server",
      "priority": "中"
    },
    {
      "id": "GAP-004",
      "category": "實驗紀錄格式",
      "description": "缺乏標準化的實驗紀錄輸出格式（包含快照名稱、安全判定、差異比較、Rollback 結果）",
      "impact": "難以審計與追溯每次實驗的完整過程",
      "suggested_fix": "定義 experiment_record.json 格式，由 sandbox_experiment_runner.py 產出",
      "priority": "中"
    }
  ],
  "no_modification_required": [
    "proxy_stdio.py",
    "gateway_wrapper.py",
    "semantic_guard.py",
    "adaptive_rules_loader.py",
    "ingestion/security_pipeline.py",
    "ingestion/quarantine.py"
  ]
}
```

---

## 五、implementation_plan.md

# 整合實施計畫

## 5.1 實施階段

### 第一階段：新增 sandbox_experiment_runner.py（建議）
- 實作實驗流程控制器，整合 `sandbox_snapshot.py` 的所有核心函數。
- 提供 `run_experiment(experiment_name, attack_script, snapshot_name)` 入口。
- 流程：建立環境 -> 建立快照 -> 執行攻擊 -> 讀取安全判定 -> 比較差異 -> 必要時 Rollback -> 驗證復原 -> 儲存紀錄。

### 第二階段：建立 sandbox 專用攻擊測試腳本
- 參考 `tests/stage13_2/test_subprocess_failure.py`，建立以 sandbox/ 內 Mock Server 為目標的攻擊測試。
- 支援多種攻擊場景（HMAC 缺失、中毒文件、路徑遍歷等）。

### 第三階段：安全判定聯動
- 從 `audit.log` 讀取最新的防禦事件，判定 SAFE / SUSPICIOUS / MALICIOUS。
- 當判定為 MALICIOUS 且檔案差異非空時，自動觸發 Rollback。

### 第四階段：整合測試與回歸
- 執行 `tests/test_sandbox_snapshot.py` 18 項單元測試，確保不退步。
- 執行 `snapshot_demo.py` 驗證 Demo 流程。
- 執行整合實驗，驗證攻擊造成的檔案變化能被偵測及復原。

## 5.2 實驗流程範例（伪碼）

```python
from sandbox_snapshot import create_snapshot, verify_snapshot, compare_snapshot, rollback_sandbox, write_sandbox_file

def run_experiment(experiment_name, attack_script, snapshot_name):
    # 1. 建立實驗環境
    write_sandbox_file("test_input.txt", "正常內容")
    
    # 2. 建立快照
    snap = create_snapshot(snapshot_name, "sandbox")
    
    # 3. 執行 MCP 攻擊測試
    attack_result = run_attack_script(attack_script)
    
    # 4. 收集安全判定（從 audit.log）
    security_verdict = read_latest_audit_verdict()
    
    # 5. 比較差異
    diff = compare_snapshot(snapshot_name)
    
    # 6. 若檔案遭非預期修改，執行 Rollback
    rollback_result = None
    if diff["modified"] or diff["added"] or diff["deleted"]:
        if security_verdict in ("MALICIOUS", "SUSPICIOUS"):
            rollback_result = rollback_sandbox(snapshot_name)
    
    # 7. 驗證復原
    verify_result = verify_snapshot(snapshot_name)
    
    # 8. 儲存完整實驗紀錄
    record = {
        "experiment_name": experiment_name,
        "snapshot_name": snapshot_name,
        "security_verdict": security_verdict,
        "diff": diff,
        "rollback_result": rollback_result,
        "verify_result": verify_result,
    }
    return record
```

## 5.3 風險控制
- **不修改正式程式**：整合僅新增 `sandbox_experiment_runner.py`，不動 `proxy_stdio.py`、`gateway_wrapper.py` 或任何安全防護模組。
- **路徑安全**：所有檔案操作經過 `_resolve_safe()` 檢查，禁止路徑逃逸。
- **符號連結防護**：快照與還原皆忽略符號連結，防止 Symlink 攻擊。
- **驗證先行**：Rollback 必須先通過 `verify_snapshot()`，驗證失敗回傳 `rejected`，禁止還原。
- **不覆蓋歷史結果**：所有輸出寫入 `results/snapshot_integration_phase1/`，不覆蓋既有結果目錄。

---

## 六、五問題回報

### 1. 現有 Snapshot 模組是否已具備整合條件？
**是。** `sandbox_snapshot.py` 已具備完整的快照建立、SHA-256 完整性驗證、差異比較、受驗證保護的 Rollback、路徑逃逸與符號連結防護，並通過 18 項單元測試與 Demo 驗證。模組可直接重用，無需修改。

### 2. 哪些現有程式可以直接重用？
- `sandbox_snapshot.py`：快照/驗證/比較/還原核心引擎（直接重用）。
- `snapshot_demo.py`：整合測試參考範例（直接重用）。
- `tests/test_sandbox_snapshot.py`：回歸測試基線（直接重用）。
- `proxy_stdio.py`：MCP 通訊代理，提供安全判定與 audit log（直接重用，不修改）。
- `gateway_wrapper.py`：Gateway 啟動與 HMAC 金鑰注入（直接重用，不修改）。
- `mock_mcp_server_hmac.py`：攻擊測試的目標 MCP Server（直接重用）。
- `tests/stage13_2/test_subprocess_failure.py`：A-J 回歸測試範本（參考重用）。
- `ingestion/security_pipeline.py` 與 `ingestion/quarantine.py`：內容掃描與隔離（直接重用）。

### 3. 是否需要新增 sandbox_experiment_runner.py？
**是。** 目前缺乏一個串接 Snapshot 模組與 MCP 攻擊測試的實驗流程控制器。新增 `sandbox_experiment_runner.py` 可承擔「建立環境 -> 建立快照 -> 執行攻擊 -> 安全判定 -> 比較差異 -> Rollback -> 驗證復原 -> 儲存紀錄」的完整閉環職責，是整合的關鍵缺口。

### 4. 如何讓它真正執行現有 MCP 攻擊測試？
透過 `subprocess` 啟動既有的 `proxy_stdio.py`（`--target-cmd` 指向 sandbox/ 內的 Mock Server，或 `--config mcp_gateway.yaml`），發送 MCP JSON-RPC 攻擊請求（如 `tools/call` 附帶中毒內容），讀取 proxy 回應與 `audit.log` 來判定 SAFE / SUSPICIOUS / MALICIOUS。攻擊測試腳本可參考 `tests/stage13_2/test_subprocess_failure.py` 的結構，將 target_cmd 綁定至 sandbox 環境。

### 5. 整合後如何證明攻擊造成的檔案變化能被偵測及復原？
透過以下鏈條證明：
- **偵測**：攻擊前建立快照（含 SHA-256 manifest），攻擊後呼叫 `compare_snapshot()` 比較 sandbox/ 與快照，任何 `added`、`deleted`、`modified` 皆會被精確列出，證明變化被偵測。
- **阻擋**：若安全判定為 MALICIOUS/SUSPICIOUS，Gateway 會 fail-closed 阻擋內容並記錄 audit.log，證明攻擊未成功誤放行。
- **復原**：若檔案遭非預期修改，呼叫 `rollback_sandbox()`，在 `verify_snapshot()` 驗證通過後將 sandbox 復原至快照狀態。
- **驗證**：Rollback 後再次 `verify_snapshot()` 應回傳 `verified=True`，且 `compare_snapshot()` 的 `modified`/`added`/`deleted` 應為空，證明復原結果正確。

---

## 七、結論

現有 Snapshot / Rollback 模組已具備整合條件，18 項單元測試全通過。整合的關鍵缺口是缺乏實驗流程控制器與安全判定聯動機制。建議新增 `sandbox_experiment_runner.py` 作為整合控制器，串接既有模組與 MCP 攻擊測試，形成完整的「建立快照 -> 執行攻擊 -> 安全判定 -> 比較差異 -> Rollback -> 驗證復原 -> 儲存紀錄」閉環。整合僅新增檔案，不修改任何正式安全模組，符合本階段「只做檢查及架構規劃，不修改任何正式程式」的限制。

本階段完成後停止，等待下一步指示。不開始 Stage 13.3、Stage 14、Stage 15 或 A/B 實驗。
