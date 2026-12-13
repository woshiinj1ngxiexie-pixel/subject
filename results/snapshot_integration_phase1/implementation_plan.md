# Snapshot / Rollback 模組 — 整合實施計畫

專案根目錄：/home/codespace/mcp-security-proxy/
規劃時間：2026-12-08

---

## 一、實施階段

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

---

## 二、實驗流程範例（伪碼）

```python
from sandbox_snapshot import (
    create_snapshot, verify_snapshot, compare_snapshot,
    rollback_sandbox, write_sandbox_file
)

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

---

## 三、實驗紀錄格式（experiment_record.json）

```json
{
  "experiment_name": "hmac_poisoning_test",
  "snapshot_name": "snap_20261208_140000",
  "started_at": "2026-12-08T14:00:00+00:00",
  "completed_at": "2026-12-08T14:00:05+00:00",
  "security_verdict": "MALICIOUS",
  "file_diff": {
    "added": [],
    "deleted": [],
    "modified": ["test_input.txt"],
    "unchanged": []
  },
  "rollback_executed": true,
  "rollback_result": "ok",
  "restoration_verified": true,
  "files_restored": ["test_input.txt"]
}
```

---

## 四、風險控制

| 風險項目 | 控制措施 |
|----------|----------|
| 不修改正式程式 | 整合僅新增 `sandbox_experiment_runner.py`，不動 `proxy_stdio.py`、`gateway_wrapper.py` 或任何安全防護模組 |
| 路徑安全 | 所有檔案操作經過 `_resolve_safe()` 檢查，禁止路徑逃逸 |
| 符號連結防護 | 快照與還原皆忽略符號連結，防止 Symlink 攻擊 |
| 驗證先行 | Rollback 必須先通過 `verify_snapshot()`，驗證失敗回傳 `rejected`，禁止還原 |
| 不覆蓋歷史結果 | 所有輸出寫入 `results/snapshot_integration_phase1/`，不覆蓋既有結果目錄 |
| 不使用 Port 8765 | 整合流程不呼叫批准端點 |
| 不輸出 Secret | 實驗紀錄僅記錄判定結果與雜湊，不記錄 HMAC 金鑰或任何明文敏感資料 |

---

## 五、與 Stage 13.2 的關係

- Stage 13.2.5 已修復 Proxy 關機生命週期缺陷，所有 A–J 測試 10/10 PASS。
- Snapshot 整合不影響 Stage 13.2 的任何測試結果。
- 整合後可在 Stage 13.2 的測試框架基礎上，增加「攻擊後檔案變化偵測與 Rollback」的驗證層。

---

## 六、驗證標準（整合後）

1. 攻擊造成的檔案變化能被 `compare_snapshot()` 精確列出（added/deleted/modified）。
2. 若安全判定為 MALICIOUS/SUSPICIOUS，Gateway 會 fail-closed 阻擋內容並記錄 audit.log。
3. Rollback 後 `verify_snapshot()` 回傳 `verified=True`。
4. Rollback 後 `compare_snapshot()` 的 modified/added/deleted 均為空。
5. 18 項現有單元測試全部通過，無退步。

---

本階段僅做架構規劃，未修改任何正式程式。下一階段可根據本文件實作 `sandbox_experiment_runner.py`。
