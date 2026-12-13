# Snapshot / Rollback 模組 — 建議整合架構

專案根目錄：/home/codespace/mcp-security-proxy/
規劃時間：2026-12-08

---

## 一、整合目標

將 Snapshot / Rollback 模組納入 MCP Security Gateway 的實驗流程，形成完整的閉環：

**建立實驗環境 → 建立 Snapshot → 執行 MCP 攻擊測試 → 安全判定（SAFE/SUSPICIOUS/MALICIOUS） → 比較檔案差異 → 必要時 Rollback → 驗證復原 → 儲存實驗紀錄**

---

## 二、新增元件：sandbox_experiment_runner.py

建議新增 `sandbox_experiment_runner.py` 作為實驗流程控制器，職責如下：

| 職責 | 說明 |
|------|------|
| 建立實驗環境 | 在 sandbox/ 準備測試檔案 |
| 建立快照 | 呼叫 `create_snapshot()` 儲存至 .snapshots/ |
| 執行 MCP 攻擊測試 | 透過 subprocess 啟動 proxy_stdio.py，發送攻擊請求 |
| 收集安全判定 | 讀取 proxy 回應與 audit.log，判定 SAFE / SUSPICIOUS / MALICIOUS |
| 比較差異 | 呼叫 `compare_snapshot()` 偵測攻擊造成的檔案變化 |
| 執行 Rollback | 若檔案遭非預期修改且安全風險高，呼叫 `rollback_sandbox()`（先驗證） |
| 驗證復原 | 再次 `verify_snapshot()` 確認復原結果 |
| 儲存實驗紀錄 | 將完整流程結果寫入 JSON 報告 |

### 整合流程圖
```
[建立實驗環境]
      |
      v
[建立 Snapshot]  -->  .snapshots/<name>/ + manifest.json
      |
      v
[執行 MCP 攻擊測試]  -->  proxy_stdio.py -> Mock Server
      |
      v
[Security Gateway 判定]  -->  SAFE / SUSPICIOUS / MALICIOUS
      |
      v
[比較攻擊前後檔案差異]  -->  compare_snapshot()
      |
      v
[檔案遭非預期修改？]
      |
      +-- 否 --> [保持現狀] --> [儲存實驗紀錄]
      |
      +-- 是 --> [安全風險高？]
                 |
                 +-- 否 --> [僅記錄差異] --> [儲存實驗紀錄]
                 |
                 +-- 是 --> [執行 Rollback] --> [驗證復原] --> [儲存實驗紀錄]
```

---

## 三、與既有元件的重用關係

| 既有元件 | 路徑 | 在整合架構中的角色 | 是否需修改 |
|----------|------|-------------------|-----------|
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

## 四、sandbox_experiment_runner.py 設計大綱

### 4.1 核心類別與函數
```python
class SandboxExperimentRunner:
    def __init__(self, project_root: Path):
        self.project_root = project_root
        self.sandbox_dir = project_root / "sandbox"
        self.snapshot_dir = project_root / ".snapshots"
    
    def setup_environment(self, experiment_files: dict) -> dict:
        """在 sandbox/ 建立實驗檔案"""
    
    def create_experiment_snapshot(self, name: str) -> dict:
        """建立實驗快照"""
    
    def run_attack_test(self, target_cmd: str, attack_requests: list) -> dict:
        """透過 proxy_stdio.py 執行 MCP 攻擊請求，收集回應"""
    
    def collect_security_verdict(self, since_ts: str) -> dict:
        """從 audit.log 讀取最新防禦事件，判定 SAFE/SUSPICIOUS/MALICIOUS"""
    
    def compare_before_after(self, snapshot_name: str) -> dict:
        """呼叫 compare_snapshot() 比較差異"""
    
    def execute_rollback_if_needed(self, snapshot_name: str, verdict: str, diff: dict) -> dict:
        """若條件符合，執行 rollback_sandbox()"""
    
    def verify_restoration(self, snapshot_name: str) -> dict:
        """再次 verify_snapshot() 確認復原"""
    
    def save_experiment_record(self, record: dict) -> dict:
        """將完整實驗紀錄寫入 JSON"""
    
    def run_full_experiment(self, experiment_name: str, attack_script: str, snapshot_name: str) -> dict:
        """完整閉環流程入口"""
```

### 4.2 實驗紀錄格式（experiment_record.json）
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

## 五、安全控制（不修改正式程式）

| 控制項 | 說明 |
|--------|------|
| 不修改正式程式 | 僅新增 `sandbox_experiment_runner.py`，不動 `proxy_stdio.py`、`gateway_wrapper.py` 或任何安全防護模組 |
| 路徑安全 | 所有檔案操作經過 `_resolve_safe()` 檢查，禁止路徑逃逸 |
| 符號連結防護 | 快照與還原皆忽略符號連結，防止 Symlink 攻擊 |
| 驗證先行 | Rollback 必須先通過 `verify_snapshot()`，驗證失敗回傳 `rejected`，禁止還原 |
| 不覆蓋歷史結果 | 所有輸出寫入 `results/snapshot_integration_phase1/`，不覆蓋既有結果目錄 |
| 不使用 Port 8765 | 整合流程不呼叫批准端點 |
| 不輸出 Secret | 實驗紀錄僅記錄判定結果與雜湊，不記錄 HMAC 金鑰或任何明文敏感資料 |

---

## 六、與 Stage 13.2 的關係

- Stage 13.2.5 已修復 Proxy 關機生命週期缺陷，所有 A–J 測試 10/10 PASS。
- Snapshot 整合不影響 Stage 13.2 的任何測試結果。
- 整合後可在 Stage 13.2 的測試框架基礎上，增加「攻擊後檔案變化偵測與 Rollback」的驗證層。

---

本階段僅做架構規劃，未修改任何正式程式。下一階段可根據本文件實作 `sandbox_experiment_runner.py`。
