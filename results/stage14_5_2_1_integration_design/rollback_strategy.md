# Stage 14.5.2.1 — 回滾策略 (rollback_strategy.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.2.1 — Adaptive Detection Gateway Integration Design
文件類型：唯讀設計文件（僅設計，不修改正式系統）

---

## 一、回滾策略概覽

本文件設計適應性偵測閘道的規則版本回滾機制，確保在規則更新導致問題時，能夠快速恢復至已驗證的狀態。

設計原則：
- **自動回滾**：規則載入失敗時自動回滾，無需人工介入
- **手動回滾**：支援人工指定版本回滾，用於處理高 FP 率等情況
- **快照隔離**：每個版本的規則快照獨立儲存，互不影響
- **版本追溯**：每個版本均有完整的變更記錄與證據

---

## 二、版本管理架構

### 2.1 版本快照結構

```
版本快照目錄結構：
results/stage14_5_2_1_integration_design/rule_snapshots/
├── v1_abc123def/
│   ├── rules.json           # 規則集完整內容
│   ├── version_info.json    # 版本元數據
│   └── snapshot_hash.txt    # 快照 SHA-256 驗證碼
├── v2_def456ghi/
│   ├── rules.json
│   ├── version_info.json
│   └── snapshot_hash.txt
└── current/
    ├── rules.json           # 當前生效規則（符號連結至特定版本）
    └── version_info.json
```

### 2.2 版本元數據欄位

| 欄位名稱 | 類型 | 說明 |
|----------|------|------|
| version_id | str | 規則集版本 ID（SHA-256 前 16 字元） |
| parent_version_id | str | 父版本 ID（用於追溯） |
| created_at | str | 建立時間（ISO 8601） |
| created_by | str | 建立者（system / manual） |
| rule_count | int | 規則數量 |
| rule_ids | list[str] | 包含的規則 ID 清單 |
| change_log | str | 變更說明 |
| validation_status | str | 驗證狀態（pending / validated / rejected） |
| source_stage | str | 來源階段（stage14_5_1_6_continuous_optimization） |
| evidence_file | str | 證據文件路徑 |
| snapshot_hash | str | 快照內容 SHA-256 雜湊 |

### 2.3 版本狀態機

```
draft → pending → validated → active → superseded / rejected
              ↓              ↓           ↓
           驗證失敗      被新版本取代   被人工拒絕
```

| 狀態 | 說明 | 可用於生產 |
|------|------|------------|
| draft | 草稿階段，尚未完整驗證 | 否 |
| pending | 等待驗證中 | 否 |
| validated | 已通過驗證，可供載入 | 是 |
| active | 當前生效版本 | 是 |
| superseded | 被新版本取代，保留供回滾 | 否（僅回滾用） |
| rejected | 人工拒絕，不得載入 | 否 |

---

## 三、自動回滾機制

### 3.1 觸發條件

| 觸發事件 | 檢測方式 | 自動回滾目標 |
|----------|----------|-------------|
| 規則載入失敗（正則語法錯誤） | 載入時 try/except 捕捉 | 上一個 validated 版本 |
| 規則載入失敗（無舊快照） | 載入時 exception | 適配器標記為未載入，僅使用 Baseline |
| 適配器掃描例外連續 N 次 | 計數器達到閾值（預設 3 次） | 上一個 validated 版本 |
| 配置檔驗證失敗 | JSON 結構驗證失敗 | 上一個 validated 版本 |

### 3.2 自動回滾程式碼邏輯

```python
def reload_rules(self) -> dict[str, Any]:
    """重新載入規則，失敗時自動回滾。"""
    previous_rules = dict(self._loaded_rules)
    previous_timestamp = self._load_timestamp
    previous_version = self._ruleset_version
    
    try:
        result = self._load_new_rules()
        self._last_load_result = result
        return result
    except Exception as e:
        # Fail-closed：保留舊快照
        self._loaded_rules = previous_rules
        self._load_timestamp = previous_timestamp
        self._ruleset_version = previous_version
        
        # 記錄回滾事件
        self._log_rollback_event(
            from_version=result.get("version_id", "unknown"),
            to_version=previous_version,
            reason=f"規則載入失敗：{str(e)}",
            trigger="automatic"
        )
        
        return {
            "status": "failed",
            "error": str(e),
            "rolled_back_to": previous_version,
            "rule_count": len(previous_rules),
        }
```

---

## 四、手動回滾機制

### 4.1 觸發條件

| 觸發情境 | 說明 |
|----------|------|
| 新規則導致異常高 FP 率 | FP 超過預設閾值（例如 FP Rate > 0.20） |
| 新規則與 Baseline 衝突 | 發現規則互相抵觸或產生矛盾判斷 |
| 新規則效能顯著下降 | 掃描延遲超過閾值（例如 > 100ms/筆） |
| 人工發現規則誤判 | 人工審查發現規則對正常內容誤判 |

### 4.2 手動回滾程式碼邏輯

```python
def rollback(self, version_id: str) -> bool:
    """回滾至指定規則集版本。
    
    Args:
        version_id: 目標版本 ID（SHA-256 前 16 字元）
        
    Returns:
        回滾是否成功
    """
    if version_id not in self._version_snapshots:
        # 版本不存在，拒絕回滾
        self._log_rollback_event(
            from_version=self._ruleset_version,
            to_version=version_id,
            reason="版本不存在",
            trigger="manual",
            success=False
        )
        return False
    
    # 記錄回滾前狀態
    previous_version = self._ruleset_version
    
    # 執行回滾
    self._loaded_rules = dict(self._version_snapshots[version_id])
    self._load_timestamp = datetime.now(timezone.utc).isoformat()
    self._ruleset_version = version_id
    
    # 記錄回滾事件
    self._log_rollback_event(
        from_version=previous_version,
        to_version=version_id,
        reason="人工回滾",
        trigger="manual",
        success=True
    )
    
    return True
```

---

## 五、版本快照管理

### 5.1 快照建立時機

| 時機 | 說明 |
|------|------|
| 每次成功載入新規則 | 建立新版本快照 |
| 每次成功回滾 | 回滾目標版本已存在，無需新建快照 |
| 規則配置變更 | 建立新版本快照，舊版本標記為 superseded |

### 5.2 快照保留策略

| 項目 | 說明 |
|------|------|
| 最大保留版本 | 最多保留最近 10 個版本快照 |
| 自動清理 | 超過上限時，刪除最舊的非 active 版本 |
| active 版本保護 | 當前生效版本不得自動清理 |
| validated 版本保護 | 最近 3 個 validated 版本不得自動清理 |

### 5.3 快照完整性驗證

每個快照包含 SHA-256 雜湊，載入前驗證：
```python
def verify_snapshot_integrity(self, version_id: str) -> bool:
    snapshot = self._version_snapshots.get(version_id)
    if snapshot is None:
        return False
    computed_hash = hashlib.sha256(
        json.dumps(snapshot["rules"], sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return computed_hash == snapshot["snapshot_hash"]
```

---

## 六、回滾決策矩陣

| 觸發事件 | 嚴重度 | 自動回滾 | 人工介入 | 恢復時間 |
|----------|--------|----------|----------|----------|
| 規則載入失敗（無舊快照） | 高 | 否（僅使用 Baseline） | 是（修復規則後重新載入） | 即時 |
| 規則載入失敗（有舊快照） | 中 | 是（自動回滾） | 否 | 秒級 |
| 掃描例外連續 3 次 | 高 | 是（回滾至上一版本） | 是（檢查規則內容） | 秒級 |
| FP 率異常升高 | 中 | 否 | 是（人工決定回滾版本） | 分鐘級 |
| 規則版本不匹配 | 低 | 否（拒絕載入） | 否（保留當前版本） | 即時 |
| 配置檔驗證失敗 | 中 | 是（回滾至上一版本） | 否 | 秒級 |

---

## 七、回滾事件記錄

### 7.1 回滾事件欄位

| 欄位名稱 | 類型 | 說明 |
|----------|------|------|
| event_id | str | 事件唯一識別碼（UUID） |
| timestamp | str | ISO 8601 時間戳 |
| from_version | str | 回滾前版本 ID |
| to_version | str | 回滾後版本 ID |
| reason | str | 回滾原因 |
| trigger | str | 觸發方式（automatic / manual） |
| success | bool | 回滾是否成功 |
| rule_count_before | int | 回滾前規則數量 |
| rule_count_after | int | 回滾後規則數量 |

### 7.2 回滾事件範例

```json
{
  "event_id": "rollback-abc123def456",
  "timestamp": "2026-12-08T17:30:00+00:00",
  "from_version": "v2_def456ghi",
  "to_version": "v1_abc123def",
  "reason": "規則載入失敗：正則語法錯誤在 rule cr_0f1d17cdb066e14a094174d3",
  "trigger": "automatic",
  "success": true,
  "rule_count_before": 12,
  "rule_count_after": 11
}
```

---

## 八、結論

本文件設計了完整的適應性規則回滾機制，包含：

1. **版本管理架構**：版本快照目錄結構、版本元數據欄位、版本狀態機
2. **自動回滾機制**：觸發條件、回滾程式碼邏輯、fail-closed 原則
3. **手動回滾機制**：觸發情境、回滾程式碼邏輯、人工介入流程
4. **版本快照管理**：快照建立時機、保留策略、完整性驗證
5. **回滾決策矩陣**：不同觸發事件的處理方式與恢復時間
6. **回滾事件記錄**：事件欄位與範例

所有設計均僅在獨立目錄進行，不修改正式 MCP Security Gateway、原始 Semantic Guard 或 Ground Truth Dataset v1.0。

---

完成後等待人工審查，不得自行開始 Stage 14.5.2 正式實施。
