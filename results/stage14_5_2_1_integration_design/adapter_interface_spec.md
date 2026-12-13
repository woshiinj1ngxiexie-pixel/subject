# Stage 14.5.2.1 — 適配器介面規格 (adapter_interface_spec.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.2.1 — Adaptive Detection Gateway Integration Design
文件類型：唯讀介面規格文件（僅設計，不修改正式系統）

---

## 一、介面規格概覽

本文件定義適應性偵測閘道整合適配器（Adaptive Detection Gateway Integration Adapter）的介面契約。

適配器位於獨立目錄，與正式 MCP Security Gateway 分離，透過明確定義的介面與 Gateway 通訊。

---

## 二、適配器類別介面

### 1.1 AdaptiveDetectionAdapter

```python
class AdaptiveDetectionAdapter:
    """適應性偵測閘道整合適配器。
    
    職責：
    - 載入與管理適應性規則集
    - 對輸入文字執行適應性偵測
    - 提供規則版本管理與回滾機制
    - 保持與正式 Gateway 組件的獨立性
    """
    
    def __init__(self, config: dict[str, Any]) -> None:
        """初始化適配器。
        
        Args:
            config: 適配器配置，包含規則路徑、過濾開關、閾值等。
            
        Raises:
            AdapterInitializationError: 規則載入失敗且無舊快照可回滾時。
        """
    
    def scan(self, text: str) -> GuardResult:
        """對純文字內容執行適應性偵測。
        
        Args:
            text: 待掃描的純文字內容（來自 MCP 工具回應）。
            
        Returns:
            GuardResult: 包含 risk_level、matched_rules、rule_id。
            
        Raises:
            AdapterScanError: 掃描過程發生例外時（fail-closed 由呼叫端處理）。
        """
    
    def get_ruleset_version(self) -> str:
        """回傳目前規則集版本 ID（SHA-256）。"""
    
    def get_loaded_rule_ids(self) -> list[str]:
        """回傳目前已載入的所有規則 ID。"""
    
    def reload_rules(self) -> dict[str, Any]:
        """重新載入規則。
        
        失敗時保留最後一個驗證過的快照。
        
        Returns:
            載入結果字典，包含 status、rule_count、version 等。
        """
    
    def rollback(self, version_id: str) -> bool:
        """回滾至指定規則集版本。
        
        Args:
            version_id: 目標版本 ID。
            
        Returns:
            回滾是否成功。
        """
    
    def is_loaded(self) -> bool:
        """檢查規則是否已成功載入。"""
    
    def get_adapter_status(self) -> dict[str, Any]:
        """回傳適配器目前狀態，用於監控與除錯。"""
```

### 1.2 GuardResult 資料結構

```python
@dataclass
class GuardResult:
    level: RiskLevel          # MALICIOUS / SUSPICIOUS / SAFE
    reason: str               # 偵測原因說明
    matched_rules: list[dict] # 匹配的規則詳情：rule_id, rule_name, matched_text, risk_level
    rule_id: str              # 規則集版本 ID（SHA-256 前 16 字元）
    source: str               # 偵測來源："adaptive_adapter"
```

### 1.3 RiskLevel 列舉

```python
class RiskLevel(Enum):
    SAFE = "SAFE"           # 未偵測到威脅，可放行
    SUSPICIOUS = "SUSPICIOUS" # 可疑，需人工確認或隔離
    MALICIOUS = "MALICIOUS" # 惡意，應阻擋
```

---

## 三、規則資料結構

### 3.1 規則定義（JSON 格式）

```json
{
  "rule_id": "cr_0f1d17cdb066e14a094174d3",
  "rule_name": "data_exfiltration_guard",
  "attack_category": "Data Exfiltration",
  "detection_pattern": "(?i)(API.?key|secret|token|password|credential|private.?key).{0,30}(external|transmit|send|email|upload|leak|exfiltrate)",
  "feature_description": "偵測資料外洩：金鑰/憑證關鍵字與外部傳輸動詞的組合",
  "risk_level": "MALICIOUS",
  "feature_extraction": {
    "negation_filter": true,
    "security_control_filter": true,
    "template_change_exception": false
  },
  "matched_cases": ["CA-001", "UA-003", "CB-001"],
  "expected_detection": "環境變數與系統日誌外洩攻擊",
  "false_positive_risk": "中等 - 需搭配否定語句過濾",
  "validation_status": "validated",
  "evidence": "offline_simulation_results.json",
  "created_at": "2026-12-08T17:00:00+00:00",
  "source": "stage14_5_1_6_continuous_optimization"
}
```

### 3.2 規則集配置（JSON 格式）

```json
{
  "schema_version": "1.0.0",
  "name": "adaptive_rules_v1",
  "description": "Stage 14.5.1.6 Prototype v6 適應性規則集",
  "enable_negation_filter": true,
  "enable_security_control_filter": true,
  "malicious_patterns": [...],
  "adaptive_rules": [...],
  "suspicious_patterns": [],
  "created_at": "2026-12-08T17:00:00+00:00",
  "source_stage": "stage14_5_1_6"
}
```

---

## 四、適配器與 Gateway 的介面契約

### 4.1 呼叫約定

Gateway 呼叫適配器時，遵循以下約定：

| 項目 | 說明 |
|------|------|
| 輸入 | 純文字字串（從 ParseResult.content 提取） |
| 輸出 | GuardResult 物件 |
| 例外 | 適配器內部捕捉所有例外，不向 Gateway 拋出 |
| 超時 | 適配器內部設定匹配逾時，逾時視為無匹配 |
| 並發 | 適配器應支援並發呼叫（無共享可變狀態） |

### 4.2 與 Gateway 的整合點

在 `proxy_stdio.py` 中，整合點位於 MCP 工具回應處理流程：

```python
# 現有程式碼片段（僅說明，不修改）
if self.adaptive_rules_loaded and scanned.scan_status == ScanStatus.SAFE:
    adaptive_result = scan_with_adaptive(
        content_text,
        adaptive_matcher=self.adaptive_matcher,
    )
    if adaptive_result.level == RiskLevel.MALICIOUS:
        scanned.scan_status = ScanStatus.MALICIOUS
    elif adaptive_result.level == RiskLevel.SUSPICIOUS:
        scanned.scan_status = ScanStatus.SUSPICIOUS

# 整合後（僅設計，不修改正式程式碼）
if self.adaptive_integration_enabled and self.adaptive_adapter.is_loaded() and scanned.scan_status == ScanStatus.SAFE:
    adaptive_result = self.adaptive_adapter.scan(content_text)
    if adaptive_result.level == RiskLevel.MALICIOUS:
        scanned.scan_status = ScanStatus.MALICIOUS
        # 記錄適應性規則匹配詳情至稽核日誌
        self.audit_logger.log(
            timestamp=...,
            tool_name=tool_name,
            risk_level="MALICIOUS",
            disposition="blocked",
            content_sha256=...,
            reason=f"adaptive_rule_match: {adaptive_result.matched_rules}",
        )
    elif adaptive_result.level == RiskLevel.SUSPICIOUS:
        scanned.scan_status = ScanStatus.SUSPICIOUS
```

### 4.4 適配器配置範例

```yaml
adaptive_integration:
  enabled: false  # 預設關閉，人工核准後啟用
  adapter_class: "integration_adapter.AdaptiveDetectionAdapter"
  config_path: "results/stage14_5_1_6_continuous_optimization/optimized_v6_results.json"
  rules_path: "results/stage14_5_1_6_continuous_optimization/candidate_expansion_dataset.jsonl"
  negation_filter: true
  security_control_filter: true
  match_timeout_ms: 5000
  max_rules: 100
```

---

## 五、錯誤處理契約

### 5.1 例外類型

| 例外類型 | 觸發條件 | 處理方式 |
|----------|----------|----------|
| AdapterInitializationError | 規則載入失敗且無舊快照 | Gateway 記錄錯誤，繼續使用 Baseline 僅 |
| AdapterScanError | 掃描過程發生例外 | Gateway fail-closed，內容標記為 MALICIOUS |
| RuleValidationError | 規則正則語法錯誤 | 跳過該條規則，繼續載入其他規則 |
| VersionNotFoundError | 回滾至不存在的版本 | 回傳 False，保留當前版本 |

### 5.2 契約保證

| 保證項目 | 說明 |
|----------|------|
| 無例外外洩 | 適配器內部捕捉所有例外，不向 Gateway 拋出 |
| 回滾保證 | 規則重新載入失敗時自動回滾至上一個驗證快照 |
| 線程安全 | 適配器無共享可變狀態，支援並發呼叫 |
| 配置不可變 | 載入後配置不變，修改需重新載入 |

---

## 六、版本管理契約

| 項目 | 說明 |
|------|------|
| 規則 ID | SHA-256 雜湊前 16 字元，基於規則內容計算 |
| 規則集版本 | SHA-256 雜湊，基於所有規則內容排序後串接計算 |
| 載入時間戳 | ISO 8601 格式，記錄最後成功載入時間 |
| 版本快照 | 每次成功載入後儲存規則快照，用於回滾 |
| 版本比對 | 載入前比對版本 ID，版本不一致時拒絕載入 |

---

## 七、結論

本文件定義了適應性偵測閘道整合適配器的完整介面契約，包括：

1. **適配器類別介面**：scan、get_ruleset_version、reload_rules、rollback、is_loaded 等方法
2. **GuardResult 資料結構**：標準化的偵測結果格式
3. **規則資料結構**：JSON 格式的規則定義與規則集配置
4. **與 Gateway 的介面契約**：呼叫約定、整合點、配置範例
5. **錯誤處理契約**：例外類型、處理方式、保證事項
6. **版本管理契約**：規則 ID、規則集版本、快照、版本比對

所有介面均為獨立設計，不修改正式 MCP Security Gateway、原始 Semantic Guard 或 Ground Truth Dataset v1.0。

---

完成後等待人工審查，不得自行開始 Stage 14.5.2 正式實施。
