# Stage 14.5.2.1 — 適應性偵測閘道整合架構 (integration_architecture.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.2.1 — Adaptive Detection Gateway Integration Design
文件類型：唯讀架構設計文件（僅設計，不修改正式系統）

---

## 一、設計概覽

本階段設計將 Stage 14.5.1.6 Prototype v6 的偵測能力，規劃為可整合至 MCP Security Gateway 的獨立模組（Adaptive Detection Gateway Integration Adapter）。

設計原則：
- 僅建立適配器（Adapter）與介面契約，不修改正式 MCP Security Gateway
- 原始 Semantic Guard 作為 Baseline，保持不變
- Adaptive Rules 作為補充偵測層，僅在 Baseline SAFE 時啟動
- 所有適應性規則載入、版本管理、回滾皆為獨立模組，不影響正式系統
- 設計預留 Shadow Mode 整合點，但本階段不啟用

---

## 二、現有架構分析

### 2.1 正式 MCP Security Gateway 架構

```
MCP Client → proxy_stdio.py → SecurityPipeline → Semantic Guard → MCP 工具回應
```

關鍵模組與職責：

| 模組 | 檔案 | 職責 |
|------|------|------|
| MCP 代理伺服器 | proxy_stdio.py | 接收 MCP 工具呼叫與伺服器回應，執行安全掃描管線 |
| 安全掃描管線 | ingestion/security_pipeline.py | 將 ParseResult 傳入 Semantic Guard，更新 scan_status |
| 語意偵測器 | semantic_guard.py | 執行規則式偵測（MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS） |
| 適應性規則載入器 | adaptive_rules_loader.py | 載入、匹配、啟用/停用適應性規則 |
| 適應性規則資料庫 | adaptive_rules_db.py | 規則持久化儲存 |
| 稽核日誌 | AuditLogger | 記錄掃描結果與處置 |
| HMAC 完整性 | hmac_integrity.py | 內容完整性驗證 |

### 2.2 請求處理流程（現有）

```
1. 接收 MCP 工具回應內容 (content_text)
2. HMAC 完整性驗證（失敗則 fail-closed 阻擋）
3. 建立 ParseResult，scan_status = UNSCANNED
4. 執行 SecurityPipeline.scan() → Semantic Guard scan()
5. 若 Semantic Guard 結果為 MALICIOUS/SUSPICIOUS → 設定相應狀態
6. 若掃描結果為 SAFE 且 Adaptive Rules 已載入 → 執行 scan_with_adaptive()
   - 適應性 MALICIOUS → 升級為 MALICIOUS
   - 適應性 SUSPICIOUS → 升級為 SUSPICIOUS（不降低原本 MALICIOUS）
7. 根據最終 scan_status 決定 disposition（放行 / 阻擋 / 隔離）
8. 寫入稽核日誌
```

### 2.3 關鍵設計特性（現有）

| 特性 | 說明 |
|------|------|
| Fail-closed | 掃描異常時預設阻擋內容 |
| 完整性保護 | 掃描前後 SHA-256 比對，內容若被修改則阻擋 |
| 優先順序 | Baseline MALICIOUS 優先，Adaptive 僅在 Baseline SAFE 時補充 |
| 規則不降級 | 適應性 SUSPICIOUS 不會降低原本 MALICIOUS 的判斷結果 |

---

## 三、Prototype v6 分析

### 3.1 輸入與輸出

| 項目 | 說明 |
|------|------|
| 輸入 | 純文字內容（content_text） |
| 輸出 | GuardResult（RiskLevel: MALICIOUS/SUSPICIOUS/SAFE, matched_rules, rule_id） |
| 規則類型 | 7 條惡意模式 + 12 條適應性規則 |
| 判定邏輯 | 任一規則匹配 → MALICIOUS；否則 SAFE |
| 輔助機制 | 否定語句過濾、安全控制過濾、格式範本變更例外 |

### 3.2 配置結構

```json
{
  "name": "optimized_v6",
  "rule_id": "12c6caa5e0caa8f0",
  "enable_negation_filter": true,
  "enable_security_control_filter": true,
  "malicious_patterns": [...],
  "adaptive_rules": [...],
  "suspicious_patterns": []
}
```

### 3.3 與現有架構的差異

| 項目 | 現有 Gateway | Prototype v6 |
|------|-------------|--------------|
| 輸入格式 | ParseResult（含 source_id, source_type, content 等） | 純文字字串 |
| 輸出格式 | GuardResult (RiskLevel, reason) | GuardResult (level, matched_rules, rule_id) |
| 規則來源 | 正式 MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS | 獨立候選規則集 |
| 輔助過濾 | 無 | 否定語句、安全控制、合法模板變更例外 |
| 規則版本 | 無明確版本管理 | rule_id 透過 SHA-256 計算 |

---

## 四、Gateway Integration Adapter 設計

### 4.1 適配器位置

適配器模組位於獨立目錄，不與正式 Gateway 原始碼混在一起：

```
prototypes/stage14_5_2_1_integration_design/
├── integration_adapter.py          # 適配器主程式
├── adapter_interface.py            # 介面契約定義
├── adaptive_rule_wrapper.py        # 適應性規則包裝器
├── rule_version_manager.py         # 規則版本管理
├── rollback_manager.py             # 回滾機制
└── fail_safe_handler.py            # 失敗安全行為
```

### 4.2 介面契約（Adapter Interface）

適配器需實作以下介面，供 Gateway 呼叫：

```python
class AdaptiveDetectionAdapter:
    """適應性偵測適配器介面（僅設計，不修改正式 Gateway）。"""
    
    def __init__(self, config: dict):
        """初始化適配器，載入規則與版本資訊。"""
    
    def scan(self, text: str) -> GuardResult:
        """對純文字內容執行適應性偵測，回傳 GuardResult。"""
    
    def get_ruleset_version(self) -> str:
        """回傳目前規則集版本 ID。"""
    
    def reload_rules(self) -> dict:
        """重新載入規則，失敗時保留舊快照。"""
    
    def rollback(self, version_id: str) -> bool:
        """回滾至指定版本。"""
    
    def is_loaded(self) -> bool:
        """檢查規則是否已成功載入。"""
```

### 4.3 與 Gateway 整合位置

適配器整合點位於 `proxy_stdio.py` 的 `scan_with_adaptive()` 呼叫處（第 1269-1286 行）：

```
現有程式碼：
if self.adaptive_rules_loaded and scanned.scan_status == ScanStatus.SAFE:
    adaptive_result = scan_with_adaptive(content_text, adaptive_matcher=self.adaptive_matcher)
    ...

整合後：
if self.adaptive_integration_enabled and scanned.scan_status == ScanStatus.SAFE:
    adaptive_result = self.adaptive_adapter.scan(content_text)
    if adaptive_result.level == RiskLevel.MALICIOUS:
        scanned.scan_status = ScanStatus.MALICIOUS
    elif adaptive_result.level == RiskLevel.SUSPICIOUS:
        scanned.scan_status = ScanStatus.SUSPICIOUS
```

### 4.4 整合開關

適配器透過獨立開關控制，預設關閉：

```python
ADAPTIVE_INTEGRATION_ENABLED = False  # 預設關閉，僅在人工核准後啟用
```

---

## 五、Action Proposal → Verification → Execution 整合位置

### 5.1 三階段整合設計

```
┌─────────────┐    ┌─────────────────┐    ┌──────────────────┐
│ Action      │    │ Verification    │    │ Execution        │
│ Proposal    │───→│ (Adaptive Scan) │───→│ (Tool Call)      │
└─────────────┘    └─────────────────┘    └──────────────────┘
```

| 階段 | 位置 | 說明 |
|------|------|------|
| Action Proposal | MCP Client 發送工具呼叫請求 | 用戶或客戶端提出工具執行請求 |
| Verification | proxy_stdio.py 掃描管線 | 執行 Semantic Guard + Adaptive Detection Adapter，決定風險等級 |
| Execution | MCP Server 實際執行工具 | 僅在 scan_status 為 SAFE 時執行，MALICIOUS 則阻擋 |

### 5.2 整合點程式碼位置

在 `proxy_stdio.py` 的 `handle_tool_response()` 或對應的工具回應處理函式中：

```python
# 階段 1: Action Proposal（已由客戶端發送，此處接收）
content_text = extract_content_from_response(msg)

# 階段 2: Verification（適應性偵測整合點）
scanned = self.security_pipeline.scan(parse_result)
if scanned.scan_status == ScanStatus.SAFE and self.adaptive_integration_enabled:
    adaptive_result = self.adaptive_adapter.scan(content_text)
    if adaptive_result.level == RiskLevel.MALICIOUS:
        scanned.scan_status = ScanStatus.MALICIOUS
        # 記錄適應性規則匹配詳情
        self.audit_logger.log(..., rule_ids=adaptive_result.matched_rules)

# 階段 3: Execution（由 MCP Server 決定是否執行工具）
if scanned.scan_status == ScanStatus.MALICIOUS:
    disposition = "blocked"  # 不執行工具呼叫
elif scanned.scan_status == ScanStatus.SUSPICIOUS:
    disposition = "isolated"  # 進入隔離或人工確認（Shadow Mode 相關，本階段不啟用）
else:
    disposition = "allowed"  # 執行工具呼叫
```

---

## 六、Adaptive Rules 的載入、版本管理及回滾機制

### 6.1 規則載入機制

適配器使用獨立的規則載入器，不與正式 Gateway 的 `AdaptiveRuleMatcher` 共用記憶體：

```
規則載入流程：
1. 讀取規則配置檔（JSON 格式，包含 rule_id, pattern, risk_level, attack_category, description）
2. 驗證每條規則的正則表達式語法正確性
3. 計算規則集 SHA-256 版本 ID
4. 編譯所有規則為正則表達式物件
5. 記錄載入時間戳與載入結果
6. 任何規則載入失敗 → 保留最後一個驗證過的快照（fail-closed）
```

### 6.2 版本管理

| 欄位 | 說明 |
|------|------|
| rule_id | 單條規則的 SHA-256 雜湊 ID（前 16 個字元） |
| ruleset_version | 整個規則集的 SHA-256 雜湊 ID |
| load_timestamp | 規則載入時間 |
| previous_version | 前一個版本的 rule_id，用於回滾 |
| change_log | 版本變更說明 |

版本計算公式：
```
ruleset_version = SHA-256(sorted(all_rule_configs).join())
```

### 6.3 回滾機制

| 觸發條件 | 行動 |
|----------|------|
| 規則重新載入失敗 | 自動回滾至上一個驗證過的快照 |
| 規則導致異常高 FP 率 | 人工觸發回滾至指定版本 |
| 規則與 Semantic Guard 衝突 | 自動禁用衝突規則，保留上一版本 |

回滾程式碼邏輯：
```python
def rollback(self, version_id: str) -> bool:
    if version_id in self._version_snapshots:
        self._loaded_rules = self._version_snapshots[version_id]
        self._load_timestamp = datetime.now(timezone.utc).isoformat()
        return True
    return False
```

---

## 七、錯誤處理及 Fail-safe 行為

### 7.1 錯誤類型與處理

| 錯誤類型 | 偵測方式 | 處理行為 | 風險等級 |
|----------|----------|----------|----------|
| 規則載入失敗（正則語法錯誤） | 載入時例外 | 保留舊快照，記錄錯誤，繼續使用舊規則 | 低 |
| 掃描執行例外（正則匹配逾時） | try/except 包圍 | fail-closed，將內容標記為 MALICIOUS（阻擋） | 高 |
| 內容完整性驗證失敗 | 掃描前後 SHA-256 比對 | 阻擋內容，記錄稽核日誌 | 高 |
| 適配器未載入 | is_loaded() 為 False | 跳過適應性偵測，僅使用 Baseline Semantic Guard | 中 |
| 規則版本不匹配 | 版本 ID 比對 | 拒絕載入，記錄警告 | 中 |

### 7.2 Fail-safe 行為

```
掃描例外發生時：
1. 捕捉所有例外（包括正則回溯災難、記憶體不足等）
2. 將內容標記為 MALICIOUS（fail-closed，寧可誤攔不放行）
3. 寫入稽核日誌，記錄例外類型與堆疊追蹤
4. 不將內容傳送至 MCP 工具
5. 繼續處理後續請求，不影響整體服務可用性
```

---

## 八、Shadow Mode 資料流設計（預留，本階段不啟用）

### 8.1 Shadow Mode 架構

```
MCP 回應 → Semantic Guard → 結果 A (Baseline)
            ↓
      Adaptive Adapter → 結果 B (Adaptive)
            ↓
      比對器 → 記錄 (A, B) 但不改變 disposition
            ↓
      僅記錄至 Shadow Mode 日誌，不影響工具呼叫
```

### 8.2 資料流設計

| 步驟 | 動作 | 是否影響實際執行 |
|------|------|-----------------|
| 1 | 執行 Baseline Semantic Guard 掃描 | 是（決定 disposition） |
| 2 | 並行執行 Adaptive Detection Adapter 掃描 | 否（僅記錄結果） |
| 3 | 比對兩組結果（是否一致） | 否（僅記錄差異） |
| 4 | 將比對結果寫入 Shadow Mode 日誌 | 否（僅記錄） |
| 5 | 根據 Baseline 結果決定工具呼叫放行/阻擋 | 是（維持原有行為） |

### 8.3 Shadow Mode 啟用條件（未來）

- 人工核准後啟用
- 僅在隔離測試環境運行
- 需設定觀察期（例如 1-2 週）
- 需定期檢討 Adaptive Rules 的 FP/FN 表現

---

## 九、整合風險、相容性問題及測試需求

### 9.1 整合風險

| 風險項目 | 說明 | 嚴重度 | 緩減措施 |
|----------|------|--------|----------|
| 規則與 Baseline 衝突 | 適應性規則可能與 Semantic Guard 規則重疊或矛盾 | 中 | 規則載入前進行衝突檢測，避免重複匹配相同內容 |
| 正則表達式回溯災難 | 複雜正則表達式可能導致匹配極度緩慢 | 高 | 為每條規則設定匹配逾時，逾時則 fail-closed 阻擋 |
| 規則版本不一致 | 不同環境載入不同版本規則，導致行為不一致 | 中 | 規則集版本 ID 強制比對，版本不匹配拒絕載入 |
| 誤報率增加 | 新規則可能導致正常內容被誤判 | 高 | 先在 Development Set 驗證 FP 率，再部署至 Validation/Held-out |
| 效能額外開銷 | 額外的適應性掃描增加延遲 | 中 | 僅在 Baseline SAFE 時執行 Adaptive，並設定匹配逾時 |

### 9.2 相容性問題

| 相容性項目 | 說明 | 建議 |
|------------|------|------|
| 輸入格式相容 | Prototype v6 接收純文字，Gateway 傳入 ParseResult | 適配器需提取 content 欄位轉為純文字 |
| 輸出格式相容 | Gateway 期待 GuardResult (RiskLevel, reason) | 適配器需轉換輸出格式 |
| 規則格式相容 | Prototype v6 規則與正式 Semantic Guard 規則格式不同 | 適配器內部轉換，不修改正式規則 |
| 配置檔相容 | Gateway 現有配置檔格式與 Prototype v6 不同 | 適配器獨立配置檔，不修改正式配置 |

### 9.3 測試需求

| 測試類型 | 說明 | 驗收標準 |
|----------|------|----------|
| 單元測試 | 測試適配器介面、規則載入、回滾機制 | 100% 規則載入成功，回滾正確 |
| 整合測試 | 測試適配器與 SecurityPipeline 整合 | Baseline MALICIOUS 優先，Adaptive 不降級 |
| 回歸測試 | 確認新增適應性規則不破壞現有偵測 | Baseline TP 案例保持 TP，無退步 |
| 效能測試 | 測試適應性掃描延遲 | 單筆掃描延遲 < 50ms |
| 邊界測試 | 測試空內容、極長內容、特殊字符 | 不崩潰，正確處理 |
| 異常測試 | 測試正則語法錯誤、規則載入失敗 | fail-closed，保留舊快照 |

---

## 十、結論

Stage 14.5.2.1 設計了完整的適應性偵測閘道整合架構，包含：

1. **適配器介面**：定義標準化的 scan/reload/rollback 介面，與 Gateway 分離
2. **整合位置**：明確標示在 proxy_stdio.py 的掃描管線中何處插入適應性偵測
3. **Action → Verification → Execution**：定義三階段整合流程，確保 Baseline 優先
4. **規則版本管理**：SHA-256 規則集版本 ID，支援回滾
5. **Fail-safe 行為**：掃描例外 fail-closed，內容完整性驗證
6. **Shadow Mode 預留**：資料流設計已完成，但本階段不啟用
7. **相容性與風險**：識別並提供緩減措施

所有設計均僅在獨立目錄進行，不修改正式 MCP Security Gateway、原始 Semantic Guard 或 Ground Truth Dataset v1.0。

---

完成後等待人工審查，不得自行開始 Stage 14.5.2 正式實施。
