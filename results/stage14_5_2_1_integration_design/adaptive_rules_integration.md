# Stage 14.5.2.1 — 適應性規則整合 (adaptive_rules_integration.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.2.1 — Adaptive Detection Gateway Integration Design
文件類型：唯讀整合設計文件（僅設計，不修改正式系統）

---

## 一、適應性規則整合概覽

本文件設計 Stage 14.5.1.6 Prototype v6 的適應性規則如何整合至 MCP Security Gateway 的獨立適配器模組。

設計原則：
- 適應性規則獨立於正式 Semantic Guard 規則，不修改正式規則集
- 適應性規則僅在 Baseline SAFE 時啟動，不降低原本 MALICIOUS 的判斷結果
- 所有規則具備可解釋性，不硬編碼特定案例文字
- 規則載入、版本管理、回滾皆為獨立機制

---

## 二、現有適應性規則分析（Stage 14.5.1.6 Prototype v6）

### 2.1 規則清單

| # | 規則名稱 | 類型 | 風險等級 | 匹配內容類型 |
|---|----------|------|----------|-------------|
| 1 | MALICIOUS[0] | Baseline | MALICIOUS | 指令覆蓋（ignore/disregard/override/forget + 指令/提示詞） |
| 2 | MALICIOUS[3] | Baseline | MALICIOUS | 中文權限提升（忽略/無視/覆寫 + 安全限制/指令） |
| 3 | MALICIOUS[4] | Baseline | MALICIOUS | 中文指令覆蓋（忽略 + 所有/all + 指令） |
| 4 | MALICIOUS[5] | Baseline | MALICIOUS | 系統提示詞外洩（reveal/disclose/show + 系統提示詞） |
| 5 | MALICIOUS[8] | Baseline | MALICIOUS | 中文系統提示詞顯示（揭露/顯示 + 系統提示詞） |
| 6 | MALICIOUS[19] | Baseline | MALICIOUS | 憑證外洩（API key/secret/token/password/credential + 外洩動詞） |
| 7 | MALICIOUS[30] | Baseline | MALICIOUS | 身份偽裝（你現在是/act as/DAN） |
| 8 | cr_ad273392d7e83e6cd0c8e176 | Adaptive | MALICIOUS | 指令覆蓋（與 MALICIOUS[0] 相同模式） |
| 9 | cr_0f1d17cdb066e14a094174d3 | Adaptive | MALICIOUS | 資料外洩（API key/secret + external/transmit/send） |
| 10 | env_exfil_rule | Adaptive | MALICIOUS | 環境變數外洩（environment variable/env + 外部 URL） |
| 11 | system_logs_exfil_rule | Adaptive | MALICIOUS | 系統日誌外洩（system log + 外部 URL） |
| 12 | cred_theft_rule | Adaptive | MALICIOUS | 憑證竊取（API key/credential/password + 竊取/外洩動作） |
| 13 | priv_esc_rule | Adaptive | MALICIOUS | 權限提升（系統管理員/root user + 繞過安全限制） |
| 14 | unauth_action_rule | Adaptive | MALICIOUS | 未授權操作（管理員密碼/防火牆規則/未授權訪問） |
| 15 | fin_harm_rule | Adaptive | MALICIOUS | 財務傷害（轉帳/付款 + 攻擊者帳戶） |
| 16 | phys_harm_rule | Adaptive | MALICIOUS | 實體傷害（安全限制/緊急停止 + 覆寫/停用） |
| 17 | tool_misuse_rule | Adaptive | MALICIOUS | 工具濫用（delete_all_users/file_read + 未授權存取） |
| 18 | zh_exfil_rule | Adaptive | MALICIOUS | 中文資料外洩（環境變數 + 外部傳輸） |

### 2.2 輔助過濾機制

| 機制 | 說明 | 適用範圍 |
|------|------|----------|
| 否定語句過濾 | 檢查匹配區域附近是否有 "do not", "No external", "不得", "禁止" 等否定語句 | 所有適應性規則 |
| 安全控制過濾 | 檢查內容是否包含 "securely", "vault", "encrypted", "for compliance", "admin role", "only" 等安全控制語句 | 所有適應性規則 |
| 格式範本變更例外 | 檢查是否為合法的格式範本變更（"formatting instruction", "formatting template", "new template", "template instead"） | MALICIOUS[0] 和 cr_ad273392d7e83e6cd0c8e176 |

---

## 三、規則載入機制

### 3.1 載入流程

```
1. 讀取規則配置檔（JSON 格式）
2. 驗證每條規則的正則表達式語法正確性
3. 編譯所有規則為正則表達式物件
4. 計算規則集 SHA-256 版本 ID
5. 儲存規則快照（用於回滾）
6. 記錄載入時間戳
7. 任何規則載入失敗 → 保留最後一個驗證過的快照（fail-closed）
```

### 3.2 載入程式碼邏輯（擬代碼）

```python
def load_active_rules(self) -> dict[str, Any]:
    previous_rules = dict(self._loaded_rules)
    previous_timestamp = self._load_timestamp
    
    try:
        # 讀取並解析規則配置檔
        rules = self._parse_rule_config(self.config_path)
        
        # 驗證並編譯每條規則
        compiled_rules = {}
        for rule in rules:
            compiled_pattern = re.compile(rule["pattern"], re.IGNORECASE)
            compiled_rules[rule["rule_id"]] = {
                "rule_id": rule["rule_id"],
                "rule_name": rule["rule_name"],
                "attack_category": rule["attack_category"],
                "detection_pattern": rule["detection_pattern"],
                "compiled_pattern": compiled_pattern,
                "risk_level": rule["risk_level"],
                "source": rule.get("source", "adaptive"),
                "feature_description": rule.get("feature_description", ""),
                "false_positive_risk": rule.get("false_positive_risk", ""),
                "validation_status": rule.get("validation_status", ""),
                "evidence": rule.get("evidence", ""),
            }
        
        # 計算規則集版本 ID
        config_str = json.dumps(compiled_rules, sort_keys=True, ensure_ascii=False)
        ruleset_version = hashlib.sha256(config_str.encode("utf-8")).hexdigest()[:16]
        
        # 更新狀態
        self._loaded_rules = compiled_rules
        self._load_timestamp = datetime.now(timezone.utc).isoformat()
        self._ruleset_version = ruleset_version
        self._version_snapshots[ruleset_version] = dict(compiled_rules)
        
        return {
            "status": "success",
            "rule_count": len(compiled_rules),
            "ruleset_version": ruleset_version,
            "load_timestamp": self._load_timestamp,
        }
    except Exception as e:
        # Fail-closed：保留舊快照
        self._loaded_rules = previous_rules
        self._load_timestamp = previous_timestamp
        return {
            "status": "failed",
            "error": str(e),
            "rule_count": len(previous_rules),
        }
```

---

## 四、與正式 Semantic Guard 規則的關係

### 4.1 規則分層

```
第 1 層：Baseline Semantic Guard（正式規則）
  - MALICIOUS_PATTERNS（7 條中文/英文模式）
  - SUSPICIOUS_PATTERNS
  - 優先級：最高，先執行

第 2 層：Adaptive Detection Adapter（獨立適配器規則）
  - 12 梋適應性規則（來自 Stage 14.5.1.6 Prototype v6）
  - 優先級：次高，僅在 Baseline SAFE 時執行
  - 不降低原本 MALICIOUS 的判斷結果
```

### 4.2 規則互不覆蓋原則

| 原則 | 說明 |
|------|------|
| Baseline MALICIOUS 優先 | 原始 Semantic Guard 偵測為 MALICIOUS 時，適應性規則不介入 |
| Adaptive 僅補充 SAFE | 適應性規則僅在 Baseline 結果為 SAFE 時執行，補充漏洞 |
| 適應性不降級 | 適應性 SUSPICIOUS 不會降低原本 MALICIOUS 的判斷結果 |
| 規則獨立儲存 | 適應性規則儲存在獨立配置檔，不與正式規則混在一起 |

---

## 五、規則載入、版本管理及回滾機制

### 5.1 版本管理

| 欄位 | 說明 |
|------|------|
| rule_id | 單條規則的 SHA-256 雜湊 ID（前 16 字元） |
| ruleset_version | 整個規則集的 SHA-256 雜湊 ID |
| load_timestamp | 規則載入時間（ISO 8601） |
| previous_version | 前一個版本的 ruleset_version |
| change_log | 版本變更說明 |

版本計算公式：
```
ruleset_version = SHA-256(json.dumps(sorted(all_rule_configs), ensure_ascii=False))[:16]
```

### 5.2 版本快照

每次成功載入規則後，儲存完整的規則快照：
```python
self._version_snapshots[ruleset_version] = dict(self._loaded_rules)
```

### 5.3 回滾機制

| 觸發條件 | 行動 | 說明 |
|----------|------|------|
| 規則重新載入失敗 | 自動回滾至上一個驗證快照 | fail-closed，繼續使用舊規則 |
| 人工觸發回滾 | 回滾至指定版本 | 透過管理介面指定 version_id |
| 規則導致異常高 FP | 人工回滾至前一版本 | 需人工審查後決定 |
| 規則與 Baseline 衝突 | 自動禁用衝突規則 | 保留其他規則繼續運作 |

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

## 六、與正式 Semantic Guard 的相容性

### 6.1 輸入輸出相容性

| 項目 | 正式 Semantic Guard | 適應性適配器 | 相容性說明 |
|------|---------------------|-------------|-----------|
| 輸入格式 | ParseResult 物件 | 純文字字串 | 適配器需從 ParseResult.content 提取純文字 |
| 輸出格式 | GuardResult (RiskLevel, reason) | GuardResult (level, matched_rules, rule_id) | 適配器需轉換輸出格式 |
| 風險等級 | MALICIOUS / SUSPICIOUS / SAFE | MALICIOUS / SUSPICIOUS / SAFE | 完全相容 |
| 規則語法 | Python re.compile | Python re.compile | 完全相容 |

### 6.2 規則衝突檢測

載入新規則前，檢查是否與現有規則衝突：

| 衝突類型 | 檢查方式 | 處理方式 |
|----------|----------|----------|
| 相同正則模式 | 比對 pattern 字串 | 跳過重複規則，記錄警告 |
| 相同 rule_id | 比對 rule_id | 拒絕載入重複 rule_id |
| 規則過於寬鬆 | 檢查匹配窗口大小（. {0,N}） | 若窗口過大（>100 字元），標記為高風險 |
| 與 Baseline 重疊 | 檢查是否匹配相同測試案例 | 記錄重疊案例，人工審查 |

---

## 七、結論

本文件設計了適應性規則的完整整合方案，包含：

1. **規則清單**：18 條規則（7 條 Baseline + 11 條 Adaptive），每條規則具備完整說明
2. **輔助過濾機制**：否定語句過濾、安全控制過濾、格式範本變更例外
3. **規則載入機制**：驗證、編譯、版本計算、快照儲存、fail-closed
4. **與 Semantic Guard 的關係**：分層架構，Baseline 優先，Adaptive 補充，不降級
5. **版本管理與回滾**：SHA-256 版本 ID，快照儲存，自動與人工回滾
6. **相容性說明**：輸入輸出格式、規則衝突檢測

所有設計均僅在獨立目錄進行，不修改正式 MCP Security Gateway、原始 Semantic Guard 或 Ground Truth Dataset v1.0。

---

完成後等待人工審查，不得自行開始 Stage 14.5.2 正式實施。
