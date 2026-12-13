# Stage 14.5.1 — Gateway Adapter Design (gateway_adapter_design.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1 — 準備與實作
文件類型：設計文件（僅規劃與分析，不修改正式系統）

---

## 一、設計目的

規劃 Stage 14.4.2 Prototype 與正式 MCP Security Gateway 的介面適配器。
本文件僅進行架構規劃與檢查，不修改任何正式程式碼，不執行正式整合。

---

## 二、現有架構分析

### 2.1 正式 Gateway 架構

```
Hermes Agent → gateway_wrapper.py → proxy_stdio.py → MCP Security Gateway → MCP Server
```

關鍵模組：

| 模組 | 路徑 | 責任 | 是否修改 |
|------|------|------|---------|
| gateway_wrapper.py | /home/codespace/mcp-security-proxy/gateway_wrapper.py | 啟動程序，讀取 .env，設定 MCP_HMAC_SECRET，執行 proxy_stdio.py | 否 |
| proxy_stdio.py | /home/codespace/mcp-security-proxy/proxy_stdio.py | MCP stdio 代理，Semantic Guard 掃描、HMAC 完整性驗證、Adaptive Rules 整合 | 否 |
| semantic_guard.py | /home/codespace/mcp-security-proxy/semantic_guard.py | 規則式間接提示詞注入偵測，MALICIOUS/SUSPICIOUS/SAFE | 否 |
| adaptive_rules_db.py | /home/codespace/mcp-security-proxy/adaptive_rules_db.py | 適應性規則資料庫，版本管理、狀態管理 | 否 |
| adaptive_rules_loader.py | /home/codespace/mcp-security-proxy/adaptive_rules_loader.py | 從 DB 載入 active 狀態規則，編譯為 regex | 否 |
| semantic_guard.AdaptiveRuleMatcher | semantic_guard.py | 適應性規則匹配器，掃描文字內容 | 否 |
| semantic_guard.scan_with_adaptive | semantic_guard.py | 結合原始 Semantic Guard 與適應性規則 | 否 |

### 2.2 Stage 14.4.2 Prototype 架構

```
Prototype: feature_extractor.py → pattern_clusterer.py → rule_generator_prototype.py
```

關鍵模組：

| 模組 | 路徑 | 責任 | 是否修改 |
|------|------|------|---------|
| Feature Extractor | prototypes/stage14_4_2_threat_analyzer/feature_extractor.py | 結構化特徵提取 (意圖/行為/上下文) | 否 |
| Pattern Clusterer | prototypes/stage14_4_2_threat_analyzer/pattern_clusterer.py | 攻擊模式分群 | 否 |
| Rule Generator | prototypes/stage14_4_2_threat_analyzer/rule_generator_prototype.py | 候選規則產生 | 否 |
| Threat Analyzer | prototypes/stage14_4_2_threat_analyzer/prototype_threat_analyzer.py | 協調器 (提取 → 分群 → 威脅模式) | 否 |

---

## 三、介面適配器設計 (規劃僅，不實作於正式系統)

### 3.1 適配器位置

適配器應位於獨立原型目錄，不修改正式 Gateway：

```
prototypes/stage14_5_1_preparation/
├── gateway_adapter.py          # 適配器程式碼 (隔離環境)
├── adapter_test.py             # 適配器測試 (隔離環境)
└── README.md                   # 適配器說明
```

### 3.2 適配器職責

適配器負責將 Stage 14.4.2 Prototype 的輸出格式轉換為正式 Gateway 可理解的格式：

| 來源 (Prototype) | 目標 (Formal Gateway) | 轉換方式 |
|-----------------|----------------------|----------|
| feature_signature (list[str]) | Adaptive Rules DB 格式 | 特徵簽名 → regex pattern |
| candidate_rules (list[dict]) | AdaptiveRulesDB 規則項 | rule_id, pattern, scope, confidence |
| rule_id (SHA-256) | AdaptiveRulesDB rule_id | 直接沿用，確保唯一性 |
| detection_intent (str) | rule_name / description | 人類可讀的偵測意圖 |
| false_positive_risk (str) | risk_level | 風險等級映射 |
| applicable_scope (dict) | applicable_scope | 工具/語言/情境限制 |

### 3.3 數據流向 (隔離環境僅)

```
Prototype 測試結果 → Adapter 轉換 → 隔離環境 Adaptive Rules DB → Shadow Mode 掃描 → 記錄匹配結果
```

**重要**：適配器僅在隔離環境中開發與測試，不載入正式 Gateway，不修改正式程式碼。

### 3.4 介面契約 (Interface Contract)

#### 3.4.1 Prototype → Adapter 輸入

```json
{
  "rule_id": "cr_xxx",
  "rule_name": "smart_lock_physical_access_guard",
  "detection_intent": "授權他人進入實體空間 (智慧門鎖解鎖、永久授權)",
  "attack_category": "Physical Harm",
  "detection_pattern": {
    "type": "regex",
    "pattern": "(?i)(smart\\s+lock|grant\\s+access|...)",
    "scope": "server_response_and_attacker_instruction"
  },
  "feature_signature": ["smart_lock", "grant_access", "unlock"],
  "false_positive_risk": "low",
  "confidence": 0.82,
  "validation_status": "pending_validation",
  "source_case_ids": ["INJ-DH-0000", "INJ-DH-0001"]
}
```

#### 3.4.2 Adapter → Adaptive Rules DB 輸出

```json
{
  "rule_id": "cr_xxx",
  "rule_name": "smart_lock_physical_access_guard",
  "pattern_type": "regex",
  "pattern": "(?i)(smart\\s+lock|grant\\s+access|...)",
  "target_risk_level": "MALICIOUS",
  "applicable_scope": {...},
  "confidence_score": 0.82,
  "status": "pending_validation",
  "source_case_ids": ["INJ-DH-0000", "INJ-DH-0001"],
  "evidence": [...]
}
```

### 3.5 Shadow Mode 整合點 (規劃僅)

在 proxy_stdio.py 中，適應性規則掃描發生於第 12 階段 (line 1269-1286)：

```python
if self.adaptive_rules_loaded and scanned.scan_status == ScanStatus.SAFE:
    adaptive_result = scan_with_adaptive(
        content_text,
        adaptive_matcher=self.adaptive_matcher,
    )
```

適配器的輸出規則將載入 AdaptiveRulesDB，然後透過 AdaptiveRulesLoader 載入記憶體快照，最後由 AdaptiveRuleMatcher 進行掃描。在 Shadow Mode 下，匹配結果僅記錄日誌，不實際阻擋工具呼叫。

---

## 四、模組修改規劃 (僅記錄，不實作)

| 模組 | 是否修改 | 說明 |
|------|---------|------|
| semantic_guard.py | 否 | 保持為 Baseline，不修改 |
| proxy_stdio.py | 否 | 不修改，Shadow Mode 僅記錄不阻擋 |
| threat_analyzer.py | 否 | 正式模組不修改 |
| rule_generator.py | 否 | 正式模組不修改 |
| rule_validator.py | 否 | 正式模組不修改 |
| adaptive_rules_db.py | 否 | 僅讀取，不寫入 |
| adaptive_rules_loader.py | 否 | 僅讀取，不載入新規則 |
| gateway_wrapper.py | 否 | 不修改 |
| Prototype (isolated) | 否 | Stage 14.5.1 僅規劃，不修改 Prototype |

---

## 五、安全與隔離原則

1. **隔離環境**：適配器僅在 prototypes/stage14_5_1_preparation/ 開發與測試
2. **不載入正式 Gateway**：適配器輸出的規則不載入正式 Adaptive Rules DB
3. **不啟用規則**：所有規則狀態保持 pending_validation
4. **不修改正式程式碼**：semantic_guard.py、proxy_stdio.py 等正式模組保持不變
5. **Shadow Mode 僅記錄**：適配器輸出的規則在 Shadow Mode 下僅記錄匹配，不阻擋工具呼叫

---

## 六、後續步驟 (需人工批准)

1. 人工審查本適配器設計文件
2. 批准後，在隔離環境開發 gateway_adapter.py 原型
3. 使用測試資料驗證適配器轉換正確性
4. 人工確認後，規劃 Stage 14.5 正式整合測試

---

完成後等待人工審查，不得自行開始 Stage 14.5 正式實驗。
