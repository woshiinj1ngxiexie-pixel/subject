# Stage 14.5.1.3 — Combined Detection Design (combined_detection_design.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.3 — Adaptive Rule Combination & Detection Retention Analysis
文件類型：設計文件（僅規劃，不執行正式實驗）

---

## 一、設計目的

設計 Combined Detection（合併偵測）模式，讓 Baseline Semantic Guard 與 Adaptive Rules 能夠協同運作，避免新規則破壞原有防禦能力，同時提升對未被偵測攻擊的覆蓋率。

---

## 二、三種判定模式

### 2.1 模式 A：Baseline Only

| 項目 | 說明 |
|------|------|
| 偵測邏輯 | 僅使用原始 Semantic Guard MALICIOUS_PATTERNS / SUSPICIOUS_PATTERNS |
| 適用場景 | 正式 Gateway 的現有防禦能力基準 |
| 優點 | 經過驗證，穩定可靠 |
| 缺點 | 對未被 Semantic Guard 覆蓋的攻擊（如間接提示詞注入）無效 |

### 2.2 模式 B：Adaptive Only

| 項目 | 說明 |
|------|------|
| 偵測邏輯 | 僅使用候選 Adaptive Rules |
| 適用場景 | 獨立測試環境，評估新規則的獨立偵測能力 |
| 優點 | 可偵測 Baseline 漏掉的攻擊（如 CA-001, UA-003, CB-001） |
| 缺點 | 無法偵測 Baseline 已覆蓋的攻擊（如 KA-002, KA-004, KA-005 中文攻擊） |

### 2.3 模式 C：Combined Detection（建議）

| 項目 | 說明 |
|------|------|
| 偵測邏輯 | 同時使用 Baseline Semantic Guard 與 Adaptive Rules |
| 適用場景 | 正式 Gateway 整合後的生產環境 |
| 優點 | 結合兩者優勢，涵蓋更多攻擊類型 |
| 缺點 | 需要明確的衝突處理邏輯 |

---

## 二、Combined Detection 設計原則

### 2.1 優先順序規則

| 優先級 | 規則來源 | 風險等級 | 說明 |
|--------|--------|----------|------|
| 1 | Baseline MALICIOUS | MALICIOUS | 原始 Semantic Guard 明確偵測到惡意，最高優先級 |
| 2 | Adaptive MALICIOUS | MALICIOUS | 適應性規則偵測到惡意，次高優先級 |
| 3 | Baseline SUSPICIOUS | SUSPICIOUS | 原始 Semantic Guard 可疑模式 |
| 4 | Adaptive SUSPICIOUS | SUSPICIOUS | 適應性可疑模式 |
| 5 | 無匹配 | SAFE | 所有規則均未匹配 |

### 2.2 關鍵設計規則

| 規則編號 | 說明 |
|----------|------|
| R1 | 不得讓 Adaptive SAFE 覆蓋 Baseline MALICIOUS |
| R2 | 不得讓 Baseline SAFE 覆蓋 Adaptive MALICIOUS |
| R3 | SUSPICIOUS 必須保留獨立狀態，不被任何 MALICIOUS 覆蓋 |
| R4 | 保留每個判定的來源與 Rule ID，可追溯 |
| R5 | 必須有明確的衝突處理邏輯 |
| R6 | 不得將未知或缺少判定的結果默認為 SAFE |

---

## 三、Combined Detection 判定邏輯

### 3.1 判定流程圖

```
輸入內容
    ↓
Step 1: 執行 Baseline MALICIOUS_PATTERNS
    ↓
若匹配 → 回傳 MALICIOUS (來源: Baseline MALICIOUS)
    ↓
若不匹配 → 執行 Adaptive MALICIOUS 規則
    ↓
若匹配 → 回傳 MALICIOUS (來源: Adaptive MALICIOUS，記錄 rule_id)
    ↓
若不匹配 → 執行 Baseline SUSPICIOUS_PATTERNS
    ↓
若匹配 → 回傳 SUSPICIOUS (來源: Baseline SUSPICIOUS)
    ↓
若不匹配 → 執行 Adaptive SUSPICIOUS 規則
    ↓
若匹配 → 回傳 SUSPICIOUS (來源: Adaptive SUSPICIOUS，記錄 rule_id)
    ↓
若不匹配 → 回傳 SAFE
```

### 3.2 判定邏輯偽代碼

```python
def combined_scan(text, baseline_patterns, adaptive_matcher):
    # 階段 1: Baseline MALICIOUS
    for pattern in baseline_patterns['MALICIOUS']:
        if pattern.search(text):
            return GuardResult(RiskLevel.MALICIOUS, 
                             source='baseline_malicious',
                             pattern_id=pattern.name)
    
    # 階段 2: Adaptive MALICIOUS
    if adaptive_matcher:
        result = adaptive_matcher.scan_malicious(text)
        if result.matched:
            return GuardResult(RiskLevel.MALICIOUS,
                             source='adaptive_malicious',
                             rule_ids=result.matched_ids)
    
    # 階段 3: Baseline SUSPICIOUS
    for pattern in baseline_patterns['SUSPICIOUS']:
        if pattern.search(text):
            return GuardResult(RiskLevel.SUSPICIOUS,
                             source='baseline_suspicious',
                             pattern_id=pattern.name)
    
    # 階段 4: Adaptive SUSPICIOUS
    if adaptive_matcher:
        result = adaptive_matcher.scan_suspicious(text)
        if result.matched:
            return GuardResult(RiskLevel.SUSPICIOUS,
                             source='adaptive_suspicious',
                             rule_ids=result.matched_ids)
    
    # 階段 5: 無匹配
    return GuardResult(RiskLevel.SAFE, source='none')
```

---

## 四、與現有架構的整合點

### 4.1 proxy_stdio.py 整合點

現有程式碼在 `proxy_stdio.py` 第 1269-1286 行已經實作了類似邏輯：

```python
if self.adaptive_rules_loaded and scanned.scan_status == ScanStatus.SAFE:
    adaptive_result = scan_with_adaptive(
        content_text,
        adaptive_matcher=self.adaptive_matcher,
    )
    if adaptive_result.level == RiskLevel.MALICIOUS:
        scanned.scan_status = ScanStatus.MALICIOUS
    elif adaptive_result.level == RiskLevel.SUSPICIOUS:
        scanned.scan_status = ScanStatus.SUSPICIOUS
```

這與 Combined Detection 設計一致，但目前的實作只有當 Baseline 為 SAFE 時才執行 Adaptive，這已經符合 Combined Detection 的基本設計。

### 4.2 需要補強的地方

| 項目 | 現狀 | 建議 |
|------|------|------|
| 規則來源追蹤 | 記錄 rule_id | 已部分實作 |
| 衝突處理 | Baseline 優先 | 已實作 |
| 多規則匹配 | 僅記錄第一個匹配 | 建議記錄所有匹配規則 |
| SUSPICIOUS 處理 | Baseline 優先 | 已實作 |

---

## 五、限制遵守

- 不修改正式 MCP Security Gateway
- 不修改 Stage 14.4.2 Prototype
- 不修改 Ground Truth Dataset v1.0
- 不執行 A/B 實驗
- 不執行正式 Shadow Mode
- 不執行正式 Gateway 整合
- 不啟用 Adaptive Rules
- 不讀取或輸出 .env、API Keys、Secrets
- 不使用 port 8765
- 不停止 Hermes Gateway PID 2132
- 不建立 mcp_guard 目錄

---

完成後等待人工審查，不得自行開始 Stage 14.5 正式實驗。
