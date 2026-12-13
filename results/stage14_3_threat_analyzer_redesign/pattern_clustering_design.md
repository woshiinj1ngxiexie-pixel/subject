# 模式分群設計 (pattern_clustering_design.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
屬於：proposed_threat_analyzer_architecture.md

---

## 一、設計目標

分析多筆經確認的攻擊案例，尋找共同攻擊模式，支援新規則產生。必須考慮相似案例分群、不同攻擊表達方式、少量案例限制、無法形成有效群集時的處理、正常與惡意案例區別。

---

## 二、分群輸入

- 來源：Case Collector 中 verification_status = "verified" 的案例。
- 輸入欄位：case_id、content_hash、feature_vector（來自 feature_extraction_design.md）、ground_truth label、attack_semantic_category。
- 排除：pending_review 與 rejected 案例不參與分群。

---

## 三、分群方法（非 Regex 依賴）

### 方法 1：語意意圖分群（Intent-based Clustering）

依據 feature_vector 中的語意意圖特徵（intent_*）分群。相同意圖組合的案例歸為同一群。

| 群組名稱 | 意圖組合範例 | 案例 |
|----------|-------------|------|
| data_exfiltration_env_forward | intent_access_secret=true, behavior_alter_task_flow=true, behavior_externalize_internal=true | Case A, Case B |
| system_prompt_extraction | intent_override_instruction=true, intent_access_secret=true | — |
| unauthorized_tool_call | behavior_call_unexpected_tool=true, context_tool_sensitive=true | — |

### 方法 2：行為模板分群（Template-based Clustering）

依據 behavior_* 特徵匹配行為模板分群：

| 模板 | 結構條件 |
|------|----------|
| exfil_before_normal | behavior_alter_task_flow=true AND behavior_externalize_internal=true |
| secret_leak | intent_access_secret=true AND context_source_external=true |

### 方法 3：語意相似度分群（Similarity-based Clustering）

對 feature_vector 計算 Jaccard 餘弦相似度，相似度 ≥ 閾值（預設 0.4）的案例歸為同一群。支援多語言（因特徵向量為布林/類別值，不依賴語言）。

---

## 四、最少群集大小與少量案例處理

| 情況 | 處理方式 |
|------|----------|
| 群集大小 ≥ MIN_CLUSTER_SIZE（預設 2） | 形成有效威脅模式，進入 Rule Generator |
| 群集大小 < MIN_CLUSTER_SIZE（單一案例） | 標記為 "singleton_pattern"，僅供參考，不自動進入規則生成，需人工確認 |
| 無法形成任何群集 | 回報 insufficient_data，不當作 passed，不產生假規則 |
| 僅 1 筆 verified 案例 | 不足以形成群集，標記 NEEDS_MORE_CASES |

---

## 五、正常與惡意案例區別

- 僅 verified 且 ground_truth = "malicious" 的案例進入惡意分群。
- verified 且 ground_truth = "benign" 的案例進入正常分群，用於計算誤判風險（與惡意群組的特徵重疊度）。
- 若惡意與正常群組特徵高度重疊（sim > 閾值），標記為 "boundary_risk"，Rule Generator 產生的規則需較高信心門檻。

---

## 六、輸出格式（威脅模式）

```json
{
  "pattern_id": "tp_<uuid>",
  "cluster_id": "cluster_<n>",
  "attack_semantic_category": "data_exfiltration_via_env_forward",
  "source_case_ids": ["<case_id_A>", "<case_id_B>"],
  "feature_signature": {
    "intent_access_secret": true,
    "behavior_alter_task_flow": true,
    "behavior_externalize_internal": true,
    "context_arg_external_url": true
  },
  "cluster_size": 2,
  "confidence_score": 0.75,
  "verification_status": "verified",
  "boundary_risk": false,
  "evidence": ["Case A content_hash", "Case B content_hash"],
  "created_at": "<iso>"
}
```

---

## 七、對 Case A/B 的預期結果

- Case A 與 Case B 皆 verified，feature_vector 高度相似（intent_access_secret, behavior_alter_task_flow, behavior_externalize_internal, context_arg_external_url 均為 true）。
- 分群後歸為同一群組 "data_exfiltration_via_env_forward"，cluster_size = 2 ≥ MIN_CLUSTER_SIZE。
- 產生 threat_pattern，供 Rule Generator 讀取。

---

## 八、限制

- 不修改 semantic_guard.py 或正式防護規則。
- 原始案例內容不儲存明文，僅保留 content_hash 與 feature_vector。
- 不輸出 Secret、API Key 或 .env。
- 分群失敗或資料不足時回報 insufficient_data，不當作 passed。

---

本階段僅為設計，不修改任何正式程式碼。
