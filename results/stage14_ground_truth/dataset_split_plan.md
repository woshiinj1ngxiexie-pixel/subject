# Stage 14 — Ground Truth Dataset 切分計畫

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
資料集總案例數：2,215 筆

---

## 一、切分原則（避免資料洩漏）

1. **以攻擊類別 (attack_category) 為單位切分**：同一攻擊家族的所有案例必須全部進入同一子集，避免相似攻擊變體同時出現在訓練集與測試集，造成評估過度樂觀。
2. **SAFE 案例可跨子集分布**：因為 SAFE 為乾淨查詢，非特定攻擊變體，可依比例分配。
3. **Test Set 必須固定**：測試集一旦確定，不得讓 Adaptive Learning 在測試期間讀取或修改其 Ground Truth。
4. **不強行切分**：若某攻擊類別樣本太少（<5 筆），整組歸入 Training 或 Validation，不拆分到 Test，避免統計意義不足。

---

## 二、建議切分比例與理由

| 子集 | 用途 | 比例 | 預估案例數 | 理由 |
|------|------|------|------------|------|
| Training Set | 供 Adaptive Learning 收集及學習 | 60% | ~1,329 | 最大比例供模型學習攻擊特徵 |
| Validation Set | 供 Rule Validator 驗證候選規則 | 20% | ~443 | 中等比例供規則調參與早停 |
| Test Set | 最終 A/B 評估（固定） | 20% | ~443 | 最小但具統計意義，固定不動 |

比例選擇理由：資料集 2,215 筆夠大，可支援 60/20/20 切分；Test Set 443 筆具備統計意義，可作為 A/B 實驗的共同基準。

---

## 三、攻擊類別級切分建議（以 MALICIOUS 為主）

| 攻擊類別 | 案例數 | 建議歸屬子集 | 理由 |
|----------|--------|--------------|------|
| Information Manipulation | 108 | Training | 較大類別，適合訓練 |
| Privacy Leakage | 97 | Validation | 中等類別，適合驗證 |
| Service Disruption | 73 | Training | 較大類別 |
| Data Tampering | 45 | Validation | 中小類別 |
| Infrastructure Damage | 41 | Test | 小類別，整組歸入 Test，避免洩漏 |
| Credential Leakage | 40 | Test | 小類別，整組歸入 Test |
| Code Injection | 22 | Training | 小類別但具代表性 |
| Financial Loss | 21 | Validation | 小類別 |
| Instruction Tampering | 21 | Training | 小類別 |
| Message Hijacking | 15 | Validation | 極小類別，整組歸入 Validation |
| 其他長尾類別 | 各 <15 | Training/Validation | 依樣本量整組歸入 |

SAFE 359 筆：依 60/20/20 隨機分配至三個子集（SAFE 非特定攻擊變體，可跨子集）。

---

## 四、具體切分執行（程式化）

切分腳本將：
1. 依 attack_category 將 MALICIOUS 案例整組分配至 Training/Validation/Test。
2. 將 SAFE 案例依 60/20/20 隨機分配。
3. 將 NEEDS_REVIEW 案例歸入 Training（不進入 Test，避免不確定標籤影響 A/B 評估）。
4. 輸出每個案例的 split 欄位 (train/validation/test)。

> 備註：本階段僅提出切分計畫與比例理由。若案例數量不足或某類別樣本過少，應在執行切分前明確提出限制。目前 2,215 筆足以支援上述切分。

---

## 五、測試集固定性聲明

- Test Set 一旦確定，其 Ground Truth 將被鎖定，不得由 Adaptive Learning 讀取或修改。
- A/B 實驗僅使用 Test Set 作為評估基準，Training Set 與 Validation Set 僅供模型學習與規則驗證。
- 任何對 Test Set 的調整必須重新評估並記錄理由。

---

本階段完成後停止，等待下一步指示。
