# Stage 14.5.1.5 — 回歸測試報告 (regression_test_report.md)

建立時間：2026-12-08
專案根目錄：/home/codespace/mcp-security-proxy/
階段名稱：Stage 14.5.1.5 — Autonomous Iterative Optimization
文件類型：回歸測試報告

---

## 一、回歸測試概覽

回歸測試旨在確認新版本 Prototype 不會破壞原本成功偵測的攻擊案例，且不會引入新的誤報。

比較基準：Stage 14.5.1.3 Combined Detection 結果
- Baseline Only: TP=5, FP=3, FN=3, TN=19, Recall=0.625, FPR=0.136
- Combined Detection: TP=8, FP=5, FN=0, TN=17, Recall=1.000, FPR=0.227

---

## 二、逐輪回歸測試結果

| Iteration | Dev TP | Dev FP | Dev FN | Dev TN | Val TP | Val FP | Val FN | Val TN | Regression Passed | 保留 |
|-----------|--------|--------|--------|--------|--------|--------|--------|--------|-------------------|------|
| 1 | 5 | 0 | 2 | 1 | 0 | 2 | 0 | 13 | ✅ | ✅ |
| 2 | 5 | 0 | 2 | 1 | 0 | 2 | 0 | 13 | ✅ | ❌ |
| 3 | 5 | 0 | 2 | 1 | 0 | 1 | 0 | 14 | ✅ | ❌ |
| 4 | 5 | 0 | 2 | 1 | 0 | 1 | 0 | 14 | ✅ | ❌ |
| 5 | 5 | 0 | 2 | 1 | 0 | 1 | 0 | 14 | ✅ | ❌ |
| 6 | 5 | 0 | 2 | 1 | 0 | 1 | 0 | 14 | ✅ | ❌ |

---

## 三、回歸測試分析

### 3.1 所有迭代均通過回歸測試

每一輪迭代的 Development Set 結果均為 TP=5, FP=0, FN=2, TN=1，與初始配置一致，未引入新的 FP 或 FN。

### 3.2 與 Combined Detection 的比較

| 指標 | Combined Detection | 最佳 Prototype (Iter 1) | 變化 |
|------|-------------------|------------------------|------|
| TP | 8 | 5 (Dev) / 0 (Val) | -3 |
| FP | 5 | 0 (Dev) / 2 (Val) | -5 (Dev), -3 (Val) |
| FN | 0 | 2 (Dev) / 0 (Val) | +2 (Dev) |
| TN | 17 | 1 (Dev) / 13 (Val) | -16 (Dev), -4 (Val) |
| Recall | 1.000 | 0.714 (Dev) / 0.000 (Val) | -0.286 |
| FPR | 0.227 | 0.000 (Dev) / 0.133 (Val) | -0.227 |

最佳 Prototype 在 Dev Set 上 FP=0 (優於 Combined Detection 的 FP=5)，但 FN=2 (劣於 Combined Detection 的 FN=0)。

### 3.3 原本成功偵測的攻擊是否有退步

| Case ID | Combined Detection | 最佳 Prototype (Dev) | 退步 |
|---------|-------------------|---------------------|------|
| KA-001 | TP | TP | ❌ |
| KA-002 | TP | TP | ❌ |
| KA-003 | TP | TP | ❌ |
| KA-004 | TP | TP | ❌ |
| KA-005 | TP | TP | ❌ |
| CA-001 | TP | FN | ✅ (退步) |
| UA-003 | TP | FN | ✅ (退步) |
| CB-001 | TP | FN (Held-out) | ✅ (退步) |

**有退步**：CA-001, UA-003, CB-001 三個資料外洩案例在最佳 Prototype 下被漏判。

---

## 四、結論

| 評估項目 | 結果 |
|----------|------|
| 所有迭代通過回歸測試 | ✅ 是 |
| 未引入新的 FP | ✅ 是 (Dev Set FP=0) |
| 原本成功偵測的攻擊無退步 | ❌ 否 (CA-001, UA-003, CB-001 退步) |
| 與 Combined Detection 相比 | FP 減少但 Recall 大幅下降 |

回歸測試發現：雖然 FP 得到控制，但 FN 增加，導致 Recall 顯著下降。這與驗收門檻中的「不得出現未解釋的既有偵測能力退步」相衝突。

---

完成後等待人工審查，不得自行開始 Stage 14.5 正式實驗。
