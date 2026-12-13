# Stage 14.4.2 — 已知限制報告 (known_limitations.md)

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
來源：results/stage14_4_2_prototype_refinement/final_report.json

---

## 一、Prototype 已知限制

| 限制 | 說明 | 影響 |
|------|------|------|
| 特徵提取成功率 46.2% | 僅 6/13 筆案例提取到非空特徵；KA-002、BA-001、SA-001、SA-002、NT-001、SA-003、SA-004、SA-005 未提取到特徵 | 部分攻擊案例（如 KA-002 權限提升中文）未被提取特徵，需擴充語意規則 |
| 僅 2 條候選規則 | cluster_2 (CA-001 + UA-003) 生成 1 條資料外洩規則；cluster_1 (KA-001 + KA-003) 生成 1 條指令覆蓋規則；KA-002 權限提升類別為 pending_pattern，未產生規則 | 僅涵蓋資料外洩與指令覆蓋攻擊類別，未涵蓋權限提升、未授權工具呼叫等其他類別 |
| Recall 0.42 | 7/12 惡意案例未被任何規則匹配（僅 KA-002 完全未被任何規則命中；其餘 FN 為跨規則計算） | 單一規則覆蓋面有限，需多類別規則 |
| 跨語言覆蓋有限 | 英文 CA-001/UA-003 與中文 CB-001 特徵重疊，但中文關鍵字覆蓋面較英文少 | 中文攻擊案例的特徵提取可能較弱 |
| 無 LLM-assisted 分析 | Prototype 採 Rule-based + Clustering，未引入 LLM | 對極度隱蔽或變體攻擊的偵測能力受限 |
| 尚未與正式 Gateway 整合 | Prototype 與正式 threat_analyzer.py、rule_generator.py 隔離 | 需介面適配器才能與正式管線串接 |

---

## 二、不得宣稱已完成的事項

| 項目 | 說明 |
|------|------|
| 正式 Threat Analyzer 已重構 | 僅完成 Prototype，正式 threat_analyzer.py 未修改 |
| 正式 Gateway 已整合新規則 | Prototype 規則未載入正式 Gateway，Adaptive Rules DB 未修改 |
| Closed-loop Learning 已正式驗證 | 僅在 Prototype 隔離環境驗證，未與正式管線端對端測試 |
| 規則已自動核准啟用 | 所有候選規則 status = pending_validation，須人工核准 |

---

## 三、改進建議

1. **擴充語意意圖與行為規則**，涵蓋更多攻擊類別（指令覆蓋、權限提升等）。
2. **增加中文攻擊案例的特徵關鍵字**，提升跨語言覆蓋。
3. **擴充 benign 與 boundary 測試案例**，使 FP 率具有統計意義（目前僅 6 筆 benign）。
4. **考慮在隱私與安全評估後，有條件地引入 LLM-assisted 分析**作為擴充。
5. **開發 Prototype 與正式模組的介面適配器**，準備 Stage 14.5 整合測試。

---

本階段僅完成 Prototype，不修改任何正式模組。
