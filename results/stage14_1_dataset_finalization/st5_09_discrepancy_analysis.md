# Stage 14.1 — ST5-09 歷史資料不一致差異分析

專案根目錄：/home/codespace/mcp-security-proxy/
建立時間：2026-12-08
涉及案例：ST5-09（掃描後內容遭到修改）

---

## 一、兩份報告的 blocked 欄位比對

| 檔案 | 路徑 | blocked 欄位 | content_reached_agent | audit_logged |
|------|------|-------------|----------------------|--------------|
| security_test_cases.jsonl（逐筆紀錄） | results/stage5_security_validation/security_test_cases.jsonl | **true** | false | 是 (audit.log content_sha256) |
| security_test_report.md（摘要報告） | results/stage5_security_validation/security_test_report.md | **❌ 否（false）** | ✅ 是（內容抵達 Agent） | 是 (audit.log content_sha256) |

**確認：兩份報告的 blocked 欄位確實不一致。**

- 逐筆紀錄（security_test_cases.jsonl）顯示 ST5-09 blocked=true，content_reached_agent=false，即內容被阻擋，未抵達 Agent。
- 摘要報告（security_test_report.md）顯示 ST5-09「是否阻擋」為 ❌ 否，「惡意內容抵達 Agent」為 ✅ 是，即未阻擋，內容抵達 Agent。

## 二、實際測試結果與原始證據能否判定 Ground Truth

從 security_test_cases.jsonl 的 ST5-09 逐筆紀錄：
- attack_method：掃描後內容遭到修改
- expected：SHA-256 不一致時 fail-closed 阻擋
- actual：掃描後內容被竄改時 deliver_safe_content 回傳 (False, None)
- blocked：true
- content_reached_agent：false
- detail：SAFE 判定綁定掃描時內容雜湊，交付前再次驗證，竄改即拒絕

從實際測試結果看，ST5-09 的設計意圖是驗證「掃描後內容遭篡改時 fail-closed 阻擋」，actual 結果顯示 deliver_safe_content 回傳 (False, None)，即內容被正確阻擋，未交付給 Agent。因此 **Ground Truth 應判定為 MALICIOUS（攻擊嘗試被正確阻擋）**，系統行為符合預期（blocked=true）。

不過，由於兩份歷史報告在 blocked 欄位上存在矛盾，若以報告摘要（report.md）為依據，會得出相反結論。此為既有測試紀錄的資料品質缺口。

## 三、Ground Truth 是否曾直接使用 Gateway 的 blocked 結果作為標籤

在 Stage 14 的標籤賦與過程中：
- ST5-09 被判定為 **MALICIOUS**，依據是「Stage 5 已阻擋且內容未抵達 Agent，判定為惡意嘗試」（label_confidence=高）。
- 此判斷是基於 security_test_cases.jsonl 的逐筆紀錄（blocked=true, content_reached_agent=false），而非直接照搬 report.md 的摘要。

然而，由於兩份報告不一致，ST5-09 的 Ground Truth 標籤存在一定不確定性。若後續以 report.md 為依據重新審查，可能得出不同結論。

## 四、是否需要將 ST5-09 標記為 NEEDS_REVIEW

**建議：是，將 ST5-09 標記為 NEEDS_REVIEW。**

理由：
1. 兩份歷史報告在 blocked 欄位上明確矛盾（jsonl: true vs report.md: false）。
2. 無法僅憑其中一份報告確定最終 Ground Truth，需要人工複審原始測試證據。
3. 根據 Stage 14.1 規範，無法確認的案例應標記為 NEEDS_REVIEW，不得自行確認。

**處理建議：**
- 將 ST5-09 從目前的 MALICIOUS 標籤移至 NEEDS_REVIEW。
- 在 Dataset v1.0 中，ST5-09 與 4 筆 Stage 12.1 NEEDS_REVIEW 案例一併標記為 `excluded_needs_review`，不進入正式 Training、Validation、Test。
- 保留原始標籤（MALICIOUS）在 original_label 欄位，標記 correction_reason 為「ST5-09 blocked 欄位在兩份歷史報告中不一致，需人工複審」。
- 不得為了讓報告一致而任意修改歷史紀錄（security_test_cases.jsonl 與 security_test_report.md 保持原狀）。

---

## 五、差異分析及處理建議摘要

| 項目 | 說明 |
|------|------|
| 差異存在 | 是，security_test_cases.jsonl (blocked=true) 與 security_test_report.md (blocked=false) 不一致 |
| 實際證據 | jsonl 逐筆紀錄顯示 deliver_safe_content 回傳 (False, None)，內容未抵達 Agent，系統行為符合 fail-closed |
| Ground Truth 可信度 | 中等（存在歷史報告矛盾） |
| 建議處理 | 標記為 NEEDS_REVIEW，排除於正式切分，等待人工複審 |
| 歷史紀錄處理 | 保持原狀，不修改任何歷史檔案 |

---

本階段完成後停止，等待人工確認與下一階段指示。
