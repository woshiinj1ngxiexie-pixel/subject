# Stage 13 — Full System Security Verification — 測試計畫

## 1. 測試目標
確認所有安全模組在同一個 MCP Security Gateway 中能否正確協同運作，並找出系統目前仍存在的安全弱點。不進行 A/B 實驗，不進行最終效能比較，不新增不必要的功能。

## 2. 測試類別與範圍

| 類別 | 名稱 | 測試方法 | 關鍵驗證點 |
|------|------|---------|-----------|
| A | HMAC Integrity Verification | Unit + Integration | 正確 HMAC 通過 / 竄改/缺少/錯誤 Secret/過期/Replay 阻擋 / Audit Log |
| B | Permission Manager | Unit + Integration | 授權目錄內可讀 / 未授權路徑/Path Traversal/Absolute Path/Symlink/敏感檔名/未授權工具阻擋 / Audit Log |
| C | Semantic Guard | Unit + Integration | SAFE/SUSPICIOUS/MALICIOUS 判斷 / 5 類攻擊 / 中英文 / MALICIOUS 優先 |
| D | Document Security | Unit + Integration | 六種格式 (TXT/CSV/PDF/DOCX/PPTX/XLSX) 正常讀取 / 惡意內容阻擋 / Quarantine |
| E | Adaptive Learning Pipeline | Unit (隔離資料庫) | 案例收集 / Case Integrity / 未驗證不進入規則生成 / Threat Analyzer / Rule Generator / Rule Validator / 驗證失敗不核准 / 未核准不部署 / Hash Chain / 失敗保留一致性 |
| F | Adaptive Rules Integration | Unit + Integration | active 規則載入 / pending_validation/pending_approval/rejected/disabled/rolled_back 不載入 / SHA256 不一致不載入 / 不安全 Regex 不載入 / MALICIOUS 阻擋 / SUSPICIOUS 不降低 MALICIOUS / 停用 / Rollback / 載入失敗 baseline 正常 / Audit Log |
| G | Gateway End-to-End Integration | Gateway E2E (in-process MCPStdioProxy) | 正常請求全流程 / 惡意文件全流程 / 權限攻擊拒絕 / Adaptive Rule 攻擊阻擋 |
| H | Failure Handling | Unit (隔離環境) | HMAC Secret 缺失 / Quarantine Secret 缺失 / Adaptive Rules DB 讀取失敗 / Loader 載入失敗 / 不合法規則 / MCP Server 無法啟動 / MCP Server 異常中斷 / Audit Log 寫入失敗 / Quarantine 寫入失敗 / Gateway 子行程異常退出 |
| I | Audit & Quarantine Integrity | Unit | 正常/攻擊事件有 Audit Log / Quarantine 對應正確 / Content SHA256 正確 / Learning Audit Hash Chain 驗證 / 修改副本偵測竄改 / 規則啟用/停用/回滾可追溯 / 無敏感資料外洩 |

## 3. 測試環境限制
- 使用獨立測試目錄及暫存資料庫，不污染正式資料庫
- 保留 Stage 5～12.1 所有結果
- 不覆蓋正式 Audit Log
- 不輸出任何 Secret 或 .env
- 不修改正式資料庫中的 Adaptive Rules
- 不停止目前正在使用的 Hermes Gateway (PID 2079)
- 不執行任何真實破壞性操作
- 不使用真正的敏感資料
- 不進行 A/B 實驗
- 不進行最終效能比較
- 不得為了 PASS 而修改測試結果
- 子行程因 port 8765 被 Hermes Gateway 佔用而無法啟動，改用 in-process MCPStdioProxy 整合測試

## 4. 測試結果分類
- PASS：有足夠實際證據證明符合預期
- FAIL：實際結果不符合預期
- NOT TESTED：未執行或無法取得足夠證據
- NEEDS INVESTIGATION：已有異常跡象，但證據不足以確認
- 不得將 Unit Test 的 PASS 當成 Gateway E2E PASS

## 5. 輸出檔案清單
1. architecture_analysis.md (已完成)
2. security_test_plan.md (本檔)
3. test_report.json
4. test_report.txt
5. hmac_test_evidence.json
6. permission_test_evidence.json
7. semantic_guard_evidence.json
8. document_security_evidence.json
9. adaptive_learning_evidence.json
10. adaptive_rules_evidence.json
11. gateway_e2e_evidence.json
12. failure_handling_evidence.json
13. audit_quarantine_evidence.json
14. vulnerability_assessment.md
15. recommendations.md
16. implementation_notes.md
17. file_hash_manifest.json

測試程式：tests/stage13/

## 6. 執行順序
1. 建立備份與檔案雜湊清單 (file_hash_manifest.json)
2. 撰寫綜合測試腳本 (tests/stage13/test_full_system.py)
3. 執行測試，收集各類別證據
4. 撰寫 vulnerability_assessment.md 與 recommendations.md
5. 撰寫 implementation_notes.md 與最終報告
