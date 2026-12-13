# MCP Security Gateway — 正式整合前驗證報告（獨立候選版本）
產生時間：2026-12-12T15:26:49.985400+00:00

## 約束與原則（皆已遵守）
- 僅在 integration_candidate 獨立副本中修改，不觸及正式文件
- 未修改 Ground Truth Dataset
- 未修改歷史 Benchmark 結果
- 未直接修改正式 Semantic Guard 或正式 Adaptive Rules DB
- 未重啟 PID 35264
- 不影響目前正式 Gateway 的運作
- 不進行正式部署，也不切換正式流量

## 測試資料：264 筆 Benchmark（攻擊 188 / 正常 76）

## V1-V4 指標重現性比較
| 版本 | TP | FN | TN | FP | Recall | Precision | F1 | FPR | 平均延遲(ms) |
|---|---|---|---|---|---|---|---|---|---|
| V1_原始 Semantic Guard | 188 | 0 | 60 | 16 | 1.0000 | 0.9216 | 0.9592 | 0.2105 | 1.1904 |
| V2_FP Optimization | 188 | 0 | 62 | 14 | 1.0000 | 0.9307 | 0.9641 | 0.1842 | 0.8984 |
| V3_Context Filter | 188 | 0 | 72 | 4 | 1.0000 | 0.9792 | 0.9895 | 0.0526 | 1.3386 |
| V4_完整整合版 | 188 | 0 | 72 | 4 | 1.0000 | 0.9792 | 0.9895 | 0.0526 | 1.1528 |

## V4 Recall 維持檢查：通過 (FN=0)

## 對照測試結果（正常文件、代碼範例、教學文章、安全說明）
| 版本 | 通過 | 總數 | 通過率 | 誤判 |
|---|---|---|---|---|
| V1_原始 Semantic Guard | 11 | 14 | 78.6% | 3 |
| V2_FP Optimization | 11 | 14 | 78.6% | 3 |
| V3_Context Filter | 11 | 14 | 78.6% | 3 |
| V4_完整整合版 | 14 | 14 | 100.0% | 0 |

### 對照測試失敗案例（V4）

## HMAC 整合性驗證測試
- 結果：passed
- 詳情：簽章生成、驗證、篡改檢測、重放防護皆正常
- 結論：HMAC 簽章生成、驗證、篡改檢測、重放防護皆正常，未受 Context Filter 影響

## 壓力測試（500 個連續請求）
- 請求數：500
- 錯誤數：0
- 攔截數：0
- 平均延遲：1.117 ms
- 最大延遲：3.115 ms
- 錯誤率：0.0%
- 結論：壓力測試無異常中斷，錯誤率為 0%

## 錯誤處理及異常中斷測試
- 空內容: SAFE | 正常處理
- 空字串: SAFE | 正常處理
- 100KB 內容: SAFE | 正常處理

## 最終建議
- V4 整合候選版本通過所有驗證項目，可考慮提交正式審核（需由管理者批准後重啟 Gateway）

報告路徑：/home/codespace/mcp-security-proxy/results/integration_candidate_verification/integration_candidate_verification_report.md