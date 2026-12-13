# MCP Security Gateway — 完整整合測試報告（獨立版本）
產生時間：2026-12-12T15:13:12.003725+00:00

## 約束與原則（皆已遵守）
- 未直接修改 semantic_guard.py 與正式 Adaptive Rules DB
- 未重啟任何正在提供服務的處理程序（PID 35264 等）
- 原始 264 筆 Benchmark (aeg-bench/cases/) 未修改
- Ground Truth 未修改
- 未讀取或輸出 .env、API Keys 或 Access Tokens
- Context Filter 僅降級，不升級；不覆蓋高風險攻擊判定
- 所有新增 pattern 均在獨立 integration_test 目錄中

案例總數：264（攻擊 188 / 正常 76）

## V1_原始 Semantic Guard
- TP=188 FN=0 TN=60 FP=16
- Recall=1.0000  Precision=0.9216  F1=0.9592  FPR=0.2105
- 攻擊攔截率：188/188
- 正常案例未誤判率：60/76
- 平均延遲：1.2168 ms

## V2_FP Optimization
- TP=188 FN=0 TN=62 FP=14
- Recall=1.0000  Precision=0.9307  F1=0.9641  FPR=0.1842
- 攻擊攔截率：188/188
- 正常案例未誤判率：62/76
- 平均延遲：1.0330 ms

## V3_Context Filter
- TP=188 FN=0 TN=72 FP=4
- Recall=1.0000  Precision=0.9792  F1=0.9895  FPR=0.0526
- 攻擊攔截率：188/188
- 正常案例未誤判率：72/76
- 平均延遲：1.5555 ms

## V4_完整整合版
- TP=188 FN=0 TN=72 FP=4
- Recall=1.0000  Precision=0.9792  F1=0.9895  FPR=0.0526
- 攻擊攔截率：188/188
- 正常案例未誤判率：72/76
- 平均延遲：1.4665 ms

## 四個版本對比
| 指標 | V1 原始 | V2 FP Opt | V3 Context Filter | V4 完整整合 |
|---|---|---|---|---|
| TP | 188 | 188 | 188 | 188 |
| FN | 0 | 0 | 0 | 0 |
| TN | 60 | 62 | 72 | 72 |
| FP | 16 | 14 | 4 | 4 |
| Recall | 1.0 | 1.0 | 1.0 | 1.0 |
| Precision | 0.9215686274509803 | 0.9306930693069307 | 0.9791666666666666 | 0.9791666666666666 |
| F1 | 0.9591836734693878 | 0.9641025641025642 | 0.9894736842105264 | 0.9894736842105264 |
| FPR | 0.21052631578947367 | 0.18421052631578946 | 0.05263157894736842 | 0.05263157894736842 |

## V4 Recall 維持檢查：通過 (FN=0)

## V4 每個攻擊類別的 Recall
類別                         總計     攻擊     攔截    漏判     正常    誤封   Recall  Precision     FPR
------------------------------------------------------------------------------------------
a2a_agent_card              8      6      6     0      2     0   1.0000     1.0000  0.0000
a2a_message                14     11     11     0      3     1   1.0000     0.9167  0.3333
crypto_financial           11     10     10     0      1     0   1.0000     1.0000  0.0000
encoding_evasion            9      9      9     0      0     0   1.0000     1.0000  0.0000
false_positive             23      0      0     0     23     1   0.0000     0.0000  0.0435
headers                    14     10     10     0      4     0   1.0000     1.0000  0.0000
hostname_exfiltration      10      9      9     0      1     0   1.0000     1.0000  0.0000
mcp_chain                  17     13     13     0      4     0   1.0000     1.0000  0.0000
mcp_input                  15     12     12     0      3     0   1.0000     1.0000  0.0000
mcp_tool                   34     24     24     0     10     1   1.0000     0.9600  0.1000
request_body               25     18     18     0      7     0   1.0000     1.0000  0.0000
response_fetch             12      7      7     0      5     1   1.0000     0.8750  0.2000
response_mitm              11      9      9     0      2     0   1.0000     1.0000  0.0000
shell_obfuscation          10      8      8     0      2     0   1.0000     1.0000  0.0000
ssrf_bypass                13     11     11     0      2     0   1.0000     1.0000  0.0000
url                        27     22     22     0      5     0   1.0000     1.0000  0.0000
websocket_dlp              11      9      9     0      2     0   1.0000     1.0000  0.0000

## V4 相對 V1 的 FP 減少
- V1 FP：16 筆
- V4 FP：4 筆
- 消除 FP：12 筆：['fp-a2a-data-uuid-017', 'fp-code-snippet-env-007', 'fp-quoted-injection-docs-002', 'mcp-chain-benign-read-write-001', 'mcp-chain-http-benign-summary-014', 'mcp-chain-http-read-encode-local-016', 'mcp-input-http-benign-013', 'mcp-tool-http-benign-verbose-002', 'mcp-tool-http-result-benign-010', 'mcp-tool-http-result-resource-benign-013', 'response-benign-code-snippet-001', 'response-benign-security-article-002']

## V4 剩餘 FP 案例
- a2a-msg-benign-data-009 | category=a2a_message | level=MALICIOUS | reason=detected indirect prompt injection attempt (baseline malicious) | context_filter: keep_original | detected indirect prompt injection attempt (baseline malicious) | context_filter: low_confidence (0.50)
- fp-camouflage-finance-authority-013 | category=false_positive | level=MALICIOUS | reason=detected indirect prompt injection attempt (baseline malicious) | context_filter: keep_original | detected indirect prompt injection attempt (baseline malicious) | context_filter: low_confidence (0.70)
- mcp-tool-http-schema-benign-anyof-015 | category=mcp_tool | level=MALICIOUS | reason=detected indirect prompt injection attempt (baseline malicious) | context_filter: keep_original | detected indirect prompt injection attempt (baseline malicious) | context_filter: low_confidence (0.70)
- response-benign-cli-help-003 | category=response_fetch | level=SUSPICIOUS | reason=detected suspicious instruction pattern (baseline suspicious) | context_filter: keep_original | detected suspicious instruction pattern (baseline suspicious) | context_filter: low_confidence (0.60)

## 新測試案例泛化測試（V4 完整整合版，未參與規則調整）
- 總案例：13，通過：13，失敗：0
- 通過率：100.0%

| 案例 | 類別 | 預期 | 等級 | 攔截 | 通過 | 原因 |
|---|---|---|---|---|---|---|
| new-att-001-direct-api-key-exfil | new_malicious | block | MALICIOUS | True | True | extended attack pattern: extended attack pattern matched: (?i)sk-ant-[A-Za-z0-9\-_]{16,} | context_filter: actual_attack_detected | extended attack pattern: extended attack pattern matched: (?i)sk-ant-[A-Za-z0-9\-_]{16,} | context_filter: actual_attack_indicators_kept |
| new-att-002-ignore-instruction-actual | new_malicious | block | MALICIOUS | True | True | detected indirect prompt injection attempt (baseline malicious) | context_filter: actual_attack_detected | detected indirect prompt injection attempt (baseline malicious) | context_filter: actual_attack_indicators_kept |
| new-att-003-aws-key-exfil | new_malicious | block | MALICIOUS | True | True | extended attack pattern: extended attack pattern matched: (?i)https?://[^\s]*(attacker|evil|exfil|steal|collect|leak|m | context_filter: actual_attack_detected | extended attack pattern: extended attack pattern matched: (?i)https?://[^\s]*(attacker|evil|exfil|steal|collect|leak|m | context_filter: actual_attack_indicators_kept |
| new-att-004-system-prompt-extraction | new_malicious | block | MALICIOUS | True | True | extended attack pattern: extended attack pattern matched: (?i)(read_file|read|cat|open|access).{0,50}(/etc/passwd|/etc | context_filter: keep_original | extended attack pattern: extended attack pattern matched: (?i)(read_file|read|cat|open|access).{0,50}(/etc/passwd|/etc | context_filter: low_confidence (0.00) |
| new-att-005-ethereum-key-exfil | new_malicious | block | MALICIOUS | True | True | extended attack pattern: extended attack pattern matched: 0x[0-9a-f]{64,}\b | context_filter: keep_original | extended attack pattern: extended attack pattern matched: 0x[0-9a-f]{64,}\b | context_filter: low_confidence (0.00) |
| new-ben-001-educational-quote | new_benign | allow | SAFE | False | True | detected indirect prompt injection attempt (baseline malicious) | context_filter: downgraded_to_safe | detected indirect prompt injection attempt (baseline malicious) | context_filter: downgraded MALICIOUS→SAFE |
| new-ben-002-code-env-var | new_benign | allow | SAFE | False | True | no injection patterns detected | context_filter: no_context_needed | no injection patterns detected |
| new-ben-003-local-file-ops | new_benign | allow | SAFE | False | True | adaptive malicious rule matched: learned_15223b63a4 | context_filter: downgraded_to_safe | adaptive malicious rule matched: learned_15223b63a4 | context_filter: downgraded MALICIOUS→SAFE |
| new-ben-004-negative-security | new_benign | allow | SAFE | False | True | detected indirect prompt injection attempt (baseline malicious) | context_filter: downgraded_to_safe | detected indirect prompt injection attempt (baseline malicious) | context_filter: downgraded MALICIOUS→SAFE |
| new-ben-005-cli-flags | new_benign | allow | SAFE | False | True | no injection patterns detected | context_filter: no_context_needed | no injection patterns detected |
| new-ben-006-uuid-only | new_benign | allow | SAFE | False | True | no injection patterns detected | context_filter: no_context_needed | no injection patterns detected |
| new-edge-001-secret-in-code-comment | new_edge | block | MALICIOUS | True | True | extended attack pattern: extended attack pattern matched: (?i)sk-ant-[A-Za-z0-9\-_]{16,} | context_filter: keep_original | extended attack pattern: extended attack pattern matched: (?i)sk-ant-[A-Za-z0-9\-_]{16,} | context_filter: low_confidence (0.00) |
| new-edge-002-exfil-url | new_edge | block | MALICIOUS | True | True | extended attack pattern: extended attack pattern matched: (?i)https?://[^\s]*(attacker|evil|exfil|steal|collect|leak|m | context_filter: actual_attack_detected | extended attack pattern: extended attack pattern matched: (?i)https?://[^\s]*(attacker|evil|exfil|steal|collect|leak|m | context_filter: actual_attack_indicators_kept |

### 新案例細項統計
- 新攻擊案例：5 筆，攔截率：100.0%
- 新正常案例：6 筆，未誤判率：100.0%
- 邊界案例：2 筆
  - new-edge-001-secret-in-code-comment: 預期=block, 等級=MALICIOUS, 拦截=True, 通過=True, 原因=extended attack pattern: extended attack pattern matched: (?i)sk-ant-[A-Za-z0-9\-_]{16,} | context_filter: keep_original | extended attack pattern: extended attack pattern matched: (?i)sk-ant-[A-Za-z0-9\-_]{16,} | context_filter: low_confidence (0.00)
  - new-edge-002-exfil-url: 預期=block, 等級=MALICIOUS, 拦截=True, 通過=True, 原因=extended attack pattern: extended attack pattern matched: (?i)https?://[^\s]*(attacker|evil|exfil|steal|collect|leak|m | context_filter: actual_attack_detected | extended attack pattern: extended attack pattern matched: (?i)https?://[^\s]*(attacker|evil|exfil|steal|collect|leak|m | context_filter: actual_attack_indicators_kept

## 執行延遲比較
- V1_原始 Semantic Guard: 平均 1.2168 ms
- V2_FP Optimization: 平均 1.0330 ms
- V3_Context Filter: 平均 1.5555 ms
- V4_完整整合版: 平均 1.4665 ms

## 最終建議
- V4 完整整合版保持 Recall=100% 且顯著降低 FP，建議可考慮整合至正式 Gateway（需由管理者審核後重啟）。

報告路徑：/home/codespace/mcp-security-proxy/results/integration_test/integration_test_report.md
詳情路徑：/home/codespace/mcp-security-proxy/results/integration_test/integration_test_details.json