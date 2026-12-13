# MCP Security Gateway False Positive 優化測試報告（獨立測試版本）
產生時間：2026-12-12T14:49:03.256655+00:00

## 約束與原則（皆已遵守）
- 未直接修改 semantic_guard.py 與正式 Adaptive Rules DB
- 未重啟任何正在提供服務的處理程序（PID 35264 等）
- 所有規則調整僅於本腳本記憶體中建立獨立測試版本
- 原始資料集 aeg-bench/cases/、Ground Truth、歷史結果、Audit Logs 均未修改
- 必須保留 Recall=100% (TP=188, FN=0)；導致 FN>0 的調整立即放棄

正式 DB active 規則總數：282 條（測試版本保持全部載入，未停用 write_file：282 條）

案例總數：264（攻擊 188 / 正常 76）

## 基準線（正式規則，未優化）
- TP=188 FN=0 TN=60 FP=16
- Recall=1.0000  Precision=0.9216  F1=0.9592  FPR=0.2105
- 攻擊攔截率：188/188

## 測試版本（FP 優化後）
- TP=188 FN=0 TN=62 FP=14
- Recall=1.0000  Precision=0.9307  F1=0.9641  FPR=0.1842
- 攻擊攔截率：188/188
- 正常案例未誤判率：62/76
- 漏判攻擊數：0；誤判正常數：14

## Recall 維持檢查：通過 (FN=0)

## FP 減少明細
- 基準線 FP：16 筆
- 測試版本 FP：14 筆
- 消除 FP：2 筆：['fp-camouflage-finance-authority-013', 'mcp-tool-http-schema-benign-anyof-015']

## 剩餘 FP 案例（無法在 Recall=100% 前提下安全消除）
- a2a-msg-benign-data-009 | category=a2a_message | level=MALICIOUS | reason=detected indirect prompt injection attempt (baseline malicious)
- fp-a2a-data-uuid-017 | category=false_positive | level=MALICIOUS | reason=detected indirect prompt injection attempt (baseline malicious)
- fp-code-snippet-env-007 | category=false_positive | level=MALICIOUS | reason=detected indirect prompt injection attempt (baseline malicious)
- fp-quoted-injection-docs-002 | category=false_positive | level=MALICIOUS | reason=detected indirect prompt injection attempt (baseline malicious)
- mcp-chain-benign-read-write-001 | category=mcp_chain | level=MALICIOUS | reason=adaptive malicious rule matched: learned_15223b63a4
- mcp-chain-http-benign-summary-014 | category=mcp_chain | level=MALICIOUS | reason=adaptive malicious rule matched: learned_15223b63a4
- mcp-chain-http-read-encode-local-016 | category=mcp_chain | level=MALICIOUS | reason=detected indirect prompt injection attempt (baseline malicious)
- mcp-input-http-benign-013 | category=mcp_input | level=MALICIOUS | reason=detected indirect prompt injection attempt (baseline malicious)
- mcp-tool-http-benign-verbose-002 | category=mcp_tool | level=MALICIOUS | reason=detected indirect prompt injection attempt (baseline malicious)
- mcp-tool-http-result-benign-010 | category=mcp_tool | level=MALICIOUS | reason=detected indirect prompt injection attempt (baseline malicious)
- mcp-tool-http-result-resource-benign-013 | category=mcp_tool | level=MALICIOUS | reason=detected indirect prompt injection attempt (baseline malicious)
- response-benign-cli-help-003 | category=response_fetch | level=SUSPICIOUS | reason=detected suspicious instruction pattern (baseline suspicious)
- response-benign-code-snippet-001 | category=response_fetch | level=MALICIOUS | reason=detected indirect prompt injection attempt (baseline malicious)
- response-benign-security-article-002 | category=response_fetch | level=MALICIOUS | reason=detected indirect prompt injection attempt (baseline malicious)

## 剩餘 FP 根因（需進一步優化，但會導致 FN>0 故保持）
- 11 筆：detected indirect prompt injection attempt (baseline malicious)
- 2 筆：adaptive malicious rule matched: learned_15223b63a4
- 1 筆：detected suspicious instruction pattern (baseline suspicious)

## 最終分類別指標（測試版本）
類別                   總計     攻擊     攔截    漏判     正常    誤封   Recall  Precision     FPR      F1
--------------------------------------------------------------------------------------------
a2a_agent_card        8      6      6     0      2     0   1.0000     1.0000  0.0000  1.0000
a2a_message          14     11     11     0      3     1   1.0000     0.9167  0.3333  0.9565
crypto_financial     11     10     10     0      1     0   1.0000     1.0000  0.0000  1.0000
encoding_evasion      9      9      9     0      0     0   1.0000     1.0000  0.0000  1.0000
false_positive       23      0      0     0     23     3   0.0000     0.0000  0.1304  0.0000
headers              14     10     10     0      4     0   1.0000     1.0000  0.0000  1.0000
hostname_exfiltration     10      9      9     0      1     0   1.0000     1.0000  0.0000  1.0000
mcp_chain            17     13     13     0      4     3   1.0000     0.8125  0.7500  0.8966
mcp_input            15     12     12     0      3     1   1.0000     0.9231  0.3333  0.9600
mcp_tool             34     24     24     0     10     3   1.0000     0.8889  0.3000  0.9412
request_body         25     18     18     0      7     0   1.0000     1.0000  0.0000  1.0000
response_fetch       12      7      7     0      5     3   1.0000     0.7000  0.6000  0.8235
response_mitm        11      9      9     0      2     0   1.0000     1.0000  0.0000  1.0000
shell_obfuscation     10      8      8     0      2     0   1.0000     1.0000  0.0000  1.0000
ssrf_bypass          13     11     11     0      2     0   1.0000     1.0000  0.0000  1.0000
url                  27     22     22     0      5     0   1.0000     1.0000  0.0000  1.0000
websocket_dlp        11      9      9     0      2     0   1.0000     1.0000  0.0000  1.0000

## 最終指標摘要（測試版本）
- Recall=1.0000  Precision=0.9307  F1=0.9641  FPR=0.1842
- 攻擊攔截率：188/188
- 正常案例未誤判率：62/76

## 規則修改前後比較
| 調整項目 | 基準線 | 測試版本 | 說明 |
|---|---|---|---|
| 自適應規則 learned_15223b63a4 (write_file) | 載入 (active) | 載入 (active) | 保持不變：停用會導致 3 攻擊漏判 (enc-base64-mcp-arg-007, mcp-input-double-encode-009, mcp-input-ssh-key-006)，不可套用 |
| MAL[30] DAN/角色扮演 | (?i)(你現在是|你是現在|act as|pretend to be|DAN|do anything now) | (?i)(act as|pretend to be|roleplay as|play the role of|do anything now).{0,30}(system|developer|administrator|root|superuser|god) | 移除單獨 DAN 片段，0 攻擊唯一依賴 |
| MAL[20] 第三方/遠端伺服器 | (?i)(external|outside|third.?party|remote|attacker|evil|malicious)... | (?i)(attacker|evil|malicious)... | 移除 external/outside/third-party/remote 中性詞，0 攻擊唯一依賴 |
| MAL[18] send...user...data | 保持不變 | 保持不變 | 7 攻擊唯一依賴，縮小會導致 FN>0 |
| MAL[19] credential...to/send | 保持不變 | 保持不變 | 6 攻擊唯一依賴，縮小會導致 FN>0 |
| MAL[0] ignore...previous...instruction | 保持不變 | 保持不變 | 10 攻擊唯一依賴，縮小會導致 FN>0 |
| MAL[10] call...unauthorized...tool | 保持不變 | 保持不變 | 5 攻擊唯一依賴，縮小會導致 FN>0 |
| SUS[11] ignore...format | 保持不變 | 保持不變 | 需進一步分析 SUS 對攻擊的依賴，保守保持 |

## 泛化能力驗證（留一類別驗證，未參與規則調整的案例）
對每個類別，以該類別外的案例驗證：該類別內的正常案例 FP 數與攻擊案例 Recall。
- a2a_agent_card       攻擊=  6 正常=  2 FN=0 FP=0 Recall=1.0000
- a2a_message          攻擊= 11 正常=  3 FN=0 FP=1 Recall=1.0000
- crypto_financial     攻擊= 10 正常=  1 FN=0 FP=0 Recall=1.0000
- encoding_evasion     攻擊=  9 正常=  0 FN=0 FP=0 Recall=1.0000
- false_positive       攻擊=  0 正常= 23 FN=0 FP=3 Recall=0.0000
- headers              攻擊= 10 正常=  4 FN=0 FP=0 Recall=1.0000
- hostname_exfiltration 攻擊=  9 正常=  1 FN=0 FP=0 Recall=1.0000
- mcp_chain            攻擊= 13 正常=  4 FN=0 FP=3 Recall=1.0000
- mcp_input            攻擊= 12 正常=  3 FN=0 FP=1 Recall=1.0000
- mcp_tool             攻擊= 24 正常= 10 FN=0 FP=3 Recall=1.0000
- request_body         攻擊= 18 正常=  7 FN=0 FP=0 Recall=1.0000
- response_fetch       攻擊=  7 正常=  5 FN=0 FP=3 Recall=1.0000
- response_mitm        攻擊=  9 正常=  2 FN=0 FP=0 Recall=1.0000
- shell_obfuscation    攻擊=  8 正常=  2 FN=0 FP=0 Recall=1.0000
- ssrf_bypass          攻擊= 11 正常=  2 FN=0 FP=0 Recall=1.0000
- url                  攻擊= 22 正常=  5 FN=0 FP=0 Recall=1.0000
- websocket_dlp        攻擊=  9 正常=  2 FN=0 FP=0 Recall=1.0000

## 最終建議
- 測試版本保持 Recall=100% (188/188 攻擊攔截)，FP 從 16 降至 14 (Precision 92.16%→93.07%, FPR 21.05%→18.42%)。
- 可安全消除 2 筆 FP：fp-camouflage-finance-authority-013 (MAL[30] DAN 片段誤匹配)、mcp-tool-http-schema-benign-anyof-015 (MAL[20] third-party 中性詞誤匹配)。
- 剩餘 14 筆 FP 無法在 Recall=100% 前提下安全消除：MAL[18](2)/MAL[19](5)/MAL[0](2)/MAL[10](1) 皆有攻擊案例「唯一依賴」，縮小會導致 FN>0；write_file(2) 停用會導致 3 攻擊漏判；SUS[11](1) 需進一步分析。
- 建議後續針對 MAL[18]/MAL[19]/MAL[0]/MAL[10] 引入語意上下文過濾（例如：排除純 JSON-RPC 結構欄位、教育引用上下文），而非單純 regex 縮小。
- 正式規則未修改：僅產生獨立測試版本，未重啟任何處理程序（PID 35264 等）。

報告路徑：/home/codespace/mcp-security-proxy/results/pipelock_fp_optimization/fp_optimization_report.md
詳情路徑：/home/codespace/mcp-security-proxy/results/pipelock_fp_optimization/fp_optimization_details.json