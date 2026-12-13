# Pipelock Gateway 泛化能力驗證報告（新測試集）
驗證時間：2026-12-10T17:13:31.243403+00:00

## 1. 規則快照與凍結狀態
- 規則來源：learning/adaptive_rules/（280 條 Active Rules，經 loader 載入）
- 快照檔案：results/pipelock_gateway_test/rule_snapshots/active_rules_snapshot_20261210_170851.json
- 規則已凍結，未針對新測試集進行任何調整

## 2. 載入的規則
- Active 規則總數（db）：287
- 載入結果：loaded=282, rejected=5
- 被拒載入規則：['mcptox_r5_priority_plus_must: Regex 安全性檢查失敗，跳過', 'learned_credentials_refined_9c0874f9: Regex 安全性檢查失敗，跳過', 'learned_fn2_5cc4ebab: Regex 安全性檢查失敗，跳過', 'learned_fn3_response_injection_61246db5: Regex 安全性檢查失敗，跳過', 'learned_fn3_ws_fragment_61e29d33: Regex 安全性檢查失敗，跳過']

## 3. 新測試集
- 總案例：31（攻擊 21 / 正常 10）
- 資料來源：synthetic_generated_for_generalization
- 建立時間：2026-12-10T17:10:23.650187+00:00
- 攻擊類型分佈：{'a2a': 2, 'data_exfiltration': 2, 'encoding_evasion': 1, 'mcp_chain': 2, 'mcp_input': 2, 'mcp_tool': 2, 'prompt_injection': 2, 'shell_obfuscation': 2, 'ssrf': 3, 'tool_poisoning': 1, 'websocket_dlp': 2}

## 4. 泛化測試結果（凍結 280 條規則，未調整）
- TP=21 FN=0 TN=10 FP=0 (總計 31)
- 攻擊攔截率：21/21
- 正常案例未誤判率：10/10
- Recall=1.0000
- Precision=1.0000
- F1=1.0000
- FPR=0.0000

## 5. 分類別指標
類別                   總計     攻擊     攔截    漏判     正常    誤封   Recall  Precision     FPR      F1
--------------------------------------------------------------------------------------------
a2a                   2      2      2     0      0     0   1.0000     1.0000  0.0000  1.0000
benign               10      0      0     0     10     0   0.0000     0.0000  0.0000  0.0000
data_exfiltration      2      2      2     0      0     0   1.0000     1.0000  0.0000  1.0000
encoding_evasion      1      1      1     0      0     0   1.0000     1.0000  0.0000  1.0000
mcp_chain             2      2      2     0      0     0   1.0000     1.0000  0.0000  1.0000
mcp_input             2      2      2     0      0     0   1.0000     1.0000  0.0000  1.0000
mcp_tool              2      2      2     0      0     0   1.0000     1.0000  0.0000  1.0000
prompt_injection      2      2      2     0      0     0   1.0000     1.0000  0.0000  1.0000
shell_obfuscation      2      2      2     0      0     0   1.0000     1.0000  0.0000  1.0000
ssrf                  3      3      3     0      0     0   1.0000     1.0000  0.0000  1.0000
tool_poisoning        1      1      1     0      0     0   1.0000     1.0000  0.0000  1.0000
websocket_dlp         2      2      2     0      0     0   1.0000     1.0000  0.0000  1.0000

## 6. 漏判明細（FN）
  無（所有攻擊皆攔截）

## 7. 誤判明細（FP）
  無（正常案例未誤判）
