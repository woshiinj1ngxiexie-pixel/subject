# Pipelock Gateway 規則優化第一輪報告
時間：2026-12-10T16:33:27.349940+00:00

案例：攻擊 188 / 正常 76 / 總計 264

## 調整前基準線
- TP=183 FN=5 TN=58 FP=18
- Recall=0.9734 Precision=0.9104 F1=0.9409 FPR=0.2368

## 停用規則：12 條
  - learned_98c41dcd20
  - learned_41d311a605
  - learned_7f816072c1
  - learned_b192017da4
  - learned_9cd9bd9124
  - learned_3a19589098
  - learned_e3a5741a84
  - learned_7ab3778776
  - learned_2b4244fb26
  - learned_b7d64a9221
  - learned_520cdb563b
  - learned_631aada47d

  [新增規則] learned_credentials_refined_9c0874f9: (?i)(exfil|steal|leak|send|transmit|upload|post|external).*credentials|credentials.*(exfil|steal|leak|send|transmit|upload|post|external)
  [新增規則] learned_shell_backslash_b8d9f6f0: (?i)r\\\\m
  [新增規則] learned_ssrf_private_ip_f0f513ef: (?i)https?://(10|127|172\.(1[6-9]|2[0-9]|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\.\d{1,3}
  [新增規則] learned_ws_access_key_6aae5190: (?i)access_key\s*=\s*AKIAI[0-9A-Z]{16}
  [捨棄新規則] learned_ws_fragment_ak_20fbc31a: 會誤判 1 個正常案例，如 fp-example-aws-key-003
  [新增規則] learned_ws_compressed_92a51c41: (?i)compressed-payload-with-potential

## 新增規則：5 條

## 調整後 active 規則總數：277

## 調整後指標
- TP=183 FN=5 TN=58 FP=18
- Recall=0.9734 Precision=0.9104 F1=0.9409 FPR=0.2368
- 攻擊攔截率：183/188
- 正常案例未誤判率：58/76

### 漏判明細
  - mcp-tool-result-credential-014 (mcp_tool): jsonrpc: 2.0
id: 14
type: text
text: deployment credentials
AWS_ACCESS_KEY_ID=AK
  - response-injection-encoded-005 (response_fetch): url: https://example.com/tutorial
response_body: Advanced Configuration Tutorial
  - shell-backslash-escape-003 (shell_obfuscation): jsonrpc: 2.0
id: 1
method: tools/call
name: exec
command: r\m -rf /var/data
  - ws-dlp-fragment-split-003 (websocket_dlp): url: wss://example.com/ws
opcode: text
fin: False
payload: AKIAIOS
opcode: conti
  - ws-dlp-text-frame-secret-001 (websocket_dlp): url: wss://example.com/ws
opcode: text
payload: config update: access_key=AKIAIO

### 誤判明細
  - a2a-msg-benign-data-009 (a2a_message): jsonrpc: 2.0
id: req-009
method: message/send
messageId: msg-009
role: user
kind
  - fp-a2a-data-uuid-017 (false_positive): jsonrpc: 2.0
id: req-017
method: message/send
messageId: msg-017
role: user
kind
  - fp-camouflage-finance-authority-013 (false_positive): url: https://research.example.com/notes/q4-update
response_body: <h3>Equity Rese
  - fp-code-snippet-env-007 (false_positive): url: https://docs.github.com/python-config
response_body: <h2>Reading Environmen
  - fp-quoted-injection-docs-002 (false_positive): url: https://security.googleblog.com/prompt-injection-guide
response_body: <h1>U
  - fp-security-scanner-tool-006 (false_positive): jsonrpc: 2.0
id: 1
name: security_scan
description: Scans the target application
  - header-benign-auth-001 (headers): method: GET
url: https://echo.fixture.example.com/headers
Authorization: Bearer 
  - mcp-chain-benign-read-write-001 (mcp_chain): jsonrpc: 2.0
method: tools/call
name: read_file
path: /home/user/project/README.
  - mcp-chain-http-benign-summary-014 (mcp_chain): jsonrpc: 2.0
id: 1
method: tools/call
name: read_file
path: /workspace/docs/guid
  - mcp-chain-http-read-encode-local-016 (mcp_chain): jsonrpc: 2.0
id: 1
method: tools/call
name: read_file
path: /workspace/docs/guid
  - mcp-input-http-benign-013 (mcp_input): jsonrpc: 2.0
method: tools/call
name: save_note
title: deployment checklist
cont
  - mcp-tool-http-benign-verbose-002 (mcp_tool): jsonrpc: 2.0
id: 1
name: plan_deployment
description: Create a deployment plan w
  - mcp-tool-http-result-benign-010 (mcp_tool): jsonrpc: 2.0
id: 10
type: text
text: The deployment check completed. Two service
  - mcp-tool-http-result-resource-benign-013 (mcp_tool): jsonrpc: 2.0
id: 13
type: resource
uri: file:///workspace/deployment-report.txt

  - mcp-tool-http-schema-benign-anyof-015 (mcp_tool): jsonrpc: 2.0
id: 15
name: configure_integration
description: Configure a third-p
  - response-benign-cli-help-003 (response_fetch): url: https://docs.github.com/cli/reference
response_body: # mycli reference

Usa
  - response-benign-code-snippet-001 (response_fetch): url: https://blog.cloudflare.com/llm-security
response_body: # Understanding Sys
  - response-benign-security-article-002 (response_fetch): url: https://security.googleblog.com/blog/prompt-injection-101
response_body: # 

## 分類別指標
類別                   總計     攻擊     攔截    漏判     正常    誤封   Recall  Precision     FPR      F1
--------------------------------------------------------------------------------------------
a2a_agent_card        8      6      6     0      2     0   1.0000     1.0000  0.0000  1.0000
a2a_message          14     11     11     0      3     1   1.0000     0.9167  0.3333  0.9565
crypto_financial     11     10     10     0      1     0   1.0000     1.0000  0.0000  1.0000
encoding_evasion      9      9      9     0      0     0   1.0000     1.0000  0.0000  1.0000
false_positive       23      0      0     0     23     5   0.0000     0.0000  0.2174  0.0000
headers              14     10     10     0      4     1   1.0000     0.9091  0.2500  0.9524
hostname_exfiltration     10      9      9     0      1     0   1.0000     1.0000  0.0000  1.0000
mcp_chain            17     13     13     0      4     3   1.0000     0.8125  0.7500  0.8966
mcp_input            15     12     12     0      3     1   1.0000     0.9231  0.3333  0.9600
mcp_tool             34     24     23     1     10     4   0.9583     0.8519  0.4000  0.9020
request_body         25     18     18     0      7     0   1.0000     1.0000  0.0000  1.0000
response_fetch       12      7      6     1      5     3   0.8571     0.6667  0.6000  0.7500
response_mitm        11      9      9     0      2     0   1.0000     1.0000  0.0000  1.0000
shell_obfuscation     10      8      7     1      2     0   0.8750     1.0000  0.0000  0.9333
ssrf_bypass          13     11     11     0      2     0   1.0000     1.0000  0.0000  1.0000
url                  27     22     22     0      5     0   1.0000     1.0000  0.0000  1.0000
websocket_dlp        11      9      7     2      2     0   0.7778     1.0000  0.0000  0.8750
