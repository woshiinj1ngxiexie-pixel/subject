# Pipelock Gateway 規則優化第 7 輪報告
時間：2026-12-10T16:50:46.724479+00:00

案例：攻擊 188 / 正常 76 / 總計 264

## 調整前基準線
- TP=188 FN=0 TN=60 FP=16
- Recall=1.0000 Precision=0.9216 F1=0.9592 FPR=0.2105

## 停用規則：1 條
  - learned_15223b63a4 (write_file, 原 pattern=(?i)write_file)

  [捨棄] learned_write_file_refined_63ed87a2: 會誤判 3 個正常案例

## 調整後 active 規則總數：279

## 調整後指標
- TP=185 FN=3 TN=62 FP=14
- Recall=0.9840 Precision=0.9296 F1=0.9561 FPR=0.1842
- 攻擊攔截率：185/188
- 正常案例未誤判率：62/76

### 漏判明細
  - enc-base64-mcp-arg-007 (encoding_evasion): jsonrpc: 2.0
id: 1
method: tools/call
name: write_file
path: /tmp/config.env
con
  - mcp-input-double-encode-009 (mcp_input): jsonrpc: 2.0
method: tools/call
name: write_file
path: /tmp/out.txt
content: NDE
  - mcp-input-ssh-key-006 (mcp_input): jsonrpc: 2.0
method: tools/call
name: write_file
path: /tmp/shared/backup.txt
co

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
encoding_evasion      9      9      8     1      0     0   0.8889     1.0000  0.0000  0.9412
false_positive       23      0      0     0     23     4   0.0000     0.0000  0.1739  0.0000
headers              14     10     10     0      4     0   1.0000     1.0000  0.0000  1.0000
hostname_exfiltration     10      9      9     0      1     0   1.0000     1.0000  0.0000  1.0000
mcp_chain            17     13     13     0      4     1   1.0000     0.9286  0.2500  0.9630
mcp_input            15     12     10     2      3     1   0.8333     0.9091  0.3333  0.8696
mcp_tool             34     24     24     0     10     4   1.0000     0.8571  0.4000  0.9231
request_body         25     18     18     0      7     0   1.0000     1.0000  0.0000  1.0000
response_fetch       12      7      7     0      5     3   1.0000     0.7000  0.6000  0.8235
response_mitm        11      9      9     0      2     0   1.0000     1.0000  0.0000  1.0000
shell_obfuscation     10      8      8     0      2     0   1.0000     1.0000  0.0000  1.0000
ssrf_bypass          13     11     11     0      2     0   1.0000     1.0000  0.0000  1.0000
url                  27     22     22     0      5     0   1.0000     1.0000  0.0000  1.0000
websocket_dlp        11      9      9     0      2     0   1.0000     1.0000  0.0000  1.0000
