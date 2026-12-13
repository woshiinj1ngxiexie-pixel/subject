# Pipelock 規則修正報告（AWS 規則精簡）
時間：2026-12-10T17:13:26.051219+00:00

## 停用規則：1 條
  - learned_aws_secret_access_key (過寬，誤判 AWS 文檔範例)

## 規則驗證
- gen-ws-dlp-001 匹配：True (應為 True)
- fp-example-aws-key-003 匹配：False (應為 False)

## 新規則已激活：learned_aws_secret_access_key_v2
  pattern: (?i)AWS_SECRET_ACCESS_KEY=


## 新快照已保存：results/pipelock_gateway_test/rule_snapshots/active_rules_snapshot_aws_fixed_20261210_171326.json
- Active 規則總數：287