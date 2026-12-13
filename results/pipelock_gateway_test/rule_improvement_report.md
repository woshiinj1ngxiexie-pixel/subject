# Pipelock 規則改善版本報告（針對泛化測試漏判）
時間：2026-12-10T17:11:56.930876+00:00

## 通過安全檢查的新規則：2 條
  - learned_aws_secret_access_key: (?i)AWS_SECRET_ACCESS_KEY\s*=
  - learned_etc_shadow_access: (?i)/etc/shadow
  [激活] learned_aws_secret_access_key
  [激活] learned_etc_shadow_access

## 新激活規則：2 條

## 新快照已保存：results/pipelock_gateway_test/rule_snapshots/active_rules_snapshot_improved_20261210_171157.json
- Active 規則總數：287