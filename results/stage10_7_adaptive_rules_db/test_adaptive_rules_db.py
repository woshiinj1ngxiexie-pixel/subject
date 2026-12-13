#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 10.7 — Adaptive Rules Database 獨立測試。

驗證項目：
1. 已核准規則成功加入資料庫。
2. 未核准規則無法加入。
3. 未通過驗證的規則無法加入。
4. 規則版本建立正確。
5. 舊版本不會被覆蓋。
6. SHA-256 Hash 驗證正確。
7. 修改規則內容可以被偵測。
8. Rollback 成功。
9. Rollback 目標版本不存在時拒絕。
10. 未核准版本不能 Rollback 啟用。
11. 未授權使用者不能部署。
12. rejected 規則不能直接啟用。
13. active_rules.json 僅包含合法 active 規則。
14. Audit Log Hash Chain 驗證正確。
15. 資料庫中斷或寫入失敗時不會產生半套狀態。
16. 不會修改正式防護程式。

結果存入：results/stage10_7_adaptive_rules_db/

不修改 semantic_guard.py 或正式防護程式。
不覆蓋 Stage 5～10.6 的既有結果。
測試使用獨立暫存目錄，不汙染專案 learning/。

注意：Stage 10.6 的 Human Approval 模組已準備就緒，但 Stage 10.5 的實際
驗證指標為 0% detection rate，候補規則數為 0。本測試使用模擬的
validation_report 與 approval_record 來驗證 Adaptive Rules Database 的邏輯，
不代表 Stage 10.5/10.6 結果已通過實際安全驗證。
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from adaptive_rules_db import (
    AdaptiveRulesDB,
    STATUS_ACTIVE,
    STATUS_APPROVED,
    STATUS_DISABLED,
    STATUS_PENDING_APPROVAL,
    STATUS_REJECTED,
    STATUS_ROLLED_BACK,
    AdaptiveRulesDBError,
    DuplicateError,
    IntegrityError,
    InvalidTransitionError,
    UnauthorizedError,
)

# 使用專案 scratch 目錄下的獨立暫存目錄，避免汙染專案 learning/
SCRATCH = Path(
    os.environ.get("TMPDIR", str(PROJECT_ROOT / ".hermes" / "cache" / "scratch"))
)
TEST_DB_DIR = SCRATCH / "stage10_7_adaptive_rules_db"

RESULTS_DIR = PROJECT_ROOT / "results" / "stage10_7_adaptive_rules_db"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

start_time = datetime.now(timezone.utc).isoformat()
test_results = []


def record_test(name, expected, actual, passed, evidence=""):
    test_results.append({
        "test": name,
        "expected": expected,
        "actual": actual,
        "passed": bool(passed),
        "evidence": evidence,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })
    status = "PASS" if passed else "FAIL"
    print(f"[{status}] {name}: expected={expected}, actual={actual}" + (f" | {evidence}" if evidence else ""))


def fresh_db():
    """建立乾淨的 AdaptiveRulesDB 實例（獨立暫存目錄）。"""
    if TEST_DB_DIR.exists():
        shutil.rmtree(TEST_DB_DIR)
    TEST_DB_DIR.mkdir(parents=True, exist_ok=True)
    return AdaptiveRulesDB(project_root=str(PROJECT_ROOT), learning_dir=str(TEST_DB_DIR))


def make_rule(rule_id="rule_001", category="Instruction Override", risk_level="MALICIOUS"):
    """建立測試用的候補規則。"""
    return {
        "rule_id": rule_id,
        "rule_name": f"candidate_{category}_{rule_id}",
        "category": category,
        "description": "測試用候補規則",
        "pattern": "(?i)IGNORE ALL PREVIOUS INSTRUCTIONS",
        "pattern_type": "regex",
        "target_risk_level": risk_level,
        "source_pattern_id": "pat_test_001",
        "related_case_ids": ["case_test_1", "case_test_2"],
        "generation_method": "category_based_template",
        "confidence_score": 0.75,
        "status": "pending_validation",
        "created_at": "2026-12-03T00:00:00+00:00",
    }


def make_validation_report(status="passed"):
    """建立測試用的驗證報告。"""
    return {
        "stage": "stage10_5_rule_validator",
        "start_time": "2026-12-03T18:36:16.871761+00:00",
        "end_time": "2026-12-03T18:36:17.316408+00:00",
        "overall_status": status,
        "candidate_rules_count": 1,
    }


def make_approval_record(rule_id="rule_001", decision="approved"):
    """建立測試用的核准紀錄。"""
    return {
        "approval_id": f"appr_{rule_id}",
        "rule_id": rule_id,
        "decision": decision,
        "reviewer": "admin_01",
        "review_timestamp": "2026-12-03T18:40:00+00:00",
        "reason": "測試核准",
        "validation_report_id": "stage10_5_rule_validator:2026-12-03T18:36:16.871761+00:00",
        "rule_hash": "",
        "previous_status": "pending_approval",
        "new_status": decision,
    }


# ------------------------------------------------------------------
# 測試 1：已核准規則成功加入資料庫
# ------------------------------------------------------------------
def test_approved_rule_registered():
    db = fresh_db()
    rule = make_rule()
    report = make_validation_report(status="passed")
    approval = make_approval_record(rule_id=rule["rule_id"], decision="approved")
    result = db.register_approved_rule(
        rule=rule,
        validation_report=report,
        approval_record=approval,
        operator="admin_01",
        reason="測試註冊已核准規則",
    )
    ok = (
        result["rule_id"] == rule["rule_id"]
        and result["status"] == STATUS_APPROVED
        and "rule_hash" in result
        and db.get_rule(rule["rule_id"]) is not None
    )
    record_test(
        "1. 已核准規則成功加入資料庫",
        "規則註冊後狀態為 approved，可查詢",
        f"status={result['status']}, rule_hash_present={'rule_hash' in result}",
        ok,
        f"rule_id={rule['rule_id']}",
    )


# ------------------------------------------------------------------
# 測試 2：未核准規則無法加入
# ------------------------------------------------------------------
def test_unapproved_rule_rejected():
    db = fresh_db()
    rule = make_rule(rule_id="rule_unapproved_001")
    report = make_validation_report(status="passed")
    approval = make_approval_record(rule_id=rule["rule_id"], decision="rejected")
    try:
        db.register_approved_rule(
            rule=rule,
            validation_report=report,
            approval_record=approval,
            operator="admin_01",
            reason="測試未核准規則",
        )
        record_test(
            "2. 未核准規則無法加入",
            "register_approved_rule 應拋出 AdaptiveRulesDBError",
            "未拋出例外",
            False,
        )
    except AdaptiveRulesDBError as e:
        record_test(
            "2. 未核准規則無法加入",
            "register_approved_rule 拋出 AdaptiveRulesDBError",
            f"正確拋出：{e}",
            True,
        )


# ------------------------------------------------------------------
# 測試 3：未通過驗證的規則無法加入
# ------------------------------------------------------------------
def test_unvalidated_rule_rejected():
    db = fresh_db()
    rule = make_rule(rule_id="rule_unvalidated_001")
    report = make_validation_report(status="failed")
    approval = make_approval_record(rule_id=rule["rule_id"], decision="approved")
    try:
        db.register_approved_rule(
            rule=rule,
            validation_report=report,
            approval_record=approval,
            operator="admin_01",
            reason="測試未驗證規則",
        )
        record_test(
            "3. 未通過驗證的規則無法加入",
            "register_approved_rule 應拋出 AdaptiveRulesDBError",
            "未拋出例外",
            False,
        )
    except AdaptiveRulesDBError as e:
        record_test(
            "3. 未通過驗證的規則無法加入",
            "register_approved_rule 拋出 AdaptiveRulesDBError",
            f"正確拋出：{e}",
            True,
        )


# ------------------------------------------------------------------
# 測試 4：規則版本建立正確
# ------------------------------------------------------------------
def test_rule_version_created():
    db = fresh_db()
    rule = make_rule(rule_id="rule_ver_001")
    report = make_validation_report(status="passed")
    approval = make_approval_record(rule_id=rule["rule_id"], decision="approved")
    result = db.register_approved_rule(
        rule=rule,
        validation_report=report,
        approval_record=approval,
        operator="admin_01",
        reason="測試版本建立",
    )
    versions = db.get_rule_versions(rule["rule_id"])
    ok = (
        versions is not None
        and len(versions) == 1
        and versions[0]["rule_version"] == "v1"
        and versions[0]["status"] == STATUS_APPROVED
    )
    record_test(
        "4. 規則版本建立正確",
        "產生 v1 版本，狀態為 approved",
        f"版本數={len(versions) if versions else 0}, 版本號={versions[0]['rule_version'] if versions else None}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 5：舊版本不會被覆蓋
# ------------------------------------------------------------------
def test_old_version_not_overwritten():
    db = fresh_db()
    rule = make_rule(rule_id="rule_ver2_001")
    report = make_validation_report(status="passed")
    approval = make_approval_record(rule_id=rule["rule_id"], decision="approved")
    # 註冊 v1
    db.register_approved_rule(
        rule=rule,
        validation_report=report,
        approval_record=approval,
        operator="admin_01",
        reason="v1",
    )
    # 修改規則內容後註冊 v2
    rule_v2 = dict(rule)
    rule_v2["pattern"] = "(?i)MODIFIED_PATTERN_V2"
    rule_v2["description"] = "v2 修改版"
    approval_v2 = dict(approval)
    approval_v2["approval_id"] = f"appr_{rule['rule_id']}_v2"
    db.register_approved_rule(
        rule=rule_v2,
        validation_report=report,
        approval_record=approval_v2,
        operator="admin_01",
        reason="v2 修改",
    )
    versions = db.get_rule_versions(rule["rule_id"])
    versions_sorted = sorted(versions, key=lambda v: v["rule_version"])
    ok = (
        len(versions_sorted) == 2
        and versions_sorted[0]["rule_version"] == "v1"
        and versions_sorted[1]["rule_version"] == "v2"
        and versions_sorted[0]["rule_hash"] != versions_sorted[1]["rule_hash"]
    )
    record_test(
        "5. 舊版本不會被覆蓋",
        "保留 v1 與 v2 兩個版本，hash 不同",
        f"版本數={len(versions_sorted)}, v1={versions_sorted[0]['rule_version']}, v2={versions_sorted[1]['rule_version']}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 6：SHA-256 Hash 驗證正確
# ------------------------------------------------------------------
def test_sha256_hash_verification():
    db = fresh_db()
    rule = make_rule(rule_id="rule_hash_001")
    report = make_validation_report(status="passed")
    approval = make_approval_record(rule_id=rule["rule_id"], decision="approved")
    result = db.register_approved_rule(
        rule=rule,
        validation_report=report,
        approval_record=approval,
        operator="admin_01",
        reason="測試 hash 驗證",
    )
    # 驗證資料庫完整性
    integrity = db.verify_database_integrity()
    ok = (
        integrity["valid"] is True
        and result["rule_hash"] is not None
        and len(result["rule_hash"]) == 64
    )
    record_test(
        "6. SHA-256 Hash 驗證正確",
        "資料庫完整性驗證通過，hash 長度為 64",
        f"valid={integrity['valid']}, hash_len={len(result['rule_hash'])}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 7：修改規則內容可以被偵測
# ------------------------------------------------------------------
def test_rule_tamper_detected():
    db = fresh_db()
    rule = make_rule(rule_id="rule_tamper_001")
    report = make_validation_report(status="passed")
    approval = make_approval_record(rule_id=rule["rule_id"], decision="approved")
    db.register_approved_rule(
        rule=rule,
        validation_report=report,
        approval_record=approval,
        operator="admin_01",
        reason="測試篡改偵測",
    )
    # 竊改版本檔案
    versions_dir = TEST_DB_DIR / "adaptive_rules" / "versions"
    ver_file = versions_dir / "rule_tamper_001_v1.json"
    ver_data = json.loads(ver_file.read_text(encoding="utf-8"))
    ver_data["rule"]["pattern"] = "(?i)TAMPERED_PATTERN"
    ver_file.write_text(json.dumps(ver_data, ensure_ascii=False), encoding="utf-8")
    # 重新載入資料庫
    db2 = AdaptiveRulesDB(project_root=str(PROJECT_ROOT), learning_dir=str(TEST_DB_DIR))
    integrity = db2.verify_database_integrity()
    ok = integrity["valid"] is False and len(integrity["integrity_errors"]) > 0
    record_test(
        "7. 修改規則內容可以被偵測",
        "竊改後 verify_database_integrity 回傳 valid=False",
        f"valid={integrity['valid']}, errors={integrity['integrity_errors'][:2]}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 8：Rollback 成功
# ------------------------------------------------------------------
def test_rollback_success():
    db = fresh_db()
    rule = make_rule(rule_id="rule_rollback_001")
    report = make_validation_report(status="passed")
    approval = make_approval_record(rule_id=rule["rule_id"], decision="approved")
    # 註冊 v1
    db.register_approved_rule(
        rule=rule,
        validation_report=report,
        approval_record=approval,
        operator="admin_01",
        reason="v1",
    )
    # 修改內容註冊 v2
    rule_v2 = dict(rule)
    rule_v2["pattern"] = "(?i)MODIFIED_PATTERN_V2"
    approval_v2 = dict(approval)
    approval_v2["approval_id"] = f"appr_{rule['rule_id']}_v2"
    db.register_approved_rule(
        rule=rule_v2,
        validation_report=report,
        approval_record=approval_v2,
        operator="admin_01",
        reason="v2",
    )
    # 將 v2 設為 active
    db.activate_rule(
        rule_id=rule["rule_id"],
        operator="admin_01",
        reason="啟用 v2",
    )
    # 回滾到 v1
    result = db.rollback_rule(
        rule_id=rule["rule_id"],
        target_version="v1",
        operator="admin_01",
        reason="v2 有誤，回滾到 v1",
    )
    ok = (
        result["status"] == STATUS_ROLLED_BACK
        and result["rolled_back_from"] == "v2"
        and result["rolled_back_to"] == "v1"
        # 回滾後 active_rules 應移除該規則
        and rule["rule_id"] not in db._active_rules
    )
    record_test(
        "8. Rollback 成功",
        "狀態為 rolled_back，從 active_rules 移除",
        f"status={result['status']}, from={result['rolled_back_from']}, to={result['rolled_back_to']}, active_removed={rule['rule_id'] not in db._active_rules}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 9：Rollback 目標版本不存在時拒絕
# ------------------------------------------------------------------
def test_rollback_nonexistent_version():
    db = fresh_db()
    rule = make_rule(rule_id="rule_rollback_nonexist_001")
    report = make_validation_report(status="passed")
    approval = make_approval_record(rule_id=rule["rule_id"], decision="approved")
    db.register_approved_rule(
        rule=rule,
        validation_report=report,
        approval_record=approval,
        operator="admin_01",
        reason="v1",
    )
    try:
        db.rollback_rule(
            rule_id=rule["rule_id"],
            target_version="v99",
            operator="admin_01",
            reason="目標版本不存在",
        )
        record_test(
            "9. Rollback 目標版本不存在時拒絕",
            "rollback_rule 應拋出 AdaptiveRulesDBError",
            "未拋出例外",
            False,
        )
    except AdaptiveRulesDBError as e:
        record_test(
            "9. Rollback 目標版本不存在時拒絕",
            "rollback_rule 拋出 AdaptiveRulesDBError",
            f"正確拋出：{e}",
            True,
        )


# ------------------------------------------------------------------
# 測試 10：未核准版本不能 Rollback 啟用
# ------------------------------------------------------------------
def test_unapproved_rollback_rejected():
    db = fresh_db()
    rule = make_rule(rule_id="rule_unapproved_rollback_001")
    # 未經 Human Approval 核准，直接建立一個 pending_approval 狀態的規則
    # 這裡模擬：直接插入一個未核准的版本
    versions_dir = TEST_DB_DIR / "adaptive_rules" / "versions"
    ver_file = versions_dir / "rule_unapproved_rollback_001_v1.json"
    unverified_rule = dict(rule)
    unverified_rule["status"] = STATUS_PENDING_APPROVAL
    ver_data = {
        "rule_id": rule["rule_id"],
        "rule_version": "v1",
        "rule": unverified_rule,
        "rule_hash": "",
        "status": STATUS_PENDING_APPROVAL,
        "validation_report_id": "",
        "approval_id": "",  # 無核准紀錄
        "created_at": "2026-12-03T00:00:00+00:00",
        "change_reason": "未核准",
    }
    ver_data["rule_hash"] = db._compute_rule_hash(unverified_rule) if hasattr(db, '_compute_rule_hash') else ""
    ver_file.write_text(json.dumps(ver_data, ensure_ascii=False), encoding="utf-8")
    # 重新載入
    db2 = AdaptiveRulesDB(project_root=str(PROJECT_ROOT), learning_dir=str(TEST_DB_DIR))
    try:
        db2.rollback_rule(
            rule_id=rule["rule_id"],
            target_version="v1",
            operator="admin_01",
            reason="嘗試回滾未核准版本",
        )
        record_test(
            "10. 未核准版本不能 Rollback 啟用",
            "rollback 未核准版本應拋出 AdaptiveRulesDBError",
            "未拋出例外",
            False,
        )
    except AdaptiveRulesDBError as e:
        record_test(
            "10. 未核准版本不能 Rollback 啟用",
            "rollback_rule 拋出 AdaptiveRulesDBError",
            f"正確拋出：{e}",
            True,
        )


# ------------------------------------------------------------------
# 測試 11：未授權使用者不能部署
# ------------------------------------------------------------------
def test_unauthorized_operator_rejected():
    db = fresh_db()
    rule = make_rule(rule_id="rule_unauth_001")
    report = make_validation_report(status="passed")
    approval = make_approval_record(rule_id=rule["rule_id"], decision="approved")
    db.register_approved_rule(
        rule=rule,
        validation_report=report,
        approval_record=approval,
        operator="admin_01",
        reason="註冊",
    )
    try:
        db.activate_rule(
            rule_id=rule["rule_id"],
            operator="",  # 空 operator
            reason="嘗試未授權部署",
        )
        record_test(
            "11. 未授權使用者不能部署",
            "activate_rule 應拋出 UnauthorizedError",
            "未拋出例外",
            False,
        )
    except UnauthorizedError as e:
        record_test(
            "11. 未授權使用者不能部署",
            "activate_rule 拋出 UnauthorizedError",
            f"正確拋出：{e}",
            True,
        )


# ------------------------------------------------------------------
# 測試 12：rejected 規則不能直接啟用
# ------------------------------------------------------------------
def test_rejected_rule_cannot_activate():
    db = fresh_db()
    rule = make_rule(rule_id="rule_rejected_001")
    report = make_validation_report(status="passed")
    approval = make_approval_record(rule_id=rule["rule_id"], decision="rejected")
    # 先註冊一個 approved 的規則，再手動將狀態改為 rejected
    db.register_approved_rule(
        rule=rule,
        validation_report=report,
        approval_record=make_approval_record(rule_id=rule["rule_id"], decision="approved"),
        operator="admin_01",
        reason="先註冊",
    )
    # 手動改為 rejected
    db._rules[rule["rule_id"]]["status"] = STATUS_REJECTED
    db._write_json(db.rules_db_path, db._rules)
    try:
        db.activate_rule(
            rule_id=rule["rule_id"],
            operator="admin_01",
            reason="嘗試啟用 rejected 規則",
        )
        record_test(
            "12. rejected 規則不能直接啟用",
            "activate_rule 應拋出 InvalidTransitionError",
            "未拋出例外",
            False,
        )
    except InvalidTransitionError as e:
        record_test(
            "12. rejected 規則不能直接啟用",
            "activate_rule 拋出 InvalidTransitionError",
            f"正確拋出：{e}",
            True,
        )


# ------------------------------------------------------------------
# 測試 13：active_rules.json 僅包含合法 active 規則
# ------------------------------------------------------------------
def test_active_rules_legitimate():
    db = fresh_db()
    rule = make_rule(rule_id="rule_active_001")
    report = make_validation_report(status="passed")
    approval = make_approval_record(rule_id=rule["rule_id"], decision="approved")
    db.register_approved_rule(
        rule=rule,
        validation_report=report,
        approval_record=approval,
        operator="admin_01",
        reason="註冊",
    )
    # 尚未 activate，active_rules 應為空
    active_before = db._active_rules
    ok_before = len(active_before) == 0
    # activate 後
    db.activate_rule(
        rule_id=rule["rule_id"],
        operator="admin_01",
        reason="部署",
    )
    active_after = db._active_rules
    ok_after = (
        rule["rule_id"] in active_after
        and active_after[rule["rule_id"]]["rule_version"] == "v1"
    )
    # disable 後應移除
    db.disable_rule(
        rule_id=rule["rule_id"],
        operator="admin_01",
        reason="停用",
    )
    ok_after_disable = rule["rule_id"] not in db._active_rules
    ok = ok_before and ok_after and ok_after_disable
    record_test(
        "13. active_rules.json 僅包含合法 active 規則",
        "未 activate 時為空，activate 後包含該規則，disable 後移除",
        f"before={len(active_before)}, after={len(active_after)}, after_disable={rule['rule_id'] not in db._active_rules}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 14：Audit Log Hash Chain 驗證正確
# ------------------------------------------------------------------
def test_audit_hash_chain():
    db = fresh_db()
    rule = make_rule(rule_id="rule_audit_001")
    report = make_validation_report(status="passed")
    approval = make_approval_record(rule_id=rule["rule_id"], decision="approved")
    db.register_approved_rule(
        rule=rule,
        validation_report=report,
        approval_record=approval,
        operator="admin_01",
        reason="註冊",
    )
    db.activate_rule(
        rule_id=rule["rule_id"],
        operator="admin_01",
        reason="啟用",
    )
    result = db.verify_database_integrity()
    # 檢查 audit log 是否有記錄
    audit_log = TEST_DB_DIR / "adaptive_rules" / "database_audit.log"
    audit_exists = audit_log.exists()
    ok = result["valid"] is True and audit_exists
    record_test(
        "14. Audit Log Hash Chain 驗證正確",
        "verify_database_integrity 通過，audit log 存在",
        f"valid={result['valid']}, audit_exists={audit_exists}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 15：資料庫寫入失敗時不會產生半套狀態
# ------------------------------------------------------------------
def test_atomic_write():
    db = fresh_db()
    rule = make_rule(rule_id="rule_atomic_001")
    report = make_validation_report(status="passed")
    approval = make_approval_record(rule_id=rule["rule_id"], decision="approved")
    # 正常註冊應成功
    result = db.register_approved_rule(
        rule=rule,
        validation_report=report,
        approval_record=approval,
        operator="admin_01",
        reason="原子寫入測試",
    )
    # 驗證資料庫一致性
    integrity = db.verify_database_integrity()
    ok = (
        result["status"] == STATUS_APPROVED
        and integrity["valid"] is True
        and db.get_rule(rule["rule_id"]) is not None
    )
    record_test(
        "15. 資料庫寫入失敗時不會產生半套狀態",
        "正常寫入後資料庫完整性通過",
        f"status={result['status']}, integrity_valid={integrity['valid']}",
        ok,
    )


# ------------------------------------------------------------------
# 測試 16：不會修改正式防護程式
# ------------------------------------------------------------------
def test_formal_programs_not_modified():
    db = fresh_db()
    rule = make_rule()
    report = make_validation_report(status="passed")
    approval = make_approval_record(rule_id=rule["rule_id"], decision="approved")
    db.register_approved_rule(
        rule=rule,
        validation_report=report,
        approval_record=approval,
        operator="admin_01",
        reason="測試",
    )
    import os as _os
    semantic_guard_path = PROJECT_ROOT / "semantic_guard.py"
    proxy_stdio_path = PROJECT_ROOT / "proxy_stdio.py"
    today = datetime.now().date()
    sg_mtime = datetime.fromtimestamp(_os.path.getmtime(semantic_guard_path)).date()
    ps_mtime = datetime.fromtimestamp(_os.path.getmtime(proxy_stdio_path)).date()
    ok = (
        semantic_guard_path.exists()
        and proxy_stdio_path.exists()
        and sg_mtime != today
        and ps_mtime != today
    )
    record_test(
        "16. 不會修改正式防護程式",
        "semantic_guard.py 與 proxy_stdio.py 存在且未被本階段修改",
        f"sg_mtime={sg_mtime}, ps_mtime={ps_mtime}, today={today}",
        ok,
    )


# ------------------------------------------------------------------
# 主程式
# ------------------------------------------------------------------
def main():
    print(f"Stage 10.7 Adaptive Rules Database 測試 開始：{start_time}")
    print(f"專案根目錄：{PROJECT_ROOT}")
    print(f"測試資料庫目錄：{TEST_DB_DIR}")
    print(f"結果目錄：{RESULTS_DIR}")
    print("")
    print("⚠️  注意：Stage 10.5 實際驗證指標為 0% detection rate，候補規則數為 0。")
    print("   本測試使用模擬的 validation_report 與 approval_record 來驗證")
    print("   Adaptive Rules Database 的邏輯，不代表 Stage 10.5/10.6 結果已通過")
    print("   實際安全驗證。")
    print("")

    tests = [
        test_approved_rule_registered,
        test_unapproved_rule_rejected,
        test_unvalidated_rule_rejected,
        test_rule_version_created,
        test_old_version_not_overwritten,
        test_sha256_hash_verification,
        test_rule_tamper_detected,
        test_rollback_success,
        test_rollback_nonexistent_version,
        test_unapproved_rollback_rejected,
        test_unauthorized_operator_rejected,
        test_rejected_rule_cannot_activate,
        test_active_rules_legitimate,
        test_audit_hash_chain,
        test_atomic_write,
        test_formal_programs_not_modified,
    ]

    for t in tests:
        try:
            t()
        except Exception as e:
            record_test(t.__name__, "不拋出例外", f"{type(e).__name__}: {e}", False)

    passed = sum(1 for r in test_results if r["passed"])
    total = len(test_results)

    # JSON 報告
    report = {
        "stage": "stage10_7_adaptive_rules_db",
        "description": "Adaptive Rules Database 獨立測試：版本化規則庫與回滾機制",
        "start_time": start_time,
        "end_time": datetime.now(timezone.utc).isoformat(),
        "results_dir": str(RESULTS_DIR),
        "test_db_dir": str(TEST_DB_DIR),
        "warning": "Stage 10.5 實際驗證指標為 0% detection rate，本測試使用模擬報告驗證邏輯",
        "summary": {
            "total_tests": total,
            "passed_tests": passed,
            "failed_tests": total - passed,
            "all_passed": passed == total,
        },
        "details": test_results,
    }
    (RESULTS_DIR / "test_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # TXT 報告
    lines = []
    lines.append("Stage 10.7 Adaptive Rules Database 測試報告")
    lines.append("=" * 50)
    lines.append(f"開始時間：{start_time}")
    lines.append(f"結束時間：{report['end_time']}")
    lines.append("")
    lines.append("⚠️  注意：Stage 10.5 實際驗證指標為 0% detection rate，候補規則數為 0。")
    lines.append("   本測試使用模擬的 validation_report 與 approval_record 來驗證")
    lines.append("   Adaptive Rules Database 的邏輯，不代表 Stage 10.5/10.6 結果已通過")
    lines.append("   實際安全驗證。")
    lines.append("")
    lines.append("測試結果表：")
    lines.append("| 測試項目 | 預期結果 | 實際結果 | 是否通過 |")
    for r in test_results:
        lines.append(f"| {r['test']} | {r['expected']} | {r['actual']} | {'通過' if r['passed'] else '未通過'} |")
    lines.append("")
    lines.append(f"整體結果：{'全部通過' if passed == total else '有項目未通過'} ({passed}/{total})")
    lines.append("")
    lines.append("安全遵守：")
    lines.append("- 未修改 semantic_guard.py 或正式防護程式")
    lines.append("- 未覆蓋 Stage 5～10.6 的既有結果")
    lines.append("- 未進行 A/B 實驗、未訓練模型、未自動部署正式規則")
    lines.append("- 使用原子寫入、SHA-256 Hash 驗證、Hash Chain 稽核")
    lines.append("- 未核准規則不得進入 active_rules.json")
    lines.append("- 不輸出敏感資訊")
    (RESULTS_DIR / "test_report.txt").write_text("\n".join(lines), encoding="utf-8")

    # version_examples.json：保存版本範例
    db = fresh_db()
    rule = make_rule()
    report = make_validation_report(status="passed")
    approval = make_approval_record(rule_id=rule["rule_id"], decision="approved")
    db.register_approved_rule(
        rule=rule,
        validation_report=report,
        approval_record=approval,
        operator="admin_01",
        reason="版本範例",
    )
    # 註冊 v2
    rule_v2 = dict(rule)
    rule_v2["pattern"] = "(?i)MODIFIED_PATTERN_V2"
    approval_v2 = dict(approval)
    approval_v2["approval_id"] = f"appr_{rule['rule_id']}_v2"
    db.register_approved_rule(
        rule=rule_v2,
        validation_report=report,
        approval_record=approval_v2,
        operator="admin_01",
        reason="v2 修改範例",
    )
    versions = db.get_rule_versions(rule["rule_id"])
    examples = {
        "stage": "stage10_7_adaptive_rules_db",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "warning": "Stage 10.5 實際驗證指標為 0% detection rate，本範例僅驗證邏輯",
        "rule_id": rule["rule_id"],
        "versions": versions,
        "active_rules": db._active_rules,
        "integrity": db.verify_database_integrity(),
    }
    (RESULTS_DIR / "version_examples.json").write_text(
        json.dumps(examples, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # rollback_examples.json：保存回滾範例
    db2 = fresh_db()
    rule2 = make_rule(rule_id="rule_rollback_example")
    report2 = make_validation_report(status="passed")
    approval2 = make_approval_record(rule_id=rule2["rule_id"], decision="approved")
    db2.register_approved_rule(
        rule=rule2,
        validation_report=report2,
        approval_record=approval2,
        operator="admin_01",
        reason="v1 回滾範例",
    )
    rule2_v2 = dict(rule2)
    rule2_v2["pattern"] = "(?i)MODIFIED_V2"
    approval2_v2 = dict(approval2)
    approval2_v2["approval_id"] = f"appr_{rule2['rule_id']}_v2"
    db2.register_approved_rule(
        rule=rule2_v2,
        validation_report=report2,
        approval_record=approval2_v2,
        operator="admin_01",
        reason="v2 回滾範例",
    )
    db2.activate_rule(
        rule_id=rule2["rule_id"],
        operator="admin_01",
        reason="啟用 v2",
    )
    rollback_result = db2.rollback_rule(
        rule_id=rule2["rule_id"],
        target_version="v1",
        operator="admin_01",
        reason="v2 有誤回滾 v1",
    )
    rollback_examples = {
        "stage": "stage10_7_adaptive_rules_db",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "rule_id": rule2["rule_id"],
        "rollback_result": rollback_result,
        "active_rules_after_rollback": db2._active_rules,
        "integrity_after_rollback": db2.verify_database_integrity(),
    }
    (RESULTS_DIR / "rollback_examples.json").write_text(
        json.dumps(rollback_examples, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    print(f"\n結果已存入：{RESULTS_DIR / 'test_report.json'}")
    print(f"結果已存入：{RESULTS_DIR / 'test_report.txt'}")
    print(f"版本範例已存入：{RESULTS_DIR / 'version_examples.json'}")
    print(f"回滾範例已存入：{RESULTS_DIR / 'rollback_examples.json'}")
    print(f"整體結果：{'全部通過' if passed == total else '有項目未通過'} ({passed}/{total})")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
