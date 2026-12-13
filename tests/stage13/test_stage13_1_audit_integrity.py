#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 13.1 — Audit Hash Chain Integrity Remediation 測試

使用全新的隔離測試目錄及暫存 Audit Log。
不修改正式 learning/learning_audit.log。
不修改正式程式（僅測試已修復的 case_collector.py）。
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path("/home/codespace/mcp-security-proxy")
sys.path.insert(0, str(PROJECT_ROOT))

# 使用隔離的暫存目錄，不碰觸正式 learning/
TEST_DIR = Path(tempfile.mkdtemp(prefix="stage13_1_test_"))
LEARNING_DIR = TEST_DIR / "learning"
LEARNING_DIR.mkdir(parents=True, exist_ok=True)

TEST_RESULTS = []


def record(test_id, name, expected, actual, status, evidence="", detail=""):
    TEST_RESULTS.append({
        "test_case_id": test_id,
        "test_name": name,
        "expected": expected,
        "actual": actual,
        "status": status,
        "evidence": evidence,
        "detail": detail,
    })
    print(f"  [{status}] {test_id} {name}: {status}")


def read_chain(audit_log_path: Path):
    """讀取 audit log 的所有紀錄。"""
    entries = []
    if not audit_log_path.exists():
        return entries
    with open(audit_log_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                entries.append({"_parse_error": line[:100]})
    return entries


def compute_record_hash(entry: dict) -> str:
    """與 LearningAuditLogger 相同的 Canonical JSON 雜湊計算。"""
    import hashlib
    entry_for_hash = {k: v for k, v in entry.items() if k != "record_hash"}
    canonical = json.dumps(
        entry_for_hash, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_chain_manual(audit_log_path: Path):
    """手動驗證 Hash Chain（與 LearningAuditLogger.verify_chain 相同邏輯）。"""
    entries = read_chain(audit_log_path)
    previous_hash = ""
    errors = []
    for idx, entry in enumerate(entries):
        if "_parse_error" in entry:
            errors.append(f"第 {idx + 1} 行無法解析為 JSON")
            continue
        if entry.get("previous_hash") != previous_hash:
            errors.append(
                f"第 {idx + 1} 筆 previous_hash 不符"
            )
        expected_hash = compute_record_hash(entry)
        if entry.get("record_hash") != expected_hash:
            errors.append(f"第 {idx + 1} 筆 record_hash 不符")
        previous_hash = entry.get("record_hash", "")
    return len(errors) == 0, errors


# ------------------------------------------------------------------
# A. CaseCollector 寫入一筆紀錄
# ------------------------------------------------------------------
def test_A():
    print("\n[A] CaseCollector 寫入一筆紀錄")
    import hashlib
    from case_collector import CaseCollector

    test_dir = Path(tempfile.mkdtemp(prefix="stage13_1_A_"))
    try:
        cc = CaseCollector(project_root=str(PROJECT_ROOT), learning_dir=str(test_dir / "learning"))
        result = cc.collect_case(
            source="manual",
            case_type="confirmed_threat",
            content="測試內容 A",
            content_reference="test_A",
            detected_risk_level="MALICIOUS",
            actual_disposition="blocked",
            ground_truth="malicious",
            verification_source="manual",
            metadata={},
        )
        ok = result is not None and "case_id" in result
        record("A", "CaseCollector 寫入一筆紀錄",
               "collect_case 應回傳包含 case_id 的字典",
               f"ok={ok}, case_id={result.get('case_id') if result else None}",
               "PASS" if ok else "FAIL",
               evidence=f"collect_case 結果：{json.dumps(result, ensure_ascii=False)[:200] if result else None}")
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


# ------------------------------------------------------------------
# B. LearningAuditLogger.verify_chain() 能驗證該紀錄
# ------------------------------------------------------------------
def test_B():
    print("\n[B] LearningAuditLogger.verify_chain() 能驗證 CaseCollector 寫入的紀錄")
    from case_collector import CaseCollector
    from learning_audit_logger import LearningAuditLogger

    test_dir = Path(tempfile.mkdtemp(prefix="stage13_1_B_"))
    try:
        cc = CaseCollector(project_root=str(PROJECT_ROOT), learning_dir=str(test_dir / "learning"))
        result = cc.collect_case(
            source="manual",
            case_type="confirmed_threat",
            content="測試內容 B",
            content_reference="test_B",
            detected_risk_level="MALICIOUS",
            actual_disposition="blocked",
            ground_truth="malicious",
            verification_source="manual",
            metadata={},
        )
        case_id = result["case_id"]

        # 使用 LearningAuditLogger 驗證 Hash Chain
        lal = LearningAuditLogger(project_root=str(PROJECT_ROOT), learning_dir=str(test_dir / "learning"))
        chain = lal.verify_chain()
        ok = chain.get("valid", False) and chain.get("total_records", 0) >= 1
        record("B", "LearningAuditLogger.verify_chain() 驗證 CaseCollector 紀錄",
               "verify_chain() 應回傳 valid=True，且 total_records >= 1",
               f"valid={chain.get('valid')}, total_records={chain.get('total_records')}, errors={chain.get('errors')}",
               "PASS" if ok else "FAIL",
               evidence=f"verify_chain 結果：{json.dumps(chain, ensure_ascii=False)}")
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


# ------------------------------------------------------------------
# C. 連續寫入多筆紀錄，Hash Chain 正確連接
# ------------------------------------------------------------------
def test_C():
    print("\n[C] 連續寫入多筆紀錄，Hash Chain 正確連接")
    from case_collector import CaseCollector
    from learning_audit_logger import LearningAuditLogger

    test_dir = Path(tempfile.mkdtemp(prefix="stage13_1_C_"))
    try:
        cc = CaseCollector(project_root=str(PROJECT_ROOT), learning_dir=str(test_dir / "learning"))
        case_ids = []
        for i in range(5):
            result = cc.collect_case(
                source="manual",
                case_type="confirmed_threat",
                content=f"測試內容 C-{i}",
                content_reference=f"test_C_{i}",
                detected_risk_level="MALICIOUS",
                actual_disposition="blocked",
                ground_truth="malicious",
                verification_source="manual",
                metadata={},
            )
            case_ids.append(result["case_id"])

        lal = LearningAuditLogger(project_root=str(PROJECT_ROOT), learning_dir=str(test_dir / "learning"))
        chain = lal.verify_chain()
        ok = chain.get("valid", False) and chain.get("total_records", 0) >= 5
        record("C", "連續寫入多筆紀錄，Hash Chain 正確連接",
               "verify_chain() 應回傳 valid=True，total_records >= 5",
               f"valid={chain.get('valid')}, total_records={chain.get('total_records')}, errors={chain.get('errors')}",
               "PASS" if ok else "FAIL",
               evidence=f"case_ids={case_ids}, verify_chain：valid={chain.get('valid')}, total={chain.get('total_records')}")
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


# ------------------------------------------------------------------
# D. 修改其中一筆紀錄，verify_chain() 能偵測異常
# ------------------------------------------------------------------
def test_D():
    print("\n[D] 修改其中一筆紀錄，verify_chain() 能偵測異常")
    from case_collector import CaseCollector
    from learning_audit_logger import LearningAuditLogger

    test_dir = Path(tempfile.mkdtemp(prefix="stage13_1_D_"))
    try:
        cc = CaseCollector(project_root=str(PROJECT_ROOT), learning_dir=str(test_dir / "learning"))
        for i in range(3):
            cc.collect_case(
                source="manual",
                case_type="confirmed_threat",
                content=f"測試內容 D-{i}",
                content_reference=f"test_D_{i}",
                detected_risk_level="MALICIOUS",
                actual_disposition="blocked",
                ground_truth="malicious",
                verification_source="manual",
                metadata={},
            )

        # 修改第二筆紀錄的 reason
        audit_log = test_dir / "learning" / "learning_audit.log"
        lines = audit_log.read_text(encoding="utf-8").strip().splitlines()
        entries = [json.loads(line) for line in lines]
        entries[1]["reason"] = "TAMPERED_REASON"
        with open(audit_log, "w", encoding="utf-8") as f:
            for entry in entries:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")

        lal = LearningAuditLogger(project_root=str(PROJECT_ROOT), learning_dir=str(test_dir / "learning"))
        chain = lal.verify_chain()
        ok = chain.get("valid", False) is False and len(chain.get("errors", [])) > 0
        record("D", "修改其中一筆紀錄，verify_chain() 能偵測異常",
               "verify_chain() 應回傳 valid=False，且有錯誤紀錄",
               f"valid={chain.get('valid')}, errors={len(chain.get('errors', []))}",
               "PASS" if ok else "FAIL",
               evidence=f"verify_chain 錯誤：{chain.get('errors')}")
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


# ------------------------------------------------------------------
# E. 刪除中間紀錄，verify_chain() 能偵測異常
# ------------------------------------------------------------------
def test_E():
    print("\n[E] 刪除中間紀錄，verify_chain() 能偵測異常")
    from case_collector import CaseCollector
    from learning_audit_logger import LearningAuditLogger

    test_dir = Path(tempfile.mkdtemp(prefix="stage13_1_E_"))
    try:
        cc = CaseCollector(project_root=str(PROJECT_ROOT), learning_dir=str(test_dir / "learning"))
        for i in range(3):
            cc.collect_case(
                source="manual",
                case_type="confirmed_threat",
                content=f"測試內容 E-{i}",
                content_reference=f"test_E_{i}",
                detected_risk_level="MALICIOUS",
                actual_disposition="blocked",
                ground_truth="malicious",
                verification_source="manual",
                metadata={},
            )

        # 刪除第二筆紀錄
        audit_log = test_dir / "learning" / "learning_audit.log"
        lines = audit_log.read_text(encoding="utf-8").strip().splitlines()
        entries = [json.loads(line) for line in lines]
        del entries[1]
        with open(audit_log, "w", encoding="utf-8") as f:
            for entry in entries:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")

        lal = LearningAuditLogger(project_root=str(PROJECT_ROOT), learning_dir=str(test_dir / "learning"))
        chain = lal.verify_chain()
        ok = chain.get("valid", False) is False and len(chain.get("errors", [])) > 0
        record("E", "刪除中間紀錄，verify_chain() 能偵測異常",
               "verify_chain() 應回傳 valid=False，且有錯誤紀錄",
               f"valid={chain.get('valid')}, errors={len(chain.get('errors', []))}",
               "PASS" if ok else "FAIL",
               evidence=f"verify_chain 錯誤：{chain.get('errors')}")
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


# ------------------------------------------------------------------
# F. 修改 previous_hash，verify_chain() 能偵測異常
# ------------------------------------------------------------------
def test_F():
    print("\n[F] 修改 previous_hash，verify_chain() 能偵測異常")
    from case_collector import CaseCollector
    from learning_audit_logger import LearningAuditLogger

    test_dir = Path(tempfile.mkdtemp(prefix="stage13_1_F_"))
    try:
        cc = CaseCollector(project_root=str(PROJECT_ROOT), learning_dir=str(test_dir / "learning"))
        for i in range(3):
            cc.collect_case(
                source="manual",
                case_type="confirmed_threat",
                content=f"測試內容 F-{i}",
                content_reference=f"test_F_{i}",
                detected_risk_level="MALICIOUS",
                actual_disposition="blocked",
                ground_truth="malicious",
                verification_source="manual",
                metadata={},
            )

        # 修改第二筆紀錄的 previous_hash
        audit_log = test_dir / "learning" / "learning_audit.log"
        lines = audit_log.read_text(encoding="utf-8").strip().splitlines()
        entries = [json.loads(line) for line in lines]
        entries[1]["previous_hash"] = "0" * 64
        with open(audit_log, "w", encoding="utf-8") as f:
            for entry in entries:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")

        lal = LearningAuditLogger(project_root=str(PROJECT_ROOT), learning_dir=str(test_dir / "learning"))
        chain = lal.verify_chain()
        ok = chain.get("valid", False) is False and len(chain.get("errors", [])) > 0
        record("F", "修改 previous_hash，verify_chain() 能偵測異常",
               "verify_chain() 應回傳 valid=False，且有錯誤紀錄",
               f"valid={chain.get('valid')}, errors={len(chain.get('errors', []))}",
               "PASS" if ok else "FAIL",
               evidence=f"verify_chain 錯誤：{chain.get('errors')}")
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


# ------------------------------------------------------------------
# G. 寫入格式錯誤的紀錄時，系統能安全拒絕
# ------------------------------------------------------------------
def test_G():
    print("\n[G] 寫入格式錯誤的紀錄時，LearningAuditLogger 能安全拒絕")
    from learning_audit_logger import LearningAuditLogger, InvalidEventError

    test_dir = Path(tempfile.mkdtemp(prefix="stage13_1_G_"))
    try:
        lal = LearningAuditLogger(project_root=str(PROJECT_ROOT), learning_dir=str(test_dir / "learning"))

        # 無效的 event_type 應拋出 InvalidEventError
        try:
            lal.log_event(
                event_type="INVALID_EVENT_TYPE",
                actor="test",
                action="test",
                result="test",
            )
            ok = False  # 應該拋出異常
        except InvalidEventError:
            ok = True

        record("G", "寫入格式錯誤的紀錄時，系統能安全拒絕",
               "無效 event_type 應拋出 InvalidEventError",
               f"拋出異常={ok}",
               "PASS" if ok else "FAIL",
               evidence="log_event() 對無效 event_type 拋出 InvalidEventError")
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


# ------------------------------------------------------------------
# H. 多個模組同時寫入時，不會產生 Hash Chain 競爭或斷鏈
# ------------------------------------------------------------------
def test_H():
    print("\n[H] 多個 CaseCollector 實例同時寫入，Hash Chain 不斷鏈")
    from case_collector import CaseCollector
    from learning_audit_logger import LearningAuditLogger
    import threading

    test_dir = Path(tempfile.mkdtemp(prefix="stage13_1_H_"))
    try:
        errors = []

        def write_cases(prefix, count):
            try:
                cc = CaseCollector(project_root=str(PROJECT_ROOT), learning_dir=str(test_dir / "learning"))
                for i in range(count):
                    cc.collect_case(
                        source="manual",
                        case_type="confirmed_threat",
                        content=f"{prefix}-{i}",
                        content_reference=f"{prefix}_{i}",
                        detected_risk_level="MALICIOUS",
                        actual_disposition="blocked",
                        ground_truth="malicious",
                        verification_source="manual",
                        metadata={},
                    )
            except Exception as e:
                errors.append(str(e))

        threads = []
        for t in range(3):
            th = threading.Thread(target=write_cases, args=(f"thread_{t}", 5))
            threads.append(th)

        for th in threads:
            th.start()
        for th in threads:
            th.join()

        lal = LearningAuditLogger(project_root=str(PROJECT_ROOT), learning_dir=str(test_dir / "learning"))
        chain = lal.verify_chain()
        ok = chain.get("valid", False) and len(errors) == 0 and chain.get("total_records", 0) >= 15
        record("H", "多個 CaseCollector 實例同時寫入，Hash Chain 不斷鏈",
               "verify_chain() 應回傳 valid=True，無寫入錯誤，total_records >= 15",
               f"valid={chain.get('valid')}, errors={len(errors)}, total_records={chain.get('total_records')}",
               "PASS" if ok else "FAIL",
               evidence=f"寫入錯誤：{errors}, verify_chain：valid={chain.get('valid')}, total={chain.get('total_records')}")
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


# ------------------------------------------------------------------
# I. CaseCollector 原有的案例收集功能仍正常
# ------------------------------------------------------------------
def test_I():
    print("\n[I] CaseCollector 原有的案例收集功能仍正常")
    from case_collector import CaseCollector, DuplicateCaseError

    test_dir = Path(tempfile.mkdtemp(prefix="stage13_1_I_"))
    try:
        cc = CaseCollector(project_root=str(PROJECT_ROOT), learning_dir=str(test_dir / "learning"))

        # 收集一筆案例
        result1 = cc.collect_case(
            source="manual",
            case_type="confirmed_threat",
            content="重複檢測測試內容",
            content_reference="test_I_dup",
            detected_risk_level="MALICIOUS",
            actual_disposition="blocked",
            ground_truth="malicious",
            verification_source="manual",
            metadata={},
        )
        case_id = result1["case_id"]

        # 重複內容應拋出 DuplicateCaseError
        try:
            cc.collect_case(
                source="manual",
                case_type="confirmed_threat",
                content="重複檢測測試內容",
                content_reference="test_I_dup_2",
                detected_risk_level="MALICIOUS",
                actual_disposition="blocked",
                ground_truth="malicious",
                verification_source="manual",
                metadata={},
            )
            dup_ok = False
        except DuplicateCaseError:
            dup_ok = True

        # 查詢案例
        case = cc.get_case(case_id)
        get_ok = case is not None and case.get("case_id") == case_id

        # 列出案例
        cases = cc.list_cases()
        list_ok = len(cases) >= 1

        ok = case_id is not None and dup_ok and get_ok and list_ok
        record("I", "CaseCollector 原有的案例收集功能仍正常",
               "collect_case 成功，重複內容被拒絕，get_case/list_cases 正常",
               f"case_id={case_id}, dup_rejected={dup_ok}, get_case={get_ok}, list_cases={list_ok}",
               "PASS" if ok else "FAIL",
               evidence=f"案例收集功能：case_id={case_id}, 重複拒絕={dup_ok}")
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


# ------------------------------------------------------------------
# J. Learning Pipeline 原有功能仍正常
# ------------------------------------------------------------------
def test_J():
    print("\n[J] Learning Pipeline 原有功能仍正常 (AdaptiveRulesDB 基本操作)")
    from adaptive_rules_db import AdaptiveRulesDB, STATUS_ACTIVE

    test_dir = Path(tempfile.mkdtemp(prefix="stage13_1_J_"))
    try:
        db = AdaptiveRulesDB(project_root=str(PROJECT_ROOT), learning_dir=str(test_dir / "learning" / "adaptive_rules"))
        rules = db.list_rules(status=STATUS_ACTIVE)
        ok = isinstance(rules, list)
        record("J", "Learning Pipeline 原有功能仍正常",
               "AdaptiveRulesDB.list_rules() 應回傳列表",
               f"rules 類型={type(rules).__name__}, 長度={len(rules)}",
               "PASS" if ok else "FAIL",
               evidence=f"AdaptiveRulesDB 基本操作正常：{len(rules)} 條 active 規則")
    except Exception as e:
        record("J", "Learning Pipeline 原有功能仍正常",
               "AdaptiveRulesDB.list_rules() 應回傳列表",
               f"例外：{e}",
               "FAIL",
               evidence=str(e))
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


# ------------------------------------------------------------------
# K. 舊 Audit Log 保持原始內容與 SHA256 不變
# ------------------------------------------------------------------
def test_K():
    print("\n[K] 舊 Audit Log 保持原始內容與 SHA256 不變")
    import hashlib

    original_log = PROJECT_ROOT / "learning" / "learning_audit.log"
    original_hash = hashlib.sha256(original_log.read_bytes()).hexdigest() if original_log.exists() else "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    # 執行一個不寫入正式 log 的測試（使用隔離目錄）
    from case_collector import CaseCollector
    test_dir = Path(tempfile.mkdtemp(prefix="stage13_1_K_"))
    try:
        cc = CaseCollector(project_root=str(PROJECT_ROOT), learning_dir=str(test_dir / "learning"))
        cc.collect_case(
            source="manual",
            case_type="confirmed_threat",
            content="測試 K 不影響正式 log",
            content_reference="test_K",
            detected_risk_level="MALICIOUS",
            actual_disposition="blocked",
            ground_truth="malicious",
            verification_source="manual",
            metadata={},
        )
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)

    # 確認正式 log 未變更
    current_hash = hashlib.sha256(original_log.read_bytes()).hexdigest() if original_log.exists() else "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    ok = original_hash == current_hash
    record("K", "舊 Audit Log 保持原始內容與 SHA256 不變",
           "正式 learning/learning_audit.log SHA256 不變",
           f"原始={original_hash[:16]}..., 目前={current_hash[:16]}..., 一致={ok}",
           "PASS" if ok else "FAIL",
               evidence=f"正式 log SHA256：{current_hash}")
    return ok


# ------------------------------------------------------------------
# 主程式
# ------------------------------------------------------------------
def main():
    print("=" * 70)
    print("Stage 13.1 — Audit Hash Chain Integrity Remediation 測試")
    print("=" * 70)
    print(f"隔離測試目錄：{TEST_DIR}")
    print()

    test_A()
    test_B()
    test_C()
    test_D()
    test_E()
    test_F()
    test_G()
    test_H()
    test_I()
    test_J()
    test_K()

    # 統計
    total = len(TEST_RESULTS)
    passed = sum(1 for r in TEST_RESULTS if r["status"] == "PASS")
    failed = sum(1 for r in TEST_RESULTS if r["status"] == "FAIL")

    print()
    print("=" * 70)
    print("Stage 13.1 測試完成")
    print("=" * 70)
    print(f"總計：{total}, PASS：{passed}, FAIL：{failed}")
    print()

    # 清理隔離目錄
    shutil.rmtree(TEST_DIR, ignore_errors=True)

    return {
        "total": total,
        "passed": passed,
        "failed": failed,
        "results": TEST_RESULTS,
    }


if __name__ == "__main__":
    summary = main()
