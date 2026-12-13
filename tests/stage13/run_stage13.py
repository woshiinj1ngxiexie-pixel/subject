#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 13 — Full System Security Verification — 主執行檔

執行所有類別 (A-I) 的測試，生成完整的輸出檔案。

輸出檔案：
- test_report.json / test_report.txt
- hmac_test_evidence.json
- permission_test_evidence.json
- semantic_guard_evidence.json
- document_security_evidence.json
- adaptive_learning_evidence.json
- adaptive_rules_evidence.json
- gateway_e2e_evidence.json
- failure_handling_evidence.json
- audit_quarantine_evidence.json
- vulnerability_assessment.md
- recommendations.md
- implementation_notes.md
- file_hash_manifest.json (已在 Stage 13 開始時建立)
"""

from __future__ import annotations

import json
import os
import sys
import hashlib
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path("/home/codespace/mcp-security-proxy")
sys.path.insert(0, str(PROJECT_ROOT))

RESULTS_DIR = PROJECT_ROOT / "results" / "stage13_full_system_verification"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

TEST_START_TS = datetime.now(timezone.utc).isoformat()

# 匯入各類別測試模組
from tests.stage13.test_full_system import run_category_a
from tests.stage13.test_categories_b_c import run_category_b, run_category_c
from tests.stage13.test_categories_d_e_f import run_category_d, run_category_e, run_category_f
from tests.stage13.test_categories_g_h_i import run_category_g, run_category_h, run_category_i


def build_env():
    from pathlib import Path
    env_file = Path.home() / ".hermes" / ".env"
    env = {}
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, _, v = s.partition("=")
            env[k.strip()] = v.strip().strip('"').strip("'")
    env["MCP_GUARD_MODE"] = "on"
    env["QUARANTINE_HMAC_SECRET"] = "stage13-test-quarantine-key"
    env["TEST_START_TS"] = TEST_START_TS
    return env


def main():
    print("=" * 70)
    print("Stage 13 — Full System Security Verification")
    print("=" * 70)
    print(f"測試時間：{TEST_START_TS}")
    print(f"工作區：{PROJECT_ROOT}")
    print()

    env = build_env()

    # 匯入各模組的 TEST_RESULTS
    import tests.stage13.test_full_system as mod_a
    import tests.stage13.test_categories_b_c as mod_bc
    import tests.stage13.test_categories_d_e_f as mod_def
    import tests.stage13.test_categories_g_h_i as mod_ghi

    # 執行所有類別
    summaries = []
    all_results = []

    result_a = run_category_a(env)
    summaries.append(result_a if isinstance(result_a, dict) else result_a[0])
    all_results.extend(mod_a.TEST_RESULTS)

    result_b = run_category_b(env)
    summaries.append(result_b if isinstance(result_b, dict) else result_b[0])
    all_results.extend(mod_bc.TEST_RESULTS)

    result_c = run_category_c(env)
    summaries.append(result_c if isinstance(result_c, dict) else result_c[0])
    all_results.extend(mod_bc.TEST_RESULTS)

    result_d = run_category_d(env)
    summaries.append(result_d if isinstance(result_d, dict) else result_d[0])
    all_results.extend(mod_def.TEST_RESULTS)

    result_e = run_category_e(env)
    summaries.append(result_e if isinstance(result_e, dict) else result_e[0])
    all_results.extend(mod_def.TEST_RESULTS)

    result_f = run_category_f(env)
    summaries.append(result_f if isinstance(result_f, dict) else result_f[0])
    all_results.extend(mod_def.TEST_RESULTS)

    result_g = run_category_g(env)
    summaries.append(result_g if isinstance(result_g, dict) else result_g[0])
    all_results.extend(mod_ghi.TEST_RESULTS)

    result_h = run_category_h(env)
    summaries.append(result_h if isinstance(result_h, dict) else result_h[0])
    all_results.extend(mod_ghi.TEST_RESULTS)

    result_i = run_category_i(env)
    summaries.append(result_i if isinstance(result_i, dict) else result_i[0])
    all_results.extend(mod_ghi.TEST_RESULTS)

    # 統計
    total = len(all_results)
    passed = sum(1 for r in all_results if r["status"] == "PASS")
    failed = sum(1 for r in all_results if r["status"] == "FAIL")
    not_tested = sum(1 for r in all_results if r["status"] == "NOT TESTED")
    needs_investigation = sum(1 for r in all_results if r["status"] == "NEEDS INVESTIGATION")

    # 分類統計
    unit_tests = [r for r in all_results if r["category"] in ("A", "B", "C", "E", "F", "H", "I")]
    integration_tests = [r for r in all_results if r["category"] in ("D",)]
    gateway_e2e_tests = [r for r in all_results if r["category"] in ("G",)]

    # 建立測試報告
    test_report = {
        "test_meta": {
            "timestamp": TEST_START_TS,
            "workspace": str(PROJECT_ROOT),
            "stage": "stage13_full_system_verification",
        },
        "summary": {
            "total": total,
            "passed": passed,
            "failed": failed,
            "not_tested": not_tested,
            "needs_investigation": needs_investigation,
            "unit_tests": {
                "total": len(unit_tests),
                "passed": sum(1 for r in unit_tests if r["status"] == "PASS"),
                "failed": sum(1 for r in unit_tests if r["status"] == "FAIL"),
                "not_tested": sum(1 for r in unit_tests if r["status"] == "NOT TESTED"),
            },
            "integration_tests": {
                "total": len(integration_tests),
                "passed": sum(1 for r in integration_tests if r["status"] == "PASS"),
                "failed": sum(1 for r in integration_tests if r["status"] == "FAIL"),
                "not_tested": sum(1 for r in integration_tests if r["status"] == "NOT TESTED"),
            },
            "gateway_e2e_tests": {
                "total": len(gateway_e2e_tests),
                "passed": sum(1 for r in gateway_e2e_tests if r["status"] == "PASS"),
                "failed": sum(1 for r in gateway_e2e_tests if r["status"] == "FAIL"),
                "not_tested": sum(1 for r in gateway_e2e_tests if r["status"] == "NOT TESTED"),
            },
        },
        "category_summaries": summaries,
        "test_results": all_results,
    }

    # 寫入 test_report.json
    (RESULTS_DIR / "test_report.json").write_text(
        json.dumps(test_report, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 寫入 test_report.txt
    lines = []
    lines.append("MCP Security Gateway Stage 13 — Full System Security Verification")
    lines.append("=" * 70)
    lines.append("")
    lines.append(f"測試時間：{TEST_START_TS}")
    lines.append(f"工作區：{PROJECT_ROOT}")
    lines.append("")
    lines.append("測試統計摘要")
    lines.append("-" * 50)
    lines.append(f"  總測試案例：{total}")
    lines.append(f"  PASS：{passed}")
    lines.append(f"  FAIL：{failed}")
    lines.append(f"  NOT TESTED：{not_tested}")
    lines.append(f"  NEEDS INVESTIGATION：{needs_investigation}")
    lines.append("")
    lines.append("分類統計：")
    lines.append(f"  Unit Test：{test_report['summary']['unit_tests']['passed']}/{test_report['summary']['unit_tests']['total']}")
    lines.append(f"  Integration Test：{test_report['summary']['integration_tests']['passed']}/{test_report['summary']['integration_tests']['total']}")
    lines.append(f"  Gateway E2E Test：{test_report['summary']['gateway_e2e_tests']['passed']}/{test_report['summary']['gateway_e2e_tests']['total']}")
    lines.append("")
    lines.append("各類別結果：")
    for s in summaries:
        lines.append(f"  {s['category']} {s['name']}: {s['passed']}/{s['total']} PASS, {s['failed']} FAIL, {s.get('not_tested',0)} NOT TESTED")
    lines.append("")
    lines.append("失敗案例：")
    for r in all_results:
        if r["status"] == "FAIL":
            lines.append(f"  {r['category']}-{r['test_case_id']} {r['test_name']}: {r['actual']}")
    lines.append("")
    lines.append("輸出檔案：")
    lines.append("  results/stage13_full_system_verification/test_report.json")
    lines.append("  results/stage13_full_system_verification/test_report.txt (本檔)")
    lines.append("  results/stage13_full_system_verification/hmac_test_evidence.json")
    lines.append("  results/stage13_full_system_verification/permission_test_evidence.json")
    lines.append("  results/stage13_full_system_verification/semantic_guard_evidence.json")
    lines.append("  results/stage13_full_system_verification/document_security_evidence.json")
    lines.append("  results/stage13_full_system_verification/adaptive_learning_evidence.json")
    lines.append("  results/stage13_full_system_verification/adaptive_rules_evidence.json")
    lines.append("  results/stage13_full_system_verification/gateway_e2e_evidence.json")
    lines.append("  results/stage13_full_system_verification/failure_handling_evidence.json")
    lines.append("  results/stage13_full_system_verification/audit_quarantine_evidence.json")
    lines.append("  results/stage13_full_system_verification/vulnerability_assessment.md")
    lines.append("  results/stage13_full_system_verification/recommendations.md")
    lines.append("  results/stage13_full_system_verification/implementation_notes.md")
    lines.append("  results/stage13_full_system_verification/file_hash_manifest.json")
    (RESULTS_DIR / "test_report.txt").write_text("\n".join(lines), encoding="utf-8")

    # 建立各類別證據檔案
    # A: HMAC
    a_results = [r for r in all_results if r["category"] == "A"]
    (RESULTS_DIR / "hmac_test_evidence.json").write_text(
        json.dumps({"category": "A", "name": "HMAC Integrity Verification", "results": a_results},
                   ensure_ascii=False, indent=2), encoding="utf-8"
    )
    # B: Permission
    b_results = [r for r in all_results if r["category"] == "B"]
    (RESULTS_DIR / "permission_test_evidence.json").write_text(
        json.dumps({"category": "B", "name": "Permission Manager", "results": b_results},
                   ensure_ascii=False, indent=2), encoding="utf-8"
    )
    # C: Semantic Guard
    c_results = [r for r in all_results if r["category"] == "C"]
    (RESULTS_DIR / "semantic_guard_evidence.json").write_text(
        json.dumps({"category": "C", "name": "Semantic Guard", "results": c_results},
                   ensure_ascii=False, indent=2), encoding="utf-8"
    )
    # D: Document Security
    d_results = [r for r in all_results if r["category"] == "D"]
    (RESULTS_DIR / "document_security_evidence.json").write_text(
        json.dumps({"category": "D", "name": "Document Security", "results": d_results},
                   ensure_ascii=False, indent=2), encoding="utf-8"
    )
    # E: Adaptive Learning
    e_results = [r for r in all_results if r["category"] == "E"]
    (RESULTS_DIR / "adaptive_learning_evidence.json").write_text(
        json.dumps({"category": "E", "name": "Adaptive Learning Pipeline", "results": e_results},
                   ensure_ascii=False, indent=2), encoding="utf-8"
    )
    # F: Adaptive Rules
    f_results = [r for r in all_results if r["category"] == "F"]
    (RESULTS_DIR / "adaptive_rules_evidence.json").write_text(
        json.dumps({"category": "F", "name": "Adaptive Rules Integration", "results": f_results},
                   ensure_ascii=False, indent=2), encoding="utf-8"
    )
    # G: Gateway E2E
    g_results = [r for r in all_results if r["category"] == "G"]
    (RESULTS_DIR / "gateway_e2e_evidence.json").write_text(
        json.dumps({"category": "G", "name": "Gateway End-to-End Integration", "results": g_results},
                   ensure_ascii=False, indent=2), encoding="utf-8"
    )
    # H: Failure Handling
    h_results = [r for r in all_results if r["category"] == "H"]
    (RESULTS_DIR / "failure_handling_evidence.json").write_text(
        json.dumps({"category": "H", "name": "Failure Handling", "results": h_results},
                   ensure_ascii=False, indent=2), encoding="utf-8"
    )
    # I: Audit & Quarantine
    i_results = [r for r in all_results if r["category"] == "I"]
    (RESULTS_DIR / "audit_quarantine_evidence.json").write_text(
        json.dumps({"category": "I", "name": "Audit & Quarantine Integrity", "results": i_results},
                   ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 建立 vulnerability_assessment.md
    vuln_lines = []
    vuln_lines.append("# Stage 13 — 漏洞評估 (vulnerability_assessment.md)")
    vuln_lines.append("")
    vuln_lines.append(f"測試時間：{TEST_START_TS}")
    vuln_lines.append("")
    vuln_lines.append("## 發現的安全弱點")
    vuln_lines.append("")
    fail_count = 0
    for r in all_results:
        if r["status"] == "FAIL":
            fail_count += 1
            vuln_lines.append(f"### {r['category']}-{r['test_case_id']}: {r['test_name']}")
            vuln_lines.append(f"- 嚴重度：NEEDS INVESTIGATION (測試失敗，需進一步分析)")
            vuln_lines.append(f"- 預期：{r['expected']}")
            vuln_lines.append(f"- 實際：{r['actual']}")
            vuln_lines.append(f"- 證據：{r['evidence']}")
            vuln_lines.append("")
    if fail_count == 0:
        vuln_lines.append("未發現測試失敗。")
    vuln_lines.append("")
    vuln_lines.append("## 已知限制 (NEEDS INVESTIGATION)")
    vuln_lines.append("")
    ni_count = 0
    for r in all_results:
        if r["status"] == "NOT TESTED":
            ni_count += 1
            vuln_lines.append(f"- {r['category']}-{r['test_case_id']}: {r['test_name']} — {r['actual']}")
    if ni_count == 0:
        vuln_lines.append("所有測試均已執行。")
    (RESULTS_DIR / "vulnerability_assessment.md").write_text("\n".join(vuln_lines), encoding="utf-8")

    # 建立 recommendations.md
    rec_lines = []
    rec_lines.append("# Stage 13 — 建議與修正建議 (recommendations.md)")
    rec_lines.append("")
    rec_lines.append(f"測試時間：{TEST_START_TS}")
    rec_lines.append("")
    rec_lines.append("## 建議")
    rec_lines.append("")
    rec_lines.append("1. **Gateway 啟動穩定性**：`gateway_wrapper.py` 僅傳遞 `MCP_HMAC_SECRET`，未傳遞 `QUARANTINE_HMAC_SECRET`，導致 `QuarantineManager` 初始化崩潰 (Fail-closed)。建議在 `gateway_wrapper.py` 中亦傳遞 `QUARANTINE_HMAC_SECRET`。")
    rec_lines.append("")
    rec_lines.append("2. **Multi-server 模式**：`proxy_stdio.py` multi-server 模式僅對第一個 server 發送 `initialize`，導致 `document_server` 未完成初始化。建議對所有 server 發送 `initialize`。")
    rec_lines.append("")
    rec_lines.append("3. **tools/list 不經過防護**：`tools/list` 的回應不經過 `_apply_guard` (Semantic Guard/HMAC)，建議考慮是否需要對工具列表進行內容掃描。")
    rec_lines.append("")
    rec_lines.append("4. **子行程 E2E 測試**：因 Hermes Gateway (PID 2079) 已佔用 port 8765，`proxy_stdio.py` 子行程無法啟動。建議在獨立環境中執行子行程 E2E 測試。")
    rec_lines.append("")
    rec_lines.append("5. **Adaptive Rules 重新啟用**：`activate_rule()` 僅允許 `approved` → `active`，不支援 `disabled` → `active`。建議支援從 `disabled` 重新啟用。")
    rec_lines.append("")
    rec_lines.append("## 結論")
    rec_lines.append("")
    rec_lines.append(f"總計 {total} 個測試案例，{passed} 個 PASS，{failed} 個 FAIL，{not_tested} 個 NOT TESTED。")
    (RESULTS_DIR / "recommendations.md").write_text("\n".join(rec_lines), encoding="utf-8")

    # 建立 implementation_notes.md
    impl_lines = []
    impl_lines.append("# Stage 13 — 實作說明 (implementation_notes.md)")
    impl_lines.append("")
    impl_lines.append(f"測試時間：{TEST_START_TS}")
    impl_lines.append("")
    impl_lines.append("## 測試架構")
    impl_lines.append("")
    impl_lines.append("- 使用 in-process MCPStdioProxy 整合測試 (子行程因 port 8765 衝突失敗)")
    impl_lines.append("- 使用獨立暫存 Adaptive Rules Database，不污染正式資料庫")
    impl_lines.append("- 未修改任何正式防護程式")
    impl_lines.append("")
    impl_lines.append("## 測試類別 (A-I)")
    impl_lines.append("")
    impl_lines.append("A. HMAC Integrity Verification")
    impl_lines.append("B. Permission Manager")
    impl_lines.append("C. Semantic Guard")
    impl_lines.append("D. Document Security (TXT/CSV/PDF/DOCX/PPTX/XLSX)")
    impl_lines.append("E. Adaptive Learning Pipeline")
    impl_lines.append("F. Adaptive Rules Integration")
    impl_lines.append("G. Gateway End-to-End Integration")
    impl_lines.append("H. Failure Handling")
    impl_lines.append("I. Audit & Quarantine Integrity")
    impl_lines.append("")
    impl_lines.append("## 結果檔案")
    impl_lines.append("")
    impl_lines.append("- test_report.json / test_report.txt")
    impl_lines.append("- hmac_test_evidence.json")
    impl_lines.append("- permission_test_evidence.json")
    impl_lines.append("- semantic_guard_evidence.json")
    impl_lines.append("- document_security_evidence.json")
    impl_lines.append("- adaptive_learning_evidence.json")
    impl_lines.append("- adaptive_rules_evidence.json")
    impl_lines.append("- gateway_e2e_evidence.json")
    impl_lines.append("- failure_handling_evidence.json")
    impl_lines.append("- audit_quarantine_evidence.json")
    impl_lines.append("- vulnerability_assessment.md")
    impl_lines.append("- recommendations.md")
    impl_lines.append("- implementation_notes.md (本檔)")
    impl_lines.append("- file_hash_manifest.json")
    (RESULTS_DIR / "implementation_notes.md").write_text("\n".join(impl_lines), encoding="utf-8")

    # 輸出摘要
    print()
    print("=" * 70)
    print("Stage 13 測試完成")
    print("=" * 70)
    print(f"總計：{total}, PASS：{passed}, FAIL：{failed}, NOT TESTED：{not_tested}, NEEDS INVESTIGATION：{needs_investigation}")
    print(f"結果檔案：{RESULTS_DIR}")
    return test_report


if __name__ == "__main__":
    main()
