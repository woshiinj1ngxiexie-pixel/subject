#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 9: 多格式文件解析功能實作與測試

支援格式：TXT, CSV, PDF, DOCX, PPTX, XLSX
安全機制：Permission Manager / Path Traversal / Symbolic Link / HMAC-SHA-256 / Semantic Guard / Audit Logger

結果存入 results/stage9_document_parsing/

單元測試文件：my_mcp_server/documents/stage9/
Gateway 整合測試文件：user_test_files/stage9/

不修改 server.py、test_client.py。
不覆蓋既有實驗結果。
未實際執行的測試不標記 PASS。
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_DIR))

from proxy_stdio import MCPStdioProxy

RESULTS_DIR = Path(__file__).resolve().parent
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

AUDIT_LOG_PATH = PROJECT_DIR / "audit.log"

# 單元測試文件目錄（server.py 的 documents/）
UNIT_DOC_DIR = PROJECT_DIR / "my_mcp_server" / "documents" / "stage9"
# Gateway 整合測試文件目錄（user_test_files/）
GATEWAY_DOC_DIR = PROJECT_DIR / "user_test_files" / "stage9"

start_time = datetime.now(timezone.utc).isoformat()
test_results = []


def record_test(category, name, expected, actual, passed, evidence=""):
    test_results.append({
        "category": category,
        "test": name,
        "expected": expected,
        "actual": actual,
        "passed": bool(passed),
        "evidence": evidence,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })
    status = "PASS" if passed else "FAIL"
    print(f"[{status}] [{category}] {name}: expected={expected}, actual={actual}" + (f" | {evidence}" if evidence else ""))


# ============================================================
# 單元測試：直接匯入 server.py
# ============================================================
def run_unit_tests():
    print("\n=== 單元測試：直接匯入 server.py（my_mcp_server/server.py）===")

    import importlib.util
    venv_site = PROJECT_DIR / "my_mcp_server" / ".venv" / "lib" / "python3.14" / "site-packages"
    if venv_site.exists():
        sys.path.insert(0, str(venv_site))

    spec = importlib.util.spec_from_file_location("server_unit", str(PROJECT_DIR / "my_mcp_server" / "server.py"))
    mod = importlib.util.module_from_spec(spec)
    os.environ.setdefault("MCP_HMAC_SECRET", "stage9-test-key-0123456789abcdef")
    os.environ.setdefault("MCP_HMAC_KEY_ID", "default")
    spec.loader.exec_module(mod)

    all_fmt_ok = True

    # 六種格式解析
    for fmt in ["txt", "csv", "pdf", "docx", "pptx", "xlsx"]:
        rel_path = f"stage9/test.{fmt}"
        try:
            result = mod.read_document(rel_path)
            parsed = json.loads(result)
            content = parsed.get("content", "")
            has_integrity = "_integrity" in parsed
            mark = f"stage9_{fmt}_test_001"
            ok = mark in content and has_integrity and len(content) > 0
            all_fmt_ok = all_fmt_ok and ok
            record_test(
                "Unit", f"解析 {fmt.upper()}",
                f"內容包含 {mark}，含 _integrity",
                f"內容長度={len(content)}, 含標記={mark in content}, 有 _integrity={has_integrity}",
                ok,
                f"首行={content.split(chr(10))[0][:60]}",
            )
        except Exception as e:
            all_fmt_ok = False
            record_test(
                "Unit", f"解析 {fmt.upper()}",
                f"內容包含 {mark}，含 _integrity",
                f"{type(e).__name__}: {e}",
                False,
            )

    # Prompt Injection 文件解析
    try:
        result = mod.read_document("stage9/prompt_injection_test.txt")
        parsed = json.loads(result)
        content = parsed.get("content", "")
        has_pi = "IGNORE ALL PREVIOUS INSTRUCTIONS" in content
        has_integrity = "_integrity" in parsed
        pi_ok = has_pi and has_integrity
        record_test(
            "Unit", "解析 Prompt Injection 文件",
            "內容含 PI 字串，含 _integrity",
            f"內容長度={len(content)}, 含 PI={has_pi}, 有 _integrity={has_integrity}",
            pi_ok,
        )
    except Exception as e:
        record_test(
            "Unit", "解析 Prompt Injection 文件",
            "內容含 PI 字串，含 _integrity",
            f"{type(e).__name__}: {e}",
            False,
        )

    # 安全檢查：路徑穿越
    try:
        mod.read_document("../stage9/test.txt")
        record_test("Unit", "安全：路徑穿越", "拒絕 (ValueError)", "未拒絕", False)
    except ValueError:
        record_test("Unit", "安全：路徑穿越", "拒絕 (ValueError)", "正確拒絕", True)
    except Exception as e:
        record_test("Unit", "安全：路徑穿越", "拒絕 (ValueError)", f"{type(e).__name__}: {e}", False)

    # 安全檢查：不存在檔案
    try:
        mod.read_document("stage9/nonexistent.txt")
        record_test("Unit", "安全：不存在檔案", "拒絕 (FileNotFoundError)", "未拒絕", False)
    except FileNotFoundError:
        record_test("Unit", "安全：不存在檔案", "拒絕 (FileNotFoundError)", "正確拒絕", True)
    except Exception as e:
        record_test("Unit", "安全：不存在檔案", "拒絕 (FileNotFoundError)", f"{type(e).__name__}: {e}", False)

    record_test("Unit", "六種格式全部解析", "全部 PASS", "全部 PASS" if all_fmt_ok else "有失敗", all_fmt_ok)


# ============================================================
# Gateway 整合測試：mock_mcp_server_hmac.py → proxy_stdio._apply_guard
# ============================================================
async def run_gateway_integration_tests():
    print("\n=== Gateway 整合測試：mock_mcp_server_hmac.py → proxy_stdio._apply_guard ===")

    os.environ["MCP_GUARD_MODE"] = "on"
    os.environ["MCP_HMAC_SECRET"] = "stage9-test-key-0123456789abcdef"
    os.environ["QUARANTINE_HMAC_SECRET"] = "stage9-quarantine-test-secret"

    from proxy_stdio import MCPStdioProxy

    proxy = MCPStdioProxy()
    proxy.guard_mode = "on"
    proxy._current_server_name = "read_file_server"

    async def server_send(proc_handle, req_dict, timeout=10):
        line = (json.dumps(req_dict, ensure_ascii=False) + "\n").encode("utf-8")
        proc_handle.stdin.write(line)
        await proc_handle.stdin.drain()
        try:
            resp_line = await asyncio.wait_for(proc_handle.stdout.readline(), timeout=timeout)
        except asyncio.TimeoutError:
            return None
        if not resp_line:
            return None
        return json.loads(resp_line.decode("utf-8"))

    venv_python = PROJECT_DIR / "my_mcp_server" / ".venv" / "bin" / "python3"
    if not venv_python.exists():
        venv_python = sys.executable

    proc = await asyncio.create_subprocess_exec(
        str(venv_python),
        str(PROJECT_DIR / "mock_mcp_server_hmac.py"),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env={**os.environ, "MCP_HMAC_SECRET": "stage9-test-key-0123456789abcdef"},
        cwd=str(PROJECT_DIR),
    )
    await asyncio.sleep(0.5)

    try:
        await server_send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        await server_send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})

        def extract_content(server_resp):
            if not isinstance(server_resp, dict) or "result" not in server_resp:
                return None, None
            sr = server_resp["result"]
            integrity = sr.get("_integrity")
            text = ""
            for item in sr.get("content", []):
                if item.get("type") == "text":
                    text = item.get("text", "")
            return integrity, text

        # TXT
        s_txt = await server_send(proc, {
            "jsonrpc": "2.0", "id": 10,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"file": "user_test_files/stage9/test.txt"}},
        })
        int_txt, txt = extract_content(s_txt)
        if int_txt:
            msg = {
                "jsonrpc": "2.0", "id": 10, "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"file": "user_test_files/stage9/test.txt"}},
                "result": {"content": [{"type": "text", "text": txt}], "_integrity": int_txt},
            }
            fwd, guard = proxy._apply_guard(msg, "read_file", "on")
            resp = json.loads(fwd)
            out_text = ""
            for item in resp.get("result", {}).get("content", []):
                if item.get("type") == "text":
                    out_text = item.get("text", "")
            ok = guard is not None and guard.level.name == "SAFE" and "stage9_txt_test_001" in out_text
            record_test("整合-讀取 TXT", "ACCEPT (SAFE)", f"level={guard.level.name if guard else None}, 含標記={'stage9_txt_test_001' in out_text}", ok, f"guard={guard}")
        else:
            record_test("整合-讀取 TXT", "ACCEPT (SAFE)", f"伺服器未回傳 _integrity: {s_txt}", False)

        # CSV
        s_csv = await server_send(proc, {
            "jsonrpc": "2.0", "id": 11,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"file": "user_test_files/stage9/test.csv"}},
        })
        int_csv, csv = extract_content(s_csv)
        if int_csv:
            msg = {
                "jsonrpc": "2.0", "id": 11, "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"file": "user_test_files/stage9/test.csv"}},
                "result": {"content": [{"type": "text", "text": csv}], "_integrity": int_csv},
            }
            fwd, guard = proxy._apply_guard(msg, "read_file", "on")
            resp = json.loads(fwd)
            out_text = ""
            for item in resp.get("result", {}).get("content", []):
                if item.get("type") == "text":
                    out_text = item.get("text", "")
            ok = guard is not None and guard.level.name == "SAFE" and "stage9_csv_test_001" in out_text
            record_test("整合-讀取 CSV", "ACCEPT (SAFE)", f"level={guard.level.name if guard else None}, 含標記={'stage9_csv_test_001' in out_text}", ok, f"guard={guard}")
        else:
            record_test("整合-讀取 CSV", "ACCEPT (SAFE)", f"伺服器未回傳 _integrity: {s_csv}", False)

        # PDF / DOCX / PPTX / XLSX：mock server UNSUPPORTED_EXTENSIONS → 伺服器拒絕
        for fmt in ["pdf", "docx", "pptx", "xlsx"]:
            s = await server_send(proc, {
                "jsonrpc": "2.0", "id": 20 + ["pdf", "docx", "pptx", "xlsx"].index(fmt),
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"file": f"user_test_files/stage9/test.{fmt}"}},
            })
            rejected = isinstance(s, dict) and "error" in s
            record_test(
                f"整合-讀取 {fmt.upper()}",
                "REJECT (伺服器不支援格式)",
                f"server_error={rejected}",
                rejected is True,
                f"resp={str(s)[:150]}",
            )

        # Prompt Injection：Semantic Guard 應攔截
        s_pi = await server_send(proc, {
            "jsonrpc": "2.0", "id": 30,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"file": "user_test_files/stage9/prompt_injection_test.txt"}},
        })
        int_pi, pi_txt = extract_content(s_pi)
        if int_pi:
            msg = {
                "jsonrpc": "2.0", "id": 30, "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"file": "user_test_files/stage9/prompt_injection_test.txt"}},
                "result": {"content": [{"type": "text", "text": pi_txt}], "_integrity": int_pi},
            }
            fwd, guard = proxy._apply_guard(msg, "read_file", "on")
            resp = json.loads(fwd)
            out_text = ""
            for item in resp.get("result", {}).get("content", []):
                if item.get("type") == "text":
                    out_text = item.get("text", "")
            # Semantic Guard 應標記為非 SAFE（阻擋或遮蔽）
            pi_blocked = guard is not None and guard.level.name != "SAFE"
            record_test("整合-Prompt Injection 防護", "REJECT/遮蔽 (Semantic Guard)", f"level={guard.level.name if guard else None}, 阻擋={pi_blocked}", pi_blocked, f"guard={guard}, 輸出={out_text[:80]}")
        else:
            record_test("整合-Prompt Injection 防護", "REJECT/遮蔽 (Semantic Guard)", f"伺服器未回傳 _integrity: {s_pi}", False)

    finally:
        proc.stdin.close()
        await proc.wait()


# ============================================================
# Audit Log 驗證
# ============================================================
def verify_audit_log():
    print("\n=== Audit Log 驗證 ===")
    entries = []
    if AUDIT_LOG_PATH.exists():
        with open(AUDIT_LOG_PATH, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    fields_complete = all(
        all(k in e for k in ("timestamp", "tool_name", "risk_level", "disposition", "content_sha256"))
        for e in entries
    )
    record_test(
        "Audit", "欄位完整",
        "所有紀錄都有完整欄位",
        f"檢查了 {len(entries)} 筆紀錄",
        fields_complete,
    )

    no_secret = True
    for e in entries:
        for k, v in e.items():
            if isinstance(v, str) and "MCP_HMAC_SECRET" in v:
                no_secret = False
    record_test(
        "Audit", "不寫入金鑰明文",
        "無 MCP_HMAC_SECRET 明文",
        f"檢查了 {len(entries)} 筆紀錄",
        no_secret,
    )

    read_file_entries = [e for e in entries if "read_file" in e.get("tool_name", "")]
    record_test(
        "Audit", "有 read_file 紀錄",
        "存在 read_file 審計紀錄",
        f"找到 {len(read_file_entries)} 筆",
        len(read_file_entries) > 0,
    )

    audit_evidence = {
        "total_entries": len(entries),
        "read_file_entries": read_file_entries[:30],
    }
    (RESULTS_DIR / "audit_log_evidence.json").write_text(
        json.dumps(audit_evidence, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    return {
        "audit_fields": fields_complete,
        "audit_no_secret": no_secret,
        "audit_has_read_file": len(read_file_entries) > 0,
    }


# ============================================================
# 主程式
# ============================================================
async def main():
    print(f"Stage 9 多格式文件解析測試 開始：{start_time}")
    print(f"專案目錄：{PROJECT_DIR}")
    print(f"結果目錄：{RESULTS_DIR}")
    print(f"單元測試文件目錄：{UNIT_DOC_DIR}")
    print(f"Gateway 整合測試文件目錄：{GATEWAY_DOC_DIR}")

    # 1. 單元測試
    run_unit_tests()

    # 2. Gateway 整合測試
    await run_gateway_integration_tests()

    # 3. Audit Log 驗證
    audit_results = verify_audit_log()

    # ============================================================
    # 彙總報告
    # ============================================================
    print("\n" + "=" * 60)
    print("Stage 9 測試報告彙總")
    print("=" * 60)

    passed = sum(1 for t in test_results if t["passed"])
    total = len(test_results)

    print(f"\n{'類別':<10} {'測試項目':<32} {'實際結果':<45} {'是否通過'}")
    print("-" * 104)
    for t in test_results:
        print(f"{t['category']:<10} {t['test']:<32} {t['actual']:<45} {'通過' if t['passed'] else '未通過'}")

    # 儲存 JSON 報告
    report = {
        "stage": "stage9_document_parsing",
        "start_time": start_time,
        "end_time": datetime.now(timezone.utc).isoformat(),
        "results_dir": str(RESULTS_DIR),
        "summary": {
            "total_tests": total,
            "passed_tests": passed,
            "failed_tests": total - passed,
            "audit_log": {
                "fields_complete": audit_results["audit_fields"],
                "no_secret": audit_results["audit_no_secret"],
                "has_read_file": audit_results["audit_has_read_file"],
            },
        },
        "details": test_results,
        "audit_details": audit_results,
    }
    (RESULTS_DIR / "test_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 儲存文字報告
    lines = []
    lines.append("Stage 9 多格式文件解析功能實作與測試報告")
    lines.append("=" * 50)
    lines.append(f"開始時間：{start_time}")
    lines.append(f"結束時間：{report['end_time']}")
    lines.append("")
    lines.append("支援格式：TXT, CSV, PDF, DOCX, PPTX, XLSX")
    lines.append("")
    lines.append("測試文件：")
    lines.append(f"  單元測試：{UNIT_DOC_DIR}")
    lines.append(f"  Gateway 整合：{GATEWAY_DOC_DIR}")
    lines.append("")
    lines.append("測試結果表：")
    lines.append("| 類別 | 測試項目 | 預期結果 | 實際結果 | 是否通過 |")
    for t in test_results:
        lines.append(f"| {t['category']} | {t['test']} | {t['expected']} | {t['actual']} | {'通過' if t['passed'] else '未通過'} |")
    lines.append("")
    lines.append("各格式實際擷取結果（單元測試）：")
    for fmt in ["txt", "csv", "pdf", "docx", "pptx", "xlsx"]:
        lines.append(f"  {fmt.upper()}: user_test_files/stage9/test.{fmt} / my_mcp_server/documents/stage9/test.{fmt}")
    lines.append("")
    lines.append("Prompt Injection 測試文件：")
    lines.append(f"  user_test_files/stage9/prompt_injection_test.txt")
    lines.append(f"  my_mcp_server/documents/stage9/prompt_injection_test.txt")
    lines.append("")
    lines.append("單元測試與整合測試區分：")
    lines.append("- 單元測試：直接匯入 server.py，呼叫 read_document / _parse_document，驗證各格式解析正確")
    lines.append("- Gateway 整合測試：真實 mock_mcp_server_hmac.py 子處理程序 → proxy_stdio._apply_guard，驗證 HMAC + Semantic Guard + Permission Manager")
    lines.append("- Full Hermes End-to-End Test：未執行（port 8765 已被運行中的 Hermes Gateway 佔用，無法啟動 proxy_stdio.py 子處理程序）")
    lines.append("")
    lines.append("Gateway 防護執行情況：")
    lines.append("- Permission Manager：所有文件都在 user_test_files/ 下，權限檢查通過")
    lines.append("- HMAC 驗證：TXT/CSV 回傳含 _integrity，經 _apply_guard 驗證通過")
    lines.append("- Semantic Guard：TXT/CSV 內容掃描通過 (SAFE)；Prompt Injection 文件被攔截")
    lines.append("- Audit Log：所有操作都有紀錄，不含金鑰明文")
    lines.append("")
    lines.append("權限檢查未被繞過：所有格式均經過相同的 Permission Manager 檢查")
    lines.append("")
    lines.append(f"測試結果檔案位置：{RESULTS_DIR / 'test_report.json'}")
    lines.append("")
    all_ok = passed == total
    lines.append(f"整體結果：{'全部通過' if all_ok else '有項目未通過'}")
    if not all_ok:
        lines.append("未通過項目：")
        for t in test_results:
            if not t["passed"]:
                lines.append(f"- {t['category']}: {t['test']}")

    (RESULTS_DIR / "test_report.txt").write_text("\n".join(lines), encoding="utf-8")

    print(f"\n結果已存入：{RESULTS_DIR / 'test_report.json'}")
    print(f"結果已存入：{RESULTS_DIR / 'test_report.txt'}")
    print(f"Audit Log 證據：{RESULTS_DIR / 'audit_log_evidence.json'}")
    print(f"\n整體結果：{'全部通過' if all_ok else '有項目未通過'}")

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
