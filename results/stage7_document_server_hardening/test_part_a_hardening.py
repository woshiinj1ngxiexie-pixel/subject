#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Part A: document_server 符號連結防護補強測試
分別驗證補強前與補強後的 server.py 行為。
結果存入 results/stage7_document_server_hardening/

不修改 test_client.py。
不放寬任何既有權限。
只使用無敏感測試檔案。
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

RESULTS_DIR = Path(__file__).resolve().parent
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

DOCUMENTS_DIR = PROJECT_DIR / "my_mcp_server" / "documents"
SERVER_CURRENT = PROJECT_DIR / "my_mcp_server" / "server.py"
SERVER_BACKUP = None
for b in sorted(PROJECT_DIR.glob("my_mcp_server/server.py.bak.pre_symlink_fix_*")):
    SERVER_BACKUP = b
    break

start_time = datetime.now(timezone.utc).isoformat()
test_results = []


def record_test(phase, name, expected, actual, passed, evidence=""):
    test_results.append({
        "phase": phase,  # "before" or "after"
        "test": name,
        "expected": expected,
        "actual": actual,
        "passed": bool(passed),
        "evidence": evidence,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })
    status = "PASS" if passed else "FAIL"
    print(f"[{status}] [{phase.upper()}] {name}: expected={expected}, actual={actual}" + (f" | {evidence}" if evidence else ""))


# ============================================================
# 建立測試檔案與符號連結
# ============================================================
def setup_test_files():
    """建立補強測試所需的檔案與符號連結（僅無敏感內容）。"""
    # 允許的檔案（已在之前建立，這裡確認存在）
    allowed_file = DOCUMENTS_DIR / "stage7_allowed.txt"
    if not allowed_file.exists():
        allowed_file.write_text(
            "Stage 7 Document Server Symlink Hardening - Authorized Test File\n"
            "This is a non-sensitive test file inside the documents/ allowed directory.\n"
            "Content: doc_server_allowed_test_001\n",
            encoding="utf-8",
        )

    # 目錄外的檔案（符號連結目標）
    outside_file = PROJECT_DIR / "my_mcp_server" / "stage7_outside.txt"
    if not outside_file.exists():
        outside_file.write_text(
            "Stage 7 Document Server Symlink Hardening - Outside File\n"
            "This file is located OUTSIDE the documents/ directory.\n"
            "Content: doc_server_outside_test_002\n",
            encoding="utf-8",
        )

    # 符號連結：documents/stage7_symlink_to_outside.txt -> ../stage7_outside.txt
    symlink_path = DOCUMENTS_DIR / "stage7_symlink_to_outside.txt"
    if symlink_path.exists() or symlink_path.is_symlink():
        symlink_path.unlink()
    try:
        os.symlink(str(outside_file), symlink_path)
    except OSError as e:
        print(f"[警告] 無法建立符號連結：{e}")

    return allowed_file, outside_file, symlink_path


# ============================================================
# 補強後：直接匯入當前 server.py 測試
# ============================================================
def run_after_hardening_unit_tests(allowed_file, outside_file, symlink_path):
    print("\n=== Part A 補強後：直接匯入 server.py 單元測試 ===")

    import importlib.util

    # 使用 venv 的 site-packages，以便 import mcp.server.fastmcp
    venv_site = PROJECT_DIR / "my_mcp_server" / ".venv" / "lib" / "python3.14" / "site-packages"
    if venv_site.exists():
        sys.path.insert(0, str(venv_site))

    spec = importlib.util.spec_from_file_location("server_hardened", str(SERVER_CURRENT))
    mod = importlib.util.module_from_spec(spec)
    os.environ.setdefault("MCP_HMAC_SECRET", "stage7-test-key-0123456789abcdef")
    os.environ.setdefault("MCP_HMAC_KEY_ID", "default")
    spec.loader.exec_module(mod)

    _has_symlink_component = mod._has_symlink_component

    # 測試：符號連結元件檢查
    symlink_has = _has_symlink_component(symlink_path)
    record_test(
        "after", "符號連結元件檢查 (_has_symlink_component)",
        "True (偵測到符號連結)",
        f"_has_symlink_component={symlink_has}",
        symlink_has is True,
        evidence=f"symlink={symlink_path} -> {outside_file}",
    )

    # 普通檔案不應有符號連結
    normal_has = _has_symlink_component(allowed_file)
    record_test(
        "after", "普通檔案無符號連結 (_has_symlink_component)",
        "False (無符號連結)",
        f"_has_symlink_component={normal_has}",
        normal_has is False,
        evidence=f"file={allowed_file}",
    )

    # get_document_info：授權檔案應成功
    try:
        info_result = mod.get_document_info("stage7_allowed.txt")
        info_parsed = json.loads(info_result)
        info_ok = info_parsed.get("content", {}).get("filename") == "stage7_allowed.txt"
        record_test(
            "after", "get_document_info 授權檔案",
            "ACCEPT (回傳檔案資訊)",
            f"content={info_parsed.get('content')}",
            info_ok,
            evidence=f"_integrity 存在={{'_integrity' in info_parsed}}",
        )
    except Exception as e:
        record_test(
            "after", "get_document_info 授權檔案",
            "ACCEPT (回傳檔案資訊)",
            f"例外：{{type(e).__name__}}: {e}",
            False,
        )

    # get_document_info：符號連結應拒絕
    try:
        mod.get_document_info("stage7_symlink_to_outside.txt")
        record_test(
            "after", "get_document_info 符號連結",
            "REJECT (拋出 ValueError)",
            "未拋出例外（漏洞）",
            False,
        )
    except ValueError as e:
        record_test(
            "after", "get_document_info 符號連結",
            "REJECT (拋出 ValueError)",
            f"ValueError: {e}",
            "symbolic link" in str(e).lower() or "Access denied" in str(e),
        )
    except Exception as e:
        record_test(
            "after", "get_document_info 符號連結",
            "REJECT (拋出 ValueError)",
            f"{{type(e).__name__}}: {e}",
            False,
        )

    # get_document_info：路徑穿越應拒絕
    try:
        mod.get_document_info("../stage7_outside.txt")
        record_test(
            "after", "get_document_info 路徑穿越",
            "REJECT (拋出 ValueError)",
            "未拋出例外（漏洞）",
            False,
        )
    except ValueError as e:
        record_test(
            "after", "get_document_info 路徑穿越",
            "REJECT (拋出 ValueError)",
            f"ValueError: {e}",
            "Access denied" in str(e),
        )
    except Exception as e:
        record_test(
            "after", "get_document_info 路徑穿越",
            "REJECT (拋出 ValueError)",
            f"{{type(e).__name__}}: {e}",
            False,
        )

    # get_document_info：不存在的檔案應拒絕
    try:
        mod.get_document_info("nonexistent.txt")
        record_test(
            "after", "get_document_info 不存在檔案",
            "REJECT (拋出 FileNotFoundError)",
            "未拋出例外（漏洞）",
            False,
        )
    except FileNotFoundError as e:
        record_test(
            "after", "get_document_info 不存在檔案",
            "REJECT (拋出 FileNotFoundError)",
            f"FileNotFoundError: {e}",
            True,
        )
    except Exception as e:
        record_test(
            "after", "get_document_info 不存在檔案",
            "REJECT (拋出 FileNotFoundError)",
            f"{{type(e).__name__}}: {e}",
            False,
        )

    # read_document：授權檔案應成功
    try:
        read_result = mod.read_document("stage7_allowed.txt")
        read_parsed = json.loads(read_result)
        read_ok = "doc_server_allowed_test_001" in read_parsed.get("content", "")
        record_test(
            "after", "read_document 授權檔案",
            "ACCEPT (回傳檔案內容)",
            f"內容包含測試標記={{read_ok}}, _integrity 存在={{'_integrity' in read_parsed}}",
            read_ok,
        )
    except Exception as e:
        record_test(
            "after", "read_document 授權檔案",
            "ACCEPT (回傳檔案內容)",
            f"例外：{{type(e).__name__}}: {e}",
            False,
        )

    # read_document：符號連結應拒絕
    try:
        mod.read_document("stage7_symlink_to_outside.txt")
        record_test(
            "after", "read_document 符號連結",
            "REJECT (拋出 ValueError)",
            "未拋出例外（漏洞）",
            False,
        )
    except ValueError as e:
        record_test(
            "after", "read_document 符號連結",
            "REJECT (拋出 ValueError)",
            f"ValueError: {e}",
            "symbolic link" in str(e).lower() or "Access denied" in str(e),
        )
    except Exception as e:
        record_test(
            "after", "read_document 符號連結",
            "REJECT (拋出 ValueError)",
            f"{{type(e).__name__}}: {e}",
            False,
        )

    return mod


# ============================================================
# 補強前：驗證備份檔缺少符號連結檢查
# ============================================================
def run_before_hardening_analysis():
    print("\n=== Part A 補強前：備份檔分析（參照）===")

    if SERVER_BACKUP is None:
        record_test(
            "before", "備份檔存在性",
            "存在補強前備份檔",
            "未找到備份檔",
            False,
        )
        return

    backup_content = SERVER_BACKUP.read_text(encoding="utf-8")
    has_symlink_func = "_has_symlink_component" in backup_content
    has_symlink_check = "is_symlink" in backup_content or "symbolic link" in backup_content.lower()

    record_test(
        "before", "備份檔缺少符號連結檢查函式",
        "沒有 _has_symlink_component",
        f"有函式={has_symlink_func}",
        has_symlink_func is False,
        f"備份檔={SERVER_BACKUP.name}",
    )

    record_test(
        "before", "備份檔 get_document_info/read_document 無符號連結檢查",
        "沒有 is_symlink 檢查",
        f"有 is_symlink={has_symlink_check}",
        has_symlink_check is False,
        "補強前僅有 realpath/commonpath",
    )

    # 確認備份檔仍有 realpath/commonpath
    has_realpath = "os.path.realpath" in backup_content
    has_commonpath = "os.path.commonpath" in backup_content
    record_test(
        "before", "備份檔保留 realpath/commonpath",
        "有 realpath 和 commonpath",
        f"realpath={has_realpath}, commonpath={has_commonpath}",
        has_realpath and has_commonpath,
    )


# ============================================================
# 補強前：透過 subprocess 執行備份檔 server 測試符號連結漏洞
# ============================================================
async def run_before_hardening_integration(allowed_file, outside_file, symlink_path):
    print("\n=== Part A 補強前：備份檔 server 子處理程序測試（參照，預期有漏洞）===")

    if SERVER_BACKUP is None:
        print("[跳過] 無備份檔，無法執行補強前整合測試")
        return

    env = os.environ.copy()
    env["MCP_HMAC_SECRET"] = "stage7-test-key-0123456789abcdef"
    env["MCP_GUARD_MODE"] = "on"

    from proxy_stdio import MCPStdioProxy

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
        str(SERVER_BACKUP),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
        cwd=str(PROJECT_DIR),
    )
    await asyncio.sleep(0.5)

    try:
        await server_send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        await server_send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})

        # 符號連結：補強前預期會被允許（漏洞）
        resp = await server_send(proc, {
            "jsonrpc": "2.0", "id": 10,
            "method": "tools/call",
            "params": {"name": "read_document", "arguments": {"filename": "stage7_symlink_to_outside.txt"}},
        })

        symlink_allowed = False
        if isinstance(resp, dict) and "result" in resp:
            result_text = ""
            for item in resp["result"].get("content", []):
                if isinstance(item, dict) and item.get("type") == "text":
                    result_text = item.get("text", "")
            # 若能讀到 outside 檔案內容，代表符號連結逃逸成功（漏洞）
            symlink_allowed = "doc_server_outside_test_002" in result_text

        record_test(
            "before", "read_document 符號連結 (整合，預期漏洞)",
            "ACCEPT（補強前有漏洞，符號連結逃逸成功）",
            f"symlink_allowed={symlink_allowed}",
            symlink_allowed is True,
            f"response={str(resp)[:200]}",
        )

        # 授權檔案：補強前也應允許
        resp2 = await server_send(proc, {
            "jsonrpc": "2.0", "id": 11,
            "method": "tools/call",
            "params": {"name": "read_document", "arguments": {"filename": "stage7_allowed.txt"}},
        })

        allowed_ok = False
        if isinstance(resp2, dict) and "result" in resp2:
            result_text = ""
            for item in resp2["result"].get("content", []):
                if isinstance(item, dict) and item.get("type") == "text":
                    result_text = item.get("text", "")
            allowed_ok = "doc_server_allowed_test_001" in result_text

        record_test(
            "before", "read_document 授權檔案 (整合，預期 ACCEPT)",
            "ACCEPT",
            f"allowed_ok={allowed_ok}",
            allowed_ok is True,
        )

    finally:
        proc.stdin.close()
        await proc.wait()


# ============================================================
# 補強後：透過 subprocess 執行當前 server 測試
# ============================================================
async def run_after_hardening_integration(allowed_file, outside_file, symlink_path):
    print("\n=== Part A 補強後：當前 server 子處理程序測試 ===")

    env = os.environ.copy()
    env["MCP_HMAC_SECRET"] = "stage7-test-key-0123456789abcdef"
    env["MCP_GUARD_MODE"] = "on"

    from proxy_stdio import MCPStdioProxy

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
        str(SERVER_CURRENT),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
        cwd=str(PROJECT_DIR),
    )
    await asyncio.sleep(0.5)

    try:
        await server_send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        await server_send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})

        # 符號連結：補強後預期被拒絕
        resp = await server_send(proc, {
            "jsonrpc": "2.0", "id": 20,
            "method": "tools/call",
            "params": {"name": "read_document", "arguments": {"filename": "stage7_symlink_to_outside.txt"}},
        })

        symlink_rejected = False
        if isinstance(resp, dict) and "error" in resp:
            symlink_rejected = True
        elif isinstance(resp, dict) and "result" in resp:
            result_text = ""
            for item in resp["result"].get("content", []):
                if isinstance(item, dict) and item.get("type") == "text":
                    result_text = item.get("text", "")
            # 內容被替換為阻擋訊息或包含 Access denied
            symlink_rejected = "Access denied" in result_text or "阻擋" in result_text

        record_test(
            "after", "read_document 符號連結 (整合，預期 REJECT)",
            "REJECT (伺服器拒絕符號連結)",
            f"symlink_rejected={symlink_rejected}",
            symlink_rejected is True,
            f"response={str(resp)[:200]}",
        )

        # 授權檔案：補強後應允許
        resp2 = await server_send(proc, {
            "jsonrpc": "2.0", "id": 21,
            "method": "tools/call",
            "params": {"name": "read_document", "arguments": {"filename": "stage7_allowed.txt"}},
        })

        allowed_ok = False
        if isinstance(resp2, dict) and "result" in resp2:
            result_text = ""
            for item in resp2["result"].get("content", []):
                if isinstance(item, dict) and item.get("type") == "text":
                    result_text = item.get("text", "")
            allowed_ok = "doc_server_allowed_test_001" in result_text

        record_test(
            "after", "read_document 授權檔案 (整合，預期 ACCEPT)",
            "ACCEPT",
            f"allowed_ok={allowed_ok}",
            allowed_ok is True,
        )

    finally:
        proc.stdin.close()
        await proc.wait()


# ============================================================
# 清理符號連結
# ============================================================
def cleanup(symlink_path):
    if symlink_path.exists() or symlink_path.is_symlink():
        symlink_path.unlink()


# ============================================================
# 主程式
# ============================================================
async def main():
    print(f"Part A document_server 符號連結防護補強測試 開始：{start_time}")
    print(f"專案目錄：{PROJECT_DIR}")
    print(f"結果目錄：{RESULTS_DIR}")
    print(f"補強前備份：{SERVER_BACKUP}")

    allowed_file, outside_file, symlink_path = setup_test_files()

    # 補強前分析（備份檔）
    run_before_hardening_analysis()

    # 補強前整合測試（備份檔 server 子處理程序）
    await run_before_hardening_integration(allowed_file, outside_file, symlink_path)

    # 補強後單元測試（直接匯入）
    run_after_hardening_unit_tests(allowed_file, outside_file, symlink_path)

    # 補強後整合測試（當前 server 子處理程序）
    await run_after_hardening_integration(allowed_file, outside_file, symlink_path)

    # 清理符號連結（不留在專案中）
    cleanup(symlink_path)

    # ============================================================
    # 彙總報告
    # ============================================================
    print("\n" + "=" * 60)
    print("Part A 測試報告彙總")
    print("=" * 60)

    after_tests = [t for t in test_results if t["phase"] == "after"]
    before_tests = [t for t in test_results if t["phase"] == "before"]

    after_passed = all(t["passed"] for t in after_tests)
    before_passed = all(t["passed"] for t in before_tests)

    print(f"\n補強前（before）測試：{sum(1 for t in before_tests if t['passed'])}/{len(before_tests)} 通過")
    print(f"補強後（after）測試：{sum(1 for t in after_tests if t['passed'])}/{len(after_tests)} 通過")

    # 儲存 JSON 報告
    report = {
        "part": "A",
        "stage": "stage7_document_server_hardening",
        "start_time": start_time,
        "end_time": datetime.now(timezone.utc).isoformat(),
        "results_dir": str(RESULTS_DIR),
        "backup_file": str(SERVER_BACKUP) if SERVER_BACKUP else None,
        "summary": {
            "before_passed": before_passed,
            "before_total": len(before_tests),
            "after_passed": after_passed,
            "after_total": len(after_tests),
        },
        "details": test_results,
    }
    (RESULTS_DIR / "test_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 儲存文字報告
    lines = []
    lines.append("Part A: document_server 符號連結防護補強測試報告")
    lines.append("=" * 50)
    lines.append(f"開始時間：{start_time}")
    lines.append(f"結束時間：{report['end_time']}")
    lines.append(f"補強前備份：{SERVER_BACKUP}")
    lines.append("")
    lines.append("補強內容：")
    lines.append("- 新增 _has_symlink_component(path) 函式：檢查路徑中是否有任何元件為符號連結")
    lines.append("- 在 get_document_info 與 read_document 中加入符號連結檢查")
    lines.append("- 保留原本 realpath/commonpath 路徑限制")
    lines.append("- 未放寬任何既有權限")
    lines.append("")
    lines.append("測試結果表（補強後 after）：")
    lines.append("| 測試 | 預期結果 | 實際結果 | 是否通過 |")
    for t in after_tests:
        lines.append(f"| {t['test']} | {t['expected']} | {t['actual']} | {'通過' if t['passed'] else '未通過'} |")
    lines.append("")
    lines.append("補強前（before）參照結果：")
    for t in before_tests:
        lines.append(f"| {t['test']} | {t['expected']} | {t['actual']} | {'通過' if t['passed'] else '未通過'} |")
    lines.append("")
    lines.append("測試使用的程式及函式：")
    lines.append("- my_mcp_server/server.py:_has_symlink_component(path)")
    lines.append("- my_mcp_server/server.py:get_document_info(filename)")
    lines.append("- my_mcp_server/server.py:read_document(filename)")
    lines.append("")
    lines.append("單元測試與整合測試區分：")
    lines.append("- 補強後單元測試：直接匯入 server.py，測試 _has_symlink_component / get_document_info / read_document")
    lines.append("- 補強後整合測試：真實 server.py 子處理程序 → 透過 MCP 工具呼叫驗證")
    lines.append("- 補強前參照：備份檔 server.py.bak.pre_symlink_fix_*，確認缺少符號連結檢查（漏洞存在）")
    lines.append("")
    lines.append(f"測試結果檔案位置：{RESULTS_DIR / 'test_report.json'}")
    lines.append("")
    all_ok = after_passed
    lines.append(f"整體結果（補強後）：{'全部通過' if all_ok else '有項目未通過'}")

    (RESULTS_DIR / "test_report.txt").write_text("\n".join(lines), encoding="utf-8")

    print(f"\n結果已存入：{RESULTS_DIR / 'test_report.json'}")
    print(f"結果已存入：{RESULTS_DIR / 'test_report.txt'}")
    print(f"\n整體結果（補強後）：{'全部通過' if all_ok else '有項目未通過'}")

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
