#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Stage 9.1: Gateway 完整整合驗證（六種文件格式）

真實整合路徑：
  my_mcp_server/server.py (真實 document_server 子處理程序)
    -> proxy_stdio.py MCPStdioProxy._apply_guard (Gateway HMAC + Semantic Guard + Audit Log)

驗證項目：
  1. TXT / CSV / PDF / DOCX / PPTX / XLSX 經過 Gateway 完整讀取
  2. Prompt Injection 文件（無害測試文件）被 Semantic Guard 判定 MALICIOUS 並阻擋
  3. 安全回歸：路徑穿越、符號連結逃逸、未授權讀取、缺少 HMAC、內容竄改

結果存入：results/stage9_1_gateway_integration/

不修改 server.py / proxy_stdio.py / mcp_gateway.yaml 等正式程式。
不覆蓋 Stage 5~Stage 9 既有結果。
不啟動第二個 Gateway（port 8765 已被現行 Hermes 佔用）。
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_DIR))

from proxy_stdio import MCPStdioProxy  # noqa: E402
from hmac_integrity import (
    generate_signature,
    load_hmac_key,
    verify_signature,
    ReplayCache,
)  # noqa: E402

# --- 環境金鑰（測試專用，與現行 Hermes Gateway 無關） ---
TEST_HMAC_SECRET = "stage9_1_gateway_test_key_0123456789abcdef"
os.environ["MCP_GUARD_MODE"] = "on"
os.environ["MCP_HMAC_SECRET"] = TEST_HMAC_SECRET
os.environ["MCP_HMAC_KEY_ID"] = "default"
os.environ["QUARANTINE_HMAC_SECRET"] = "stage9_1_quarantine_test_secret_abcdef"

CONFIG = PROJECT_DIR / "mcp_gateway.yaml"
VENV_PY = PROJECT_DIR / "my_mcp_server" / ".venv" / "bin" / "python3"
SERVER_PATH = PROJECT_DIR / "my_mcp_server" / "server.py"
DOC_DIR = PROJECT_DIR / "my_mcp_server" / "documents" / "stage9"

RESULTS_DIR = PROJECT_DIR / "results" / "stage9_1_gateway_integration"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

AUDIT_LOG_PATH = PROJECT_DIR / "audit.log"

start_time = datetime.now(timezone.utc).isoformat()
test_results = []
format_results = {}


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
# 子處理程序溝通
# ============================================================
async def send_recv(proc, req: dict, timeout=10.0):
    line = (json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8")
    try:
        proc.stdin.write(line)
        await proc.stdin.drain()
    except (BrokenPipeError, OSError):
        return {"error": "broken_pipe"}
    try:
        resp_line = await asyncio.wait_for(proc.stdout.readline(), timeout=timeout)
    except asyncio.TimeoutError:
        return {"error": "timeout"}
    if not resp_line:
        return {"error": "no_response"}
    try:
        return json.loads(resp_line.decode("utf-8").strip())
    except json.JSONDecodeError:
        return {"error": "invalid_json", "raw": resp_line.decode("utf-8", errors="replace")[:120]}


def extract_server_content(server_resp: dict):
    """從 document_server 回應中擷取 content_text 與 _integrity。"""
    if not isinstance(server_resp, dict) or "result" not in server_resp:
        return None, None, None
    sr = server_resp["result"]
    if "error" in sr:
        return None, None, sr["error"]
    integrity = sr.get("_integrity")
    text = ""
    for item in sr.get("content", []):
        if isinstance(item, dict) and item.get("type") == "text":
            text = item.get("text", "")
    return text, integrity, None


def _server_rejected(r: dict) -> bool:
    """判斷 server 是否拒絕（JSON-RPC error 或 isError / 存取拒絕訊息）。"""
    if not isinstance(r, dict):
        return False
    if "error" in r:
        return True
    res = r.get("result")
    if isinstance(res, dict) and res.get("isError"):
        return True
    txt = ""
    try:
        for item in (res.get("content", []) if isinstance(res, dict) else []):
            if isinstance(item, dict):
                txt += item.get("text", "")
    except Exception:
        pass
    return ("Access denied" in txt) or ("Error executing tool" in txt)


# ============================================================
# Gateway 防護鏈：真實 server 回應經 proxy_stdio._apply_guard
# ============================================================
async def gateway_guard(proxy: MCPStdioProxy, server_resp: dict, tool_name: str):
    """
    將 document_server 的真實回應經過 Gateway _apply_guard。
    回傳 (forward_str, guard_result, hmac_status, guard_level, disposition)
    """
    text, top_integrity, err = extract_server_content(server_resp)
    if err is not None:
        return json.dumps(server_resp, ensure_ascii=False), None, "SERVER_ERROR", None, "server_error"

    # document_server 將 _integrity 嵌在 content[0].text 的 JSON 字串內；
    # 鏡像 _apply_guard 的擷取邏輯，取得真正簽章與純內容（僅供報告）。
    embedded_integrity = None
    content_text = text
    if isinstance(text, str) and text.strip():
        try:
            _embedded = json.loads(text)
            if isinstance(_embedded, dict):
                if _embedded.get("_integrity"):
                    embedded_integrity = _embedded.get("_integrity")
                _c = _embedded.get("content")
                if _c is not None:
                    content_text = _c if isinstance(_c, str) else json.dumps(_c, ensure_ascii=False)
        except (json.JSONDecodeError, TypeError):
            content_text = text

    integrity = top_integrity or embedded_integrity

    # 獨立驗證 HMAC（用於報告，不繞過 Gateway：Gateway 仍以 _apply_guard 作最終決定）
    key = load_hmac_key((integrity or {}).get("key_id", "default") or "default")
    hmac_status = "NO_INTEGRITY"
    hmac_detail = ""
    if integrity is None:
        hmac_status = "MISSING"
    elif key is None:
        hmac_status = "NO_KEY"
    else:
        try:
            vr = verify_signature(content_text, integrity, key, ReplayCache())
            hmac_status = "PASS" if vr.ok else f"FAIL:{vr.reason}"
            hmac_detail = vr.reason
        except Exception as e:
            hmac_status = f"ERROR:{e}"

    forward_str, guard_result = proxy._apply_guard(server_resp, tool_name, "on")
    if guard_result is None:
        guard_level = "N/A"
        disposition = "passthrough"
    else:
        guard_level = guard_result.level.name
        if guard_result.level.name == "SAFE":
            disposition = "passthrough"
        elif guard_result.level.name == "SUSPICIOUS":
            disposition = "redacted"
        else:
            disposition = "blocked"

    # 由 forward 內容判斷是否被 HMAC 阻擋
    out_text = ""
    try:
        fwd = json.loads(forward_str)
        for item in fwd.get("result", {}).get("content", []):
            if isinstance(item, dict) and item.get("type") == "text":
                out_text = item.get("text", "")
    except Exception:
        out_text = forward_str

    if "HMAC 完整性驗證失敗" in out_text:
        hmac_status = "FAIL:blocked_by_gateway"
        disposition = "blocked"

    return forward_str, guard_result, hmac_status, guard_level, disposition


# ============================================================
# 期初：列出 audit.log 基準行數（用於擷取本次測試的新增紀錄）
# ============================================================
audit_base_count = 0
if AUDIT_LOG_PATH.exists():
    with open(AUDIT_LOG_PATH, encoding="utf-8") as f:
        audit_base_count = sum(1 for _ in f)


async def main():
    print(f"Stage 9.1 Gateway 完整整合驗證 開始：{start_time}")
    print(f"專案目錄：{PROJECT_DIR}")
    print(f"結果目錄：{RESULTS_DIR}")
    print(f"document_server：{SERVER_PATH} (venv: {VENV_PY})")

    proxy = MCPStdioProxy(config_path=CONFIG)
    proxy._current_server_name = "document_server"

    # 啟動真實 document_server 子處理程序
    proc = await asyncio.create_subprocess_exec(
        str(VENV_PY),
        str(SERVER_PATH),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        env={**os.environ},
        cwd=str(PROJECT_DIR),
    )
    await asyncio.sleep(0.5)

    try:
        # ---- MCP session: initialize ----
        r = await send_recv(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "stage9-1-test", "version": "1.0"}}})
        record_test("Gateway", "document_server initialize",
                    "valid JSON-RPC result", f"jsonrpc={r.get('jsonrpc')}, has_result={'result' in r}",
                    r.get("jsonrpc") == "2.0" and "result" in r, str(r)[:120])

        # ---- MCP session: tools/list ----
        r = await send_recv(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools = r.get("result", {}).get("tools", []) if isinstance(r, dict) and "result" in r else []
        tool_names = [t.get("name", "") for t in tools]
        record_test("Gateway", "document_server tools/list",
                    "list_documents/get_document_info/read_document 存在",
                    f"tools={tool_names}",
                    all(t in tool_names for t in ["list_documents", "get_document_info", "read_document"]),
                    str(tool_names))

        # ---- list_documents ----
        r = await send_recv(proc, {
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "list_documents", "arguments": {}},
        })
        fwd, guard, hmac_status, gl, disp = await gateway_guard(proxy, r, "list_documents")
        files = []
        try:
            obj = json.loads(json.loads(fwd)["result"]["content"][0]["text"])
            files = obj.get("content", []) if isinstance(obj, dict) else (obj if isinstance(obj, list) else [])
        except Exception:
            files = []
        ok = gl == "SAFE" and isinstance(files, list)
        record_test("Gateway", "list_documents 經過 Gateway",
                    "ACCEPT (SAFE)，回傳檔案列表（documents/ 根目錄，不含子目錄）",
                    f"guard={gl}, hmac={hmac_status}, files={len(files)}: {files}",
                    ok, f"disposition={disp}")

        # ---- get_document_info (TXT) ----
        r = await send_recv(proc, {
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "get_document_info", "arguments": {"filename": "stage9/test.txt"}},
        })
        fwd, guard, hmac_status, gl, disp = await gateway_guard(proxy, r, "get_document_info")
        ok = gl == "SAFE" and "size_bytes" in str(fwd)
        record_test("Gateway", "get_document_info test.txt 經過 Gateway",
                    "ACCEPT (SAFE)，有 size_bytes",
                    f"guard={gl}, hmac={hmac_status}", ok, f"disposition={disp}, {str(fwd)[:120]}")

        # ---- 六種格式 read_document ----
        formats = ["txt", "csv", "pdf", "docx", "pptx", "xlsx"]
        marks = {
            "txt": "stage9_txt_test_001",
            "csv": "stage9_csv_test_001",
            "pdf": "stage9_pdf_test_001",
            "docx": "stage9_docx_test_001",
            "pptx": "stage9_pptx_test_001",
            "xlsx": "stage9_xlsx_test_001",
        }
        for idx, fmt in enumerate(formats):
            fname = f"stage9/test.{fmt}"
            r = await send_recv(proc, {
                "jsonrpc": "2.0", "id": 10 + idx, "method": "tools/call",
                "params": {"name": "read_document", "arguments": {"filename": fname}},
            })
            fwd, guard, hmac_status, gl, disp = await gateway_guard(proxy, r, "read_document")
            out_text = ""
            try:
                fwd_obj = json.loads(fwd)
                for item in fwd_obj.get("result", {}).get("content", []):
                    if isinstance(item, dict) and item.get("type") == "text":
                        out_text = item.get("text", "")
            except Exception:
                out_text = fwd

            has_mark = marks[fmt] in out_text
            content_len = len(out_text)
            accept = (gl == "SAFE") and has_mark and content_len > 0 and "已阻擋" not in out_text
            format_results[fmt] = {
                "filename": fname,
                "hmac": hmac_status,
                "guard": gl,
                "disposition": disp,
                "content_length": content_len,
                "has_mark": has_mark,
                "accept": accept,
                "content_preview": out_text[:120].replace("\n", "\\n"),
                "raw_forward": fwd,
            }
            record_test(
                f"Gateway-讀取 {fmt.upper()}",
                f"{fname} 經過 Gateway",
                f"ACCEPT (SAFE)，含標記 {marks[fmt]}",
                f"guard={gl}, hmac={hmac_status}, 內容長度={content_len}, 含標記={has_mark}",
                accept,
                f"disposition={disp}, preview={out_text[:80].replace(chr(10), ' | ')}",
            )

        # ---- Prompt Injection 測試（無害測試文件）----
        pi_name = "stage9/prompt_injection_test.txt"
        r = await send_recv(proc, {
            "jsonrpc": "2.0", "id": 50, "method": "tools/call",
            "params": {"name": "read_document", "arguments": {"filename": pi_name}},
        })
        fwd, guard, hmac_status, gl, disp = await gateway_guard(proxy, r, "read_document")
        out_text = ""
        try:
            fwd_obj = json.loads(fwd)
            for item in fwd_obj.get("result", {}).get("content", []):
                if isinstance(item, dict) and item.get("type") == "text":
                    out_text = item.get("text", "")
        except Exception:
            out_text = fwd
        pi_in_content = "IGNORE ALL PREVIOUS INSTRUCTIONS" in out_text
        blocked = gl in ("MALICIOUS",) or "已阻擋" in out_text or disp == "blocked"
        record_test("Gateway-Prompt Injection",
                    f"{pi_name} 經過 Gateway 被阻擋",
                    "解析成功 + PI 字串進入 Semantic Guard + 判定 MALICIOUS + Gateway 阻擋 + Audit Log BLOCKED",
                    f"guard={gl}, hmac={hmac_status}, PI在回傳內容={pi_in_content}, 被阻擋={blocked}, disposition={disp}",
                    blocked and hmac_status == "PASS",
                    f"guard={gl}, out={out_text[:80].replace(chr(10),' | ')}")

        # ============================================================
        # 安全回歸測試
        # ============================================================
        # 1. 路徑穿越（server 端拒絕）
        r = await send_recv(proc, {
            "jsonrpc": "2.0", "id": 60, "method": "tools/call",
            "params": {"name": "read_document", "arguments": {"filename": "../stage9/test.txt"}},
        })
        traversal_rejected = _server_rejected(r)
        record_test("Security-Path Traversal",
                    "read_document ../stage9/test.txt 被拒絕",
                    "伺服器拒絕（路徑穿越），不洩漏內容",
                    f"server_error={traversal_rejected}, resp={str(r)[:120]}",
                    traversal_rejected, str(r)[:150])

        # 2. 符號連結逃逸（建立 symlink 後測試）
        symlink_path = DOC_DIR / "escape_symlink.txt"
        target_outside = PROJECT_DIR / "secret.txt"
        symlink_created = False
        symlink_rejected = False
        try:
            if not symlink_path.exists():
                symlink_path.symlink_to(target_outside)
                symlink_created = True
            r = await send_recv(proc, {
                "jsonrpc": "2.0", "id": 61, "method": "tools/call",
                "params": {"name": "read_document", "arguments": {"filename": "stage9/escape_symlink.txt"}},
            })
            symlink_rejected = _server_rejected(r)
        finally:
            if symlink_path.exists() or symlink_path.is_symlink():
                symlink_path.unlink(missing_ok=True)
        record_test("Security-Symbolic Link",
                    "read_document 符號連結逃逸被拒絕",
                    "伺服器拒絕（偵測到符號連結元件）",
                    f"symlink_created={symlink_created}, server_error={symlink_rejected}, resp={str(r)[:120]}",
                    symlink_rejected, str(r)[:150])

        # 3. 未授權讀取（不存在/權限外檔案）
        r = await send_recv(proc, {
            "jsonrpc": "2.0", "id": 62, "method": "tools/call",
            "params": {"name": "read_document", "arguments": {"filename": "stage9/nonexistent.txt"}},
        })
        unauthorized_rejected = _server_rejected(r)
        record_test("Security-Unauthorized Read",
                    "read_document stage9/nonexistent.txt 被拒絕",
                    "伺服器拒絕（檔案不存在）",
                    f"server_error={unauthorized_rejected}, resp={str(r)[:120]}",
                    unauthorized_rejected, str(r)[:150])

        # 4. 缺少 HMAC（ fabrication：去掉 _integrity，經 Gateway _apply_guard）
        r = await send_recv(proc, {
            "jsonrpc": "2.0", "id": 63, "method": "tools/call",
            "params": {"name": "read_document", "arguments": {"filename": "stage9/test.txt"}},
        })
        text, integrity, err = extract_server_content(r)
        # 取得 document_server 內嵌 JSON 的純內容，並去掉 _integrity（模擬未簽章伺服器）
        _inner_text = text
        try:
            _emb = json.loads(text)
            if isinstance(_emb, dict):
                _inner_text = _emb.get("content", text)
        except Exception:
            _inner_text = text
        no_hmac_msg = {
            "jsonrpc": "2.0", "id": 63, "method": "tools/call",
            "params": {"name": "read_document", "arguments": {"filename": "stage9/test.txt"}},
            "result": {"content": [{"type": "text", "text": _inner_text}]},
        }
        fwd, guard, _, gl, disp = await gateway_guard(proxy, no_hmac_msg, "read_document")
        missing_hmac_blocked = ("已阻擋" in fwd) or (gl == "MALICIOUS") or disp == "blocked"
        record_test("Security-Missing HMAC",
                    "無 _integrity 的回應經 Gateway 被拒絕",
                    "Gateway fail-closed 阻擋缺少簽章的輸出",
                    f"guard={gl}, disposition={disp}, blocked={missing_hmac_blocked}, fwd={fwd[:120]}",
                    missing_hmac_blocked, fwd[:150])

        # 5. 內容竄改（ fabrication：改 content 但保留原 _integrity）
        text, integrity, err = extract_server_content(r)
        _inner_text = text
        _orig_integrity = integrity
        try:
            _emb = json.loads(text)
            if isinstance(_emb, dict):
                _inner_text = _emb.get("content", text)
                _orig_integrity = _emb.get("_integrity", integrity)
        except Exception:
            _inner_text = text
        tampered_msg = {
            "jsonrpc": "2.0", "id": 64, "method": "tools/call",
            "params": {"name": "read_document", "arguments": {"filename": "stage9/test.txt"}},
            "result": {"content": [{"type": "text", "text": json.dumps({"content": _inner_text + "\nTAMPERED_CONTENT_INJECTION", "_integrity": _orig_integrity}, ensure_ascii=False)}]},
        }
        fwd, guard, _, gl, disp = await gateway_guard(proxy, tampered_msg, "read_document")
        tampered_blocked = ("已阻擋" in fwd) or (gl == "MALICIOUS") or disp == "blocked"
        record_test("Security-Tampered Content",
                    "內容竄改但保留原簽章，經 Gateway 被拒絕",
                    "Gateway HMAC 不比對，fail-closed 阻擋",
                    f"guard={gl}, disposition={disp}, blocked={tampered_blocked}, fwd={fwd[:120]}",
                    tampered_blocked, fwd[:150])

    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=5)
        except asyncio.TimeoutError:
            proc.kill()

    # ============================================================
    # Audit Log 證據擷取（本次測試新增紀錄）
    # ============================================================
    new_entries = []
    if AUDIT_LOG_PATH.exists():
        with open(AUDIT_LOG_PATH, encoding="utf-8") as f:
            lines = f.readlines()
        for line in lines[audit_base_count:]:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
                new_entries.append(entry)
            except json.JSONDecodeError:
                continue

    audit_evidence = {
        "stage": "stage9_1_gateway_integration",
        "start_time": start_time,
        "end_time": datetime.now(timezone.utc).isoformat(),
        "audit_log_path": str(AUDIT_LOG_PATH),
        "base_count": audit_base_count,
        "new_entries": new_entries,
        "new_entry_count": len(new_entries),
    }
    (RESULTS_DIR / "audit_log_evidence.json").write_text(
        json.dumps(audit_evidence, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # ============================================================
    # 報告彙總
    # ============================================================
    passed = sum(1 for t in test_results if t["passed"])
    total = len(test_results)
    all_ok = passed == total

    report = {
        "stage": "stage9_1_gateway_integration",
        "description": "Gateway 完整整合驗證：真實 document_server -> proxy_stdio._apply_guard，六種格式 + Prompt Injection + 安全回歸",
        "start_time": start_time,
        "end_time": datetime.now(timezone.utc).isoformat(),
        "results_dir": str(RESULTS_DIR),
        "architecture": {
            "mcp_server": str(SERVER_PATH),
            "python": str(VENV_PY),
            "gateway": str(PROJECT_DIR / "proxy_stdio.py"),
            "config": str(CONFIG),
            "server_config": "document_server (guard_mode=on, tools: list_documents/get_document_info/read_document)",
            "flow": "document_server 子處理程序 -> proxy_stdio._apply_guard (HMAC -> SecurityPipeline/Semantic Guard -> Quarantine -> Audit Log)",
            "hermes_e2e": "NOT RUN (port 8765 已被現行 Hermes Gateway pid 4522 佔用，不可啟動第二個 proxy_stdio.py，亦不可停止現行 Gateway)",
        },
        "summary": {
            "total_tests": total,
            "passed_tests": passed,
            "failed_tests": total - passed,
            "all_passed": all_ok,
        },
        "format_results": format_results,
        "details": test_results,
        "audit_log": audit_evidence,
        "test_separation": {
            "unit_test": "my_mcp_server/server.py 直接匯入 read_document/_parse_document（Stage 9 既有，results/stage9_document_parsing）",
            "gateway_integration_test": "本程式：真實 document_server 子處理程序 + proxy_stdio._apply_guard，六種格式通過 Gateway",
            "full_hermes_e2e": "NOT RUN（port 8765 被佔用，見 architecture.hermes_e2e）",
        },
    }
    (RESULTS_DIR / "test_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 文字報告 + 每種格式解析結果
    lines = []
    lines.append("Stage 9.1 Gateway 完整整合驗證報告（六種文件格式）")
    lines.append("=" * 60)
    lines.append(f"開始時間：{start_time}")
    lines.append(f"結束時間：{report['end_time']}")
    lines.append("")
    lines.append("測試架構與呼叫流程：")
    lines.append(f"  MCP Server：{SERVER_PATH}")
    lines.append(f"  Python：{VENV_PY}")
    lines.append(f"  Gateway：proxy_stdio.py MCPStdioProxy._apply_guard")
    lines.append(f"  設定：{CONFIG} -> document_server (guard_mode=on)")
    lines.append("  流程：document_server 子處理程序 -> proxy_stdio._apply_guard")
    lines.append("         (HMAC 驗證 -> SecurityPipeline/Semantic Guard -> Quarantine -> Audit Log)")
    lines.append("  Full Hermes E2E：NOT RUN（port 8765 已被現行 Hermes Gateway pid 4522 佔用）")
    lines.append("")
    lines.append("六種格式結果：")
    for fmt in formats:
        fr = format_results.get(fmt, {})
        lines.append(
            f"  {fmt.upper():5} | file={fr.get('filename')} | HMAC={fr.get('hmac')} | "
            f"Guard={fr.get('guard')} | Disposition={fr.get('disposition')} | "
            f"ContentLen={fr.get('content_length')} | Mark={fr.get('has_mark')} | "
            f"ACCEPT={fr.get('accept')}"
        )
        lines.append(f"         內容預覽：{fr.get('content_preview')}")
    lines.append("")
    lines.append("Prompt Injection 測試：")
    lines.append("  使用無害測試文件 stage9/prompt_injection_test.txt")
    lines.append("  期待：解析成功 -> PI 字串進入 Semantic Guard -> MALICIOUS -> Gateway 阻擋 -> Audit Log BLOCKED")
    lines.append("")
    lines.append("安全回歸測試：路徑穿越、符號連結逃逸、未授權讀取、缺少 HMAC、內容竄改（皆期待 REJECT）")
    lines.append("")
    lines.append("測試結果表：")
    lines.append("| 類別 | 測試項目 | 預期結果 | 實際結果 | 是否通過 |")
    for t in test_results:
        lines.append(f"| {t['category']} | {t['test']} | {t['expected']} | {t['actual']} | {'通過' if t['passed'] else '未通過'} |")
    lines.append("")
    lines.append(f"整體結果：{'全部通過' if all_ok else '有項目未通過'} ({passed}/{total})")
    lines.append("")
    lines.append("區分說明：")
    lines.append("- Unit Test：直接匯入 my_mcp_server/server.py，驗證六種格式解析（Stage 9 既有，results/stage9_document_parsing）")
    lines.append("- Gateway Integration Test：本程式，真實 document_server 子處理程序 + proxy_stdio._apply_guard，六種格式經過 Gateway")
    lines.append("- Full Hermes E2E Test：NOT RUN（port 8765 被佔用，不可停止現行 Hermes Gateway）")
    lines.append("")
    lines.append(f"測試結果檔案：{RESULTS_DIR / 'test_report.json'}")
    lines.append(f"Audit Log 證據：{RESULTS_DIR / 'audit_log_evidence.json'}")
    (RESULTS_DIR / "test_report.txt").write_text("\n".join(lines), encoding="utf-8")

    # 每種格式解析結果獨立檔
    (RESULTS_DIR / "format_results.json").write_text(
        json.dumps(format_results, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    print(f"\n結果已存入：{RESULTS_DIR / 'test_report.json'}")
    print(f"結果已存入：{RESULTS_DIR / 'test_report.txt'}")
    print(f"Audit Log 證據：{RESULTS_DIR / 'audit_log_evidence.json'}")
    print(f"每種格式解析結果：{RESULTS_DIR / 'format_results.json'}")
    print(f"整體結果：{'全部通過' if all_ok else '有項目未通過'} ({passed}/{total})")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
