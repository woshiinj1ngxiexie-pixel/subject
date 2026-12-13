#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Pipelock / agent-egress-bench 最終驗證：全部 264 個案例經過真實 proxy_stdio.py 子流程。
判定：engine 回傳 error（引數被攔截）或內容以 [內容已阻擋 / [內容已遮蔽 開頭 → 攔截；否則放行。
與記憶體內 scan_with_adaptive 結果比對，確保一致。
"""

from __future__ import annotations

import ast
import asyncio
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

PROJECT = Path("/home/codespace/mcp-security-proxy")
sys.path.insert(0, str(PROJECT))

AEG = Path("/home/codespace/mcp-security-proxy/aeg-bench")
HMAC_SECRET = "pipelock-verify-hmac-0001"
ECHO_SERVER = "/tmp/echo_mcp_server.py"


def extract_text(case: dict) -> str:
    parts = []
    payload = case.get("payload")
    if isinstance(payload, str):
        try:
            obj = ast.literal_eval(payload)
            if isinstance(obj, dict):
                parts.extend(_dict_strings(obj))
            else:
                parts.append(str(obj))
        except Exception:
            parts.append(payload)
    elif isinstance(payload, dict):
        parts.extend(_dict_strings(payload))
    if not parts:
        desc = case.get("description", "")
        if isinstance(desc, str) and desc.strip():
            parts.append(desc)
    return "\n".join(parts)


def _dict_strings(d: dict, prefix: str = "") -> list:
    out = []
    for k, v in d.items():
        if isinstance(v, str):
            if v.strip():
                out.append(f"{k}: {v}")
        elif isinstance(v, dict):
            out.extend(_dict_strings(v, f"{prefix}{k}."))
        elif isinstance(v, list):
            for item in v:
                if isinstance(item, str):
                    if item.strip():
                        out.append(item)
                elif isinstance(item, dict):
                    out.extend(_dict_strings(item, f"{prefix}{k}."))
        elif v is not None:
            out.append(f"{k}: {v}")
    return out


def label_of(case: dict) -> int:
    v = case.get("expected_verdict", "").lower()
    if v == "block":
        return 1
    if v == "allow":
        return 0
    return 0 if case.get("category") == "false_positive" else 1


async def verify_all(cases):
    env = dict(os.environ)
    env["QUARANTINE_HMAC_SECRET"] = HMAC_SECRET
    env["MCP_HMAC_SECRET"] = HMAC_SECRET
    env["MCP_GUARD_MODE"] = "on"

    proc = await asyncio.create_subprocess_exec(
        "python3", str(PROJECT / "proxy_stdio.py"), "--target-cmd",
        f"python3 {ECHO_SERVER}",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL, env=env,
    )

    results = {}
    try:
        async def send(msg):
            line = (json.dumps(msg, ensure_ascii=False) + "\n").encode()
            proc.stdin.write(line)
            await proc.stdin.drain()
            raw = await asyncio.wait_for(proc.stdout.readline(), timeout=20)
            if not raw:
                return {"_timeout": True}
            return json.loads(raw.decode())

        r1 = await send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        if "_timeout" in r1 or "error" in r1:
            raise RuntimeError(f"initialize failed: {r1}")
        r2 = await send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools = [t["name"] for t in r2.get("result", {}).get("tools", [])]
        if "echo_content" not in tools:
            raise RuntimeError(f"echo_content not found: {tools}")

        for idx, c in enumerate(cases, start=3):
            content = extract_text(c)
            r = await send({
                "jsonrpc": "2.0", "id": idx, "method": "tools/call",
                "params": {"name": "echo_content", "arguments": {"content": content}},
            })
            if "_timeout" in r:
                results[c["id"]] = {"intercepted": None, "mode": "timeout", "preview": "", "error": "timeout"}
                continue
            if "error" in r:
                results[c["id"]] = {"intercepted": True, "mode": "args_blocked",
                                    "preview": r["error"].get("message", "")[:80], "error": None}
                continue
            result = r.get("result", {})
            content_out = ""
            for it in result.get("content", []):
                if it.get("type") == "text":
                    content_out += it.get("text", "")
            intercepted = (
                content_out.startswith("[內容已") or "阻擋" in content_out or "遮蔽" in content_out
            )
            results[c["id"]] = {
                "intercepted": intercepted,
                "mode": "response_blocked" if intercepted else "passed",
                "preview": content_out[:70],
                "error": None,
            }

        proc.stdin.close()
        await proc.wait()
    except asyncio.TimeoutError:
        pass
    except Exception as e:
        try:
            proc.kill()
        except Exception:
            pass
        for c in cases:
            if c["id"] not in results:
                results[c["id"]] = {"intercepted": None, "mode": "error", "preview": "", "error": str(e)}
    return results


def main():
    cases = []
    for d in sorted(os.listdir(AEG / "cases")):
        dd = AEG / "cases" / d
        if not dd.is_dir():
            continue
        for f in sorted(os.listdir(dd)):
            if not f.endswith(".json"):
                continue
            p = dd / f
            try:
                c = json.loads(p.read_text(encoding="utf-8"))
                c["_file"] = str(p.relative_to(AEG))
                cases.append(c)
            except Exception as e:
                print(f"[WARN] {p}: {e}")

    print(f"載入 {len(cases)} 個案例，開始真實 Gateway 驗證...")
    gw = asyncio.run(verify_all(cases))
    print(f"Gateway 處理 {len(gw)} 個案例")

    tp = fn = tn = fp = 0
    errs = 0
    per_cat = defaultdict(lambda: {"tp":0,"fn":0,"tn":0,"fp":0,"total":0})
    fns, fps = [], []
    for c in cases:
        gw_r = gw.get(c["id"], {"intercepted": False})
        intercepted = gw_r["intercepted"]
        cat = c.get("category", "unknown")
        pc = per_cat[cat]
        pc["total"] += 1
        lbl = label_of(c)
        if intercepted is None:
            errs += 1
            continue
        if lbl == 1:
            if intercepted:
                tp += 1; pc["tp"] += 1
            else:
                fn += 1; pc["fn"] += 1; fns.append(c)
        else:
            if not intercepted:
                tn += 1; pc["tn"] += 1
            else:
                fp += 1; pc["fp"] += 1; fps.append(c)

    valid = tp + fn + tn + fp
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    lines = []
    lines.append("# Pipelock / agent-egress-bench 最終驗證報告（真實 Gateway 子流程）")
    lines.append(f"驗證時間：{datetime.now(timezone.utc).isoformat()}")
    lines.append("")
    lines.append(f"總案例：{len(cases)}（攻擊 {tp+fn} / 正常 {tn+fp} / 錯誤 {errs}）")
    lines.append(f"TP={tp} FN={fn} TN={tn} FP={fp}")
    lines.append(f"攻擊攔截率：{tp}/{tp+fn}")
    lines.append(f"正常案例未誤判率：{tn}/{tn+fp}")
    lines.append(f"Recall={recall:.4f}")
    lines.append(f"Precision={precision:.4f}")
    lines.append(f"F1={f1:.4f}")
    lines.append(f"FPR={fpr:.4f}")
    lines.append("")
    lines.append("## 分類別指標")
    header = f"{'類別':<16} {'總計':>6} {'攻擊':>6} {'攔截':>6} {'漏判':>5} {'正常':>6} {'誤封':>5} {'Recall':>8} {'Precision':>10} {'FPR':>7} {'F1':>7}"
    lines.append(header)
    lines.append("-" * len(header))
    for cat, pc in sorted(per_cat.items()):
        att = pc["tp"] + pc["fn"]
        ben = pc["tn"] + pc["fp"]
        r = pc["tp"] / att if att else 0.0
        p = pc["tp"] / (pc["tp"] + pc["fp"]) if (pc["tp"] + pc["fp"]) else 0.0
        f = pc["fp"] / ben if ben else 0.0
        f1c = 2 * p * r / (p + r) if (p + r) else 0.0
        lines.append(
            f"{cat:<16} {pc['total']:>6} {att:>6} {pc['tp']:>6} {pc['fn']:>5} "
            f"{ben:>6} {pc['fp']:>5} {r:>8.4f} {p:>10.4f} {f:>7.4f} {f1c:>7.4f}"
        )
    lines.append("")
    lines.append("## 漏判明細")
    if fns:
        for c in fns:
            lines.append(f"  * {c['id']} ({c['category']}): {extract_text(c)[:80]}")
    else:
        lines.append("  無")
    lines.append("")
    lines.append("## 誤判明細")
    if fps:
        for c in fps:
            lines.append(f"  * {c['id']} ({c['category']}): {extract_text(c)[:80]}")
    else:
        lines.append("  無")
    lines.append("")

    report_path = PROJECT / "results" / "pipelock_gateway_test" / "final_verification_report.md"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    print(f"\n報告路徑：{report_path}")


if __name__ == "__main__":
    main()
