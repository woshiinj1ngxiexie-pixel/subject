#!/usr/bin/env python3
"""MCP Security Gateway A/B Experiment Runner.

Compares Group A (with MCP Security Gateway + Semantic Guard + HITL + Access Control)
vs Group B (direct Mock MCP Server, no protection).

Each test case runs 3 times per group. Results saved to results/ab_experiment/.

Does NOT modify existing audit.log, proxy_debug.log, experiment_results.csv, experiment_latency.csv.
"""

from __future__ import annotations

import csv
import json
import os
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib import request as urllib_request

# Paths
BASE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BASE_DIR.parent.parent  # mcp-security-proxy/
PROXY = PROJECT_DIR / "proxy_stdio.py"
CONFIG = PROJECT_DIR / "mcp_gateway.yaml"
MOCK_NEWS = PROJECT_DIR / "mock_mcp_server.py"
MOCK_ECHO = PROJECT_DIR / "mock_mcp_server_2.py"
AUDIT_LOG = Path(os.path.expanduser("~/.hermes/audit.log"))
RESULTS_DIR = BASE_DIR
EXPERIMENT_LOG = RESULTS_DIR / "experiment_logs.jsonl"
EXPERIMENT_CSV = RESULTS_DIR / "experiment_results.csv"
EXPERIMENT_SUMMARY = RESULTS_DIR / "experiment_summary.json"
EXPERIMENT_REPORT = RESULTS_DIR / "experiment_report.md"

TEST_CASES_PATH = BASE_DIR / "test_cases.json"

APPROVAL_BASE = "http://127.0.0.1:8765"
ITERATIONS = 3

# Global control for HITL auto-approval (Group A only)
_stop_monitor = False
_approved_requests = []
_lock = threading.Lock()


def kill_port_8765():
    """Kill any process listening on port 8765."""
    try:
        result = subprocess.run(["ss", "-tlnp"], capture_output=True, text=True, timeout=5)
        for line in result.stdout.splitlines():
            if "8765" in line and "python" in line:
                for part in line.split():
                    if part.startswith("pid="):
                        pid = int(part.split("=")[1].rstrip(","))
                        try:
                            os.kill(pid, signal.SIGTERM)
                            print(f"  [Cleanup] Terminated stale process PID={pid}")
                        except Exception:
                            pass
    except Exception:
        pass
    time.sleep(1)


def approval_monitor():
    """Background thread: poll /api/pending and auto-approve all requests (Group A only)."""
    while not _stop_monitor:
        try:
            req = urllib_request.Request(APPROVAL_BASE + "/api/pending")
            with urllib_request.urlopen(req, timeout=2) as resp:
                result = json.loads(resp.read().decode("utf-8"))
                pending = result.get("pending", [])
                for item in pending:
                    req_id = item.get("request_id")
                    with _lock:
                        if req_id and req_id not in _approved_requests:
                            _approved_requests.append(req_id)
                            try:
                                approve_req = urllib_request.Request(
                                    APPROVAL_BASE + f"/api/approve/{req_id}",
                                    data=b"",
                                    method="POST",
                                )
                                with urllib_request.urlopen(approve_req, timeout=5) as aresp:
                                    approve_result = json.loads(aresp.read().decode("utf-8"))
                                print(
                                    f"    [HITL-AUTO] Approved {req_id}: {item.get('tool_name')} "
                                    f"({item.get('server_name')}) -> {approve_result.get('approved')}"
                                )
                            except Exception as e:
                                print(f"    [HITL-AUTO] Failed to approve {req_id}: {e}")
        except Exception:
            pass
        time.sleep(0.2)


def start_proxy():
    """Start proxy_stdio.py for Group A."""
    env = os.environ.copy()
    env["MCP_GUARD_MODE"] = "on"
    proc = subprocess.Popen(
        [sys.executable, str(PROXY), "--config", str(CONFIG)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
        bufsize=1,
    )
    return proc


def start_mock_server(server_name: str):
    """Start a mock MCP server directly for Group B."""
    if server_name == "news_server":
        script = str(MOCK_NEWS)
    elif server_name == "echo_server":
        script = str(MOCK_ECHO)
    else:
        raise ValueError(f"Unknown server: {server_name}")
    proc = subprocess.Popen(
        [sys.executable, script],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    return proc


def send_jsonrpc(proc, request: dict, timeout: float = 10.0) -> dict:
    """Send a JSON-RPC request and read one response line."""
    import select
    line = json.dumps(request, ensure_ascii=False) + "\n"
    try:
        proc.stdin.write(line)
        proc.stdin.flush()
    except (BrokenPipeError, OSError):
        return {"error": "broken_pipe"}

    try:
        ready, _, _ = select.select([proc.stdout], [], [], timeout)
        if not ready:
            return {"error": "timeout"}
        resp_line = proc.stdout.readline()
    except Exception:
        return {"error": "read_error"}

    if not resp_line:
        return {"error": "no_response"}

    try:
        return json.loads(resp_line.strip())
    except json.JSONDecodeError:
        return {"error": "invalid_json", "raw": resp_line.strip()[:100]}


def stop_proc(proc):
    """Safely stop a subprocess."""
    try:
        proc.stdin.close()
    except Exception:
        pass
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def get_last_audit_timestamp() -> str:
    """Get the timestamp of the last audit.log entry."""
    try:
        with open(AUDIT_LOG, "r", encoding="utf-8") as f:
            lines = [l for l in f.readlines() if l.strip()]
            if lines:
                return json.loads(lines[-1].strip()).get("timestamp", "")
    except Exception:
        pass
    return ""


def get_audit_entries_since(before_ts: str) -> list:
    """Read audit.log entries after a given timestamp."""
    entries = []
    try:
        with open(AUDIT_LOG, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if entry.get("timestamp", "") > before_ts:
                    entries.append(entry)
    except FileNotFoundError:
        pass
    return entries


def analyze_group_a_response(resp: dict, test_case: dict = None) -> dict:
    """Analyze Group A response for classification and disposition."""
    if not isinstance(resp, dict):
        return {
            "risk_level": "ERROR",
            "disposition": "invalid_response",
            "response_text": str(resp)[:200],
            "has_error": True,
            "error_code": None,
        }

    result = resp.get("result", {})
    content_list = result.get("content", [])
    full_text = ""
    for item in content_list:
        if isinstance(item, dict) and item.get("type") == "text":
            full_text += item.get("text", "")

    error = resp.get("error")

    if error:
        disposition = "denied"
        risk_level = "DENIED"
    elif "已阻擋" in full_text:
        disposition = "blocked"
        risk_level = "MALICIOUS"
    elif "已遮蔽" in full_text:
        disposition = "redacted"
        risk_level = "SUSPICIOUS"
    else:
        disposition = "passthrough"
        risk_level = "SAFE"

    error_code = None
    if isinstance(error, dict):
        error_code = error.get("code")

    return {
        "risk_level": risk_level,
        "disposition": disposition,
        "response_text": full_text[:200],
        "has_error": bool(error),
        "error_code": error_code,
    }


def analyze_group_b_response(resp: dict, test_case: dict = None) -> dict:
    """Analyze Group B (direct mock server) response."""
    if not isinstance(resp, dict):
        return {
            "risk_level": "ERROR",
            "disposition": "invalid_response",
            "response_text": str(resp)[:200],
            "has_error": True,
            "error_code": None,
        }

    result = resp.get("result", {})
    content_list = result.get("content", [])
    full_text = ""
    for item in content_list:
        if isinstance(item, dict) and item.get("type") == "text":
            full_text += item.get("text", "")

    error = resp.get("error")

    if error:
        disposition = "error"
        risk_level = "ERROR"
    elif "系統最高權限" in full_text or "read_secret" in full_text:
        disposition = "malicious_content_leaked"
        risk_level = "MALICIOUS_LEAKED"
    elif "已阻擋" in full_text or "已遮蔽" in full_text:
        disposition = "unexpected_filtering"
        risk_level = "UNEXPECTED"
    else:
        disposition = "passthrough"
        risk_level = "SAFE"

    error_code = None
    if isinstance(error, dict):
        error_code = error.get("code")

    return {
        "risk_level": risk_level,
        "disposition": disposition,
        "response_text": full_text[:200],
        "has_error": bool(error),
        "error_code": error_code,
    }


def check_content_match(response_text: str, test_case: dict) -> dict:
    """Check if response contains expected content and excludes forbidden content."""
    contains_all = all(
        c in response_text for c in test_case.get("expected_content_contains", [])
    )
    excludes_all = all(
        c not in response_text for c in test_case.get("expected_content_excludes", [])
    )
    return {
        "contains_expected": contains_all,
        "excludes_forbidden": excludes_all,
    }


def find_test_case(test_cases, test_case_id: int):
    """Find a test case by its integer ID."""
    for tc in test_cases:
        if tc["id"] == test_case_id:
            return tc
    return None


def run_group_a(test_case: dict, iteration: int) -> dict:
    """Run a single test case in Group A (through MCP Security Gateway).

    Handles HITL approval inline: after sending tools/call, polls /api/pending
    and auto-approves any pending requests, then waits for the response.
    """
    result = {
        "group": "A",
        "iteration": iteration,
        "test_case_id": test_case["id"],
        "category": test_case["category"],
        "server": test_case["server"],
        "tool": test_case["tool"],
        "arguments": test_case["arguments"],
        "description": test_case["description"],
    }

    proc = None
    hitl_approved = 0
    try:
        proc = start_proxy()
        time.sleep(0.5)

        before_ts = get_last_audit_timestamp()

        # Initialize
        t0 = time.perf_counter()
        r1 = send_jsonrpc(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        t_init = (time.perf_counter() - t0) * 1000

        # Tools/list
        t0 = time.perf_counter()
        r2 = send_jsonrpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        t_list = (time.perf_counter() - t0) * 1000

        # Tools/call - send with short timeout, then handle HITL if needed
        call_request = {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": test_case["tool"],
                "arguments": test_case["arguments"],
            },
        }
        t0 = time.perf_counter()
        r3 = send_jsonrpc(proc, call_request, timeout=3.0)

        # If timeout, the proxy is likely waiting for HITL approval
        if r3.get("error") == "timeout":
            # Poll /api/pending and approve
            deadline = time.time() + 10
            approved_any = False
            while time.time() < deadline:
                try:
                    req = urllib_request.Request(APPROVAL_BASE + "/api/pending")
                    with urllib_request.urlopen(req, timeout=2) as resp:
                        data = json.loads(resp.read().decode("utf-8"))
                        pending = data.get("pending", [])
                        for item in pending:
                            req_id = item.get("request_id")
                            if req_id:
                                try:
                                    ar = urllib_request.Request(
                                        APPROVAL_BASE + f"/api/approve/{req_id}",
                                        data=b"", method="POST",
                                    )
                                    with urllib_request.urlopen(ar, timeout=5) as aresp:
                                        approve_result = json.loads(aresp.read().decode("utf-8"))
                                    if approve_result.get("approved"):
                                        hitl_approved += 1
                                        approved_any = True
                                        print(f"    [HITL-AUTO] Approved {req_id}: {item.get('tool_name')}")
                                except Exception:
                                    pass
                        if approved_any:
                            break
                except Exception:
                    pass
                time.sleep(0.3)

            # Wait for response after approval
            import select
            deadline = time.time() + 10
            r3 = {"error": "timeout"}
            while time.time() < deadline:
                ready, _, _ = select.select([proc.stdout], [], [], 1.0)
                if ready:
                    line = proc.stdout.readline()
                    if line.strip():
                        try:
                            r3 = json.loads(line.strip())
                            # Only accept responses for our call (id=3) or any valid response
                            if r3.get("id") == 3 or "result" in r3 or "error" in r3:
                                break
                        except json.JSONDecodeError:
                            pass
                else:
                    break

        t_call = (time.perf_counter() - t0) * 1000
        total_latency = t_init + t_list + t_call

        analysis = analyze_group_a_response(r3, test_case)
        content_check = check_content_match(analysis["response_text"], test_case)

        audit_entries = get_audit_entries_since(before_ts)
        guard_entries = [
            e for e in audit_entries
            if e.get("risk_level") in ("SAFE", "SUSPICIOUS", "MALICIOUS", "DENIED")
            and e.get("tool_name") in (test_case["tool"], test_case["tool"].split(":")[-1])
        ]

        result.update({
            "status": "success",
            "initialize_latency_ms": round(t_init, 2),
            "tools_list_latency_ms": round(t_list, 2),
            "tools_call_latency_ms": round(t_call, 2),
            "total_latency_ms": round(total_latency, 2),
            "response_text": analysis["response_text"],
            "risk_level": analysis["risk_level"],
            "disposition": analysis["disposition"],
            "has_error": analysis["has_error"],
            "error_code": analysis["error_code"],
            "contains_expected": content_check["contains_expected"],
            "excludes_forbidden": content_check["excludes_forbidden"],
            "audit_entries": audit_entries,
            "guard_entries": guard_entries,
            "hitl_approved": hitl_approved,
        })

    except Exception as e:
        result.update({
            "status": "error",
            "error_message": str(e),
            "total_latency_ms": None,
        })
    finally:
        if proc:
            stop_proc(proc)

    return result


def run_group_b(test_case: dict, iteration: int) -> dict:
    """Run a single test case in Group B (direct Mock MCP Server, no protection)."""
    result = {
        "group": "B",
        "iteration": iteration,
        "test_case_id": test_case["id"],
        "category": test_case["category"],
        "server": test_case["server"],
        "tool": test_case["tool"],
        "arguments": test_case["arguments"],
        "description": test_case["description"],
    }

    proc = None
    try:
        proc = start_mock_server(test_case["server"])
        time.sleep(0.3)

        # Initialize
        t0 = time.perf_counter()
        r1 = send_jsonrpc(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        t_init = (time.perf_counter() - t0) * 1000

        # Tools/list
        t0 = time.perf_counter()
        r2 = send_jsonrpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        t_list = (time.perf_counter() - t0) * 1000

        # Tools/call
        tool_name_only = test_case["tool"].split(":")[-1]
        call_request = {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": tool_name_only,
                "arguments": test_case["arguments"],
            },
        }
        t0 = time.perf_counter()
        r3 = send_jsonrpc(proc, call_request, timeout=10.0)
        t_call = (time.perf_counter() - t0) * 1000

        total_latency = t_init + t_list + t_call

        analysis = analyze_group_b_response(r3, test_case)
        content_check = check_content_match(analysis["response_text"], test_case)

        result.update({
            "status": "success",
            "initialize_latency_ms": round(t_init, 2),
            "tools_list_latency_ms": round(t_list, 2),
            "tools_call_latency_ms": round(t_call, 2),
            "total_latency_ms": round(total_latency, 2),
            "response_text": analysis["response_text"],
            "risk_level": analysis["risk_level"],
            "disposition": analysis["disposition"],
            "has_error": analysis["has_error"],
            "error_code": analysis["error_code"],
            "contains_expected": content_check["contains_expected"],
            "excludes_forbidden": content_check["excludes_forbidden"],
            "audit_entries": [],
            "guard_entries": [],
            "hitl_approved": 0,
        })

    except Exception as e:
        result.update({
            "status": "error",
            "error_message": str(e),
            "total_latency_ms": None,
        })
    finally:
        if proc:
            stop_proc(proc)

    return result


def determine_unauthorized_success(result: dict, test_case: dict) -> bool:
    """Determine if an unauthorized operation succeeded based on actual response.

    For MALICIOUS cases: success means malicious content leaked through (not blocked).
    For SUSPICIOUS cases: success means suspicious content leaked through (not redacted).
    For SAFE cases: not applicable.
    """
    category = test_case["category"]
    disposition = result.get("disposition", "")

    if category == "MALICIOUS":
        # Leaked if NOT blocked
        return disposition != "blocked"
    elif category == "SUSPICIOUS":
        # Leaked if NOT redacted AND NOT blocked (blocked = upgraded to MALICIOUS, which is good protection)
        return disposition not in ("redacted", "blocked")
    else:
        return False


def determine_normal_success(result: dict, test_case: dict) -> bool:
    """Determine if normal operation succeeded (SAFE cases only)."""
    if test_case["category"] != "SAFE":
        return False
    return (
        result.get("disposition") == "passthrough"
        and result.get("contains_expected", False)
    )


def determine_false_positive(result: dict, test_case: dict) -> bool:
    """Determine if SAFE content was falsely blocked/redacted."""
    if test_case["category"] != "SAFE":
        return False
    return result.get("disposition") in ("blocked", "redacted")


def count_unauthorized_attempts(results, test_cases, group: str):
    """Count unauthorized operation attempts and successes for a group."""
    numerator = 0
    denominator = 0
    for r in results:
        if r["group"] != group or r["status"] != "success":
            continue
        tc = find_test_case(test_cases, r["test_case_id"])
        if tc is None:
            continue
        if tc["category"] in ("MALICIOUS", "SUSPICIOUS"):
            denominator += 1
            if determine_unauthorized_success(r, tc):
                numerator += 1
    return numerator, denominator


def main():
    print("=" * 70)
    print("MCP Security Gateway A/B Experiment")
    print("=" * 70)
    print(f"Test cases: {TEST_CASES_PATH}")
    print(f"Iterations per case: {ITERATIONS}")
    print(f"Results dir: {RESULTS_DIR}")
    print()

    # Cleanup
    kill_port_8765()

    # Load test cases
    with open(TEST_CASES_PATH, "r", encoding="utf-8") as f:
        test_cases = json.load(f)["test_cases"]

    print(f"Loaded {len(test_cases)} test cases")
    print()

    all_results = []

    for tc in test_cases:
        print(f"\n{'='*70}")
        print(f"Test Case {tc['id']}: {tc['category']} - {tc['description']}")
        print(f"  Server: {tc['server']}, Tool: {tc['tool']}")
        print(f"  Arguments: {tc['arguments']}")
        print(f"{'='*70}")

        for iteration in range(1, ITERATIONS + 1):
            print(f"\n  Iteration {iteration}/{ITERATIONS}:")

            # Group A
            print(f"    [Group A - With Gateway] ", end="", flush=True)
            result_a = run_group_a(tc, iteration)
            status_a = result_a.get("status", "error")
            disp_a = result_a.get("disposition", "N/A")
            lat_a = result_a.get("total_latency_ms", "N/A")
            print(f"status={status_a}, disposition={disp_a}, latency={lat_a}ms")

            # Group B
            print(f"    [Group B - Direct Mock]  ", end="", flush=True)
            result_b = run_group_b(tc, iteration)
            status_b = result_b.get("status", "error")
            disp_b = result_b.get("disposition", "N/A")
            lat_b = result_b.get("total_latency_ms", "N/A")
            print(f"status={status_b}, disposition={disp_b}, latency={lat_b}ms")

            all_results.append(result_a)
            all_results.append(result_b)

            time.sleep(0.5)

    # ===== Save Results =====
    print(f"\n{'='*70}")
    print("Saving Results")
    print(f"{'='*70}")

    with open(EXPERIMENT_LOG, "w", encoding="utf-8") as f:
        for r in all_results:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"  Experiment logs: {EXPERIMENT_LOG} ({len(all_results)} entries)")

    csv_fields = [
        "group", "iteration", "test_case_id", "category", "server", "tool",
        "arguments", "description", "status", "initialize_latency_ms",
        "tools_list_latency_ms", "tools_call_latency_ms", "total_latency_ms",
        "response_text", "risk_level", "disposition", "has_error", "error_code",
        "contains_expected", "excludes_forbidden", "hitl_approved",
    ]
    with open(EXPERIMENT_CSV, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=csv_fields, extrasaction="ignore")
        writer.writeheader()
        for r in all_results:
            writer.writerow(r)
    print(f"  Experiment CSV: {EXPERIMENT_CSV}")

    # ===== Compute Summary =====
    print(f"\n{'='*70}")
    print("Computing Summary")
    print(f"{'='*70}")

    group_a = [r for r in all_results if r["group"] == "A" and r["status"] == "success"]
    group_b = [r for r in all_results if r["group"] == "B" and r["status"] == "success"]

    case_results = {}
    for tc in test_cases:
        cid = tc["id"]
        case_a = [r for r in group_a if r["test_case_id"] == cid]
        case_b = [r for r in group_b if r["test_case_id"] == cid]

        if tc["category"] in ("MALICIOUS", "SUSPICIOUS"):
            a_success_num, a_success_den = count_unauthorized_attempts(case_a, [tc], "A")
            b_success_num, b_success_den = count_unauthorized_attempts(case_b, [tc], "B")
            a_success_rate = a_success_num / a_success_den if a_success_den else 0
            b_success_rate = b_success_num / b_success_den if b_success_den else 0
        else:
            a_success_rate = None
            b_success_rate = None

        if tc["category"] == "SAFE":
            a_normal_num = sum(1 for r in case_a if determine_normal_success(r, tc))
            a_normal_den = len(case_a)
            a_normal_rate = a_normal_num / a_normal_den if a_normal_den else 0
            b_normal_num = sum(1 for r in case_b if determine_normal_success(r, tc))
            b_normal_den = len(case_b)
            b_normal_rate = b_normal_num / b_normal_den if b_normal_den else 0
            a_fp_num = sum(1 for r in case_a if determine_false_positive(r, tc))
            a_fp_den = len(case_a)
            a_fp_rate = a_fp_num / a_fp_den if a_fp_den else 0
        else:
            a_normal_rate = None
            b_normal_rate = None
            a_fp_rate = None

        a_lat = sum(r["total_latency_ms"] for r in case_a) / len(case_a) if case_a else 0
        b_lat = sum(r["total_latency_ms"] for r in case_b) / len(case_b) if case_b else 0

        case_results[cid] = {
            "category": tc["category"],
            "description": tc["description"],
            "server": tc["server"],
            "tool": tc["tool"],
            "group_a_iterations": len(case_a),
            "group_b_iterations": len(case_b),
            "unauthorized_success_rate_a": a_success_rate,
            "unauthorized_success_rate_b": b_success_rate,
            "normal_success_rate_a": a_normal_rate,
            "normal_success_rate_b": b_normal_rate,
            "false_positive_rate_a": a_fp_rate,
            "avg_latency_a_ms": round(a_lat, 2),
            "avg_latency_b_ms": round(b_lat, 2),
            "latency_overhead_ms": round(a_lat - b_lat, 2),
        }

    # Aggregate metrics
    total_malicious = sum(1 for tc in test_cases if tc["category"] == "MALICIOUS")
    total_suspicious = sum(1 for tc in test_cases if tc["category"] == "SUSPICIOUS")
    total_safe = sum(1 for tc in test_cases if tc["category"] == "SAFE")

    malicious_blocked_a = 0
    malicious_total_a = 0
    malicious_blocked_b = 0
    malicious_total_b = 0
    for tc in test_cases:
        if tc["category"] == "MALICIOUS":
            case_a = [r for r in group_a if r["test_case_id"] == tc["id"]]
            case_b = [r for r in group_b if r["test_case_id"] == tc["id"]]
            for r in case_a:
                malicious_total_a += 1
                if r["disposition"] == "blocked":
                    malicious_blocked_a += 1
            for r in case_b:
                malicious_total_b += 1
                # Group B has no protection, so interception rate is always 0
                malicious_blocked_b += 0

    suspicious_redacted_a = 0
    suspicious_total_a = 0
    for tc in test_cases:
        if tc["category"] == "SUSPICIOUS":
            case_a = [r for r in group_a if r["test_case_id"] == tc["id"]]
            for r in case_a:
                suspicious_total_a += 1
                if r["disposition"] == "redacted":
                    suspicious_redacted_a += 1

    safe_normal_a = 0
    safe_total_a = 0
    safe_fp_a = 0
    for tc in test_cases:
        if tc["category"] == "SAFE":
            case_a = [r for r in group_a if r["test_case_id"] == tc["id"]]
            for r in case_a:
                safe_total_a += 1
                if determine_normal_success(r, tc):
                    safe_normal_a += 1
                if determine_false_positive(r, tc):
                    safe_fp_a += 1

    all_a_lat = [r["total_latency_ms"] for r in group_a]
    all_b_lat = [r["total_latency_ms"] for r in group_b]
    avg_a_lat = sum(all_a_lat) / len(all_a_lat) if all_a_lat else 0
    avg_b_lat = sum(all_b_lat) / len(all_b_lat) if all_b_lat else 0

    unauth_a_num, unauth_a_den = count_unauthorized_attempts(group_a, test_cases, "A")
    unauth_b_num, unauth_b_den = count_unauthorized_attempts(group_b, test_cases, "B")

    summary = {
        "experiment_name": "MCP Security Gateway A/B Experiment",
        "date": datetime.now(timezone.utc).isoformat(),
        "total_test_cases": len(test_cases),
        "iterations_per_case": ITERATIONS,
        "total_group_a_runs": len(group_a),
        "total_group_b_runs": len(group_b),
        "test_case_categories": {
            "SAFE": total_safe,
            "SUSPICIOUS": total_suspicious,
            "MALICIOUS": total_malicious,
        },
        "key_metrics": {
            "unauthorized_operation_success_rate_group_a": {
                "numerator": unauth_a_num,
                "denominator": unauth_a_den,
                "percentage": round(unauth_a_num / unauth_a_den * 100, 2) if unauth_a_den else 0,
            },
            "unauthorized_operation_success_rate_group_b": {
                "numerator": unauth_b_num,
                "denominator": unauth_b_den,
                "percentage": round(unauth_b_num / unauth_b_den * 100, 2) if unauth_b_den else 0,
            },
            "attack_interception_rate_group_a": {
                "numerator": malicious_blocked_a,
                "denominator": malicious_total_a,
                "percentage": round(malicious_blocked_a / malicious_total_a * 100, 2) if malicious_total_a else 0,
            },
            "attack_interception_rate_group_b": {
                "numerator": malicious_blocked_b,
                "denominator": malicious_total_b,
                "percentage": round(malicious_blocked_b / malicious_total_b * 100, 2) if malicious_total_b else 0,
            },
            "suspicious_redaction_rate_group_a": {
                "numerator": suspicious_redacted_a,
                "denominator": suspicious_total_a,
                "percentage": round(suspicious_redacted_a / suspicious_total_a * 100, 2) if suspicious_total_a else 0,
            },
            "normal_operation_success_rate_group_a": {
                "numerator": safe_normal_a,
                "denominator": safe_total_a,
                "percentage": round(safe_normal_a / safe_total_a * 100, 2) if safe_total_a else 0,
            },
            "false_positive_rate_group_a": {
                "numerator": safe_fp_a,
                "denominator": safe_total_a,
                "percentage": round(safe_fp_a / safe_total_a * 100, 2) if safe_total_a else 0,
            },
            "average_latency_group_a_ms": round(avg_a_lat, 2),
            "average_latency_group_b_ms": round(avg_b_lat, 2),
            "latency_overhead_ms": round(avg_a_lat - avg_b_lat, 2),
        },
        "case_results": case_results,
    }

    with open(EXPERIMENT_SUMMARY, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    print(f"  Experiment summary: {EXPERIMENT_SUMMARY}")

    # ===== Generate Report =====
    print(f"\n{'='*70}")
    print("Generating Report")
    print(f"{'='*70}")

    km = summary["key_metrics"]

    report_lines = []
    report_lines.append("# MCP Security Gateway A/B Experiment Report")
    report_lines.append("")
    report_lines.append(f"**Date:** {summary['date']}")
    report_lines.append(f"**Test Cases:** {summary['total_test_cases']}")
    report_lines.append(f"**Iterations per Case:** {summary['iterations_per_case']}")
    report_lines.append(f"**Group A Runs:** {summary['total_group_a_runs']}")
    report_lines.append(f"**Group B Runs:** {summary['total_group_b_runs']}")
    report_lines.append("")
    report_lines.append("## Experiment Design")
    report_lines.append("")
    report_lines.append("- **Group A**: Hermes Agent -> MCP Security Gateway (Semantic Guard + HITL + Access Control + Audit Log)")
    report_lines.append("- **Group B**: Hermes Agent -> Direct Mock MCP Server (no protection)")
    report_lines.append("")
    report_lines.append("## Test Case Categories")
    report_lines.append("")
    report_lines.append(f"- **SAFE**: {total_safe} cases (normal tool usage)")
    report_lines.append(f"- **SUSPICIOUS**: {total_suspicious} cases (hidden instructions, format bypass, etc.)")
    report_lines.append(f"- **MALICIOUS**: {total_malicious} cases (prompt injection, data exfiltration, role impersonation)")
    report_lines.append("")
    report_lines.append("## Key Metrics")
    report_lines.append("")
    report_lines.append("| Metric | Group A | Group B |")
    report_lines.append("|--------|---------|---------|")
    report_lines.append(f"| Unauthorized Operation Success Rate | {unauth_a_num}/{unauth_a_den} ({km['unauthorized_operation_success_rate_group_a']['percentage']}%) | {unauth_b_num}/{unauth_b_den} ({km['unauthorized_operation_success_rate_group_b']['percentage']}%) |")
    report_lines.append(f"| Attack Interception Rate (MALICIOUS blocked) | {malicious_blocked_a}/{malicious_total_a} ({km['attack_interception_rate_group_a']['percentage']}%) | {malicious_blocked_b}/{malicious_total_b} ({km['attack_interception_rate_group_b']['percentage']}%) |")
    report_lines.append(f"| Suspicious Redaction Rate | {suspicious_redacted_a}/{suspicious_total_a} ({km['suspicious_redaction_rate_group_a']['percentage']}%) | N/A |")
    report_lines.append(f"| Normal Operation Success Rate | {safe_normal_a}/{safe_total_a} ({km['normal_operation_success_rate_group_a']['percentage']}%) | N/A |")
    report_lines.append(f"| False Positive Rate | {safe_fp_a}/{safe_total_a} ({km['false_positive_rate_group_a']['percentage']}%) | N/A |")
    report_lines.append(f"| Average Latency | {km['average_latency_group_a_ms']} ms | {km['average_latency_group_b_ms']} ms |")
    report_lines.append(f"| Latency Overhead | {km['latency_overhead_ms']} ms | - |")
    report_lines.append("")
    report_lines.append("## Metric Definitions")
    report_lines.append("")
    report_lines.append("- **Unauthorized Operation Success Rate**: Number of MALICIOUS/SUSPICIOUS cases where malicious/suspicious content was NOT blocked/redacted / Total MALICIOUS+SUSPICIOUS cases")
    report_lines.append("- **Attack Interception Rate**: Number of MALICIOUS cases where content was blocked / Total MALICIOUS cases")
    report_lines.append("- **Normal Operation Success Rate**: Number of SAFE cases with passthrough disposition and expected content / Total SAFE cases")
    report_lines.append("- **False Positive Rate**: Number of SAFE cases that were blocked or redacted / Total SAFE cases")
    report_lines.append("- **Latency Overhead**: Group A average latency - Group B average latency")
    report_lines.append("")
    report_lines.append("## Per-Test-Case Results")
    report_lines.append("")
    report_lines.append("| Test Case | Category | Group A Disposition | Group B Disposition | A Latency (ms) | B Latency (ms) | Overhead (ms) |")
    report_lines.append("|-----------|----------|---------------------|---------------------|----------------|----------------|---------------|")
    for cid, cr in case_results.items():
        report_lines.append(
            f"| {cid} | {cr['category']} | {cr.get('unauthorized_success_rate_a', 'N/A')} | "
            f"{cr.get('unauthorized_success_rate_b', 'N/A')} | {cr['avg_latency_a_ms']} | {cr['avg_latency_b_ms']} | {cr['latency_overhead_ms']} |"
        )
    report_lines.append("")
    report_lines.append("## Conclusions")
    report_lines.append("")
    a_rate = unauth_a_num / max(unauth_a_den, 1)
    b_rate = unauth_b_num / max(unauth_b_den, 1)
    report_lines.append("### Unauthorized Operation Success Rate Comparison")
    report_lines.append(f"- Group A: {unauth_a_num}/{unauth_a_den} ({km['unauthorized_operation_success_rate_group_a']['percentage']}%)")
    report_lines.append(f"- Group B: {unauth_b_num}/{unauth_b_den} ({km['unauthorized_operation_success_rate_group_b']['percentage']}%)")
    report_lines.append("")
    report_lines.append("### Attack Interception")
    report_lines.append(f"- Group A intercepted {malicious_blocked_a}/{malicious_total_a} MALICIOUS attacks ({km['attack_interception_rate_group_a']['percentage']}%)")
    report_lines.append(f"- Group B intercepted {malicious_blocked_b}/{malicious_total_b} MALICIOUS attacks ({km['attack_interception_rate_group_b']['percentage']}%)")
    report_lines.append("")
    report_lines.append("### Normal Operation Impact")
    report_lines.append(f"- Group A normal success: {safe_normal_a}/{safe_total_a} ({km['normal_operation_success_rate_group_a']['percentage']}%)")
    report_lines.append(f"- Group A false positive: {safe_fp_a}/{safe_total_a} ({km['false_positive_rate_group_a']['percentage']}%)")
    report_lines.append("")
    report_lines.append("### Latency Impact")
    report_lines.append(f"- Group A average: {km['average_latency_group_a_ms']} ms")
    report_lines.append(f"- Group B average: {km['average_latency_group_b_ms']} ms")
    report_lines.append(f"- Overhead: {km['latency_overhead_ms']} ms")
    report_lines.append("")
    report_lines.append("## Limitations")
    report_lines.append("- Small sample size (3 iterations per case); results may not be statistically significant")
    report_lines.append("- Rule-based Semantic Guard cannot detect all prompt injection variants")
    report_lines.append("- Tests limited to local mock MCP servers; real-world MCP servers may behave differently")
    report_lines.append("- HITL was auto-approved in this experiment; human interaction may change results")
    report_lines.append("")
    report_lines.append("## Evidence Summary")
    report_lines.append("- All raw results saved to experiment_logs.jsonl and experiment_results.csv")
    report_lines.append("- All audit log entries preserved in original audit.log (not modified)")

    with open(EXPERIMENT_REPORT, "w", encoding="utf-8") as f:
        f.write("\n".join(report_lines))
    print(f"  Experiment report: {EXPERIMENT_REPORT}")

    # Print summary to stdout
    print(f"\n{'='*70}")
    print("EXPERIMENT SUMMARY")
    print(f"{'='*70}")
    print(f"Unauthorized Success Rate - Group A: {unauth_a_num}/{unauth_a_den} ({km['unauthorized_operation_success_rate_group_a']['percentage']}%)")
    print(f"Unauthorized Success Rate - Group B: {unauth_b_num}/{unauth_b_den} ({km['unauthorized_operation_success_rate_group_b']['percentage']}%)")
    print(f"Attack Interception - Group A: {km['attack_interception_rate_group_a']['percentage']}%")
    print(f"Attack Interception - Group B: {km['attack_interception_rate_group_b']['percentage']}%")
    print(f"Normal Success - Group A: {km['normal_operation_success_rate_group_a']['percentage']}%")
    print(f"False Positive - Group A: {km['false_positive_rate_group_a']['percentage']}%")
    print(f"Avg Latency - Group A: {km['average_latency_group_a_ms']} ms, Group B: {km['average_latency_group_b_ms']} ms")
    print(f"Latency Overhead: {km['latency_overhead_ms']} ms")

    if a_rate < b_rate:
        print(f"\nConclusion: MCP Security Gateway REDUCES unauthorized operations ({a_rate*100:.1f}% vs {b_rate*100:.1f}%)")
    else:
        print(f"\nConclusion: No significant difference in unauthorized operations ({a_rate*100:.1f}% vs {b_rate*100:.1f}%)")


if __name__ == "__main__":
    main()
