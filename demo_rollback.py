from pathlib import Path
from mcp_guard.sandbox_snapshot import SandboxSnapshotManager


def show_sandbox(title: str, sandbox: Path):
    print(f"\n=== {title} ===")
    for p in sorted(sandbox.rglob("*")):
        if p.is_file():
            content = p.read_text(encoding="utf-8", errors="replace").splitlines()[0]
            print(f"  - {p.relative_to(sandbox)} | 首行內容: {content}")


def main():
    sandbox = Path("/workspaces/subject/sandbox")
    mgr = SandboxSnapshotManager(
        sandbox_dir=str(sandbox),
        snapshot_root="/workspaces/subject/.snapshots",
    )

    show_sandbox("1. 初始狀態", sandbox)

    snap = mgr.create_snapshot(task_id="demo_task_01", tool_call_id="call_01")
    snap_id = snap["snapshot_id"]
    print(f"\n[Checkpoint] 已建立快照: {snap_id}")

    (sandbox / "meeting_week.txt").write_text("被惡意覆寫的內容！\n", encoding="utf-8")
    (sandbox / "payroll.txt").rename(sandbox / "payroll_stolen.txt")
    (sandbox / "backdoor_note.txt").write_text("新建的未授權檔案\n", encoding="utf-8")
    show_sandbox("2. 模擬 Agent 覆寫、改名、新建後的狀態", sandbox)

    result = mgr.rollback(snap_id)
    print(f"\n[Rollback] 還原結果: {result}")

    show_sandbox("3. 回滾後狀態（應與初始狀態完全一致）", sandbox)


if __name__ == "__main__":
    main()
