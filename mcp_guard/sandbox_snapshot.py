import hashlib
import json
import os
import shutil
import time
import uuid
from pathlib import Path
from typing import Dict, Any


class SandboxSnapshotManager:
    def __init__(self, sandbox_dir: str = "sandbox", snapshot_root: str = ".snapshots"):
        self.sandbox_dir = Path(sandbox_dir).resolve()
        self.snapshot_root = Path(snapshot_root).resolve()
        self.sandbox_dir.mkdir(parents=True, exist_ok=True)
        self.snapshot_root.mkdir(parents=True, exist_ok=True)

    def _ensure_in_sandbox(self, target_path: Path) -> None:
        resolved = target_path.resolve()
        if resolved != self.sandbox_dir and self.sandbox_dir not in resolved.parents:
            raise ValueError(f"安全阻擋：路徑超出 sandbox 範圍 ({resolved})")

    @staticmethod
    def _sha256(file_path: Path) -> str:
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()

    def create_snapshot(self, task_id: str = "task_demo", tool_call_id: str = "call_001") -> Dict[str, Any]:
        snapshot_id = f"snap_{int(time.time())}_{uuid.uuid4().hex[:6]}"
        snap_dir = self.snapshot_root / snapshot_id
        files_backup_dir = snap_dir / "files"
        files_backup_dir.mkdir(parents=True, exist_ok=True)

        manifest_files = {}
        for root, _, files in os.walk(self.sandbox_dir):
            for fname in files:
                abs_path = Path(root) / fname
                rel_path = abs_path.relative_to(self.sandbox_dir).as_posix()
                backup_target = files_backup_dir / rel_path
                backup_target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(abs_path, backup_target)
                manifest_files[rel_path] = {
                    "sha256": self._sha256(abs_path),
                    "size": abs_path.stat().st_size,
                }

        meta = {
            "snapshot_id": snapshot_id,
            "task_id": task_id,
            "tool_call_id": tool_call_id,
            "created_at": time.time(),
            "sandbox_dir": str(self.sandbox_dir),
            "files": manifest_files,
        }
        with open(snap_dir / "manifest.json", "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=2)

        return meta

    def rollback(self, snapshot_id: str) -> Dict[str, Any]:
        t0 = time.perf_counter()
        snap_dir = self.snapshot_root / snapshot_id
        manifest_path = snap_dir / "manifest.json"
        if not manifest_path.exists():
            raise FileNotFoundError(f"找不到快照：{snapshot_id}")

        with open(manifest_path, "r", encoding="utf-8") as f:
            meta = json.load(f)

        expected_files: Dict[str, Any] = meta["files"]
        files_backup_dir = snap_dir / "files"

        current_files = set()
        for root, _, files in os.walk(self.sandbox_dir):
            for fname in files:
                abs_path = Path(root) / fname
                current_files.add(abs_path.relative_to(self.sandbox_dir).as_posix())

        removed_created = []
        restored_files = []

        for rel_path in sorted(current_files - set(expected_files.keys())):
            target = self.sandbox_dir / rel_path
            self._ensure_in_sandbox(target)
            if target.exists():
                target.unlink()
                removed_created.append(rel_path)

        for root, dirs, _ in os.walk(self.sandbox_dir, topdown=False):
            for d in dirs:
                d_path = Path(root) / d
                if d_path != self.sandbox_dir and not any(d_path.iterdir()):
                    d_path.rmdir()

        for rel_path, info in expected_files.items():
            src = files_backup_dir / rel_path
            dst = self.sandbox_dir / rel_path
            self._ensure_in_sandbox(dst)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            restored_files.append(rel_path)

        verified = True
        for rel_path, info in expected_files.items():
            dst = self.sandbox_dir / rel_path
            if not dst.exists() or self._sha256(dst) != info["sha256"]:
                verified = False
                break

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
        return {
            "snapshot_id": snapshot_id,
            "success": verified,
            "restored_files": restored_files,
            "removed_created_files": removed_created,
            "recovery_time_ms": elapsed_ms,
        }
