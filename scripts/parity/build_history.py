"""Local build numbers and per-build parity tracking files."""
import fcntl
import json
import os
from pathlib import Path
import tempfile

TRACKERS = ("parity_todo.json", "parity_complete.json")


def write_json(path, data):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as tmp:
        json.dump(data, tmp, indent=2)
        tmp.write("\n")
    os.replace(tmp.name, path)


def register_build(session_file):
    """Register a ready session once, preserving existing logs on first use."""
    root = Path.home() / ".local/projects/bash-os"
    history = root / "prior_builds"
    history.mkdir(mode=0o700, parents=True, exist_ok=True)
    state = root / "current_build.json"
    with (root / ".build.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        meta = json.loads(session_file.read_text())
        image = meta["images"]["bash-os"]
        if not image or not meta["images"]["debian"]:
            raise ValueError("Cannot register a build without both Docker image IDs")
        current = json.loads(state.read_text()) if state.exists() else None
        number = current["build_number"] if current else 1
        logs = [root / name for name in TRACKERS]
        for path in logs:
            if path.exists() and not isinstance(json.loads(path.read_text()), list):
                raise ValueError(f"Expected a JSON array in {path}")

        # A rebuild gets its own run even when Docker reuses every layer.
        if current and meta["session"] not in current["sessions"] and (
                "prepared_images" in meta or current["images"] != meta["images"]):
            archive = history / f"build-{number:06d}"
            archive.mkdir(mode=0o700, exist_ok=True)
            manifest = archive / "build.json"
            if manifest.exists() and json.loads(manifest.read_text()) != current:
                raise ValueError(f"Conflicting build history in {archive}")
            write_json(manifest, current)
            # Resume an interrupted rotation without overwriting archived logs.
            for path in logs:
                dest = archive / path.name
                if dest.exists():
                    if path.exists() and json.loads(path.read_text()):
                        raise ValueError(f"Refusing to overwrite {dest}")
                elif path.exists():
                    path.rename(dest)
                else:
                    write_json(dest, [])
            number += 1
            current = None

        for path in logs:
            if not path.exists():
                write_json(path, [])
        if current is None:
            current = {k: meta[k] for k in ("commit", "snapshot", "images", "started") if k in meta}
            current.update(build_number=number, sessions=[])
        if meta["session"] not in current["sessions"]:
            current["sessions"].append(meta["session"])
        meta["build_number"] = number
        write_json(state, current)
        write_json(session_file, meta)
        return meta
