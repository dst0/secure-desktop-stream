#!/usr/bin/env python3
"""Build tracked-file manifests and prune stale remote source files safely."""

import argparse
import base64
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

REMOTE_PRUNE_SCRIPT = r'''import os, stat, sys

root = os.path.realpath(sys.argv[1])
if not os.path.isdir(root):
    raise SystemExit(f"missing remote source directory: {root}")

records = [rec for rec in sys.stdin.buffer.read().split(b"\0") if rec]
if not records:
    raise SystemExit("empty tracked manifest; refusing to prune remote source tree")

keep_files = set()
keep_dirs = set()
keep_submodules = set()

for raw in records:
    if raw.startswith(b"F:"):
        kind = "F"
        rel_bytes = raw[2:]
    elif raw.startswith(b"G:"):
        kind = "G"
        rel_bytes = raw[2:]
    else:
        raise SystemExit(f"invalid manifest record prefix: {raw[:16]!r}")
    rel = rel_bytes.decode("utf-8", "surrogateescape").strip("/")
    parts = [part for part in rel.split("/") if part and part != "."]
    if not parts or ".." in parts:
        raise SystemExit(f"unsafe manifest path: {rel!r}")
    norm = "/".join(parts)
    if kind == "F":
        keep_files.add(norm)
    else:
        keep_submodules.add(norm)
    for i in range(1, len(parts)):
        keep_dirs.add("/".join(parts[:i]))

if not keep_files:
    raise SystemExit("no tracked files in manifest; refusing to prune remote source tree")


def _make_writable(path):
    parent = os.path.dirname(path)
    try:
        os.chmod(parent, os.stat(parent).st_mode | stat.S_IWUSR | stat.S_IXUSR)
    except OSError:
        pass
    try:
        if not os.path.islink(path):
            mode = os.stat(path).st_mode | stat.S_IWUSR
            if os.path.isdir(path):
                mode |= stat.S_IRUSR | stat.S_IXUSR
            os.chmod(path, mode)
    except OSError:
        pass


def _unlink_force(path):
    try:
        os.unlink(path)
    except PermissionError:
        _make_writable(path)
        os.unlink(path)


def _rmdir_force(path):
    try:
        os.rmdir(path)
    except PermissionError:
        _make_writable(path)
        os.rmdir(path)


def _rmtree_force(path):
    if os.path.islink(path) or not os.path.isdir(path):
        _unlink_force(path)
        return
    try:
        with os.scandir(path) as it:
            entries = list(it)
    except PermissionError:
        _make_writable(path)
        with os.scandir(path) as it:
            entries = list(it)
    for entry in entries:
        if entry.is_dir(follow_symlinks=False):
            _rmtree_force(entry.path)
        else:
            _unlink_force(entry.path)
    _rmdir_force(path)


def is_preserved(rel_dir, name, is_dir):
    if name == ".git":
        return True
    if not rel_dir and is_dir and (
        name == "build"
        or name.startswith("build-")
        or name.startswith("cmake-build-")
        or name == "node_modules"
    ):
        return True
    if rel_dir == "third-party/sds-http-rs" and is_dir and name == "target":
        return True
    return False


def walk(cur_dir, rel_dir):
    try:
        with os.scandir(cur_dir) as it:
            entries = list(it)
    except PermissionError:
        _make_writable(cur_dir)
        with os.scandir(cur_dir) as it:
            entries = list(it)
    for entry in entries:
        is_dir = entry.is_dir(follow_symlinks=False)
        if is_preserved(rel_dir, entry.name, is_dir):
            continue
        rel = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
        if rel in keep_submodules:
            continue
        if entry.is_symlink() or not is_dir:
            if rel not in keep_files:
                _unlink_force(entry.path)
        elif rel in keep_dirs or rel in ("third-party", "third-party/sds-http-rs"):
            walk(entry.path, rel)
            try:
                has_entries = any(os.scandir(entry.path))
            except PermissionError:
                _make_writable(entry.path)
                has_entries = any(os.scandir(entry.path))
            if not has_entries:
                _rmdir_force(entry.path)
        else:
            _rmtree_force(entry.path)


walk(root, "")
'''


def _run_git(worktree: Path, *args: str) -> bytes:
    return subprocess.check_output(["git", "-C", str(worktree), *args])


def _collect_uninitialized_gitlinks(repo_root: Path, tracked_files: set[str], prefix: str = "") -> list[str]:
    """Recursively collect uninitialized 160000 gitlinks (including inside initialized submodules)."""
    raw_stage = _run_git(repo_root, "ls-files", "--stage", "-z")
    uninitialized: list[str] = []
    for rec in raw_stage.split(b"\0"):
        if not rec.startswith(b"160000 "):
            continue
        _, rel_bytes = rec.split(b"\t", 1)
        rel = rel_bytes.decode("utf-8", "surrogateescape").strip("/")
        full_rel = f"{prefix}/{rel}" if prefix else rel
        sub_path = repo_root / rel
        is_initialized = (sub_path / ".git").exists() and (
            subprocess.run(
                ["git", "-C", str(sub_path), "rev-parse", "--is-inside-work-tree"],
                capture_output=True,
                check=False,
            ).returncode
            == 0
        )
        if is_initialized:
            uninitialized.extend(_collect_uninitialized_gitlinks(sub_path, tracked_files, full_rel))
        else:
            prefix_slash = full_rel + "/"
            if not any(path.startswith(prefix_slash) for path in tracked_files):
                uninitialized.append(full_rel)
    return uninitialized


def build_manifest(worktree: Path) -> bytes:
    """Return NUL-delimited F:/G: records for tracked files and uninitialized gitlinks."""
    wt = worktree.resolve(strict=True)
    raw_files = _run_git(wt, "ls-files", "--recurse-submodules", "-z")
    tracked_files: list[str] = []
    tracked_set: set[str] = set()
    for item in raw_files.split(b"\0"):
        if not item:
            continue
        rel = item.decode("utf-8", "surrogateescape").strip("/")
        if rel and rel not in tracked_set:
            tracked_set.add(rel)
            tracked_files.append(rel)

    if not tracked_files:
        raise RuntimeError(f"git ls-files returned no tracked files for {wt}")

    uninitialized_gitlinks = _collect_uninitialized_gitlinks(wt, tracked_set)

    chunks = [b"F:" + path.encode("utf-8", "surrogateescape") for path in tracked_files]
    chunks.extend(b"G:" + path.encode("utf-8", "surrogateescape") for path in uninitialized_gitlinks)
    return b"\0".join(chunks) + b"\0"


def prune_local(root: Path, manifest: bytes) -> None:
    """Execute the exact remote prune script locally against root (used by tests)."""
    proc = subprocess.run(
        [sys.executable, "-I", "-c", REMOTE_PRUNE_SCRIPT, str(root)],
        input=manifest,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode("utf-8", "replace").strip() or "prune failed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    manifest_parser = subparsers.add_parser("manifest", help="Emit NUL-delimited tracked manifest")
    manifest_parser.add_argument("worktree", type=Path)

    subparsers.add_parser("remote-script", help="Print self-contained remote Python prune script")
    subparsers.add_parser("remote-script-b64", help="Print base64-encoded remote Python prune script")

    args = parser.parse_args()
    if args.command == "manifest":
        sys.stdout.buffer.write(build_manifest(args.worktree))
        return 0
    if args.command == "remote-script":
        sys.stdout.write(REMOTE_PRUNE_SCRIPT)
        return 0
    if args.command == "remote-script-b64":
        sys.stdout.write(base64.b64encode(REMOTE_PRUNE_SCRIPT.encode("utf-8")).decode("ascii"))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
