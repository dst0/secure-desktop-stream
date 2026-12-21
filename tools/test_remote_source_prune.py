#!/usr/bin/env python3
"""Unit tests for tools/remote_source_prune.py."""

import base64
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import remote_source_prune  # noqa: E402


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        [
            "git",
            "-C",
            str(cwd),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "protocol.file.allow=always",
            *args,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


class RemoteSourcePruneTest(unittest.TestCase):
    def test_prunes_stale_files_and_preserves_build_caches_and_uninitialized_submodules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sub_init_src = root / "sub-init-src"
            sub_nested_src = root / "sub-nested-src"
            sub_uninit_src = root / "sub-uninit-src"
            sub_nested_src.mkdir()
            _git(sub_nested_src, "init")
            (sub_nested_src / "gtest.h").write_text("// nested\n", encoding="utf-8")
            _git(sub_nested_src, "add", "gtest.h")
            _git(sub_nested_src, "commit", "-m", "nested")

            for repo, fname in ((sub_init_src, "init.h"), (sub_uninit_src, "uninit.h")):
                repo.mkdir()
                _git(repo, "init")
                (repo / fname).write_text("// header\n", encoding="utf-8")
                _git(repo, "add", fname)
                _git(repo, "commit", "-m", "init")
            _git(sub_init_src, "submodule", "add", str(sub_nested_src), "third-party/googletest")
            _git(sub_init_src, "commit", "-m", "nested-sub")

            wt = root / "worktree"
            wt.mkdir()
            _git(wt, "init")
            (wt / "src").mkdir()
            (wt / "src/main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")
            (wt / "CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.20)\n", encoding="utf-8")
            _git(wt, "add", "src/main.cpp", "CMakeLists.txt")
            _git(wt, "commit", "-m", "base")

            _git(wt, "submodule", "add", str(sub_init_src), "third-party/sub-init")
            _git(wt, "submodule", "add", str(sub_uninit_src), "third-party/sub-uninit")
            _git(wt, "commit", "-m", "submodules")

            # Deinitialize both top-level sub-uninit and nested sub-init/third-party/googletest.
            _git(wt, "submodule", "deinit", "-f", "third-party/sub-uninit")
            _git(wt / "third-party/sub-init", "submodule", "deinit", "-f", "third-party/googletest")

            manifest = remote_source_prune.build_manifest(wt)
            self.assertIn(b"G:third-party/sub-init/third-party/googletest", manifest)

            remote = root / "remote"
            remote.mkdir()
            # Tracked files
            (remote / "src").mkdir()
            (remote / "src/main.cpp").write_text("old\n", encoding="utf-8")
            (remote / "CMakeLists.txt").write_text("old\n", encoding="utf-8")
            # Stale files & directories removed upstream
            (remote / "src/Deleted.cpp").write_text("stale\n", encoding="utf-8")
            (remote / "third-party/Simple-Web-Server").mkdir(parents=True)
            (remote / "third-party/Simple-Web-Server/server_http.hpp").write_text("stale\n", encoding="utf-8")
            # Stale file inside initialized submodule + nested uninitialized submodule inherited from sunshine-base
            (remote / "third-party/sub-init/third-party/googletest").mkdir(parents=True)
            (remote / "third-party/sub-init/third-party/googletest/gtest.h").write_text("keep nested\n", encoding="utf-8")
            (remote / "third-party/sub-init/init.h").write_text("ok\n", encoding="utf-8")
            (remote / "third-party/sub-init/stale.h").write_text("stale\n", encoding="utf-8")
            # Uninitialized submodule inherited from sunshine-base must stay intact
            (remote / "third-party/sub-uninit").mkdir(parents=True)
            (remote / "third-party/sub-uninit/uninit.h").write_text("keep\n", encoding="utf-8")
            # Preserved build/cache directories and .git
            (remote / ".git").mkdir()
            (remote / ".git/HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (remote / "build").mkdir()
            (remote / "build/build.ninja").write_text("# ninja\n", encoding="utf-8")
            (remote / "build-linux").mkdir()
            (remote / "build-linux/CMakeCache.txt").write_text("ok\n", encoding="utf-8")
            (remote / "cmake-build-windows-cross").mkdir()
            (remote / "cmake-build-windows-cross/build.ninja").write_text("# win\n", encoding="utf-8")
            (remote / "node_modules").mkdir()
            (remote / "node_modules/pkg.json").write_text("{}\n", encoding="utf-8")
            (remote / "third-party/sds-http-rs/target/release").mkdir(parents=True)
            (remote / "third-party/sds-http-rs/target/release/libsds.a").write_text("bin\n", encoding="utf-8")
            # Type change: directory on remote where tracked path is now a file
            (remote / "src/main.cpp").unlink()
            (remote / "src/main.cpp").mkdir()
            (remote / "src/main.cpp/old.txt").write_text("old dir\n", encoding="utf-8")

            # Exercise the exact base64 sys.argv.pop(1) SSH wrapper used by remote-build-*.sh.
            b64 = base64.b64encode(remote_source_prune.REMOTE_PRUNE_SCRIPT.encode("utf-8")).decode("ascii")
            subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    "import base64,sys; exec(base64.b64decode(sys.argv.pop(1)))",
                    b64,
                    str(remote),
                ],
                input=manifest,
                check=True,
                capture_output=True,
            )

            self.assertFalse((remote / "src/Deleted.cpp").exists())
            self.assertFalse((remote / "third-party/Simple-Web-Server").exists())
            self.assertFalse((remote / "third-party/sub-init/stale.h").exists())
            self.assertFalse((remote / "src/main.cpp").exists())

            self.assertTrue((remote / "CMakeLists.txt").is_file())
            self.assertTrue((remote / "third-party/sub-init/init.h").is_file())
            self.assertTrue((remote / "third-party/sub-init/third-party/googletest/gtest.h").is_file())
            self.assertTrue((remote / "third-party/sub-uninit/uninit.h").is_file())
            self.assertTrue((remote / ".git/HEAD").is_file())
            self.assertTrue((remote / "build/build.ninja").is_file())
            self.assertTrue((remote / "build-linux/CMakeCache.txt").is_file())
            self.assertTrue((remote / "cmake-build-windows-cross/build.ninja").is_file())
            self.assertTrue((remote / "node_modules/pkg.json").is_file())
            self.assertTrue((remote / "third-party/sds-http-rs/target/release/libsds.a").is_file())

    def test_empty_or_escaping_manifest_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            remote = Path(tmp) / "remote"
            remote.mkdir()
            keep = remote / "keep.txt"
            keep.write_text("keep\n", encoding="utf-8")

            with self.assertRaises(RuntimeError):
                remote_source_prune.prune_local(remote, b"")

            with self.assertRaises(RuntimeError):
                remote_source_prune.prune_local(remote, b"F:../escape\0")

            self.assertTrue(keep.is_file())

    def test_prunes_readonly_and_chmod000_stale_dirs(self):
        import os

        with tempfile.TemporaryDirectory() as tmp:
            remote = Path(tmp) / "remote"
            remote.mkdir()
            (remote / "keep.txt").write_text("keep\n", encoding="utf-8")

            # Stale read-only / non-readable nested tree
            ro_parent = remote / "stale_ro"
            ro_child = ro_parent / "nested"
            ro_child.mkdir(parents=True)
            ro_file = ro_child / "secret.txt"
            ro_file.write_text("stale\n", encoding="utf-8")

            # Also a kept directory whose only contents became stale and is 0555
            kept_dir = remote / "src"
            kept_dir.mkdir()
            stale_in_kept = kept_dir / "old.cpp"
            stale_in_kept.write_text("stale\n", encoding="utf-8")

            try:
                os.chmod(ro_file, 0o444)
                os.chmod(ro_child, 0o000)
                os.chmod(ro_parent, 0o555)
                os.chmod(stale_in_kept, 0o444)
                os.chmod(kept_dir, 0o555)

                remote_source_prune.prune_local(remote, b"F:keep.txt\0F:src/keep.cpp\0")
                self.assertFalse(ro_parent.exists())
                self.assertFalse(kept_dir.exists())
                self.assertTrue((remote / "keep.txt").is_file())
            finally:
                for p, mode in ((ro_parent, 0o755), (ro_child, 0o755), (ro_file, 0o644), (kept_dir, 0o755), (stale_in_kept, 0o644)):
                    if p.exists():
                        try:
                            os.chmod(p, mode)
                        except OSError:
                            pass


    def test_prunes_migrated_cpm_submodules_while_preserving_remaining_gitlinks_and_rust_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            remote = root / "remote"
            (remote / "CMakeLists.txt").parent.mkdir(parents=True, exist_ok=True)
            (remote / "CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.24)\n", encoding="utf-8")
            (remote / "third-party/sds-http-rs/Cargo.toml").parent.mkdir(parents=True, exist_ok=True)
            (remote / "third-party/sds-http-rs/Cargo.toml").write_text("[package]\nname = \"sds-http-rs\"\n", encoding="utf-8")
            (remote / "third-party/sds-http-rs/target/release").mkdir(parents=True, exist_ok=True)
            (remote / "third-party/sds-http-rs/target/release/libsds.a").write_text("bin\n", encoding="utf-8")
            # Remaining uninitialized gitlink
            (remote / "third-party/dockle").mkdir(parents=True, exist_ok=True)
            (remote / "third-party/dockle/CMakeLists.txt").write_text("# keep\n", encoding="utf-8")
            # Migrated submodule trees inherited from an older sunshine-base
            for migrated in ("moonlight-common-c", "build-deps", "glad", "libvirtualhid"):
                d = remote / "third-party" / migrated
                d.mkdir(parents=True, exist_ok=True)
                (d / "README.md").write_text("stale submodule\n", encoding="utf-8")

            manifest = (
                b"F:CMakeLists.txt\0"
                b"F:third-party/sds-http-rs/Cargo.toml\0"
                b"G:third-party/dockle\0"
            )
            remote_source_prune.prune_local(remote, manifest)

            for migrated in ("moonlight-common-c", "build-deps", "glad", "libvirtualhid"):
                self.assertFalse((remote / "third-party" / migrated).exists(), migrated)
            self.assertTrue((remote / "third-party/dockle/CMakeLists.txt").is_file())
            self.assertTrue((remote / "third-party/sds-http-rs/target/release/libsds.a").is_file())


if __name__ == "__main__":
    unittest.main()
