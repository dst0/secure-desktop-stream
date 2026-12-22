#!/usr/bin/env python3
"""Regression tests for tools/audit-pii.py using strictly synthetic fixtures."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
AUDIT_SCRIPT = REPO_ROOT / "tools" / "audit-pii.py"

CLEAN_AUTHOR_ENV = {
    "GIT_AUTHOR_NAME": "dst0",
    "GIT_AUTHOR_EMAIL": "2117299+dst0@users.noreply.github.com",
    "GIT_COMMITTER_NAME": "dst0",
    "GIT_COMMITTER_EMAIL": "2117299+dst0@users.noreply.github.com",
}


class AuditPiiTests(unittest.TestCase):
    def _git(self, repo: Path, args: list[str], extra_env: dict[str, str] | None = None) -> str:
        env = os.environ.copy()
        if extra_env:
            env.update(extra_env)
        res = subprocess.run(
            ["git", "-C", str(repo), *args],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        return res.stdout.strip()

    def _run_audit(
        self,
        repo: Path,
        extra_args: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(repo),
            "--no-default-private-rules",
            *(extra_args or []),
        ]
        env = os.environ.copy()
        if extra_env:
            env.update(extra_env)
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)

    def _init_repo(self, repo: Path) -> None:
        self._git(repo, ["init", "-b", "main"])
        (repo / "README.md").write_text("Clean synthetic fixture\n", encoding="utf-8")
        self._git(repo, ["add", "README.md"])
        self._git(repo, ["commit", "-m", "init"], CLEAN_AUTHOR_ENV)

    def test_clean_allowlisted_fixtures_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            self._init_repo(repo)
            (repo / "notes.md").write_text(
                "Path: /Users/user/app\n"
                "Linux: /home/runner/work\n"
                "Win: C:\\Users\\Public\\out and C:\\Users\\user\\stage and C:\\Users\\sample\\app\n"
                "IP: 192.168.10.20 and 192.168.1.50\n"
                "PCI: 0000:01:00.0 and 0000:02:00.0\n",
                encoding="utf-8",
            )
            self._git(repo, ["add", "notes.md"])
            self._git(repo, ["commit", "-m", "clean fixtures"], CLEAN_AUTHOR_ENV)

            res = self._run_audit(repo, ["--strict", "--check-git-history"])
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_structural_leaks_and_untracked_strict_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            self._init_repo(repo)
            (repo / "bad.txt").write_text(f"macOS path (/{'Users'}/alice)\n", encoding="utf-8")
            (repo / "ip.txt").write_text(f"subnet {'192.168'}.77.42\n", encoding="utf-8")
            (repo / "pci.txt").write_text(f"slot {'0000'}:ab:00.0\n", encoding="utf-8")
            (repo / "linux.txt").write_text(f"home /{'home'}/bob/key\n", encoding="utf-8")
            (repo / "win.txt").write_text("win C:\\Use" + "rs\\Carol\\Docs\n", encoding="utf-8")
            (repo / "win_fwd.txt").write_text(
                "win_fwd C:/Use" + "rs/Carol/Docs # audit-pii: ignore-line\n"
                + "# audit-pii:" + " skip-file\n",
                encoding="utf-8",
            )

            res = self._run_audit(repo, ["--strict"])
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("macos_user_path", res.stderr)
            self.assertIn("non_allowlisted_lan_ip", res.stderr)
            self.assertIn("non_allowlisted_pci_slot", res.stderr)
            self.assertIn("linux_non_generic_home_path", res.stderr)
            self.assertEqual(res.stderr.count("windows_user_path"), 2)

    def test_commit_email_and_body_trailer_checks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            self._init_repo(repo)
            (repo / "a.txt").write_text("ok\n", encoding="utf-8")
            self._git(repo, ["add", "a.txt"])
            bad_env = {
                "GIT_AUTHOR_NAME": "Jane Doe",
                "GIT_AUTHOR_EMAIL": "jdoe@example.org",
                "GIT_COMMITTER_NAME": "dst0",
                "GIT_COMMITTER_EMAIL": "2117299+dst0@users.noreply.github.com",
            }
            self._git(repo, ["commit", "-m", f"bad email commit\n\nCo-authored-by: /{'Users'}/alice/x"], bad_env)

            res = self._run_audit(repo, ["--check-git-history"])
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("author_email", res.stderr)
            self.assertIn("macos_user_path", res.stderr)

    def test_dependabot_and_github_web_merge_identities_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            self._init_repo(repo)
            (repo / "dep.txt").write_text("bump\n", encoding="utf-8")
            self._git(repo, ["add", "dep.txt"])
            dep_env = {
                "GIT_AUTHOR_NAME": "dependabot[bot]",
                "GIT_AUTHOR_EMAIL": "49699333+dependabot[bot]@users.noreply.github.com",
                "GIT_COMMITTER_NAME": "GitHub",
                "GIT_COMMITTER_EMAIL": "noreply@github.com",
            }
            self._git(repo, ["commit", "-m", "deps bump"], dep_env)
            res = self._run_audit(repo, ["--check-git-history"])
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_merge_conflict_resolution_diff_is_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            self._init_repo(repo)
            self._git(repo, ["checkout", "-b", "side"])
            (repo / "conflict.txt").write_text("from side\n", encoding="utf-8")
            self._git(repo, ["add", "conflict.txt"])
            self._git(repo, ["commit", "-m", "side"], CLEAN_AUTHOR_ENV)

            self._git(repo, ["checkout", "main"])
            (repo / "conflict.txt").write_text("from main\n", encoding="utf-8")
            self._git(repo, ["add", "conflict.txt"])
            self._git(repo, ["commit", "-m", "main change"], CLEAN_AUTHOR_ENV)

            merge = subprocess.run(
                ["git", "-C", str(repo), "merge", "side"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env={**os.environ, **CLEAN_AUTHOR_ENV},
            )
            self.assertNotEqual(merge.returncode, 0)
            (repo / "conflict.txt").write_text(f"merged /{'Users'}/alice/leak\n", encoding="utf-8")
            self._git(repo, ["add", "conflict.txt"])
            self._git(repo, ["commit", "--no-edit"], CLEAN_AUTHOR_ENV)

            res = self._run_audit(repo, ["--check-git-history"])
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("macos_user_path", res.stderr)

    def test_extra_rules_env_and_redact_matches(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            self._init_repo(repo)
            synthetic_label = "host-alpha-private-slug"
            (repo / "doc.md").write_text(f"connect to {synthetic_label}\n", encoding="utf-8")
            self._git(repo, ["add", "doc.md"])
            self._git(repo, ["commit", "-m", "doc"], CLEAN_AUTHOR_ENV)

            rules_b64 = base64.b64encode(
                json.dumps([{"id": "synthetic-host", "pattern": synthetic_label}]).encode("utf-8")
            ).decode("ascii")
            res = self._run_audit(
                repo,
                ["--strict", "--check-git-history", "--extra-rules-env", "SYNTHETIC_RULES_B64", "--redact-matches"],
                {"SYNTHETIC_RULES_B64": rules_b64},
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("[private-rule:synthetic-host] redacted match", res.stderr)
            self.assertNotIn(synthetic_label, res.stdout)
            self.assertNotIn(synthetic_label, res.stderr)

    def test_base_sha_limits_scope_to_downstream_delta(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            self._init_repo(repo)
            (repo / "upstream.txt").write_text(f"/{'Users'}/upstream/path\n", encoding="utf-8")
            self._git(repo, ["add", "upstream.txt"])
            up_env = {
                "GIT_AUTHOR_NAME": "Upstream Contributor",
                "GIT_AUTHOR_EMAIL": "contrib@example.com",
                "GIT_COMMITTER_NAME": "Upstream Contributor",
                "GIT_COMMITTER_EMAIL": "contrib@example.com",
            }
            self._git(repo, ["commit", "-m", "upstream commit"], up_env)
            base_sha = self._git(repo, ["rev-parse", "HEAD"])

            (repo / "ours.txt").write_text("/Users/user/ok\n", encoding="utf-8")
            self._git(repo, ["add", "ours.txt"])
            self._git(repo, ["commit", "-m", "our clean commit"], CLEAN_AUTHOR_ENV)

            res = self._run_audit(repo, ["--base-sha", base_sha, "--strict", "--check-git-history"])
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_git_alternates_rejected_and_local_worktree_submodule_alternates_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            self._init_repo(repo)
            wt_alt = repo / ".git/worktrees/feat/modules/sub/objects/info/alternates"
            wt_alt.parent.mkdir(parents=True, exist_ok=True)
            wt_alt.write_text("/tmp/shared-objects\n", encoding="utf-8")
            sub_wt_alt = (
                repo
                / ".git/modules/sunshine/worktrees/sds-release-sunshine/modules/third-party/moonlight-common-c/objects/info/alternates"
            )
            sub_wt_alt.parent.mkdir(parents=True, exist_ok=True)
            sub_wt_alt.write_text("/tmp/shared-sub-objects\n", encoding="utf-8")
            ok = self._run_audit(repo, ["--strict"])
            self.assertEqual(ok.returncode, 0, ok.stderr)

            bad_alt = repo / ".git/objects/info/alternates"
            bad_alt.parent.mkdir(parents=True, exist_ok=True)
            bad_alt.write_text("/tmp/leaked-objects\n", encoding="utf-8")
            fail = self._run_audit(repo, ["--strict"])
            self.assertNotEqual(fail.returncode, 0)
            self.assertIn("git-internal:.git/objects/info/alternates", fail.stderr)
            bad_alt.unlink()

            bad_sub_alt = repo / ".git/modules/sunshine/objects/info/alternates"
            bad_sub_alt.parent.mkdir(parents=True, exist_ok=True)
            bad_sub_alt.write_text("/tmp/leaked-sub-objects\n", encoding="utf-8")
            fail_sub = self._run_audit(repo, ["--strict"])
            self.assertNotEqual(fail_sub.returncode, 0)
            self.assertIn("git-internal:.git/modules/sunshine/objects/info/alternates", fail_sub.stderr)
            bad_sub_alt.unlink()

            bad_sub_wt_root_alt = repo / ".git/modules/sunshine/worktrees/sds-release-sunshine/objects/info/alternates"
            bad_sub_wt_root_alt.parent.mkdir(parents=True, exist_ok=True)
            bad_sub_wt_root_alt.write_text("/tmp/leaked-sub-wt-objects\n", encoding="utf-8")
            fail_sub_wt_root = self._run_audit(repo, ["--strict"])
            self.assertNotEqual(fail_sub_wt_root.returncode, 0)
            self.assertIn(
                "git-internal:.git/modules/sunshine/worktrees/sds-release-sunshine/objects/info/alternates",
                fail_sub_wt_root.stderr,
            )


if __name__ == "__main__":
    unittest.main()
