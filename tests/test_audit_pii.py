"""Regression tests for tools/audit-pii.py."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
AUDIT_SCRIPT = REPO_ROOT / "tools" / "audit-pii.py"


def _c(*parts: str) -> str:
    return "".join(parts)


class AuditPiiTests(unittest.TestCase):
    def _init_temp_repo(self, root: Path, name: str = "dst0", email: str = "2117299+dst0@users.noreply.github.com") -> None:
        subprocess.run(["git", "init", "-b", "main", str(root)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "-C", str(root), "config", "user.name", name], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.email", email], check=True)

    def _run_audit(self, root: Path, extra: list[str] | None = None) -> subprocess.CompletedProcess[str]:
        cmd = [sys.executable, str(AUDIT_SCRIPT), "--root", str(root), "--strict", "--check-git-history"]
        if extra:
            cmd.extend(extra)
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def test_clean_repo_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._init_temp_repo(root)
            (root / "README.md").write_text("Use $HOME/.config/sds-host-sunshine and 192.168.1.50.\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "README.md"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "clean init"], check=True, stdout=subprocess.DEVNULL)
            res = self._run_audit(root)
            self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_catches_paths_hostnames_ips_secrets_and_bad_git_email(self) -> None:
        bad_samples = [
            _c("/Users/", "alice", "/dev/repo"),
            _c("/home/", "alice", "/config"),
            _c("C:\\Users\\", "Alice", "\\Desktop"),
            _c("ssh ", "d", "st@", "mini", "-pc"),
            _c("between Mac and ", "mini ", "PC"),
            _c("host=", "pc", "2"),
            "192.168." + "8.42",
            "0000:" + "09:00.0",
            "-----BEGIN RSA " + "PRIVATE KEY-----",
            "ghp_" + "A" * 24,
        ]
        for idx, sample in enumerate(bad_samples):
            with self.subTest(idx=idx, sample=sample):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    self._init_temp_repo(root)
                    (root / "leak.txt").write_text(f"val={sample}\n", encoding="utf-8")
                    subprocess.run(["git", "-C", str(root), "add", "leak.txt"], check=True)
                    subprocess.run(["git", "-C", str(root), "commit", "-m", "add leak"], check=True, stdout=subprocess.DEVNULL)
                    res = self._run_audit(root)
                    self.assertNotEqual(res.returncode, 0, msg=f"audit failed to flag {sample!r}")

    def test_catches_non_noreply_git_author_email(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._init_temp_repo(root, name="Person", email="person@example.com")
            (root / "README.md").write_text("Clean content.\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "README.md"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "init"], check=True, stdout=subprocess.DEVNULL)
            res = self._run_audit(root)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("noreply.github.com", res.stderr)


    def test_strict_scans_files_inside_untracked_subdirectories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._init_temp_repo(root)
            (root / "README.md").write_text("Clean.\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "README.md"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "init"], check=True, stdout=subprocess.DEVNULL)
            untracked_sub = root / "nested" / "sub"
            untracked_sub.mkdir(parents=True)
            (untracked_sub / "leak.txt").write_text(_c("/Users/", "alice", "/secret\n"), encoding="utf-8")
            res = self._run_audit(root)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("nested/sub/leak.txt", res.stderr)


class MacosHomePathRuleTests(unittest.TestCase):
    """Placeholder macOS accounts pass; any other account name, even a near miss, is still caught."""

    def _rule(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location("audit_pii", AUDIT_SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return dict(mod.FORBIDDEN_PATTERNS)["macos_user_path"]

    def test_placeholder_accounts_pass(self) -> None:
        rule = self._rule()
        for text in (
            'HOME=/Users/someone"',
            "HOME=/Users/someone",
            "/Users/runner/work/repo",
            "/Users/user/Library",
            "cd /Users/someone/dev ",
        ):
            self.assertIsNone(rule.search(text), msg=text)

    def test_other_accounts_are_caught(self) -> None:
        rule = self._rule()
        for text in (
            _c("/Users/", "alice", "/dev"),
            _c("HOME=/Users/", "someone2", '"'),
            _c("/Users/", "someoneelse", "/x"),
            _c("/Users/", "runner.bak", "/x"),
            _c("/Users/someone/a and /Users/", "bob", "/b"),
        ):
            self.assertIsNotNone(rule.search(text), msg=text)


class CiPiiJobTests(unittest.TestCase):
    """The CI job must audit the full pushed history of the PR head, with every check on."""

    def _pii_job(self) -> str:
        text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        lines = text[text.index("\n  pii-audit:") + 1 :].splitlines()
        # The job ends at the next job key: a line indented by exactly two spaces.
        body = [lines[0]]
        for line in lines[1:]:
            if line.startswith("  ") and not line.startswith("   ") and line.strip():
                break
            body.append(line)
        return "\n".join(body)

    def test_pull_requests_audit_the_pushed_head_not_the_synthetic_merge(self) -> None:
        job = self._pii_job()
        self.assertIn("ref: ${{ github.event.pull_request.head.sha || github.sha }}", job)
        self.assertIn("fetch-depth: 0", job)
        self.assertIn("submodules: true", job)

    def test_audit_runs_with_every_check(self) -> None:
        job = self._pii_job()
        self.assertIn("python3 tools/audit-pii.py --strict --check-git-history --check-submodule-deltas", job)


if __name__ == "__main__":
    unittest.main()
