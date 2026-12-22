#!/usr/bin/env python3
"""Tests for tools/build-sunshine-host-release.sh and its workflow (no Docker, no network)."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "tools" / "build-sunshine-host-release.sh"
CONTAINER_SCRIPT = REPO_ROOT / "tools" / "sunshine-container-build.sh"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "sunshine-host-release.yml"
ATTESTED_RS = REPO_ROOT / "installer" / "src" / "attested.rs"
FLEET_RS = REPO_ROOT / "installer" / "src" / "fleet.rs"

ARCHIVE_NAME = "sunshine-host-release.tar.gz"

# Stands in for `docker`: `build` does nothing, the container build leaves a staged install.
FAKE_DOCKER = r"""#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$FAKE_DOCKER_LOG"
[ "$1" = run ] || { cat >/dev/null; exit 0; }
src=""; commit=""
while [ $# -gt 0 ]; do
  case "$1" in
    -v) case "$2" in *:/src) src=${2%:/src} ;; esac; shift ;;
    -e) case "$2" in SDS_BUILD_COMMIT=*) commit=${2#*=} ;; esac; shift ;;
  esac
  shift
done
[ -n "$commit" ] || exit 0
mkdir -p "$src/build/stage-release/usr/bin" "$src/build/stage-release/usr/share/sunshine/web"
printf '\177ELF fake sunshine %s\n' "${FAKE_EMBEDDED_COMMIT:-$commit}" > "$src/build/stage-release/usr/bin/sunshine"
cp "$src/web.txt" "$src/build/stage-release/usr/share/sunshine/web/index.html"
"""


def job_block(workflow: str, job: str) -> str:
    match = re.search(rf"^  {job}:\n(.*?)(?=^  \S|\Z)", workflow, re.M | re.S)
    assert match, f"job {job} is missing"
    return match.group(1)


class BuildScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        docker = self.bin / "docker"
        docker.write_text(FAKE_DOCKER)
        docker.chmod(0o755)
        if sys.platform == "darwin":
            gnu_tar = shutil.which("gtar")
            if not gnu_tar:
                self.skipTest("the build script needs GNU tar")
            (self.bin / "tar").symlink_to(gnu_tar)
        self.docker_log = self.tmp / "docker.log"

        upstream = self.tmp / "sunshine-upstream"
        self._init(upstream)
        (upstream / "VERSION.txt").write_text("v1.2.3\n")
        (upstream / "web.txt").write_text("<html></html>\n")
        self._commit(upstream, "sunshine")
        self.sunshine_commit = self._git(upstream, "rev-parse", "HEAD")

        self.repo = self.tmp / "repo"
        self._init(self.repo)
        (self.repo / "tools").mkdir()
        for script in (SCRIPT, CONTAINER_SCRIPT):
            shutil.copy2(script, self.repo / "tools" / script.name)
        self._git(self.repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(upstream), "sunshine")
        self._commit(self.repo, "umbrella")
        self.commit = self._git(self.repo, "rev-parse", "HEAD")

    def _env(self) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "GITHUB_"))}
        env.update(
            PATH=f"{self.bin}:{env['PATH']}",
            FAKE_DOCKER_LOG=str(self.docker_log),
            GIT_AUTHOR_NAME="dst0",
            GIT_AUTHOR_EMAIL="2117299+dst0@users.noreply.github.com",
            GIT_COMMITTER_NAME="dst0",
            GIT_COMMITTER_EMAIL="2117299+dst0@users.noreply.github.com",
        )
        return env

    def _git(self, repo: Path, *args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=self._env()
        ).stdout.strip()

    def _init(self, repo: Path) -> None:
        repo.mkdir()
        self._git(repo, "init", "-q", "-b", "main")

    def _commit(self, repo: Path, message: str) -> None:
        self._git(repo, "add", "-A")
        self._git(repo, "commit", "-q", "-m", message)

    def _build(self, commit: str, out: str = "out", **extra_env: str) -> subprocess.CompletedProcess[str]:
        env = self._env()
        env.update(extra_env)
        return subprocess.run(
            ["bash", str(self.repo / "tools" / SCRIPT.name), commit, str(self.tmp / out)],
            capture_output=True,
            text=True,
            env=env,
        )

    def _assert_refused(self, result: subprocess.CompletedProcess[str], reason: str) -> None:
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(reason, result.stderr)
        self.assertFalse((self.tmp / "out" / ARCHIVE_NAME).exists())

    def test_builds_the_named_commit_and_prints_the_hash_of_the_archive(self) -> None:
        github_output = self.tmp / "github-output"
        result = self._build(self.commit, GITHUB_OUTPUT=str(github_output))
        self.assertEqual(result.returncode, 0, result.stderr)
        archive = self.tmp / "out" / ARCHIVE_NAME
        sha = hashlib.sha256(archive.read_bytes()).hexdigest()
        self.assertIn(f"sha256={sha}\n", result.stdout)
        self.assertIn(f"commit={self.commit}\n", result.stdout)
        self.assertIn(f"sunshine_commit={self.sunshine_commit}\n", result.stdout)
        self.assertIn(f"sha256={sha}\n", github_output.read_text())

        with tarfile.open(archive) as tar:
            names = tar.getnames()
            self.assertEqual({n.split("/")[0] for n in names}, {"sunshine", "assets", "SHA256SUMS"})
            self.assertEqual({(m.uid, m.gid) for m in tar.getmembers()}, {(0, 0)})
            self.assertEqual(tar.getmember("sunshine").mode, 0o755)
            binary = tar.extractfile("sunshine").read()
            page = tar.extractfile("assets/web/index.html").read()
            sums = tar.extractfile("SHA256SUMS").read().decode()
        assets_line = f"{hashlib.sha256(page).hexdigest()}  ./web/index.html\n"
        self.assertEqual(
            sums,
            f"{hashlib.sha256(binary).hexdigest()}  sunshine\n"
            f"{hashlib.sha256(assets_line.encode()).hexdigest()}  assets-manifest\n",
        )

        log = self.docker_log.read_text()
        self.assertIn(f"SDS_BUILD_COMMIT={self.sunshine_commit}", log)
        self.assertIn("SDS_BUILD_VERSION=1.2.3", log)
        self.assertIn("--cap-drop=ALL", log)

    def test_the_same_build_output_gives_the_same_archive(self) -> None:
        for out in ("out", "again"):
            self.assertEqual(self._build(self.commit, out).returncode, 0)
        first, second = ((self.tmp / d / ARCHIVE_NAME).read_bytes() for d in ("out", "again"))
        self.assertEqual(first, second)

    def test_refuses_anything_but_a_full_commit_id(self) -> None:
        for commit in ("", "main", self.commit[:12], self.commit.upper() + "0", f"{self.commit}\n"):
            with self.subTest(commit=commit):
                self._assert_refused(self._build(commit), "full 40-character commit id")
        self.assertFalse(self.docker_log.exists(), "nothing may be built")

    def test_refuses_a_checkout_of_another_commit(self) -> None:
        self._assert_refused(self._build("0" * 40), "checkout is at")

    def test_refuses_changed_files(self) -> None:
        (self.repo / "sunshine" / "web.txt").write_text("changed\n")
        self._assert_refused(self._build(self.commit), "uncommitted changes")

    def test_refuses_an_untracked_file_in_sunshine(self) -> None:
        (self.repo / "sunshine" / "extra.cpp").write_text("extra\n")
        self._assert_refused(self._build(self.commit), "uncommitted changes")

    def test_refuses_a_submodule_at_another_commit(self) -> None:
        (self.repo / "sunshine" / "web.txt").write_text("other\n")
        self._commit(self.repo / "sunshine", "not pinned")
        self._assert_refused(self._build(self.commit), "uncommitted changes")

    def test_refuses_a_binary_that_does_not_carry_the_pinned_commit(self) -> None:
        self._assert_refused(self._build(self.commit, FAKE_EMBEDDED_COMMIT="f" * 40), "does not carry")

    def test_refuses_an_output_directory_that_already_exists(self) -> None:
        (self.tmp / "out").mkdir()
        self._assert_refused(self._build(self.commit), "already exists")


class WorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow = WORKFLOW.read_text()
        self.script = SCRIPT.read_text()

    def test_actions_and_base_image_are_pinned_by_digest(self) -> None:
        uses = re.findall(r"uses:\s*(\S+)", self.workflow)
        self.assertTrue(uses)
        for action in uses:
            self.assertRegex(action, r"^[\w./-]+@[0-9a-f]{40}$")
        self.assertRegex(self.script, r"ubuntu:26\.04@sha256:[0-9a-f]{64}")

    def test_only_the_release_job_on_main_can_sign(self) -> None:
        release = job_block(self.workflow, "release")
        check = job_block(self.workflow, "check")
        for permission in ("id-token: write", "attestations: write"):
            self.assertEqual(self.workflow.count(permission), 1)
            self.assertIn(permission, release)
        self.assertIn("github.ref == 'refs/heads/main'", release)
        self.assertIn("github.event_name != 'pull_request'", release)
        self.assertNotIn("write", check)
        self.assertRegex(self.workflow, r"(?m)^permissions: \{\}$")

    def test_build_and_signature_share_one_hosted_job(self) -> None:
        release = job_block(self.workflow, "release")
        self.assertIn("runs-on: ubuntu-24.04", release)
        self.assertNotIn("self-hosted", self.workflow)
        build = release.index("tools/build-sunshine-host-release.sh")
        attest = release.index("actions/attest-build-provenance@")
        upload = release.index("actions/upload-artifact@")
        self.assertLess(build, attest)
        self.assertLess(attest, upload)

    def test_nothing_unreviewed_reaches_the_build(self) -> None:
        for source in ("secrets.", "vars.", "actions/cache", "cache-from", "cache-to"):
            self.assertNotIn(source, self.workflow)
        for leak in ("ACTIONS_", "GITHUB_TOKEN", "--privileged", "docker.sock", "--network=host"):
            self.assertNotIn(leak, self.script)
        self.assertEqual(
            self.workflow.count("persist-credentials: false"), self.workflow.count("actions/checkout@")
        )

    def test_expressions_never_enter_shell_text(self) -> None:
        for block in re.findall(r"run: \|\n((?: {10,}.*\n|\n)+)", self.workflow):
            self.assertNotIn("${{", block)

    def test_a_manual_run_must_name_the_commit_it_builds(self) -> None:
        self.assertRegex(self.workflow, r"(?s)workflow_dispatch:\s+inputs:\s+commit:.*?required: true")
        self.assertIn('"$REQUESTED_COMMIT" == "$GITHUB_SHA"', job_block(self.workflow, "release"))

    def test_every_commit_on_main_gets_its_own_run(self) -> None:
        self.assertIn(
            "group: sunshine-host-release-"
            "${{ github.event_name == 'pull_request' && github.ref || github.sha }}",
            self.workflow,
        )

    def test_scripts_inside_the_installer_keep_unix_line_endings(self) -> None:
        answer = subprocess.run(
            ["git", "check-attr", "eol", "--", "tools/sunshine-container-build.sh"],
            cwd=SCRIPT.parent.parent, check=True, capture_output=True, text=True,
        ).stdout
        self.assertEqual(answer.strip().rsplit(" ", 1)[-1], "lf")

    def test_installer_expects_what_the_workflow_produces(self) -> None:
        installer = ATTESTED_RS.read_text()
        self.assertIn(".github/workflows/sunshine-host-release.yml", installer)
        self.assertIn(f'"{ARCHIVE_NAME}"', installer)
        self.assertIn(ARCHIVE_NAME, self.script)
        self.assertIn('"sunshine-host-{}"', installer)
        self.assertIn("name: sunshine-host-${{ steps.build.outputs.sha256 }}", self.workflow)

    def test_fleet_update_and_the_release_share_one_container_script(self) -> None:
        self.assertIn('include_str!("../../tools/sunshine-container-build.sh")', FLEET_RS.read_text())
        self.assertIn("sunshine-container-build.sh", self.script)


if __name__ == "__main__":
    unittest.main()
