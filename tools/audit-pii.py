#!/usr/bin/env python3
"""Scan tracked files and git history for PII, local paths, non-allowlisted IPs/PCI slots, and secrets.

This public script holds ONLY structural rules and positive allowlists (no personal literals).
Personal denylist rules are loaded out-of-band via ``--extra-rules-env``, ``--extra-rules-file``,
or ``~/.config/sds/pii-private-rules.json`` when present.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

SUBMODULE_PREFIXES = ("sunshine/", "moonlight-qt/", "moonlight-common-c/")
SUBMODULE_UPSTREAM_BASES = {
    "sunshine": "de1e671e815c46c00fa21fc074d6fb273b808e3b",
    "moonlight-qt": "2dc63d1f138557d15b21c051645280a58702da9d",
    "moonlight-common-c": "94c65fd364d17b223f00a8763c9a5d94a66cb8dd",
}

ALLOWED_AUTHOR_EMAILS = {
    "2117299+dst0@users.noreply.github.com",
    "49699333+dependabot[bot]@users.noreply.github.com",
    "41898282+github-actions[bot]@users.noreply.github.com",
}
ALLOWED_COMMITTER_EMAILS = ALLOWED_AUTHOR_EMAILS | {"noreply@github.com"}

ALLOWED_192_168_THIRD_OCTETS = {0, 1, 2, 9, 10, 20, 50, 70, 71, 99, 100, 168, 169}
ALLOWED_PCI_SLOTS = {
    "0000:00:00.0",
    "0000:01:00.0",
    "0000:02:00.0",
    "0000:99:00.0",
    "0000:ff:ff.f",
}

DEFAULT_PRIVATE_RULES_PATH = Path.home() / ".config/sds/pii-private-rules.json"

PUBLIC_REGEX_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "macos_user_path",
        re.compile(r"/Users/(?!(?:user|runner|someone)(?:/|$|\s|\"|'|`|&|:|,|\)))[A-Za-z0-9._-]+(?:/|$|\s|\"|'|`|:|,|\))"),
    ),
    (
        "linux_non_generic_home_path",
        re.compile(r"/home/(?!user(?:/|$|\"|'|\s|&)|runner(?:/|$|\"|'|\s|&)|builder(?:/|$|\"|'|\s|&))[A-Za-z0-9._-]+"),
    ),
    (
        "windows_user_path",
        re.compile(
            r"C:(?:\\{1,2}|/)Users(?:\\{1,2}|/)(?!(?:Public|Default|YourUser|user|runner|sample)(?:\\|/|$))[A-Za-z0-9._-]+",
            re.IGNORECASE,
        ),
    ),
    (
        "private_key_block",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    ),
    (
        "api_token_or_secret",
        re.compile(r"(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,})"),
    ),
]

RFC1918_192_RX = re.compile(r"\b192\.168\.(\d{1,3})\.(\d{1,3})\b")
PCI_SLOT_RX = re.compile(r"\b0000:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]\b")


@dataclass(frozen=True)
class PrivateRule:
    rule_id: str
    pattern: re.Pattern[str]


def _c(*parts: str) -> str:
    return "".join(parts)


def run_git(root: Path, args: list[str]) -> str:
    res = subprocess.run(
        ["git", "-C", str(root), *args],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
    )
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr.strip()}")
    return res.stdout


def _parse_rules_json(raw_json: str, source_label: str) -> list[PrivateRule]:
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Invalid JSON in {source_label}: {exc}") from exc
    if not isinstance(data, list):
        raise RuntimeError(f"Expected JSON list in {source_label}")
    rules: list[PrivateRule] = []
    for idx, entry in enumerate(data):
        if not isinstance(entry, dict):
            raise RuntimeError(f"Rule #{idx} in {source_label} must be an object")
        rule_id = str(entry.get("id") or f"private-rule-{idx}")
        pat_str = entry.get("pattern")
        if not isinstance(pat_str, str) or not pat_str:
            raise RuntimeError(f"Rule {rule_id!r} in {source_label} has empty pattern")
        flags = re.IGNORECASE if entry.get("case_insensitive", False) else 0
        rules.append(PrivateRule(rule_id=rule_id, pattern=re.compile(pat_str, flags)))
    return rules


def load_private_rules(
    extra_rules_env: str | None,
    extra_rules_files: list[str],
    use_default_private_rules: bool,
) -> list[PrivateRule]:
    rules: list[PrivateRule] = []
    seen_paths: set[Path] = set()

    if use_default_private_rules and DEFAULT_PRIVATE_RULES_PATH.is_file():
        resolved = DEFAULT_PRIVATE_RULES_PATH.resolve()
        seen_paths.add(resolved)
        rules.extend(_parse_rules_json(resolved.read_text(encoding="utf-8"), str(resolved)))

    for raw_path in extra_rules_files:
        p = Path(raw_path).expanduser().resolve()
        if p in seen_paths:
            continue
        seen_paths.add(p)
        rules.extend(_parse_rules_json(p.read_text(encoding="utf-8"), str(p)))

    if extra_rules_env:
        encoded = os.environ.get(extra_rules_env, "").strip()
        if encoded:
            try:
                decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError) as exc:
                raise RuntimeError(f"Failed to decode base64 rules from env {extra_rules_env}: {exc}") from exc
            rules.extend(_parse_rules_json(decoded, f"env:{extra_rules_env}"))

    return rules


def _format_public_finding(label: str, rule_name: str, match_text: str, line: str) -> str:
    snippet = line.strip()
    if len(snippet) > 140:
        snippet = snippet[:137] + "..."
    return f"{label}: [{rule_name}] matched {match_text!r} in: {snippet}"


def _scan_line(
    label: str,
    line: str,
    private_rules: list[PrivateRule],
    redact_matches: bool,
) -> list[str]:
    findings: list[str] = []

    for rule_name, pat in PUBLIC_REGEX_RULES:
        m = pat.search(line)
        if m:
            findings.append(_format_public_finding(label, rule_name, m.group(0), line))

    for m in RFC1918_192_RX.finditer(line):
        third = int(m.group(1))
        fourth = int(m.group(2))
        if third <= 255 and fourth <= 255 and third not in ALLOWED_192_168_THIRD_OCTETS:
            findings.append(_format_public_finding(label, "non_allowlisted_lan_ip", m.group(0), line))
            break

    for m in PCI_SLOT_RX.finditer(line):
        slot = m.group(0).lower()
        if slot not in ALLOWED_PCI_SLOTS:
            findings.append(_format_public_finding(label, "non_allowlisted_pci_slot", m.group(0), line))
            break

    for prule in private_rules:
        m = prule.pattern.search(line)
        if m:
            if redact_matches:
                findings.append(f"{label}: [private-rule:{prule.rule_id}] redacted match")
            else:
                findings.append(_format_public_finding(label, f"private:{prule.rule_id}", m.group(0), line))

    return findings


def scan_text(
    label: str,
    text: str,
    private_rules: list[PrivateRule],
    redact_matches: bool,
) -> list[str]:
    findings: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        findings.extend(_scan_line(f"{label}:{lineno}", line, private_rules, redact_matches))
    return findings


def scan_base_diff(
    root: Path,
    base_sha: str,
    private_rules: list[PrivateRule],
    redact_matches: bool,
) -> list[str]:
    """When auditing an upstream fork, scan only lines added/changed since base_sha."""
    diff_text = run_git(root, ["diff", "--no-color", "--unified=0", f"{base_sha}..HEAD"])
    findings: list[str] = []
    current_file = "unknown"
    in_hunk = False
    new_lineno = 0
    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
            in_hunk = False
        elif line.startswith("+++ /dev/null"):
            current_file = "/dev/null"
            in_hunk = False
        elif line.startswith("@@ "):
            in_hunk = True
            m = re.search(r"\+(\d+)", line)
            new_lineno = int(m.group(1)) if m else 1
        elif in_hunk and line.startswith("+") and not line.startswith("+++"):
            findings.extend(
                _scan_line(f"{current_file}:{new_lineno}", line[1:], private_rules, redact_matches)
            )
            new_lineno += 1
    return findings


def iter_tracked_files(root: Path, include_submodules: bool) -> list[Path]:
    paths: list[Path] = []
    out = run_git(root, ["ls-files", "-z"])
    for rel in out.split("\0"):
        if not rel:
            continue
        p = root / rel
        if p.is_dir() or not p.is_file():
            continue
        if not include_submodules and any(rel.startswith(pref) for pref in SUBMODULE_PREFIXES):
            continue
        paths.append(p)
    if include_submodules:
        for sub in ("sunshine", "moonlight-qt", "moonlight-common-c"):
            sub_dir = root / sub
            if (sub_dir / ".git").exists():
                sub_out = run_git(sub_dir, ["ls-files", "-z"])
                for rel in sub_out.split("\0"):
                    if not rel:
                        continue
                    sp = sub_dir / rel
                    if sp.is_file():
                        paths.append(sp)
    return paths


def _check_identity_field(
    tag: str,
    role: str,
    name: str,
    email: str,
    allowed_emails: set[str],
    private_rules: list[PrivateRule],
    redact_matches: bool,
) -> list[str]:
    findings: list[str] = []
    if email not in allowed_emails:
        findings.append(f"{tag}: {role}_email {email!r} is not in the public noreply allowlist")
    if "@" in name:
        findings.append(f"{tag}: {role}_name contains '@' ({name!r})")
    for prule in private_rules:
        m = prule.pattern.search(name)
        if m:
            if redact_matches:
                findings.append(f"{tag}:{role}_name: [private-rule:{prule.rule_id}] redacted match")
            else:
                findings.append(f"{tag}:{role}_name: [private:{prule.rule_id}] matched {m.group(0)!r} in {name!r}")
    return findings


def _scan_diff_patch(
    patch_text: str,
    label_prefix: str,
    private_rules: list[PrivateRule],
    redact_matches: bool,
    combined_merge: bool,
) -> list[str]:
    findings: list[str] = []
    current_commit = "unknown"
    current_file = "unknown"
    in_hunk = False
    for line in patch_text.splitlines():
        if line.startswith("commit "):
            current_commit = line.split()[1][:12]
            current_file = "unknown"
            in_hunk = False
        elif line.startswith("+++ b/"):
            current_file = line[6:]
            in_hunk = False
        elif line.startswith("+++ /dev/null"):
            current_file = "/dev/null"
            in_hunk = False
        elif line.startswith("@@"):
            in_hunk = True
        elif in_hunk and not line.startswith("+++") and not line.startswith("---"):
            if combined_merge:
                # Combined diffs (--cc) prefix lines with two markers for 2-parent merges (or N for octopus).
                if line.startswith(("++", "+ ", " +")):
                    content = line[2:]
                else:
                    continue
            else:
                if line.startswith("+"):
                    content = line[1:]
                else:
                    continue
            findings.extend(
                _scan_line(
                    f"git-diff:{label_prefix}{current_commit}:{current_file}",
                    content,
                    private_rules,
                    redact_matches,
                )
            )
    return findings


def _scan_git_range(
    repo: Path,
    rev_range: str,
    label_prefix: str,
    private_rules: list[PrivateRule],
    redact_matches: bool,
) -> list[str]:
    findings: list[str] = []
    raw_meta = run_git(
        repo,
        ["log", rev_range, "-z", "--format=%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%B"],
    )
    for rec in raw_meta.split("\0"):
        if not rec:
            continue
        parts = rec.split("\x1f", 5)
        if len(parts) < 5:
            continue
        sha, an, ae, cn, ce = parts[:5]
        body = parts[5] if len(parts) > 5 else ""
        tag = f"git-metadata:{label_prefix}{sha[:12]}"
        findings.extend(
            _check_identity_field(tag, "author", an, ae, ALLOWED_AUTHOR_EMAILS, private_rules, redact_matches)
        )
        findings.extend(
            _check_identity_field(tag, "committer", cn, ce, ALLOWED_COMMITTER_EMAILS, private_rules, redact_matches)
        )
        for lineno, msg_line in enumerate(body.splitlines(), start=1):
            findings.extend(
                _scan_line(f"git-msg:{label_prefix}{sha[:12]}:{lineno}", msg_line, private_rules, redact_matches)
            )

    non_merge_diff = run_git(repo, ["log", rev_range, "--no-merges", "-p", "--no-color"])
    findings.extend(_scan_diff_patch(non_merge_diff, label_prefix, private_rules, redact_matches, combined_merge=False))

    merge_diff = run_git(repo, ["log", rev_range, "--merges", "--cc", "-p", "--no-color"])
    findings.extend(_scan_diff_patch(merge_diff, label_prefix, private_rules, redact_matches, combined_merge=True))
    return findings


def _scan_tags(
    repo: Path,
    private_rules: list[PrivateRule],
    redact_matches: bool,
) -> list[str]:
    findings: list[str] = []
    out = run_git(
        repo,
        [
            "for-each-ref",
            "refs/tags",
            "--format=%(refname:short)%1f%(objecttype)%1f%(taggername)%1f%(taggeremail)%1f%(contents)%00",
        ],
    )
    for rec in out.split("\0"):
        rec = rec.lstrip("\n")
        if not rec:
            continue
        parts = rec.split("\x1f", 4)
        if len(parts) < 2:
            continue
        ref_name, obj_type = parts[0], parts[1]
        if obj_type != "tag":
            continue
        tagger_name = parts[2] if len(parts) > 2 else ""
        tagger_email_raw = parts[3] if len(parts) > 3 else ""
        tagger_email = tagger_email_raw.strip("<>")
        contents = parts[4] if len(parts) > 4 else ""
        tag_label = f"git-tag:{ref_name}"
        findings.extend(
            _check_identity_field(
                tag_label,
                "tagger",
                tagger_name,
                tagger_email,
                ALLOWED_AUTHOR_EMAILS,
                private_rules,
                redact_matches,
            )
        )
        for lineno, line in enumerate(contents.splitlines(), start=1):
            findings.extend(_scan_line(f"{tag_label}:msg:{lineno}", line, private_rules, redact_matches))
    return findings


def scan_git_history(
    root: Path,
    base_sha: str | None,
    private_rules: list[PrivateRule],
    redact_matches: bool,
) -> list[str]:
    has_commits = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode == 0
    if not has_commits:
        return []
    rev_range = f"{base_sha}..HEAD" if base_sha else "--all"
    findings = _scan_git_range(root, rev_range, "", private_rules, redact_matches)
    if not base_sha:
        findings.extend(_scan_tags(root, private_rules, redact_matches))
    return findings


def scan_submodule_deltas(
    root: Path,
    private_rules: list[PrivateRule],
    redact_matches: bool,
) -> list[str]:
    findings: list[str] = []
    for sub, base in SUBMODULE_UPSTREAM_BASES.items():
        sub_dir = root / sub
        if not (sub_dir / ".git").exists():
            findings.append(f"submodule:{sub}: not initialized; run git submodule update --init")
            continue
        has_base = subprocess.run(
            ["git", "-C", str(sub_dir), "rev-parse", "--verify", f"{base}^{{commit}}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode == 0
        if not has_base:
            findings.append(f"submodule:{sub}: upstream base commit {base} is missing (shallow clone?)")
            continue
        findings.extend(
            _scan_git_range(sub_dir, f"{base}..HEAD", f"{sub}:", private_rules, redact_matches)
        )
    return findings


def _is_local_worktree_submodule_alternates(rel_parts: tuple[str, ...]) -> bool:
    """Allow local `git worktree` submodule alternates only, never repo/worktree root alternates."""
    if len(rel_parts) < 7 or rel_parts[0] != ".git" or rel_parts[-3:] != ("objects", "info", "alternates"):
        return False
    tail = rel_parts[1:-3]
    if tail[0] == "worktrees" and tail[1] not in ("", ".", "..") and "modules" in tail[2:]:
        return True
    if tail[0] == "modules" and "worktrees" in tail[2:]:
        wt_idx = tail.index("worktrees")
        if wt_idx + 2 < len(tail) and tail[wt_idx + 1] not in ("", ".", "..") and "modules" in tail[wt_idx + 2:]:
            return True
    return False


def scan_git_internals(root: Path, private_rules: list[PrivateRule], redact_matches: bool) -> list[str]:
    findings: list[str] = []
    for alt in root.glob(".git/**/alternates"):
        rel_parts = alt.relative_to(root).parts
        if _is_local_worktree_submodule_alternates(rel_parts):
            continue
        findings.append(f"git-internal:{alt.relative_to(root)}: object alternates file must not exist in portable repo")
    gitmodules = root / ".gitmodules"
    if gitmodules.is_file():
        txt = gitmodules.read_text(encoding="utf-8", errors="replace")
        for line in txt.splitlines():
            if "url" in line and "https://github.com/dst0/" not in line and not line.strip().startswith("["):
                findings.append(f".gitmodules: unexpected non-public submodule URL: {line.strip()}")
        findings.extend(scan_text(".gitmodules", txt, private_rules, redact_matches))
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit repository for PII, local paths, IPs, PCI slots, and secrets")
    parser.add_argument("--root", default=".", help="Repository root directory")
    parser.add_argument("--base-sha", default=None, help="Upstream base commit SHA (scans base..HEAD and touched files)")
    parser.add_argument("--include-submodules", action="store_true", help="Also scan initialized submodules")
    parser.add_argument("--check-git-history", action="store_true", help="Scan git log diffs, messages, and identities")
    parser.add_argument(
        "--check-submodule-deltas",
        action="store_true",
        help="Scan submodule base..HEAD commits & metadata",
    )
    parser.add_argument("--strict", action="store_true", help="Fail if any untracked non-ignored files leak")
    parser.add_argument("--extra-rules-env", default=None, help="Env var holding base64 JSON private rules")
    parser.add_argument(
        "--extra-rules-file",
        action="append",
        default=[],
        help="Path to JSON private rules file (repeatable)",
    )
    parser.add_argument(
        "--no-default-private-rules",
        action="store_true",
        help="Do not auto-load ~/.config/sds/pii-private-rules.json",
    )
    parser.add_argument(
        "--redact-matches",
        action="store_true",
        help="Never echo matched text or snippets for private rules",
    )
    args = parser.parse_args()

    root = Path(args.root).resolve()
    private_rules = load_private_rules(
        args.extra_rules_env,
        args.extra_rules_file,
        use_default_private_rules=not args.no_default_private_rules,
    )
    findings: list[str] = []

    if args.base_sha:
        findings.extend(scan_base_diff(root, args.base_sha, private_rules, args.redact_matches))
    else:
        for p in iter_tracked_files(root, include_submodules=args.include_submodules):
            try:
                raw = p.read_bytes()
            except OSError as exc:
                findings.append(f"{p}: failed to read ({exc})")
                continue
            if b"\0" in raw[:8192]:
                continue
            rel = p.relative_to(root)
            findings.extend(
                scan_text(str(rel), raw.decode("utf-8", errors="replace"), private_rules, args.redact_matches)
            )

    if args.strict:
        status = run_git(root, ["status", "--porcelain=v1", "-z", "-uall"])
        for entry in status.split("\0"):
            if not entry or not entry.startswith("?? "):
                continue
            rel = entry[3:]
            if any(rel.startswith(pref) for pref in SUBMODULE_PREFIXES):
                continue
            p = root / rel
            if p.is_file():
                try:
                    raw = p.read_bytes()
                except OSError as exc:
                    findings.append(f"untracked:{rel}: failed to read ({exc})")
                    continue
                if b"\0" not in raw[:8192]:
                    findings.extend(
                        scan_text(
                            f"untracked:{rel}",
                            raw.decode("utf-8", errors="replace"),
                            private_rules,
                            args.redact_matches,
                        )
                    )

    if not args.base_sha:
        findings.extend(scan_git_internals(root, private_rules, args.redact_matches))
    if args.check_git_history:
        findings.extend(scan_git_history(root, args.base_sha, private_rules, args.redact_matches))
    if args.check_submodule_deltas:
        findings.extend(scan_submodule_deltas(root, private_rules, args.redact_matches))

    if findings:
        print(f"PII/Security audit FAILED with {len(findings)} finding(s):", file=sys.stderr)
        for item in findings:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print("PII/Security audit PASSED (0 findings).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
