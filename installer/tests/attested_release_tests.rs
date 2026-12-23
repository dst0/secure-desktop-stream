//! Hash check, provenance check and root-owned install of an attested Sunshine release.
#![cfg(unix)]

use flate2::{write::GzEncoder, Compression};
use sds_installer::attested::{fetch_verified_release, ReleaseId, RELEASE_ARCHIVE_NAME};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const REPO: &str = "https://github.com/dst0/secure-desktop-stream";

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// A 64-bit little-endian ELF header followed by a marker: enough for the installer's checks.
fn fake_binary(marker: &str) -> Vec<u8> {
    let mut bin = b"\x7fELF\x02\x01\x01\x00".to_vec();
    bin.extend_from_slice(marker.as_bytes());
    bin
}

struct Payload {
    archive: Vec<u8>,
    archive_sha: String,
    bin_sha: String,
    assets_sha: String,
}

fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    for (path, bytes) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        tar.append_data(&mut header, path, *bytes).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap()
}

fn payload(marker: &str) -> Payload {
    let bin = fake_binary(marker);
    let page = format!("<html>{marker}</html>");
    let bin_sha = sha256_hex(&bin);
    let assets_sha =
        sha256_hex(format!("{}  ./index.html\n", sha256_hex(page.as_bytes())).as_bytes());
    let sums = format!("{bin_sha}  sunshine\n{assets_sha}  assets-manifest\n");
    let archive = tar_gz(&[
        ("SHA256SUMS", sums.as_bytes()),
        ("assets/index.html", page.as_bytes()),
        ("sunshine", &bin),
    ]);
    Payload {
        archive_sha: sha256_hex(&archive),
        archive,
        bin_sha,
        assets_sha,
    }
}

fn attestation_json(archive_sha: &str, change: impl Fn(&mut serde_json::Value)) -> String {
    let workflow = format!("{REPO}/.github/workflows/sunshine-host-release.yml@refs/heads/main");
    let mut result = serde_json::json!({
        "signature": { "certificate": {
            "buildSignerURI": workflow,
            "buildSignerDigest": COMMIT,
            "runnerEnvironment": "github-hosted",
            "sourceRepositoryURI": REPO,
            "sourceRepositoryDigest": COMMIT,
            "sourceRepositoryRef": "refs/heads/main",
            "runInvocationURI": format!("{REPO}/actions/runs/42/attempts/1"),
        }},
        "verifiedTimestamps": [{
            "type": "Tlog",
            "uri": "https://rekor.sigstore.dev",
            "timestamp": "2026-12-23T10:00:00Z",
        }],
        "statement": { "subject": [{
            "name": RELEASE_ARCHIVE_NAME,
            "digest": { "sha256": archive_sha },
        }]},
    });
    change(&mut result);
    serde_json::json!([{ "verificationResult": result }]).to_string()
}

/// Stands in for the GitHub CLI; see `fake-gh.sh`.
struct FakeGh {
    dir: TempDir,
}

impl FakeGh {
    fn new(archive: &[u8], attestation: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("artifact")).unwrap();
        fs::write(
            dir.path().join("artifact").join(RELEASE_ARCHIVE_NAME),
            archive,
        )
        .unwrap();
        fs::write(dir.path().join("attestation.json"), attestation).unwrap();
        let fake = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fake-gh.sh");
        std::os::unix::fs::symlink(fake, dir.path().join("gh")).unwrap();
        Self { dir }
    }

    fn path(&self) -> PathBuf {
        self.dir.path().join("gh")
    }

    fn calls(&self) -> Vec<String> {
        fs::read_to_string(self.dir.path().join("calls.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    async fn fetch(
        &self,
        archive_sha: &str,
    ) -> Result<sds_installer::attested::VerifiedRelease, String> {
        let id = ReleaseId::parse(COMMIT, archive_sha).unwrap();
        let out = tempfile::tempdir().unwrap();
        fetch_verified_release(&self.path(), &id, out.path()).await
    }
}

#[test]
fn release_id_needs_a_full_commit_and_a_full_sha256() {
    let sha = "a".repeat(64);
    let id = ReleaseId::parse(COMMIT, &sha).unwrap();
    assert_eq!(id.commit(), COMMIT);
    assert_eq!(id.archive_sha256(), sha);
    assert_eq!(id.artifact_name(), format!("sunshine-host-{sha}"));

    for commit in [
        "",
        "main",
        &COMMIT[..12],
        &COMMIT[..39],
        &format!("{COMMIT}0"),
        &"g".repeat(40),
    ] {
        assert!(
            ReleaseId::parse(commit, &sha).is_err(),
            "accepted {commit:?}"
        );
    }
    for bad_sha in ["", "abc", &sha[..63], &format!("{sha}a"), &"z".repeat(64)] {
        assert!(
            ReleaseId::parse(COMMIT, bad_sha).is_err(),
            "accepted {bad_sha:?}"
        );
    }
}

#[tokio::test]
async fn matching_archive_with_valid_provenance_is_accepted() {
    let p = payload("good");
    let gh = FakeGh::new(&p.archive, &attestation_json(&p.archive_sha, |_| {}));
    let release = gh.fetch(&p.archive_sha).await.unwrap();
    assert_eq!(release.sunshine_sha256, p.bin_sha);
    assert_eq!(release.assets_manifest_sha256, p.assets_sha);
    assert_eq!(release.attested_utc, "2026-12-23T10:00:00Z");
    assert_eq!(
        release.run_url,
        format!("{REPO}/actions/runs/42/attempts/1")
    );

    let calls = gh.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert!(calls[0].contains(&format!("--name sunshine-host-{}", p.archive_sha)));
    for flag in [
        "--repo dst0/secure-desktop-stream",
        "--signer-workflow dst0/secure-desktop-stream/.github/workflows/sunshine-host-release.yml",
        &format!("--signer-digest {COMMIT}"),
        &format!("--source-digest {COMMIT}"),
        "--source-ref refs/heads/main",
        "--deny-self-hosted-runners",
    ] {
        assert!(calls[1].contains(flag), "missing {flag} in {}", calls[1]);
    }
}

#[tokio::test]
async fn archive_with_another_hash_is_refused_before_anything_else() {
    let wanted = payload("wanted");
    let served = payload("served");
    let gh = FakeGh::new(
        &served.archive,
        &attestation_json(&wanted.archive_sha, |_| {}),
    );
    let err = gh.fetch(&wanted.archive_sha).await.unwrap_err();
    assert!(err.contains("SHA-256"), "{err}");
    assert!(
        err.contains(&wanted.archive_sha) && err.contains(&served.archive_sha),
        "{err}"
    );
    assert_eq!(gh.calls().len(), 1, "provenance must not be asked for");
}

#[tokio::test]
async fn archive_without_provenance_is_refused() {
    let p = payload("unsigned");
    let gh = FakeGh::new(&p.archive, &attestation_json(&p.archive_sha, |_| {}));
    fs::write(gh.dir.path().join("reject"), "").unwrap();
    let err = gh.fetch(&p.archive_sha).await.unwrap_err();
    assert!(err.contains("no matching attestation"), "{err}");
}

#[tokio::test]
async fn provenance_of_another_source_is_refused() {
    let p = payload("provenance");
    let other_commit = "f".repeat(40);
    let other_sha = "e".repeat(64);
    let cases = [
        (
            "buildSignerURI",
            format!("{REPO}/.github/workflows/ci.yml@refs/heads/main"),
        ),
        ("buildSignerDigest", other_commit.clone()),
        ("runnerEnvironment", "self-hosted".to_string()),
        (
            "sourceRepositoryURI",
            "https://github.com/someone/fork".to_string(),
        ),
        ("sourceRepositoryDigest", other_commit),
        ("sourceRepositoryRef", "refs/heads/feature".to_string()),
    ];
    for (field, value) in cases {
        let json = attestation_json(&p.archive_sha, |v| {
            v["signature"]["certificate"][field] = value.clone().into();
        });
        let err = FakeGh::new(&p.archive, &json)
            .fetch(&p.archive_sha)
            .await
            .unwrap_err();
        assert!(err.contains(field), "{field}: {err}");
    }

    let wrong_subject = attestation_json(&other_sha, |_| {});
    let no_time = attestation_json(&p.archive_sha, |v| {
        v["verifiedTimestamps"] = serde_json::json!([]);
    });
    for json in [wrong_subject.as_str(), no_time.as_str(), "[]", "not json"] {
        let gh = FakeGh::new(&p.archive, json);
        assert!(gh.fetch(&p.archive_sha).await.is_err(), "accepted {json}");
    }
}

#[tokio::test]
async fn unexpected_artifact_content_is_refused() {
    let p = payload("content");
    let json = attestation_json(&p.archive_sha, |_| {});

    let extra_file = FakeGh::new(&p.archive, &json);
    fs::write(extra_file.dir.path().join("artifact/other.sh"), "x").unwrap();
    assert!(extra_file.fetch(&p.archive_sha).await.is_err());

    let link = FakeGh::new(&p.archive, &json);
    let served = link.dir.path().join("artifact").join(RELEASE_ARCHIVE_NAME);
    let outside = link.dir.path().join("outside.tar.gz");
    fs::rename(&served, &outside).unwrap();
    std::os::unix::fs::symlink(&outside, &served).unwrap();
    assert!(link.fetch(&p.archive_sha).await.is_err());

    let bin = fake_binary("x");
    let sums = format!(
        "{}  sunshine\n{}  assets-manifest\n",
        "a".repeat(64),
        "b".repeat(64)
    );
    let archives = [
        tar_gz(&[("sunshine", &bin), ("assets/a", b"a")]),
        tar_gz(&[
            ("sunshine", &bin),
            ("assets/a", b"a"),
            ("SHA256SUMS", b"abc  sunshine\n"),
        ]),
        tar_gz(&[
            ("sunshine", &bin),
            ("assets/a", b"a"),
            ("SHA256SUMS", sums.as_bytes()),
            ("install.sh", b"x"),
        ]),
    ];
    for archive in archives {
        let sha = sha256_hex(&archive);
        let gh = FakeGh::new(&archive, &attestation_json(&sha, |_| {}));
        assert!(gh.fetch(&sha).await.is_err());
    }
}

/// Runs the real install script with real root on a disposable CI runner.
#[cfg(target_os = "linux")]
mod root_install {
    use super::*;
    use sds_installer::fleet::{build_rollback_script, build_swap_script, ATTESTED_ONLY_MARKER};
    use std::path::Path;
    use std::process::{Command, Output};

    const STAGE_REL: &str = ".local/share/sds-installer-stage/update-test";

    fn sudo(args: &[&str]) {
        let status = Command::new("sudo").arg("-n").args(args).status().unwrap();
        assert!(status.success(), "sudo {args:?}");
    }

    struct Host {
        home: TempDir,
        root: String,
    }

    impl Drop for Host {
        fn drop(&mut self) {
            let _ = Command::new("sudo")
                .args(["-n", "rm", "-rf", "--", &self.root])
                .status();
        }
    }

    impl Host {
        fn new() -> Self {
            let home = tempfile::tempdir().unwrap();
            let root = format!("/sds-root-install-test-{}", std::process::id());
            sudo(&["mkdir", "-m", "0755", &root]);
            Self { home, root }
        }

        fn inst(&self) -> String {
            format!("{}/host", self.root)
        }

        fn installed(&self) -> Vec<u8> {
            fs::read(format!("{}/sunshine", self.inst())).unwrap()
        }

        fn install(&self, staged: &Payload, expected: &Payload, attested: bool) -> Output {
            self.install_over("11223344", staged, expected, attested)
        }

        /// `previous` names the backup of the build that is replaced.
        fn install_over(
            &self,
            previous: &str,
            staged: &Payload,
            expected: &Payload,
            attested: bool,
        ) -> Output {
            let stage = self.home.path().join(STAGE_REL);
            let _ = fs::remove_dir_all(&stage);
            fs::create_dir_all(&stage).unwrap();
            fs::write(stage.join("release.tar.gz"), &staged.archive).unwrap();
            fs::write(stage.join("BUILD-INFO.txt"), "commit=test\n").unwrap();
            fs::write(stage.join("DO-NOT-OVERWRITE.md"), "test\n").unwrap();
            self.run(&build_swap_script(
                STAGE_REL,
                &self.inst(),
                previous,
                "sds-host-sunshine.service",
                &expected.bin_sha,
                &expected.assets_sha,
                None,
                Some(&expected.archive_sha),
                attested,
            ))
        }

        fn roll_back_to(&self, previous: &str) -> Output {
            let backup = |file: &str| format!("{}/{file}.bak-{previous}", self.inst());
            self.run(&build_rollback_script(
                STAGE_REL,
                &self.inst(),
                &backup("sunshine"),
                &backup("assets"),
                &backup("BUILD-INFO.txt"),
                &backup("DO-NOT-OVERWRITE.md"),
                "sds-host-sunshine.service",
            ))
        }

        fn run(&self, script: &str) -> Output {
            // The test machine has no Sunshine service to restart.
            let script = format!("systemctl() {{ :; }}\n{script}");
            Command::new("bash")
                .args(["-c", &script])
                .env("HOME", self.home.path())
                .output()
                .unwrap()
        }

        /// Runs only the part that runs as root, as if the staged files changed after the
        /// user-side checks.
        fn root_part(&self, expected: &Payload) -> Output {
            let stage = self.home.path().join(STAGE_REL);
            fs::write(stage.join("sunshine"), fake_binary("changed")).unwrap();
            let script = build_swap_script(
                STAGE_REL,
                &self.inst(),
                "11223344",
                "sds-host-sunshine.service",
                &expected.bin_sha,
                &expected.assets_sha,
                None,
                Some(&expected.archive_sha),
                true,
            );
            let (_, rest) = script.split_once("<<'ROOTEOF'\n").unwrap();
            let (body, _) = rest.split_once("\nROOTEOF\n").unwrap();
            let inst = self.inst();
            Command::new("sudo")
                .args(["-n", "/bin/bash", "-c", body, "root-part"])
                .args([stage.to_str().unwrap(), &inst, "11223344"])
                .args([expected.bin_sha.as_str(), &expected.assets_sha, "1"])
                .output()
                .unwrap()
        }
    }

    fn assert_ok(out: &Output) {
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn assert_refused(out: &Output, reason: &str) {
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "install must be refused: {reason}");
        assert!(err.contains(reason), "expected {reason:?} in {err:?}");
    }

    fn assert_root_owned_and_locked(path: &Path) {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(path).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (0, 0), "{}", path.display());
        assert_eq!(meta.mode() & 0o022, 0, "{}", path.display());
    }

    #[test]
    fn installs_only_the_named_hash_into_a_directory_the_user_cannot_change() {
        if std::env::var("SDS_ROOT_INSTALL_TEST").as_deref() != Ok("1") {
            assert!(
                std::env::var_os("GITHUB_ACTIONS").is_none(),
                "CI must run the root install test (SDS_ROOT_INSTALL_TEST=1)"
            );
            eprintln!("skipped: needs a disposable machine and SDS_ROOT_INSTALL_TEST=1");
            return;
        }
        let host = Host::new();
        let first = payload("first");
        let second = payload("second");
        let inst = host.inst();
        let inst_dir = Path::new(&inst);

        // Another archive than the named one never reaches root.
        assert_refused(
            &host.install(&second, &first, true),
            "Archive sha256 mismatch",
        );
        assert!(!inst_dir.exists());

        // A refused first install leaves nothing behind.
        let me = String::from_utf8(Command::new("id").arg("-u").output().unwrap().stdout).unwrap();
        sudo(&["chown", me.trim(), &host.root]);
        assert_refused(&host.install(&first, &first, true), "not owned by root");
        assert!(!inst_dir.exists());
        sudo(&["chown", "0", &host.root]);

        assert_ok(&host.install(&first, &first, true));
        assert_eq!(host.installed(), fake_binary("first"));
        for path in [
            "",
            "sunshine",
            "assets",
            "assets/index.html",
            "BUILD-INFO.txt",
        ] {
            assert_root_owned_and_locked(&inst_dir.join(path));
        }
        let marker = inst_dir.join(ATTESTED_ONLY_MARKER);
        assert_root_owned_and_locked(&marker);

        // The user who runs Sunshine cannot change, replace or remove what root installed.
        assert!(fs::write(inst_dir.join("sunshine"), "x").is_err());
        assert!(fs::write(inst_dir.join("new-file"), "x").is_err());
        assert!(fs::remove_file(inst_dir.join("sunshine")).is_err());
        assert!(fs::remove_file(&marker).is_err());
        assert!(fs::rename(inst_dir, format!("{}/moved", host.root)).is_err());

        // From now on a plain Fleet Update build is refused, and nothing changes.
        assert_refused(&host.install(&second, &second, false), ATTESTED_ONLY_MARKER);
        assert_eq!(host.installed(), fake_binary("first"));

        // Right archive, other binary hash: refused.
        let wrong_binary = Payload {
            archive: second.archive.clone(),
            archive_sha: second.archive_sha.clone(),
            bin_sha: first.bin_sha.clone(),
            assets_sha: second.assets_sha.clone(),
        };
        assert_refused(
            &host.install(&second, &wrong_binary, true),
            "Binary sha256 mismatch",
        );
        assert_eq!(host.installed(), fake_binary("first"));

        // Root hashes its own copy again: a file changed after the user-side check is refused.
        assert_ok(&host.install(&first, &first, true));
        assert_refused(&host.root_part(&first), "Root binary sha256 mismatch");
        assert_eq!(host.installed(), fake_binary("first"));

        // A directory somebody else can change is refused, at any level.
        for dir in [inst.as_str(), host.root.as_str()] {
            sudo(&["chown", me.trim(), dir]);
            assert_refused(&host.install(&second, &second, true), "not owned by root");
            sudo(&["chown", "0", dir]);
            sudo(&["chmod", "0777", dir]);
            assert_refused(&host.install(&second, &second, true), "not owned by root");
            sudo(&["chmod", "0755", dir]);
        }
        assert_eq!(host.installed(), fake_binary("first"));

        // The next attested release replaces it and keeps the previous one for a rollback.
        assert_ok(&host.install_over("55667788", &second, &second, true));
        assert_eq!(host.installed(), fake_binary("second"));
        assert_eq!(
            fs::read(inst_dir.join("sunshine.bak-55667788")).unwrap(),
            fake_binary("first")
        );

        // A rollback restores it, and the host still takes only signed releases.
        assert_ok(&host.roll_back_to("55667788"));
        assert_eq!(host.installed(), fake_binary("first"));
        assert_root_owned_and_locked(&inst_dir.join("sunshine"));
        assert_refused(&host.install(&second, &second, false), ATTESTED_ONLY_MARKER);
        assert_eq!(host.installed(), fake_binary("first"));
    }
}
