//! Installs a Sunshine host release that GitHub Actions built from a reviewed commit.
//!
//! The operator names two values: the full commit of the umbrella repository and the SHA-256 of
//! the archive. A file with another hash is refused first; then the signed build provenance must
//! say that `.github/workflows/sunshine-host-release.yml` built exactly this file from exactly
//! this commit of `main` on a GitHub-hosted runner. Only then does the file go to the host, where
//! root checks the hashes again (`build_swap_script`). See `docs/SUNSHINE-HOST-RELEASE.md`.

use crate::archive::{compute_file_sha256, MAX_ARCHIVE_BYTES};
use crate::fleet::{
    app_support_dir, configure_cmd_env, deploy_release_to_host, emit_event, inspect_single_host,
    load_fleet_hosts_file, normalize_version_str, resolve_default_fleet_hosts,
    resolve_sds_workspace_root, run_git_capture, validate_fleet_host_spec,
    validate_release_tarball_entries, validate_version_token, verify_ssh_target_is_lan,
    BuiltHostRelease, CancelRegistry, FleetEvent, FleetHostSpec, FleetHostStatus,
    FleetHostUpdateResult, FleetUpdateResult, ReleaseOrigin,
};
use crate::signing::{load_or_create_signing_keypair, sign_release_manifest, HostReleaseManifest};
use crate::validation::{
    constant_time_hex_eq, validate_git_commit_hex, validate_sha256_hex, validate_ssh_target,
};
use flate2::read::MultiGzDecoder;
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::process::Command;
use tokio::sync::mpsc;

pub const RELEASE_ARCHIVE_NAME: &str = "sunshine-host-release.tar.gz";
const RELEASE_REPO: &str = "dst0/secure-desktop-stream";
const RELEASE_WORKFLOW: &str = ".github/workflows/sunshine-host-release.yml";
const RELEASE_REF: &str = "refs/heads/main";
const MAX_CHECKSUM_FILE_BYTES: u64 = 4096;

/// The two values that name a release: a full commit id and the SHA-256 of the archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseId {
    commit: String,
    archive_sha256: String,
}

impl ReleaseId {
    pub fn parse(commit: &str, archive_sha256: &str) -> Result<Self, String> {
        let full_commit = validate_git_commit_hex(commit)
            .ok()
            .filter(|c| c.len() == 40)
            .ok_or_else(|| format!("'{commit}' is not a full 40-character commit id"))?;
        let archive_sha256 = validate_sha256_hex(archive_sha256)
            .map_err(|_| format!("'{archive_sha256}' is not a SHA-256 in hex"))?;
        Ok(Self {
            commit: full_commit,
            archive_sha256,
        })
    }

    pub fn commit(&self) -> &str {
        &self.commit
    }

    pub fn archive_sha256(&self) -> &str {
        &self.archive_sha256
    }

    pub fn artifact_name(&self) -> String {
        format!("sunshine-host-{}", self.archive_sha256)
    }
}

/// An archive whose hash, provenance and layout have been checked.
#[derive(Debug, Clone)]
pub struct VerifiedRelease {
    pub archive: PathBuf,
    pub sunshine_sha256: String,
    pub assets_manifest_sha256: String,
    pub attested_utc: String,
    pub run_url: String,
}

#[derive(Debug, Clone)]
pub struct AttestedInstallRequest {
    pub repo_root: Option<PathBuf>,
    pub release: ReleaseId,
    /// SSH alias of the host.
    pub host: String,
    pub strict_ssh_host_key: bool,
    /// Check the release and the host, install nothing.
    pub dry_run: bool,
}

async fn run_gh(gh: &Path, args: &[&str], limit: Duration) -> Result<String, String> {
    let mut cmd = Command::new(gh);
    cmd.args(args).stdin(Stdio::null()).kill_on_drop(true);
    configure_cmd_env(&mut cmd);
    cmd.env_remove("GH_HOST")
        .env_remove("GH_REPO")
        .env("GH_PROMPT_DISABLED", "1")
        .env("TZ", "UTC");
    let what = format!("gh {} {}", args[0], args[1]);
    let out = tokio::time::timeout(limit, cmd.output())
        .await
        .map_err(|_| format!("{what} timed out"))?
        .map_err(|e| format!("cannot run the GitHub CLI ({what}): {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{what} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Checks one verified attestation against the named release. Returns the time of the signature
/// and the address of the workflow run.
fn check_provenance(verification: &Value, id: &ReleaseId) -> Result<(String, String), String> {
    let repo_uri = format!("https://github.com/{RELEASE_REPO}");
    let signer_uri = format!("{repo_uri}/{RELEASE_WORKFLOW}@{RELEASE_REF}");
    let certificate = &verification["signature"]["certificate"];
    for (field, expected) in [
        ("sourceRepositoryURI", repo_uri.as_str()),
        ("sourceRepositoryDigest", id.commit()),
        ("sourceRepositoryRef", RELEASE_REF),
        ("buildSignerURI", signer_uri.as_str()),
        ("buildSignerDigest", id.commit()),
        ("runnerEnvironment", "github-hosted"),
    ] {
        let actual = certificate[field].as_str().unwrap_or_default();
        if actual != expected {
            return Err(format!(
                "build provenance has {field} '{actual}', expected '{expected}'"
            ));
        }
    }
    let names_archive = verification["statement"]["subject"]
        .as_array()
        .is_some_and(|subjects| {
            subjects
                .iter()
                .any(|s| s["digest"]["sha256"].as_str() == Some(id.archive_sha256()))
        });
    if !names_archive {
        return Err("build provenance is about another file".into());
    }
    let signed_at = verification["verifiedTimestamps"][0]["timestamp"]
        .as_str()
        .filter(|t| t.len() >= 20 && t.len() <= 40)
        .ok_or("build provenance has no verified time")?;
    let run_url = certificate["runInvocationURI"]
        .as_str()
        .filter(|u| {
            u.strip_prefix(repo_uri.as_str())
                .and_then(|rest| rest.strip_prefix("/actions/runs/"))
                .is_some_and(|rest| {
                    rest.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-'))
                })
        })
        .ok_or("build provenance names no workflow run")?;
    Ok((signed_at.to_string(), run_url.to_string()))
}

fn parse_provenance(raw: &str, id: &ReleaseId) -> Result<(String, String), String> {
    let attestations: Vec<Value> =
        serde_json::from_str(raw).map_err(|e| format!("parse build provenance: {e}"))?;
    let mut result = Err("no build provenance found".to_string());
    for attestation in &attestations {
        result = check_provenance(&attestation["verificationResult"], id);
        if result.is_ok() {
            break;
        }
    }
    result
}

/// Reads the hashes of the binary and of the assets from `SHA256SUMS` inside a checked archive.
fn read_checksums(archive: &Path) -> Result<(String, String), String> {
    let file = fs::File::open(archive).map_err(|e| format!("open {}: {e}", archive.display()))?;
    let mut tar = tar::Archive::new(MultiGzDecoder::new(file));
    let mut text = None;
    for entry in tar.entries().map_err(|e| format!("read archive: {e}"))? {
        let entry = entry.map_err(|e| format!("read archive entry: {e}"))?;
        let is_checksums = entry
            .path()
            .is_ok_and(|path| *path == *Path::new("SHA256SUMS"));
        if is_checksums {
            let mut content = String::new();
            entry
                .take(MAX_CHECKSUM_FILE_BYTES)
                .read_to_string(&mut content)
                .map_err(|e| format!("read SHA256SUMS: {e}"))?;
            text = Some(content);
            break;
        }
    }
    let text = text.ok_or("the archive has no SHA256SUMS")?;
    let hash_of = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_suffix(name)?.strip_suffix("  "))
            .and_then(|sha| validate_sha256_hex(sha).ok())
            .ok_or_else(|| format!("SHA256SUMS has no valid hash for {name}"))
    };
    Ok((hash_of("sunshine")?, hash_of("assets-manifest")?))
}

/// Downloads the named release into the empty directory `dir` and checks it.
pub async fn fetch_verified_release(
    gh: &Path,
    id: &ReleaseId,
    dir: &Path,
) -> Result<VerifiedRelease, String> {
    let dir_arg = dir.to_str().ok_or("non-UTF-8 download directory")?;
    let artifact = id.artifact_name();
    run_gh(
        gh,
        &[
            "run",
            "download",
            "--repo",
            RELEASE_REPO,
            "--name",
            &artifact,
            "--dir",
            dir_arg,
        ],
        Duration::from_secs(600),
    )
    .await?;

    let archive = dir.join(RELEASE_ARCHIVE_NAME);
    let files = fs::read_dir(dir)
        .and_then(|entries| {
            entries
                .map(|e| e.map(|e| e.path()))
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|e| format!("read {}: {e}", dir.display()))?;
    if files != [archive.clone()] {
        return Err(format!(
            "the artifact must hold only {RELEASE_ARCHIVE_NAME}"
        ));
    }
    let meta = fs::symlink_metadata(&archive).map_err(|e| format!("stat archive: {e}"))?;
    if !meta.is_file() || meta.len() > MAX_ARCHIVE_BYTES {
        return Err("the archive is not a regular file of an acceptable size".into());
    }
    let actual = compute_file_sha256(&archive).map_err(|e| e.to_string())?;
    if !constant_time_hex_eq(&actual, id.archive_sha256()) {
        return Err(format!(
            "refusing the archive: its SHA-256 is {actual}, expected {}",
            id.archive_sha256()
        ));
    }

    let archive_arg = archive.to_str().ok_or("non-UTF-8 archive path")?;
    let signer_workflow = format!("{RELEASE_REPO}/{RELEASE_WORKFLOW}");
    let raw = run_gh(
        gh,
        &[
            "attestation",
            "verify",
            archive_arg,
            "--hostname",
            "github.com",
            "--repo",
            RELEASE_REPO,
            "--signer-workflow",
            &signer_workflow,
            "--signer-digest",
            id.commit(),
            "--source-digest",
            id.commit(),
            "--source-ref",
            RELEASE_REF,
            "--deny-self-hosted-runners",
            "--format",
            "json",
        ],
        Duration::from_secs(120),
    )
    .await?;
    let (attested_utc, run_url) = parse_provenance(&raw, id)?;

    validate_release_tarball_entries(&archive)?;
    let (sunshine_sha256, assets_manifest_sha256) = read_checksums(&archive)?;
    Ok(VerifiedRelease {
        archive,
        sunshine_sha256,
        assets_manifest_sha256,
        attested_utc,
        run_url,
    })
}

/// Returns the Sunshine commit that `commit` pins and its version. `commit` must be on `main`.
async fn resolve_pinned_sunshine(
    repo_root: &Path,
    commit: &str,
) -> Result<(String, String), String> {
    let sunshine_dir = repo_root.join("sunshine");
    run_git_capture(repo_root, &["fetch", "origin", "main", "--quiet"]).await?;
    run_git_capture(&sunshine_dir, &["fetch", "origin", "main", "--quiet"]).await?;
    run_git_capture(
        repo_root,
        &["merge-base", "--is-ancestor", commit, "origin/main"],
    )
    .await
    .map_err(|e| format!("commit {commit} is not on origin/main: {e}"))?;
    let pin = run_git_capture(repo_root, &["rev-parse", &format!("{commit}:sunshine")]).await?;
    let pin = validate_git_commit_hex(&pin).map_err(|e| format!("sunshine pin: {e}"))?;
    let raw = run_git_capture(&sunshine_dir, &["show", &format!("{pin}:VERSION.txt")]).await?;
    let version = normalize_version_str(&raw)
        .and_then(validate_version_token)
        .ok_or_else(|| format!("invalid Sunshine version '{}'", raw.trim()))?;
    Ok((pin, version))
}

async fn resolve_host(host: &str) -> Result<FleetHostSpec, String> {
    let ssh_target = validate_ssh_target(host).map_err(|e| e.to_string())?;
    let endpoint = verify_ssh_target_is_lan(&ssh_target).await?;
    let spec = FleetHostSpec {
        uuid: String::new(),
        name: ssh_target.clone(),
        host_ip: endpoint.hostname,
        ssh_target: Some(ssh_target.clone()),
        https_port: None,
        pinned_cert_sha256: None,
        install_dir: None,
        service_name: None,
        current_commit_hint: None,
        current_version_hint: None,
        host_os: None,
    };
    let mut spec = resolve_default_fleet_hosts(&[spec], &[], &load_fleet_hosts_file())
        .pop()
        .ok_or("no host resolved")?;
    // The host the operator named wins over a saved alias of the same address.
    spec.ssh_target = Some(ssh_target);
    validate_fleet_host_spec(&spec)?;
    Ok(spec)
}

/// Fails for a host where the install itself would, so that a dry run does not call it ready.
fn check_installable(host: &FleetHostStatus) -> Result<(), String> {
    let missing = if !host.reachable {
        "is unreachable over SSH"
    } else if host.install_dir.is_none() {
        "has no Sunshine install directory"
    } else if host.service_name.is_none() {
        "has no Sunshine service"
    } else {
        return Ok(());
    };
    let detail = host.error.as_deref().unwrap_or("no further details");
    Err(format!("{} {missing}: {detail}", host.name))
}

/// Downloads, checks and installs the named release on one host. `gh` is the GitHub CLI.
pub async fn install_attested_release(
    gh: &Path,
    req: &AttestedInstallRequest,
    tx: Option<mpsc::UnboundedSender<FleetEvent>>,
) -> Result<FleetUpdateResult, String> {
    let id = &req.release;
    let repo_root = resolve_sds_workspace_root(req.repo_root.as_deref())
        .ok_or("Could not locate secure-desktop-stream repository root")?;
    let spec = resolve_host(&req.host).await?;
    let (commit, version) = resolve_pinned_sunshine(&repo_root, id.commit()).await?;

    let report = |pct: u8, message: String| {
        emit_event(&tx, "release", "release", "running", pct, message, None);
    };
    report(10, format!("Downloading {}...", id.artifact_name()));
    let download = tempfile::tempdir().map_err(|e| e.to_string())?;
    let release = fetch_verified_release(gh, id, download.path()).await?;
    report(
        40,
        format!(
            "Checked SHA-256 {} and its build provenance: {}",
            id.archive_sha256(),
            release.run_url
        ),
    );

    let host = inspect_single_host(
        spec,
        Some(commit.clone()),
        Some(version.clone()),
        req.strict_ssh_host_key,
        Some(repo_root.join("sunshine")),
    )
    .await;
    check_installable(&host)?;

    let result = if req.dry_run {
        FleetHostUpdateResult {
            uuid: host.uuid,
            name: host.name,
            host_ip: host.host_ip,
            ssh_target: host.ssh_target.unwrap_or_default(),
            install_dir: host.install_dir.unwrap_or_default(),
            service_name: host.service_name.unwrap_or_default(),
            status: "dry_run".into(),
            previous_commit: host.current_commit,
            new_commit: Some(commit.clone()),
            new_version: Some(version),
            binary_sha256: Some(release.sunshine_sha256),
            assets_manifest_sha256: Some(release.assets_manifest_sha256),
            pq_tls_verified: host.pq_tls_ok,
            rolled_back: false,
            error: None,
        }
    } else {
        let (keypair, public_key) = load_or_create_signing_keypair(&app_support_dir()?)?;
        let manifest = HostReleaseManifest {
            version: 1,
            source_repo: "dst0/Sunshine".into(),
            branch: "main".into(),
            commit: commit.clone(),
            pr_head: None,
            build_version: version,
            built_utc: release.attested_utc,
            sunshine_sha256: release.sunshine_sha256,
            assets_manifest_sha256: release.assets_manifest_sha256,
            archive_sha256: id.archive_sha256().to_string(),
            archive_filename: RELEASE_ARCHIVE_NAME.into(),
            signer_pubkey_hex: hex::encode(&public_key),
        };
        let (manifest_json, manifest_sig) = sign_release_manifest(&keypair, &manifest)?;
        let built = BuiltHostRelease {
            manifest,
            manifest_json,
            manifest_sig,
            signer_pubkey_bytes: public_key,
            origin: ReleaseOrigin::Attested {
                commit: id.commit().to_string(),
                run_url: release.run_url,
            },
            local_archive_path: Some(release.archive),
            remote_release_dir_rel: String::new(),
            remote_archive_rel: String::new(),
        };
        deploy_release_to_host(
            host,
            Arc::new(built),
            req.strict_ssh_host_key,
            tx.clone(),
            Arc::new(CancelRegistry::with_file(None)),
        )
        .await
    };

    let ok = matches!(result.status.as_str(), "updated" | "dry_run");
    let summary = match (&result.error, req.dry_run) {
        (Some(e), _) => format!("{}: {} ({e})", result.name, result.status),
        (None, true) => format!(
            "Checked: {} would get Sunshine {} in {}. Nothing was installed.",
            result.name,
            &commit[..8],
            result.install_dir
        ),
        (None, false) => format!("{}: {} to {}", result.name, result.status, &commit[..8]),
    };
    Ok(FleetUpdateResult {
        ok,
        dry_run: req.dry_run,
        summary,
        target_sunshine_commit: Some(commit),
        target_client_commit: None,
        errors: result.error.iter().cloned().collect(),
        host_results: vec![result],
        client_staged_app: None,
        client_swap_spawned: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_without_an_install_directory_or_service_is_refused() {
        let host = |changes: Value| -> FleetHostStatus {
            let mut json = serde_json::json!({
                "uuid": "", "name": "stream-host", "host_ip": "192.168.10.50",
                "reachable": true, "service_active": true, "pq_tls_ok": true,
                "update_available": true, "attested_only": false,
                "install_dir": "/opt/secure-desktop-stream-host",
                "service_name": "sds-host-sunshine.service",
            });
            let fields = json.as_object_mut().unwrap();
            fields.extend(changes.as_object().unwrap().clone());
            serde_json::from_value(json).unwrap()
        };
        assert_eq!(check_installable(&host(serde_json::json!({}))), Ok(()));
        for (changes, reason) in [
            (serde_json::json!({"reachable": false}), "unreachable"),
            (
                serde_json::json!({"reachable": false, "error": "ssh timed out"}),
                "ssh timed out",
            ),
            (
                serde_json::json!({"install_dir": null}),
                "install directory",
            ),
            (serde_json::json!({"service_name": null}), "service"),
        ] {
            let err = check_installable(&host(changes)).unwrap_err();
            assert!(err.contains(reason), "expected {reason:?} in {err:?}");
        }
    }
}
