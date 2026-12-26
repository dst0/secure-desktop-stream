//! Installs a Sunshine host release that GitHub Actions built from a reviewed commit.
//!
//! The operator names two values: the full commit of the umbrella repository and the SHA-256 of
//! the archive. A file with another hash is refused first; then the signed build provenance must
//! say that `.github/workflows/sunshine-host-release.yml` built exactly this file from exactly
//! this commit of `main` on a GitHub-hosted runner. Only then does the file go to the host, where
//! root checks the hashes again (`build_swap_script`). See `docs/SUNSHINE-HOST-RELEASE.md`.

use crate::archive::{
    compute_file_sha256, download_https_verified, fetch_https_bytes, MAX_ARCHIVE_BYTES,
};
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
pub const RELEASE_METADATA_NAME: &str = "sunshine-host-release.json";
pub const RELEASE_BUNDLE_NAME: &str = "sunshine-host-release.intoto.jsonl";
pub const RELEASE_TAG_PREFIX: &str = "sunshine-host-";
const RELEASE_REPO: &str = "dst0/secure-desktop-stream";
const RELEASE_WORKFLOW: &str = ".github/workflows/sunshine-host-release.yml";
const RELEASE_REF: &str = "refs/heads/main";
const MAX_CHECKSUM_FILE_BYTES: u64 = 4096;
const MAX_RELEASES_API_BYTES: u64 = 512 * 1024;
const MAX_METADATA_BYTES: u64 = 16 * 1024;
const MAX_BUNDLE_BYTES: u64 = 256 * 1024;

/// Error distinguishing "no published GitHub Release yet" from a verification failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseResolveError {
    NotFound(String),
    Failed(String),
}

impl std::fmt::Display for ReleaseResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(m) | Self::Failed(m) => f.write_str(m),
        }
    }
}

/// Candidate GitHub Release assets discovered from the public Releases API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAssets {
    pub tag: String,
    pub published_at: String,
    pub archive_url: String,
    pub metadata_url: String,
    pub bundle_url: String,
}

/// Validated metadata inside `sunshine-host-release.json` paired with the release asset URLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicReleaseMeta {
    pub tag: String,
    pub commit: String,
    pub sunshine_commit: String,
    pub version: String,
    pub archive_sha256: String,
    pub run_url: String,
    pub archive_url: String,
    pub bundle_url: String,
}

impl PublicReleaseMeta {
    pub fn release_id(&self) -> Result<ReleaseId, String> {
        ReleaseId::parse(&self.commit, &self.archive_sha256)
    }
}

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

/// Parses the GitHub Releases API JSON list and returns candidate signed Sunshine host releases
/// ordered newest-first. Optionally filters tags matching `sunshine-host-<short8>-`.
pub fn parse_github_releases_json(
    raw: &[u8],
    required_sunshine_commit: Option<&str>,
) -> Result<Vec<ReleaseAssets>, String> {
    let releases: Vec<Value> =
        serde_json::from_slice(raw).map_err(|e| format!("parse GitHub releases JSON: {e}"))?;
    let required_short = required_sunshine_commit.map(|c| {
        let lower = c.to_ascii_lowercase();
        lower.chars().take(8).collect::<String>()
    });

    let mut out = Vec::new();
    for rel in releases {
        if rel["draft"].as_bool().unwrap_or(false) {
            continue;
        }
        let Some(tag) = rel["tag_name"].as_str() else {
            continue;
        };
        if !tag.starts_with(RELEASE_TAG_PREFIX)
            || !tag
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            continue;
        }
        if let Some(ref short) = required_short {
            let expected_prefix = format!("{RELEASE_TAG_PREFIX}{short}-");
            if !tag.starts_with(&expected_prefix) {
                continue;
            }
        }
        let expected_url_prefix =
            format!("https://github.com/{RELEASE_REPO}/releases/download/{tag}/");
        let Some(assets) = rel["assets"].as_array() else {
            continue;
        };
        let find_asset_url = |name: &str| -> Option<String> {
            assets.iter().find_map(|a| {
                if a["name"].as_str() != Some(name) {
                    return None;
                }
                let url = a["browser_download_url"].as_str()?;
                let expected_full = format!("{expected_url_prefix}{name}");
                (url == expected_full).then(|| url.to_string())
            })
        };
        let (Some(archive_url), Some(metadata_url), Some(bundle_url)) = (
            find_asset_url(RELEASE_ARCHIVE_NAME),
            find_asset_url(RELEASE_METADATA_NAME),
            find_asset_url(RELEASE_BUNDLE_NAME),
        ) else {
            continue;
        };
        let published_at = rel["published_at"].as_str().unwrap_or_default().to_string();
        out.push(ReleaseAssets {
            tag: tag.to_string(),
            published_at,
            archive_url,
            metadata_url,
            bundle_url,
        });
    }
    out.sort_by(|a, b| b.published_at.cmp(&a.published_at));
    Ok(out)
}

/// Validates `sunshine-host-release.json` against strict schema, commit, hash and asset rules.
pub fn parse_release_metadata_json(
    raw: &[u8],
    assets: &ReleaseAssets,
    required_sunshine_commit: Option<&str>,
) -> Result<PublicReleaseMeta, String> {
    let val: Value =
        serde_json::from_slice(raw).map_err(|e| format!("parse {RELEASE_METADATA_NAME}: {e}"))?;
    if val["schema"].as_u64() != Some(1) {
        return Err(format!("{RELEASE_METADATA_NAME} has unsupported schema"));
    }
    let commit = val["commit"]
        .as_str()
        .and_then(|c| validate_git_commit_hex(c).ok())
        .filter(|c| c.len() == 40)
        .ok_or_else(|| format!("{RELEASE_METADATA_NAME} has invalid commit"))?;
    let sunshine_commit = val["sunshine_commit"]
        .as_str()
        .and_then(|c| validate_git_commit_hex(c).ok())
        .filter(|c| c.len() == 40)
        .ok_or_else(|| format!("{RELEASE_METADATA_NAME} has invalid sunshine_commit"))?;
    if let Some(req_sc) = required_sunshine_commit {
        let req_norm = validate_git_commit_hex(req_sc)
            .map_err(|e| format!("invalid target sunshine commit: {e}"))?;
        if !sunshine_commit.starts_with(&req_norm) && sunshine_commit != req_norm {
            return Err(format!(
                "{RELEASE_METADATA_NAME} targets Sunshine {sunshine_commit}, expected {req_norm}"
            ));
        }
    }
    let version = val["version"]
        .as_str()
        .and_then(normalize_version_str)
        .and_then(validate_version_token)
        .ok_or_else(|| format!("{RELEASE_METADATA_NAME} has invalid version"))?;
    if val["archive_name"].as_str() != Some(RELEASE_ARCHIVE_NAME)
        || val["bundle_name"].as_str() != Some(RELEASE_BUNDLE_NAME)
    {
        return Err(format!(
            "{RELEASE_METADATA_NAME} has unexpected asset names"
        ));
    }
    let archive_sha256 = val["archive_sha256"]
        .as_str()
        .and_then(|s| validate_sha256_hex(s).ok())
        .ok_or_else(|| format!("{RELEASE_METADATA_NAME} has invalid archive_sha256"))?;
    let run_url = val["run_url"]
        .as_str()
        .filter(|u| {
            u.strip_prefix(&format!("https://github.com/{RELEASE_REPO}/actions/runs/"))
                .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
        })
        .ok_or_else(|| format!("{RELEASE_METADATA_NAME} has invalid run_url"))?
        .to_string();
    Ok(PublicReleaseMeta {
        tag: assets.tag.clone(),
        commit,
        sunshine_commit,
        version,
        archive_sha256,
        run_url,
        archive_url: assets.archive_url.clone(),
        bundle_url: assets.bundle_url.clone(),
    })
}

/// Discovers the newest signed Sunshine host GitHub Release (optionally matching a Sunshine commit).
pub async fn resolve_github_release(
    required_sunshine_commit: Option<&str>,
) -> Result<PublicReleaseMeta, ReleaseResolveError> {
    let api_url = format!("https://api.github.com/repos/{RELEASE_REPO}/releases?per_page=30");
    let token = std::env::var("GH_TOKEN")
        .ok()
        .or_else(|| std::env::var("GITHUB_TOKEN").ok())
        .filter(|t| !t.trim().is_empty());
    let raw = fetch_https_bytes(
        &api_url,
        MAX_RELEASES_API_BYTES,
        Some("application/vnd.github+json"),
        token.as_deref(),
    )
    .await
    .map_err(|e| ReleaseResolveError::Failed(format!("query GitHub Releases failed: {e}")))?;
    let candidates = parse_github_releases_json(&raw, required_sunshine_commit)
        .map_err(ReleaseResolveError::Failed)?;
    let Some(first) = candidates.into_iter().next() else {
        let msg = match required_sunshine_commit {
            Some(c) => {
                let short: String = c.chars().take(8).collect();
                format!(
                    "No signed GitHub Release published yet for Sunshine {short} (CI may still be building)"
                )
            }
            None => "No signed Sunshine host GitHub Release found".into(),
        };
        return Err(ReleaseResolveError::NotFound(msg));
    };
    let meta_raw = fetch_https_bytes(&first.metadata_url, MAX_METADATA_BYTES, None, None)
        .await
        .map_err(|e| {
            ReleaseResolveError::Failed(format!("download {RELEASE_METADATA_NAME} failed: {e}"))
        })?;
    parse_release_metadata_json(&meta_raw, &first, required_sunshine_commit)
        .map_err(ReleaseResolveError::Failed)
}

/// Downloads a signed GitHub Release tarball + Sigstore provenance bundle over HTTPS and
/// verifies SHA-256, build provenance (`gh attestation verify --bundle`), and archive layout.
pub async fn fetch_verified_github_release(
    gh: &Path,
    meta: &PublicReleaseMeta,
    dir: &Path,
) -> Result<VerifiedRelease, String> {
    let id = meta.release_id()?;
    let archive = dir.join(RELEASE_ARCHIVE_NAME);
    download_https_verified(
        &meta.archive_url,
        &archive,
        id.archive_sha256(),
        MAX_ARCHIVE_BYTES,
    )
    .await
    .map_err(|e| format!("download {RELEASE_ARCHIVE_NAME} failed: {e}"))?;

    let bundle_bytes = fetch_https_bytes(&meta.bundle_url, MAX_BUNDLE_BYTES, None, None)
        .await
        .map_err(|e| format!("download {RELEASE_BUNDLE_NAME} failed: {e}"))?;
    let bundle_path = dir.join(RELEASE_BUNDLE_NAME);
    fs::write(&bundle_path, &bundle_bytes)
        .map_err(|e| format!("write {}: {e}", bundle_path.display()))?;

    let archive_arg = archive.to_str().ok_or("non-UTF-8 archive path")?;
    let bundle_arg = bundle_path.to_str().ok_or("non-UTF-8 bundle path")?;
    let signer_workflow = format!("{RELEASE_REPO}/{RELEASE_WORKFLOW}");
    let raw = run_gh(
        gh,
        &[
            "attestation",
            "verify",
            archive_arg,
            "--bundle",
            bundle_arg,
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
    let (attested_utc, run_url) = parse_provenance(&raw, &id)?;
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

/// Builds a locally Ed25519-wrapped `BuiltHostRelease` from a verified GitHub Release tarball.
pub(crate) async fn prepare_verified_attested_build(
    gh: &Path,
    meta: &PublicReleaseMeta,
    download_dir: &Path,
) -> Result<BuiltHostRelease, String> {
    let id = meta.release_id()?;
    let release = fetch_verified_github_release(gh, meta, download_dir).await?;
    let (keypair, public_key) = load_or_create_signing_keypair(&app_support_dir()?)?;
    let manifest = HostReleaseManifest {
        version: 1,
        source_repo: "dst0/Sunshine".into(),
        branch: "main".into(),
        commit: meta.sunshine_commit.clone(),
        pr_head: None,
        build_version: meta.version.clone(),
        built_utc: release.attested_utc,
        sunshine_sha256: release.sunshine_sha256,
        assets_manifest_sha256: release.assets_manifest_sha256,
        archive_sha256: id.archive_sha256().to_string(),
        archive_filename: RELEASE_ARCHIVE_NAME.into(),
        signer_pubkey_hex: hex::encode(&public_key),
    };
    let (manifest_json, manifest_sig) = sign_release_manifest(&keypair, &manifest)?;
    Ok(BuiltHostRelease {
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
    })
}

/// Resolves, downloads, verifies and installs the latest signed Sunshine host GitHub Release
/// on one host without requiring a manual commit SHA, archive SHA-256, or local repo clone.
pub async fn install_latest_attested_release(
    gh: &Path,
    host_name: &str,
    repo_root: Option<&Path>,
    strict_ssh_host_key: bool,
    dry_run: bool,
    tx: Option<mpsc::UnboundedSender<FleetEvent>>,
) -> Result<FleetUpdateResult, String> {
    let spec = resolve_host(host_name).await?;
    let report = |pct: u8, message: String| {
        emit_event(&tx, "release", "release", "running", pct, message, None);
    };
    report(
        5,
        "Checking latest signed Sunshine host GitHub Release...".into(),
    );
    let meta = resolve_github_release(None)
        .await
        .map_err(|e| e.to_string())?;
    report(
        15,
        format!(
            "Downloading {} (Sunshine {}, version {})...",
            meta.tag,
            &meta.sunshine_commit[..8],
            meta.version
        ),
    );
    let download = tempfile::tempdir().map_err(|e| e.to_string())?;
    let release = fetch_verified_github_release(gh, &meta, download.path()).await?;
    report(
        40,
        format!(
            "Checked SHA-256 {} and build provenance: {}",
            meta.archive_sha256, release.run_url
        ),
    );
    let sunshine_repo = repo_root
        .and_then(|r| resolve_sds_workspace_root(Some(r)))
        .or_else(|| resolve_sds_workspace_root(None))
        .map(|r| r.join("sunshine"));
    let host = inspect_single_host(
        spec,
        Some(meta.sunshine_commit.clone()),
        Some(meta.version.clone()),
        strict_ssh_host_key,
        sunshine_repo,
    )
    .await;
    check_installable(&host)?;

    let commit = meta.sunshine_commit.clone();
    let result = if dry_run {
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
            new_version: Some(meta.version.clone()),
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
            build_version: meta.version.clone(),
            built_utc: release.attested_utc,
            sunshine_sha256: release.sunshine_sha256,
            assets_manifest_sha256: release.assets_manifest_sha256,
            archive_sha256: meta.archive_sha256.clone(),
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
                commit: meta.commit,
                run_url: release.run_url,
            },
            local_archive_path: Some(release.archive),
            remote_release_dir_rel: String::new(),
            remote_archive_rel: String::new(),
        };
        deploy_release_to_host(
            host,
            Arc::new(built),
            strict_ssh_host_key,
            tx.clone(),
            Arc::new(CancelRegistry::with_file(None)),
        )
        .await
    };

    let ok = matches!(result.status.as_str(), "updated" | "dry_run");
    let summary = match (&result.error, dry_run) {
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
        dry_run,
        summary,
        target_sunshine_commit: Some(commit),
        target_client_commit: None,
        errors: result.error.iter().cloned().collect(),
        host_results: vec![result],
        client_staged_app: None,
        client_swap_spawned: false,
    })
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

    #[test]
    fn parse_github_releases_filters_tag_assets_and_url_prefix() {
        let sha = "a".repeat(64);
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let sc = "2c7268c59fe6327c1211669e1b4bcf5ef28425d9";
        let tag = "sunshine-host-2c7268c5-01234567";
        let base = format!("https://github.com/{RELEASE_REPO}/releases/download/{tag}");
        let releases = serde_json::json!([
            {
                "draft": true,
                "tag_name": "sunshine-host-2c7268c5-deadbeef",
                "published_at": "2026-12-27T12:00:00Z",
                "assets": []
            },
            {
                "draft": false,
                "tag_name": "v0.1.4",
                "published_at": "2026-12-27T11:00:00Z",
                "assets": []
            },
            {
                "draft": false,
                "tag_name": "sunshine-host-2c7268c5-badhost1",
                "published_at": "2026-12-27T10:00:00Z",
                "assets": [
                    { "name": RELEASE_ARCHIVE_NAME, "browser_download_url": "https://evil.invalid/sunshine-host-release.tar.gz" },
                    { "name": RELEASE_METADATA_NAME, "browser_download_url": "https://evil.invalid/sunshine-host-release.json" },
                    { "name": RELEASE_BUNDLE_NAME, "browser_download_url": "https://evil.invalid/sunshine-host-release.intoto.jsonl" }
                ]
            },
            {
                "draft": false,
                "tag_name": tag,
                "published_at": "2026-12-27T09:00:00Z",
                "assets": [
                    { "name": RELEASE_ARCHIVE_NAME, "browser_download_url": format!("{base}/{RELEASE_ARCHIVE_NAME}") },
                    { "name": RELEASE_METADATA_NAME, "browser_download_url": format!("{base}/{RELEASE_METADATA_NAME}") },
                    { "name": RELEASE_BUNDLE_NAME, "browser_download_url": format!("{base}/{RELEASE_BUNDLE_NAME}") }
                ]
            }
        ]);
        let parsed =
            parse_github_releases_json(&serde_json::to_vec(&releases).unwrap(), Some(sc)).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].tag, tag);

        let meta_json = serde_json::json!({
            "schema": 1,
            "commit": commit,
            "sunshine_commit": sc,
            "version": "0.1.3",
            "archive_name": RELEASE_ARCHIVE_NAME,
            "archive_sha256": sha,
            "bundle_name": RELEASE_BUNDLE_NAME,
            "built_utc": "2026-12-27T09:00:00Z",
            "run_url": format!("https://github.com/{RELEASE_REPO}/actions/runs/12345")
        });
        let meta = parse_release_metadata_json(
            &serde_json::to_vec(&meta_json).unwrap(),
            &parsed[0],
            Some(sc),
        )
        .unwrap();
        assert_eq!(meta.commit, commit);
        assert_eq!(meta.sunshine_commit, sc);
        assert_eq!(meta.archive_sha256, sha);

        assert!(parse_release_metadata_json(
            &serde_json::to_vec(&meta_json).unwrap(),
            &parsed[0],
            Some("ffffffffffffffffffffffffffffffffffffffff")
        )
        .is_err());
    }
}
