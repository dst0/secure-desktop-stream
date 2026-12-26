//! Fleet update orchestrator:
//! - Discovers paired hosts + `~/.ssh/config` aliases + installed Mac client provenance
//! - Strictly builds from reviewed `origin/main` commits using clean `wt/` worktrees
//! - Signs Sunshine host bundles with Ed25519 + SHA-256 manifests (`signing.rs`)
//! - Deploys to `1 -> N` hosts in parallel over PQ-SSH (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`, `sntrup761x25519-sha512`) with atomic swaps,
//!   PQ-TLS `probe_host` health checks, and automatic rollback on failure
//! - Builds Mac `Moonlight.app` concurrently and applies detached self-swap with crash rollback

use crate::archive::{
    compute_file_sha256, inspect_binary_header, write_atomic, BinaryFormat, InstallReceipt,
    MAX_ARCHIVE_BYTES,
};
use crate::installer_ops::InstallScope;
use crate::platform::{current_arch, current_os, detect_repo_root, run_cmd_timeout};
use crate::probe::{
    is_safe_remote_cert_path, probe_host, HostProbeReport, HostProbeRequest, HostProbeVerdict,
    SshFingerprintStatus,
};
use crate::signing::{
    load_or_create_signing_keypair, sign_release_manifest, verify_release_manifest_bytes,
    HostReleaseManifest,
};
use crate::validation::{
    constant_time_hex_eq, format_scp_remote, is_private_or_loopback_ip, shell_single_quote,
    validate_build_version, validate_git_commit_hex, validate_ip_or_host,
    validate_relative_archive_path, validate_sha256_hex, validate_ssh_target,
    validate_systemd_unit_name, validate_unix_abs_path, PQ_SSH_KEX_ALGS,
};
use base64::Engine;
use flate2::read::MultiGzDecoder;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tar::{Archive, EntryType};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

const MIN_DEPLOY_FREE_MB: u64 = 250;

/// Root-owned file in the install directory of a host that takes only signed releases
/// (`attested.rs`). While it exists, Fleet Update builds are refused.
pub const ATTESTED_ONLY_MARKER: &str = "REQUIRE-ATTESTED-RELEASE";
const MAX_RELEASE_TAR_ENTRIES: usize = 10_000;
const MAX_RELEASE_TAR_UNPACKED_BYTES: u64 = MAX_ARCHIVE_BYTES;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DfCheckError {
    NoValidRows,
    InsufficientSpace(u64, String),
}

pub fn check_df_pm_output(stdout: &str, min_mb: u64) -> Result<(), DfCheckError> {
    let mut valid_rows = 0usize;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(avail_str) = parts.next() else {
            continue;
        };
        let Ok(avail_mb) = avail_str.parse::<u64>() else {
            continue;
        };
        valid_rows += 1;
        let mount_parts: Vec<&str> = parts.collect();
        let mount = if mount_parts.is_empty() {
            "/".to_string()
        } else {
            mount_parts.join(" ")
        };
        if avail_mb < min_mb {
            return Err(DfCheckError::InsufficientSpace(avail_mb, mount));
        }
    }
    if valid_rows == 0 {
        return Err(DfCheckError::NoValidRows);
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshConfigHost {
    pub aliases: Vec<String>,
    pub host_name: Option<String>,
    pub user: Option<String>,
    pub identity_agent_none: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetHostSpec {
    pub uuid: String,
    pub name: String,
    pub host_ip: String,
    #[serde(default)]
    pub ssh_target: Option<String>,
    #[serde(default)]
    pub https_port: Option<u16>,
    #[serde(default)]
    pub pinned_cert_sha256: Option<String>,
    #[serde(default)]
    pub install_dir: Option<String>,
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub current_commit_hint: Option<String>,
    #[serde(default)]
    pub current_version_hint: Option<String>,
    #[serde(default)]
    pub host_os: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitRelation {
    Behind,
    Equal,
    Ahead,
    Diverged,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetHostStatus {
    pub uuid: String,
    pub name: String,
    pub host_ip: String,
    pub ssh_target: Option<String>,
    #[serde(default)]
    pub https_port: Option<u16>,
    #[serde(default)]
    pub host_os: Option<String>,
    pub install_dir: Option<String>,
    pub service_name: Option<String>,
    #[serde(default)]
    pub cert_path: Option<String>,
    pub reachable: bool,
    pub service_active: bool,
    pub pq_tls_ok: bool,
    pub pinned_cert_sha256: Option<String>,
    pub current_commit: Option<String>,
    pub current_version: Option<String>,
    pub current_binary_sha256: Option<String>,
    pub target_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_relation: Option<CommitRelation>,
    pub update_available: bool,
    /// The host takes only signed releases (`ATTESTED_ONLY_MARKER`).
    #[serde(default)]
    pub attested_only: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetClientStatus {
    pub installed_path: Option<String>,
    pub current_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_version: Option<String>,
    pub current_protocol_commit: Option<String>,
    pub client_dirty: bool,
    pub target_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    pub target_protocol_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_relation: Option<CommitRelation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_commit_relation: Option<CommitRelation>,
    pub update_available: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetStatusReport {
    pub repo_root: Option<String>,
    pub build_host_ssh: Option<String>,
    pub target_sunshine_commit: Option<String>,
    pub target_sunshine_short: Option<String>,
    pub target_sunshine_version: Option<String>,
    pub target_sunshine_subject: Option<String>,
    pub target_client_commit: Option<String>,
    pub target_client_short: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_client_version: Option<String>,
    pub target_protocol_commit: Option<String>,
    pub hosts: Vec<FleetHostStatus>,
    pub client: FleetClientStatus,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetHostUpdateResult {
    pub uuid: String,
    pub name: String,
    pub host_ip: String,
    pub ssh_target: String,
    pub install_dir: String,
    pub service_name: String,
    pub status: String, // "updated" | "up_to_date" | "skipped" | "cancelled" | "rolled_back" | "failed" | "dry_run"
    pub previous_commit: Option<String>,
    pub new_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_version: Option<String>,
    pub binary_sha256: Option<String>,
    pub assets_manifest_sha256: Option<String>,
    pub pq_tls_verified: bool,
    pub rolled_back: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetEvent {
    pub timestamp_unix: u64,
    pub phase: String,
    pub target: String,
    pub status: String,
    pub progress_pct: u8,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_result: Option<FleetHostUpdateResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetUpdateRequest {
    pub repo_root: Option<PathBuf>,
    pub hosts: Vec<FleetHostSpec>,
    pub include_hosts: bool,
    pub include_client: bool,
    pub build_ssh: Option<String>,
    pub cpus: u32,
    pub run_host_tests: bool,
    pub allow_unreviewed: bool,
    pub no_fetch: bool,
    pub dry_run: bool,
    #[serde(default)]
    pub force: bool,
    pub strict_ssh_host_key: bool,
    pub client_scope: InstallScope,
    pub dest_app: Option<PathBuf>,
    pub moonlight_pid: Option<u32>,
    #[serde(default)]
    pub cancel_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetUpdateResult {
    pub ok: bool,
    pub dry_run: bool,
    pub summary: String,
    pub target_sunshine_commit: Option<String>,
    pub target_client_commit: Option<String>,
    pub host_results: Vec<FleetHostUpdateResult>,
    pub client_staged_app: Option<String>,
    pub client_swap_spawned: bool,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct SavedHostOverride {
    #[serde(default)]
    host_ip: Option<String>,
    #[serde(default)]
    ssh_target: Option<String>,
    #[serde(default)]
    install_dir: Option<String>,
    #[serde(default)]
    service_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(crate) struct FleetHostsFile {
    #[serde(default)]
    repo_root: Option<String>,
    #[serde(default)]
    build_host_ssh: Option<String>,
    #[serde(default)]
    by_uuid: BTreeMap<String, SavedHostOverride>,
    #[serde(default)]
    by_ip: BTreeMap<String, SavedHostOverride>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Converts UNIX epoch seconds into `(year, month, day, hour, minute, second)` in UTC
/// using Howard Hinnant's `civil_from_days` algorithm.
fn unix_secs_to_utc_parts(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m, d, hour, minute, second)
}

/// Formats UNIX epoch seconds as a UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_iso8601(secs: u64) -> String {
    let (year, month, day, hour, minute, second) = unix_secs_to_utc_parts(secs);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Returns a numeric `YYYY.MMDD.HHMMSS` build version from `candidate` when it consists
/// of 3 dot-separated ASCII digit segments, or falls back to the UTC timestamp for `secs`.
pub fn dynamic_numeric_build_version(candidate: Option<&str>, secs: u64) -> String {
    if let Some(raw) = candidate {
        let trimmed = raw.trim();
        let mut parts = trimmed.split('.');
        let valid_triplet = matches!(
            (parts.next(), parts.next(), parts.next(), parts.next()),
            (Some(a), Some(b), Some(c), None)
                if !a.is_empty()
                    && !b.is_empty()
                    && !c.is_empty()
                    && a.chars().all(|ch| ch.is_ascii_digit())
                    && b.chars().all(|ch| ch.is_ascii_digit())
                    && c.chars().all(|ch| ch.is_ascii_digit())
        );
        if valid_triplet {
            return trimmed.to_string();
        }
    }
    let (year, month, day, hour, minute, second) = unix_secs_to_utc_parts(secs);
    format!("{year:04}.{month:02}{day:02}.{hour:02}{minute:02}{second:02}")
}

/// Returns the current UTC timestamp formatted as ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn now_utc_iso8601() -> String {
    format_utc_iso8601(now_unix())
}

fn user_home() -> Result<PathBuf, String> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is not set".to_string())
}

pub fn app_support_dir() -> Result<PathBuf, String> {
    let home = user_home()?;
    if current_os() == "macos" {
        Ok(home.join("Library/Application Support/SecureDesktopStream"))
    } else {
        Ok(env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"))
            .join("sds-installer"))
    }
}

fn state_log_dir() -> Result<PathBuf, String> {
    let home = user_home()?;
    Ok(env::var_os("XDG_STATE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".local/state"))
        .join("sds-installer"))
}

pub(crate) fn configure_cmd_env(cmd: &mut Command) {
    crate::platform::configure_tokio_cmd_env(cmd);
}

fn ensure_lan_or_loopback_host(raw: &str) -> Result<String, String> {
    let clean = validate_ip_or_host(raw).map_err(|e| e.to_string())?;
    if let Ok(ip) = clean.parse::<IpAddr>() {
        if !is_private_or_loopback_ip(ip) {
            return Err(format!(
                "Refusing non-LAN / public IP host target '{clean}'"
            ));
        }
    }
    Ok(clean)
}

async fn verify_host_resolves_lan(host: &str, port: u16) -> Result<(), String> {
    let clean = ensure_lan_or_loopback_host(host)?;
    if clean.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let resolved = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::net::lookup_host((clean.as_str(), port)),
    )
    .await
    .map_err(|_| format!("DNS lookup timed out for host '{clean}'"))?
    .map_err(|e| format!("DNS lookup failed for host '{clean}': {e}"))?;
    let addrs: Vec<std::net::SocketAddr> = resolved.collect();
    if addrs.is_empty() {
        return Err(format!("Host '{clean}' resolved to no addresses"));
    }
    if addrs.iter().any(|a| !is_private_or_loopback_ip(a.ip())) {
        return Err(format!(
            "Refusing hostname '{clean}' because it resolves to a non-LAN / public IP"
        ));
    }
    Ok(())
}

pub fn validate_safe_host_install_dir(raw: &str) -> Result<String, String> {
    let clean = validate_unix_abs_path(raw).map_err(|e| e.to_string())?;
    let trimmed = clean.trim_end_matches('/');
    let valid_prefix = (trimmed.starts_with("/opt/") && trimmed.len() > 5)
        || (trimmed.starts_with("/usr/local/") && trimmed.len() > 11);
    if !valid_prefix {
        return Err(format!(
            "Refusing unsafe install directory '{trimmed}' (must be under /opt/<dir> or /usr/local/<dir>)"
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_fleet_uuid(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.starts_with('-')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!("Invalid host UUID '{trimmed}'"));
    }
    Ok(trimmed.to_string())
}

pub(crate) fn validate_fleet_host_spec(spec: &FleetHostSpec) -> Result<(), String> {
    if !spec.uuid.trim().is_empty() {
        let _ = validate_fleet_uuid(&spec.uuid)?;
    }
    let _ = ensure_lan_or_loopback_host(&spec.host_ip)?;
    if let Some(ref ssh) = spec.ssh_target {
        if !ssh.trim().is_empty() {
            let _ = validate_ssh_target(ssh).map_err(|e| e.to_string())?;
        }
    }
    if let Some(ref pin) = spec.pinned_cert_sha256 {
        if !pin.trim().is_empty() {
            let _ = validate_sha256_hex(pin).map_err(|e| e.to_string())?;
        }
    }
    if let Some(ref dir) = spec.install_dir {
        if !dir.trim().is_empty() {
            let _ = validate_safe_host_install_dir(dir)?;
        }
    }
    if let Some(ref svc) = spec.service_name {
        if !svc.trim().is_empty() {
            let _ = validate_systemd_unit_name(svc).map_err(|e| e.to_string())?;
        }
    }
    if let Some(ref os) = spec.host_os {
        let trimmed = os.trim();
        if !trimmed.is_empty()
            && (trimmed.len() > 32
                || !trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
        {
            return Err(format!("Invalid host_os '{trimmed}'"));
        }
    }
    Ok(())
}

fn is_non_linux_host_os(host_os: Option<&str>) -> bool {
    match host_os.map(str::trim).filter(|s| !s.is_empty()) {
        Some(os) => !os.eq_ignore_ascii_case("linux"),
        None => false,
    }
}

pub(crate) fn ssh_binary() -> &'static str {
    if current_os() == "macos" && Path::new("/usr/bin/ssh").is_file() {
        "/usr/bin/ssh"
    } else {
        "ssh"
    }
}

fn scp_binary() -> &'static str {
    if current_os() == "macos" && Path::new("/usr/bin/scp").is_file() {
        "/usr/bin/scp"
    } else {
        "scp"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSshEndpoint {
    pub hostname: String,
    pub user: Option<String>,
    pub port: u16,
}

pub fn parse_ssh_g_output(
    stdout: &str,
    fallback_target: &str,
) -> Result<ResolvedSshEndpoint, String> {
    let mut hostname: Option<String> = None;
    let mut user: Option<String> = None;
    let mut port: u16 = 22;

    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, val)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let val = val.trim();
        match key {
            "proxycommand" if !val.is_empty() && !val.eq_ignore_ascii_case("none") => {
                return Err(format!(
                    "Refusing SSH target '{fallback_target}' with ProxyCommand configured"
                ));
            }
            "proxyjump" if !val.is_empty() && !val.eq_ignore_ascii_case("none") => {
                return Err(format!(
                    "Refusing SSH target '{fallback_target}' with ProxyJump configured"
                ));
            }
            "hostname" if hostname.is_none() && !val.is_empty() => {
                hostname = Some(val.to_string());
            }
            "user" if user.is_none() && !val.is_empty() => {
                user = Some(val.to_string());
            }
            "port" => {
                if let Ok(p) = val.parse::<u16>() {
                    if p > 0 {
                        port = p;
                    }
                }
            }
            _ => {}
        }
    }

    let resolved_host = hostname.unwrap_or_else(|| {
        fallback_target
            .split_once('@')
            .map(|(_, h)| h)
            .unwrap_or(fallback_target)
            .to_string()
    });
    let resolved_user =
        user.or_else(|| fallback_target.split_once('@').map(|(u, _)| u.to_string()));
    Ok(ResolvedSshEndpoint {
        hostname: resolved_host,
        user: resolved_user,
        port,
    })
}

pub async fn verify_ssh_target_is_lan(target: &str) -> Result<ResolvedSshEndpoint, String> {
    let clean = validate_ssh_target(target).map_err(|e| e.to_string())?;
    let mut cmd = Command::new(ssh_binary());
    cmd.args(["-G", "--", &clean])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    configure_cmd_env(&mut cmd);

    let out = tokio::time::timeout(Duration::from_secs(5), cmd.output())
        .await
        .map_err(|_| format!("ssh -G timed out for '{clean}'"))?
        .map_err(|e| format!("failed spawning ssh -G: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "ssh -G failed for '{clean}': {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let endpoint = parse_ssh_g_output(&String::from_utf8_lossy(&out.stdout), &clean)?;
    verify_host_resolves_lan(&endpoint.hostname, endpoint.port).await?;
    Ok(endpoint)
}

async fn is_same_ssh_endpoint(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let (Ok(ea), Ok(eb)) = (
        verify_ssh_target_is_lan(a).await,
        verify_ssh_target_is_lan(b).await,
    ) else {
        return false;
    };
    ea.port == eb.port && ea.user == eb.user && ea.hostname.eq_ignore_ascii_case(&eb.hostname)
}

/// A host that takes only signed releases must not run the build scripts of the others either.
/// `attested_only` holds the name and the SSH target of such hosts.
async fn refuse_attested_only_build_host(
    build_ssh: &str,
    attested_only: &[(String, String)],
) -> Result<(), String> {
    for (name, ssh_target) in attested_only {
        if is_same_ssh_endpoint(ssh_target, build_ssh).await {
            return Err(format!(
                "{name} accepts only signed releases and must not build for other hosts; choose another build host with --build-ssh or build_host_ssh in fleet-hosts.json"
            ));
        }
    }
    Ok(())
}

struct ProcessGroupGuard {
    #[cfg(unix)]
    pgid: Option<i32>,
}

impl ProcessGroupGuard {
    fn new(pid: Option<u32>) -> Self {
        #[cfg(unix)]
        {
            Self {
                pgid: pid.and_then(|p| i32::try_from(p).ok()).filter(|p| *p > 0),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
            Self {}
        }
    }

    fn disarm(&mut self) {
        #[cfg(unix)]
        {
            self.pgid = None;
        }
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid {
            let kill_bin = if Path::new("/bin/kill").is_file() {
                "/bin/kill"
            } else {
                "kill"
            };
            let target = format!("-{pgid}");
            let term_ok = std::process::Command::new(kill_bin)
                .args(["-TERM", "--", &target])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if term_ok {
                std::thread::sleep(Duration::from_millis(100));
                let _ = std::process::Command::new(kill_bin)
                    .args(["-KILL", "--", &target])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
}

fn configure_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    {
        let _ = cmd;
    }
}

/// Validates a relative submodule path before embedding it into the remote source prune command.
fn validate_submodule_prune_path(raw: &str) -> Result<(), String> {
    if raw.is_empty()
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains("//")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        || raw
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(format!("unsafe uninitialized submodule path: {raw:?}"));
    }
    Ok(())
}

pub async fn collect_uninitialized_gitlinks(
    repo_root: &Path,
    tracked_files: &HashSet<String>,
    prefix: &str,
) -> Result<Vec<String>, String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo_root)
        .args(["ls-files", "--stage", "-z"])
        .stdin(Stdio::null())
        .kill_on_drop(true);
    configure_cmd_env(&mut cmd);
    let out = tokio::time::timeout(Duration::from_secs(30), cmd.output())
        .await
        .map_err(|_| format!("git ls-files --stage timed out in {}", repo_root.display()))?
        .map_err(|e| format!("git ls-files --stage in {}: {e}", repo_root.display()))?;
    if !out.status.success() {
        return Err(format!(
            "git ls-files --stage failed in {}: {}",
            repo_root.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    let mut uninitialized = Vec::new();
    for rec in out.stdout.split(|&b| b == 0) {
        if !rec.starts_with(b"160000 ") {
            continue;
        }
        let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let rel = String::from_utf8_lossy(&rec[tab_pos + 1..])
            .trim_matches('/')
            .to_string();
        if rel.is_empty() {
            continue;
        }
        let full_rel = if prefix.is_empty() {
            rel.clone()
        } else {
            format!("{prefix}/{rel}")
        };
        let sub_path = repo_root.join(&rel);
        let is_initialized = if sub_path.join(".git").exists() {
            let mut sub_cmd = Command::new("git");
            sub_cmd
                .arg("-C")
                .arg(&sub_path)
                .args(["rev-parse", "--is-inside-work-tree"])
                .stdin(Stdio::null())
                .kill_on_drop(true);
            configure_cmd_env(&mut sub_cmd);
            tokio::time::timeout(Duration::from_secs(10), sub_cmd.output())
                .await
                .is_ok_and(|res| res.is_ok_and(|o| o.status.success()))
        } else {
            false
        };
        if is_initialized {
            uninitialized.extend(
                Box::pin(collect_uninitialized_gitlinks(
                    &sub_path,
                    tracked_files,
                    &full_rel,
                ))
                .await?,
            );
        } else {
            let prefix_slash = format!("{full_rel}/");
            if !tracked_files.iter().any(|p| p.starts_with(&prefix_slash)) {
                validate_submodule_prune_path(&full_rel)?;
                uninitialized.push(full_rel);
            }
        }
    }
    Ok(uninitialized)
}

/// Returns the remote bash command that prunes untracked files, symlinks, and stale/empty
/// directories (including read-only entries and directory-vs-file conflicts) in `sunshine-main`
/// against NUL-delimited `git ls-files --recurse-submodules -z` paths passed on stdin, while
/// strictly preserving `.git`, `build`, `build-*`, `cmake-build-*`, `node_modules`,
/// `third-party/sds-http-rs/target`, and all `uninitialized_submodules` plus their ancestors.
pub fn build_remote_source_prune_cmd(
    uninitialized_submodules: &[String],
) -> Result<String, String> {
    let mut cmd_args = String::from(
        "\"$HOME/build/sds/src/sunshine-main\" ./build ./node_modules ./third-party/sds-http-rs/target",
    );
    for submod in uninitialized_submodules {
        validate_submodule_prune_path(submod)?;
        cmd_args.push(' ');
        cmd_args.push_str(&shell_single_quote(&format!("./{submod}")));
    }
    let py_script = r#"import os, stat, sys

root = os.path.realpath(sys.argv[1])
if not os.path.isdir(root):
    raise SystemExit(f"missing remote source directory: {root}")

raw_items = [rec for rec in sys.stdin.buffer.read().split(b"\0") if rec]
if not raw_items:
    raise SystemExit("empty tracked file list")

keep_files = set()
keep_dirs = set()
preserve_exact = set()

for arg in sys.argv[2:]:
    norm = arg.strip("/")
    if norm.startswith("./"):
        norm = norm[2:]
    if not norm:
        continue
    parts = [p for p in norm.split("/") if p and p != "."]
    if not parts or ".." in parts:
        raise SystemExit(f"unsafe preserved path: {arg!r}")
    pnorm = "/".join(parts)
    preserve_exact.add(pnorm)
    for i in range(1, len(parts)):
        keep_dirs.add("/".join(parts[:i]))

for rec in raw_items:
    rel = rec.decode("utf-8", "surrogateescape").strip("/")
    parts = [p for p in rel.split("/") if p and p != "."]
    if not parts or ".." in parts:
        raise SystemExit(f"unsafe tracked path: {rel!r}")
    norm = "/".join(parts)
    keep_files.add(norm)
    for i in range(1, len(parts)):
        keep_dirs.add("/".join(parts[:i]))

if not keep_files:
    raise SystemExit("empty tracked file list")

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

def is_preserved(rel_dir, rel, name, is_dir):
    if name == ".git":
        return True
    if not rel_dir and is_dir and (
        name == "build"
        or name.startswith("build-")
        or name.startswith("cmake-build-")
        or name == "node_modules"
    ):
        return True
    if rel == "third-party/sds-http-rs/target" and is_dir:
        return True
    if rel in preserve_exact and rel not in ("build", "node_modules", "third-party/sds-http-rs/target"):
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
        rel = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
        if is_preserved(rel_dir, rel, entry.name, is_dir):
            continue
        if entry.is_symlink() or not is_dir:
            if rel not in keep_files:
                _unlink_force(entry.path)
        elif rel in keep_dirs:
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

walk(root, "")"#;
    let inner = format!(
        "set -euo pipefail; python3 -I -c {} {cmd_args}",
        shell_single_quote(py_script),
    );
    Ok(format!("bash -c {}", shell_single_quote(&inner)))
}

fn fleet_ssh_args(strict_host_key: bool) -> Vec<String> {
    vec![
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "ConnectTimeout=10".into(),
        "-o".into(),
        "ForwardAgent=no".into(),
        "-o".into(),
        "ClearAllForwardings=yes".into(),
        "-o".into(),
        "PermitLocalCommand=no".into(),
        "-o".into(),
        "ServerAliveInterval=15".into(),
        "-o".into(),
        "ServerAliveCountMax=3".into(),
        "-o".into(),
        format!("KexAlgorithms={PQ_SSH_KEX_ALGS}"),
        "-o".into(),
        format!(
            "StrictHostKeyChecking={}",
            if strict_host_key { "yes" } else { "accept-new" }
        ),
    ]
}

/// Parses OpenSSH config text into host blocks (ignoring `Match` blocks and wildcards).
pub fn parse_ssh_config_text(content: &str) -> Vec<SshConfigHost> {
    let mut blocks = Vec::new();
    let mut current: Option<SshConfigHost> = None;
    let mut in_match = false;

    for raw_line in content.lines() {
        let no_comment = raw_line.split('#').next().unwrap_or("").trim();
        if no_comment.is_empty() {
            continue;
        }
        let mut tokens = no_comment.split_whitespace();
        let Some(key) = tokens.next() else {
            continue;
        };
        let key_l = key.to_ascii_lowercase();
        let rest: Vec<String> = tokens.map(ToString::to_string).collect();
        if rest.is_empty() {
            continue;
        }

        if key_l == "match" {
            if let Some(done) = current.take() {
                blocks.push(done);
            }
            in_match = true;
            continue;
        }
        if key_l == "host" {
            if let Some(done) = current.take() {
                blocks.push(done);
            }
            in_match = false;
            current = Some(SshConfigHost {
                aliases: rest,
                host_name: None,
                user: None,
                identity_agent_none: false,
            });
            continue;
        }
        if in_match {
            continue;
        }
        if let Some(ref mut cur) = current {
            match key_l.as_str() {
                "hostname" => {
                    if cur.host_name.is_none() {
                        cur.host_name = Some(rest[0].clone());
                    }
                }
                "user" => {
                    if cur.user.is_none() {
                        cur.user = Some(rest[0].clone());
                    }
                }
                "identityagent" if rest[0].eq_ignore_ascii_case("none") => {
                    cur.identity_agent_none = true;
                }
                _ => {}
            }
        }
    }
    if let Some(done) = current {
        blocks.push(done);
    }
    blocks
}

fn load_ssh_config_entries() -> Vec<SshConfigHost> {
    let Ok(home) = user_home() else {
        return Vec::new();
    };
    let path = home.join(".ssh/config");
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    parse_ssh_config_text(&raw)
}

/// Resolves the best non-wildcard SSH alias or target for a host IP from parsed `~/.ssh/config`.
pub fn resolve_ssh_target_from_config(host_ip: &str, entries: &[SshConfigHost]) -> Option<String> {
    let mut candidates: Vec<(i32, String)> = Vec::new();
    for entry in entries {
        let non_wild: Vec<&String> = entry
            .aliases
            .iter()
            .filter(|a| !a.contains('*') && !a.contains('?') && !a.starts_with('!'))
            .collect();
        if non_wild.is_empty() {
            continue;
        }
        let matches_host = entry.host_name.as_deref() == Some(host_ip)
            || non_wild.iter().any(|a| a.as_str() == host_ip);
        if !matches_host {
            continue;
        }
        for alias in non_wild {
            if validate_ssh_target(alias).is_err() {
                continue;
            }
            let mut score = 0;
            if alias.parse::<std::net::IpAddr>().is_err() {
                score += 10; // Prefer named alias over raw IP so HostKeyAlias/IdentityFile apply.
            }
            if !alias.ends_with("-build") {
                score += 5;
            }
            if !entry.identity_agent_none {
                score += 3;
            }
            candidates.push((score, alias.clone()));
        }
    }
    // Stable sort preserves top-down ~/.ssh/config declaration order on equal scores.
    candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
    candidates.into_iter().next().map(|(_, s)| s)
}

fn load_fleet_hosts_file_in_dir(dir: &Path) -> FleetHostsFile {
    let path = dir.join("fleet-hosts.json");
    let Ok(bytes) = fs::read(path) else {
        return FleetHostsFile::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub(crate) fn load_fleet_hosts_file() -> FleetHostsFile {
    let Ok(dir) = app_support_dir() else {
        return FleetHostsFile::default();
    };
    load_fleet_hosts_file_in_dir(&dir)
}

pub fn save_host_ssh_override_in_dir(
    dir: &Path,
    uuid: &str,
    host_ip: &str,
    ssh_target: &str,
    install_dir: Option<&str>,
    service_name: Option<&str>,
) -> Result<(), String> {
    let clean_ssh = validate_ssh_target(ssh_target).map_err(|e| e.to_string())?;
    let ssh_host_part = clean_ssh
        .split_once('@')
        .map(|(_, h)| h)
        .unwrap_or(&clean_ssh)
        .trim_matches(['[', ']']);
    if let Ok(ip) = ssh_host_part.parse::<IpAddr>() {
        if !is_private_or_loopback_ip(ip) {
            return Err(format!(
                "Refusing non-LAN / public IP SSH target '{clean_ssh}'"
            ));
        }
    }
    let clean_ip = ensure_lan_or_loopback_host(host_ip)?;
    let clean_dir = install_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_safe_host_install_dir)
        .transpose()?;
    let clean_svc = service_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_systemd_unit_name)
        .transpose()
        .map_err(|e| e.to_string())?;
    let clean_uuid = if uuid.trim().is_empty() {
        None
    } else {
        Some(validate_fleet_uuid(uuid)?)
    };

    fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let mut cfg = load_fleet_hosts_file_in_dir(dir);
    let existing_uuid = clean_uuid.as_deref().and_then(|u| cfg.by_uuid.get(u));
    let existing_ip = cfg.by_ip.get(&clean_ip).cloned();
    let ov = SavedHostOverride {
        host_ip: Some(clean_ip.clone()),
        ssh_target: Some(clean_ssh.clone()),
        install_dir: clean_dir
            .clone()
            .or_else(|| existing_uuid.and_then(|e| e.install_dir.clone()))
            .or_else(|| existing_ip.as_ref().and_then(|e| e.install_dir.clone())),
        service_name: clean_svc
            .clone()
            .or_else(|| existing_uuid.and_then(|e| e.service_name.clone()))
            .or_else(|| existing_ip.as_ref().and_then(|e| e.service_name.clone())),
    };
    if let Some(u) = clean_uuid {
        cfg.by_uuid.insert(u, ov.clone());
    } else {
        // When saving without --uuid, also update any by_uuid entries matching host_ip
        // (or legacy by_uuid entries matching the prior by_ip record) so stale by_uuid
        // entries never shadow the updated by_ip override.
        for entry in cfg.by_uuid.values_mut() {
            let matches_ip = entry.host_ip.as_deref() == Some(clean_ip.as_str());
            let matches_legacy_ip_record = entry.host_ip.is_none()
                && existing_ip.as_ref().is_some_and(|prev| {
                    entry.ssh_target == prev.ssh_target
                        && entry.install_dir == prev.install_dir
                        && entry.service_name == prev.service_name
                });
            let matches_ssh_host = entry.host_ip.is_none()
                && entry.ssh_target.as_deref().is_some_and(|s| {
                    s.split_once('@')
                        .map(|(_, h)| h)
                        .unwrap_or(s)
                        .trim_matches(['[', ']'])
                        == clean_ip
                });
            if matches_ip || matches_legacy_ip_record || matches_ssh_host {
                entry.host_ip = Some(clean_ip.clone());
                entry.ssh_target = Some(clean_ssh.clone());
                if let Some(ref d) = clean_dir {
                    entry.install_dir = Some(d.clone());
                } else if entry.install_dir.is_none() {
                    entry.install_dir = ov.install_dir.clone();
                }
                if let Some(ref s) = clean_svc {
                    entry.service_name = Some(s.clone());
                } else if entry.service_name.is_none() {
                    entry.service_name = ov.service_name.clone();
                }
            }
        }
    }
    cfg.by_ip.insert(clean_ip, ov);
    let json = serde_json::to_vec_pretty(&cfg).map_err(|e| e.to_string())?;
    write_atomic(&dir.join("fleet-hosts.json"), &json, false).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn save_host_ssh_override(
    uuid: &str,
    host_ip: &str,
    ssh_target: &str,
    install_dir: Option<&str>,
    service_name: Option<&str>,
) -> Result<(), String> {
    let dir = app_support_dir()?;
    save_host_ssh_override_in_dir(&dir, uuid, host_ip, ssh_target, install_dir, service_name)
}

/// Resolves the workspace root containing real `sunshine/`, `moonlight-qt/`, and `moonlight-common-c/` checkouts.
/// When invoked from inside `wt/<worktree-name>`, climbs back to the enclosing workspace root.
pub fn resolve_sds_workspace_root(explicit: Option<&Path>) -> Option<PathBuf> {
    let has_subrepos = |p: &Path| {
        (p.join("sunshine/.git").exists() || p.join("sunshine/CMakeLists.txt").is_file())
            && (p.join("moonlight-qt/.git").exists()
                || p.join("moonlight-qt/moonlight-qt.pro").is_file())
    };
    let has_full_workspace = |p: &Path| {
        has_subrepos(p) && p.join("installer/Cargo.toml").is_file() && p.join("FORKS.md").is_file()
    };
    if let Some(p) = explicit {
        if let Ok(canon) = fs::canonicalize(p) {
            if has_subrepos(&canon) {
                return Some(canon);
            }
            if let Some(grand) = canon.parent().and_then(Path::parent) {
                if canon.parent().and_then(|x| x.file_name()) == Some(std::ffi::OsStr::new("wt"))
                    && has_subrepos(grand)
                {
                    return Some(grand.to_path_buf());
                }
            }
        }
        return detect_repo_root(Some(p));
    }
    if let Ok(env_root) = env::var("SDS_REPO_ROOT") {
        let trimmed = env_root.trim();
        if !trimmed.is_empty() {
            if let Some(found) = resolve_sds_workspace_root(Some(Path::new(trimmed))) {
                return Some(found);
            }
        }
    }
    if let Some(detected) = detect_repo_root(None) {
        if has_subrepos(&detected) {
            return Some(detected);
        }
        if detected.parent().and_then(|x| x.file_name()) == Some(std::ffi::OsStr::new("wt")) {
            if let Some(grand) = detected.parent().and_then(Path::parent) {
                if has_subrepos(grand) {
                    return Some(grand.to_path_buf());
                }
            }
        }
        return Some(detected);
    }

    let saved = load_fleet_hosts_file();
    if let Some(ref r) = saved.repo_root {
        let rp = Path::new(r);
        if has_full_workspace(rp) {
            return fs::canonicalize(rp).ok().or_else(|| Some(rp.to_path_buf()));
        }
    }

    if let Some(home) = env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
    {
        for base in ["dev", "src", "Projects", "code", "workspace"] {
            let parent = home.join(base);
            let Ok(entries) = fs::read_dir(&parent) else {
                continue;
            };
            let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            dirs.sort();
            for p in dirs {
                if !p.is_dir() {
                    continue;
                }
                if has_full_workspace(&p) {
                    return fs::canonicalize(&p).ok().or(Some(p));
                }
                let Ok(nested) = fs::read_dir(&p) else {
                    continue;
                };
                let mut subdirs: Vec<PathBuf> = nested.flatten().map(|e| e.path()).collect();
                subdirs.sort();
                for sp in subdirs {
                    if sp.is_dir() && has_full_workspace(&sp) {
                        return fs::canonicalize(&sp).ok().or(Some(sp));
                    }
                }
            }
        }
    }
    None
}

pub(crate) fn resolve_default_fleet_hosts(
    passed: &[FleetHostSpec],
    ssh_entries: &[SshConfigHost],
    saved: &FleetHostsFile,
) -> Vec<FleetHostSpec> {
    let mut hosts = if passed.is_empty() {
        let mut inferred = Vec::new();
        if let Ok(env_hosts) = env::var("SDS_FLEET_HOSTS") {
            for raw in env_hosts
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Some(entry) = ssh_entries
                    .iter()
                    .find(|e| e.host_name.is_some() && e.aliases.iter().any(|a| a == raw))
                {
                    if let Some(ref ip) = entry.host_name {
                        inferred.push(FleetHostSpec {
                            uuid: String::new(),
                            name: raw.to_string(),
                            host_ip: ip.clone(),
                            ssh_target: Some(raw.to_string()),
                            https_port: Some(47984),
                            pinned_cert_sha256: None,
                            install_dir: None,
                            service_name: None,
                            current_commit_hint: None,
                            current_version_hint: None,
                            host_os: None,
                        });
                    }
                } else if validate_ip_or_host(raw).is_ok() {
                    inferred.push(FleetHostSpec {
                        uuid: String::new(),
                        name: raw.to_string(),
                        host_ip: raw.to_string(),
                        ssh_target: Some(raw.to_string()),
                        https_port: Some(47984),
                        pinned_cert_sha256: None,
                        install_dir: None,
                        service_name: None,
                        current_commit_hint: None,
                        current_version_hint: None,
                        host_os: None,
                    });
                }
            }
        }
        if inferred.is_empty() {
            let mut seen_ips: HashSet<String> = HashSet::new();
            for (uuid, ov) in &saved.by_uuid {
                let Some(ip) = ov.host_ip.as_ref().filter(|s| !s.trim().is_empty()) else {
                    continue;
                };
                if seen_ips.insert(ip.clone()) {
                    inferred.push(FleetHostSpec {
                        uuid: uuid.clone(),
                        name: ov
                            .ssh_target
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or(ip.as_str())
                            .to_string(),
                        host_ip: ip.clone(),
                        ssh_target: ov.ssh_target.clone(),
                        https_port: Some(47984),
                        pinned_cert_sha256: None,
                        install_dir: ov.install_dir.clone(),
                        service_name: ov.service_name.clone(),
                        current_commit_hint: None,
                        current_version_hint: None,
                        host_os: None,
                    });
                }
            }
            for (ip, ov) in &saved.by_ip {
                if !ip.trim().is_empty() && seen_ips.insert(ip.clone()) {
                    inferred.push(FleetHostSpec {
                        uuid: String::new(),
                        name: ov
                            .ssh_target
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or(ip.as_str())
                            .to_string(),
                        host_ip: ip.clone(),
                        ssh_target: ov.ssh_target.clone(),
                        https_port: Some(47984),
                        pinned_cert_sha256: None,
                        install_dir: ov.install_dir.clone(),
                        service_name: ov.service_name.clone(),
                        current_commit_hint: None,
                        current_version_hint: None,
                        host_os: None,
                    });
                }
            }
        }
        inferred
    } else {
        passed.to_vec()
    };

    for h in &mut hosts {
        let ov = (!h.uuid.is_empty())
            .then(|| saved.by_uuid.get(&h.uuid))
            .flatten()
            .or_else(|| saved.by_ip.get(&h.host_ip));
        if let Some(s) = ov
            .and_then(|o| o.ssh_target.as_ref())
            .filter(|s| !s.trim().is_empty())
        {
            h.ssh_target = Some(s.clone());
        } else if h.ssh_target.as_deref().unwrap_or("").trim().is_empty() {
            if let Some(resolved) = resolve_ssh_target_from_config(&h.host_ip, ssh_entries) {
                h.ssh_target = Some(resolved);
            }
        }
        if h.install_dir.as_deref().unwrap_or("").trim().is_empty() {
            if let Some(d) = ov.and_then(|o| o.install_dir.as_ref()) {
                h.install_dir = Some(d.clone());
            }
        }
        if h.service_name.as_deref().unwrap_or("").trim().is_empty() {
            if let Some(s) = ov.and_then(|o| o.service_name.as_ref()) {
                h.service_name = Some(s.clone());
            }
        }
    }
    hosts
}

fn resolve_build_host_ssh(
    explicit: Option<&str>,
    hosts: &[FleetHostSpec],
    _ssh_entries: &[SshConfigHost],
    saved: &FleetHostsFile,
) -> Result<Option<String>, String> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return validate_ssh_target(raw)
            .map(Some)
            .map_err(|e| format!("Invalid --build-ssh target '{raw}': {e}"));
    }
    if let Ok(env_build) = env::var("SDS_FLEET_BUILD_SSH") {
        let trimmed = env_build.trim();
        if !trimmed.is_empty() {
            return validate_ssh_target(trimmed)
                .map(Some)
                .map_err(|e| format!("Invalid SDS_FLEET_BUILD_SSH target '{trimmed}': {e}"));
        }
    }
    if let Some(ref s) = saved.build_host_ssh {
        if let Ok(v) = validate_ssh_target(s) {
            return Ok(Some(v));
        }
    }
    Ok(hosts
        .iter()
        .filter(|h| !is_non_linux_host_os(h.host_os.as_deref()))
        .find_map(|h| h.ssh_target.as_deref())
        .and_then(|s| validate_ssh_target(s).ok()))
}

#[derive(Debug, Clone)]
struct GitTargetState {
    sunshine_commit: String,
    sunshine_short: String,
    sunshine_version: String,
    sunshine_subject: String,
    sunshine_pr_head: Option<String>,
    client_commit: String,
    client_short: String,
    client_version: String,
    protocol_commit: String,
}

struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

pub(crate) struct CancelRegistry {
    tx: watch::Sender<HashSet<String>>,
    cancel_file: Option<PathBuf>,
}

impl CancelRegistry {
    #[cfg(test)]
    fn new() -> Self {
        Self::with_file(None)
    }

    pub(crate) fn with_file(cancel_file: Option<PathBuf>) -> Self {
        let (tx, _rx) = watch::channel(HashSet::new());
        Self { tx, cancel_file }
    }

    fn sync_now(&self) -> Result<usize, String> {
        let Some(ref path) = self.cancel_file else {
            return Ok(0);
        };
        sync_cancel_file(path, self)
    }

    fn cancel_token(&self, token: &str) -> bool {
        let trimmed = token.trim();
        if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(|c| c.is_control()) {
            return false;
        }
        let mut inserted = false;
        self.tx.send_if_modified(|set| {
            inserted = set.insert(trimmed.to_string());
            inserted
        });
        inserted
    }

    fn subscribe(&self) -> watch::Receiver<HashSet<String>> {
        self.tx.subscribe()
    }

    fn is_any_cancelled(&self, keys: &[String]) -> bool {
        let set = self.tx.borrow();
        keys_match_cancel_set(&set, keys)
    }

    fn all_groups_cancelled(&self, groups: &[Vec<String>]) -> bool {
        let set = self.tx.borrow();
        !groups.is_empty() && groups.iter().all(|g| keys_match_cancel_set(&set, g))
    }

    async fn wait_any_cancelled(&self, keys: &[String]) {
        let mut rx = self.tx.subscribe();
        let _ = rx.wait_for(|set| keys_match_cancel_set(set, keys)).await;
    }

    async fn wait_all_groups_cancelled(&self, groups: &[Vec<String>]) {
        if groups.is_empty() {
            std::future::pending::<()>().await;
            return;
        }
        let mut rx = self.tx.subscribe();
        let _ = rx
            .wait_for(|set| groups.iter().all(|g| keys_match_cancel_set(set, g)))
            .await;
    }
}

fn keys_match_cancel_set(set: &HashSet<String>, keys: &[String]) -> bool {
    if set.contains("*") || set.contains("all") {
        return true;
    }
    keys.iter().any(|k| !k.is_empty() && set.contains(k))
}

fn host_cancel_aliases(host: &FleetHostStatus) -> Vec<String> {
    let mut keys = Vec::new();
    let target_key = host_target_key(&host.uuid, &host.host_ip, &host.name);
    for cand in [
        Some(target_key.as_str()),
        Some(host.uuid.as_str()),
        Some(host.host_ip.as_str()),
        Some(host.name.as_str()),
        host.ssh_target.as_deref(),
    ] {
        if let Some(s) = cand.map(str::trim).filter(|s| !s.is_empty()) {
            if !keys.iter().any(|k| k == s) {
                keys.push(s.to_string());
            }
        }
    }
    keys
}

fn parse_cancel_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        let val: serde_json::Value = serde_json::from_str(trimmed).ok()?;
        let obj = val.as_object()?;
        if obj.get("cmd").and_then(|v| v.as_str()) == Some("cancel_all") {
            return Some("*".into());
        }
        return obj
            .get("target")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(|c| c.is_control()))
            .map(ToString::to_string);
    }
    if trimmed.len() <= 128 && !trimmed.chars().any(|c| c.is_control()) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn sync_cancel_file(path: &Path, reg: &CancelRegistry) -> Result<usize, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("stat cancel file {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "Refusing symlinked or non-regular cancel file {}",
            path.display()
        ));
    }
    if meta.len() > 64 * 1024 {
        return Err(format!(
            "Cancel file {} exceeds 64 KiB limit",
            path.display()
        ));
    }
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("open cancel file {}: {e}", path.display())),
    };
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat cancel file {}: {e}", path.display()))?;
    if !fmeta.is_file() {
        return Err(format!(
            "Refusing symlinked or non-regular cancel file {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != fmeta.dev() || meta.ino() != fmeta.ino() {
            return Err(format!(
                "Refusing symlinked or replaced cancel file {}",
                path.display()
            ));
        }
    }
    if fmeta.len() > 64 * 1024 {
        return Err(format!(
            "Cancel file {} exceeds 64 KiB limit",
            path.display()
        ));
    }
    let mut raw = Vec::new();
    file.take(64 * 1024 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read cancel file {}: {e}", path.display()))?;
    if raw.len() > 64 * 1024 {
        return Err(format!(
            "Cancel file {} exceeds 64 KiB limit",
            path.display()
        ));
    }
    let content = String::from_utf8(raw)
        .map_err(|e| format!("invalid UTF-8 in cancel file {}: {e}", path.display()))?;
    let mut added = 0usize;
    for line in content.lines() {
        if let Some(tok) = parse_cancel_line(line) {
            if reg.cancel_token(&tok) {
                added += 1;
            }
        }
    }
    Ok(added)
}

pub(crate) fn validate_version_token(raw: &str) -> Option<String> {
    let valid = validate_build_version(raw).ok()?;
    if !valid.as_bytes().first().is_some_and(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(valid)
}

pub(crate) fn normalize_version_str(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix(['v', 'V']).unwrap_or(trimmed).trim();
    (!stripped.is_empty()).then_some(stripped)
}

/// Compares two version strings after trimming whitespace and stripping any optional leading `v`.
fn versions_match(target_ver: Option<&str>, cur_ver: Option<&str>) -> bool {
    match (
        target_ver.and_then(normalize_version_str),
        cur_ver.and_then(normalize_version_str),
    ) {
        (Some(t), Some(c)) => t == c,
        _ => false,
    }
}

/// Returns true only when both the commit matches and (if `target_ver` is non-empty) the version matches.
fn version_and_commit_match(
    target_ver: Option<&str>,
    cur_ver: Option<&str>,
    target_commit: Option<&str>,
    cur_commit: Option<&str>,
) -> bool {
    let commit_ok = match (target_commit, cur_commit) {
        (Some(tc), Some(cc)) => commits_match(tc, cc),
        _ => false,
    };
    let version_ok = if target_ver.and_then(normalize_version_str).is_some() {
        versions_match(target_ver, cur_ver)
    } else {
        true
    };
    commit_ok && version_ok
}

fn parse_is_ancestor_exit_code(code: Option<i32>) -> Option<bool> {
    match code {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
    }
}

async fn git_is_ancestor_async(repo_dir: &Path, ancestor: &str, descendant: &str) -> Option<bool> {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo_dir)
        .args(["merge-base", "--is-ancestor", ancestor, descendant])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    configure_cmd_env(&mut cmd);
    let out = tokio::time::timeout(Duration::from_secs(10), cmd.status())
        .await
        .ok()?
        .ok()?;
    parse_is_ancestor_exit_code(out.code())
}

fn git_is_ancestor_sync(repo_dir: &Path, ancestor: &str, descendant: &str) -> Option<bool> {
    let mut cmd = std::process::Command::new("git");
    cmd.arg("-C")
        .arg(repo_dir)
        .args(["merge-base", "--is-ancestor", ancestor, descendant])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    crate::platform::configure_std_cmd_env(&mut cmd);
    let status = cmd.status().ok()?;
    parse_is_ancestor_exit_code(status.code())
}

async fn classify_commit_relation_async(
    repo_dir: Option<&Path>,
    current_commit: Option<&str>,
    target_commit: Option<&str>,
) -> CommitRelation {
    let (Some(cur_raw), Some(tgt_raw)) = (current_commit, target_commit) else {
        return CommitRelation::Unknown;
    };
    let (Ok(cur), Ok(tgt)) = (
        validate_git_commit_hex(cur_raw),
        validate_git_commit_hex(tgt_raw),
    ) else {
        return CommitRelation::Unknown;
    };
    if commits_match(&cur, &tgt) {
        return CommitRelation::Equal;
    }
    let Some(dir) = repo_dir.filter(|p| p.exists()) else {
        return CommitRelation::Unknown;
    };
    match git_is_ancestor_async(dir, &cur, &tgt).await {
        Some(true) => CommitRelation::Behind,
        Some(false) => match git_is_ancestor_async(dir, &tgt, &cur).await {
            Some(true) => CommitRelation::Ahead,
            Some(false) => CommitRelation::Diverged,
            None => CommitRelation::Unknown,
        },
        None => CommitRelation::Unknown,
    }
}

fn classify_commit_relation_sync(
    repo_dir: Option<&Path>,
    current_commit: Option<&str>,
    target_commit: Option<&str>,
) -> CommitRelation {
    let (Some(cur_raw), Some(tgt_raw)) = (current_commit, target_commit) else {
        return CommitRelation::Unknown;
    };
    let (Ok(cur), Ok(tgt)) = (
        validate_git_commit_hex(cur_raw),
        validate_git_commit_hex(tgt_raw),
    ) else {
        return CommitRelation::Unknown;
    };
    if commits_match(&cur, &tgt) {
        return CommitRelation::Equal;
    }
    let Some(dir) = repo_dir.filter(|p| p.exists()) else {
        return CommitRelation::Unknown;
    };
    match git_is_ancestor_sync(dir, &cur, &tgt) {
        Some(true) => CommitRelation::Behind,
        Some(false) => match git_is_ancestor_sync(dir, &tgt, &cur) {
            Some(true) => CommitRelation::Ahead,
            Some(false) => CommitRelation::Diverged,
            None => CommitRelation::Unknown,
        },
        None => CommitRelation::Unknown,
    }
}

fn evaluate_host_update_available(
    target_commit: Option<&str>,
    target_version: Option<&str>,
    cur_commit: Option<&str>,
    cur_version: Option<&str>,
    relation: CommitRelation,
) -> bool {
    if target_commit.is_none() {
        return false;
    }
    if cur_commit.is_none() {
        return true;
    }
    match relation {
        CommitRelation::Behind => true,
        CommitRelation::Equal => {
            !version_and_commit_match(target_version, cur_version, target_commit, cur_commit)
        }
        CommitRelation::Ahead | CommitRelation::Diverged | CommitRelation::Unknown => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_client_update_available(
    target_commit: Option<&str>,
    target_version: Option<&str>,
    cur_commit: Option<&str>,
    cur_version: Option<&str>,
    target_protocol_commit: Option<&str>,
    cur_protocol_commit: Option<&str>,
    dirty: bool,
    relation: CommitRelation,
    proto_relation: CommitRelation,
) -> bool {
    if target_commit.is_none() {
        return false;
    }
    if cur_commit.is_none() {
        return true;
    }
    match relation {
        CommitRelation::Behind => true,
        CommitRelation::Equal => {
            let proto_needs_update = target_protocol_commit.is_some()
                && (cur_protocol_commit.is_none() || proto_relation == CommitRelation::Behind);
            dirty
                || !version_and_commit_match(target_version, cur_version, target_commit, cur_commit)
                || proto_needs_update
        }
        CommitRelation::Ahead | CommitRelation::Diverged | CommitRelation::Unknown => false,
    }
}

fn format_skip_status_message(
    label: &str,
    cur_commit: Option<&str>,
    target_short: &str,
    relation: Option<CommitRelation>,
) -> String {
    let cur_short = cur_commit
        .map(|c| c[..8.min(c.len())].to_string())
        .unwrap_or_else(|| "unknown".into());
    match relation {
        Some(CommitRelation::Ahead) => {
            format!("Skipping {label}: installed commit {cur_short} is ahead of {target_short}")
        }
        Some(CommitRelation::Diverged) => {
            format!("Skipping {label}: installed commit {cur_short} diverged from {target_short}")
        }
        Some(CommitRelation::Unknown) => {
            format!("Skipping {label}: cannot verify {cur_short} is older than {target_short}")
        }
        _ => format!("{label} is already at {target_short}"),
    }
}

fn atomic_advance_pct(pct: &AtomicU8, candidate: u8) -> bool {
    let mut cur = pct.load(Ordering::Relaxed);
    while candidate > cur {
        match pct.compare_exchange_weak(cur, candidate, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
    false
}

fn parse_ninja_or_cmake_progress_pct(line: &str, min_pct: u8, max_pct: u8) -> Option<u8> {
    if min_pct > max_pct {
        return None;
    }
    let trimmed = line.trim_start();
    let rest = trimmed.strip_prefix('[')?;
    let end = rest.find(']')?;
    let inside = rest[..end].trim();
    let span = u128::from(max_pct - min_pct);

    if let Some((cur_s, tot_s)) = inside.split_once('/') {
        let cur: u64 = cur_s.trim().parse().ok()?;
        let tot: u64 = tot_s.trim().parse().ok()?;
        if tot == 0 || cur > tot {
            return None;
        }
        let pct = u128::from(min_pct) + (u128::from(cur) * span) / u128::from(tot);
        return u8::try_from(pct).ok().map(|v| v.clamp(min_pct, max_pct));
    }

    if let Some(pct_s) = inside.strip_suffix('%') {
        let raw_pct: u64 = pct_s.trim().parse().ok()?;
        if raw_pct > 100 {
            return None;
        }
        let pct = u128::from(min_pct) + (u128::from(raw_pct) * span) / 100;
        return u8::try_from(pct).ok().map(|v| v.clamp(min_pct, max_pct));
    }

    None
}

fn classify_mac_client_progress_pct(line: &str) -> Option<(u8, &'static str)> {
    if line.starts_with("Built ") {
        Some((80, "Packaged Moonlight.app"))
    } else if line.contains("signing with identity:")
        || line.contains("stamp-client-bundle")
        || line.contains("bundle-sdl-runtime")
        || line.contains("codesign")
        || line.contains("replacing existing signature")
        || line.contains("\"client_commit\"")
    {
        Some((72, "Bundling SDL & signing Moonlight.app..."))
    } else if line.contains("before: macdeployqt")
        || line.contains("macdeployqt")
        || line.contains("install_name_tool")
    {
        Some((55, "Deploying Qt frameworks into Moonlight.app..."))
    } else if line.contains("before: qmake")
        || line.contains("Project MESSAGE:")
        || line.contains("Info: creating")
    {
        Some((22, "Configuring Moonlight client..."))
    } else if line.contains("before: make")
        || line.contains("qmake")
        || line.contains("clang")
        || line.contains("/moc")
        || line.contains("/rcc")
        || line.contains("make[")
    {
        Some((30, "Compiling Moonlight client..."))
    } else {
        None
    }
}

fn host_results_allow_client_swap(results: &[FleetHostUpdateResult]) -> bool {
    results.iter().all(|r| {
        matches!(
            r.status.as_str(),
            "updated" | "up_to_date" | "cancelled" | "skipped"
        )
    })
}

enum HostBuildOutcome {
    Built(Box<BuiltHostRelease>),
    Cancelled,
}

enum ClientBuildOutcome {
    Built(PathBuf),
    Cancelled,
}

pub(crate) async fn run_git_capture(repo_dir: &Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo_dir)
        .args(args)
        .stdin(Stdio::null())
        .kill_on_drop(true);
    configure_cmd_env(&mut cmd);
    let out = tokio::time::timeout(Duration::from_secs(45), cmd.output())
        .await
        .map_err(|_| format!("git {:?} timed out in {}", args, repo_dir.display()))?
        .map_err(|e| format!("failed spawning git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git -C {} {:?} failed: {}",
            repo_dir.display(),
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Resolves Sunshine's target version from `origin/main:VERSION.txt`, falling back to
/// the `%cd` commit-date build version when `VERSION.txt` is absent on older refs.
async fn resolve_sunshine_target_version(sunshine_dir: &Path) -> Result<String, String> {
    match run_git_capture(sunshine_dir, &["show", "origin/main:VERSION.txt"]).await {
        Ok(raw) => {
            let trimmed = raw.trim();
            let stripped = normalize_version_str(trimmed).unwrap_or(trimmed);
            validate_version_token(stripped).ok_or_else(|| {
                format!("Invalid sunshine origin/main:VERSION.txt token '{trimmed}'")
            })
        }
        Err(_) => Ok(validate_build_version(
            &run_git_capture(
                sunshine_dir,
                &[
                    "show",
                    "-s",
                    "--format=%cd",
                    "--date=format:%Y.%m%d.%H%M%S",
                    "origin/main",
                ],
            )
            .await?,
        )
        .unwrap_or_else(|_| dynamic_numeric_build_version(None, now_unix()))),
    }
}

async fn resolve_git_targets(
    repo_root: &Path,
    no_fetch: bool,
    include_hosts: bool,
    include_client: bool,
) -> Result<GitTargetState, String> {
    let sunshine_dir = repo_root.join("sunshine");
    let client_dir = repo_root.join("moonlight-qt");
    let proto_dir = repo_root.join("moonlight-common-c");

    if !no_fetch {
        let host_fetch = async {
            if include_hosts {
                run_git_capture(&sunshine_dir, &["fetch", "origin", "main", "--quiet"]).await
            } else {
                Ok(String::new())
            }
        };
        let client_fetch = async {
            if include_client {
                run_git_capture(&client_dir, &["fetch", "origin", "main", "--quiet"]).await
            } else {
                Ok(String::new())
            }
        };
        let proto_fetch = async {
            if include_client {
                let _ = run_git_capture(&proto_dir, &["fetch", "origin", "main", "--quiet"]).await;
            }
        };
        let (r1, r2, ()) = tokio::join!(host_fetch, client_fetch, proto_fetch);
        r1?;
        r2?;
    }

    let (sunshine_commit, sunshine_short, sunshine_version, sunshine_subject, sunshine_pr_head) =
        if include_hosts {
            let commit = validate_git_commit_hex(
                &run_git_capture(&sunshine_dir, &["rev-parse", "origin/main"]).await?,
            )
            .map_err(|e| format!("sunshine origin/main: {e}"))?;
            let short = commit[..8.min(commit.len())].to_string();
            let version = resolve_sunshine_target_version(&sunshine_dir).await?;
            let subject =
                run_git_capture(&sunshine_dir, &["log", "-1", "--format=%s", "origin/main"])
                    .await
                    .unwrap_or_default();
            let pr_head =
                run_git_capture(&sunshine_dir, &["rev-parse", "--short=8", "origin/main^2"])
                    .await
                    .ok()
                    .and_then(|s| validate_git_commit_hex(&s).ok());
            (commit, short, version, subject, pr_head)
        } else {
            (
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                None,
            )
        };

    let (client_commit, client_short, client_version, protocol_commit) = if include_client {
        let commit = validate_git_commit_hex(
            &run_git_capture(&client_dir, &["rev-parse", "origin/main"]).await?,
        )
        .map_err(|e| format!("moonlight-qt origin/main: {e}"))?;
        let short = commit[..8.min(commit.len())].to_string();
        let version = run_git_capture(&client_dir, &["show", "origin/main:app/version.txt"])
            .await
            .ok()
            .and_then(|v| validate_version_token(&v))
            .unwrap_or_default();
        let ls_tree = run_git_capture(
            &client_dir,
            &[
                "ls-tree",
                "origin/main",
                "moonlight-common-c/moonlight-common-c",
            ],
        )
        .await
        .unwrap_or_default();
        let proto = ls_tree
            .split_whitespace()
            .nth(2)
            .and_then(|s| validate_git_commit_hex(s).ok())
            .unwrap_or_default();
        (commit, short, version, proto)
    } else {
        (String::new(), String::new(), String::new(), String::new())
    };

    Ok(GitTargetState {
        sunshine_commit,
        sunshine_short,
        sunshine_version,
        sunshine_subject,
        sunshine_pr_head,
        client_commit,
        client_short,
        client_version,
        protocol_commit,
    })
}

async fn prepare_clean_detached_worktree(
    main_repo: &Path,
    wt_dir: &Path,
    commit: &str,
    submodules: &[(&str, PathBuf)],
) -> Result<(), String> {
    let clean_commit = validate_git_commit_hex(commit).map_err(|e| e.to_string())?;
    let _ = run_git_capture(main_repo, &["worktree", "prune"]).await;
    if let Ok(meta) = fs::symlink_metadata(wt_dir) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing symlinked worktree dir {}",
                wt_dir.display()
            ));
        }
        if !wt_dir.join(".git").exists() {
            fs::remove_dir_all(wt_dir)
                .map_err(|e| format!("remove incomplete worktree {}: {e}", wt_dir.display()))?;
        }
    }
    if !wt_dir.exists() {
        if let Some(parent) = wt_dir.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        let wt_str = wt_dir.to_str().ok_or("non-utf8 worktree path")?;
        run_git_capture(
            main_repo,
            &["worktree", "add", "--detach", wt_str, &clean_commit],
        )
        .await?;
    } else {
        run_git_capture(wt_dir, &["checkout", "--detach", "--force", &clean_commit]).await?;
        run_git_capture(wt_dir, &["clean", "-ffdx", "-e", "node_modules"]).await?;
    }

    for (sub_path, ref_dir) in submodules {
        // Skip submodules that have migrated to CPM on the checked-out commit.
        let stage = run_git_capture(wt_dir, &["ls-files", "--stage", "--", sub_path])
            .await
            .unwrap_or_default();
        if !stage.lines().any(|line| line.starts_with("160000 ")) {
            continue;
        }
        let mut args = vec![
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "update",
            "--init",
            "--force",
        ];
        let ref_str;
        if ref_dir.exists() {
            ref_str = ref_dir.to_string_lossy().to_string();
            args.push("--reference");
            args.push(&ref_str);
        }
        args.push(sub_path);
        let res = run_git_capture(wt_dir, &args).await;
        if res.is_err() {
            run_git_capture(
                wt_dir,
                &[
                    "-c",
                    "protocol.file.allow=always",
                    "submodule",
                    "update",
                    "--init",
                    "--force",
                    sub_path,
                ],
            )
            .await?;
        }
    }

    // Ensure nested submodules (e.g. moonlight-common-c/{enet,nanors}) are initialized cleanly too.
    for nested_rel in [
        "third-party/moonlight-common-c",
        "moonlight-common-c/moonlight-common-c",
    ] {
        // Skip nested submodules that have migrated to CPM on the checked-out commit.
        let stage = run_git_capture(wt_dir, &["ls-files", "--stage", "--", nested_rel])
            .await
            .unwrap_or_default();
        if !stage.lines().any(|line| line.starts_with("160000 ")) {
            continue;
        }
        let nested_wt = wt_dir.join(nested_rel);
        if nested_wt.join(".git").exists() {
            let nested_base = main_repo.join(nested_rel);
            for sub in ["enet", "nanors"] {
                let ref_nested = nested_base.join(sub);
                let res = if ref_nested.exists() {
                    let ref_s = ref_nested.to_string_lossy().to_string();
                    run_git_capture(
                        &nested_wt,
                        &[
                            "-c",
                            "protocol.file.allow=always",
                            "submodule",
                            "update",
                            "--init",
                            "--force",
                            "--recursive",
                            "--reference",
                            &ref_s,
                            sub,
                        ],
                    )
                    .await
                } else {
                    Err("no local nested reference".into())
                };
                if res.is_err() {
                    run_git_capture(
                        &nested_wt,
                        &[
                            "-c",
                            "protocol.file.allow=always",
                            "submodule",
                            "update",
                            "--init",
                            "--force",
                            "--recursive",
                            sub,
                        ],
                    )
                    .await?;
                }
            }
            let _ = run_git_capture(&nested_wt, &["clean", "-ffdx"]).await;
        }
    }

    run_git_capture(
        wt_dir,
        &[
            "submodule",
            "foreach",
            "--recursive",
            "git reset --hard && git clean -ffdx",
        ],
    )
    .await?;

    let status = run_git_capture(wt_dir, &["status", "--porcelain"]).await?;
    if !status.trim().is_empty() {
        return Err(format!(
            "Release worktree {} is not clean after checkout:\n{}",
            wt_dir.display(),
            status
        ));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct ClientBuildJson {
    #[serde(default)]
    client_commit: String,
    #[serde(default)]
    client_dirty: bool,
    #[serde(default)]
    protocol_commit: String,
    #[serde(default)]
    client_version: String,
}

pub fn find_installed_macos_client_app(
    scope: InstallScope,
    explicit: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    let home = user_home().ok();
    let user_app = home
        .as_ref()
        .map(|h| h.join("Applications/Moonlight Secure Desktop.app"));
    let sys_app = PathBuf::from("/Applications/Moonlight Secure Desktop.app");
    match scope {
        InstallScope::User => user_app
            .filter(|p| p.is_dir())
            .or_else(|| sys_app.is_dir().then_some(sys_app)),
        InstallScope::System => sys_app
            .is_dir()
            .then_some(sys_app)
            .or_else(|| user_app.filter(|p| p.is_dir())),
    }
}

fn read_macos_bundle_short_version(app_path: &Path) -> Option<String> {
    let info_plist = app_path.join("Contents/Info.plist");
    let info_str = info_plist.to_str()?;
    let (ok, out, _) = run_cmd_timeout(
        "/usr/bin/plutil",
        &[
            "-extract",
            "CFBundleShortVersionString",
            "raw",
            "-o",
            "-",
            "--",
            info_str,
        ],
        Duration::from_secs(5),
    )?;
    if !ok {
        return None;
    }
    validate_version_token(&out)
}

pub fn read_installed_client_status(
    scope: InstallScope,
    explicit: Option<&Path>,
    target_client_commit: Option<&str>,
    target_client_version: Option<&str>,
    target_protocol_commit: Option<&str>,
) -> FleetClientStatus {
    read_installed_client_status_with_repos(
        scope,
        explicit,
        target_client_commit,
        target_client_version,
        target_protocol_commit,
        None,
        None,
    )
}

pub fn read_installed_client_status_with_repos(
    scope: InstallScope,
    explicit: Option<&Path>,
    target_client_commit: Option<&str>,
    target_client_version: Option<&str>,
    target_protocol_commit: Option<&str>,
    client_repo_dir: Option<&Path>,
    proto_repo_dir: Option<&Path>,
) -> FleetClientStatus {
    let clean_target_version = target_client_version
        .and_then(normalize_version_str)
        .and_then(validate_version_token);
    let app = find_installed_macos_client_app(scope, explicit);
    let Some(app_path) = app else {
        return FleetClientStatus {
            installed_path: None,
            current_commit: None,
            current_version: None,
            current_protocol_commit: None,
            client_dirty: false,
            target_commit: target_client_commit.map(ToString::to_string),
            target_version: clean_target_version,
            target_protocol_commit: target_protocol_commit.map(ToString::to_string),
            commit_relation: target_client_commit.map(|_| CommitRelation::Unknown),
            protocol_commit_relation: target_protocol_commit.map(|_| CommitRelation::Unknown),
            update_available: target_client_commit.is_some(),
            error: Some(
                "Moonlight Secure Desktop.app not found in ~/Applications or /Applications".into(),
            ),
        };
    };

    let build_json = app_path.join("Contents/Resources/sds-build.json");
    let (cur_commit, cur_proto, cur_build_ver, dirty, err) = match fs::read(&build_json) {
        Ok(bytes) => match serde_json::from_slice::<ClientBuildJson>(&bytes) {
            Ok(parsed) => (
                validate_git_commit_hex(&parsed.client_commit).ok(),
                validate_git_commit_hex(&parsed.protocol_commit).ok(),
                normalize_version_str(&parsed.client_version).and_then(validate_version_token),
                parsed.client_dirty,
                None,
            ),
            Err(e) => (
                None,
                None,
                None,
                false,
                Some(format!("parse sds-build.json: {e}")),
            ),
        },
        Err(e) => (
            None,
            None,
            None,
            false,
            Some(format!("read {}: {e}", build_json.display())),
        ),
    };

    let cur_version = read_macos_bundle_short_version(&app_path).or(cur_build_ver);

    let commit_relation = target_client_commit
        .map(|tc| classify_commit_relation_sync(client_repo_dir, cur_commit.as_deref(), Some(tc)));
    let protocol_commit_relation = target_protocol_commit
        .map(|tp| classify_commit_relation_sync(proto_repo_dir, cur_proto.as_deref(), Some(tp)));
    let update_available = evaluate_client_update_available(
        target_client_commit,
        clean_target_version.as_deref(),
        cur_commit.as_deref(),
        cur_version.as_deref(),
        target_protocol_commit,
        cur_proto.as_deref(),
        dirty,
        commit_relation.unwrap_or(CommitRelation::Unknown),
        protocol_commit_relation.unwrap_or(CommitRelation::Unknown),
    );

    FleetClientStatus {
        installed_path: Some(app_path.display().to_string()),
        current_commit: cur_commit,
        current_version: cur_version,
        current_protocol_commit: cur_proto,
        client_dirty: dirty,
        target_commit: target_client_commit.map(ToString::to_string),
        target_version: clean_target_version,
        target_protocol_commit: target_protocol_commit.map(ToString::to_string),
        commit_relation,
        protocol_commit_relation,
        update_available,
        error: err,
    }
}

fn extract_scp_target(spec: &str) -> Option<String> {
    if spec.starts_with('/') || spec.starts_with('.') || spec.starts_with('~') {
        return None;
    }
    if let Some((user, rest)) = spec.split_once("@[") {
        if let Some((host, _)) = rest.split_once("]:") {
            return Some(format!("{user}@{host}"));
        }
    }
    if let Some(rest) = spec.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once("]:") {
            return Some(host.to_string());
        }
    }
    if let Some((prefix, _)) = spec.split_once(':') {
        if prefix.len() > 1 && !prefix.contains('/') && !prefix.contains('\\') {
            return Some(prefix.to_string());
        }
    }
    None
}

async fn run_ssh_capture(
    ssh_target: &str,
    strict_host_key: bool,
    remote_cmd: &str,
    timeout: Duration,
) -> Result<(bool, String, String), String> {
    let target = validate_ssh_target(ssh_target).map_err(|e| e.to_string())?;
    verify_ssh_target_is_lan(&target).await?;
    let mut args = fleet_ssh_args(strict_host_key);
    args.push("--".into());
    args.push(target);
    args.push(remote_cmd.to_string());

    let mut cmd = Command::new(ssh_binary());
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    configure_cmd_env(&mut cmd);
    configure_process_group(&mut cmd);

    let child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning ssh: {e}"))?;
    let mut pg_guard = ProcessGroupGuard::new(child.id());
    let out = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| format!("SSH command timed out on {ssh_target}"))?
        .map_err(|e| format!("failed waiting on ssh: {e}"))?;
    pg_guard.disarm();
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).trim().to_string(),
    ))
}

async fn run_ssh_stream_lines(
    ssh_target: &str,
    strict_host_key: bool,
    remote_cmd: &str,
    timeout: Duration,
    mut on_line: impl FnMut(&str),
) -> Result<(bool, String, String), String> {
    let target = validate_ssh_target(ssh_target).map_err(|e| e.to_string())?;
    verify_ssh_target_is_lan(&target).await?;
    let mut args = fleet_ssh_args(strict_host_key);
    args.push("--".into());
    args.push(target);
    args.push(remote_cmd.to_string());

    let mut cmd = Command::new(ssh_binary());
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    configure_cmd_env(&mut cmd);
    configure_process_group(&mut cmd);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning ssh: {e}"))?;
    let mut pg_guard = ProcessGroupGuard::new(child.id());
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let err_task = tokio::spawn(async move {
        let mut collected = Vec::new();
        if let Some(err) = stderr {
            let mut lines = BufReader::new(err).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if collected.len() >= 30 {
                    collected.remove(0);
                }
                collected.push(line);
            }
        }
        collected.join(" | ")
    });

    let read_fut = async {
        let mut all_out = String::new();
        if let Some(out) = stdout {
            let mut lines = BufReader::new(out).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                on_line(&line);
                all_out.push_str(&line);
                all_out.push('\n');
            }
        }
        let status = child.wait().await.map_err(|e| format!("wait ssh: {e}"))?;
        let err_str = err_task.await.unwrap_or_default();
        Ok::<(bool, String, String), String>((status.success(), all_out, err_str))
    };

    match tokio::time::timeout(timeout, read_fut).await {
        Ok(res) => {
            pg_guard.disarm();
            res
        }
        Err(_) => Err(format!("SSH command timed out on {ssh_target}")),
    }
}

async fn run_scp_cmd(
    strict_host_key: bool,
    src: &str,
    dst: &str,
    timeout: Duration,
) -> Result<(), String> {
    if let Some(t) = extract_scp_target(src) {
        verify_ssh_target_is_lan(&t).await?;
    }
    if let Some(t) = extract_scp_target(dst) {
        verify_ssh_target_is_lan(&t).await?;
    }
    let mut args = fleet_ssh_args(strict_host_key);
    args.push("-q".into());
    args.push("--".into());
    args.push(src.to_string());
    args.push(dst.to_string());

    let mut cmd = Command::new(scp_binary());
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    configure_cmd_env(&mut cmd);
    configure_process_group(&mut cmd);

    let child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning scp: {e}"))?;
    let mut pg_guard = ProcessGroupGuard::new(child.id());
    let out = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| format!("scp {src} -> {dst} timed out"))?
        .map_err(|e| format!("failed waiting on scp: {e}"))?;
    pg_guard.disarm();
    if !out.status.success() {
        return Err(format!(
            "scp failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn build_host_inspect_script(
    explicit_install_dir: Option<&str>,
    explicit_service: Option<&str>,
) -> String {
    let dir_val = explicit_install_dir
        .and_then(|d| validate_safe_host_install_dir(d).ok())
        .unwrap_or_default();
    let svc_val = explicit_service
        .and_then(|s| validate_systemd_unit_name(s).ok())
        .unwrap_or_default();
    let dir_q = shell_single_quote(&dir_val);
    let svc_q = shell_single_quote(&svc_val);
    format!(
        "bash -c {}",
        shell_single_quote(&format!(
            r#"set -euo pipefail
export XDG_RUNTIME_DIR="${{XDG_RUNTIME_DIR:-/run/user/$(id -u)}}"
export DBUS_SESSION_BUS_ADDRESS="${{DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}}"
svc={svc_q}
dir={dir_q}
if [ -z "$svc" ]; then
  svc=$(systemctl --user list-units --type=service --state=active --plain --no-legend '*sunshine*.service' 2>/dev/null | awk 'NR==1{{print $1}}' || true)
fi
if [ -z "$svc" ]; then
  svc=$(systemctl --user list-units --type=service --all --plain --no-legend '*sunshine*.service' 2>/dev/null | awk 'NR==1{{print $1}}' || true)
fi
if [ -z "$svc" ]; then
  svc=$(systemctl --user list-unit-files --type=service --plain --no-legend '*sunshine*.service' 2>/dev/null | awk 'NR==1{{print $1}}' || true)
fi
exec_line=""
if [ -n "$svc" ]; then
  exec_line=$(systemctl --user show -p ExecStart --value -- "$svc" 2>/dev/null || true)
fi
if [ -z "$dir" ] && [ -n "$exec_line" ]; then
  bin=$(printf '%s' "$exec_line" | sed -n 's/.*path=\([^ ;]*\).*/\1/p' | head -n 1)
  if [ -n "$bin" ]; then
    cand_dir=$(dirname "$bin")
    if [ "$(basename "$bin")" = "sunshine" ] || [ -x "$cand_dir/sunshine" ]; then
      dir="$cand_dir"
    fi
  fi
fi
if [ -n "$dir" ] && [ ! -d "$dir" ]; then
  dir=""
fi
if [ -z "$dir" ]; then
  for cand in /opt/secure-desktop-stream-*; do
    if [ -x "$cand/sunshine" ]; then dir="$cand"; break; fi
  done
fi
cert_path=""
if [ -n "$svc" ]; then
  conf=$(printf '%s\n' "$exec_line" | tr ' ' '\n' | sed -n 's/^argv\[\]=//p; /\.conf$/p' | grep -E '\.conf$' | tail -n 1 || true)
  if [ -n "$conf" ] && [ -f "$conf" ] && [ ! -L "$conf" ]; then
    cert_line=$(grep -E '^[[:space:]]*cert[[:space:]]*=' "$conf" 2>/dev/null | tail -n 1 || true)
    if [ -n "$cert_line" ]; then
      c=${{cert_line#*=}}
      c=$(printf '%s' "$c" | tr -d '\r' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
      case "$c" in "~/"*) c="$HOME${{c#?}}" ;; esac
      case "$c" in
        ""|*..*) ;;
        *.pem)
          c_base=$(basename "$c")
          case "$c_base" in
            *key*.pem|*cakey.pem) ;;
            *) if [ -f "$c" ]; then cert_path="$c"; fi ;;
          esac
          ;;
      esac
    fi
    if [ -z "$cert_path" ]; then
      conf_dir=$(dirname "$conf")
      for cand_cert in "$conf_dir/config/sunshine/credentials/cacert.pem" "$conf_dir/server.pem"; do
        if [ -f "$cand_cert" ]; then cert_path="$cand_cert"; break; fi
      done
    fi
  fi
  if [ -z "$cert_path" ]; then
    env_line=$(systemctl --user show -p Environment --value -- "$svc" 2>/dev/null || true)
    xdg_cfg=$(printf '%s\n' "$env_line" | tr ' ' '\n' | sed -n 's/^XDG_CONFIG_HOME=//p' | head -n 1 || true)
    if [ -n "$xdg_cfg" ] && [ -f "$xdg_cfg/sunshine/credentials/cacert.pem" ]; then
      cert_path="$xdg_cfg/sunshine/credentials/cacert.pem"
    fi
  fi
fi
active=0
if [ -n "$svc" ] && systemctl --user is-active --quiet -- "$svc" 2>/dev/null; then
  active=1
fi
bin_sha=""
if [ -n "$dir" ] && [ -f "$dir/sunshine" ] && [ ! -L "$dir/sunshine" ]; then
  bin_sha=$(sha256sum "$dir/sunshine" 2>/dev/null | awk '{{print $1}}' || true)
fi
attested_only=0
if [ -n "$dir" ] && {{ [ -e "$dir/{ATTESTED_ONLY_MARKER}" ] || [ -L "$dir/{ATTESTED_ONLY_MARKER}" ]; }}; then
  attested_only=1
fi
printf 'SERVICE=%s\nDIR=%s\nACTIVE=%s\nBIN_SHA=%s\nCERT_PATH=%s\nATTESTED_ONLY=%s\n' "$svc" "$dir" "$active" "$bin_sha" "$cert_path" "$attested_only"
if [ -n "$dir" ] && [ -f "$dir/BUILD-INFO.txt" ] && [ ! -L "$dir/BUILD-INFO.txt" ]; then
  echo '---BUILD-INFO---'
  head -n 30 "$dir/BUILD-INFO.txt" 2>/dev/null || true
fi"#
        ))
    )
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ParsedHostInspect {
    pub service_name: Option<String>,
    pub install_dir: Option<String>,
    pub service_active: bool,
    pub binary_sha256: Option<String>,
    pub cert_path: Option<String>,
    pub attested_only: bool,
    pub commit: Option<String>,
    pub version: Option<String>,
}

/// Parses output from `build_host_inspect_script` cleanly.
pub fn parse_host_inspect_output(raw: &str) -> ParsedHostInspect {
    let mut res = ParsedHostInspect::default();
    let mut in_build_info = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed == "---BUILD-INFO---" {
            in_build_info = true;
            continue;
        }
        if !in_build_info {
            if let Some(v) = trimmed.strip_prefix("SERVICE=") {
                if let Ok(svc) = validate_systemd_unit_name(v) {
                    res.service_name = Some(svc);
                }
            } else if let Some(v) = trimmed.strip_prefix("DIR=") {
                if let Ok(d) = validate_safe_host_install_dir(v) {
                    res.install_dir = Some(d);
                }
            } else if let Some(v) = trimmed.strip_prefix("ACTIVE=") {
                res.service_active = v == "1";
            } else if let Some(v) = trimmed.strip_prefix("BIN_SHA=") {
                if let Ok(s) = validate_sha256_hex(v) {
                    res.binary_sha256 = Some(s);
                }
            } else if let Some(v) = trimmed.strip_prefix("CERT_PATH=") {
                if let Ok(p) = is_safe_remote_cert_path(v) {
                    res.cert_path = Some(p);
                }
            } else if let Some(v) = trimmed.strip_prefix("ATTESTED_ONLY=") {
                res.attested_only = v == "1";
            }
        } else if let Some(c) = trimmed.strip_prefix("commit=") {
            if res.commit.is_none() {
                if let Ok(hc) = validate_git_commit_hex(c) {
                    res.commit = Some(hc);
                }
            }
        } else if let Some(ver) = trimmed.strip_prefix("build_version=") {
            if res.version.is_none() {
                if let Ok(bv) = validate_build_version(ver) {
                    res.version = Some(bv);
                }
            }
        }
    }
    res
}

fn derived_sunshine_ports(https_port: u16) -> (u16, u16, u16) {
    (
        https_port.saturating_add(5),
        https_port.saturating_add(6),
        https_port.saturating_add(26),
    )
}

fn evaluate_probe_for_inspect(
    rep: &HostProbeReport,
    expected_pin: Option<&str>,
) -> (bool, Option<String>, Option<String>) {
    let expected = expected_pin.map(ToString::to_string);
    if rep.public_ip_warning {
        return (
            false,
            expected,
            Some("Refusing non-LAN / public IP resolved during host probe".into()),
        );
    }
    let live_norm = rep
        .cert_sha256_hex
        .as_deref()
        .and_then(|s| validate_sha256_hex(s).ok());
    let Some(ref live) = live_norm else {
        return (
            false,
            expected,
            Some("Sunshine service is not reachable on HTTPS".into()),
        );
    };
    let cert_matches_prior = match expected_pin {
        Some(prev) => constant_time_hex_eq(prev, live),
        None => true,
    };
    if !cert_matches_prior {
        return (
            false,
            expected,
            Some("Live TLS certificate fingerprint does not match pinned certificate".into()),
        );
    }
    let ok = rep.verdict == HostProbeVerdict::ReadyHardened
        && rep.pq_tls13_ok
        && rep.ssh_fingerprint_status == SshFingerprintStatus::Matched;
    let perr = (!ok).then(|| {
        format!(
            "PQ TLS probe not ReadyHardened (verdict={:?}, pq={}, ssh_fp={:?})",
            rep.verdict, rep.pq_tls13_ok, rep.ssh_fingerprint_status
        )
    });
    let pinned = expected.or_else(|| {
        (rep.ssh_fingerprint_status == SshFingerprintStatus::Matched).then(|| live.clone())
    });
    (ok, pinned, perr)
}

pub(crate) async fn inspect_single_host(
    spec: FleetHostSpec,
    target_commit: Option<String>,
    target_version: Option<String>,
    strict_ssh_host_key: bool,
    sunshine_repo_dir: Option<PathBuf>,
) -> FleetHostStatus {
    let https_port = spec.https_port.unwrap_or(47984);
    let hint_commit = spec
        .current_commit_hint
        .as_deref()
        .and_then(|c| validate_git_commit_hex(c).ok());
    let hint_version = spec.current_version_hint.clone();

    if let Err(e) = verify_host_resolves_lan(&spec.host_ip, https_port).await {
        return FleetHostStatus {
            uuid: spec.uuid,
            name: spec.name,
            host_ip: spec.host_ip,
            ssh_target: spec.ssh_target,
            https_port: spec.https_port,
            host_os: spec.host_os,
            install_dir: spec.install_dir,
            service_name: spec.service_name,
            cert_path: None,
            reachable: false,
            service_active: false,
            pq_tls_ok: false,
            pinned_cert_sha256: spec.pinned_cert_sha256,
            current_commit: hint_commit,
            current_version: hint_version,
            current_binary_sha256: None,
            target_commit,
            commit_relation: None,
            update_available: false,
            attested_only: false,
            error: Some(e),
        };
    }

    if is_non_linux_host_os(spec.host_os.as_deref()) {
        let relation = match target_commit.as_deref() {
            Some(tc) => Some(
                classify_commit_relation_async(
                    sunshine_repo_dir.as_deref(),
                    hint_commit.as_deref(),
                    Some(tc),
                )
                .await,
            ),
            None => None,
        };
        let update_available = evaluate_host_update_available(
            target_commit.as_deref(),
            target_version.as_deref(),
            hint_commit.as_deref(),
            hint_version.as_deref(),
            relation.unwrap_or(CommitRelation::Unknown),
        );
        return FleetHostStatus {
            uuid: spec.uuid,
            name: spec.name,
            host_ip: spec.host_ip,
            ssh_target: spec.ssh_target,
            https_port: spec.https_port,
            host_os: spec.host_os,
            install_dir: spec.install_dir,
            service_name: spec.service_name,
            cert_path: None,
            reachable: false,
            service_active: false,
            pq_tls_ok: false,
            pinned_cert_sha256: spec.pinned_cert_sha256,
            current_commit: hint_commit,
            current_version: hint_version,
            current_binary_sha256: None,
            target_commit,
            commit_relation: relation,
            update_available,
            attested_only: false,
            error: None,
        };
    }

    let Some(ref ssh_target) = spec.ssh_target else {
        let relation = match target_commit.as_deref() {
            Some(tc) => Some(
                classify_commit_relation_async(
                    sunshine_repo_dir.as_deref(),
                    hint_commit.as_deref(),
                    Some(tc),
                )
                .await,
            ),
            None => None,
        };
        let update_available = evaluate_host_update_available(
            target_commit.as_deref(),
            target_version.as_deref(),
            hint_commit.as_deref(),
            hint_version.as_deref(),
            relation.unwrap_or(CommitRelation::Unknown),
        );
        return FleetHostStatus {
            uuid: spec.uuid,
            name: spec.name,
            host_ip: spec.host_ip,
            ssh_target: None,
            https_port: spec.https_port,
            host_os: spec.host_os,
            install_dir: spec.install_dir,
            service_name: spec.service_name,
            cert_path: None,
            reachable: false,
            service_active: false,
            pq_tls_ok: false,
            pinned_cert_sha256: spec.pinned_cert_sha256,
            current_commit: hint_commit,
            current_version: hint_version,
            current_binary_sha256: None,
            target_commit,
            commit_relation: relation,
            update_available,
            attested_only: false,
            error: Some("No SSH target configured or matched in ~/.ssh/config".into()),
        };
    };

    let inspect_cmd =
        build_host_inspect_script(spec.install_dir.as_deref(), spec.service_name.as_deref());

    let ssh_res = run_ssh_capture(
        ssh_target,
        strict_ssh_host_key,
        &inspect_cmd,
        Duration::from_secs(12),
    )
    .await;

    let (reachable, parsed, ssh_err) = match ssh_res {
        Ok((true, stdout, _)) => (true, parse_host_inspect_output(&stdout), None),
        Ok((false, _, stderr)) => (
            false,
            ParsedHostInspect::default(),
            Some(if stderr.is_empty() {
                "SSH inspection failed".into()
            } else {
                stderr
            }),
        ),
        Err(e) => (false, ParsedHostInspect::default(), Some(e)),
    };

    let (http_port, webui_port, rtsp_port) = derived_sunshine_ports(https_port);
    let probe_req = HostProbeRequest {
        host: spec.host_ip.clone(),
        https_port,
        http_port,
        webui_port,
        rtsp_port,
        ssh_target: reachable.then(|| ssh_target.clone()),
        require_pq_ssh: true,
        strict_ssh_host_key,
        ssh_cert_path: parsed.cert_path.clone(),
    };
    let probe_res = probe_host(&probe_req).await;

    let expected_pin = spec
        .pinned_cert_sha256
        .as_deref()
        .and_then(|s| validate_sha256_hex(s).ok());
    let (pq_tls_ok, live_cert_sha, probe_err) = match probe_res {
        Ok(rep) => evaluate_probe_for_inspect(&rep, expected_pin.as_deref()),
        Err(e) => (
            false,
            expected_pin,
            Some(format!("PQ TLS probe failed: {e}")),
        ),
    };

    let combined_err = match (ssh_err, probe_err) {
        (Some(se), Some(pe)) => Some(format!("{se}; {pe}")),
        (Some(se), None) => Some(se),
        (None, Some(pe)) => Some(pe),
        (None, None) => None,
    };

    let cur_commit = parsed.commit.or(hint_commit);
    let cur_version = parsed.version.or(hint_version);
    let commit_relation = match target_commit.as_deref() {
        Some(tc) => Some(
            classify_commit_relation_async(
                sunshine_repo_dir.as_deref(),
                cur_commit.as_deref(),
                Some(tc),
            )
            .await,
        ),
        None => None,
    };
    let update_available = evaluate_host_update_available(
        target_commit.as_deref(),
        target_version.as_deref(),
        cur_commit.as_deref(),
        cur_version.as_deref(),
        commit_relation.unwrap_or(CommitRelation::Unknown),
    );

    FleetHostStatus {
        uuid: spec.uuid,
        name: spec.name,
        host_ip: spec.host_ip,
        ssh_target: Some(ssh_target.clone()),
        https_port: spec.https_port,
        host_os: spec.host_os,
        install_dir: parsed.install_dir.or(spec.install_dir),
        service_name: parsed.service_name.or(spec.service_name),
        cert_path: parsed.cert_path,
        reachable,
        service_active: parsed.service_active,
        pq_tls_ok,
        pinned_cert_sha256: live_cert_sha,
        current_commit: cur_commit,
        current_version: cur_version,
        current_binary_sha256: parsed.binary_sha256,
        target_commit,
        commit_relation,
        update_available,
        attested_only: parsed.attested_only,
        error: combined_err,
    }
}

fn commits_match(a: &str, b: &str) -> bool {
    let Ok(al) = validate_git_commit_hex(a) else {
        return false;
    };
    let Ok(bl) = validate_git_commit_hex(b) else {
        return false;
    };
    if al.len() == bl.len() {
        constant_time_hex_eq(&al, &bl)
    } else {
        let min_len = al.len().min(bl.len());
        constant_time_hex_eq(&al[..min_len], &bl[..min_len])
    }
}

/// Inspects `origin/main`, all target hosts over PQ-SSH + PQ-TLS, and the local Mac client.
pub async fn collect_fleet_status(
    explicit_repo_root: Option<&Path>,
    passed_hosts: &[FleetHostSpec],
    explicit_build_ssh: Option<&str>,
    no_fetch: bool,
    strict_ssh_host_key: bool,
    client_scope: InstallScope,
    dest_app: Option<&Path>,
) -> FleetStatusReport {
    let ssh_entries = load_ssh_config_entries();
    let saved = load_fleet_hosts_file();
    let hosts_in = resolve_default_fleet_hosts(passed_hosts, &ssh_entries, &saved);
    let build_ssh_res = resolve_build_host_ssh(explicit_build_ssh, &hosts_in, &ssh_entries, &saved);

    let mut errors = Vec::new();
    let build_host_ssh = match build_ssh_res {
        Ok(b) => b,
        Err(e) => {
            errors.push(e);
            None
        }
    };
    let repo_root = resolve_sds_workspace_root(explicit_repo_root);
    let git_targets = match repo_root {
        Some(ref root) => match resolve_git_targets(root, no_fetch, true, true).await {
            Ok(t) => Some(t),
            Err(e) => {
                errors.push(e);
                None
            }
        },
        None => {
            errors.push("Could not locate secure-desktop-stream repository root".into());
            None
        }
    };

    let target_sunshine_commit = git_targets.as_ref().map(|g| g.sunshine_commit.clone());
    let target_sunshine_version = git_targets
        .as_ref()
        .and_then(|g| (!g.sunshine_version.is_empty()).then(|| g.sunshine_version.clone()));
    let target_client_commit = git_targets.as_ref().map(|g| g.client_commit.clone());
    let target_protocol_commit = git_targets
        .as_ref()
        .and_then(|g| (!g.protocol_commit.is_empty()).then(|| g.protocol_commit.clone()));

    let sunshine_repo_dir = repo_root.as_ref().map(|r| r.join("sunshine"));
    let client_repo_dir = repo_root.as_ref().map(|r| r.join("moonlight-qt"));
    let proto_repo_dir = repo_root.as_ref().map(|r| r.join("moonlight-common-c"));

    let mut join_set = JoinSet::new();
    for (idx, spec) in hosts_in.into_iter().enumerate() {
        let tc = target_sunshine_commit.clone();
        let tv = target_sunshine_version.clone();
        let srepo = sunshine_repo_dir.clone();
        join_set.spawn(async move {
            (
                idx,
                inspect_single_host(spec, tc, tv, strict_ssh_host_key, srepo).await,
            )
        });
    }

    let mut indexed_results = Vec::new();
    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(pair) => indexed_results.push(pair),
            Err(e) => errors.push(format!("Host inspection task panicked: {e}")),
        }
    }
    indexed_results.sort_by_key(|(idx, _)| *idx);
    let hosts: Vec<FleetHostStatus> = indexed_results.into_iter().map(|(_, s)| s).collect();

    let target_client_version = git_targets
        .as_ref()
        .and_then(|g| (!g.client_version.is_empty()).then(|| g.client_version.clone()));
    let client = read_installed_client_status_with_repos(
        client_scope,
        dest_app,
        target_client_commit.as_deref(),
        target_client_version.as_deref(),
        target_protocol_commit.as_deref(),
        client_repo_dir.as_deref(),
        proto_repo_dir.as_deref(),
    );

    FleetStatusReport {
        repo_root: repo_root.map(|p| p.display().to_string()),
        build_host_ssh,
        target_sunshine_commit,
        target_sunshine_short: git_targets.as_ref().map(|g| g.sunshine_short.clone()),
        target_sunshine_version: git_targets.as_ref().map(|g| g.sunshine_version.clone()),
        target_sunshine_subject: git_targets.as_ref().map(|g| g.sunshine_subject.clone()),
        target_client_commit,
        target_client_short: git_targets.as_ref().map(|g| g.client_short.clone()),
        target_client_version,
        target_protocol_commit,
        hosts,
        client,
        errors,
    }
}

/// Where a host release was built. Written next to the installed binary.
#[derive(Debug, Clone)]
pub(crate) enum ReleaseOrigin {
    /// Fleet Update build on this SSH build host.
    BuildHost(String),
    /// Signed build of this commit of the umbrella repository on a GitHub-hosted runner.
    Attested { commit: String, run_url: String },
}

#[derive(Debug, Clone)]
pub(crate) struct BuiltHostRelease {
    pub(crate) manifest: HostReleaseManifest,
    pub(crate) manifest_json: Vec<u8>,
    pub(crate) manifest_sig: Vec<u8>,
    pub(crate) signer_pubkey_bytes: Vec<u8>,
    pub(crate) origin: ReleaseOrigin,
    pub(crate) local_archive_path: Option<PathBuf>,
    pub(crate) remote_release_dir_rel: String,
    pub(crate) remote_archive_rel: String,
}

pub(crate) fn emit_event(
    tx: &Option<mpsc::UnboundedSender<FleetEvent>>,
    phase: &str,
    target: &str,
    status: &str,
    progress_pct: u8,
    message: impl Into<String>,
    host_result: Option<FleetHostUpdateResult>,
) {
    if let Some(ref sender) = tx {
        let _ = sender.send(FleetEvent {
            timestamp_unix: now_unix(),
            phase: phase.to_string(),
            target: target.to_string(),
            status: status.to_string(),
            progress_pct,
            message: message.into(),
            host_result,
        });
    }
}

fn format_do_not_overwrite_md(
    manifest: &HostReleaseManifest,
    old_hash_note: &str,
    origin: &ReleaseOrigin,
) -> String {
    let short8 = &manifest.commit[..8.min(manifest.commit.len())];
    let pr_desc = manifest
        .pr_head
        .as_deref()
        .map(|p| format!("PR/merge head {p}"))
        .unwrap_or_else(|| "reviewed main".to_string());
    let key_prefix = &manifest.signer_pubkey_hex[..16.min(manifest.signer_pubkey_hex.len())];
    let (built_on, ship_new) = match origin {
        ReleaseOrigin::BuildHost(ssh) => (
            format!(
                "Built on `{ssh}` in `~/build/sds/src/sunshine-main` (container `sds-sunshine-deps:26.04`);\n  release copy in `~/build/sds/release-{short8}`"
            ),
            "build from that\ncommit, and record the new hash here (or use Moonlight Fleet Update)".to_string(),
        ),
        ReleaseOrigin::Attested { commit, run_url } => (
            format!(
                "Built and signed by GitHub Actions from dst0/secure-desktop-stream `{commit}`\n  ({run_url}); archive sha256 `{}`",
                manifest.archive_sha256
            ),
            format!(
                "pin it in\ndst0/secure-desktop-stream `main`, and install the signed build with\n`sds-installer fleet-install-release`. This host refuses other builds (`{ATTESTED_ONLY_MARKER}`)"
            ),
        ),
    };
    format!(
        "# Do not overwrite this Sunshine build\n\n\
The `sunshine` binary and `assets/` here are the reviewed SDS host build from the merged\n\
`main` of the dst0/Sunshine fork. Do not replace them with a build from any other checkout,\n\
branch or agent tree.\n\n\
- Source: dst0/Sunshine `main` {short8} ({pr_desc}, Ed25519 signer `{key_prefix}`)\n\
- Full commit: `{commit}`\n\
- Build version: `{version}`\n\
- Binary sha256: `{bin_sha}`\n\
- Assets: staged from the same tree with `cmake --install`; manifest sha256 `{assets_sha}`\n\
  (`(cd assets && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum)`)\n\
- {built_on}\n\
- Backups next to this file: {old_hash_note}.\n\n\
To ship new host code: merge it into dst0/Sunshine `main` through a reviewed PR, {ship_new}. Never `sudo install` over this file's neighbours directly.\n",
        commit = manifest.commit,
        version = manifest.build_version,
        bin_sha = manifest.sunshine_sha256,
        assets_sha = manifest.assets_manifest_sha256,
    )
}

fn format_build_info_txt(manifest: &HostReleaseManifest, origin: &ReleaseOrigin) -> String {
    let pr_val = manifest
        .pr_head
        .as_deref()
        .unwrap_or(&manifest.commit[..8.min(manifest.commit.len())]);
    let release = match origin {
        ReleaseOrigin::BuildHost(_) => String::new(),
        ReleaseOrigin::Attested { commit, run_url } => format!(
            "release_commit={commit}\nrelease_sha256={}\nrelease_run={run_url}\n",
            manifest.archive_sha256
        ),
    };
    format!(
        "source=dst0/Sunshine main\ncommit={}\npr_head={}\nbuild_version={}\nbuilt={}\n{release}{}  sunshine\n{}  assets-manifest\n",
        manifest.commit,
        pr_val,
        manifest.build_version,
        manifest.built_utc,
        manifest.sunshine_sha256,
        manifest.assets_manifest_sha256,
    )
}

fn build_remote_cache_check_cmd(rel_dir_rel: &str, archive_rel: &str) -> String {
    let rel_q = shell_single_quote(rel_dir_rel);
    let arc_q = shell_single_quote(archive_rel);
    format!(
        "bash -c {}",
        shell_single_quote(&format!(
            "set -euo pipefail\n\
             mkdir -p \"$HOME/build/sds\"\n\
             exec 9>\"$HOME/build/sds/.build.lock\"\n\
             flock 9\n\
             rel=\"$HOME/\"{rel_q}\n\
             arc=\"$HOME/\"{arc_q}\n\
             [ -f \"$rel/RELEASE-MANIFEST.json\" ] && [ ! -L \"$rel/RELEASE-MANIFEST.json\" ]\n\
             [ -f \"$rel/RELEASE-MANIFEST.json.sig\" ] && [ ! -L \"$rel/RELEASE-MANIFEST.json.sig\" ]\n\
             [ -f \"$rel/sunshine\" ] && [ ! -L \"$rel/sunshine\" ]\n\
             [ -d \"$rel/assets\" ] && [ ! -L \"$rel/assets\" ]\n\
             [ -f \"$arc\" ] && [ ! -L \"$arc\" ]\n\
             [ -z \"$(find \"$rel/assets\" -type l -print -quit)\" ]\n\
             bin_s=$(sha256sum \"$rel/sunshine\" | awk '{{print $1}}')\n\
             arc_s=$(sha256sum \"$arc\" | awk '{{print $1}}')\n\
             ast_s=$(cd \"$rel/assets\" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | awk '{{print $1}}')\n\
             mf_b64=$(base64 < \"$rel/RELEASE-MANIFEST.json\" | tr -d '\\r\\n')\n\
             sig_b64=$(base64 < \"$rel/RELEASE-MANIFEST.json.sig\" | tr -d '\\r\\n')\n\
             printf 'BIN_SHA=%s\\nARC_SHA=%s\\nAST_SHA=%s\\nMF_B64=%s\\nSIG_B64=%s\\n' \"$bin_s\" \"$arc_s\" \"$ast_s\" \"$mf_b64\" \"$sig_b64\""
        ))
    )
}

fn should_reuse_cached_release(run_host_tests: bool, force: bool) -> bool {
    !run_host_tests && !force
}

async fn try_reuse_cached_release(
    build_ssh: &str,
    git: &GitTargetState,
    strict_ssh_host_key: bool,
    signer_pubkey_bytes: &[u8],
) -> Option<BuiltHostRelease> {
    let short8 = &git.sunshine_short;
    let rel_dir_rel = format!("build/sds/release-{short8}");
    let archive_name = format!("release-{short8}.tar.gz");
    let archive_rel = format!("build/sds/{archive_name}");

    let check_cmd = build_remote_cache_check_cmd(&rel_dir_rel, &archive_rel);
    let (ok, stdout, _) = run_ssh_capture(
        build_ssh,
        strict_ssh_host_key,
        &check_cmd,
        Duration::from_secs(20),
    )
    .await
    .ok()?;
    if !ok {
        return None;
    }

    let mut bin_s = None;
    let mut arc_s = None;
    let mut ast_s = None;
    let mut mf_b64 = None;
    let mut sig_b64 = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("BIN_SHA=") {
            bin_s = validate_sha256_hex(v).ok();
        } else if let Some(v) = trimmed.strip_prefix("ARC_SHA=") {
            arc_s = validate_sha256_hex(v).ok();
        } else if let Some(v) = trimmed.strip_prefix("AST_SHA=") {
            ast_s = validate_sha256_hex(v).ok();
        } else if let Some(v) = trimmed.strip_prefix("MF_B64=") {
            mf_b64 = Some(v.to_string());
        } else if let Some(v) = trimmed.strip_prefix("SIG_B64=") {
            sig_b64 = Some(v.to_string());
        }
    }

    let json_bytes = base64::engine::general_purpose::STANDARD
        .decode(mf_b64?)
        .ok()?;
    let sig_raw = base64::engine::general_purpose::STANDARD
        .decode(sig_b64?)
        .ok()?;
    let sig_hex = String::from_utf8(sig_raw).ok()?;
    let sig_bytes = hex::decode(sig_hex.trim()).ok()?;
    let manifest =
        verify_release_manifest_bytes(&json_bytes, &sig_bytes, signer_pubkey_bytes).ok()?;
    if !constant_time_hex_eq(&manifest.commit, &git.sunshine_commit) {
        return None;
    }
    if !constant_time_hex_eq(&bin_s?, &manifest.sunshine_sha256)
        || !constant_time_hex_eq(&arc_s?, &manifest.archive_sha256)
        || !constant_time_hex_eq(&ast_s?, &manifest.assets_manifest_sha256)
    {
        return None;
    }

    Some(BuiltHostRelease {
        manifest,
        manifest_json: json_bytes,
        manifest_sig: sig_bytes,
        signer_pubkey_bytes: signer_pubkey_bytes.to_vec(),
        origin: ReleaseOrigin::BuildHost(build_ssh.to_string()),
        local_archive_path: None,
        remote_release_dir_rel: rel_dir_rel,
        remote_archive_rel: archive_rel,
    })
}

fn emit_host_build_cancelled(tx: &Option<mpsc::UnboundedSender<FleetEvent>>) -> HostBuildOutcome {
    emit_event(
        tx,
        "build-host",
        "build-host",
        "cancelled",
        100,
        "Sunshine host build cancelled (all hosts cancelled)",
        None,
    );
    HostBuildOutcome::Cancelled
}

#[allow(clippy::too_many_arguments)]
async fn build_sunshine_release_once(
    sunshine_wt: &Path,
    build_ssh: &str,
    git: &GitTargetState,
    cpus: u32,
    run_host_tests: bool,
    force: bool,
    strict_ssh_host_key: bool,
    need_local_archive_copy: bool,
    tx: &Option<mpsc::UnboundedSender<FleetEvent>>,
    cancel: &CancelRegistry,
    host_alias_groups: &[Vec<String>],
) -> Result<HostBuildOutcome, String> {
    let key_dir = app_support_dir()?;
    let (keypair, pubkey_bytes) = load_or_create_signing_keypair(&key_dir)?;
    let pubkey_hex = hex::encode(&pubkey_bytes);
    verify_ssh_target_is_lan(build_ssh).await?;

    if cancel.all_groups_cancelled(host_alias_groups) {
        emit_event(
            tx,
            "build-host",
            "build-host",
            "cancelled",
            100,
            "Sunshine host build cancelled (all hosts cancelled)",
            None,
        );
        return Ok(HostBuildOutcome::Cancelled);
    }

    if should_reuse_cached_release(run_host_tests, force) {
        emit_event(
            tx,
            "build-host",
            "build-host",
            "running",
            12,
            format!(
                "Checking cached release for {} on {}...",
                git.sunshine_short, build_ssh
            ),
            None,
        );

        if let Some(mut cached) =
            try_reuse_cached_release(build_ssh, git, strict_ssh_host_key, &pubkey_bytes).await
        {
            if cancel.all_groups_cancelled(host_alias_groups) {
                emit_event(
                    tx,
                    "build-host",
                    "build-host",
                    "cancelled",
                    100,
                    "Sunshine host build cancelled (all hosts cancelled)",
                    None,
                );
                return Ok(HostBuildOutcome::Cancelled);
            }
            emit_event(
                tx,
                "build-host",
                "build-host",
                "ok",
                55,
                format!(
                    "Verified cached Ed25519-signed release {} (0s build)",
                    git.sunshine_short
                ),
                None,
            );
            if need_local_archive_copy {
                let archive_res = tokio::select! {
                    biased;
                    _ = cancel.wait_all_groups_cancelled(host_alias_groups) => {
                        return Ok(emit_host_build_cancelled(tx));
                    }
                    res = ensure_local_cached_archive(
                        build_ssh,
                        &cached.remote_archive_rel,
                        &cached.manifest.archive_sha256,
                        &git.sunshine_short,
                        strict_ssh_host_key,
                        false,
                    ) => res,
                };
                cached.local_archive_path = Some(archive_res?);
            }
            let _ = cancel.sync_now();
            if cancel.all_groups_cancelled(host_alias_groups) {
                return Ok(emit_host_build_cancelled(tx));
            }
            return Ok(HostBuildOutcome::Built(Box::new(cached)));
        }
    }

    if cancel.all_groups_cancelled(host_alias_groups) {
        emit_event(
            tx,
            "build-host",
            "build-host",
            "cancelled",
            100,
            "Sunshine host build cancelled (all hosts cancelled)",
            None,
        );
        return Ok(HostBuildOutcome::Cancelled);
    }

    // Seed sunshine-main incremental build directory on build_ssh from sunshine-combined or sunshine-base.
    emit_event(
        tx,
        "build-host",
        "build-host",
        "running",
        18,
        format!(
            "Syncing clean reviewed main ({}) to {build_ssh}:~/build/sds/src/sunshine-main...",
            git.sunshine_short
        ),
        None,
    );

    let prep_cmd = build_remote_prep_cmd();
    let (prep_ok, _, prep_err) = tokio::select! {
        biased;
        _ = cancel.wait_all_groups_cancelled(host_alias_groups) => {
            return Ok(emit_host_build_cancelled(tx));
        }
        res = run_ssh_capture(
            build_ssh,
            strict_ssh_host_key,
            &prep_cmd,
            Duration::from_secs(60),
        ) => res?,
    };
    if !prep_ok {
        return Err(format!(
            "Failed preparing remote build dir on {build_ssh}: {prep_err}"
        ));
    }

    // Sync tracked files + initialized moonlight-common-c submodule cleanly via rsync over PQ-SSH.
    let mut ssh_rsh = String::from(ssh_binary());
    for arg in fleet_ssh_args(strict_ssh_host_key) {
        ssh_rsh.push(' ');
        ssh_rsh.push_str(&shell_single_quote(&arg));
    }

    let ls_out = run_git_capture(sunshine_wt, &["ls-files", "--recurse-submodules", "-z"]).await?;
    let tracked_set: HashSet<String> = ls_out
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let uninitialized_submodules =
        collect_uninitialized_gitlinks(sunshine_wt, &tracked_set, "").await?;

    // Prune untracked files, stale directories, and directory-vs-file conflicts in sunshine-main
    // BEFORE rsync writes replacement files, preserving build artifacts, .git, node_modules,
    // third-party/sds-http-rs/target, and any uninitialized submodules (including nested gitlinks
    // such as lizardbyte-common/third-party/*).
    let prune_cmd = format!(
        "mkdir -p \"$HOME/build/sds\" && flock \"$HOME/build/sds/.build.lock\" {}",
        build_remote_source_prune_cmd(&uninitialized_submodules)?
    );
    let mut prune_ssh = Command::new(ssh_binary());
    let mut prune_args = fleet_ssh_args(strict_ssh_host_key);
    prune_args.push("--".into());
    prune_args.push(build_ssh.to_string());
    prune_args.push(prune_cmd);
    prune_ssh
        .args(&prune_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    configure_cmd_env(&mut prune_ssh);
    configure_process_group(&mut prune_ssh);
    let mut prune_child = prune_ssh
        .spawn()
        .map_err(|e| format!("spawn remote source prune: {e}"))?;
    let mut prune_pg = ProcessGroupGuard::new(prune_child.id());
    let prune_stdin = prune_child.stdin.take();
    let ls_bytes = ls_out.as_bytes().to_vec();
    let prune_write_fut = async move {
        if let Some(mut sin) = prune_stdin {
            use tokio::io::AsyncWriteExt;
            match sin.write_all(&ls_bytes).await {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
                Err(e) => return Err(format!("remote source prune stdin write: {e}")),
            }
            let _ = sin.shutdown().await;
        }
        Ok::<(), String>(())
    };
    let prune_wait_fut = async {
        prune_child
            .wait_with_output()
            .await
            .map_err(|e| format!("remote source prune wait: {e}"))
    };
    let (prune_write_res, prune_wait_res) = tokio::select! {
        biased;
        _ = cancel.wait_all_groups_cancelled(host_alias_groups) => {
            drop(prune_pg);
            return Ok(emit_host_build_cancelled(tx));
        }
        res = tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(prune_write_fut, prune_wait_fut)
        }) => res.map_err(|_| "remote source prune timed out".to_string())?,
    };
    prune_pg.disarm();
    let prune_out = prune_wait_res?;
    if !prune_out.status.success() {
        return Err(format!(
            "Failed pruning stale source files on {build_ssh}: {}",
            String::from_utf8_lossy(&prune_out.stderr).trim()
        ));
    }
    prune_write_res?;

    let mut rsync_cmd = Command::new("rsync");
    rsync_cmd
        .args([
            "-a",
            "--from0",
            "--files-from=-",
            "--rsync-path=flock \"$HOME/build/sds/.build.lock\" rsync",
            "-e",
            &ssh_rsh,
            "--",
            &format!("{}/", sunshine_wt.display()),
            &format_scp_remote(build_ssh, "build/sds/src/sunshine-main/"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_cmd_env(&mut rsync_cmd);
    configure_process_group(&mut rsync_cmd);
    let mut child = rsync_cmd
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("failed spawning rsync: {e}"))?;
    let mut rsync_pg = ProcessGroupGuard::new(child.id());
    let rsync_stdin = child.stdin.take();
    let rsync_bytes = ls_out.as_bytes().to_vec();
    let rsync_write_fut = async move {
        if let Some(mut sin) = rsync_stdin {
            use tokio::io::AsyncWriteExt;
            match sin.write_all(&rsync_bytes).await {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
                Err(e) => return Err(format!("rsync stdin write: {e}")),
            }
            let _ = sin.shutdown().await;
        }
        Ok::<(), String>(())
    };
    let rsync_wait_fut = async {
        child
            .wait_with_output()
            .await
            .map_err(|e| format!("rsync wait: {e}"))
    };
    let (rsync_write_res, rsync_wait_res) = tokio::select! {
        biased;
        _ = cancel.wait_all_groups_cancelled(host_alias_groups) => {
            drop(rsync_pg);
            return Ok(emit_host_build_cancelled(tx));
        }
        res = tokio::time::timeout(Duration::from_secs(120), async {
            tokio::join!(rsync_write_fut, rsync_wait_fut)
        }) => res.map_err(|_| "rsync source sync timed out".to_string())?,
    };
    rsync_pg.disarm();
    let rsync_out = rsync_wait_res?;
    if !rsync_out.status.success() {
        return Err(format!(
            "rsync failed: {}",
            String::from_utf8_lossy(&rsync_out.stderr).trim()
        ));
    }
    rsync_write_res?;

    let mcc_dir = sunshine_wt.join("third-party/moonlight-common-c");
    if mcc_dir.is_dir() {
        let mut mcc_rsync = Command::new("rsync");
        mcc_rsync
            .args([
                "-a",
                "--delete",
                "--exclude=.git",
                "--rsync-path=flock \"$HOME/build/sds/.build.lock\" rsync",
                "-e",
                &ssh_rsh,
                "--",
                &format!("{}/", mcc_dir.display()),
                &format_scp_remote(
                    build_ssh,
                    "build/sds/src/sunshine-main/third-party/moonlight-common-c/",
                ),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        configure_cmd_env(&mut mcc_rsync);
        configure_process_group(&mut mcc_rsync);
        let mcc_child = mcc_rsync
            .spawn()
            .map_err(|e| format!("spawn submodule rsync: {e}"))?;
        let mut mcc_pg = ProcessGroupGuard::new(mcc_child.id());
        let mcc_out = tokio::select! {
            biased;
            _ = cancel.wait_all_groups_cancelled(host_alias_groups) => {
                drop(mcc_pg);
                return Ok(emit_host_build_cancelled(tx));
            }
            res = tokio::time::timeout(Duration::from_secs(60), mcc_child.wait_with_output()) => {
                res.map_err(|_| "submodule rsync timed out".to_string())?
                    .map_err(|e| format!("submodule rsync: {e}"))?
            }
        };
        mcc_pg.disarm();
        if !mcc_out.status.success() {
            return Err(format!(
                "submodule rsync failed: {}",
                String::from_utf8_lossy(&mcc_out.stderr).trim()
            ));
        }
    }

    // Ensure node_modules exists when lockfile matches sunshine-base, and remove obsolete upstream files.
    let node_sync_cmd = build_remote_node_sync_cmd();
    let (ns_ok, _, ns_err) = tokio::select! {
        biased;
        _ = cancel.wait_all_groups_cancelled(host_alias_groups) => {
            return Ok(emit_host_build_cancelled(tx));
        }
        res = run_ssh_capture(
            build_ssh,
            strict_ssh_host_key,
            &node_sync_cmd,
            Duration::from_secs(120),
        ) => res?,
    };
    if !ns_ok {
        return Err(format!(
            "Failed syncing node_modules on {build_ssh}: {ns_err}"
        ));
    }

    if cancel.all_groups_cancelled(host_alias_groups) {
        emit_event(
            tx,
            "build-host",
            "build-host",
            "cancelled",
            100,
            "Sunshine host build cancelled (all hosts cancelled)",
            None,
        );
        return Ok(HostBuildOutcome::Cancelled);
    }

    emit_event(
        tx,
        "build-host",
        "build-host",
        "running",
        25,
        format!(
            "Building Sunshine ({}, {} CPUs) inside sds-sunshine-deps:26.04 on {build_ssh}...",
            git.sunshine_short, cpus
        ),
        None,
    );

    let short8 = &git.sunshine_short;
    let built_utc = now_utc_iso8601();
    let run_tests_flag = if run_host_tests { "1" } else { "0" };
    let safe_commit = validate_git_commit_hex(&git.sunshine_commit)
        .map_err(|e| format!("invalid commit: {e}"))?;
    let safe_version = validate_build_version(&git.sunshine_version)
        .map_err(|e| format!("invalid version: {e}"))?;
    let build_ver = dynamic_numeric_build_version(Some(&safe_version), now_unix());
    let cpus_clamped = cpus.clamp(1, 8);
    let c_q = shell_single_quote(&safe_commit);
    let v_q = shell_single_quote(&safe_version);
    let bv_q = shell_single_quote(&build_ver);

    let container_name = format!(
        "sds-fleet-build-{}-{}-{}",
        &safe_commit[..8.min(safe_commit.len())],
        std::process::id(),
        now_unix()
    );
    let container_inner = build_container_inner_script();
    let outer_build_cmd = build_outer_build_cmd(
        cpus_clamped,
        &bv_q,
        &c_q,
        &v_q,
        run_tests_flag,
        container_inner,
        short8,
        &container_name,
    );

    let mut ssh_cmd = Command::new(ssh_binary());
    let mut ssh_args = fleet_ssh_args(strict_ssh_host_key);
    ssh_args.push("--".into());
    ssh_args.push(build_ssh.to_string());
    ssh_args.push(outer_build_cmd);
    ssh_cmd
        .args(&ssh_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    configure_cmd_env(&mut ssh_cmd);
    configure_process_group(&mut ssh_cmd);

    let mut child = ssh_cmd
        .spawn()
        .map_err(|e| format!("spawn ssh build: {e}"))?;
    let mut build_pg = ProcessGroupGuard::new(child.id());
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let build_pct = Arc::new(AtomicU8::new(25));
    let build_pct_err = Arc::clone(&build_pct);
    let tx_err = tx.clone();
    let t_err = tokio::spawn(async move {
        let mut tail = Vec::new();
        if let Some(err) = stderr {
            let mut lines = BufReader::new(err).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if tail.len() >= 40 {
                    tail.remove(0);
                }
                tail.push(line.clone());
                if let Some(p) = parse_ninja_or_cmake_progress_pct(&line, 25, 48) {
                    atomic_advance_pct(&build_pct_err, p);
                }
                let pct_now = build_pct_err.load(Ordering::Relaxed);
                emit_event(
                    &tx_err,
                    "build-host",
                    "build-host",
                    "info",
                    pct_now,
                    line,
                    None,
                );
            }
        }
        tail
    });

    let build_pct_out = Arc::clone(&build_pct);
    let mut out_lines = Vec::new();
    let wait_res = tokio::select! {
        biased;
        _ = cancel.wait_all_groups_cancelled(host_alias_groups) => {
            drop(build_pg);
            let _ = child.kill().await;
            let _ = child.wait().await;
            t_err.abort();
            let _ = tokio::time::timeout(Duration::from_millis(500), t_err).await;
            let rm_cmd = format!(
                "docker rm -f {} >/dev/null 2>&1 || true",
                shell_single_quote(&container_name)
            );
            let _ = run_ssh_capture(
                build_ssh,
                strict_ssh_host_key,
                &rm_cmd,
                Duration::from_secs(10),
            )
            .await;
            return Ok(emit_host_build_cancelled(tx));
        }
        res = tokio::time::timeout(Duration::from_secs(1800), async {
            if let Some(out) = stdout {
                let mut lines = BufReader::new(out).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some(p) = parse_ninja_or_cmake_progress_pct(&line, 25, 48) {
                        atomic_advance_pct(&build_pct_out, p);
                    }
                    if line.starts_with('[') || line.starts_with("--") || line.contains("error") {
                        let pct_now = build_pct_out.load(Ordering::Relaxed);
                        emit_event(
                            tx,
                            "build-host",
                            "build-host",
                            "info",
                            pct_now,
                            &line,
                            None,
                        );
                    }
                    out_lines.push(line);
                }
            }
            child.wait().await
        }) => res,
    };
    let status = match wait_res {
        Ok(res) => {
            build_pg.disarm();
            res.map_err(|e| format!("wait ssh build: {e}"))?
        }
        Err(_) => {
            drop(build_pg);
            let _ = child.kill().await;
            let _ = child.wait().await;
            t_err.abort();
            let _ = tokio::time::timeout(Duration::from_millis(500), t_err).await;
            let rm_cmd = format!(
                "docker rm -f {} >/dev/null 2>&1 || true",
                shell_single_quote(&container_name)
            );
            let _ = run_ssh_capture(
                build_ssh,
                strict_ssh_host_key,
                &rm_cmd,
                Duration::from_secs(10),
            )
            .await;
            return Err("Remote Sunshine build timed out (30m)".to_string());
        }
    };
    let err_tail = t_err.await.unwrap_or_default();

    if !status.success() {
        return Err(format!(
            "Sunshine build on {build_ssh} failed ({status}): {}",
            err_tail.join(" | ")
        ));
    }

    let _ = cancel.sync_now();
    if cancel.all_groups_cancelled(host_alias_groups) {
        return Ok(emit_host_build_cancelled(tx));
    }

    emit_event(
        tx,
        "build-host",
        "build-host",
        "running",
        50,
        format!("Packaging & Ed25519-signing Sunshine ({short8})..."),
        None,
    );

    let mut bin_sha = None;
    let mut assets_sha = None;
    let mut archive_sha = None;
    for l in &out_lines {
        if let Some(v) = l.strip_prefix("BIN_SHA=") {
            bin_sha = validate_sha256_hex(v).ok();
        } else if let Some(v) = l.strip_prefix("ASSETS_SHA=") {
            assets_sha = validate_sha256_hex(v).ok();
        } else if let Some(v) = l.strip_prefix("ARCHIVE_SHA=") {
            archive_sha = validate_sha256_hex(v).ok();
        }
    }

    let sunshine_sha256 =
        bin_sha.ok_or_else(|| "Missing BIN_SHA from remote build output".to_string())?;
    let assets_manifest_sha256 =
        assets_sha.ok_or_else(|| "Missing ASSETS_SHA from remote build output".to_string())?;
    let archive_sha256 =
        archive_sha.ok_or_else(|| "Missing ARCHIVE_SHA from remote build output".to_string())?;

    let manifest = HostReleaseManifest {
        version: 1,
        source_repo: "dst0/Sunshine".into(),
        branch: "main".into(),
        commit: git.sunshine_commit.clone(),
        pr_head: git.sunshine_pr_head.clone(),
        build_version: git.sunshine_version.clone(),
        built_utc,
        sunshine_sha256,
        assets_manifest_sha256,
        archive_sha256: archive_sha256.clone(),
        archive_filename: format!("release-{short8}.tar.gz"),
        signer_pubkey_hex: pubkey_hex,
    };
    let (manifest_json, manifest_sig) = sign_release_manifest(&keypair, &manifest)?;

    // Upload signed RELEASE-MANIFEST.json, .sig, BUILD-INFO.txt, DO-NOT-OVERWRITE.md to build host release dir.
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let origin = ReleaseOrigin::BuildHost(build_ssh.to_string());
    let build_info_txt = format_build_info_txt(&manifest, &origin);
    let do_not_overwrite = format_do_not_overwrite_md(
        &manifest,
        "`sunshine.bak-<old>` / `assets.bak-<old>`",
        &origin,
    );

    let mf_path = tmp.path().join("RELEASE-MANIFEST.json");
    let sig_path = tmp.path().join("RELEASE-MANIFEST.json.sig");
    let bi_path = tmp.path().join("BUILD-INFO.txt");
    let dno_path = tmp.path().join("DO-NOT-OVERWRITE.md");
    write_atomic(&mf_path, &manifest_json, false).map_err(|e| e.to_string())?;
    write_atomic(
        &sig_path,
        format!("{}\n", hex::encode(&manifest_sig)).as_bytes(),
        false,
    )
    .map_err(|e| e.to_string())?;
    write_atomic(&bi_path, build_info_txt.as_bytes(), false).map_err(|e| e.to_string())?;
    write_atomic(&dno_path, do_not_overwrite.as_bytes(), false).map_err(|e| e.to_string())?;

    let rel_dir_rel = format!("build/sds/release-{short8}");
    let remote_archive_rel = format!("build/sds/release-{short8}.tar.gz");
    for local_p in [&mf_path, &sig_path, &bi_path, &dno_path] {
        let local_p_str = local_p.to_str().ok_or("non-utf8 path")?;
        let remote_dst = format_scp_remote(build_ssh, &format!("{rel_dir_rel}/"));
        tokio::select! {
            biased;
            _ = cancel.wait_all_groups_cancelled(host_alias_groups) => {
                return Ok(emit_host_build_cancelled(tx));
            }
            res = run_scp_cmd(
                strict_ssh_host_key,
                local_p_str,
                &remote_dst,
                Duration::from_secs(15),
            ) => res?,
        }
    }

    let _ = cancel.sync_now();
    if cancel.all_groups_cancelled(host_alias_groups) {
        return Ok(emit_host_build_cancelled(tx));
    }

    let local_archive_path = if need_local_archive_copy {
        let arc_res = tokio::select! {
            biased;
            _ = cancel.wait_all_groups_cancelled(host_alias_groups) => {
                return Ok(emit_host_build_cancelled(tx));
            }
            res = ensure_local_cached_archive(
                build_ssh,
                &remote_archive_rel,
                &archive_sha256,
                short8,
                strict_ssh_host_key,
                force,
            ) => res,
        };
        Some(arc_res?)
    } else {
        None
    };

    let _ = cancel.sync_now();
    if cancel.all_groups_cancelled(host_alias_groups) {
        return Ok(emit_host_build_cancelled(tx));
    }

    emit_event(
        tx,
        "build-host",
        "build-host",
        "ok",
        55,
        format!(
            "Built & Ed25519-signed release {short8} (bin={})",
            &manifest.sunshine_sha256[..12]
        ),
        None,
    );

    Ok(HostBuildOutcome::Built(Box::new(BuiltHostRelease {
        manifest,
        manifest_json,
        manifest_sig,
        signer_pubkey_bytes: pubkey_bytes,
        origin,
        local_archive_path,
        remote_release_dir_rel: rel_dir_rel,
        remote_archive_rel,
    })))
}

pub fn validate_release_tarball_entries(tar_gz_path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(tar_gz_path)
        .map_err(|e| format!("stat release archive {}: {e}", tar_gz_path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "Refusing non-regular or symlinked release archive {}",
            tar_gz_path.display()
        ));
    }
    if meta.len() > MAX_ARCHIVE_BYTES {
        return Err(format!(
            "Release archive {} exceeds max size ({} > {})",
            tar_gz_path.display(),
            meta.len(),
            MAX_ARCHIVE_BYTES
        ));
    }
    let file = fs::File::open(tar_gz_path)
        .map_err(|e| format!("open release archive {}: {e}", tar_gz_path.display()))?;
    let mut dec = MultiGzDecoder::new(file.take(MAX_ARCHIVE_BYTES + 1));
    let mut saw_sunshine = false;
    let mut saw_assets = false;
    let mut entry_count = 0usize;
    let mut total_unpacked: u64 = 0;
    let mut seen_paths: HashSet<String> = HashSet::new();
    {
        let mut archive = Archive::new(&mut dec);
        let entries = archive
            .entries()
            .map_err(|e| format!("read tar entries: {e}"))?;
        for entry_res in entries {
            entry_count += 1;
            if entry_count > MAX_RELEASE_TAR_ENTRIES {
                return Err(format!(
                    "Release archive {} exceeds max entry count ({MAX_RELEASE_TAR_ENTRIES})",
                    tar_gz_path.display()
                ));
            }
            let entry = entry_res.map_err(|e| format!("corrupt tar entry: {e}"))?;
            let etype = entry.header().entry_type();
            if !matches!(etype, EntryType::Regular | EntryType::Directory) {
                return Err(format!(
                    "Refusing disallowed archive entry type {:?} in {}",
                    etype,
                    tar_gz_path.display()
                ));
            }
            let entry_size = entry
                .header()
                .size()
                .map_err(|e| format!("tar entry size: {e}"))?;
            total_unpacked = total_unpacked
                .checked_add(entry_size)
                .ok_or_else(|| "Release archive unpacked size overflow".to_string())?;
            if total_unpacked > MAX_RELEASE_TAR_UNPACKED_BYTES {
                return Err(format!(
                    "Release archive {} unpacked size exceeds limit ({MAX_RELEASE_TAR_UNPACKED_BYTES} bytes)",
                    tar_gz_path.display()
                ));
            }
            let path = entry.path().map_err(|e| format!("tar entry path: {e}"))?;
            let path_s = path.to_string_lossy();
            let normalized = if etype == EntryType::Directory {
                path_s.strip_suffix('/').unwrap_or(path_s.as_ref())
            } else {
                path_s.as_ref()
            };
            let rel = validate_relative_archive_path(normalized)
                .map_err(|e| format!("unsafe archive entry '{}': {e}", path.display()))?;
            let norm_key = rel.to_string_lossy().into_owned();
            if !seen_paths.insert(norm_key.clone()) {
                return Err(format!(
                    "Duplicate entry '{}' in release archive {}",
                    norm_key,
                    tar_gz_path.display()
                ));
            }
            let top = rel
                .components()
                .next()
                .and_then(|c| c.as_os_str().to_str())
                .unwrap_or("");
            if rel == Path::new("sunshine") && etype == EntryType::Regular {
                saw_sunshine = true;
            } else if rel == Path::new("SHA256SUMS") && etype == EntryType::Regular {
                // Valid checksum manifest at archive root.
            } else if top == "assets" {
                saw_assets = true;
            } else {
                return Err(format!(
                    "Unexpected top-level entry '{}' in release archive",
                    rel.display()
                ));
            }
        }
    }
    let mut trail_buf = [0u8; 8192];
    let mut trail_bytes: u64 = 0;
    loop {
        let n = dec
            .read(&mut trail_buf)
            .map_err(|e| format!("corrupt trailing gzip stream: {e}"))?;
        if n == 0 {
            break;
        }
        trail_bytes = trail_bytes.saturating_add(n as u64);
        if total_unpacked.saturating_add(trail_bytes) > MAX_RELEASE_TAR_UNPACKED_BYTES {
            return Err(format!(
                "Release archive {} unpacked size exceeds limit ({MAX_RELEASE_TAR_UNPACKED_BYTES} bytes)",
                tar_gz_path.display()
            ));
        }
        if trail_buf[..n].iter().any(|&b| b != 0) {
            return Err(format!(
                "Refusing trailing non-zero data or concatenated archive in {}",
                tar_gz_path.display()
            ));
        }
    }
    if !saw_sunshine || !saw_assets {
        return Err("Release archive missing required sunshine binary or assets/".into());
    }
    Ok(())
}

struct TempFileUnlinkGuard(Option<PathBuf>);

impl TempFileUnlinkGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileUnlinkGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

async fn ensure_local_cached_archive(
    build_ssh: &str,
    remote_archive_rel: &str,
    expected_archive_sha: &str,
    short8: &str,
    strict_ssh_host_key: bool,
    force: bool,
) -> Result<PathBuf, String> {
    let cache_dir = app_support_dir()?.join("release-cache");
    fs::create_dir_all(&cache_dir).map_err(|e| format!("create cache dir: {e}"))?;
    let dest = cache_dir.join(format!("release-{short8}.tar.gz"));
    if !force {
        if let Ok(meta) = fs::symlink_metadata(&dest) {
            if !meta.file_type().is_symlink() && meta.is_file() {
                if let Ok(actual) = compute_file_sha256(&dest) {
                    if constant_time_hex_eq(&actual, expected_archive_sha)
                        && validate_release_tarball_entries(&dest).is_ok()
                    {
                        return Ok(dest);
                    }
                }
            }
        }
    }
    let _ = fs::remove_file(&dest);
    let tmp = cache_dir.join(format!(".release-{short8}.{}.tar.gz", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut tmp_guard = TempFileUnlinkGuard(Some(tmp.clone()));
    let tmp_str = tmp
        .to_str()
        .ok_or_else(|| "non-utf8 cache path".to_string())?;
    run_scp_cmd(
        strict_ssh_host_key,
        &format_scp_remote(build_ssh, remote_archive_rel),
        tmp_str,
        Duration::from_secs(180),
    )
    .await?;
    let actual = compute_file_sha256(&tmp).map_err(|e| e.to_string())?;
    if !constant_time_hex_eq(&actual, expected_archive_sha) {
        return Err(format!(
            "Downloaded release archive SHA-256 mismatch: expected {expected_archive_sha}, got {actual}"
        ));
    }
    validate_release_tarball_entries(&tmp)?;
    fs::rename(&tmp, &dest).map_err(|e| format!("persist cached archive: {e}"))?;
    tmp_guard.disarm();
    if let Ok(entries) = fs::read_dir(&cache_dir) {
        let now = SystemTime::now();
        let mut cached: Vec<(SystemTime, PathBuf)> = Vec::new();
        for e in entries.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with(".release-") && name.ends_with(".tar.gz") && p != tmp {
                let stale = e
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|m| now.duration_since(m).ok())
                    .is_some_and(|age| age > Duration::from_secs(3600));
                if stale {
                    let _ = fs::remove_file(&p);
                }
            } else if p != dest && name.starts_with("release-") && name.ends_with(".tar.gz") {
                let mtime = e
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(UNIX_EPOCH);
                cached.push((mtime, p));
            }
        }
        cached.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, old) in cached.into_iter().skip(1) {
            let _ = fs::remove_file(old);
        }
    }
    Ok(dest)
}

fn host_target_key(uuid: &str, host_ip: &str, name: &str) -> String {
    if !uuid.trim().is_empty() {
        uuid.trim().to_string()
    } else if !host_ip.trim().is_empty() {
        host_ip.trim().to_string()
    } else {
        name.to_string()
    }
}

pub fn validate_backup_child_path(
    install_dir: &str,
    prefix: &str,
    raw: &str,
) -> Result<String, String> {
    let clean_dir = validate_safe_host_install_dir(install_dir)?;
    let clean_path = validate_unix_abs_path(raw).map_err(|e| e.to_string())?;
    let expected_prefix = format!("{clean_dir}/{prefix}");
    let Some(suffix) = clean_path.strip_prefix(&expected_prefix) else {
        return Err(format!(
            "Backup path '{clean_path}' does not start with '{expected_prefix}'"
        ));
    };
    if suffix.is_empty()
        || suffix == "."
        || suffix == ".."
        || suffix.contains('/')
        || !suffix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "Backup path '{clean_path}' is not a single safe child segment under '{expected_prefix}'"
        ));
    }
    Ok(clean_path)
}

pub fn build_stage_prep_script(stage_rel: &str, install_dir: &str) -> String {
    let install_dir_q = shell_single_quote(install_dir);
    format!(
        "bash -c {}",
        shell_single_quote(&format!(
            "set -euo pipefail\n\
             umask 077\n\
             stage_parent=\"$HOME/.local/share/sds-installer-stage\"\n\
             mkdir -p \"$stage_parent\"\n\
             find \"$stage_parent\" -maxdepth 1 -mindepth 1 -type d -name 'update-*' -mmin +60 -exec rm -rf -- {{}} + 2>/dev/null || true\n\
             rm -rf -- \"$HOME/{stage_rel}\"\n\
             mkdir -p -- \"$HOME/{stage_rel}\"\n\
             inst_chk={install_dir_q}\n\
             while [ ! -e \"$inst_chk\" ] && [ \"$inst_chk\" != \"/\" ]; do\n\
               inst_chk=$(dirname \"$inst_chk\")\n\
             done\n\
             df -Pm \"$HOME/{stage_rel}\" \"$inst_chk\" | awk 'NR>1 {{print $4, $6}}'"
        ))
    )
}

async fn cleanup_remote_stage(ssh_target: &str, strict_host_key: bool, stage_rel: &str) {
    let rm_cmd = format!(
        "bash -c {}",
        shell_single_quote(&format!("rm -rf -- \"$HOME/{stage_rel}\" || true"))
    );
    let _ = run_ssh_capture(
        ssh_target,
        strict_host_key,
        &rm_cmd,
        Duration::from_secs(10),
    )
    .await;
}

async fn prepare_remote_stage_and_check_space(
    ssh_target: &str,
    host_name: &str,
    strict_host_key: bool,
    stage_rel: &str,
    install_dir: &str,
) -> Result<(), String> {
    let mk_cmd = build_stage_prep_script(stage_rel, install_dir);
    match run_ssh_capture(
        ssh_target,
        strict_host_key,
        &mk_cmd,
        Duration::from_secs(15),
    )
    .await
    {
        Err(e) => Err(e),
        Ok((false, _, stderr)) => Err(format!(
            "Failed preparing stage dir on {host_name}: {stderr}"
        )),
        Ok((true, df_out, _)) => {
            if let Err(df_err) = check_df_pm_output(&df_out, MIN_DEPLOY_FREE_MB) {
                cleanup_remote_stage(ssh_target, strict_host_key, stage_rel).await;
                let err_msg = match df_err {
                    DfCheckError::NoValidRows => format!(
                        "Failed checking disk space on {host_name}: df -Pm returned no parseable rows"
                    ),
                    DfCheckError::InsufficientSpace(avail, mount) => format!(
                        "Low disk space on {host_name}: {avail} MiB free on {mount} (need at least {MIN_DEPLOY_FREE_MB} MiB for staging and atomic swap)"
                    ),
                };
                return Err(err_msg);
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_swap_script(
    stage_rel: &str,
    install_dir: &str,
    prev_tag: &str,
    service_name: &str,
    exp_bin: &str,
    exp_ast: &str,
    remote_release_dir_rel: Option<&str>,
    archive_sha256: Option<&str>,
    attested: bool,
) -> String {
    let payload_source_step = match (remote_release_dir_rel, archive_sha256) {
        (Some(rel_dir), _) => format!(
            "cp -p \"$HOME/{rel_dir}/sunshine\" \"$stage/sunshine\" && cp -RP --no-preserve=ownership \"$HOME/{rel_dir}/assets\" \"$stage/assets\""
        ),
        (None, Some(arc_sha)) => format!(
            "printf '%s  %s\\n' {} \"$stage/release.tar.gz\" | sha256sum -c - || {{ echo \"Archive sha256 mismatch\" >&2; exit 1; }}\n\
             tv_out=$(tar -tvzf \"$stage/release.tar.gz\") && \
             tz_out=$(tar -tzf \"$stage/release.tar.gz\") && \
             if printf '%s\\n' \"$tv_out\" | grep -E '^[lhcbps]' >/dev/null || printf '%s\\n' \"$tz_out\" | grep -E '^/|^\\.\\./|/\\.\\./|/\\.\\.$|^\\.\\.$' >/dev/null; then echo \"Unsafe tar entry\" >&2; exit 1; fi && \
             tar -xzf \"$stage/release.tar.gz\" --no-same-owner -C \"$stage\" sunshine assets",
            shell_single_quote(arc_sha)
        ),
        (None, None) => "echo \"Missing release payload source\" >&2; exit 1".to_string(),
    };

    format!(
        r#"set -euo pipefail
export XDG_RUNTIME_DIR="${{XDG_RUNTIME_DIR:-/run/user/$(id -u)}}"
export DBUS_SESSION_BUS_ADDRESS="${{DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}}"
stage="$HOME/{stage_rel}"
{payload_source}
if [ -L "$stage/sunshine" ] || [ ! -f "$stage/sunshine" ] || [ -L "$stage/assets" ] || [ ! -d "$stage/assets" ]; then
  echo "Invalid or symlinked staged payload" >&2; exit 1
fi
if [ -n "$(find "$stage/assets" -type l -print -quit)" ]; then
  echo "Refusing symlink inside staged assets" >&2; exit 1
fi
bin_sha=$(sha256sum "$stage/sunshine" | awk '{{print $1}}')
ast_sha=$(cd "$stage/assets" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | awk '{{print $1}}')
[ "$bin_sha" = {exp_bin} ] || {{ echo "Binary sha256 mismatch: $bin_sha" >&2; exit 1; }}
[ "$ast_sha" = {exp_ast} ] || {{ echo "Assets manifest sha256 mismatch: $ast_sha" >&2; exit 1; }}
elf_magic=$(od -An -tx1 -N6 "$stage/sunshine" | tr -d '[:space:]')
[ "$elf_magic" = "7f454c460201" ] || {{ echo "Invalid ELF64 LE header: $elf_magic" >&2; exit 1; }}

inst={inst_q}
bak_tag={bak_q}
sudo -n /bin/bash -s -- "$stage" "$inst" "$bak_tag" {exp_bin} {exp_ast} {attested} <<'ROOTEOF'
set -euo pipefail
stage="$1"
inst="$2"
bak_tag="$3"
exp_bin="$4"
exp_ast="$5"
attested="${{6:-0}}"
marker="$inst/{ATTESTED_ONLY_MARKER}"
if [ "$attested" != 1 ] && {{ [ -e "$marker" ] || [ -L "$marker" ]; }}; then
  echo "Refusing a Fleet Update build: $marker allows only signed releases (sds-installer fleet-install-release)" >&2; exit 1
fi
[ ! -L "$inst" ] || {{ echo "Refusing symlinked install dir $inst" >&2; exit 1; }}
[ ! -L "$stage" ] && [ ! -L "$stage/sunshine" ] && [ -f "$stage/sunshine" ] && [ ! -L "$stage/assets" ] && [ -d "$stage/assets" ] || {{ echo "Root check rejected symlinked stage" >&2; exit 1; }}
[ ! -L "$stage/BUILD-INFO.txt" ] && [ -f "$stage/BUILD-INFO.txt" ] && [ ! -L "$stage/DO-NOT-OVERWRITE.md" ] && [ -f "$stage/DO-NOT-OVERWRITE.md" ] || {{ echo "Root check rejected metadata file" >&2; exit 1; }}
if [ "$attested" = 1 ]; then
  dir="$inst"
  while [ ! -e "$dir" ]; do dir=$(dirname "$dir"); done
  while :; do
    [ "$(stat -c %u "$dir")" = 0 ] && [ -z "$(find "$dir" -maxdepth 0 -perm /022)" ] || {{ echo "Refusing $inst: $dir is not owned by root or others can write to it" >&2; exit 1; }}
    [ "$dir" != / ] || break
    dir=$(dirname "$dir")
  done
fi
umask 022
mkdir -p "$inst"
avail_kb=$(df -Pk "$inst" | awk 'NR==2{{print $4}}')
if [ "${{avail_kb:-0}}" -lt 614400 ]; then
  {{ ls -1dt "$inst"/sunshine.bak-* "$inst"/sunshine.bak.* 2>/dev/null || true; }} | tail -n +2 | while IFS= read -r p; do
    [ -n "$p" ] && [ "$(dirname "$p")" = "$inst" ] && rm -f -- "$p" || true
  done
  {{ ls -1dt "$inst"/assets.bak-* "$inst"/assets.bak.* 2>/dev/null || true; }} | tail -n +2 | while IFS= read -r p; do
    [ -n "$p" ] && [ "$(dirname "$p")" = "$inst" ] && rm -rf -- "$p" || true
  done
  {{ ls -1dt "$inst"/BUILD-INFO.txt.bak-* "$inst"/BUILD-INFO.txt.bak.* 2>/dev/null || true; }} | tail -n +2 | while IFS= read -r p; do
    [ -n "$p" ] && [ "$(dirname "$p")" = "$inst" ] && rm -f -- "$p" || true
  done
  {{ ls -1dt "$inst"/DO-NOT-OVERWRITE.md.bak-* "$inst"/DO-NOT-OVERWRITE.md.bak.* 2>/dev/null || true; }} | tail -n +2 | while IFS= read -r p; do
    [ -n "$p" ] && [ "$(dirname "$p")" = "$inst" ] && rm -f -- "$p" || true
  done
fi
new_dir="$inst/.sds-new.$$"
bak_bin="$inst/sunshine.bak-$bak_tag"
bak_assets="$inst/assets.bak-$bak_tag"
bak_info="$inst/BUILD-INFO.txt.bak-$bak_tag"
bak_dno="$inst/DO-NOT-OVERWRITE.md.bak-$bak_tag"
if [ -e "$bak_bin" ] || [ -L "$bak_bin" ] || [ -e "$bak_assets" ] || [ -L "$bak_assets" ] || [ -e "$bak_info" ] || [ -L "$bak_info" ] || [ -e "$bak_dno" ] || [ -L "$bak_dno" ]; then
  ts=$(date +%s)
  bak_bin="$inst/sunshine.bak-$bak_tag-$ts"
  bak_assets="$inst/assets.bak-$bak_tag-$ts"
  bak_info="$inst/BUILD-INFO.txt.bak-$bak_tag-$ts"
  bak_dno="$inst/DO-NOT-OVERWRITE.md.bak-$bak_tag-$ts"
fi
created_bak_bin=0
created_bak_info=0
created_bak_dno=0
cleanup_pre_swap() {{
  rm -rf "$new_dir" || true
  if [ "$created_bak_bin" = 1 ]; then rm -f "$bak_bin" "$bak_bin.tmp.$$" || true; fi
  if [ "$created_bak_info" = 1 ]; then rm -f "$bak_info" "$bak_info.tmp.$$" || true; fi
  if [ "$created_bak_dno" = 1 ]; then rm -f "$bak_dno" "$bak_dno.tmp.$$" || true; fi
}}
trap cleanup_pre_swap EXIT
rm -rf "$new_dir"
mkdir -m 0700 "$new_dir"
install -m 0755 "$stage/sunshine" "$new_dir/sunshine"
cp -RP --no-preserve=ownership "$stage/assets" "$new_dir/assets"
[ ! -L "$stage/BUILD-INFO.txt" ] && [ -f "$stage/BUILD-INFO.txt" ] && [ ! -L "$stage/DO-NOT-OVERWRITE.md" ] && [ -f "$stage/DO-NOT-OVERWRITE.md" ] || {{ echo "Root check rejected metadata file" >&2; exit 1; }}
install -m 0644 -o root -g root "$stage/BUILD-INFO.txt" "$new_dir/BUILD-INFO.txt"
install -m 0644 -o root -g root "$stage/DO-NOT-OVERWRITE.md" "$new_dir/DO-NOT-OVERWRITE.md"
chown -R root:root "$new_dir"
if [ -n "$(find "$new_dir" ! -type f ! -type d -print -quit)" ]; then
  echo "Refusing non-regular entry inside root-owned new_dir" >&2; exit 1
fi
root_bin_sha=$(sha256sum "$new_dir/sunshine" | awk '{{print $1}}')
[ "$root_bin_sha" = "$exp_bin" ] || {{ echo "Root binary sha256 mismatch: $root_bin_sha" >&2; exit 1; }}
root_ast_sha=$(cd "$new_dir/assets" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | awk '{{print $1}}')
[ "$root_ast_sha" = "$exp_ast" ] || {{ echo "Root assets manifest sha256 mismatch: $root_ast_sha" >&2; exit 1; }}
root_elf_magic=$(od -An -tx1 -N6 "$new_dir/sunshine" | tr -d '[:space:]')
[ "$root_elf_magic" = "7f454c460201" ] || {{ echo "Invalid root ELF64 LE header: $root_elf_magic" >&2; exit 1; }}
find "$new_dir/assets" -type d -exec chmod 0755 {{}} +
find "$new_dir/assets" -type f -exec chmod 0644 {{}} +

if [ -f "$inst/sunshine" ] && [ ! -L "$inst/sunshine" ]; then
  created_bak_bin=1
  cp -p "$inst/sunshine" "$bak_bin.tmp.$$"
  mv -Tf "$bak_bin.tmp.$$" "$bak_bin"
fi
if [ -f "$inst/BUILD-INFO.txt" ] && [ ! -L "$inst/BUILD-INFO.txt" ]; then
  created_bak_info=1
  cp -p "$inst/BUILD-INFO.txt" "$bak_info.tmp.$$"
  mv -Tf "$bak_info.tmp.$$" "$bak_info"
fi
if [ -f "$inst/DO-NOT-OVERWRITE.md" ] && [ ! -L "$inst/DO-NOT-OVERWRITE.md" ]; then
  created_bak_dno=1
  cp -p "$inst/DO-NOT-OVERWRITE.md" "$bak_dno.tmp.$$"
  mv -Tf "$bak_dno.tmp.$$" "$bak_dno"
fi
moved_assets=0
restore_on_err() {{
  if [ -f "$bak_bin" ] && [ ! -L "$bak_bin" ]; then
    (ln -f "$bak_bin" "$inst/sunshine.rb.$$" 2>/dev/null && mv -Tf "$inst/sunshine.rb.$$" "$inst/sunshine") || mv -Tf "$bak_bin" "$inst/sunshine" 2>/dev/null || true
  fi
  if [ "$moved_assets" = 1 ] && [ -d "$bak_assets" ] && [ ! -L "$bak_assets" ]; then
    [ ! -d "$inst/assets" ] || mv -T "$inst/assets" "$inst/assets.partial.$$" 2>/dev/null || true
    mv -T "$bak_assets" "$inst/assets" 2>/dev/null || true
    rm -rf "$inst/assets.partial.$$" 2>/dev/null || true
  fi
  if [ -f "$bak_info" ] && [ ! -L "$bak_info" ]; then
    (ln -f "$bak_info" "$inst/BUILD-INFO.txt.rb.$$" 2>/dev/null && mv -Tf "$inst/BUILD-INFO.txt.rb.$$" "$inst/BUILD-INFO.txt") || mv -Tf "$bak_info" "$inst/BUILD-INFO.txt" 2>/dev/null || true
  fi
  if [ -f "$bak_dno" ] && [ ! -L "$bak_dno" ]; then
    (ln -f "$bak_dno" "$inst/DO-NOT-OVERWRITE.md.rb.$$" 2>/dev/null && mv -Tf "$inst/DO-NOT-OVERWRITE.md.rb.$$" "$inst/DO-NOT-OVERWRITE.md") || mv -Tf "$bak_dno" "$inst/DO-NOT-OVERWRITE.md" 2>/dev/null || true
  fi
  rm -rf "$new_dir" || true
}}
trap - EXIT
trap restore_on_err ERR
printf 'BAK_BIN=%s\nBAK_ASSETS=%s\nBAK_INFO=%s\nBAK_DNO=%s\nSWAP_STARTED=1\n' "$bak_bin" "$bak_assets" "$bak_info" "$bak_dno"
if [ "$attested" = 1 ]; then
  # Stays after a rollback too: the next install must again be a signed release.
  printf 'This host accepts only signed Sunshine releases (sds-installer fleet-install-release).\n' > "$new_dir/marker"
  chmod 0644 "$new_dir/marker"
  mv -Tf "$new_dir/marker" "$marker"
fi
if [ -d "$inst/assets" ] && [ ! -L "$inst/assets" ]; then
  mv -T "$inst/assets" "$bak_assets"
  moved_assets=1
fi
mv -T "$new_dir/assets" "$inst/assets"
mv -Tf "$new_dir/sunshine" "$inst/sunshine"
mv -Tf "$new_dir/BUILD-INFO.txt" "$inst/BUILD-INFO.txt"
mv -Tf "$new_dir/DO-NOT-OVERWRITE.md" "$inst/DO-NOT-OVERWRITE.md"
trap - ERR
rm -rf "$new_dir"
ROOTEOF
systemctl --user restart -- {svc_q}
for _ in $(seq 1 30); do
  if systemctl --user is-active --quiet -- {svc_q}; then
    sleep 1
    exit 0
  fi
  sleep 0.5
done
echo "Service {svc_q} failed to become active" >&2
exit 1"#,
        stage_rel = stage_rel,
        payload_source = payload_source_step,
        exp_bin = shell_single_quote(exp_bin),
        exp_ast = shell_single_quote(exp_ast),
        attested = u8::from(attested),
        inst_q = shell_single_quote(install_dir),
        bak_q = shell_single_quote(prev_tag),
        svc_q = shell_single_quote(service_name),
    )
}

pub fn build_rollback_script(
    stage_rel: &str,
    install_dir: &str,
    bak_bin: &str,
    bak_assets: &str,
    bak_info: &str,
    bak_dno: &str,
    service_name: &str,
) -> String {
    format!(
        r#"set -euo pipefail
export XDG_RUNTIME_DIR="${{XDG_RUNTIME_DIR:-/run/user/$(id -u)}}"
export DBUS_SESSION_BUS_ADDRESS="${{DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}}"
rm -rf -- "$HOME/{stage_rel}" || true
sudo -n /bin/bash -s -- {inst_q} {bb_q} {ba_q} {bi_q} {bd_q} <<'RBEOF'
set -euo pipefail
inst="$1"; bak_bin="$2"; bak_assets="$3"; bak_info="$4"; bak_dno="$5"
[ ! -L "$inst" ] && [ -d "$inst" ] || {{ echo "Invalid install dir $inst" >&2; exit 1; }}
validate_bak_path() {{
  local p="$1" pfx="$2"
  [ -n "$p" ] || return 1
  [ "$(dirname "$p")" = "$inst" ] || return 1
  case "$(basename "$p")" in
    "$pfx"*)
      local rest="${{p#"$inst/$pfx"}}"
      [ -n "$rest" ] && [ "$rest" != "." ] && [ "$rest" != ".." ] || return 1
      case "$rest" in */*) return 1 ;; esac
      return 0
      ;;
    *) return 1 ;;
  esac
}}
validate_bak_path "$bak_bin" "sunshine.bak-" || {{ echo "Invalid bak_bin: $bak_bin" >&2; exit 1; }}
validate_bak_path "$bak_assets" "assets.bak-" || {{ echo "Invalid bak_assets: $bak_assets" >&2; exit 1; }}
validate_bak_path "$bak_info" "BUILD-INFO.txt.bak-" || {{ echo "Invalid bak_info: $bak_info" >&2; exit 1; }}
validate_bak_path "$bak_dno" "DO-NOT-OVERWRITE.md.bak-" || {{ echo "Invalid bak_dno: $bak_dno" >&2; exit 1; }}

restored=0
if [ -f "$bak_bin" ] && [ ! -L "$bak_bin" ]; then
  (ln -f "$bak_bin" "$inst/sunshine.rb.$$" 2>/dev/null && mv -Tf "$inst/sunshine.rb.$$" "$inst/sunshine") || mv -Tf "$bak_bin" "$inst/sunshine"
  restored=$((restored + 1))
fi
if [ -d "$bak_assets" ] && [ ! -L "$bak_assets" ]; then
  rm -rf "$inst/assets.failed.$$"
  if [ -e "$inst/assets" ] || [ -L "$inst/assets" ]; then
    mv -T "$inst/assets" "$inst/assets.failed.$$"
  fi
  mv -T "$bak_assets" "$inst/assets"
  rm -rf "$inst/assets.failed.$$" || true
  restored=$((restored + 1))
fi
if [ -f "$bak_info" ] && [ ! -L "$bak_info" ]; then
  (ln -f "$bak_info" "$inst/BUILD-INFO.txt.rb.$$" 2>/dev/null && mv -Tf "$inst/BUILD-INFO.txt.rb.$$" "$inst/BUILD-INFO.txt") || mv -Tf "$bak_info" "$inst/BUILD-INFO.txt"
  restored=$((restored + 1))
fi
if [ -f "$bak_dno" ] && [ ! -L "$bak_dno" ]; then
  (ln -f "$bak_dno" "$inst/DO-NOT-OVERWRITE.md.rb.$$" 2>/dev/null && mv -Tf "$inst/DO-NOT-OVERWRITE.md.rb.$$" "$inst/DO-NOT-OVERWRITE.md") || mv -Tf "$bak_dno" "$inst/DO-NOT-OVERWRITE.md"
  restored=$((restored + 1))
fi
[ "$restored" -gt 0 ] || {{ echo "No verified backup files found to restore" >&2; exit 1; }}
RBEOF
systemctl --user restart -- {svc_q}
for _ in $(seq 1 30); do
  if systemctl --user is-active --quiet -- {svc_q}; then
    sleep 1
    exit 0
  fi
  sleep 0.5
done
echo "Rolled-back service {svc_q} failed to become active" >&2
exit 1"#,
        stage_rel = stage_rel,
        inst_q = shell_single_quote(install_dir),
        bb_q = shell_single_quote(bak_bin),
        ba_q = shell_single_quote(bak_assets),
        bi_q = shell_single_quote(bak_info),
        bd_q = shell_single_quote(bak_dno),
        svc_q = shell_single_quote(service_name),
    )
}

pub fn build_cleanup_script(
    stage_rel: &str,
    install_dir: &str,
    bak_bin: &str,
    bak_assets: &str,
    bak_info: &str,
    bak_dno: &str,
) -> String {
    format!(
        r#"set -euo pipefail
rm -rf -- "$HOME/{stage_rel}"
sudo -n /bin/bash -s -- {inst_q} {bb_q} {ba_q} {bi_q} {bd_q} <<'CLEOF'
set -euo pipefail
inst="$1"; keep_bin="$2"; keep_assets="$3"; keep_info="$4"; keep_dno="$5"
[ ! -L "$inst" ] && [ -d "$inst" ] || {{ echo "Invalid install dir $inst" >&2; exit 1; }}
validate_bak_path() {{
  local p="$1" pfx="$2"
  [ -n "$p" ] || return 1
  [ "$(dirname "$p")" = "$inst" ] || return 1
  case "$(basename "$p")" in
    "$pfx"*)
      local rest="${{p#"$inst/$pfx"}}"
      [ -n "$rest" ] && [ "$rest" != "." ] && [ "$rest" != ".." ] || return 1
      case "$rest" in */*) return 1 ;; esac
      return 0
      ;;
    *) return 1 ;;
  esac
}}
validate_bak_path "$keep_bin" "sunshine.bak-" || {{ echo "Invalid keep_bin: $keep_bin" >&2; exit 1; }}
validate_bak_path "$keep_assets" "assets.bak-" || {{ echo "Invalid keep_assets: $keep_assets" >&2; exit 1; }}
validate_bak_path "$keep_info" "BUILD-INFO.txt.bak-" || {{ echo "Invalid keep_info: $keep_info" >&2; exit 1; }}
validate_bak_path "$keep_dno" "DO-NOT-OVERWRITE.md.bak-" || {{ echo "Invalid keep_dno: $keep_dno" >&2; exit 1; }}

{{ ls -1dt "$inst"/sunshine.bak-* "$inst"/sunshine.bak.* 2>/dev/null || true; }} | tail -n +3 | while IFS= read -r p; do
  [ -n "$p" ] && [ "$(dirname "$p")" = "$inst" ] && [ "$p" != "$keep_bin" ] && rm -f -- "$p" || true
done
{{ ls -1dt "$inst"/assets.bak-* "$inst"/assets.bak.* 2>/dev/null || true; }} | tail -n +3 | while IFS= read -r p; do
  [ -n "$p" ] && [ "$(dirname "$p")" = "$inst" ] && [ "$p" != "$keep_assets" ] && rm -rf -- "$p" || true
done
{{ ls -1dt "$inst"/BUILD-INFO.txt.bak-* "$inst"/BUILD-INFO.txt.bak.* 2>/dev/null || true; }} | tail -n +3 | while IFS= read -r p; do
  [ -n "$p" ] && [ "$(dirname "$p")" = "$inst" ] && [ "$p" != "$keep_info" ] && rm -f -- "$p" || true
done
{{ ls -1dt "$inst"/DO-NOT-OVERWRITE.md.bak-* "$inst"/DO-NOT-OVERWRITE.md.bak.* 2>/dev/null || true; }} | tail -n +3 | while IFS= read -r p; do
  [ -n "$p" ] && [ "$(dirname "$p")" = "$inst" ] && [ "$p" != "$keep_dno" ] && rm -f -- "$p" || true
done
CLEOF"#,
        stage_rel = stage_rel,
        inst_q = shell_single_quote(install_dir),
        bb_q = shell_single_quote(bak_bin),
        ba_q = shell_single_quote(bak_assets),
        bi_q = shell_single_quote(bak_info),
        bd_q = shell_single_quote(bak_dno),
    )
}

#[allow(clippy::too_many_arguments)]
fn fail_host_deploy(
    tx: &Option<mpsc::UnboundedSender<FleetEvent>>,
    target_key: &str,
    uuid: String,
    name: String,
    host_ip: String,
    ssh_target: String,
    install_dir: String,
    service_name: String,
    previous_commit: Option<String>,
    err_msg: String,
) -> FleetHostUpdateResult {
    let result = FleetHostUpdateResult {
        uuid,
        name,
        host_ip,
        ssh_target,
        install_dir,
        service_name,
        status: "failed".into(),
        previous_commit,
        new_commit: None,
        new_version: None,
        binary_sha256: None,
        assets_manifest_sha256: None,
        pq_tls_verified: false,
        rolled_back: false,
        error: Some(err_msg.clone()),
    };
    emit_event(
        tx,
        "deploy-host",
        target_key,
        "failed",
        100,
        err_msg,
        Some(result.clone()),
    );
    result
}

fn cancelled_host_deploy(
    tx: &Option<mpsc::UnboundedSender<FleetEvent>>,
    target_key: &str,
    host: &FleetHostStatus,
    msg: String,
    emit_log_event: bool,
) -> FleetHostUpdateResult {
    let result = FleetHostUpdateResult {
        uuid: host.uuid.clone(),
        name: host.name.clone(),
        host_ip: host.host_ip.clone(),
        ssh_target: host.ssh_target.clone().unwrap_or_default(),
        install_dir: host.install_dir.clone().unwrap_or_default(),
        service_name: host.service_name.clone().unwrap_or_default(),
        status: "cancelled".into(),
        previous_commit: host.current_commit.clone(),
        new_commit: None,
        new_version: None,
        binary_sha256: None,
        assets_manifest_sha256: None,
        pq_tls_verified: false,
        rolled_back: false,
        error: None,
    };
    if emit_log_event {
        emit_event(
            tx,
            "deploy-host",
            target_key,
            "cancelled",
            100,
            msg,
            Some(result.clone()),
        );
    }
    result
}

pub(crate) async fn deploy_release_to_host(
    host: FleetHostStatus,
    release: Arc<BuiltHostRelease>,
    strict_ssh_host_key: bool,
    tx: Option<mpsc::UnboundedSender<FleetEvent>>,
    cancel: Arc<CancelRegistry>,
) -> FleetHostUpdateResult {
    let target_key = host_target_key(&host.uuid, &host.host_ip, &host.name);
    let host_aliases = host_cancel_aliases(&host);
    if cancel.is_any_cancelled(&host_aliases) {
        return cancelled_host_deploy(
            &tx,
            &target_key,
            &host,
            format!("Cancelled update for {}", host.name),
            true,
        );
    }
    let Some(ssh_target) = host.ssh_target.clone() else {
        return fail_host_deploy(
            &tx,
            &target_key,
            host.uuid,
            host.name,
            host.host_ip,
            String::new(),
            host.install_dir.unwrap_or_default(),
            host.service_name.unwrap_or_default(),
            host.current_commit,
            "Missing SSH target for host".into(),
        );
    };
    let Some(install_dir) = host.install_dir.clone() else {
        return fail_host_deploy(
            &tx,
            &target_key,
            host.uuid,
            host.name,
            host.host_ip,
            ssh_target,
            String::new(),
            host.service_name.unwrap_or_default(),
            host.current_commit,
            "Could not determine /opt install directory on host".into(),
        );
    };
    let Some(service_name) = host.service_name.clone() else {
        return fail_host_deploy(
            &tx,
            &target_key,
            host.uuid,
            host.name,
            host.host_ip,
            ssh_target,
            install_dir,
            String::new(),
            host.current_commit,
            "Could not determine Sunshine systemd user unit on host".into(),
        );
    };

    if validate_safe_host_install_dir(&install_dir).is_err()
        || validate_systemd_unit_name(&service_name).is_err()
    {
        return fail_host_deploy(
            &tx,
            &target_key,
            host.uuid,
            host.name,
            host.host_ip,
            ssh_target,
            install_dir,
            service_name,
            host.current_commit,
            "Unsafe install_dir or service_name".into(),
        );
    }

    // Re-verify Ed25519 manifest signature immediately before deployment.
    if let Err(e) = verify_release_manifest_bytes(
        &release.manifest_json,
        &release.manifest_sig,
        &release.signer_pubkey_bytes,
    ) {
        return fail_host_deploy(
            &tx,
            &target_key,
            host.uuid,
            host.name,
            host.host_ip,
            ssh_target,
            install_dir,
            service_name,
            host.current_commit,
            format!("Ed25519 manifest verification failed: {e}"),
        );
    }

    let short8 = &release.manifest.commit[..8.min(release.manifest.commit.len())];
    let stage_rel = format!(
        ".local/share/sds-installer-stage/update-{short8}-{}-{}",
        std::process::id(),
        now_unix()
    );
    let (is_build_host, attested) = match &release.origin {
        ReleaseOrigin::BuildHost(ssh) => (is_same_ssh_endpoint(&ssh_target, ssh).await, false),
        ReleaseOrigin::Attested { .. } => (false, true),
    };

    emit_event(
        &tx,
        "deploy-host",
        &target_key,
        "running",
        60,
        format!("Staging verified release {short8} on {}...", host.name),
        None,
    );

    let stage_res = tokio::select! {
        biased;
        _ = cancel.wait_any_cancelled(&host_aliases) => {
            cleanup_remote_stage(&ssh_target, strict_ssh_host_key, &stage_rel).await;
            return cancelled_host_deploy(
                &tx,
                &target_key,
                &host,
                format!("Cancelled update for {} before staging", host.name),
                true,
            );
        }
        res = prepare_remote_stage_and_check_space(
            &ssh_target,
            &host.name,
            strict_ssh_host_key,
            &stage_rel,
            &install_dir,
        ) => res,
    };
    if let Err(err_msg) = stage_res {
        return fail_host_deploy(
            &tx,
            &target_key,
            host.uuid,
            host.name,
            host.host_ip,
            ssh_target,
            install_dir,
            service_name,
            host.current_commit,
            err_msg,
        );
    }

    if !is_build_host {
        let Some(ref local_arc) = release.local_archive_path else {
            cleanup_remote_stage(&ssh_target, strict_ssh_host_key, &stage_rel).await;
            return fail_host_deploy(
                &tx,
                &target_key,
                host.uuid,
                host.name,
                host.host_ip,
                ssh_target,
                install_dir,
                service_name,
                host.current_commit,
                "Missing local cached release archive for remote transfer".into(),
            );
        };

        let local_arc_s = local_arc.to_string_lossy().into_owned();
        let remote_stage_arc =
            format_scp_remote(&ssh_target, &format!("{stage_rel}/release.tar.gz"));
        let scp_res = tokio::select! {
            biased;
            _ = cancel.wait_any_cancelled(&host_aliases) => {
                cleanup_remote_stage(&ssh_target, strict_ssh_host_key, &stage_rel).await;
                return cancelled_host_deploy(
                    &tx,
                    &target_key,
                    &host,
                    format!("Cancelled upload for {}", host.name),
                    true,
                );
            }
            res = run_scp_cmd(
                strict_ssh_host_key,
                &local_arc_s,
                &remote_stage_arc,
                Duration::from_secs(180),
            ) => res,
        };
        if let Err(e) = scp_res {
            cleanup_remote_stage(&ssh_target, strict_ssh_host_key, &stage_rel).await;
            let msg = format!("Upload to {} failed: {e}", host.name);
            return fail_host_deploy(
                &tx,
                &target_key,
                host.uuid,
                host.name,
                host.host_ip,
                ssh_target,
                install_dir,
                service_name,
                host.current_commit,
                msg,
            );
        }
    }

    // Write host-specific BUILD-INFO.txt and DO-NOT-OVERWRITE.md (referencing exact previous commit backup).
    let prev_tag = host
        .current_commit
        .as_deref()
        .map(|c| c[..8.min(c.len())].to_string())
        .unwrap_or_else(|| format!("pre-{}", now_unix()));
    let bak_note =
        format!("`sunshine.bak-{prev_tag}` / `assets.bak-{prev_tag}` (the build it replaced)");
    let dno_text = format_do_not_overwrite_md(&release.manifest, &bak_note, &release.origin);
    let bi_text = format_build_info_txt(&release.manifest, &release.origin);

    let tmp_meta = match tempfile::tempdir() {
        Ok(t) => t,
        Err(e) => {
            cleanup_remote_stage(&ssh_target, strict_ssh_host_key, &stage_rel).await;
            return fail_host_deploy(
                &tx,
                &target_key,
                host.uuid,
                host.name,
                host.host_ip,
                ssh_target,
                install_dir,
                service_name,
                host.current_commit,
                e.to_string(),
            );
        }
    };
    let bi_local = tmp_meta.path().join("BUILD-INFO.txt");
    let dno_local = tmp_meta.path().join("DO-NOT-OVERWRITE.md");
    if let Err(e) = write_atomic(&bi_local, bi_text.as_bytes(), false) {
        cleanup_remote_stage(&ssh_target, strict_ssh_host_key, &stage_rel).await;
        return fail_host_deploy(
            &tx,
            &target_key,
            host.uuid,
            host.name,
            host.host_ip,
            ssh_target,
            install_dir,
            service_name,
            host.current_commit,
            format!("Failed writing BUILD-INFO.txt: {e}"),
        );
    }
    if let Err(e) = write_atomic(&dno_local, dno_text.as_bytes(), false) {
        cleanup_remote_stage(&ssh_target, strict_ssh_host_key, &stage_rel).await;
        return fail_host_deploy(
            &tx,
            &target_key,
            host.uuid,
            host.name,
            host.host_ip,
            ssh_target,
            install_dir,
            service_name,
            host.current_commit,
            format!("Failed writing DO-NOT-OVERWRITE.md: {e}"),
        );
    }

    for f in [&bi_local, &dno_local] {
        let f_s = f.to_string_lossy().into_owned();
        let remote_stage_dir = format_scp_remote(&ssh_target, &format!("{stage_rel}/"));
        let meta_res = tokio::select! {
            biased;
            _ = cancel.wait_any_cancelled(&host_aliases) => {
                cleanup_remote_stage(&ssh_target, strict_ssh_host_key, &stage_rel).await;
                return cancelled_host_deploy(
                    &tx,
                    &target_key,
                    &host,
                    format!("Cancelled update for {} before install swap", host.name),
                    true,
                );
            }
            res = run_scp_cmd(
                strict_ssh_host_key,
                &f_s,
                &remote_stage_dir,
                Duration::from_secs(15),
            ) => res,
        };
        if let Err(e) = meta_res {
            cleanup_remote_stage(&ssh_target, strict_ssh_host_key, &stage_rel).await;
            return fail_host_deploy(
                &tx,
                &target_key,
                host.uuid,
                host.name,
                host.host_ip,
                ssh_target,
                install_dir,
                service_name,
                host.current_commit,
                e,
            );
        }
    }

    let _ = cancel.sync_now();
    if cancel.is_any_cancelled(&host_aliases) {
        cleanup_remote_stage(&ssh_target, strict_ssh_host_key, &stage_rel).await;
        return cancelled_host_deploy(
            &tx,
            &target_key,
            &host,
            format!("Cancelled update for {} before install swap", host.name),
            true,
        );
    }

    emit_event(
        &tx,
        "deploy-host",
        &target_key,
        "running",
        72,
        format!(
            "Verifying hashes & swapping {install_dir} atomically on {}...",
            host.name
        ),
        None,
    );

    let swap_script = build_swap_script(
        &stage_rel,
        &install_dir,
        &prev_tag,
        &service_name,
        &release.manifest.sunshine_sha256,
        &release.manifest.assets_manifest_sha256,
        is_build_host.then_some(release.remote_release_dir_rel.as_str()),
        (!is_build_host).then_some(release.manifest.archive_sha256.as_str()),
        attested,
    );

    let mut bak_bin = format!("{install_dir}/sunshine.bak-{prev_tag}");
    let mut bak_assets = format!("{install_dir}/assets.bak-{prev_tag}");
    let mut bak_info = format!("{install_dir}/BUILD-INFO.txt.bak-{prev_tag}");
    let mut bak_dno = format!("{install_dir}/DO-NOT-OVERWRITE.md.bak-{prev_tag}");
    let mut swap_started = false;
    let swap_out = run_ssh_stream_lines(
        &ssh_target,
        strict_ssh_host_key,
        &format!("bash -c {}", shell_single_quote(&swap_script)),
        Duration::from_secs(140),
        |line| {
            if let Some(v) = line.strip_prefix("BAK_BIN=") {
                if let Ok(valid) = validate_backup_child_path(&install_dir, "sunshine.bak-", v) {
                    bak_bin = valid;
                }
            } else if let Some(v) = line.strip_prefix("BAK_ASSETS=") {
                if let Ok(valid) = validate_backup_child_path(&install_dir, "assets.bak-", v) {
                    bak_assets = valid;
                }
            } else if let Some(v) = line.strip_prefix("BAK_INFO=") {
                if let Ok(valid) =
                    validate_backup_child_path(&install_dir, "BUILD-INFO.txt.bak-", v)
                {
                    bak_info = valid;
                }
            } else if let Some(v) = line.strip_prefix("BAK_DNO=") {
                if let Ok(valid) =
                    validate_backup_child_path(&install_dir, "DO-NOT-OVERWRITE.md.bak-", v)
                {
                    bak_dno = valid;
                }
            } else if line.trim() == "SWAP_STARTED=1" {
                swap_started = true;
            }
        },
    )
    .await;

    let (swap_ok, _, swap_err) = match swap_out {
        Ok(tuple) => tuple,
        Err(e) => (false, String::new(), e),
    };

    let mut failure_reason = (!swap_ok).then(|| format!("Swap/restart failed: {swap_err}"));
    let mut pq_tls_verified = false;

    let https_port = host.https_port.unwrap_or(47984);
    let (http_port, webui_port, rtsp_port) = derived_sunshine_ports(https_port);
    let probe_req = HostProbeRequest {
        host: host.host_ip.clone(),
        https_port,
        http_port,
        webui_port,
        rtsp_port,
        ssh_target: Some(ssh_target.clone()),
        require_pq_ssh: true,
        strict_ssh_host_key,
        ssh_cert_path: host.cert_path.clone(),
    };
    let expected_pin = host
        .pinned_cert_sha256
        .as_deref()
        .and_then(|s| validate_sha256_hex(s).ok());

    if failure_reason.is_none() {
        emit_event(
            &tx,
            "probe-host",
            &target_key,
            "running",
            86,
            format!(
                "Verifying PQ TLS 1.3 (X25519MLKEM768) & cert pin on {}...",
                host.name
            ),
            None,
        );

        for attempt in 0..7 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(1200)).await;
            }
            if let Ok(rep) = probe_host(&probe_req).await {
                let live_norm = rep
                    .cert_sha256_hex
                    .as_deref()
                    .and_then(|s| validate_sha256_hex(s).ok());
                let cert_matches_prior = match (&expected_pin, &live_norm) {
                    (Some(prev), Some(live)) => constant_time_hex_eq(prev, live),
                    (Some(_), None) => false,
                    (None, Some(_)) => true,
                    (None, None) => false,
                };
                if !rep.public_ip_warning
                    && rep.verdict == HostProbeVerdict::ReadyHardened
                    && rep.pq_tls13_ok
                    && rep.ssh_fingerprint_status == SshFingerprintStatus::Matched
                    && cert_matches_prior
                {
                    pq_tls_verified = true;
                    break;
                }
                if attempt == 6 {
                    failure_reason = Some(format!(
                        "Post-update PQ TLS health check failed (verdict={:?}, pq={}, ssh_fp={:?}, cert_match={cert_matches_prior}, pub_warn={})",
                        rep.verdict, rep.pq_tls13_ok, rep.ssh_fingerprint_status, rep.public_ip_warning
                    ));
                }
            } else if attempt == 6 {
                failure_reason = Some("Post-update PQ TLS probe timed out or errored".into());
            }
        }
    }

    if let Some(reason) = failure_reason {
        let mut rb_ok = false;
        if swap_started {
            emit_event(
                &tx,
                "rollback-host",
                &target_key,
                "warn",
                90,
                format!(
                    "Health check failed on {} ({reason}); rolling back automatically...",
                    host.name
                ),
                None,
            );

            let rb_script = build_rollback_script(
                &stage_rel,
                &install_dir,
                &bak_bin,
                &bak_assets,
                &bak_info,
                &bak_dno,
                &service_name,
            );

            let rb_cmd_ok = run_ssh_capture(
                &ssh_target,
                strict_ssh_host_key,
                &format!("bash -c {}", shell_single_quote(&rb_script)),
                Duration::from_secs(45),
            )
            .await
            .is_ok_and(|(ok, _, _)| ok);

            if rb_cmd_ok {
                let inspect_after_rb_cmd =
                    build_host_inspect_script(Some(&install_dir), Some(&service_name));
                for attempt in 0..5 {
                    if attempt > 0 {
                        tokio::time::sleep(Duration::from_millis(1000)).await;
                    }
                    let Ok(rep) = probe_host(&probe_req).await else {
                        continue;
                    };
                    let Ok((true, inspect_out, _)) = run_ssh_capture(
                        &ssh_target,
                        strict_ssh_host_key,
                        &inspect_after_rb_cmd,
                        Duration::from_secs(12),
                    )
                    .await
                    else {
                        continue;
                    };
                    let rb_parsed = parse_host_inspect_output(&inspect_out);
                    let (passed, warn_msg) = post_rollback_checks_pass(
                        &rep,
                        expected_pin.as_deref(),
                        rb_parsed.service_active,
                        rb_parsed.commit.as_deref(),
                        host.current_commit.as_deref(),
                    );
                    if passed {
                        if let Some(w) = warn_msg {
                            emit_event(
                                &tx,
                                "rollback-host",
                                &target_key,
                                "warn",
                                95,
                                format!("{}: {w}", host.name),
                                None,
                            );
                        }
                        rb_ok = true;
                        break;
                    }
                }
            }
        } else {
            cleanup_remote_stage(&ssh_target, strict_ssh_host_key, &stage_rel).await;
        }

        let result = FleetHostUpdateResult {
            uuid: host.uuid,
            name: host.name.clone(),
            host_ip: host.host_ip,
            ssh_target,
            install_dir,
            service_name,
            status: if rb_ok { "rolled_back" } else { "failed" }.into(),
            previous_commit: host.current_commit,
            new_commit: None,
            new_version: None,
            binary_sha256: None,
            assets_manifest_sha256: None,
            pq_tls_verified: false,
            rolled_back: rb_ok,
            error: Some(reason),
        };
        emit_event(
            &tx,
            "rollback-host",
            &target_key,
            if rb_ok { "rolled_back" } else { "failed" },
            100,
            if rb_ok {
                format!("Rolled back {} to previous verified build", host.name)
            } else if !swap_started {
                format!("Update failed cleanly before install swap on {}", host.name)
            } else {
                format!("Rollback failed on {}", host.name)
            },
            Some(result.clone()),
        );
        return result;
    }

    // Prune older backups beyond the newest 2 + clean staging dir so disk-constrained hosts stay lean.
    let cleanup_script = build_cleanup_script(
        &stage_rel,
        &install_dir,
        &bak_bin,
        &bak_assets,
        &bak_info,
        &bak_dno,
    );
    let _ = run_ssh_capture(
        &ssh_target,
        strict_ssh_host_key,
        &format!("bash -c {}", shell_single_quote(&cleanup_script)),
        Duration::from_secs(20),
    )
    .await;

    let result = FleetHostUpdateResult {
        uuid: host.uuid,
        name: host.name.clone(),
        host_ip: host.host_ip,
        ssh_target,
        install_dir,
        service_name,
        status: "updated".into(),
        previous_commit: host.current_commit,
        new_commit: Some(release.manifest.commit.clone()),
        new_version: Some(release.manifest.build_version.clone()),
        binary_sha256: Some(release.manifest.sunshine_sha256.clone()),
        assets_manifest_sha256: Some(release.manifest.assets_manifest_sha256.clone()),
        pq_tls_verified,
        rolled_back: false,
        error: None,
    };
    emit_event(
        &tx,
        "deploy-host",
        &target_key,
        "ok",
        100,
        format!("Updated {} to {} (PQ TLS verified)", host.name, short8),
        Some(result.clone()),
    );
    result
}

async fn build_mac_client_worktree(
    repo_root: &Path,
    moonlight_wt: &Path,
    expected_commit: &str,
    tx: Option<mpsc::UnboundedSender<FleetEvent>>,
    cancel: Arc<CancelRegistry>,
) -> Result<ClientBuildOutcome, String> {
    if current_os() != "macos" {
        return Err("Client self-build from Moonlight is supported on macOS".into());
    }
    let client_keys = vec!["client".to_string()];
    if cancel.is_any_cancelled(&client_keys) {
        emit_event(
            &tx,
            "build-client",
            "client",
            "cancelled",
            100,
            "Mac client update cancelled",
            None,
        );
        return Ok(ClientBuildOutcome::Cancelled);
    }

    emit_event(
        &tx,
        "build-client",
        "client",
        "running",
        15,
        format!(
            "Building Moonlight.app ({}) locally (-O3, no debug info)...",
            &expected_commit[..8.min(expected_commit.len())]
        ),
        None,
    );

    let builder = repo_root.join("tools/build-client-mac.sh");
    if !builder.is_file() {
        return Err(format!("Missing {}", builder.display()));
    }

    let mut cmd = Command::new("bash");
    cmd.arg(&builder)
        .arg(moonlight_wt)
        .current_dir(repo_root)
        .env("SDS_REQUIRE_CLEAN_SOURCE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_cmd_env(&mut cmd);
    configure_process_group(&mut cmd);

    let mut child = cmd
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("spawn build-client-mac: {e}"))?;
    let mut pg_guard = ProcessGroupGuard::new(child.id());
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let client_pct = Arc::new(AtomicU8::new(15));
    let client_pct_out = Arc::clone(&client_pct);
    let tx_out = tx.clone();
    let cancel_out = Arc::clone(&cancel);
    let keys_out = client_keys.clone();
    let t_out = tokio::spawn(async move {
        if let Some(out) = stdout {
            let mut lines = BufReader::new(out).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let mut emitted_milestone = false;
                if let Some((target_pct, milestone_msg)) = classify_mac_client_progress_pct(&line) {
                    if atomic_advance_pct(&client_pct_out, target_pct) {
                        emitted_milestone = true;
                        if !cancel_out.is_any_cancelled(&keys_out) {
                            emit_event(
                                &tx_out,
                                "build-client",
                                "client",
                                "running",
                                target_pct,
                                milestone_msg,
                                None,
                            );
                        }
                    }
                }
                if !emitted_milestone
                    && (line.starts_with("--") || line.starts_with("Built "))
                    && !cancel_out.is_any_cancelled(&keys_out)
                {
                    let pct_now = client_pct_out.load(Ordering::Relaxed);
                    emit_event(
                        &tx_out,
                        "build-client",
                        "client",
                        "info",
                        pct_now,
                        line,
                        None,
                    );
                }
            }
        }
    });
    let client_pct_err = Arc::clone(&client_pct);
    let tx_err = tx.clone();
    let cancel_err = Arc::clone(&cancel);
    let keys_err = client_keys.clone();
    let t_err = tokio::spawn(async move {
        let mut tail = Vec::new();
        if let Some(err) = stderr {
            let mut lines = BufReader::new(err).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if tail.len() >= 25 {
                    tail.remove(0);
                }
                tail.push(line.clone());
                if let Some((target_pct, milestone_msg)) = classify_mac_client_progress_pct(&line) {
                    if atomic_advance_pct(&client_pct_err, target_pct)
                        && !cancel_err.is_any_cancelled(&keys_err)
                    {
                        emit_event(
                            &tx_err,
                            "build-client",
                            "client",
                            "running",
                            target_pct,
                            milestone_msg,
                            None,
                        );
                    }
                }
                if !cancel_err.is_any_cancelled(&keys_err) {
                    let pct_now = client_pct_err.load(Ordering::Relaxed);
                    emit_event(
                        &tx_err,
                        "build-client",
                        "client",
                        "info",
                        pct_now,
                        line,
                        None,
                    );
                }
            }
        }
        tail
    });

    let wait_res = tokio::select! {
        biased;
        _ = cancel.wait_any_cancelled(&client_keys) => {
            drop(pg_guard);
            let _ = child.kill().await;
            let _ = child.wait().await;
            t_out.abort();
            t_err.abort();
            let _ = tokio::time::timeout(Duration::from_millis(500), t_out).await;
            let _ = tokio::time::timeout(Duration::from_millis(500), t_err).await;
            emit_event(
                &tx,
                "build-client",
                "client",
                "cancelled",
                100,
                "Mac client build cancelled",
                None,
            );
            return Ok(ClientBuildOutcome::Cancelled);
        }
        res = tokio::time::timeout(Duration::from_secs(1800), child.wait()) => res,
    };
    let status = wait_res
        .map_err(|_| "Mac client build timed out".to_string())?
        .map_err(|e| format!("wait build-client-mac: {e}"))?;
    pg_guard.disarm();
    let _ = t_out.await;
    let err_tail = t_err.await.unwrap_or_default();
    if !status.success() {
        return Err(format!(
            "tools/build-client-mac.sh failed ({status}): {}",
            err_tail.join(" | ")
        ));
    }

    let wt_name = moonlight_wt
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("invalid worktree dir name")?;
    let built_app = repo_root
        .join("build")
        .join(wt_name)
        .join("app/Moonlight.app");
    verify_macos_app_bundle(&built_app, Some(expected_commit))?;

    let _ = cancel.sync_now();
    if cancel.is_any_cancelled(&client_keys) {
        emit_event(
            &tx,
            "build-client",
            "client",
            "cancelled",
            100,
            "Mac client update cancelled",
            None,
        );
        return Ok(ClientBuildOutcome::Cancelled);
    }

    emit_event(
        &tx,
        "build-client",
        "client",
        "ok",
        85,
        format!("Built & verified {}", built_app.display()),
        None,
    );
    Ok(ClientBuildOutcome::Built(built_app))
}

pub fn verify_macos_app_bundle(
    app_path: &Path,
    expected_commit: Option<&str>,
) -> Result<(), String> {
    if !app_path.is_dir() {
        return Err(format!("App bundle missing at {}", app_path.display()));
    }
    if fs::symlink_metadata(app_path)
        .map_err(|e| e.to_string())?
        .file_type()
        .is_symlink()
    {
        return Err(format!(
            "Refusing symlinked app bundle {}",
            app_path.display()
        ));
    }
    let main_bin = app_path.join("Contents/MacOS/Moonlight");
    let info = inspect_binary_header(&main_bin).map_err(|e| e.to_string())?;
    if info.format != BinaryFormat::MachO {
        return Err("Moonlight main executable is not Mach-O".into());
    }
    let info_plist = app_path.join("Contents/Info.plist");
    let (_, bundle_id, _) = run_cmd_timeout(
        "/usr/bin/plutil",
        &[
            "-extract",
            "CFBundleIdentifier",
            "raw",
            "-o",
            "-",
            "--",
            info_plist.to_str().ok_or("non-utf8 path")?,
        ],
        Duration::from_secs(5),
    )
    .ok_or_else(|| "Failed reading CFBundleIdentifier".to_string())?;
    let bid = bundle_id.trim();
    if bid != "local.secure-desktop-stream.Moonlight" && bid != "com.moonlight-stream.Moonlight" {
        return Err(format!("Unexpected CFBundleIdentifier '{bid}'"));
    }
    let (verify_ok, _, verify_err) = run_cmd_timeout(
        "/usr/bin/codesign",
        &[
            "--verify",
            "--deep",
            "--strict",
            "--",
            app_path.to_str().ok_or("non-utf8 path")?,
        ],
        Duration::from_secs(20),
    )
    .ok_or_else(|| "codesign --verify timed out".to_string())?;
    if !verify_ok {
        return Err(format!("codesign --verify failed: {verify_err}"));
    }
    if let Some(exp) = expected_commit {
        let build_json = app_path.join("Contents/Resources/sds-build.json");
        let raw =
            fs::read(&build_json).map_err(|e| format!("read {}: {e}", build_json.display()))?;
        let parsed: ClientBuildJson =
            serde_json::from_slice(&raw).map_err(|e| format!("parse sds-build.json: {e}"))?;
        if parsed.client_dirty || !commits_match(&parsed.client_commit, exp) {
            return Err(format!(
                "Built client commit '{}' does not match clean target '{}'",
                parsed.client_commit, exp
            ));
        }
    }
    Ok(())
}

/// Runs the full one-click fleet update pipeline, streaming progress events to `tx`.
pub async fn run_fleet_update(
    req: &FleetUpdateRequest,
    tx: Option<mpsc::UnboundedSender<FleetEvent>>,
) -> Result<FleetUpdateResult, String> {
    if req.allow_unreviewed {
        return Err(
            "Refusing unreviewed build: DO-NOT-OVERWRITE.md allows only reviewed origin/main commits"
                .into(),
        );
    }

    let ssh_entries = load_ssh_config_entries();
    let saved = load_fleet_hosts_file();
    let hosts_in = if req.include_hosts {
        resolve_default_fleet_hosts(&req.hosts, &ssh_entries, &saved)
    } else {
        Vec::new()
    };
    for h in &hosts_in {
        validate_fleet_host_spec(h)?;
    }
    let build_host_ssh = if req.include_hosts {
        resolve_build_host_ssh(req.build_ssh.as_deref(), &hosts_in, &ssh_entries, &saved)?
    } else {
        None
    };
    if req.include_client
        && !req.dry_run
        && find_installed_macos_client_app(req.client_scope, req.dest_app.as_deref()).is_none()
    {
        return Err(
            "Moonlight Secure Desktop.app destination not found in ~/Applications or /Applications"
                .into(),
        );
    }

    let cancel_reg = Arc::new(CancelRegistry::with_file(req.cancel_file.clone()));
    cancel_reg.sync_now()?;

    let repo_root = resolve_sds_workspace_root(req.repo_root.as_deref())
        .ok_or_else(|| "Could not locate secure-desktop-stream repository root".to_string())?;

    emit_event(
        &tx,
        "git",
        "fleet",
        "running",
        5,
        "Fetching reviewed origin/main commits...",
        None,
    );
    let git = resolve_git_targets(
        &repo_root,
        req.no_fetch,
        req.include_hosts,
        req.include_client,
    )
    .await?;

    if req.dry_run {
        let mut host_results = Vec::new();
        for h in &hosts_in {
            host_results.push(FleetHostUpdateResult {
                uuid: h.uuid.clone(),
                name: h.name.clone(),
                host_ip: h.host_ip.clone(),
                ssh_target: h.ssh_target.clone().unwrap_or_default(),
                install_dir: h
                    .install_dir
                    .clone()
                    .unwrap_or_else(|| "/opt/secure-desktop-stream-*".into()),
                service_name: h
                    .service_name
                    .clone()
                    .unwrap_or_else(|| "sds-*-sunshine.service".into()),
                status: "dry_run".into(),
                previous_commit: h.current_commit_hint.clone(),
                new_commit: (!git.sunshine_commit.is_empty()).then(|| git.sunshine_commit.clone()),
                new_version: (!git.sunshine_version.is_empty())
                    .then(|| git.sunshine_version.clone()),
                binary_sha256: None,
                assets_manifest_sha256: None,
                pq_tls_verified: false,
                rolled_back: false,
                error: None,
            });
        }
        emit_event(
            &tx,
            "summary",
            "fleet",
            "ok",
            100,
            format!(
                "Dry-run validated: Sunshine origin/main={}, Client origin/main={}",
                git.sunshine_short, git.client_short
            ),
            None,
        );
        return Ok(FleetUpdateResult {
            ok: true,
            dry_run: true,
            summary: format!(
                "Dry-run validated: Sunshine {} -> {} host(s), Client {}",
                git.sunshine_short,
                host_results.len(),
                git.client_short
            ),
            target_sunshine_commit: (!git.sunshine_commit.is_empty())
                .then_some(git.sunshine_commit),
            target_client_commit: (!git.client_commit.is_empty()).then_some(git.client_commit),
            host_results,
            client_staged_app: None,
            client_swap_spawned: false,
            errors: Vec::new(),
        });
    }

    let _cancel_watcher = req.cancel_file.as_ref().map(|cf| {
        let cf_path = cf.clone();
        let reg = Arc::clone(&cancel_reg);
        AbortOnDrop(Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(150));
            loop {
                ticker.tick().await;
                let _ = sync_cancel_file(&cf_path, &reg);
            }
        })))
    });

    let sunshine_repo_dir = repo_root.join("sunshine");
    let client_repo_dir = repo_root.join("moonlight-qt");
    let proto_repo_dir = repo_root.join("moonlight-common-c");

    let mut errors = Vec::new();
    let mut host_statuses = Vec::new();
    if req.include_hosts {
        let mut js = JoinSet::new();
        let tv_base = (!git.sunshine_version.is_empty()).then(|| git.sunshine_version.clone());
        for (idx, spec) in hosts_in.into_iter().enumerate() {
            let tc = Some(git.sunshine_commit.clone());
            let tv = tv_base.clone();
            let strict = req.strict_ssh_host_key;
            let srepo = Some(sunshine_repo_dir.clone());
            js.spawn(async move { (idx, inspect_single_host(spec, tc, tv, strict, srepo).await) });
        }
        let mut indexed = Vec::new();
        while let Some(res) = js.join_next().await {
            match res {
                Ok(pair) => indexed.push(pair),
                Err(e) => errors.push(format!("Host inspection task panicked: {e}")),
            }
        }
        indexed.sort_by_key(|(idx, _)| *idx);
        host_statuses = indexed.into_iter().map(|(_, s)| s).collect();
    }

    let mut host_results = Vec::new();
    let mut hosts_needing_update: Vec<FleetHostStatus> = Vec::new();
    let mut attested_hosts_needing_update: Vec<FleetHostStatus> = Vec::new();
    let attested_only_hosts: Vec<(String, String)> = host_statuses
        .iter()
        .filter(|h| h.attested_only)
        .filter_map(|h| Some((h.name.clone(), h.ssh_target.clone()?)))
        .collect();
    for h in host_statuses {
        if is_non_linux_host_os(h.host_os.as_deref()) {
            let os_label = h.host_os.as_deref().unwrap_or("non-linux");
            let r = FleetHostUpdateResult {
                uuid: h.uuid.clone(),
                name: h.name.clone(),
                host_ip: h.host_ip.clone(),
                ssh_target: h.ssh_target.clone().unwrap_or_default(),
                install_dir: h.install_dir.clone().unwrap_or_default(),
                service_name: h.service_name.clone().unwrap_or_default(),
                status: if !h.update_available {
                    "up_to_date".into()
                } else {
                    "skipped".into()
                },
                previous_commit: h.current_commit.clone(),
                new_commit: h.current_commit.clone(),
                new_version: h.current_version.clone(),
                binary_sha256: None,
                assets_manifest_sha256: None,
                pq_tls_verified: h.pq_tls_ok,
                rolled_back: false,
                error: None,
            };
            let target_key = host_target_key(&h.uuid, &h.host_ip, &h.name);
            emit_event(
                &tx,
                "deploy-host",
                &target_key,
                "ok",
                100,
                format!(
                    "Skipping automated Linux SSH deployment for {os_label} host {}",
                    h.name
                ),
                Some(r.clone()),
            );
            host_results.push(r);
        } else if should_skip_up_to_date_host(&h, req.force) {
            let r = FleetHostUpdateResult {
                uuid: h.uuid.clone(),
                name: h.name.clone(),
                host_ip: h.host_ip.clone(),
                ssh_target: h.ssh_target.clone().unwrap_or_default(),
                install_dir: h.install_dir.clone().unwrap_or_default(),
                service_name: h.service_name.clone().unwrap_or_default(),
                status: "up_to_date".into(),
                previous_commit: h.current_commit.clone(),
                new_commit: h.current_commit.clone(),
                new_version: h.current_version.clone(),
                binary_sha256: h.current_binary_sha256.clone(),
                assets_manifest_sha256: None,
                pq_tls_verified: h.pq_tls_ok,
                rolled_back: false,
                error: None,
            };
            let target_key = host_target_key(&h.uuid, &h.host_ip, &h.name);
            emit_event(
                &tx,
                "deploy-host",
                &target_key,
                "ok",
                100,
                format_skip_status_message(
                    &h.name,
                    h.current_commit.as_deref(),
                    &git.sunshine_short,
                    h.commit_relation,
                ),
                Some(r.clone()),
            );
            host_results.push(r);
        } else if h.attested_only {
            if h.ssh_target.is_none() || !h.reachable {
                let err_msg = h
                    .error
                    .clone()
                    .unwrap_or_else(|| "Host is unreachable over SSH for update".into());
                errors.push(format!("{}: {err_msg}", h.name));
                let target_key = host_target_key(&h.uuid, &h.host_ip, &h.name);
                let r = fail_host_deploy(
                    &tx,
                    &target_key,
                    h.uuid.clone(),
                    h.name.clone(),
                    h.host_ip.clone(),
                    h.ssh_target.clone().unwrap_or_default(),
                    h.install_dir.clone().unwrap_or_default(),
                    h.service_name.clone().unwrap_or_default(),
                    h.current_commit.clone(),
                    err_msg,
                );
                host_results.push(r);
            } else {
                attested_hosts_needing_update.push(h);
            }
        } else if h.ssh_target.is_none() || !h.reachable {
            let err_msg = h
                .error
                .clone()
                .unwrap_or_else(|| "Host is unreachable over SSH for update".into());
            errors.push(format!("{}: {err_msg}", h.name));
            let target_key = host_target_key(&h.uuid, &h.host_ip, &h.name);
            let r = fail_host_deploy(
                &tx,
                &target_key,
                h.uuid.clone(),
                h.name.clone(),
                h.host_ip.clone(),
                h.ssh_target.clone().unwrap_or_default(),
                h.install_dir.clone().unwrap_or_default(),
                h.service_name.clone().unwrap_or_default(),
                h.current_commit.clone(),
                err_msg,
            );
            host_results.push(r);
        } else {
            hosts_needing_update.push(h);
        }
    }

    let client_status = if req.include_client {
        Some(read_installed_client_status_with_repos(
            req.client_scope,
            req.dest_app.as_deref(),
            Some(&git.client_commit),
            (!git.client_version.is_empty()).then_some(git.client_version.as_str()),
            (!git.protocol_commit.is_empty()).then_some(git.protocol_commit.as_str()),
            Some(&client_repo_dir),
            Some(&proto_repo_dir),
        ))
    } else {
        None
    };
    let client_needs_build =
        should_build_client(req.include_client, req.force, client_status.as_ref());

    // Prepare clean detached worktrees under wt/ only when a host or client build is needed,
    // holding build/.fleet-worktree.lock across shared wt/sds-release-* prep and build steps.
    let sunshine_wt = repo_root.join("wt/sds-release-sunshine");
    let moonlight_wt = repo_root.join("wt/sds-release-moonlight");
    let host_alias_groups: Vec<Vec<String>> = hosts_needing_update
        .iter()
        .map(host_cancel_aliases)
        .collect();
    let client_keys = vec!["client".to_string()];
    let need_host_build = req.include_hosts
        && !hosts_needing_update.is_empty()
        && !cancel_reg.all_groups_cancelled(&host_alias_groups);
    let need_client_wt = client_needs_build && !cancel_reg.is_any_cancelled(&client_keys);

    let build_ssh = build_host_ssh
        .or_else(|| {
            hosts_needing_update
                .iter()
                .find_map(|h| h.ssh_target.clone())
        })
        .unwrap_or_default();
    if need_host_build && build_ssh.is_empty() {
        return Err(
            "No Linux SSH build host configured; pass --build-ssh, set SDS_FLEET_BUILD_SSH, or specify an ssh_target on a fleet host."
                .into(),
        );
    }
    let mut need_local_archive = false;
    if need_host_build {
        refuse_attested_only_build_host(&build_ssh, &attested_only_hosts).await?;
        for h in &hosts_needing_update {
            let Some(ref target) = h.ssh_target else {
                need_local_archive = true;
                break;
            };
            if !is_same_ssh_endpoint(target, &build_ssh).await {
                need_local_archive = true;
                break;
            }
        }
    }
    let _wt_lock = if need_host_build || need_client_wt {
        let lock = acquire_fleet_worktree_lock(&repo_root).await?;
        let mcc_ref = repo_root.join("moonlight-common-c");
        if need_host_build {
            prepare_clean_detached_worktree(
                &repo_root.join("sunshine"),
                &sunshine_wt,
                &git.sunshine_commit,
                &[("third-party/moonlight-common-c", mcc_ref.clone())],
            )
            .await?;
        }
        if need_client_wt {
            let mq = repo_root.join("moonlight-qt");
            prepare_clean_detached_worktree(
                &mq,
                &moonlight_wt,
                &git.client_commit,
                &[
                    ("moonlight-common-c/moonlight-common-c", mcc_ref),
                    (
                        "qmdnsengine/qmdnsengine",
                        mq.join("qmdnsengine/qmdnsengine"),
                    ),
                    (
                        "app/SDL_GameControllerDB",
                        mq.join("app/SDL_GameControllerDB"),
                    ),
                ],
            )
            .await?;
        }
        Some(lock)
    } else {
        None
    };

    // Run Linux host pipeline (Sunshine build -> immediate parallel host deploys) AND Mac client build concurrently!
    let host_pipeline_fut = async {
        let mut p_results = Vec::new();
        let mut p_errors = Vec::new();
        if !req.include_hosts || hosts_needing_update.is_empty() {
            return (p_results, p_errors);
        }

        let pre_cancelled_keys: Arc<std::sync::Mutex<HashSet<String>>> =
            Arc::new(std::sync::Mutex::new(HashSet::new()));
        let pre_deploy_cancel_guard = {
            let mut rx = cancel_reg.subscribe();
            let watched: Vec<(String, String, Vec<String>)> = hosts_needing_update
                .iter()
                .map(|h| {
                    (
                        host_target_key(&h.uuid, &h.host_ip, &h.name),
                        h.name.clone(),
                        host_cancel_aliases(h),
                    )
                })
                .collect();
            let tx_w = tx.clone();
            let pre_cancelled_w = Arc::clone(&pre_cancelled_keys);
            AbortOnDrop(Some(tokio::spawn(async move {
                let mut emitted: HashSet<usize> = HashSet::new();
                loop {
                    {
                        let set = rx.borrow();
                        for (idx, (tkey, name, aliases)) in watched.iter().enumerate() {
                            if !emitted.contains(&idx) && keys_match_cancel_set(&set, aliases) {
                                emitted.insert(idx);
                                if let Ok(mut guard) = pre_cancelled_w.lock() {
                                    guard.insert(tkey.clone());
                                }
                                emit_event(
                                    &tx_w,
                                    "deploy-host",
                                    tkey,
                                    "cancelled",
                                    100,
                                    format!("Cancelled update for {name}"),
                                    None,
                                );
                            }
                        }
                    }
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            })))
        };

        let build_res = build_sunshine_release_once(
            &sunshine_wt,
            &build_ssh,
            &git,
            req.cpus,
            req.run_host_tests,
            req.force,
            req.strict_ssh_host_key,
            need_local_archive,
            &tx,
            &cancel_reg,
            &host_alias_groups,
        )
        .await;
        drop(pre_deploy_cancel_guard);
        let was_pre_cancelled = |tkey: &str| {
            pre_cancelled_keys
                .lock()
                .map(|g| g.contains(tkey))
                .unwrap_or(false)
        };

        match build_res {
            Ok(HostBuildOutcome::Built(built_release)) => {
                let release_arc: Arc<BuiltHostRelease> = Arc::from(built_release);
                let mut deploy_set = JoinSet::new();
                for host in hosts_needing_update {
                    let aliases = host_cancel_aliases(&host);
                    if cancel_reg.is_any_cancelled(&aliases) {
                        let target_key = host_target_key(&host.uuid, &host.host_ip, &host.name);
                        let emit_evt = !was_pre_cancelled(&target_key);
                        p_results.push(cancelled_host_deploy(
                            &tx,
                            &target_key,
                            &host,
                            format!("Cancelled update for {}", host.name),
                            emit_evt,
                        ));
                        continue;
                    }
                    let rel = Arc::clone(&release_arc);
                    let strict = req.strict_ssh_host_key;
                    let tx_c = tx.clone();
                    let cancel_c = Arc::clone(&cancel_reg);
                    deploy_set.spawn(async move {
                        deploy_release_to_host(host, rel, strict, tx_c, cancel_c).await
                    });
                }
                while let Some(res) = deploy_set.join_next().await {
                    match res {
                        Ok(hr) => {
                            if let Some(ref e) = hr.error {
                                p_errors.push(format!("{}: {e}", hr.name));
                            }
                            p_results.push(hr);
                        }
                        Err(e) => p_errors.push(format!("Host deploy task panicked: {e}")),
                    }
                }
            }
            Ok(HostBuildOutcome::Cancelled) => {
                for h in hosts_needing_update {
                    let target_key = host_target_key(&h.uuid, &h.host_ip, &h.name);
                    let emit_evt = !was_pre_cancelled(&target_key);
                    p_results.push(cancelled_host_deploy(
                        &tx,
                        &target_key,
                        &h,
                        format!("Cancelled update for {}", h.name),
                        emit_evt,
                    ));
                }
            }
            Err(e) => {
                let mut any_non_cancelled = false;
                for h in hosts_needing_update {
                    let target_key = host_target_key(&h.uuid, &h.host_ip, &h.name);
                    if cancel_reg.is_any_cancelled(&host_cancel_aliases(&h)) {
                        let emit_evt = !was_pre_cancelled(&target_key);
                        p_results.push(cancelled_host_deploy(
                            &tx,
                            &target_key,
                            &h,
                            format!("Cancelled update for {}", h.name),
                            emit_evt,
                        ));
                    } else {
                        if !any_non_cancelled {
                            any_non_cancelled = true;
                            p_errors.push(format!("Host build failed: {e}"));
                            emit_event(&tx, "build-host", "build-host", "failed", 100, &e, None);
                        }
                        p_results.push(fail_host_deploy(
                            &tx,
                            &target_key,
                            h.uuid,
                            h.name,
                            h.host_ip,
                            h.ssh_target.unwrap_or_default(),
                            h.install_dir.unwrap_or_default(),
                            h.service_name.unwrap_or_default(),
                            h.current_commit,
                            e.clone(),
                        ));
                    }
                }
            }
        }
        (p_results, p_errors)
    };

    let client_build_fut = async {
        if client_needs_build {
            Some(
                build_mac_client_worktree(
                    &repo_root,
                    &moonlight_wt,
                    &git.client_commit,
                    tx.clone(),
                    Arc::clone(&cancel_reg),
                )
                .await,
            )
        } else {
            if let Some(ref cs) = client_status {
                if !cs.update_available {
                    emit_event(
                        &tx,
                        "build-client",
                        "client",
                        "ok",
                        100,
                        format_skip_status_message(
                            "Mac client",
                            cs.current_commit.as_deref(),
                            &git.client_short,
                            cs.commit_relation,
                        ),
                        None,
                    );
                }
            }
            None
        }
    };

    let attested_pipeline_fut = async {
        let mut a_results = Vec::new();
        let mut a_errors = Vec::new();
        if !req.include_hosts || attested_hosts_needing_update.is_empty() {
            return (a_results, a_errors);
        }
        let mut active_hosts = Vec::new();
        for h in attested_hosts_needing_update {
            let aliases = host_cancel_aliases(&h);
            if cancel_reg.is_any_cancelled(&aliases) {
                let target_key = host_target_key(&h.uuid, &h.host_ip, &h.name);
                a_results.push(cancelled_host_deploy(
                    &tx,
                    &target_key,
                    &h,
                    format!("Cancelled update for {}", h.name),
                    true,
                ));
            } else {
                active_hosts.push(h);
            }
        }
        if active_hosts.is_empty() {
            return (a_results, a_errors);
        }
        emit_event(
            &tx,
            "release",
            "attested",
            "running",
            15,
            format!(
                "Checking signed GitHub Release for Sunshine {}...",
                git.sunshine_short
            ),
            None,
        );
        let meta = match crate::attested::resolve_github_release(Some(&git.sunshine_commit)).await {
            Ok(m) => m,
            Err(crate::attested::ReleaseResolveError::NotFound(reason)) => {
                for h in active_hosts {
                    let mut r = attested_only_skip_result(&h);
                    r.error = Some(reason.clone());
                    let target_key = host_target_key(&h.uuid, &h.host_ip, &h.name);
                    emit_event(
                        &tx,
                        "deploy-host",
                        &target_key,
                        "warn",
                        100,
                        &reason,
                        Some(r.clone()),
                    );
                    a_results.push(r);
                }
                return (a_results, a_errors);
            }
            Err(crate::attested::ReleaseResolveError::Failed(reason)) => {
                a_errors.push(format!("Signed GitHub Release lookup failed: {reason}"));
                for h in active_hosts {
                    let target_key = host_target_key(&h.uuid, &h.host_ip, &h.name);
                    a_results.push(fail_host_deploy(
                        &tx,
                        &target_key,
                        h.uuid,
                        h.name,
                        h.host_ip,
                        h.ssh_target.unwrap_or_default(),
                        h.install_dir.unwrap_or_default(),
                        h.service_name.unwrap_or_default(),
                        h.current_commit,
                        reason.clone(),
                    ));
                }
                return (a_results, a_errors);
            }
        };
        let dl_dir = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => {
                let reason = format!("create download tempdir failed: {e}");
                a_errors.push(reason.clone());
                for h in active_hosts {
                    let target_key = host_target_key(&h.uuid, &h.host_ip, &h.name);
                    a_results.push(fail_host_deploy(
                        &tx,
                        &target_key,
                        h.uuid,
                        h.name,
                        h.host_ip,
                        h.ssh_target.unwrap_or_default(),
                        h.install_dir.unwrap_or_default(),
                        h.service_name.unwrap_or_default(),
                        h.current_commit,
                        reason.clone(),
                    ));
                }
                return (a_results, a_errors);
            }
        };
        emit_event(
            &tx,
            "release",
            "attested",
            "running",
            35,
            format!(
                "Downloading & verifying signed release {} (SHA-256 {})...",
                meta.tag,
                &meta.archive_sha256[..12]
            ),
            None,
        );
        let built = match crate::attested::prepare_verified_attested_build(
            Path::new("gh"),
            &meta,
            dl_dir.path(),
        )
        .await
        {
            Ok(b) => Arc::new(b),
            Err(reason) => {
                let msg = format!("Signed release verification failed: {reason}");
                a_errors.push(msg.clone());
                for h in active_hosts {
                    let target_key = host_target_key(&h.uuid, &h.host_ip, &h.name);
                    a_results.push(fail_host_deploy(
                        &tx,
                        &target_key,
                        h.uuid,
                        h.name,
                        h.host_ip,
                        h.ssh_target.unwrap_or_default(),
                        h.install_dir.unwrap_or_default(),
                        h.service_name.unwrap_or_default(),
                        h.current_commit,
                        msg.clone(),
                    ));
                }
                return (a_results, a_errors);
            }
        };
        let mut deploy_set = JoinSet::new();
        for host in active_hosts {
            let aliases = host_cancel_aliases(&host);
            if cancel_reg.is_any_cancelled(&aliases) {
                let target_key = host_target_key(&host.uuid, &host.host_ip, &host.name);
                a_results.push(cancelled_host_deploy(
                    &tx,
                    &target_key,
                    &host,
                    format!("Cancelled update for {}", host.name),
                    true,
                ));
                continue;
            }
            let rel = Arc::clone(&built);
            let strict = req.strict_ssh_host_key;
            let tx_c = tx.clone();
            let cancel_c = Arc::clone(&cancel_reg);
            deploy_set.spawn(async move {
                deploy_release_to_host(host, rel, strict, tx_c, cancel_c).await
            });
        }
        while let Some(res) = deploy_set.join_next().await {
            match res {
                Ok(hr) => {
                    if let Some(ref e) = hr.error {
                        a_errors.push(format!("{}: {e}", hr.name));
                    }
                    a_results.push(hr);
                }
                Err(e) => a_errors.push(format!("Attested host deploy task panicked: {e}")),
            }
        }
        drop(dl_dir);
        (a_results, a_errors)
    };

    let (
        (pipeline_host_results, pipeline_host_errors),
        (attested_host_results, attested_host_errors),
        client_build_res,
    ) = tokio::join!(host_pipeline_fut, attested_pipeline_fut, client_build_fut);
    drop(_wt_lock);
    host_results.extend(pipeline_host_results);
    host_results.extend(attested_host_results);
    errors.extend(pipeline_host_errors);
    errors.extend(attested_host_errors);

    let mut client_staged_app = None;
    let mut client_swap_spawned = false;
    let mut client_cancelled = false;
    match client_build_res {
        Some(Ok(ClientBuildOutcome::Built(staged_app))) => {
            client_staged_app = Some(staged_app.display().to_string());
            let _ = cancel_reg.sync_now();
            if cancel_reg.is_any_cancelled(&client_keys) {
                client_cancelled = true;
                emit_event(
                    &tx,
                    "client-swap",
                    "client",
                    "cancelled",
                    100,
                    "Mac client update cancelled before self-swap",
                    None,
                );
            } else if !errors.is_empty() || !host_results_allow_client_swap(&host_results) {
                emit_event(
                    &tx,
                    "client-swap",
                    "client",
                    "warn",
                    95,
                    format!(
                        "Mac client built & verified at {}, skipping client self-swap because host deployment(s) failed",
                        staged_app.display()
                    ),
                    None,
                );
            } else if let Some(dest) =
                find_installed_macos_client_app(req.client_scope, req.dest_app.as_deref())
            {
                if let Err(e) = spawn_detached_client_swap(&staged_app, &dest, req.moonlight_pid) {
                    errors.push(format!("Failed spawning client swap helper: {e}"));
                } else {
                    client_swap_spawned = true;
                    emit_event(
                        &tx,
                        "client-swap",
                        "client",
                        "restarting_client",
                        95,
                        "Mac client built & verified; quitting Moonlight to swap & relaunch...",
                        None,
                    );
                }
            } else {
                errors.push(
                    "Could not determine installed Moonlight Secure Desktop.app destination".into(),
                );
            }
        }
        Some(Ok(ClientBuildOutcome::Cancelled)) => {
            client_cancelled = true;
        }
        Some(Err(e)) => {
            if cancel_reg.is_any_cancelled(&client_keys) {
                client_cancelled = true;
                emit_event(
                    &tx,
                    "build-client",
                    "client",
                    "cancelled",
                    100,
                    "Mac client build cancelled",
                    None,
                );
            } else {
                errors.push(format!("Mac client build failed: {e}"));
                emit_event(&tx, "build-client", "client", "error", 100, e, None);
            }
        }
        None => {}
    }

    let ok = errors.is_empty() && host_results_allow_client_swap(&host_results);
    let cancelled_hosts = host_results
        .iter()
        .filter(|r| r.status == "cancelled")
        .count();
    let summary = if ok {
        if cancelled_hosts > 0 || client_cancelled {
            format!(
                "Fleet update complete ({} host(s), {cancelled_hosts} host(s) cancelled, client_cancelled={client_cancelled}, client_swap={client_swap_spawned})",
                host_results.len()
            )
        } else {
            format!(
                "Fleet update complete ({} host(s), client_swap={client_swap_spawned})",
                host_results.len()
            )
        }
    } else {
        format!("Fleet update finished with errors: {}", errors.join("; "))
    };
    emit_event(
        &tx,
        "summary",
        "fleet",
        if ok { "ok" } else { "error" },
        100,
        &summary,
        None,
    );
    drop(_cancel_watcher);

    Ok(FleetUpdateResult {
        ok,
        dry_run: false,
        summary,
        target_sunshine_commit: (!git.sunshine_commit.is_empty()).then_some(git.sunshine_commit),
        target_client_commit: (!git.client_commit.is_empty()).then_some(git.client_commit),
        host_results,
        client_staged_app,
        client_swap_spawned,
        errors,
    })
}

fn spawn_detached_client_swap(
    staged_app: &Path,
    dest_app: &Path,
    wait_pid: Option<u32>,
) -> Result<(), String> {
    let exe = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let log_dir = state_log_dir()?;
    fs::create_dir_all(&log_dir).map_err(|e| format!("create log dir: {e}"))?;
    let log_file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log_dir.join("client-swap.log"))
        .map_err(|e| format!("open client-swap.log: {e}"))?;
    let err_file = log_file
        .try_clone()
        .map_err(|e| format!("clone log fd: {e}"))?;

    let mut cmd = std::process::Command::new(exe);
    cmd.arg("apply-client-swap")
        .arg("--staged-app")
        .arg(staged_app)
        .arg("--dest-app")
        .arg(dest_app);
    if let Some(pid) = wait_pid {
        cmd.arg("--wait-pid").arg(pid.to_string());
    }
    cmd.arg("--relaunch");
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(err_file));

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    cmd.spawn()
        .map_err(|e| format!("spawn apply-client-swap: {e}"))?;
    Ok(())
}

/// Applies an atomic `.app` bundle swap after waiting for Moonlight processes to exit,
/// verifies Hardened Runtime codesign, removes quarantine (explicit local build), relaunches,
/// and automatically rolls back if launch crashes immediately.
pub fn apply_macos_client_swap(
    staged_app: &Path,
    dest_app: &Path,
    wait_pid: Option<u32>,
    relaunch: bool,
) -> Result<PathBuf, String> {
    if current_os() != "macos" {
        return Err("apply-client-swap is macOS-only".into());
    }
    if dest_app.extension().and_then(|e| e.to_str()) != Some("app") {
        return Err(format!(
            "Refusing client swap destination without .app extension: {}",
            dest_app.display()
        ));
    }
    verify_macos_app_bundle(staged_app, None)?;

    let dest_parent = dest_app
        .parent()
        .ok_or_else(|| "dest_app has no parent directory".to_string())?;
    fs::create_dir_all(dest_parent)
        .map_err(|e| format!("create {}: {e}", dest_parent.display()))?;
    let canon_parent = fs::canonicalize(dest_parent)
        .map_err(|e| format!("canonicalize {}: {e}", dest_parent.display()))?;
    let dest_name = dest_app
        .file_name()
        .ok_or_else(|| "dest_app has no file name".to_string())?;
    let canon_dest_app = canon_parent.join(dest_name);
    if let Ok(meta) = fs::symlink_metadata(&canon_dest_app) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing symlink destination {}",
                canon_dest_app.display()
            ));
        }
    }

    // Keep rollback backup in a hidden same-filesystem sibling directory so LaunchServices/Spotlight
    // never indexes a duplicate Moonlight bundle, and serialize swaps via exclusive flock.
    let backup_root = canon_parent.join(".sds-client-backups");
    if let Ok(meta) = fs::symlink_metadata(&backup_root) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "Refusing non-directory or symlinked backup root {}",
                backup_root.display()
            ));
        }
    }
    fs::create_dir_all(&backup_root)
        .map_err(|e| format!("create {}: {e}", backup_root.display()))?;
    let lock_path = backup_root.join(".swap.lock");
    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing symlinked client swap lock {}",
                lock_path.display()
            ));
        }
    }
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("open swap lock {}: {e}", lock_path.display()))?;
    lock_file
        .lock()
        .map_err(|e| format!("acquire exclusive client swap lock: {e}"))?;

    // Wait up to 25 seconds for wait_pid and any Moonlight executables inside canon_dest_app to exit.
    let deadline = std::time::Instant::now() + Duration::from_secs(25);
    let dest_exec_prefix = canon_dest_app.join("Contents/MacOS/Moonlight");
    let dest_exec_str = dest_exec_prefix.to_string_lossy().to_string();
    let escaped_exec: String = dest_exec_str
        .chars()
        .flat_map(|c| {
            if matches!(
                c,
                '\\' | '.' | '+' | '*' | '?' | '[' | ']' | '(' | ')' | '{' | '}' | '^' | '$' | '|'
            ) {
                vec!['\\', c]
            } else {
                vec![c]
            }
        })
        .collect();
    let exec_regex = format!("^{escaped_exec}( |$)");
    loop {
        let pid_alive = wait_pid.filter(|p| *p > 0).is_some_and(|p| {
            run_cmd_timeout("/bin/kill", &["-0", &p.to_string()], Duration::from_secs(2))
                .is_some_and(|(ok, _, _)| ok)
        });
        let bundle_procs = run_cmd_timeout(
            "/usr/bin/pgrep",
            &["-f", "--", &exec_regex],
            Duration::from_secs(2),
        )
        .is_some_and(|(ok, _, _)| ok);

        if !pid_alive && !bundle_procs {
            break;
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "Timed out waiting for Moonlight processes under {} to quit",
                canon_dest_app.display()
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    // Re-verify staged_app and canon_dest_app metadata immediately after waiting.
    let staged_meta = fs::symlink_metadata(staged_app)
        .map_err(|e| format!("stat staged app {}: {e}", staged_app.display()))?;
    if staged_meta.file_type().is_symlink() || !staged_meta.is_dir() {
        return Err(format!(
            "Refusing symlinked or non-directory staged app {}",
            staged_app.display()
        ));
    }
    if let Ok(dest_meta) = fs::symlink_metadata(&canon_dest_app) {
        if dest_meta.file_type().is_symlink() || !dest_meta.is_dir() {
            return Err(format!(
                "Refusing symlinked or non-directory destination {}",
                canon_dest_app.display()
            ));
        }
    }

    let stage_tmp = tempfile::Builder::new()
        .prefix(".sds-swap-stage-")
        .tempdir_in(&canon_parent)
        .map_err(|e| format!("create swap staging dir: {e}"))?;
    let copied_stage = stage_tmp.path().join("Moonlight Secure Desktop.app");
    let (ditto_ok, _, ditto_err) = run_cmd_timeout(
        "/usr/bin/ditto",
        &[
            "--",
            staged_app.to_str().ok_or("non-utf8 staged path")?,
            copied_stage.to_str().ok_or("non-utf8 stage path")?,
        ],
        Duration::from_secs(60),
    )
    .ok_or_else(|| "ditto timed out".to_string())?;
    if !ditto_ok {
        return Err(format!("ditto failed: {ditto_err}"));
    }
    let _ = run_cmd_timeout(
        "/usr/bin/xattr",
        &[
            "-dr",
            "com.apple.quarantine",
            "--",
            copied_stage.to_str().ok_or("non-utf8 path")?,
        ],
        Duration::from_secs(10),
    );
    verify_macos_app_bundle(&copied_stage, None)?;

    let backup = fs::symlink_metadata(&canon_dest_app).is_ok().then(|| {
        backup_root.join(format!(
            "Moonlight-Secure-Desktop.previous.{}.{}.app",
            now_unix(),
            std::process::id()
        ))
    });
    if let Some(ref bak) = backup {
        fs::rename(&canon_dest_app, bak)
            .map_err(|e| format!("move previous app to backup: {e}"))?;
    }
    if let Err(e) = fs::rename(&copied_stage, &canon_dest_app) {
        if let Some(ref bak) = backup {
            if let Err(rb_err) = fs::rename(bak, &canon_dest_app) {
                return Err(format!(
                    "atomic swap failed ({e}) AND rollback restore failed ({rb_err}); backup remains at {}",
                    bak.display()
                ));
            }
        }
        return Err(format!("atomic swap failed: {e}"));
    }

    if relaunch {
        let open_res = run_cmd_timeout(
            "/usr/bin/open",
            &[
                "-n",
                "--",
                canon_dest_app.to_str().ok_or("non-utf8 dest path")?,
            ],
            Duration::from_secs(15),
        );
        let mut healthy = open_res.is_some_and(|(ok, _, _)| ok);
        if healthy {
            let mut appeared = false;
            let mut alive_at_end = false;
            let start = std::time::Instant::now();
            while start.elapsed() < Duration::from_secs(6) {
                std::thread::sleep(Duration::from_millis(400));
                let running = run_cmd_timeout(
                    "/usr/bin/pgrep",
                    &["-f", "--", &exec_regex],
                    Duration::from_secs(2),
                )
                .is_some_and(|(ok, _, _)| ok);
                if running {
                    appeared = true;
                    alive_at_end = true;
                } else if appeared {
                    alive_at_end = false;
                    break;
                } else {
                    alive_at_end = false;
                }
            }
            healthy = appeared && alive_at_end;
        }
        if !healthy {
            if let Some(ref bak) = backup {
                let failed_tmp = backup_root.join(format!(
                    "Moonlight-Secure-Desktop.failed.{}.{}.app",
                    now_unix(),
                    std::process::id()
                ));
                if let Err(e) = fs::rename(&canon_dest_app, &failed_tmp) {
                    return Err(format!(
                        "Relaunched Moonlight exited immediately; rollback failed moving broken bundle ({e}); backup remains at {}",
                        bak.display()
                    ));
                }
                if let Err(e) = fs::rename(bak, &canon_dest_app) {
                    let _ = fs::rename(&failed_tmp, &canon_dest_app);
                    return Err(format!(
                        "Relaunched Moonlight exited immediately; rollback failed restoring backup ({e}); backup remains at {}",
                        bak.display()
                    ));
                }
                let _ = run_cmd_timeout(
                    "/usr/bin/open",
                    &["-n", "--", canon_dest_app.to_str().unwrap_or("")],
                    Duration::from_secs(10),
                );
                return Err(
                    "Relaunched Moonlight exited immediately; rolled back to previous bundle"
                        .into(),
                );
            }
            return Err(
                "Relaunched Moonlight exited immediately (no previous bundle to restore)".into(),
            );
        }
    }

    // Prune older hidden client backups and failed dumps, keeping only the latest 1 backup on disk.
    if let Ok(entries) = fs::read_dir(&backup_root) {
        let mut old_backups: Vec<(String, PathBuf)> = Vec::new();
        let mut old_failed: Vec<(String, PathBuf)> = Vec::new();
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with("Moonlight-Secure-Desktop.previous.") {
                old_backups.push((name, e.path()));
            } else if name.starts_with("Moonlight-Secure-Desktop.failed.") {
                old_failed.push((name, e.path()));
            }
        }
        old_backups.sort_by(|a, b| b.0.cmp(&a.0));
        for (_, old_path) in old_backups.into_iter().skip(1) {
            let _ = fs::remove_dir_all(old_path);
        }
        old_failed.sort_by(|a, b| b.0.cmp(&a.0));
        for (_, old_path) in old_failed.into_iter().skip(1) {
            let _ = fs::remove_dir_all(old_path);
        }
    }

    if let Ok(exe_sha) = compute_file_sha256(&canon_dest_app.join("Contents/MacOS/Moonlight")) {
        if let Ok(support_dir) = app_support_dir() {
            let mut files = BTreeMap::new();
            files.insert("Contents/MacOS/Moonlight".into(), exe_sha.clone());
            let receipt = InstallReceipt {
                version: 1,
                component: "client".into(),
                revision: exe_sha.clone(),
                platform: "macos".into(),
                arch: current_arch().into(),
                installed_at_unix: now_unix(),
                archive_sha256: exe_sha,
                files,
            };
            if let Ok(bytes) = serde_json::to_vec_pretty(&receipt) {
                let _ = write_atomic(&support_dir.join("client-receipt.json"), &bytes, false);
            }
        }
    }

    drop(lock_file);
    Ok(canon_dest_app)
}

fn should_skip_up_to_date_host(h: &FleetHostStatus, force: bool) -> bool {
    !force
        && !h.update_available
        && h.current_commit.is_some()
        && h.reachable
        && h.pq_tls_ok
        && h.error.is_none()
}

/// A host that takes only signed releases keeps its build; the reason goes to the caller.
fn attested_only_skip_result(h: &FleetHostStatus) -> FleetHostUpdateResult {
    FleetHostUpdateResult {
        uuid: h.uuid.clone(),
        name: h.name.clone(),
        host_ip: h.host_ip.clone(),
        ssh_target: h.ssh_target.clone().unwrap_or_default(),
        install_dir: h.install_dir.clone().unwrap_or_default(),
        service_name: h.service_name.clone().unwrap_or_default(),
        status: "skipped".into(),
        previous_commit: h.current_commit.clone(),
        new_commit: h.current_commit.clone(),
        new_version: h.current_version.clone(),
        binary_sha256: h.current_binary_sha256.clone(),
        assets_manifest_sha256: None,
        pq_tls_verified: h.pq_tls_ok,
        rolled_back: false,
        error: Some(format!(
            "{} accepts only signed releases; use `sds-installer fleet-install-release`",
            h.name
        )),
    }
}

fn should_build_client(
    include_client: bool,
    force: bool,
    client_status: Option<&FleetClientStatus>,
) -> bool {
    include_client && (force || client_status.is_some_and(|c| c.update_available))
}

fn post_rollback_checks_pass(
    rep: &HostProbeReport,
    expected_pin: Option<&str>,
    service_active: bool,
    live_commit: Option<&str>,
    prev_commit: Option<&str>,
) -> (bool, Option<&'static str>) {
    if !service_active || rep.public_ip_warning || !rep.pq_tls13_ok {
        return (false, None);
    }
    if rep.ssh_fingerprint_status != SshFingerprintStatus::Matched {
        return (false, None);
    }
    let live_norm = rep
        .cert_sha256_hex
        .as_deref()
        .and_then(|s| validate_sha256_hex(s).ok());
    let cert_matches_prior = match (expected_pin, live_norm.as_deref()) {
        (Some(prev), Some(live)) => constant_time_hex_eq(prev, live),
        (Some(_), None) => false,
        (None, Some(_)) => true,
        (None, None) => false,
    };
    if !cert_matches_prior {
        return (false, None);
    }
    let commit_ok = match prev_commit {
        Some(prev) => live_commit.is_some_and(|live| commits_match(live, prev)),
        None => true,
    };
    if !commit_ok {
        return (false, None);
    }
    match rep.verdict {
        HostProbeVerdict::ReadyHardened => (true, None),
        HostProbeVerdict::ReadyNeedsPairingLockdown => (
            true,
            Some("Rolled back to ReadyNeedsPairingLockdown (HTTP pairing port 47989 is open)"),
        ),
        _ => (false, None),
    }
}

async fn acquire_fleet_worktree_lock(repo_root: &Path) -> Result<fs::File, String> {
    let build_dir = repo_root.join("build");
    let lock_path = build_dir.join(".fleet-worktree.lock");
    tokio::task::spawn_blocking(move || {
        fs::create_dir_all(&build_dir)
            .map_err(|e| format!("create {}: {e}", build_dir.display()))?;
        if let Ok(meta) = fs::symlink_metadata(&lock_path) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Refusing symlinked fleet worktree lock {}",
                    lock_path.display()
                ));
            }
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("open {}: {e}", lock_path.display()))?;
        file.lock()
            .map_err(|e| format!("acquire fleet worktree lock {}: {e}", lock_path.display()))?;
        Ok(file)
    })
    .await
    .map_err(|e| format!("fleet worktree lock task failed: {e}"))?
}

fn build_container_inner_script() -> &'static str {
    // Inside container: configure if needed, update only build/generated/sds_build_info.h when commit
    // changed (keeps Ninja cache warm!), build sunshine (+ optional tests), build web-ui, cmake --install.
    include_str!("../../tools/sunshine-container-build.sh")
}

#[allow(clippy::too_many_arguments)]
fn build_outer_build_cmd(
    cpus: u32,
    bv_q: &str,
    c_q: &str,
    v_q: &str,
    run_tests_flag: &str,
    container_inner: &str,
    short8: &str,
    container_name: &str,
) -> String {
    let cname_q = shell_single_quote(container_name);
    format!(
        "bash -c {}",
        shell_single_quote(&format!(
            r#"set -euo pipefail
mkdir -p "$HOME/build/sds" "$HOME/build/sds/cache/cpm"
cd "$HOME/build/sds"
exec 9>.build.lock
flock 9
stage="$HOME/build/sds/src/sunshine-main/build/stage-release"
rel_tmp="$HOME/build/sds/.release-{short8}.tmp.$$"
rel_dir="$HOME/build/sds/release-{short8}"
arc_tmp="$HOME/build/sds/.release-{short8}.tar.gz.tmp.$$"
arc_file="$HOME/build/sds/release-{short8}.tar.gz"
trap 'rm -rf -- "$rel_tmp" "$arc_tmp"' EXIT
RUST_ARGS=()
if [ -d "$HOME/.rustup" ] && [ -d "$HOME/.cargo" ]; then
  RUST_ARGS+=(-e RUSTUP_HOME=/rustup -e CARGO_HOME=/cargo -v "$HOME/.rustup:/rustup:ro" -v "$HOME/.cargo:/cargo")
fi
docker run --rm --name {cname_q} --user "$(id -u):$(id -g)" --cap-drop=ALL --security-opt=no-new-privileges \
  --cpus={cpus} --memory=6g --pids-limit=512 --cpu-shares=256 \
  -e HOME=/tmp -e BUILD_VERSION={bv_q} -e BRANCH=main \
  -e SDS_BUILD_COMMIT={c_q} -e SDS_BUILD_VERSION={v_q} \
  -e SDS_CPUS={cpus} -e CARGO_BUILD_JOBS={cpus} -e SDS_RUN_TESTS={run_tests} \
  -e CPM_SOURCE_CACHE=/cache/cpm -v "$HOME/build/sds/cache/cpm:/cache/cpm" \
  "${{RUST_ARGS[@]}}" \
  -v "$HOME/build/sds/src/sunshine-main:/src" -w /src sds-sunshine-deps:26.04 bash -c {inner}
rm -rf "$rel_tmp" "$arc_tmp"
mkdir -p "$rel_tmp"
install -m 0755 "$stage/usr/bin/sunshine" "$rel_tmp/sunshine"
cp -RP --no-preserve=ownership "$stage/usr/share/sunshine" "$rel_tmp/assets"
if [ -n "$(find "$rel_tmp/assets" -type l -print -quit)" ]; then
  echo "Refusing symlink inside staged assets" >&2
  exit 1
fi
bin_sha=$(sha256sum "$rel_tmp/sunshine" | awk '{{print $1}}')
ast_sha=$(cd "$rel_tmp/assets" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | awk '{{print $1}}')
printf '%s  sunshine\n%s  assets-manifest\n' "$bin_sha" "$ast_sha" > "$rel_tmp/SHA256SUMS"
rm -rf "$rel_dir"
mv -T "$rel_tmp" "$rel_dir"
tar --sort=name --owner=0 --group=0 --numeric-owner -czf "$arc_tmp" -C "$rel_dir" sunshine assets SHA256SUMS
mv -f "$arc_tmp" "$arc_file"
arc_sha=$(sha256sum "$arc_file" | awk '{{print $1}}')
printf 'BIN_SHA=%s\nASSETS_SHA=%s\nARCHIVE_SHA=%s\n' "$bin_sha" "$ast_sha" "$arc_sha""#,
            cpus = cpus,
            bv_q = bv_q,
            c_q = c_q,
            v_q = v_q,
            run_tests = run_tests_flag,
            inner = shell_single_quote(container_inner),
            short8 = short8,
            cname_q = cname_q,
        ))
    )
}

fn build_remote_prep_cmd() -> String {
    // The host checks itself: it may not be among the hosts that were inspected.
    let refuse_attested_only = format!(
        "set -euo pipefail\n\
         for m in /opt/secure-desktop-stream-*/{ATTESTED_ONLY_MARKER}; do\n\
         \x20 if [ -e \"$m\" ] || [ -L \"$m\" ]; then\n\
         \x20   echo \"$m: this host accepts only signed releases and must not build for other hosts\" >&2; exit 1\n\
         \x20 fi\n\
         done\n"
    );
    let prepare = concat!(
        "mkdir -p \"$HOME/build/sds/src\"\n",
        "exec 9>\"$HOME/build/sds/.build.lock\"\n",
        "flock 9\n",
        "cd \"$HOME/build/sds/src\"\n",
        "if [ ! -d sunshine-main ]; then\n",
        "  mkdir -p sunshine-main\n",
        "  if [ -d sunshine-combined ]; then\n",
        "    rsync -a --exclude=/.git --exclude=/build --exclude=/node_modules --link-dest=\"$HOME/build/sds/src/sunshine-combined/\" sunshine-combined/ sunshine-main/\n",
        "  elif [ -d sunshine-base ]; then\n",
        "    rsync -a --exclude=/.git --exclude=/build --exclude=/node_modules --link-dest=\"$HOME/build/sds/src/sunshine-base/\" sunshine-base/ sunshine-main/\n",
        "  fi\n",
        "fi\n",
    );
    format!(
        "bash -c {}",
        shell_single_quote(&format!("{refuse_attested_only}{prepare}"))
    )
}

fn build_remote_node_sync_cmd() -> String {
    let script = concat!(
        "set -euo pipefail\n",
        "mkdir -p \"$HOME/build/sds/src\"\n",
        "exec 9>\"$HOME/build/sds/.build.lock\"\n",
        "flock 9\n",
        "cd \"$HOME/build/sds/src\"\n",
        "rm -rf sunshine-main/src_assets/common/assets/web/Featured.vue\n",
        "if [ -f sunshine-main/package.json ]; then\n",
        "  if [ ! -f sunshine-main/node_modules/.package-lock.json ]; then\n",
        "    if [ ! -d sunshine-base/node_modules ] || [ ! -f sunshine-base/package-lock.json ]; then\n",
        "      echo 'ERROR: sunshine-main/package.json exists, but sunshine-base/node_modules is missing; cannot populate node_modules offline' >&2\n",
        "      exit 1\n",
        "    fi\n",
        "    if ! cmp -s sunshine-base/package-lock.json sunshine-main/package-lock.json; then\n",
        "      echo 'ERROR: sunshine-main/package-lock.json differs from sunshine-base/package-lock.json; refresh sunshine-base/node_modules first' >&2\n",
        "      exit 1\n",
        "    fi\n",
        "    rm -rf sunshine-main/node_modules.tmp && cp -a sunshine-base/node_modules sunshine-main/node_modules.tmp\n",
        "    rm -rf sunshine-main/node_modules && mv -T sunshine-main/node_modules.tmp sunshine-main/node_modules\n",
        "  elif [ -f sunshine-base/package-lock.json ] && ! cmp -s sunshine-base/package-lock.json sunshine-main/package-lock.json; then\n",
        "    echo 'ERROR: sunshine-main/package-lock.json differs from sunshine-base/package-lock.json; existing node_modules may be stale' >&2\n",
        "    exit 1\n",
        "  fi\n",
        "  if [ ! -d sunshine-main/node_modules ] || [ ! -f sunshine-main/node_modules/.package-lock.json ]; then\n",
        "    echo 'ERROR: sunshine-main/node_modules could not be populated while package.json exists' >&2\n",
        "    exit 1\n",
        "  fi\n",
        "fi\n",
    );
    format!("bash -c {}", shell_single_quote(script))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fleet_internal_helpers_handle_non_ascii_and_syntax() {
        assert!(!commits_match("абвгдеё", "d1c746c8"));
        assert!(!commits_match("d1c746c8", "абвгдеё1"));
        assert!(commits_match("d1c746c8abcdef0", "D1C746C8"));

        let parsed = parse_host_inspect_output(
            "SERVICE=sds-host-sunshine.service\nDIR=/opt/secure-desktop-stream-host\nACTIVE=1\n\
             ---BUILD-INFO---\ncommit=d1c746c8\ncommit=deadbeef\nbuild_version=2026.1208.1\nbuild_version=bad\n",
        );
        assert_eq!(parsed.commit.as_deref(), Some("d1c746c8"));
        assert_eq!(parsed.version.as_deref(), Some("2026.1208.1"));

        let script = build_host_inspect_script(
            Some("/opt/secure-desktop-stream-host"),
            Some("sds-host-sunshine.service"),
        );
        assert!(script.contains("systemctl --user show -p ExecStart --value --"));
        assert!(script.contains("--state=active"));
        assert!(script.contains("CERT_PATH="));
        let out = std::process::Command::new("bash")
            .args(["-n", "-c", &script])
            .output()
            .expect("spawn bash -n");
        assert!(
            out.status.success(),
            "bash -n failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn extracted_fleet_scripts_pass_bash_n_and_confinement() {
        let scripts = [
            build_stage_prep_script(
                ".local/share/sds-installer-stage/update-abcd1234-1-2",
                "/opt/secure-desktop-stream-host",
            ),
            build_swap_script(
                ".local/share/sds-installer-stage/update-abcd1234-1-2",
                "/opt/secure-desktop-stream-host",
                "11223344",
                "sds-host-sunshine.service",
                &"a".repeat(64),
                &"b".repeat(64),
                None,
                Some(&"c".repeat(64)),
                true,
            ),
            build_swap_script(
                ".local/share/sds-installer-stage/update-abcd1234-1-2",
                "/opt/secure-desktop-stream-host",
                "11223344",
                "sds-host-sunshine.service",
                &"a".repeat(64),
                &"b".repeat(64),
                Some("build/sds/release-abcd1234"),
                None,
                false,
            ),
            build_rollback_script(
                ".local/share/sds-installer-stage/update-abcd1234-1-2",
                "/opt/secure-desktop-stream-host",
                "/opt/secure-desktop-stream-host/sunshine.bak-11223344",
                "/opt/secure-desktop-stream-host/assets.bak-11223344",
                "/opt/secure-desktop-stream-host/BUILD-INFO.txt.bak-11223344",
                "/opt/secure-desktop-stream-host/DO-NOT-OVERWRITE.md.bak-11223344",
                "sds-host-sunshine.service",
            ),
            build_cleanup_script(
                ".local/share/sds-installer-stage/update-abcd1234-1-2",
                "/opt/secure-desktop-stream-host",
                "/opt/secure-desktop-stream-host/sunshine.bak-11223344",
                "/opt/secure-desktop-stream-host/assets.bak-11223344",
                "/opt/secure-desktop-stream-host/BUILD-INFO.txt.bak-11223344",
                "/opt/secure-desktop-stream-host/DO-NOT-OVERWRITE.md.bak-11223344",
            ),
        ];
        for (idx, sc) in scripts.iter().enumerate() {
            let out = std::process::Command::new("bash")
                .args(["-n", "-c", sc])
                .output()
                .expect("spawn bash -n");
            assert!(
                out.status.success(),
                "script #{idx} failed bash -n: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        // BAK_* confinement checks
        let inst = "/opt/secure-desktop-stream-host";
        assert!(validate_backup_child_path(
            inst,
            "sunshine.bak-",
            &format!("{inst}/sunshine.bak-1234")
        )
        .is_ok());
        assert!(validate_backup_child_path(
            inst,
            "sunshine.bak-",
            &format!("{inst}/sub/sunshine.bak-1234")
        )
        .is_err());
        assert!(validate_backup_child_path(
            inst,
            "sunshine.bak-",
            &format!("{inst}/sunshine.bak-1234/extra")
        )
        .is_err());
        assert!(validate_backup_child_path(
            inst,
            "DO-NOT-OVERWRITE.md.bak-",
            &format!("{inst}/BUILD-INFO.txt.bak-1234")
        )
        .is_err());
        assert!(
            validate_backup_child_path(inst, "sunshine.bak-", "/etc/sunshine.bak-1234").is_err()
        );
    }

    #[test]
    fn large_tarball_early_symlink_not_bypassed_by_sigpipe_under_pipefail() {
        use flate2::{write::GzEncoder, Compression};

        let tmp = tempfile::tempdir().unwrap();
        let tar_path = tmp.path().join("large-early-symlink.tar.gz");
        {
            let file = fs::File::create(&tar_path).unwrap();
            let enc = GzEncoder::new(file, Compression::fast());
            let mut tar = tar::Builder::new(enc);
            let mut sym = tar::Header::new_gnu();
            sym.set_entry_type(tar::EntryType::Symlink);
            sym.set_size(0);
            sym.set_cksum();
            tar.append_link(&mut sym, "assets/early_symlink", "/etc/passwd")
                .unwrap();
            // Append >2500 entries so `tar -tvzf` output exceeds OS 64KB pipe buffer.
            for i in 0..2500 {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(tar::EntryType::Regular);
                hdr.set_mode(0o644);
                hdr.set_size(1);
                hdr.set_cksum();
                let name =
                    format!("assets/very_long_directory_padding_segment_{i:04}/file_{i:04}.txt");
                tar.append_data(&mut hdr, name, &b"x"[..]).unwrap();
            }
            tar.finish().unwrap();
        }

        // Run the exact tar safety check from build_swap_script under `set -euo pipefail`.
        let cmd = format!(
            "set -euo pipefail; stage={}; \
             tv_out=$(tar -tvzf \"$stage/large-early-symlink.tar.gz\"); \
             tz_out=$(tar -tzf \"$stage/large-early-symlink.tar.gz\"); \
             if printf '%s\\n' \"$tv_out\" | grep -E '^[lhcbps]' >/dev/null || \
                printf '%s\\n' \"$tz_out\" | grep -E '^/|^\\.\\./|/\\.\\./|/\\.\\.$|^\\.\\.$' >/dev/null; then \
               echo \"Unsafe tar entry\" >&2; exit 1; \
             fi; \
             echo OK",
            shell_single_quote(tmp.path().to_str().unwrap())
        );
        let out = std::process::Command::new("bash")
            .args(["-c", &cmd])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "expected large tarball with early symlink to fail under pipefail, stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Unsafe tar entry"),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn validate_release_tarball_rejects_multi_member_gzip_and_duplicates() {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;

        let tmp = tempfile::tempdir().unwrap();
        let multi_tar = tmp.path().join("multi-member.tar.gz");
        {
            let mut out_bytes = Vec::new();
            // Member 1: completely valid tarball
            {
                let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                {
                    let mut tar = tar::Builder::new(&mut enc);
                    let mut hdr = tar::Header::new_gnu();
                    hdr.set_entry_type(tar::EntryType::Regular);
                    hdr.set_mode(0o755);
                    hdr.set_size(3);
                    hdr.set_cksum();
                    tar.append_data(&mut hdr, "sunshine", &b"ELF"[..]).unwrap();

                    let mut hdr2 = tar::Header::new_gnu();
                    hdr2.set_entry_type(tar::EntryType::Regular);
                    hdr2.set_mode(0o644);
                    hdr2.set_size(2);
                    hdr2.set_cksum();
                    tar.append_data(&mut hdr2, "assets/a.txt", &b"ok"[..])
                        .unwrap();
                    tar.finish().unwrap();
                }
                out_bytes.extend(enc.finish().unwrap());
            }
            // Member 2: concatenated gzip stream smuggling a symlink
            {
                let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                {
                    let mut tar = tar::Builder::new(&mut enc);
                    let mut sym = tar::Header::new_gnu();
                    sym.set_entry_type(tar::EntryType::Symlink);
                    sym.set_size(0);
                    sym.set_cksum();
                    tar.append_link(&mut sym, "assets/smuggled", "/etc/passwd")
                        .unwrap();
                    tar.finish().unwrap();
                }
                out_bytes.extend(enc.finish().unwrap());
            }
            fs::File::create(&multi_tar)
                .unwrap()
                .write_all(&out_bytes)
                .unwrap();
        }
        let err = validate_release_tarball_entries(&multi_tar).unwrap_err();
        assert!(
            err.contains("disallowed archive entry type")
                || err.contains("trailing non-zero data")
                || err.contains("concatenated archive"),
            "expected multi-member symlink/concatenated archive rejection, got: {err}"
        );

        // Also test split tar stream across two gzip members (no EOF zeros in member 1)
        let split_tar = tmp.path().join("split-member.tar.gz");
        {
            let mut full_tar_bytes = Vec::new();
            {
                let mut tar = tar::Builder::new(&mut full_tar_bytes);
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(tar::EntryType::Regular);
                hdr.set_mode(0o755);
                hdr.set_size(3);
                hdr.set_cksum();
                tar.append_data(&mut hdr, "sunshine", &b"ELF"[..]).unwrap();

                let mut sym = tar::Header::new_gnu();
                sym.set_entry_type(tar::EntryType::Symlink);
                sym.set_size(0);
                sym.set_cksum();
                tar.append_link(&mut sym, "assets/smuggled", "/etc/passwd")
                    .unwrap();
                tar.finish().unwrap();
            }
            let split_at = 1024;
            let mut gz_bytes = Vec::new();
            {
                let mut enc1 = GzEncoder::new(Vec::new(), Compression::default());
                enc1.write_all(&full_tar_bytes[..split_at]).unwrap();
                gz_bytes.extend(enc1.finish().unwrap());
            }
            {
                let mut enc2 = GzEncoder::new(Vec::new(), Compression::default());
                enc2.write_all(&full_tar_bytes[split_at..]).unwrap();
                gz_bytes.extend(enc2.finish().unwrap());
            }
            fs::File::create(&split_tar)
                .unwrap()
                .write_all(&gz_bytes)
                .unwrap();
        }
        let split_err = validate_release_tarball_entries(&split_tar).unwrap_err();
        assert!(
            split_err.contains("disallowed archive entry type"),
            "expected split multi-member symlink rejection, got: {split_err}"
        );

        // Duplicate entry rejection
        let dup_tar = tmp.path().join("dup.tar.gz");
        {
            let file = fs::File::create(&dup_tar).unwrap();
            let enc = GzEncoder::new(file, Compression::default());
            let mut tar = tar::Builder::new(enc);
            for body in [&b"one"[..], &b"two"[..]] {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(tar::EntryType::Regular);
                hdr.set_mode(0o644);
                hdr.set_size(3);
                hdr.set_cksum();
                tar.append_data(&mut hdr, "assets/dup.txt", body).unwrap();
            }
            tar.finish().unwrap();
        }
        let dup_err = validate_release_tarball_entries(&dup_tar).unwrap_err();
        assert!(
            dup_err.contains("Duplicate entry"),
            "expected duplicate entry error, got: {dup_err}"
        );
    }

    #[test]
    fn rollback_script_restores_do_not_overwrite_and_requires_restored_backup() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let stage_rel = ".local/share/sds-installer-stage/update-test";
        let inst = tmp.path().join("opt/secure-desktop-stream-host");
        let bin_dir = tmp.path().join("shim-bin");
        fs::create_dir_all(home.join(stage_rel)).unwrap();
        fs::create_dir_all(inst.join("assets")).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();

        // Create shims for sudo, systemctl, and GNU-compatible mv (-T/-Tf) so we can execute build_rollback_script on macOS/Linux.
        let sudo_shim = bin_dir.join("sudo");
        fs::write(&sudo_shim, "#!/usr/bin/env bash\nshift\nexec \"$@\"\n").unwrap();
        let systemctl_shim = bin_dir.join("systemctl");
        fs::write(&systemctl_shim, "#!/usr/bin/env bash\nexit 0\n").unwrap();
        let mv_shim = bin_dir.join("mv");
        fs::write(
            &mv_shim,
            "#!/usr/bin/env bash\nargs=()\nfor a in \"$@\"; do\n  case \"$a\" in\n    -Tf) args+=(-f) ;;\n    -T) ;;\n    *) args+=(\"$a\") ;;\n  esac\ndone\nexec /bin/mv \"${args[@]}\"\n",
        )
        .unwrap();
        #[cfg(unix)]
        for p in [&sudo_shim, &systemctl_shim, &mv_shim] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Write broken current files + valid backup files including DO-NOT-OVERWRITE.md
        fs::write(inst.join("sunshine"), b"broken-new-bin").unwrap();
        fs::write(inst.join("assets/new.txt"), b"new").unwrap();
        fs::write(inst.join("BUILD-INFO.txt"), b"broken-info").unwrap();
        fs::write(inst.join("DO-NOT-OVERWRITE.md"), b"broken-dno").unwrap();

        let bak_bin = inst.join("sunshine.bak-prev1234");
        let bak_assets = inst.join("assets.bak-prev1234");
        let bak_info = inst.join("BUILD-INFO.txt.bak-prev1234");
        let bak_dno = inst.join("DO-NOT-OVERWRITE.md.bak-prev1234");
        fs::write(&bak_bin, b"good-old-bin").unwrap();
        fs::create_dir_all(&bak_assets).unwrap();
        fs::write(bak_assets.join("old.txt"), b"old").unwrap();
        fs::write(&bak_info, b"good-old-info").unwrap();
        fs::write(&bak_dno, b"good-old-dno").unwrap();

        let orig_path = env::var("PATH").unwrap_or_default();
        let shim_path = format!("{}:{orig_path}", bin_dir.display());
        let rb_script = build_rollback_script(
            stage_rel,
            inst.to_str().unwrap(),
            bak_bin.to_str().unwrap(),
            bak_assets.to_str().unwrap(),
            bak_info.to_str().unwrap(),
            bak_dno.to_str().unwrap(),
            "sds-host-sunshine.service",
        );

        let out = std::process::Command::new("bash")
            .args(["-c", &rb_script])
            .env("HOME", &home)
            .env("PATH", &shim_path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "rollback script failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(fs::read(inst.join("sunshine")).unwrap(), b"good-old-bin");
        assert!(inst.join("assets/old.txt").is_file());
        assert!(!inst.join("assets/new.txt").exists());
        assert_eq!(
            fs::read(inst.join("BUILD-INFO.txt")).unwrap(),
            b"good-old-info"
        );
        assert_eq!(
            fs::read(inst.join("DO-NOT-OVERWRITE.md")).unwrap(),
            b"good-old-dno"
        );
        assert!(!home.join(stage_rel).exists());

        // Second run with missing backups must fail because restored == 0.
        let _ = fs::remove_file(&bak_bin);
        let _ = fs::remove_file(&bak_info);
        let _ = fs::remove_file(&bak_dno);
        let empty_out = std::process::Command::new("bash")
            .args(["-c", &rb_script])
            .env("HOME", &home)
            .env("PATH", &shim_path)
            .output()
            .unwrap();
        assert!(
            !empty_out.status.success(),
            "rollback with zero backups must fail"
        );
    }

    #[test]
    fn save_host_ssh_override_preserves_fields_and_takes_precedence() {
        let tmp = tempfile::tempdir().unwrap();
        let uuid = "11111111-2222-3333-4444-555555555555";
        save_host_ssh_override_in_dir(
            tmp.path(),
            uuid,
            "192.168.10.50",
            "linux-host",
            Some("/opt/secure-desktop-stream-host"),
            Some("sds-host-sunshine.service"),
        )
        .unwrap();

        // Subsequent SSH-only override with None must preserve install_dir and service_name.
        save_host_ssh_override_in_dir(
            tmp.path(),
            uuid,
            "192.168.10.50",
            "user@192.168.10.50",
            None,
            None,
        )
        .unwrap();

        let loaded = load_fleet_hosts_file_in_dir(tmp.path());
        let resolved = resolve_default_fleet_hosts(
            &[FleetHostSpec {
                uuid: uuid.into(),
                name: "linux-host".into(),
                host_ip: "192.168.10.50".into(),
                ssh_target: Some("stale-alias".into()),
                https_port: Some(47984),
                pinned_cert_sha256: None,
                install_dir: None,
                service_name: None,
                current_commit_hint: None,
                current_version_hint: None,
                host_os: None,
            }],
            &[],
            &loaded,
        );
        assert_eq!(resolved.len(), 1);
        assert_eq!(
            resolved[0].ssh_target.as_deref(),
            Some("user@192.168.10.50")
        );
        assert_eq!(
            resolved[0].install_dir.as_deref(),
            Some("/opt/secure-desktop-stream-host")
        );
        assert_eq!(
            resolved[0].service_name.as_deref(),
            Some("sds-host-sunshine.service")
        );

        let err = save_host_ssh_override_in_dir(
            tmp.path(),
            uuid,
            "192.168.10.50",
            "user@8.8.8.8",
            None,
            None,
        )
        .expect_err("public IP ssh target must be rejected at save time");
        assert!(err.contains("public IP"), "unexpected error: {err}");
        assert!(save_host_ssh_override_in_dir(
            tmp.path(),
            uuid,
            "192.168.10.50",
            "user@[2001:4860:4860::8888]",
            None,
            None,
        )
        .is_err());
    }

    #[test]
    fn ssh_config_without_hostname_matches_ip_alias_and_ssh_g_rejects_proxy() {
        let entries = parse_ssh_config_text(
            "Host 192.168.10.77\n  User sample\nHost linux-host linux-host-2\n  HostKeyAlgorithms ssh-ed25519\n",
        );
        assert_eq!(
            resolve_ssh_target_from_config("192.168.10.77", &entries).as_deref(),
            Some("192.168.10.77")
        );
        assert_eq!(
            resolve_ssh_target_from_config("192.168.10.88", &entries),
            None
        );

        assert!(parse_ssh_g_output(
            "hostname 192.168.10.50\nuser sample\nport 22\nproxycommand none\n",
            "linux-host"
        )
        .is_ok());
        assert!(parse_ssh_g_output(
            "hostname 192.168.10.50\nproxycommand nc 1.2.3.4 22\n",
            "linux-host"
        )
        .is_err());
        assert!(
            parse_ssh_g_output("hostname 192.168.10.50\nproxyjump bastion\n", "linux-host")
                .is_err()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn apply_macos_client_swap_relaunch_false_swaps_and_backs_up() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let make_signed_bundle = |dir: &Path, marker: &str| {
            let macos_dir = dir.join("Contents/MacOS");
            let res_dir = dir.join("Contents/Resources");
            fs::create_dir_all(&macos_dir).unwrap();
            fs::create_dir_all(&res_dir).unwrap();
            fs::copy("/usr/bin/true", macos_dir.join("Moonlight")).unwrap();
            #[cfg(unix)]
            fs::set_permissions(
                macos_dir.join("Moonlight"),
                fs::Permissions::from_mode(0o755),
            )
            .unwrap();
            fs::write(
                dir.join("Contents/Info.plist"),
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                 <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
                 <plist version=\"1.0\"><dict>\n\
                 <key>CFBundleIdentifier</key><string>local.secure-desktop-stream.Moonlight</string>\n\
                 <key>CFBundleExecutable</key><string>Moonlight</string>\n\
                 <key>CFBundleName</key><string>Moonlight</string>\n\
                 </dict></plist>\n",
            )
            .unwrap();
            fs::write(res_dir.join("marker.txt"), marker).unwrap();
            let sign = std::process::Command::new("/usr/bin/codesign")
                .args(["--force", "--deep", "--sign", "-", "--"])
                .arg(dir)
                .output()
                .unwrap();
            assert!(
                sign.status.success(),
                "codesign failed: {}",
                String::from_utf8_lossy(&sign.stderr)
            );
        };

        let apps_dir = tmp.path().join("Applications");
        fs::create_dir_all(&apps_dir).unwrap();
        let dest_app = apps_dir.join("Moonlight Secure Desktop.app");
        let staged_app = tmp.path().join("staged/Moonlight.app");
        make_signed_bundle(&dest_app, "old-version");
        make_signed_bundle(&staged_app, "new-version");

        let swapped = apply_macos_client_swap(&staged_app, &dest_app, None, false).unwrap();
        assert_eq!(
            fs::read_to_string(swapped.join("Contents/Resources/marker.txt")).unwrap(),
            "new-version"
        );
        verify_macos_app_bundle(&swapped, None).unwrap();

        let backup_root = swapped.parent().unwrap().join(".sds-client-backups");
        let has_prev = fs::read_dir(&backup_root).unwrap().flatten().any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("Moonlight-Secure-Desktop.previous.")
        });
        assert!(
            has_prev,
            "expected previous backup under .sds-client-backups"
        );
    }

    #[test]
    fn check_df_pm_output_enforces_free_space_threshold() {
        assert_eq!(
            check_df_pm_output("", MIN_DEPLOY_FREE_MB),
            Err(DfCheckError::NoValidRows)
        );
        assert_eq!(
            check_df_pm_output("bad line\nnotanumber /\n", MIN_DEPLOY_FREE_MB),
            Err(DfCheckError::NoValidRows)
        );
        assert_eq!(
            check_df_pm_output("250 /\n1024 /opt\n", MIN_DEPLOY_FREE_MB),
            Ok(())
        );
        assert_eq!(
            check_df_pm_output("249 /\n4096 /opt\n", MIN_DEPLOY_FREE_MB),
            Err(DfCheckError::InsufficientSpace(249, "/".to_string()))
        );
        assert_eq!(
            check_df_pm_output("1200 /home\n100 /opt\n", MIN_DEPLOY_FREE_MB),
            Err(DfCheckError::InsufficientSpace(100, "/opt".to_string()))
        );
    }

    #[test]
    fn remote_prune_cmd_preserves_nested_submodules_and_rejects_traversal() {
        let cmd = build_remote_source_prune_cmd(&[
            "third-party/wlr-protocols".into(),
            "third-party/lizardbyte-common/third-party/googletest".into(),
        ])
        .expect("valid submodules");
        assert!(cmd.contains("./third-party/wlr-protocols"));
        assert!(cmd.contains("./third-party/lizardbyte-common/third-party/googletest"));
        assert!(build_remote_source_prune_cmd(&["../escape".into()]).is_err());
        assert!(build_remote_source_prune_cmd(&["/abs/path".into()]).is_err());
    }

    #[test]
    fn remote_prune_cmd_removes_conflicts_and_readonly_stale_dirs_while_preserving_cache() {
        use std::io::Write;
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;
        use std::process::Stdio;

        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("build/sds/src/sunshine-main");
        std::fs::create_dir_all(&src).unwrap();

        // Tracked files and type-conflict fixtures:
        // 1) directory on remote where tracked path is now a regular file (dir -> file conflict)
        std::fs::create_dir_all(src.join("src/replaced_dir/nested")).unwrap();
        std::fs::write(src.join("src/replaced_dir/nested/old.txt"), b"old").unwrap();
        // 2) file on remote where tracked path is now inside a directory (file -> dir conflict)
        std::fs::write(src.join("src/became_dir"), b"stale file").unwrap();
        // 3) stale read-only directory tree & empty stale directory
        let ro_dir = src.join("third-party/Simple-Web-Server");
        let ro_nested = ro_dir.join("locked");
        std::fs::create_dir_all(&ro_nested).unwrap();
        std::fs::write(ro_nested.join("server_http.hpp"), b"stale").unwrap();
        std::fs::create_dir_all(src.join("obsolete_empty/sub")).unwrap();
        #[cfg(unix)]
        {
            std::fs::set_permissions(
                ro_nested.join("server_http.hpp"),
                std::fs::Permissions::from_mode(0o444),
            )
            .unwrap();
            std::fs::set_permissions(&ro_nested, std::fs::Permissions::from_mode(0o555)).unwrap();
            std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        }

        // Preserved paths & uninitialized submodules (+ ancestors):
        std::fs::create_dir_all(src.join(".git")).unwrap();
        std::fs::write(src.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
        std::fs::create_dir_all(src.join("build")).unwrap();
        std::fs::write(src.join("build/build.ninja"), b"# ninja\n").unwrap();
        std::fs::create_dir_all(src.join("build-linux")).unwrap();
        std::fs::write(src.join("build-linux/CMakeCache.txt"), b"ok\n").unwrap();
        std::fs::create_dir_all(src.join("cmake-build-windows")).unwrap();
        std::fs::write(src.join("cmake-build-windows/build.ninja"), b"ok\n").unwrap();
        std::fs::create_dir_all(src.join("node_modules")).unwrap();
        std::fs::write(src.join("node_modules/.package-lock.json"), b"{}\n").unwrap();
        std::fs::create_dir_all(src.join("third-party/sds-http-rs/target/release")).unwrap();
        std::fs::write(
            src.join("third-party/sds-http-rs/target/release/libsds.a"),
            b"bin",
        )
        .unwrap();
        std::fs::create_dir_all(src.join("third-party/lizardbyte-common/third-party/googletest"))
            .unwrap();
        std::fs::write(
            src.join("third-party/lizardbyte-common/third-party/googletest/gtest.h"),
            b"keep",
        )
        .unwrap();
        std::fs::write(src.join("CMakeLists.txt"), b"keep").unwrap();

        let cmd = build_remote_source_prune_cmd(&[
            "third-party/lizardbyte-common/third-party/googletest".into(),
        ])
        .unwrap();

        let manifest = b"CMakeLists.txt\0src/replaced_dir\0src/became_dir/inside.txt\0";
        let mut child = std::process::Command::new("bash")
            .args(["-c", &cmd])
            .env("HOME", tmp.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(manifest).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "prune failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        // Stale & conflict targets are removed before rsync runs
        assert!(!src.join("src/replaced_dir").exists());
        assert!(!src.join("src/became_dir").exists());
        assert!(!src.join("third-party/Simple-Web-Server").exists());
        assert!(!src.join("obsolete_empty").exists());

        // Tracked & preserved paths remain intact
        assert!(src.join("CMakeLists.txt").is_file());
        assert!(src.join(".git/HEAD").is_file());
        assert!(src.join("build/build.ninja").is_file());
        assert!(src.join("build-linux/CMakeCache.txt").is_file());
        assert!(src.join("cmake-build-windows/build.ninja").is_file());
        assert!(src.join("node_modules/.package-lock.json").is_file());
        assert!(src
            .join("third-party/sds-http-rs/target/release/libsds.a")
            .is_file());
        assert!(src
            .join("third-party/lizardbyte-common/third-party/googletest/gtest.h")
            .is_file());

        // Empty stdin must fail closed without touching CMakeLists.txt
        let mut empty_child = std::process::Command::new("bash")
            .args(["-c", &cmd])
            .env("HOME", tmp.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(empty_child.stdin.take().unwrap());
        let empty_out = empty_child.wait_with_output().unwrap();
        assert!(!empty_out.status.success());
        assert!(src.join("CMakeLists.txt").is_file());
    }

    #[test]
    fn all_remote_ssh_commands_and_heredocs_pass_bash_and_zsh_syntax_checks() {
        let swap_body = build_swap_script(
            ".local/share/sds-installer-stage/update-abcd1234-1-2",
            "/opt/secure-desktop-stream-host",
            "11223344",
            "sds-host-sunshine.service",
            &"a".repeat(64),
            &"b".repeat(64),
            None,
            Some(&"c".repeat(64)),
            true,
        );
        let swap_wrapped = format!("bash -c {}", shell_single_quote(&swap_body));
        let rollback_body = build_rollback_script(
            ".local/share/sds-installer-stage/update-abcd1234-1-2",
            "/opt/secure-desktop-stream-host",
            "/opt/secure-desktop-stream-host/sunshine.bak-11223344",
            "/opt/secure-desktop-stream-host/assets.bak-11223344",
            "/opt/secure-desktop-stream-host/BUILD-INFO.txt.bak-11223344",
            "/opt/secure-desktop-stream-host/DO-NOT-OVERWRITE.md.bak-11223344",
            "sds-host-sunshine.service",
        );
        let rollback_wrapped = format!("bash -c {}", shell_single_quote(&rollback_body));
        let cleanup_body = build_cleanup_script(
            ".local/share/sds-installer-stage/update-abcd1234-1-2",
            "/opt/secure-desktop-stream-host",
            "/opt/secure-desktop-stream-host/sunshine.bak-11223344",
            "/opt/secure-desktop-stream-host/assets.bak-11223344",
            "/opt/secure-desktop-stream-host/BUILD-INFO.txt.bak-11223344",
            "/opt/secure-desktop-stream-host/DO-NOT-OVERWRITE.md.bak-11223344",
        );
        let cleanup_wrapped = format!("bash -c {}", shell_single_quote(&cleanup_body));
        let outer_build = build_outer_build_cmd(
            2,
            "'2026.1208.1'",
            "'0123456789abcdef0123456789abcdef01234567'",
            "'2026.1208.1'",
            "1",
            build_container_inner_script(),
            "01234567",
            "sds-fleet-build-01234567-1-2",
        );

        let remote_cmds = [
            (
                "host_inspect",
                build_host_inspect_script(
                    Some("/opt/secure-desktop-stream-host"),
                    Some("sds-host-sunshine.service"),
                ),
            ),
            (
                "source_prune",
                build_remote_source_prune_cmd(&["third-party/wlr-protocols".into()]).unwrap(),
            ),
            ("prep_cmd", build_remote_prep_cmd()),
            ("node_sync_cmd", build_remote_node_sync_cmd()),
            (
                "cache_check_cmd",
                build_remote_cache_check_cmd(
                    "build/sds/release-abcd1234",
                    "build/sds/release-abcd1234.tar.gz",
                ),
            ),
            (
                "stage_prep",
                build_stage_prep_script(
                    ".local/share/sds-installer-stage/update-abcd1234-1-2",
                    "/opt/secure-desktop-stream-host",
                ),
            ),
            ("swap_wrapped", swap_wrapped),
            ("rollback_wrapped", rollback_wrapped),
            ("cleanup_wrapped", cleanup_wrapped),
            ("outer_build", outer_build),
        ];

        for (name, cmd) in &remote_cmds {
            let bash_out = std::process::Command::new("bash")
                .args(["-n", "-c", cmd])
                .output()
                .expect("spawn bash -n");
            assert!(
                bash_out.status.success(),
                "{name} failed bash -n: {}",
                String::from_utf8_lossy(&bash_out.stderr)
            );
            if Path::new("/bin/zsh").exists() {
                let zsh_out = std::process::Command::new("/bin/zsh")
                    .args(["-n", "-c", cmd])
                    .output()
                    .expect("spawn zsh -n");
                assert!(
                    zsh_out.status.success(),
                    "{name} failed zsh -n: {}",
                    String::from_utf8_lossy(&zsh_out.stderr)
                );
            }
        }

        // Also syntax-check container_inner and extracted ROOTEOF / RBEOF / CLEOF heredoc bodies directly.
        let extract_heredoc = |script: &str, marker: &str| -> String {
            let start_tag = format!("<<'{marker}'\n");
            let end_tag = format!("\n{marker}");
            let start = script
                .find(&start_tag)
                .map(|i| i + start_tag.len())
                .unwrap_or_else(|| panic!("missing start tag {marker}"));
            let rest = &script[start..];
            let end = rest
                .find(&end_tag)
                .unwrap_or_else(|| panic!("missing end tag {marker}"));
            rest[..end].to_string()
        };

        for (name, body) in [
            (
                "container_inner",
                build_container_inner_script().to_string(),
            ),
            ("ROOTEOF", extract_heredoc(&swap_body, "ROOTEOF")),
            ("RBEOF", extract_heredoc(&rollback_body, "RBEOF")),
            ("CLEOF", extract_heredoc(&cleanup_body, "CLEOF")),
        ] {
            let bash_out = std::process::Command::new("bash")
                .args(["-n", "-c", &body])
                .output()
                .expect("spawn bash -n");
            assert!(
                bash_out.status.success(),
                "heredoc {name} failed bash -n: {}",
                String::from_utf8_lossy(&bash_out.stderr)
            );
        }
    }

    #[test]
    fn rooteof_trap_exit_cleans_up_sds_new_dir_on_root_verification_exit_1() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let swap_body = build_swap_script(
            ".local/share/sds-installer-stage/update-test",
            "/opt/secure-desktop-stream-host",
            "11223344",
            "sds-host-sunshine.service",
            &"a".repeat(64),
            &"b".repeat(64),
            Some("build/sds/release-abcd1234"),
            None,
            false,
        );
        let start_tag = "<<'ROOTEOF'\n";
        let start = swap_body.find(start_tag).unwrap() + start_tag.len();
        let end = swap_body[start..].find("\nROOTEOF").unwrap();
        let rooteof = &swap_body[start..start + end];
        assert!(rooteof.contains("trap cleanup_pre_swap EXIT"));
        assert!(rooteof.contains("trap - EXIT"));

        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("stage");
        let inst = tmp.path().join("inst");
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(stage.join("assets")).unwrap();
        fs::create_dir_all(&inst).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(stage.join("sunshine"), b"not-elf-and-wrong-sha").unwrap();
        fs::write(stage.join("assets/a.txt"), b"ok").unwrap();
        fs::write(stage.join("BUILD-INFO.txt"), b"commit=abcd1234\n").unwrap();
        fs::write(stage.join("DO-NOT-OVERWRITE.md"), b"ok\n").unwrap();
        fs::write(inst.join("sunshine"), b"existing-bin").unwrap();

        // No-op chown/install/sha256sum shims so ROOTEOF creates $inst/.sds-new.$$ and then hits `exit 1`
        let install_shim = bin_dir.join("install");
        fs::write(
            &install_shim,
            "#!/usr/bin/env bash\nsrc=\"${@: -2:1}\"\ndst=\"${@: -1:1}\"\ncp -f \"$src\" \"$dst\"\n",
        )
        .unwrap();
        let chown_shim = bin_dir.join("chown");
        fs::write(&chown_shim, "#!/usr/bin/env bash\nexit 0\n").unwrap();
        let sha_shim = bin_dir.join("sha256sum");
        fs::write(
            &sha_shim,
            "#!/usr/bin/env bash\nprintf '%064d  %s\\n' 0 \"$1\"\n",
        )
        .unwrap();
        #[cfg(unix)]
        for p in [&install_shim, &chown_shim, &sha_shim] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let orig_path = env::var("PATH").unwrap_or_default();
        let shim_path = format!("{}:{orig_path}", bin_dir.display());

        let out = std::process::Command::new("/bin/bash")
            .args([
                "-s",
                "--",
                stage.to_str().unwrap(),
                inst.to_str().unwrap(),
                "11223344",
                &"f".repeat(64),
                &"e".repeat(64),
            ])
            .env("PATH", shim_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                child.stdin.take().unwrap().write_all(rooteof.as_bytes())?;
                child.wait_with_output()
            })
            .unwrap();

        assert!(
            !out.status.success(),
            "expected ROOTEOF sha256 mismatch to fail"
        );
        let leftover: Vec<String> = fs::read_dir(&inst)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            !leftover.iter().any(|n| n.starts_with(".sds-new.")),
            ".sds-new.* must be cleaned up on exit 1, found: {leftover:?}"
        );
        assert!(
            inst.join("sunshine").is_file(),
            "existing sunshine binary must remain untouched"
        );
    }

    #[test]
    fn force_flag_bypasses_cache_and_up_to_date_skips() {
        assert!(should_reuse_cached_release(false, false));
        assert!(!should_reuse_cached_release(true, false));
        assert!(!should_reuse_cached_release(false, true));
        assert!(!should_reuse_cached_release(true, true));

        let healthy_host = FleetHostStatus {
            uuid: "u1".into(),
            name: "linux-host".into(),
            host_ip: "192.168.10.50".into(),
            ssh_target: Some("linux-host".into()),
            https_port: Some(47984),
            host_os: None,
            install_dir: Some("/opt/secure-desktop-stream-host".into()),
            service_name: Some("sds-host-sunshine.service".into()),
            cert_path: None,
            reachable: true,
            service_active: true,
            pq_tls_ok: true,
            pinned_cert_sha256: Some("a".repeat(64)),
            current_commit: Some("0123456789abcdef0123456789abcdef01234567".into()),
            current_version: Some("2026.1208.1".into()),
            current_binary_sha256: Some("b".repeat(64)),
            target_commit: Some("0123456789abcdef0123456789abcdef01234567".into()),
            commit_relation: Some(CommitRelation::Equal),
            update_available: false,
            attested_only: false,
            error: None,
        };
        assert!(should_skip_up_to_date_host(&healthy_host, false));
        assert!(!should_skip_up_to_date_host(&healthy_host, true));

        let up_to_date_client = FleetClientStatus {
            installed_path: Some("/Applications/Moonlight Secure Desktop.app".into()),
            current_commit: Some("0123456789abcdef0123456789abcdef01234567".into()),
            current_version: Some("6.3.2".into()),
            current_protocol_commit: None,
            client_dirty: false,
            target_commit: Some("0123456789abcdef0123456789abcdef01234567".into()),
            target_version: Some("6.3.2".into()),
            target_protocol_commit: None,
            commit_relation: Some(CommitRelation::Equal),
            protocol_commit_relation: None,
            update_available: false,
            error: None,
        };
        assert!(!should_build_client(true, false, Some(&up_to_date_client)));
        assert!(should_build_client(true, true, Some(&up_to_date_client)));
        assert!(!should_build_client(false, true, Some(&up_to_date_client)));
    }

    #[test]
    fn host_with_the_marker_takes_only_signed_releases() {
        let inspect = build_host_inspect_script(Some("/opt/secure-desktop-stream-host"), None);
        assert!(inspect.contains(ATTESTED_ONLY_MARKER));
        let base = "SERVICE=sds-host-sunshine.service\nDIR=/opt/secure-desktop-stream-host\n";
        for (line, expected) in [
            ("ATTESTED_ONLY=1\n", true),
            ("ATTESTED_ONLY=0\n", false),
            ("", false),
        ] {
            let parsed = parse_host_inspect_output(&format!("{base}{line}"));
            assert_eq!(parsed.attested_only, expected, "{line:?}");
        }

        let host: FleetHostStatus = serde_json::from_value(serde_json::json!({
            "uuid": "u1", "name": "linux-host", "host_ip": "192.168.10.50",
            "reachable": true, "service_active": true, "pq_tls_ok": true,
            "current_commit": "0123456789abcdef0123456789abcdef01234567",
            "update_available": true, "attested_only": true,
        }))
        .unwrap();
        let skipped = attested_only_skip_result(&host);
        assert_eq!(skipped.status, "skipped");
        assert_eq!(skipped.new_commit, host.current_commit);
        assert!(skipped
            .error
            .as_deref()
            .is_some_and(|e| e.contains("fleet-install-release")));
        // The other hosts and the Mac client still update.
        assert!(host_results_allow_client_swap(&[skipped]));
    }

    #[tokio::test]
    async fn host_for_signed_releases_does_not_build_for_the_others() {
        let marked = [("stream-host".to_string(), "192.168.10.50".to_string())];
        let err = refuse_attested_only_build_host("192.168.10.50", &marked)
            .await
            .unwrap_err();
        assert!(err.contains("stream-host") && err.contains("--build-ssh"));
        let other = refuse_attested_only_build_host("192.168.10.51", &marked).await;
        assert_eq!(other, Ok(()));

        // The build host checks itself too: it may not be among the inspected hosts.
        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().join("home");
            let inst = dir.path().join("secure-desktop-stream-host");
            fs::create_dir_all(&home).unwrap();
            fs::create_dir_all(&inst).unwrap();
            let cmd =
                build_remote_prep_cmd().replace("/opt/", &format!("{}/", dir.path().display()));
            let run = || {
                let out = std::process::Command::new("bash")
                    .args(["-c", &cmd])
                    .env("HOME", &home)
                    .output()
                    .unwrap();
                String::from_utf8_lossy(&out.stderr).contains("must not build for other hosts")
            };
            fs::write(inst.join(ATTESTED_ONLY_MARKER), "x").unwrap();
            assert!(run());
            assert!(!home.join("build").exists());
            fs::remove_file(inst.join(ATTESTED_ONLY_MARKER)).unwrap();
            assert!(!run());
            assert!(home.join("build").exists());
        }
    }

    #[test]
    fn signed_release_records_its_source_next_to_the_binary() {
        let manifest = HostReleaseManifest {
            version: 1,
            source_repo: "dst0/Sunshine".into(),
            branch: "main".into(),
            commit: "0123456789abcdef0123456789abcdef01234567".into(),
            pr_head: None,
            build_version: "1.2.3".into(),
            built_utc: "2026-12-23T10:00:00Z".into(),
            sunshine_sha256: "a".repeat(64),
            assets_manifest_sha256: "b".repeat(64),
            archive_sha256: "c".repeat(64),
            archive_filename: "release.tar.gz".into(),
            signer_pubkey_hex: "d".repeat(64),
        };
        let origin = ReleaseOrigin::Attested {
            commit: "f".repeat(40),
            run_url: "https://github.com/dst0/secure-desktop-stream/actions/runs/42".into(),
        };
        let info = format_build_info_txt(&manifest, &origin);
        assert!(info.contains(&format!("release_commit={}\n", "f".repeat(40))));
        assert!(info.contains(&format!("release_sha256={}\n", "c".repeat(64))));
        let parsed = parse_host_inspect_output(&format!("---BUILD-INFO---\n{info}"));
        assert_eq!(parsed.commit.as_deref(), Some(manifest.commit.as_str()));

        let note = format_do_not_overwrite_md(&manifest, "`old`", &origin);
        for part in [
            "GitHub Actions",
            "runs/42",
            &"c".repeat(64),
            ATTESTED_ONLY_MARKER,
        ] {
            assert!(note.contains(part), "missing {part} in {note}");
        }
        assert!(!note.contains("~/build/sds"));
    }

    #[test]
    fn version_token_progress_parser_and_client_version_extraction() {
        assert_eq!(validate_version_token("6.3.2").as_deref(), Some("6.3.2"));
        assert_eq!(
            validate_version_token(" 2026.1209.063122 ").as_deref(),
            Some("2026.1209.063122")
        );
        assert_eq!(
            validate_version_token("6.3.2-rc1").as_deref(),
            Some("6.3.2-rc1")
        );
        assert!(validate_version_token("").is_none());
        assert!(validate_version_token("-1.0.0").is_none());
        assert!(validate_version_token("abc").is_none());
        assert!(validate_version_token("1.0;id").is_none());

        assert_eq!(
            parse_ninja_or_cmake_progress_pct("[0/100] foo", 25, 48),
            Some(25)
        );
        assert_eq!(
            parse_ninja_or_cmake_progress_pct("[50/100] foo", 25, 48),
            Some(36)
        );
        assert_eq!(
            parse_ninja_or_cmake_progress_pct("[100/100] foo", 25, 48),
            Some(48)
        );
        assert_eq!(
            parse_ninja_or_cmake_progress_pct("[  0%] Building", 25, 48),
            Some(25)
        );
        assert_eq!(
            parse_ninja_or_cmake_progress_pct("[ 50%] Building", 25, 48),
            Some(36)
        );
        assert_eq!(
            parse_ninja_or_cmake_progress_pct("[100%] Linking", 25, 48),
            Some(48)
        );
        assert_eq!(
            parse_ninja_or_cmake_progress_pct("[10/0] bad", 25, 48),
            None
        );
        assert_eq!(
            parse_ninja_or_cmake_progress_pct("[101/100] bad", 25, 48),
            None
        );
        assert_eq!(
            parse_ninja_or_cmake_progress_pct("[105%] bad", 25, 48),
            None
        );
        assert_eq!(
            parse_ninja_or_cmake_progress_pct("plain log line", 25, 48),
            None
        );
        assert_eq!(parse_ninja_or_cmake_progress_pct("[50/100]", 48, 25), None);
        assert_eq!(
            parse_ninja_or_cmake_progress_pct(&format!("[{}/{}]", u64::MAX, u64::MAX), 25, 48),
            Some(48)
        );
        assert_eq!(
            parse_ninja_or_cmake_progress_pct(&format!("[{}/{}]", u64::MAX / 2, u64::MAX), 25, 48),
            Some(36)
        );

        assert_eq!(
            classify_mac_client_progress_pct("-- 5000 MB free before: qmake"),
            Some((22, "Configuring Moonlight client..."))
        );
        assert_eq!(
            classify_mac_client_progress_pct("clang++ -I/opt/homebrew/include/SDL2 -c input.cpp"),
            Some((30, "Compiling Moonlight client..."))
        );
        assert_eq!(
            classify_mac_client_progress_pct("install_name_tool: warning: foo"),
            Some((55, "Deploying Qt frameworks into Moonlight.app..."))
        );
        assert_eq!(
            classify_mac_client_progress_pct("Moonlight.app: replacing existing signature"),
            Some((72, "Bundling SDL & signing Moonlight.app..."))
        );
        assert_eq!(
            classify_mac_client_progress_pct("Built /tmp/Moonlight.app"),
            Some((80, "Packaged Moonlight.app"))
        );

        let tmp = tempfile::tempdir().unwrap();
        let app_dir = tmp.path().join("Moonlight Secure Desktop.app");
        let contents = app_dir.join("Contents");
        let resources = contents.join("Resources");
        fs::create_dir_all(&resources).unwrap();
        fs::write(
            resources.join("sds-build.json"),
            r#"{"client_commit":"0123456789abcdef0123456789abcdef01234567","protocol_commit":"fedcba9876543210fedcba9876543210fedcba98","client_dirty":false,"client_version":"6.3.1"}"#,
        )
        .unwrap();

        let status_json_only = read_installed_client_status(
            InstallScope::User,
            Some(&app_dir),
            Some("abcdef1234567890abcdef1234567890abcdef12"),
            Some("6.3.2"),
            None,
        );
        assert_eq!(status_json_only.current_version.as_deref(), Some("6.3.1"));
        assert_eq!(status_json_only.target_version.as_deref(), Some("6.3.2"));
        assert_eq!(
            status_json_only.commit_relation,
            Some(CommitRelation::Unknown)
        );
        assert!(!status_json_only.update_available);

        if cfg!(target_os = "macos") {
            fs::write(
                contents.join("Info.plist"),
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>CFBundleShortVersionString</key><string>6.3.9</string></dict></plist>\n",
            )
            .unwrap();
            let status_plist = read_installed_client_status(
                InstallScope::User,
                Some(&app_dir),
                Some("0123456789abcdef0123456789abcdef01234567"),
                Some("6.3.9"),
                Some("fedcba9876543210fedcba9876543210fedcba98"),
            );
            assert_eq!(status_plist.current_version.as_deref(), Some("6.3.9"));
            assert_eq!(status_plist.target_version.as_deref(), Some("6.3.9"));
            assert!(!status_plist.update_available);
        }
    }

    #[tokio::test]
    async fn cancel_registry_parses_lines_matches_aliases_and_rejects_symlinks() {
        assert_eq!(
            parse_cancel_line("{\"target\":\"u1\"}").as_deref(),
            Some("u1")
        );
        assert_eq!(
            parse_cancel_line("{\"cmd\":\"cancel_all\"}").as_deref(),
            Some("*")
        );
        assert_eq!(parse_cancel_line("  client  ").as_deref(), Some("client"));
        assert!(parse_cancel_line("   ").is_none());
        assert!(parse_cancel_line("bad\x00key").is_none());

        let reg = Arc::new(CancelRegistry::new());
        let h1 = vec!["u1".to_string(), "192.168.10.10".to_string()];
        let h2 = vec!["u2".to_string(), "192.168.10.11".to_string()];
        let groups = vec![h1.clone(), h2.clone()];

        let reg_wake = Arc::clone(&reg);
        let h1_wake = h1.clone();
        let waiter = tokio::spawn(async move {
            reg_wake.wait_any_cancelled(&h1_wake).await;
        });

        let tmp = tempfile::tempdir().unwrap();
        let cancel_path = tmp.path().join("cancel.ndjson");
        // Missing cancel file is harmless
        assert_eq!(sync_cancel_file(&cancel_path, &reg).unwrap(), 0);

        fs::write(&cancel_path, "{\"target\":\"192.168.10.10\"}\n").unwrap();
        assert_eq!(sync_cancel_file(&cancel_path, &reg).unwrap(), 1);
        tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("wait_any_cancelled should wake immediately")
            .unwrap();
        assert!(reg.is_any_cancelled(&h1));
        assert!(!reg.is_any_cancelled(&h2));
        assert!(!reg.all_groups_cancelled(&groups));

        fs::write(&cancel_path, "{\"target\":\"192.168.10.10\"}\nu2\n").unwrap();
        assert_eq!(sync_cancel_file(&cancel_path, &reg).unwrap(), 1);
        assert!(reg.all_groups_cancelled(&groups));

        #[cfg(unix)]
        {
            let link_path = tmp.path().join("cancel-link.ndjson");
            std::os::unix::fs::symlink(&cancel_path, &link_path).unwrap();
            let err = sync_cancel_file(&link_path, &reg).unwrap_err();
            assert!(err.contains("symlink"), "got: {err}");
        }

        let oversized_path = tmp.path().join("oversized.ndjson");
        fs::write(&oversized_path, vec![b'a'; 65 * 1024]).unwrap();
        let size_err = sync_cancel_file(&oversized_path, &reg).unwrap_err();
        assert!(size_err.contains("64 KiB"), "got: {size_err}");

        let mk = |status: &str| FleetHostUpdateResult {
            uuid: "u".into(),
            name: "h".into(),
            host_ip: "192.168.10.10".into(),
            ssh_target: "h".into(),
            install_dir: "/opt/sds".into(),
            service_name: "sds.service".into(),
            status: status.into(),
            previous_commit: None,
            new_commit: None,
            new_version: None,
            binary_sha256: None,
            assets_manifest_sha256: None,
            pq_tls_verified: false,
            rolled_back: false,
            error: None,
        };
        assert!(host_results_allow_client_swap(&[
            mk("updated"),
            mk("up_to_date"),
            mk("cancelled"),
        ]));
        assert!(!host_results_allow_client_swap(&[
            mk("updated"),
            mk("failed"),
        ]));
        assert!(!host_results_allow_client_swap(&[
            mk("cancelled"),
            mk("rolled_back"),
        ]));

        // Pre-cancelled before wait_any_cancelled wakes immediately; empty groups never wake on wait_all_groups_cancelled.
        let reg_pre = Arc::new(CancelRegistry::with_file(Some(cancel_path.clone())));
        assert!(sync_cancel_file(&cancel_path, &reg_pre).unwrap() >= 1);
        tokio::time::timeout(Duration::from_millis(500), reg_pre.wait_any_cancelled(&h2))
            .await
            .expect("pre-cancelled target should wake immediately");
        assert!(tokio::time::timeout(
            Duration::from_millis(50),
            reg_pre.wait_all_groups_cancelled(&[]),
        )
        .await
        .is_err());

        // cancel_all / "*" matches any group.
        let reg_all = Arc::new(CancelRegistry::new());
        assert!(reg_all.cancel_token("*"));
        assert!(reg_all.is_any_cancelled(&["anything".into()]));
        assert!(reg_all.all_groups_cancelled(&groups));

        // format_build_info_txt -> parse_host_inspect_output round-trips build_version=.
        let sample_manifest = HostReleaseManifest {
            version: 1,
            source_repo: "dst0/Sunshine".into(),
            branch: "main".into(),
            commit: "0123456789abcdef0123456789abcdef01234567".into(),
            pr_head: None,
            build_version: "2026.1210.1".into(),
            built_utc: "2026-12-10T00:00:00Z".into(),
            sunshine_sha256: "a".repeat(64),
            assets_manifest_sha256: "b".repeat(64),
            archive_sha256: "c".repeat(64),
            archive_filename: "release-01234567.tar.gz".into(),
            signer_pubkey_hex: "d".repeat(64),
        };
        let bi_txt = format_build_info_txt(
            &sample_manifest,
            &ReleaseOrigin::BuildHost("linux-host".into()),
        );
        assert!(!bi_txt.contains("release_"));
        let inspect_raw = format!(
            "SERVICE=sds-host-sunshine.service\nDIR=/opt/secure-desktop-stream-host\n---BUILD-INFO---\n{bi_txt}"
        );
        let parsed = parse_host_inspect_output(&inspect_raw);
        assert_eq!(parsed.version.as_deref(), Some("2026.1210.1"));
        assert_eq!(
            parsed.commit.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
    }

    #[test]
    fn save_host_ssh_override_with_empty_uuid_updates_matching_by_uuid_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let uuid = "11111111-2222-3333-4444-555555555555";
        save_host_ssh_override_in_dir(
            tmp.path(),
            uuid,
            "192.168.10.50",
            "old-alias",
            Some("/opt/secure-desktop-stream-host"),
            Some("sds-host-sunshine.service"),
        )
        .unwrap();

        // Save with empty uuid for same host_ip: stale by_uuid must also be updated.
        save_host_ssh_override_in_dir(
            tmp.path(),
            "",
            "192.168.10.50",
            "user@192.168.10.50",
            None,
            None,
        )
        .unwrap();

        let loaded = load_fleet_hosts_file_in_dir(tmp.path());
        let resolved = resolve_default_fleet_hosts(
            &[FleetHostSpec {
                uuid: uuid.into(),
                name: "linux-host".into(),
                host_ip: "192.168.10.50".into(),
                ssh_target: Some("fallback".into()),
                https_port: Some(47984),
                pinned_cert_sha256: None,
                install_dir: None,
                service_name: None,
                current_commit_hint: None,
                current_version_hint: None,
                host_os: None,
            }],
            &[],
            &loaded,
        );
        assert_eq!(
            resolved[0].ssh_target.as_deref(),
            Some("user@192.168.10.50")
        );
        assert_eq!(
            resolved[0].install_dir.as_deref(),
            Some("/opt/secure-desktop-stream-host")
        );
        assert_eq!(
            resolved[0].service_name.as_deref(),
            Some("sds-host-sunshine.service")
        );
    }

    #[test]
    fn inspect_helpers_ports_offline_message_and_post_rollback_checks() {
        assert_eq!(derived_sunshine_ports(47984), (47989, 47990, 48010));
        assert_eq!(derived_sunshine_ports(48984), (48989, 48990, 49010));

        let offline_rep = HostProbeReport {
            host: "192.168.10.50".into(),
            public_ip_warning: false,
            https_port_open: false,
            pq_tls13_ok: false,
            mtls_client_auth_required: false,
            negotiated_kx_group: None,
            negotiated_cipher_suite: None,
            negotiated_tls_version: None,
            classical_kex_rejected: false,
            tls12_rejected: false,
            weak_cipher_rejected: false,
            port_47989_http_open: false,
            port_47990_webui_open: false,
            port_48010_rtsp_open: false,
            cert_sha256_hex: None,
            cert_sha384_hex: None,
            cert_sha256_fingerprint: None,
            ssh_fingerprint_status: SshFingerprintStatus::Skipped,
            ssh_cert_sha256_hex: None,
            ssh_detail: None,
            verdict: HostProbeVerdict::HostNotInstalledOrUnreachable,
            findings: Vec::new(),
            notes: Vec::new(),
        };
        let (ok, _, err) = evaluate_probe_for_inspect(&offline_rep, Some(&"a".repeat(64)));
        assert!(!ok);
        assert_eq!(
            err.as_deref(),
            Some("Sunshine service is not reachable on HTTPS")
        );

        let mut rb_rep = offline_rep.clone();
        rb_rep.https_port_open = true;
        rb_rep.pq_tls13_ok = true;
        rb_rep.classical_kex_rejected = true;
        rb_rep.tls12_rejected = true;
        rb_rep.cert_sha256_hex = Some("a".repeat(64));
        rb_rep.ssh_fingerprint_status = SshFingerprintStatus::Matched;
        rb_rep.verdict = HostProbeVerdict::ReadyNeedsPairingLockdown;

        let (rb_ok, rb_warn) = post_rollback_checks_pass(
            &rb_rep,
            Some(&"a".repeat(64)),
            true,
            Some("11223344"),
            Some("11223344abcdef0"),
        );
        assert!(rb_ok);
        assert!(rb_warn.is_some());

        // Must reject if service_active == false or commit mismatches previous commit
        assert!(
            !post_rollback_checks_pass(
                &rb_rep,
                Some(&"a".repeat(64)),
                false,
                Some("11223344"),
                Some("11223344")
            )
            .0
        );
        assert!(
            !post_rollback_checks_pass(
                &rb_rep,
                Some(&"a".repeat(64)),
                true,
                Some("deadbeef"),
                Some("11223344")
            )
            .0
        );

        let inspect_script = build_host_inspect_script(None, None);
        assert!(inspect_script.contains("$(basename \"$bin\")"));
        assert!(inspect_script.contains("c_base=$(basename \"$c\")"));
    }

    #[test]
    fn version_and_commit_match_and_ssh_config_order() {
        let c1 = "0123456789abcdef0123456789abcdef01234567";
        let c2 = "fedcba9876543210fedcba9876543210fedcba98";

        // Same commit + different version -> false
        assert!(!version_and_commit_match(
            Some("1.2.4"),
            Some("1.2.3"),
            Some(c1),
            Some(c1),
        ));
        // Same version + different commit -> false
        assert!(!version_and_commit_match(
            Some("1.2.3"),
            Some("1.2.3"),
            Some(c1),
            Some(c2),
        ));
        // Same version + same commit -> true (including optional leading `v` normalization)
        assert!(version_and_commit_match(
            Some("1.2.3"),
            Some("1.2.3"),
            Some(c1),
            Some(c1),
        ));
        assert!(version_and_commit_match(
            Some("v1.2.3"),
            Some(" 1.2.3 "),
            Some(c1),
            Some(c1),
        ));
        // CalVer vs SemVer mismatch even with matching commit -> false
        assert!(!version_and_commit_match(
            Some("0.24.0"),
            Some("2026.1208.010000"),
            Some(c1),
            Some(c1),
        ));
        // Empty target version matches solely by commit; missing cur version fails when target_ver is non-empty
        assert!(version_and_commit_match(Some(""), None, Some(c1), Some(c1),));
        assert!(!version_and_commit_match(
            Some("0.24.0"),
            None,
            Some(c1),
            Some(c1),
        ));

        // resolve_ssh_target_from_config picks earlier equal-score alias over lexicographically smaller later alias
        let entries = parse_ssh_config_text(
            "Host zeta-host\n  HostName 192.168.10.42\nHost alpha-host\n  HostName 192.168.10.42\n",
        );
        assert_eq!(
            resolve_ssh_target_from_config("192.168.10.42", &entries).as_deref(),
            Some("zeta-host")
        );

        // Local Mac client status also requires both version and commit to match.
        let tmp = tempfile::tempdir().unwrap();
        let app_dir = tmp.path().join("Moonlight Secure Desktop.app");
        let resources = app_dir.join("Contents/Resources");
        fs::create_dir_all(&resources).unwrap();
        fs::write(
            resources.join("sds-build.json"),
            format!(
                r#"{{"client_commit":"{c1}","protocol_commit":"{c2}","client_dirty":false,"client_version":"6.3.2"}}"#
            ),
        )
        .unwrap();
        let client_ver_mismatch = read_installed_client_status(
            InstallScope::User,
            Some(&app_dir),
            Some(c1),
            Some("6.3.3"),
            Some(c2),
        );
        assert!(
            client_ver_mismatch.update_available,
            "same commit with differing version must require client update"
        );
        let client_ver_match = read_installed_client_status(
            InstallScope::User,
            Some(&app_dir),
            Some(c1),
            Some("v6.3.2"),
            Some(c2),
        );
        assert!(!client_ver_match.update_available);
    }

    #[tokio::test]
    async fn inspect_single_host_handles_ssh_error_and_non_linux_hosts() {
        let target_commit = "0123456789abcdef0123456789abcdef01234567";
        let other_commit = "abcdef0123456789abcdef0123456789abcdef01";

        // 1. Linux host with matching version+commit and SSH error -> update_available == false, error.is_some()
        let closed_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let linux_no_ssh = FleetHostSpec {
            uuid: "u-linux-1".into(),
            name: "linux-no-ssh".into(),
            host_ip: "127.0.0.1".into(),
            ssh_target: None,
            https_port: Some(closed_port),
            pinned_cert_sha256: None,
            install_dir: None,
            service_name: None,
            current_commit_hint: Some(target_commit.into()),
            current_version_hint: Some("0.24.0".into()),
            host_os: None,
        };
        let status_no_ssh = inspect_single_host(
            linux_no_ssh,
            Some(target_commit.into()),
            Some("0.24.0".into()),
            false,
            None,
        )
        .await;
        assert!(!status_no_ssh.update_available);
        assert!(status_no_ssh.error.is_some());

        let linux_ssh_err = FleetHostSpec {
            uuid: "u-linux-2".into(),
            name: "linux-ssh-err".into(),
            host_ip: "127.0.0.1".into(),
            ssh_target: Some("8.8.8.8".into()), // rejected by verify_ssh_target_is_lan before spawning ssh
            https_port: Some(closed_port),
            pinned_cert_sha256: None,
            install_dir: None,
            service_name: None,
            current_commit_hint: Some(target_commit.into()),
            current_version_hint: Some("0.24.0".into()),
            host_os: Some("linux".into()),
        };
        let status_ssh_err = inspect_single_host(
            linux_ssh_err,
            Some(target_commit.into()),
            Some("0.24.0".into()),
            false,
            None,
        )
        .await;
        assert!(!status_ssh_err.update_available);
        assert!(status_ssh_err.error.is_some());

        // 2. Windows host skips Linux SSH probe (even with ProxyJump-style target) and evaluates update_available by version + strictly newer commit
        let win_matching = FleetHostSpec {
            uuid: "u-win-1".into(),
            name: "windows-host".into(),
            host_ip: "127.0.0.1".into(),
            ssh_target: Some("win-via-proxyjump".into()),
            https_port: Some(closed_port),
            pinned_cert_sha256: None,
            install_dir: None,
            service_name: None,
            current_commit_hint: Some(target_commit.into()),
            current_version_hint: Some("v0.24.0".into()),
            host_os: Some("windows".into()),
        };
        let win_status_ok = inspect_single_host(
            win_matching.clone(),
            Some(target_commit.into()),
            Some("0.24.0".into()),
            false,
            None,
        )
        .await;
        assert!(!win_status_ok.update_available);
        assert_eq!(win_status_ok.commit_relation, Some(CommitRelation::Equal));
        assert_eq!(win_status_ok.error, None);
        assert_eq!(win_status_ok.host_os.as_deref(), Some("windows"));

        // Version mismatch on equal commit -> update_available == true, error == None
        let win_status_ver_mismatch = inspect_single_host(
            win_matching,
            Some(target_commit.into()),
            Some("0.25.0".into()),
            false,
            None,
        )
        .await;
        assert!(win_status_ver_mismatch.update_available);
        assert_eq!(
            win_status_ver_mismatch.commit_relation,
            Some(CommitRelation::Equal)
        );
        assert_eq!(win_status_ver_mismatch.error, None);

        // Unverifiable commit mismatch (no repo ancestry) -> fail-closed update_available == false, error == None
        let win_commit_mismatch = FleetHostSpec {
            current_commit_hint: Some(other_commit.into()),
            current_version_hint: Some("0.24.0".into()),
            ssh_target: None,
            ..FleetHostSpec {
                uuid: "u-win-2".into(),
                name: "windows-host-2".into(),
                host_ip: "127.0.0.1".into(),
                ssh_target: None,
                https_port: Some(closed_port),
                pinned_cert_sha256: None,
                install_dir: None,
                service_name: None,
                current_commit_hint: None,
                current_version_hint: None,
                host_os: Some("windows".into()),
            }
        };
        let win_status_commit_mismatch = inspect_single_host(
            win_commit_mismatch,
            Some(target_commit.into()),
            Some("0.24.0".into()),
            false,
            None,
        )
        .await;
        assert!(!win_status_commit_mismatch.update_available);
        assert_eq!(
            win_status_commit_mismatch.commit_relation,
            Some(CommitRelation::Unknown)
        );
        assert_eq!(win_status_commit_mismatch.error, None);
    }

    #[tokio::test]
    async fn strictly_newer_commit_relation_controls_update_available() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        let git_ok = |args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git_ok(&["init", "-b", "main"]);
        fs::write(repo.join("f.txt"), "base\n").unwrap();
        git_ok(&["add", "f.txt"]);
        git_ok(&["commit", "-m", "base"]);
        let c_base = git_ok(&["rev-parse", "HEAD"]);

        fs::write(repo.join("f.txt"), "main-2\n").unwrap();
        git_ok(&["add", "f.txt"]);
        git_ok(&["commit", "-m", "main-2"]);
        let c_target = git_ok(&["rev-parse", "HEAD"]);

        fs::write(repo.join("f.txt"), "ahead-3\n").unwrap();
        git_ok(&["add", "f.txt"]);
        git_ok(&["commit", "-m", "ahead-3"]);
        let c_ahead = git_ok(&["rev-parse", "HEAD"]);

        git_ok(&["checkout", "-b", "side", &c_base]);
        fs::write(repo.join("side.txt"), "div\n").unwrap();
        git_ok(&["add", "side.txt"]);
        git_ok(&["commit", "-m", "side"]);
        let c_diverged = git_ok(&["rev-parse", "HEAD"]);

        let c_missing = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

        assert_eq!(
            classify_commit_relation_async(Some(&repo), Some(&c_base), Some(&c_target)).await,
            CommitRelation::Behind
        );
        assert_eq!(
            classify_commit_relation_async(Some(&repo), Some(&c_target), Some(&c_target)).await,
            CommitRelation::Equal
        );
        assert_eq!(
            classify_commit_relation_async(Some(&repo), Some(&c_ahead), Some(&c_target)).await,
            CommitRelation::Ahead
        );
        assert_eq!(
            classify_commit_relation_async(Some(&repo), Some(&c_diverged), Some(&c_target)).await,
            CommitRelation::Diverged
        );
        assert_eq!(
            classify_commit_relation_async(Some(&repo), Some(c_missing), Some(&c_target)).await,
            CommitRelation::Unknown
        );

        let closed_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);
        let mk_win = |commit: &str| FleetHostSpec {
            uuid: "u-win".into(),
            name: "win".into(),
            host_ip: "127.0.0.1".into(),
            ssh_target: None,
            https_port: Some(closed_port),
            pinned_cert_sha256: None,
            install_dir: None,
            service_name: None,
            current_commit_hint: Some(commit.into()),
            current_version_hint: Some("0.1.2".into()),
            host_os: Some("windows".into()),
        };

        let s_behind = inspect_single_host(
            mk_win(&c_base),
            Some(c_target.clone()),
            Some("0.1.2".into()),
            false,
            Some(repo.clone()),
        )
        .await;
        assert!(s_behind.update_available);
        assert_eq!(s_behind.commit_relation, Some(CommitRelation::Behind));

        let s_ahead = inspect_single_host(
            mk_win(&c_ahead),
            Some(c_target.clone()),
            Some("0.1.2".into()),
            false,
            Some(repo.clone()),
        )
        .await;
        assert!(!s_ahead.update_available);
        assert_eq!(s_ahead.commit_relation, Some(CommitRelation::Ahead));

        let s_div = inspect_single_host(
            mk_win(&c_diverged),
            Some(c_target.clone()),
            Some("0.1.2".into()),
            false,
            Some(repo.clone()),
        )
        .await;
        assert!(!s_div.update_available);
        assert_eq!(s_div.commit_relation, Some(CommitRelation::Diverged));

        // Local client status uses repo ancestry for both client and protocol commits.
        let app_dir = tmp.path().join("Moonlight Secure Desktop.app");
        let resources = app_dir.join("Contents/Resources");
        fs::create_dir_all(&resources).unwrap();
        let write_client = |client_c: &str, proto_c: &str, dirty: bool| {
            fs::write(
                resources.join("sds-build.json"),
                format!(
                    r#"{{"client_commit":"{client_c}","protocol_commit":"{proto_c}","client_dirty":{dirty},"client_version":"6.3.2"}}"#
                ),
            )
            .unwrap();
        };

        write_client(&c_base, &c_base, false);
        let c_behind_status = read_installed_client_status_with_repos(
            InstallScope::User,
            Some(&app_dir),
            Some(&c_target),
            Some("6.3.2"),
            Some(&c_base),
            Some(&repo),
            Some(&repo),
        );
        assert!(c_behind_status.update_available);
        assert_eq!(
            c_behind_status.commit_relation,
            Some(CommitRelation::Behind)
        );

        write_client(&c_ahead, &c_base, true);
        let c_ahead_status = read_installed_client_status_with_repos(
            InstallScope::User,
            Some(&app_dir),
            Some(&c_target),
            Some("6.3.2"),
            Some(&c_target),
            Some(&repo),
            Some(&repo),
        );
        assert!(!c_ahead_status.update_available);
        assert_eq!(c_ahead_status.commit_relation, Some(CommitRelation::Ahead));

        write_client(&c_target, &c_ahead, false);
        let c_proto_ahead = read_installed_client_status_with_repos(
            InstallScope::User,
            Some(&app_dir),
            Some(&c_target),
            Some("6.3.2"),
            Some(&c_target),
            Some(&repo),
            Some(&repo),
        );
        assert!(!c_proto_ahead.update_available);
        assert_eq!(
            c_proto_ahead.protocol_commit_relation,
            Some(CommitRelation::Ahead)
        );

        write_client(&c_target, &c_base, false);
        let c_proto_behind = read_installed_client_status_with_repos(
            InstallScope::User,
            Some(&app_dir),
            Some(&c_target),
            Some("6.3.2"),
            Some(&c_target),
            Some(&repo),
            Some(&repo),
        );
        assert!(c_proto_behind.update_available);
        assert_eq!(
            c_proto_behind.protocol_commit_relation,
            Some(CommitRelation::Behind)
        );
    }

    #[tokio::test]
    async fn resolve_sunshine_target_version_reads_version_txt_and_falls_back_to_commit_date() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("sunshine");
        let git_ok = |args: &[&str], extra_env: &[(&str, &str)]| {
            let mut cmd = std::process::Command::new("git");
            cmd.arg("-C").arg(&repo).args(args);
            for (k, v) in extra_env {
                cmd.env(k, v);
            }
            let out = cmd.output().unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        let init_out = std::process::Command::new("git")
            .args(["init", "--initial-branch=main", repo.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(init_out.status.success());
        git_ok(&["config", "user.name", "Test"], &[]);
        git_ok(&["config", "user.email", "test@localhost.invalid"], &[]);

        // 1. Older ref without VERSION.txt falls back to %cd commit date (even if legacy VERSION exists).
        fs::write(repo.join("README.md"), "sunshine\n").unwrap();
        git_ok(&["add", "README.md"], &[]);
        git_ok(
            &["commit", "-m", "old ref without VERSION.txt"],
            &[
                ("GIT_AUTHOR_DATE", "2026-12-17T08:39:00+0000"),
                ("GIT_COMMITTER_DATE", "2026-12-17T08:39:00+0000"),
            ],
        );
        git_ok(&["update-ref", "refs/remotes/origin/main", "HEAD"], &[]);
        let fallback_ver = resolve_sunshine_target_version(&repo).await.unwrap();
        assert_eq!(fallback_ver, "2026.1217.083900");

        // 2. VERSION.txt present on origin/main (with optional leading `v` and CRLF) is used.
        fs::write(repo.join("VERSION.txt"), "v0.24.0\r\n").unwrap();
        git_ok(&["add", "VERSION.txt"], &[]);
        git_ok(&["commit", "-m", "add VERSION.txt"], &[]);
        git_ok(&["update-ref", "refs/remotes/origin/main", "HEAD"], &[]);
        let semver = resolve_sunshine_target_version(&repo).await.unwrap();
        assert_eq!(semver, "0.24.0");

        // 3. Invalid VERSION.txt token returns a clear error naming origin/main:VERSION.txt.
        fs::write(repo.join("VERSION.txt"), "invalid-token\n").unwrap();
        git_ok(&["add", "VERSION.txt"], &[]);
        git_ok(&["commit", "-m", "invalid VERSION.txt"], &[]);
        git_ok(&["update-ref", "refs/remotes/origin/main", "HEAD"], &[]);
        let err = resolve_sunshine_target_version(&repo).await.unwrap_err();
        assert!(
            err.contains("origin/main:VERSION.txt"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn prepare_clean_detached_worktree_removes_retired_submodule_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let sub_repo = tmp.path().join("sub");
        let main_repo = tmp.path().join("main");
        let wt_dir = tmp.path().join("wt/sds-release-sunshine");

        let git_ok = |dir: &Path, args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git -C {} {:?} failed: {}",
                dir.display(),
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        let init_repo = |dir: &Path| {
            fs::create_dir_all(dir).unwrap();
            let out = std::process::Command::new("git")
                .args(["init", "--initial-branch=main", dir.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(out.status.success());
            git_ok(dir, &["config", "user.name", "Test"]);
            git_ok(dir, &["config", "user.email", "test@localhost.invalid"]);
        };

        let enet_repo = tmp.path().join("enet");
        let nanors_repo = tmp.path().join("nanors");
        for (repo, file) in [(&enet_repo, "enet.txt"), (&nanors_repo, "nanors.txt")] {
            init_repo(repo);
            fs::write(repo.join(file), "nested\n").unwrap();
            git_ok(repo, &["add", file]);
            git_ok(repo, &["commit", "-m", "init nested"]);
        }

        init_repo(&sub_repo);
        fs::write(sub_repo.join("lib.txt"), "hello\n").unwrap();
        git_ok(&sub_repo, &["add", "lib.txt"]);
        git_ok(&sub_repo, &["commit", "-m", "init sub"]);
        for (repo, name) in [(&enet_repo, "enet"), (&nanors_repo, "nanors")] {
            git_ok(
                &sub_repo,
                &[
                    "-c",
                    "protocol.file.allow=always",
                    "submodule",
                    "add",
                    repo.to_str().unwrap(),
                    name,
                ],
            );
        }
        git_ok(&sub_repo, &["commit", "-m", "add nested submodules"]);

        init_repo(&main_repo);
        fs::write(main_repo.join("README.md"), "main\n").unwrap();
        git_ok(&main_repo, &["add", "README.md"]);
        git_ok(&main_repo, &["commit", "-m", "init main"]);
        git_ok(
            &main_repo,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                sub_repo.to_str().unwrap(),
                "third-party/moonlight-common-c",
            ],
        );
        git_ok(&main_repo, &["commit", "-m", "add submodule"]);
        let commit_a = git_ok(&main_repo, &["rev-parse", "HEAD"]);

        prepare_clean_detached_worktree(
            &main_repo,
            &wt_dir,
            &commit_a,
            &[("third-party/moonlight-common-c", sub_repo.clone())],
        )
        .await
        .unwrap();
        assert!(wt_dir.join("third-party/moonlight-common-c/.git").exists());

        git_ok(&main_repo, &["rm", "-f", "third-party/moonlight-common-c"]);
        git_ok(&main_repo, &["rm", "-f", ".gitmodules"]);
        git_ok(&main_repo, &["commit", "-m", "retire submodule"]);
        let commit_b = git_ok(&main_repo, &["rev-parse", "HEAD"]);

        prepare_clean_detached_worktree(
            &main_repo,
            &wt_dir,
            &commit_b,
            &[("third-party/moonlight-common-c", sub_repo.clone())],
        )
        .await
        .unwrap();
        assert!(!wt_dir.join("third-party/moonlight-common-c").exists());
        assert_eq!(git_ok(&wt_dir, &["status", "--porcelain"]), "");
    }
}
