//! Execution engine for client installs, local host setup, remote PQ-SSH fleet deployment,
//! and guided pairing + firewall lockdown over loopback PQ TLS 1.3.

use crate::archive::{
    compute_file_sha256, download_https_verified, extract_archive_auto, inspect_binary_header,
    verify_archive_with_signed_manifest, verify_signed_release_manifest_files, write_atomic,
    BinaryFormat, ExtractionLimits, InstallReceipt, PqcReleaseVerificationInput, MAX_ARCHIVE_BYTES,
};
use crate::config_gen::{
    generate_host_bundle, DesktopPrivilegeMode, GeneratedBundle, HostConfigParams, HostProfileKind,
};
use crate::deps::{
    check_dependencies, install_missing_dependencies, DependencyCheckRequest,
    DependencyInstallRequest, DependencyRole,
};
use crate::elevation::{
    execute_local_linux_root_script, execute_macos_admin_bundle_swap,
    execute_remote_ssh_root_script, execute_remote_ssh_sudo, execute_windows_uac_script,
    render_local_terminal_launcher, render_remote_ssh_terminal_launcher, render_root_apply_script,
    render_windows_local_terminal_launcher, terminal_launcher_filename, ElevationOutcome,
    SudoSecret,
};
use crate::host_deps::{render_package_install_commands, LinuxDistroFamily};
use crate::platform::{current_arch, current_os, detect_repo_root, run_cmd_timeout};
use crate::pqc::{
    derive_session_stream_keys, hybrid_kem_encapsulate, verify_pairing_manifest,
    HybridSigPublicKey, PairingVerificationPolicy, SignedPairingManifest, SlhDsaRootPublicKey,
};
use crate::probe::{
    probe_host, sha256_der_hex, HostProbeReport, HostProbeRequest, HostProbeVerdict,
    SshFingerprintStatus,
};
use crate::uninstall::{record_client_install, record_host_install, HostManifestEntry};
use crate::validation::{
    constant_time_hex_eq, format_scp_local, format_scp_remote, shell_single_quote,
    validate_https_url, validate_instance_name, validate_ip_or_host, validate_lan_controller_ip,
    validate_pin, validate_sha256_hex, validate_signing_identity, validate_ssh_target,
    PQ_SSH_KEX_ALGS,
};
use base64::Engine;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::broadcast;
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressEvent {
    pub timestamp_unix: u64,
    pub step: String,
    pub level: String, // "info" | "warn" | "error" | "ok"
    pub message: String,
    pub done: bool,
    pub ok: Option<bool>,
}

#[derive(Clone)]
pub struct ProgressEmitter {
    tx: Option<broadcast::Sender<ProgressEvent>>,
    logs: Arc<Mutex<Vec<String>>>,
}

impl ProgressEmitter {
    pub fn new(tx: Option<broadcast::Sender<ProgressEvent>>) -> Self {
        Self {
            tx,
            logs: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn emit(&self, step: &str, level: &str, message: impl Into<String>) {
        let msg = message.into();
        let line = format!("[{level}] [{step}] {msg}");
        if let Ok(mut guard) = self.logs.lock() {
            guard.push(line);
        }
        if let Some(ref tx) = self.tx {
            let _ = tx.send(ProgressEvent {
                timestamp_unix: now_unix(),
                step: step.to_string(),
                level: level.to_string(),
                message: msg,
                done: false,
                ok: None,
            });
        }
    }

    pub fn finish(&self, step: &str, ok: bool, message: impl Into<String>) {
        let msg = message.into();
        let level = if ok { "ok" } else { "error" };
        let line = format!("[{level}] [{step}] {msg}");
        if let Ok(mut guard) = self.logs.lock() {
            guard.push(line);
        }
        if let Some(ref tx) = self.tx {
            let _ = tx.send(ProgressEvent {
                timestamp_unix: now_unix(),
                step: step.to_string(),
                level: level.to_string(),
                message: msg,
                done: true,
                ok: Some(ok),
            });
        }
    }

    pub fn snapshot_logs(&self) -> Vec<String> {
        self.logs.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActionResult {
    pub ok: bool,
    pub dry_run: bool,
    pub summary: String,
    pub installed_path: Option<String>,
    pub commands_executed_or_planned: Vec<String>,
    pub elevated_commands: Vec<String>,
    pub logs: Vec<String>,
    pub probe_report: Option<HostProbeReport>,
    #[serde(default)]
    pub missing_packages_detected: Vec<String>,
    #[serde(default)]
    pub elevated_applied: bool,
    #[serde(default)]
    pub needs_sudo_prompt: bool,
    #[serde(default)]
    pub auth_error: Option<String>,
    #[serde(default)]
    pub sudo_target_label: Option<String>,
    #[serde(default)]
    pub elevation_script_path: Option<String>,
    #[serde(default)]
    pub terminal_launcher_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ClientSource {
    FromSource {
        #[serde(default)]
        repo_root: Option<String>,
    },
    Archive {
        path: String,
        sha256: String,
    },
    ReleaseUrl {
        url: String,
        sha256: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstallScope {
    User,
    System,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientInstallRequest {
    pub source: ClientSource,
    #[serde(default = "default_user_scope")]
    pub scope: InstallScope,
    #[serde(default)]
    pub allow_unnotarized: bool,
    #[serde(default)]
    pub local_signing_identity: Option<String>,
    #[serde(default)]
    pub auto_deps: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub pqc_manifest_path: Option<String>,
    #[serde(default)]
    pub pqc_sig_bundle_path: Option<String>,
    #[serde(default)]
    pub pqc_trust_policy_path: Option<String>,
    #[serde(default)]
    pub require_pqc_manifest: bool,
}

fn default_user_scope() -> InstallScope {
    InstallScope::User
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalHostInstallRequest {
    pub config: HostConfigParams,
    #[serde(default)]
    pub archive_path: Option<String>,
    #[serde(default)]
    pub archive_sha256: Option<String>,
    #[serde(default)]
    pub from_source: bool,
    #[serde(default)]
    pub repo_root: Option<String>,
    #[serde(default)]
    pub include_storage_tools: bool,
    #[serde(default)]
    pub auto_deps: bool,
    #[serde(default)]
    pub execute_sudo: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub pqc_manifest_path: Option<String>,
    #[serde(default)]
    pub pqc_sig_bundle_path: Option<String>,
    #[serde(default)]
    pub pqc_trust_policy_path: Option<String>,
    #[serde(default)]
    pub require_pqc_manifest: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshDeployRequest {
    pub ssh_target: String,
    pub host_ip: String,
    #[serde(default = "default_true")]
    pub require_pq_ssh: bool,
    #[serde(default)]
    pub strict_ssh_host_key: bool,
    pub config: HostConfigParams,
    #[serde(default)]
    pub archive_path: Option<String>,
    #[serde(default)]
    pub archive_sha256: Option<String>,
    #[serde(default)]
    pub include_storage_tools: bool,
    #[serde(default)]
    pub auto_deps: bool,
    #[serde(default)]
    pub execute_sudo: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub pqc_manifest_path: Option<String>,
    #[serde(default)]
    pub pqc_sig_bundle_path: Option<String>,
    #[serde(default)]
    pub pqc_trust_policy_path: Option<String>,
    #[serde(default)]
    pub require_pqc_manifest: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenPairingRequest {
    pub host: String,
    pub ssh_target: String,
    pub controller_ip: String,
    #[serde(default = "default_true")]
    pub require_pq_ssh: bool,
    #[serde(default)]
    pub strict_ssh_host_key: bool,
    #[serde(default)]
    pub execute_sudo_firewall: bool,
    #[serde(default)]
    pub ssh_cert_path: Option<String>,
    #[serde(default = "default_firewall_backend")]
    pub firewall_backend: crate::config_gen::FirewallBackend,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub pairing_manifest_path: Option<String>,
    #[serde(default)]
    pub pairing_policy_path: Option<String>,
    #[serde(default)]
    pub require_pqc_pairing: bool,
}

fn default_firewall_backend() -> crate::config_gen::FirewallBackend {
    crate::config_gen::FirewallBackend::Auto
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenPairingResponse {
    pub session_id: String,
    pub host: String,
    pub local_tunnel_port: u16,
    pub cert_sha256_hex: String,
    pub open_firewall_commands: Vec<String>,
    pub firewall_opened_automatically: bool,
    pub dry_run: bool,
    pub pending_pairings: Vec<PendingPairingEntry>,
    #[serde(default)]
    pub needs_sudo_prompt: bool,
    #[serde(default)]
    pub auth_error: Option<String>,
    #[serde(default)]
    pub terminal_launcher_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingPairingEntry {
    pub id: String,
    pub name: String,
    pub address: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SubmitPairingPinRequest {
    pub session_id: String,
    pub pin: String,
    pub client_name: String,
    #[serde(default)]
    pub pairing_id: Option<String>,
    pub admin_user: String,
    pub admin_pass: String,
    #[serde(default)]
    pub permissions: Vec<String>,
}

impl std::fmt::Debug for SubmitPairingPinRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubmitPairingPinRequest")
            .field("session_id", &self.session_id)
            .field("pin", &"[REDACTED]")
            .field("client_name", &self.client_name)
            .field("pairing_id", &self.pairing_id)
            .field("admin_user", &self.admin_user)
            .field("admin_pass", &"[REDACTED]")
            .field("permissions", &self.permissions)
            .finish()
    }
}

impl SubmitPairingPinRequest {
    pub fn clear_secrets(&mut self) {
        crate::elevation::zeroize_string(&mut self.pin);
        crate::elevation::zeroize_string(&mut self.admin_pass);
    }
}

impl Drop for SubmitPairingPinRequest {
    fn drop(&mut self) {
        self.clear_secrets();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitPairingPinResponse {
    pub paired: bool,
    pub client_uuid: Option<String>,
    pub applied_permissions: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClosePairingRequest {
    pub session_id: String,
    #[serde(default)]
    pub execute_sudo_firewall: bool,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClosePairingResponse {
    pub closed: bool,
    pub close_firewall_commands: Vec<String>,
    pub firewall_closed_automatically: bool,
    pub post_lockdown_probe: Option<HostProbeReport>,
    #[serde(default)]
    pub needs_sudo_prompt: bool,
    #[serde(default)]
    pub auth_error: Option<String>,
    #[serde(default)]
    pub terminal_launcher_path: Option<String>,
}

struct ActivePairingSession {
    host: String,
    ssh_target: String,
    require_pq_ssh: bool,
    strict_ssh_host_key: bool,
    local_port: u16,
    cert_sha256_hex: String,
    close_cmds: Vec<String>,
    tunnel_child: Option<Child>,
}

impl Drop for ActivePairingSession {
    fn drop(&mut self) {
        if let Some(ref mut child) = self.tunnel_child {
            let _ = child.start_kill();
        }
    }
}

#[derive(Clone, Default)]
pub struct PairingManager {
    sessions: Arc<Mutex<HashMap<String, ActivePairingSession>>>,
}

impl PairingManager {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn shutdown_all(&self) {
        if let Ok(mut guard) = self.sessions.lock() {
            for (_, mut session) in guard.drain() {
                if let Some(ref mut child) = session.tunnel_child {
                    let _ = child.start_kill();
                }
            }
        }
    }
}

fn user_home() -> Result<PathBuf, String> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| "HOME / USERPROFILE is not set".to_string())
}

fn expand_tilde(hint: &str, home: &Path) -> Result<PathBuf, String> {
    if let Some(rest) = hint.strip_prefix("~/") {
        let mut out = home.to_path_buf();
        push_normalized_rel(&mut out, rest, hint)?;
        Ok(out)
    } else if hint == "~" {
        Ok(home.to_path_buf())
    } else {
        Ok(PathBuf::from(hint))
    }
}

fn push_normalized_rel(base: &mut PathBuf, rel: &str, hint: &str) -> Result<(), String> {
    for part in rel.split(['\\', '/']) {
        if part == ".." {
            return Err(format!(
                "Path traversal '..' is not allowed in target path '{hint}'"
            ));
        }
        if part.contains(':') {
            return Err(format!(
                "Colon ':' is not allowed in relative path segment '{part}' of '{hint}'"
            ));
        }
        if !part.is_empty() && part != "." {
            base.push(part);
        }
    }
    Ok(())
}

fn ensure_no_parent_dir(path: &Path, hint: &str) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.contains('\0')
        || raw.split(['/', '\\']).any(|seg| seg == "..")
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "Refusing path traversal '..' in target path '{hint}'"
        ));
    }
    Ok(())
}

/// Expands `~/`, `%LOCALAPPDATA%`, `%USERPROFILE%`, `%APPDATA%`, `%PROGRAMFILES%`, and environment
/// variable tokens inside a generated `target_hint` or `install_dir`.
pub fn expand_target_hint(hint: &str, home: &Path) -> Result<PathBuf, String> {
    let trimmed = hint.trim();
    if trimmed.contains('\0')
        || trimmed.split(['/', '\\']).any(|seg| seg == "..")
        || Path::new(trimmed)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "Refusing path traversal '..' in target path '{hint}'"
        ));
    }
    if trimmed.starts_with("~/") || trimmed == "~" {
        let out = expand_tilde(trimmed, home)?;
        ensure_no_parent_dir(&out, hint)?;
        return Ok(out);
    }
    if let Some(rest) = trimmed.strip_prefix('%') {
        if let Some((var_name, tail)) = rest.split_once('%') {
            if tail.contains('%') {
                return Err(format!(
                    "Unresolved environment variable token in target path '{hint}'"
                ));
            }
            let home_matches_live = env::var_os("USERPROFILE")
                .filter(|v| !v.is_empty())
                .is_some_and(|v| Path::new(&v) == home)
                || env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .is_some_and(|v| Path::new(&v) == home);
            let upper = var_name.to_ascii_uppercase();
            let mut base = match upper.as_str() {
                "LOCALAPPDATA" => {
                    if home_matches_live {
                        env::var_os("LOCALAPPDATA")
                            .filter(|v| !v.is_empty())
                            .map(PathBuf::from)
                            .unwrap_or_else(|| home.join("AppData").join("Local"))
                    } else {
                        home.join("AppData").join("Local")
                    }
                }
                "USERPROFILE" => {
                    if home_matches_live {
                        env::var_os("USERPROFILE")
                            .filter(|v| !v.is_empty())
                            .map(PathBuf::from)
                            .unwrap_or_else(|| home.to_path_buf())
                    } else {
                        home.to_path_buf()
                    }
                }
                "APPDATA" => {
                    if home_matches_live {
                        env::var_os("APPDATA")
                            .filter(|v| !v.is_empty())
                            .map(PathBuf::from)
                            .unwrap_or_else(|| home.join("AppData").join("Roaming"))
                    } else {
                        home.join("AppData").join("Roaming")
                    }
                }
                "PROGRAMFILES" => env::var_os("ProgramFiles")
                    .filter(|v| !v.is_empty())
                    .or_else(|| env::var_os("PROGRAMFILES").filter(|v| !v.is_empty()))
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(r"C:\Program Files")),
                _ => env::var_os(var_name)
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .ok_or_else(|| {
                        format!("Unresolved environment variable '%{var_name}%' in path '{hint}'")
                    })?,
            };
            push_normalized_rel(&mut base, tail, hint)?;
            ensure_no_parent_dir(&base, hint)?;
            return Ok(base);
        }
    }

    if trimmed.contains('%') {
        return Err(format!(
            "Unresolved environment variable token in target path '{hint}'"
        ));
    }
    let out = PathBuf::from(trimmed);
    ensure_no_parent_dir(&out, hint)?;
    Ok(out)
}

/// Validates a Windows security identifier string (`^S-1-\d+(-\d+)+$`).
pub fn is_valid_windows_sid(sid: &str) -> bool {
    if sid.len() > 128 {
        return false;
    }
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    let mut count = 0usize;
    for part in rest.split('-') {
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count >= 2
}

/// Renders a PowerShell snippet applying a protected private DACL
/// (`P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;<sid>)`) to `path` after rejecting reparse points.
pub fn render_windows_private_dir_acl_script(
    path: &Path,
    explicit_sid: Option<&str>,
) -> Result<String, String> {
    let path_q = ps_single_quote(path)?;
    let sid_expr = match explicit_sid {
        Some(sid) => {
            if !is_valid_windows_sid(sid) {
                return Err(format!("Invalid Windows SID '{sid}'"));
            }
            format!("'{sid}'")
        }
        None => "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value".to_string(),
    };
    Ok(format!(
        "$ErrorActionPreference = 'Stop'; \
         $p = {path_q}; \
         $item = Get-Item -LiteralPath $p -Force; \
         if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {{ throw \"Refusing reparse point: $p\" }}; \
         $sid = {sid_expr}; \
         $owner = (Get-Acl -LiteralPath $p).GetOwner([Security.Principal.SecurityIdentifier]); \
         if ($null -eq $owner -or $owner.Value -notin @($sid, 'S-1-5-18', 'S-1-5-32-544')) {{ \
             $ownerVal = if ($null -eq $owner) {{ '<null>' }} else {{ $owner.Value }}; \
             throw \"Untrusted directory owner ($ownerVal) on private path: $p\" \
         }}; \
         $acl = New-Object System.Security.AccessControl.DirectorySecurity; \
         $acl.SetSecurityDescriptorSddlForm(\"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$sid)\"); \
         Set-Acl -LiteralPath $p -AclObject $acl"
    ))
}

#[cfg(windows)]
fn current_windows_user_sid() -> Option<String> {
    static SID_CACHE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    SID_CACHE
        .get_or_init(|| {
            let ps_bin = crate::platform::command_exists("pwsh")
                .or_else(|| crate::platform::command_exists("powershell"))?;
            let (ok, out, _) = run_cmd_timeout(
                &ps_bin,
                &[
                    "-NoProfile",
                    "-Command",
                    "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
                ],
                Duration::from_secs(5),
            )?;
            let sid = out.trim().to_string();
            (ok && is_valid_windows_sid(&sid)).then_some(sid)
        })
        .clone()
}

#[cfg(not(windows))]
fn current_windows_user_sid() -> Option<String> {
    None
}

fn set_dir_private_single(path: &Path) -> Result<(), String> {
    assert_not_reparse_point(path)?;
    fs::create_dir_all(path).map_err(|e| format!("create dir {}: {e}", path.display()))?;
    assert_not_reparse_point(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {}: {e}", path.display()))?;
    }
    #[cfg(windows)]
    {
        let ps_bin = crate::platform::command_exists("pwsh")
            .or_else(|| crate::platform::command_exists("powershell"))
            .unwrap_or_else(|| "powershell.exe".to_string());
        let script =
            render_windows_private_dir_acl_script(path, current_windows_user_sid().as_deref())?;
        let (ok, _, err) = run_cmd_timeout(
            &ps_bin,
            &["-NoProfile", "-Command", &script],
            Duration::from_secs(15),
        )
        .ok_or_else(|| {
            format!(
                "Timed out setting private Windows DACL on {}",
                path.display()
            )
        })?;
        if !ok {
            return Err(format!(
                "Failed setting private Windows DACL on {}: {}",
                path.display(),
                err.trim()
            ));
        }
    }
    Ok(())
}

/// Creates `path` with mode `0700` on Unix or a protected private SDDL DACL on Windows,
/// also hardening any enclosing `sds-installer-stage` parent directory chain so staged scripts
/// are never left inside a parent directory with inherited ACLs.
pub fn set_dir_private(path: &Path) -> Result<(), String> {
    let mut chain = Vec::new();
    let mut saw_stage_parent = false;
    for anc in path.ancestors() {
        chain.push(anc.to_path_buf());
        if anc.file_name() == Some(std::ffi::OsStr::new("sds-installer-stage")) {
            saw_stage_parent = true;
            break;
        }
    }
    if saw_stage_parent {
        for dir in chain.into_iter().rev() {
            set_dir_private_single(&dir)?;
        }
        return Ok(());
    }
    set_dir_private_single(path)
}

/// Installs or builds the Moonlight Secure Desktop client cleanly on macOS, Linux, or Windows.
pub async fn install_client(
    req: &ClientInstallRequest,
    emit: &ProgressEmitter,
) -> Result<ActionResult, String> {
    let os = current_os();
    let arch = current_arch();
    let home = user_home()?;
    let mut planned = Vec::new();
    let mut elevated = Vec::new();
    let dep_role = if matches!(req.source, ClientSource::FromSource { .. }) {
        DependencyRole::ClientBuild
    } else {
        DependencyRole::Client
    };

    let validated_signing_id = match req.local_signing_identity.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            Some(validate_signing_identity(raw).map_err(|e| e.to_string())?)
        }
        _ => None,
    };

    match &req.source {
        ClientSource::Archive { path, sha256 } => {
            let expected = validate_sha256_hex(sha256).map_err(|e| e.to_string())?;
            planned.push(format!("verify SHA-256 ({expected}) of archive {path}"));
            if !req.dry_run {
                let pqc_input = PqcReleaseVerificationInput {
                    manifest_path: req.pqc_manifest_path.as_deref().map(Path::new),
                    sig_bundle_path: req.pqc_sig_bundle_path.as_deref().map(Path::new),
                    trust_policy_path: req.pqc_trust_policy_path.as_deref().map(Path::new),
                    require_signed: req.require_pqc_manifest,
                };
                verify_archive_with_signed_manifest(
                    Path::new(path),
                    &expected,
                    MAX_ARCHIVE_BYTES,
                    &pqc_input,
                )
                .map_err(|e| e.to_string())?;
            }
        }
        ClientSource::ReleaseUrl { url, sha256 } => {
            let valid_url = validate_https_url(url).map_err(|e| e.to_string())?;
            let expected = validate_sha256_hex(sha256).map_err(|e| e.to_string())?;
            planned.push(format!(
                "download verified HTTPS release {valid_url} (TLS 1.3 or macOS LibreSSL fallback)"
            ));
            planned.push(format!("verify SHA-256 == {expected}"));
            if req.require_pqc_manifest || crate::archive::pqc_manifest_required_from_env() {
                planned.push("verify dual ML-DSA-87+Ed25519 & SLH-DSA release manifest".into());
            }
        }
        ClientSource::FromSource { repo_root } => {
            let explicit = repo_root.as_deref().map(Path::new);
            let root = detect_repo_root(explicit).ok_or_else(|| {
                "Could not find secure-desktop-stream repository root for --from-source".to_string()
            })?;
            if os == "macos" {
                planned.push(format!(
                    "bash {}/tools/build-client-mac.sh {}/moonlight-qt",
                    root.display(),
                    root.display()
                ));
            } else if os == "linux" {
                planned.push(format!(
                    "bash {}/tools/build-client-linux.sh {}/moonlight-qt",
                    root.display(),
                    root.display()
                ));
            } else {
                planned.push(format!("build moonlight-qt from {}", root.display()));
            }
        }
    }

    if req.auto_deps {
        let can_sudo = os != "linux"
            || run_cmd_timeout("sudo", &["-n", "true"], Duration::from_secs(2))
                .is_some_and(|o| o.0);
        let dep_res = install_missing_dependencies(
            &DependencyInstallRequest {
                role: dep_role,
                ssh_target: None,
                require_pq_ssh: true,
                strict_ssh_host_key: false,
                include_optional: false,
                execute_sudo: !req.dry_run && can_sudo,
                dry_run: req.dry_run,
            },
            emit,
        )
        .await?;
        planned.extend(dep_res.commands_executed_or_planned.iter().cloned());
        elevated.extend(dep_res.elevated_commands.iter().cloned());
        if !req.dry_run && !dep_res.ok {
            let msg = if !dep_res.elevated_commands.is_empty() {
                format!(
                    "Missing required system packages for client ({}): run: {}",
                    dep_role.as_str(),
                    dep_res.elevated_commands.join(" && ")
                )
            } else {
                dep_res.summary
            };
            emit.finish("install-client", false, msg.clone());
            return Err(msg);
        }
    } else if !req.dry_run {
        if let Ok(rep) = check_dependencies(&DependencyCheckRequest {
            role: dep_role,
            ssh_target: None,
            require_pq_ssh: true,
            strict_ssh_host_key: false,
        })
        .await
        {
            if !rep.all_satisfied {
                let msg = format!(
                    "Missing dependencies for {}: {} (pass --auto-deps or run: sds-installer deps install --role {})",
                    dep_role.as_str(),
                    rep.missing_required.join(", "),
                    dep_role.as_str()
                );
                if matches!(req.source, ClientSource::FromSource { .. }) {
                    emit.finish("install-client", false, msg.clone());
                    return Err(msg);
                }
                emit.emit("install-client", "warn", msg);
            }
        }
    }

    let destination = match (os, req.scope) {
        ("macos", InstallScope::System) => {
            PathBuf::from("/Applications/Moonlight Secure Desktop.app")
        }
        ("macos", InstallScope::User) => home.join("Applications/Moonlight Secure Desktop.app"),
        ("linux", _) => home.join(".local/share/sds-client/app"),
        ("windows", _) => {
            let local =
                env::var("LOCALAPPDATA").map_err(|_| "LOCALAPPDATA is not set".to_string())?;
            PathBuf::from(local).join(r"Programs\SecureDesktopStream\Client")
        }
        _ => return Err(format!("Unsupported client OS: {os}")),
    };

    if os == "macos" {
        if let Some(ref id) = validated_signing_id {
            planned.push(format!(
                "codesign --force --options runtime -s {id} <staged.app>"
            ));
        }
        if req.allow_unnotarized {
            planned.push("xattr -dr com.apple.quarantine <staged.app> (explicit opt-in)".into());
        }
        planned.push(format!("atomic swap into {}", destination.display()));
    } else if os == "linux" {
        planned.push(format!("atomic swap into {}", destination.display()));
        planned.push("symlink ~/.local/bin/moonlight-sds and write desktop entry".into());
    } else if os == "windows" {
        planned.push(format!(
            "install versioned directory + junction under {}",
            destination.display()
        ));
        if req.allow_unnotarized {
            planned.push("Unblock-File on verified binaries (explicit opt-in)".into());
        }
    }

    if req.dry_run {
        emit.finish(
            "install-client",
            true,
            format!(
                "Dry-run validated for {os}/{arch} -> {}",
                destination.display()
            ),
        );
        return Ok(ActionResult {
            ok: true,
            dry_run: true,
            summary: format!("Dry-run plan ready for {os}/{arch}"),
            installed_path: Some(destination.display().to_string()),
            commands_executed_or_planned: planned,
            elevated_commands: elevated,
            logs: emit.snapshot_logs(),
            ..Default::default()
        });
    }

    let work = tempfile::Builder::new()
        .prefix("sds-client-inst-")
        .tempdir()
        .map_err(|e| format!("create temp dir: {e}"))?;

    let mut built_from_source_with_sign_id = false;
    let pqc_input = PqcReleaseVerificationInput {
        manifest_path: req.pqc_manifest_path.as_deref().map(Path::new),
        sig_bundle_path: req.pqc_sig_bundle_path.as_deref().map(Path::new),
        trust_policy_path: req.pqc_trust_policy_path.as_deref().map(Path::new),
        require_signed: req.require_pqc_manifest,
    };

    // Resolve the payload source into either an extracted directory or a built macOS .app bundle.
    let (staged_source_path, archive_digest) = match &req.source {
        ClientSource::Archive { path, sha256 } => {
            let src_path = PathBuf::from(path);
            let digest = validate_sha256_hex(sha256).map_err(|e| e.to_string())?;
            emit.emit(
                "install-client",
                "info",
                format!("Verifying archive {}", src_path.display()),
            );
            let (_sz, sha384_hex, signed_manifest) = verify_archive_with_signed_manifest(
                &src_path,
                &digest,
                MAX_ARCHIVE_BYTES,
                &pqc_input,
            )
            .map_err(|e| e.to_string())?;
            emit.emit(
                "install-client",
                "ok",
                format!(
                    "Archive SHA-384={}{}",
                    &sha384_hex[..16],
                    if signed_manifest.is_some() {
                        " (dual ML-DSA-87+Ed25519 & SLH-DSA manifest verified)"
                    } else {
                        ""
                    }
                ),
            );
            let unpacked = work.path().join("unpacked");
            extract_any_client_archive(&src_path, &unpacked, os == "macos")?;
            (unpacked, digest)
        }
        ClientSource::ReleaseUrl { url, sha256 } => {
            let digest = validate_sha256_hex(sha256).map_err(|e| e.to_string())?;
            let dl = work.path().join("client-release.archive");
            emit.emit("install-client", "info", format!("Downloading {url}"));
            download_https_verified(url, &dl, &digest, MAX_ARCHIVE_BYTES)
                .await
                .map_err(|e| e.to_string())?;
            let (_sz, sha384_hex, signed_manifest) =
                verify_archive_with_signed_manifest(&dl, &digest, MAX_ARCHIVE_BYTES, &pqc_input)
                    .map_err(|e| e.to_string())?;
            if signed_manifest.is_some() {
                emit.emit(
                    "install-client",
                    "ok",
                    format!(
                        "Verified dual PQC release manifest (SHA-384={}...)",
                        &sha384_hex[..16]
                    ),
                );
            }
            let unpacked = work.path().join("unpacked");
            extract_any_client_archive(&dl, &unpacked, os == "macos")?;
            (unpacked, digest)
        }
        ClientSource::FromSource { repo_root } => {
            let explicit = repo_root.as_deref().map(Path::new);
            let root = detect_repo_root(explicit).ok_or_else(|| {
                "Could not find secure-desktop-stream repository root".to_string()
            })?;
            let mq_src = root.join("moonlight-qt");
            if !mq_src.join("moonlight-qt.pro").is_file() {
                return Err(
                    "moonlight-qt submodule checkout missing (moonlight-qt/moonlight-qt.pro)"
                        .into(),
                );
            }
            if os == "macos" {
                let builder = root.join("tools/build-client-mac.sh");
                if !builder.is_file() {
                    return Err("tools/build-client-mac.sh missing".into());
                }
                emit.emit(
                    "install-client",
                    "info",
                    "Building Moonlight Secure Desktop.app from source (tools/build-client-mac.sh)...",
                );
                let mut build_envs: Vec<(&str, &str)> = Vec::new();
                if let Some(ref id) = validated_signing_id {
                    build_envs.push(("MAC_CODESIGN_IDENTITY", id.as_str()));
                    built_from_source_with_sign_id = true;
                }
                run_streaming_command_env(
                    "bash",
                    &[
                        builder.to_str().ok_or("non-utf8 path")?,
                        mq_src.to_str().ok_or("non-utf8 path")?,
                    ],
                    Some(&root),
                    &build_envs,
                    emit,
                    "build-client-mac",
                )
                .await?;
                let built_app = root.join("build/moonlight-qt/app/Moonlight.app");
                if !built_app.is_dir() {
                    return Err(format!(
                        "Expected built bundle not found at {}",
                        built_app.display()
                    ));
                }
                let digest = compute_file_sha256(&built_app.join("Contents/MacOS/Moonlight"))
                    .map_err(|e| e.to_string())?;
                (built_app, digest)
            } else if os == "linux" {
                let builder = root.join("tools/build-client-linux.sh");
                if !builder.is_file() {
                    return Err("tools/build-client-linux.sh missing".into());
                }
                emit.emit(
                    "install-client",
                    "info",
                    "Building Moonlight Secure Desktop for Linux from source (tools/build-client-linux.sh)...",
                );
                run_streaming_command(
                    "bash",
                    &[
                        builder.to_str().ok_or("non-utf8 path")?,
                        mq_src.to_str().ok_or("non-utf8 path")?,
                    ],
                    Some(&root),
                    emit,
                    "build-client-linux",
                )
                .await?;
                let built_dir = root.join("build/moonlight-qt/app");
                let bin = if built_dir.join("moonlight").is_file() {
                    built_dir.join("moonlight")
                } else if built_dir.join("Moonlight").is_file() {
                    built_dir.join("Moonlight")
                } else {
                    return Err(format!(
                        "Expected Linux client binary not found in {}",
                        built_dir.display()
                    ));
                };
                let digest = compute_file_sha256(&bin).map_err(|e| e.to_string())?;
                (built_dir, digest)
            } else {
                return Err(
                    "From-source client build is automated for macOS and Linux; on Windows pass a verified --archive."
                        .into(),
                );
            }
        }
    };

    let installed = match os {
        "macos" => {
            let source_app = locate_macos_app(&staged_source_path)?;
            let resign_id = if built_from_source_with_sign_id {
                None
            } else {
                validated_signing_id.as_deref()
            };
            let installed_path = install_macos_client_bundle(
                &source_app,
                &destination,
                resign_id,
                req.allow_unnotarized,
                &archive_digest,
                &home,
                emit,
            )?;
            let _ = record_client_install(
                &home,
                os,
                std::slice::from_ref(&installed_path),
                &[
                    home.join(
                        "Library/Application Support/SecureDesktopStream/client-receipt.json",
                    ),
                    home.join("Library/Preferences/local.secure-desktop-stream.Moonlight.plist"),
                ],
            );
            installed_path
        }
        "linux" => {
            let installed_path = install_linux_client_dir(
                &staged_source_path,
                &destination,
                &archive_digest,
                &home,
                emit,
            )?;
            let _ = record_client_install(
                &home,
                os,
                &[
                    installed_path.clone(),
                    home.join(".local/share/sds-client"),
                    home.join(".local/bin/moonlight-sds"),
                    home.join(".local/share/applications/sds-moonlight.desktop"),
                ],
                &[home.join(".local/share/sds-client/client-receipt.json")],
            );
            installed_path
        }
        "windows" => {
            let installed_path = install_windows_client_dir(
                &staged_source_path,
                &destination,
                &archive_digest,
                req.allow_unnotarized,
                emit,
            )?;
            let _ = record_client_install(
                &home,
                os,
                &[destination.clone(), installed_path.clone()],
                &[],
            );
            installed_path
        }
        _ => return Err(format!("Unsupported OS: {os}")),
    };

    emit.finish(
        "install-client",
        true,
        format!("Client installed at {}", installed.display()),
    );
    Ok(ActionResult {
        ok: true,
        dry_run: false,
        summary: format!("Installed client at {}", installed.display()),
        installed_path: Some(installed.display().to_string()),
        commands_executed_or_planned: planned,
        elevated_commands: elevated,
        logs: emit.snapshot_logs(),
        elevated_applied: true,
        ..Default::default()
    })
}

/// Detects archive format by magic bytes (gzip/zip, falling back to extension) and extracts safely.
pub fn extract_any_client_archive(
    archive: &Path,
    dest: &Path,
    allow_bundle_symlinks: bool,
) -> Result<(), String> {
    let limits = ExtractionLimits {
        allow_bundle_internal_symlinks: allow_bundle_symlinks,
        ..ExtractionLimits::default()
    };
    extract_archive_auto(archive, dest, limits).map_err(|e| e.to_string())?;
    Ok(())
}

fn collect_macos_sign_targets(contents_dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(contents_dir)
        .map_err(|e| format!("read dir {}: {e}", contents_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_macos_sign_targets(&p, out)?;
            let is_bundle = p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| matches!(e, "framework" | "app" | "xpc" | "plugin" | "bundle"));
            if is_bundle {
                out.push(p);
            }
        } else if meta.is_file() {
            let is_main = p.file_name().and_then(|n| n.to_str()) == Some("Moonlight")
                && p.parent()
                    .and_then(|d| d.file_name())
                    .and_then(|n| n.to_str())
                    == Some("MacOS");
            if is_main {
                continue;
            }
            if inspect_binary_header(&p).is_ok_and(|i| i.format == BinaryFormat::MachO) {
                out.push(p);
            }
        }
    }
    Ok(())
}

fn resign_macos_bundle_inside_out(
    staged_app: &Path,
    staging_dir: &Path,
    id: &str,
) -> Result<(), String> {
    let app_str = staged_app.to_str().ok_or("non-utf8 path")?;
    let ent_file = staging_dir.join("Moonlight.entitlements.plist");
    let ent_out = run_cmd_timeout(
        "/usr/bin/codesign",
        &["-d", "--entitlements", ":-", app_str],
        Duration::from_secs(10),
    );
    let ent_bytes = match ent_out {
        Some((true, stdout, _)) if stdout.contains("<plist") => stdout.into_bytes(),
        _ => b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict/>\n</plist>\n".to_vec(),
    };
    write_atomic(&ent_file, &ent_bytes, false).map_err(|e| e.to_string())?;
    let ent_str = ent_file.to_str().ok_or("non-utf8 path")?;

    let mut targets = Vec::new();
    let contents_dir = staged_app.join("Contents");
    if contents_dir.is_dir() {
        collect_macos_sign_targets(&contents_dir, &mut targets)?;
    }
    targets.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });

    for item in targets {
        let item_str = item.to_str().ok_or("non-utf8 path")?;
        let (ok, _, err) = run_cmd_timeout(
            "/usr/bin/codesign",
            &["--force", "--options", "runtime", "-s", id, item_str],
            Duration::from_secs(30),
        )
        .ok_or_else(|| format!("codesign timed out on {item_str}"))?;
        if !ok {
            return Err(format!("Local codesign failed on {item_str}: {err}"));
        }
    }

    let (ok, _, err) = run_cmd_timeout(
        "/usr/bin/codesign",
        &[
            "--force",
            "--options",
            "runtime",
            "--entitlements",
            ent_str,
            "-s",
            id,
            app_str,
        ],
        Duration::from_secs(60),
    )
    .ok_or_else(|| "codesign timed out on outer bundle".to_string())?;
    if !ok {
        return Err(format!("Local codesign failed: {err}"));
    }

    // Local self-signed certs carry no Apple Team ID; keep Hardened Runtime working with bundled Qt/Homebrew dylibs.
    if let Some((_, dv_out, dv_err)) = run_cmd_timeout(
        "/usr/bin/codesign",
        &["-dv", app_str],
        Duration::from_secs(10),
    ) {
        if dv_out.contains("TeamIdentifier=not set") || dv_err.contains("TeamIdentifier=not set") {
            let (p_ok, _, p_err) = run_cmd_timeout(
                "/usr/bin/plutil",
                &[
                    "-replace",
                    "com.apple.security.cs.disable-library-validation",
                    "-bool",
                    "YES",
                    ent_str,
                ],
                Duration::from_secs(10),
            )
            .ok_or_else(|| "plutil timed out updating entitlements".to_string())?;
            if !p_ok {
                return Err(format!("Failed updating bundle entitlements: {p_err}"));
            }
            let (ok2, _, err2) = run_cmd_timeout(
                "/usr/bin/codesign",
                &[
                    "--force",
                    "--options",
                    "runtime",
                    "--entitlements",
                    ent_str,
                    "-s",
                    id,
                    app_str,
                ],
                Duration::from_secs(60),
            )
            .ok_or_else(|| "codesign timed out on re-signing outer bundle".to_string())?;
            if !ok2 {
                return Err(format!(
                    "Local codesign failed after entitlement update: {err2}"
                ));
            }
        }
    }
    Ok(())
}

fn locate_macos_app(root: &Path) -> Result<PathBuf, String> {
    if root.extension().and_then(|e| e.to_str()) == Some("app") && root.is_dir() {
        return Ok(root.to_path_buf());
    }
    for name in ["Moonlight Secure Desktop.app", "Moonlight.app"] {
        let cand = root.join(name);
        if cand.is_dir() {
            return Ok(cand);
        }
    }
    Err(format!(
        "No Moonlight.app or Moonlight Secure Desktop.app found under {}",
        root.display()
    ))
}

fn install_macos_client_bundle(
    source_app: &Path,
    destination: &Path,
    signing_identity: Option<&str>,
    allow_unnotarized: bool,
    archive_digest: &str,
    home: &Path,
    emit: &ProgressEmitter,
) -> Result<PathBuf, String> {
    let dest_parent = destination
        .parent()
        .ok_or_else(|| "destination has no parent".to_string())?;
    fs::create_dir_all(dest_parent)
        .map_err(|e| format!("create {}: {e}", dest_parent.display()))?;

    if let Ok(meta) = fs::symlink_metadata(destination) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to replace symlink at {}",
                destination.display()
            ));
        }
    }
    if run_cmd_timeout(
        "/usr/bin/pgrep",
        &["-x", "Moonlight"],
        Duration::from_secs(2),
    )
    .is_some_and(|(ok, _, _)| ok)
    {
        return Err("Quit Moonlight before installing an update; nothing modified.".into());
    }

    // Verify source bundle Info.plist and Mach-O binary before staging
    let info_plist = source_app.join("Contents/Info.plist");
    let (_, bundle_id, _) = run_cmd_timeout(
        "/usr/bin/plutil",
        &[
            "-extract",
            "CFBundleIdentifier",
            "raw",
            "-o",
            "-",
            info_plist.to_str().ok_or("non-utf8 path")?,
        ],
        Duration::from_secs(2),
    )
    .ok_or_else(|| "Failed to inspect Info.plist CFBundleIdentifier".to_string())?;
    let bundle_id = bundle_id.trim();
    if bundle_id != "local.secure-desktop-stream.Moonlight"
        && bundle_id != "com.moonlight-stream.Moonlight"
    {
        return Err(format!("Unexpected CFBundleIdentifier: {bundle_id}"));
    }

    let main_bin = source_app.join("Contents/MacOS/Moonlight");
    let bin_info = inspect_binary_header(&main_bin).map_err(|e| e.to_string())?;
    if bin_info.format != BinaryFormat::MachO {
        return Err("Moonlight main binary is not Mach-O".into());
    }
    emit.emit(
        "install-client",
        "info",
        format!(
            "Verified Mach-O client ({}, bundle id {bundle_id})",
            bin_info.arch
        ),
    );

    let staging_dir = match tempfile::Builder::new()
        .prefix(".sds-client-stage-")
        .tempdir_in(dest_parent)
    {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => tempfile::Builder::new()
            .prefix(".sds-client-stage-")
            .tempdir()
            .map_err(|e2| format!("create temp staging dir: {e2}"))?,
        Err(e) => {
            return Err(format!(
                "create same-fs staging in {}: {e}",
                dest_parent.display()
            ))
        }
    };
    let staged_app = staging_dir.path().join("Moonlight Secure Desktop.app");

    let (ditto_ok, _, ditto_err) = run_cmd_timeout(
        "/usr/bin/ditto",
        &[
            source_app.to_str().ok_or("non-utf8 path")?,
            staged_app.to_str().ok_or("non-utf8 path")?,
        ],
        Duration::from_secs(60),
    )
    .ok_or_else(|| "ditto timed out copying bundle".to_string())?;
    if !ditto_ok {
        return Err(format!("ditto failed: {ditto_err}"));
    }

    if let Some(id) = signing_identity {
        emit.emit(
            "install-client",
            "info",
            format!("Re-signing bundle inside-out with identity {id}"),
        );
        resign_macos_bundle_inside_out(&staged_app, staging_dir.path(), id)?;
    }

    let (verify_ok, _, verify_err) = run_cmd_timeout(
        "/usr/bin/codesign",
        &[
            "--verify",
            "--deep",
            "--strict",
            staged_app.to_str().ok_or("non-utf8 path")?,
        ],
        Duration::from_secs(20),
    )
    .ok_or_else(|| "codesign --verify timed out".to_string())?;
    if !verify_ok {
        return Err(format!(
            "codesign --verify --deep --strict failed: {verify_err}"
        ));
    }

    if allow_unnotarized {
        emit.emit(
            "install-client",
            "info",
            "Removing com.apple.quarantine on verified app bundle (explicit opt-in; global Gatekeeper remains enabled)",
        );
        let _ = run_cmd_timeout(
            "/usr/bin/xattr",
            &[
                "-dr",
                "com.apple.quarantine",
                staged_app.to_str().ok_or("non-utf8 path")?,
            ],
            Duration::from_secs(15),
        );
    }

    // Atomic swap with rollback backup (falling back to macOS admin dialog if System /Applications requires auth)
    let backup = destination.exists().then(|| {
        dest_parent.join(format!(
            "Moonlight Secure Desktop.previous.{}.{}.app",
            now_unix(),
            std::process::id()
        ))
    });
    let mut backup_moved = false;
    let mut needs_admin_swap = false;
    if let Some(ref bak) = backup {
        match fs::rename(destination, bak) {
            Ok(()) => backup_moved = true,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                needs_admin_swap = true;
            }
            Err(e) => return Err(format!("move previous app to backup: {e}")),
        }
    }
    if !needs_admin_swap {
        match fs::rename(&staged_app, destination) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                needs_admin_swap = true;
            }
            Err(e) => {
                if backup_moved {
                    if let Some(ref bak) = backup {
                        let _ = fs::rename(bak, destination);
                    }
                }
                return Err(format!("atomic install swap failed: {e}"));
            }
        }
    }
    if needs_admin_swap {
        emit.emit(
            "install-client",
            "info",
            format!(
                "Requesting macOS administrator authorization for {}",
                destination.display()
            ),
        );
        let admin_bak = if backup_moved {
            None
        } else {
            backup.as_deref()
        };
        execute_macos_admin_bundle_swap(&staged_app, destination, admin_bak)?;
    }

    let exe_sha = compute_file_sha256(&destination.join("Contents/MacOS/Moonlight"))
        .map_err(|e| e.to_string())?;
    let mut files = BTreeMap::new();
    files.insert("Contents/MacOS/Moonlight".into(), exe_sha);
    let receipt = InstallReceipt {
        version: 1,
        component: "client".into(),
        revision: archive_digest.to_string(),
        platform: "macos".into(),
        arch: current_arch().into(),
        installed_at_unix: now_unix(),
        archive_sha256: archive_digest.to_string(),
        files,
    };
    let receipt_path =
        home.join("Library/Application Support/SecureDesktopStream/client-receipt.json");
    let receipt_json = serde_json::to_vec_pretty(&receipt).map_err(|e| e.to_string())?;
    write_atomic(&receipt_path, &receipt_json, false).map_err(|e| e.to_string())?;
    Ok(destination.to_path_buf())
}

fn install_linux_client_dir(
    source_dir: &Path,
    destination: &Path,
    archive_digest: &str,
    home: &Path,
    emit: &ProgressEmitter,
) -> Result<PathBuf, String> {
    let bin = if source_dir.join("moonlight").is_file() {
        source_dir.join("moonlight")
    } else if source_dir.join("Moonlight").is_file() {
        source_dir.join("Moonlight")
    } else {
        return Err(format!(
            "Linux client binary ('moonlight' or 'Moonlight') missing in {}",
            source_dir.display()
        ));
    };
    let info = inspect_binary_header(&bin).map_err(|e| e.to_string())?;
    if info.format != BinaryFormat::Elf {
        return Err("Linux client executable is not an ELF binary".into());
    }
    let bin_name = bin
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("invalid bin name")?;

    let dest_parent = destination
        .parent()
        .ok_or_else(|| "destination has no parent".to_string())?;
    set_dir_private(dest_parent)?;

    if let Ok(meta) = fs::symlink_metadata(destination) {
        if meta.file_type().is_symlink() {
            return Err("Refusing symlink client destination".into());
        }
    }

    let staging = tempfile::Builder::new()
        .prefix(".sds-client-stage-")
        .tempdir_in(dest_parent)
        .map_err(|e| format!("create staging dir: {e}"))?;
    let staged_app = staging.path().join("app");
    copy_dir_recursive_no_symlinks(source_dir, &staged_app)?;

    let backup = if destination.exists() {
        let bak = dest_parent.join(format!("previous-{}-{}", now_unix(), std::process::id()));
        fs::rename(destination, &bak).map_err(|e| format!("backup existing client: {e}"))?;
        Some(bak)
    } else {
        None
    };

    if let Err(e) = fs::rename(&staged_app, destination) {
        if let Some(ref bak) = backup {
            let _ = fs::rename(bak, destination);
        }
        return Err(format!("atomic swap failed: {e}"));
    }

    #[cfg(unix)]
    {
        let local_bin = home.join(".local/bin");
        fs::create_dir_all(&local_bin).map_err(|e| e.to_string())?;
        let launcher = local_bin.join("moonlight-sds");
        let tmp_link = local_bin.join(format!(".moonlight-sds.{}", std::process::id()));
        let _ = fs::remove_file(&tmp_link);
        std::os::unix::fs::symlink(destination.join(bin_name), &tmp_link)
            .map_err(|e| format!("create launcher symlink: {e}"))?;
        fs::rename(&tmp_link, &launcher).map_err(|e| format!("install launcher: {e}"))?;
    }

    let desktop_dir = home.join(".local/share/applications");
    fs::create_dir_all(&desktop_dir).map_err(|e| e.to_string())?;
    let exec_path = destination.join(bin_name).display().to_string();
    let escaped_exec = exec_path
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$")
        .replace('`', "\\`")
        .replace('%', "%%");
    let desktop_entry = format!(
        "[Desktop Entry]\nType=Application\nName=Moonlight Secure Desktop\nExec=\"{escaped_exec}\"\nTerminal=false\nCategories=Network;RemoteAccess;\n"
    );
    write_atomic(
        &desktop_dir.join("sds-moonlight.desktop"),
        desktop_entry.as_bytes(),
        false,
    )
    .map_err(|e| e.to_string())?;

    emit.emit(
        "install-client",
        "info",
        "Created ~/.local/bin/moonlight-sds and desktop entry",
    );
    let exe_sha = compute_file_sha256(&destination.join(bin_name)).map_err(|e| e.to_string())?;
    let mut files = BTreeMap::new();
    files.insert(bin_name.to_string(), exe_sha);
    let receipt = InstallReceipt {
        version: 1,
        component: "client".into(),
        revision: archive_digest.to_string(),
        platform: "linux".into(),
        arch: current_arch().into(),
        installed_at_unix: now_unix(),
        archive_sha256: archive_digest.to_string(),
        files,
    };
    let receipt_bytes = serde_json::to_vec_pretty(&receipt).map_err(|e| e.to_string())?;
    write_atomic(
        &dest_parent.join("client-receipt.json"),
        &receipt_bytes,
        false,
    )
    .map_err(|e| e.to_string())?;
    Ok(destination.to_path_buf())
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Checks `path` and every existing ancestor component from filesystem root downward
/// (prepending `env::current_dir()` for relative paths and skipping macOS OS-level `/var`, `/tmp`,
/// `/etc` system symlinks) for symlinks or Windows reparse points.
pub fn assert_not_reparse_point(path: &Path) -> Result<(), String> {
    let resolved_rel;
    let check_path = if path.is_relative() {
        resolved_rel = env::current_dir()
            .map_err(|e| format!("resolve current_dir for {}: {e}", path.display()))?
            .join(path);
        resolved_rel.as_path()
    } else {
        path
    };
    let mut ancestors: Vec<&Path> = check_path
        .ancestors()
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    ancestors.reverse();
    for ancestor in ancestors {
        #[cfg(target_os = "macos")]
        if ancestor == Path::new("/var")
            || ancestor == Path::new("/tmp")
            || ancestor == Path::new("/etc")
        {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(ancestor) {
            if is_symlink_or_reparse(&meta) {
                return Err(format!(
                    "Refusing symlink/reparse point: {}",
                    ancestor.display()
                ));
            }
        }
    }
    Ok(())
}

fn install_windows_client_dir(
    source_dir: &Path,
    install_root: &Path,
    archive_digest: &str,
    allow_unnotarized: bool,
    emit: &ProgressEmitter,
) -> Result<PathBuf, String> {
    let exe = source_dir.join("Moonlight.exe");
    let info = inspect_binary_header(&exe).map_err(|e| e.to_string())?;
    if info.format != BinaryFormat::Pe {
        return Err("Windows client Moonlight.exe is not a valid PE binary".into());
    }
    assert_not_reparse_point(install_root)?;
    let versions_root = install_root.join("versions");
    assert_not_reparse_point(&versions_root)?;
    let version_dir = versions_root.join(&archive_digest[..16]);
    assert_not_reparse_point(&version_dir)?;
    fs::create_dir_all(&version_dir).map_err(|e| format!("create version dir: {e}"))?;
    copy_dir_recursive_no_symlinks(source_dir, &version_dir)?;

    if allow_unnotarized {
        emit.emit(
            "install-client",
            "info",
            "Applying Unblock-File to verified Windows binaries (SmartScreen stays enabled)",
        );
        let _ = run_cmd_timeout(
            "powershell",
            &[
                "-NoProfile",
                "-Command",
                &format!(
                    "Get-ChildItem -LiteralPath '{}' -Recurse -File | Unblock-File",
                    version_dir.display().to_string().replace('\'', "''")
                ),
            ],
            Duration::from_secs(20),
        );
    }

    let exe_sha =
        compute_file_sha256(&version_dir.join("Moonlight.exe")).map_err(|e| e.to_string())?;
    let mut files = BTreeMap::new();
    files.insert("Moonlight.exe".into(), exe_sha);

    let receipt = InstallReceipt {
        version: 1,
        component: "client".into(),
        revision: archive_digest.to_string(),
        platform: "windows".into(),
        arch: current_arch().into(),
        installed_at_unix: now_unix(),
        archive_sha256: archive_digest.to_string(),
        files,
    };
    let receipt_bytes = serde_json::to_vec_pretty(&receipt).map_err(|e| e.to_string())?;
    write_atomic(
        &version_dir.join("install-receipt.json"),
        &receipt_bytes,
        false,
    )
    .map_err(|e| e.to_string())?;

    // Swap `current` directory junction atomically on Windows with rollback backup so preflight & shortcuts find current\Moonlight.exe.
    if current_os() == "windows" {
        let current_link = install_root.join("current");
        let cur_q = current_link.display().to_string().replace('\'', "''");
        let ver_q = version_dir.display().to_string().replace('\'', "''");
        let pid = std::process::id();
        let next_link = install_root.join(format!(".current-next-{pid}"));
        let old_link = install_root.join(format!(".current-old-{pid}"));
        let next_q = next_link.display().to_string().replace('\'', "''");
        let old_q = old_link.display().to_string().replace('\'', "''");
        let ps = format!(
            "$ErrorActionPreference='Stop'; \
             $hadCur = Test-Path -LiteralPath '{cur_q}'; \
             if ($hadCur) {{ \
                 $it = Get-Item -LiteralPath '{cur_q}' -Force; \
                 if (($it.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {{ throw 'Refusing non-junction current dir' }}; \
             }}; \
             New-Item -ItemType Junction -Path '{next_q}' -Target '{ver_q}' | Out-Null; \
             try {{ \
                 if ($hadCur) {{ [IO.Directory]::Move('{cur_q}', '{old_q}') }}; \
                 [IO.Directory]::Move('{next_q}', '{cur_q}'); \
             }} catch {{ \
                 if ($hadCur -and -not (Test-Path -LiteralPath '{cur_q}') -and (Test-Path -LiteralPath '{old_q}')) {{ \
                     [IO.Directory]::Move('{old_q}', '{cur_q}'); \
                 }}; \
                 if (Test-Path -LiteralPath '{next_q}') {{ Remove-Item -LiteralPath '{next_q}' -Force -ErrorAction SilentlyContinue }}; \
                 throw; \
             }}; \
             if (Test-Path -LiteralPath '{old_q}') {{ Remove-Item -LiteralPath '{old_q}' -Force -ErrorAction SilentlyContinue }}"
        );
        let (ok, _, err) = run_cmd_timeout(
            "powershell",
            &["-NoProfile", "-Command", &ps],
            Duration::from_secs(15),
        )
        .ok_or_else(|| "Timed out updating Windows current junction".to_string())?;
        if !ok {
            return Err(format!("Failed updating Windows current junction: {err}"));
        }
        return Ok(current_link);
    }

    Ok(version_dir)
}

fn copy_dir_recursive_no_symlinks(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("create dir {}: {e}", dst.display()))?;
    for entry in fs::read_dir(src).map_err(|e| format!("read dir {}: {e}", src.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
        if is_symlink_or_reparse(&meta) {
            return Err(format!(
                "Refusing symlink/reparse point in payload: {}",
                p.display()
            ));
        }
        let target = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_recursive_no_symlinks(&p, &target)?;
        } else if meta.is_file() {
            fs::copy(&p, &target).map_err(|e| format!("copy {}: {e}", p.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o755;
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode));
            }
        }
    }
    Ok(())
}

/// Removes a stale manual `50-no-new-privileges.conf` drop-in from virtual display service drop-in dirs
/// (`<instance>-display.service.d` and `<instance>-wayland.service.d`) when `allow-sudo` is selected,
/// refusing to follow symlinked drop-in directories.
pub fn remove_stale_nnp_dropin(
    home: &Path,
    instance_name: &str,
    emit: &ProgressEmitter,
) -> Result<bool, String> {
    let instance = validate_instance_name(instance_name).map_err(|e| e.to_string())?;
    let mut removed_any = false;
    for suffix in ["display", "wayland"] {
        let dropin_dir = home
            .join(".config/systemd/user")
            .join(format!("{instance}-{suffix}.service.d"));
        match fs::symlink_metadata(&dropin_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "Refusing symlinked systemd drop-in directory at {}",
                        dropin_dir.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("inspect drop-in dir {}: {e}", dropin_dir.display())),
        }

        let dropin_file = dropin_dir.join("50-no-new-privileges.conf");
        match fs::symlink_metadata(&dropin_file) {
            Ok(_) => {
                fs::remove_file(&dropin_file)
                    .map_err(|e| format!("remove stale drop-in {}: {e}", dropin_file.display()))?;
                emit.emit(
                    "install-host",
                    "info",
                    format!(
                        "Removed stale NoNewPrivileges drop-in {}",
                        dropin_file.display()
                    ),
                );
                removed_any = true;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("inspect drop-in {}: {e}", dropin_file.display())),
        }
    }
    Ok(removed_any)
}

const MANAGEABLE_SUNSHINE_DISPLAY_DROPINS: &[&str] = &[
    "20-private-audio.conf",
    "30-private-x11-input.conf",
    "35-private-wayland-input.conf",
    "36-dual-display-default.conf",
    "36-dual-display-wayland-default.conf",
];

/// Returns filenames of obsolete Sunshine display/input drop-ins under
/// `<instance>-sunshine.service.d/` that are not part of `bundle`.
pub fn stale_sunshine_display_dropins(bundle: &GeneratedBundle) -> Vec<&'static str> {
    if bundle.profile == HostProfileKind::WindowsHost {
        return Vec::new();
    }
    let dropin_suffix_prefix = format!("/{}-sunshine.service.d/", bundle.instance_name);
    MANAGEABLE_SUNSHINE_DISPLAY_DROPINS
        .iter()
        .copied()
        .filter(|name| {
            let suffix = format!("{dropin_suffix_prefix}{name}");
            !bundle
                .files
                .values()
                .any(|f| f.target_hint.ends_with(&suffix))
        })
        .collect()
}

/// Removes obsolete Sunshine display/input drop-ins from `<instance>-sunshine.service.d/`
/// when switching profiles or disabling dual-display, refusing symlinked drop-in directories.
pub fn remove_stale_sunshine_dropins(
    home: &Path,
    bundle: &GeneratedBundle,
    emit: &ProgressEmitter,
) -> Result<Vec<String>, String> {
    let stale = stale_sunshine_display_dropins(bundle);
    if stale.is_empty() {
        return Ok(Vec::new());
    }
    let instance = validate_instance_name(&bundle.instance_name).map_err(|e| e.to_string())?;
    let dropin_dir = home
        .join(".config/systemd/user")
        .join(format!("{instance}-sunshine.service.d"));
    match fs::symlink_metadata(&dropin_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Refusing symlinked systemd drop-in directory at {}",
                    dropin_dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("inspect drop-in dir {}: {e}", dropin_dir.display())),
    }

    let mut removed = Vec::new();
    for name in stale {
        let dropin_file = dropin_dir.join(name);
        match fs::symlink_metadata(&dropin_file) {
            Ok(_) => {
                fs::remove_file(&dropin_file)
                    .map_err(|e| format!("remove stale drop-in {}: {e}", dropin_file.display()))?;
                emit.emit(
                    "install-host",
                    "info",
                    format!(
                        "Removed obsolete Sunshine drop-in {}",
                        dropin_file.display()
                    ),
                );
                removed.push(name.to_string());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("inspect drop-in {}: {e}", dropin_file.display())),
        }
    }
    Ok(removed)
}

fn copy_linux_build_assets(
    build_assets: &Path,
    shaders_fallback: &Path,
    dst: &Path,
) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("create dir {}: {e}", dst.display()))?;
    for entry in fs::read_dir(build_assets)
        .map_err(|e| format!("read dir {}: {e}", build_assets.display()))?
    {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        let name = entry.file_name();
        let meta = fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
        let target = dst.join(&name);
        if meta.file_type().is_symlink() {
            if name == "shaders" && shaders_fallback.is_dir() {
                copy_dir_recursive_no_symlinks(shaders_fallback, &target)?;
                continue;
            }
            return Err(format!(
                "Refusing unexpected symlink in build assets: {}",
                p.display()
            ));
        }
        if meta.is_dir() {
            copy_linux_build_assets(&p, shaders_fallback, &target)?;
        } else if meta.is_file() {
            fs::copy(&p, &target).map_err(|e| format!("copy {}: {e}", p.display()))?;
        }
    }
    Ok(())
}

/// Validates and stages the compiled Linux `sunshine` ELF binary and `assets/` from a
/// `--from-source` build tree into `stage_dir`, failing if `build/sunshine` was not produced.
pub fn stage_linux_source_build_payload(
    sunshine_src: &Path,
    stage_dir: &Path,
) -> Result<(PathBuf, Option<PathBuf>), String> {
    let built_bin = sunshine_src.join("build/sunshine");
    if !built_bin.is_file() {
        return Err(format!(
            "Docker Sunshine build completed without producing binary at {}",
            built_bin.display()
        ));
    }
    let info = inspect_binary_header(&built_bin).map_err(|e| e.to_string())?;
    if info.format != BinaryFormat::Elf {
        return Err(format!(
            "Built Sunshine binary {} has unexpected format {:?} (expected Elf)",
            built_bin.display(),
            info.format
        ));
    }

    if stage_dir.exists() {
        fs::remove_dir_all(stage_dir)
            .map_err(|e| format!("clean source payload stage {}: {e}", stage_dir.display()))?;
    }
    set_dir_private(stage_dir)?;
    let staged_bin = stage_dir.join("sunshine");
    fs::copy(&built_bin, &staged_bin).map_err(|e| format!("stage built sunshine binary: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod staged sunshine: {e}"))?;
    }

    let staged_assets = stage_dir.join("assets");
    let cpack_share = sunshine_src
        .join("build/cpack_artifacts/_CPack_Packages/Linux/DEB/sunshine/usr/share/sunshine");
    let build_assets = sunshine_src.join("build/assets");
    let shaders_fallback = sunshine_src.join("src_assets/linux/assets/shaders");
    let has_assets = if cpack_share.is_dir() {
        copy_dir_recursive_no_symlinks(&cpack_share, &staged_assets)?;
        true
    } else if build_assets.is_dir() {
        copy_linux_build_assets(&build_assets, &shaders_fallback, &staged_assets)?;
        true
    } else {
        false
    };

    Ok((staged_bin, has_assets.then_some(staged_assets)))
}

const ATTESTED_ONLY_REFUSAL: &str =
    "This host accepts only signed releases; use sds-installer fleet-install-release";

/// Shell command that stops the script on a host that takes only signed releases.
fn refuse_attested_only_host_cmd(install_dir: &str) -> String {
    let marker = shell_single_quote(&format!(
        "{install_dir}/{}",
        crate::fleet::ATTESTED_ONLY_MARKER
    ));
    format!(
        "if [ -e {marker} ] || [ -L {marker} ]; then echo '{ATTESTED_ONLY_REFUSAL}' >&2; exit 1; fi"
    )
}

fn build_linux_host_payload_install_cmds(
    install_dir: &str,
    bin_path: &Path,
    assets_opt: Option<&Path>,
) -> Vec<String> {
    let install_bin = format!("{install_dir}/sunshine");
    let install_assets = format!("{install_dir}/assets");
    let mut cmds = vec![
        format!(
            "sudo install -d -m 0755 {}",
            shell_single_quote(install_dir)
        ),
        format!(
            "sudo install -D -m 0755 {} {}",
            shell_single_quote(&bin_path.display().to_string()),
            shell_single_quote(&install_bin)
        ),
    ];
    if let Some(assets_dir) = assets_opt {
        cmds.push(format!(
            "sudo rm -rf -- {} && sudo cp -R -- {} {}",
            shell_single_quote(&install_assets),
            shell_single_quote(&assets_dir.display().to_string()),
            shell_single_quote(&install_assets)
        ));
    }
    cmds
}

/// Discovered host binary and sibling runtime artifacts from an extracted payload.
#[derive(Debug, Clone)]
pub struct LocatedHostPayload {
    pub bin_path: PathBuf,
    pub assets_dir: Option<PathBuf>,
    pub extra_dlls: Vec<PathBuf>,
    pub tools_dir: Option<PathBuf>,
    pub scripts_dir: Option<PathBuf>,
}

fn collect_sibling_dlls(parent: Option<&Path>) -> Result<Vec<PathBuf>, String> {
    let Some(dir) = parent else {
        return Ok(Vec::new());
    };
    assert_not_reparse_point(dir)?;
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("read payload dir {}: {e}", dir.display())),
    };
    let mut dlls = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("read payload entry in {}: {e}", dir.display()))?;
        let cand = entry.path();
        let is_dll_ext = cand
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("dll"));
        if !is_dll_ext {
            continue;
        }
        let meta = fs::symlink_metadata(&cand)
            .map_err(|e| format!("inspect sibling DLL {}: {e}", cand.display()))?;
        if is_symlink_or_reparse(&meta) {
            return Err(format!(
                "Refusing symlink/reparse point in payload: {}",
                cand.display()
            ));
        }
        assert_not_reparse_point(&cand)?;
        if meta.is_file() {
            dlls.push(cand);
        }
    }
    dlls.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    Ok(dlls)
}

fn checked_sibling_dir(parent: Option<&Path>, name: &str) -> Result<Option<PathBuf>, String> {
    let Some(dir) = parent else {
        return Ok(None);
    };
    let cand = dir.join(name);
    if fs::symlink_metadata(&cand).is_err() {
        return Ok(None);
    }
    assert_not_reparse_point(&cand)?;
    if cand.is_dir() {
        Ok(Some(cand))
    } else {
        Ok(None)
    }
}

struct StagedTargetSwap {
    dest: PathBuf,
    bak: Option<PathBuf>,
    is_dir: bool,
}

#[derive(Debug)]
enum PayloadInstallError {
    PermissionDenied(String),
    Other(String),
}

impl PayloadInstallError {
    fn from_io(context: String, err: std::io::Error) -> Self {
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            Self::PermissionDenied(format!("{context}: {err}"))
        } else {
            Self::Other(format!("{context}: {err}"))
        }
    }

    fn into_message(self) -> String {
        match self {
            Self::PermissionDenied(m) | Self::Other(m) => m,
        }
    }
}

fn rollback_windows_staged_swaps(swaps: Vec<StagedTargetSwap>) {
    for swap in swaps.into_iter().rev() {
        if let Ok(meta) = fs::symlink_metadata(&swap.dest) {
            if meta.is_dir() {
                let _ = fs::remove_dir_all(&swap.dest);
            } else {
                let _ = fs::remove_file(&swap.dest);
            }
        }
        if let Some(bak) = swap.bak {
            let _ = fs::rename(&bak, &swap.dest);
        }
    }
}

fn cleanup_windows_staged_backups(swaps: Vec<StagedTargetSwap>) {
    for swap in swaps {
        if let Some(bak) = swap.bak {
            if swap.is_dir {
                let _ = fs::remove_dir_all(&bak);
            } else {
                let _ = fs::remove_file(&bak);
            }
        }
    }
}

fn remove_existing_path(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.is_dir() {
            let _ = fs::remove_dir_all(path);
        } else {
            let _ = fs::remove_file(path);
        }
    }
}

fn copy_dir_recursive_no_symlinks_typed(src: &Path, dst: &Path) -> Result<(), PayloadInstallError> {
    fs::create_dir_all(dst)
        .map_err(|e| PayloadInstallError::from_io(format!("create dir {}", dst.display()), e))?;
    for entry in fs::read_dir(src)
        .map_err(|e| PayloadInstallError::Other(format!("read dir {}: {e}", src.display())))?
    {
        let entry = entry.map_err(|e| PayloadInstallError::Other(e.to_string()))?;
        let p = entry.path();
        let meta =
            fs::symlink_metadata(&p).map_err(|e| PayloadInstallError::Other(e.to_string()))?;
        if is_symlink_or_reparse(&meta) {
            return Err(PayloadInstallError::Other(format!(
                "Refusing symlink/reparse point in payload: {}",
                p.display()
            )));
        }
        let target = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_recursive_no_symlinks_typed(&p, &target)?;
        } else if meta.is_file() {
            fs::copy(&p, &target)
                .map_err(|e| PayloadInstallError::from_io(format!("copy {}", p.display()), e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o755;
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode));
            }
        }
    }
    Ok(())
}

fn install_windows_staged_file(
    src_file: &Path,
    dest_file: &Path,
    label: &str,
    emit: &ProgressEmitter,
) -> Result<StagedTargetSwap, PayloadInstallError> {
    assert_not_reparse_point(src_file).map_err(PayloadInstallError::Other)?;
    assert_not_reparse_point(dest_file).map_err(PayloadInstallError::Other)?;
    let parent = dest_file.parent().ok_or_else(|| {
        PayloadInstallError::Other(format!("missing parent dir for {}", dest_file.display()))
    })?;
    let pid = std::process::id();
    let tmp_file = parent.join(format!(".{label}.tmp.{pid}"));
    assert_not_reparse_point(&tmp_file).map_err(PayloadInstallError::Other)?;
    remove_existing_path(&tmp_file);
    fs::copy(src_file, &tmp_file).map_err(|e| {
        PayloadInstallError::from_io(format!("copy {label} to {}", tmp_file.display()), e)
    })?;
    let existing_meta = fs::symlink_metadata(dest_file).ok();
    let prev_is_dir = existing_meta.as_ref().is_some_and(|m| m.is_dir());
    let bak = if existing_meta.is_some() {
        let bak_file = parent.join(format!(".{label}.bak.{pid}"));
        assert_not_reparse_point(&bak_file).map_err(PayloadInstallError::Other)?;
        remove_existing_path(&bak_file);
        if let Err(e) = fs::rename(dest_file, &bak_file) {
            let _ = fs::remove_file(&tmp_file);
            return Err(PayloadInstallError::from_io(
                format!("backup existing {label}"),
                e,
            ));
        }
        if let Err(e) = fs::rename(&tmp_file, dest_file) {
            let _ = fs::rename(&bak_file, dest_file);
            let _ = fs::remove_file(&tmp_file);
            return Err(PayloadInstallError::from_io(
                format!("install {label} to {}", dest_file.display()),
                e,
            ));
        }
        Some(bak_file)
    } else {
        if let Err(e) = fs::rename(&tmp_file, dest_file) {
            let _ = fs::remove_file(&tmp_file);
            return Err(PayloadInstallError::from_io(
                format!("install {label} to {}", dest_file.display()),
                e,
            ));
        }
        None
    };
    emit.emit(
        "install-host",
        "info",
        format!("Installed Windows host {label} {}", dest_file.display()),
    );
    Ok(StagedTargetSwap {
        dest: dest_file.to_path_buf(),
        bak,
        is_dir: prev_is_dir,
    })
}

fn install_windows_staged_dir(
    src_dir: &Path,
    dest_dir: &Path,
    label: &str,
    emit: &ProgressEmitter,
) -> Result<StagedTargetSwap, PayloadInstallError> {
    assert_not_reparse_point(src_dir).map_err(PayloadInstallError::Other)?;
    assert_not_reparse_point(dest_dir).map_err(PayloadInstallError::Other)?;
    let parent = dest_dir.parent().ok_or_else(|| {
        PayloadInstallError::Other(format!("missing parent dir for {}", dest_dir.display()))
    })?;
    let pid = std::process::id();
    let staging_dir = parent.join(format!(".{label}.tmp.{pid}"));
    assert_not_reparse_point(&staging_dir).map_err(PayloadInstallError::Other)?;
    remove_existing_path(&staging_dir);
    if let Err(e) = copy_dir_recursive_no_symlinks_typed(src_dir, &staging_dir) {
        if assert_not_reparse_point(&staging_dir).is_ok() {
            let _ = fs::remove_dir_all(&staging_dir);
        }
        return Err(e);
    }
    let existing_meta = fs::symlink_metadata(dest_dir).ok();
    let prev_is_dir = existing_meta.as_ref().map(|m| m.is_dir()).unwrap_or(true);
    let bak = if existing_meta.is_some() {
        let backup_dir = parent.join(format!(".{label}.bak.{pid}"));
        assert_not_reparse_point(&backup_dir).map_err(PayloadInstallError::Other)?;
        remove_existing_path(&backup_dir);
        if let Err(e) = fs::rename(dest_dir, &backup_dir) {
            if assert_not_reparse_point(&staging_dir).is_ok() {
                let _ = fs::remove_dir_all(&staging_dir);
            }
            return Err(PayloadInstallError::from_io(
                format!("backup existing {label}"),
                e,
            ));
        }
        if let Err(e) = fs::rename(&staging_dir, dest_dir) {
            let _ = fs::rename(&backup_dir, dest_dir);
            if assert_not_reparse_point(&staging_dir).is_ok() {
                let _ = fs::remove_dir_all(&staging_dir);
            }
            return Err(PayloadInstallError::from_io(
                format!("install {label} to {}", dest_dir.display()),
                e,
            ));
        }
        Some(backup_dir)
    } else {
        if let Err(e) = fs::rename(&staging_dir, dest_dir) {
            if assert_not_reparse_point(&staging_dir).is_ok() {
                let _ = fs::remove_dir_all(&staging_dir);
            }
            return Err(PayloadInstallError::from_io(
                format!("install {label} to {}", dest_dir.display()),
                e,
            ));
        }
        None
    };
    emit.emit(
        "install-host",
        "info",
        format!("Installed Windows host {label} {}", dest_dir.display()),
    );
    Ok(StagedTargetSwap {
        dest: dest_dir.to_path_buf(),
        bak,
        is_dir: prev_is_dir,
    })
}

fn validate_safe_dll_filename(dll_path: &Path) -> Result<String, String> {
    let name = dll_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("Non-UTF-8 DLL filename {}", dll_path.display()))?;
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', ':', '\0', '\r', '\n'])
        || !Path::new(name)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("dll"))
    {
        return Err(format!("Unsafe sibling DLL filename '{name}'"));
    }
    Ok(name.to_string())
}

fn try_install_windows_host_payload_bundle(
    payload: &LocatedHostPayload,
    install_dir: &Path,
    emit: &ProgressEmitter,
) -> Result<(), PayloadInstallError> {
    assert_not_reparse_point(install_dir).map_err(PayloadInstallError::Other)?;
    fs::create_dir_all(install_dir).map_err(|e| {
        PayloadInstallError::from_io(
            format!("create Windows host install dir {}", install_dir.display()),
            e,
        )
    })?;
    assert_not_reparse_point(install_dir).map_err(PayloadInstallError::Other)?;
    let mut swaps = Vec::new();
    let mut run = || -> Result<(), PayloadInstallError> {
        swaps.push(install_windows_staged_file(
            &payload.bin_path,
            &install_dir.join("sunshine.exe"),
            "sunshine.exe",
            emit,
        )?);
        for dll in &payload.extra_dlls {
            let dll_name = validate_safe_dll_filename(dll).map_err(PayloadInstallError::Other)?;
            swaps.push(install_windows_staged_file(
                dll,
                &install_dir.join(&dll_name),
                &dll_name,
                emit,
            )?);
        }
        for (label, src_opt) in [
            ("assets", payload.assets_dir.as_deref()),
            ("tools", payload.tools_dir.as_deref()),
            ("scripts", payload.scripts_dir.as_deref()),
        ] {
            if let Some(src_dir) = src_opt {
                swaps.push(install_windows_staged_dir(
                    src_dir,
                    &install_dir.join(label),
                    label,
                    emit,
                )?);
            }
        }
        Ok(())
    };
    if let Err(err) = run() {
        rollback_windows_staged_swaps(swaps);
        return Err(err);
    }
    cleanup_windows_staged_backups(swaps);
    Ok(())
}

/// Installs verified Windows `sunshine.exe` and sibling runtime artifacts (`*.dll`,
/// `assets/`, `tools/`, `scripts/`) into `install_dir` with symlink/reparse checks and rollback.
pub fn install_windows_host_payload_bundle(
    payload: &LocatedHostPayload,
    install_dir: &Path,
    emit: &ProgressEmitter,
) -> Result<(), String> {
    try_install_windows_host_payload_bundle(payload, install_dir, emit)
        .map_err(PayloadInstallError::into_message)
}

/// Staged Windows host payload bundle whose final swap into `dest_install_dir` requires UAC elevation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredWindowsPayload {
    pub staged_dir: PathBuf,
    pub dest_install_dir: PathBuf,
    pub dll_names: Vec<String>,
    pub has_assets: bool,
    pub has_tools: bool,
    pub has_scripts: bool,
}

/// Invoking unprivileged Windows user context passed through UAC (`-InstallDir`, `-TargetUserProfile`, `-TargetUserSid`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsTargetUserContext {
    pub expanded_install_dir: PathBuf,
    pub user_profile: PathBuf,
    pub user_sid: Option<String>,
}

/// Attempts direct Windows payload bundle installation into `install_dir`; when blocked by
/// `io::ErrorKind::PermissionDenied` (e.g. `%PROGRAMFILES%\Sunshine`), stages the verified
/// symlink-free bundle under `stage_root/payload-stage` for atomic UAC installation.
pub fn install_windows_host_payload_bundle_or_defer(
    payload: &LocatedHostPayload,
    install_dir: &Path,
    stage_root: &Path,
    emit: &ProgressEmitter,
) -> Result<Option<DeferredWindowsPayload>, String> {
    match try_install_windows_host_payload_bundle(payload, install_dir, emit) {
        Ok(()) => Ok(None),
        Err(PayloadInstallError::Other(err)) => Err(err),
        Err(PayloadInstallError::PermissionDenied(err)) => {
            emit.emit(
                "install-host",
                "warn",
                format!(
                    "Deferring Windows payload bundle install into {} until UAC elevation: {err}",
                    install_dir.display()
                ),
            );
            let payload_stage = stage_root.join("payload-stage");
            assert_not_reparse_point(&payload_stage)?;
            if payload_stage.exists() {
                fs::remove_dir_all(&payload_stage).map_err(|e| {
                    format!(
                        "clean deferred payload stage {}: {e}",
                        payload_stage.display()
                    )
                })?;
            }
            set_dir_private(&payload_stage)?;

            assert_not_reparse_point(&payload.bin_path)?;
            let bin_meta = fs::symlink_metadata(&payload.bin_path)
                .map_err(|e| format!("inspect {}: {e}", payload.bin_path.display()))?;
            if is_symlink_or_reparse(&bin_meta) {
                return Err(format!(
                    "Refusing symlink/reparse point in payload: {}",
                    payload.bin_path.display()
                ));
            }
            fs::copy(&payload.bin_path, payload_stage.join("sunshine.exe"))
                .map_err(|e| format!("stage sunshine.exe: {e}"))?;

            let mut dll_names = Vec::new();
            for dll in &payload.extra_dlls {
                assert_not_reparse_point(dll)?;
                let meta = fs::symlink_metadata(dll)
                    .map_err(|e| format!("inspect {}: {e}", dll.display()))?;
                if is_symlink_or_reparse(&meta) {
                    return Err(format!(
                        "Refusing symlink/reparse point in payload: {}",
                        dll.display()
                    ));
                }
                let dll_name = validate_safe_dll_filename(dll)?;
                fs::copy(dll, payload_stage.join(&dll_name))
                    .map_err(|e| format!("stage {dll_name}: {e}"))?;
                dll_names.push(dll_name);
            }

            let mut has_assets = false;
            let mut has_tools = false;
            let mut has_scripts = false;
            for (label, src_opt, flag) in [
                ("assets", payload.assets_dir.as_deref(), &mut has_assets),
                ("tools", payload.tools_dir.as_deref(), &mut has_tools),
                ("scripts", payload.scripts_dir.as_deref(), &mut has_scripts),
            ] {
                if let Some(src_dir) = src_opt {
                    assert_not_reparse_point(src_dir)?;
                    copy_dir_recursive_no_symlinks(src_dir, &payload_stage.join(label))?;
                    *flag = true;
                }
            }

            Ok(Some(DeferredWindowsPayload {
                staged_dir: payload_stage,
                dest_install_dir: install_dir.to_path_buf(),
                dll_names,
                has_assets,
                has_tools,
                has_scripts,
            }))
        }
    }
}

/// Installs verified Windows `sunshine.exe`, optional `assets/`, and any sibling runtime
/// artifacts (`*.dll`, `tools/`, `scripts/`) into `install_dir`.
pub fn install_windows_host_payload(
    bin_path: &Path,
    assets_opt: Option<&Path>,
    install_dir: &Path,
    emit: &ProgressEmitter,
) -> Result<(), String> {
    let parent = bin_path.parent();
    let payload = LocatedHostPayload {
        bin_path: bin_path.to_path_buf(),
        assets_dir: assets_opt.map(Path::to_path_buf),
        extra_dlls: collect_sibling_dlls(parent)?,
        tools_dir: checked_sibling_dir(parent, "tools")?,
        scripts_dir: checked_sibling_dir(parent, "scripts")?,
    };
    install_windows_host_payload_bundle(&payload, install_dir, emit)
}

/// Locates the host executable and sibling runtime artifacts (`assets/`, `*.dll`, `tools/`, `scripts/`).
pub fn locate_host_payload_paths(
    root: &Path,
    exe_name: &str,
    expected_format: &BinaryFormat,
) -> Result<LocatedHostPayload, String> {
    let mut candidates = vec![root.join(exe_name)];
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let sub = entry.path();
            if sub.is_dir() && !fs::symlink_metadata(&sub).is_ok_and(|m| is_symlink_or_reparse(&m))
            {
                candidates.push(sub.join(exe_name));
            }
        }
    }
    for cand in candidates {
        if cand.is_file() {
            assert_not_reparse_point(&cand)?;
            let info = inspect_binary_header(&cand).map_err(|e| e.to_string())?;
            if info.format != *expected_format {
                return Err(format!(
                    "Host payload {} has unexpected binary format {:?} (expected {:?})",
                    cand.display(),
                    info.format,
                    expected_format
                ));
            }
            let parent = cand.parent();
            return Ok(LocatedHostPayload {
                assets_dir: checked_sibling_dir(parent, "assets")?,
                extra_dlls: collect_sibling_dlls(parent)?,
                tools_dir: checked_sibling_dir(parent, "tools")?,
                scripts_dir: checked_sibling_dir(parent, "scripts")?,
                bin_path: cand,
            });
        }
    }
    Err(format!(
        "Host payload missing '{exe_name}' executable under {}",
        root.display()
    ))
}

/// Staged generated file whose final destination write requires Windows UAC elevation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredGeneratedFile {
    pub staged_path: PathBuf,
    pub dest_path: PathBuf,
    pub preserve_if_exists: bool,
}

fn ps_single_quote_str(raw: &str) -> Result<String, String> {
    if raw.contains(['\0', '\r', '\n']) {
        return Err(format!("Control characters not allowed in value {raw}"));
    }
    Ok(format!("'{}'", raw.replace('\'', "''")))
}

fn ps_single_quote(path: &Path) -> Result<String, String> {
    let raw = path
        .to_str()
        .ok_or_else(|| format!("Non-UTF-8 path {}", path.display()))?;
    ps_single_quote_str(raw)
}

/// Renders an elevated PowerShell wrapper (`run-windows-elevated-install.ps1`) that atomically
/// installs a deferred payload bundle (with bundle-level `.bak` rollback and reparse checks) and
/// deferred generated files (using `[IO.Directory]::CreateDirectory`, never `New-Item -Path`)
/// before invoking `configure_script` with optional over-the-shoulder target user arguments.
pub fn render_windows_elevated_install_script(
    deferred_payload: Option<&DeferredWindowsPayload>,
    deferred: &[DeferredGeneratedFile],
    configure_script: &Path,
    target_user: Option<&WindowsTargetUserContext>,
) -> Result<String, String> {
    let mut ps = String::from(
        "$ErrorActionPreference = 'Stop'\n\
         Set-StrictMode -Version Latest\n\n\
         function Assert-NotReparsePoint([string]$TargetPath) {\n\
         \x20   $cur = [System.IO.Path]::GetFullPath($TargetPath)\n\
         \x20   while (-not [string]::IsNullOrEmpty($cur)) {\n\
         \x20       $item = Get-Item -LiteralPath $cur -Force -ErrorAction SilentlyContinue\n\
         \x20       if ($null -ne $item -and (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {\n\
         \x20           throw \"Refusing Windows reparse point: $cur\"\n\
         \x20       }\n\
         \x20       $parent = Split-Path -Parent $cur\n\
         \x20       if ($parent -eq $cur) { break }\n\
         \x20       $cur = $parent\n\
         \x20   }\n\
         }\n\n\
         function Clear-ReadOnlyAndRemoveReparseLinks([string]$DirPath) {\n\
         \x20   foreach ($child in @(Get-ChildItem -LiteralPath $DirPath -Force)) {\n\
         \x20       if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {\n\
         \x20           if ($child.PSIsContainer) {\n\
         \x20               [IO.Directory]::Delete($child.FullName, $false)\n\
         \x20           } else {\n\
         \x20               [IO.File]::Delete($child.FullName)\n\
         \x20           }\n\
         \x20           continue\n\
         \x20       }\n\
         \x20       if ($child.PSIsContainer) {\n\
         \x20           Clear-ReadOnlyAndRemoveReparseLinks $child.FullName\n\
         \x20       }\n\
         \x20       if (($child.Attributes -band [IO.FileAttributes]::ReadOnly) -ne 0) {\n\
         \x20           $child.Attributes = ($child.Attributes -band (-bnot [IO.FileAttributes]::ReadOnly))\n\
         \x20       }\n\
         \x20   }\n\
         }\n\n\
         function Remove-LiteralTarget([string]$PathToRemove) {\n\
         \x20   $item = Get-Item -LiteralPath $PathToRemove -Force -ErrorAction SilentlyContinue\n\
         \x20   if ($null -eq $item) { return }\n\
         \x20   if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {\n\
         \x20       if ($item.PSIsContainer) {\n\
         \x20           [IO.Directory]::Delete($item.FullName, $false)\n\
         \x20       } else {\n\
         \x20           [IO.File]::Delete($item.FullName)\n\
         \x20       }\n\
         \x20       return\n\
         \x20   }\n\
         \x20   if ($item.PSIsContainer) {\n\
         \x20       Clear-ReadOnlyAndRemoveReparseLinks $item.FullName\n\
         \x20       if (($item.Attributes -band [IO.FileAttributes]::ReadOnly) -ne 0) {\n\
         \x20           $item.Attributes = ($item.Attributes -band (-bnot [IO.FileAttributes]::ReadOnly))\n\
         \x20       }\n\
         \x20       [IO.Directory]::Delete($item.FullName, $true)\n\
         \x20   } else {\n\
         \x20       if (($item.Attributes -band [IO.FileAttributes]::ReadOnly) -ne 0) {\n\
         \x20           $item.Attributes = ($item.Attributes -band (-bnot [IO.FileAttributes]::ReadOnly))\n\
         \x20       }\n\
         \x20       [IO.File]::Delete($item.FullName)\n\
         \x20   }\n\
         }\n\n\
         function Copy-TreeNoReparse([string]$SrcDir, [string]$DstDir) {\n\
         \x20   Assert-NotReparsePoint $SrcDir\n\
         \x20   [IO.Directory]::CreateDirectory($DstDir) | Out-Null\n\
         \x20   Assert-NotReparsePoint $DstDir\n\
         \x20   foreach ($child in @(Get-ChildItem -LiteralPath $SrcDir -Force)) {\n\
         \x20       if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {\n\
         \x20           throw \"Refusing Windows reparse point in staged payload: $($child.FullName)\"\n\
         \x20       }\n\
         \x20       $target = Join-Path $DstDir $child.Name\n\
         \x20       if ($child.PSIsContainer) {\n\
         \x20           Copy-TreeNoReparse $child.FullName $target\n\
         \x20       } else {\n\
         \x20           [IO.File]::Copy($child.FullName, $target, $true)\n\
         \x20       }\n\
         \x20   }\n\
         }\n\n\
         function Install-DeferredPayloadBundle([string]$StagedDir, [string]$InstallDir, [string[]]$PayloadFiles, [string[]]$PayloadDirs) {\n\
         \x20   Assert-NotReparsePoint $StagedDir\n\
         \x20   Assert-NotReparsePoint $InstallDir\n\
         \x20   foreach ($entry in @(Get-ChildItem -LiteralPath $StagedDir -Force -Recurse)) {\n\
         \x20       if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {\n\
         \x20           throw \"Refusing Windows reparse point in staged payload: $($entry.FullName)\"\n\
         \x20       }\n\
         \x20   }\n\
         \x20   [IO.Directory]::CreateDirectory($InstallDir) | Out-Null\n\
         \x20   Assert-NotReparsePoint $InstallDir\n\
         \x20   $swaps = New-Object 'System.Collections.Generic.List[hashtable]'\n\
         \x20   try {\n\
         \x20       foreach ($name in $PayloadFiles) {\n\
         \x20           $src = Join-Path $StagedDir $name\n\
         \x20           $dest = Join-Path $InstallDir $name\n\
         \x20           Assert-NotReparsePoint $src\n\
         \x20           Assert-NotReparsePoint $dest\n\
         \x20           $tmp = Join-Path $InstallDir ('.' + $name + '.tmp.' + $PID)\n\
         \x20           Assert-NotReparsePoint $tmp\n\
         \x20           Remove-LiteralTarget $tmp\n\
         \x20           [IO.File]::Copy($src, $tmp, $true)\n\
         \x20           if (Test-Path -LiteralPath $dest) {\n\
         \x20               $bak = Join-Path $InstallDir ('.' + $name + '.bak.' + $PID)\n\
         \x20               Assert-NotReparsePoint $bak\n\
         \x20               $prevIsDir = Test-Path -LiteralPath $dest -PathType Container\n\
         \x20               Remove-LiteralTarget $bak\n\
         \x20               if ($prevIsDir) { [IO.Directory]::Move($dest, $bak) } else { [IO.File]::Move($dest, $bak) }\n\
         \x20               try {\n\
         \x20                   [IO.File]::Move($tmp, $dest)\n\
         \x20               } catch {\n\
         \x20                   if ($prevIsDir) { [IO.Directory]::Move($bak, $dest) } else { [IO.File]::Move($bak, $dest) }\n\
         \x20                   Remove-LiteralTarget $tmp\n\
         \x20                   throw\n\
         \x20               }\n\
         \x20               $swaps.Add(@{ Dest = $dest; Bak = $bak; BakIsDir = $prevIsDir })\n\
         \x20           } else {\n\
         \x20               try {\n\
         \x20                   [IO.File]::Move($tmp, $dest)\n\
         \x20               } catch {\n\
         \x20                   Remove-LiteralTarget $tmp\n\
         \x20                   throw\n\
         \x20               }\n\
         \x20               $swaps.Add(@{ Dest = $dest; Bak = ''; BakIsDir = $false })\n\
         \x20           }\n\
         \x20       }\n\
         \x20       foreach ($name in $PayloadDirs) {\n\
         \x20           $src = Join-Path $StagedDir $name\n\
         \x20           $dest = Join-Path $InstallDir $name\n\
         \x20           Assert-NotReparsePoint $src\n\
         \x20           Assert-NotReparsePoint $dest\n\
         \x20           $tmp = Join-Path $InstallDir ('.' + $name + '.tmp.' + $PID)\n\
         \x20           Assert-NotReparsePoint $tmp\n\
         \x20           Remove-LiteralTarget $tmp\n\
         \x20           try {\n\
         \x20               Copy-TreeNoReparse $src $tmp\n\
         \x20           } catch {\n\
         \x20               Remove-LiteralTarget $tmp\n\
         \x20               throw\n\
         \x20           }\n\
         \x20           if (Test-Path -LiteralPath $dest) {\n\
         \x20               $bak = Join-Path $InstallDir ('.' + $name + '.bak.' + $PID)\n\
         \x20               Assert-NotReparsePoint $bak\n\
         \x20               $prevIsDir = Test-Path -LiteralPath $dest -PathType Container\n\
         \x20               Remove-LiteralTarget $bak\n\
         \x20               if ($prevIsDir) { [IO.Directory]::Move($dest, $bak) } else { [IO.File]::Move($dest, $bak) }\n\
         \x20               try {\n\
         \x20                   [IO.Directory]::Move($tmp, $dest)\n\
         \x20               } catch {\n\
         \x20                   if ($prevIsDir) { [IO.Directory]::Move($bak, $dest) } else { [IO.File]::Move($bak, $dest) }\n\
         \x20                   Remove-LiteralTarget $tmp\n\
         \x20                   throw\n\
         \x20               }\n\
         \x20               $swaps.Add(@{ Dest = $dest; Bak = $bak; BakIsDir = $prevIsDir })\n\
         \x20           } else {\n\
         \x20               try {\n\
         \x20                   [IO.Directory]::Move($tmp, $dest)\n\
         \x20               } catch {\n\
         \x20                   Remove-LiteralTarget $tmp\n\
         \x20                   throw\n\
         \x20               }\n\
         \x20               $swaps.Add(@{ Dest = $dest; Bak = ''; BakIsDir = $false })\n\
         \x20           }\n\
         \x20       }\n\
         \x20   } catch {\n\
         \x20       for ($idx = $swaps.Count - 1; $idx -ge 0; $idx--) {\n\
         \x20           try {\n\
         \x20               $s = $swaps[$idx]\n\
         \x20               Remove-LiteralTarget $s.Dest\n\
         \x20               if ($s.Bak -and (Test-Path -LiteralPath $s.Bak)) {\n\
         \x20                   if ($s.BakIsDir) { [IO.Directory]::Move($s.Bak, $s.Dest) } else { [IO.File]::Move($s.Bak, $s.Dest) }\n\
         \x20               }\n\
         \x20           } catch {}\n\
         \x20       }\n\
         \x20       throw\n\
         \x20   }\n\
         \x20   foreach ($s in $swaps) {\n\
         \x20       if ($s.Bak) {\n\
         \x20           try { Remove-LiteralTarget $s.Bak } catch {}\n\
         \x20       }\n\
         \x20   }\n\
         }\n\n\
         function Install-DeferredFile([string]$Src, [string]$Dest, [bool]$PreserveIfExists) {\n\
         \x20   Assert-NotReparsePoint $Src\n\
         \x20   Assert-NotReparsePoint $Dest\n\
         \x20   $parent = Split-Path -Parent $Dest\n\
         \x20   if (-not [string]::IsNullOrEmpty($parent)) {\n\
         \x20       Assert-NotReparsePoint $parent\n\
         \x20       if (-not (Test-Path -LiteralPath $parent)) {\n\
         \x20           [IO.Directory]::CreateDirectory($parent) | Out-Null\n\
         \x20       }\n\
         \x20       Assert-NotReparsePoint $parent\n\
         \x20   }\n\
         \x20   if ($PreserveIfExists -and (Test-Path -LiteralPath $Dest)) {\n\
         \x20       return\n\
         \x20   }\n\
         \x20   if (([IO.Path]::GetFileName($Dest) -eq 'sunshine.conf') -and (Test-Path -LiteralPath $Dest)) {\n\
         \x20       $bakConf = '{0}.bak.{1}' -f $Dest, [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()\n\
         \x20       Assert-NotReparsePoint $bakConf\n\
         \x20       [IO.File]::Copy($Dest, $bakConf, $true)\n\
         \x20   }\n\
         \x20   $tmp = Join-Path $parent ('.' + [IO.Path]::GetFileName($Dest) + '.tmp.' + $PID)\n\
         \x20   Assert-NotReparsePoint $tmp\n\
         \x20   Remove-LiteralTarget $tmp\n\
         \x20   [IO.File]::Copy($Src, $tmp, $true)\n\
         \x20   try {\n\
         \x20       if (Test-Path -LiteralPath $Dest) {\n\
         \x20           $bak = Join-Path $parent ('.' + [IO.Path]::GetFileName($Dest) + '.bak.' + $PID)\n\
         \x20           Assert-NotReparsePoint $bak\n\
         \x20           $prevIsDir = Test-Path -LiteralPath $Dest -PathType Container\n\
         \x20           Remove-LiteralTarget $bak\n\
         \x20           if ($prevIsDir) { [IO.Directory]::Move($Dest, $bak) } else { [IO.File]::Move($Dest, $bak) }\n\
         \x20           try {\n\
         \x20               [IO.File]::Move($tmp, $Dest)\n\
         \x20           } catch {\n\
         \x20               if ($prevIsDir) { [IO.Directory]::Move($bak, $Dest) } else { [IO.File]::Move($bak, $Dest) }\n\
         \x20               throw\n\
         \x20           }\n\
         \x20           try { Remove-LiteralTarget $bak } catch {}\n\
         \x20       } else {\n\
         \x20           [IO.File]::Move($tmp, $Dest)\n\
         \x20       }\n\
         \x20   } catch {\n\
         \x20       try { Remove-LiteralTarget $tmp } catch {}\n\
         \x20       throw\n\
         \x20   }\n\
         }\n\n",
    );

    if let Some(payload) = deferred_payload {
        let stage_q = ps_single_quote(&payload.staged_dir)?;
        let dest_q = ps_single_quote(&payload.dest_install_dir)?;
        let mut files_ps = vec!["'sunshine.exe'".to_string()];
        for dll in &payload.dll_names {
            if dll.is_empty()
                || dll.contains(['/', '\\', ':', '\0', '\r', '\n'])
                || !Path::new(dll)
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("dll"))
            {
                return Err(format!("Unsafe deferred DLL name '{dll}'"));
            }
            files_ps.push(ps_single_quote_str(dll)?);
        }
        let mut dirs_ps = Vec::new();
        if payload.has_assets {
            dirs_ps.push("'assets'");
        }
        if payload.has_tools {
            dirs_ps.push("'tools'");
        }
        if payload.has_scripts {
            dirs_ps.push("'scripts'");
        }
        ps.push_str(&format!(
            "Install-DeferredPayloadBundle -StagedDir {stage_q} -InstallDir {dest_q} -PayloadFiles @({}) -PayloadDirs @({})\n",
            files_ps.join(", "),
            dirs_ps.join(", ")
        ));
    }

    for item in deferred {
        let src_q = ps_single_quote(&item.staged_path)?;
        let dst_q = ps_single_quote(&item.dest_path)?;
        let preserve = if item.preserve_if_exists {
            "$true"
        } else {
            "$false"
        };
        ps.push_str(&format!(
            "Install-DeferredFile -Src {src_q} -Dest {dst_q} -PreserveIfExists {preserve}\n"
        ));
    }

    let cfg_q = ps_single_quote(configure_script)?;
    let mut cfg_args = String::new();
    if let Some(ctx) = target_user {
        let inst_q = ps_single_quote(&ctx.expanded_install_dir)?;
        let prof_q = ps_single_quote(&ctx.user_profile)?;
        cfg_args.push_str(&format!(
            " -InstallDir {inst_q} -TargetUserProfile {prof_q}"
        ));
        if let Some(ref sid) = ctx.user_sid {
            if !is_valid_windows_sid(sid) {
                return Err(format!("Invalid target user Windows SID '{sid}'"));
            }
            cfg_args.push_str(&format!(" -TargetUserSid '{sid}'"));
        }
    }
    ps.push_str(&format!(
        "\nAssert-NotReparsePoint {cfg_q}\n\
         & {cfg_q}{cfg_args}\n\
         if ((Test-Path variable:LASTEXITCODE) -and $null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n"
    ));
    Ok(ps)
}

/// Resolves the Windows UAC elevation script path: writes `stage_root/run-windows-elevated-install.ps1`
/// when a payload bundle or generated file was deferred due to `PermissionDenied` or when target-user
/// context is bound, otherwise preserves direct `configure-windows-host.ps1` targeting.
pub fn prepare_windows_elevation_target(
    stage_root: &Path,
    install_dir: &str,
    home: &Path,
    deferred_payload: Option<&DeferredWindowsPayload>,
    deferred_files: &[DeferredGeneratedFile],
    target_user: Option<&WindowsTargetUserContext>,
) -> Result<Option<PathBuf>, String> {
    let wrapper_path = stage_root.join("run-windows-elevated-install.ps1");
    let staged_configure = stage_root.join("configure-windows-host.ps1");
    if deferred_payload.is_some() || !deferred_files.is_empty() || target_user.is_some() {
        let body = render_windows_elevated_install_script(
            deferred_payload,
            deferred_files,
            &staged_configure,
            target_user,
        )?;
        write_atomic(&wrapper_path, body.as_bytes(), false).map_err(|e| e.to_string())?;
        return Ok(Some(wrapper_path));
    }
    if fs::symlink_metadata(&wrapper_path).is_ok() {
        let _ = fs::remove_file(&wrapper_path);
    }
    let install_ps_script = expand_target_hint(install_dir, home)
        .ok()
        .map(|d| d.join("configure-windows-host.ps1"))
        .filter(|p| p.is_file());
    let ps_script = install_ps_script.unwrap_or(staged_configure);
    Ok(ps_script.is_file().then_some(ps_script))
}

/// Writes `stage_root/run-elevated-in-terminal.ps1` launching `ps_script` with `-Verb RunAs -Wait -PassThru`
/// and keeping the terminal window open with `Read-Host 'Press Enter to close'`.
pub fn write_windows_terminal_launcher(
    stage_root: &Path,
    ps_script: &Path,
) -> Result<PathBuf, String> {
    let ps_bin = crate::platform::command_exists("pwsh")
        .or_else(|| crate::platform::command_exists("powershell"))
        .unwrap_or_else(|| "powershell.exe".to_string());
    let launcher_path = stage_root.join("run-elevated-in-terminal.ps1");
    let body = render_windows_local_terminal_launcher(&ps_bin, ps_script)?;
    write_atomic(&launcher_path, body.as_bytes(), false).map_err(|e| e.to_string())?;
    Ok(launcher_path)
}

/// Installs a generated host configuration file to its expanded `target_hint` when user-writable
/// (including Windows `configure-windows-host.ps1` into `<install_dir>`), returning
/// `Ok(Some(DeferredGeneratedFile))` if a Windows/root-targeted write fails with `PermissionDenied`.
pub fn install_local_generated_file_or_defer(
    file: &crate::config_gen::GeneratedFile,
    staged_path: &Path,
    home: &Path,
    allow_windows_script_direct: bool,
    emit: &ProgressEmitter,
) -> Result<Option<DeferredGeneratedFile>, String> {
    if file.requires_root
        && !(allow_windows_script_direct && file.rel_path == "configure-windows-host.ps1")
    {
        return Ok(None);
    }
    let dest = expand_target_hint(&file.target_hint, home)?;
    if let Some(parent) = dest.parent() {
        assert_not_reparse_point(parent)?;
    }
    assert_not_reparse_point(&dest)?;
    if file.preserve_if_exists && fs::symlink_metadata(&dest).is_ok() {
        emit.emit(
            "install-host",
            "info",
            format!("Preserved existing user config {}", dest.display()),
        );
        return Ok(None);
    }
    let allow_defer =
        current_os() == "windows" || allow_windows_script_direct || file.requires_root;
    let is_sunshine_conf = dest.file_name().and_then(|n| n.to_str()) == Some("sunshine.conf");
    // Preserve existing sunshine_state/credentials; if sunshine.conf exists, safely back it up.
    if is_sunshine_conf && dest.exists() {
        assert_not_reparse_point(&dest)?;
        let ts = now_unix();
        let copy_backup = || -> Result<(), String> {
            let mut src = fs::File::open(&dest).map_err(|e| {
                if allow_defer && e.kind() == std::io::ErrorKind::PermissionDenied {
                    format!("PERMISSION_DENIED: {e}")
                } else {
                    format!("open {}: {e}", dest.display())
                }
            })?;
            let mut last_exists_err = None;
            for suffix in 0..=16u32 {
                let bak = if suffix == 0 {
                    dest.with_extension(format!("conf.bak.{ts}"))
                } else {
                    dest.with_extension(format!("conf.bak.{ts}.{suffix}"))
                };
                assert_not_reparse_point(&bak)?;
                let mut opts = fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                match opts.open(&bak) {
                    Ok(mut out) => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            out.set_permissions(fs::Permissions::from_mode(0o600))
                                .map_err(|e| format!("chmod {}: {e}", bak.display()))?;
                        }
                        std::io::copy(&mut src, &mut out)
                            .and_then(|_| out.sync_all())
                            .map_err(|e| format!("backup sunshine.conf: {e}"))?;
                        return Ok(());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        last_exists_err = Some(e);
                        continue;
                    }
                    Err(e) if allow_defer && e.kind() == std::io::ErrorKind::PermissionDenied => {
                        return Err(format!("PERMISSION_DENIED: {e}"));
                    }
                    Err(e) => return Err(format!("backup sunshine.conf: {e}")),
                }
            }
            Err(format!(
                "backup sunshine.conf: {}",
                last_exists_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "backup slots exhausted".to_string())
            ))
        };
        match copy_backup() {
            Ok(()) => {}
            Err(msg)
                if allow_defer
                    && (msg.starts_with("PERMISSION_DENIED:")
                        || msg.contains("Permission denied")) =>
            {
                emit.emit(
                    "install-host",
                    "warn",
                    format!(
                        "Deferring write of {} until UAC elevation: {msg}",
                        dest.display()
                    ),
                );
                return Ok(Some(DeferredGeneratedFile {
                    staged_path: staged_path.to_path_buf(),
                    dest_path: dest,
                    preserve_if_exists: file.preserve_if_exists,
                }));
            }
            Err(msg) => return Err(msg),
        }
    }
    if is_sunshine_conf
        && file
            .content
            .lines()
            .any(|l| l.trim() == "require_cnsa2 = enabled")
    {
        if let Some(conf_dir) = dest.parent() {
            if let Err(e) = rotate_legacy_local_sunshine_certs(conf_dir, emit) {
                if allow_defer && e.contains("Permission denied") {
                    emit.emit(
                        "install-host",
                        "warn",
                        format!("Deferring legacy cert rotation until UAC elevation: {e}"),
                    );
                } else {
                    return Err(e);
                }
            }
        }
    }
    let exec = file.mode == "0755";
    match write_atomic(&dest, file.content.as_bytes(), exec) {
        Ok(()) => {
            emit.emit("install-host", "info", format!("Wrote {}", dest.display()));
            Ok(None)
        }
        Err(crate::archive::ArchiveError::Io(ref io_err))
            if allow_defer && io_err.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            emit.emit(
                "install-host",
                "warn",
                format!(
                    "Deferring write of {} until UAC elevation: {io_err}",
                    dest.display()
                ),
            );
            Ok(Some(DeferredGeneratedFile {
                staged_path: staged_path.to_path_buf(),
                dest_path: dest,
                preserve_if_exists: file.preserve_if_exists,
            }))
        }
        Err(e) => Err(e.to_string()),
    }
}

/// Installs a generated host configuration file to its expanded `target_hint` when user-writable
/// (including Windows `configure-windows-host.ps1` into `<install_dir>`), checking ancestor reparse
/// points and returning `Err` if the write required elevation (`PermissionDenied`).
pub fn install_local_generated_file(
    file: &crate::config_gen::GeneratedFile,
    home: &Path,
    allow_windows_script_direct: bool,
    emit: &ProgressEmitter,
) -> Result<(), String> {
    if let Some(deferred) = install_local_generated_file_or_defer(
        file,
        Path::new(&file.rel_path),
        home,
        allow_windows_script_direct,
        emit,
    )? {
        return Err(format!(
            "Writing {} requires elevation (PermissionDenied)",
            deferred.dest_path.display()
        ));
    }
    Ok(())
}

fn build_host_manifest_entry(
    profile: HostProfileKind,
    firewall_backend: crate::config_gen::FirewallBackend,
    bundle: &GeneratedBundle,
    stage_root: &Path,
    home: &Path,
) -> Result<HostManifestEntry, String> {
    let install_dir = if profile == HostProfileKind::WindowsHost {
        expand_target_hint(&bundle.install_dir, home)?
            .display()
            .to_string()
    } else {
        bundle.install_dir.clone()
    };
    let mut systemd_units = Vec::new();
    let mut paths = vec![stage_root.display().to_string(), install_dir.clone()];
    for file in bundle.files.values() {
        if let Some(unit) = file.target_hint.strip_prefix("~/.config/systemd/user/") {
            if unit.ends_with(".service") {
                systemd_units.push(unit.to_string());
                if unit.ends_with("-display.service")
                    || unit.ends_with("-wayland.service")
                    || unit.ends_with("-sunshine.service")
                {
                    paths.push(
                        home.join(".config/systemd/user")
                            .join(format!("{unit}.d"))
                            .display()
                            .to_string(),
                    );
                }
            }
        }
        if file.target_hint.starts_with("~/") || file.target_hint.starts_with('%') {
            if let Ok(expanded) = expand_target_hint(&file.target_hint, home) {
                paths.push(expanded.display().to_string());
            }
        } else if file.target_hint.starts_with('/') {
            paths.push(file.target_hint.clone());
        }
    }
    let config_paths = if profile == HostProfileKind::WindowsHost {
        let win_dir = PathBuf::from(&install_dir);
        vec![win_dir.join("config").display().to_string()]
    } else {
        vec![
            home.join(".config")
                .join(format!("{}-sunshine", bundle.instance_name))
                .display()
                .to_string(),
            home.join(".config")
                .join(format!("{}-desktop", bundle.instance_name))
                .display()
                .to_string(),
            home.join(".local/share")
                .join(format!("{}-sunshine", bundle.instance_name))
                .display()
                .to_string(),
            home.join(".local/share")
                .join(format!("{}-desktop", bundle.instance_name))
                .display()
                .to_string(),
            home.join(".local/state")
                .join(format!("{}-sunshine", bundle.instance_name))
                .display()
                .to_string(),
            home.join(".local/state")
                .join(format!("{}-audio", bundle.instance_name))
                .display()
                .to_string(),
            home.join(".cache")
                .join(format!("{}-sunshine", bundle.instance_name))
                .display()
                .to_string(),
            home.join(".cache")
                .join(format!("{}-desktop", bundle.instance_name))
                .display()
                .to_string(),
        ]
    };
    Ok(HostManifestEntry {
        instance_name: bundle.instance_name.clone(),
        install_dir,
        systemd_units,
        firewall_backend: Some(firewall_backend),
        paths,
        config_paths,
    })
}

/// Generates and applies local host configs/units safely, attempting zero-copy-paste elevation when enabled.
pub async fn install_host_local(
    req: &LocalHostInstallRequest,
    emit: &ProgressEmitter,
) -> Result<ActionResult, String> {
    install_host_local_with_auth(req, None, emit).await
}

/// Generates and applies local host configs/units safely, optionally consuming an ephemeral `sudo -S` secret.
pub async fn install_host_local_with_auth(
    req: &LocalHostInstallRequest,
    sudo_pw: Option<SudoSecret>,
    emit: &ProgressEmitter,
) -> Result<ActionResult, String> {
    if req.from_source && req.config.profile == HostProfileKind::WindowsHost {
        return Err(
            "Windows host --from-source build is cross-compiled inside Docker via tools/builder-sunshine-windows/remote-build-windows.sh; pass the built Windows Sunshine archive via --archive + --sha256."
                .into(),
        );
    }
    if req.from_source && req.archive_path.is_some() {
        return Err("Specify either --from-source or --archive, not both".into());
    }
    let host_os = current_os();
    if !req.dry_run {
        match req.config.profile {
            HostProfileKind::LinuxVirtualWayland
            | HostProfileKind::LinuxVirtualX11
            | HostProfileKind::LinuxPhysicalX11
            | HostProfileKind::LinuxPhysicalGnome
                if host_os != "linux" =>
            {
                return Err(format!(
                    "Cannot install Linux host profile '{}' locally on '{host_os}'; use `deploy-ssh` for remote Linux deployment or `gen-config` for offline generation.",
                    req.config.profile.as_str()
                ));
            }
            HostProfileKind::WindowsHost if host_os != "windows" => {
                return Err(format!(
                    "Cannot install Windows host profile locally on '{host_os}'; run `gen-config --profile windows-host` or execute configure-windows-host.ps1 on the Windows host."
                ));
            }
            _ => {}
        }
    }

    let mut cfg = req.config.clone();
    if cfg.profile != HostProfileKind::WindowsHost
        && cfg.firewall_backend == crate::config_gen::FirewallBackend::Auto
    {
        if crate::platform::command_exists("ufw").is_some() {
            cfg.firewall_backend = crate::config_gen::FirewallBackend::Ufw;
        } else if crate::platform::command_exists("firewall-cmd").is_some() {
            cfg.firewall_backend = crate::config_gen::FirewallBackend::Firewalld;
        } else if crate::platform::command_exists("nft").is_some() {
            cfg.firewall_backend = crate::config_gen::FirewallBackend::Nftables;
        }
    }
    let bundle = generate_host_bundle(&cfg)?;
    let installs_linux_payload = cfg.profile != HostProfileKind::WindowsHost
        && (req.from_source || req.archive_path.is_some());
    let marker = Path::new(&bundle.install_dir).join(crate::fleet::ATTESTED_ONLY_MARKER);
    if installs_linux_payload && fs::symlink_metadata(marker).is_ok() {
        return Err(ATTESTED_ONLY_REFUSAL.into());
    }
    let home = user_home()?;
    let stage_root = home
        .join(".local/share/sds-installer-stage")
        .join(&bundle.instance_name);
    let mut elevated = Vec::new();
    let mut planned = Vec::new();
    let mut missing_packages_detected = Vec::new();

    if cfg.profile != HostProfileKind::WindowsHost {
        if host_os == "linux" {
            let deps = crate::host_deps::detect_local_linux_deps_with_dual(
                cfg.profile,
                cfg.firewall_backend,
                cfg.enable_dual_display,
            );
            for p in deps.missing_host_packages {
                if !missing_packages_detected.contains(&p) {
                    missing_packages_detected.push(p);
                }
            }
            if req.include_storage_tools {
                for p in deps.missing_storage_packages {
                    if !missing_packages_detected.contains(&p) {
                        missing_packages_detected.push(p);
                    }
                }
            }
            if !missing_packages_detected.is_empty() {
                if req.auto_deps {
                    let pkg_cmds = render_package_install_commands(
                        deps.distro_family,
                        &missing_packages_detected,
                    )?;
                    planned.push(format!(
                        "auto-install missing {} packages: {}",
                        deps.distro_family.as_str(),
                        missing_packages_detected.join(", ")
                    ));
                    elevated.extend(pkg_cmds);
                } else {
                    planned.push(format!(
                        "missing {} packages (pass --auto-deps to install): {}",
                        deps.distro_family.as_str(),
                        missing_packages_detected.join(", ")
                    ));
                }
            } else {
                planned.push("all required Linux host packages already installed".into());
            }
        } else if req.dry_run && req.auto_deps {
            planned.push(format!(
                "auto-detect & install only missing Linux host packages{}",
                if req.include_storage_tools {
                    " (+ smartmontools/nvme-cli)"
                } else {
                    ""
                }
            ));
        }
    } else if req.auto_deps {
        let dep_res = install_missing_dependencies(
            &DependencyInstallRequest {
                role: DependencyRole::HostWindows,
                ssh_target: None,
                require_pq_ssh: true,
                strict_ssh_host_key: false,
                include_optional: false,
                execute_sudo: !req.dry_run,
                dry_run: req.dry_run,
            },
            emit,
        )
        .await?;
        planned.extend(dep_res.commands_executed_or_planned);
        elevated.extend(dep_res.elevated_commands);
        if !req.dry_run && !dep_res.ok {
            return Err(dep_res.summary);
        }
    }

    for file in bundle.files.values() {
        planned.push(format!("write {} (mode {})", file.target_hint, file.mode));
        if file.requires_root {
            let staged_src = stage_root.join(&file.rel_path);
            if file.target_hint.starts_with('/') {
                elevated.push(format!(
                    "sudo install -D -m {} {} {}",
                    file.mode,
                    shell_single_quote(&staged_src.display().to_string()),
                    shell_single_quote(&file.target_hint)
                ));
            }
        }
    }
    if bundle.files.contains_key("60-sds-uinput.rules") {
        elevated
            .push("sudo udevadm control --reload-rules && sudo udevadm trigger /dev/uinput".into());
    }
    if cfg.profile != HostProfileKind::WindowsHost {
        elevated.push("sudo loginctl enable-linger \"$USER\"".into());
        if req.from_source && req.auto_deps {
            let can_sudo = host_os != "linux"
                || run_cmd_timeout("sudo", &["-n", "true"], Duration::from_secs(2))
                    .is_some_and(|o| o.0);
            let build_deps = install_missing_dependencies(
                &DependencyInstallRequest {
                    role: DependencyRole::HostBuild,
                    ssh_target: None,
                    require_pq_ssh: true,
                    strict_ssh_host_key: false,
                    include_optional: false,
                    execute_sudo: !req.dry_run && can_sudo,
                    dry_run: req.dry_run,
                },
                emit,
            )
            .await?;
            planned.extend(build_deps.commands_executed_or_planned);
            for cmd in build_deps.elevated_commands {
                if !elevated.contains(&cmd) {
                    elevated.push(cmd);
                }
            }
            if !req.dry_run && !build_deps.ok {
                return Err(build_deps.summary);
            }
        }
    }

    let mut source_build_info: Option<(PathBuf, PathBuf, PathBuf, String, String)> = None;
    if req.from_source {
        let root = detect_repo_root(req.repo_root.as_deref().map(Path::new))
            .ok_or_else(|| "Repo root not found for --from-source host build".to_string())?;
        let builder = root.join("tools/builder-sunshine-linux.sh");
        let sunshine_src = root.join("sunshine");
        if !builder.is_file() || !sunshine_src.join("CMakeLists.txt").is_file() {
            return Err(format!(
                "Expected tools/builder-sunshine-linux.sh and sunshine/CMakeLists.txt under {}",
                root.display()
            ));
        }
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get().clamp(1, 4))
            .unwrap_or(2)
            .to_string();
        let container_name = format!("sds-build-sunshine-{}", std::process::id());
        planned.push(format!(
            "NAME={container_name} bash {} {} {cpus} && wait for container exit 0",
            builder.display(),
            sunshine_src.display()
        ));
        planned.push(format!(
            "install built sunshine + assets into {}",
            bundle.install_dir
        ));
        if req.dry_run {
            let source_payload = stage_root.join("source-payload");
            let payload_cmds = build_linux_host_payload_install_cmds(
                &bundle.install_dir,
                &source_payload.join("sunshine"),
                Some(&source_payload.join("assets")),
            );
            elevated.extend(payload_cmds);
        }
        source_build_info = Some((root, builder, sunshine_src, cpus, container_name));
    }

    if let Some(ref archive) = req.archive_path {
        let expected = req.archive_sha256.as_deref().ok_or_else(|| {
            "archive_sha256 is required when archive_path is specified".to_string()
        })?;
        validate_sha256_hex(expected).map_err(|e| e.to_string())?;
        planned.push(format!("verify host archive {archive} against {expected}"));
        if req.config.profile == HostProfileKind::WindowsHost {
            let expanded_install = expand_target_hint(&bundle.install_dir, &home)?;
            planned.push(format!(
                "install verified payload into {}",
                expanded_install.display()
            ));
        } else {
            let staged_payload = stage_root.join("payload");
            planned.push(format!(
                "install verified payload into {}",
                bundle.install_dir
            ));
            if req.dry_run {
                elevated.extend(build_linux_host_payload_install_cmds(
                    &bundle.install_dir,
                    &staged_payload.join("sunshine"),
                    Some(&staged_payload.join("assets")),
                ));
            }
        }
    }
    elevated.extend(bundle.firewall.setup_streaming.clone());
    if installs_linux_payload {
        elevated.insert(0, refuse_attested_only_host_cmd(&bundle.install_dir));
    }

    if req.config.profile.is_virtual_linux()
        && req.config.desktop_privileges == DesktopPrivilegeMode::AllowSudo
    {
        planned.push(format!(
            "remove stale drop-ins ~/.config/systemd/user/{}-{{display,wayland}}.service.d/50-no-new-privileges.conf (if present)",
            bundle.instance_name
        ));
    }
    let stale_sunshine_planned = stale_sunshine_display_dropins(&bundle);
    if !stale_sunshine_planned.is_empty() {
        planned.push(format!(
            "remove obsolete Sunshine drop-ins ~/.config/systemd/user/{}-sunshine.service.d/{{{}}} (if present)",
            bundle.instance_name,
            stale_sunshine_planned.join(",")
        ));
    }

    if req.dry_run {
        emit.finish(
            "install-host",
            true,
            format!(
                "Dry-run host configuration verified ({} files, {} firewall rules, {} missing pkgs)",
                bundle.files.len(),
                bundle.firewall.setup_streaming.len(),
                missing_packages_detected.len()
            ),
        );
        return Ok(ActionResult {
            ok: true,
            dry_run: true,
            summary: format!(
                "Dry-run validated host profile '{}'",
                req.config.profile.as_str()
            ),
            installed_path: Some(stage_root.display().to_string()),
            commands_executed_or_planned: planned,
            elevated_commands: elevated,
            logs: emit.snapshot_logs(),
            missing_packages_detected,
            ..Default::default()
        });
    }

    set_dir_private(&stage_root)?;
    let inbox = home.join("Downloads").join("Moonlight");
    let outbox = inbox.join("Outbox");
    set_dir_private(&inbox)?;
    set_dir_private(&outbox)?;
    if req.config.profile.is_virtual_linux() {
        let desktop_dir = home
            .join(".local/share")
            .join(format!("{}-desktop", bundle.instance_name))
            .join("Desktop");
        set_dir_private(&desktop_dir)?;
    }

    if let Some((root, builder, sunshine_src, cpus, container_name)) = source_build_info {
        emit.emit(
            "install-host",
            "info",
            format!(
                "Building Sunshine host in Docker via {} (container {container_name})...",
                builder.display()
            ),
        );
        run_streaming_command_env(
            "bash",
            &[
                builder.to_str().ok_or("non-utf8 builder path")?,
                sunshine_src.to_str().ok_or("non-utf8 sunshine path")?,
                &cpus,
            ],
            Some(&root),
            &[("NAME", &container_name)],
            emit,
            "build-sunshine",
        )
        .await?;

        let _ = run_streaming_command(
            "docker",
            &["logs", "-f", &container_name],
            Some(&root),
            emit,
            "build-sunshine",
        )
        .await;

        let wait_res = Command::new("docker")
            .args(["wait", &container_name])
            .stdin(Stdio::null())
            .output()
            .await;
        let _ = Command::new("docker")
            .args(["rm", "-f", &container_name])
            .stdin(Stdio::null())
            .output()
            .await;

        let wait_out = wait_res.map_err(|e| format!("docker wait failed: {e}"))?;
        let exit_str = String::from_utf8_lossy(&wait_out.stdout).trim().to_string();
        if !wait_out.status.success() || exit_str != "0" {
            return Err(format!(
                "Docker Sunshine build container {container_name} failed (exit='{exit_str}'): {}",
                String::from_utf8_lossy(&wait_out.stderr).trim()
            ));
        }

        let source_payload_dir = stage_root.join("source-payload");
        let (built_bin, built_assets) =
            stage_linux_source_build_payload(&sunshine_src, &source_payload_dir)?;
        let payload_cmds = build_linux_host_payload_install_cmds(
            &bundle.install_dir,
            &built_bin,
            built_assets.as_deref(),
        );
        let fw_pos = elevated
            .len()
            .saturating_sub(bundle.firewall.setup_streaming.len());
        elevated.splice(fw_pos..fw_pos, payload_cmds);
    }

    let mut deferred_windows_payload: Option<DeferredWindowsPayload> = None;
    if let Some(ref archive) = req.archive_path {
        let expected = req.archive_sha256.as_deref().unwrap_or("");
        let ap = Path::new(archive);
        let pqc_input = PqcReleaseVerificationInput {
            manifest_path: req.pqc_manifest_path.as_deref().map(Path::new),
            sig_bundle_path: req.pqc_sig_bundle_path.as_deref().map(Path::new),
            trust_policy_path: req.pqc_trust_policy_path.as_deref().map(Path::new),
            require_signed: req.require_pqc_manifest,
        };
        verify_archive_with_signed_manifest(ap, expected, MAX_ARCHIVE_BYTES, &pqc_input)
            .map_err(|e| e.to_string())?;
        let bin_stage = stage_root.join("payload");
        extract_any_client_archive(ap, &bin_stage, false)?;

        let (exe_name, expected_fmt) = if req.config.profile == HostProfileKind::WindowsHost {
            ("sunshine.exe", BinaryFormat::Pe)
        } else {
            ("sunshine", BinaryFormat::Elf)
        };
        let located = locate_host_payload_paths(&bin_stage, exe_name, &expected_fmt)?;
        emit.emit(
            "install-host",
            "info",
            format!(
                "Verified {:?} host payload binary at {}",
                expected_fmt,
                located.bin_path.display()
            ),
        );
        if req.config.profile == HostProfileKind::WindowsHost {
            let expanded_install = expand_target_hint(&bundle.install_dir, &home)?;
            deferred_windows_payload = install_windows_host_payload_bundle_or_defer(
                &located,
                &expanded_install,
                &stage_root,
                emit,
            )?;
        } else {
            let payload_cmds = build_linux_host_payload_install_cmds(
                &bundle.install_dir,
                &located.bin_path,
                located.assets_dir.as_deref(),
            );
            let fw_pos = elevated
                .len()
                .saturating_sub(bundle.firewall.setup_streaming.len());
            elevated.splice(fw_pos..fw_pos, payload_cmds);
        }
    }

    let mut deferred_windows_files = Vec::new();
    for file in bundle.files.values() {
        let staged_path = stage_root.join(&file.rel_path);
        let exec = file.mode == "0755";
        write_atomic(&staged_path, file.content.as_bytes(), exec).map_err(|e| e.to_string())?;

        if let Some(deferred) = install_local_generated_file_or_defer(
            file,
            &staged_path,
            &home,
            req.config.profile == HostProfileKind::WindowsHost,
            emit,
        )? {
            deferred_windows_files.push(deferred);
        }
    }

    if req.config.profile.is_virtual_linux()
        && req.config.desktop_privileges == DesktopPrivilegeMode::AllowSudo
    {
        remove_stale_nnp_dropin(&home, &bundle.instance_name, emit)?;
    }
    remove_stale_sunshine_dropins(&home, &bundle, emit)?;

    // Write 1-click root apply script + Terminal launcher cleanly into private staging dir
    let mut elevation_script_path = None;
    let mut terminal_launcher_path = None;
    let mut outcome = ElevationOutcome {
        applied: false,
        needs_sudo_prompt: false,
        auth_error: None,
    };

    if !elevated.is_empty()
        || !deferred_windows_files.is_empty()
        || deferred_windows_payload.is_some()
    {
        if host_os == "windows" {
            let expanded_install = expand_target_hint(&bundle.install_dir, &home)?;
            let target_user = WindowsTargetUserContext {
                expanded_install_dir: expanded_install,
                user_profile: home.clone(),
                user_sid: current_windows_user_sid(),
            };
            if let Some(ps_script) = prepare_windows_elevation_target(
                &stage_root,
                &bundle.install_dir,
                &home,
                deferred_windows_payload.as_ref(),
                &deferred_windows_files,
                Some(&target_user),
            )? {
                let launcher = write_windows_terminal_launcher(&stage_root, &ps_script)?;
                elevation_script_path = Some(ps_script.display().to_string());
                terminal_launcher_path = Some(launcher.display().to_string());
                if req.execute_sudo {
                    outcome = execute_windows_uac_script(&ps_script, emit);
                }
            }
        } else if host_os == "linux" {
            let root_script = stage_root.join("apply-root.sh");
            let current_user = env::var("USER").ok();
            let root_body =
                render_root_apply_script(current_user.as_deref(), home.to_str(), &elevated);
            write_atomic(&root_script, root_body.as_bytes(), true).map_err(|e| e.to_string())?;
            elevation_script_path = Some(root_script.display().to_string());

            let launcher = stage_root.join(terminal_launcher_filename("run-root-in-terminal"));
            let launcher_body = render_local_terminal_launcher(&root_script);
            write_atomic(&launcher, launcher_body.as_bytes(), true).map_err(|e| e.to_string())?;
            terminal_launcher_path = Some(launcher.display().to_string());

            if req.execute_sudo {
                outcome = execute_local_linux_root_script(&root_script, sudo_pw, emit);
            }
        }
    } else {
        outcome.applied = true;
    }

    if current_os() == "linux" {
        let _ = run_cmd_timeout(
            "systemctl",
            &["--user", "daemon-reload"],
            Duration::from_secs(5),
        );
    }

    if let Ok(manifest_entry) = build_host_manifest_entry(
        cfg.profile,
        cfg.firewall_backend,
        &bundle,
        &stage_root,
        &home,
    ) {
        let _ = record_host_install(&home, current_os(), manifest_entry);
    }

    let summary = if outcome.applied {
        format!(
            "Host profile '{}' installed and elevated setup applied cleanly",
            req.config.profile.as_str()
        )
    } else if let Some(ref err) = outcome.auth_error {
        format!(
            "User configs staged for '{}', but elevated setup failed: {err}",
            req.config.profile.as_str()
        )
    } else if outcome.needs_sudo_prompt {
        format!(
            "User configs written; awaiting sudo authorization for {}",
            bundle.instance_name
        )
    } else {
        format!(
            "Host profile '{}' prepared; click Run with sudo / Terminal to apply root setup",
            req.config.profile.as_str()
        )
    };
    let step_ok = outcome.applied || (!req.execute_sudo && outcome.auth_error.is_none());
    emit.finish("install-host", step_ok, &summary);
    Ok(ActionResult {
        ok: true,
        dry_run: false,
        summary,
        installed_path: Some(stage_root.display().to_string()),
        commands_executed_or_planned: planned,
        elevated_commands: elevated,
        logs: emit.snapshot_logs(),
        missing_packages_detected,
        elevated_applied: outcome.applied,
        needs_sudo_prompt: outcome.needs_sudo_prompt,
        auth_error: outcome.auth_error,
        sudo_target_label: outcome.needs_sudo_prompt.then(|| "localhost".to_string()),
        elevation_script_path,
        terminal_launcher_path,
        ..Default::default()
    })
}

/// Executes the already-staged local root script (`apply-root.sh` / `configure-windows-host.ps1`)
/// with an ephemeral `sudo -S` password or native UAC/pkexec prompt, without re-building or overwriting configs.
pub async fn apply_staged_elevated_local(
    instance_name: &str,
    profile: HostProfileKind,
    sudo_pw: Option<SudoSecret>,
    emit: &ProgressEmitter,
) -> Result<ActionResult, String> {
    let instance = validate_instance_name(instance_name).map_err(|e| e.to_string())?;
    let home = user_home()?;
    let stage_root = home
        .join(".local/share/sds-installer-stage")
        .join(&instance);
    assert_not_reparse_point(&stage_root)?;

    if profile == HostProfileKind::WindowsHost {
        let wrapper_script = stage_root.join("run-windows-elevated-install.ps1");
        let ps_script = if fs::symlink_metadata(&wrapper_script).is_ok() {
            wrapper_script
        } else {
            stage_root.join("configure-windows-host.ps1")
        };
        assert_not_reparse_point(&ps_script)?;
        if !ps_script.is_file() {
            return Err(format!("Staged script missing: {}", ps_script.display()));
        }
        let launcher = write_windows_terminal_launcher(&stage_root, &ps_script)?;
        let outcome = execute_windows_uac_script(&ps_script, emit);
        let summary = if outcome.applied {
            "Elevated Windows host configuration applied cleanly".to_string()
        } else if let Some(ref err) = outcome.auth_error {
            format!("Windows UAC elevation did not complete: {err}")
        } else {
            "Windows UAC elevation did not complete".to_string()
        };
        emit.finish("sudo-local", outcome.applied, &summary);
        return Ok(ActionResult {
            ok: true,
            summary,
            installed_path: Some(stage_root.display().to_string()),
            logs: emit.snapshot_logs(),
            elevated_applied: outcome.applied,
            needs_sudo_prompt: outcome.needs_sudo_prompt,
            auth_error: outcome.auth_error,
            sudo_target_label: outcome.needs_sudo_prompt.then(|| "localhost".to_string()),
            elevation_script_path: Some(ps_script.display().to_string()),
            terminal_launcher_path: Some(launcher.display().to_string()),
            ..Default::default()
        });
    }

    let root_script = stage_root.join("apply-root.sh");
    assert_not_reparse_point(&root_script)?;
    if !root_script.is_file() {
        return Err(format!(
            "Staged root script missing at {}; run Apply/Deploy first.",
            root_script.display()
        ));
    }
    let launcher = stage_root.join(terminal_launcher_filename("run-root-in-terminal"));
    let outcome = execute_local_linux_root_script(&root_script, sudo_pw, emit);
    if outcome.applied && current_os() == "linux" {
        let _ = run_cmd_timeout(
            "systemctl",
            &["--user", "daemon-reload"],
            Duration::from_secs(5),
        );
    }
    let summary = if outcome.applied {
        format!("Applied staged root setup for '{instance}' cleanly")
    } else {
        "Local sudo authorization required or failed".to_string()
    };
    emit.finish("sudo-local", outcome.applied, &summary);
    Ok(ActionResult {
        ok: true,
        summary,
        installed_path: Some(stage_root.display().to_string()),
        logs: emit.snapshot_logs(),
        elevated_applied: outcome.applied,
        needs_sudo_prompt: outcome.needs_sudo_prompt,
        auth_error: outcome.auth_error,
        sudo_target_label: outcome.needs_sudo_prompt.then(|| "localhost".to_string()),
        elevation_script_path: Some(root_script.display().to_string()),
        terminal_launcher_path: launcher.is_file().then(|| launcher.display().to_string()),
        ..Default::default()
    })
}

pub(crate) fn ssh_base_args(require_pq_ssh: bool, strict_host_key: bool) -> Vec<String> {
    ssh_base_args_for_forwarding(require_pq_ssh, strict_host_key, false)
}

fn ssh_base_args_for_forwarding(
    require_pq_ssh: bool,
    strict_host_key: bool,
    allow_explicit_forwarding: bool,
) -> Vec<String> {
    let mut args = vec![
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "ConnectTimeout=10".to_string(),
        "-o".to_string(),
        "ForwardAgent=no".to_string(),
        "-o".to_string(),
        format!(
            "ClearAllForwardings={}",
            if allow_explicit_forwarding {
                "no"
            } else {
                "yes"
            }
        ),
        "-o".to_string(),
        "PermitLocalCommand=no".to_string(),
        "-o".to_string(),
        format!(
            "StrictHostKeyChecking={}",
            if strict_host_key { "yes" } else { "accept-new" }
        ),
    ];
    if require_pq_ssh {
        args.push("-o".into());
        args.push(format!("KexAlgorithms={PQ_SSH_KEX_ALGS}"));
    }
    args
}

/// Builds the remote `&&`-chained command to install user-owned configs and reload `systemd --user`,
/// wrapping `(systemctl --user daemon-reload || true)` so prior `install -D` failures are never swallowed.
fn build_remote_user_unit_install_cmd(
    bundle: &GeneratedBundle,
    desktop_privileges: DesktopPrivilegeMode,
) -> String {
    let mut install_user_cmd = vec![
        "umask 077".to_string(),
        format!(
            "stage=\"$HOME/.local/share/sds-installer-stage/{}\"",
            bundle.instance_name
        ),
        format!(
            "mkdir -p \"$HOME/.config/{}-sunshine/config\" \"$HOME/.config/systemd/user\"",
            bundle.instance_name
        ),
    ];
    for file in bundle.files.values() {
        if !file.requires_root && !file.target_hint.starts_with('%') {
            let rel_home = file
                .target_hint
                .strip_prefix("~/")
                .unwrap_or(&file.target_hint);
            if file.preserve_if_exists {
                install_user_cmd.push(format!(
                    "([ -e \"$HOME/{rel_home}\" ] || [ -L \"$HOME/{rel_home}\" ] || install -D -m {} \"$stage/{}\" \"$HOME/{rel_home}\")",
                    file.mode, file.rel_path
                ));
                continue;
            }
            if file.rel_path == "sunshine.conf" {
                install_user_cmd.push(format!(
                    "if [ -f \"$HOME/{rel_home}\" ] && [ ! -L \"$HOME/{rel_home}\" ]; then (umask 077 && cp -p \"$HOME/{rel_home}\" \"$HOME/{rel_home}.bak.$(date +%s)\"); fi"
                ));
            }
            install_user_cmd.push(format!(
                "install -D -m {} \"$stage/{}\" \"$HOME/{}\"",
                file.mode, file.rel_path, rel_home
            ));
        }
    }
    if bundle.profile.is_virtual_linux() && desktop_privileges == DesktopPrivilegeMode::AllowSudo {
        install_user_cmd.push(format!(
            "for sfx in display wayland; do dropin_dir=\"$HOME/.config/systemd/user/{}-$sfx.service.d\"; if [ ! -L \"$dropin_dir\" ]; then rm -f \"$dropin_dir/50-no-new-privileges.conf\"; fi; done",
            bundle.instance_name
        ));
    }
    let stale_sunshine = stale_sunshine_display_dropins(bundle);
    if !stale_sunshine.is_empty() {
        let files_list = stale_sunshine.join(" ");
        install_user_cmd.push(format!(
            "{{ dropin_dir=\"$HOME/.config/systemd/user/{}-sunshine.service.d\"; if [ ! -L \"$dropin_dir\" ]; then for f in {files_list}; do rm -f \"$dropin_dir/$f\"; done; fi; }}",
            bundle.instance_name
        ));
    }
    if bundle.files.get("sunshine.conf").is_some_and(|f| {
        f.content
            .lines()
            .any(|l| l.trim() == "require_cnsa2 = enabled")
    }) {
        install_user_cmd.push(format!(
            "{{ ts=$(date +%s); for pair in \"$HOME/.config/{inst}-sunshine/config/sunshine/credentials/cacert.pem:$HOME/.config/{inst}-sunshine/config/sunshine/credentials/cakey.pem\" \"$HOME/.config/{inst}-sunshine/credentials/cacert.pem:$HOME/.config/{inst}-sunshine/credentials/cakey.pem\"; do crt=${{pair%%:*}}; key=${{pair#*:}}; if [ -f \"$crt\" ] && [ ! -L \"$crt\" ] && command -v openssl >/dev/null 2>&1; then txt=$(openssl x509 -in \"$crt\" -noout -text 2>/dev/null || true); ok=0; if (printf '%s' \"$txt\" | grep -Eq 'ASN1 OID: (secp384r1|secp521r1)' || (printf '%s' \"$txt\" | grep -Eq 'Public Key Algorithm: rsaEncryption' && printf '%s' \"$txt\" | grep -Eq 'Public-Key: \\((307[2-9]|30[89][0-9]|3[1-9][0-9]{{2}}|[4-9][0-9]{{3}}|[1-9][0-9]{{4,}}) bit\\)') || printf '%s' \"$txt\" | grep -Eq 'Public Key Algorithm: (ML-DSA-65|ML-DSA-87|SLH-DSA-SHA2-256f|SLH-DSA-SHAKE-256f)'); then if printf '%s' \"$txt\" | grep -Eiq 'Signature Algorithm: .*(sha384|sha512|ml-dsa|slh-dsa)' && ! printf '%s' \"$txt\" | grep -Eiq 'Signature Algorithm: .*(md5|sha1|sha224|sha256)'; then ok=1; fi; fi; if [ \"$ok\" -eq 0 ] && [ ! -L \"$crt.legacy.bak.$ts\" ] && [ ! -e \"$crt.legacy.bak.$ts\" ]; then mv \"$crt\" \"$crt.legacy.bak.$ts\"; if [ -f \"$key\" ] && [ ! -L \"$key\" ] && [ ! -L \"$key.legacy.bak.$ts\" ] && [ ! -e \"$key.legacy.bak.$ts\" ]; then (umask 077 && chmod 600 \"$key\" && mv \"$key\" \"$key.legacy.bak.$ts\"); fi; fi; fi; done; }}",
            inst = bundle.instance_name
        ));
    }
    install_user_cmd.push("(systemctl --user daemon-reload || true)".into());
    install_user_cmd.join(" && ")
}

/// Checks whether a PEM-encoded X.509 certificate uses CNSA 2.0 compliant keys and SHA-384+ signatures.
fn is_pem_cert_cnsa2_compliant(pem: &str) -> bool {
    let mut b64 = String::new();
    let mut in_cert = false;
    for line in pem.lines() {
        let t = line.trim();
        if t == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            continue;
        }
        if t == "-----END CERTIFICATE-----" {
            break;
        }
        if in_cert {
            b64.push_str(t);
        }
    }
    if b64.is_empty() {
        return false;
    }
    let Ok(der) = base64::engine::general_purpose::STANDARD.decode(&b64) else {
        return false;
    };
    is_der_cert_cnsa2_compliant(&der)
}

fn read_der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = data.first()?;
    let &len_b = data.get(1)?;
    let (hdr_len, content_len) = if len_b < 0x80 {
        (2usize, len_b as usize)
    } else {
        let num_bytes = (len_b & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || data.len() < 2 + num_bytes {
            return None;
        }
        let mut l = 0usize;
        for &b in &data[2..2 + num_bytes] {
            l = (l << 8) | (b as usize);
        }
        (2 + num_bytes, l)
    };
    let end = hdr_len.checked_add(content_len)?;
    if end > data.len() {
        return None;
    }
    Some((tag, &data[hdr_len..end], &data[end..]))
}

fn is_der_cert_cnsa2_compliant(der: &[u8]) -> bool {
    // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE, signatureAlgorithm SEQUENCE, ... }
    let Some((0x30, cert_inner, rest)) = read_der_tlv(der) else {
        return false;
    };
    if !rest.is_empty() {
        return false;
    }
    let Some((0x30, mut tbs, cert_after_tbs)) = read_der_tlv(cert_inner) else {
        return false;
    };
    let Some((0x30, sig_alg_outer, _)) = read_der_tlv(cert_after_tbs) else {
        return false;
    };
    let Some((0x06, outer_sig_oid, _)) = read_der_tlv(sig_alg_outer) else {
        return false;
    };

    // Explicit allowlist of CNSA 2.0 / SHA-384+ / FIPS 204 / FIPS 205 signature OIDs:
    // sha384WithRSAEncryption (1.2.840.113549.1.1.12), sha512WithRSAEncryption (1.2.840.113549.1.1.13),
    // ecdsa-with-SHA384 (1.2.840.10045.4.3.3), ecdsa-with-SHA512 (1.2.840.10045.4.3.4),
    // ML-DSA-65 (2.16.840.1.101.3.4.3.18), ML-DSA-87 (2.16.840.1.101.3.4.3.19),
    // SLH-DSA-SHA2-256f (2.16.840.1.101.3.4.3.25), SLH-DSA-SHAKE-256f (2.16.840.1.101.3.4.3.31).
    const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
    const OID_ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
    const OID_SLH_DSA_SHA2_256F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x19];
    const OID_SLH_DSA_SHAKE_256F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1F];
    const ALLOWED_SIG_OIDS: &[&[u8]] = &[
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C],
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D],
        &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03],
        &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04],
        OID_ML_DSA_65,
        OID_ML_DSA_87,
        OID_SLH_DSA_SHA2_256F,
        OID_SLH_DSA_SHAKE_256F,
    ];
    if !ALLOWED_SIG_OIDS.contains(&outer_sig_oid) {
        return false;
    }

    // Parse tbsCertificate: optional [0] version, serialNumber (idx 0), signature (idx 1),
    // issuer (idx 2), validity (idx 3), subject (idx 4), subjectPublicKeyInfo (idx 5).
    if let Some((0xA0, _, next)) = read_der_tlv(tbs) {
        tbs = next;
    }
    let Some((_, _, next)) = read_der_tlv(tbs) else {
        return false;
    };
    tbs = next;
    let Some((0x30, tbs_sig_alg, next)) = read_der_tlv(tbs) else {
        return false;
    };
    let Some((0x06, tbs_sig_oid, _)) = read_der_tlv(tbs_sig_alg) else {
        return false;
    };
    if tbs_sig_oid != outer_sig_oid {
        return false;
    }
    tbs = next;
    for _ in 0..3 {
        let Some((_, _, next)) = read_der_tlv(tbs) else {
            return false;
        };
        tbs = next;
    }
    let Some((0x30, spki_inner, _)) = read_der_tlv(tbs) else {
        return false;
    };
    let Some((0x30, alg_inner, spki_after_alg)) = read_der_tlv(spki_inner) else {
        return false;
    };
    let Some((0x06, key_oid, alg_params)) = read_der_tlv(alg_inner) else {
        return false;
    };

    // id-ecPublicKey: 1.2.840.10045.2.1 = 2A 86 48 CE 3D 02 01
    const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    // secp384r1: 1.3.132.0.34 = 2B 81 04 00 22; secp521r1: 1.3.132.0.35 = 2B 81 04 00 23
    const OID_SECP384R1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
    const OID_SECP521R1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];
    // rsaEncryption: 1.2.840.113549.1.1.1 = 2A 86 48 86 F7 0D 01 01 01
    const OID_RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];

    if key_oid == OID_ML_DSA_65
        || key_oid == OID_ML_DSA_87
        || key_oid == OID_SLH_DSA_SHA2_256F
        || key_oid == OID_SLH_DSA_SHAKE_256F
    {
        return true;
    }
    if key_oid == OID_EC_PUBLIC_KEY {
        let Some((0x06, curve_oid, _)) = read_der_tlv(alg_params) else {
            return false;
        };
        return curve_oid == OID_SECP384R1 || curve_oid == OID_SECP521R1;
    }
    if key_oid == OID_RSA_ENCRYPTION {
        let Some((0x03, bit_str, _)) = read_der_tlv(spki_after_alg) else {
            return false;
        };
        if bit_str.is_empty() || bit_str[0] != 0 {
            return false;
        }
        let Some((0x30, rsa_pub, _)) = read_der_tlv(&bit_str[1..]) else {
            return false;
        };
        let Some((0x02, mut modulus, _)) = read_der_tlv(rsa_pub) else {
            return false;
        };
        while modulus.first() == Some(&0) {
            modulus = &modulus[1..];
        }
        if modulus.is_empty() {
            return false;
        }
        let bit_len = (modulus.len() - 1) * 8 + (8 - modulus[0].leading_zeros() as usize);
        return bit_len >= 3072;
    }
    false
}

/// Backs up non-CNSA-2.0 TLS certificate/key pairs in local Sunshine config dirs when upgrading with `require_cnsa2 = enabled`.
fn rotate_legacy_local_sunshine_certs(
    conf_dir: &Path,
    emit: &ProgressEmitter,
) -> Result<(), String> {
    let candidates = [
        (
            conf_dir.join("config/sunshine/credentials/cacert.pem"),
            conf_dir.join("config/sunshine/credentials/cakey.pem"),
        ),
        (
            conf_dir.join("credentials/cacert.pem"),
            conf_dir.join("credentials/cakey.pem"),
        ),
        (conf_dir.join("server.pem"), conf_dir.join("server-key.pem")),
    ];
    let ts = now_unix();
    for (cert_path, key_path) in candidates {
        if fs::symlink_metadata(&cert_path).is_err() {
            continue;
        }
        assert_not_reparse_point(&cert_path)?;
        let raw = fs::read(&cert_path)
            .map_err(|e| format!("read legacy {}: {e}", cert_path.display()))?;
        let compliant = std::str::from_utf8(&raw).is_ok_and(is_pem_cert_cnsa2_compliant);
        if compliant {
            continue;
        }
        let cert_bak = cert_path.with_extension(format!("pem.legacy.bak.{ts}"));
        assert_not_reparse_point(&cert_bak)?;
        fs::rename(&cert_path, &cert_bak)
            .map_err(|e| format!("rotate legacy {}: {e}", cert_path.display()))?;
        if fs::symlink_metadata(&key_path).is_ok() {
            assert_not_reparse_point(&key_path)?;
            let key_bak = key_path.with_extension(format!("pem.legacy.bak.{ts}"));
            assert_not_reparse_point(&key_bak)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("restrict legacy {}: {e}", key_path.display()))?;
            }
            fs::rename(&key_path, &key_bak)
                .map_err(|e| format!("rotate legacy {}: {e}", key_path.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&key_bak, fs::Permissions::from_mode(0o600));
            }
        }
        emit.emit(
            "install-host",
            "warn",
            format!(
                "Backed up legacy non-CNSA-2.0 server certificate {} for ECDSA P-384 rotation",
                cert_path.display()
            ),
        );
    }
    Ok(())
}

/// Deploys generated host configuration and verified binaries to a remote host over PQ SSH,
/// auto-detecting missing packages and using 1-click sudo elevation when enabled.
pub async fn deploy_host_ssh(
    req: &SshDeployRequest,
    emit: &ProgressEmitter,
) -> Result<ActionResult, String> {
    deploy_host_ssh_with_auth(req, None, emit).await
}

/// First command that writes on the remote host.
fn build_remote_stage_dirs_cmd(
    instance_name: &str,
    install_dir: &str,
    desktop_mkdir: &str,
    has_archive: bool,
) -> String {
    let mkdir = format!(
        "umask 077 && mkdir -p \"$HOME/.local/share/sds-installer-stage/{instance_name}\" \"$HOME/Downloads/Moonlight\" \"$HOME/Downloads/Moonlight/Outbox\"{desktop_mkdir}"
    );
    if has_archive {
        format!("{}; {mkdir}", refuse_attested_only_host_cmd(install_dir))
    } else {
        mkdir
    }
}

fn build_ssh_deploy_elevated_commands(bundle: &GeneratedBundle, has_archive: bool) -> Vec<String> {
    let mut elevated = Vec::new();
    if has_archive {
        elevated.push(refuse_attested_only_host_cmd(&bundle.install_dir));
    }
    for file in bundle.files.values() {
        if file.requires_root && file.target_hint.starts_with('/') {
            elevated.push(format!(
                "sudo install -D -m {} \"$HOME/.local/share/sds-installer-stage/{}/{}\" {}",
                file.mode,
                bundle.instance_name,
                file.rel_path,
                shell_single_quote(&file.target_hint)
            ));
        }
    }
    if bundle.files.contains_key("60-sds-uinput.rules") {
        elevated
            .push("sudo udevadm control --reload-rules && sudo udevadm trigger /dev/uinput".into());
    }
    elevated.push("sudo loginctl enable-linger \"$USER\"".into());
    if has_archive {
        let remote_payload_dir = format!(
            "\"$HOME/.local/share/sds-installer-stage/{}/payload\"",
            bundle.instance_name
        );
        let install_bin = format!("{}/sunshine", bundle.install_dir);
        let install_assets = format!("{}/assets", bundle.install_dir);
        elevated.push(format!(
            "sudo install -d -m 0755 {}",
            shell_single_quote(&bundle.install_dir)
        ));
        elevated.push(format!(
            "p=$(find {remote_payload_dir} -maxdepth 2 -type f -name sunshine -print -quit); [ -n \"$p\" ] && sudo install -D -m 0755 -- \"$p\" {} && if [ -d \"$(dirname \"$p\")/assets\" ]; then sudo rm -rf -- {} && sudo cp -R -- \"$(dirname \"$p\")/assets\" {}; fi",
            shell_single_quote(&install_bin),
            shell_single_quote(&install_assets),
            shell_single_quote(&install_assets)
        ));
    }
    elevated.extend(bundle.firewall.setup_streaming.clone());
    elevated
}

/// Deploys generated host configuration and verified binaries over PQ SSH, optionally consuming an ephemeral `sudo -S` secret.
pub async fn deploy_host_ssh_with_auth(
    req: &SshDeployRequest,
    sudo_pw: Option<SudoSecret>,
    emit: &ProgressEmitter,
) -> Result<ActionResult, String> {
    if req.config.profile == crate::config_gen::HostProfileKind::WindowsHost {
        return Err(
            "Remote PQ-SSH deploy targets Linux systemd hosts; for Windows hosts use Local / `gen-config --profile windows-host` and run configure-windows-host.ps1 on the Windows host."
                .into(),
        );
    }
    let ssh_target = validate_ssh_target(&req.ssh_target).map_err(|e| e.to_string())?;
    let host_ip = validate_ip_or_host(&req.host_ip).map_err(|e| e.to_string())?;
    let mut bundle = generate_host_bundle(&req.config)?;

    let mut planned = Vec::new();
    let remote_stage = format!(
        "~/.local/share/sds-installer-stage/{}",
        bundle.instance_name
    );
    let mut elevated = build_ssh_deploy_elevated_commands(&bundle, req.archive_path.is_some());

    let pq_flag = if req.require_pq_ssh {
        format!(" -o KexAlgorithms={PQ_SSH_KEX_ALGS}")
    } else {
        String::new()
    };
    planned.push(format!(
        "ssh{pq_flag} {ssh_target} <remote preflight & missing-package check{}>",
        if req.include_storage_tools {
            " + smartmontools/nvme-cli"
        } else {
            ""
        }
    ));
    planned.push(format!(
        "scp{pq_flag} -r <staged configs + apply-root.sh> {}",
        format_scp_remote(&ssh_target, &format!("{remote_stage}/"))
    ));

    if let Some(ref archive) = req.archive_path {
        let sha = req
            .archive_sha256
            .as_deref()
            .ok_or_else(|| "archive_sha256 required with archive_path".to_string())?;
        validate_sha256_hex(sha).map_err(|e| e.to_string())?;
        let scp_src = format_scp_local(archive);
        planned.push(format!(
            "scp{pq_flag} {scp_src} {} && remote sha256 verify ({sha}) & extract into {remote_stage}/payload",
            format_scp_remote(&ssh_target, &format!("{remote_stage}/payload.archive"))
        ));
    }
    if req.config.profile.is_virtual_linux()
        && req.config.desktop_privileges == DesktopPrivilegeMode::AllowSudo
    {
        planned.push(format!(
            "rm -f ~/.config/systemd/user/{}-{{display,wayland}}.service.d/50-no-new-privileges.conf (if present)",
            bundle.instance_name
        ));
    }
    let stale_sunshine_planned = stale_sunshine_display_dropins(&bundle);
    if !stale_sunshine_planned.is_empty() {
        planned.push(format!(
            "rm -f ~/.config/systemd/user/{}-sunshine.service.d/{{{}}} (if present)",
            bundle.instance_name,
            stale_sunshine_planned.join(",")
        ));
    }
    planned.push(format!("probe_host({host_ip}, ssh={ssh_target})"));

    if req.dry_run {
        emit.finish(
            "deploy-ssh",
            true,
            format!("Dry-run validated for {ssh_target} ({host_ip})"),
        );
        return Ok(ActionResult {
            ok: true,
            dry_run: true,
            summary: format!("Dry-run PQ SSH deploy plan ready for {ssh_target}"),
            installed_path: Some(remote_stage),
            commands_executed_or_planned: planned,
            elevated_commands: elevated,
            logs: emit.snapshot_logs(),
            ..Default::default()
        });
    }

    // 1. Remote preflight + missing package detection
    crate::fleet::verify_ssh_target_is_lan(&ssh_target).await?;
    emit.emit(
        "deploy-ssh",
        "info",
        format!("Running remote preflight & package check on {ssh_target}"),
    );
    let mut pre_args = ssh_base_args(req.require_pq_ssh, req.strict_ssh_host_key);
    pre_args.push("--".into());
    pre_args.push(ssh_target.clone());
    pre_args.push(crate::host_deps::build_remote_deps_probe_sh_with_dual(
        req.config.profile,
        req.config.firewall_backend,
        req.include_storage_tools,
        req.config.enable_dual_display,
    ));
    let mut pre_cmd = Command::new("ssh");
    pre_cmd.args(&pre_args).stdin(Stdio::null());
    crate::platform::configure_tokio_cmd_env(&mut pre_cmd);
    let pre_out = pre_cmd
        .output()
        .await
        .map_err(|e| format!("ssh preflight spawn failed: {e}"))?;
    if !pre_out.status.success() {
        let err = String::from_utf8_lossy(&pre_out.stderr).trim().to_string();
        emit.finish("deploy-ssh", false, format!("SSH preflight failed: {err}"));
        return Err(format!("SSH preflight failed on {ssh_target}: {err}"));
    }
    let pre_stdout = String::from_utf8_lossy(&pre_out.stdout).to_string();
    let remote_deps = crate::host_deps::parse_remote_deps_probe_with_dual(
        &pre_stdout,
        req.config.profile,
        req.config.firewall_backend,
        req.include_storage_tools,
        req.config.enable_dual_display,
    );
    if req.config.firewall_backend == crate::config_gen::FirewallBackend::Auto {
        if let Some(detected_fw) = remote_deps.detected_firewall {
            if detected_fw != req.config.firewall_backend {
                let mut updated_cfg = req.config.clone();
                updated_cfg.firewall_backend = detected_fw;
                bundle = generate_host_bundle(&updated_cfg)?;
                elevated = build_ssh_deploy_elevated_commands(&bundle, req.archive_path.is_some());
            }
        }
    }
    emit.emit(
        "deploy-ssh",
        "info",
        format!(
            "Remote preflight (distro={}):\n{}",
            remote_deps.distro.as_str(),
            pre_stdout.trim()
        ),
    );
    let missing_packages_detected = remote_deps.missing_packages.clone();
    if !missing_packages_detected.is_empty() {
        if req.auto_deps {
            let pkg_cmds =
                render_package_install_commands(remote_deps.distro, &missing_packages_detected)?;
            emit.emit(
                "deploy-ssh",
                "info",
                format!(
                    "Detected missing remote {} packages (will auto-install): {}",
                    remote_deps.distro.as_str(),
                    missing_packages_detected.join(", ")
                ),
            );
            elevated.splice(0..0, pkg_cmds);
        } else {
            emit.emit(
                "deploy-ssh",
                "warn",
                format!(
                    "Detected missing remote {} packages (auto_deps=false; pass --auto-deps to install): {}",
                    remote_deps.distro.as_str(),
                    missing_packages_detected.join(", ")
                ),
            );
        }
    } else if remote_deps.distro != LinuxDistroFamily::Unknown {
        emit.emit(
            "deploy-ssh",
            "ok",
            format!(
                "All required {} packages already installed on {ssh_target}",
                remote_deps.distro.as_str()
            ),
        );
    }

    // 2. Stage locally (including apply-root.sh) and upload via scp
    let temp = tempfile::Builder::new()
        .prefix("sds-ssh-stage-")
        .tempdir()
        .map_err(|e| e.to_string())?;
    let local_stage = temp.path().join(&bundle.instance_name);
    set_dir_private(&local_stage)?;
    for file in bundle.files.values() {
        write_atomic(
            &local_stage.join(&file.rel_path),
            file.content.as_bytes(),
            file.mode == "0755",
        )
        .map_err(|e| e.to_string())?;
    }
    if !elevated.is_empty() {
        let root_script_body = render_root_apply_script(None, None, &elevated);
        write_atomic(
            &local_stage.join("apply-root.sh"),
            root_script_body.as_bytes(),
            true,
        )
        .map_err(|e| e.to_string())?;
    }

    let desktop_mkdir = if req.config.profile.is_virtual_linux() {
        format!(
            " \"$HOME/.local/share/{}-desktop/Desktop\"",
            bundle.instance_name
        )
    } else {
        String::new()
    };
    let mut mkdir_args = ssh_base_args(req.require_pq_ssh, req.strict_ssh_host_key);
    mkdir_args.push("--".into());
    mkdir_args.push(ssh_target.clone());
    mkdir_args.push(build_remote_stage_dirs_cmd(
        &bundle.instance_name,
        &bundle.install_dir,
        &desktop_mkdir,
        req.archive_path.is_some(),
    ));
    let mut mk_cmd = Command::new("ssh");
    mk_cmd.args(&mkdir_args).stdin(Stdio::null());
    crate::platform::configure_tokio_cmd_env(&mut mk_cmd);
    let mk_out = mk_cmd.output().await.map_err(|e| e.to_string())?;
    if !mk_out.status.success() {
        return Err(format!(
            "Preparing the remote host failed: {}",
            String::from_utf8_lossy(&mk_out.stderr).trim()
        ));
    }

    let mut scp_args = ssh_base_args(req.require_pq_ssh, req.strict_ssh_host_key);
    scp_args.push("-r".into());
    scp_args.push("--".into());
    scp_args.push(local_stage.display().to_string());
    scp_args.push(format_scp_remote(
        &ssh_target,
        ".local/share/sds-installer-stage/",
    ));
    emit.emit(
        "deploy-ssh",
        "info",
        "Uploading generated configs & apply-root.sh over PQ SSH/SCP",
    );
    let mut scp_cmd = Command::new("scp");
    scp_cmd.args(&scp_args).stdin(Stdio::null());
    crate::platform::configure_tokio_cmd_env(&mut scp_cmd);
    let scp_out = scp_cmd.output().await.map_err(|e| e.to_string())?;
    if !scp_out.status.success() {
        return Err(format!(
            "SCP upload failed: {}",
            String::from_utf8_lossy(&scp_out.stderr)
        ));
    }

    if let Some(ref archive) = req.archive_path {
        let sha = req.archive_sha256.as_deref().unwrap_or("");
        let ap = Path::new(archive);
        let pqc_input = PqcReleaseVerificationInput {
            manifest_path: req.pqc_manifest_path.as_deref().map(Path::new),
            sig_bundle_path: req.pqc_sig_bundle_path.as_deref().map(Path::new),
            trust_policy_path: req.pqc_trust_policy_path.as_deref().map(Path::new),
            require_signed: req.require_pqc_manifest,
        };
        verify_archive_with_signed_manifest(ap, sha, MAX_ARCHIVE_BYTES, &pqc_input)
            .map_err(|e| e.to_string())?;
        // Fail fast locally before uploading if archive has unsafe paths or wrong binary architecture/ELF.
        let local_check_dir = temp.path().join("payload-check");
        extract_any_client_archive(ap, &local_check_dir, false)?;
        let _ = locate_host_payload_paths(&local_check_dir, "sunshine", &BinaryFormat::Elf)?;

        let mut scp_bin = ssh_base_args(req.require_pq_ssh, req.strict_ssh_host_key);
        scp_bin.push("--".into());
        scp_bin.push(format_scp_local(archive));
        scp_bin.push(format_scp_remote(
            &ssh_target,
            &format!(
                ".local/share/sds-installer-stage/{}/payload.archive",
                bundle.instance_name
            ),
        ));
        let mut b_cmd = Command::new("scp");
        b_cmd.args(&scp_bin).stdin(Stdio::null());
        crate::platform::configure_tokio_cmd_env(&mut b_cmd);
        let b_out = b_cmd.output().await.map_err(|e| e.to_string())?;
        if !b_out.status.success() {
            return Err(format!(
                "Archive upload failed: {}",
                String::from_utf8_lossy(&b_out.stderr)
            ));
        }
        let remote_archive = format!(
            "\"$HOME/.local/share/sds-installer-stage/{}/payload.archive\"",
            bundle.instance_name
        );
        let remote_payload_dir = format!(
            "\"$HOME/.local/share/sds-installer-stage/{}/payload\"",
            bundle.instance_name
        );
        let remote_verify_extract = format!(
            "printf '%s  %s\\n' {} {remote_archive} | sha256sum -c - && \
             rm -rf {remote_payload_dir} && mkdir -p {remote_payload_dir} && \
             magic=$(od -An -tx1 -N2 {remote_archive} | tr -d '[:space:]') && \
             if [ \"$magic\" = 1f8b ]; then tar -xzf {remote_archive} -C {remote_payload_dir}; \
             elif [ \"$magic\" = 504b ]; then unzip -q {remote_archive} -d {remote_payload_dir}; \
             else echo 'Unsupported remote archive format' >&2; exit 1; fi && \
             if find {remote_payload_dir} -type l | grep -q .; then echo 'Refusing symlink in remote payload' >&2; exit 1; fi",
            shell_single_quote(sha),
        );
        let mut verify_args = ssh_base_args(req.require_pq_ssh, req.strict_ssh_host_key);
        verify_args.push("--".into());
        verify_args.push(ssh_target.clone());
        verify_args.push(remote_verify_extract);
        let mut v_cmd = Command::new("ssh");
        v_cmd.args(&verify_args).stdin(Stdio::null());
        crate::platform::configure_tokio_cmd_env(&mut v_cmd);
        let v_out = v_cmd.output().await.map_err(|e| e.to_string())?;
        if !v_out.status.success() {
            return Err(format!(
                "Remote SHA-256 verification or extraction failed: {}",
                String::from_utf8_lossy(&v_out.stderr).trim()
            ));
        }
    }

    let user_unit_cmd = build_remote_user_unit_install_cmd(&bundle, req.config.desktop_privileges);

    let mut apply_args = ssh_base_args(req.require_pq_ssh, req.strict_ssh_host_key);
    apply_args.push("--".into());
    apply_args.push(ssh_target.clone());
    apply_args.push(user_unit_cmd);
    let mut apply_cmd = Command::new("ssh");
    apply_cmd.args(&apply_args).stdin(Stdio::null());
    crate::platform::configure_tokio_cmd_env(&mut apply_cmd);
    let apply_out = apply_cmd.output().await.map_err(|e| e.to_string())?;
    if !apply_out.status.success() {
        return Err(format!(
            "Remote user unit placement failed: {}",
            String::from_utf8_lossy(&apply_out.stderr)
        ));
    }

    // Write local 1-click Terminal launcher file and apply remote sudo script when requested
    let mut terminal_launcher_path = None;
    let remote_rel_script = format!(
        ".local/share/sds-installer-stage/{}/apply-root.sh",
        bundle.instance_name
    );
    let mut outcome = ElevationOutcome {
        applied: elevated.is_empty(),
        needs_sudo_prompt: false,
        auth_error: None,
    };

    if !elevated.is_empty() {
        if let Ok(home) = user_home() {
            let local_launcher_dir = home
                .join(".local/share/sds-installer-stage")
                .join(&bundle.instance_name);
            let _ = set_dir_private(&local_launcher_dir);
            let launcher = local_launcher_dir.join(terminal_launcher_filename("ssh-apply-root"));
            let remote_exec_line = format!("sudo /bin/bash \"$HOME/{remote_rel_script}\"");
            let launcher_body = render_remote_ssh_terminal_launcher(
                &ssh_base_args(req.require_pq_ssh, req.strict_ssh_host_key),
                &ssh_target,
                &remote_exec_line,
            );
            if write_atomic(&launcher, launcher_body.as_bytes(), true).is_ok() {
                terminal_launcher_path = Some(launcher.display().to_string());
            }
        }

        if req.execute_sudo {
            outcome = execute_remote_ssh_root_script(
                &ssh_base_args(req.require_pq_ssh, req.strict_ssh_host_key),
                &ssh_target,
                &remote_rel_script,
                sudo_pw,
                emit,
            );
        }
    }

    // 3. Cryptographically probe deployed host
    let probe_report = probe_host(&HostProbeRequest {
        host: host_ip.clone(),
        https_port: 47984,
        http_port: 47989,
        webui_port: 47990,
        rtsp_port: 48010,
        ssh_target: Some(ssh_target.clone()),
        require_pq_ssh: req.require_pq_ssh,
        strict_ssh_host_key: req.strict_ssh_host_key,
        ssh_cert_path: None,
    })
    .await
    .ok();

    let summary = if outcome.applied {
        format!("Deployed & applied root setup cleanly on {ssh_target} ({host_ip})")
    } else if let Some(ref err) = outcome.auth_error {
        format!("User configs deployed on {ssh_target}, but elevated root setup failed: {err}")
    } else if outcome.needs_sudo_prompt {
        format!("User configs deployed on {ssh_target}; awaiting sudo authorization")
    } else {
        format!("Deployed user configuration to {ssh_target} ({host_ip}); use 1-click Terminal/sudo to apply root setup")
    };
    let step_ok = outcome.applied || (!req.execute_sudo && outcome.auth_error.is_none());
    emit.finish("deploy-ssh", step_ok, &summary);
    Ok(ActionResult {
        ok: true,
        dry_run: false,
        summary,
        installed_path: Some(remote_stage),
        commands_executed_or_planned: planned,
        elevated_commands: elevated,
        logs: emit.snapshot_logs(),
        probe_report,
        missing_packages_detected,
        elevated_applied: outcome.applied,
        needs_sudo_prompt: outcome.needs_sudo_prompt,
        auth_error: outcome.auth_error,
        sudo_target_label: outcome.needs_sudo_prompt.then(|| ssh_target.clone()),
        elevation_script_path: (!outcome.applied).then(|| format!("ssh:{ssh_target}")),
        terminal_launcher_path,
    })
}

/// Runs only the already-uploaded remote `apply-root.sh` via `sudo -S` stdin pipe or `sudo -n`, then re-probes host.
pub async fn apply_staged_elevated_ssh(
    req: &SshDeployRequest,
    sudo_pw: Option<SudoSecret>,
    emit: &ProgressEmitter,
) -> Result<ActionResult, String> {
    let ssh_target = validate_ssh_target(&req.ssh_target).map_err(|e| e.to_string())?;
    let host_ip = validate_ip_or_host(&req.host_ip).map_err(|e| e.to_string())?;
    let instance = validate_instance_name(&req.config.instance_name).map_err(|e| e.to_string())?;
    let remote_rel_script = format!(".local/share/sds-installer-stage/{instance}/apply-root.sh");
    let outcome = execute_remote_ssh_root_script(
        &ssh_base_args(req.require_pq_ssh, req.strict_ssh_host_key),
        &ssh_target,
        &remote_rel_script,
        sudo_pw,
        emit,
    );
    let probe_report = if outcome.applied {
        probe_host(&HostProbeRequest {
            host: host_ip.clone(),
            https_port: 47984,
            http_port: 47989,
            webui_port: 47990,
            rtsp_port: 48010,
            ssh_target: Some(ssh_target.clone()),
            require_pq_ssh: req.require_pq_ssh,
            strict_ssh_host_key: req.strict_ssh_host_key,
            ssh_cert_path: None,
        })
        .await
        .ok()
    } else {
        None
    };

    let terminal_launcher_path = user_home().ok().and_then(|home| {
        let p = home
            .join(".local/share/sds-installer-stage")
            .join(&instance)
            .join(terminal_launcher_filename("ssh-apply-root"));
        p.is_file().then(|| p.display().to_string())
    });

    let summary = if outcome.applied {
        format!("Remote root setup applied on {ssh_target} ({host_ip})")
    } else {
        format!("Remote sudo authorization required or failed on {ssh_target}")
    };
    emit.finish("sudo-ssh", outcome.applied, &summary);
    Ok(ActionResult {
        ok: true,
        summary,
        installed_path: Some(format!("~/.local/share/sds-installer-stage/{instance}")),
        logs: emit.snapshot_logs(),
        probe_report,
        elevated_applied: outcome.applied,
        needs_sudo_prompt: outcome.needs_sudo_prompt,
        auth_error: outcome.auth_error,
        sudo_target_label: outcome.needs_sudo_prompt.then(|| ssh_target.clone()),
        elevation_script_path: Some(format!("ssh:{ssh_target}")),
        terminal_launcher_path,
        ..Default::default()
    })
}

async fn run_streaming_command(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    emit: &ProgressEmitter,
    step: &str,
) -> Result<(), String> {
    run_streaming_command_env(program, args, cwd, &[], emit, step).await
}

async fn run_streaming_command_env(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    envs: &[(&str, &str)],
    emit: &ProgressEmitter,
    step: &str,
) -> Result<(), String> {
    let mut cmd = Command::new(program);
    crate::platform::configure_tokio_cmd_env(&mut cmd);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {program}: {e}"))?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let emit_out = emit.clone();
    let step_out = step.to_string();
    let t_out = tokio::spawn(async move {
        if let Some(out) = stdout {
            let mut lines = BufReader::new(out).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                emit_out.emit(&step_out, "info", line);
            }
        }
    });
    let emit_err = emit.clone();
    let step_err = step.to_string();
    let t_err = tokio::spawn(async move {
        if let Some(err) = stderr {
            let mut lines = BufReader::new(err).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                emit_err.emit(&step_err, "warn", line);
            }
        }
    });

    let status = child
        .wait()
        .await
        .map_err(|e| format!("wait {program}: {e}"))?;
    let _ = t_out.await;
    let _ = t_err.await;
    if !status.success() {
        return Err(format!("{program} exited with status {status}"));
    }
    Ok(())
}

/// Shared helper to execute pairing firewall open/close commands via PQ SSH (`sudo -n` or `sudo -S` stdin)
/// and prepare a 1-click Terminal launcher fallback on `needs_sudo_prompt`.
pub async fn run_pairing_firewall_ssh_with_auth(
    ssh_target: &str,
    require_pq_ssh: bool,
    strict_ssh_host_key: bool,
    cmds: &[String],
    launcher_name: &str,
    sudo_pw: Option<SudoSecret>,
    emit: &ProgressEmitter,
) -> (ElevationOutcome, Option<String>) {
    if cmds.is_empty() {
        return (
            ElevationOutcome {
                applied: true,
                needs_sudo_prompt: false,
                auth_error: None,
            },
            None,
        );
    }
    let ssh_target_clean = match validate_ssh_target(ssh_target) {
        Ok(t) => t,
        Err(e) => {
            return (
                ElevationOutcome {
                    applied: false,
                    needs_sudo_prompt: false,
                    auth_error: Some(e.to_string()),
                },
                None,
            )
        }
    };
    let root_script_cmd = cmds
        .iter()
        .map(|c| crate::elevation::strip_sudo_prefixes(c))
        .collect::<Vec<_>>()
        .join(" && ");
    let base_args = ssh_base_args(require_pq_ssh, strict_ssh_host_key);

    let mut launcher_path = None;
    if let Ok(home) = user_home() {
        let dir = home.join(".local/share/sds-installer-stage/pairing");
        let _ = set_dir_private(&dir);
        let p = dir.join(terminal_launcher_filename(launcher_name));
        let interactive_cmd = format!("sudo /bin/sh -c {}", shell_single_quote(&root_script_cmd));
        let body =
            render_remote_ssh_terminal_launcher(&base_args, &ssh_target_clean, &interactive_cmd);
        if write_atomic(&p, body.as_bytes(), true).is_ok() {
            launcher_path = Some(p.display().to_string());
        }
    }

    let outcome = execute_remote_ssh_sudo(
        &base_args,
        &ssh_target_clean,
        &root_script_cmd,
        sudo_pw,
        emit,
    );
    (outcome, launcher_path)
}

/// Opens a guided pairing session:
/// 1) Verifies host PQ TLS 1.3 + SSH cert fingerprint match (anti-MITM)
/// 2) Prepares & executes firewall commands to temporarily allow 47989/tcp from controller_ip
/// 3) Spawns a managed loopback-only SSH tunnel to 127.0.0.1:47990
pub async fn open_pairing_session(
    mgr: &PairingManager,
    req: &OpenPairingRequest,
    emit: &ProgressEmitter,
) -> Result<OpenPairingResponse, String> {
    open_pairing_session_with_auth(mgr, req, None, emit).await
}

/// Opens a guided pairing session, optionally consuming an ephemeral `sudo -S` secret for 47989/tcp.
pub async fn open_pairing_session_with_auth(
    mgr: &PairingManager,
    req: &OpenPairingRequest,
    sudo_pw: Option<SudoSecret>,
    emit: &ProgressEmitter,
) -> Result<OpenPairingResponse, String> {
    let host = validate_ip_or_host(&req.host).map_err(|e| e.to_string())?;
    let ssh_target = validate_ssh_target(&req.ssh_target).map_err(|e| e.to_string())?;
    let controller_ip =
        validate_lan_controller_ip(&req.controller_ip).map_err(|e| e.to_string())?;
    let mut effective_fw = req.firewall_backend;
    if effective_fw == crate::config_gen::FirewallBackend::Auto && !req.dry_run {
        crate::fleet::verify_ssh_target_is_lan(&ssh_target).await?;
        let mut fw_args = ssh_base_args(req.require_pq_ssh, req.strict_ssh_host_key);
        fw_args.push("--".into());
        fw_args.push(ssh_target.clone());
        fw_args.push(
            "if command -v ufw >/dev/null 2>&1; then echo FW=ufw; elif command -v firewall-cmd >/dev/null 2>&1; then echo FW=firewalld; elif command -v nft >/dev/null 2>&1; then echo FW=nftables; fi".into(),
        );
        let mut fw_cmd = Command::new("ssh");
        fw_cmd.args(&fw_args).stdin(Stdio::null());
        crate::platform::configure_tokio_cmd_env(&mut fw_cmd);
        if let Ok(out) = fw_cmd.output().await {
            if out.status.success() {
                if let Some(detected) = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .find_map(crate::host_deps::parse_firewall_line)
                {
                    effective_fw = detected;
                }
            }
        }
    } else if !req.dry_run {
        crate::fleet::verify_ssh_target_is_lan(&ssh_target).await?;
    }
    let fw = crate::config_gen::generate_firewall_commands(effective_fw, controller_ip, false);

    if req.dry_run {
        return Ok(OpenPairingResponse {
            session_id: "dry-run".into(),
            host,
            local_tunnel_port: 0,
            cert_sha256_hex: String::new(),
            open_firewall_commands: fw.open_pairing_47989,
            firewall_opened_automatically: false,
            dry_run: true,
            pending_pairings: Vec::new(),
            needs_sudo_prompt: false,
            auth_error: None,
            terminal_launcher_path: None,
        });
    }

    emit.emit(
        "pairing",
        "info",
        format!("Verifying PQ TLS 1.3 & SSH cert match for {host}"),
    );
    let probe = probe_host(&HostProbeRequest {
        host: host.clone(),
        https_port: 47984,
        http_port: 47989,
        webui_port: 47990,
        rtsp_port: 48010,
        ssh_target: Some(ssh_target.clone()),
        require_pq_ssh: req.require_pq_ssh,
        strict_ssh_host_key: req.strict_ssh_host_key,
        ssh_cert_path: req.ssh_cert_path.clone(),
    })
    .await?;

    if !probe.pq_tls13_ok || probe.verdict == HostProbeVerdict::InsecureConfiguration {
        return Err("Refusing pairing: host failed PQ TLS 1.3 or hygiene verification".into());
    }
    if probe.ssh_fingerprint_status != SshFingerprintStatus::Matched {
        return Err(format!(
            "Refusing pairing: SSH certificate fingerprint check status is {:?} ({})",
            probe.ssh_fingerprint_status,
            probe.ssh_detail.unwrap_or_default()
        ));
    }
    let cert_sha = probe
        .cert_sha256_hex
        .ok_or_else(|| "Missing verified server certificate SHA-256".to_string())?;

    verify_signed_pairing_manifest_if_configured(
        req,
        &host,
        probe.cert_sha384_hex.as_deref(),
        emit,
    )?;

    let mut firewall_opened_automatically = false;
    let mut needs_sudo_prompt = false;
    let mut auth_error = None;
    let mut terminal_launcher_path = None;
    if req.execute_sudo_firewall && !fw.open_pairing_47989.is_empty() {
        let (outcome, launcher) = run_pairing_firewall_ssh_with_auth(
            &ssh_target,
            req.require_pq_ssh,
            req.strict_ssh_host_key,
            &fw.open_pairing_47989,
            "ssh-pairing-open",
            sudo_pw,
            emit,
        )
        .await;
        firewall_opened_automatically = outcome.applied;
        needs_sudo_prompt = outcome.needs_sudo_prompt;
        auth_error = outcome.auth_error;
        terminal_launcher_path = launcher;
    }

    // Reserve an unused local loopback port briefly, then pass it to ssh -N -L
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let local_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    drop(listener);

    let mut tunnel_args =
        ssh_base_args_for_forwarding(req.require_pq_ssh, req.strict_ssh_host_key, true);
    tunnel_args.extend([
        "-N".into(),
        "-o".into(),
        "ExitOnForwardFailure=yes".into(),
        "-L".into(),
        format!("127.0.0.1:{local_port}:127.0.0.1:47990"),
        "--".into(),
        ssh_target.clone(),
    ]);
    let mut tunnel_cmd = Command::new("ssh");
    tunnel_cmd
        .args(&tunnel_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    crate::platform::configure_tokio_cmd_env(&mut tunnel_cmd);
    let mut child = tunnel_cmd
        .spawn()
        .map_err(|e| format!("failed to start SSH admin tunnel: {e}"))?;

    let mut ready = false;
    for _ in 0..40 {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("SSH tunnel exited prematurely with {status}"));
        }
        if tokio::net::TcpStream::connect(("127.0.0.1", local_port))
            .await
            .is_ok()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !ready {
        let _ = child.start_kill();
        return Err("Timed out waiting for SSH loopback tunnel to 127.0.0.1:47990".into());
    }

    let mut session_rand = [0u8; 16];
    aws_lc_rs::rand::fill(&mut session_rand).map_err(|_| "RNG failed".to_string())?;
    let session_id = hex::encode(session_rand);

    if let Ok(mut guard) = mgr.sessions.lock() {
        guard.insert(
            session_id.clone(),
            ActivePairingSession {
                host: host.clone(),
                ssh_target,
                require_pq_ssh: req.require_pq_ssh,
                strict_ssh_host_key: req.strict_ssh_host_key,
                local_port,
                cert_sha256_hex: cert_sha.clone(),
                close_cmds: fw.close_pairing_47989.clone(),
                tunnel_child: Some(child),
            },
        );
    }

    emit.emit(
        "pairing",
        "ok",
        format!("Loopback PQ-SSH tunnel ready on 127.0.0.1:{local_port} -> 127.0.0.1:47990"),
    );

    Ok(OpenPairingResponse {
        session_id,
        host,
        local_tunnel_port: local_port,
        cert_sha256_hex: cert_sha,
        open_firewall_commands: fw.open_pairing_47989,
        firewall_opened_automatically,
        dry_run: false,
        pending_pairings: Vec::new(),
        needs_sudo_prompt,
        auth_error,
        terminal_launcher_path,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedPairingPolicyFile {
    pub min_epoch: u64,
    pub pinned_root_slh_dsa_pk: SlhDsaRootPublicKey,
    #[serde(default)]
    pub pinned_host_sig_pk: Option<HybridSigPublicKey>,
}

fn verify_signed_pairing_manifest_if_configured(
    req: &OpenPairingRequest,
    host: &str,
    cert_sha384_hex: Option<&str>,
    emit: &ProgressEmitter,
) -> Result<(), String> {
    let require_env = matches!(
        std::env::var("SDS_REQUIRE_PQC_PAIRING").ok().as_deref(),
        Some("1" | "true" | "TRUE" | "yes")
    );
    let require = req.require_pqc_pairing || require_env;
    let any_path = req.pairing_manifest_path.is_some() || req.pairing_policy_path.is_some();
    if !require && !any_path {
        return Ok(());
    }
    let manifest_path = req
        .pairing_manifest_path
        .as_deref()
        .ok_or_else(|| "PQC pairing requires pairing_manifest_path".to_string())?;
    let policy_path = req
        .pairing_policy_path
        .as_deref()
        .ok_or_else(|| "PQC pairing requires pairing_policy_path".to_string())?;

    const MAX_PQC_JSON_BYTES: usize = 1024 * 1024;
    let manifest_bytes =
        crate::archive::read_bounded_regular_file(Path::new(manifest_path), MAX_PQC_JSON_BYTES)
            .map_err(|e| format!("read pairing manifest: {e}"))?;
    let policy_bytes =
        crate::archive::read_bounded_regular_file(Path::new(policy_path), MAX_PQC_JSON_BYTES)
            .map_err(|e| format!("read pairing policy: {e}"))?;
    let signed: SignedPairingManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("parse pairing manifest: {e}"))?;
    let policy_file: PinnedPairingPolicyFile =
        serde_json::from_slice(&policy_bytes).map_err(|e| format!("parse pairing policy: {e}"))?;

    let policy = PairingVerificationPolicy {
        min_epoch: policy_file.min_epoch,
        expected_host_id: host,
        expected_cert_sha384_hex: cert_sha384_hex,
        pinned_root_slh_dsa_pk: &policy_file.pinned_root_slh_dsa_pk,
        pinned_host_sig_pk: policy_file.pinned_host_sig_pk.as_ref(),
    };
    verify_pairing_manifest(&signed, &policy)
        .map_err(|e| format!("PQC pairing manifest rejected: {e}"))?;

    let (_ct, master_secret) = hybrid_kem_encapsulate(&signed.manifest.host_kem_pk)
        .map_err(|e| format!("PQC hybrid KEM encapsulation failed: {e}"))?;
    let stream_keys = derive_session_stream_keys(&master_secret, host.as_bytes())
        .map_err(|e| format!("PQC HKDF-SHA384 channel key derivation failed: {e}"))?;
    let _ = (
        stream_keys.control_key.len(),
        stream_keys.video_key.len(),
        stream_keys.audio_key.len(),
        stream_keys.mic_key.len(),
    );

    emit.emit(
        "pairing",
        "ok",
        format!(
            "Verified SLH-DSA + ML-DSA-87+Ed25519 pairing manifest (epoch {}) and ML-KEM-1024+X25519 channel keys",
            signed.manifest.epoch
        ),
    );
    Ok(())
}

/// CLI helper that verifies a signed release manifest + signature bundle against a pinned trust policy.
pub fn verify_signed_release_cli(
    manifest_path: &Path,
    sig_bundle_path: &Path,
    trust_policy_path: &Path,
    archive_path: &Path,
    expected_sha256: &str,
) -> Result<crate::archive::ReleaseManifest, String> {
    verify_signed_release_manifest_files(
        manifest_path,
        sig_bundle_path,
        trust_policy_path,
        archive_path,
        expected_sha256,
    )
    .map_err(|e| e.to_string())
}

#[derive(Debug)]
struct PinnedSha256ServerVerifier {
    algs: WebPkiSupportedAlgorithms,
    expected_sha256: String,
}

impl ServerCertVerifier for PinnedSha256ServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = sha256_der_hex(end_entity.as_ref());
        if !constant_time_hex_eq(&actual, &self.expected_sha256) {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General(
            "TLS 1.2 disabled for pairing tunnel".into(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

struct EphemeralString(String);

impl EphemeralString {
    fn wipe(&mut self) {
        crate::elevation::zeroize_string(&mut self.0);
    }
}

impl std::ops::Deref for EphemeralString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for EphemeralString {
    fn drop(&mut self) {
        self.wipe();
    }
}

struct EphemeralBytes(Vec<u8>);

impl EphemeralBytes {
    fn wipe(&mut self) {
        crate::elevation::zeroize_bytes(&mut self.0);
    }
}

impl Drop for EphemeralBytes {
    fn drop(&mut self) {
        self.wipe();
    }
}

fn is_chunked_transfer_encoding(headers: &str) -> bool {
    headers.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, val)| {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && val
                    .to_ascii_lowercase()
                    .split(',')
                    .any(|part| part.trim() == "chunked")
        })
    })
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` byte stream into payload bytes.
pub fn decode_chunked_bytes(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = bytes;
    loop {
        let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") else {
            return Err("Malformed chunked HTTP response: missing chunk size CRLF".into());
        };
        let size_line = std::str::from_utf8(&rest[..pos])
            .map_err(|_| "Malformed chunked HTTP response: non-UTF8 size line".to_string())?;
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_size, 16)
            .map_err(|_| format!("Malformed chunked HTTP chunk size: '{hex_size}'"))?;
        rest = &rest[pos + 2..];
        if size == 0 {
            return Ok(out);
        }
        if rest.len() < size + 2 {
            return Err("Truncated chunked HTTP response body".into());
        }
        out.extend_from_slice(&rest[..size]);
        if &rest[size..size + 2] != b"\r\n" {
            return Err("Malformed chunked HTTP response: missing chunk CRLF terminator".into());
        }
        rest = &rest[size + 2..];
    }
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` payload cleanly.
pub fn decode_http_chunked(body: &str) -> Result<String, String> {
    let mut decoded = EphemeralBytes(decode_chunked_bytes(body.as_bytes())?);
    let out = String::from_utf8(decoded.0.clone())
        .map_err(|e| format!("Non-UTF8 chunked HTTP body: {e}"));
    decoded.wipe();
    out
}

async fn pinned_admin_https_request(
    local_port: u16,
    expected_cert_sha256: &str,
    method: &str,
    path: &str,
    basic_auth_header: &str,
    csrf_token: Option<&str>,
    json_body: Option<&str>,
) -> Result<(u16, String), String> {
    if method.contains(['\r', '\n'])
        || path.contains(['\r', '\n'])
        || basic_auth_header.contains(['\r', '\n'])
    {
        return Err("Invalid CRLF in HTTP request header".into());
    }
    if let Some(csrf) = csrf_token {
        if csrf.contains('\r') || csrf.contains('\n') {
            return Err("Invalid CRLF in CSRF token".into());
        }
    }
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::MLKEM1024,
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
    ];
    provider.cipher_suites =
        vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
    let verifier = Arc::new(PinnedSha256ServerVerifier {
        algs: provider.signature_verification_algorithms,
        expected_sha256: expected_cert_sha256.to_string(),
    });
    let cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let tcp = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(("127.0.0.1", local_port)),
    )
    .await
    .map_err(|_| "Timed out connecting to local SSH tunnel".to_string())?
    .map_err(|e| format!("Local tunnel TCP connect failed: {e}"))?;

    let sname = ServerName::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST).into());
    let mut tls = TlsConnector::from(Arc::new(cfg))
        .connect(sname, tcp)
        .await
        .map_err(|e| format!("Pinned PQ TLS 1.3 to Sunshine Web UI failed: {e}"))?;

    let body = json_body.unwrap_or("");
    let content_len_header = if json_body.is_some() {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        )
    } else {
        String::new()
    };
    let cap = method.len()
        + 1
        + path.len()
        + 69
        + 15
        + basic_auth_header.len()
        + 21
        + csrf_token.map_or(0, |c| 14 + c.len() + 2)
        + content_len_header.len()
        + 2
        + body.len();
    let mut req_buf = EphemeralString(String::with_capacity(cap));
    req_buf.0.push_str(method);
    req_buf.0.push(' ');
    req_buf.0.push_str(path);
    req_buf.0.push_str(
        " HTTP/1.1\r\nHost: 127.0.0.1:47990\r\nOrigin: https://127.0.0.1:47990\r\nAuthorization: ",
    );
    req_buf.0.push_str(basic_auth_header);
    req_buf.0.push_str("\r\nConnection: close\r\n");
    if let Some(csrf) = csrf_token {
        req_buf.0.push_str("X-CSRF-Token: ");
        req_buf.0.push_str(csrf);
        req_buf.0.push_str("\r\n");
    }
    if !content_len_header.is_empty() {
        req_buf.0.push_str(&content_len_header);
    }
    req_buf.0.push_str("\r\n");
    req_buf.0.push_str(body);

    let write_res = tls.write_all(req_buf.as_bytes()).await;
    req_buf.wipe();
    write_res.map_err(|e| format!("Write request failed: {e}"))?;
    tls.flush().await.map_err(|e| e.to_string())?;

    let mut raw = EphemeralBytes(Vec::new());
    tokio::time::timeout(Duration::from_secs(30), tls.read_to_end(&mut raw.0))
        .await
        .map_err(|_| "Timed out reading Sunshine admin response".to_string())?
        .map_err(|e| format!("Read response failed: {e}"))?;

    let hdr_end = raw
        .0
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response from Sunshine".to_string())?;
    let head = String::from_utf8_lossy(&raw.0[..hdr_end]);
    let raw_body = &raw.0[hdr_end + 4..];
    let status_line = head.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let final_body = if is_chunked_transfer_encoding(&head) {
        let mut decoded = EphemeralBytes(decode_chunked_bytes(raw_body)?);
        let s = String::from_utf8_lossy(&decoded.0).to_string();
        decoded.wipe();
        s
    } else {
        String::from_utf8_lossy(raw_body).to_string()
    };
    raw.wipe();
    Ok((status_code, final_body))
}

/// Submits PIN pairing and client permissions over the pinned loopback SSH tunnel (never logging secrets).
pub async fn submit_pairing_pin(
    mgr: &PairingManager,
    req: &SubmitPairingPinRequest,
    emit: &ProgressEmitter,
) -> Result<SubmitPairingPinResponse, String> {
    let mut pin = EphemeralString(validate_pin(&req.pin).map_err(|e| e.to_string())?);
    let client_name = req.client_name.trim();
    if client_name.is_empty()
        || client_name.len() > 128
        || client_name.chars().any(char::is_control)
    {
        return Err("Client name must be 1..128 printable characters".into());
    }

    let (local_port, cert_sha) = {
        let guard = mgr
            .sessions
            .lock()
            .map_err(|_| "session lock poisoned".to_string())?;
        let sess = guard
            .get(&req.session_id)
            .ok_or_else(|| "Unknown or closed pairing session_id".to_string())?;
        (sess.local_port, sess.cert_sha256_hex.clone())
    };

    let mut auth_raw = EphemeralString(format!("{}:{}", req.admin_user, req.admin_pass));
    let mut auth_header =
        EphemeralString(String::with_capacity(6 + auth_raw.len().div_ceil(3) * 4));
    auth_header.0.push_str("Basic ");
    base64::engine::general_purpose::STANDARD
        .encode_string(auth_raw.as_bytes(), &mut auth_header.0);
    auth_raw.wipe();

    emit.emit(
        "pairing",
        "info",
        "Fetching CSRF token from pinned Sunshine Web UI",
    );
    let (csrf_status, mut csrf_body) = pinned_admin_https_request(
        local_port,
        &cert_sha,
        "GET",
        "/api/csrf-token",
        &auth_header,
        None,
        None,
    )
    .await?;
    if csrf_status != 200 {
        crate::elevation::zeroize_string(&mut csrf_body);
        return Err(format!(
            "Sunshine authentication failed (HTTP {csrf_status})"
        ));
    }
    #[derive(serde::Deserialize)]
    struct CsrfTokenResponse {
        csrf_token: Option<String>,
        token: Option<String>,
    }
    impl Drop for CsrfTokenResponse {
        fn drop(&mut self) {
            if let Some(ref mut s) = self.csrf_token {
                crate::elevation::zeroize_string(s);
            }
            if let Some(ref mut s) = self.token {
                crate::elevation::zeroize_string(s);
            }
        }
    }
    let mut csrf_parsed: CsrfTokenResponse = match serde_json::from_str(&csrf_body) {
        Ok(v) => {
            crate::elevation::zeroize_string(&mut csrf_body);
            v
        }
        Err(e) => {
            crate::elevation::zeroize_string(&mut csrf_body);
            return Err(e.to_string());
        }
    };
    let mut csrf_token = EphemeralString(
        csrf_parsed
            .csrf_token
            .take()
            .or_else(|| csrf_parsed.token.take())
            .ok_or_else(|| "Missing csrf_token in Sunshine response".to_string())?,
    );
    drop(csrf_parsed);

    let pairing_id = if let Some(ref pid) = req.pairing_id {
        if !pid.trim().is_empty() {
            pid.trim().to_string()
        } else {
            fetch_latest_pairing_id(local_port, &cert_sha, &auth_header).await?
        }
    } else {
        fetch_latest_pairing_id(local_port, &cert_sha, &auth_header).await?
    };

    #[derive(serde::Serialize)]
    struct PinPayload<'a> {
        pairing_id: &'a str,
        pin: &'a str,
        name: &'a str,
    }
    let mut pin_payload = EphemeralString(
        serde_json::to_string(&PinPayload {
            pairing_id: &pairing_id,
            pin: &pin,
            name: client_name,
        })
        .map_err(|e| e.to_string())?,
    );
    pin.wipe();

    emit.emit("pairing", "info", "Submitting PIN approval to Sunshine");
    let pin_resp = pinned_admin_https_request(
        local_port,
        &cert_sha,
        "POST",
        "/api/pin",
        &auth_header,
        Some(&csrf_token),
        Some(&pin_payload),
    )
    .await;
    pin_payload.wipe();
    let (pin_status, pin_body) = match pin_resp {
        Ok(v) => v,
        Err(e) => {
            csrf_token.wipe();
            auth_header.wipe();
            return Err(e);
        }
    };
    if pin_status != 200 {
        csrf_token.wipe();
        auth_header.wipe();
        return Err(format!("Sunshine /api/pin returned HTTP {pin_status}"));
    }
    let pin_json: serde_json::Value = serde_json::from_str(&pin_body).map_err(|e| e.to_string())?;
    let paired = pin_json
        .get("status")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !paired {
        return Ok(SubmitPairingPinResponse {
            paired: false,
            client_uuid: None,
            applied_permissions: Vec::new(),
            message: "Sunshine rejected PIN or pairing timed out".into(),
        });
    }

    let mut client_uuid = None;
    let mut applied_permissions = Vec::new();
    let allowed_perms = [
        "clipboard_read",
        "clipboard_write",
        "file_upload",
        "file_download",
        "mic",
    ];
    let wanted_perms: Vec<String> = req
        .permissions
        .iter()
        .filter(|p| allowed_perms.contains(&p.as_str()))
        .cloned()
        .collect();

    if !wanted_perms.is_empty() {
        let (list_status, list_body) = pinned_admin_https_request(
            local_port,
            &cert_sha,
            "GET",
            "/api/clients/list",
            &auth_header,
            None,
            None,
        )
        .await?;
        if list_status != 200 {
            return Err(format!(
                "Client paired cleanly, but GET /api/clients/list failed with HTTP {list_status} while granting permissions"
            ));
        }
        let list_json: serde_json::Value = serde_json::from_str(&list_body)
            .map_err(|e| format!("Client paired, but invalid JSON from /api/clients/list: {e}"))?;
        let arr = list_json
            .get("named_certs")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                "Client paired, but /api/clients/list response missed named_certs".to_string()
            })?;
        let uuid = arr
            .iter()
            .rev()
            .find(|c| c.get("name").and_then(|v| v.as_str()) == Some(client_name))
            .or_else(|| arr.last())
            .and_then(|c| c.get("uuid"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                "Client paired, but UUID could not be resolved in /api/clients/list to apply permissions"
                    .to_string()
            })?;
        client_uuid = Some(uuid.to_string());
        let perm_payload = serde_json::json!({
            "uuid": uuid,
            "permissions": wanted_perms,
        })
        .to_string();
        let (p_status, p_body) = pinned_admin_https_request(
            local_port,
            &cert_sha,
            "POST",
            "/api/clients/permissions",
            &auth_header,
            Some(&csrf_token),
            Some(&perm_payload),
        )
        .await?;
        if p_status != 200 {
            return Err(format!(
                "Client paired (UUID {uuid}), but POST /api/clients/permissions failed with HTTP {p_status}: {}",
                p_body.trim()
            ));
        }
        let p_json: serde_json::Value = serde_json::from_str(&p_body).map_err(|e| {
            format!(
                "Client paired (UUID {uuid}), but invalid JSON from /api/clients/permissions: {e}"
            )
        })?;
        if p_json.get("status").and_then(|v| v.as_bool()) != Some(true) {
            return Err(format!(
                "Client paired (UUID {uuid}), but Sunshine rejected permission update: {p_body}"
            ));
        }
        if let Some(perms) = p_json.get("permissions").and_then(|v| v.as_array()) {
            applied_permissions = perms
                .iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect();
        }
    }

    auth_header.wipe();
    csrf_token.wipe();
    emit.emit("pairing", "ok", "Client paired and permissions updated");
    Ok(SubmitPairingPinResponse {
        paired: true,
        client_uuid,
        applied_permissions,
        message: "Pairing completed; close 47989/tcp to lock down host".into(),
    })
}

async fn fetch_latest_pairing_id(
    local_port: u16,
    cert_sha: &str,
    auth_header: &str,
) -> Result<String, String> {
    let (status, body) = pinned_admin_https_request(
        local_port,
        cert_sha,
        "GET",
        "/api/pin",
        auth_header,
        None,
        None,
    )
    .await?;
    if status != 200 {
        return Err(format!("GET /api/pin failed with HTTP {status}"));
    }
    let val: serde_json::Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
    let id = val
        .get("pairings")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.last())
        .and_then(|item| item.get("id"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            "No pending pairing request found on Sunshine. Add the host IP in Moonlight first so Moonlight initiates pairing.".to_string()
        })?;
    Ok(id.to_string())
}

/// Terminates the SSH tunnel, closes 47989/tcp (if authorized), and re-probes host security.
pub async fn close_pairing_session(
    mgr: &PairingManager,
    req: &ClosePairingRequest,
    emit: &ProgressEmitter,
) -> Result<ClosePairingResponse, String> {
    close_pairing_session_with_auth(mgr, req, None, emit).await
}

/// Terminates the SSH tunnel, closes 47989/tcp (optionally using an ephemeral `sudo -S` secret), and re-probes host.
pub async fn close_pairing_session_with_auth(
    mgr: &PairingManager,
    req: &ClosePairingRequest,
    sudo_pw: Option<SudoSecret>,
    emit: &ProgressEmitter,
) -> Result<ClosePairingResponse, String> {
    let session = {
        let mut guard = mgr
            .sessions
            .lock()
            .map_err(|_| "lock poisoned".to_string())?;
        guard
            .remove(&req.session_id)
            .ok_or_else(|| "Unknown or already closed pairing session".to_string())?
    };

    let close_cmds = session.close_cmds.clone();
    let mut firewall_closed_automatically = false;
    let mut needs_sudo_prompt = false;
    let mut auth_error = None;
    let mut terminal_launcher_path = None;
    if !req.dry_run && req.execute_sudo_firewall && !close_cmds.is_empty() {
        let (outcome, launcher) = run_pairing_firewall_ssh_with_auth(
            &session.ssh_target,
            session.require_pq_ssh,
            session.strict_ssh_host_key,
            &close_cmds,
            "ssh-pairing-close",
            sudo_pw,
            emit,
        )
        .await;
        firewall_closed_automatically = outcome.applied;
        needs_sudo_prompt = outcome.needs_sudo_prompt;
        auth_error = outcome.auth_error;
        terminal_launcher_path = launcher;
    }

    let host = session.host.clone();
    let ssh_target = session.ssh_target.clone();
    let require_pq_ssh = session.require_pq_ssh;
    let strict_ssh_host_key = session.strict_ssh_host_key;
    drop(session); // Explicitly drops & kills tunnel_child

    let post_probe = if !req.dry_run {
        probe_host(&HostProbeRequest {
            host,
            https_port: 47984,
            http_port: 47989,
            webui_port: 47990,
            rtsp_port: 48010,
            ssh_target: Some(ssh_target),
            require_pq_ssh,
            strict_ssh_host_key,
            ssh_cert_path: None,
        })
        .await
        .ok()
    } else {
        None
    };

    emit.finish("pairing", true, "Pairing SSH tunnel closed");
    Ok(ClosePairingResponse {
        closed: true,
        close_firewall_commands: close_cmds,
        firewall_closed_automatically,
        post_lockdown_probe: post_probe,
        needs_sudo_prompt,
        auth_error,
        terminal_launcher_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_target_hint_rejects_parent_traversal() {
        let home = Path::new("/Users/user");
        assert!(expand_target_hint("~/../evil", home).is_err());
        assert!(expand_target_hint(r"%LOCALAPPDATA%\..\evil", home).is_err());
        assert!(expand_target_hint("/opt/../etc/passwd", home).is_err());
        assert_eq!(
            expand_target_hint("~/.config/sds-host-sunshine/sunshine.conf", home).unwrap(),
            PathBuf::from("/Users/user/.config/sds-host-sunshine/sunshine.conf")
        );
    }

    #[test]
    fn ssh_base_args_enforce_forwarding_and_local_command_hardening() {
        let args = ssh_base_args(true, true);
        assert!(args.contains(&"ForwardAgent=no".to_string()));
        assert!(args.contains(&"ClearAllForwardings=yes".to_string()));
        assert!(args.contains(&"PermitLocalCommand=no".to_string()));
        assert!(args.contains(&"StrictHostKeyChecking=yes".to_string()));

        let tunnel_args = ssh_base_args_for_forwarding(true, false, true);
        assert!(tunnel_args.contains(&"ForwardAgent=no".to_string()));
        assert!(tunnel_args.contains(&"ClearAllForwardings=no".to_string()));
        assert!(tunnel_args.contains(&"PermitLocalCommand=no".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn payload_install_stops_on_a_host_that_takes_only_signed_releases() {
        use crate::fleet::ATTESTED_ONLY_MARKER;

        let dir = tempfile::tempdir().unwrap();
        let script = render_root_apply_script(
            Some("user"),
            Some("/home/user"),
            &[
                refuse_attested_only_host_cmd(dir.path().to_str().unwrap()),
                "echo installed".into(),
            ],
        );
        let run = || {
            let out = std::process::Command::new("bash")
                .args(["-c", &script])
                .output()
                .unwrap();
            (
                out.status.success(),
                String::from_utf8_lossy(&out.stdout).trim().to_string(),
                String::from_utf8_lossy(&out.stderr).to_string(),
            )
        };
        assert_eq!(run(), (true, "installed".into(), String::new()));

        let marker = dir.path().join(ATTESTED_ONLY_MARKER);
        std::os::unix::fs::symlink("missing", &marker).unwrap();
        for _ in 0..2 {
            let (ok, stdout, stderr) = run();
            assert!(!ok && stdout.is_empty(), "{stdout}");
            assert!(stderr.contains("fleet-install-release"), "{stderr}");
            let _ = fs::remove_file(&marker);
            fs::write(&marker, "x").unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn ssh_deploy_stops_on_a_marked_host_before_it_writes_anything() {
        let dir = tempfile::tempdir().unwrap();
        let (home, inst) = (dir.path().join("home"), dir.path().join("inst"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&inst).unwrap();
        fs::write(inst.join(crate::fleet::ATTESTED_ONLY_MARKER), "x").unwrap();
        let run = |has_archive: bool| {
            let cmd =
                build_remote_stage_dirs_cmd("sds-test", inst.to_str().unwrap(), "", has_archive);
            std::process::Command::new("/bin/sh")
                .args(["-c", &cmd])
                .env("HOME", &home)
                .output()
                .unwrap()
        };
        let refused = run(true);
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("fleet-install-release"));
        assert_eq!(fs::read_dir(&home).unwrap().count(), 0);

        // Configuration alone does not replace Sunshine.
        assert!(run(false).status.success());
        assert!(home
            .join(".local/share/sds-installer-stage/sds-test")
            .is_dir());
    }

    #[test]
    fn daemon_reload_precedence_does_not_swallow_prior_install_failure() {
        use crate::config_gen::{EncoderKind, FirewallBackend};
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let bundle = generate_host_bundle(&HostConfigParams {
            tailnet_client_ips: Vec::new(),
            instance_name: "sds-test".into(),
            controller_ip: "192.168.10.20".into(),
            profile: HostProfileKind::LinuxVirtualWayland,
            display: ":97".into(),
            resolution: "1920x1080".into(),
            encoder: EncoderKind::Auto,
            render_device: None,
            enable_clipboard: true,
            enable_file_transfer: true,
            enable_native_file_clipboard: true,
            enable_mic: true,
            enable_dual_display: false,
            desktop_privileges: DesktopPrivilegeMode::AllowSudo,
            firewall_backend: FirewallBackend::Ufw,
            require_cnsa2: true,
            install_dir: None,
        })
        .unwrap();

        let cmd_str = build_remote_user_unit_install_cmd(&bundle, DesktopPrivilegeMode::AllowSudo);
        assert!(
            cmd_str.ends_with("&& (systemctl --user daemon-reload || true)"),
            "unexpected command tail: {cmd_str}"
        );

        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();

        // Failing `install` shim must cause the whole `&&` chain to fail (not swallowed by `|| true`)
        let fail_install = bin_dir.join("install");
        fs::write(&fail_install, "#!/bin/sh\nexit 42\n").unwrap();
        let fail_systemctl = bin_dir.join("systemctl");
        fs::write(&fail_systemctl, "#!/bin/sh\nexit 1\n").unwrap();
        #[cfg(unix)]
        {
            fs::set_permissions(&fail_install, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&fail_systemctl, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path_with_shim = format!("{}:/usr/bin:/bin", bin_dir.display());
        let out_fail = std::process::Command::new("/bin/sh")
            .args(["-c", &cmd_str])
            .env("HOME", &home)
            .env("PATH", &path_with_shim)
            .output()
            .unwrap();
        assert!(
            !out_fail.status.success(),
            "prior install failure was swallowed! status={:?} stdout={} stderr={} cmd={cmd_str}",
            out_fail.status,
            String::from_utf8_lossy(&out_fail.stdout),
            String::from_utf8_lossy(&out_fail.stderr),
        );

        // Passing `install` shim + failing `systemctl` must succeed because `(systemctl --user daemon-reload || true)`
        fs::write(&fail_install, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&fail_install, fs::Permissions::from_mode(0o755)).unwrap();
        let out_ok = std::process::Command::new("/bin/sh")
            .args(["-c", &cmd_str])
            .env("HOME", &home)
            .env("PATH", &path_with_shim)
            .output()
            .unwrap();
        assert!(
            out_ok.status.success(),
            "systemctl failure should be tolerated: {}",
            String::from_utf8_lossy(&out_ok.stderr)
        );
    }

    #[tokio::test]
    async fn submit_pairing_pin_preserves_auth_and_csrf_for_client_permissions() {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
        let cert_sha = sha256_der_hex(cert_der.as_ref());
        let server_cfg =
            rustls::ServerConfig::builder_with_provider(crate::probe::pq_only_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert_der],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(key_der),
                )
                .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let expected_auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("admin:secret")
        );
        let server_task = tokio::spawn(async move {
            for idx in 0..5 {
                let (sock, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(sock).await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = tokio::io::AsyncReadExt::read(&mut tls, &mut buf)
                    .await
                    .unwrap();
                let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                let auth_ok = req_str
                    .lines()
                    .any(|l| l.trim() == format!("Authorization: {expected_auth}"));
                assert!(
                    auth_ok,
                    "step {idx} missing Authorization header: {req_str}"
                );

                let body = if req_str.starts_with("GET /api/csrf-token ") {
                    r#"{"csrf_token":"csrf-123"}"#
                } else if req_str.starts_with("GET /api/pin ") {
                    r#"{"pairings":[{"id":"pair-1","name":"Mac"}]}"#
                } else if req_str.starts_with("POST /api/pin ") {
                    assert!(req_str.contains("X-CSRF-Token: csrf-123"));
                    r#"{"status":true}"#
                } else if req_str.starts_with("GET /api/clients/list ") {
                    r#"{"named_certs":[{"name":"Mac","uuid":"uuid-mac-1"}]}"#
                } else if req_str.starts_with("POST /api/clients/permissions ") {
                    assert!(req_str.contains("X-CSRF-Token: csrf-123"));
                    r#"{"status":true,"permissions":["clipboard_read","mic"]}"#
                } else {
                    panic!("unexpected request {idx}: {req_str}");
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                tokio::io::AsyncWriteExt::write_all(&mut tls, resp.as_bytes())
                    .await
                    .unwrap();
                let _ = tokio::io::AsyncWriteExt::shutdown(&mut tls).await;
            }
        });

        let mgr = PairingManager::new();
        {
            let mut guard = mgr.sessions.lock().unwrap();
            guard.insert(
                "sess-1".into(),
                ActivePairingSession {
                    host: "127.0.0.1".into(),
                    ssh_target: "user@192.168.10.50".into(),
                    require_pq_ssh: true,
                    strict_ssh_host_key: false,
                    local_port: port,
                    cert_sha256_hex: cert_sha,
                    close_cmds: Vec::new(),
                    tunnel_child: None,
                },
            );
        }

        let emit = ProgressEmitter::new(None);
        let res = submit_pairing_pin(
            &mgr,
            &SubmitPairingPinRequest {
                session_id: "sess-1".into(),
                pin: "1234".into(),
                client_name: "Mac".into(),
                pairing_id: None,
                admin_user: "admin".into(),
                admin_pass: "secret".into(),
                permissions: vec!["clipboard_read".into(), "mic".into()],
            },
            &emit,
        )
        .await
        .unwrap();

        assert!(res.paired);
        assert_eq!(res.client_uuid.as_deref(), Some("uuid-mac-1"));
        assert_eq!(res.applied_permissions, vec!["clipboard_read", "mic"]);
        server_task.await.unwrap();
    }

    #[test]
    fn upgrade_sunshine_conf_backs_up_safely_and_rotates_non_cnsa2_certs() {
        use crate::config_gen::{EncoderKind, FirewallBackend};

        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let conf_dir = home.join(".config/sds-host-sunshine");
        let cred_dir = conf_dir.join("config/sunshine/credentials");
        fs::create_dir_all(&cred_dir).unwrap();

        let conf_path = conf_dir.join("sunshine.conf");
        fs::write(&conf_path, "require_cnsa2 = disabled\n").unwrap();

        // Generate a P-256 non-CNSA-2.0 certificate using rcgen
        let kp_p256 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params_p256 = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let cert_p256 = params_p256.self_signed(&kp_p256).unwrap();
        let legacy_pem = cert_p256.pem();
        assert!(!is_pem_cert_cnsa2_compliant(&legacy_pem));

        // P-384 certificate must pass compliance check and NOT be rotated
        let kp_p384 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let params_p384 = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let cert_p384 = params_p384.self_signed(&kp_p384).unwrap();
        assert!(is_pem_cert_cnsa2_compliant(&cert_p384.pem()));

        let cacert = cred_dir.join("cacert.pem");
        let cakey = cred_dir.join("cakey.pem");
        fs::write(&cacert, &legacy_pem).unwrap();
        fs::write(&cakey, kp_p256.serialize_pem()).unwrap();

        let bundle = generate_host_bundle(&HostConfigParams {
            tailnet_client_ips: Vec::new(),
            instance_name: "sds-host".into(),
            controller_ip: "192.168.10.20".into(),
            profile: HostProfileKind::LinuxVirtualWayland,
            display: ":97".into(),
            resolution: "1920x1080".into(),
            encoder: EncoderKind::Auto,
            render_device: None,
            enable_clipboard: true,
            enable_file_transfer: true,
            enable_native_file_clipboard: true,
            enable_mic: true,
            enable_dual_display: false,
            desktop_privileges: DesktopPrivilegeMode::AllowSudo,
            firewall_backend: FirewallBackend::Ufw,
            require_cnsa2: true,
            install_dir: None,
        })
        .unwrap();

        let conf_file = bundle.files.get("sunshine.conf").unwrap();
        let emit = ProgressEmitter::new(None);
        install_local_generated_file(conf_file, home, false, &emit).unwrap();

        let updated_conf = fs::read_to_string(&conf_path).unwrap();
        assert!(updated_conf.contains("require_cnsa2 = enabled"));
        assert!(fs::read_dir(&conf_dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e
                .file_name()
                .to_string_lossy()
                .starts_with("sunshine.conf.bak.")));
        assert!(!cacert.exists());
        assert!(!cakey.exists());
        assert!(fs::read_dir(&cred_dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e
                .file_name()
                .to_string_lossy()
                .starts_with("cacert.pem.legacy.bak.")));
        assert!(fs::read_dir(&cred_dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e
                .file_name()
                .to_string_lossy()
                .starts_with("cakey.pem.legacy.bak.")));

        // Re-running with compliant P-384 credentials keeps them intact
        fs::write(&cacert, cert_p384.pem()).unwrap();
        fs::write(&cakey, kp_p384.serialize_pem()).unwrap();
        install_local_generated_file(conf_file, home, false, &emit).unwrap();
        assert!(cacert.exists());
        assert!(cakey.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bak_conf = fs::read_dir(&conf_dir)
                .unwrap()
                .filter_map(Result::ok)
                .find(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .starts_with("sunshine.conf.bak.")
                })
                .unwrap()
                .path();
            assert_eq!(
                fs::metadata(bak_conf).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        // Corrupt/non-UTF-8 cacert.pem must also rotate cleanly rather than being skipped.
        fs::write(&cacert, [0xFFu8, 0x00, 0xFE, 0x30]).unwrap();
        fs::write(&cakey, kp_p256.serialize_pem()).unwrap();
        install_local_generated_file(conf_file, home, false, &emit).unwrap();
        assert!(!cacert.exists());
        assert!(!cakey.exists());

        // Remote shell script check: 512-bit/1024-bit RSA certs & SHA-256 sigs must fail check and rotate;
        // unknown signature OIDs must fail DER check.
        assert!(!is_der_cert_cnsa2_compliant(&[
            0x30, 0x03, 0x02, 0x01, 0x00
        ]));
        let remote_cmd =
            build_remote_user_unit_install_cmd(&bundle, DesktopPrivilegeMode::AllowSudo);
        assert!(remote_cmd.contains("307[2-9]|30[89][0-9]|3[1-9][0-9]{2}"));
        assert!(remote_cmd.contains("grep -Eiq 'Signature Algorithm: .*(md5|sha1|sha224|sha256)'"));
        assert!(remote_cmd.contains("[ ! -L \"$crt.legacy.bak.$ts\" ]"));
    }
}
