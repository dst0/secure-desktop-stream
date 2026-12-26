//! CLI command definitions and execution handlers for `sds-installer`.

use crate::archive::{
    extract_archive_auto, inspect_binary_header, verify_archive_file, write_atomic, BinaryFormat,
    ExtractionLimits, MAX_ARCHIVE_BYTES,
};
use crate::attested::{
    install_attested_release, install_latest_attested_release, AttestedInstallRequest, ReleaseId,
};
use crate::config_gen::{
    generate_host_bundle, DesktopPrivilegeMode, EncoderKind, FirewallBackend, HostConfigParams,
    HostProfileKind,
};
use crate::deps::{
    check_dependencies, install_missing_dependencies, DependencyCheckRequest,
    DependencyInstallRequest, DependencyRole,
};
use crate::elevation::SudoSecret;
use crate::fleet::{
    apply_macos_client_swap, collect_fleet_status, run_fleet_update, save_host_ssh_override,
    FleetEvent, FleetHostSpec, FleetUpdateRequest,
};
use crate::installer_ops::{
    deploy_host_ssh_with_auth, install_client, install_host_local_with_auth,
    verify_signed_release_cli, ClientInstallRequest, ClientSource, InstallScope,
    LocalHostInstallRequest, ProgressEmitter, ProgressEvent, SshDeployRequest,
};
use crate::native_gui::run_native_gui;
use crate::platform::{collect_preflight, current_os, detect_repo_root};
use crate::probe::{probe_host, HostProbeRequest, HostProbeVerdict};
use crate::tui::run_tui;
use crate::ui_state::{select_ui_launch_mode, UiLaunchMode};
use crate::uninstall::{run_uninstall, UninstallComponent, UninstallRequest};
use clap::{Parser, Subcommand, ValueEnum};
use std::env;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;
use tokio::runtime::Runtime;
use tokio::sync::broadcast;

#[derive(Debug, Parser)]
#[command(
    name = "sds-installer",
    version,
    about = "Cross-platform hardened installer, dependency manager, uninstaller & fleet orchestrator for Secure Desktop Stream"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ProfileArg {
    LinuxVirtualWayland,
    LinuxVirtualX11,
    LinuxPhysicalX11,
    LinuxPhysicalGnome,
    WindowsHost,
}

impl From<ProfileArg> for HostProfileKind {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::LinuxVirtualWayland => Self::LinuxVirtualWayland,
            ProfileArg::LinuxVirtualX11 => Self::LinuxVirtualX11,
            ProfileArg::LinuxPhysicalX11 => Self::LinuxPhysicalX11,
            ProfileArg::LinuxPhysicalGnome => Self::LinuxPhysicalGnome,
            ProfileArg::WindowsHost => Self::WindowsHost,
        }
    }
}

fn resolve_require_cnsa2(_require_cnsa2: bool, no_require_cnsa2: bool) -> bool {
    !no_require_cnsa2
}

fn resolve_dual_display(
    profile: HostProfileKind,
    dual_display: bool,
    no_dual_display: bool,
) -> bool {
    if !profile.is_virtual_linux() {
        return false;
    }
    if dual_display {
        true
    } else if no_dual_display {
        false
    } else {
        profile.default_dual_display()
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum EncoderArg {
    Auto,
    Vaapi,
    Nvenc,
    Amf,
    Quicksync,
    Software,
}

impl From<EncoderArg> for EncoderKind {
    fn from(value: EncoderArg) -> Self {
        match value {
            EncoderArg::Auto => Self::Auto,
            EncoderArg::Vaapi => Self::Vaapi,
            EncoderArg::Nvenc => Self::Nvenc,
            EncoderArg::Amf => Self::Amf,
            EncoderArg::Quicksync => Self::Quicksync,
            EncoderArg::Software => Self::Software,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum FirewallArg {
    Auto,
    Ufw,
    Firewalld,
    Nftables,
    Windows,
}

impl From<FirewallArg> for FirewallBackend {
    fn from(value: FirewallArg) -> Self {
        match value {
            FirewallArg::Auto => Self::Auto,
            FirewallArg::Ufw => Self::Ufw,
            FirewallArg::Firewalld => Self::Firewalld,
            FirewallArg::Nftables => Self::Nftables,
            FirewallArg::Windows => Self::Windows,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ScopeArg {
    User,
    System,
}

impl From<ScopeArg> for InstallScope {
    fn from(value: ScopeArg) -> Self {
        match value {
            ScopeArg::User => Self::User,
            ScopeArg::System => Self::System,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum DesktopPrivilegesArg {
    AllowSudo,
    NoNewPrivileges,
}

impl From<DesktopPrivilegesArg> for DesktopPrivilegeMode {
    fn from(value: DesktopPrivilegesArg) -> Self {
        match value {
            DesktopPrivilegesArg::AllowSudo => Self::AllowSudo,
            DesktopPrivilegesArg::NoNewPrivileges => Self::NoNewPrivileges,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum DepRoleArg {
    Client,
    ClientBuild,
    HostVirtualWayland,
    HostVirtual,
    HostPhysical,
    HostPhysicalGnome,
    HostWindows,
    HostBuild,
    InstallerBuild,
    All,
}

impl From<DepRoleArg> for DependencyRole {
    fn from(value: DepRoleArg) -> Self {
        match value {
            DepRoleArg::Client => Self::Client,
            DepRoleArg::ClientBuild => Self::ClientBuild,
            DepRoleArg::HostVirtualWayland => Self::HostVirtualWayland,
            DepRoleArg::HostVirtual => Self::HostVirtual,
            DepRoleArg::HostPhysical => Self::HostPhysical,
            DepRoleArg::HostPhysicalGnome => Self::HostPhysicalGnome,
            DepRoleArg::HostWindows => Self::HostWindows,
            DepRoleArg::HostBuild => Self::HostBuild,
            DepRoleArg::InstallerBuild => Self::InstallerBuild,
            DepRoleArg::All => Self::All,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum UninstallComponentArg {
    All,
    Client,
    Host,
    Installer,
}

impl From<UninstallComponentArg> for UninstallComponent {
    fn from(value: UninstallComponentArg) -> Self {
        match value {
            UninstallComponentArg::All => Self::All,
            UninstallComponentArg::Client => Self::Client,
            UninstallComponentArg::Host => Self::Host,
            UninstallComponentArg::Installer => Self::Installer,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum DepsAction {
    /// Check required and optional runtime/build dependencies locally or over PQ SSH
    Check {
        #[arg(long, value_enum, default_value = "all")]
        role: DepRoleArg,
        #[arg(long)]
        ssh: Option<String>,
        #[arg(long)]
        no_require_pq_ssh: bool,
        #[arg(long)]
        strict_ssh_host_key: bool,
        #[arg(long)]
        json: bool,
    },
    /// Install missing allowlisted runtime/build dependencies automatically (or preview with --dry-run)
    Install {
        #[arg(long, value_enum, default_value = "all")]
        role: DepRoleArg,
        #[arg(long)]
        ssh: Option<String>,
        #[arg(long)]
        no_require_pq_ssh: bool,
        #[arg(long)]
        strict_ssh_host_key: bool,
        #[arg(long)]
        include_optional: bool,
        #[arg(long)]
        execute_sudo: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Launch the pure CPU software-rendered iced GUI wizard (tiny-skia, zero GPU/WebView/HTML)
    Gui {
        #[arg(long)]
        repo_root: Option<PathBuf>,
    },
    /// Launch the pure native Ratatui terminal wizard (for headless Linux / SSH sessions)
    Tui {
        #[arg(long)]
        repo_root: Option<PathBuf>,
    },
    /// Inspect local OS, architecture, SSH PQ support, GPU devices, and existing installs
    Preflight {
        #[arg(long)]
        repo_root: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Check or automatically install required runtime & build dependencies
    Deps {
        #[command(subcommand)]
        action: DepsAction,
    },
    /// Cryptographically probe a host for PQ TLS 1.3 (X25519MLKEM768) and firewall hygiene
    Probe {
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 47984)]
        port: u16,
        #[arg(long, default_value_t = 47989)]
        http_port: u16,
        #[arg(long, default_value_t = 47990)]
        webui_port: u16,
        #[arg(long, default_value_t = 48010)]
        rtsp_port: u16,
        #[arg(long)]
        ssh: Option<String>,
        #[arg(long)]
        no_require_pq_ssh: bool,
        #[arg(long)]
        strict_ssh_host_key: bool,
        #[arg(long)]
        cert_path: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Generate hardened Sunshine configs, systemd units, and firewall rules to a directory
    GenConfig {
        #[arg(long, value_enum)]
        profile: ProfileArg,
        #[arg(long)]
        controller_ip: String,
        /// Tailscale client address (100.64.0.0/10) to allow through the host firewall, for remote
        /// access via a SNAT-free subnet router; repeatable
        #[arg(long = "tailnet-client-ip", value_name = "IP")]
        tailnet_client_ip: Vec<String>,
        #[arg(long, default_value = "sds-host")]
        instance_name: String,
        #[arg(long, default_value = ":97")]
        display: String,
        #[arg(long, default_value = "1920x1080")]
        resolution: String,
        #[arg(long, value_enum, default_value = "auto")]
        encoder: EncoderArg,
        #[arg(long)]
        render_device: Option<String>,
        #[arg(long, value_enum, default_value = "auto")]
        firewall: FirewallArg,
        #[arg(long)]
        no_clipboard: bool,
        #[arg(long)]
        no_file_transfer: bool,
        #[arg(long)]
        no_native_file_clipboard: bool,
        #[arg(long)]
        no_mic: bool,
        #[arg(long, conflicts_with = "no_dual_display")]
        dual_display: bool,
        #[arg(long, conflicts_with = "dual_display")]
        no_dual_display: bool,
        #[arg(long, conflicts_with = "no_require_cnsa2")]
        require_cnsa2: bool,
        #[arg(long, conflicts_with = "require_cnsa2")]
        no_require_cnsa2: bool,
        #[arg(long, value_enum, default_value = "allow-sudo")]
        desktop_privileges: DesktopPrivilegesArg,
        #[arg(long)]
        out: PathBuf,
    },
    /// Install or build the Moonlight Secure Desktop client
    InstallClient {
        #[arg(long)]
        archive: Option<String>,
        #[arg(long)]
        release_url: Option<String>,
        #[arg(long)]
        sha256: Option<String>,
        #[arg(long)]
        from_source: bool,
        #[arg(long)]
        repo_root: Option<String>,
        #[arg(long, value_enum, default_value = "user")]
        scope: ScopeArg,
        #[arg(long)]
        allow_unnotarized: bool,
        #[arg(long)]
        local_sign: Option<String>,
        #[arg(long)]
        auto_deps: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        pqc_manifest: Option<String>,
        #[arg(long)]
        pqc_sig_bundle: Option<String>,
        #[arg(long)]
        pqc_trust_policy: Option<String>,
        #[arg(long)]
        require_pqc_manifest: bool,
    },
    /// Verify a release archive against a dual-signed (ML-DSA-87+Ed25519 & SLH-DSA) manifest
    VerifyRelease {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        sig_bundle: PathBuf,
        #[arg(long)]
        trust_policy: PathBuf,
        #[arg(long)]
        archive: PathBuf,
        #[arg(long)]
        sha256: String,
    },
    /// Generate and install hardened host configuration locally
    InstallHost {
        #[arg(long, value_enum)]
        profile: ProfileArg,
        #[arg(long)]
        controller_ip: String,
        #[arg(long, default_value = "sds-host")]
        instance_name: String,
        #[arg(long, default_value = ":97")]
        display: String,
        #[arg(long, default_value = "1920x1080")]
        resolution: String,
        #[arg(long, value_enum, default_value = "auto")]
        encoder: EncoderArg,
        #[arg(long)]
        render_device: Option<String>,
        #[arg(long, value_enum, default_value = "auto")]
        firewall: FirewallArg,
        #[arg(long, value_enum, default_value = "allow-sudo")]
        desktop_privileges: DesktopPrivilegesArg,
        #[arg(long, conflicts_with = "no_dual_display")]
        dual_display: bool,
        #[arg(long, conflicts_with = "dual_display")]
        no_dual_display: bool,
        #[arg(long, conflicts_with = "no_require_cnsa2")]
        require_cnsa2: bool,
        #[arg(long, conflicts_with = "require_cnsa2")]
        no_require_cnsa2: bool,
        #[arg(long)]
        archive: Option<String>,
        #[arg(long)]
        sha256: Option<String>,
        #[arg(long)]
        from_source: bool,
        #[arg(long)]
        repo_root: Option<String>,
        #[arg(long)]
        with_storage_tools: bool,
        #[arg(long)]
        execute_sudo: bool,
        #[arg(long)]
        sudo_stdin: bool,
        #[arg(long)]
        auto_deps: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Deploy hardened Sunshine profile and verified payload over PQ SSH
    DeploySsh {
        #[arg(long)]
        ssh: String,
        #[arg(long)]
        host: String,
        #[arg(long)]
        controller_ip: String,
        #[arg(long, value_enum)]
        profile: ProfileArg,
        #[arg(long, default_value = "sds-host")]
        instance_name: String,
        #[arg(long, default_value = ":97")]
        display: String,
        #[arg(long, default_value = "1920x1080")]
        resolution: String,
        #[arg(long, value_enum, default_value = "auto")]
        encoder: EncoderArg,
        #[arg(long)]
        render_device: Option<String>,
        #[arg(long, value_enum, default_value = "auto")]
        firewall: FirewallArg,
        #[arg(long, value_enum, default_value = "allow-sudo")]
        desktop_privileges: DesktopPrivilegesArg,
        #[arg(long, conflicts_with = "no_dual_display")]
        dual_display: bool,
        #[arg(long, conflicts_with = "dual_display")]
        no_dual_display: bool,
        #[arg(long, conflicts_with = "no_require_cnsa2")]
        require_cnsa2: bool,
        #[arg(long, conflicts_with = "require_cnsa2")]
        no_require_cnsa2: bool,
        #[arg(long)]
        archive: Option<String>,
        #[arg(long)]
        sha256: Option<String>,
        #[arg(long)]
        no_require_pq_ssh: bool,
        #[arg(long)]
        strict_ssh_host_key: bool,
        #[arg(long)]
        with_storage_tools: bool,
        #[arg(long)]
        execute_sudo: bool,
        #[arg(long)]
        sudo_stdin: bool,
        #[arg(long)]
        auto_deps: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Uninstall Secure Desktop Stream components cleanly using allowlisted manifest checks
    Uninstall {
        #[arg(long, value_enum, default_value = "all")]
        component: UninstallComponentArg,
        #[arg(long, alias = "instance-name", default_value = "sds-host")]
        instance: String,
        #[arg(long)]
        purge_config: bool,
        #[arg(long)]
        keep_firewall: bool,
        #[arg(long)]
        ssh: Option<String>,
        #[arg(long)]
        no_require_pq_ssh: bool,
        #[arg(long)]
        strict_ssh_host_key: bool,
        #[arg(long)]
        execute_sudo: bool,
        #[arg(long)]
        user_only: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, short = 'y')]
        yes: bool,
        #[arg(long)]
        json: bool,
    },
    /// Verify archive SHA-256, safe member paths, and binary ELF/Mach-O/PE headers
    VerifyArchive {
        #[arg(long)]
        archive: PathBuf,
        #[arg(long)]
        sha256: String,
        #[arg(long)]
        platform: Option<String>,
    },
    /// Inspect reviewed origin/main commits, all paired Linux hosts, and local Mac client status
    FleetStatus {
        #[arg(long)]
        repo_root: Option<PathBuf>,
        #[arg(long)]
        hosts_file: Option<PathBuf>,
        #[arg(long)]
        hosts_stdin: bool,
        #[arg(long)]
        build_ssh: Option<String>,
        #[arg(long)]
        no_fetch: bool,
        #[arg(long)]
        strict_ssh_host_key: bool,
        #[arg(long, value_enum, default_value = "user")]
        scope: ScopeArg,
        #[arg(long)]
        dest_app: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Build once from reviewed origin/main and deploy/verify all hosts (+ optional Mac client self-update)
    FleetUpdate {
        #[arg(long)]
        repo_root: Option<PathBuf>,
        #[arg(long)]
        hosts_file: Option<PathBuf>,
        #[arg(long)]
        hosts_stdin: bool,
        #[arg(long)]
        build_ssh: Option<String>,
        #[arg(long, default_value_t = 4)]
        cpus: u32,
        #[arg(long)]
        no_hosts: bool,
        #[arg(long)]
        include_client: bool,
        #[arg(long)]
        run_host_tests: bool,
        #[arg(long)]
        no_fetch: bool,
        #[arg(long)]
        strict_ssh_host_key: bool,
        #[arg(long, value_enum, default_value = "user")]
        scope: ScopeArg,
        #[arg(long)]
        dest_app: Option<PathBuf>,
        #[arg(long)]
        moonlight_pid: Option<u32>,
        #[arg(long)]
        cancel_file: Option<PathBuf>,
        #[arg(long)]
        ndjson: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        force: bool,
    },
    /// Install a Sunshine release that GitHub Actions built and signed from a reviewed commit
    FleetInstallRelease {
        /// SSH alias of the host
        #[arg(long)]
        host: String,
        /// Full id of the commit on main that the reviewed pull request was merged as
        #[arg(
            long,
            required_unless_present = "latest",
            requires = "sha256",
            conflicts_with = "latest"
        )]
        commit: Option<String>,
        /// SHA-256 of the release archive; a file with another hash is refused
        #[arg(
            long,
            required_unless_present = "latest",
            requires = "commit",
            conflicts_with = "latest"
        )]
        sha256: Option<String>,
        /// Automatically discover and verify the latest signed Sunshine host GitHub Release
        #[arg(long, conflicts_with_all = ["commit", "sha256"])]
        latest: bool,
        #[arg(long)]
        repo_root: Option<PathBuf>,
        #[arg(long)]
        strict_ssh_host_key: bool,
        /// Check the archive, its build provenance and the host, but install nothing
        #[arg(long)]
        dry_run: bool,
    },
    /// Save an optional per-host SSH target override into fleet-hosts.json
    FleetSaveHost {
        #[arg(long, default_value = "")]
        uuid: String,
        #[arg(long)]
        host_ip: String,
        #[arg(long)]
        ssh: String,
        #[arg(long)]
        install_dir: Option<String>,
        #[arg(long)]
        service_name: Option<String>,
    },
    /// Wait for Moonlight to exit, atomically swap staged .app bundle, and relaunch with crash rollback
    ApplyClientSwap {
        #[arg(long)]
        staged_app: PathBuf,
        #[arg(long)]
        dest_app: PathBuf,
        #[arg(long)]
        wait_pid: Option<u32>,
        #[arg(long)]
        relaunch: bool,
    },
}

fn spawn_cli_log_printer() -> ProgressEmitter {
    let (tx, mut rx) = broadcast::channel::<ProgressEvent>(128);
    tokio::spawn(async move {
        while let Ok(ev) = rx.recv().await {
            println!("[{}] [{}] {}", ev.level, ev.step, ev.message);
        }
    });
    ProgressEmitter::new(Some(tx))
}

fn read_sudo_secret_from_stdin(enabled: bool) -> Result<Option<SudoSecret>, String> {
    if !enabled {
        return Ok(None);
    }
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("read stdin line: {e}"))?;
    let secret = SudoSecret::from_owned(line);
    if secret.is_none() {
        return Err("Empty sudo password on stdin".into());
    }
    Ok(secret)
}

fn has_linux_display() -> bool {
    !env::var("DISPLAY").unwrap_or_default().trim().is_empty()
        || !env::var("WAYLAND_DISPLAY")
            .unwrap_or_default()
            .trim()
            .is_empty()
}

fn is_ssh_session() -> bool {
    !env::var("SSH_CONNECTION")
        .unwrap_or_default()
        .trim()
        .is_empty()
        || !env::var("SSH_TTY").unwrap_or_default().trim().is_empty()
}

fn is_interactive_tty() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

fn resolve_default_launch() -> Option<Commands> {
    match select_ui_launch_mode(
        false,
        false,
        current_os(),
        has_linux_display(),
        is_ssh_session(),
        is_interactive_tty(),
    ) {
        UiLaunchMode::NativeGui => Some(Commands::Gui { repo_root: None }),
        UiLaunchMode::Tui => Some(Commands::Tui { repo_root: None }),
        UiLaunchMode::NonInteractiveCli => None,
    }
}

pub fn run_cli(cli: Cli) -> ExitCode {
    ExitCode::from(run_cli_status(cli))
}

/// Executes `sds-installer` CLI and returns the numeric exit status code.
pub fn run_cli_status(cli: Cli) -> u8 {
    let command = match cli.command {
        Some(cmd) => cmd,
        None => match resolve_default_launch() {
            Some(cmd) => cmd,
            None => {
                eprintln!(
                    "No desktop display or interactive TTY detected (headless / non-interactive shell)."
                );
                eprintln!(
                    "Run inside an interactive terminal with `sds-installer tui`, or use CLI subcommands:"
                );
                eprintln!(
                    "  sds-installer preflight | deps | gen-config | probe | install-client | install-host | deploy-ssh | uninstall | fleet-status | fleet-update"
                );
                return 2;
            }
        },
    };

    match command {
        Commands::Gui { repo_root } => {
            if current_os() == "linux" && !has_linux_display() {
                eprintln!("Cannot start desktop GUI: neither DISPLAY nor WAYLAND_DISPLAY is set.");
                eprintln!("Run `sds-installer tui` for the native terminal wizard instead.");
                return 2;
            }
            let detected_root = detect_repo_root(repo_root.as_deref());
            match run_native_gui(detected_root) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("Error starting native GUI: {e}");
                    1
                }
            }
        }
        Commands::Tui { repo_root } => {
            if !is_interactive_tty() {
                eprintln!("`sds-installer tui` requires an interactive terminal (TTY).");
                return 2;
            }
            let detected_root = detect_repo_root(repo_root.as_deref());
            match run_tui(detected_root) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("Error running native TUI: {e}");
                    1
                }
            }
        }
        Commands::Preflight { repo_root, json } => {
            let report = collect_preflight(repo_root.as_deref());
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
                );
            } else {
                println!(
                    "OS/Arch: {} / {} ({})",
                    report.os, report.arch, report.os_version
                );
                println!(
                    "Hostname: {} (headless={}, rosetta2={})",
                    report.hostname, report.is_headless, report.is_rosetta2
                );
                println!(
                    "SSH: {:?}, PQ KEX: {}",
                    report.ssh_version, report.pq_ssh_supported
                );
                println!(
                    "Cargo: {} ({:?})",
                    report.cargo_available, report.rustc_version
                );
                if let Some(ref lin) = report.linux {
                    println!(
                        "Linux distro: {} | pkexec: {} | missing host pkgs: {:?} | missing storage tools: {:?}",
                        lin.distro_family,
                        lin.pkexec_available,
                        lin.missing_host_packages,
                        lin.missing_storage_packages
                    );
                }
                for w in &report.warnings {
                    println!("  [{}] {}: {}", w.severity, w.code, w.title_en);
                }
            }
            0
        }
        Commands::Deps { action } => {
            let rt = match Runtime::new() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Failed starting Tokio runtime: {e}");
                    return 1;
                }
            };
            match action {
                DepsAction::Check {
                    role,
                    ssh,
                    no_require_pq_ssh,
                    strict_ssh_host_key,
                    json,
                } => {
                    let req = DependencyCheckRequest {
                        role: role.into(),
                        ssh_target: ssh,
                        require_pq_ssh: !no_require_pq_ssh,
                        strict_ssh_host_key,
                    };
                    match rt.block_on(check_dependencies(&req)) {
                        Ok(rep) => {
                            if json {
                                println!(
                                    "{}",
                                    serde_json::to_string_pretty(&rep)
                                        .unwrap_or_else(|_| "{}".into())
                                );
                            } else {
                                println!(
                                    "Target: {} ({}/{}, PM: {}) | Satisfied: {}",
                                    rep.target_label,
                                    rep.os,
                                    rep.arch,
                                    rep.package_manager.as_str(),
                                    rep.all_satisfied
                                );
                                for it in &rep.items {
                                    let mark = if it.present {
                                        "OK"
                                    } else if it.required {
                                        "MISSING"
                                    } else {
                                        "OPT"
                                    };
                                    let ver = it.detected_version.as_deref().unwrap_or("-");
                                    let pkg = it.package_name.as_deref().unwrap_or("-");
                                    println!("  [{mark}] {} (pkg={pkg}, ver={ver})", it.name);
                                }
                                if !rep.install_commands.is_empty() {
                                    println!(
                                        "\nInstall commands:\n  {}",
                                        rep.install_commands.join("\n  ")
                                    );
                                }
                            }
                            if rep.all_satisfied {
                                0
                            } else {
                                10
                            }
                        }
                        Err(e) => {
                            eprintln!("Dependency check failed: {e}");
                            1
                        }
                    }
                }
                DepsAction::Install {
                    role,
                    ssh,
                    no_require_pq_ssh,
                    strict_ssh_host_key,
                    include_optional,
                    execute_sudo,
                    dry_run,
                    json,
                } => {
                    let req = DependencyInstallRequest {
                        role: role.into(),
                        ssh_target: ssh,
                        require_pq_ssh: !no_require_pq_ssh,
                        strict_ssh_host_key,
                        include_optional,
                        execute_sudo,
                        dry_run,
                    };
                    match rt.block_on(async {
                        let emitter = spawn_cli_log_printer();
                        install_missing_dependencies(&req, &emitter).await
                    }) {
                        Ok(res) => {
                            if json {
                                println!(
                                    "{}",
                                    serde_json::to_string_pretty(&res)
                                        .unwrap_or_else(|_| "{}".into())
                                );
                            } else {
                                println!("{}", res.summary);
                                if !res.commands_executed_or_planned.is_empty() {
                                    println!(
                                        "Commands:\n  {}",
                                        res.commands_executed_or_planned.join("\n  ")
                                    );
                                }
                                if !res.elevated_commands.is_empty() {
                                    println!("Elevated:\n  {}", res.elevated_commands.join("\n  "));
                                }
                                if !res.manual_steps.is_empty() {
                                    println!("Manual steps:\n  {}", res.manual_steps.join("\n  "));
                                }
                            }
                            if res.ok || res.dry_run {
                                0
                            } else {
                                2
                            }
                        }
                        Err(e) => {
                            eprintln!("Dependency installation failed: {e}");
                            1
                        }
                    }
                }
            }
        }
        Commands::Probe {
            host,
            port,
            http_port,
            webui_port,
            rtsp_port,
            ssh,
            no_require_pq_ssh,
            strict_ssh_host_key,
            cert_path,
            json,
        } => {
            let req = HostProbeRequest {
                host,
                https_port: port,
                http_port,
                webui_port,
                rtsp_port,
                ssh_target: ssh,
                require_pq_ssh: !no_require_pq_ssh,
                strict_ssh_host_key,
                ssh_cert_path: cert_path,
            };
            let rt = match Runtime::new() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Failed starting Tokio runtime: {e}");
                    return 1;
                }
            };
            match rt.block_on(probe_host(&req)) {
                Ok(report) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
                        );
                    } else {
                        println!("Host: {} | Verdict: {:?}", report.host, report.verdict);
                        println!(
                            "PQ TLS 1.3: {} | Classical Rejected: {} | TLS 1.2 Rejected: {}",
                            report.pq_tls13_ok,
                            report.classical_kex_rejected,
                            report.tls12_rejected
                        );
                        println!(
                            "Ports: 47984={} 47989={} 47990={} 48010={}",
                            report.https_port_open,
                            report.port_47989_http_open,
                            report.port_47990_webui_open,
                            report.port_48010_rtsp_open
                        );
                        if let Some(ref fp) = report.cert_sha256_fingerprint {
                            println!("Cert SHA-256: {fp}");
                        }
                        println!(
                            "SSH fingerprint status: {:?}",
                            report.ssh_fingerprint_status
                        );
                    }
                    match report.verdict {
                        HostProbeVerdict::ReadyHardened => 0,
                        HostProbeVerdict::ReadyNeedsPairingLockdown => 10,
                        _ => 2,
                    }
                }
                Err(e) => {
                    eprintln!("Probe error: {e}");
                    1
                }
            }
        }
        Commands::GenConfig {
            profile,
            controller_ip,
            tailnet_client_ip,
            instance_name,
            display,
            resolution,
            encoder,
            render_device,
            firewall,
            no_clipboard,
            no_file_transfer,
            no_native_file_clipboard,
            no_mic,
            dual_display,
            no_dual_display,
            require_cnsa2,
            no_require_cnsa2,
            desktop_privileges,
            out,
        } => {
            let profile: HostProfileKind = profile.into();
            let params = HostConfigParams {
                tailnet_client_ips: tailnet_client_ip,
                instance_name,
                controller_ip,
                profile,
                display,
                resolution,
                encoder: encoder.into(),
                render_device,
                enable_clipboard: !no_clipboard,
                enable_file_transfer: !no_file_transfer,
                enable_native_file_clipboard: !no_native_file_clipboard,
                enable_mic: !no_mic,
                enable_dual_display: resolve_dual_display(profile, dual_display, no_dual_display),
                desktop_privileges: desktop_privileges.into(),
                firewall_backend: firewall.into(),
                require_cnsa2: resolve_require_cnsa2(require_cnsa2, no_require_cnsa2),
                install_dir: None,
            };
            match generate_host_bundle(&params) {
                Ok(bundle) => {
                    for file in bundle.files.values() {
                        let dest = out.join(&file.rel_path);
                        let exec = file.mode == "0755";
                        if let Err(e) = write_atomic(&dest, file.content.as_bytes(), exec) {
                            eprintln!("Failed writing {}: {e}", dest.display());
                            return 1;
                        }
                    }
                    let fw_json = serde_json::to_vec_pretty(&bundle.firewall).unwrap_or_default();
                    let _ = write_atomic(&out.join("firewall-commands.json"), &fw_json, false);
                    println!(
                        "Generated {} files for '{}' in {}",
                        bundle.files.len(),
                        bundle.profile.as_str(),
                        out.display()
                    );
                    0
                }
                Err(e) => {
                    eprintln!("Config generation error: {e}");
                    1
                }
            }
        }
        Commands::InstallClient {
            archive,
            release_url,
            sha256,
            from_source,
            repo_root,
            scope,
            allow_unnotarized,
            local_sign,
            auto_deps,
            dry_run,
            pqc_manifest,
            pqc_sig_bundle,
            pqc_trust_policy,
            require_pqc_manifest,
        } => {
            let source = if from_source {
                ClientSource::FromSource { repo_root }
            } else if let Some(path) = archive {
                let Some(digest) = sha256 else {
                    eprintln!("--sha256 is required with --archive");
                    return 2;
                };
                ClientSource::Archive {
                    path,
                    sha256: digest,
                }
            } else if let Some(url) = release_url {
                let Some(digest) = sha256 else {
                    eprintln!("--sha256 is required with --release-url");
                    return 2;
                };
                ClientSource::ReleaseUrl {
                    url,
                    sha256: digest,
                }
            } else {
                eprintln!("Specify one of --from-source, --archive, or --release-url");
                return 2;
            };

            let req = ClientInstallRequest {
                source,
                scope: scope.into(),
                allow_unnotarized,
                local_signing_identity: local_sign,
                auto_deps,
                dry_run,
                pqc_manifest_path: pqc_manifest,
                pqc_sig_bundle_path: pqc_sig_bundle,
                pqc_trust_policy_path: pqc_trust_policy,
                require_pqc_manifest,
            };
            let rt = match Runtime::new() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Failed starting Tokio runtime: {e}");
                    return 1;
                }
            };
            match rt.block_on(async {
                let emitter = spawn_cli_log_printer();
                install_client(&req, &emitter).await
            }) {
                Ok(res) => {
                    println!("{}", res.summary);
                    0
                }
                Err(e) => {
                    eprintln!("Client install failed: {e}");
                    1
                }
            }
        }
        Commands::VerifyRelease {
            manifest,
            sig_bundle,
            trust_policy,
            archive,
            sha256,
        } => match verify_signed_release_cli(
            &manifest,
            &sig_bundle,
            &trust_policy,
            &archive,
            &sha256,
        ) {
            Ok(m) => {
                println!(
                    "Verified PQC signed release manifest version={} revision={}",
                    m.version, m.revision
                );
                0
            }
            Err(e) => {
                eprintln!("Signed release verification failed: {e}");
                1
            }
        },
        Commands::InstallHost {
            profile,
            controller_ip,
            instance_name,
            display,
            resolution,
            encoder,
            render_device,
            firewall,
            desktop_privileges,
            dual_display,
            no_dual_display,
            require_cnsa2,
            no_require_cnsa2,
            archive,
            sha256,
            from_source,
            repo_root,
            with_storage_tools,
            execute_sudo,
            sudo_stdin,
            auto_deps,
            dry_run,
        } => {
            let sudo_pw = match read_sudo_secret_from_stdin(sudo_stdin) {
                Ok(pw) => pw,
                Err(e) => {
                    eprintln!("Failed reading sudo password from stdin: {e}");
                    return 2;
                }
            };
            let profile: HostProfileKind = profile.into();
            let req = LocalHostInstallRequest {
                config: HostConfigParams {
                    tailnet_client_ips: Vec::new(),
                    instance_name,
                    controller_ip,
                    profile,
                    display,
                    resolution,
                    encoder: encoder.into(),
                    render_device,
                    enable_clipboard: true,
                    enable_file_transfer: true,
                    enable_native_file_clipboard: true,
                    enable_mic: true,
                    enable_dual_display: resolve_dual_display(
                        profile,
                        dual_display,
                        no_dual_display,
                    ),
                    desktop_privileges: desktop_privileges.into(),
                    firewall_backend: firewall.into(),
                    require_cnsa2: resolve_require_cnsa2(require_cnsa2, no_require_cnsa2),
                    install_dir: None,
                },
                archive_path: archive,
                archive_sha256: sha256,
                from_source,
                repo_root,
                include_storage_tools: with_storage_tools,
                execute_sudo: execute_sudo || sudo_stdin,
                auto_deps,
                dry_run,
                pqc_manifest_path: None,
                pqc_sig_bundle_path: None,
                pqc_trust_policy_path: None,
                require_pqc_manifest: false,
            };
            let rt = match Runtime::new() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Failed starting Tokio runtime: {e}");
                    return 1;
                }
            };
            match rt.block_on(async {
                let emitter = spawn_cli_log_printer();
                install_host_local_with_auth(&req, sudo_pw, &emitter).await
            }) {
                Ok(res) => {
                    println!("{}", res.summary);
                    if !res.missing_packages_detected.is_empty() {
                        println!(
                            "Missing packages detected: {}",
                            res.missing_packages_detected.join(" ")
                        );
                    }
                    if !res.elevated_applied
                        && (!res.elevated_commands.is_empty()
                            || res.terminal_launcher_path.is_some())
                    {
                        if let Some(ref launcher) = res.terminal_launcher_path {
                            println!("\n1-click terminal launcher: {launcher}");
                        }
                        if !res.elevated_commands.is_empty() {
                            println!(
                                "\nPrivileged commands to run:\n  {}",
                                res.elevated_commands.join("\n  ")
                            );
                        }
                    }
                    if (execute_sudo || sudo_stdin) && !res.dry_run && !res.elevated_applied {
                        let detail = res.auth_error.as_deref().unwrap_or(
                            "elevated host setup was not applied (sudo/UAC authorization required or failed)",
                        );
                        eprintln!("Host install elevation failed: {detail}");
                        return 1;
                    }
                    0
                }
                Err(e) => {
                    eprintln!("Host install failed: {e}");
                    1
                }
            }
        }
        Commands::DeploySsh {
            ssh,
            host,
            controller_ip,
            profile,
            instance_name,
            display,
            resolution,
            encoder,
            render_device,
            firewall,
            desktop_privileges,
            dual_display,
            no_dual_display,
            require_cnsa2,
            no_require_cnsa2,
            archive,
            sha256,
            no_require_pq_ssh,
            strict_ssh_host_key,
            with_storage_tools,
            execute_sudo,
            sudo_stdin,
            auto_deps,
            dry_run,
        } => {
            let sudo_pw = match read_sudo_secret_from_stdin(sudo_stdin) {
                Ok(pw) => pw,
                Err(e) => {
                    eprintln!("Failed reading sudo password from stdin: {e}");
                    return 2;
                }
            };
            let profile: HostProfileKind = profile.into();
            let req = SshDeployRequest {
                ssh_target: ssh,
                host_ip: host,
                require_pq_ssh: !no_require_pq_ssh,
                strict_ssh_host_key,
                config: HostConfigParams {
                    tailnet_client_ips: Vec::new(),
                    instance_name,
                    controller_ip,
                    profile,
                    display,
                    resolution,
                    encoder: encoder.into(),
                    render_device,
                    enable_clipboard: true,
                    enable_file_transfer: true,
                    enable_native_file_clipboard: true,
                    enable_mic: true,
                    enable_dual_display: resolve_dual_display(
                        profile,
                        dual_display,
                        no_dual_display,
                    ),
                    desktop_privileges: desktop_privileges.into(),
                    firewall_backend: firewall.into(),
                    require_cnsa2: resolve_require_cnsa2(require_cnsa2, no_require_cnsa2),
                    install_dir: None,
                },
                archive_path: archive,
                archive_sha256: sha256,
                include_storage_tools: with_storage_tools,
                execute_sudo: execute_sudo || sudo_stdin,
                auto_deps,
                dry_run,
                pqc_manifest_path: None,
                pqc_sig_bundle_path: None,
                pqc_trust_policy_path: None,
                require_pqc_manifest: false,
            };
            let rt = match Runtime::new() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Failed starting Tokio runtime: {e}");
                    return 1;
                }
            };
            match rt.block_on(async {
                let emitter = spawn_cli_log_printer();
                deploy_host_ssh_with_auth(&req, sudo_pw, &emitter).await
            }) {
                Ok(res) => {
                    println!("{}", res.summary);
                    if !res.elevated_applied {
                        if let Some(ref launcher) = res.terminal_launcher_path {
                            println!("1-click terminal launcher: {launcher}");
                        }
                    }
                    if (execute_sudo || sudo_stdin) && !res.dry_run && !res.elevated_applied {
                        let detail = res.auth_error.as_deref().unwrap_or(
                            "remote sudo setup was not applied (sudo authorization required or failed)",
                        );
                        eprintln!("SSH deploy elevation failed: {detail}");
                        return 1;
                    }
                    0
                }
                Err(e) => {
                    eprintln!("SSH deploy failed: {e}");
                    1
                }
            }
        }
        Commands::Uninstall {
            component,
            instance,
            purge_config,
            keep_firewall,
            ssh,
            no_require_pq_ssh,
            strict_ssh_host_key,
            execute_sudo,
            user_only,
            dry_run,
            yes,
            json,
        } => {
            if !dry_run && !yes {
                eprintln!(
                    "Refusing non-dry-run uninstall without explicit confirmation. Pass --dry-run to preview or --yes to proceed."
                );
                return 2;
            }
            let req = UninstallRequest {
                component: component.into(),
                instance_name: instance,
                purge_config,
                remove_firewall: !keep_firewall,
                ssh_target: ssh,
                require_pq_ssh: !no_require_pq_ssh,
                strict_ssh_host_key,
                execute_sudo,
                user_only,
                dry_run,
            };
            let rt = match Runtime::new() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Failed starting Tokio runtime: {e}");
                    return 1;
                }
            };
            match rt.block_on(async {
                let emitter = spawn_cli_log_printer();
                run_uninstall(&req, &emitter).await
            }) {
                Ok(res) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".into())
                        );
                    } else {
                        println!("{}", res.summary);
                        if !res.elevated_commands.is_empty() {
                            println!(
                                "Elevated commands remaining:\n  {}",
                                res.elevated_commands.join("\n  ")
                            );
                        }
                        if !res.remaining_artifacts.is_empty() {
                            println!(
                                "Remaining artifacts:\n  {}",
                                res.remaining_artifacts.join("\n  ")
                            );
                        }
                    }
                    if res.ok || res.dry_run {
                        0
                    } else {
                        1
                    }
                }
                Err(e) => {
                    eprintln!("Uninstall failed: {e}");
                    1
                }
            }
        }
        Commands::VerifyArchive {
            archive,
            sha256,
            platform,
        } => {
            let expected_format = match platform.as_deref() {
                None => None,
                Some("macos") => Some(BinaryFormat::MachO),
                Some("linux") => Some(BinaryFormat::Elf),
                Some("windows") => Some(BinaryFormat::Pe),
                Some(other) => {
                    eprintln!(
                        "Unsupported --platform '{other}' (expected macos, linux, or windows)"
                    );
                    return 2;
                }
            };
            if let Err(e) = verify_archive_file(&archive, &sha256, MAX_ARCHIVE_BYTES) {
                eprintln!("Archive verification failed: {e}");
                return 1;
            }
            let tmp = match tempfile::tempdir() {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Temp dir failed: {e}");
                    return 1;
                }
            };
            let limits = ExtractionLimits {
                allow_bundle_internal_symlinks: platform.as_deref() == Some("macos"),
                ..ExtractionLimits::default()
            };
            match extract_archive_auto(&archive, tmp.path(), limits) {
                Ok(paths) => {
                    let mut binaries = 0usize;
                    let mut matching_binaries = 0usize;
                    for p in &paths {
                        if let Ok(info) = inspect_binary_header(p) {
                            binaries += 1;
                            if let Some(ref want_fmt) = expected_format {
                                if info.format != *want_fmt {
                                    eprintln!(
                                        "Platform binary mismatch for {}: expected {:?}, found {:?} ({})",
                                        p.display(),
                                        want_fmt,
                                        info.format,
                                        info.arch
                                    );
                                    return 1;
                                }
                                matching_binaries += 1;
                            }
                            println!(
                                "Verified binary: {} -> {:?} ({})",
                                p.display(),
                                info.format,
                                info.arch
                            );
                        }
                    }
                    if let Some(ref p_name) = platform {
                        if matching_binaries == 0 {
                            eprintln!(
                                "No recognized {p_name} executable binaries found in {}",
                                archive.display()
                            );
                            return 1;
                        }
                    }
                    println!(
                        "Verified archive {} ({} files, {} recognized executables)",
                        archive.display(),
                        paths.len(),
                        binaries
                    );
                    0
                }
                Err(e) => {
                    eprintln!("Archive extraction check failed: {e}");
                    1
                }
            }
        }
        Commands::FleetStatus {
            repo_root,
            hosts_file,
            hosts_stdin,
            build_ssh,
            no_fetch,
            strict_ssh_host_key,
            scope,
            dest_app,
            json,
        } => {
            let hosts = match load_fleet_hosts_arg(hosts_file.as_deref(), hosts_stdin) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("Invalid fleet hosts input: {e}");
                    return 2;
                }
            };
            let rt = match Runtime::new() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Tokio runtime error: {e}");
                    return 1;
                }
            };
            let report = rt.block_on(collect_fleet_status(
                repo_root.as_deref(),
                &hosts,
                build_ssh.as_deref(),
                no_fetch,
                strict_ssh_host_key,
                scope.into(),
                dest_app.as_deref(),
            ));
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
                );
            } else {
                println!(
                    "Target Sunshine origin/main: {:?} ({:?})",
                    report.target_sunshine_short, report.target_sunshine_subject
                );
                println!(
                    "Target Client origin/main:   {:?} (protocol={:?})",
                    report.target_client_short, report.target_protocol_commit
                );
                for h in &report.hosts {
                    println!(
                        "  Host {} ({}): ssh={:?} current={:?} update_available={} signed_only={} pq_tls={} err={:?}",
                        h.name,
                        h.host_ip,
                        h.ssh_target,
                        h.current_commit.as_deref().map(|c| &c[..8.min(c.len())]),
                        h.update_available,
                        h.attested_only,
                        h.pq_tls_ok,
                        h.error
                    );
                }
                println!(
                    "  Mac Client: path={:?} current={:?} update_available={} err={:?}",
                    report.client.installed_path,
                    report
                        .client
                        .current_commit
                        .as_deref()
                        .map(|c| &c[..8.min(c.len())]),
                    report.client.update_available,
                    report.client.error
                );
                for err in &report.errors {
                    eprintln!("Error: {err}");
                }
            }
            if report.errors.is_empty() {
                0
            } else {
                1
            }
        }
        Commands::FleetUpdate {
            repo_root,
            hosts_file,
            hosts_stdin,
            build_ssh,
            cpus,
            no_hosts,
            include_client,
            run_host_tests,
            no_fetch,
            strict_ssh_host_key,
            scope,
            dest_app,
            moonlight_pid,
            cancel_file,
            ndjson,
            dry_run,
            force,
        } => {
            let hosts = match load_fleet_hosts_arg(hosts_file.as_deref(), hosts_stdin) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("Invalid fleet hosts input: {e}");
                    return 2;
                }
            };
            let rt = match Runtime::new() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Tokio runtime error: {e}");
                    return 1;
                }
            };
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<FleetEvent>();
            let printer = rt.spawn(async move {
                while let Some(ev) = rx.recv().await {
                    if ndjson {
                        if let Ok(line) = serde_json::to_string(&ev) {
                            println!("{line}");
                        }
                    } else {
                        println!(
                            "[{}%] [{}] [{}] {}",
                            ev.progress_pct, ev.phase, ev.target, ev.message
                        );
                    }
                }
            });
            let req = FleetUpdateRequest {
                repo_root,
                hosts,
                include_hosts: !no_hosts,
                include_client,
                build_ssh,
                cpus,
                run_host_tests,
                allow_unreviewed: false,
                no_fetch,
                dry_run,
                force,
                strict_ssh_host_key,
                client_scope: scope.into(),
                dest_app,
                moonlight_pid,
                cancel_file,
            };
            let res = rt.block_on(async {
                let update_fut = run_fleet_update(&req, Some(tx));
                #[cfg(unix)]
                {
                    let mut sigterm =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                            .map_err(|e| format!("install SIGTERM handler: {e}"))?;
                    tokio::select! {
                        r = update_fut => r,
                        _ = tokio::signal::ctrl_c() => {
                            Err("Fleet update interrupted by SIGINT".to_string())
                        }
                        _ = sigterm.recv() => {
                            Err("Fleet update terminated by SIGTERM".to_string())
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    tokio::select! {
                        r = update_fut => r,
                        _ = tokio::signal::ctrl_c() => {
                            Err("Fleet update interrupted by Ctrl+C".to_string())
                        }
                    }
                }
            });
            let _ = rt.block_on(printer);
            match res {
                Ok(r) => {
                    if ndjson {
                        if let Ok(line) = serde_json::to_string(&serde_json::json!({
                            "type": "final_result",
                            "result": r,
                        })) {
                            println!("{line}");
                        }
                    } else {
                        println!("{}", r.summary);
                    }
                    if r.ok {
                        0
                    } else {
                        1
                    }
                }
                Err(e) => {
                    if ndjson {
                        println!(
                            "{}",
                            serde_json::json!({
                                "phase": "summary",
                                "target": "fleet",
                                "status": "error",
                                "progress_pct": 100,
                                "message": e,
                            })
                        );
                    } else {
                        eprintln!("Fleet update failed: {e}");
                    }
                    1
                }
            }
        }
        Commands::FleetInstallRelease {
            host,
            commit,
            sha256,
            latest,
            repo_root,
            strict_ssh_host_key,
            dry_run,
        } => {
            let rt = match Runtime::new() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Tokio runtime error: {e}");
                    return 1;
                }
            };
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<FleetEvent>();
            let printer = rt.spawn(async move {
                while let Some(ev) = rx.recv().await {
                    println!("[{}%] [{}] {}", ev.progress_pct, ev.phase, ev.message);
                }
            });
            let res = if latest {
                rt.block_on(install_latest_attested_release(
                    std::path::Path::new("gh"),
                    &host,
                    repo_root.as_deref(),
                    strict_ssh_host_key,
                    dry_run,
                    Some(tx),
                ))
            } else {
                let (Some(commit), Some(sha256)) = (commit, sha256) else {
                    eprintln!("Either --latest or both --commit and --sha256 are required");
                    return 2;
                };
                let release = match ReleaseId::parse(&commit, &sha256) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("{e}");
                        return 2;
                    }
                };
                let req = AttestedInstallRequest {
                    repo_root,
                    release,
                    host,
                    strict_ssh_host_key,
                    dry_run,
                };
                rt.block_on(install_attested_release(
                    std::path::Path::new("gh"),
                    &req,
                    Some(tx),
                ))
            };
            let _ = rt.block_on(printer);
            match res {
                Ok(r) => {
                    println!("{}", r.summary);
                    u8::from(!r.ok)
                }
                Err(e) => {
                    eprintln!("Release install failed: {e}");
                    1
                }
            }
        }
        Commands::FleetSaveHost {
            uuid,
            host_ip,
            ssh,
            install_dir,
            service_name,
        } => match save_host_ssh_override(
            &uuid,
            &host_ip,
            &ssh,
            install_dir.as_deref(),
            service_name.as_deref(),
        ) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("Failed saving host override: {e}");
                1
            }
        },
        Commands::ApplyClientSwap {
            staged_app,
            dest_app,
            wait_pid,
            relaunch,
        } => match apply_macos_client_swap(&staged_app, &dest_app, wait_pid, relaunch) {
            Ok(p) => {
                println!("Swapped client cleanly at {}", p.display());
                0
            }
            Err(e) => {
                eprintln!("Client swap failed: {e}");
                1
            }
        },
    }
}

fn load_fleet_hosts_arg(
    hosts_file: Option<&std::path::Path>,
    hosts_stdin: bool,
) -> Result<Vec<FleetHostSpec>, String> {
    use std::io::Read;
    if let Some(p) = hosts_file {
        let bytes = std::fs::read(p).map_err(|e| format!("read {}: {e}", p.display()))?;
        return serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", p.display()));
    }
    if hosts_stdin {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("read stdin: {e}"))?;
        if buf.trim().is_empty() {
            return Ok(Vec::new());
        }
        return serde_json::from_str(&buf).map_err(|e| format!("parse stdin json: {e}"));
    }
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_install_release_needs_host_commit_and_hash() {
        let sha = "a".repeat(64);
        let full = [
            "sds-installer",
            "fleet-install-release",
            "--host",
            "linux-host",
            "--commit",
            "0123456789abcdef0123456789abcdef01234567",
            "--sha256",
            &sha,
        ];
        match Cli::try_parse_from(full).unwrap().command.unwrap() {
            Commands::FleetInstallRelease {
                host,
                sha256,
                latest,
                dry_run,
                ..
            } => {
                assert_eq!(host, "linux-host");
                assert_eq!(sha256.as_deref(), Some(sha.as_str()));
                assert!(!latest);
                assert!(!dry_run);
            }
            _ => panic!("expected FleetInstallRelease"),
        }
        for missing in [2, 4, 6] {
            let mut args = full.to_vec();
            args.drain(missing..missing + 2);
            assert!(Cli::try_parse_from(args).is_err());
        }
        match Cli::try_parse_from([
            "sds-installer",
            "fleet-install-release",
            "--host",
            "linux-host",
            "--latest",
            "--dry-run",
        ])
        .unwrap()
        .command
        .unwrap()
        {
            Commands::FleetInstallRelease {
                host,
                commit,
                sha256,
                latest,
                dry_run,
                ..
            } => {
                assert_eq!(host, "linux-host");
                assert!(commit.is_none());
                assert!(sha256.is_none());
                assert!(latest);
                assert!(dry_run);
            }
            _ => panic!("expected FleetInstallRelease --latest"),
        }
        assert!(Cli::try_parse_from([
            "sds-installer",
            "fleet-install-release",
            "--host",
            "linux-host",
            "--latest",
            "--commit",
            "0123456789abcdef0123456789abcdef01234567",
        ])
        .is_err());
    }

    #[test]
    fn cli_parses_fleet_update_force_flag() {
        let cli_no_force = Cli::try_parse_from(["sds-installer", "fleet-update"]).unwrap();
        match cli_no_force.command.unwrap() {
            Commands::FleetUpdate {
                force,
                cpus,
                cancel_file,
                ..
            } => {
                assert!(!force);
                assert_eq!(cpus, 4);
                assert!(cancel_file.is_none());
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_force = Cli::try_parse_from([
            "sds-installer",
            "fleet-update",
            "--force",
            "--include-client",
            "--run-host-tests",
            "--cancel-file",
            "/tmp/sds-cancel.ndjson",
        ])
        .unwrap();
        match cli_force.command.unwrap() {
            Commands::FleetUpdate {
                force,
                include_client,
                run_host_tests,
                cancel_file,
                ..
            } => {
                assert!(force);
                assert!(include_client);
                assert!(run_host_tests);
                assert_eq!(
                    cancel_file.as_deref(),
                    Some(std::path::Path::new("/tmp/sds-cancel.ndjson"))
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn cli_parses_deps_uninstall_and_auto_deps_flags() {
        let deps = Cli::try_parse_from([
            "sds-installer",
            "deps",
            "check",
            "--role",
            "host-virtual-wayland",
            "--strict-ssh-host-key",
        ])
        .unwrap();
        assert!(matches!(deps.command, Some(Commands::Deps { .. })));

        let uninstall = Cli::try_parse_from([
            "sds-installer",
            "uninstall",
            "--component",
            "host",
            "--instance-name",
            "custom-host",
            "--dry-run",
        ])
        .unwrap();
        match uninstall.command.unwrap() {
            Commands::Uninstall {
                instance, dry_run, ..
            } => {
                assert_eq!(instance, "custom-host");
                assert!(dry_run);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let install_client = Cli::try_parse_from([
            "sds-installer",
            "install-client",
            "--from-source",
            "--auto-deps",
            "--dry-run",
        ])
        .unwrap();
        match install_client.command.unwrap() {
            Commands::InstallClient {
                auto_deps, dry_run, ..
            } => {
                assert!(auto_deps);
                assert!(dry_run);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }
}
