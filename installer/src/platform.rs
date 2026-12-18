//! Cross-platform preflight, hardware, toolchain, and edge-case discovery.

use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightWarning {
    pub code: String,
    pub severity: String, // "info" | "warning" | "critical"
    pub title_ru: String,
    pub title_en: String,
    pub detail_ru: String,
    pub detail_en: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledComponent {
    pub kind: String,
    pub path: String,
    pub version: Option<String>,
    pub commit: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExistingInstalls {
    pub client_paths: Vec<InstalledComponent>,
    pub host_paths: Vec<InstalledComponent>,
    pub systemd_units: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoCheckoutInfo {
    pub root: String,
    pub has_moonlight_qt: bool,
    pub has_sunshine: bool,
    pub has_mac_client_builder: bool,
    #[serde(default)]
    pub has_linux_client_builder: bool,
    pub has_linux_builder: bool,
    pub has_windows_builder: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacosPreflight {
    pub homebrew_prefix: Option<String>,
    pub xcode_clt_installed: bool,
    pub qmake6_path: Option<String>,
    pub macdeployqt_path: Option<String>,
    pub local_signing_identities_count: usize,
    pub signing_config_exists: bool,
    pub free_disk_mb: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinuxPreflight {
    pub distro_pretty_name: Option<String>,
    #[serde(default)]
    pub package_manager: String,
    #[serde(default)]
    pub distro_family: String,
    pub systemd_user_reachable: bool,
    pub linger_enabled: Option<bool>,
    pub display_server: String,
    pub render_devices: Vec<String>,
    pub uinput_exists: bool,
    pub uinput_rw: bool,
    pub pipewire_version: Option<String>,
    pub wireplumber_version: Option<String>,
    pub firewall_backend: String,
    #[serde(default)]
    pub picom_glx_detected: bool,
    pub docker_available: bool,
    #[serde(default)]
    pub pkexec_available: bool,
    #[serde(default)]
    pub missing_host_packages: Vec<String>,
    #[serde(default)]
    pub missing_storage_packages: Vec<String>,
    #[serde(default)]
    pub installed_storage_tools: Vec<String>,
    pub free_disk_mb: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsPreflight {
    pub powershell_path: Option<String>,
    #[serde(default)]
    pub winget_available: bool,
    pub localappdata_set: bool,
    pub is_admin: bool,
    pub firewall_service_running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub os: String,
    pub arch: String,
    pub os_version: String,
    pub hostname: String,
    pub is_rosetta2: bool,
    pub is_headless: bool,
    pub has_browser_opener: bool,
    pub ssh_available: bool,
    pub ssh_version: Option<String>,
    pub pq_ssh_supported: bool,
    pub ssh_public_keys: Vec<String>,
    pub cargo_available: bool,
    pub rustc_version: Option<String>,
    pub repo_checkout: Option<RepoCheckoutInfo>,
    pub existing_installs: ExistingInstalls,
    pub macos: Option<MacosPreflight>,
    pub linux: Option<LinuxPreflight>,
    pub windows: Option<WindowsPreflight>,
    pub warnings: Vec<PreflightWarning>,
}

/// Normalizes Rust `env::consts::OS` to installer platform strings.
pub fn current_os() -> &'static str {
    env::consts::OS
}

/// Normalizes Rust `env::consts::ARCH` to standard release arch strings.
pub fn current_arch() -> &'static str {
    match env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        other => other,
    }
}

/// Attempts to locate the enclosing `secure-desktop-stream` repository root.
pub fn detect_repo_root(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        if looks_like_sds_repo(p) {
            return fs::canonicalize(p).ok().or_else(|| Some(p.to_path_buf()));
        }
        return None;
    }
    let mut candidates = Vec::new();
    if let Ok(cwd) = env::current_dir() {
        let mut cur: Option<&Path> = Some(cwd.as_path());
        while let Some(dir) = cur {
            candidates.push(dir.to_path_buf());
            cur = dir.parent();
        }
    }
    if let Ok(exe) = env::current_exe() {
        let mut cur = exe.parent();
        while let Some(dir) = cur {
            candidates.push(dir.to_path_buf());
            cur = dir.parent();
        }
    }
    for cand in candidates {
        if looks_like_sds_repo(&cand) {
            return fs::canonicalize(&cand).ok().or(Some(cand));
        }
    }
    None
}

fn looks_like_sds_repo(dir: &Path) -> bool {
    dir.join("FORKS.md").is_file() && dir.join("tools").is_dir() && dir.join("installer").is_dir()
}

fn inspect_repo_checkout(root: &Path) -> RepoCheckoutInfo {
    RepoCheckoutInfo {
        root: root.display().to_string(),
        has_moonlight_qt: root.join("moonlight-qt/moonlight-qt.pro").is_file(),
        has_sunshine: root.join("sunshine/CMakeLists.txt").is_file(),
        has_mac_client_builder: root.join("tools/build-client-mac.sh").is_file(),
        has_linux_client_builder: root.join("tools/build-client-linux.sh").is_file(),
        has_linux_builder: root.join("tools/builder-sunshine-linux.sh").is_file(),
        has_windows_builder: root
            .join("tools/builder-sunshine-windows/build-sunshine-windows.sh")
            .is_file(),
    }
}

/// Runs a short diagnostic command with a hard timeout; never hangs preflight or deadlocks pipes.
pub(crate) fn run_cmd_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Option<(bool, String, String)> {
    use std::io::Read;

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    let stdout_pipe = child.stdout.take()?;
    let stderr_pipe = child.stderr.take()?;

    let t_out = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut r = stdout_pipe;
        let _ = r.read_to_end(&mut buf);
        buf
    });
    let t_err = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut r = stderr_pipe;
        let _ = r.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = t_out.join();
                    let _ = t_err.join();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = t_out.join();
                let _ = t_err.join();
                return None;
            }
        }
    };

    let out_bytes = t_out.join().unwrap_or_default();
    let err_bytes = t_err.join().unwrap_or_default();
    Some((
        status.success(),
        String::from_utf8_lossy(&out_bytes).to_string(),
        String::from_utf8_lossy(&err_bytes).to_string(),
    ))
}

pub(crate) fn command_exists(name: &str) -> Option<String> {
    #[cfg(windows)]
    {
        if let Some((true, out, _)) = run_cmd_timeout("where", &[name], Duration::from_secs(2)) {
            let line = out.lines().next().map(str::trim).unwrap_or("");
            if !line.is_empty() {
                return Some(line.to_string());
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        if let Ok(path_var) = env::var("PATH") {
            for dir in env::split_paths(&path_var) {
                let candidate = dir.join(name);
                if is_executable_file(&candidate) {
                    return Some(candidate.display().to_string());
                }
            }
        }
        None
    }
}

#[cfg(not(windows))]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        return meta.is_file() && (meta.permissions().mode() & 0o111) != 0;
    }
    false
}

fn user_home() -> Option<PathBuf> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn detect_ssh_pub_keys(home: Option<&Path>) -> Vec<String> {
    let mut keys = Vec::new();
    let Some(h) = home else {
        return keys;
    };
    let ssh_dir = h.join(".ssh");
    if let Ok(entries) = fs::read_dir(&ssh_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("pub") {
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    keys.push(name.to_string());
                }
            }
        }
    }
    keys.sort();
    keys
}

fn free_disk_mb_df(path: &Path) -> Option<u64> {
    #[cfg(not(windows))]
    {
        let target = path.to_str()?;
        let (ok, out, _) = run_cmd_timeout("df", &["-Pk", target], Duration::from_secs(2))?;
        if !ok {
            return None;
        }
        let line = out.lines().nth(1)?;
        let cols: Vec<&str> = line.split_whitespace().collect();
        let avail_kb: u64 = cols.get(3)?.parse().ok()?;
        Some(avail_kb / 1024)
    }
    #[cfg(windows)]
    {
        let _ = path;
        None
    }
}

fn detect_existing_installs(home: Option<&Path>, os: &str) -> ExistingInstalls {
    let mut client_paths = Vec::new();
    let mut host_paths = Vec::new();
    let mut systemd_units = Vec::new();

    if os == "macos" {
        let mut candidates = vec![
            PathBuf::from("/Applications/Moonlight Secure Desktop.app"),
            PathBuf::from("/Applications/Moonlight.app"),
        ];
        if let Some(h) = home {
            candidates.push(h.join("Applications/Moonlight Secure Desktop.app"));
            candidates.push(h.join("Applications/Moonlight.app"));
        }
        for app in candidates {
            if app.exists() {
                let (version, commit) = read_macos_bundle_meta(&app);
                client_paths.push(InstalledComponent {
                    kind: "moonlight-macos".to_string(),
                    path: app.display().to_string(),
                    version,
                    commit,
                });
            }
        }
    } else if os == "linux" {
        if let Some(h) = home {
            let client_bin = h.join(".local/bin/moonlight-sds");
            if client_bin.exists() {
                client_paths.push(InstalledComponent {
                    kind: "moonlight-linux".to_string(),
                    path: client_bin.display().to_string(),
                    version: None,
                    commit: None,
                });
            }
            let client_dir = h.join(".local/share/sds-client/app");
            if client_dir.exists() {
                client_paths.push(InstalledComponent {
                    kind: "moonlight-linux-dir".to_string(),
                    path: client_dir.display().to_string(),
                    version: None,
                    commit: None,
                });
            }
        }
        if let Ok(entries) = fs::read_dir("/opt") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with("secure-desktop-stream") {
                    let bin = entry.path().join("sunshine");
                    if bin.exists() {
                        host_paths.push(InstalledComponent {
                            kind: "sunshine-linux".to_string(),
                            path: bin.display().to_string(),
                            version: None,
                            commit: None,
                        });
                    }
                }
            }
        }
        if let Some((true, out, _)) = run_cmd_timeout(
            "systemctl",
            &[
                "--user",
                "list-unit-files",
                "sds-*",
                "--no-legend",
                "--no-pager",
            ],
            Duration::from_secs(2),
        ) {
            for line in out.lines() {
                if let Some(unit) = line.split_whitespace().next() {
                    if unit.starts_with("sds-") {
                        systemd_units.push(unit.to_string());
                    }
                }
            }
        }
    } else if os == "windows" {
        if let Ok(local) = env::var("LOCALAPPDATA") {
            let base = PathBuf::from(local).join("Programs/SecureDesktopStream");
            let client_exe = base.join("Client/current/Moonlight.exe");
            if client_exe.exists() {
                client_paths.push(InstalledComponent {
                    kind: "moonlight-windows".to_string(),
                    path: client_exe.display().to_string(),
                    version: None,
                    commit: None,
                });
            }
            if let Some(host_exe) = detect_windows_sunshine_exe(&base) {
                host_paths.push(InstalledComponent {
                    kind: "sunshine-windows".to_string(),
                    path: host_exe.display().to_string(),
                    version: None,
                    commit: None,
                });
            }
        }
    }

    ExistingInstalls {
        client_paths,
        host_paths,
        systemd_units,
    }
}

/// Locates an installed Windows Sunshine binary under `<base>/Sunshine`, preferring the direct
/// `Sunshine/sunshine.exe` layout with fallback to legacy `Sunshine/current/sunshine.exe`.
pub fn detect_windows_sunshine_exe(base: &Path) -> Option<PathBuf> {
    let direct = base.join("Sunshine/sunshine.exe");
    if direct.exists() {
        return Some(direct);
    }
    let legacy = base.join("Sunshine/current/sunshine.exe");
    if legacy.exists() {
        return Some(legacy);
    }
    None
}

fn read_macos_bundle_meta(app: &Path) -> (Option<String>, Option<String>) {
    let mut commit = None;
    let build_json = app.join("Contents/Resources/sds-build.json");
    if let Ok(raw) = fs::read_to_string(&build_json) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            commit = val
                .get("client_commit")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
        }
    }
    let version = run_cmd_timeout(
        "/usr/bin/plutil",
        &[
            "-extract",
            "CFBundleShortVersionString",
            "raw",
            "-o",
            "-",
            &app.join("Contents/Info.plist").display().to_string(),
        ],
        Duration::from_secs(2),
    )
    .and_then(|(ok, out, _)| {
        let s = out.trim().to_string();
        if ok && !s.is_empty() {
            Some(s)
        } else {
            None
        }
    });
    (version, commit)
}

fn collect_macos(home: Option<&Path>) -> MacosPreflight {
    let homebrew_prefix = if Path::new("/opt/homebrew/bin/brew").exists() {
        Some("/opt/homebrew".to_string())
    } else if Path::new("/usr/local/bin/brew").exists() {
        Some("/usr/local".to_string())
    } else {
        None
    };
    let xcode_clt_installed =
        run_cmd_timeout("/usr/bin/xcode-select", &["-p"], Duration::from_secs(2))
            .is_some_and(|(ok, _, _)| ok);

    let qmake6_path = ["/opt/homebrew/bin/qmake6", "/usr/local/bin/qmake6"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .map(ToString::to_string)
        .or_else(|| command_exists("qmake6"));
    let macdeployqt_path = [
        "/opt/homebrew/bin/macdeployqt",
        "/usr/local/bin/macdeployqt",
    ]
    .into_iter()
    .find(|p| Path::new(p).exists())
    .map(ToString::to_string)
    .or_else(|| command_exists("macdeployqt"));

    let local_signing_identities_count = run_cmd_timeout(
        "/usr/bin/security",
        &["find-identity", "-v", "-p", "codesigning"],
        Duration::from_secs(3),
    )
    .map(|(ok, out, _)| {
        if !ok {
            return 0;
        }
        out.lines()
            .filter(|line| line.contains("Local Signing"))
            .count()
    })
    .unwrap_or(0);

    let signing_config_exists = home
        .map(|h| {
            h.join("Library/Application Support/SecureDesktopStream/code-signing.json")
                .exists()
        })
        .unwrap_or(false);

    let free_disk_mb = home.and_then(free_disk_mb_df);

    MacosPreflight {
        homebrew_prefix,
        xcode_clt_installed,
        qmake6_path,
        macdeployqt_path,
        local_signing_identities_count,
        signing_config_exists,
        free_disk_mb,
    }
}

/// Determines whether `systemctl --user is-system-running` indicates a reachable user manager.
pub fn parse_systemd_user_reachable(ok: bool, stdout: &str) -> bool {
    ok || matches!(
        stdout.trim(),
        "running" | "degraded" | "starting" | "initializing" | "maintenance"
    )
}

fn collect_linux(home: Option<&Path>) -> LinuxPreflight {
    let distro_pretty_name = fs::read_to_string("/etc/os-release").ok().and_then(|txt| {
        txt.lines()
            .find_map(|line| line.strip_prefix("PRETTY_NAME="))
            .map(|v| v.trim_matches('"').to_string())
    });

    let systemd_user_reachable = run_cmd_timeout(
        "systemctl",
        &["--user", "is-system-running"],
        Duration::from_secs(2),
    )
    .is_some_and(|(ok, out, _)| parse_systemd_user_reachable(ok, &out));

    let user_name = env::var("USER").unwrap_or_default();
    let linger_enabled = if !user_name.is_empty() {
        run_cmd_timeout(
            "loginctl",
            &["show-user", &user_name, "-p", "Linger", "--value"],
            Duration::from_secs(2),
        )
        .and_then(|(ok, out, _)| {
            if !ok {
                return None;
            }
            match out.trim() {
                "yes" => Some(true),
                "no" => Some(false),
                _ => None,
            }
        })
    } else {
        None
    };

    let display_server = if env::var_os("WAYLAND_DISPLAY").is_some() {
        "wayland".to_string()
    } else if env::var_os("DISPLAY").is_some() {
        "x11".to_string()
    } else {
        "headless".to_string()
    };

    let mut render_devices = Vec::new();
    if let Ok(entries) = fs::read_dir("/dev/dri") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.starts_with("renderD") {
                render_devices.push(entry.path().display().to_string());
            }
        }
    }
    render_devices.sort();

    let uinput_path = Path::new("/dev/uinput");
    let uinput_exists = uinput_path.exists();
    let uinput_rw = uinput_exists
        && fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(uinput_path)
            .is_ok();

    let pipewire_version = run_cmd_timeout("pipewire", &["--version"], Duration::from_secs(2))
        .and_then(|(ok, out, _)| {
            if ok {
                out.lines().last().map(|l| l.trim().to_string())
            } else {
                None
            }
        });
    let wireplumber_version =
        run_cmd_timeout("wireplumber", &["--version"], Duration::from_secs(2)).and_then(
            |(ok, out, _)| {
                if ok {
                    out.lines().last().map(|l| l.trim().to_string())
                } else {
                    None
                }
            },
        );

    let package_manager = if command_exists("apt-get").is_some() {
        "apt".to_string()
    } else if command_exists("dnf").is_some() {
        "dnf".to_string()
    } else if command_exists("pacman").is_some() {
        "pacman".to_string()
    } else if command_exists("zypper").is_some() {
        "zypper".to_string()
    } else {
        "unknown".to_string()
    };

    let firewall_backend = if command_exists("ufw").is_some() {
        "ufw".to_string()
    } else if command_exists("firewall-cmd").is_some() {
        "firewalld".to_string()
    } else if command_exists("nft").is_some() {
        "nftables".to_string()
    } else {
        "none".to_string()
    };

    let picom_glx_detected = home
        .map(|h| {
            [
                h.join(".config/picom.conf"),
                h.join(".config/picom/picom.conf"),
            ]
            .into_iter()
            .filter_map(|p| fs::read_to_string(p).ok())
            .any(|txt| {
                txt.lines().any(|line| {
                    let trimmed = line.trim();
                    !trimmed.starts_with('#')
                        && trimmed.contains("backend")
                        && trimmed.contains("glx")
                })
            })
        })
        .unwrap_or(false);

    let docker_available = command_exists("docker").is_some();
    let pkexec_available = command_exists("pkexec").is_some();
    let deps = crate::host_deps::detect_local_linux_deps_with_dual(
        crate::config_gen::HostProfileKind::LinuxVirtualWayland,
        crate::config_gen::FirewallBackend::Auto,
        crate::config_gen::HostProfileKind::LinuxVirtualWayland.default_dual_display(),
    );
    let free_disk_mb = home.and_then(free_disk_mb_df);

    LinuxPreflight {
        distro_pretty_name,
        package_manager,
        distro_family: deps.distro_family.as_str().to_string(),
        systemd_user_reachable,
        linger_enabled,
        display_server,
        render_devices,
        uinput_exists,
        uinput_rw,
        pipewire_version,
        wireplumber_version,
        firewall_backend,
        picom_glx_detected,
        docker_available,
        pkexec_available,
        missing_host_packages: deps.missing_host_packages,
        missing_storage_packages: deps.missing_storage_packages,
        installed_storage_tools: deps.installed_storage_tools,
        free_disk_mb,
    }
}

fn collect_windows() -> WindowsPreflight {
    let powershell_path = command_exists("pwsh").or_else(|| command_exists("powershell"));
    let winget_available = command_exists("winget").is_some();
    let localappdata_set = env::var_os("LOCALAPPDATA").is_some();
    let is_admin = powershell_path
        .as_deref()
        .and_then(|ps| {
            run_cmd_timeout(
                ps,
                &[
                    "-NoProfile",
                    "-Command",
                    "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
                ],
                Duration::from_secs(3),
            )
        })
        .is_some_and(|(ok, out, _)| ok && out.trim().eq_ignore_ascii_case("true"));
    let firewall_service_running = powershell_path
        .as_deref()
        .and_then(|ps| {
            run_cmd_timeout(
                ps,
                &[
                    "-NoProfile",
                    "-Command",
                    "(Get-Service mpssvc -ErrorAction SilentlyContinue).Status",
                ],
                Duration::from_secs(3),
            )
        })
        .is_some_and(|(ok, out, _)| ok && out.trim().eq_ignore_ascii_case("Running"));

    WindowsPreflight {
        powershell_path,
        winget_available,
        localappdata_set,
        is_admin,
        firewall_service_running,
    }
}

/// Returns `true` when `ssh -Q kex` output includes any PQ/hybrid KEX from `PQ_SSH_KEX_ALGS`.
pub fn ssh_kex_output_supports_pq(kex_output: &str) -> bool {
    let supported: Vec<&str> = kex_output.lines().map(str::trim).collect();
    crate::validation::PQ_SSH_KEX_ALGS
        .split(',')
        .any(|alg| supported.contains(&alg))
}

/// Collects a full diagnostic & capability report for the current machine.
pub fn collect_preflight(explicit_repo_root: Option<&Path>) -> PreflightReport {
    let os = current_os().to_string();
    let arch = current_arch().to_string();
    let home = user_home();

    let os_version = match os.as_str() {
        "macos" => run_cmd_timeout("sw_vers", &["-productVersion"], Duration::from_secs(2))
            .filter(|(ok, _, _)| *ok)
            .map(|(_, out, _)| out.trim().to_string())
            .unwrap_or_else(|| "macOS".to_string()),
        "linux" => run_cmd_timeout("uname", &["-r"], Duration::from_secs(2))
            .filter(|(ok, _, _)| *ok)
            .map(|(_, out, _)| out.trim().to_string())
            .unwrap_or_else(|| "Linux".to_string()),
        _ => env::consts::OS.to_string(),
    };

    let hostname = run_cmd_timeout("hostname", &[], Duration::from_secs(2))
        .filter(|(ok, _, _)| *ok)
        .map(|(_, out, _)| out.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string());

    let is_rosetta2 = os == "macos"
        && run_cmd_timeout(
            "/usr/sbin/sysctl",
            &["-n", "sysctl.proc_translated"],
            Duration::from_secs(2),
        )
        .is_some_and(|(ok, out, _)| ok && out.trim() == "1");

    let is_headless = os == "linux"
        && ((env::var_os("DISPLAY").is_none() && env::var_os("WAYLAND_DISPLAY").is_none())
            || env::var_os("SSH_CONNECTION").is_some());

    let has_browser_opener = match os.as_str() {
        "macos" => Path::new("/usr/bin/open").exists(),
        "linux" => command_exists("xdg-open").is_some(),
        "windows" => true,
        _ => false,
    };

    let ssh_available = command_exists("ssh").is_some();
    let ssh_version = if ssh_available {
        run_cmd_timeout("ssh", &["-V"], Duration::from_secs(2)).and_then(|(_, out, err)| {
            let line = err.lines().chain(out.lines()).next()?.trim().to_string();
            if line.is_empty() {
                None
            } else {
                Some(line)
            }
        })
    } else {
        None
    };
    let pq_ssh_supported = ssh_available
        && run_cmd_timeout("ssh", &["-Q", "kex"], Duration::from_secs(2))
            .is_some_and(|(ok, out, _)| ok && ssh_kex_output_supports_pq(&out));

    let ssh_public_keys = detect_ssh_pub_keys(home.as_deref());
    let cargo_available = command_exists("cargo").is_some();
    let rustc_version = run_cmd_timeout("rustc", &["--version"], Duration::from_secs(2))
        .filter(|(ok, _, _)| *ok)
        .map(|(_, out, _)| out.trim().to_string());

    let repo_checkout = crate::fleet::resolve_sds_workspace_root(explicit_repo_root)
        .or_else(|| detect_repo_root(explicit_repo_root))
        .map(|r| inspect_repo_checkout(&r));
    let existing_installs = detect_existing_installs(home.as_deref(), &os);

    let macos = if os == "macos" {
        Some(collect_macos(home.as_deref()))
    } else {
        None
    };
    let linux = if os == "linux" {
        Some(collect_linux(home.as_deref()))
    } else {
        None
    };
    let windows = if os == "windows" {
        Some(collect_windows())
    } else {
        None
    };

    let mut warnings = Vec::new();
    if is_rosetta2 {
        warnings.push(PreflightWarning {
            code: "macos_rosetta2".into(),
            severity: "warning".into(),
            title_ru: "Запуск под трансляцией Rosetta 2".into(),
            title_en: "Running under Rosetta 2 translation".into(),
            detail_ru: "На Apple Silicon рекомендуется нативный arm64-процесс и arm64 Homebrew (/opt/homebrew).".into(),
            detail_en: "On Apple Silicon, use native arm64 execution and /opt/homebrew.".into(),
        });
    }
    if ssh_available && !pq_ssh_supported {
        warnings.push(PreflightWarning {
            code: "ssh_no_pq_kex".into(),
            severity: "warning".into(),
            title_ru: "OpenSSH не поддерживает PQ KEX (mlkem768 / sntrup761)".into(),
            title_en: "OpenSSH lacks PQ KEX (mlkem768 / sntrup761)".into(),
            detail_ru: "Обновите OpenSSH до >= 9.0 (sntrup761) / >= 9.9 (mlkem768) или временно снимите требование строгого PQ SSH при деплое.".into(),
            detail_en: "Upgrade OpenSSH to >= 9.0 (sntrup761) / >= 9.9 (mlkem768) or uncheck strict PQ SSH enforcement for legacy hosts.".into(),
        });
    }
    if os == "macos" {
        warnings.push(PreflightWarning {
            code: "unsigned_macos_notice".into(),
            severity: "info".into(),
            title_ru: "Неподписанные/ad-hoc сборки macOS".into(),
            title_en: "Unsigned / ad-hoc macOS builds".into(),
            detail_ru: "Без Apple Developer ID снятие карантина выполняется только по явному выбору (--allow-unnotarized), глобальный Gatekeeper не отключается.".into(),
            detail_en: "Without Apple Developer ID, quarantine removal requires explicit opt-in; global Gatekeeper remains enabled.".into(),
        });
    }
    if let Some(ref m) = macos {
        if m.free_disk_mb.is_some_and(|mb| mb < 2048) {
            warnings.push(PreflightWarning {
                code: "low_disk_space".into(),
                severity: "warning".into(),
                title_ru: "Мало свободного места на диске (< 2 ГБ)".into(),
                title_en: "Low free disk space (< 2 GiB)".into(),
                detail_ru: "Сборка клиента из исходников требует минимум 2 ГБ свободного места.".into(),
                detail_en: "Building the Mac client from source requires at least 2 GiB free space.".into(),
            });
        }
    }
    if let Some(ref l) = linux {
        if l.linger_enabled == Some(false) {
            warnings.push(PreflightWarning {
                code: "linux_linger_disabled".into(),
                severity: "warning".into(),
                title_ru: "systemd linger выключен для текущего пользователя".into(),
                title_en: "systemd user lingering is disabled".into(),
                detail_ru: "Без `loginctl enable-linger` виртуальный стол и Sunshine не запустятся автоматически после перезагрузки без входа в консоль.".into(),
                detail_en: "Without `loginctl enable-linger`, headless host services will not start at boot.".into(),
            });
        }
        if l.display_server == "wayland" {
            warnings.push(PreflightWarning {
                code: "linux_wayland_detected".into(),
                severity: "info".into(),
                title_ru: "Обнаружена сессия Wayland".into(),
                title_en: "Wayland session detected".into(),
                detail_ru: "Для автономного удалённого стола без блокировки экрана используйте «linux-virtual-wayland» (headless labwc с опциональным X11 dual-display), а для захвата существующей разблокированной сессии GNOME Wayland — «linux-physical-gnome».".into(),
                detail_en: "For unattended headless streaming without screen lock, use 'linux-virtual-wayland' (headless labwc, with optional X11 dual-display); to stream the existing unlocked GNOME Wayland session via XDG Desktop Portal, use 'linux-physical-gnome'.".into(),
            });
        }
        if l.firewall_backend == "none" {
            warnings.push(PreflightWarning {
                code: "linux_no_firewall".into(),
                severity: "warning".into(),
                title_ru: "Не обнаружен ufw/firewalld/nft".into(),
                title_en: "No ufw/firewalld/nft firewall tool found".into(),
                detail_ru: "Для изоляции портов 47984/48010/47989 от лишних хостов установите ufw или nftables.".into(),
                detail_en: "Install ufw or nftables to restrict streaming ports to the controller IP.".into(),
            });
        }
        if l.picom_glx_detected {
            warnings.push(PreflightWarning {
                code: "linux_picom_glx".into(),
                severity: "warning".into(),
                title_ru: "Обнаружен picom с backend = \"glx\"".into(),
                title_en: "Detected picom configured with backend = \"glx\"".into(),
                detail_ru: "При захвате X11 (x11grab) и полноэкранном видео в браузере picom glx может вызывать зависание кадра; используйте backend = \"xrender\".".into(),
                detail_en: "With Sunshine x11grab and fullscreen browser video, picom glx can freeze frames; switch to backend = \"xrender\".".into(),
            });
        }
        if !l.missing_host_packages.is_empty() {
            let pkg_list = l.missing_host_packages.join(", ");
            warnings.push(PreflightWarning {
                code: "linux_missing_host_packages".into(),
                severity: "warning".into(),
                title_ru: format!(
                    "Отсутствуют пакеты Linux-хоста ({})",
                    l.missing_host_packages.len()
                ),
                title_en: format!(
                    "Missing Linux host packages ({})",
                    l.missing_host_packages.len()
                ),
                detail_ru: format!(
                    "Будут доустановлены автоматически при настройке хоста: {pkg_list}"
                ),
                detail_en: format!("Will be auto-installed during host setup: {pkg_list}"),
            });
        }
        if !l.missing_storage_packages.is_empty() {
            let pkg_list = l.missing_storage_packages.join(", ");
            warnings.push(PreflightWarning {
                code: "linux_missing_storage_tools".into(),
                severity: "info".into(),
                title_ru: "Опциональные утилиты диска не установлены".into(),
                title_en: "Optional storage diagnostic tools missing".into(),
                detail_ru: format!(
                    "Отсутствуют: {pkg_list}. Можно включить их автоустановку на вкладке «Хост»."
                ),
                detail_en: format!(
                    "Missing: {pkg_list}. Enable 'Storage tools' on the Host tab to auto-install."
                ),
            });
        }
    }
    if os == "windows" {
        warnings.push(PreflightWarning {
            code: "unsigned_windows_notice".into(),
            severity: "info".into(),
            title_ru: "Неподписанные сборки Windows (SmartScreen / MOTW)".into(),
            title_en: "Unsigned Windows builds (SmartScreen / MOTW)".into(),
            detail_ru: "Без Authenticode-подписи `Unblock-File` применяется только после проверки SHA-256 и явного подтверждения, без отключения SmartScreen/Defender.".into(),
            detail_en: "Without Authenticode, Unblock-File runs only after SHA-256 verification and explicit opt-in; SmartScreen stays enabled.".into(),
        });
    }

    PreflightReport {
        os,
        arch,
        os_version,
        hostname,
        is_rosetta2,
        is_headless,
        has_browser_opener,
        ssh_available,
        ssh_version,
        pq_ssh_supported,
        ssh_public_keys,
        cargo_available,
        rustc_version,
        repo_checkout,
        existing_installs,
        macos,
        linux,
        windows,
        warnings,
    }
}

pub(crate) fn augmented_path() -> std::ffi::OsString {
    let cur = env::var_os("PATH");
    #[cfg(windows)]
    let home = env::var_os("USERPROFILE")
        .or_else(|| env::var_os("HOME"))
        .map(PathBuf::from);
    #[cfg(not(windows))]
    let home = env::var_os("HOME").map(PathBuf::from);
    augmented_path_from(cur.as_deref(), home.as_deref())
}

fn augmented_path_from(
    cur_path: Option<&std::ffi::OsStr>,
    home: Option<&Path>,
) -> std::ffi::OsString {
    #[cfg(windows)]
    {
        let mut parts: Vec<PathBuf> = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut push_unique = |p: PathBuf| {
            let norm = p.to_string_lossy().to_ascii_lowercase();
            if !norm.is_empty() && seen.insert(norm) {
                parts.push(p);
            }
        };
        let existing: Vec<PathBuf> = cur_path
            .map(env::split_paths)
            .into_iter()
            .flatten()
            .collect();
        if let Some(h) = home {
            let cargo_bin = h.join(".cargo").join("bin");
            let cargo_norm = cargo_bin.to_string_lossy().to_ascii_lowercase();
            let already_has_cargo = existing
                .iter()
                .any(|p| p.to_string_lossy().to_ascii_lowercase() == cargo_norm);
            if !already_has_cargo && cargo_bin.is_dir() {
                push_unique(cargo_bin);
            }
        }
        for p in existing {
            push_unique(p);
        }
        return env::join_paths(&parts)
            .unwrap_or_else(|_| cur_path.map(ToOwned::to_owned).unwrap_or_default());
    }

    #[cfg(not(windows))]
    {
        let mut parts: Vec<PathBuf> = Vec::new();
        let mut seen: std::collections::HashSet<std::ffi::OsString> =
            std::collections::HashSet::new();
        let mut push_unique = |p: PathBuf| {
            if !p.as_os_str().is_empty() && seen.insert(p.as_os_str().to_os_string()) {
                parts.push(p);
            }
        };

        let is_system_dir = |p: &Path| {
            matches!(
                p.to_str(),
                Some("/usr/bin" | "/bin" | "/usr/sbin" | "/sbin")
            )
        };
        let cur_segments: Vec<PathBuf> = cur_path
            .map(env::split_paths)
            .into_iter()
            .flatten()
            .collect();

        for seg in &cur_segments {
            if !is_system_dir(seg) {
                push_unique(seg.clone());
            }
        }

        let mut augmented_tools = vec![
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/local/bin"),
        ];
        if let Some(h) = home.filter(|h| !h.as_os_str().is_empty()) {
            augmented_tools.push(h.join(".cargo/bin"));
        }
        for p in augmented_tools {
            if p.is_dir() {
                push_unique(p);
            }
        }

        for seg in &cur_segments {
            if is_system_dir(seg) {
                push_unique(seg.clone());
            }
        }
        for fallback in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            push_unique(PathBuf::from(fallback));
        }
        env::join_paths(&parts)
            .unwrap_or_else(|_| cur_path.map(ToOwned::to_owned).unwrap_or_default())
    }
}

pub(crate) fn resolved_ssh_auth_sock() -> Option<String> {
    if let Ok(val) = env::var("SSH_AUTH_SOCK") {
        if !val.trim().is_empty() {
            return Some(val);
        }
    }
    if current_os() == "macos" {
        static LAUNCHCTL_SOCK: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
        return LAUNCHCTL_SOCK
            .get_or_init(|| {
                run_cmd_timeout(
                    "/bin/launchctl",
                    &["getenv", "SSH_AUTH_SOCK"],
                    Duration::from_secs(2),
                )
                .and_then(|(ok, out, _)| {
                    let s = out.trim();
                    (ok && !s.is_empty()).then(|| s.to_string())
                })
            })
            .clone();
    }
    None
}

fn should_scrub_env_key(k: &str) -> bool {
    k.starts_with("GIT_")
        || k.starts_with("DYLD_")
        || k.starts_with("LD_")
        || k.starts_with("PYTHON")
        || matches!(
            k,
            "BASH_ENV"
                | "ENV"
                | "CDPATH"
                | "RSYNC_RSH"
                | "QMAKE"
                | "MACDEPLOYQT"
                | "MAC_CODESIGN_IDENTITY"
                | "PERL5OPT"
        )
}

pub(crate) fn configure_tokio_cmd_env(cmd: &mut tokio::process::Command) {
    for (key, _) in env::vars_os() {
        if key.to_str().is_some_and(should_scrub_env_key) {
            cmd.env_remove(&key);
        }
    }
    cmd.env("PATH", augmented_path());
    if let Some(sock) = resolved_ssh_auth_sock() {
        cmd.env("SSH_AUTH_SOCK", sock);
    }
}

pub(crate) fn configure_std_cmd_env(cmd: &mut Command) {
    for (key, _) in env::vars_os() {
        if key.to_str().is_some_and(should_scrub_env_key) {
            cmd.env_remove(&key);
        }
    }
    cmd.env("PATH", augmented_path());
    if let Some(sock) = resolved_ssh_auth_sock() {
        cmd.env("SSH_AUTH_SOCK", sock);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn augmented_path_preserves_caller_prefix_before_tool_dirs_and_augments_minimal_gui_path() {
        let tmp = tempfile::tempdir().unwrap();
        let custom_dir = tmp.path().join("custom-bin");
        let cargo_bin = tmp.path().join(".cargo/bin");
        fs::create_dir_all(&custom_dir).unwrap();
        fs::create_dir_all(&cargo_bin).unwrap();

        let existing = env::join_paths([
            custom_dir.as_path(),
            Path::new("/usr/bin"),
            Path::new("/bin"),
        ])
        .unwrap();
        let joined = augmented_path_from(Some(&existing), Some(tmp.path()));
        let split: Vec<PathBuf> = env::split_paths(&joined).collect();

        assert!(split.contains(&cargo_bin));
        assert!(split.contains(&custom_dir));
        #[cfg(not(windows))]
        {
            let custom_pos = split.iter().position(|p| p == &custom_dir).unwrap();
            let cargo_pos = split.iter().position(|p| p == &cargo_bin).unwrap();
            let usr_bin_pos = split
                .iter()
                .position(|p| p == Path::new("/usr/bin"))
                .unwrap();
            assert!(
                custom_pos < cargo_pos,
                "caller non-system PATH prefix must win over tool fallbacks"
            );
            assert!(
                cargo_pos < usr_bin_pos,
                "tool fallbacks must still precede /usr/bin"
            );

            // LaunchServices minimal GUI PATH gets Homebrew/cargo prepended ahead of /usr/bin
            let gui_minimal = env::join_paths([
                Path::new("/usr/bin"),
                Path::new("/bin"),
                Path::new("/usr/sbin"),
                Path::new("/sbin"),
            ])
            .unwrap();
            let gui_joined = augmented_path_from(Some(&gui_minimal), Some(tmp.path()));
            let gui_split: Vec<PathBuf> = env::split_paths(&gui_joined).collect();
            let gui_cargo_pos = gui_split.iter().position(|p| p == &cargo_bin).unwrap();
            let gui_usr_pos = gui_split
                .iter()
                .position(|p| p == Path::new("/usr/bin"))
                .unwrap();
            assert!(gui_cargo_pos < gui_usr_pos);
        }
    }
}
