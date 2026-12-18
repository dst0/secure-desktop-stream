//! Cross-distro Linux host package detection, missing-tool resolution, and safe install command rendering.

use crate::config_gen::{FirewallBackend, HostProfileKind};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LinuxDistroFamily {
    Debian,
    Fedora,
    Arch,
    #[default]
    Unknown,
}

impl LinuxDistroFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debian => "debian",
            Self::Fedora => "fedora",
            Self::Arch => "arch",
            Self::Unknown => "unknown",
        }
    }
}

/// Parses Linux distro family from `/etc/os-release` contents.
pub fn parse_distro_family(os_release: &str) -> LinuxDistroFamily {
    let mut id_tokens = Vec::new();
    for line in os_release.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("ID=")
            .or_else(|| trimmed.strip_prefix("ID_LIKE="))
        {
            let clean = rest.trim_matches(|c| c == '"' || c == '\'');
            for tok in clean.split_whitespace() {
                id_tokens.push(tok.to_ascii_lowercase());
            }
        }
    }
    for tok in &id_tokens {
        if matches!(
            tok.as_str(),
            "ubuntu" | "debian" | "pop" | "linuxmint" | "raspbian"
        ) {
            return LinuxDistroFamily::Debian;
        }
    }
    for tok in &id_tokens {
        if matches!(
            tok.as_str(),
            "fedora" | "rhel" | "centos" | "rocky" | "almalinux"
        ) {
            return LinuxDistroFamily::Fedora;
        }
    }
    for tok in &id_tokens {
        if matches!(tok.as_str(), "arch" | "manjaro" | "endeavouros") {
            return LinuxDistroFamily::Arch;
        }
    }
    LinuxDistroFamily::Unknown
}

pub fn detect_local_distro_family() -> LinuxDistroFamily {
    match fs::read_to_string("/etc/os-release") {
        Ok(content) => parse_distro_family(&content),
        Err(_) => LinuxDistroFamily::Unknown,
    }
}

/// Returns the fixed, validated storage diagnostic packages (`smartmontools`, `nvme-cli`).
pub fn storage_tool_packages() -> &'static [&'static str] {
    &["smartmontools", "nvme-cli"]
}

/// Returns the deduplicated package allowlist required for a Linux host profile and firewall backend.
pub fn required_host_packages(
    profile: HostProfileKind,
    firewall: FirewallBackend,
    distro: LinuxDistroFamily,
    include_storage_tools: bool,
) -> Vec<&'static str> {
    required_host_packages_with_dual(profile, firewall, distro, include_storage_tools, false)
}

/// Returns the deduplicated package allowlist required for a Linux host profile, optional dual
/// Wayland + X11 support, and firewall backend.
pub fn required_host_packages_with_dual(
    profile: HostProfileKind,
    firewall: FirewallBackend,
    distro: LinuxDistroFamily,
    include_storage_tools: bool,
    enable_dual_display: bool,
) -> Vec<&'static str> {
    if profile == HostProfileKind::WindowsHost {
        return Vec::new();
    }

    let mut out: Vec<&'static str> = Vec::new();
    let push_uniq = |list: &mut Vec<&'static str>, pkg: &'static str| {
        if !list.contains(&pkg) {
            list.push(pkg);
        }
    };

    let base_for = |p: HostProfileKind| -> &'static [&'static str] {
        match (p, distro) {
            (
                HostProfileKind::LinuxVirtualWayland,
                LinuxDistroFamily::Debian | LinuxDistroFamily::Unknown,
            ) => &[
                "labwc",
                "wlr-randr",
                "qt6-wayland",
                "lxqt-panel",
                "pcmanfm-qt",
                "lxqt-menu-data",
                "lxqt-config",
                "lxqt-archiver",
                "qt6-svg-plugins",
                "papirus-icon-theme",
                "breeze-cursor-theme",
                "qterminal",
                "dbus-daemon",
                "pipewire",
                "wireplumber",
                "pipewire-pulse",
            ],
            (HostProfileKind::LinuxVirtualWayland, LinuxDistroFamily::Fedora) => &[
                "labwc",
                "wlr-randr",
                "qt6-qtwayland",
                "lxqt-panel",
                "pcmanfm-qt",
                "lxqt-menu-data",
                "lxqt-config",
                "lxqt-archiver",
                "qt6-qtsvg",
                "papirus-icon-theme",
                "breeze-cursor-theme",
                "qterminal",
                "dbus-daemon",
                "pipewire",
                "wireplumber",
                "pipewire-pulseaudio",
            ],
            (HostProfileKind::LinuxVirtualWayland, LinuxDistroFamily::Arch) => &[
                "labwc",
                "wlr-randr",
                "qt6-wayland",
                "lxqt-panel",
                "pcmanfm-qt",
                "lxqt-menu-data",
                "lxqt-config",
                "lxqt-archiver",
                "qt6-svg",
                "papirus-icon-theme",
                "breeze-icons",
                "qterminal",
                "dbus",
                "pipewire",
                "wireplumber",
                "pipewire-pulse",
            ],
            (
                HostProfileKind::LinuxVirtualX11,
                LinuxDistroFamily::Debian | LinuxDistroFamily::Unknown,
            ) => &[
                "xserver-xorg-core",
                "xserver-xorg-video-dummy",
                "xauth",
                "x11-utils",
                "x11-xserver-utils",
                "util-linux",
                "openbox",
                "lxqt-panel",
                "pcmanfm-qt",
                "lxqt-menu-data",
                "lxqt-config",
                "lxqt-archiver",
                "qt6-svg-plugins",
                "papirus-icon-theme",
                "breeze-cursor-theme",
                "qterminal",
                "dbus-daemon",
                "pipewire",
                "wireplumber",
                "pipewire-pulse",
            ],
            (HostProfileKind::LinuxVirtualX11, LinuxDistroFamily::Fedora) => &[
                "xorg-x11-server-Xorg",
                "xorg-x11-drv-dummy",
                "xauth",
                "xdpyinfo",
                "xwininfo",
                "xprop",
                "xrandr",
                "xset",
                "util-linux",
                "openbox",
                "lxqt-panel",
                "pcmanfm-qt",
                "lxqt-menu-data",
                "lxqt-config",
                "lxqt-archiver",
                "qt6-qtsvg",
                "papirus-icon-theme",
                "breeze-cursor-theme",
                "qterminal",
                "dbus-daemon",
                "pipewire",
                "wireplumber",
                "pipewire-pulseaudio",
            ],
            (HostProfileKind::LinuxVirtualX11, LinuxDistroFamily::Arch) => &[
                "xorg-server",
                "xf86-video-dummy",
                "xorg-xauth",
                "xorg-xdpyinfo",
                "xorg-xwininfo",
                "xorg-xprop",
                "xorg-xrandr",
                "xorg-xset",
                "util-linux",
                "openbox",
                "lxqt-panel",
                "pcmanfm-qt",
                "lxqt-menu-data",
                "lxqt-config",
                "lxqt-archiver",
                "qt6-svg",
                "papirus-icon-theme",
                "breeze-icons",
                "qterminal",
                "dbus",
                "pipewire",
                "wireplumber",
                "pipewire-pulse",
            ],
            (
                HostProfileKind::LinuxPhysicalX11,
                LinuxDistroFamily::Debian | LinuxDistroFamily::Unknown,
            ) => &[
                "x11-xserver-utils",
                "pipewire",
                "wireplumber",
                "pipewire-pulse",
            ],
            (HostProfileKind::LinuxPhysicalX11, LinuxDistroFamily::Fedora) => {
                &["xrandr", "pipewire", "wireplumber", "pipewire-pulseaudio"]
            }
            (HostProfileKind::LinuxPhysicalX11, LinuxDistroFamily::Arch) => {
                &["xorg-xrandr", "pipewire", "wireplumber", "pipewire-pulse"]
            }
            (
                HostProfileKind::LinuxPhysicalGnome,
                LinuxDistroFamily::Debian | LinuxDistroFamily::Unknown,
            ) => &[
                "xdg-desktop-portal",
                "xdg-desktop-portal-gnome",
                "pipewire",
                "wireplumber",
                "pipewire-pulse",
            ],
            (HostProfileKind::LinuxPhysicalGnome, LinuxDistroFamily::Fedora) => &[
                "xdg-desktop-portal",
                "xdg-desktop-portal-gnome",
                "pipewire",
                "wireplumber",
                "pipewire-pulseaudio",
            ],
            (HostProfileKind::LinuxPhysicalGnome, LinuxDistroFamily::Arch) => &[
                "xdg-desktop-portal",
                "xdg-desktop-portal-gnome",
                "pipewire",
                "wireplumber",
                "pipewire-pulse",
            ],
            (HostProfileKind::WindowsHost, _) => &[],
        }
    };

    for &pkg in base_for(profile) {
        push_uniq(&mut out, pkg);
    }
    if enable_dual_display && profile.is_virtual_linux() {
        let other = if profile == HostProfileKind::LinuxVirtualWayland {
            HostProfileKind::LinuxVirtualX11
        } else {
            HostProfileKind::LinuxVirtualWayland
        };
        for &pkg in base_for(other) {
            push_uniq(&mut out, pkg);
        }
    }

    // `config_gen::generate_host_bundle` maps FirewallBackend::Auto on Linux to Ufw,
    // so ensure the matching firewall CLI package is present too.
    let fw_pkg = match firewall {
        FirewallBackend::Ufw | FirewallBackend::Auto => Some("ufw"),
        FirewallBackend::Firewalld => Some("firewalld"),
        FirewallBackend::Nftables => Some("nftables"),
        FirewallBackend::Windows => None,
    };
    if let Some(pkg) = fw_pkg {
        push_uniq(&mut out, pkg);
    }

    if include_storage_tools {
        for &pkg in storage_tool_packages() {
            push_uniq(&mut out, pkg);
        }
    }

    out
}

const XORG_PROBES: &[&str] = &["/usr/lib/xorg/Xorg", "Xorg"];
const DUMMY_DRV_PROBES: &[&str] = &[
    "/usr/lib/xorg/modules/drivers/dummy_drv.so",
    "/usr/lib64/xorg/modules/drivers/dummy_drv.so",
];
const QT6_WAYLAND_PROBES: &[&str] = &[
    "/usr/lib/x86_64-linux-gnu/qt6/plugins/platforms/libqwayland-generic.so",
    "/usr/lib/aarch64-linux-gnu/qt6/plugins/platforms/libqwayland-generic.so",
    "/usr/lib64/qt6/plugins/platforms/libqwayland-generic.so",
    "/usr/lib/qt6/plugins/platforms/libqwayland-generic.so",
];
const UFW_PROBES: &[&str] = &["/usr/sbin/ufw", "ufw"];
const NFT_PROBES: &[&str] = &["/usr/sbin/nft", "nft"];
const SMARTCTL_PROBES: &[&str] = &["/usr/sbin/smartctl", "smartctl"];
const NVME_PROBES: &[&str] = &["/usr/sbin/nvme", "nvme"];
const XDG_PORTAL_PROBES: &[&str] = &[
    "/usr/libexec/xdg-desktop-portal",
    "/usr/lib/xdg-desktop-portal",
];
const XDG_PORTAL_GNOME_PROBES: &[&str] = &[
    "/usr/libexec/xdg-desktop-portal-gnome",
    "/usr/lib/xdg-desktop-portal-gnome",
];

/// Maps package names to executable/file probes used as fallback when no package DB matches.
pub fn package_binary_probes(pkg: &str) -> &'static [&'static str] {
    match pkg {
        "xdg-desktop-portal" => XDG_PORTAL_PROBES,
        "xdg-desktop-portal-gnome" => XDG_PORTAL_GNOME_PROBES,
        "xserver-xorg-core" | "xorg-x11-server-Xorg" | "xorg-server" => XORG_PROBES,
        "xserver-xorg-video-dummy" | "xorg-x11-drv-dummy" | "xf86-video-dummy" => DUMMY_DRV_PROBES,
        "xauth" | "xorg-xauth" => &["xauth"],
        "x11-utils" => &["xdpyinfo", "xwininfo", "xprop"],
        "x11-xserver-utils" => &["xrandr", "xset"],
        "xdpyinfo" | "xorg-xdpyinfo" => &["xdpyinfo"],
        "xwininfo" | "xorg-xwininfo" => &["xwininfo"],
        "xprop" | "xorg-xprop" => &["xprop"],
        "xrandr" | "xorg-xrandr" => &["xrandr"],
        "xset" | "xorg-xset" => &["xset"],
        "util-linux" => &["mcookie"],
        "openbox" => &["openbox"],
        "lxqt-panel" => &["lxqt-panel"],
        "pcmanfm-qt" => &["pcmanfm-qt"],
        "lxqt-config" => &["lxqt-config"],
        "lxqt-archiver" => &["lxqt-archiver"],
        "qterminal" => &["qterminal"],
        "dbus-daemon" | "dbus" => &["dbus-run-session"],
        "labwc" => &["labwc"],
        "wlr-randr" => &["wlr-randr"],
        "qt6-wayland" | "qt6-qtwayland" => QT6_WAYLAND_PROBES,
        "pipewire" => &["pipewire", "wpctl"],
        "wireplumber" => &["wireplumber"],
        "pipewire-pulse" | "pipewire-pulseaudio" => &["pipewire-pulse"],
        "ufw" => UFW_PROBES,
        "firewalld" => &["firewall-cmd"],
        "nftables" => NFT_PROBES,
        "smartmontools" => SMARTCTL_PROBES,
        "nvme-cli" => NVME_PROBES,
        _ => &[],
    }
}

/// Returns required artifact probe groups for `pkg`.
/// Every outer group must be satisfied, while each inner slice lists alternative paths/commands
/// for a single artifact (satisfied when any alternative exists).
pub fn package_probe_groups(pkg: &str) -> &'static [&'static [&'static str]] {
    match pkg {
        "xdg-desktop-portal" => &[XDG_PORTAL_PROBES],
        "xdg-desktop-portal-gnome" => &[XDG_PORTAL_GNOME_PROBES],
        "xserver-xorg-core" | "xorg-x11-server-Xorg" | "xorg-server" => &[XORG_PROBES],
        "xserver-xorg-video-dummy" | "xorg-x11-drv-dummy" | "xf86-video-dummy" => {
            &[DUMMY_DRV_PROBES]
        }
        "xauth" | "xorg-xauth" => &[&["xauth"]],
        "x11-utils" => &[&["xdpyinfo"], &["xwininfo"], &["xprop"]],
        "x11-xserver-utils" => &[&["xrandr"], &["xset"]],
        "xdpyinfo" | "xorg-xdpyinfo" => &[&["xdpyinfo"]],
        "xwininfo" | "xorg-xwininfo" => &[&["xwininfo"]],
        "xprop" | "xorg-xprop" => &[&["xprop"]],
        "xrandr" | "xorg-xrandr" => &[&["xrandr"]],
        "xset" | "xorg-xset" => &[&["xset"]],
        "util-linux" => &[&["mcookie"]],
        "openbox" => &[&["openbox"]],
        "lxqt-panel" => &[&["lxqt-panel"]],
        "pcmanfm-qt" => &[&["pcmanfm-qt"]],
        "lxqt-config" => &[&["lxqt-config"]],
        "lxqt-archiver" => &[&["lxqt-archiver"]],
        "qterminal" => &[&["qterminal"]],
        "dbus-daemon" | "dbus" => &[&["dbus-run-session"]],
        "labwc" => &[&["labwc"]],
        "wlr-randr" => &[&["wlr-randr"]],
        "qt6-wayland" | "qt6-qtwayland" => &[QT6_WAYLAND_PROBES],
        "pipewire" => &[&["pipewire"], &["wpctl"]],
        "wireplumber" => &[&["wireplumber"]],
        "pipewire-pulse" | "pipewire-pulseaudio" => &[&["pipewire-pulse"]],
        "ufw" => &[UFW_PROBES],
        "firewalld" => &[&["firewall-cmd"]],
        "nftables" => &[NFT_PROBES],
        "smartmontools" => &[SMARTCTL_PROBES],
        "nvme-cli" => &[NVME_PROBES],
        _ => &[],
    }
}

/// Evaluates `package_probe_groups(pkg)` against a file/binary existence predicate.
/// Packages with no defined probes return `true` (cannot be flagged missing by fallback probes).
pub fn package_probes_satisfied<F>(pkg: &str, mut exists: F) -> bool
where
    F: FnMut(&str) -> bool,
{
    let groups = package_probe_groups(pkg);
    groups.is_empty() || groups.iter().all(|alts| alts.iter().any(|p| exists(p)))
}

/// Validates a Linux package identifier strictly (`[A-Za-z0-9+._-]`, never starting with `-`).
pub fn is_valid_package_name(pkg: &str) -> bool {
    !pkg.is_empty()
        && pkg.len() <= 96
        && !pkg.starts_with('-')
        && pkg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalLinuxDepsStatus {
    pub distro_family: LinuxDistroFamily,
    pub missing_host_packages: Vec<String>,
    pub missing_storage_packages: Vec<String>,
    pub installed_storage_tools: Vec<String>,
}

/// Parses `dpkg-query -W -f='${Package}\t${Status}\n'` output and returns only missing candidates.
pub fn parse_dpkg_query_missing(stdout: &str, candidates: &[&str]) -> Vec<String> {
    let mut installed = HashSet::new();
    for line in stdout.lines() {
        if let Some((pkg, status)) = line.split_once('\t') {
            if status.contains("install ok installed") {
                installed.insert(pkg.trim().to_string());
            }
        }
    }
    candidates
        .iter()
        .filter(|&&c| !installed.contains(c))
        .map(|&s| s.to_string())
        .collect()
}

fn local_binary_or_file_exists(target: &str) -> bool {
    if target.starts_with('/') {
        return Path::new(target).exists();
    }
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            if dir.join(target).is_file() {
                return true;
            }
        }
    }
    for sbin_dir in ["/usr/sbin", "/sbin"] {
        if Path::new(sbin_dir).join(target).is_file() {
            return true;
        }
    }
    false
}

fn query_local_missing_pkgs(distro: LinuxDistroFamily, candidates: &[&str]) -> Vec<String> {
    if candidates.is_empty() {
        return Vec::new();
    }
    match distro {
        LinuxDistroFamily::Debian => {
            if let Ok(out) = Command::new("dpkg-query")
                .args(["-W", "-f=${Package}\t${Status}\n"])
                .args(candidates)
                .stdin(Stdio::null())
                .output()
            {
                let stdout = String::from_utf8_lossy(&out.stdout);
                return parse_dpkg_query_missing(&stdout, candidates);
            }
        }
        LinuxDistroFamily::Fedora => {
            if local_binary_or_file_exists("rpm") {
                let mut missing = Vec::new();
                for &pkg in candidates {
                    let ok = Command::new("rpm")
                        .args(["-q", pkg])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .is_ok_and(|s| s.success());
                    if !ok {
                        missing.push(pkg.to_string());
                    }
                }
                return missing;
            }
        }
        LinuxDistroFamily::Arch => {
            if local_binary_or_file_exists("pacman") {
                let mut missing = Vec::new();
                for &pkg in candidates {
                    let ok = Command::new("pacman")
                        .args(["-Q", pkg])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .is_ok_and(|s| s.success());
                    if !ok {
                        missing.push(pkg.to_string());
                    }
                }
                return missing;
            }
        }
        LinuxDistroFamily::Unknown => {}
    }

    // Portable fallback using binary/file probes when no native package DB tool was detected.
    candidates
        .iter()
        .filter(|&&pkg| !package_probes_satisfied(pkg, local_binary_or_file_exists))
        .map(|&s| s.to_string())
        .collect()
}

/// Checks local Linux host runtime dependencies and optional disk diagnostic packages.
pub fn detect_local_linux_deps(
    profile: HostProfileKind,
    firewall: FirewallBackend,
) -> LocalLinuxDepsStatus {
    detect_local_linux_deps_with_dual(profile, firewall, false)
}

/// Checks local Linux host runtime dependencies (with optional dual Wayland+X11 packages) and optional disk diagnostic packages.
pub fn detect_local_linux_deps_with_dual(
    profile: HostProfileKind,
    firewall: FirewallBackend,
    enable_dual_display: bool,
) -> LocalLinuxDepsStatus {
    let distro_family = detect_local_distro_family();
    let host_candidates = required_host_packages_with_dual(
        profile,
        firewall,
        distro_family,
        false,
        enable_dual_display,
    );
    let missing_host_packages = query_local_missing_pkgs(distro_family, &host_candidates);

    let storage_candidates = storage_tool_packages();
    let missing_storage_packages = query_local_missing_pkgs(distro_family, storage_candidates);
    let installed_storage_tools = storage_candidates
        .iter()
        .filter(|&&p| !missing_storage_packages.iter().any(|m| m == p))
        .map(|&s| s.to_string())
        .collect();

    LocalLinuxDepsStatus {
        distro_family,
        missing_host_packages,
        missing_storage_packages,
        installed_storage_tools,
    }
}

#[derive(Debug, Clone, Default)]
pub struct RemoteDepsProbeResult {
    pub distro: LinuxDistroFamily,
    pub detected_firewall: Option<FirewallBackend>,
    pub missing_packages: Vec<String>,
    pub missing_storage_packages: Vec<String>,
    pub installed_storage_packages: Vec<String>,
}

/// Parses a single `FW=<backend>` preflight stdout line into a concrete firewall backend.
pub(crate) fn parse_firewall_line(line: &str) -> Option<FirewallBackend> {
    match line.trim() {
        "FW=ufw" => Some(FirewallBackend::Ufw),
        "FW=firewalld" => Some(FirewallBackend::Firewalld),
        "FW=nftables" => Some(FirewallBackend::Nftables),
        _ => None,
    }
}

/// Builds a read-only POSIX shell snippet to probe remote distro, firewall, and exact missing packages over SSH.
pub fn build_remote_deps_probe_sh(
    profile: HostProfileKind,
    firewall: FirewallBackend,
    include_storage_tools: bool,
) -> String {
    build_remote_deps_probe_sh_with_dual(profile, firewall, include_storage_tools, false)
}

/// Builds a read-only POSIX shell snippet to probe remote distro, firewall, and exact missing packages (with optional dual Wayland+X11).
pub fn build_remote_deps_probe_sh_with_dual(
    profile: HostProfileKind,
    firewall: FirewallBackend,
    include_storage_tools: bool,
    enable_dual_display: bool,
) -> String {
    let deb_pkgs = required_host_packages_with_dual(
        profile,
        firewall,
        LinuxDistroFamily::Debian,
        true,
        enable_dual_display,
    )
    .join(" ");
    let fed_pkgs = required_host_packages_with_dual(
        profile,
        firewall,
        LinuxDistroFamily::Fedora,
        true,
        enable_dual_display,
    )
    .join(" ");
    let arch_pkgs = required_host_packages_with_dual(
        profile,
        firewall,
        LinuxDistroFamily::Arch,
        true,
        enable_dual_display,
    )
    .join(" ");
    let include_storage_flag = if include_storage_tools { "1" } else { "0" };

    let inner = format!(
        r#"uname -sm; command -v ufw firewall-cmd nft systemctl || true; find /dev/dri -maxdepth 1 -name 'renderD*' 2>/dev/null || true
if command -v ufw >/dev/null 2>&1; then echo FW=ufw; elif command -v firewall-cmd >/dev/null 2>&1; then echo FW=firewalld; elif command -v nft >/dev/null 2>&1; then echo FW=nftables; else echo FW=none; fi
distro=unknown
if [ -r /etc/os-release ]; then
  ids=$(awk -F= '/^(ID|ID_LIKE)=/ {{ gsub(/["\047]/, "", $2); print tolower($2) }}' /etc/os-release | tr '\n' ' ')
  case " $ids " in
    *" ubuntu "*|*" debian "*|*" pop "*|*" linuxmint "*) distro=debian ;;
    *" fedora "*|*" rhel "*|*" centos "*|*" rocky "*|*" almalinux "*) distro=fedora ;;
    *" arch "*|*" manjaro "*|*" endeavouros "*) distro=arch ;;
  esac
fi
printf 'SDS_DISTRO=%s\n' "$distro"
case "$distro" in
  debian)
    if command -v dpkg-query >/dev/null 2>&1; then
      set -- {deb_pkgs}
      for p in "$@"; do
        st=$(dpkg-query -W -f='${{Status}}' "$p" 2>/dev/null || true)
        if [ "$st" != "install ok installed" ]; then
          printf 'SDS_MISSING_PKG=%s\n' "$p"
        elif [ "$p" = smartmontools ] || [ "$p" = nvme-cli ]; then
          printf 'SDS_STORAGE_OK=%s\n' "$p"
        fi
      done
    fi
    ;;
  fedora)
    if command -v rpm >/dev/null 2>&1; then
      set -- {fed_pkgs}
      for p in "$@"; do
        if ! rpm -q "$p" >/dev/null 2>&1; then
          printf 'SDS_MISSING_PKG=%s\n' "$p"
        elif [ "$p" = smartmontools ] || [ "$p" = nvme-cli ]; then
          printf 'SDS_STORAGE_OK=%s\n' "$p"
        fi
      done
    fi
    ;;
  arch)
    if command -v pacman >/dev/null 2>&1; then
      set -- {arch_pkgs}
      for p in "$@"; do
        if ! pacman -Q "$p" >/dev/null 2>&1; then
          printf 'SDS_MISSING_PKG=%s\n' "$p"
        elif [ "$p" = smartmontools ] || [ "$p" = nvme-cli ]; then
          printf 'SDS_STORAGE_OK=%s\n' "$p"
        fi
      done
    fi
    ;;
esac
printf 'SDS_STORAGE_REQUESTED=%s\n' "{include_storage_flag}""#
    );
    format!("sh -c {}", crate::validation::shell_single_quote(&inner))
}

/// Parses remote PQ-SSH probe stdout, strictly filtering `SDS_MISSING_PKG` against the compile-time allowlist.
pub fn parse_remote_deps_probe(
    stdout: &str,
    profile: HostProfileKind,
    firewall: FirewallBackend,
    include_storage_tools: bool,
) -> RemoteDepsProbeResult {
    parse_remote_deps_probe_with_dual(stdout, profile, firewall, include_storage_tools, false)
}

/// Parses remote PQ-SSH probe stdout, strictly filtering `SDS_MISSING_PKG` against the compile-time allowlist (with optional dual Wayland+X11).
pub fn parse_remote_deps_probe_with_dual(
    stdout: &str,
    profile: HostProfileKind,
    firewall: FirewallBackend,
    include_storage_tools: bool,
    enable_dual_display: bool,
) -> RemoteDepsProbeResult {
    let mut distro = LinuxDistroFamily::Unknown;
    let mut detected_firewall = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(d) = trimmed.strip_prefix("SDS_DISTRO=") {
            distro = match d.trim() {
                "debian" => LinuxDistroFamily::Debian,
                "fedora" => LinuxDistroFamily::Fedora,
                "arch" => LinuxDistroFamily::Arch,
                _ => LinuxDistroFamily::Unknown,
            };
        } else if detected_firewall.is_none() {
            detected_firewall = parse_firewall_line(trimmed);
        }
    }

    let allowed_host: HashSet<&str> =
        required_host_packages_with_dual(profile, firewall, distro, false, enable_dual_display)
            .into_iter()
            .collect();
    let allowed_storage: HashSet<&str> = storage_tool_packages().iter().copied().collect();

    let mut missing_packages = Vec::new();
    let mut missing_storage_packages = Vec::new();
    let mut installed_storage_packages = Vec::new();

    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(pkg) = trimmed.strip_prefix("SDS_MISSING_PKG=") {
            let pkg = pkg.trim();
            if allowed_storage.contains(pkg) {
                if !missing_storage_packages.iter().any(|p| p == pkg) {
                    missing_storage_packages.push(pkg.to_string());
                }
                if include_storage_tools && !missing_packages.iter().any(|p| p == pkg) {
                    missing_packages.push(pkg.to_string());
                }
            } else if allowed_host.contains(pkg) && !missing_packages.iter().any(|p| p == pkg) {
                missing_packages.push(pkg.to_string());
            }
        } else if let Some(pkg) = trimmed.strip_prefix("SDS_STORAGE_OK=") {
            let pkg = pkg.trim();
            if allowed_storage.contains(pkg) && !installed_storage_packages.iter().any(|p| p == pkg)
            {
                installed_storage_packages.push(pkg.to_string());
            }
        }
    }

    RemoteDepsProbeResult {
        distro,
        detected_firewall,
        missing_packages,
        missing_storage_packages,
        installed_storage_packages,
    }
}

/// Renders one distro-appropriate sudo install command for validated missing packages (or empty if none missing).
pub fn render_package_install_commands(
    distro: LinuxDistroFamily,
    missing_pkgs: &[String],
) -> Result<Vec<String>, String> {
    if missing_pkgs.is_empty() {
        return Ok(Vec::new());
    }
    for pkg in missing_pkgs {
        if !is_valid_package_name(pkg) {
            return Err(format!("Refusing unsafe package name: '{pkg}'"));
        }
    }
    let joined = missing_pkgs.join(" ");
    let cmd = match distro {
        LinuxDistroFamily::Debian => format!(
            "sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {joined}"
        ),
        LinuxDistroFamily::Fedora => format!("sudo dnf install -y {joined}"),
        LinuxDistroFamily::Arch => format!("sudo pacman -S --needed --noconfirm {joined}"),
        LinuxDistroFamily::Unknown => format!(
            "echo 'Install required packages with your system package manager: {joined}' >&2 && exit 1"
        ),
    };
    Ok(vec![cmd])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_deps_probe_sh_executes_cleanly_under_bash_and_zsh() {
        let script = build_remote_deps_probe_sh_with_dual(
            HostProfileKind::LinuxVirtualWayland,
            FirewallBackend::Auto,
            true,
            true,
        );
        for shell in ["/bin/bash", "/bin/zsh"] {
            if !Path::new(shell).exists() {
                continue;
            }
            let out = Command::new(shell)
                .args(["-c", &script])
                .output()
                .unwrap_or_else(|e| panic!("spawn {shell}: {e}"));
            assert!(
                out.status.success(),
                "{shell} failed ({:?}): stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("SDS_DISTRO="),
                "{shell} missing SDS_DISTRO: {stdout}"
            );
            assert!(
                stdout.contains("SDS_STORAGE_REQUESTED=1"),
                "{shell} missing SDS_STORAGE_REQUESTED: {stdout}"
            );
        }
    }
}
