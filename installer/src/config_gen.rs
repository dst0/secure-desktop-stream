//! Hardened configuration, systemd unit, desktop isolation, and firewall generator
//! for Linux (Virtual Wayland / Virtual X11 / Physical X11 / Physical GNOME Wayland) and Windows hosts.

use crate::validation::{
    validate_instance_name, validate_lan_controller_ip, validate_render_device,
    validate_resolution, validate_tailnet_client_ips, validate_x11_display,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostProfileKind {
    LinuxVirtualWayland,
    LinuxVirtualX11,
    LinuxPhysicalX11,
    LinuxPhysicalGnome,
    WindowsHost,
}

impl HostProfileKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LinuxVirtualWayland => "linux-virtual-wayland",
            Self::LinuxVirtualX11 => "linux-virtual-x11",
            Self::LinuxPhysicalX11 => "linux-physical-x11",
            Self::LinuxPhysicalGnome => "linux-physical-gnome",
            Self::WindowsHost => "windows-host",
        }
    }

    pub fn is_virtual_linux(self) -> bool {
        matches!(self, Self::LinuxVirtualWayland | Self::LinuxVirtualX11)
    }

    pub fn default_dual_display(self) -> bool {
        matches!(self, Self::LinuxVirtualWayland)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EncoderKind {
    Auto,
    Vaapi,
    Nvenc,
    Amf,
    Quicksync,
    Software,
}

impl EncoderKind {
    pub fn sunshine_value(self, profile: HostProfileKind) -> Option<&'static str> {
        match self {
            Self::Auto => match profile {
                HostProfileKind::LinuxVirtualWayland
                | HostProfileKind::LinuxVirtualX11
                | HostProfileKind::LinuxPhysicalX11
                | HostProfileKind::LinuxPhysicalGnome => Some("vaapi"),
                HostProfileKind::WindowsHost => None,
            },
            Self::Vaapi => Some("vaapi"),
            Self::Nvenc => Some("nvenc"),
            Self::Amf => Some("amdvce"),
            Self::Quicksync => Some("quicksync"),
            Self::Software => Some("software"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FirewallBackend {
    Auto,
    Ufw,
    Firewalld,
    Nftables,
    Windows,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DesktopPrivilegeMode {
    #[default]
    AllowSudo,
    NoNewPrivileges,
}

impl DesktopPrivilegeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AllowSudo => "allow-sudo",
            Self::NoNewPrivileges => "no-new-privileges",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostConfigParams {
    #[serde(default = "default_instance_name")]
    pub instance_name: String,
    pub controller_ip: String,
    /// Tailscale client addresses (`100.64.0.0/10`) additionally allowed through the host
    /// firewall; empty by default (no tailnet rules).
    #[serde(default)]
    pub tailnet_client_ips: Vec<String>,
    pub profile: HostProfileKind,
    #[serde(default = "default_display")]
    pub display: String,
    #[serde(default = "default_resolution")]
    pub resolution: String,
    #[serde(default = "default_encoder")]
    pub encoder: EncoderKind,
    #[serde(default)]
    pub render_device: Option<String>,
    #[serde(default = "default_true")]
    pub enable_clipboard: bool,
    #[serde(default = "default_true")]
    pub enable_file_transfer: bool,
    #[serde(default = "default_true")]
    pub enable_native_file_clipboard: bool,
    #[serde(default = "default_true")]
    pub enable_mic: bool,
    #[serde(default)]
    pub enable_dual_display: bool,
    #[serde(default)]
    pub desktop_privileges: DesktopPrivilegeMode,
    #[serde(default = "default_firewall")]
    pub firewall_backend: FirewallBackend,
    #[serde(default = "default_true")]
    pub require_cnsa2: bool,
    #[serde(default)]
    pub install_dir: Option<String>,
}

fn default_instance_name() -> String {
    "sds-host".to_string()
}
fn default_display() -> String {
    ":97".to_string()
}
fn default_resolution() -> String {
    "1920x1080".to_string()
}
fn default_encoder() -> EncoderKind {
    EncoderKind::Auto
}
fn default_firewall() -> FirewallBackend {
    FirewallBackend::Auto
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedFile {
    pub rel_path: String,
    pub target_hint: String,
    pub mode: String,
    pub requires_root: bool,
    #[serde(default)]
    pub preserve_if_exists: bool,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallCommands {
    pub backend: String,
    pub setup_streaming: Vec<String>,
    pub open_pairing_47989: Vec<String>,
    pub close_pairing_47989: Vec<String>,
    #[serde(default)]
    pub remove_firewall: Vec<String>,
    pub verify_status: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedBundle {
    pub instance_name: String,
    pub profile: HostProfileKind,
    pub controller_ip: String,
    pub install_dir: String,
    pub files: BTreeMap<String, GeneratedFile>,
    pub firewall: FirewallCommands,
    pub commands_preview: Vec<String>,
    pub security_notes: Vec<String>,
}

fn validate_safe_install_dir(raw: &str, profile: HostProfileKind) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 200
        || trimmed.contains('\0')
        || trimmed.contains('\n')
        || trimmed.contains('\r')
        || trimmed.contains("..")
        || trimmed.contains('\'')
        || trimmed.contains('"')
        || trimmed.contains('$')
        || trimmed.contains('`')
        || trimmed.contains(';')
    {
        return Err(format!("unsafe install_dir: {trimmed}"));
    }
    match profile {
        HostProfileKind::WindowsHost => {
            let valid = trimmed.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, ':' | '\\' | '/' | '_' | '-' | '.' | '%' | ' ')
            });
            if !valid {
                return Err(format!("invalid Windows install_dir: {trimmed}"));
            }
            let bytes = trimmed.as_bytes();
            let drive_tail = if bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && matches!(bytes[2], b'\\' | b'/')
            {
                Some(&trimmed[3..])
            } else {
                None
            };
            let upper = trimmed.to_ascii_uppercase();
            let env_tail = [
                "%LOCALAPPDATA%\\",
                "%LOCALAPPDATA%/",
                "%PROGRAMFILES%\\",
                "%PROGRAMFILES%/",
                "%USERPROFILE%\\",
                "%USERPROFILE%/",
                "%APPDATA%\\",
                "%APPDATA%/",
            ]
            .iter()
            .find_map(|prefix| upper.starts_with(prefix).then(|| &trimmed[prefix.len()..]));
            let Some(tail) = drive_tail.or(env_tail) else {
                return Err(format!(
                    "Windows install_dir must start with a drive letter (X:\\) or allowed env prefix (%LOCALAPPDATA%, %PROGRAMFILES%, %USERPROFILE%, %APPDATA%): {trimmed}"
                ));
            };
            if tail.trim_matches(['\\', '/']).is_empty() || tail.contains('%') || tail.contains(':')
            {
                return Err(format!("invalid Windows install_dir: {trimmed}"));
            }
        }
        HostProfileKind::LinuxVirtualWayland
        | HostProfileKind::LinuxVirtualX11
        | HostProfileKind::LinuxPhysicalX11
        | HostProfileKind::LinuxPhysicalGnome => {
            if !trimmed.starts_with('/') {
                return Err(format!("Linux install_dir must be absolute: {trimmed}"));
            }
            let valid = trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.'));
            if !valid {
                return Err(format!("invalid Linux install_dir: {trimmed}"));
            }
        }
    }
    Ok(trimmed.to_string())
}

/// Validates parameters and synthesizes a complete hardened host configuration bundle.
pub fn generate_host_bundle(params: &HostConfigParams) -> Result<GeneratedBundle, String> {
    let instance = validate_instance_name(&params.instance_name).map_err(|e| e.to_string())?;
    let controller_ip =
        validate_lan_controller_ip(&params.controller_ip).map_err(|e| e.to_string())?;
    let tailnet_ips =
        validate_tailnet_client_ips(&params.tailnet_client_ips).map_err(|e| e.to_string())?;
    let needs_x11_display = params.profile == HostProfileKind::LinuxVirtualX11
        || (params.profile == HostProfileKind::LinuxVirtualWayland && params.enable_dual_display);
    let display = if needs_x11_display {
        validate_x11_display(&params.display).map_err(|e| e.to_string())?
    } else {
        String::new()
    };
    let display_num = display.trim_start_matches(':');
    let (width, height) = validate_resolution(&params.resolution).map_err(|e| e.to_string())?;
    let render_device = match params.render_device.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            Some(validate_render_device(raw).map_err(|e| e.to_string())?)
        }
        _ => None,
    };

    let install_dir = match params.install_dir.as_deref() {
        Some(raw) if !raw.trim().is_empty() => validate_safe_install_dir(raw, params.profile)?,
        _ => match params.profile {
            HostProfileKind::WindowsHost => {
                r"%LOCALAPPDATA%\Programs\SecureDesktopStream\Sunshine".to_string()
            }
            HostProfileKind::LinuxVirtualWayland
            | HostProfileKind::LinuxVirtualX11
            | HostProfileKind::LinuxPhysicalX11
            | HostProfileKind::LinuxPhysicalGnome => {
                format!("/opt/secure-desktop-stream-{instance}")
            }
        },
    };

    let effective_fw = match (params.profile, params.firewall_backend) {
        (HostProfileKind::WindowsHost, _) | (_, FirewallBackend::Windows) => {
            FirewallBackend::Windows
        }
        (_, FirewallBackend::Auto) => FirewallBackend::Ufw,
        (_, other) => other,
    };

    let firewall = generate_firewall_commands_with_tailnet(
        effective_fw,
        controller_ip,
        params.enable_mic,
        &tailnet_ips,
    );
    let mut files = BTreeMap::new();
    let mut commands_preview = Vec::new();
    let mut security_notes = vec![
        "Web Admin UI stays bound to loopback only (origin_web_ui_allowed = pc; port 47990 blocked by firewall).".into(),
        "Mandatory LAN and WAN encryption (lan_encryption_mode = 2, wan_encryption_mode = 2), UPnP/mDNS disabled.".into(),
        "Default paired client permissions are empty; grant clipboard/files/mic explicitly per paired certificate.".into(),
    ];

    if params.require_cnsa2 {
        security_notes.push(
            "CNSA 2.0 enforced (require_cnsa2 = enabled: TLS 1.3 /pair-v2, ECDSA P-384, AES-256-GCM + AAD)."
                .into(),
        );
    } else {
        security_notes.push(
            "WARNING: require_cnsa2 = disabled permits legacy HTTP pairing and mixed-version compatibility."
                .into(),
        );
    }
    let sunshine_conf = render_sunshine_conf(
        &instance,
        controller_ip,
        params.profile,
        params.encoder,
        render_device.as_deref(),
        params.enable_clipboard,
        params.enable_file_transfer,
        params.enable_native_file_clipboard,
        params.enable_mic,
        params.enable_dual_display,
        params.require_cnsa2,
    );
    files.insert(
        "sunshine.conf".into(),
        GeneratedFile {
            rel_path: "sunshine.conf".into(),
            target_hint: match params.profile {
                HostProfileKind::WindowsHost => {
                    format!(r"{install_dir}\config\sunshine.conf")
                }
                _ => format!("~/.config/{instance}-sunshine/sunshine.conf"),
            },
            mode: "0600".into(),
            requires_root: false,
            preserve_if_exists: false,
            content: sunshine_conf,
        },
    );

    match params.profile {
        HostProfileKind::LinuxVirtualWayland | HostProfileKind::LinuxVirtualX11 => {
            let use_wayland = params.profile == HostProfileKind::LinuxVirtualWayland
                || params.enable_dual_display;
            let use_x11 =
                params.profile == HostProfileKind::LinuxVirtualX11 || params.enable_dual_display;
            let wayland_default = params.profile == HostProfileKind::LinuxVirtualWayland;

            let x11_unit = format!("{instance}-display.service");
            let wl_unit = format!("{instance}-wayland.service");
            let audio_unit = format!("{instance}-audio.service");
            let sunshine_unit = format!("{instance}-sunshine.service");
            let output_sink = format!("{instance}-output");
            let primary_unit = if wayland_default {
                wl_unit.clone()
            } else {
                x11_unit.clone()
            };
            let secondary_unit = if use_wayland && use_x11 {
                Some(if wayland_default {
                    x11_unit.clone()
                } else {
                    wl_unit.clone()
                })
            } else {
                None
            };

            if use_x11 {
                files.insert(
                    "start-display.sh".into(),
                    GeneratedFile {
                        rel_path: "start-display.sh".into(),
                        target_hint: format!("{install_dir}/start-display.sh"),
                        mode: "0755".into(),
                        requires_root: true,
                        preserve_if_exists: false,
                        content: render_start_display_sh(
                            &instance,
                            &display,
                            display_num,
                            width,
                            height,
                        ),
                    },
                );
                files.insert(
                    format!("systemd/{x11_unit}"),
                    GeneratedFile {
                        rel_path: format!("systemd/{x11_unit}"),
                        target_hint: format!("~/.config/systemd/user/{x11_unit}"),
                        mode: "0644".into(),
                        requires_root: false,
                        preserve_if_exists: false,
                        content: render_virtual_display_unit(
                            &instance,
                            &display,
                            &install_dir,
                            &sunshine_unit,
                            params.desktop_privileges,
                            !wayland_default,
                        ),
                    },
                );
                files.insert(
                    "systemd/drop-ins/display-20-private-audio.conf".into(),
                    GeneratedFile {
                        rel_path: "systemd/drop-ins/display-20-private-audio.conf".into(),
                        target_hint: format!(
                            "~/.config/systemd/user/{x11_unit}.d/20-private-audio.conf"
                        ),
                        mode: "0644".into(),
                        requires_root: false,
                        preserve_if_exists: false,
                        content: render_audio_dropin(&instance, &audio_unit, &output_sink),
                    },
                );
                files.insert(
                    "systemd/drop-ins/30-private-x11-input.conf".into(),
                    GeneratedFile {
                        rel_path: "systemd/drop-ins/30-private-x11-input.conf".into(),
                        target_hint: format!(
                            "~/.config/systemd/user/{sunshine_unit}.d/30-private-x11-input.conf"
                        ),
                        mode: "0644".into(),
                        requires_root: false,
                        preserve_if_exists: false,
                        content: format!(
                            "[Service]\nEnvironment=SUNSHINE_PRIVATE_X11_INPUT={display}\n"
                        ),
                    },
                );
            }

            if use_wayland {
                files.insert(
                    "start-wayland.sh".into(),
                    GeneratedFile {
                        rel_path: "start-wayland.sh".into(),
                        target_hint: format!("{install_dir}/start-wayland.sh"),
                        mode: "0755".into(),
                        requires_root: true,
                        preserve_if_exists: false,
                        content: render_start_wayland_sh(
                            &instance,
                            width,
                            height,
                            render_device.as_deref(),
                        ),
                    },
                );
                files.insert(
                    format!("systemd/{wl_unit}"),
                    GeneratedFile {
                        rel_path: format!("systemd/{wl_unit}"),
                        target_hint: format!("~/.config/systemd/user/{wl_unit}"),
                        mode: "0644".into(),
                        requires_root: false,
                        preserve_if_exists: false,
                        content: render_virtual_wayland_unit(
                            &instance,
                            &install_dir,
                            &sunshine_unit,
                            params.desktop_privileges,
                            wayland_default,
                        ),
                    },
                );
                files.insert(
                    "systemd/drop-ins/wayland-20-private-audio.conf".into(),
                    GeneratedFile {
                        rel_path: "systemd/drop-ins/wayland-20-private-audio.conf".into(),
                        target_hint: format!(
                            "~/.config/systemd/user/{wl_unit}.d/20-private-audio.conf"
                        ),
                        mode: "0644".into(),
                        requires_root: false,
                        preserve_if_exists: false,
                        content: render_audio_dropin(&instance, &audio_unit, &output_sink),
                    },
                );
                files.insert(
                    "systemd/drop-ins/35-private-wayland-input.conf".into(),
                    GeneratedFile {
                        rel_path: "systemd/drop-ins/35-private-wayland-input.conf".into(),
                        target_hint: format!(
                            "~/.config/systemd/user/{sunshine_unit}.d/35-private-wayland-input.conf"
                        ),
                        mode: "0644".into(),
                        requires_root: false,
                        preserve_if_exists: false,
                        content: format!(
                            "[Service]\nEnvironment=SUNSHINE_PRIVATE_WAYLAND_INPUT=%t/{instance}-wayland/wayland-0\n"
                        ),
                    },
                );
            }

            if use_wayland && use_x11 {
                let default_name = if wayland_default { "wayland" } else { "x11" };
                files.insert(
                    "systemd/drop-ins/36-dual-display-default.conf".into(),
                    GeneratedFile {
                        rel_path: "systemd/drop-ins/36-dual-display-default.conf".into(),
                        target_hint: format!(
                            "~/.config/systemd/user/{sunshine_unit}.d/36-dual-display-default.conf"
                        ),
                        mode: "0644".into(),
                        requires_root: false,
                        preserve_if_exists: false,
                        content: format!(
                            "[Service]\nEnvironment=SUNSHINE_DEFAULT_DISPLAY_BACKEND={default_name}\n"
                        ),
                    },
                );
            }

            files.insert(
                "audio/start-audio.sh".into(),
                GeneratedFile {
                    rel_path: "audio/start-audio.sh".into(),
                    target_hint: format!("{install_dir}/audio/start-audio.sh"),
                    mode: "0755".into(),
                    requires_root: true,
                    preserve_if_exists: false,
                    content: render_start_audio_sh(&output_sink),
                },
            );
            files.insert(
                "audio/pipewire/pipewire.conf.d/50-sds-output.conf".into(),
                GeneratedFile {
                    rel_path: "audio/pipewire/pipewire.conf.d/50-sds-output.conf".into(),
                    target_hint: format!(
                        "{install_dir}/audio/pipewire/pipewire.conf.d/50-sds-output.conf"
                    ),
                    mode: "0644".into(),
                    requires_root: true,
                    preserve_if_exists: false,
                    content: render_pw_output_conf(&output_sink),
                },
            );
            files.insert(
                "audio/pipewire/pipewire-pulse.conf.d/50-sds-no-dynamic-sinks.conf".into(),
                GeneratedFile {
                    rel_path: "audio/pipewire/pipewire-pulse.conf.d/50-sds-no-dynamic-sinks.conf".into(),
                    target_hint: format!("{install_dir}/audio/pipewire/pipewire-pulse.conf.d/50-sds-no-dynamic-sinks.conf"),
                    mode: "0644".into(),
                    requires_root: true,
                    preserve_if_exists: false,
                    content: "pulse.properties = {\n    pulse.allow-module-loading = false\n}\n".into(),
                },
            );
            files.insert(
                "audio/wireplumber/wireplumber.conf.d/50-sds-private.conf".into(),
                GeneratedFile {
                    rel_path: "audio/wireplumber/wireplumber.conf.d/50-sds-private.conf".into(),
                    target_hint: format!("{install_dir}/audio/wireplumber/wireplumber.conf.d/50-sds-private.conf"),
                    mode: "0644".into(),
                    requires_root: true,
                    preserve_if_exists: false,
                    content: "wireplumber.profiles = {\n  sds-private = { inherits = [ policy, mixin.systemwide-session ] }\n}\n".into(),
                },
            );
            files.insert(
                "pipewire/client.conf.d/50-sds-microphone-priority.conf".into(),
                GeneratedFile {
                    rel_path: "pipewire/client.conf.d/50-sds-microphone-priority.conf".into(),
                    target_hint: format!("~/.config/{instance}-sunshine/config/pipewire/client.conf.d/50-sds-microphone-priority.conf"),
                    mode: "0600".into(),
                    requires_root: false,
                    preserve_if_exists: false,
                    content: "stream.rules = [ { matches = [ { node.name = \"sunshine-mic\" media.class = \"Audio/Source\" } ] actions = { update-props = { priority.session = 3000 } } } ]\n".into(),
                },
            );
            files.insert(
                format!("systemd/{audio_unit}"),
                GeneratedFile {
                    rel_path: format!("systemd/{audio_unit}"),
                    target_hint: format!("~/.config/systemd/user/{audio_unit}"),
                    mode: "0644".into(),
                    requires_root: false,
                    preserve_if_exists: false,
                    content: render_virtual_audio_unit(&instance, &install_dir),
                },
            );
            files.insert(
                format!("systemd/{sunshine_unit}"),
                GeneratedFile {
                    rel_path: format!("systemd/{sunshine_unit}"),
                    target_hint: format!("~/.config/systemd/user/{sunshine_unit}"),
                    mode: "0644".into(),
                    requires_root: false,
                    preserve_if_exists: false,
                    content: render_virtual_sunshine_unit(
                        &instance,
                        &display,
                        &install_dir,
                        &primary_unit,
                        secondary_unit.as_deref(),
                        use_x11,
                        use_wayland,
                        wayland_default,
                    ),
                },
            );
            files.insert(
                "systemd/drop-ins/20-private-audio.conf".into(),
                GeneratedFile {
                    rel_path: "systemd/drop-ins/20-private-audio.conf".into(),
                    target_hint: format!(
                        "~/.config/systemd/user/{sunshine_unit}.d/20-private-audio.conf"
                    ),
                    mode: "0644".into(),
                    requires_root: false,
                    preserve_if_exists: false,
                    content: render_audio_dropin(&instance, &audio_unit, &output_sink),
                },
            );
            if params.enable_native_file_clipboard {
                files.insert(
                    "systemd/drop-ins/40-native-file-clipboard.conf".into(),
                    GeneratedFile {
                        rel_path: "systemd/drop-ins/40-native-file-clipboard.conf".into(),
                        target_hint: format!(
                            "~/.config/systemd/user/{sunshine_unit}.d/40-native-file-clipboard.conf"
                        ),
                        mode: "0644".into(),
                        requires_root: false,
                        preserve_if_exists: false,
                        content: "[Service]\nEnvironment=SDS_FILE_CLIPBOARD=1\n".into(),
                    },
                );
            }
            files.insert(
                "lxqt/user-dirs.dirs".into(),
                GeneratedFile {
                    rel_path: "lxqt/user-dirs.dirs".into(),
                    target_hint: format!("~/.config/{instance}-desktop/user-dirs.dirs"),
                    mode: "0600".into(),
                    requires_root: false,
                    preserve_if_exists: true,
                    content: format!(
                        "XDG_DESKTOP_DIR=\"$HOME/.local/share/{instance}-desktop/Desktop\"\n"
                    ),
                },
            );
            files.insert(
                "lxqt/lxqt.conf".into(),
                GeneratedFile {
                    rel_path: "lxqt/lxqt.conf".into(),
                    target_hint: format!("~/.config/{instance}-desktop/lxqt/lxqt.conf"),
                    mode: "0600".into(),
                    requires_root: false,
                    preserve_if_exists: true,
                    content: include_lxqt_conf().into(),
                },
            );
            files.insert(
                "lxqt/panel.conf".into(),
                GeneratedFile {
                    rel_path: "lxqt/panel.conf".into(),
                    target_hint: format!("~/.config/{instance}-desktop/lxqt/panel.conf"),
                    mode: "0600".into(),
                    requires_root: false,
                    preserve_if_exists: true,
                    content: include_panel_conf().into(),
                },
            );
            files.insert(
                format!("lxqt/pcmanfm-qt/{instance}/settings.conf"),
                GeneratedFile {
                    rel_path: format!("lxqt/pcmanfm-qt/{instance}/settings.conf"),
                    target_hint: format!(
                        "~/.config/{instance}-desktop/pcmanfm-qt/{instance}/settings.conf"
                    ),
                    mode: "0600".into(),
                    requires_root: false,
                    preserve_if_exists: true,
                    content: include_pcmanfm_conf().into(),
                },
            );

            commands_preview.push("sudo loginctl enable-linger \"$USER\"".into());
            commands_preview.push("systemctl --user daemon-reload".into());
            let mut enable_units = vec![audio_unit, primary_unit];
            if let Some(sec) = secondary_unit {
                enable_units.push(sec);
            }
            enable_units.push(sunshine_unit);
            commands_preview.push(format!(
                "systemctl --user enable --now {}",
                enable_units.join(" ")
            ));
            let dual_active = use_wayland && use_x11;
            let (display_noun, allow_verb, enforce_verb) = if dual_active {
                ("Display units", "omit", "enforce")
            } else {
                ("Display unit", "omits", "enforces")
            };
            security_notes.push(match params.desktop_privileges {
                DesktopPrivilegeMode::AllowSudo => {
                    format!("{display_noun} {allow_verb} NoNewPrivileges so interactive sudo works inside the virtual desktop, while Sunshine and private PipeWire run with NoNewPrivileges=true.")
                }
                DesktopPrivilegeMode::NoNewPrivileges => {
                    format!("{display_noun} {enforce_verb} NoNewPrivileges=true (blocks sudo/setuid inside the virtual desktop), matching Sunshine and private PipeWire.")
                }
            });
        }
        HostProfileKind::LinuxPhysicalX11 => {
            let sunshine_unit = format!("{instance}-sunshine.service");
            files.insert(
                format!("systemd/{sunshine_unit}"),
                GeneratedFile {
                    rel_path: format!("systemd/{sunshine_unit}"),
                    target_hint: format!("~/.config/systemd/user/{sunshine_unit}"),
                    mode: "0644".into(),
                    requires_root: false,
                    preserve_if_exists: false,
                    content: render_physical_sunshine_unit(&instance, &install_dir),
                },
            );
            files.insert(
                format!("{instance}-session.sh"),
                GeneratedFile {
                    rel_path: format!("{instance}-session.sh"),
                    target_hint: format!("{install_dir}/{instance}-session.sh"),
                    mode: "0755".into(),
                    requires_root: true,
                    preserve_if_exists: false,
                    content: render_physical_session_script(
                        &instance,
                        &sunshine_unit,
                        width,
                        height,
                    ),
                },
            );
            files.insert(
                "60-sds-uinput.rules".into(),
                GeneratedFile {
                    rel_path: "60-sds-uinput.rules".into(),
                    target_hint: "/etc/udev/rules.d/60-sds-uinput.rules".into(),
                    mode: "0644".into(),
                    requires_root: true,
                    preserve_if_exists: false,
                    content:
                        "SUBSYSTEM==\"misc\", KERNEL==\"uinput\", MODE=\"0660\", TAG+=\"uaccess\"\n"
                            .into(),
                },
            );
            files.insert(
                "pipewire/client.conf.d/50-sds-microphone-priority.conf".into(),
                GeneratedFile {
                    rel_path: "pipewire/client.conf.d/50-sds-microphone-priority.conf".into(),
                    target_hint: format!("~/.config/{instance}-sunshine/config/pipewire/client.conf.d/50-sds-microphone-priority.conf"),
                    mode: "0600".into(),
                    requires_root: false,
                    preserve_if_exists: false,
                    content: "stream.rules = [ { matches = [ { node.name = \"sunshine-mic\" media.class = \"Audio/Source\" } ] actions = { update-props = { priority.session = 3000 } } } ]\n".into(),
                },
            );
            if params.enable_native_file_clipboard {
                files.insert(
                    "systemd/drop-ins/40-native-file-clipboard.conf".into(),
                    GeneratedFile {
                        rel_path: "systemd/drop-ins/40-native-file-clipboard.conf".into(),
                        target_hint: format!(
                            "~/.config/systemd/user/{sunshine_unit}.d/40-native-file-clipboard.conf"
                        ),
                        mode: "0644".into(),
                        requires_root: false,
                        preserve_if_exists: false,
                        content: "[Service]\nEnvironment=SDS_FILE_CLIPBOARD=1\n".into(),
                    },
                );
            }
            commands_preview.push(
                "sudo udevadm control --reload-rules && sudo udevadm trigger /dev/uinput".into(),
            );
            commands_preview.push("systemctl --user daemon-reload".into());
            security_notes.push(
                "If running picom on X11, keep backend = \"xrender\" (avoid backend = \"glx\", which can freeze X11 capture on fullscreen browser video).".into(),
            );
        }
        HostProfileKind::LinuxPhysicalGnome => {
            let sunshine_unit = format!("{instance}-sunshine.service");
            files.insert(
                format!("systemd/{sunshine_unit}"),
                GeneratedFile {
                    rel_path: format!("systemd/{sunshine_unit}"),
                    target_hint: format!("~/.config/systemd/user/{sunshine_unit}"),
                    mode: "0644".into(),
                    requires_root: false,
                    preserve_if_exists: false,
                    content: render_physical_gnome_sunshine_unit(&instance, &install_dir),
                },
            );
            files.insert(
                "60-sds-uinput.rules".into(),
                GeneratedFile {
                    rel_path: "60-sds-uinput.rules".into(),
                    target_hint: "/etc/udev/rules.d/60-sds-uinput.rules".into(),
                    mode: "0644".into(),
                    requires_root: true,
                    preserve_if_exists: false,
                    content:
                        "SUBSYSTEM==\"misc\", KERNEL==\"uinput\", MODE=\"0660\", TAG+=\"uaccess\"\n"
                            .into(),
                },
            );
            files.insert(
                "pipewire/client.conf.d/50-sds-microphone-priority.conf".into(),
                GeneratedFile {
                    rel_path: "pipewire/client.conf.d/50-sds-microphone-priority.conf".into(),
                    target_hint: format!("~/.config/{instance}-sunshine/config/pipewire/client.conf.d/50-sds-microphone-priority.conf"),
                    mode: "0600".into(),
                    requires_root: false,
                    preserve_if_exists: false,
                    content: "stream.rules = [ { matches = [ { node.name = \"sunshine-mic\" media.class = \"Audio/Source\" } ] actions = { update-props = { priority.session = 3000 } } } ]\n".into(),
                },
            );
            if params.enable_native_file_clipboard {
                files.insert(
                    "systemd/drop-ins/40-native-file-clipboard.conf".into(),
                    GeneratedFile {
                        rel_path: "systemd/drop-ins/40-native-file-clipboard.conf".into(),
                        target_hint: format!(
                            "~/.config/systemd/user/{sunshine_unit}.d/40-native-file-clipboard.conf"
                        ),
                        mode: "0644".into(),
                        requires_root: false,
                        preserve_if_exists: false,
                        content: "[Service]\nEnvironment=SDS_FILE_CLIPBOARD=1\n".into(),
                    },
                );
            }
            commands_preview.push(
                "sudo udevadm control --reload-rules && sudo udevadm trigger /dev/uinput".into(),
            );
            commands_preview.push("systemctl --user daemon-reload".into());
            commands_preview.push(format!("systemctl --user enable --now {sunshine_unit}"));
            security_notes.push(
                "GNOME Wayland portal capture requires an unlocked active GNOME session (LockedHint=no) and a one-time local GNOME Remote Desktop portal consent approval (PersistMode=2).".into(),
            );
        }
        HostProfileKind::WindowsHost => {
            files.insert(
                "configure-windows-host.ps1".into(),
                GeneratedFile {
                    rel_path: "configure-windows-host.ps1".into(),
                    target_hint: format!(r"{install_dir}\configure-windows-host.ps1"),
                    mode: "0644".into(),
                    requires_root: true,
                    preserve_if_exists: false,
                    content: render_windows_host_ps1(
                        &install_dir,
                        controller_ip,
                        &tailnet_ips,
                        params.enable_mic,
                    ),
                },
            );
            security_notes.push(
                "Windows inbox/outbox directories are hardened with protected SDDL DACLs (session user + SYSTEM + Administrators only) and Zone.Identifier marking.".into(),
            );
        }
    }

    commands_preview.extend(firewall.setup_streaming.clone());

    Ok(GeneratedBundle {
        instance_name: instance,
        profile: params.profile,
        controller_ip: controller_ip.to_string(),
        install_dir,
        files,
        firewall,
        commands_preview,
        security_notes,
    })
}

/// Generates OS-specific host firewall rules strictly scoped to `controller_ip`.
pub fn generate_firewall_commands(
    backend: FirewallBackend,
    controller_ip: IpAddr,
    enable_mic: bool,
) -> FirewallCommands {
    generate_firewall_commands_with_tailnet(backend, controller_ip, enable_mic, &[])
}

/// Like [`generate_firewall_commands`], and additionally allows each listed tailnet client
/// address (never the whole `100.64.0.0/10`) the same streaming ports as the controller. The
/// extra rules are marked `*-tailnet` and removed by the normal cleanup. With an empty list
/// the output is identical to [`generate_firewall_commands`] without tailnet support.
pub fn generate_firewall_commands_with_tailnet(
    backend: FirewallBackend,
    controller_ip: IpAddr,
    enable_mic: bool,
    tailnet_ips: &[Ipv4Addr],
) -> FirewallCommands {
    let ip_str = controller_ip.to_string();
    match backend {
        FirewallBackend::Ufw | FirewallBackend::Auto => {
            let mut setup = vec![
                format!("sudo ufw allow in from {ip_str} to any port 47984 proto tcp comment \"sds-https\""),
                format!("sudo ufw allow in from {ip_str} to any port 48010 proto tcp comment \"sds-rtsp\""),
                format!("sudo ufw allow in from {ip_str} to any port 47998:48000 proto udp comment \"sds-av\""),
            ];
            if enable_mic {
                setup.push(format!(
                    "sudo ufw allow in from {ip_str} to any port 48002 proto udp comment \"sds-mic\""
                ));
            }
            for t in tailnet_ips {
                setup.push(format!("sudo ufw allow in from {t} to any port 47984 proto tcp comment \"sds-https-tailnet\""));
                setup.push(format!("sudo ufw allow in from {t} to any port 48010 proto tcp comment \"sds-rtsp-tailnet\""));
                setup.push(format!("sudo ufw allow in from {t} to any port 47998:48000 proto udp comment \"sds-av-tailnet\""));
                if enable_mic {
                    setup.push(format!("sudo ufw allow in from {t} to any port 48002 proto udp comment \"sds-mic-tailnet\""));
                }
            }
            setup.push(
                "sudo ufw deny in to any port 47990 proto tcp comment \"sds-block-webui\""
                    .to_string(),
            );
            FirewallCommands {
                backend: "ufw".into(),
                setup_streaming: setup,
                open_pairing_47989: vec![format!(
                    "sudo ufw allow in from {ip_str} to any port 47989 proto tcp comment \"sds-pairing\""
                )],
                close_pairing_47989: vec![format!(
                    "sudo ufw delete allow in from {ip_str} to any port 47989 proto tcp"
                )],
                remove_firewall: vec![
                    "sudo sh -c 'for n in $(ufw status numbered | awk \"/sds-(https|rtsp|av|mic|pairing|block-webui)/ && match(\\$0, /^\\[[[:space:]]*[0-9]+\\]/) { s=substr(\\$0, RSTART, RLENGTH); gsub(/[^0-9]/, \\\"\\\", s); print s }\" | sort -rn); do yes | ufw delete \"$n\"; done'".into(),
                ],
                verify_status: vec!["sudo ufw status numbered".into()],
            }
        }
        FirewallBackend::Firewalld => {
            let (family, cidr) = match controller_ip {
                IpAddr::V4(v4) => ("ipv4", format!("{v4}/32")),
                IpAddr::V6(v6) => ("ipv6", format!("{v6}/128")),
            };
            let mut setup = vec![
                format!("sudo firewall-cmd --permanent --add-rich-rule='rule family=\"{family}\" source address=\"{cidr}\" port port=\"47984\" protocol=\"tcp\" accept'"),
                format!("sudo firewall-cmd --permanent --add-rich-rule='rule family=\"{family}\" source address=\"{cidr}\" port port=\"48010\" protocol=\"tcp\" accept'"),
                format!("sudo firewall-cmd --permanent --add-rich-rule='rule family=\"{family}\" source address=\"{cidr}\" port port=\"47998-48000\" protocol=\"udp\" accept'"),
            ];
            if enable_mic {
                setup.push(format!("sudo firewall-cmd --permanent --add-rich-rule='rule family=\"{family}\" source address=\"{cidr}\" port port=\"48002\" protocol=\"udp\" accept'"));
            }
            for t in tailnet_ips {
                setup.push(format!("sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"{t}/32\" port port=\"47984\" protocol=\"tcp\" accept'"));
                setup.push(format!("sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"{t}/32\" port port=\"48010\" protocol=\"tcp\" accept'"));
                setup.push(format!("sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"{t}/32\" port port=\"47998-48000\" protocol=\"udp\" accept'"));
                if enable_mic {
                    setup.push(format!("sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"{t}/32\" port port=\"48002\" protocol=\"udp\" accept'"));
                }
            }
            setup.push("sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" port port=\"47990\" protocol=\"tcp\" reject'".into());
            setup.push("sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv6\" port port=\"47990\" protocol=\"tcp\" reject'".into());
            setup.push("sudo firewall-cmd --reload".into());
            let remove = vec![
                "sudo sh -c 'firewall-cmd --permanent --list-rich-rules | while IFS= read -r r; do case \"$r\" in *port=\"47984\"*|*port=\"48010\"*|*port=\"47998-48000\"*|*port=\"48002\"*|*port=\"47989\"*|*port=\"47990\"*) firewall-cmd --permanent --remove-rich-rule=\"$r\" || true ;; esac; done && firewall-cmd --reload'".into(),
            ];
            FirewallCommands {
                backend: "firewalld".into(),
                setup_streaming: setup,
                open_pairing_47989: vec![
                    format!("sudo firewall-cmd --add-rich-rule='rule family=\"{family}\" source address=\"{cidr}\" port port=\"47989\" protocol=\"tcp\" accept'"),
                ],
                close_pairing_47989: vec![
                    format!("sudo firewall-cmd --remove-rich-rule='rule family=\"{family}\" source address=\"{cidr}\" port port=\"47989\" protocol=\"tcp\" accept'"),
                ],
                remove_firewall: remove,
                verify_status: vec!["sudo firewall-cmd --list-rich-rules".into()],
            }
        }
        FirewallBackend::Nftables => {
            let (match_expr, ip_lit) = match controller_ip {
                IpAddr::V4(v4) => ("ip saddr", v4.to_string()),
                IpAddr::V6(v6) => ("ip6 saddr", v6.to_string()),
            };
            let mut setup = vec![
                "sudo nft add table inet sds_filter".into(),
                "sudo nft 'add chain inet sds_filter input { type filter hook input priority 0; policy accept; }'".into(),
                "sudo nft flush chain inet sds_filter input".into(),
                "sudo nft add rule inet sds_filter input iif \"lo\" accept".into(),
                "sudo nft add rule inet sds_filter input tcp dport 47990 drop comment \"sds-block-webui\"".into(),
                format!("sudo nft add rule inet sds_filter input {match_expr} {ip_lit} tcp dport {{ 47984, 48010 }} accept comment \"sds-tcp\""),
                format!("sudo nft add rule inet sds_filter input {match_expr} {ip_lit} udp dport 47998-48000 accept comment \"sds-av\""),
            ];
            if enable_mic {
                setup.push(format!(
                    "sudo nft add rule inet sds_filter input {match_expr} {ip_lit} udp dport 48002 accept comment \"sds-mic\""
                ));
            }
            for t in tailnet_ips {
                setup.push(format!("sudo nft add rule inet sds_filter input ip saddr {t} tcp dport {{ 47984, 48010 }} accept comment \"sds-tcp-tailnet\""));
                setup.push(format!("sudo nft add rule inet sds_filter input ip saddr {t} udp dport 47998-48000 accept comment \"sds-av-tailnet\""));
                if enable_mic {
                    setup.push(format!("sudo nft add rule inet sds_filter input ip saddr {t} udp dport 48002 accept comment \"sds-mic-tailnet\""));
                }
            }
            setup.push(
                "sudo nft add rule inet sds_filter input tcp dport { 47984, 47989, 48010 } drop comment \"sds-drop-other-tcp\"".into()
            );
            setup.push(
                "sudo nft add rule inet sds_filter input udp dport { 47998-48002 } drop comment \"sds-drop-other-udp\"".into()
            );
            FirewallCommands {
                backend: "nftables".into(),
                setup_streaming: setup,
                open_pairing_47989: vec![format!(
                    "sudo nft insert rule inet sds_filter input {match_expr} {ip_lit} tcp dport 47989 accept comment \"sds-pairing\""
                )],
                close_pairing_47989: vec![
                    r#"sudo sh -c 'for h in $(nft -a list chain inet sds_filter input | awk "/sds-pairing/ {print \$NF}"); do nft delete rule inet sds_filter input handle "$h"; done'"#.into(),
                ],
                remove_firewall: vec!["sudo nft delete table inet sds_filter".into()],
                verify_status: vec!["sudo nft list table inet sds_filter".into()],
            }
        }
        FirewallBackend::Windows => {
            let tailnet_arg = if tailnet_ips.is_empty() {
                String::new()
            } else {
                let list: Vec<String> = tailnet_ips.iter().map(Ipv4Addr::to_string).collect();
                format!(" -TailnetClientIp {}", list.join(","))
            };
            FirewallCommands {
            backend: "windows".into(),
            setup_streaming: vec![format!(
                "powershell -ExecutionPolicy Bypass -File configure-windows-host.ps1 -ControllerIp {ip_str}{tailnet_arg}"
            )],
            open_pairing_47989: vec![format!(
                "powershell -ExecutionPolicy Bypass -File configure-windows-host.ps1 -ControllerIp {ip_str} -OpenPairing"
            )],
            close_pairing_47989: vec![
                "powershell -ExecutionPolicy Bypass -File configure-windows-host.ps1 -ClosePairing"
                    .to_string(),
            ],
            remove_firewall: vec![
                "powershell -ExecutionPolicy Bypass -File configure-windows-host.ps1 -Uninstall".into(),
            ],
            verify_status: vec![
                "powershell -NoProfile -Command \"Get-NetFirewallRule -DisplayName 'SDS-*' | Select-Object DisplayName,Enabled,Direction,Action\"".into(),
            ],
        }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_sunshine_conf(
    instance: &str,
    controller_ip: IpAddr,
    profile: HostProfileKind,
    encoder: EncoderKind,
    render_device: Option<&str>,
    enable_clipboard: bool,
    enable_file_transfer: bool,
    enable_native_file_clipboard: bool,
    enable_mic: bool,
    enable_dual_display: bool,
    require_cnsa2: bool,
) -> String {
    let b = |v: bool| if v { "enabled" } else { "disabled" };
    let mut out = String::new();
    out.push_str("# Hardened Secure Desktop Stream configuration\n");
    out.push_str("origin_web_ui_allowed = pc\n");
    if controller_ip.is_ipv6() {
        out.push_str("address_family = both\n");
    }
    out.push_str("lan_encryption_mode = 2\n");
    out.push_str("wan_encryption_mode = 2\n");
    out.push_str(&format!("require_cnsa2 = {}\n", b(require_cnsa2)));
    out.push_str("upnp = disabled\n");
    out.push_str("mdns_advertise = disabled\n");
    out.push_str("sds_default_permissions =\n");
    out.push_str("stream_audio = enabled\n");
    if profile.is_virtual_linux() {
        out.push_str(&format!("audio_sink = {instance}-output\n"));
        if !enable_dual_display {
            if profile == HostProfileKind::LinuxVirtualWayland {
                out.push_str("capture = wlr\n");
            } else {
                out.push_str("capture = x11\n");
            }
        }
    } else if profile == HostProfileKind::LinuxPhysicalGnome {
        out.push_str("capture = portal-virtual\n");
    }
    out.push_str(&format!("clipboard = {}\n", b(enable_clipboard)));
    out.push_str(&format!("file_transfer = {}\n", b(enable_file_transfer)));
    out.push_str(&format!(
        "file_clipboard = {}\n",
        b(enable_native_file_clipboard)
    ));
    out.push_str(&format!("mic_passthrough = {}\n", b(enable_mic)));
    if let Some(enc) = encoder.sunshine_value(profile) {
        out.push_str(&format!("encoder = {enc}\n"));
    }
    if let Some(dev) = render_device {
        out.push_str(&format!("adapter_name = {dev}\n"));
    }
    out
}

fn render_start_display_sh(
    instance: &str,
    display: &str,
    display_num: &str,
    width: u32,
    height: u32,
) -> String {
    let mode = format!("{width}x{height}");
    let mut s = String::new();
    s.push_str("#!/usr/bin/env bash\n");
    s.push_str("set -euo pipefail\n");
    s.push_str("umask 077\n");
    s.push_str(": \"${RUNTIME_DIRECTORY:?start through systemd display service}\"\n");
    s.push_str(": \"${XAUTHORITY:?set service Xauthority path}\"\n");
    s.push_str("[[ -d $RUNTIME_DIRECTORY && ! -L $RUNTIME_DIRECTORY && $(stat -c %u:%a \"$RUNTIME_DIRECTORY\") == \"$UID:700\" ]]\n");
    s.push_str(&format!(
        "[[ $DISPLAY == {display} && $XAUTHORITY == \"$RUNTIME_DIRECTORY/Xauthority\" ]]\n"
    ));
    s.push_str("[[ ! -e $XAUTHORITY && ! -L $XAUTHORITY ]]\n");
    s.push_str("install -m 0600 /dev/null \"$XAUTHORITY\"\n");
    s.push_str("printf 'add %s MIT-MAGIC-COOKIE-1 %s\\n' \"$DISPLAY\" \"$(mcookie)\" | xauth -q -f \"$XAUTHORITY\"\n");
    s.push_str("notify_sock=${NOTIFY_SOCKET:-}\nunset NOTIFY_SOCKET\npids=()\n");
    s.push_str("cleanup() { trap - EXIT; if ((${#pids[@]})); then kill \"${pids[@]}\" 2>/dev/null || true; wait \"${pids[@]}\" 2>/dev/null || true; fi; }\n");
    s.push_str("trap cleanup EXIT\ntrap 'exit 143' TERM INT\n");
    s.push_str("xorg_conf=\"$RUNTIME_DIRECTORY/xorg.conf\"\n");
    s.push_str(&format!(
        "cat > \"$xorg_conf\" <<'EOF'\nSection \"ServerFlags\"\n    Option \"AutoAddDevices\" \"false\"\n    Option \"AllowEmptyInput\" \"true\"\n    Option \"DontVTSwitch\" \"true\"\n    Option \"DontZap\" \"true\"\nEndSection\nSection \"Device\"\n    Identifier \"DummyCard\"\n    Driver \"dummy\"\n    VideoRam 262144\nEndSection\nSection \"Monitor\"\n    Identifier \"DummyMonitor\"\n    HorizSync 5.0 - 1000.0\n    VertRefresh 5.0 - 240.0\nEndSection\nSection \"Screen\"\n    Identifier \"DummyScreen\"\n    Device \"DummyCard\"\n    Monitor \"DummyMonitor\"\n    DefaultDepth 24\n    SubSection \"Display\"\n        Depth 24\n        Virtual 4096 4096\n        Modes \"{mode}\"\n    EndSubSection\nEndSection\nEOF\n"
    ));
    s.push_str(&format!(
        "/usr/lib/xorg/Xorg \"$DISPLAY\" -config \"$xorg_conf\" -logfile \"$RUNTIME_DIRECTORY/Xorg.{display_num}.log\" -nolisten tcp -noreset -auth \"$XAUTHORITY\" &\n"
    ));
    s.push_str("x_pid=$!\npids+=(\"$x_pid\")\nready=0\n");
    s.push_str("for ((attempt=0; attempt<80; attempt++)); do\n    if xdpyinfo >/dev/null 2>&1; then ready=1; break; fi\n    kill -0 \"$x_pid\"; sleep .1\ndone\n(( ready == 1 ))\n");
    s.push_str(&format!(
        "[[ -f /tmp/.X{display_num}-lock && ! -L /tmp/.X{display_num}-lock && $(stat -c %u /tmp/.X{display_num}-lock) == \"$UID\" ]]\n"
    ));
    s.push_str(&format!(
        "[[ $(tr -d '[:space:]' < /tmp/.X{display_num}-lock) == \"$x_pid\" ]]\n"
    ));
    s.push_str("[[ -d /tmp/.X11-unix && ! -L /tmp/.X11-unix ]]\n");
    s.push_str(&format!(
        "[[ -S /tmp/.X11-unix/X{display_num} && ! -L /tmp/.X11-unix/X{display_num} && $(stat -c %u /tmp/.X11-unix/X{display_num}) == \"$UID\" ]]\n"
    ));
    s.push_str(&format!(
        "xrandr --output DUMMY0 --mode {mode} >/dev/null\nxset s off -dpms >/dev/null 2>&1 || true\n"
    ));
    s.push_str(&format!(
        "openbox &\nwm_pid=$!\npids+=(\"$wm_pid\")\npcmanfm-qt --desktop --profile {instance} &\ndesktop_pid=$!\npids+=(\"$desktop_pid\")\nlxqt-panel &\npanel_pid=$!\npids+=(\"$panel_pid\")\n"
    ));
    s.push_str("mapped_window() {\n    local tree=$1 class=$2 geometry=$3 window\n    while read -r window; do\n        if xwininfo -id \"$window\" | grep 'Map State: IsViewable' >/dev/null; then\n            return 0\n        fi\n    done < <(awk -v class=\"$class\" -v geometry=\"$geometry\" 'tolower($0) ~ class && $0 ~ geometry && $1 ~ /^0x[[:xdigit:]]+$/ {print $1}' <<<\"$tree\")\n    return 1\n}\n");
    s.push_str(&format!(
        "for ((attempt=0; attempt<160; attempt++)); do\n    tree=$(xwininfo -root -tree 2>/dev/null || true)\n    if xprop -root _NET_SUPPORTING_WM_CHECK | grep 'window id #' >/dev/null &&\n        mapped_window \"$tree\" '\"lxqt-panel\"' ' {width}x[1-9][0-9]+[+-]' &&\n        mapped_window \"$tree\" '\"pcmanfm-qt\"' ' {width}x{height}[+-]'; then\n        NOTIFY_SOCKET=\"$notify_sock\" systemd-notify --ready\n        wait -n \"$x_pid\" \"$wm_pid\" \"$desktop_pid\" \"$panel_pid\"\n        exit 1\n    fi\n    kill -0 \"$x_pid\" \"$wm_pid\" \"$desktop_pid\" \"$panel_pid\"; sleep .1\ndone\nprintf 'Virtual desktop did not become ready\\n' >&2\nexit 1\n"
    ));
    s
}

fn render_start_audio_sh(output_sink: &str) -> String {
    format!(
        "#!/usr/bin/env bash\nset -euo pipefail\numask 077\n: \"${{RUNTIME_DIRECTORY:?missing}}\"\n: \"${{XDG_CONFIG_HOME:?missing}}\"\n: \"${{XDG_STATE_HOME:?missing}}\"\n[[ -d $RUNTIME_DIRECTORY && ! -L $RUNTIME_DIRECTORY && $(stat -c %u:%a \"$RUNTIME_DIRECTORY\") == \"$UID:700\" ]]\nexport GIO_USE_VFS=local XDG_RUNTIME_DIR=$RUNTIME_DIRECTORY PIPEWIRE_RUNTIME_DIR=$RUNTIME_DIRECTORY PIPEWIRE_REMOTE=pipewire-0\nexport PULSE_RUNTIME_PATH=$RUNTIME_DIRECTORY/pulse PULSE_SERVER=unix:$PULSE_RUNTIME_PATH/native\nnotify_sock=${{NOTIFY_SOCKET:-}}\nunset NOTIFY_SOCKET\npids=()\ncleanup() {{ trap - EXIT; if ((${{#pids[@]}})); then kill \"${{pids[@]}}\" 2>/dev/null || true; wait \"${{pids[@]}}\" 2>/dev/null || true; fi; }}\ntrap cleanup EXIT\ntrap 'exit 143' TERM INT\npipewire &\npids+=(\"$!\")\nfor ((attempt=0; attempt<100; attempt++)); do [[ -S $RUNTIME_DIRECTORY/pipewire-0 ]] && break; kill -0 \"${{pids[0]}}\"; sleep .1; done\n[[ -S $RUNTIME_DIRECTORY/pipewire-0 ]]\nwireplumber --profile=sds-private &\npids+=(\"$!\")\npipewire-pulse &\npids+=(\"$!\")\nfor ((attempt=0; attempt<100; attempt++)); do\n    if [[ -S $PULSE_RUNTIME_PATH/native ]] && wpctl status -n | grep -F '{output_sink}' >/dev/null; then\n        NOTIFY_SOCKET=\"$notify_sock\" systemd-notify --ready\n        wait -n \"${{pids[@]}}\"\n        exit 1\n    fi\n    kill -0 \"${{pids[@]}}\"; sleep .1\ndone\nprintf 'Private audio graph failed readiness\\n' >&2\nexit 1\n"
    )
}

fn render_pw_output_conf(output_sink: &str) -> String {
    format!(
        "context.objects = [\n  {{ factory = adapter args = {{\n      factory.name = support.null-audio-sink\n      node.name = {output_sink}\n      node.description = \"Secure Desktop Output\"\n      media.class = Audio/Sink\n      audio.position = [ FL FR ]\n      object.linger = true\n      priority.session = 2000\n    }}\n  }}\n]\n"
    )
}

fn render_virtual_display_unit(
    instance: &str,
    display: &str,
    install_dir: &str,
    sunshine_unit: &str,
    desktop_privileges: DesktopPrivilegeMode,
    is_primary: bool,
) -> String {
    let priv_line = match desktop_privileges {
        DesktopPrivilegeMode::AllowSudo => "",
        DesktopPrivilegeMode::NoNewPrivileges => "NoNewPrivileges=true\n",
    };
    let upholds_line = if is_primary {
        format!("Upholds={sunshine_unit}\n")
    } else {
        String::new()
    };
    format!(
        "[Unit]\nDescription=Private X11 virtual desktop for {instance}\nStartLimitIntervalSec=0\n{upholds_line}\n[Service]\nType=notify\nNotifyAccess=all\nEnvironment=DISPLAY={display} XAUTHORITY=%t/{instance}-display/Xauthority\nEnvironment=XDG_SESSION_TYPE=x11 XDG_CURRENT_DESKTOP=LXQt XDG_MENU_PREFIX=lxqt-\nEnvironment=GDK_BACKEND=x11 QT_QPA_PLATFORM=xcb QT_QPA_PLATFORMTHEME=lxqt GVFS_DISABLE_FUSE=1 NO_AT_BRIDGE=1\nEnvironment=XDG_CONFIG_HOME=%h/.config/{instance}-desktop\nEnvironment=XDG_DATA_HOME=%h/.local/share/{instance}-desktop\nEnvironment=XDG_CACHE_HOME=%h/.cache/{instance}-desktop\nUnsetEnvironment=WAYLAND_DISPLAY WAYLAND_SOCKET DBUS_SESSION_BUS_ADDRESS SSH_AUTH_SOCK GNOME_KEYRING_CONTROL GPG_AGENT_INFO XDG_SESSION_ID XDG_SEAT XDG_VTNR PULSE_COOKIE\nRuntimeDirectory={instance}-display\nRuntimeDirectoryMode=0700\nUMask=0077\nExecStart=/usr/bin/dbus-run-session -- {install_dir}/start-display.sh\nRestart=always\nRestartSec=3s\nTimeoutStartSec=35s\n{priv_line}\n[Install]\nWantedBy=default.target\n"
    )
}

fn render_start_wayland_sh(
    instance: &str,
    width: u32,
    height: u32,
    render_device: Option<&str>,
) -> String {
    let mode = format!("{width}x{height}@60Hz");
    let drm_export = render_device
        .map(|dev| format!("export WLR_RENDER_DRM_DEVICE={dev}\n"))
        .unwrap_or_default();
    format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
umask 077
: "${{RUNTIME_DIRECTORY:?start through systemd wayland service}}"
[[ -d $RUNTIME_DIRECTORY && ! -L $RUNTIME_DIRECTORY && $(stat -c %u:%a "$RUNTIME_DIRECTORY") == "$UID:700" ]]
notify_sock=${{NOTIFY_SOCKET:-}}
unset NOTIFY_SOCKET
pids=()
cleanup() {{ trap - EXIT; if ((${{#pids[@]}})); then kill "${{pids[@]}}" 2>/dev/null || true; wait "${{pids[@]}}" 2>/dev/null || true; fi; }}
trap cleanup EXIT
trap 'exit 143' TERM INT

export XDG_RUNTIME_DIR="$RUNTIME_DIRECTORY"
export WLR_BACKENDS=headless
export WLR_HEADLESS_OUTPUTS=1
export WLR_RENDERER=gles2
{drm_export}startup_sh="$RUNTIME_DIRECTORY/startup.sh"
cat > "$startup_sh" <<'EOF'
#!/bin/sh
printf '%s\n' "$WAYLAND_DISPLAY" > "$XDG_RUNTIME_DIR/display_name"
EOF
chmod 0700 "$startup_sh"

rm -f "$RUNTIME_DIRECTORY/display_name" "$RUNTIME_DIRECTORY/wayland-0" "$RUNTIME_DIRECTORY/wayland-0.lock"
/usr/bin/labwc -s "$startup_sh" &
wl_pid=$!
pids+=("$wl_pid")

for ((attempt=0; attempt<80; attempt++)); do
    if [[ -s $RUNTIME_DIRECTORY/display_name ]]; then
        wl_name=$(cat "$RUNTIME_DIRECTORY/display_name")
        if [[ -S "$RUNTIME_DIRECTORY/$wl_name" ]]; then
            export WAYLAND_DISPLAY="$wl_name"
            break
        fi
    fi
    kill -0 "$wl_pid"
    sleep .1
done
[[ -n ${{WAYLAND_DISPLAY:-}} && -S "$RUNTIME_DIRECTORY/$WAYLAND_DISPLAY" ]]
wlr-randr --output HEADLESS-1 --custom-mode {mode} >/dev/null

pcmanfm-qt --desktop --profile {instance} &
desktop_pid=$!
pids+=("$desktop_pid")
lxqt-panel &
panel_pid=$!
pids+=("$panel_pid")

# Confirm desktop shell and panel stay alive after launch (catches immediate plugin crashes).
for ((attempt=0; attempt<5; attempt++)); do
    sleep .1
    kill -0 "$wl_pid" "$desktop_pid" "$panel_pid"
    for p in "$wl_pid" "$desktop_pid" "$panel_pid"; do
        if [[ -r /proc/$p/stat ]] && [[ $(sed -n 's/.*) \([A-Z]\).*/\1/p' "/proc/$p/stat" 2>/dev/null) == Z ]]; then
            exit 1
        fi
    done
done

NOTIFY_SOCKET="$notify_sock" systemd-notify --ready
wait -n "${{pids[@]}}"
exit 1
"#
    )
}

fn render_virtual_wayland_unit(
    instance: &str,
    install_dir: &str,
    sunshine_unit: &str,
    desktop_privileges: DesktopPrivilegeMode,
    is_primary: bool,
) -> String {
    let priv_line = match desktop_privileges {
        DesktopPrivilegeMode::AllowSudo => "",
        DesktopPrivilegeMode::NoNewPrivileges => "NoNewPrivileges=true\n",
    };
    let upholds_line = if is_primary {
        format!("Upholds={sunshine_unit}\n")
    } else {
        String::new()
    };
    format!(
        "[Unit]\nDescription=Private headless Wayland desktop for {instance}\nStartLimitIntervalSec=0\n{upholds_line}\n[Service]\nType=notify\nNotifyAccess=all\nEnvironment=XDG_SESSION_TYPE=wayland XDG_CURRENT_DESKTOP=LXQt XDG_MENU_PREFIX=lxqt-\nEnvironment=GDK_BACKEND=wayland QT_QPA_PLATFORM=wayland QT_QPA_PLATFORMTHEME=lxqt GVFS_DISABLE_FUSE=1 NO_AT_BRIDGE=1\nEnvironment=XDG_CONFIG_HOME=%h/.config/{instance}-desktop\nEnvironment=XDG_DATA_HOME=%h/.local/share/{instance}-desktop\nEnvironment=XDG_CACHE_HOME=%h/.cache/{instance}-desktop\nUnsetEnvironment=DISPLAY XAUTHORITY WAYLAND_DISPLAY WAYLAND_SOCKET DBUS_SESSION_BUS_ADDRESS SSH_AUTH_SOCK GNOME_KEYRING_CONTROL GPG_AGENT_INFO XDG_SESSION_ID XDG_SEAT XDG_VTNR PULSE_COOKIE\nRuntimeDirectory={instance}-wayland\nRuntimeDirectoryMode=0700\nUMask=0077\nExecStart=/usr/bin/dbus-run-session -- {install_dir}/start-wayland.sh\nRestart=always\nRestartSec=3s\nTimeoutStartSec=35s\n{priv_line}\n[Install]\nWantedBy=default.target\n"
    )
}

fn render_virtual_audio_unit(instance: &str, install_dir: &str) -> String {
    format!(
        "[Unit]\nDescription=Private audio graph for {instance}\nStartLimitIntervalSec=0\n\n[Service]\nType=notify\nNotifyAccess=all\nRuntimeDirectory={instance}-audio\nRuntimeDirectoryMode=0700\nEnvironment=XDG_CONFIG_HOME={install_dir}/audio\nEnvironment=XDG_STATE_HOME=%h/.local/state/{instance}-audio\nUnsetEnvironment=PIPEWIRE_CONFIG_DIR PIPEWIRE_CONFIG_NAME PIPEWIRE_CONFIG_PREFIX\nUnsetEnvironment=PULSE_SERVER PULSE_RUNTIME_PATH PIPEWIRE_REMOTE PIPEWIRE_RUNTIME_DIR\nUnsetEnvironment=DBUS_SESSION_BUS_ADDRESS\nUMask=0077\nExecStart=/usr/bin/dbus-run-session -- {install_dir}/audio/start-audio.sh\nRestart=always\nRestartSec=3s\nTimeoutStartSec=20s\nNoNewPrivileges=true\nLockPersonality=true\nRestrictSUIDSGID=true\nSystemCallArchitectures=native\nKillMode=control-group\n\n[Install]\nWantedBy=default.target\n"
    )
}

#[allow(clippy::too_many_arguments)]
fn render_virtual_sunshine_unit(
    instance: &str,
    display: &str,
    install_dir: &str,
    primary_unit: &str,
    secondary_unit: Option<&str>,
    use_x11: bool,
    use_wayland: bool,
    wayland_default: bool,
) -> String {
    let mut after_units = primary_unit.to_string();
    let mut wants_line = String::new();
    if let Some(sec) = secondary_unit {
        after_units.push(' ');
        after_units.push_str(sec);
        wants_line = format!("Wants={sec}\n");
    }
    let mut env_lines = String::new();
    if use_wayland {
        env_lines.push_str(&format!(
            "Environment=WAYLAND_DISPLAY=%t/{instance}-wayland/wayland-0\n"
        ));
    }
    if use_x11 {
        env_lines.push_str(&format!(
            "Environment=DISPLAY={display} XAUTHORITY=%t/{instance}-display/Xauthority\n"
        ));
    }
    let session_type = if wayland_default { "wayland" } else { "x11" };
    env_lines.push_str(&format!("Environment=XDG_SESSION_TYPE={session_type}\n"));

    let mut unset_vars = Vec::new();
    if !use_wayland {
        unset_vars.push("WAYLAND_DISPLAY");
    }
    unset_vars.push("WAYLAND_SOCKET");
    if !use_x11 {
        unset_vars.push("DISPLAY");
        unset_vars.push("XAUTHORITY");
    }
    unset_vars.extend([
        "DBUS_SESSION_BUS_ADDRESS",
        "SSH_AUTH_SOCK",
        "GNOME_KEYRING_CONTROL",
        "GPG_AGENT_INFO",
    ]);
    let unset_str = unset_vars.join(" ");

    format!(
        "[Unit]\nDescription=Sunshine for private desktop ({instance})\nBindsTo={primary_unit}\n{wants_line}After={after_units}\nPartOf={primary_unit}\nStartLimitIntervalSec=0\n\n[Service]\n{env_lines}Environment=XDG_CONFIG_HOME=%h/.config/{instance}-sunshine/config\nEnvironment=XDG_DATA_HOME=%h/.local/share/{instance}-sunshine\nEnvironment=XDG_CACHE_HOME=%h/.cache/{instance}-sunshine\nEnvironment=XDG_STATE_HOME=%h/.local/state/{instance}-sunshine\nEnvironment=SUNSHINE_ASSETS_DIR={install_dir}/assets\nUnsetEnvironment={unset_str}\nUMask=0077\nExecStart={install_dir}/sunshine %h/.config/{instance}-sunshine/sunshine.conf\nRestart=on-failure\nRestartSec=5s\nNoNewPrivileges=true\nLockPersonality=true\nRestrictSUIDSGID=true\nSystemCallArchitectures=native\nInaccessiblePaths=-/run/docker.sock\n\n[Install]\nWantedBy={primary_unit}\n"
    )
}

fn render_audio_dropin(instance: &str, audio_unit: &str, output_sink: &str) -> String {
    format!(
        "[Unit]\nRequires={audio_unit}\nAfter={audio_unit}\n\n[Service]\nEnvironment=PIPEWIRE_RUNTIME_DIR=%t/{instance}-audio\nEnvironment=PIPEWIRE_REMOTE=pipewire-0\nEnvironment=PULSE_SERVER=unix:%t/{instance}-audio/pulse/native\nEnvironment=PULSE_SINK={output_sink}\nUnsetEnvironment=PULSE_SOURCE\n"
    )
}

fn render_physical_sunshine_unit(instance: &str, install_dir: &str) -> String {
    format!(
        "[Unit]\nDescription=Secure Desktop Stream Sunshine ({instance})\nAfter=pipewire.service pipewire-pulse.service\nStartLimitIntervalSec=60\nStartLimitBurst=5\n\n[Service]\nType=exec\nWorkingDirectory={install_dir}\nEnvironment=XDG_CONFIG_HOME=%h/.config/{instance}-sunshine/config\nEnvironment=XDG_CACHE_HOME=%h/.cache/{instance}-sunshine\nEnvironment=SUNSHINE_ASSETS_DIR={install_dir}/assets\nUnsetEnvironment=WAYLAND_DISPLAY WAYLAND_SOCKET DBUS_SESSION_BUS_ADDRESS SSH_AUTH_SOCK GNOME_KEYRING_CONTROL GPG_AGENT_INFO\nEnvironmentFile=%t/{instance}-sunshine.env\nExecStart={install_dir}/sunshine %h/.config/{instance}-sunshine/sunshine.conf\nRestart=on-failure\nRestartSec=5\nTimeoutStopSec=12s\nUMask=0077\nNoNewPrivileges=true\nLockPersonality=true\nRestrictSUIDSGID=true\nSystemCallArchitectures=native\nInaccessiblePaths=-/run/docker.sock\n"
    )
}

fn render_physical_gnome_sunshine_unit(instance: &str, install_dir: &str) -> String {
    format!(
        "[Unit]\nDescription=Secure Desktop Stream Sunshine ({instance} Physical GNOME Wayland)\nAfter=xdg-desktop-portal.service xdg-desktop-portal-gnome.service pipewire.service pipewire-pulse.service\nStartLimitIntervalSec=60\nStartLimitBurst=5\n\n[Service]\nType=exec\nWorkingDirectory={install_dir}\nEnvironment=XDG_RUNTIME_DIR=%t\nEnvironment=DBUS_SESSION_BUS_ADDRESS=unix:path=%t/bus\nEnvironment=XDG_SESSION_TYPE=wayland\nEnvironment=XDG_CURRENT_DESKTOP=GNOME\nEnvironment=WAYLAND_DISPLAY=wayland-0\nEnvironment=PIPEWIRE_RUNTIME_DIR=%t\nEnvironment=PIPEWIRE_REMOTE=pipewire-0\nEnvironment=PULSE_SERVER=unix:%t/pulse/native\nEnvironment=XDG_CONFIG_HOME=%h/.config/{instance}-sunshine/config\nEnvironment=XDG_DATA_HOME=%h/.local/share/{instance}-sunshine\nEnvironment=XDG_CACHE_HOME=%h/.cache/{instance}-sunshine\nEnvironment=XDG_STATE_HOME=%h/.local/state/{instance}-sunshine\nEnvironment=SUNSHINE_ASSETS_DIR={install_dir}/assets\nUnsetEnvironment=WAYLAND_SOCKET DISPLAY XAUTHORITY SSH_AUTH_SOCK GNOME_KEYRING_CONTROL GPG_AGENT_INFO\nExecStart={install_dir}/sunshine %h/.config/{instance}-sunshine/sunshine.conf\nRestart=on-failure\nRestartSec=5\nTimeoutStopSec=12s\nUMask=0077\nNoNewPrivileges=true\nLockPersonality=true\nRestrictSUIDSGID=true\nSystemCallArchitectures=native\nInaccessiblePaths=-/run/docker.sock\n\n[Install]\nWantedBy=default.target\n"
    )
}

fn render_physical_session_script(
    instance: &str,
    sunshine_unit: &str,
    width: u32,
    height: u32,
) -> String {
    let mode = format!("{width}x{height}");
    format!(
        "#!/bin/bash\nset -euo pipefail\numask 077\n[[ ${{XDG_SESSION_TYPE:-}} == x11 && -n ${{XDG_RUNTIME_DIR:-}} ]]\n[[ ${{DISPLAY:-}} =~ ^:[0-9]+(\\.[0-9]+)?$ ]]\nauthority=${{XAUTHORITY:-$HOME/.Xauthority}}\n[[ -f \"$authority\" && -O \"$authority\" && -r \"$authority\" ]]\nexport XAUTHORITY=\"$authority\"\nmonitors=$(/usr/bin/xrandr --listactivemonitors)\nif [[ \"$monitors\" == 'Monitors: 0' ]]; then\n  output=$(/usr/bin/xrandr --query | awk '/ connected/ {{print $1; exit}}')\n  if [[ -n \"$output\" ]]; then\n    /usr/bin/xrandr --output \"$output\" --mode {mode} --primary\n  fi\nfi\nenv_file=$(mktemp \"$XDG_RUNTIME_DIR/.{instance}-sunshine.XXXXXXXX\")\ntrap 'rm -f -- \"$env_file\"' EXIT\nprintf 'DISPLAY=%s\\nXAUTHORITY=%s\\n' \"$DISPLAY\" \"$XAUTHORITY\" >\"$env_file\"\nmv -T -- \"$env_file\" \"$XDG_RUNTIME_DIR/{instance}-sunshine.env\"\nexec /usr/bin/systemctl --user start {sunshine_unit}\n"
    )
}

/// Hardened Windows host script, shared verbatim with `profiles/windows-host/`.
const WINDOWS_HOST_PS1: &str =
    include_str!("../../profiles/windows-host/configure-windows-host.ps1");

fn render_windows_host_ps1(
    install_dir: &str,
    controller_ip: IpAddr,
    tailnet_ips: &[Ipv4Addr],
    enable_mic: bool,
) -> String {
    // install_dir is validated to contain no quotes, `$`, backticks or `;`, so it is safe in a
    // single-quoted PowerShell literal; an IP literal never contains quotes.
    let substitutions = [
        (
            "    [string[]]$ControllerIp = @(),\n",
            format!("    [string[]]$ControllerIp = @('{controller_ip}'),\n"),
        ),
        (
            "    [string]$InstallDir = '%LOCALAPPDATA%\\Programs\\SecureDesktopStream\\Sunshine',\n",
            format!("    [string]$InstallDir = '{install_dir}',\n"),
        ),
        (
            "    [bool]$EnableMic = $true,\n",
            format!(
                "    [bool]$EnableMic = ${},\n",
                if enable_mic { "true" } else { "false" }
            ),
        ),
    ];
    let mut substitutions = substitutions.to_vec();
    if !tailnet_ips.is_empty() {
        substitutions.push((
            "    [string[]]$TailnetClientIp = @(),\n",
            format!(
                "    [string[]]$TailnetClientIp = @({}),\n",
                tailnet_ips
                    .iter()
                    .map(|ip| format!("'{ip}'"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    }
    let mut script = WINDOWS_HOST_PS1.replace("\r\n", "\n");
    for required_fragment in [
        "    [string]$TargetUserSid = '',\n",
        "    [string]$TargetUserProfile = '',\n",
        "SetSecurityDescriptorSddlForm(\"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$sid)\")",
    ] {
        assert!(
            script.contains(required_fragment),
            "configure-windows-host.ps1 missing required fragment: {required_fragment}"
        );
    }
    for (default_line, rendered) in substitutions {
        assert!(
            script.contains(default_line),
            "configure-windows-host.ps1 parameter default changed: {default_line}"
        );
        script = script.replacen(default_line, &rendered, 1);
    }
    script
}

fn include_lxqt_conf() -> &'static str {
    "[General]\n__userfile__=true\ntheme=ambiance\nicon_theme=Papirus\nicon_follow_color_scheme=false\nsingle_click_activate=false\n\n[Mouse]\ncursor_theme=breeze_cursors\n\n[Qt]\nstyle=Fusion\n"
}

fn include_panel_conf() -> &'static str {
    concat!(
        "[General]\n__userfile__=true\npanels=panel1\n\n",
        "[panel1]\nposition=Bottom\ndesktop=0\nwidth=100\nwidth-percent=true\npanelSize=36\niconSize=24\nreserve-space=true\nhidable=false\nplugins=fancymenu, desktopswitch, quicklaunch, showdesktop, taskbar, volume, tray, statusnotifier, worldclock\n\n",
        "[fancymenu]\ntype=fancymenu\nalignment=Left\nbuttonsAtTop=false\ncategoriesAtRight=false\nfilterClear=true\nautoSel=true\nmenu_file=/etc/xdg/menus/lxqt-applications-compact.menu\nshowText=false\nfavorites\\1\\desktopFile=/usr/share/applications/pcmanfm-qt.desktop\nfavorites\\2\\desktopFile=/usr/share/applications/qterminal.desktop\nfavorites\\size=2\n\n",
        "[desktopswitch]\ntype=desktopswitch\nalignment=Left\n\n",
        "[quicklaunch]\ntype=quicklaunch\nalignment=Left\napps\\1\\desktop=/usr/share/applications/pcmanfm-qt.desktop\napps\\2\\desktop=/usr/share/applications/qterminal.desktop\napps\\size=2\n\n",
        "[showdesktop]\ntype=showdesktop\nalignment=Left\n\n",
        "[taskbar]\ntype=taskbar\nalignment=Left\nbuttonWidth=220\ncloseOnMiddleClick=false\ngroupingEnabled=false\n\n",
        "[volume]\ntype=volume\nalignment=Right\n\n",
        "[tray]\ntype=tray\nalignment=Right\n\n",
        "[statusnotifier]\ntype=statusnotifier\nalignment=Right\n\n",
        "[worldclock]\ntype=worldclock\nalignment=Right\n"
    )
}

fn include_pcmanfm_conf() -> &'static str {
    "[System]\nArchiver=lxqt-archiver\nIconThemeName=Papirus\nTerminal=qterminal\n\n[Behavior]\nUseTrash=true\nConfirmDelete=true\nConfirmTrash=false\nQuickExec=true\nSingleClick=false\n\n[Volume]\nMountOnStartup=false\nMountRemovable=false\nAutoRun=false\n"
}
