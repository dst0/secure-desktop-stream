//! Strict input validators and safe quoting helpers for installer parameters and paths.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, PathBuf};
use thiserror::Error;

/// Shared post-quantum + hybrid SSH key-exchange allowlist for OpenSSH 9.0–10.x hosts.
pub const PQ_SSH_KEX_ALGS: &str =
    "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,sntrup761x25519-sha512";

/// Errors returned when a user-supplied or manifest-supplied value violates safety constraints.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error("value must not be empty")]
    Empty,
    #[error("value exceeds maximum allowed length of {0} bytes")]
    TooLong(usize),
    #[error("value contains forbidden whitespace or control characters")]
    ControlOrWhitespace,
    #[error("value starts with '-' which could be interpreted as a CLI option")]
    LeadingDash,
    #[error("invalid host or IP address: {0}")]
    InvalidHost(String),
    #[error("invalid IP address literal: {0}")]
    InvalidIpLiteral(String),
    #[error("controller IP must be a LAN address (RFC 1918, link-local 169.254/16, IPv6 ULA fc00::/7, or IPv6 link-local fe80::/10): {0}")]
    NonLanControllerIp(String),
    #[error("tailnet client IP must be an IPv4 host address inside 100.64.0.0/10 (not its network/broadcast address or 100.100.100.100): {0}")]
    NonTailnetClientIp(String),
    #[error("at most {0} tailnet client IPs are supported")]
    TooManyTailnetClientIps(usize),
    #[error("invalid SSH target (expected user@host or host): {0}")]
    InvalidSshTarget(String),
    #[error("invalid X11 display (expected :1 through :99): {0}")]
    InvalidDisplay(String),
    #[error("invalid SHA-256 hex digest (expected 64 hex chars)")]
    InvalidSha256,
    #[error("invalid SHA-384 hex digest (expected 96 hex chars)")]
    InvalidSha384,
    #[error("invalid HTTPS URL: {0}")]
    InvalidHttpsUrl(String),
    #[error("unsafe or non-relative archive path: {0}")]
    UnsafeArchivePath(String),
    #[error("invalid instance name (expected lowercase [a-z0-9-], 1..32 chars): {0}")]
    InvalidInstanceName(String),
    #[error("invalid DRM render device path: {0}")]
    InvalidRenderDevice(String),
    #[error("invalid PIN (expected exactly 4 ASCII digits)")]
    InvalidPin,
    #[error("invalid port number (must be 1..=65535)")]
    InvalidPort,
    #[error("invalid resolution (expected WIDTHxHEIGHT between 640x480 and 7680x4320): {0}")]
    InvalidResolution(String),
    #[error("invalid macOS local signing identity (expected 40 hex chars)")]
    InvalidSigningIdentity,
    #[error("invalid git commit hash (expected 7..64 hex chars)")]
    InvalidGitCommit,
    #[error("invalid build version string")]
    InvalidBuildVersion,
    #[error("invalid remote absolute path: {0}")]
    InvalidAbsPath(String),
    #[error("invalid systemd unit name: {0}")]
    InvalidServiceUnit(String),
}

fn check_basic_chars(raw: &str, max_len: usize) -> Result<&str, ValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ValidationError::Empty);
    }
    if trimmed.len() > max_len {
        return Err(ValidationError::TooLong(max_len));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ValidationError::ControlOrWhitespace);
    }
    if trimmed.starts_with('-') {
        return Err(ValidationError::LeadingDash);
    }
    Ok(trimmed)
}

/// Validates an IPv4/IPv6 literal or an RFC-1123 hostname (no schemes, ports, or shell chars).
pub fn validate_ip_or_host(raw: &str) -> Result<String, ValidationError> {
    let s = check_basic_chars(raw, 253)?;
    let unbracketed = s
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(s);
    if unbracketed.parse::<IpAddr>().is_ok() {
        return Ok(unbracketed.to_string());
    }
    if s.contains('[') || s.contains(']') || s.contains(':') || s.contains('/') {
        return Err(ValidationError::InvalidHost(s.to_string()));
    }
    let host = s.strip_suffix('.').unwrap_or(s);
    if host.is_empty() || host.len() > 253 {
        return Err(ValidationError::InvalidHost(s.to_string()));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(ValidationError::InvalidHost(s.to_string()));
        }
    }
    Ok(host.to_string())
}

/// Validates an IPv4 or IPv6 literal suitable for strict host firewall rules.
pub fn validate_ipv4_or_ipv6_literal(raw: &str) -> Result<IpAddr, ValidationError> {
    let s = check_basic_chars(raw, 64)?;
    let unbracketed = s
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(s);
    let ip: IpAddr = unbracketed
        .parse()
        .map_err(|_| ValidationError::InvalidIpLiteral(s.to_string()))?;
    if ip.is_unspecified() || ip.is_multicast() {
        return Err(ValidationError::InvalidIpLiteral(s.to_string()));
    }
    Ok(ip)
}

/// Returns `true` when an IP address belongs to RFC1918/CGNAT-VPN/ULA/link-local/loopback space.
pub fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => is_private_v6(v6),
    }
}

/// Returns `true` when an IP address matches the strict LAN allowlist
/// (RFC 1918 `10/8`, `172.16/12`, `192.168/16`, `169.254/16`, IPv6 ULA `fc00::/7`,
/// IPv6 link-local `fe80::/10`), rejecting loopback and CGNAT (`100.64/10`).
pub fn is_windows_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unique_local() || (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Validates the controller (client) address used for host firewall allow rules: an IP literal
/// that belongs to the strict LAN allowlist (RFC 1918, link-local `169.254/16`, IPv6 ULA
/// `fc00::/7`, or IPv6 link-local `fe80::/10`). Public, CGNAT/tailnet and loopback addresses
/// are refused so a generated rule can never open stream ports beyond the local network.
pub fn validate_lan_controller_ip(raw: &str) -> Result<IpAddr, ValidationError> {
    let ip = validate_ipv4_or_ipv6_literal(raw)?;
    if !is_windows_lan_ip(ip) || ip.is_loopback() || ip.to_canonical().is_loopback() {
        return Err(ValidationError::NonLanControllerIp(raw.trim().to_string()));
    }
    Ok(ip)
}

/// Maximum number of `--tailnet-client-ip` values accepted for one host.
pub const MAX_TAILNET_CLIENT_IPS: usize = 16;

/// Validates a Tailscale client address that may be allowed through the host firewall when a
/// SNAT-free subnet router forwards tailnet traffic to the host's LAN address.
///
/// Only IPv4 host addresses inside `100.64.0.0/10` are accepted. Refused: everything outside
/// that range (public, RFC 1918, loopback, link-local), all IPv6 (including Tailscale's
/// `fd7a:115c:a1e0::/48`, because the stream is IPv4-only behind a subnet router), the range's
/// network (`100.64.0.0`) and broadcast (`100.127.255.255`) addresses, and `100.100.100.100`,
/// Tailscale's MagicDNS service address, which is never a client.
pub fn validate_tailnet_client_ip(raw: &str) -> Result<Ipv4Addr, ValidationError> {
    let ip = validate_ipv4_or_ipv6_literal(raw)?;
    let refuse = || ValidationError::NonTailnetClientIp(raw.trim().to_string());
    let IpAddr::V4(v4) = ip else {
        return Err(refuse());
    };
    let o = v4.octets();
    let in_range = o[0] == 100 && (64..=127).contains(&o[1]);
    let is_network = v4 == Ipv4Addr::new(100, 64, 0, 0);
    let is_broadcast = v4 == Ipv4Addr::new(100, 127, 255, 255);
    let is_magic_dns = v4 == Ipv4Addr::new(100, 100, 100, 100);
    if !in_range || is_network || is_broadcast || is_magic_dns {
        return Err(refuse());
    }
    Ok(v4)
}

/// Validates a list of tailnet client addresses, dropping duplicates while keeping order.
pub fn validate_tailnet_client_ips(raw: &[String]) -> Result<Vec<Ipv4Addr>, ValidationError> {
    let mut out: Vec<Ipv4Addr> = Vec::new();
    for item in raw {
        let ip = validate_tailnet_client_ip(item)?;
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    if out.len() > MAX_TAILNET_CLIENT_IPS {
        return Err(ValidationError::TooManyTailnetClientIps(
            MAX_TAILNET_CLIENT_IPS,
        ));
    }
    Ok(out)
}

/// Formats an `scp` remote specification (`user@[v6]:path` or `target:path`), bracketing IPv6 literals.
pub fn format_scp_remote(ssh_target: &str, remote_path: &str) -> String {
    match ssh_target.split_once('@') {
        Some((user, host)) if host.contains(':') && !host.starts_with('[') => {
            format!("{user}@[{host}]:{remote_path}")
        }
        None if ssh_target.contains(':') && !ssh_target.starts_with('[') => {
            format!("[{ssh_target}]:{remote_path}")
        }
        _ => format!("{ssh_target}:{remote_path}"),
    }
}

/// Ensures `scp` never misinterprets a relative local archive path containing `:` as `host:path`.
pub fn format_scp_local(local_path: &str) -> String {
    let trimmed = local_path.trim();
    let is_windows_drive = trimmed.len() >= 3
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
        && matches!(trimmed.as_bytes()[2], b'/' | b'\\');
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with(".\\")
        || trimmed.starts_with("..\\")
        || is_windows_drive
        || !trimmed.contains(':')
    {
        trimmed.to_string()
    } else {
        format!("./{trimmed}")
    }
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        // Carrier-grade NAT / Tailscale 100.64.0.0/10
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        // RFC 5737 TEST-NETs commonly used in offline fixtures
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
}

fn is_private_v6(v6: Ipv6Addr) -> bool {
    v6.is_loopback()
        || v6.is_unique_local()
        || ((v6.segments()[0] & 0xffc0) == 0xfe80)
        || v6.to_ipv4_mapped().is_some_and(is_private_v4)
}

/// Validates an SSH destination (`user@host` or `host` alias) without CLI flags or metacharacters.
pub fn validate_ssh_target(raw: &str) -> Result<String, ValidationError> {
    let s = check_basic_chars(raw, 255)?;
    if s.contains("..") || s.contains('/') || s.contains('\\') {
        return Err(ValidationError::InvalidSshTarget(s.to_string()));
    }
    let (user_part, host_part) = match s.split_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, s),
    };
    if let Some(u) = user_part {
        if u.is_empty()
            || u.len() > 64
            || u.starts_with('-')
            || !u
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(ValidationError::InvalidSshTarget(s.to_string()));
        }
    }
    let validated_host = validate_ip_or_host(host_part)
        .map_err(|_| ValidationError::InvalidSshTarget(s.to_string()))?;
    match user_part {
        Some(u) => Ok(format!("{u}@{validated_host}")),
        None => Ok(validated_host),
    }
}

/// Validates an isolated X11 display identifier (`:1`..`:99`, disallowing `:0`).
pub fn validate_x11_display(raw: &str) -> Result<String, ValidationError> {
    let s = check_basic_chars(raw, 8)?;
    let num_str = s
        .strip_prefix(':')
        .ok_or_else(|| ValidationError::InvalidDisplay(s.to_string()))?;
    if num_str.is_empty() || num_str.len() > 2 || !num_str.chars().all(|c| c.is_ascii_digit()) {
        return Err(ValidationError::InvalidDisplay(s.to_string()));
    }
    let num: u8 = num_str
        .parse()
        .map_err(|_| ValidationError::InvalidDisplay(s.to_string()))?;
    if !(1..=99).contains(&num) {
        return Err(ValidationError::InvalidDisplay(s.to_string()));
    }
    Ok(format!(":{num}"))
}

/// Validates a 64-character SHA-256 hex digest and returns it normalized to lowercase.
pub fn validate_sha256_hex(raw: &str) -> Result<String, ValidationError> {
    let s = check_basic_chars(raw, 64)?;
    if s.len() != 64 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ValidationError::InvalidSha256);
    }
    Ok(s.to_ascii_lowercase())
}

/// Validates a 96-character SHA-384 hex digest and returns it normalized to lowercase.
pub fn validate_sha384_hex(raw: &str) -> Result<String, ValidationError> {
    let s = check_basic_chars(raw, 96)?;
    if s.len() != 96 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ValidationError::InvalidSha384);
    }
    Ok(s.to_ascii_lowercase())
}

/// Validates an HTTPS URL (rejecting credentials in URL, whitespace, fragments, invalid ports, or non-HTTPS).
pub fn validate_https_url(raw: &str) -> Result<String, ValidationError> {
    let s = check_basic_chars(raw, 2048)?;
    if s.contains('#') {
        return Err(ValidationError::InvalidHttpsUrl(s.to_string()));
    }
    let rest = s
        .strip_prefix("https://")
        .ok_or_else(|| ValidationError::InvalidHttpsUrl(s.to_string()))?;
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(ValidationError::InvalidHttpsUrl(s.to_string()));
    }
    let (host_only, port_opt) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (addr, tail) = after_bracket
            .split_once(']')
            .ok_or_else(|| ValidationError::InvalidHttpsUrl(s.to_string()))?;
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return Err(ValidationError::InvalidHttpsUrl(s.to_string()));
        };
        (addr, port)
    } else if let Some((h, p)) = authority.split_once(':') {
        if p.contains(':') {
            return Err(ValidationError::InvalidHttpsUrl(s.to_string()));
        }
        (h, Some(p))
    } else {
        (authority, None)
    };
    if let Some(p_str) = port_opt {
        let port: u16 = p_str
            .parse()
            .map_err(|_| ValidationError::InvalidHttpsUrl(s.to_string()))?;
        validate_port(port).map_err(|_| ValidationError::InvalidHttpsUrl(s.to_string()))?;
    }
    validate_ip_or_host(host_only).map_err(|_| ValidationError::InvalidHttpsUrl(s.to_string()))?;
    Ok(s.to_string())
}

/// Validates a relative path from an archive or manifest against traversal and Windows drive escapes.
pub fn validate_relative_archive_path(raw: &str) -> Result<PathBuf, ValidationError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(ValidationError::UnsafeArchivePath(raw.to_string()));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(ValidationError::UnsafeArchivePath(raw.to_string()));
    }
    // Reject Windows drive-letter prefixes such as "C:foo" or "C:/foo".
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ValidationError::UnsafeArchivePath(raw.to_string()));
    }
    if raw.contains('\\') {
        return Err(ValidationError::UnsafeArchivePath(raw.to_string()));
    }
    let mut out = PathBuf::new();
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ValidationError::UnsafeArchivePath(raw.to_string()));
        }
        if segment.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ValidationError::UnsafeArchivePath(raw.to_string()));
        }
        out.push(segment);
    }
    // Defense in depth: inspect std::path::Path components as well.
    for comp in out.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(ValidationError::UnsafeArchivePath(raw.to_string()));
        }
    }
    Ok(out)
}

/// Validates an instance slug used for systemd units, config subdirectories, and audio sinks.
pub fn validate_instance_name(raw: &str) -> Result<String, ValidationError> {
    let s = check_basic_chars(raw, 32)?;
    let valid_first = s
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    if !valid_first
        || !s
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(ValidationError::InvalidInstanceName(s.to_string()));
    }
    Ok(s.to_string())
}

/// Validates a Linux DRM render node path (`/dev/dri/renderD...` or `/dev/dri/by-path/...`).
pub fn validate_render_device(raw: &str) -> Result<String, ValidationError> {
    let s = check_basic_chars(raw, 160)?;
    if s.contains("..") {
        return Err(ValidationError::InvalidRenderDevice(s.to_string()));
    }
    if let Some(num) = s.strip_prefix("/dev/dri/renderD") {
        if (1..=4).contains(&num.len()) && num.chars().all(|c| c.is_ascii_digit()) {
            return Ok(s.to_string());
        }
        return Err(ValidationError::InvalidRenderDevice(s.to_string()));
    }
    if let Some(suffix) = s.strip_prefix("/dev/dri/by-path/") {
        if !suffix.is_empty()
            && !suffix.contains('/')
            && suffix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
        {
            return Ok(s.to_string());
        }
    }
    Err(ValidationError::InvalidRenderDevice(s.to_string()))
}

/// Validates a 4-digit Moonlight pairing PIN.
pub fn validate_pin(raw: &str) -> Result<String, ValidationError> {
    let s = raw.trim();
    if s.len() != 4 || !s.chars().all(|c| c.is_ascii_digit()) {
        return Err(ValidationError::InvalidPin);
    }
    Ok(s.to_string())
}

/// Validates a TCP/UDP port number (`1..=65535`).
pub fn validate_port(port: u16) -> Result<u16, ValidationError> {
    if port == 0 {
        return Err(ValidationError::InvalidPort);
    }
    Ok(port)
}

/// Validates a screen resolution like `1920x1080`.
pub fn validate_resolution(raw: &str) -> Result<(u32, u32), ValidationError> {
    let s = check_basic_chars(raw, 16)?;
    let (w_str, h_str) = s
        .split_once('x')
        .ok_or_else(|| ValidationError::InvalidResolution(s.to_string()))?;
    let w: u32 = w_str
        .parse()
        .map_err(|_| ValidationError::InvalidResolution(s.to_string()))?;
    let h: u32 = h_str
        .parse()
        .map_err(|_| ValidationError::InvalidResolution(s.to_string()))?;
    if !(640..=7680).contains(&w) || !(480..=4320).contains(&h) {
        return Err(ValidationError::InvalidResolution(s.to_string()));
    }
    Ok((w, h))
}

/// Validates a 40-digit SHA-1 fingerprint for macOS local code signing.
pub fn validate_signing_identity(raw: &str) -> Result<String, ValidationError> {
    let s = check_basic_chars(raw, 40)?;
    if s.len() != 40 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ValidationError::InvalidSigningIdentity);
    }
    Ok(s.to_ascii_uppercase())
}

/// Validates a 7..64-hex-character git commit digest and returns it lowercase.
pub fn validate_git_commit_hex(raw: &str) -> Result<String, ValidationError> {
    let s = check_basic_chars(raw, 64)?;
    if s.len() < 7 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ValidationError::InvalidGitCommit);
    }
    Ok(s.to_ascii_lowercase())
}

/// Validates a version token (`[A-Za-z0-9.+_-]`, 1..64 chars), rejecting leading `-`.
pub fn validate_build_version(raw: &str) -> Result<String, ValidationError> {
    let s = check_basic_chars(raw, 64)?;
    if s.starts_with('-')
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '_' | '-'))
    {
        return Err(ValidationError::InvalidBuildVersion);
    }
    Ok(s.to_string())
}

/// Validates an absolute POSIX directory path with safe characters and no `..` traversal.
pub fn validate_unix_abs_path(raw: &str) -> Result<String, ValidationError> {
    let s = check_basic_chars(raw, 512)?;
    if !s.starts_with('/') || s == "/" || s.contains("..") || s.contains('\\') {
        return Err(ValidationError::InvalidAbsPath(s.to_string()));
    }
    for seg in s.split('/').skip(1) {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || !seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        {
            return Err(ValidationError::InvalidAbsPath(s.to_string()));
        }
    }
    Ok(s.to_string())
}

/// Validates a systemd user service unit name (`<name>.service`).
pub fn validate_systemd_unit_name(raw: &str) -> Result<String, ValidationError> {
    let s = check_basic_chars(raw, 128)?;
    let stem = s
        .strip_suffix(".service")
        .ok_or_else(|| ValidationError::InvalidServiceUnit(s.to_string()))?;
    if stem.is_empty()
        || !stem
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '@' | '.'))
    {
        return Err(ValidationError::InvalidServiceUnit(s.to_string()));
    }
    Ok(s.to_string())
}

/// Quotes a string safely for POSIX `/bin/sh` single-quoted arguments.
pub fn shell_single_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Constant-time comparison of two strings (e.g. SHA-256 digests, auth codes, CSRF tokens).
pub fn constant_time_hex_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    aws_lc_rs::constant_time::verify_slices_are_equal(a.as_bytes(), b.as_bytes()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controller_ip_must_be_lan() {
        for ok in [
            "192.168.1.10",
            "10.0.0.5",
            "172.16.3.4",
            "169.254.1.2",
            "fd12:3456::1",
            "fe80::1",
        ] {
            assert!(
                validate_lan_controller_ip(ok).is_ok(),
                "{ok} should be accepted"
            );
        }
        for bad in [
            "100.64.0.1",      // CGNAT / Tailscale
            "100.100.100.100", // Tailscale MagicDNS range
            "8.8.8.8",
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "2001:4860::8888",
        ] {
            assert!(
                matches!(
                    validate_lan_controller_ip(bad),
                    Err(ValidationError::NonLanControllerIp(_))
                ),
                "{bad} should be refused"
            );
        }
        // SSH/probe targets explicitly permit Tailscale CGNAT space alongside LAN/loopback.
        assert!(is_private_or_loopback_ip("100.64.0.1".parse().unwrap()));
    }

    #[test]
    fn tailnet_client_ip_accepts_only_cgnat_hosts() {
        for ok in [
            "100.64.0.1",
            "100.64.0.10",
            "100.100.100.7",
            "100.127.255.254",
            " 100.64.0.10 ",
            "[100.64.0.10]",
        ] {
            assert!(
                validate_tailnet_client_ip(ok).is_ok(),
                "{ok} should be accepted"
            );
        }
        assert_eq!(
            validate_tailnet_client_ip("100.64.0.10").unwrap(),
            Ipv4Addr::new(100, 64, 0, 10)
        );
        for bad in [
            "8.8.8.8",           // public
            "100.63.255.255",    // just below the range
            "100.128.0.1",       // just above the range
            "192.168.10.20",     // RFC 1918
            "10.0.0.5",          // RFC 1918
            "127.0.0.1",         // loopback
            "169.254.1.2",       // link-local
            "100.64.0.0",        // range network address
            "100.127.255.255",   // range broadcast address
            "100.100.100.100",   // Tailscale MagicDNS service address
            "fd7a:115c:a1e0::1", // Tailscale ULA: IPv6 is not supported
            "::1",
            "::ffff:100.64.0.10",
            "2001:4860::8888",
        ] {
            assert!(
                matches!(
                    validate_tailnet_client_ip(bad),
                    Err(ValidationError::NonTailnetClientIp(_))
                ),
                "{bad} should be refused as a non-tailnet client address"
            );
        }
        for bad in [
            "",
            "garbage",
            "100.64.0",
            "100.64.0.10/32",
            "0.0.0.0",
            "224.0.0.1",
        ] {
            assert!(
                validate_tailnet_client_ip(bad).is_err(),
                "{bad:?} should be refused"
            );
        }
    }

    #[test]
    fn tailnet_client_ips_dedupe_and_cap() {
        let list = vec![
            "100.64.0.10".to_string(),
            "100.64.0.11".to_string(),
            "100.64.0.10".to_string(),
        ];
        assert_eq!(
            validate_tailnet_client_ips(&list).unwrap(),
            vec![Ipv4Addr::new(100, 64, 0, 10), Ipv4Addr::new(100, 64, 0, 11)]
        );
        assert!(validate_tailnet_client_ips(&[]).unwrap().is_empty());
        let bad = vec!["100.64.0.10".to_string(), "192.168.10.20".to_string()];
        assert!(validate_tailnet_client_ips(&bad).is_err());
        let many: Vec<String> = (1..=(MAX_TAILNET_CLIENT_IPS as u32 + 1))
            .map(|i| format!("100.64.1.{i}"))
            .collect();
        assert!(validate_tailnet_client_ips(&many).is_err());
    }

    #[test]
    fn host_and_ssh_validators_reject_injection_and_flags() {
        assert_eq!(validate_ip_or_host("192.168.1.50").unwrap(), "192.168.1.50");
        assert_eq!(validate_ip_or_host("[::1]").unwrap(), "::1");
        assert_eq!(
            validate_ssh_target("user@linux-host.local").unwrap(),
            "user@linux-host.local"
        );
        assert_eq!(validate_ssh_target("user@[::1]").unwrap(), "user@::1");
        assert!(validate_ssh_target("-oProxyCommand=id").is_err());
        assert!(validate_ssh_target("user@-oProxyCommand=id").is_err());
        assert!(validate_ssh_target("user@@host").is_err());
        assert!(validate_ssh_target("user@host;rm -rf /").is_err());
        assert!(validate_ssh_target("user@host$(id)").is_err());
        assert!(validate_ip_or_host("host:47984").is_err());
    }

    #[test]
    fn archive_paths_reject_traversal_and_drives() {
        assert_eq!(
            validate_relative_archive_path("bin/sds-installer").unwrap(),
            PathBuf::from("bin/sds-installer")
        );
        assert!(validate_relative_archive_path("../evil").is_err());
        assert!(validate_relative_archive_path("a/../b").is_err());
        assert!(validate_relative_archive_path("/etc/passwd").is_err());
        assert!(validate_relative_archive_path(r"C:\Windows\win.ini").is_err());
        assert!(validate_relative_archive_path("C:foo").is_err());
        assert!(validate_relative_archive_path("a\\b").is_err());
    }

    #[test]
    fn display_and_constant_time_work() {
        assert_eq!(validate_x11_display(":97").unwrap(), ":97");
        assert!(validate_x11_display(":0").is_err());
        assert!(validate_x11_display(":100").is_err());
        assert!(constant_time_hex_eq("abcd", "abcd"));
        assert!(!constant_time_hex_eq("abcd", "abce"));
        assert!(!constant_time_hex_eq("abcd", "abc"));
        assert_eq!(shell_single_quote("a'b"), "'a'\"'\"'b'");
        assert_eq!(
            format_scp_local("rel:dir/sunshine.tar.gz"),
            "./rel:dir/sunshine.tar.gz"
        );
        assert_eq!(
            format_scp_local("/tmp/rel:dir/sunshine.tar.gz"),
            "/tmp/rel:dir/sunshine.tar.gz"
        );
        assert_eq!(
            format_scp_local(r"C:\stage\sunshine.zip"),
            r"C:\stage\sunshine.zip"
        );
    }

    #[test]
    fn https_url_validates_ports_and_rejects_fragments() {
        assert_eq!(
            validate_https_url("https://example.com:8443/path?a=1").unwrap(),
            "https://example.com:8443/path?a=1"
        );
        assert_eq!(
            validate_https_url("https://[::1]:443/x").unwrap(),
            "https://[::1]:443/x"
        );
        assert!(validate_https_url("https://example.com/release#frag").is_err());
        assert!(validate_https_url("https://example.com:0/release").is_err());
        assert!(validate_https_url("https://example.com:99999/release").is_err());
        assert!(validate_https_url("https://example.com:abc/release").is_err());
        assert!(validate_https_url("https://[::1/release").is_err());
        assert!(validate_https_url("http://example.com/release").is_err());
    }

    #[test]
    fn build_version_rejects_leading_dash_and_invalid_chars() {
        assert_eq!(
            validate_build_version("2026.1208.1+sds-1").unwrap(),
            "2026.1208.1+sds-1"
        );
        assert!(validate_build_version("-1.0").is_err());
        assert!(validate_build_version("  -flag").is_err());
        assert!(validate_build_version("-").is_err());
        assert!(validate_build_version("").is_err());
        assert!(validate_build_version("1.0;id").is_err());
    }
}
