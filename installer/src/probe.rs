//! Cryptographic host verification engine:
//! - Enforces and probes PQ TLS 1.3 (`X25519MLKEM768`) on 47984/tcp
//! - Verifies classical KEX (`X25519` / `SECP256R1`) and TLS 1.2 are rejected
//! - Checks firewall exposure of 47989/tcp (pairing HTTP), 47990/tcp (admin UI), 48010/tcp (RTSP)
//! - Compares live TLS certificate SHA-256 against out-of-band PQ SSH certificate fingerprint

use crate::validation::{
    constant_time_hex_eq, is_private_or_loopback_ip, shell_single_quote, validate_ip_or_host,
    validate_port, validate_ssh_target, validate_unix_abs_path, PQ_SSH_KEX_ALGS,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    verify_tls12_signature, verify_tls13_signature, CryptoProvider, WebPkiSupportedAlgorithms,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio_rustls::TlsConnector;

const TCP_TIMEOUT: Duration = Duration::from_secs(3);
const TLS_TIMEOUT: Duration = Duration::from_secs(4);
const SSH_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostProbeRequest {
    pub host: String,
    #[serde(default = "default_https_port")]
    pub https_port: u16,
    #[serde(default = "default_http_port")]
    pub http_port: u16,
    #[serde(default = "default_webui_port")]
    pub webui_port: u16,
    #[serde(default = "default_rtsp_port")]
    pub rtsp_port: u16,
    #[serde(default)]
    pub ssh_target: Option<String>,
    #[serde(default = "default_true")]
    pub require_pq_ssh: bool,
    #[serde(default)]
    pub strict_ssh_host_key: bool,
    #[serde(default)]
    pub ssh_cert_path: Option<String>,
}

fn default_https_port() -> u16 {
    47984
}
fn default_http_port() -> u16 {
    47989
}
fn default_webui_port() -> u16 {
    47990
}
fn default_rtsp_port() -> u16 {
    48010
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostProbeVerdict {
    ReadyHardened,
    ReadyNeedsPairingLockdown,
    InsecureConfiguration,
    HostNotInstalledOrUnreachable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SshFingerprintStatus {
    Matched,
    Mismatch,
    CertNotFound,
    CertFetchedPortClosed,
    SshFailed,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeFinding {
    pub severity: String, // "ok" | "warning" | "critical"
    pub code: String,
    pub message_ru: String,
    pub message_en: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostProbeReport {
    pub host: String,
    pub public_ip_warning: bool,
    pub https_port_open: bool,
    pub pq_tls13_ok: bool,
    pub mtls_client_auth_required: bool,
    pub negotiated_kx_group: Option<String>,
    pub negotiated_cipher_suite: Option<String>,
    pub negotiated_tls_version: Option<String>,
    pub classical_kex_rejected: bool,
    pub weak_cipher_rejected: bool,
    pub tls12_rejected: bool,
    pub port_47989_http_open: bool,
    pub port_47990_webui_open: bool,
    pub port_48010_rtsp_open: bool,
    pub cert_sha256_hex: Option<String>,
    pub cert_sha384_hex: Option<String>,
    pub cert_sha256_fingerprint: Option<String>,
    pub ssh_fingerprint_status: SshFingerprintStatus,
    pub ssh_cert_sha256_hex: Option<String>,
    pub ssh_detail: Option<String>,
    pub verdict: HostProbeVerdict,
    pub findings: Vec<ProbeFinding>,
    pub notes: Vec<String>,
}

#[derive(Debug)]
struct CapturingServerCertVerifier {
    algs: WebPkiSupportedAlgorithms,
    allow_tls12_sig: bool,
    captured_der: Arc<Mutex<Option<Vec<u8>>>>,
    sig_verified: Arc<AtomicBool>,
}

impl CapturingServerCertVerifier {
    fn new(algs: WebPkiSupportedAlgorithms, allow_tls12_sig: bool) -> Self {
        Self {
            algs,
            allow_tls12_sig,
            captured_der: Arc::new(Mutex::new(None)),
            sig_verified: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl ServerCertVerifier for CapturingServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if end_entity.as_ref().is_empty() {
            return Err(TlsError::NoCertificatesPresented);
        }
        let _ = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if let Ok(mut guard) = self.captured_der.lock() {
            *guard = Some(end_entity.as_ref().to_vec());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if !self.allow_tls12_sig {
            return Err(TlsError::General("TLS 1.2 is forbidden on PQ probe".into()));
        }
        let res = verify_tls12_signature(message, cert, dss, &self.algs)?;
        self.sig_verified.store(true, Ordering::SeqCst);
        Ok(res)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let res = verify_tls13_signature(message, cert, dss, &self.algs)?;
        self.sig_verified.store(true, Ordering::SeqCst);
        Ok(res)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Computes lowercase hex SHA-256 of DER-encoded certificate bytes.
pub fn sha256_der_hex(der: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(der);
    hex::encode(hasher.finalize())
}

/// Computes lowercase hex SHA-384 (96 chars) of DER-encoded certificate bytes.
pub fn sha384_der_hex(der: &[u8]) -> String {
    let mut hasher = Sha384::new();
    hasher.update(der);
    hex::encode(hasher.finalize())
}

/// Formats a 64-char hex digest as uppercase colon-separated fingerprint bytes.
pub fn format_sha256_colon(hex_digest: &str) -> String {
    let upper = hex_digest.to_ascii_uppercase();
    upper
        .as_bytes()
        .chunks(2)
        .filter_map(|c| std::str::from_utf8(c).ok())
        .collect::<Vec<_>>()
        .join(":")
}

/// Generates an ephemeral in-memory client certificate + private key for probe handshakes.
pub fn generate_ephemeral_client_identity(
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let cert = rcgen::generate_simple_self_signed(vec!["sds-probe.local".to_string()])
        .map_err(|e| format!("failed to generate ephemeral probe client cert: {e}"))?;
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    Ok((vec![cert_der], key_der))
}

fn server_name_for(host: &str) -> Result<ServerName<'static>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        Ok(ServerName::IpAddress(ip.into()))
    } else {
        ServerName::try_from(host.to_string())
            .map_err(|e| format!("invalid TLS server name '{host}': {e}"))
    }
}

async fn resolve_lan_ips(host: &str, port: u16) -> Result<Vec<IpAddr>, bool> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_or_loopback_ip(ip) {
            return Ok(vec![ip]);
        }
        return Err(true);
    }
    let lookup = tokio::time::timeout(TCP_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .ok()
        .and_then(|res| res.ok());
    let Some(addrs_iter) = lookup else {
        return Err(false);
    };
    let ips: Vec<IpAddr> = addrs_iter.map(|a| a.ip()).collect();
    if ips.is_empty() {
        return Err(false);
    }
    if ips.iter().any(|ip| !is_private_or_loopback_ip(*ip)) {
        return Err(true);
    }
    Ok(ips)
}

fn addrs_for_port(ips: &[IpAddr], port: u16) -> Vec<SocketAddr> {
    ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect()
}

async fn check_tcp_open_addrs(addrs: &[SocketAddr]) -> bool {
    for addr in addrs {
        if tokio::time::timeout(TCP_TIMEOUT, TcpStream::connect(addr))
            .await
            .is_ok_and(|res| {
                res.is_ok_and(|s| {
                    s.peer_addr()
                        .is_ok_and(|p| is_private_or_loopback_ip(p.ip()))
                })
            })
        {
            return true;
        }
    }
    false
}

#[derive(Debug)]
struct TlsProbeOutcome {
    handshake_completed: bool,
    tls_handshake_rejected: bool,
    client_cert_rejected_alert: bool,
    server_sig_verified: bool,
    captured_der: Option<Vec<u8>>,
    negotiated_kx: Option<String>,
    negotiated_cipher: Option<String>,
    negotiated_version: Option<String>,
    error_note: Option<String>,
}

fn empty_outcome(error_note: impl Into<String>) -> TlsProbeOutcome {
    TlsProbeOutcome {
        handshake_completed: false,
        tls_handshake_rejected: false,
        client_cert_rejected_alert: false,
        server_sig_verified: false,
        captured_der: None,
        negotiated_kx: None,
        negotiated_cipher: None,
        negotiated_version: None,
        error_note: Some(error_note.into()),
    }
}

async fn run_tls_probe(
    host: &str,
    addrs: &[SocketAddr],
    provider: Arc<CryptoProvider>,
    versions: &[&'static rustls::SupportedProtocolVersion],
    allow_tls12_sig: bool,
) -> TlsProbeOutcome {
    if addrs.is_empty() {
        return empty_outcome("No LAN addresses resolved for TLS probe");
    }
    let mut tcp_opt = None;
    let mut last_err = String::from("TCP connect failed");
    for addr in addrs {
        if !is_private_or_loopback_ip(addr.ip()) {
            return empty_outcome("Refusing non-LAN / public IP address resolution");
        }
        match tokio::time::timeout(TCP_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                if !s
                    .peer_addr()
                    .is_ok_and(|p| is_private_or_loopback_ip(p.ip()))
                {
                    return empty_outcome("Refusing non-LAN peer IP address");
                }
                tcp_opt = Some(s);
                break;
            }
            Ok(Err(e)) => last_err = format!("TCP connect error: {e}"),
            Err(_) => last_err = "TCP connect timed out".to_string(),
        }
    }
    let Some(tcp) = tcp_opt else {
        return empty_outcome(last_err);
    };

    let verifier = Arc::new(CapturingServerCertVerifier::new(
        provider.signature_verification_algorithms,
        allow_tls12_sig,
    ));
    let (client_certs, client_key) = match generate_ephemeral_client_identity() {
        Ok(id) => id,
        Err(e) => return empty_outcome(e),
    };
    let builder =
        match ClientConfig::builder_with_provider(provider).with_protocol_versions(versions) {
            Ok(b) => b,
            Err(e) => return empty_outcome(format!("TLS config builder error: {e}")),
        };
    let config = match builder
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_client_auth_cert(client_certs, client_key)
    {
        Ok(c) => Arc::new(c),
        Err(e) => return empty_outcome(format!("TLS client auth config error: {e}")),
    };
    let sname = match server_name_for(host) {
        Ok(n) => n,
        Err(e) => return empty_outcome(e),
    };

    let connector = TlsConnector::from(config);
    match tokio::time::timeout(TLS_TIMEOUT, connector.connect(sname, tcp)).await {
        Ok(Ok(mut tls)) => {
            let (_, conn) = tls.get_ref();
            let negotiated_kx = conn
                .negotiated_key_exchange_group()
                .map(|g| format!("{:?}", g.name()));
            let negotiated_cipher = conn
                .negotiated_cipher_suite()
                .map(|c| format!("{:?}", c.suite()));
            let negotiated_version = conn.protocol_version().map(|v| format!("{v:?}"));
            // In TLS 1.3, server-side client-cert rejection alerts arrive right after client Finished
            // (during the first post-handshake read), so briefly poll for a TLS alert.
            let mut probe_buf = [0u8; 1];
            let client_cert_rejected_alert = matches!(
                tokio::time::timeout(Duration::from_millis(150), tls.read(&mut probe_buf)).await,
                Ok(Err(ref e))
                    if e.kind() == std::io::ErrorKind::InvalidData
                        || e.to_string().contains("AlertReceived")
            );
            TlsProbeOutcome {
                handshake_completed: true,
                tls_handshake_rejected: false,
                client_cert_rejected_alert,
                server_sig_verified: verifier.sig_verified.load(Ordering::SeqCst),
                captured_der: verifier.captured_der.lock().ok().and_then(|g| g.clone()),
                negotiated_kx,
                negotiated_cipher,
                negotiated_version,
                error_note: None,
            }
        }
        Ok(Err(e)) => {
            let is_tls_rejection = e.kind() != std::io::ErrorKind::TimedOut
                && (e.get_ref().is_some_and(|inner| inner.is::<rustls::Error>())
                    || matches!(
                        e.kind(),
                        std::io::ErrorKind::InvalidData
                            | std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::BrokenPipe
                    ));
            TlsProbeOutcome {
                handshake_completed: false,
                tls_handshake_rejected: is_tls_rejection,
                client_cert_rejected_alert: false,
                server_sig_verified: verifier.sig_verified.load(Ordering::SeqCst),
                captured_der: verifier.captured_der.lock().ok().and_then(|g| g.clone()),
                negotiated_kx: None,
                negotiated_cipher: None,
                negotiated_version: None,
                error_note: Some(format!("TLS handshake rejected: {e}")),
            }
        }
        Err(_) => TlsProbeOutcome {
            handshake_completed: false,
            tls_handshake_rejected: false,
            client_cert_rejected_alert: false,
            server_sig_verified: verifier.sig_verified.load(Ordering::SeqCst),
            captured_der: verifier.captured_der.lock().ok().and_then(|g| g.clone()),
            negotiated_kx: None,
            negotiated_cipher: None,
            negotiated_version: None,
            error_note: Some("TLS handshake timed out".into()),
        },
    }
}

pub(crate) fn pq_only_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::MLKEM1024,
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
    ];
    provider.cipher_suites =
        vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
    Arc::new(provider)
}

fn weak_cipher_pq_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::MLKEM1024,
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
    ];
    provider.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    Arc::new(provider)
}

fn classical_only_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
    ];
    provider.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    Arc::new(provider)
}

fn tls12_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
    ];
    provider.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    ];
    Arc::new(provider)
}

/// Wraps an explicit remote `.pem` certificate lookup in a POSIX `sh -c` invocation so
/// non-POSIX login shells (e.g., `zsh`, `fish`) execute cleanly and expand `~/`.
pub fn explicit_remote_cert_lookup_script(trimmed: &str) -> String {
    if let Some(rest) = trimmed.strip_prefix("~/") {
        format!(
            "sh -c 'f=\"$HOME\"/\"$1\"; [ -f \"$f\" ] && cat -- \"$f\" || exit 42' _ {}",
            shell_single_quote(rest)
        )
    } else {
        format!(
            "sh -c 'f=\"$1\"; [ -f \"$f\" ] && cat -- \"$f\" || exit 42' _ {}",
            shell_single_quote(trimmed)
        )
    }
}

/// Returns the POSIX `sh -c` command used over SSH to read a host's public Sunshine certificate
/// (`cacert.pem`, `server.pem`, or `cert = ...` inside `sunshine.conf`, strictly excluding private keys).
pub fn default_remote_cert_lookup_script() -> String {
    let inner = concat!(
        "[ -n \"${ZSH_VERSION:-}\" ] && setopt local_options nullglob 2>/dev/null || true; ",
        "for f in ",
        "\"$HOME/.config/sds-host-sunshine/config/sunshine/credentials/cacert.pem\" ",
        "\"$HOME/.config/sds-\"*\"-sunshine/config/sunshine/credentials/cacert.pem\" ",
        "\"$HOME/.config/sds-\"*\"-sunshine/server.pem\" ",
        "\"$HOME/.config/\"*\"-sunshine/config/sunshine/credentials/cacert.pem\" ",
        "\"$HOME/.config/\"*\"-sunshine/server.pem\" ",
        "\"$HOME/.config/sunshine/credentials/cacert.pem\" ",
        "\"/etc/sunshine/cacert.pem\"; ",
        "do if [ -f \"$f\" ]; then cat -- \"$f\"; exit 0; fi; done; ",
        "for conf in \"$HOME/.config/\"*\"-sunshine/sunshine.conf\" \"$HOME/.config/sunshine/sunshine.conf\"; do ",
        "[ -f \"$conf\" ] || continue; ",
        "cert_line=$(grep -E '^[[:space:]]*cert[[:space:]]*=' \"$conf\" 2>/dev/null | tail -n 1 || true); ",
        "if [ -n \"$cert_line\" ]; then ",
        "c=${cert_line#*=}; ",
        "c=$(printf \"%s\" \"$c\" | tr -d \"\\r\" | sed -e \"s/^[[:space:]]*//\" -e \"s/[[:space:]]*$//\"); ",
        "case \"$c\" in \"~/\"*) c=\"$HOME${c#?}\" ;; esac; ",
        "case \"$c\" in \"\"|*..*) ;; *.pem) cb=$(basename \"$c\"); case \"$cb\" in *key*.pem|*cakey.pem) ;; *) if [ -f \"$c\" ]; then cat -- \"$c\"; exit 0; fi ;; esac ;; esac; ",
        "fi; ",
        "done; ",
        "exit 42"
    );
    format!("sh -c {}", shell_single_quote(inner))
}

pub(crate) fn is_safe_remote_cert_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let clean = if let Some(rest) = trimmed.strip_prefix("~/") {
        if rest.is_empty() || rest.starts_with('/') {
            return Err("invalid remote certificate path".to_string());
        }
        let validated = validate_unix_abs_path(&format!("/{rest}"))
            .map_err(|_| "invalid remote certificate path".to_string())?;
        format!("~{validated}")
    } else {
        validate_unix_abs_path(trimmed)
            .map_err(|_| "invalid remote certificate path".to_string())?
    };
    let lower = clean.to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or("");
    if !lower.ends_with(".pem") || fname.contains("key") || lower.ends_with("cakey.pem") {
        return Err("invalid remote certificate path".to_string());
    }
    Ok(clean)
}

/// Fetches the public Sunshine `cacert.pem` over SSH (optionally enforcing PQ KEX) and returns SHA-256 hex.
pub async fn fetch_remote_cert_sha256_via_ssh(
    ssh_target: &str,
    require_pq_ssh: bool,
    strict_host_key: bool,
    explicit_cert_path: Option<&str>,
) -> Result<String, (SshFingerprintStatus, String)> {
    let target = validate_ssh_target(ssh_target)
        .map_err(|e| (SshFingerprintStatus::SshFailed, e.to_string()))?;
    crate::fleet::verify_ssh_target_is_lan(&target)
        .await
        .map_err(|e| (SshFingerprintStatus::SshFailed, e))?;

    let mut args = vec![
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "ConnectTimeout=8".to_string(),
        "-o".to_string(),
        "ForwardAgent=no".to_string(),
        "-o".to_string(),
        "ClearAllForwardings=yes".to_string(),
        "-o".to_string(),
        "PermitLocalCommand=no".to_string(),
        "-o".to_string(),
        "ServerAliveInterval=15".to_string(),
        "-o".to_string(),
        "ServerAliveCountMax=3".to_string(),
        "-o".to_string(),
        format!(
            "StrictHostKeyChecking={}",
            if strict_host_key { "yes" } else { "accept-new" }
        ),
    ];
    if require_pq_ssh {
        args.push("-o".to_string());
        args.push(format!("KexAlgorithms={PQ_SSH_KEX_ALGS}"));
    }
    args.push("--".to_string());
    args.push(target);

    let remote_script = if let Some(custom) = explicit_cert_path {
        let clean = is_safe_remote_cert_path(custom)
            .map_err(|msg| (SshFingerprintStatus::SshFailed, msg))?;
        explicit_remote_cert_lookup_script(&clean)
    } else {
        // Check standard Secure Desktop Stream and Sunshine public cert paths (never cakey.pem).
        default_remote_cert_lookup_script()
    };
    args.push(remote_script);

    let mut cmd = Command::new(crate::fleet::ssh_binary());
    cmd.args(&args)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    crate::fleet::configure_cmd_env(&mut cmd);

    let output = tokio::time::timeout(SSH_TIMEOUT, cmd.output())
        .await
        .map_err(|_| {
            (
                SshFingerprintStatus::SshFailed,
                "SSH command timed out".to_string(),
            )
        })?
        .map_err(|e| {
            (
                SshFingerprintStatus::SshFailed,
                format!("failed to spawn ssh: {e}"),
            )
        })?;

    if !output.status.success() {
        let code = output.status.code().unwrap_or(-1);
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if code == 42 {
            return Err((
                SshFingerprintStatus::CertNotFound,
                "Sunshine cacert.pem was not found on remote host".into(),
            ));
        }
        return Err((
            SshFingerprintStatus::SshFailed,
            if stderr.is_empty() {
                format!("ssh exited with code {code}")
            } else {
                stderr
            },
        ));
    }

    let mut reader = BufReader::new(output.stdout.as_slice());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            (
                SshFingerprintStatus::CertNotFound,
                format!("invalid PEM from host: {e}"),
            )
        })?;
    let first = certs.first().ok_or_else(|| {
        (
            SshFingerprintStatus::CertNotFound,
            "remote cacert.pem contained no certificates".to_string(),
        )
    })?;
    Ok(sha256_der_hex(first.as_ref()))
}

/// Runs a full cryptographic + firewall hygiene probe against a Sunshine host.
pub async fn probe_host(req: &HostProbeRequest) -> Result<HostProbeReport, String> {
    let host = validate_ip_or_host(&req.host).map_err(|e| e.to_string())?;
    let https_port = validate_port(req.https_port).map_err(|e| e.to_string())?;
    let http_port = validate_port(req.http_port).map_err(|e| e.to_string())?;
    let webui_port = validate_port(req.webui_port).map_err(|e| e.to_string())?;
    let rtsp_port = validate_port(req.rtsp_port).map_err(|e| e.to_string())?;

    let (resolved_ips, public_ip_warning) = match resolve_lan_ips(&host, https_port).await {
        Ok(ips) => (ips, false),
        Err(is_public) => (Vec::new(), is_public),
    };

    let mut findings = Vec::new();
    let mut notes = Vec::new();
    if public_ip_warning {
        findings.push(ProbeFinding {
            severity: "warning".into(),
            code: "public_ip_target".into(),
            message_ru: "Целевой адрес не относится к частным LAN/VPN подсетям — Secure Desktop Stream предназначен только для LAN/VPN.".into(),
            message_en: "Target IP is not in private LAN/VPN space; Secure Desktop Stream is designed for LAN/VPN only.".into(),
        });
    }

    let https_addrs = addrs_for_port(&resolved_ips, https_port);
    let http_addrs = addrs_for_port(&resolved_ips, http_port);
    let webui_addrs = addrs_for_port(&resolved_ips, webui_port);
    let rtsp_addrs = addrs_for_port(&resolved_ips, rtsp_port);

    let (https_port_open, port_47989_http_open, port_47990_webui_open, port_48010_rtsp_open) = tokio::join!(
        check_tcp_open_addrs(&https_addrs),
        check_tcp_open_addrs(&http_addrs),
        check_tcp_open_addrs(&webui_addrs),
        check_tcp_open_addrs(&rtsp_addrs),
    );

    if !https_port_open {
        let mut ssh_fingerprint_status = SshFingerprintStatus::Skipped;
        let mut ssh_cert_sha256_hex = None;
        let mut ssh_detail = None;
        if let Some(ref ssh) = req.ssh_target {
            if !ssh.trim().is_empty() {
                if public_ip_warning {
                    ssh_detail = Some("Skipped SSH certificate lookup for non-LAN target".into());
                } else {
                    match fetch_remote_cert_sha256_via_ssh(
                        ssh,
                        req.require_pq_ssh,
                        req.strict_ssh_host_key,
                        req.ssh_cert_path.as_deref(),
                    )
                    .await
                    {
                        Ok(digest) => {
                            ssh_fingerprint_status = SshFingerprintStatus::CertFetchedPortClosed;
                            ssh_cert_sha256_hex = Some(digest);
                            ssh_detail = Some(
                                "Certificate file exists over SSH, but HTTPS port is closed/stopped"
                                    .into(),
                            );
                        }
                        Err((status, msg)) => {
                            ssh_fingerprint_status = status;
                            ssh_detail = Some(msg);
                        }
                    }
                }
            }
        }
        findings.push(ProbeFinding {
            severity: "critical".into(),
            code: "https_unreachable".into(),
            message_ru: format!("Порт {https_port}/tcp недоступен — сервер Sunshine не установлен, остановлен или закрыт файрволом."),
            message_en: format!("Port {https_port}/tcp is unreachable — Sunshine is not installed, not running, or blocked by firewall."),
        });
        return Ok(HostProbeReport {
            host,
            public_ip_warning,
            https_port_open: false,
            pq_tls13_ok: false,
            mtls_client_auth_required: false,
            negotiated_kx_group: None,
            negotiated_cipher_suite: None,
            negotiated_tls_version: None,
            classical_kex_rejected: false,
            weak_cipher_rejected: false,
            tls12_rejected: false,
            port_47989_http_open,
            port_47990_webui_open,
            port_48010_rtsp_open,
            cert_sha256_hex: None,
            cert_sha384_hex: None,
            cert_sha256_fingerprint: None,
            ssh_fingerprint_status,
            ssh_cert_sha256_hex,
            ssh_detail,
            verdict: HostProbeVerdict::HostNotInstalledOrUnreachable,
            findings,
            notes,
        });
    }

    // 1. Positive PQ TLS 1.3 probe (X25519MLKEM768 only)
    let pq = run_tls_probe(
        &host,
        &https_addrs,
        pq_only_provider(),
        &[&rustls::version::TLS13],
        false,
    )
    .await;
    if let Some(ref e) = pq.error_note {
        notes.push(format!("PQ probe: {e}"));
    }

    let pq_tls13_ok = if pq.handshake_completed {
        let kx_ok = pq.negotiated_kx.as_deref().is_some_and(|k| {
            k.contains("X25519MLKEM768") || k.contains("MLKEM1024") || k.contains("MlKem")
        });
        let cipher_ok = pq
            .negotiated_cipher
            .as_deref()
            .is_some_and(|c| c.contains("TLS13_AES_256_GCM_SHA384"));
        let ver_ok = pq
            .negotiated_version
            .as_deref()
            .is_some_and(|v| v.contains("TLSv1_3"));
        kx_ok && cipher_ok && ver_ok && pq.server_sig_verified
    } else {
        // If server aborted strictly on mTLS client cert verification AFTER completing ServerHello(MLKEM)
        // and cryptographically verifying its own TLS 1.3 CertificateVerify signature:
        pq.server_sig_verified && pq.captured_der.is_some()
    };

    let mtls_client_auth_required =
        pq.client_cert_rejected_alert || (!pq.handshake_completed && pq.server_sig_verified);
    let negotiated_kx_group = pq.negotiated_kx.or_else(|| {
        if pq_tls13_ok {
            Some("MLKEM1024/X25519MLKEM768".to_string())
        } else {
            None
        }
    });
    let negotiated_cipher_suite = pq.negotiated_cipher.or_else(|| {
        if pq_tls13_ok {
            Some("TLS13_AES_256_GCM_SHA384".to_string())
        } else {
            None
        }
    });
    let negotiated_tls_version = pq.negotiated_version.or_else(|| {
        if pq_tls13_ok {
            Some("TLSv1_3".to_string())
        } else {
            None
        }
    });

    let cert_sha256_hex = pq.captured_der.as_deref().map(sha256_der_hex);
    let cert_sha384_hex = pq.captured_der.as_deref().map(sha384_der_hex);
    let cert_sha256_fingerprint = cert_sha256_hex.as_deref().map(format_sha256_colon);

    if pq_tls13_ok {
        findings.push(ProbeFinding {
            severity: "ok".into(),
            code: "pq_tls13_verified".into(),
            message_ru: "Подтверждён TLS 1.3 + постквантовый обмен ключами (MLKEM1024/X25519MLKEM768) и AES-256-GCM-SHA384.".into(),
            message_en: "Verified TLS 1.3 + post-quantum key exchange (MLKEM1024/X25519MLKEM768) with AES-256-GCM-SHA384.".into(),
        });
    } else {
        findings.push(ProbeFinding {
            severity: "critical".into(),
            code: "pq_tls13_failed".into(),
            message_ru: "Сервер не поддерживает TLS 1.3 с MLKEM1024/X25519MLKEM768 и AES-256-GCM-SHA384 (возможно, это обычный upstream Sunshine без патча).".into(),
            message_en: "Server did not negotiate TLS 1.3 with MLKEM1024/X25519MLKEM768 and AES-256-GCM-SHA384 (may be unhardened upstream Sunshine).".into(),
        });
    }

    // 2. Negative probe: classical KEX only (X25519 / P-256)
    let classical = run_tls_probe(
        &host,
        &https_addrs,
        classical_only_provider(),
        &[&rustls::version::TLS13],
        false,
    )
    .await;
    if let Some(ref e) = classical.error_note {
        notes.push(format!("Classical negative probe: {e}"));
    }
    let classical_kex_rejected = classical.tls_handshake_rejected
        && !classical.handshake_completed
        && !classical.server_sig_verified;
    if classical_kex_rejected {
        findings.push(ProbeFinding {
            severity: "ok".into(),
            code: "classical_kex_rejected".into(),
            message_ru: "Классический обмен ключами (X25519 / P-256) отвергнут сервером.".into(),
            message_en: "Classical key exchange (X25519 / P-256) was strictly rejected by server."
                .into(),
        });
    } else {
        findings.push(ProbeFinding {
            severity: "critical".into(),
            code: "classical_kex_accepted".into(),
            message_ru: "ОПАСНО: сервер принимает классические группы X25519/P-256 без постквантового обмена!".into(),
            message_en: "INSECURE: server accepted classical X25519/P-256 key exchange without PQ!".into(),
        });
    }

    // 3. Negative probe: TLS 1.2
    let tls12 = run_tls_probe(
        &host,
        &https_addrs,
        tls12_provider(),
        &[&rustls::version::TLS12],
        true,
    )
    .await;
    if let Some(ref e) = tls12.error_note {
        notes.push(format!("TLS 1.2 negative probe: {e}"));
    }
    let tls12_rejected =
        tls12.tls_handshake_rejected && !tls12.handshake_completed && !tls12.server_sig_verified;
    if tls12_rejected {
        findings.push(ProbeFinding {
            severity: "ok".into(),
            code: "tls12_rejected".into(),
            message_ru: "Устаревший TLS 1.2 отвергнут сервером.".into(),
            message_en: "Legacy TLS 1.2 was rejected by server.".into(),
        });
    } else {
        findings.push(ProbeFinding {
            severity: "critical".into(),
            code: "tls12_accepted".into(),
            message_ru: "ОПАСНО: сервер принимает TLS 1.2!".into(),
            message_en: "INSECURE: server accepted legacy TLS 1.2!".into(),
        });
    }

    // 3b. Negative probe: weak TLS 1.3 ciphers (AES-128-GCM / ChaCha20-Poly1305)
    let weak = run_tls_probe(
        &host,
        &https_addrs,
        weak_cipher_pq_provider(),
        &[&rustls::version::TLS13],
        false,
    )
    .await;
    if let Some(ref e) = weak.error_note {
        notes.push(format!("Weak-cipher negative probe: {e}"));
    }
    let weak_cipher_rejected = !weak.handshake_completed && !weak.server_sig_verified;
    if weak_cipher_rejected {
        findings.push(ProbeFinding {
            severity: "ok".into(),
            code: "weak_tls13_cipher_rejected".into(),
            message_ru: "Слабые шифронаборы TLS 1.3 (AES-128-GCM / ChaCha20) отвергнуты сервером; разрешён только AES-256-GCM-SHA384.".into(),
            message_en: "Weak TLS 1.3 cipher suites (AES-128-GCM / ChaCha20) were rejected by server; only AES-256-GCM-SHA384 is accepted.".into(),
        });
    } else {
        findings.push(ProbeFinding {
            severity: "critical".into(),
            code: "weak_tls13_cipher_accepted".into(),
            message_ru: "ОПАСНО: сервер принимает шифронаборы ниже CNSA 2.0 (AES-128-GCM / ChaCha20)!".into(),
            message_en: "INSECURE: server accepted non-CNSA 2.0 TLS 1.3 cipher suites (AES-128-GCM / ChaCha20)!".into(),
        });
    }

    // 4. Web UI & HTTP port exposure checks
    if port_47990_webui_open {
        findings.push(ProbeFinding {
            severity: "critical".into(),
            code: "webui_exposed".into(),
            message_ru: format!("КРИТИЧНО: порт веб-админки {webui_port}/tcp доступен по сети! Он должен слушать/пробрасываться только через SSH-туннель 127.0.0.1:{webui_port}."),
            message_en: format!("CRITICAL: Admin Web UI port {webui_port}/tcp is reachable over the network! Bind loopback only and close firewall."),
        });
    } else {
        findings.push(ProbeFinding {
            severity: "ok".into(),
            code: "webui_closed".into(),
            message_ru: format!("Порт веб-админки {webui_port}/tcp закрыт снаружи."),
            message_en: format!("Admin Web UI port {webui_port}/tcp is closed externally."),
        });
    }

    if port_47989_http_open {
        findings.push(ProbeFinding {
            severity: "warning".into(),
            code: "http_47989_open".into(),
            message_ru: format!("Открыт HTTP-порт {http_port}/tcp. Оставьте его открытым только на время первичного пейринга, затем закройте в файрволе."),
            message_en: format!("Plain HTTP port {http_port}/tcp is open. Close it in the firewall after initial pairing."),
        });
    }

    // 5. Out-of-band PQ SSH fingerprint comparison
    let mut ssh_fingerprint_status = SshFingerprintStatus::Skipped;
    let mut ssh_cert_sha256_hex = None;
    let mut ssh_detail = None;
    if let Some(ref ssh) = req.ssh_target {
        if !ssh.trim().is_empty() && !public_ip_warning {
            match fetch_remote_cert_sha256_via_ssh(
                ssh,
                req.require_pq_ssh,
                req.strict_ssh_host_key,
                req.ssh_cert_path.as_deref(),
            )
            .await
            {
                Ok(remote_hex) => {
                    ssh_cert_sha256_hex = Some(remote_hex.clone());
                    if let Some(ref live_hex) = cert_sha256_hex {
                        if constant_time_hex_eq(live_hex, &remote_hex) {
                            ssh_fingerprint_status = SshFingerprintStatus::Matched;
                            findings.push(ProbeFinding {
                                severity: "ok".into(),
                                code: "ssh_cert_match".into(),
                                message_ru: "Отпечаток сертификата по PQ TLS совпал с сертификатом, прочитанным по SSH (MITM исключён).".into(),
                                message_en: "Live TLS certificate SHA-256 matches the certificate fetched over SSH.".into(),
                            });
                        } else {
                            ssh_fingerprint_status = SshFingerprintStatus::Mismatch;
                            findings.push(ProbeFinding {
                                severity: "critical".into(),
                                code: "ssh_cert_mismatch".into(),
                                message_ru: "КРИТИЧНО: отпечаток сертификата по сети НЕ совпадает с сертификатом хоста по SSH! Возможен MITM или неверный хост.".into(),
                                message_en: "CRITICAL: TLS certificate fingerprint does NOT match SSH certificate on host! Possible MITM.".into(),
                            });
                        }
                    } else {
                        ssh_fingerprint_status = SshFingerprintStatus::Skipped;
                        ssh_detail = Some(
                            "SSH cert read, but no live TLS leaf certificate captured to compare"
                                .into(),
                        );
                    }
                }
                Err((status, msg)) => {
                    ssh_fingerprint_status = status;
                    ssh_detail = Some(msg.clone());
                    findings.push(ProbeFinding {
                        severity: "warning".into(),
                        code: "ssh_fingerprint_unavailable".into(),
                        message_ru: format!("Не удалось проверить сертификат по SSH: {msg}"),
                        message_en: format!("Could not verify certificate over SSH: {msg}"),
                    });
                }
            }
        }
    }

    let verdict = if !pq_tls13_ok
        || !classical_kex_rejected
        || !weak_cipher_rejected
        || !tls12_rejected
        || port_47990_webui_open
        || ssh_fingerprint_status == SshFingerprintStatus::Mismatch
    {
        HostProbeVerdict::InsecureConfiguration
    } else if port_47989_http_open {
        HostProbeVerdict::ReadyNeedsPairingLockdown
    } else {
        HostProbeVerdict::ReadyHardened
    };

    Ok(HostProbeReport {
        host,
        public_ip_warning,
        https_port_open,
        pq_tls13_ok,
        mtls_client_auth_required,
        negotiated_kx_group,
        negotiated_cipher_suite,
        negotiated_tls_version,
        classical_kex_rejected,
        weak_cipher_rejected,
        tls12_rejected,
        port_47989_http_open,
        port_47990_webui_open,
        port_48010_rtsp_open,
        cert_sha256_hex,
        cert_sha384_hex,
        cert_sha256_fingerprint,
        ssh_fingerprint_status,
        ssh_cert_sha256_hex,
        ssh_detail,
        verdict,
        findings,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn explicit_cert_path_rejects_keys_and_non_abs() {
        assert!(is_safe_remote_cert_path("/etc/sunshine/cacert.pem").is_ok());
        assert!(is_safe_remote_cert_path("~/certs/cacert.pem").is_ok());
        assert!(is_safe_remote_cert_path("relative/cacert.pem").is_err());
        assert!(is_safe_remote_cert_path("~//etc/cacert.pem").is_err());
        assert!(is_safe_remote_cert_path("~/../cakey.pem").is_err());
        assert!(is_safe_remote_cert_path("/etc/sunshine/cakey.pem").is_err());
        assert!(is_safe_remote_cert_path("/etc/sunshine/server-key.pem").is_err());
        assert!(is_safe_remote_cert_path("/etc/sunshine/cert.txt").is_err());
        assert!(explicit_remote_cert_lookup_script("/etc/sunshine/cacert.pem").contains("cat --"));
        let home_script = explicit_remote_cert_lookup_script("~/certs/cacert.pem");
        assert!(
            home_script.contains("\"$HOME\"/\"$1\"")
                && home_script.contains("'certs/cacert.pem'")
                && home_script.contains("cat --")
        );
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let cert_dir = home.join("certs");
        std::fs::create_dir_all(&cert_dir).unwrap();
        std::fs::write(cert_dir.join("cacert.pem"), "EXPLICIT-HOME-CERT").unwrap();
        for shell in ["/bin/sh", "/bin/bash", "/bin/zsh"] {
            if !std::path::Path::new(shell).exists() {
                continue;
            }
            let out = std::process::Command::new(shell)
                .args(["-c", &home_script])
                .env("HOME", home)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{shell} explicit ~/ cert failed ({:?}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(String::from_utf8_lossy(&out.stdout), "EXPLICIT-HOME-CERT");
        }
        let missing_script = explicit_remote_cert_lookup_script("~/certs/missing.pem");
        let missing_out = std::process::Command::new("/bin/sh")
            .args(["-c", &missing_script])
            .env("HOME", home)
            .output()
            .unwrap();
        assert_eq!(missing_out.status.code(), Some(42));
        assert!(default_remote_cert_lookup_script().contains("cat -- \"$f\""));
        assert!(default_remote_cert_lookup_script().contains("cat -- \"$c\""));
        assert!(default_remote_cert_lookup_script().contains("*key*.pem"));
        assert!(default_remote_cert_lookup_script().contains("^[[:space:]]*cert[[:space:]]*="));
    }

    #[test]
    fn default_remote_cert_lookup_script_checks_basename_for_key_and_matches_strict_cert_key() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let conf_dir = home.join(".config/sds-host-sunshine");
        let key_dir = home.join("turkey-certs");
        std::fs::create_dir_all(&conf_dir).unwrap();
        std::fs::create_dir_all(&key_dir).unwrap();
        let good_pem = key_dir.join("cacert.pem");
        let priv_key_pem = key_dir.join("cakey.pem");
        std::fs::write(&good_pem, "GOOD-CERT").unwrap();
        std::fs::write(&priv_key_pem, "SECRET-KEY").unwrap();

        // Private key path and non-cert key must be ignored; directory containing "key" must work.
        std::fs::write(
            conf_dir.join("sunshine.conf"),
            format!(
                "cert_other = {}\n# cert = {}\ncert = {}\n",
                priv_key_pem.display(),
                priv_key_pem.display(),
                good_pem.display()
            ),
        )
        .unwrap();

        let script = default_remote_cert_lookup_script();
        for shell in ["/bin/sh", "/bin/bash", "/bin/zsh"] {
            if !std::path::Path::new(shell).exists() {
                continue;
            }
            let syn_out = std::process::Command::new(shell)
                .args(["-n", "-c", &script])
                .output()
                .unwrap();
            assert!(
                syn_out.status.success(),
                "{shell} -n failed: {}",
                String::from_utf8_lossy(&syn_out.stderr)
            );
            let out = std::process::Command::new(shell)
                .args(["-c", &script])
                .env("HOME", home)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{shell} failed ({:?}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(String::from_utf8_lossy(&out.stdout), "GOOD-CERT");
        }

        // Verify fallback to ~/.config/sunshine/sunshine.conf succeeds even when no *-sunshine dirs exist.
        let fallback_home = tempfile::tempdir().unwrap();
        let plain_conf_dir = fallback_home.path().join(".config/sunshine");
        let plain_cert_dir = fallback_home.path().join("certs");
        std::fs::create_dir_all(&plain_conf_dir).unwrap();
        std::fs::create_dir_all(&plain_cert_dir).unwrap();
        let plain_pem = plain_cert_dir.join("server.pem");
        std::fs::write(&plain_pem, "PLAIN-CERT").unwrap();
        std::fs::write(
            plain_conf_dir.join("sunshine.conf"),
            format!("cert = {}\n", plain_pem.display()),
        )
        .unwrap();
        for shell in ["/bin/sh", "/bin/bash", "/bin/zsh"] {
            if !std::path::Path::new(shell).exists() {
                continue;
            }
            let out = std::process::Command::new(shell)
                .args(["-c", &script])
                .env("HOME", fallback_home.path())
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{shell} fallback failed ({:?}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(String::from_utf8_lossy(&out.stdout), "PLAIN-CERT");
        }
    }

    #[tokio::test]
    async fn tls_timeout_is_not_counted_as_tls_rejection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_task = tokio::spawn(async move {
            let mut conns = Vec::new();
            // Accept up to 5 TCP connections (raw probe + port check + pq + classical + tls12) and hold open silently.
            for _ in 0..5 {
                if let Ok((sock, _)) = listener.accept().await {
                    conns.push(sock);
                }
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let addrs = vec![SocketAddr::new(
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port,
        )];
        let outcome = run_tls_probe(
            "127.0.0.1",
            &addrs,
            classical_only_provider(),
            &[&rustls::version::TLS13],
            false,
        )
        .await;
        assert!(!outcome.handshake_completed);
        assert!(!outcome.tls_handshake_rejected);
        assert!(outcome
            .error_note
            .as_deref()
            .is_some_and(|n| n.contains("timed out")));

        let req = HostProbeRequest {
            host: "127.0.0.1".into(),
            https_port: port,
            http_port: 1,
            webui_port: 1,
            rtsp_port: 1,
            ssh_target: None,
            require_pq_ssh: true,
            strict_ssh_host_key: false,
            ssh_cert_path: None,
        };
        let rep = probe_host(&req).await.unwrap();
        assert!(rep.https_port_open);
        assert!(!rep.pq_tls13_ok);
        assert!(!rep.classical_kex_rejected);
        assert!(!rep.tls12_rejected);
        assert_eq!(rep.verdict, HostProbeVerdict::InsecureConfiguration);

        server_task.abort();
    }

    #[tokio::test]
    async fn public_ip_target_skips_ssh_lookup() {
        let req = HostProbeRequest {
            host: "8.8.8.8".into(),
            https_port: 47984,
            http_port: 47989,
            webui_port: 47990,
            rtsp_port: 48010,
            ssh_target: Some("user@8.8.8.8".into()),
            require_pq_ssh: true,
            strict_ssh_host_key: false,
            ssh_cert_path: None,
        };
        let rep = probe_host(&req).await.unwrap();
        assert!(rep.public_ip_warning);
        assert!(!rep.https_port_open);
        assert_eq!(rep.ssh_fingerprint_status, SshFingerprintStatus::Skipped);
        assert!(rep
            .ssh_detail
            .as_deref()
            .is_some_and(|d| d.contains("non-LAN")));
    }
}
