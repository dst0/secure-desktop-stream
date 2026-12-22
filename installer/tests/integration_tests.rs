use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers};
use flate2::write::GzEncoder;
use flate2::Compression;
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error as TlsError, ServerConfig, SignatureScheme,
};
use sds_installer::archive::{
    compute_file_sha256, detect_archive_kind, extract_tar_gz_safe, extract_zip_safe,
    parse_binary_header_bytes, parse_linux_text_manifest, parse_release_manifest_json,
    verify_archive_file, ArchiveKind, BinaryFormat, ExtractionLimits,
};
use sds_installer::cli::{run_cli_status, Cli, Commands, DesktopPrivilegesArg};
use sds_installer::config_gen::{
    generate_firewall_commands, generate_firewall_commands_with_tailnet, generate_host_bundle,
    DesktopPrivilegeMode, EncoderKind, FirewallBackend, HostConfigParams, HostProfileKind,
};
use sds_installer::deps::{check_dependencies, DependencyCheckRequest, DependencyRole};
use sds_installer::elevation::{
    render_remote_ssh_terminal_launcher, render_root_apply_script, strip_sudo_prefixes,
    zeroize_string, SudoSecret,
};
use sds_installer::host_deps::{
    parse_distro_family, parse_dpkg_query_missing, parse_remote_deps_probe,
    render_package_install_commands, required_host_packages, LinuxDistroFamily,
};
use sds_installer::installer_ops::{
    decode_chunked_bytes, decode_http_chunked, deploy_host_ssh, extract_any_client_archive,
    install_host_local, remove_stale_nnp_dropin, ActionResult, ClientSource,
    LocalHostInstallRequest, ProgressEmitter, SshDeployRequest,
};
use sds_installer::native_gui::{GuiApp, GuiMsg};
use sds_installer::platform::{collect_preflight, parse_systemd_user_reachable};
use sds_installer::probe::{probe_host, sha256_der_hex, HostProbeRequest, HostProbeVerdict};
use sds_installer::tui::{handle_tui_key_for_test, render_tui_frame, TuiApp};
use sds_installer::ui_state::{
    cycle_desktop_privileges, cycle_encoder, cycle_firewall, cycle_profile,
    desktop_privileges_label, select_ui_launch_mode, tr, ClientFormState, ClientSourceKind,
    HostFormState, PendingConfirmation, PendingSudoAction, ProbePairFormState, SudoPromptState,
    UiLang, UiLaunchMode, UiTab,
};
use sds_installer::uninstall::{
    is_safe_sds_removal_path, load_manifest, record_client_install, record_host_install,
    run_uninstall_for_home, HostManifestEntry, UninstallComponent, UninstallRequest,
};
use sds_installer::validation::{validate_https_url, validate_lan_controller_ip};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener as StdTcpListener};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

#[derive(Debug, Clone, Copy)]
enum MockTlsMode {
    PqOnlyAcceptAnyCert,
    PqOnlyRejectClientCert,
    WeakCipherPq,
    ClassicalOnly,
    Tls12Only,
}

#[derive(Debug)]
struct MockClientVerifier {
    algs: WebPkiSupportedAlgorithms,
    reject_cert: bool,
}

impl ClientCertVerifier for MockClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        true
    }
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        if self.reject_cert {
            Err(TlsError::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        } else {
            Ok(ClientCertVerified::assertion())
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algs)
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

async fn spawn_mock_tls_server(mode: MockTlsMode) -> (u16, String, tokio::task::JoinHandle<()>) {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let cert_sha = sha256_der_hex(cert_der.as_ref());
    let key_der = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    let (versions, reject_client): (&[&rustls::SupportedProtocolVersion], bool) = match mode {
        MockTlsMode::PqOnlyAcceptAnyCert => {
            provider.kx_groups = vec![
                rustls::crypto::aws_lc_rs::kx_group::MLKEM1024,
                rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            ];
            provider.cipher_suites =
                vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
            (&[&rustls::version::TLS13], false)
        }
        MockTlsMode::PqOnlyRejectClientCert => {
            provider.kx_groups = vec![
                rustls::crypto::aws_lc_rs::kx_group::MLKEM1024,
                rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            ];
            provider.cipher_suites =
                vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
            (&[&rustls::version::TLS13], true)
        }
        MockTlsMode::WeakCipherPq => {
            provider.kx_groups = vec![
                rustls::crypto::aws_lc_rs::kx_group::MLKEM1024,
                rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            ];
            provider.cipher_suites = vec![
                rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
                rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            ];
            (&[&rustls::version::TLS13], false)
        }
        MockTlsMode::ClassicalOnly => {
            provider.kx_groups = vec![
                rustls::crypto::aws_lc_rs::kx_group::X25519,
                rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
            ];
            provider.cipher_suites = vec![
                rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
                rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            ];
            (&[&rustls::version::TLS13], false)
        }
        MockTlsMode::Tls12Only => {
            provider.kx_groups = vec![
                rustls::crypto::aws_lc_rs::kx_group::X25519,
                rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
            ];
            provider.cipher_suites = vec![
                rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            ];
            (&[&rustls::version::TLS12], false)
        }
    };

    let provider = Arc::new(provider);
    let verifier = Arc::new(MockClientVerifier {
        algs: provider.signature_verification_algorithms,
        reject_cert: reject_client,
    });
    let cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![cert_der], key_der)
            .unwrap(),
    );

    let acceptor = TlsAcceptor::from(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let _ = acc.accept(sock).await;
            });
        }
    });
    (port, cert_sha, handle)
}

fn alloc_closed_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    // Pick outside macOS/Linux default ephemeral ranges (32768..65535) so concurrent `127.0.0.1:0`
    // mock listeners never race and bind the same port mid-probe.
    static NEXT_PORT: AtomicU16 = AtomicU16::new(24100);
    for _ in 0..500 {
        let candidate = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
        if candidate < 31000 {
            let bound = StdTcpListener::bind(("127.0.0.1", candidate));
            if bound.is_ok() {
                drop(bound);
                let addr = std::net::SocketAddr::from(([127, 0, 0, 1], candidate));
                if std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(50))
                    .is_err()
                {
                    return candidate;
                }
            }
        }
    }
    let l = StdTcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

#[tokio::test]
async fn probe_accepts_hardened_pq_server_and_rejects_downgrades() {
    let (pq_port, expected_sha, h1) = spawn_mock_tls_server(MockTlsMode::PqOnlyAcceptAnyCert).await;
    let c1 = alloc_closed_port();
    let c2 = alloc_closed_port();
    let c3 = alloc_closed_port();

    let rep = probe_host(&HostProbeRequest {
        host: "127.0.0.1".into(),
        https_port: pq_port,
        http_port: c1,
        webui_port: c2,
        rtsp_port: c3,
        ssh_target: None,
        require_pq_ssh: false,
        strict_ssh_host_key: false,
        ssh_cert_path: None,
    })
    .await
    .unwrap();

    assert!(rep.https_port_open);
    assert!(rep.pq_tls13_ok);
    assert!(rep.classical_kex_rejected);
    assert!(rep.weak_cipher_rejected);
    assert!(rep.tls12_rejected);
    assert!(!rep.port_47989_http_open);
    assert!(!rep.port_47990_webui_open);
    assert_eq!(rep.cert_sha256_hex.as_deref(), Some(expected_sha.as_str()));
    assert!(rep.cert_sha384_hex.as_ref().is_some_and(|h| h.len() == 96));
    assert_eq!(rep.verdict, HostProbeVerdict::ReadyHardened);
    h1.abort();

    // Verify strict mTLS rejection after PQ ServerHello still extracts verified cert fingerprint.
    let (pq_strict_port, strict_sha, h2) =
        spawn_mock_tls_server(MockTlsMode::PqOnlyRejectClientCert).await;
    let rep_strict = probe_host(&HostProbeRequest {
        host: "127.0.0.1".into(),
        https_port: pq_strict_port,
        http_port: alloc_closed_port(),
        webui_port: alloc_closed_port(),
        rtsp_port: alloc_closed_port(),
        ssh_target: None,
        require_pq_ssh: false,
        strict_ssh_host_key: false,
        ssh_cert_path: None,
    })
    .await
    .unwrap();
    assert!(rep_strict.pq_tls13_ok);
    assert!(rep_strict.mtls_client_auth_required);
    assert_eq!(
        rep_strict.cert_sha256_hex.as_deref(),
        Some(strict_sha.as_str())
    );
    assert_eq!(rep_strict.verdict, HostProbeVerdict::ReadyHardened);
    h2.abort();
}

#[tokio::test]
async fn probe_detects_insecure_classical_tls12_and_exposed_ports() {
    let (classical_port, _, h1) = spawn_mock_tls_server(MockTlsMode::ClassicalOnly).await;
    let rep_classical = probe_host(&HostProbeRequest {
        host: "127.0.0.1".into(),
        https_port: classical_port,
        http_port: alloc_closed_port(),
        webui_port: alloc_closed_port(),
        rtsp_port: alloc_closed_port(),
        ssh_target: None,
        require_pq_ssh: false,
        strict_ssh_host_key: false,
        ssh_cert_path: None,
    })
    .await
    .unwrap();
    assert!(!rep_classical.pq_tls13_ok);
    assert!(!rep_classical.classical_kex_rejected);
    assert_eq!(
        rep_classical.verdict,
        HostProbeVerdict::InsecureConfiguration
    );
    h1.abort();

    let (tls12_port, _, h2) = spawn_mock_tls_server(MockTlsMode::Tls12Only).await;
    let rep_tls12 = probe_host(&HostProbeRequest {
        host: "127.0.0.1".into(),
        https_port: tls12_port,
        http_port: alloc_closed_port(),
        webui_port: alloc_closed_port(),
        rtsp_port: alloc_closed_port(),
        ssh_target: None,
        require_pq_ssh: false,
        strict_ssh_host_key: false,
        ssh_cert_path: None,
    })
    .await
    .unwrap();
    assert!(!rep_tls12.tls12_rejected);
    assert_eq!(rep_tls12.verdict, HostProbeVerdict::InsecureConfiguration);
    h2.abort();

    // Open Web UI port 47990 must trigger InsecureConfiguration even on PQ TLS 1.3
    let (pq_port, _, h3) = spawn_mock_tls_server(MockTlsMode::PqOnlyAcceptAnyCert).await;
    let open_webui = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let webui_port = open_webui.local_addr().unwrap().port();
    let rep_webui = probe_host(&HostProbeRequest {
        host: "127.0.0.1".into(),
        https_port: pq_port,
        http_port: alloc_closed_port(),
        webui_port,
        rtsp_port: alloc_closed_port(),
        ssh_target: None,
        require_pq_ssh: false,
        strict_ssh_host_key: false,
        ssh_cert_path: None,
    })
    .await
    .unwrap();
    assert!(rep_webui.port_47990_webui_open);
    assert_eq!(rep_webui.verdict, HostProbeVerdict::InsecureConfiguration);
    drop(open_webui);

    // Open 47989 with closed 47990 yields ReadyNeedsPairingLockdown
    let open_http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = open_http.local_addr().unwrap().port();
    let rep_pair = probe_host(&HostProbeRequest {
        host: "127.0.0.1".into(),
        https_port: pq_port,
        http_port,
        webui_port: alloc_closed_port(),
        rtsp_port: alloc_closed_port(),
        ssh_target: None,
        require_pq_ssh: false,
        strict_ssh_host_key: false,
        ssh_cert_path: None,
    })
    .await
    .unwrap();
    assert!(rep_pair.port_47989_http_open);
    assert_eq!(
        rep_pair.verdict,
        HostProbeVerdict::ReadyNeedsPairingLockdown
    );
    h3.abort();
}

#[test]
fn archive_security_rejects_traversal_case_collision_symlinks_and_zip_bombs() {
    let dir = tempdir().unwrap();

    // 1. Valid ZIP & SHA-256 verification
    let valid_zip = dir.path().join("valid.zip");
    {
        let f = std::fs::File::create(&valid_zip).unwrap();
        let mut zw = ZipWriter::new(f);
        zw.start_file("bin/hello.txt", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"secure-desktop-stream").unwrap();
        zw.finish().unwrap();
    }
    let digest = compute_file_sha256(&valid_zip).unwrap();
    verify_archive_file(&valid_zip, &digest, 1024 * 1024).unwrap();
    let out1 = dir.path().join("out1");
    let extracted = extract_zip_safe(&valid_zip, &out1, ExtractionLimits::default()).unwrap();
    assert_eq!(extracted.len(), 1);
    assert!(verify_archive_file(&valid_zip, &"0".repeat(64), 1024 * 1024).is_err());

    // 2. Traversal
    let trav_zip = dir.path().join("trav.zip");
    {
        let f = std::fs::File::create(&trav_zip).unwrap();
        let mut zw = ZipWriter::new(f);
        zw.start_file("../escape.txt", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"bad").unwrap();
        zw.finish().unwrap();
    }
    assert!(extract_zip_safe(
        &trav_zip,
        &dir.path().join("o2"),
        ExtractionLimits::default()
    )
    .is_err());

    // 3. Case collision
    let case_zip = dir.path().join("case.zip");
    {
        let f = std::fs::File::create(&case_zip).unwrap();
        let mut zw = ZipWriter::new(f);
        zw.start_file("App/File.txt", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"a").unwrap();
        zw.start_file("app/file.txt", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"b").unwrap();
        zw.finish().unwrap();
    }
    assert!(extract_zip_safe(
        &case_zip,
        &dir.path().join("o3"),
        ExtractionLimits::default()
    )
    .is_err());

    // 4. Symlink member rejected when disallowed
    let sym_zip = dir.path().join("sym.zip");
    {
        let f = std::fs::File::create(&sym_zip).unwrap();
        let mut zw = ZipWriter::new(f);
        zw.add_symlink("evil_link", "/etc/passwd", SimpleFileOptions::default())
            .unwrap();
        zw.finish().unwrap();
    }
    assert!(extract_zip_safe(
        &sym_zip,
        &dir.path().join("o4"),
        ExtractionLimits::default()
    )
    .is_err());

    // 5. Zip bomb uncompressed limit
    let bomb_zip = dir.path().join("bomb.zip");
    {
        let f = std::fs::File::create(&bomb_zip).unwrap();
        let mut zw = ZipWriter::new(f);
        zw.start_file("big.bin", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(&[b'A'; 4096]).unwrap();
        zw.finish().unwrap();
    }
    let tight = ExtractionLimits {
        max_total_bytes: 512,
        max_single_file_bytes: 512,
        ..ExtractionLimits::default()
    };
    assert!(extract_zip_safe(&bomb_zip, &dir.path().join("o5"), tight).is_err());

    // 6. tar.gz extraction & traversal guard
    let tgz = dir.path().join("ok.tar.gz");
    {
        let f = std::fs::File::create(&tgz).unwrap();
        let enc = GzEncoder::new(f, Compression::default());
        let mut tb = tar::Builder::new(enc);
        let data = b"hello-tar";
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tb.append_data(&mut hdr, Path::new("dir/file.txt"), &data[..])
            .unwrap();
        tb.finish().unwrap();
    }
    let tgz_out = dir.path().join("o6");
    let t_files = extract_tar_gz_safe(&tgz, &tgz_out, ExtractionLimits::default()).unwrap();
    assert_eq!(t_files.len(), 1);

    // 7. Magic-byte archive detection regardless of file extension (.archive)
    let zip_alias = dir.path().join("client-release.archive");
    std::fs::copy(&valid_zip, &zip_alias).unwrap();
    assert_eq!(detect_archive_kind(&zip_alias).unwrap(), ArchiveKind::Zip);

    let tgz_alias = dir.path().join("host-release.archive");
    std::fs::copy(&tgz, &tgz_alias).unwrap();
    assert_eq!(detect_archive_kind(&tgz_alias).unwrap(), ArchiveKind::TarGz);
}

#[test]
fn binary_headers_and_manifests_validate_strictly() {
    let mut elf = [0u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[18..20].copy_from_slice(&0x003eu16.to_le_bytes());
    let elf_info = parse_binary_header_bytes(&elf).unwrap();
    assert_eq!(elf_info.format, BinaryFormat::Elf);
    assert_eq!(elf_info.arch, "x86_64");

    let mut pe = [0u8; 128];
    pe[0..2].copy_from_slice(b"MZ");
    pe[60..64].copy_from_slice(&64u32.to_le_bytes());
    pe[64..68].copy_from_slice(b"PE\0\0");
    pe[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
    let pe_info = parse_binary_header_bytes(&pe).unwrap();
    assert_eq!(pe_info.format, BinaryFormat::Pe);
    assert_eq!(pe_info.arch, "x86_64");

    let mut macho = [0u8; 32];
    macho[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    macho[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    let macho_info = parse_binary_header_bytes(&macho).unwrap();
    assert_eq!(macho_info.format, BinaryFormat::MachO);
    assert_eq!(macho_info.arch, "arm64");

    assert!(parse_binary_header_bytes(b"not-a-binary").is_err());

    let txt = format!(
        "format=1\nversion=0.1.0\nrevision={}\nfile=sds-installer-0.1.0-linux-x86_64.zip\nsha256={}\nbytes=1024\n",
        "a".repeat(40),
        "b".repeat(64)
    );
    assert!(parse_linux_text_manifest(txt.as_bytes()).is_ok());

    let json = format!(
        r#"{{"format":1,"version":"0.1.0","revision":"{}","builds":{{"arm64":{{"file":"sds-installer-0.1.0-macos-arm64.zip","sha256":"{}","bytes":1024}}}}}}"#,
        "c".repeat(40),
        "d".repeat(64)
    );
    assert!(parse_release_manifest_json(json.as_bytes()).is_ok());
}

#[test]
fn config_generator_enforces_hardening_and_systemd_privileges_split() {
    for profile in [
        HostProfileKind::LinuxVirtualWayland,
        HostProfileKind::LinuxVirtualX11,
        HostProfileKind::LinuxPhysicalX11,
        HostProfileKind::LinuxPhysicalGnome,
        HostProfileKind::WindowsHost,
    ] {
        let bundle = generate_host_bundle(&HostConfigParams {
            tailnet_client_ips: Vec::new(),
            instance_name: "sds-host".into(),
            controller_ip: "192.168.10.20".into(),
            profile,
            display: ":97".into(),
            resolution: "1920x1080".into(),
            encoder: EncoderKind::Auto,
            render_device: None,
            enable_clipboard: true,
            enable_file_transfer: true,
            enable_native_file_clipboard: true,
            enable_mic: true,
            enable_dual_display: profile.default_dual_display(),
            desktop_privileges: DesktopPrivilegeMode::AllowSudo,
            firewall_backend: FirewallBackend::Auto,
            require_cnsa2: true,
            install_dir: None,
        })
        .unwrap();

        let conf = &bundle.files["sunshine.conf"].content;
        assert!(conf.contains("origin_web_ui_allowed = pc"));
        assert!(conf.contains("lan_encryption_mode = 2"));
        assert!(conf.contains("wan_encryption_mode = 2"));
        assert!(conf.contains("require_cnsa2 = enabled"));
        assert!(conf.contains("upnp = disabled"));
        assert!(conf.contains("mdns_advertise = disabled"));
        assert!(conf.contains("sds_default_permissions ="));

        if profile == HostProfileKind::LinuxVirtualX11 {
            let disp_unit = &bundle.files["systemd/sds-host-display.service"].content;
            assert!(
                !disp_unit.contains("NoNewPrivileges"),
                "allow-sudo mode must NOT set NoNewPrivileges on display unit"
            );
            let sun_unit = &bundle.files["systemd/sds-host-sunshine.service"].content;
            assert!(sun_unit.contains("NoNewPrivileges=true"));
            let audio_unit = &bundle.files["systemd/sds-host-audio.service"].content;
            assert!(audio_unit.contains("NoNewPrivileges=true"));
            let panel = &bundle.files["lxqt/panel.conf"].content;
            assert!(panel.contains("[fancymenu]"));
            assert!(panel.contains("[worldclock]"));
            let start_disp = &bundle.files["start-display.sh"].content;
            assert!(start_disp.contains("mapped_window"));
            assert!(start_disp.contains("tr -d '[:space:]'"));
        }
        if profile == HostProfileKind::LinuxPhysicalX11 {
            let sess = &bundle.files["sds-host-session.sh"].content;
            assert!(sess.contains("if [[ -n \"$output\" ]]; then"));
        }
        if profile == HostProfileKind::LinuxPhysicalGnome {
            assert!(conf.contains("capture = portal-virtual"));
            assert!(!conf.contains("audio_sink ="));
            let sun_unit = &bundle.files["systemd/sds-host-sunshine.service"].content;
            assert!(sun_unit.contains("Environment=XDG_CURRENT_DESKTOP=GNOME"));
            assert!(sun_unit.contains("NoNewPrivileges=true"));
            assert!(sun_unit.contains("UMask=0077"));
            assert!(!sun_unit.contains("SUNSHINE_PRIVATE_"));
            let udev = &bundle.files["60-sds-uinput.rules"].content;
            assert_eq!(
                udev,
                "SUBSYSTEM==\"misc\", KERNEL==\"uinput\", MODE=\"0660\", TAG+=\"uaccess\"\n"
            );
            assert!(bundle
                .commands_preview
                .iter()
                .any(|c| c.contains("udevadm trigger /dev/uinput")));
            assert!(bundle
                .commands_preview
                .iter()
                .any(|c| c.contains("systemctl --user enable --now sds-host-sunshine.service")));
        }
        if profile == HostProfileKind::LinuxVirtualWayland {
            let wl_unit = &bundle.files["systemd/sds-host-wayland.service"].content;
            assert!(!wl_unit.contains("NoNewPrivileges"));
            assert!(bundle
                .files
                .contains_key("systemd/sds-host-display.service"));
            assert!(!conf.contains("capture ="));
            assert!(
                bundle.files["systemd/drop-ins/36-dual-display-default.conf"]
                    .content
                    .contains("SUNSHINE_DEFAULT_DISPLAY_BACKEND=wayland")
            );
        }
    }

    // Restricted virtual desktop mode sets NoNewPrivileges=true on display unit as well.
    let restricted_bundle = generate_host_bundle(&HostConfigParams {
        tailnet_client_ips: Vec::new(),
        instance_name: "sds-host".into(),
        controller_ip: "192.168.10.20".into(),
        profile: HostProfileKind::LinuxVirtualX11,
        display: ":97".into(),
        resolution: "1920x1080".into(),
        encoder: EncoderKind::Auto,
        render_device: None,
        enable_clipboard: true,
        enable_file_transfer: true,
        enable_native_file_clipboard: true,
        enable_mic: true,
        enable_dual_display: false,
        desktop_privileges: DesktopPrivilegeMode::NoNewPrivileges,
        firewall_backend: FirewallBackend::Auto,
        require_cnsa2: true,
        install_dir: None,
    })
    .unwrap();
    let restricted_disp = &restricted_bundle.files["systemd/sds-host-display.service"].content;
    assert!(restricted_disp.contains("NoNewPrivileges=true"));
    assert!(restricted_bundle.files["systemd/sds-host-sunshine.service"]
        .content
        .contains("NoNewPrivileges=true"));
    assert!(restricted_bundle.files["systemd/sds-host-audio.service"]
        .content
        .contains("NoNewPrivileges=true"));

    // Firewall scoping checks across all backends (including IPv6)
    let v6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
    let fw_nft = generate_firewall_commands(FirewallBackend::Nftables, v6, true);
    assert!(fw_nft
        .setup_streaming
        .iter()
        .any(|c| c.contains("ip6 saddr fd00::1")));
    assert!(fw_nft
        .setup_streaming
        .iter()
        .any(|c| c.contains("tcp dport 47990 drop")));
    assert!(fw_nft
        .open_pairing_47989
        .iter()
        .any(|c| c.contains("47989")));
    assert!(fw_nft
        .close_pairing_47989
        .iter()
        .any(|c| c.contains("sds-pairing")));

    let v4: IpAddr = "192.168.10.20".parse().unwrap();
    let fw_ufw = generate_firewall_commands(FirewallBackend::Ufw, v4, true);
    assert!(fw_ufw
        .remove_firewall
        .iter()
        .any(|c| c.contains(r"match(\$0") && c.contains(r"substr(\$0")));
    let fw_fwd = generate_firewall_commands(FirewallBackend::Firewalld, v4, true);
    assert!(fw_fwd
        .remove_firewall
        .iter()
        .any(|c| c.contains("--list-rich-rules") && c.contains("--remove-rich-rule")));

    // Invalid parameters must be rejected
    assert!(generate_host_bundle(&HostConfigParams {
        tailnet_client_ips: Vec::new(),
        instance_name: "bad;name".into(),
        controller_ip: "192.168.10.20".into(),
        profile: HostProfileKind::LinuxVirtualX11,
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
    .is_err());
}

#[test]
fn select_ui_launch_mode_respects_platform_display_ssh_and_tty() {
    assert_eq!(
        select_ui_launch_mode(false, false, "macos", false, false, false),
        UiLaunchMode::NativeGui
    );
    assert_eq!(
        select_ui_launch_mode(false, false, "windows", false, false, true),
        UiLaunchMode::NativeGui
    );
    assert_eq!(
        select_ui_launch_mode(false, false, "linux", true, false, true),
        UiLaunchMode::NativeGui
    );
    assert_eq!(
        select_ui_launch_mode(false, false, "linux", false, false, true),
        UiLaunchMode::Tui
    );
    assert_eq!(
        select_ui_launch_mode(false, false, "linux", true, true, true),
        UiLaunchMode::Tui
    );
    assert_eq!(
        select_ui_launch_mode(false, false, "linux", false, false, false),
        UiLaunchMode::NonInteractiveCli
    );
    assert_eq!(
        select_ui_launch_mode(true, false, "linux", false, true, true),
        UiLaunchMode::NativeGui
    );
    assert_eq!(
        select_ui_launch_mode(false, true, "macos", true, false, true),
        UiLaunchMode::Tui
    );
    assert_eq!(
        select_ui_launch_mode(false, true, "macos", true, false, false),
        UiLaunchMode::NonInteractiveCli
    );
}

#[test]
fn ui_state_validates_forms_and_clears_secrets() {
    let mut client = ClientFormState::default();
    let req = client.to_client_install_request(true).unwrap();
    assert!(req.dry_run);
    assert!(matches!(req.source, ClientSource::FromSource { .. }));

    client.source_kind = ClientSourceKind::ReleaseUrl;
    client.archive_location = "http://insecure.example/a.zip".into();
    client.sha256 = "not-hex".into();
    assert!(client.to_client_install_request(false).is_err());

    let mut host = HostFormState::default();
    assert!(host.to_ssh_deploy_request(true).is_err());
    host.ssh_target = "user@linux-host".into();
    host.host_ip = "192.168.10.50".into();
    host.controller_ip = "192.168.10.20".into();
    let ssh_req = host.to_ssh_deploy_request(true).unwrap();
    assert!(ssh_req.require_pq_ssh);
    assert_eq!(ssh_req.config.controller_ip, "192.168.10.20");
    assert_eq!(
        ssh_req.config.desktop_privileges,
        DesktopPrivilegeMode::AllowSudo
    );
    host.desktop_privileges = cycle_desktop_privileges(host.desktop_privileges);
    assert_eq!(
        host.desktop_privileges,
        DesktopPrivilegeMode::NoNewPrivileges
    );
    assert_eq!(
        host.to_host_config_params().unwrap().desktop_privileges,
        DesktopPrivilegeMode::NoNewPrivileges
    );
    assert_ne!(
        desktop_privileges_label(DesktopPrivilegeMode::AllowSudo),
        desktop_privileges_label(DesktopPrivilegeMode::NoNewPrivileges)
    );

    use clap::Parser;
    let parsed = Cli::try_parse_from([
        "sds-installer",
        "gen-config",
        "--profile",
        "linux-virtual-x11",
        "--controller-ip",
        "192.168.1.10",
        "--desktop-privileges",
        "no-new-privileges",
        "--out",
        "/tmp/out",
    ])
    .unwrap();
    match parsed.command.unwrap() {
        Commands::GenConfig {
            desktop_privileges, ..
        } => {
            assert!(matches!(
                desktop_privileges,
                DesktopPrivilegesArg::NoNewPrivileges
            ));
        }
        other => panic!("unexpected parsed command: {other:?}"),
    }

    let mut pp = ProbePairFormState {
        host: "192.168.10.50".into(),
        ssh_target: "user@linux-host".into(),
        controller_ip: "192.168.10.20".into(),
        pin: "4821".into(),
        client_name: "Desktop Controller".into(),
        admin_user: "sds-admin".into(),
        admin_pass: "SuperSecret!".into(),
        ..Default::default()
    };
    let pin_req = pp.to_submit_pin_request("sess-1").unwrap();
    assert_eq!(pin_req.pin, "4821");
    pp.clear_secrets();
    assert!(pp.admin_pass.is_empty());
    assert!(pp.pin.is_empty());

    assert_eq!(
        cycle_profile(HostProfileKind::LinuxVirtualWayland),
        HostProfileKind::LinuxVirtualX11
    );
    assert_eq!(
        cycle_profile(HostProfileKind::LinuxVirtualX11),
        HostProfileKind::LinuxPhysicalX11
    );
    assert_eq!(
        cycle_profile(HostProfileKind::LinuxPhysicalX11),
        HostProfileKind::LinuxPhysicalGnome
    );
    assert_eq!(
        cycle_profile(HostProfileKind::LinuxPhysicalGnome),
        HostProfileKind::WindowsHost
    );
    assert_eq!(cycle_encoder(EncoderKind::Auto), EncoderKind::Vaapi);
    assert_eq!(cycle_firewall(FirewallBackend::Auto), FirewallBackend::Ufw);
    assert_eq!(
        tr(UiLang::En, "app_title"),
        "Secure Desktop Stream — Native Installer"
    );
    assert_eq!(tr(UiLang::En, "tab_overview"), "1. Overview & Deps");
    assert!(validate_https_url("https://releases.example.com:8443/app.zip").is_ok());
    assert!(validate_https_url("https://releases.example.com/app.zip#frag").is_err());
    assert!(validate_https_url("https://releases.example.com:0/app.zip").is_err());
    assert!(validate_lan_controller_ip("192.168.10.20").is_ok());
    assert!(validate_lan_controller_ip("8.8.8.8").is_err());
}

#[test]
fn ui_state_defaults_clean_and_consistent() {
    let pair = ProbePairFormState::default();
    assert_eq!(pair.client_name, "Desktop Controller");
    assert_eq!(pair.admin_user, "sds-admin");
    assert!(pair.require_pq_ssh);

    let client = ClientFormState::default();
    assert!(client.auto_deps);
    assert!(!client.allow_unnotarized);

    let host = HostFormState::default();
    assert!(host.auto_deps);
    assert!(!host.show_advanced);
    assert_eq!(host.instance_name, "sds-host");

    let tabs = UiTab::all();
    assert_eq!(tabs.len(), 5);
    assert_eq!(tabs[4], UiTab::Uninstall);
}

#[tokio::test]
async fn deps_checker_local_report() {
    let rep = check_dependencies(&DependencyCheckRequest {
        role: DependencyRole::Client,
        ssh_target: None,
        require_pq_ssh: true,
        strict_ssh_host_key: false,
    })
    .await
    .expect("check_dependencies failed");

    assert!(!rep.os.is_empty());
    assert!(!rep.arch.is_empty());
    assert_eq!(rep.role, DependencyRole::Client);
    assert!(!rep.items.is_empty());
}

#[test]
fn uninstall_safety_allowlist_and_manifest_roundtrip() {
    let tmp = tempdir().unwrap();
    let home = tmp.path();

    assert!(!is_safe_sds_removal_path(Path::new("/"), home, true));
    assert!(!is_safe_sds_removal_path(Path::new("/etc"), home, true));
    assert!(!is_safe_sds_removal_path(
        Path::new("/Applications"),
        home,
        true
    ));
    assert!(!is_safe_sds_removal_path(home, home, true));
    assert!(!is_safe_sds_removal_path(&home.join(".config"), home, true));
    assert!(!is_safe_sds_removal_path(&home.join(".local"), home, true));
    assert!(!is_safe_sds_removal_path(&home.join("../evil"), home, true));
    assert!(!is_safe_sds_removal_path(
        &home.join(".local/share/../evil"),
        home,
        true
    ));
    assert!(!is_safe_sds_removal_path(
        &home.join(".config/google-chrome"),
        home,
        true
    ));
    assert!(!is_safe_sds_removal_path(
        &home.join(".config/systemd/user/other.service"),
        home,
        true
    ));

    assert!(is_safe_sds_removal_path(
        &home.join(".local/share/sds-client"),
        home,
        false
    ));
    assert!(is_safe_sds_removal_path(
        &home.join(".local/bin/moonlight-sds"),
        home,
        false
    ));
    assert!(is_safe_sds_removal_path(
        &home.join(".local/share/applications/sds-moonlight.desktop"),
        home,
        false
    ));
    assert!(is_safe_sds_removal_path(
        &home.join(".local/share/sds-installer"),
        home,
        false
    ));
    assert!(is_safe_sds_removal_path(
        Path::new("/opt/secure-desktop-stream-sds-host"),
        home,
        false
    ));
    assert!(is_safe_sds_removal_path(
        &home.join(".local/share/sds-installer-stage/sds-host"),
        home,
        false
    ));
    assert!(is_safe_sds_removal_path(
        &home.join(".config/systemd/user/sds-host-sunshine.service"),
        home,
        false
    ));
    assert!(is_safe_sds_removal_path(
        &home.join(".config/systemd/user/sds-host-wayland.service"),
        home,
        false
    ));
    assert!(is_safe_sds_removal_path(
        &home.join(".config/systemd/user/sds-host-wayland.service.d"),
        home,
        false
    ));
    assert!(is_safe_sds_removal_path(
        &home.join(".config/systemd/user/sds-host-display.service.d"),
        home,
        false
    ));
    assert!(!is_safe_sds_removal_path(
        &home.join(".config/systemd/user/./sds-host-sunshine.service"),
        home,
        true
    ));

    let sunshine_cfg = home.join(".config/sds-host-sunshine");
    assert!(!is_safe_sds_removal_path(&sunshine_cfg, home, false));
    assert!(is_safe_sds_removal_path(&sunshine_cfg, home, true));

    let client_path = home.join(".local/share/sds-client/app");
    let client_cfg = home.join(".local/share/sds-client/client-receipt.json");
    record_client_install(
        home,
        "linux",
        std::slice::from_ref(&client_path),
        std::slice::from_ref(&client_cfg),
    )
    .unwrap();

    let manifest = load_manifest(home, "linux");
    assert!(manifest
        .client_paths
        .iter()
        .any(|p| p.contains("sds-client")));
    assert!(manifest
        .client_config_paths
        .iter()
        .any(|p| p.contains("client-receipt")));

    let host_entry = HostManifestEntry {
        instance_name: "sds-host".into(),
        install_dir: "/opt/secure-desktop-stream-sds-host".into(),
        systemd_units: vec!["sds-host-sunshine.service".into()],
        firewall_backend: Some(FirewallBackend::Ufw),
        paths: vec!["/opt/secure-desktop-stream-sds-host".into()],
        config_paths: vec![sunshine_cfg.display().to_string()],
    };
    record_host_install(home, "linux", host_entry).unwrap();

    let manifest2 = load_manifest(home, "linux");
    assert_eq!(manifest2.host_instances.len(), 1);
    assert_eq!(manifest2.host_instances[0].instance_name, "sds-host");
}

#[cfg(unix)]
#[tokio::test]
async fn uninstall_refuses_to_traverse_symlinked_ancestors() {
    let tmp = tempdir().unwrap();
    let fake_home = tmp.path().join("home");
    let outside = tmp.path().join("outside");
    let marker = outside.join("sds-host-sunshine/important.txt");
    std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
    std::fs::write(&marker, b"keep-me").unwrap();

    std::fs::create_dir_all(&fake_home).unwrap();
    std::os::unix::fs::symlink(&outside, fake_home.join(".config")).unwrap();

    let res = run_uninstall_for_home(
        &UninstallRequest {
            component: UninstallComponent::Host,
            instance_name: "sds-host".into(),
            purge_config: true,
            remove_firewall: false,
            ssh_target: None,
            require_pq_ssh: false,
            strict_ssh_host_key: false,
            execute_sudo: false,
            user_only: true,
            dry_run: false,
        },
        &fake_home,
        "linux",
        &ProgressEmitter::new(None),
    )
    .await
    .unwrap();

    assert!(
        marker.exists(),
        "outside target must not be deleted through symlink"
    );
    assert!(
        res.skipped_or_protected_paths
            .iter()
            .any(|p| p.contains("sds-host-sunshine")),
        "expected symlink-backed target to be skipped"
    );
}

#[test]
fn native_tui_renders_all_tabs_masks_passwords_and_shows_confirm() {
    let mut app = TuiApp::new(None);
    app.probe_pair.admin_pass = "TopSecretPass!".into();

    let backend = TestBackend::new(110, 42);
    let mut terminal = Terminal::new(backend).unwrap();

    for tab in UiTab::all() {
        app.tab = tab;
        terminal.draw(|f| render_tui_frame(f, &app)).unwrap();
        let rendered = buffer_to_string(&terminal);
        assert!(!rendered.contains("TopSecretPass!"));
        assert!(!rendered.contains("<html"));
        assert!(rendered.contains("Native Installer"));
        assert!(rendered.contains("F2: RU/EN"));
        if tab == UiTab::VerifyPair {
            assert!(rendered.contains("**************"));
        }
        if tab == UiTab::Host {
            assert!(!rendered.contains("Desktop Privileges"));
            app.host.show_advanced = true;
            terminal.draw(|f| render_tui_frame(f, &app)).unwrap();
            let expanded = buffer_to_string(&terminal);
            assert!(expanded.contains("Desktop Privileges"));
            app.host.show_advanced = false;
        }
    }

    app.pending_confirm = Some(PendingConfirmation::InstallClient);
    terminal.draw(|f| render_tui_frame(f, &app)).unwrap();
    let modal_text = buffer_to_string(&terminal);
    assert!(modal_text.contains("Confirmation"));
    assert!(modal_text.contains("Install SDS Client cleanly"));
}

/// Fresh random bytes for per-test nonces and salts. Neither is secret; drawing them from the
/// system RNG keeps the tests from baking a fixed value into the sources.
fn random_test_bytes<const N: usize>() -> [u8; N] {
    let mut buf = vec![0u8; N];
    aws_lc_rs::rand::fill(&mut buf).expect("system RNG available");
    buf.try_into().expect("buffer has N bytes")
}

fn buffer_to_string(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn native_gui_state_machine_enforces_busy_validation_and_secret_wiping() {
    let (mut app, _task) = GuiApp::new(None);
    assert!(app.busy);
    assert_eq!(app.tab, UiTab::Overview);
    assert_eq!(app.title(), "Secure Desktop Stream — Native Installer");
    assert_eq!(format!("{:?}", app.iced_theme()), "Light");
    assert!(app.preflight.is_none());

    // 1. PreflightDone transitions busy to false and populates preflight
    let dummy_preflight = collect_preflight(None);
    let _ = app.update(GuiMsg::PreflightDone(dummy_preflight));
    assert!(!app.busy);
    assert!(app.preflight.is_some());

    // 2. Navigation (English + Light remain fixed with no toggle messages)
    let _ = app.update(GuiMsg::SelectTab(UiTab::Host));
    assert_eq!(app.tab, UiTab::Host);
    assert_eq!(format!("{:?}", app.iced_theme()), "Light");

    // 3. Profile cycling sets appropriate firewall backend and dual-display defaults
    assert_eq!(app.host.profile, HostProfileKind::LinuxVirtualWayland);
    assert!(app.host.enable_dual_display);
    assert_eq!(app.host.firewall_backend, FirewallBackend::Auto);
    let _ = app.update(GuiMsg::HostCycleProfile); // -> LinuxVirtualX11
    assert_eq!(app.host.profile, HostProfileKind::LinuxVirtualX11);
    assert!(!app.host.enable_dual_display);
    let _ = app.update(GuiMsg::HostCycleProfile); // -> LinuxPhysicalX11
    assert_eq!(app.host.profile, HostProfileKind::LinuxPhysicalX11);
    let _ = app.update(GuiMsg::HostCycleProfile); // -> LinuxPhysicalGnome
    assert_eq!(app.host.profile, HostProfileKind::LinuxPhysicalGnome);
    let _ = app.update(GuiMsg::HostCycleProfile); // -> WindowsHost
    assert_eq!(app.host.profile, HostProfileKind::WindowsHost);
    assert_eq!(app.host.firewall_backend, FirewallBackend::Windows);
    let _ = app.update(GuiMsg::HostCycleProfile); // -> LinuxVirtualWayland
    assert_eq!(app.host.profile, HostProfileKind::LinuxVirtualWayland);
    assert!(app.host.enable_dual_display);
    assert_eq!(app.host.firewall_backend, FirewallBackend::Auto);

    // 4. Client form validation error sets status_line and rejects pending confirmation
    app.client.source_kind = ClientSourceKind::ReleaseUrl;
    app.client.archive_location = "http://insecure.example/archive.zip".to_string();
    app.client.sha256 = "invalid-sha".to_string();
    let _ = app.update(GuiMsg::ClientRequestInstall);
    assert!(app.pending_confirm.is_none());
    assert!(app.status_line.starts_with("Error:"));

    // 5. Valid client input sets pending_confirm, and ConfirmCancel clears it
    app.client.source_kind = ClientSourceKind::FromSource;
    app.client.repo_root = ".".to_string();
    let _ = app.update(GuiMsg::ClientRequestInstall);
    assert_eq!(
        app.pending_confirm,
        Some(PendingConfirmation::InstallClient)
    );
    let _ = app.update(GuiMsg::ConfirmCancel);
    assert!(app.pending_confirm.is_none());

    // 6. Busy guard prevents actions while an async task is running
    app.busy = true;
    let _ = app.update(GuiMsg::ClientRequestInstall);
    assert!(
        app.pending_confirm.is_none(),
        "Busy guard must block install request"
    );
    let _ = app.update(GuiMsg::ClientDryRun);
    assert!(app.pending_confirm.is_none());
    app.busy = false;

    // 7. PIN submission with active pairing session immediately wipes plaintext password and PIN
    app.pairing_open = Some(sds_installer::installer_ops::OpenPairingResponse {
        session_id: "test-sess-1".to_string(),
        host: "192.168.1.50".to_string(),
        local_tunnel_port: 47990,
        cert_sha256_hex: "0".repeat(64),
        open_firewall_commands: Vec::new(),
        firewall_opened_automatically: true,
        dry_run: false,
        pending_pairings: Vec::new(),
        needs_sudo_prompt: false,
        auth_error: None,
        terminal_launcher_path: None,
    });
    app.probe_pair.host = "192.168.1.50".to_string();
    app.probe_pair.client_name = "MacController".to_string();
    app.probe_pair.admin_user = "sds-admin".to_string();
    app.probe_pair.admin_pass = "VerySecretPassword!".to_string();
    app.probe_pair.pin = "9988".to_string();
    let _ = app.update(GuiMsg::SubmitPin);
    assert!(
        app.probe_pair.admin_pass.is_empty(),
        "Admin password must be wiped on SubmitPin"
    );
    assert!(
        app.probe_pair.pin.is_empty(),
        "PIN must be wiped on SubmitPin"
    );
}

#[test]
fn native_tui_scrolls_on_80x24_and_ignores_key_release() {
    let mut app = TuiApp::new(None);
    assert_eq!(app.tab, UiTab::Overview);

    // 1. Release events are ignored
    let release_event = KeyEvent {
        code: KeyCode::Tab,
        modifiers: KeyModifiers::NONE,
        kind: KeyEventKind::Release,
        state: KeyEventState::NONE,
    };
    handle_tui_key_for_test(&mut app, release_event);
    assert_eq!(app.tab, UiTab::Overview, "Release event must be ignored");

    // 2. Press events are processed and 'l'/F2 no longer switch language
    let press_event = KeyEvent {
        code: KeyCode::Tab,
        modifiers: KeyModifiers::NONE,
        kind: KeyEventKind::Press,
        state: KeyEventState::NONE,
    };
    handle_tui_key_for_test(&mut app, press_event);
    assert_eq!(app.tab, UiTab::Client, "Press event must advance tab");

    // 3. 80x24 terminal rendering with scrolling to the bottom in Host tab
    let backend = TestBackend::new(80, 24);
    let mut terminal = Terminal::new(backend).unwrap();

    app.tab = UiTab::Host;
    // Select the bottom row in Host tab
    app.selected_idx = 25;
    terminal.draw(|f| render_tui_frame(f, &app)).unwrap();
    let host_frame = buffer_to_string(&terminal);
    assert!(host_frame.contains("Deploy") || host_frame.contains("Dry-run"));

    // 4. 80x24 terminal rendering in VerifyPair tab with bottom item selected
    app.tab = UiTab::VerifyPair;
    app.selected_idx = 15;
    terminal.draw(|f| render_tui_frame(f, &app)).unwrap();
    let pair_frame = buffer_to_string(&terminal);
    assert!(pair_frame.contains("PIN") || pair_frame.contains("Pair"));
}

#[test]
fn extract_any_client_archive_detects_tar_gz_without_extension() {
    let dir = tempdir().unwrap();

    // 1. Create a tar.gz payload with arbitrary non-tgz extension
    let tar_gz_path = dir.path().join("payload.custom_archive");
    {
        let f = std::fs::File::create(&tar_gz_path).unwrap();
        let enc = GzEncoder::new(f, Compression::default());
        let mut tb = tar::Builder::new(enc);
        let data = b"hello from tar.gz magic bytes";
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tb.append_data(&mut hdr, Path::new("extracted_from_tar.txt"), &data[..])
            .unwrap();
        tb.finish().unwrap();
    }
    let out_tar = dir.path().join("out_tar");
    extract_any_client_archive(&tar_gz_path, &out_tar, false).unwrap();
    let read_back_tar = std::fs::read_to_string(out_tar.join("extracted_from_tar.txt")).unwrap();
    assert_eq!(read_back_tar, "hello from tar.gz magic bytes");

    // 2. Create a zip payload with arbitrary non-zip extension
    let zip_path = dir.path().join("payload.another_blob");
    {
        let f = std::fs::File::create(&zip_path).unwrap();
        let mut zw = ZipWriter::new(f);
        zw.start_file("extracted_from_zip.txt", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"hello from zip magic bytes").unwrap();
        zw.finish().unwrap();
    }
    let out_zip = dir.path().join("out_zip");
    extract_any_client_archive(&zip_path, &out_zip, false).unwrap();
    let read_back_zip = std::fs::read_to_string(out_zip.join("extracted_from_zip.txt")).unwrap();
    assert_eq!(read_back_zip, "hello from zip magic bytes");
}

#[test]
fn decode_http_chunked_parses_chunked_json() {
    // 1. Valid HTTP chunked stream with chunk extensions and CRLF delimiters
    let chunk1 = "{\"paired\":true,\"uuid\":\"abc\"";
    let chunk2 = ",\"perms\":[\"cr\"]}";
    let chunked_raw = format!(
        "{:x};ext=foo\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        chunk1.len(),
        chunk1,
        chunk2.len(),
        chunk2
    );
    let decoded = decode_http_chunked(&chunked_raw).unwrap();
    assert_eq!(
        decoded,
        "{\"paired\":true,\"uuid\":\"abc\",\"perms\":[\"cr\"]}"
    );

    // 2. Missing terminating 0-length chunk is rejected
    let truncated = "05\r\nhello\r\n";
    assert!(decode_http_chunked(truncated).is_err());

    // 3. Truncated chunk payload is rejected
    let bad_len = "10\r\nshort\r\n0\r\n\r\n";
    assert!(decode_http_chunked(bad_len).is_err());

    // 4. Invalid hex length is rejected
    let bad_hex = "zz\r\nhello\r\n0\r\n\r\n";
    assert!(decode_http_chunked(bad_hex).is_err());

    // 5. Missing trailing CRLF after chunk payload is rejected
    let missing_crlf = "05\r\nhello0\r\n\r\n";
    assert!(decode_http_chunked(missing_crlf).is_err());

    // 6. Byte-level chunked decoder returns exact raw frames
    let payload = b"5\r\nhello\r\n7;ext=1\r\n world!\r\n0\r\n\r\n";
    let decoded_bytes = decode_chunked_bytes(payload).unwrap();
    assert_eq!(decoded_bytes, b"hello world!");
    assert!(decode_chunked_bytes(b"zzz\r\nbad\r\n0\r\n\r\n").is_err());
    assert!(decode_chunked_bytes(b"10\r\nshort\r\n").is_err());
}

#[test]
fn nftables_close_pairing_command_has_valid_sh_and_awk_syntax() {
    let v4: IpAddr = "192.168.1.100".parse().unwrap();
    let fw = generate_firewall_commands(FirewallBackend::Nftables, v4, true);
    assert_eq!(fw.close_pairing_47989.len(), 1);
    let cmd = &fw.close_pairing_47989[0];

    // Extract inner script from: sudo sh -c '<script>'
    let script = cmd
        .strip_prefix("sudo sh -c '")
        .and_then(|s| s.strip_suffix('\''))
        .expect("must be wrapped in sudo sh -c '...'");

    // 1. Validate POSIX sh syntax using `sh -n -c`
    let status = Command::new("sh")
        .args(["-n", "-c", script])
        .status()
        .expect("sh command failed to run");
    assert!(
        status.success(),
        "sh -n must accept the close_pairing_47989 command syntax"
    );

    // 2. Validate that executing the script in sh correctly parses sample nft rule handles
    let test_sh = format!(
        r#"
nft() {{
    if [ "$1" = "-a" ]; then
        printf 'table inet sds_filter {{\n  chain input {{\n    rule ip saddr 192.168.1.100 tcp dport 47989 accept comment "sds-pairing" # handle 42\n  }}\n}}\n'
    elif [ "$1" = "delete" ]; then
        printf 'DELETED %s\n' "$*"
    fi
}}
{script}
"#
    );
    let output = Command::new("sh")
        .args(["-c", &test_sh])
        .output()
        .expect("failed to execute test shell script");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("DELETED delete rule inet sds_filter input handle 42"));
}

#[test]
fn host_form_validates_archive_pair_and_rejects_windows_ssh() {
    let mut form = HostFormState {
        host_ip: "192.168.10.50".into(),
        controller_ip: "192.168.10.20".into(),
        ssh_target: "user@linux-host".into(),
        archive_path: "/path/to/archive.tar.gz".into(),
        archive_sha256: String::new(),
        ..Default::default()
    };

    // 1. Missing SHA-256 when archive path is given
    assert!(form.to_ssh_deploy_request(true).is_err());
    assert!(form.to_local_host_request(true, None).is_err());

    // 2. Invalid SHA-256 hex
    form.archive_sha256 = "not-64-hex".into();
    assert!(form.to_ssh_deploy_request(true).is_err());

    // 3. Valid archive pair
    form.archive_sha256 = "a".repeat(64);
    let ssh_req = form.to_ssh_deploy_request(true).unwrap();
    let expected_sha = "a".repeat(64);
    assert_eq!(
        ssh_req.archive_path.as_deref(),
        Some("/path/to/archive.tar.gz")
    );
    assert_eq!(
        ssh_req.archive_sha256.as_deref(),
        Some(expected_sha.as_str())
    );

    // 4. from_source combined with archive_path is rejected in local request
    form.from_source = true;
    assert!(form.to_local_host_request(true, None).is_err());
    form.archive_path.clear();
    form.archive_sha256.clear();
    assert!(form.to_local_host_request(true, None).is_ok());

    // 5. WindowsHost profile is rejected for remote SSH deploy
    form.profile = HostProfileKind::WindowsHost;
    let err = form.to_ssh_deploy_request(true).unwrap_err();
    assert!(err.contains("Windows hosts choose Local mode"));
}

#[tokio::test]
async fn allow_sudo_clears_stale_nnp_dropin_and_plans_cleanup() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let emit = ProgressEmitter::new(None);

    // 1. Returns Ok(false) when absent
    assert!(!remove_stale_nnp_dropin(home, "sds-host-a", &emit).unwrap());

    // 2. Removes an existing 50-no-new-privileges.conf drop-in while keeping sibling drop-ins
    let dropin_dir = home.join(".config/systemd/user/sds-host-a-display.service.d");
    std::fs::create_dir_all(&dropin_dir).unwrap();
    let nnp_conf = dropin_dir.join("50-no-new-privileges.conf");
    let audio_conf = dropin_dir.join("20-private-audio.conf");
    std::fs::write(&nnp_conf, "[Service]\nNoNewPrivileges=true\n").unwrap();
    std::fs::write(
        &audio_conf,
        "[Service]\nEnvironment=PULSE_SERVER=unix:/tmp/x\n",
    )
    .unwrap();

    assert!(remove_stale_nnp_dropin(home, "sds-host-a", &emit).unwrap());
    assert!(!nnp_conf.exists());
    assert!(audio_conf.exists());

    // 3. Rejects symlinked *.service.d directories on Unix
    #[cfg(unix)]
    {
        let symlink_dir = home.join(".config/systemd/user/sds-sym-display.service.d");
        let target_dir = home.join("real-target");
        std::fs::create_dir_all(&target_dir).unwrap();
        std::os::unix::fs::symlink(&target_dir, &symlink_dir).unwrap();
        let err = remove_stale_nnp_dropin(home, "sds-sym", &emit).unwrap_err();
        assert!(err.contains("Refusing symlinked systemd drop-in directory"));
    }

    // 4. Dry-run plans include drop-in cleanup for LinuxVirtualX11 + AllowSudo and omit for NoNewPrivileges
    let mut cfg = HostConfigParams {
        tailnet_client_ips: Vec::new(),
        instance_name: "sds-host-a".into(),
        controller_ip: "192.168.10.20".into(),
        profile: HostProfileKind::LinuxVirtualX11,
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
        firewall_backend: FirewallBackend::Auto,
        require_cnsa2: true,
        install_dir: None,
    };

    let local_allow = install_host_local(
        &LocalHostInstallRequest {
            config: cfg.clone(),
            archive_path: None,
            archive_sha256: None,
            from_source: false,
            repo_root: None,
            include_storage_tools: false,
            execute_sudo: false,
            auto_deps: false,
            dry_run: true,
            pqc_manifest_path: None,
            pqc_sig_bundle_path: None,
            pqc_trust_policy_path: None,
            require_pqc_manifest: false,
        },
        &emit,
    )
    .await
    .unwrap();
    assert!(local_allow
        .commands_executed_or_planned
        .iter()
        .any(|c| c.contains("50-no-new-privileges.conf")));

    let ssh_allow = deploy_host_ssh(
        &SshDeployRequest {
            ssh_target: "user@linux-host".into(),
            host_ip: "192.168.10.50".into(),
            require_pq_ssh: true,
            strict_ssh_host_key: false,
            config: cfg.clone(),
            archive_path: None,
            archive_sha256: None,
            include_storage_tools: false,
            execute_sudo: false,
            auto_deps: false,
            dry_run: true,
            pqc_manifest_path: None,
            pqc_sig_bundle_path: None,
            pqc_trust_policy_path: None,
            require_pqc_manifest: false,
        },
        &emit,
    )
    .await
    .unwrap();
    assert!(ssh_allow
        .commands_executed_or_planned
        .iter()
        .any(|c| c.contains("50-no-new-privileges.conf")));

    cfg.desktop_privileges = DesktopPrivilegeMode::NoNewPrivileges;
    let local_restricted = install_host_local(
        &LocalHostInstallRequest {
            config: cfg.clone(),
            archive_path: None,
            archive_sha256: None,
            from_source: false,
            repo_root: None,
            include_storage_tools: false,
            execute_sudo: false,
            auto_deps: false,
            dry_run: true,
            pqc_manifest_path: None,
            pqc_sig_bundle_path: None,
            pqc_trust_policy_path: None,
            require_pqc_manifest: false,
        },
        &emit,
    )
    .await
    .unwrap();
    assert!(!local_restricted
        .commands_executed_or_planned
        .iter()
        .any(|c| c.contains("50-no-new-privileges.conf")));

    let ssh_restricted = deploy_host_ssh(
        &SshDeployRequest {
            ssh_target: "user@linux-host".into(),
            host_ip: "192.168.10.50".into(),
            require_pq_ssh: true,
            strict_ssh_host_key: false,
            config: cfg,
            archive_path: None,
            archive_sha256: None,
            include_storage_tools: false,
            execute_sudo: false,
            auto_deps: false,
            dry_run: true,
            pqc_manifest_path: None,
            pqc_sig_bundle_path: None,
            pqc_trust_policy_path: None,
            require_pqc_manifest: false,
        },
        &emit,
    )
    .await
    .unwrap();
    assert!(!ssh_restricted
        .commands_executed_or_planned
        .iter()
        .any(|c| c.contains("50-no-new-privileges.conf")));
}

#[test]
fn config_gen_virtual_x11_includes_display_audio_dropin_user_dirs_and_preserve_flags() {
    let bundle = generate_host_bundle(&HostConfigParams {
        tailnet_client_ips: Vec::new(),
        instance_name: "sds-host".into(),
        controller_ip: "192.168.10.20".into(),
        profile: HostProfileKind::LinuxVirtualX11,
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
        firewall_backend: FirewallBackend::Auto,
        require_cnsa2: true,
        install_dir: None,
    })
    .unwrap();

    // Both display and sunshine audio drop-ins must be present
    let disp_dropin = &bundle.files["systemd/drop-ins/display-20-private-audio.conf"];
    assert_eq!(
        disp_dropin.target_hint,
        "~/.config/systemd/user/sds-host-display.service.d/20-private-audio.conf"
    );
    assert!(disp_dropin
        .content
        .contains("PIPEWIRE_RUNTIME_DIR=%t/sds-host-audio"));
    assert!(!disp_dropin.preserve_if_exists);

    let sun_dropin = &bundle.files["systemd/drop-ins/20-private-audio.conf"];
    assert_eq!(
        sun_dropin.target_hint,
        "~/.config/systemd/user/sds-host-sunshine.service.d/20-private-audio.conf"
    );

    // XDG user-dirs.dirs & preserve_if_exists flags on user-customizable LXQt configs
    let user_dirs = &bundle.files["lxqt/user-dirs.dirs"];
    assert_eq!(
        user_dirs.target_hint,
        "~/.config/sds-host-desktop/user-dirs.dirs"
    );
    assert!(user_dirs.preserve_if_exists);
    assert!(user_dirs
        .content
        .contains("XDG_DESKTOP_DIR=\"$HOME/.local/share/sds-host-desktop/Desktop\""));
    assert!(bundle.files["lxqt/lxqt.conf"].preserve_if_exists);
    assert!(bundle.files["lxqt/panel.conf"].preserve_if_exists);
    assert!(bundle.files["lxqt/pcmanfm-qt/sds-host/settings.conf"].preserve_if_exists);
    assert!(!bundle.files["sunshine.conf"].preserve_if_exists);

    // start-display.sh passes bash -n and includes lock-PID + mapped_window checks
    let start_disp = &bundle.files["start-display.sh"].content;
    assert!(start_disp.contains("/tmp/.X97-lock"));
    assert!(start_disp.contains("$x_pid"));
    assert!(start_disp.contains("mapped_window"));
    assert!(start_disp.contains("lxqt-panel"));
    assert!(start_disp.contains("pcmanfm-qt"));

    let dir = tempdir().unwrap();
    let script_path = dir.path().join("start-display.sh");
    std::fs::write(&script_path, start_disp).unwrap();
    let bash_check = Command::new("bash")
        .arg("-n")
        .arg(&script_path)
        .status()
        .unwrap();
    assert!(
        bash_check.success(),
        "bash -n must pass for start-display.sh"
    );
}

#[test]
fn systemd_user_reachable_parser_distinguishes_bus_failure_from_degraded() {
    assert!(parse_systemd_user_reachable(true, "running\n"));
    assert!(parse_systemd_user_reachable(false, "degraded\n"));
    assert!(parse_systemd_user_reachable(false, "starting\n"));
    assert!(!parse_systemd_user_reachable(
        false,
        "Failed to connect to user scope bus via local transport"
    ));
    assert!(!parse_systemd_user_reachable(false, ""));
}

#[tokio::test]
async fn install_host_local_rejects_windows_from_source_and_cross_os_apply() {
    let emit = ProgressEmitter::new(None);
    let win_cfg = HostConfigParams {
        tailnet_client_ips: Vec::new(),
        instance_name: "sds-win".into(),
        controller_ip: "192.168.10.20".into(),
        profile: HostProfileKind::WindowsHost,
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
        firewall_backend: FirewallBackend::Windows,
        require_cnsa2: true,
        install_dir: None,
    };

    let err_win_src = install_host_local(
        &LocalHostInstallRequest {
            config: win_cfg.clone(),
            archive_path: None,
            archive_sha256: None,
            from_source: true,
            repo_root: None,
            include_storage_tools: false,
            execute_sudo: false,
            auto_deps: false,
            dry_run: true,
            pqc_manifest_path: None,
            pqc_sig_bundle_path: None,
            pqc_trust_policy_path: None,
            require_pqc_manifest: false,
        },
        &emit,
    )
    .await
    .unwrap_err();
    assert!(err_win_src.contains("remote-build-windows.sh"));

    // Cross-OS non-dry-run install must fail cleanly before mutating host
    #[cfg(not(target_os = "windows"))]
    {
        let err_cross = install_host_local(
            &LocalHostInstallRequest {
                config: win_cfg,
                archive_path: None,
                archive_sha256: None,
                from_source: false,
                repo_root: None,
                include_storage_tools: false,
                execute_sudo: false,
                auto_deps: false,
                dry_run: false,
                pqc_manifest_path: None,
                pqc_sig_bundle_path: None,
                pqc_trust_policy_path: None,
                require_pqc_manifest: false,
            },
            &emit,
        )
        .await
        .unwrap_err();
        assert!(err_cross.contains("Cannot install Windows host profile locally"));
    }

    // LinuxVirtualX11 dry-run with archive includes elevated install into /opt
    let linux_cfg = HostConfigParams {
        tailnet_client_ips: Vec::new(),
        instance_name: "sds-host".into(),
        controller_ip: "192.168.10.20".into(),
        profile: HostProfileKind::LinuxVirtualX11,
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
        firewall_backend: FirewallBackend::Auto,
        require_cnsa2: true,
        install_dir: None,
    };
    // A host that takes only signed releases is refused before anything is built or written.
    let marked = tempdir().unwrap();
    std::fs::write(marked.path().join("REQUIRE-ATTESTED-RELEASE"), "x").unwrap();
    let mut marked_cfg = linux_cfg.clone();
    marked_cfg.install_dir = Some(marked.path().display().to_string());
    for from_source in [false, true] {
        let err = install_host_local(
            &LocalHostInstallRequest {
                config: marked_cfg.clone(),
                archive_path: (!from_source).then(|| "/tmp/sunshine.tar.gz".into()),
                archive_sha256: (!from_source).then(|| "a".repeat(64)),
                from_source,
                repo_root: None,
                include_storage_tools: false,
                execute_sudo: false,
                auto_deps: false,
                dry_run: true,
                pqc_manifest_path: None,
                pqc_sig_bundle_path: None,
                pqc_trust_policy_path: None,
                require_pqc_manifest: false,
            },
            &emit,
        )
        .await
        .unwrap_err();
        assert!(err.contains("fleet-install-release"), "{err}");
    }

    let dry = install_host_local(
        &LocalHostInstallRequest {
            config: linux_cfg,
            archive_path: Some("/tmp/sunshine.tar.gz".into()),
            archive_sha256: Some("a".repeat(64)),
            from_source: false,
            repo_root: None,
            include_storage_tools: false,
            execute_sudo: false,
            auto_deps: false,
            dry_run: true,
            pqc_manifest_path: None,
            pqc_sig_bundle_path: None,
            pqc_trust_policy_path: None,
            require_pqc_manifest: false,
        },
        &emit,
    )
    .await
    .unwrap();
    assert!(dry
        .elevated_commands
        .iter()
        .any(|c| c.contains("/opt/secure-desktop-stream-sds-host/sunshine")));
    // The first root command stops on a host that takes only signed releases.
    assert!(dry.elevated_commands[0]
        .contains("/opt/secure-desktop-stream-sds-host/REQUIRE-ATTESTED-RELEASE"));
}

#[tokio::test]
async fn deploy_host_ssh_dry_run_with_archive_plans_remote_install_to_opt() {
    let emit = ProgressEmitter::new(None);
    let cfg = HostConfigParams {
        tailnet_client_ips: Vec::new(),
        instance_name: "sds-host-a".into(),
        controller_ip: "192.168.10.20".into(),
        profile: HostProfileKind::LinuxVirtualX11,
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
        firewall_backend: FirewallBackend::Auto,
        require_cnsa2: true,
        install_dir: None,
    };
    let res = deploy_host_ssh(
        &SshDeployRequest {
            ssh_target: "user@linux-host".into(),
            host_ip: "192.168.10.50".into(),
            require_pq_ssh: true,
            strict_ssh_host_key: false,
            config: cfg,
            archive_path: Some("/tmp/sunshine-linux.tar.gz".into()),
            archive_sha256: Some("b".repeat(64)),
            include_storage_tools: false,
            execute_sudo: false,
            auto_deps: false,
            dry_run: true,
            pqc_manifest_path: None,
            pqc_sig_bundle_path: None,
            pqc_trust_policy_path: None,
            require_pqc_manifest: false,
        },
        &emit,
    )
    .await
    .unwrap();
    assert!(res
        .commands_executed_or_planned
        .iter()
        .any(|c| c.contains("payload.archive")));
    assert!(res
        .elevated_commands
        .iter()
        .any(|c| c.contains("/opt/secure-desktop-stream-sds-host-a/sunshine")));
    assert!(res.elevated_commands[0]
        .contains("/opt/secure-desktop-stream-sds-host-a/REQUIRE-ATTESTED-RELEASE"));
    assert!(res
        .elevated_commands
        .iter()
        .any(|c| c.contains("start-display.sh")));
}

#[test]
fn verify_archive_cli_enforces_platform_binary_format() {
    let dir = tempdir().unwrap();
    // Arbitrary filename without .zip extension to also test magic-byte detection
    let zip_path = dir.path().join("linux-payload.bin");
    let mut elf = [0u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[18..20].copy_from_slice(&0x003eu16.to_le_bytes());

    {
        let f = std::fs::File::create(&zip_path).unwrap();
        let mut zw = ZipWriter::new(f);
        zw.start_file("sunshine", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(&elf).unwrap();
        zw.finish().unwrap();
    }
    let sha = compute_file_sha256(&zip_path).unwrap();

    let code_linux = run_cli_status(Cli {
        command: Some(Commands::VerifyArchive {
            archive: zip_path.clone(),
            sha256: sha.clone(),
            platform: Some("linux".into()),
        }),
    });
    assert_eq!(code_linux, 0);

    let code_macos = run_cli_status(Cli {
        command: Some(Commands::VerifyArchive {
            archive: zip_path.clone(),
            sha256: sha.clone(),
            platform: Some("macos".into()),
        }),
    });
    assert_ne!(code_macos, 0);

    let code_windows = run_cli_status(Cli {
        command: Some(Commands::VerifyArchive {
            archive: zip_path,
            sha256: sha,
            platform: Some("windows".into()),
        }),
    });
    assert_ne!(code_windows, 0);
}

#[test]
fn host_deps_detects_distros_parses_dpkg_and_filters_unallowlisted_packages() {
    assert_eq!(
        parse_distro_family("ID=ubuntu\nID_LIKE=debian\n"),
        LinuxDistroFamily::Debian
    );
    assert_eq!(
        parse_distro_family("ID=rocky\nID_LIKE=\"rhel fedora\"\n"),
        LinuxDistroFamily::Fedora
    );
    assert_eq!(
        parse_distro_family("ID=endeavouros\nID_LIKE=arch\n"),
        LinuxDistroFamily::Arch
    );
    assert_eq!(
        parse_distro_family("ID=alpine\n"),
        LinuxDistroFamily::Unknown
    );

    let deb_default = required_host_packages(
        HostProfileKind::LinuxVirtualX11,
        FirewallBackend::Auto,
        LinuxDistroFamily::Debian,
        false,
    );
    assert!(deb_default.contains(&"xserver-xorg-core"));
    assert!(deb_default.contains(&"xserver-xorg-video-dummy"));
    assert!(deb_default.contains(&"dbus-daemon"));
    assert!(deb_default.contains(&"ufw"));
    assert!(!deb_default.contains(&"dbus-x11"));
    assert!(!deb_default.contains(&"smartmontools"));
    assert!(!deb_default.contains(&"nvme-cli"));

    let deb_storage = required_host_packages(
        HostProfileKind::LinuxVirtualX11,
        FirewallBackend::Firewalld,
        LinuxDistroFamily::Debian,
        true,
    );
    assert!(deb_storage.contains(&"firewalld"));
    assert!(deb_storage.contains(&"smartmontools"));
    assert!(deb_storage.contains(&"nvme-cli"));

    assert!(required_host_packages(
        HostProfileKind::WindowsHost,
        FirewallBackend::Windows,
        LinuxDistroFamily::Debian,
        true
    )
    .is_empty());

    let deb_gnome = required_host_packages(
        HostProfileKind::LinuxPhysicalGnome,
        FirewallBackend::Auto,
        LinuxDistroFamily::Debian,
        false,
    );
    assert!(deb_gnome.contains(&"xdg-desktop-portal"));
    assert!(deb_gnome.contains(&"xdg-desktop-portal-gnome"));
    assert!(deb_gnome.contains(&"pipewire-pulse"));
    let fed_gnome = required_host_packages(
        HostProfileKind::LinuxPhysicalGnome,
        FirewallBackend::Firewalld,
        LinuxDistroFamily::Fedora,
        false,
    );
    assert!(fed_gnome.contains(&"xdg-desktop-portal"));
    assert!(fed_gnome.contains(&"xdg-desktop-portal-gnome"));
    assert!(fed_gnome.contains(&"pipewire-pulseaudio"));
    let arch_gnome = required_host_packages(
        HostProfileKind::LinuxPhysicalGnome,
        FirewallBackend::Ufw,
        LinuxDistroFamily::Arch,
        false,
    );
    assert!(arch_gnome.contains(&"xdg-desktop-portal-gnome"));

    let dpkg_out = "\
xserver-xorg-core\tinstall ok installed
openbox\tdeinstall ok config-files
pipewire\tinstall ok installed
";
    let missing = parse_dpkg_query_missing(
        dpkg_out,
        &["xserver-xorg-core", "openbox", "pipewire", "wireplumber"],
    );
    assert_eq!(missing, vec!["openbox", "wireplumber"]);

    let probe_stdout = "\
SDS_DISTRO=debian
SDS_MISSING_PKG=openbox
SDS_MISSING_PKG=evil;rm -rf /
SDS_MISSING_PKG=smartmontools
SDS_STORAGE_OK=nvme-cli
";
    let probe_no_storage = parse_remote_deps_probe(
        probe_stdout,
        HostProfileKind::LinuxVirtualX11,
        FirewallBackend::Auto,
        false,
    );
    assert_eq!(probe_no_storage.distro, LinuxDistroFamily::Debian);
    assert_eq!(probe_no_storage.missing_packages, vec!["openbox"]);
    assert_eq!(
        probe_no_storage.missing_storage_packages,
        vec!["smartmontools"]
    );
    assert_eq!(
        probe_no_storage.installed_storage_packages,
        vec!["nvme-cli"]
    );

    let probe_with_storage = parse_remote_deps_probe(
        probe_stdout,
        HostProfileKind::LinuxVirtualX11,
        FirewallBackend::Auto,
        true,
    );
    assert_eq!(
        probe_with_storage.missing_packages,
        vec!["openbox", "smartmontools"]
    );

    assert!(
        render_package_install_commands(LinuxDistroFamily::Debian, &[])
            .unwrap()
            .is_empty()
    );
    let deb_cmd =
        render_package_install_commands(LinuxDistroFamily::Debian, &["openbox".into()]).unwrap();
    assert!(deb_cmd[0].contains("apt-get install -y --no-install-recommends openbox"));
    let fed_cmd =
        render_package_install_commands(LinuxDistroFamily::Fedora, &["openbox".into()]).unwrap();
    assert_eq!(fed_cmd, vec!["sudo dnf install -y openbox"]);
    let arch_cmd =
        render_package_install_commands(LinuxDistroFamily::Arch, &["openbox".into()]).unwrap();
    assert_eq!(
        arch_cmd,
        vec!["sudo pacman -S --needed --noconfirm openbox"]
    );
    assert!(
        render_package_install_commands(LinuxDistroFamily::Debian, &["openbox;id".into()]).is_err()
    );
}

#[test]
fn elevation_secret_redacts_wipes_renders_bash_valid_scripts_and_strips_batchmode() {
    let secret = SudoSecret::from_owned("SecretSudoPass!\n".to_string()).unwrap();
    assert_eq!(secret.as_bytes(), b"SecretSudoPass!");
    let dbg = format!("{secret:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("SecretSudoPass"));
    assert!(SudoSecret::from_owned("\n".to_string()).is_none());

    let mut wiped = "SensitiveToken".to_string();
    zeroize_string(&mut wiped);
    assert!(wiped.is_empty());

    assert_eq!(
        strip_sudo_prefixes("sudo -n systemctl restart foo && sudo ufw status"),
        "systemctl restart foo && ufw status"
    );

    let root_script = render_root_apply_script(
        Some("user"),
        Some("/home/user"),
        &[
            "sudo -n install -d \"$HOME/.local/share/sds-installer-stage/test\"".into(),
            "sudo loginctl enable-linger \"$USER\"".into(),
        ],
    );
    assert!(root_script.contains("SDS_TARGET_USER='user'"));
    assert!(root_script.contains("SDS_TARGET_HOME='/home/user'"));
    assert!(root_script.contains("$SDS_TARGET_HOME/.local/share/sds-installer-stage/test"));
    assert!(root_script.contains("$SDS_TARGET_USER"));
    assert!(!root_script.contains("sudo "));

    #[cfg(unix)]
    {
        let dir = tempdir().unwrap();
        let script_file = dir.path().join("apply-root.sh");
        std::fs::write(&script_file, &root_script).unwrap();
        let status = Command::new("bash")
            .arg("-n")
            .arg(&script_file)
            .status()
            .unwrap();
        assert!(status.success(), "apply-root.sh must pass bash -n");
    }

    let ssh_launcher = render_remote_ssh_terminal_launcher(
        &[
            "-o".into(),
            "BatchMode=yes".into(),
            "-o".into(),
            "KexAlgorithms=mlkem768x25519-sha256".into(),
        ],
        "user@linux-host",
        "sudo /bin/bash '/tmp/apply-root.sh'",
    );
    assert!(!ssh_launcher.contains("BatchMode=yes"));
    assert!(ssh_launcher.contains("mlkem768x25519-sha256"));
    #[cfg(not(target_os = "windows"))]
    {
        let dir = tempdir().unwrap();
        let launcher_file = dir.path().join("ssh-apply.sh");
        std::fs::write(&launcher_file, &ssh_launcher).unwrap();
        let status = Command::new("bash")
            .arg("-n")
            .arg(&launcher_file)
            .status()
            .unwrap();
        assert!(status.success(), "ssh terminal launcher must pass bash -n");
    }
}

#[test]
fn gui_and_tui_sudo_modal_masks_secrets_handles_keys_and_clears_passwords() {
    // 1. CLI flags for storage tools & hybrid sudo elevation parse cleanly
    use clap::Parser;
    let install_cli = Cli::try_parse_from([
        "sds-installer",
        "install-host",
        "--profile",
        "linux-virtual-x11",
        "--controller-ip",
        "192.168.1.10",
        "--with-storage-tools",
        "--execute-sudo",
        "--sudo-stdin",
        "--dry-run",
    ])
    .unwrap();
    match install_cli.command.unwrap() {
        Commands::InstallHost {
            with_storage_tools,
            execute_sudo,
            sudo_stdin,
            dry_run,
            ..
        } => {
            assert!(with_storage_tools);
            assert!(execute_sudo);
            assert!(sudo_stdin);
            assert!(dry_run);
        }
        other => panic!("unexpected parsed command: {other:?}"),
    }

    // 2. GuiApp opens sudo prompt banner from HostActionDone & clears secret on cancel
    let (mut gui, _task) = GuiApp::new(None);
    let _ = gui.update(GuiMsg::HostToggleStorageTools(true));
    assert!(gui.host.include_storage_tools);
    gui.busy = false;

    let _ = gui.update(GuiMsg::HostActionDone(Ok(ActionResult {
        ok: true,
        dry_run: false,
        summary: "Stage completed; sudo required".into(),
        installed_path: None,
        missing_packages_detected: vec!["openbox".into()],
        commands_executed_or_planned: Vec::new(),
        elevated_commands: vec!["sudo apt-get install -y openbox".into()],
        elevated_applied: false,
        needs_sudo_prompt: true,
        auth_error: None,
        sudo_target_label: Some("user@linux-host".into()),
        elevation_script_path: Some("/tmp/apply-root.sh".into()),
        terminal_launcher_path: Some("/tmp/ssh-apply.command".into()),
        probe_report: None,
        logs: Vec::new(),
    })));
    assert!(gui.sudo_prompt.is_some());
    let _ = gui.update(GuiMsg::SudoPasswordChanged("TopSudoSecret!".into()));
    assert_eq!(
        gui.sudo_prompt.as_ref().unwrap().password_input,
        "TopSudoSecret!"
    );
    let _ = gui.update(GuiMsg::SudoCancel);
    assert!(gui.sudo_prompt.is_none());

    // 3. TUI sudo modal allows typing `'t'` in passwords, masks characters, renders safely, and clears on Ctrl+U / Esc
    let mut tui = TuiApp::new(None);
    tui.sudo_prompt = Some(SudoPromptState {
        action: PendingSudoAction::HostSsh,
        target_label: "user@linux-host".into(),
        commands_summary: vec!["sudo apt-get install -y openbox".into()],
        script_path: Some("/tmp/apply-root.sh".into()),
        launcher_path: Some("/tmp/ssh-apply.sh".into()),
        error_message: None,
        password_input: String::new(),
    });
    for ch in ['t', 'e', 's', 't'] {
        handle_tui_key_for_test(
            &mut tui,
            KeyEvent {
                code: KeyCode::Char(ch),
                modifiers: KeyModifiers::NONE,
                kind: KeyEventKind::Press,
                state: KeyEventState::NONE,
            },
        );
    }
    assert_eq!(tui.sudo_prompt.as_ref().unwrap().password_input, "test");

    let backend = TestBackend::new(110, 42);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| render_tui_frame(f, &tui)).unwrap();
    let frame_str = buffer_to_string(&terminal);
    assert!(frame_str.contains("Sudo / Terminal Elevation"));
    assert!(frame_str.contains("****_"));
    assert!(frame_str.contains("Ctrl+T / F4"));
    assert!(!frame_str.contains("sudo password: test"));

    handle_tui_key_for_test(
        &mut tui,
        KeyEvent {
            code: KeyCode::Char('u'),
            modifiers: KeyModifiers::CONTROL,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        },
    );
    assert!(tui.sudo_prompt.as_ref().unwrap().password_input.is_empty());

    handle_tui_key_for_test(
        &mut tui,
        KeyEvent {
            code: KeyCode::Esc,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        },
    );
    assert!(tui.sudo_prompt.is_none());
}

#[test]
fn probe_remote_cert_lookup_script_handles_zsh_server_pem_and_sunshine_conf() {
    use sds_installer::probe::{
        default_remote_cert_lookup_script, explicit_remote_cert_lookup_script,
    };

    let script = default_remote_cert_lookup_script();
    assert!(script.starts_with("sh -c "));
    assert!(script.contains("server.pem"));
    assert!(script.contains("sunshine.conf"));

    let explicit = explicit_remote_cert_lookup_script("/etc/sds/custom-cert.pem");
    assert!(explicit.starts_with("sh -c "));
    let explicit_home = explicit_remote_cert_lookup_script("~/certs/host-cert.pem");
    assert!(explicit_home.starts_with("sh -c "));

    // Execute the exact default remote command under /bin/sh (and zsh when installed)
    let shells: Vec<&str> = ["sh", "zsh"]
        .into_iter()
        .filter(|sh| Command::new(sh).arg("-c").arg("exit 0").status().is_ok())
        .collect();
    assert!(!shells.is_empty());

    // 1. Empty HOME -> exits cleanly with code 42 (not a zsh glob-abort before the loop!)
    let empty_home = tempdir().unwrap();
    for sh in &shells {
        let out = Command::new(sh)
            .arg("-c")
            .arg(&script)
            .env("HOME", empty_home.path())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(42), "shell={sh}");
    }

    // 2. server.pem layout used by sds-host-a-sunshine -> finds public server.pem (never cakey.pem)
    let host_a_home = tempdir().unwrap();
    let host_a_dir = host_a_home.path().join(".config/sds-host-a-sunshine");
    std::fs::create_dir_all(&host_a_dir).unwrap();
    std::fs::write(host_a_dir.join("server.pem"), "HOSTA-SERVER-CERT").unwrap();
    std::fs::write(host_a_dir.join("cakey.pem"), "PRIVATE-KEY-MUST-NOT-READ").unwrap();
    for sh in &shells {
        let out = Command::new(sh)
            .arg("-c")
            .arg(&script)
            .env("HOME", host_a_home.path())
            .output()
            .unwrap();
        assert!(out.status.success(), "shell={sh}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "HOSTA-SERVER-CERT");
    }

    // 3. Custom `cert = ~/certs/public.pem` inside sunshine.conf (plus traversal/key guards)
    let conf_home = tempdir().unwrap();
    let conf_dir = conf_home.path().join(".config/sds-custom-sunshine");
    let cert_dir = conf_home.path().join("certs");
    std::fs::create_dir_all(&conf_dir).unwrap();
    std::fs::create_dir_all(&cert_dir).unwrap();
    std::fs::write(cert_dir.join("public.pem"), "CONF-PUBLIC-CERT").unwrap();
    std::fs::write(cert_dir.join("cakey.pem"), "SECRET").unwrap();
    std::fs::write(
        conf_dir.join("sunshine.conf"),
        "# comment\npkey = ~/certs/cakey.pem\ncert = ~/../evil.pem\ncert = ~/certs/cakey.pem\ncert = ~/certs/public.pem\n",
    )
    .unwrap();
    for sh in &shells {
        let out = Command::new(sh)
            .arg("-c")
            .arg(&script)
            .env("HOME", conf_home.path())
            .output()
            .unwrap();
        assert!(out.status.success(), "shell={sh}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "CONF-PUBLIC-CERT");
    }
}

#[tokio::test]
async fn gui_warning_colors_defaults_and_field_validation_errors_work() {
    use sds_installer::native_gui::overview_warning_color;
    use sds_installer::ui_state::{HostFormState, ProbePairFormState};

    // 1. Light-theme warning severity colors remain high-contrast and distinct
    let info_light = overview_warning_color("info");
    let warn_light = overview_warning_color("warning");
    let crit_light = overview_warning_color("critical");
    assert_ne!(
        (info_light.r, info_light.g, info_light.b),
        (crit_light.r, crit_light.g, crit_light.b)
    );
    assert_ne!(
        (warn_light.r, warn_light.g, warn_light.b),
        (crit_light.r, crit_light.g, crit_light.b)
    );
    assert!(info_light.b > info_light.r);
    assert!(crit_light.r > crit_light.b);

    // 2. Empty form validation identifies the exact missing field rather than generic error text
    let host_err = HostFormState::default()
        .to_host_config_params()
        .unwrap_err();
    assert!(host_err.contains("Controller IP"), "got: {host_err}");

    let ssh_err = HostFormState::default()
        .to_ssh_deploy_request(true)
        .unwrap_err();
    assert!(ssh_err.contains("SSH Target"), "got: {ssh_err}");

    let probe_err = ProbePairFormState::default()
        .to_probe_request()
        .unwrap_err();
    assert!(probe_err.contains("Host LAN IP"), "got: {probe_err}");

    // 3. GuiApp permanently enforces English title and Light iced theme
    let (gui, _task) = GuiApp::new(None);
    assert_eq!(gui.title(), "Secure Desktop Stream — Native Installer");
    assert_eq!(format!("{:?}", gui.iced_theme()), "Light");
}

#[test]
fn virtual_wayland_and_dual_display_bundles_and_packages_work() {
    use sds_installer::host_deps::{required_host_packages_with_dual, LinuxDistroFamily};

    let wl_only = generate_host_bundle(&HostConfigParams {
        tailnet_client_ips: Vec::new(),
        instance_name: "sds-wl".into(),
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
        firewall_backend: FirewallBackend::Auto,
        require_cnsa2: true,
        install_dir: None,
    })
    .unwrap();
    assert!(wl_only.files.contains_key("start-wayland.sh"));
    assert!(wl_only.files.contains_key("systemd/sds-wl-wayland.service"));
    assert!(!wl_only.files.contains_key("systemd/sds-wl-display.service"));
    assert!(!wl_only.files.contains_key("start-display.sh"));
    let wl_conf = &wl_only.files["sunshine.conf"].content;
    assert!(wl_conf.contains("capture = wlr"));
    assert!(
        wl_only.files["systemd/drop-ins/35-private-wayland-input.conf"]
            .content
            .contains("SUNSHINE_PRIVATE_WAYLAND_INPUT=%t/sds-wl-wayland/wayland-0")
    );
    assert!(!wl_only
        .files
        .contains_key("systemd/drop-ins/36-dual-display-default.conf"));
    let wl_sun = &wl_only.files["systemd/sds-wl-sunshine.service"].content;
    assert!(wl_sun.contains("WAYLAND_DISPLAY=%t/sds-wl-wayland/wayland-0"));
    assert!(!wl_sun.contains("SUNSHINE_PRIVATE_X11_INPUT=1"));

    let x11_dual = generate_host_bundle(&HostConfigParams {
        tailnet_client_ips: Vec::new(),
        instance_name: "sds-dual".into(),
        controller_ip: "192.168.10.20".into(),
        profile: HostProfileKind::LinuxVirtualX11,
        display: ":97".into(),
        resolution: "1920x1080".into(),
        encoder: EncoderKind::Auto,
        render_device: None,
        enable_clipboard: true,
        enable_file_transfer: true,
        enable_native_file_clipboard: true,
        enable_mic: true,
        enable_dual_display: true,
        desktop_privileges: DesktopPrivilegeMode::AllowSudo,
        firewall_backend: FirewallBackend::Auto,
        require_cnsa2: true,
        install_dir: None,
    })
    .unwrap();
    assert!(x11_dual.files.contains_key("start-wayland.sh"));
    assert!(x11_dual.files.contains_key("start-display.sh"));
    assert!(x11_dual
        .files
        .contains_key("systemd/sds-dual-wayland.service"));
    assert!(x11_dual
        .files
        .contains_key("systemd/sds-dual-display.service"));
    assert!(!x11_dual.files["sunshine.conf"]
        .content
        .contains("capture ="));
    assert!(
        x11_dual.files["systemd/drop-ins/36-dual-display-default.conf"]
            .content
            .contains("SUNSHINE_DEFAULT_DISPLAY_BACKEND=x11")
    );

    let wl_pkgs = required_host_packages_with_dual(
        HostProfileKind::LinuxVirtualWayland,
        FirewallBackend::Ufw,
        LinuxDistroFamily::Debian,
        false,
        false,
    );
    assert!(wl_pkgs.contains(&"labwc"));
    assert!(wl_pkgs.contains(&"wlr-randr"));
    assert!(!wl_pkgs.contains(&"xserver-xorg-video-dummy"));

    let dual_pkgs = required_host_packages_with_dual(
        HostProfileKind::LinuxVirtualWayland,
        FirewallBackend::Ufw,
        LinuxDistroFamily::Debian,
        false,
        true,
    );
    assert!(dual_pkgs.contains(&"labwc"));
    assert!(dual_pkgs.contains(&"xserver-xorg-video-dummy"));
}

#[test]
fn release_signing_manifest_roundtrip_and_tamper_rejection() {
    use sds_installer::signing::{
        compute_assets_manifest_sha256, load_or_create_signing_keypair, sign_release_manifest,
        verify_release_manifest_bytes, HostReleaseManifest,
    };

    let tmp = tempfile::TempDir::new().unwrap();
    let key_dir = tmp.path().join("keys");
    let (kp1, pub1) = load_or_create_signing_keypair(&key_dir).unwrap();
    let (_kp2, pub2) = load_or_create_signing_keypair(&key_dir).unwrap();
    assert_eq!(pub1, pub2, "keypair reload must be deterministic");

    let assets_dir = tmp.path().join("assets");
    std::fs::create_dir_all(assets_dir.join("web")).unwrap();
    std::fs::write(assets_dir.join("apps.json"), b"{\"apps\":[]}").unwrap();
    std::fs::write(assets_dir.join("web/index.html"), b"<html></html>").unwrap();
    let assets_hash_1 = compute_assets_manifest_sha256(&assets_dir).unwrap();
    let assets_hash_2 = compute_assets_manifest_sha256(&assets_dir).unwrap();
    assert_eq!(assets_hash_1, assets_hash_2);

    #[cfg(unix)]
    {
        let link_assets = tmp.path().join("assets-with-symlink");
        std::fs::create_dir_all(&link_assets).unwrap();
        std::os::unix::fs::symlink(assets_dir.join("apps.json"), link_assets.join("evil-link"))
            .unwrap();
        let sym_err = compute_assets_manifest_sha256(&link_assets).unwrap_err();
        assert!(sym_err.contains("symlink"), "got: {sym_err}");

        let sym_key_dir = tmp.path().join("sym-keys");
        std::os::unix::fs::symlink(&key_dir, &sym_key_dir).unwrap();
        let key_err = load_or_create_signing_keypair(&sym_key_dir)
            .err()
            .unwrap_or_default();
        assert!(key_err.contains("symlink"), "got: {key_err}");
    }

    let manifest = HostReleaseManifest {
        version: 1,
        source_repo: "dst0/Sunshine".into(),
        branch: "main".into(),
        commit: "49339115abcdef0123456789abcdef0123456789".into(),
        pr_head: None,
        build_version: "2026.1207.120000".into(),
        built_utc: "2026-12-07T12:00:00Z".into(),
        sunshine_sha256: "a".repeat(64),
        assets_manifest_sha256: assets_hash_1,
        archive_sha256: "b".repeat(64),
        archive_filename: "release-49339115.tar.gz".into(),
        signer_pubkey_hex: hex::encode(&pub1),
    };

    let (json_bytes, sig_bytes) = sign_release_manifest(&kp1, &manifest).unwrap();
    let verified = verify_release_manifest_bytes(&json_bytes, &sig_bytes, &pub1).unwrap();
    assert_eq!(verified, manifest);

    // Tampered manifest JSON must fail signature check
    let mut tampered_json = json_bytes.clone();
    tampered_json[0] = b' ';
    assert!(verify_release_manifest_bytes(&tampered_json, &sig_bytes, &pub1).is_err());

    // Tampered signature must fail
    let mut tampered_sig = sig_bytes.clone();
    tampered_sig[0] ^= 0xff;
    assert!(verify_release_manifest_bytes(&json_bytes, &tampered_sig, &pub1).is_err());

    // Wrong public key must fail
    let mut wrong_pub = pub1.clone();
    wrong_pub[0] ^= 0x01;
    assert!(verify_release_manifest_bytes(&json_bytes, &sig_bytes, &wrong_pub).is_err());

    // Traversal archive filename must fail validation before signing
    let mut unsafe_manifest = manifest;
    unsafe_manifest.archive_filename = "../evil.tar.gz".into();
    assert!(sign_release_manifest(&kp1, &unsafe_manifest).is_err());
}

#[test]
fn fleet_validators_ssh_config_and_inspect_parser_work() {
    use sds_installer::fleet::{
        parse_host_inspect_output, parse_ssh_config_text, resolve_sds_workspace_root,
        resolve_ssh_target_from_config,
    };
    use sds_installer::validation::{
        validate_build_version, validate_git_commit_hex, validate_systemd_unit_name,
        validate_unix_abs_path,
    };

    assert_eq!(
        validate_git_commit_hex("49339115ABCDEF01").unwrap(),
        "49339115abcdef01"
    );
    assert!(validate_git_commit_hex("abc").is_err());
    assert!(validate_git_commit_hex("not-hex!").is_err());

    assert_eq!(
        validate_build_version("2026.1207.220000+sds").unwrap(),
        "2026.1207.220000+sds"
    );
    assert!(validate_build_version("1.0;rm -rf /").is_err());

    assert_eq!(
        validate_unix_abs_path("/opt/secure-desktop-stream-hosta").unwrap(),
        "/opt/secure-desktop-stream-hosta"
    );
    assert!(validate_unix_abs_path("/").is_err());
    assert!(validate_unix_abs_path("relative/path").is_err());
    assert!(validate_unix_abs_path("/opt/../etc").is_err());

    assert_eq!(
        validate_systemd_unit_name("sds-hosta-sunshine.service").unwrap(),
        "sds-hosta-sunshine.service"
    );
    assert!(validate_systemd_unit_name("evil.service;id").is_err());
    assert!(validate_systemd_unit_name("sunshine").is_err());

    // SSH config resolver prefers real alias ("linux-host-a") over *-build / IdentityAgent none,
    // and ignores shared-option Host groups without HostName
    let ssh_cfg = r#"
Host linux-host-a linux-host-a-build 192.168.10.11 linux-host-b linux-host-b-alt
    HostKeyAlgorithms ssh-ed25519

Host linux-host-a-build
    HostName 192.168.10.11
    User operator
    IdentityAgent none

Host linux-host-a 192.168.10.11
    HostName 192.168.10.11
    User operator

Host linux-host-b linux-host-b-alt
    HostName 192.168.10.22
    User operator
    StrictHostKeyChecking yes

Host *
    ForwardAgent no
"#;
    let parsed_cfg = parse_ssh_config_text(ssh_cfg);
    assert_eq!(
        resolve_ssh_target_from_config("192.168.10.11", &parsed_cfg).as_deref(),
        Some("linux-host-a")
    );
    assert_eq!(
        resolve_ssh_target_from_config("192.168.10.22", &parsed_cfg).as_deref(),
        Some("linux-host-b")
    );
    assert_eq!(
        resolve_ssh_target_from_config("192.168.10.99", &parsed_cfg),
        None
    );

    // Inspect parser extracts fields and drops malformed values safely
    let good_sha = "c".repeat(64);
    let inspect_stdout = format!(
        "SERVICE=sds-hostb-sunshine.service\nDIR=/opt/secure-desktop-stream-hostb\nACTIVE=1\nBIN_SHA={good_sha}\n---BUILD-INFO---\ncommit=49339115abcdef0123456789abcdef0123456789\nbuild_version=2026.1201.100000\n"
    );
    let parsed_inspect = parse_host_inspect_output(&inspect_stdout);
    assert_eq!(
        parsed_inspect.service_name.as_deref(),
        Some("sds-hostb-sunshine.service")
    );
    assert_eq!(
        parsed_inspect.install_dir.as_deref(),
        Some("/opt/secure-desktop-stream-hostb")
    );
    assert!(parsed_inspect.service_active);
    assert_eq!(
        parsed_inspect.binary_sha256.as_deref(),
        Some(good_sha.as_str())
    );
    assert_eq!(
        parsed_inspect.commit.as_deref(),
        Some("49339115abcdef0123456789abcdef0123456789")
    );
    assert_eq!(parsed_inspect.version.as_deref(), Some("2026.1201.100000"));

    let bad_inspect =
        parse_host_inspect_output("SERVICE=bad_unit\nDIR=/opt/../evil\nACTIVE=0\nBIN_SHA=short\n");
    assert_eq!(bad_inspect.service_name, None);
    assert_eq!(bad_inspect.install_dir, None);
    assert!(!bad_inspect.service_active);
    assert_eq!(bad_inspect.binary_sha256, None);

    // resolve_sds_workspace_root climbs out of wt/<name> to real workspace root
    let ws = tempfile::TempDir::new().unwrap();
    let ws_root = ws.path();
    std::fs::create_dir_all(ws_root.join("sunshine/.git")).unwrap();
    std::fs::create_dir_all(ws_root.join("moonlight-qt/.git")).unwrap();
    std::fs::create_dir_all(ws_root.join("wt/sunshine-fleet-update")).unwrap();
    let climbed = resolve_sds_workspace_root(Some(&ws_root.join("wt/sunshine-fleet-update")));
    assert_eq!(
        climbed.map(|p| std::fs::canonicalize(p).unwrap()),
        Some(std::fs::canonicalize(ws_root).unwrap())
    );
}

#[tokio::test]
async fn fleet_update_refuses_unreviewed_and_supports_offline_dry_run() {
    use sds_installer::fleet::{
        collect_fleet_status, run_fleet_update, FleetHostSpec, FleetUpdateRequest,
    };
    use sds_installer::installer_ops::InstallScope;

    let tmp = tempfile::TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(ws.join("installer")).unwrap();
    std::fs::create_dir_all(ws.join("tools")).unwrap();
    std::fs::write(ws.join("FORKS.md"), "forks\n").unwrap();

    // Helper creating a bare git remote + local clone with refs/remotes/origin/main
    let init_repo_pair = |sub_name: &str| {
        let bare = tmp.path().join(format!("{sub_name}.git"));
        let local = ws.join(sub_name);
        std::process::Command::new("git")
            .args([
                "init",
                "--bare",
                "--initial-branch=main",
                bare.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["init", "--initial-branch=main", local.to_str().unwrap()])
            .output()
            .unwrap();
        for args in [
            vec!["config", "user.name", "Test"],
            vec!["config", "user.email", "test@localhost.invalid"],
        ] {
            std::process::Command::new("git")
                .arg("-C")
                .arg(&local)
                .args(&args)
                .output()
                .unwrap();
        }
        if sub_name == "sunshine" {
            std::fs::write(
                local.join("CMakeLists.txt"),
                "cmake_minimum_required(VERSION 3.20)\n",
            )
            .unwrap();
        } else {
            std::fs::write(local.join("moonlight-qt.pro"), "TEMPLATE = subdirs\n").unwrap();
        }
        std::process::Command::new("git")
            .arg("-C")
            .arg(&local)
            .args(["add", "."])
            .output()
            .unwrap();
        std::process::Command::new("git")
            .arg("-C")
            .arg(&local)
            .args(["commit", "-m", "init"])
            .output()
            .unwrap();
        std::process::Command::new("git")
            .arg("-C")
            .arg(&local)
            .args(["remote", "add", "origin", bare.to_str().unwrap()])
            .output()
            .unwrap();
        let push_out = std::process::Command::new("git")
            .arg("-C")
            .arg(&local)
            .args(["push", "-u", "origin", "main"])
            .output()
            .unwrap();
        assert!(
            push_out.status.success(),
            "git push failed: {}",
            String::from_utf8_lossy(&push_out.stderr)
        );
        local
    };

    let sunshine_dir = init_repo_pair("sunshine");
    let _client_dir = init_repo_pair("moonlight-qt");
    let expected_sha = String::from_utf8(
        std::process::Command::new("git")
            .arg("-C")
            .arg(&sunshine_dir)
            .args(["rev-parse", "origin/main"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();

    let host = FleetHostSpec {
        uuid: "11111111-2222-3333-4444-555555555555".into(),
        name: "linux-host-a".into(),
        host_ip: "127.0.0.1".into(),
        ssh_target: Some("linux-host-a".into()),
        https_port: Some(47984),
        pinned_cert_sha256: None,
        install_dir: Some("/opt/secure-desktop-stream-hosta".into()),
        service_name: Some("sds-hosta-sunshine.service".into()),
        current_commit_hint: Some("1111111111111111".into()),
        current_version_hint: Some("2026.1201.0".into()),
        host_os: None,
    };

    // Unreviewed working-tree builds must be refused hard
    let unreviewed_req = FleetUpdateRequest {
        repo_root: Some(ws.clone()),
        hosts: vec![host.clone()],
        include_hosts: true,
        include_client: false,
        build_ssh: Some("linux-host-a".into()),
        cpus: 2,
        run_host_tests: false,
        allow_unreviewed: true,
        no_fetch: true,
        dry_run: true,
        force: false,
        strict_ssh_host_key: false,
        client_scope: InstallScope::User,
        dest_app: None,
        moonlight_pid: None,
        cancel_file: None,
    };
    let err = run_fleet_update(&unreviewed_req, None).await.unwrap_err();
    assert!(err.contains("unreviewed"), "got: {err}");

    // Dry-run resolves reviewed origin/main target cleanly without touching SSH/builds
    let dry_req = FleetUpdateRequest {
        allow_unreviewed: false,
        ..unreviewed_req
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let res = run_fleet_update(&dry_req, Some(tx)).await.unwrap();
    assert!(res.ok);
    assert!(res.dry_run);
    assert_eq!(
        res.target_sunshine_commit.as_deref(),
        Some(expected_sha.as_str())
    );
    assert_eq!(res.host_results.len(), 1);
    assert_eq!(res.host_results[0].status, "dry_run");
    let mut saw_dry_event = false;
    while let Ok(ev) = rx.try_recv() {
        if ev.phase == "summary" && ev.status == "ok" && ev.message.contains("Dry-run validated") {
            saw_dry_event = true;
        }
    }
    assert!(saw_dry_event);

    let report = collect_fleet_status(
        Some(&ws),
        &[],
        Some("linux-host-a"),
        true,
        false,
        InstallScope::User,
        Some(&tmp.path().join("nonexistent/Moonlight Secure Desktop.app")),
    )
    .await;
    assert_eq!(
        report.target_sunshine_commit.as_deref(),
        Some(expected_sha.as_str())
    );
}

#[tokio::test]
async fn fleet_update_security_rejections_work() {
    use flate2::{write::GzEncoder, Compression};
    use sds_installer::fleet::{
        apply_macos_client_swap, parse_ssh_config_text, resolve_ssh_target_from_config,
        run_fleet_update, save_host_ssh_override, validate_release_tarball_entries,
        validate_safe_host_install_dir, FleetHostSpec, FleetUpdateRequest,
    };
    use sds_installer::installer_ops::InstallScope;
    use sds_installer::signing::{
        load_or_create_signing_keypair, sign_release_manifest, HostReleaseManifest,
    };

    // 1. Public IP rejection
    let pub_err = save_host_ssh_override(
        "11111111-2222-3333-4444-555555555555",
        "8.8.8.8",
        "user@192.168.10.1",
        None,
        None,
    )
    .unwrap_err();
    assert!(
        pub_err.contains("non-LAN") || pub_err.contains("public"),
        "got: {pub_err}"
    );

    // 2. Unsafe host install dir rejection
    assert!(validate_safe_host_install_dir("/usr/bin").is_err());
    assert!(validate_safe_host_install_dir("/opt/").is_err());
    assert!(validate_safe_host_install_dir("/opt/secure-desktop-stream-hosta").is_ok());

    // 3. Invalid manifest fields rejected
    let tmp = tempfile::tempdir().unwrap();
    let (kp, pub_bytes) = load_or_create_signing_keypair(tmp.path()).unwrap();
    let bad_manifest = HostReleaseManifest {
        version: 1,
        source_repo: "dst0/Sunshine\nrm -rf /".into(),
        branch: "main".into(),
        commit: "d1c746c8".into(),
        pr_head: None,
        build_version: "2026.1208.010000".into(),
        built_utc: "2026-12-08T01:00:00Z".into(),
        sunshine_sha256: "a".repeat(64),
        assets_manifest_sha256: "b".repeat(64),
        archive_sha256: "c".repeat(64),
        archive_filename: "-evil.tar.gz".into(),
        signer_pubkey_hex: hex::encode(&pub_bytes),
    };
    assert!(sign_release_manifest(&kp, &bad_manifest).is_err());

    // 4. Shared SSH Host block without HostName must not override real Host entries
    let entries = parse_ssh_config_text(
        "Host linux-host-a linux-host-b\n  HostKeyAlgorithms ssh-ed25519\nHost linux-host-b\n  HostName 192.168.10.22\n  User operator\n",
    );
    assert_eq!(
        resolve_ssh_target_from_config("192.168.10.22", &entries).as_deref(),
        Some("linux-host-b")
    );
    assert_eq!(
        resolve_ssh_target_from_config("192.168.10.99", &entries),
        None
    );

    // 5. Tarball containing a symlink must be rejected
    let bad_tar = tmp.path().join("bad-symlink.tar.gz");
    {
        let file = std::fs::File::create(&bad_tar).unwrap();
        let enc = GzEncoder::new(file, Compression::default());
        let mut tar = tar::Builder::new(enc);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_cksum();
        tar.append_link(&mut header, "sunshine", "/etc/passwd")
            .unwrap();
        tar.finish().unwrap();
    }
    let tar_err = validate_release_tarball_entries(&bad_tar).unwrap_err();
    assert!(
        tar_err.contains("disallowed archive entry type"),
        "got: {tar_err}"
    );

    // 5b. Valid GNU tar directory entries with trailing '/' (e.g. 'assets/') must be accepted,
    // while double slashes ('assets//') remain rejected
    let good_tar = tmp.path().join("good-release.tar.gz");
    {
        let file = std::fs::File::create(&good_tar).unwrap();
        let enc = GzEncoder::new(file, Compression::default());
        let mut tar = tar::Builder::new(enc);
        let src_dir = tmp.path().join("src-dir");
        std::fs::create_dir_all(src_dir.join("assets/web")).unwrap();
        std::fs::write(src_dir.join("sunshine"), b"ELF").unwrap();
        std::fs::write(src_dir.join("assets/web/index.html"), b"ok").unwrap();
        std::fs::write(src_dir.join("SHA256SUMS"), b"deadbeef  sunshine\n").unwrap();

        tar.append_path_with_name(src_dir.join("sunshine"), "sunshine")
            .unwrap();
        tar.append_dir("assets/", src_dir.join("assets")).unwrap();
        tar.append_dir("assets/web/", src_dir.join("assets/web"))
            .unwrap();
        tar.append_path_with_name(
            src_dir.join("assets/web/index.html"),
            "assets/web/index.html",
        )
        .unwrap();
        tar.append_path_with_name(src_dir.join("SHA256SUMS"), "SHA256SUMS")
            .unwrap();
        tar.finish().unwrap();
    }
    validate_release_tarball_entries(&good_tar).unwrap();

    assert!(sds_installer::validation::validate_relative_archive_path("assets//").is_err());
    let bad_top_tar = tmp.path().join("bad-top.tar.gz");
    {
        let file = std::fs::File::create(&bad_top_tar).unwrap();
        let enc = GzEncoder::new(file, Compression::default());
        let mut tar = tar::Builder::new(enc);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Directory);
        hdr.set_mode(0o755);
        hdr.set_size(0);
        hdr.set_cksum();
        tar.append_data(&mut hdr, "unexpected/", std::io::empty())
            .unwrap();
        tar.finish().unwrap();
    }
    let bad_top_err = validate_release_tarball_entries(&bad_top_tar).unwrap_err();
    assert!(
        bad_top_err.contains("Unexpected top-level entry"),
        "got: {bad_top_err}"
    );

    // 6. Non-.app destination rejected by macOS client swap
    if cfg!(target_os = "macos") {
        let non_app = tmp.path().join("NotAnAppBundle");
        let swap_err =
            apply_macos_client_swap(&tmp.path().join("staged.app"), &non_app, None, false)
                .unwrap_err();
        assert!(swap_err.contains(".app"), "got: {swap_err}");
    }

    // 7. Invalid --build-ssh must fail explicitly rather than falling back to another host
    let bad_ssh_req = FleetUpdateRequest {
        repo_root: None,
        hosts: vec![FleetHostSpec {
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            name: "host1".into(),
            host_ip: "127.0.0.1".into(),
            ssh_target: Some("linux-host-a".into()),
            https_port: Some(47984),
            pinned_cert_sha256: None,
            install_dir: None,
            service_name: None,
            current_commit_hint: None,
            current_version_hint: None,
            host_os: None,
        }],
        include_hosts: true,
        include_client: false,
        build_ssh: Some("-oProxyCommand=id".into()),
        cpus: 2,
        run_host_tests: false,
        allow_unreviewed: false,
        no_fetch: true,
        dry_run: true,
        force: false,
        strict_ssh_host_key: false,
        client_scope: InstallScope::User,
        dest_app: None,
        moonlight_pid: None,
        cancel_file: None,
    };
    let bssh_err = run_fleet_update(&bad_ssh_req, None).await.unwrap_err();
    assert!(bssh_err.contains("Invalid --build-ssh"), "got: {bssh_err}");
}

#[test]
fn dual_display_session_type_display_validation_and_wayland_readiness_work() {
    let base =
        |profile: HostProfileKind, enable_dual_display: bool, display: &str| HostConfigParams {
            tailnet_client_ips: Vec::new(),
            instance_name: "sds-test".into(),
            controller_ip: "192.168.10.20".into(),
            profile,
            display: display.into(),
            resolution: "1920x1080".into(),
            encoder: EncoderKind::Auto,
            render_device: None,
            enable_clipboard: true,
            enable_file_transfer: true,
            enable_native_file_clipboard: true,
            enable_mic: true,
            enable_dual_display,
            desktop_privileges: DesktopPrivilegeMode::AllowSudo,
            firewall_backend: FirewallBackend::Auto,
            require_cnsa2: true,
            install_dir: None,
        };

    // 1. linux-virtual-x11 --dual-display sets XDG_SESSION_TYPE=x11; linux-virtual-wayland sets wayland
    let x11_dual =
        generate_host_bundle(&base(HostProfileKind::LinuxVirtualX11, true, ":97")).unwrap();
    let x11_sun = &x11_dual.files["systemd/sds-test-sunshine.service"].content;
    assert!(x11_sun.contains("Environment=XDG_SESSION_TYPE=x11"));
    assert!(x11_sun.contains("Environment=WAYLAND_DISPLAY=%t/sds-test-wayland/wayland-0"));
    assert!(x11_sun.contains("Environment=DISPLAY=:97 XAUTHORITY=%t/sds-test-display/Xauthority"));
    assert!(x11_dual
        .security_notes
        .iter()
        .any(|n| n.starts_with("Display units omit NoNewPrivileges")));

    let wl_dual =
        generate_host_bundle(&base(HostProfileKind::LinuxVirtualWayland, true, ":97")).unwrap();
    let wl_sun = &wl_dual.files["systemd/sds-test-sunshine.service"].content;
    assert!(wl_sun.contains("Environment=XDG_SESSION_TYPE=wayland"));
    assert!(wl_dual
        .security_notes
        .iter()
        .any(|n| n.starts_with("Display units omit NoNewPrivileges")));

    // 2. start-wayland.sh includes pcmanfm-qt/lxqt-panel early liveness check and passes bash -n
    let start_wl = &wl_dual.files["start-wayland.sh"].content;
    assert!(start_wl.contains("desktop_pid=$!"));
    assert!(start_wl.contains("panel_pid=$!"));
    assert!(start_wl.contains("kill -0 \"$wl_pid\" \"$desktop_pid\" \"$panel_pid\""));
    let dir = tempdir().unwrap();
    let wl_script = dir.path().join("start-wayland.sh");
    std::fs::write(&wl_script, start_wl).unwrap();
    let bash_check = Command::new("bash")
        .arg("-n")
        .arg(&wl_script)
        .status()
        .unwrap();
    assert!(
        bash_check.success(),
        "bash -n must pass for start-wayland.sh"
    );

    // 3. X11 display validation only runs when virtual X11 display generation is active
    assert!(generate_host_bundle(&base(HostProfileKind::LinuxVirtualWayland, false, ":0")).is_ok());
    assert!(generate_host_bundle(&base(HostProfileKind::LinuxPhysicalX11, false, ":0")).is_ok());
    assert!(generate_host_bundle(&base(HostProfileKind::LinuxPhysicalGnome, false, ":0")).is_ok());
    assert!(generate_host_bundle(&base(HostProfileKind::WindowsHost, false, "")).is_ok());
    assert!(generate_host_bundle(&base(HostProfileKind::LinuxVirtualX11, false, ":0")).is_err());
    assert!(generate_host_bundle(&base(HostProfileKind::LinuxVirtualWayland, true, ":0")).is_err());

    let mut form = HostFormState {
        controller_ip: "192.168.10.20".into(),
        profile: HostProfileKind::LinuxVirtualWayland,
        enable_dual_display: false,
        display: ":0".into(),
        ..Default::default()
    };
    assert!(form.to_host_config_params().is_ok());
    form.enable_dual_display = true;
    assert!(form.to_host_config_params().is_err());
}

#[test]
fn preflight_uses_default_dual_display_x11_deps_for_virtual_wayland() {
    use sds_installer::host_deps::{
        detect_local_linux_deps_with_dual, required_host_packages_with_dual, LinuxDistroFamily,
    };

    assert!(HostProfileKind::LinuxVirtualWayland.default_dual_display());
    assert!(!HostProfileKind::LinuxVirtualX11.default_dual_display());

    let preflight_pkgs = required_host_packages_with_dual(
        HostProfileKind::LinuxVirtualWayland,
        FirewallBackend::Auto,
        LinuxDistroFamily::Debian,
        false,
        HostProfileKind::LinuxVirtualWayland.default_dual_display(),
    );
    assert!(preflight_pkgs.contains(&"labwc"));
    assert!(preflight_pkgs.contains(&"xserver-xorg-core"));
    assert!(preflight_pkgs.contains(&"xserver-xorg-video-dummy"));

    let expected = detect_local_linux_deps_with_dual(
        HostProfileKind::LinuxVirtualWayland,
        FirewallBackend::Auto,
        HostProfileKind::LinuxVirtualWayland.default_dual_display(),
    );
    let report = collect_preflight(None);
    if let Some(linux) = report.linux {
        assert_eq!(linux.missing_host_packages, expected.missing_host_packages);
    } else {
        // On non-Linux hosts, fallback probe check still exercises dual-display X11 package detection.
        let non_dual = detect_local_linux_deps_with_dual(
            HostProfileKind::LinuxVirtualWayland,
            FirewallBackend::Auto,
            false,
        );
        assert!(expected.missing_host_packages.len() >= non_dual.missing_host_packages.len());
    }
}

#[test]
fn host_deps_binary_probes_distinguish_alternative_paths_from_multi_tool_packages() {
    use sds_installer::host_deps::{package_binary_probes, package_probes_satisfied};

    let qt6_probes = package_binary_probes("qt6-wayland");
    assert!(qt6_probes
        .contains(&"/usr/lib/aarch64-linux-gnu/qt6/plugins/platforms/libqwayland-generic.so"));

    // Single-artifact multi-path packages succeed when any single path exists.
    assert!(package_probes_satisfied("qt6-wayland", |p| {
        p == "/usr/lib/aarch64-linux-gnu/qt6/plugins/platforms/libqwayland-generic.so"
    }));
    assert!(!package_probes_satisfied("qt6-wayland", |_| false));

    assert!(package_probes_satisfied("xserver-xorg-video-dummy", |p| {
        p == "/usr/lib64/xorg/modules/drivers/dummy_drv.so"
    }));
    assert!(!package_probes_satisfied(
        "xserver-xorg-video-dummy",
        |_| false
    ));

    assert!(package_probes_satisfied("xserver-xorg-core", |p| p == "Xorg"));
    assert!(package_probes_satisfied("ufw", |p| p == "ufw"));
    assert!(package_probes_satisfied("nftables", |p| p == "nft"));
    assert!(package_probes_satisfied("xdg-desktop-portal", |p| {
        p == "/usr/libexec/xdg-desktop-portal"
    }));
    assert!(!package_probes_satisfied("xdg-desktop-portal", |_| false));
    assert!(package_probes_satisfied("xdg-desktop-portal-gnome", |p| {
        p == "/usr/lib/xdg-desktop-portal-gnome"
    }));
    assert!(!package_probes_satisfied(
        "xdg-desktop-portal-gnome",
        |_| false
    ));

    // Multi-tool packages still require every distinct tool to exist.
    assert!(!package_probes_satisfied("x11-utils", |p| {
        matches!(p, "xdpyinfo" | "xwininfo")
    }));
    assert!(package_probes_satisfied("x11-utils", |p| {
        matches!(p, "xdpyinfo" | "xwininfo" | "xprop")
    }));
    assert!(!package_probes_satisfied("x11-xserver-utils", |p| {
        p == "xrandr"
    }));
    assert!(package_probes_satisfied("x11-xserver-utils", |p| {
        matches!(p, "xrandr" | "xset")
    }));
    assert!(!package_probes_satisfied("pipewire", |p| p == "pipewire"));
    assert!(package_probes_satisfied("pipewire", |p| {
        matches!(p, "pipewire" | "wpctl")
    }));

    // Unknown package with no defined probes is not flagged missing.
    assert!(package_probes_satisfied("lxqt-menu-data", |_| false));
}

#[tokio::test]
async fn obsolete_sunshine_and_wayland_dropins_cleaned_on_profile_switches() {
    use sds_installer::installer_ops::{
        remove_stale_sunshine_dropins, stale_sunshine_display_dropins,
    };

    let make_bundle = |profile: HostProfileKind, dual: bool| {
        generate_host_bundle(&HostConfigParams {
            tailnet_client_ips: Vec::new(),
            instance_name: "sds-switch".into(),
            controller_ip: "192.168.10.20".into(),
            profile,
            display: ":97".into(),
            resolution: "1920x1080".into(),
            encoder: EncoderKind::Auto,
            render_device: None,
            enable_clipboard: true,
            enable_file_transfer: true,
            enable_native_file_clipboard: true,
            enable_mic: true,
            enable_dual_display: dual,
            desktop_privileges: DesktopPrivilegeMode::AllowSudo,
            firewall_backend: FirewallBackend::Auto,
            require_cnsa2: true,
            install_dir: None,
        })
        .unwrap()
    };

    // 1. Stale drop-in lists across profile switches
    let wl_dual = make_bundle(HostProfileKind::LinuxVirtualWayland, true);
    assert_eq!(
        stale_sunshine_display_dropins(&wl_dual),
        vec!["36-dual-display-wayland-default.conf"]
    );

    let wl_only = make_bundle(HostProfileKind::LinuxVirtualWayland, false);
    assert_eq!(
        stale_sunshine_display_dropins(&wl_only),
        vec![
            "30-private-x11-input.conf",
            "36-dual-display-default.conf",
            "36-dual-display-wayland-default.conf",
        ]
    );

    let x11_only = make_bundle(HostProfileKind::LinuxVirtualX11, false);
    assert_eq!(
        stale_sunshine_display_dropins(&x11_only),
        vec![
            "35-private-wayland-input.conf",
            "36-dual-display-default.conf",
            "36-dual-display-wayland-default.conf",
        ]
    );

    let phys_x11 = make_bundle(HostProfileKind::LinuxPhysicalX11, false);
    assert_eq!(
        stale_sunshine_display_dropins(&phys_x11),
        vec![
            "20-private-audio.conf",
            "30-private-x11-input.conf",
            "35-private-wayland-input.conf",
            "36-dual-display-default.conf",
            "36-dual-display-wayland-default.conf",
        ]
    );

    let phys_gnome = make_bundle(HostProfileKind::LinuxPhysicalGnome, false);
    assert_eq!(
        stale_sunshine_display_dropins(&phys_gnome),
        vec![
            "20-private-audio.conf",
            "30-private-x11-input.conf",
            "35-private-wayland-input.conf",
            "36-dual-display-default.conf",
            "36-dual-display-wayland-default.conf",
        ]
    );

    // 2. Filesystem cleanup preserves active/unrelated drop-ins and removes obsolete ones
    let dir = tempdir().unwrap();
    let home = dir.path();
    let emit = ProgressEmitter::new(None);
    let sun_d = home.join(".config/systemd/user/sds-switch-sunshine.service.d");
    std::fs::create_dir_all(&sun_d).unwrap();
    for name in [
        "20-private-audio.conf",
        "30-private-x11-input.conf",
        "35-private-wayland-input.conf",
        "36-dual-display-default.conf",
        "36-dual-display-wayland-default.conf",
        "40-native-file-clipboard.conf",
    ] {
        std::fs::write(sun_d.join(name), "[Service]\n").unwrap();
    }

    let removed_wl = remove_stale_sunshine_dropins(home, &wl_only, &emit).unwrap();
    assert_eq!(
        removed_wl,
        vec![
            "30-private-x11-input.conf",
            "36-dual-display-default.conf",
            "36-dual-display-wayland-default.conf",
        ]
    );
    assert!(sun_d.join("35-private-wayland-input.conf").exists());
    assert!(sun_d.join("20-private-audio.conf").exists());
    assert!(sun_d.join("40-native-file-clipboard.conf").exists());

    // 3. Also verify 50-no-new-privileges.conf cleanup on <instance>-wayland.service.d/
    let wl_d = home.join(".config/systemd/user/sds-switch-wayland.service.d");
    std::fs::create_dir_all(&wl_d).unwrap();
    let wl_nnp = wl_d.join("50-no-new-privileges.conf");
    std::fs::write(&wl_nnp, "[Service]\nNoNewPrivileges=true\n").unwrap();
    assert!(remove_stale_nnp_dropin(home, "sds-switch", &emit).unwrap());
    assert!(!wl_nnp.exists());

    // 4. Dry-run plans (local + SSH) include obsolete Sunshine drop-in cleanup
    let cfg_wl_only = HostConfigParams {
        tailnet_client_ips: Vec::new(),
        instance_name: "sds-switch".into(),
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
        firewall_backend: FirewallBackend::Auto,
        require_cnsa2: true,
        install_dir: None,
    };
    let local_dry = install_host_local(
        &LocalHostInstallRequest {
            config: cfg_wl_only.clone(),
            archive_path: None,
            archive_sha256: None,
            from_source: false,
            repo_root: None,
            include_storage_tools: false,
            execute_sudo: false,
            auto_deps: false,
            dry_run: true,
            pqc_manifest_path: None,
            pqc_sig_bundle_path: None,
            pqc_trust_policy_path: None,
            require_pqc_manifest: false,
        },
        &emit,
    )
    .await
    .unwrap();
    assert!(local_dry
        .commands_executed_or_planned
        .iter()
        .any(|c| c.contains("30-private-x11-input.conf")
            && c.contains("36-dual-display-wayland-default.conf")));

    let ssh_dry = deploy_host_ssh(
        &SshDeployRequest {
            ssh_target: "user@linux-host".into(),
            host_ip: "192.168.10.50".into(),
            require_pq_ssh: true,
            strict_ssh_host_key: false,
            config: cfg_wl_only,
            archive_path: None,
            archive_sha256: None,
            include_storage_tools: false,
            execute_sudo: false,
            auto_deps: false,
            dry_run: true,
            pqc_manifest_path: None,
            pqc_sig_bundle_path: None,
            pqc_trust_policy_path: None,
            require_pqc_manifest: false,
        },
        &emit,
    )
    .await
    .unwrap();
    assert!(ssh_dry
        .commands_executed_or_planned
        .iter()
        .any(|c| c.contains("30-private-x11-input.conf")
            && c.contains("36-dual-display-wayland-default.conf")));
}

#[test]
fn windows_host_script_is_rendered_from_the_shared_profile() {
    let render = |enable_mic: bool, install_dir: Option<&str>| {
        generate_host_bundle(&HostConfigParams {
            tailnet_client_ips: Vec::new(),
            instance_name: "sds-win".into(),
            profile: HostProfileKind::WindowsHost,
            controller_ip: "192.168.10.20".into(),
            display: ":0".into(),
            resolution: "1920x1080".into(),
            encoder: EncoderKind::Auto,
            render_device: None,
            enable_clipboard: true,
            enable_file_transfer: true,
            enable_native_file_clipboard: true,
            enable_mic,
            enable_dual_display: false,
            desktop_privileges: DesktopPrivilegeMode::AllowSudo,
            firewall_backend: FirewallBackend::Auto,
            require_cnsa2: true,
            install_dir: install_dir.map(str::to_string),
        })
        .unwrap()
        .files["configure-windows-host.ps1"]
            .content
            .clone()
    };

    let script = render(true, None);
    let profile = include_str!("../../profiles/windows-host/configure-windows-host.ps1");
    assert!(script.contains("[string[]]$ControllerIp = @('192.168.10.20'),"));
    assert!(script.contains(
        r"[string]$InstallDir = '%LOCALAPPDATA%\Programs\SecureDesktopStream\Sunshine',"
    ));
    assert!(script.contains("[bool]$EnableMic = $true,"));
    assert!(!script.contains("$ControllerIp = @(),"));
    // Everything after the param block is the profile script verbatim.
    let body = |s: &str| s[s.find("$ErrorActionPreference").unwrap()..].to_string();
    assert_eq!(body(&script), body(&profile.replace("\r\n", "\n")));

    for rule in [
        "SDS-Block-WebUI-47990",
        "SDS-Block-Pairing-47989",
        "SDS-Block-NonController-TCP",
        "SDS-Block-NonController-UDP",
        "SDS-Block-Sunshine-NonController-In",
        "SDS-Block-Sunshine-NonLAN-Out",
        "SDS-Allow-HTTPS-47984",
        "SDS-Allow-RTSP-48010",
        "SDS-Allow-Stream-UDP",
        "SDS-Allow-Mic-48002",
    ] {
        assert!(script.contains(rule), "missing firewall rule {rule}");
    }
    // Outbound: every non-LAN IPv4 range is blocked and none of the LAN ranges is.
    for range in [
        "'0.0.0.0-9.255.255.255'",
        "'11.0.0.0-126.255.255.255'",
        "'128.0.0.0-169.253.255.255'",
        "'169.255.0.0-172.15.255.255'",
        "'172.32.0.0-192.167.255.255'",
        "'192.169.0.0-255.255.255.255'",
    ] {
        assert!(script.contains(range), "missing non-LAN range {range}");
    }
    assert!(script.contains("Test-LanAddress"));
    assert!(script.contains("Disable-NetFirewallRule"));
    assert!(script.contains("Enable-NetFirewallRule"));

    let no_mic = render(false, Some(r"C:\SDS\Sunshine"));
    assert!(no_mic.contains("[bool]$EnableMic = $false,"));
    assert!(no_mic.contains(r"[string]$InstallDir = 'C:\SDS\Sunshine',"));
}

#[test]
fn windows_host_strict_lan_validation_ipv6_config_and_ps1_guards_work() {
    let make_params = |profile: HostProfileKind, controller_ip: &str| HostConfigParams {
        tailnet_client_ips: Vec::new(),
        instance_name: "sds-win".into(),
        profile,
        controller_ip: controller_ip.into(),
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
        firewall_backend: FirewallBackend::Auto,
        require_cnsa2: true,
        install_dir: None,
    };

    // 1. WindowsHost strictly rejects CGNAT, loopback, and public IPs
    for rejected in [
        "100.64.0.10",
        "100.127.255.1",
        "127.0.0.1",
        "::1",
        "8.8.8.8",
    ] {
        let err =
            generate_host_bundle(&make_params(HostProfileKind::WindowsHost, rejected)).unwrap_err();
        assert!(
            err.contains("LAN address"),
            "expected LAN rejection for {rejected}, got: {err}"
        );
    }

    // 2. WindowsHost accepts RFC1918, link-local, IPv6 ULA, and IPv6 link-local
    for accepted in [
        "10.0.0.5",
        "172.16.1.2",
        "192.168.10.20",
        "169.254.1.2",
        "fd00::1",
        "fe80::1",
    ] {
        assert!(
            generate_host_bundle(&make_params(HostProfileKind::WindowsHost, accepted)).is_ok(),
            "expected WindowsHost to accept {accepted}"
        );
    }

    // 3. IPv6 controller_ip emits `address_family = both` in sunshine.conf (and IPv4 does not)
    let win_v6 =
        generate_host_bundle(&make_params(HostProfileKind::WindowsHost, "fd00::1")).unwrap();
    assert!(win_v6.files["sunshine.conf"]
        .content
        .contains("address_family = both\n"));
    let linux_v6 =
        generate_host_bundle(&make_params(HostProfileKind::LinuxVirtualX11, "fd00::1")).unwrap();
    assert!(linux_v6.files["sunshine.conf"]
        .content
        .contains("address_family = both\n"));
    let win_v4 =
        generate_host_bundle(&make_params(HostProfileKind::WindowsHost, "192.168.10.20")).unwrap();
    assert!(!win_v4.files["sunshine.conf"]
        .content
        .contains("address_family"));

    // 4. Rendered IPv6-only configure-windows-host.ps1 preserves array types and pairing/ACL guards
    let ps1 = &win_v6.files["configure-windows-host.ps1"].content;
    assert!(ps1.contains("[string[]]$ControllerIp = @('fd00::1'),"));
    assert!(ps1.contains("return , $ranges"));
    assert!(ps1.contains("Get-NonControllerRange"));
    assert!(ps1.contains("[string[]]@("));
    assert!(ps1.contains("if ($OpenPairing -and $ClosePairing)"));

    let close_pos = ps1.find("if ($ClosePairing)").unwrap();
    let ctrl_check_pos = ps1.find("At least one -ControllerIp is required.").unwrap();
    assert!(
        close_pos < ctrl_check_pos,
        "-ClosePairing must run before ControllerIp requirement check"
    );

    assert!(ps1.contains("function Get-RuleLanAddresses"));
    assert!(ps1.contains("Get-NetFirewallAddressFilter"));

    let close_block = &ps1[close_pos..ctrl_check_pos];
    assert!(close_block.contains("Get-RuleLanAddresses 'SDS-Allow-HTTPS-47984'"));
    assert!(close_block.contains("SDS-Block-NonController-TCP"));
    assert!(close_block.contains("SDS-Block-Sunshine-NonController-In"));
    assert!(close_block.contains("Set-NetFirewallRule -RemoteAddress $nonController"));

    let open_block = &ps1[ps1.find("if ($OpenPairing)").unwrap()..];
    assert!(open_block.contains("Get-RuleLanAddresses 'SDS-Allow-HTTPS-47984'"));
    assert!(open_block.contains("SDS-Block-NonController-TCP"));
    assert!(open_block.contains("SDS-Block-Sunshine-NonController-In"));
    assert!(open_block.contains("Set-NetFirewallRule"));

    let protect_block = &ps1[ps1.find("function Protect-PrivateDirectory").unwrap()
        ..ps1.find("function New-SdsRule").unwrap()];
    let create_dir_pos = protect_block
        .find("[IO.Directory]::CreateDirectory($fullPath)")
        .unwrap();
    let reparse_pos = protect_block.find("ReparsePoint").unwrap();
    assert!(
        reparse_pos < create_dir_pos,
        "ancestor ReparsePoint walk must happen before CreateDirectory"
    );
    assert!(protect_block.contains("-PathType Container"));

    // 5. -ClosePairing fails closed on empty SDS-Allow-HTTPS-47984 or missing SDS-Block-Pairing-47989,
    //    -OpenPairing skips Protect-PrivateDirectory on Downloads\Moonlight, Outbox, and config,
    //    and full apply creates all replacement SDS-Block-* and SDS-Allow-* rules before removing old rules.
    assert!(close_block.contains("$existingControllers.Count -eq 0"));
    assert!(
        close_block.contains("throw 'Cannot restore non-controller block rules on -ClosePairing")
    );
    assert!(close_block.contains("SDS-Block-Pairing-47989 is missing"));
    assert!(ps1.contains(
        "if (-not $OpenPairing) {\n    Protect-PrivateDirectory (Join-Path $targetProfile 'Downloads\\Moonlight')\n    Protect-PrivateDirectory (Join-Path $targetProfile 'Downloads\\Moonlight\\Outbox')\n    Protect-PrivateDirectory (Join-Path $expandedDir 'config')\n}"
    ));
    assert!(!ps1.contains("-and -not $ClosePairing"));
    let new_block_pos = ps1.find("DisplayName = 'SDS-Block-WebUI-47990'").unwrap();
    let new_allow_pos = ps1.find("DisplayName = 'SDS-Allow-Stream-UDP'").unwrap();
    let remove_old_allows_pos = ps1.find("$oldAllowRules | Remove-NetFirewallRule").unwrap();
    let remove_old_blocks_pos = ps1.find("$oldBlockRules | Remove-NetFirewallRule").unwrap();
    assert!(new_block_pos < remove_old_allows_pos);
    assert!(new_allow_pos < remove_old_allows_pos);
    assert!(new_allow_pos < remove_old_blocks_pos);
}

#[test]
fn fleet_release_tarball_df_check_utc_iso_and_uac_quoting_work() {
    use sds_installer::elevation::render_windows_uac_command;
    use sds_installer::fleet::{
        build_remote_source_prune_cmd, check_df_pm_output, dynamic_numeric_build_version,
        format_utc_iso8601, now_utc_iso8601, validate_release_tarball_entries, DfCheckError,
    };
    use sds_installer::platform::detect_windows_sunshine_exe;

    let tmp = tempdir().unwrap();

    // 1. validate_release_tarball_entries rejects nested paths under sunshine/ or SHA256SUMS/
    let make_tar = |name: &str, entries: &[(&str, tar::EntryType)]| {
        let tar_path = tmp.path().join(name);
        let file = std::fs::File::create(&tar_path).unwrap();
        let enc = GzEncoder::new(file, Compression::default());
        let mut tar = tar::Builder::new(enc);
        for (path, etype) in entries {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(*etype);
            if *etype == tar::EntryType::Directory {
                hdr.set_mode(0o755);
                hdr.set_size(0);
                hdr.set_cksum();
                tar.append_data(&mut hdr, *path, std::io::empty()).unwrap();
            } else {
                let data = b"payload";
                hdr.set_mode(0o644);
                hdr.set_size(data.len() as u64);
                hdr.set_cksum();
                tar.append_data(&mut hdr, *path, &data[..]).unwrap();
            }
        }
        tar.finish().unwrap();
        tar_path
    };

    let nested_sunshine = make_tar(
        "nested-sunshine.tar.gz",
        &[
            ("sunshine", tar::EntryType::Regular),
            ("sunshine/nested", tar::EntryType::Regular),
            ("assets/", tar::EntryType::Directory),
            ("assets/web/index.html", tar::EntryType::Regular),
        ],
    );
    assert!(validate_release_tarball_entries(&nested_sunshine).is_err());

    let dir_sunshine = make_tar(
        "dir-sunshine.tar.gz",
        &[
            ("sunshine/", tar::EntryType::Directory),
            ("assets/web/index.html", tar::EntryType::Regular),
        ],
    );
    assert!(validate_release_tarball_entries(&dir_sunshine).is_err());

    let nested_sums = make_tar(
        "nested-sums.tar.gz",
        &[
            ("sunshine", tar::EntryType::Regular),
            ("SHA256SUMS/nested", tar::EntryType::Regular),
            ("assets/web/index.html", tar::EntryType::Regular),
        ],
    );
    assert!(validate_release_tarball_entries(&nested_sums).is_err());

    // 2. check_df_pm_output fails closed on empty/unparseable output
    assert_eq!(check_df_pm_output("", 250), Err(DfCheckError::NoValidRows));
    assert_eq!(
        check_df_pm_output("Avail Mounted on\nnone /proc\n", 250),
        Err(DfCheckError::NoValidRows)
    );
    assert_eq!(check_df_pm_output("300 /\n", 250), Ok(()));

    // 3. Pure-Rust UTC ISO-8601 & dynamic numeric BUILD_VERSION
    assert_eq!(format_utc_iso8601(0), "1970-01-01T00:00:00Z");
    assert_eq!(format_utc_iso8601(1_700_000_000), "2023-11-14T22:13:20Z");
    assert_eq!(format_utc_iso8601(1_709_210_096), "2024-02-29T12:34:56Z");
    let now_iso = now_utc_iso8601();
    assert!(!now_iso.starts_with("unix-"));
    assert_eq!(now_iso.len(), 20);
    assert!(now_iso.ends_with('Z'));

    assert_eq!(
        dynamic_numeric_build_version(Some("2026.1208.114430"), 0),
        "2026.1208.114430"
    );
    assert_eq!(
        dynamic_numeric_build_version(Some("v1.2-rc1"), 1_709_210_096),
        "2024.0229.123456"
    );

    // 4. Remote source prune script preserves build/node_modules/sds-http-rs/target/submodules and passes bash -n
    let prune_cmd = build_remote_source_prune_cmd(&[
        "third-party/lizardbyte-common/third-party/googletest".to_string(),
    ])
    .unwrap();
    assert!(prune_cmd.contains("./build"));
    assert!(prune_cmd.contains("./node_modules"));
    assert!(prune_cmd.contains("./third-party/sds-http-rs/target"));
    assert!(prune_cmd.contains("./third-party/lizardbyte-common/third-party/googletest"));
    assert!(build_remote_source_prune_cmd(&["../bad".to_string()]).is_err());
    let bash_check = Command::new("bash")
        .args(["-n", "-c", &prune_cmd])
        .status()
        .unwrap();
    assert!(bash_check.success());

    // 5. UAC Start-Process quotes -File paths containing spaces and preserves PowerShell binary
    let uac_cmd = render_windows_uac_command(
        "pwsh",
        Path::new(r"C:\Users\Public\Test User\AppData\Local\configure-windows-host.ps1"),
    )
    .unwrap();
    assert!(uac_cmd.contains("Start-Process -FilePath 'pwsh'"));
    assert!(
        uac_cmd.contains(
            r#"'-File','"C:\Users\Public\Test User\AppData\Local\configure-windows-host.ps1"'"#
        ),
        "unexpected UAC cmd: {uac_cmd}"
    );

    // 6. Windows Sunshine exe detection prefers Sunshine/sunshine.exe over Sunshine/current/sunshine.exe
    let base = tmp.path().join("sds-base");
    std::fs::create_dir_all(base.join("Sunshine/current")).unwrap();
    let legacy = base.join("Sunshine/current/sunshine.exe");
    std::fs::write(&legacy, b"MZ").unwrap();
    assert_eq!(detect_windows_sunshine_exe(&base), Some(legacy.clone()));
    let direct = base.join("Sunshine/sunshine.exe");
    std::fs::write(&direct, b"MZ").unwrap();
    assert_eq!(detect_windows_sunshine_exe(&base), Some(direct));
}

#[tokio::test]
async fn probe_custom_instance_glob_and_installer_ops_helpers_work() {
    use sds_installer::installer_ops::{
        expand_target_hint, install_windows_host_payload, stage_linux_source_build_payload,
    };
    use sds_installer::probe::default_remote_cert_lookup_script;
    use sds_installer::validation::{format_scp_remote, PQ_SSH_KEX_ALGS};

    let tmp = tempdir().unwrap();

    // 1. Broadened probe glob matches custom `<instance>-sunshine` without `sds-` prefix
    let script = default_remote_cert_lookup_script();
    let custom_home = tmp.path().join("custom-home");
    let custom_dir = custom_home.join(".config/myhost-sunshine");
    std::fs::create_dir_all(&custom_dir).unwrap();
    std::fs::write(custom_dir.join("server.pem"), "CUSTOM-SERVER-CERT").unwrap();
    let out = Command::new("sh")
        .args(["-c", &script])
        .env("HOME", &custom_home)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout), "CUSTOM-SERVER-CERT");

    // 2. format_scp_remote brackets IPv6 hosts
    assert_eq!(
        format_scp_remote("user@fd00::1", ".local/share/sds-installer-stage/"),
        "user@[fd00::1]:.local/share/sds-installer-stage/"
    );
    assert_eq!(format_scp_remote("::1", "out/file"), "[::1]:out/file");
    assert_eq!(
        format_scp_remote("user@linux-host", "out/file"),
        "user@linux-host:out/file"
    );

    // 3. deploy_host_ssh dry-run uses PQ_SSH_KEX_ALGS, bracketed SCP, and Moonlight/Outbox paths
    let emit = ProgressEmitter::new(None);
    let ssh_dry = deploy_host_ssh(
        &SshDeployRequest {
            ssh_target: "user@fd00::1".into(),
            host_ip: "fd00::1".into(),
            require_pq_ssh: true,
            strict_ssh_host_key: false,
            config: HostConfigParams {
                tailnet_client_ips: Vec::new(),
                instance_name: "sds-v6".into(),
                controller_ip: "fd00::2".into(),
                profile: HostProfileKind::LinuxVirtualX11,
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
                firewall_backend: FirewallBackend::Nftables,
                require_cnsa2: true,
                install_dir: None,
            },
            archive_path: None,
            archive_sha256: None,
            include_storage_tools: false,
            execute_sudo: false,
            auto_deps: false,
            dry_run: true,
            pqc_manifest_path: None,
            pqc_sig_bundle_path: None,
            pqc_trust_policy_path: None,
            require_pqc_manifest: false,
        },
        &emit,
    )
    .await
    .unwrap();
    assert!(ssh_dry
        .commands_executed_or_planned
        .iter()
        .any(|c| c.contains(PQ_SSH_KEX_ALGS)));
    assert!(ssh_dry
        .commands_executed_or_planned
        .iter()
        .any(|c| c.contains("user@[fd00::1]:")));

    // 4. expand_target_hint expands %LOCALAPPDATA% and %USERPROFILE%
    let fake_home = tmp.path().join("winhome");
    let expanded_conf = expand_target_hint(
        r"%LOCALAPPDATA%\Programs\SecureDesktopStream\Sunshine\config\sunshine.conf",
        &fake_home,
    )
    .unwrap();
    assert!(!expanded_conf.to_string_lossy().contains('%'));
    assert!(expanded_conf.ends_with(Path::new(
        "Programs/SecureDesktopStream/Sunshine/config/sunshine.conf"
    )));

    let expanded_user =
        expand_target_hint(r"%USERPROFILE%\Downloads\Moonlight", &fake_home).unwrap();
    assert!(!expanded_user.to_string_lossy().contains('%'));

    // 5. install_windows_host_payload installs sunshine.exe and assets/ cleanly
    let payload_src = tmp.path().join("win-payload");
    std::fs::create_dir_all(payload_src.join("assets/web")).unwrap();
    let pe_src = payload_src.join("sunshine.exe");
    std::fs::write(&pe_src, b"MZ-FAKE-PE").unwrap();
    std::fs::write(payload_src.join("assets/web/index.html"), b"<html></html>").unwrap();
    let win_install_dir = tmp.path().join("win-install");
    install_windows_host_payload(
        &pe_src,
        Some(&payload_src.join("assets")),
        &win_install_dir,
        &emit,
    )
    .unwrap();
    assert!(win_install_dir.join("sunshine.exe").is_file());
    assert!(win_install_dir.join("assets/web/index.html").is_file());

    // 6. stage_linux_source_build_payload fails when build/sunshine is missing, succeeds when ELF + assets exist
    let src_tree = tmp.path().join("sunshine-src");
    std::fs::create_dir_all(src_tree.join("build/assets/web")).unwrap();
    std::fs::create_dir_all(src_tree.join("src_assets/linux/assets/shaders")).unwrap();
    std::fs::write(
        src_tree.join("src_assets/linux/assets/shaders/test.glsl"),
        b"void main() {}",
    )
    .unwrap();
    std::fs::write(src_tree.join("build/assets/web/index.html"), b"ok").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        "/nonexistent/src/src_assets/linux/assets/shaders",
        src_tree.join("build/assets/shaders"),
    )
    .unwrap();

    let stage_out = tmp.path().join("source-stage");
    assert!(stage_linux_source_build_payload(&src_tree, &stage_out).is_err());

    let mut elf = [0u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[18..20].copy_from_slice(&0x003eu16.to_le_bytes());
    std::fs::write(src_tree.join("build/sunshine"), elf).unwrap();

    let (staged_bin, staged_assets) =
        stage_linux_source_build_payload(&src_tree, &stage_out).unwrap();
    assert!(staged_bin.is_file());
    let staged_assets = staged_assets.unwrap();
    assert!(staged_assets.join("web/index.html").is_file());
    assert!(staged_assets.join("shaders/test.glsl").is_file());
}

#[tokio::test]
async fn audit_fixes_elevation_windows_payload_reparse_firewalld_and_pq_ssh_work() {
    use sds_installer::archive::BinaryFormat;
    use sds_installer::elevation::{
        render_windows_terminal_command, render_windows_uac_command, strip_sudo_prefixes,
    };
    use sds_installer::installer_ops::{
        assert_not_reparse_point, expand_target_hint, install_local_generated_file,
        install_windows_host_payload, locate_host_payload_paths,
    };
    use sds_installer::platform::ssh_kex_output_supports_pq;
    use sds_installer::ui_state::ProbePairFormState;

    let tmp = tempdir().unwrap();
    let emit = ProgressEmitter::new(None);

    // 1. elevation: UAC $ErrorActionPreference + $null guard, strip_sudo_prefixes across ;/then/else/||, safe Windows launcher
    let uac = render_windows_uac_command(
        "powershell.exe",
        Path::new(r"C:\SDS\configure-windows-host.ps1"),
    )
    .unwrap();
    assert!(uac.starts_with("$ErrorActionPreference = 'Stop';"));
    assert!(uac.contains("Start-Process -FilePath 'powershell.exe'"));
    assert!(uac.contains("if ($null -eq $p) { exit 1223 }; exit $p.ExitCode"));

    assert_eq!(
        strip_sudo_prefixes(
            "if [ -d \"$p/assets\" ]; then sudo rm -rf /opt/a && sudo cp -R /tmp/b /opt/a; else sudo -n echo ok; fi || sudo false"
        ),
        "if [ -d \"$p/assets\" ]; then rm -rf /opt/a && cp -R /tmp/b /opt/a; else echo ok; fi || false"
    );
    assert_eq!(
        strip_sudo_prefixes("echo 'then sudo keep' && sudo_helper run"),
        "echo 'then sudo keep' && sudo_helper run"
    );

    let launch_cmd = render_windows_terminal_command(
        "powershell.exe",
        Path::new(r"C:\Users\Public\O'Brien\AppData\Local\run.ps1"),
    )
    .unwrap();
    assert!(!launch_cmd.contains("cmd "));
    assert!(launch_cmd.contains("Start-Process -FilePath 'powershell.exe'"));
    assert!(launch_cmd.contains(r#"'-File','"C:\Users\Public\O''Brien\AppData\Local\run.ps1"'"#));
    assert!(render_windows_terminal_command("powershell.exe", Path::new("bad\"path.ps1")).is_err());

    // 2. expand_target_hint rejects '..' and trailing unexpanded '%VAR%'
    let fake_home = tmp.path().join("home");
    assert!(expand_target_hint("~/../../etc/passwd", &fake_home).is_err());
    assert!(expand_target_hint(r"%LOCALAPPDATA%\..\evil", &fake_home).is_err());
    assert!(expand_target_hint(r"%LOCALAPPDATA%\Programs\%UNEXPANDED%\app", &fake_home).is_err());
    assert!(expand_target_hint(r"foo\..\bar", &fake_home).is_err());

    // 3. assert_not_reparse_point walks ancestors (works in tempdir, rejects symlinked parent)
    let clean_nested = tmp.path().join("clean/a/b");
    std::fs::create_dir_all(&clean_nested).unwrap();
    assert!(assert_not_reparse_point(&clean_nested.join("future-file")).is_ok());

    #[cfg(unix)]
    {
        let link_target = tmp.path().join("real-target");
        std::fs::create_dir_all(&link_target).unwrap();
        let symlink_parent = tmp.path().join("sym-parent");
        std::os::unix::fs::symlink(&link_target, &symlink_parent).unwrap();
        let err = assert_not_reparse_point(&symlink_parent.join("nested/file")).unwrap_err();
        assert!(err.contains("Refusing symlink/reparse point"));
    }

    // 4. locate_host_payload_paths & install_windows_host_payload preserve zlib1.dll, tools/, scripts/
    let payload_dir = tmp.path().join("win-portable");
    std::fs::create_dir_all(payload_dir.join("Sunshine/assets/web")).unwrap();
    std::fs::create_dir_all(payload_dir.join("Sunshine/tools")).unwrap();
    std::fs::create_dir_all(payload_dir.join("Sunshine/scripts")).unwrap();
    let mut pe = vec![0u8; 128];
    pe[0..2].copy_from_slice(b"MZ");
    pe[60..64].copy_from_slice(&64u32.to_le_bytes());
    pe[64..68].copy_from_slice(b"PE\0\0");
    pe[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
    let exe_src = payload_dir.join("Sunshine/sunshine.exe");
    std::fs::write(&exe_src, &pe).unwrap();
    std::fs::write(payload_dir.join("Sunshine/zlib1.dll"), b"ZLIB-DLL").unwrap();
    std::fs::write(payload_dir.join("Sunshine/assets/web/index.html"), b"ok").unwrap();
    std::fs::write(payload_dir.join("Sunshine/tools/audio-info.exe"), b"TOOL").unwrap();
    std::fs::write(
        payload_dir.join("Sunshine/scripts/add-firewall.bat"),
        b"@echo off",
    )
    .unwrap();

    let located =
        locate_host_payload_paths(&payload_dir, "sunshine.exe", &BinaryFormat::Pe).unwrap();
    assert_eq!(located.extra_dlls.len(), 1);
    assert!(located.extra_dlls[0].ends_with("zlib1.dll"));
    assert!(located.tools_dir.as_ref().is_some_and(|p| p.is_dir()));
    assert!(located.scripts_dir.as_ref().is_some_and(|p| p.is_dir()));

    let win_dest = tmp.path().join("win-dest");
    install_windows_host_payload(&exe_src, located.assets_dir.as_deref(), &win_dest, &emit)
        .unwrap();
    assert_eq!(
        std::fs::read(win_dest.join("zlib1.dll")).unwrap(),
        b"ZLIB-DLL"
    );
    assert!(win_dest.join("tools/audio-info.exe").is_file());
    assert!(win_dest.join("scripts/add-firewall.bat").is_file());
    // Re-install overwrites existing files/dirs atomically
    std::fs::write(payload_dir.join("Sunshine/zlib1.dll"), b"ZLIB-V2").unwrap();
    install_windows_host_payload(&exe_src, located.assets_dir.as_deref(), &win_dest, &emit)
        .unwrap();
    assert_eq!(
        std::fs::read(win_dest.join("zlib1.dll")).unwrap(),
        b"ZLIB-V2"
    );

    // 5. install_local_generated_file installs configure-windows-host.ps1 into <install_dir>
    let win_bundle = generate_host_bundle(&HostConfigParams {
        tailnet_client_ips: Vec::new(),
        instance_name: "sds-win".into(),
        profile: HostProfileKind::WindowsHost,
        controller_ip: "192.168.10.20".into(),
        display: ":0".into(),
        resolution: "1920x1080".into(),
        encoder: EncoderKind::Auto,
        render_device: None,
        enable_clipboard: true,
        enable_file_transfer: true,
        enable_native_file_clipboard: true,
        enable_mic: true,
        enable_dual_display: false,
        desktop_privileges: DesktopPrivilegeMode::AllowSudo,
        firewall_backend: FirewallBackend::Auto,
        require_cnsa2: true,
        install_dir: Some(format!("{}", win_dest.display())),
    });
    // Note: on Unix `win_dest` starts with `/`, so WindowsHost install_dir validation rejects Unix root;
    // test with a %LOCALAPPDATA% bundle + controlled HOME/LOCALAPPDATA-like target_hint:
    assert!(win_bundle.is_err());

    let ps1_bundle = generate_host_bundle(&HostConfigParams {
        tailnet_client_ips: Vec::new(),
        instance_name: "sds-win".into(),
        profile: HostProfileKind::WindowsHost,
        controller_ip: "192.168.10.20".into(),
        display: ":0".into(),
        resolution: "1920x1080".into(),
        encoder: EncoderKind::Auto,
        render_device: None,
        enable_clipboard: true,
        enable_file_transfer: true,
        enable_native_file_clipboard: true,
        enable_mic: true,
        enable_dual_display: false,
        desktop_privileges: DesktopPrivilegeMode::AllowSudo,
        firewall_backend: FirewallBackend::Auto,
        require_cnsa2: true,
        install_dir: Some(r"%USERPROFILE%\SDS\Sunshine".into()),
    })
    .unwrap();
    let mut ps1_file = ps1_bundle.files["configure-windows-host.ps1"].clone();
    ps1_file.target_hint = r"%USERPROFILE%\SDS\Sunshine\configure-windows-host.ps1".into();
    let win_home = tmp.path().join("win-userprofile");
    install_local_generated_file(&ps1_file, &win_home, true, &emit).unwrap();
    assert!(win_home
        .join("SDS/Sunshine/configure-windows-host.ps1")
        .is_file());

    // 6. validate_safe_install_dir rejects bare relative paths for WindowsHost, accepts drive/env prefixes
    for bad in [
        "Sunshine",
        r".\Sunshine",
        r"C:Sunshine",
        r"%TEMP%\Sunshine",
        r"%LOCALAPPDATA%\%EVIL%\S",
    ] {
        assert!(
            generate_host_bundle(&HostConfigParams {
                tailnet_client_ips: Vec::new(),
                instance_name: "sds-win".into(),
                profile: HostProfileKind::WindowsHost,
                controller_ip: "192.168.10.20".into(),
                display: ":0".into(),
                resolution: "1920x1080".into(),
                encoder: EncoderKind::Auto,
                render_device: None,
                enable_clipboard: true,
                enable_file_transfer: true,
                enable_native_file_clipboard: true,
                enable_mic: true,
                enable_dual_display: false,
                desktop_privileges: DesktopPrivilegeMode::AllowSudo,
                firewall_backend: FirewallBackend::Auto,
                require_cnsa2: true,
                install_dir: Some(bad.into()),
            })
            .is_err(),
            "expected Windows install_dir rejection for {bad}"
        );
    }
    for good in [
        r"C:\SDS\Sunshine",
        "D:/SDS/Sunshine",
        r"%PROGRAMFILES%\SDS\Sunshine",
        r"%APPDATA%\SDS\Sunshine",
    ] {
        assert!(
            generate_host_bundle(&HostConfigParams {
                tailnet_client_ips: Vec::new(),
                instance_name: "sds-win".into(),
                profile: HostProfileKind::WindowsHost,
                controller_ip: "192.168.10.20".into(),
                display: ":0".into(),
                resolution: "1920x1080".into(),
                encoder: EncoderKind::Auto,
                render_device: None,
                enable_clipboard: true,
                enable_file_transfer: true,
                enable_native_file_clipboard: true,
                enable_mic: true,
                enable_dual_display: false,
                desktop_privileges: DesktopPrivilegeMode::AllowSudo,
                firewall_backend: FirewallBackend::Auto,
                require_cnsa2: true,
                install_dir: Some(good.into()),
            })
            .is_ok(),
            "expected Windows install_dir acceptance for {good}"
        );
    }

    // 7. Firewalld emits 47990/tcp rich reject rules for BOTH ipv4 and ipv6
    let fw_v4 = generate_firewall_commands(
        FirewallBackend::Firewalld,
        "192.168.10.20".parse().unwrap(),
        true,
    );
    assert!(fw_v4
        .setup_streaming
        .iter()
        .any(|c| c.contains("family=\"ipv4\"") && c.contains("47990") && c.contains("reject")));
    assert!(fw_v4
        .setup_streaming
        .iter()
        .any(|c| c.contains("family=\"ipv6\"") && c.contains("47990") && c.contains("reject")));

    // 8. deploy_host_ssh uses find -print -quit (not | head -n1)
    let ssh_archive_dry = deploy_host_ssh(
        &SshDeployRequest {
            ssh_target: "user@linux-host".into(),
            host_ip: "192.168.10.50".into(),
            require_pq_ssh: true,
            strict_ssh_host_key: false,
            config: HostConfigParams {
                tailnet_client_ips: Vec::new(),
                instance_name: "sds-host".into(),
                controller_ip: "192.168.10.20".into(),
                profile: HostProfileKind::LinuxVirtualX11,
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
                firewall_backend: FirewallBackend::Nftables,
                require_cnsa2: true,
                install_dir: None,
            },
            archive_path: Some("/tmp/fake.tar.gz".into()),
            archive_sha256: Some("0".repeat(64)),
            include_storage_tools: false,
            execute_sudo: false,
            auto_deps: false,
            dry_run: true,
            pqc_manifest_path: None,
            pqc_sig_bundle_path: None,
            pqc_trust_policy_path: None,
            require_pqc_manifest: false,
        },
        &emit,
    )
    .await
    .unwrap();
    assert!(ssh_archive_dry
        .elevated_commands
        .iter()
        .any(|c| c.contains("-print -quit")));
    assert!(!ssh_archive_dry
        .elevated_commands
        .iter()
        .any(|c| c.contains("| head -n1")));

    // 9. PQ SSH KEX helper accepts any PQ_SSH_KEX_ALGS entry
    assert!(ssh_kex_output_supports_pq(
        "curve25519-sha256\nmlkem768x25519-sha256\n"
    ));
    assert!(ssh_kex_output_supports_pq(
        "sntrup761x25519-sha512@openssh.com\n"
    ));
    assert!(ssh_kex_output_supports_pq("sntrup761x25519-sha512\n"));
    assert!(!ssh_kex_output_supports_pq(
        "curve25519-sha256\necdh-sha2-nistp256\n"
    ));

    // 10. ProbePairFormState preserves strict_ssh_host_key
    let mut pp_strict = ProbePairFormState::default();
    pp_strict.host = "192.168.10.50".into();
    pp_strict.ssh_target = "user@linux-host".into();
    pp_strict.controller_ip = "192.168.10.20".into();
    pp_strict.strict_ssh_host_key = true;
    assert!(pp_strict.to_probe_request().unwrap().strict_ssh_host_key);
    assert!(
        pp_strict
            .to_open_pairing_request(true)
            .unwrap()
            .strict_ssh_host_key
    );
}

#[test]
fn wave2_fixes_strip_sudo_colon_bundle_rollback_and_windows_deferred_uac() {
    use sds_installer::elevation::strip_sudo_prefixes;
    use sds_installer::installer_ops::{
        expand_target_hint, install_local_generated_file_or_defer,
        install_windows_host_payload_bundle, prepare_windows_elevation_target,
        render_windows_elevated_install_script, DeferredGeneratedFile, LocatedHostPayload,
    };

    let tmp = tempdir().unwrap();
    let emit = ProgressEmitter::new(None);

    // 1. strip_sudo_prefixes handles single pipe `|` and command substitution `$(` outside quotes
    assert_eq!(
        strip_sudo_prefixes("echo hi | sudo tee /etc/foo | sudo -n cat"),
        "echo hi | tee /etc/foo | cat"
    );
    assert_eq!(
        strip_sudo_prefixes("out=$(sudo cat /etc/shadow) && val=$( sudo -n id )"),
        "out=$(cat /etc/shadow) && val=$( id )"
    );
    assert_eq!(
        strip_sudo_prefixes("echo \"a | sudo keep $(sudo keep)\" '$(sudo keep)'"),
        "echo \"a | sudo keep $(sudo keep)\" '$(sudo keep)'"
    );
    assert_eq!(
        strip_sudo_prefixes("sudo_helper | sudo true || sudo false"),
        "sudo_helper | true || false"
    );

    // 2. expand_target_hint rejects ':' inside relative segments (via push_normalized_rel)
    let fake_home = tmp.path().join("home");
    assert!(expand_target_hint("~/C:evil", &fake_home).is_err());
    assert!(expand_target_hint(r"%LOCALAPPDATA%\D:evil\app", &fake_home).is_err());
    assert!(expand_target_hint(r"%USERPROFILE%\file.txt:ads", &fake_home).is_err());
    assert_eq!(
        expand_target_hint(r"C:\SDS\Sunshine", &fake_home).unwrap(),
        std::path::PathBuf::from(r"C:\SDS\Sunshine")
    );

    // 3. install_windows_host_payload_bundle rolls back all swapped targets if a later step fails
    let orig_dir = tmp.path().join("win-install");
    std::fs::create_dir_all(orig_dir.join("assets")).unwrap();
    std::fs::create_dir_all(orig_dir.join("tools")).unwrap();
    std::fs::create_dir_all(orig_dir.join("scripts")).unwrap();
    std::fs::write(orig_dir.join("sunshine.exe"), b"OLD-EXE").unwrap();
    std::fs::write(orig_dir.join("zlib1.dll"), b"OLD-ZLIB").unwrap();
    std::fs::write(orig_dir.join("assets/index.html"), b"OLD-ASSET").unwrap();
    std::fs::write(orig_dir.join("tools/tool.exe"), b"OLD-TOOL").unwrap();
    std::fs::write(orig_dir.join("scripts/fw.bat"), b"OLD-SCRIPT").unwrap();

    let new_src = tmp.path().join("new-payload");
    std::fs::create_dir_all(new_src.join("assets")).unwrap();
    std::fs::create_dir_all(new_src.join("tools")).unwrap();
    std::fs::create_dir_all(new_src.join("scripts")).unwrap();
    std::fs::write(new_src.join("sunshine.exe"), b"NEW-EXE").unwrap();
    std::fs::write(new_src.join("zlib1.dll"), b"NEW-ZLIB").unwrap();
    std::fs::write(new_src.join("assets/index.html"), b"NEW-ASSET").unwrap();
    std::fs::write(new_src.join("tools/tool.exe"), b"NEW-TOOL").unwrap();
    std::fs::write(new_src.join("scripts/fw.bat"), b"NEW-SCRIPT").unwrap();

    #[cfg(unix)]
    {
        // Inject a symlink inside scripts/ so the final bundle step fails AFTER earlier swaps
        let evil_target = tmp.path().join("outside.txt");
        std::fs::write(&evil_target, b"secret").unwrap();
        std::os::unix::fs::symlink(&evil_target, new_src.join("scripts/evil-link")).unwrap();

        let failing_payload = LocatedHostPayload {
            bin_path: new_src.join("sunshine.exe"),
            assets_dir: Some(new_src.join("assets")),
            extra_dlls: vec![new_src.join("zlib1.dll")],
            tools_dir: Some(new_src.join("tools")),
            scripts_dir: Some(new_src.join("scripts")),
        };
        let err = install_windows_host_payload_bundle(&failing_payload, &orig_dir, &emit)
            .expect_err("symlink in scripts/ must fail and trigger rollback");
        assert!(err.contains("Refusing symlink/reparse point in payload"));

        // Every prior target must be rolled back to its original content
        assert_eq!(
            std::fs::read(orig_dir.join("sunshine.exe")).unwrap(),
            b"OLD-EXE"
        );
        assert_eq!(
            std::fs::read(orig_dir.join("zlib1.dll")).unwrap(),
            b"OLD-ZLIB"
        );
        assert_eq!(
            std::fs::read(orig_dir.join("assets/index.html")).unwrap(),
            b"OLD-ASSET"
        );
        assert_eq!(
            std::fs::read(orig_dir.join("tools/tool.exe")).unwrap(),
            b"OLD-TOOL"
        );
        assert_eq!(
            std::fs::read(orig_dir.join("scripts/fw.bat")).unwrap(),
            b"OLD-SCRIPT"
        );
        for entry in std::fs::read_dir(&orig_dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(
                !name.contains(".bak."),
                "leftover backup after rollback: {name}"
            );
            assert!(
                !name.contains(".tmp."),
                "leftover tmp after rollback: {name}"
            );
        }

        // Remove the bad symlink and verify full success also leaves zero .bak leftovers
        std::fs::remove_file(new_src.join("scripts/evil-link")).unwrap();
        install_windows_host_payload_bundle(&failing_payload, &orig_dir, &emit).unwrap();
        assert_eq!(
            std::fs::read(orig_dir.join("sunshine.exe")).unwrap(),
            b"NEW-EXE"
        );
        assert_eq!(
            std::fs::read(orig_dir.join("zlib1.dll")).unwrap(),
            b"NEW-ZLIB"
        );
        assert_eq!(
            std::fs::read(orig_dir.join("assets/index.html")).unwrap(),
            b"NEW-ASSET"
        );
        assert_eq!(
            std::fs::read(orig_dir.join("tools/tool.exe")).unwrap(),
            b"NEW-TOOL"
        );
        assert_eq!(
            std::fs::read(orig_dir.join("scripts/fw.bat")).unwrap(),
            b"NEW-SCRIPT"
        );
        for entry in std::fs::read_dir(&orig_dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(
                !name.contains(".bak."),
                "leftover backup after success: {name}"
            );
        }
    }

    // 4. Deferred sunshine.conf / configure-windows-host.ps1 wrapper generation on protected path
    let win_bundle = generate_host_bundle(&HostConfigParams {
        tailnet_client_ips: Vec::new(),
        instance_name: "sds-win".into(),
        profile: HostProfileKind::WindowsHost,
        controller_ip: "192.168.10.20".into(),
        display: ":0".into(),
        resolution: "1920x1080".into(),
        encoder: EncoderKind::Auto,
        render_device: None,
        enable_clipboard: true,
        enable_file_transfer: true,
        enable_native_file_clipboard: true,
        enable_mic: true,
        enable_dual_display: false,
        desktop_privileges: DesktopPrivilegeMode::AllowSudo,
        firewall_backend: FirewallBackend::Auto,
        require_cnsa2: true,
        install_dir: Some(r"%USERPROFILE%\ProtectedProgFiles\Sunshine".into()),
    })
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sim_home = tmp.path().join("sim-win-home");
        let protected_install = sim_home.join("ProtectedProgFiles/Sunshine");
        let protected_cfg_dir = protected_install.join("config");
        std::fs::create_dir_all(&protected_cfg_dir).unwrap();
        std::fs::set_permissions(&protected_cfg_dir, std::fs::Permissions::from_mode(0o555))
            .unwrap();
        std::fs::set_permissions(&protected_install, std::fs::Permissions::from_mode(0o555))
            .unwrap();

        let is_actually_readonly =
            std::fs::File::create(protected_install.join(".write-probe")).is_err();
        if is_actually_readonly {
            let stage_root = tmp.path().join("stage-win");
            std::fs::create_dir_all(&stage_root).unwrap();

            let mut deferred = Vec::new();
            for file in win_bundle.files.values() {
                let mut f = file.clone();
                f.target_hint = f
                    .target_hint
                    .replace("%USERPROFILE%\\", "~/")
                    .replace("%USERPROFILE%/", "~/");
                let staged = stage_root.join(&f.rel_path);
                std::fs::write(&staged, f.content.as_bytes()).unwrap();
                if let Some(item) =
                    install_local_generated_file_or_defer(&f, &staged, &sim_home, true, &emit)
                        .unwrap()
                {
                    deferred.push(item);
                }
            }
            assert_eq!(deferred.len(), 2, "both sunshine.conf and configure-windows-host.ps1 should defer on PermissionDenied");

            let target = prepare_windows_elevation_target(
                &stage_root,
                "~/ProtectedProgFiles/Sunshine",
                &sim_home,
                None,
                &deferred,
                None,
            )
            .unwrap()
            .expect("wrapper script path must be returned");
            assert_eq!(
                target.file_name().and_then(|n| n.to_str()),
                Some("run-windows-elevated-install.ps1")
            );
            assert!(target.is_file());
            let wrapper_body = std::fs::read_to_string(&target).unwrap();
            let conf_idx = wrapper_body.find("sunshine.conf").unwrap();
            let call_idx = wrapper_body.find("& '").unwrap();
            assert!(
                conf_idx < call_idx,
                "deferred file copies must happen before invoking configure-windows-host.ps1"
            );
            assert!(wrapper_body.contains("Assert-NotReparsePoint"));
            assert!(wrapper_body.contains("[System.IO.Path]::GetFullPath($TargetPath)"));
            assert!(wrapper_body
                .contains("Get-Item -LiteralPath $cur -Force -ErrorAction SilentlyContinue"));
            assert!(wrapper_body.contains("Install-DeferredFile"));
            assert!(wrapper_body.contains("-PreserveIfExists $false"));
            assert!(
                !wrapper_body.contains("New-Item"),
                "elevated script must never use New-Item -Path (breaks on wildcard brackets)"
            );

            let target_q = target.display().to_string().replace('\'', "''");
            let ast_cmd = format!(
                "$errs = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('{target_q}', [ref]$null, [ref]$errs); if ($errs -and $errs.Count -gt 0) {{ throw $errs[0].Message }}"
            );
            match std::process::Command::new("pwsh")
                .args(["-NoProfile", "-Command", &ast_cmd])
                .output()
            {
                Ok(out) => assert!(
                    out.status.success(),
                    "pwsh AST parse failed for run-windows-elevated-install.ps1: {}",
                    String::from_utf8_lossy(&out.stderr)
                ),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => panic!("failed running pwsh: {e}"),
            }

            // Also verify preserve_if_exists=$true emits -PreserveIfExists $true
            let preserved_script = render_windows_elevated_install_script(
                None,
                &[DeferredGeneratedFile {
                    staged_path: stage_root.join("sunshine.conf"),
                    dest_path: protected_cfg_dir.join("sunshine.conf"),
                    preserve_if_exists: true,
                }],
                &stage_root.join("configure-windows-host.ps1"),
                None,
            )
            .unwrap();
            assert!(preserved_script.contains("-PreserveIfExists $true"));

            // Verify writable/non-deferred path removes stale wrapper & returns direct configure-windows-host.ps1
            std::fs::set_permissions(&protected_install, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::fs::set_permissions(&protected_cfg_dir, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::fs::write(
                protected_install.join("configure-windows-host.ps1"),
                win_bundle.files["configure-windows-host.ps1"]
                    .content
                    .as_bytes(),
            )
            .unwrap();
            let direct_target = prepare_windows_elevation_target(
                &stage_root,
                "~/ProtectedProgFiles/Sunshine",
                &sim_home,
                None,
                &[],
                None,
            )
            .unwrap()
            .expect("direct script path must be returned when writable");
            assert_eq!(
                direct_target,
                protected_install.join("configure-windows-host.ps1")
            );
            assert!(
                !target.exists(),
                "stale wrapper must be removed when no files deferred"
            );
        } else {
            // Restore permissions cleanly if running as root
            let _ = std::fs::set_permissions(
                &protected_install,
                std::fs::Permissions::from_mode(0o755),
            );
            let _ = std::fs::set_permissions(
                &protected_cfg_dir,
                std::fs::Permissions::from_mode(0o755),
            );
        }
    }
}

#[test]
fn audit_v2_windows_deferred_payload_bundle_target_user_terminal_launcher_and_dacl() {
    use sds_installer::archive::BinaryFormat;
    use sds_installer::elevation::render_windows_uac_command;
    use sds_installer::installer_ops::{
        install_local_generated_file, install_local_generated_file_or_defer,
        install_windows_host_payload_bundle, install_windows_host_payload_bundle_or_defer,
        is_valid_windows_sid, locate_host_payload_paths, prepare_windows_elevation_target,
        render_windows_elevated_install_script, render_windows_private_dir_acl_script,
        write_windows_terminal_launcher, DeferredWindowsPayload, WindowsTargetUserContext,
    };

    let tmp = tempdir().unwrap();
    let tmp_root = tmp
        .path()
        .canonicalize()
        .unwrap_or_else(|_| tmp.path().to_path_buf());
    let emit = ProgressEmitter::new(None);

    // 1. SID validation & private directory DACL script generation
    assert!(is_valid_windows_sid("S-1-5-18"));
    assert!(is_valid_windows_sid("S-1-5-32-544"));
    assert!(is_valid_windows_sid("S-1-5-21-111111-222222-333333-1001"));
    for bad_sid in [
        "",
        "S-1-5",
        "S-2-5-18",
        "S-1-5-18;Invoke-Expression",
        "S-1-5-18\n",
        "S-1-5--18",
    ] {
        assert!(
            !is_valid_windows_sid(bad_sid),
            "expected invalid SID: {bad_sid}"
        );
    }
    let acl_ps = render_windows_private_dir_acl_script(
        &tmp_root.join("stage-private"),
        Some("S-1-5-21-111-222-333-1001"),
    )
    .unwrap();
    assert!(acl_ps.contains("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$sid)"));
    assert!(
        render_windows_private_dir_acl_script(&tmp_root.join("stage"), Some("bad-sid")).is_err()
    );

    // 2. render_windows_uac_command rejects quotes/control chars
    assert!(render_windows_uac_command("pwsh", Path::new("C:\\bad\"quote.ps1")).is_err());
    assert!(render_windows_uac_command("pwsh", Path::new("C:\\bad\nline.ps1")).is_err());

    // 3. LocatedHostPayload collects ALL sibling *.dll regular files and rejects symlinked DLLs
    let portable = tmp_root.join("portable-arm64");
    std::fs::create_dir_all(portable.join("Sunshine/assets/web")).unwrap();
    std::fs::create_dir_all(portable.join("Sunshine/tools")).unwrap();
    std::fs::create_dir_all(portable.join("Sunshine/scripts")).unwrap();
    let mut pe = vec![0u8; 128];
    pe[0..2].copy_from_slice(b"MZ");
    pe[60..64].copy_from_slice(&64u32.to_le_bytes());
    pe[64..68].copy_from_slice(b"PE\0\0");
    pe[68..70].copy_from_slice(&0xAA64u16.to_le_bytes());
    std::fs::write(portable.join("Sunshine/sunshine.exe"), &pe).unwrap();
    std::fs::write(portable.join("Sunshine/zlib1.dll"), b"ZLIB-BYTES").unwrap();
    std::fs::write(portable.join("Sunshine/MinHook.arm64.DLL"), b"MINHOOK-DLL").unwrap();
    std::fs::write(portable.join("Sunshine/assets/web/index.html"), b"WEB-OK").unwrap();
    std::fs::write(portable.join("Sunshine/tools/dxgi-info.exe"), b"DXGI-TOOL").unwrap();
    std::fs::write(portable.join("Sunshine/scripts/install.bat"), b"@echo off").unwrap();

    #[cfg(unix)]
    {
        let outside_dll = tmp_root.join("outside.dll");
        std::fs::write(&outside_dll, b"EVIL").unwrap();
        let sym_dll = portable.join("Sunshine/evil.dll");
        std::os::unix::fs::symlink(&outside_dll, &sym_dll).unwrap();
        let err = locate_host_payload_paths(&portable, "sunshine.exe", &BinaryFormat::Pe)
            .expect_err("symlinked sibling DLL must be rejected");
        assert!(err.contains("Refusing symlink/reparse point"));
        std::fs::remove_file(&sym_dll).unwrap();
    }

    let located = locate_host_payload_paths(&portable, "sunshine.exe", &BinaryFormat::Pe).unwrap();
    let dll_names: Vec<String> = located
        .extra_dlls
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().to_string())
        .collect();
    assert_eq!(dll_names, vec!["MinHook.arm64.DLL", "zlib1.dll"]);

    // Verify replacing an existing directory at a file destination removes the directory .bak cleanly
    let replace_dir_dest = tmp_root.join("replace-dir-dest");
    std::fs::create_dir_all(replace_dir_dest.join("zlib1.dll/nested")).unwrap();
    std::fs::write(replace_dir_dest.join("zlib1.dll/nested/old"), b"stale").unwrap();
    install_windows_host_payload_bundle(&located, &replace_dir_dest, &emit).unwrap();
    assert!(replace_dir_dest.join("zlib1.dll").is_file());
    assert!(replace_dir_dest.join("MinHook.arm64.DLL").is_file());
    for entry in std::fs::read_dir(&replace_dir_dest).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(
            !name.contains(".bak."),
            "directory backup left behind: {name}"
        );
    }

    // 4. Deferred payload bundle + deferred generated files + over-the-shoulder target user + terminal wrapper
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let sim_home = tmp_root.join("alice-home");
        let prog_files = sim_home.join("Prog[Files]");
        std::fs::create_dir_all(&prog_files).unwrap();
        std::fs::set_permissions(&prog_files, std::fs::Permissions::from_mode(0o555)).unwrap();

        let is_readonly = std::fs::File::create(prog_files.join(".probe")).is_err();
        if is_readonly {
            let protected_install = prog_files.join("Sunshine");
            let stage_root = tmp_root.join("alice-stage");
            std::fs::create_dir_all(&stage_root).unwrap();

            // 1.7: install_local_generated_file MUST return Err on PermissionDenied (never silently discard)
            let win_bundle = generate_host_bundle(&HostConfigParams {
                tailnet_client_ips: Vec::new(),
                instance_name: "sds-win".into(),
                profile: HostProfileKind::WindowsHost,
                controller_ip: "192.168.10.20".into(),
                display: ":0".into(),
                resolution: "1920x1080".into(),
                encoder: EncoderKind::Auto,
                render_device: None,
                enable_clipboard: true,
                enable_file_transfer: true,
                enable_native_file_clipboard: true,
                enable_mic: true,
                enable_dual_display: false,
                desktop_privileges: DesktopPrivilegeMode::AllowSudo,
                firewall_backend: FirewallBackend::Auto,
                require_cnsa2: true,
                install_dir: Some(r"%USERPROFILE%\ProgFiles\Sunshine".into()),
            })
            .unwrap();

            let mut conf_file = win_bundle.files["sunshine.conf"].clone();
            conf_file.target_hint = "~/Prog[Files]/Sunshine/config/sunshine.conf".into();
            let err = install_local_generated_file(&conf_file, &sim_home, true, &emit)
                .expect_err("install_local_generated_file must fail on PermissionDenied");
            assert!(
                err.contains("requires elevation (PermissionDenied)"),
                "unexpected error: {err}"
            );

            // 1.1: install_windows_host_payload_bundle_or_defer stages verified payload into stage_root/payload-stage
            let deferred_payload = install_windows_host_payload_bundle_or_defer(
                &located,
                &protected_install,
                &stage_root,
                &emit,
            )
            .unwrap()
            .expect("payload bundle should defer on PermissionDenied");
            assert_eq!(
                deferred_payload.staged_dir,
                stage_root.join("payload-stage")
            );
            assert!(deferred_payload.staged_dir.join("sunshine.exe").is_file());
            assert!(deferred_payload.staged_dir.join("zlib1.dll").is_file());
            assert!(deferred_payload
                .staged_dir
                .join("MinHook.arm64.DLL")
                .is_file());
            assert!(deferred_payload
                .staged_dir
                .join("assets/web/index.html")
                .is_file());
            assert!(deferred_payload
                .staged_dir
                .join("tools/dxgi-info.exe")
                .is_file());
            assert!(deferred_payload
                .staged_dir
                .join("scripts/install.bat")
                .is_file());

            let staged_conf = stage_root.join("sunshine.conf");
            std::fs::write(&staged_conf, conf_file.content.as_bytes()).unwrap();
            let deferred_conf = install_local_generated_file_or_defer(
                &conf_file,
                &staged_conf,
                &sim_home,
                true,
                &emit,
            )
            .unwrap()
            .expect("sunshine.conf should defer");

            let recorded_args = stage_root.join("recorded-args.txt");
            let mock_cfg = format!(
                "param([string]$InstallDir = '', [string]$TargetUserProfile = '', [string]$TargetUserSid = '')\n\
                 \"InstallDir=$InstallDir`nTargetUserProfile=$TargetUserProfile`nTargetUserSid=$TargetUserSid\" | Set-Content -LiteralPath '{}'\n",
                recorded_args.display().to_string().replace('\'', "''")
            );
            std::fs::write(stage_root.join("configure-windows-host.ps1"), mock_cfg).unwrap();

            let target_ctx = WindowsTargetUserContext {
                expanded_install_dir: protected_install.clone(),
                user_profile: sim_home.clone(),
                user_sid: Some("S-1-5-21-111-222-333-1001".into()),
            };

            let wrapper = prepare_windows_elevation_target(
                &stage_root,
                "~/Prog[Files]/Sunshine",
                &sim_home,
                Some(&deferred_payload),
                &[deferred_conf],
                Some(&target_ctx),
            )
            .unwrap()
            .expect("elevated wrapper path");
            let wrapper_text = std::fs::read_to_string(&wrapper).unwrap();
            assert!(!wrapper_text.contains("New-Item"));
            assert!(wrapper_text.contains("Install-DeferredPayloadBundle"));
            assert!(wrapper_text.contains("-TargetUserSid 'S-1-5-21-111-222-333-1001'"));
            assert!(wrapper_text.contains("-TargetUserProfile"));

            // 1.4: write_windows_terminal_launcher writes run-elevated-in-terminal.ps1
            let launcher = write_windows_terminal_launcher(&stage_root, &wrapper).unwrap();
            assert_eq!(
                launcher.file_name().and_then(|n| n.to_str()),
                Some("run-elevated-in-terminal.ps1")
            );
            let launcher_text = std::fs::read_to_string(&launcher).unwrap();
            assert!(launcher_text.contains("-Verb RunAs -Wait -PassThru"));
            assert!(launcher_text.contains("Read-Host 'Press Enter to close'"));

            // Restore writable perms (simulating elevated UAC token) and execute wrapper + AST-check launcher in pwsh
            std::fs::set_permissions(&prog_files, std::fs::Permissions::from_mode(0o755)).unwrap();

            match Command::new("pwsh")
                .args(["-NoProfile", "-File", wrapper.to_str().unwrap()])
                .output()
            {
                Ok(out) => {
                    assert!(
                        out.status.success(),
                        "pwsh run-windows-elevated-install.ps1 failed: stdout={} stderr={}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    assert!(protected_install.join("sunshine.exe").is_file());
                    assert_eq!(
                        std::fs::read(protected_install.join("zlib1.dll")).unwrap(),
                        b"ZLIB-BYTES"
                    );
                    assert_eq!(
                        std::fs::read(protected_install.join("MinHook.arm64.DLL")).unwrap(),
                        b"MINHOOK-DLL"
                    );
                    assert!(protected_install.join("assets/web/index.html").is_file());
                    assert!(protected_install.join("tools/dxgi-info.exe").is_file());
                    assert!(protected_install.join("scripts/install.bat").is_file());
                    assert!(protected_install.join("config/sunshine.conf").is_file());

                    let rec = std::fs::read_to_string(&recorded_args).unwrap();
                    assert!(rec.contains(&format!("InstallDir={}", protected_install.display())));
                    assert!(rec.contains(&format!("TargetUserProfile={}", sim_home.display())));
                    assert!(rec.contains("TargetUserSid=S-1-5-21-111-222-333-1001"));

                    // Also test bundle-level .bak rollback in pwsh when a later directory step fails
                    std::fs::write(protected_install.join("sunshine.exe"), b"PRE-ROLLBACK-EXE")
                        .unwrap();
                    std::fs::write(protected_install.join("zlib1.dll"), b"PRE-ROLLBACK-ZLIB")
                        .unwrap();
                    let bad_stage = stage_root.join("bad-payload-stage");
                    std::fs::create_dir_all(&bad_stage).unwrap();
                    std::fs::write(bad_stage.join("sunshine.exe"), b"BROKEN-NEW-EXE").unwrap();
                    std::fs::write(bad_stage.join("zlib1.dll"), b"BROKEN-NEW-ZLIB").unwrap();
                    // Omit `assets` directory in `bad_stage` while setting `has_assets: true` to force mid-swap failure
                    let rollback_script_body = render_windows_elevated_install_script(
                        Some(&DeferredWindowsPayload {
                            staged_dir: bad_stage,
                            dest_install_dir: protected_install.clone(),
                            dll_names: vec!["zlib1.dll".into()],
                            has_assets: true,
                            has_tools: false,
                            has_scripts: false,
                        }),
                        &[],
                        &stage_root.join("configure-windows-host.ps1"),
                        None,
                    )
                    .unwrap();
                    let rollback_ps1 = stage_root.join("test-rollback.ps1");
                    std::fs::write(&rollback_ps1, rollback_script_body).unwrap();
                    let rb_out = Command::new("pwsh")
                        .args(["-NoProfile", "-File", rollback_ps1.to_str().unwrap()])
                        .output()
                        .unwrap();
                    assert!(!rb_out.status.success(), "broken stage must fail");
                    assert_eq!(
                        std::fs::read(protected_install.join("sunshine.exe")).unwrap(),
                        b"PRE-ROLLBACK-EXE"
                    );
                    assert_eq!(
                        std::fs::read(protected_install.join("zlib1.dll")).unwrap(),
                        b"PRE-ROLLBACK-ZLIB"
                    );
                    for entry in std::fs::read_dir(&protected_install).unwrap() {
                        let name = entry.unwrap().file_name().to_string_lossy().to_string();
                        assert!(!name.contains(".bak.") && !name.contains(".tmp."));
                    }

                    // AST check on run-elevated-in-terminal.ps1 and render_windows_private_dir_acl_script
                    let launcher_q = launcher.display().to_string().replace('\'', "''");
                    let acl_ps_file = stage_root.join("acl-check.ps1");
                    std::fs::write(&acl_ps_file, &acl_ps).unwrap();
                    let acl_q = acl_ps_file.display().to_string().replace('\'', "''");
                    for pq in [launcher_q, acl_q] {
                        let ast = format!(
                            "$errs = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('{pq}', [ref]$null, [ref]$errs); if ($errs -and $errs.Count -gt 0) {{ throw $errs[0].Message }}"
                        );
                        let ast_out = Command::new("pwsh")
                            .args(["-NoProfile", "-Command", &ast])
                            .output()
                            .unwrap();
                        assert!(
                            ast_out.status.success(),
                            "pwsh AST check failed: {}",
                            String::from_utf8_lossy(&ast_out.stderr)
                        );
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => panic!("failed invoking pwsh: {e}"),
            }
        } else {
            let _ = std::fs::set_permissions(&prog_files, std::fs::Permissions::from_mode(0o755));
        }
    }
}

#[test]
fn audit_v2_cli_execute_sudo_exit_code_and_ssh_host_key_ui_wiring() {
    use sds_installer::installer_ops::SubmitPairingPinRequest;

    // 1. HostFormState forwards strict_ssh_host_key into SshDeployRequest
    let mut form = HostFormState {
        ssh_target: "user@linux-host".into(),
        host_ip: "192.168.10.50".into(),
        controller_ip: "192.168.10.20".into(),
        ..Default::default()
    };
    assert!(
        !form
            .to_ssh_deploy_request(true)
            .unwrap()
            .strict_ssh_host_key
    );
    form.strict_ssh_host_key = true;
    assert!(
        form.to_ssh_deploy_request(true)
            .unwrap()
            .strict_ssh_host_key
    );

    // 2. SubmitPairingPinRequest, SudoPromptState, and ProbePairFormState wipe secrets
    let mut pin_req = SubmitPairingPinRequest {
        session_id: "sess-1".into(),
        pin: "4829".into(),
        client_name: "TestMac".into(),
        pairing_id: None,
        admin_user: "sds-admin".into(),
        admin_pass: "TopSecretAdmin!".into(),
        permissions: vec!["mic".into()],
    };
    pin_req.clear_secrets();
    assert!(pin_req.pin.is_empty());
    assert_eq!(pin_req.pin.capacity(), 0);
    assert!(pin_req.admin_pass.is_empty());
    assert_eq!(pin_req.admin_pass.capacity(), 0);
    drop(pin_req);

    // 3. CLI deploy-ssh exits non-zero when --execute-sudo or --sudo-stdin fails to apply elevation
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Stdio;

        let tmp = tempdir().unwrap();
        let mock_bin = tmp.path().join("mock-bin");
        let mock_home = tmp.path().join("mock-home");
        std::fs::create_dir_all(&mock_bin).unwrap();
        std::fs::create_dir_all(&mock_home).unwrap();

        let ssh_script = mock_bin.join("ssh");
        std::fs::write(
            &ssh_script,
            "#!/bin/sh\n\
             case \"$*\" in\n\
               *\"DISTRO=\"*) printf 'DISTRO=debian\\nMISSING=\\n'; exit 0 ;;\n\
               *\"sudo -n\"*) printf 'sudo: a password is required\\n' >&2; exit 1 ;;\n\
               *\"sudo -S\"*) cat >/dev/null; printf 'Sorry, try again.\\n' >&2; exit 1 ;;\n\
             esac\n\
             exit 0\n",
        )
        .unwrap();
        std::fs::set_permissions(&ssh_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let scp_script = mock_bin.join("scp");
        std::fs::write(&scp_script, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&scp_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let orig_path = std::env::var("PATH").unwrap_or_default();
        let path_env = format!("{}:{orig_path}", mock_bin.display());
        let bin = env!("CARGO_BIN_EXE_sds-installer");

        // Staging-only (no --execute-sudo) succeeds with exit 0
        let staged_only = Command::new(bin)
            .args([
                "deploy-ssh",
                "--ssh",
                "user@127.0.0.1",
                "--host",
                "127.0.0.1",
                "--controller-ip",
                "192.168.10.20",
                "--profile",
                "linux-virtual-x11",
                "--no-require-pq-ssh",
            ])
            .env("PATH", &path_env)
            .env("HOME", &mock_home)
            .output()
            .unwrap();
        assert!(
            staged_only.status.success(),
            "staging-only deploy-ssh should exit 0: stderr={}",
            String::from_utf8_lossy(&staged_only.stderr)
        );

        // --execute-sudo when sudo -n fails MUST exit non-zero (1) and emit auth_error to stderr
        let failed_exec = Command::new(bin)
            .args([
                "deploy-ssh",
                "--ssh",
                "user@127.0.0.1",
                "--host",
                "127.0.0.1",
                "--controller-ip",
                "192.168.10.20",
                "--profile",
                "linux-virtual-x11",
                "--no-require-pq-ssh",
                "--execute-sudo",
            ])
            .env("PATH", &path_env)
            .env("HOME", &mock_home)
            .output()
            .unwrap();
        assert_eq!(failed_exec.status.code(), Some(1));
        let stderr_exec = String::from_utf8_lossy(&failed_exec.stderr);
        assert!(
            stderr_exec.contains("SSH deploy elevation failed:")
                && (stderr_exec.contains("sudo authorization required")
                    || stderr_exec.contains("a password is required")),
            "unexpected stderr: {stderr_exec}"
        );

        // --sudo-stdin when sudo -S fails MUST also exit non-zero (1)
        let mut child = Command::new(bin)
            .args([
                "deploy-ssh",
                "--ssh",
                "user@127.0.0.1",
                "--host",
                "127.0.0.1",
                "--controller-ip",
                "192.168.10.20",
                "--profile",
                "linux-virtual-x11",
                "--no-require-pq-ssh",
                "--sudo-stdin",
            ])
            .env("PATH", &path_env)
            .env("HOME", &mock_home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"wrong-pass\n")
            .unwrap();
        let failed_stdin = child.wait_with_output().unwrap();
        assert_eq!(failed_stdin.status.code(), Some(1));
        let stderr_stdin = String::from_utf8_lossy(&failed_stdin.stderr);
        assert!(
            stderr_stdin.contains("SSH deploy elevation failed:")
                && stderr_stdin.contains("Sorry, try again."),
            "unexpected stderr: {stderr_stdin}"
        );
    }
}

#[test]
fn audit_v2_strip_sudo_lexer_expand_target_hint_and_relative_reparse_check() {
    use sds_installer::installer_ops::{assert_not_reparse_point, expand_target_hint};

    let tmp = tempdir().unwrap();

    // 1. strip_sudo_prefixes handles escapes, keywords (do/elif/!/(/{), `--`, and nested "$(...)" in double quotes
    assert_eq!(
        strip_sudo_prefixes("sudo -- install -m 0755 a b && sudo -n -- systemctl restart sds"),
        "install -m 0755 a b && systemctl restart sds"
    );
    assert_eq!(
        strip_sudo_prefixes(
            "for x in a b; do sudo echo \"$x\"; done; if false; then :; elif ! sudo test -f /x; then (sudo id); { sudo true; }; fi"
        ),
        "for x in a b; do echo \"$x\"; done; if false; then :; elif ! test -f /x; then (id); { true; }; fi"
    );
    assert_eq!(
        strip_sudo_prefixes(r#"echo \" \; \| && sudo id"#),
        r#"echo \" \; \| && id"#
    );
    assert_eq!(
        strip_sudo_prefixes(r#"msg="$(echo "inner | sudo keep")" && sudo ufw reload"#),
        r#"msg="$(echo "inner | sudo keep")" && ufw reload"#
    );

    // 2. expand_target_hint handles %PROGRAMFILES% case-insensitively and isolated home derivation
    let isolated_home = tmp.path().join("isolated-user");
    let pf_upper =
        expand_target_hint(r"%PROGRAMFILES%\Sunshine\sunshine.exe", &isolated_home).unwrap();
    let pf_mixed =
        expand_target_hint(r"%ProgramFiles%\Sunshine\sunshine.exe", &isolated_home).unwrap();
    assert_eq!(pf_upper, pf_mixed);
    assert!(pf_upper.ends_with(Path::new("Sunshine/sunshine.exe")));

    let local_app = expand_target_hint(r"%LOCALAPPDATA%\Programs\SDS", &isolated_home).unwrap();
    assert_eq!(local_app, isolated_home.join("AppData/Local/Programs/SDS"));
    let roaming_app = expand_target_hint(r"%APPDATA%\SDS", &isolated_home).unwrap();
    assert_eq!(roaming_app, isolated_home.join("AppData/Roaming/SDS"));

    // Isolated home containing `..` is rejected by post-expansion ParentDir guard
    let traversal_home = tmp.path().join("a/../evil");
    assert!(expand_target_hint(r"%USERPROFILE%\SDS", &traversal_home).is_err());

    // 3. assert_not_reparse_point resolves relative paths against current_dir()
    assert!(assert_not_reparse_point(Path::new("Cargo.toml")).is_ok());
    #[cfg(unix)]
    {
        let rel_base = std::env::current_dir().unwrap();
        let target_dir = tmp.path().join("real");
        std::fs::create_dir_all(&target_dir).unwrap();
        let sym = tmp.path().join("sym");
        std::os::unix::fs::symlink(&target_dir, &sym).unwrap();
        if let Ok(rel_sym) = sym.strip_prefix(&rel_base) {
            assert!(assert_not_reparse_point(&rel_sym.join("child")).is_err());
        }
        assert!(assert_not_reparse_point(&sym.join("child")).is_err());
    }
}

#[test]
fn wave2_critic_acl_owner_readonly_reparse_stage_parent_and_debug_redaction() {
    use sds_installer::installer_ops::{
        render_windows_elevated_install_script, render_windows_private_dir_acl_script,
        set_dir_private, DeferredWindowsPayload, SubmitPairingPinRequest,
    };

    let tmp = tempdir().unwrap();
    let tmp_root = tmp
        .path()
        .canonicalize()
        .unwrap_or_else(|_| tmp.path().to_path_buf());

    // 1. Protect-PrivateDirectory & render_windows_private_dir_acl_script validate owner fail-closed and never pass O: to Set-Acl
    let win_bundle = generate_host_bundle(&HostConfigParams {
        tailnet_client_ips: Vec::new(),
        instance_name: "sds-win".into(),
        profile: HostProfileKind::WindowsHost,
        controller_ip: "192.168.10.20".into(),
        display: ":0".into(),
        resolution: "1920x1080".into(),
        encoder: EncoderKind::Auto,
        render_device: None,
        enable_clipboard: true,
        enable_file_transfer: true,
        enable_native_file_clipboard: true,
        enable_mic: true,
        enable_dual_display: false,
        desktop_privileges: DesktopPrivilegeMode::AllowSudo,
        firewall_backend: FirewallBackend::Auto,
        require_cnsa2: true,
        install_dir: None,
    })
    .unwrap();
    let ps1 = &win_bundle.files["configure-windows-host.ps1"].content;
    assert!(ps1.contains(
        "$null -eq $owner -or $owner.Value -notin @($sid, $currentSid, 'S-1-5-18', 'S-1-5-32-544')"
    ));
    assert!(ps1.contains(
        "SetSecurityDescriptorSddlForm(\"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$sid)\")"
    ));
    assert!(!ps1.contains("\"O:$sid\""));
    assert!(!ps1.contains("'O:BA'"));

    let acl_script = render_windows_private_dir_acl_script(
        &tmp_root.join("priv-stage"),
        Some("S-1-5-21-111-222-333-1001"),
    )
    .unwrap();
    assert!(acl_script
        .contains("$null -eq $owner -or $owner.Value -notin @($sid, 'S-1-5-18', 'S-1-5-32-544')"));
    assert!(!acl_script.contains("O:$sid"));

    // 2. set_dir_private hardens parent sds-installer-stage as well as child instance stage dir
    let stage_child = tmp_root.join(".local/share/sds-installer-stage/sds-host");
    set_dir_private(&stage_child).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let stage_parent = tmp_root.join(".local/share/sds-installer-stage");
        let parent_mode = std::fs::metadata(&stage_parent)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let child_mode = std::fs::metadata(&stage_child)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            parent_mode, 0o700,
            "sds-installer-stage parent must be 0700"
        );
        assert_eq!(
            child_mode, 0o700,
            "sds-installer-stage/<instance> must be 0700"
        );
    }

    // 3. fmt::Debug redacts secret fields on SubmitPairingPinRequest, SudoPromptState, and ProbePairFormState
    let pin_req = SubmitPairingPinRequest {
        session_id: "sess-1".into(),
        pin: "7742".into(),
        client_name: "Mac".into(),
        pairing_id: None,
        admin_user: "sds-admin".into(),
        admin_pass: "UltraSecretAdminPass!".into(),
        permissions: vec![],
    };
    let pin_dbg = format!("{pin_req:?}");
    assert!(pin_dbg.contains("[REDACTED]"));
    assert!(!pin_dbg.contains("7742"));
    assert!(!pin_dbg.contains("UltraSecretAdminPass!"));

    let sudo_prompt = SudoPromptState {
        action: PendingSudoAction::HostLocal,
        target_label: "localhost".into(),
        commands_summary: vec![],
        script_path: None,
        launcher_path: None,
        error_message: None,
        password_input: "MySudoPassSecret!".into(),
    };
    let sudo_dbg = format!("{sudo_prompt:?}");
    assert!(sudo_dbg.contains("[REDACTED]"));
    assert!(!sudo_dbg.contains("MySudoPassSecret!"));

    let mut pp = ProbePairFormState::default();
    pp.pin = "8192".into();
    pp.admin_pass = "ProbeAdminSecret!".into();
    let pp_dbg = format!("{pp:?}");
    assert!(pp_dbg.contains("[REDACTED]"));
    assert!(!pp_dbg.contains("8192"));
    assert!(!pp_dbg.contains("ProbeAdminSecret!"));

    // 4. pwsh execution of Remove-LiteralTarget & Install-DeferredPayloadBundle with ReadOnly files and symlink safety
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let dest_install = tmp_root.join("readonly-upgrade-dest");
        std::fs::create_dir_all(dest_install.join("assets")).unwrap();
        let old_exe = dest_install.join("sunshine.exe");
        let old_asset = dest_install.join("assets/readonly.txt");
        std::fs::write(&old_exe, b"OLD-RO-EXE").unwrap();
        std::fs::write(&old_asset, b"OLD-RO-ASSET").unwrap();
        std::fs::set_permissions(&old_exe, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&old_asset, std::fs::Permissions::from_mode(0o444)).unwrap();

        let new_stage = tmp_root.join("readonly-upgrade-stage");
        std::fs::create_dir_all(new_stage.join("assets")).unwrap();
        std::fs::write(new_stage.join("sunshine.exe"), b"NEW-RW-EXE").unwrap();
        std::fs::write(new_stage.join("assets/readonly.txt"), b"NEW-RW-ASSET").unwrap();

        let noop_cfg = tmp_root.join("noop-cfg.ps1");
        std::fs::write(&noop_cfg, "Write-Output 'ok'\n").unwrap();

        let script_body = render_windows_elevated_install_script(
            Some(&DeferredWindowsPayload {
                staged_dir: new_stage,
                dest_install_dir: dest_install.clone(),
                dll_names: vec![],
                has_assets: true,
                has_tools: false,
                has_scripts: false,
            }),
            &[],
            &noop_cfg,
            None,
        )
        .unwrap();
        let script_path = tmp_root.join("run-ro-test.ps1");
        std::fs::write(&script_path, &script_body).unwrap();

        match Command::new("pwsh")
            .args(["-NoProfile", "-File", script_path.to_str().unwrap()])
            .output()
        {
            Ok(out) => {
                assert!(
                    out.status.success(),
                    "ReadOnly upgrade in pwsh failed: stderr={}",
                    String::from_utf8_lossy(&out.stderr)
                );
                assert_eq!(std::fs::read(&old_exe).unwrap(), b"NEW-RW-EXE");
                assert_eq!(std::fs::read(&old_asset).unwrap(), b"NEW-RW-ASSET");

                // Also verify Remove-LiteralTarget deletes a directory symlink without touching target files
                let canary_dir = tmp_root.join("canary-target");
                std::fs::create_dir_all(&canary_dir).unwrap();
                let canary_file = canary_dir.join("keep.txt");
                std::fs::write(&canary_file, b"MUST-SURVIVE").unwrap();
                let dir_link = tmp_root.join("dir-reparse-link");
                std::os::unix::fs::symlink(&canary_dir, &dir_link).unwrap();

                let fn_end = script_body
                    .find("function Copy-TreeNoReparse")
                    .expect("Copy-TreeNoReparse marker");
                let remove_harness = format!(
                    "{}\nRemove-LiteralTarget '{}'\n",
                    &script_body[..fn_end],
                    dir_link.display().to_string().replace('\'', "''")
                );
                let harness_ps1 = tmp_root.join("test-reparse-remove.ps1");
                std::fs::write(&harness_ps1, remove_harness).unwrap();
                let h_out = Command::new("pwsh")
                    .args(["-NoProfile", "-File", harness_ps1.to_str().unwrap()])
                    .output()
                    .unwrap();
                assert!(
                    h_out.status.success(),
                    "Remove-LiteralTarget failed on symlink: {}",
                    String::from_utf8_lossy(&h_out.stderr)
                );
                assert!(std::fs::symlink_metadata(&dir_link).is_err());
                assert_eq!(std::fs::read(&canary_file).unwrap(), b"MUST-SURVIVE");
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => panic!("failed invoking pwsh: {e}"),
        }
    }
}

#[tokio::test]
async fn uninstall_user_only_excludes_linux_root_paths_and_local_host_respects_auto_deps() {
    let tmp = tempdir().unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(home.join(".config/systemd/user")).unwrap();
    std::fs::write(
        home.join(".config/systemd/user/sds-host-sunshine.service"),
        "[Unit]\nDescription=Test\n",
    )
    .unwrap();
    let emit = ProgressEmitter::new(None);
    let u_rep = sds_installer::uninstall::run_uninstall_for_home(
        &sds_installer::uninstall::UninstallRequest {
            component: sds_installer::uninstall::UninstallComponent::Host,
            instance_name: "sds-host".into(),
            ssh_target: None,
            purge_config: false,
            remove_firewall: false,
            user_only: true,
            require_pq_ssh: true,
            strict_ssh_host_key: false,
            execute_sudo: false,
            dry_run: true,
        },
        &home,
        "linux",
        &emit,
    )
    .await
    .unwrap();
    assert!(!u_rep
        .elevated_commands
        .iter()
        .any(|c| c.contains("/opt/secure-desktop-stream-") || c.contains("60-sds-uinput.rules")));

    let win_cfg = HostConfigParams {
        tailnet_client_ips: Vec::new(),
        instance_name: "sds-host".into(),
        controller_ip: "192.168.10.20".into(),
        profile: HostProfileKind::WindowsHost,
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
        firewall_backend: FirewallBackend::Windows,
        require_cnsa2: true,
        install_dir: None,
    };
    let no_deps = install_host_local(
        &LocalHostInstallRequest {
            config: win_cfg.clone(),
            archive_path: None,
            archive_sha256: None,
            from_source: false,
            repo_root: None,
            include_storage_tools: false,
            auto_deps: false,
            execute_sudo: false,
            dry_run: true,
            pqc_manifest_path: None,
            pqc_sig_bundle_path: None,
            pqc_trust_policy_path: None,
            require_pqc_manifest: false,
        },
        &emit,
    )
    .await
    .unwrap();
    let with_deps = install_host_local(
        &LocalHostInstallRequest {
            config: win_cfg,
            archive_path: None,
            archive_sha256: None,
            from_source: false,
            repo_root: None,
            include_storage_tools: false,
            auto_deps: true,
            execute_sudo: false,
            dry_run: true,
            pqc_manifest_path: None,
            pqc_sig_bundle_path: None,
            pqc_trust_policy_path: None,
            require_pqc_manifest: false,
        },
        &emit,
    )
    .await
    .unwrap();
    assert!(
        with_deps.commands_executed_or_planned.len() >= no_deps.commands_executed_or_planned.len()
    );
}

#[tokio::test]
async fn probe_rejects_weak_tls13_cipher_server() {
    let (weak_port, _, h) = spawn_mock_tls_server(MockTlsMode::WeakCipherPq).await;
    let rep = probe_host(&HostProbeRequest {
        host: "127.0.0.1".into(),
        https_port: weak_port,
        http_port: alloc_closed_port(),
        webui_port: alloc_closed_port(),
        rtsp_port: alloc_closed_port(),
        ssh_target: None,
        require_pq_ssh: false,
        strict_ssh_host_key: false,
        ssh_cert_path: None,
    })
    .await
    .unwrap();
    assert!(!rep.pq_tls13_ok);
    assert!(!rep.weak_cipher_rejected);
    assert_eq!(rep.verdict, HostProbeVerdict::InsecureConfiguration);
    h.abort();
}

#[test]
fn cnsa2_hybrid_kem_hybrid_sig_slh_dsa_aes256_and_antidowngrade() {
    use sds_installer::archive::parse_and_verify_signed_release_manifest;
    use sds_installer::pqc::{
        aes256_gcm_open, aes256_gcm_seal, derive_session_stream_keys, hybrid_kem_encapsulate,
        hybrid_sig_verify, sha384_hex, sign_pairing_manifest, sign_release_manifest_bytes,
        slh_dsa_verify, verify_pairing_manifest, HybridKemKeypair, HybridSigKeypair,
        PairingManifest, PairingVerificationPolicy, PqcError, SlhDsaRootKeypair,
        CNSA2_PROTOCOL_VERSION, CNSA2_SUITE_ID,
    };

    // 1. Hybrid KEM (ML-KEM-1024 + X25519 -> HKDF-SHA384 -> 4 independent AES-256 channel keys)
    let host_kem = HybridKemKeypair::generate().unwrap();
    let (ct, client_ss) = hybrid_kem_encapsulate(host_kem.public_key()).unwrap();
    let host_ss = host_kem.decapsulate(&ct).unwrap();
    assert_eq!(client_ss.as_slice(), host_ss.as_slice());

    // Tampered X25519 ephemeral key must yield a different derived key (fail-closed combiner)
    let mut bad_ct = ct.clone();
    bad_ct.x25519_eph_pk[0] ^= 0x42;
    let bad_ss = host_kem.decapsulate(&bad_ct).unwrap();
    assert_ne!(bad_ss.as_slice(), host_ss.as_slice());

    let stream_keys = derive_session_stream_keys(&host_ss, &random_test_bytes::<16>()).unwrap();
    assert_ne!(
        stream_keys.control_key.as_slice(),
        stream_keys.video_key.as_slice()
    );
    assert_ne!(
        stream_keys.audio_key.as_slice(),
        stream_keys.mic_key.as_slice()
    );

    // 2. AES-256-GCM seal / open + tamper rejection
    let nonce = random_test_bytes::<12>();
    let aad = b"cnsa2-frame-aad";
    let sealed = aes256_gcm_seal(&stream_keys.video_key, &nonce, aad, b"frame-payload").unwrap();
    let opened = aes256_gcm_open(&stream_keys.video_key, &nonce, aad, &sealed).unwrap();
    assert_eq!(opened, b"frame-payload");
    assert_eq!(
        aes256_gcm_open(&stream_keys.video_key, &nonce, b"wrong-aad", &sealed),
        Err(PqcError::AuthenticationFailed)
    );

    // 3. Hybrid signature (ML-DSA-87 + Ed25519): both components required
    let host_sig = HybridSigKeypair::generate().unwrap();
    let h_sig = host_sig.sign(b"pairing-payload").unwrap();
    hybrid_sig_verify(host_sig.public_key(), b"pairing-payload", &h_sig).unwrap();

    let mut bad_ed = h_sig.clone();
    bad_ed.ed25519_sig[0] ^= 0x01;
    assert_eq!(
        hybrid_sig_verify(host_sig.public_key(), b"pairing-payload", &bad_ed),
        Err(PqcError::SignatureInvalid("Ed25519"))
    );
    let mut bad_mldsa = h_sig.clone();
    bad_mldsa.ml_dsa_87_sig[0] ^= 0x01;
    assert_eq!(
        hybrid_sig_verify(host_sig.public_key(), b"pairing-payload", &bad_mldsa),
        Err(PqcError::SignatureInvalid("ML-DSA-87"))
    );

    // 4. SLH-DSA (FIPS 205) stateless hash-based root + signed PairingManifest anti-downgrade
    let root_slh = SlhDsaRootKeypair::generate().unwrap();
    let cert_sha384 = sha384_hex(b"dummy-p384-cert-der");
    let manifest = PairingManifest {
        protocol_version: CNSA2_PROTOCOL_VERSION,
        epoch: 7,
        host_id: "host-01.lan".into(),
        suite: CNSA2_SUITE_ID.into(),
        cert_sha384_hex: cert_sha384.clone(),
        host_kem_pk: host_kem.public_key().clone(),
        host_sig_pk: host_sig.public_key().clone(),
        root_slh_dsa_pk: root_slh.public_key().clone(),
    };
    let signed_pairing = sign_pairing_manifest(manifest, &host_sig, &root_slh).unwrap();
    slh_dsa_verify(
        root_slh.public_key(),
        &sds_installer::pqc::canonical_pairing_payload(&signed_pairing.manifest).unwrap(),
        &signed_pairing.slh_dsa_root_sig,
    )
    .unwrap();

    let policy = PairingVerificationPolicy {
        min_epoch: 7,
        expected_host_id: "host-01.lan",
        expected_cert_sha384_hex: Some(&cert_sha384),
        pinned_root_slh_dsa_pk: root_slh.public_key(),
        pinned_host_sig_pk: Some(host_sig.public_key()),
    };
    verify_pairing_manifest(&signed_pairing, &policy).unwrap();

    // Downgrade tests: epoch rollback, older protocol_version, weak suite, tampered SLH-DSA sig
    let old_epoch_policy = PairingVerificationPolicy {
        min_epoch: 8,
        ..policy.clone()
    };
    assert!(matches!(
        verify_pairing_manifest(&signed_pairing, &old_epoch_policy),
        Err(PqcError::DowngradeRejected(_))
    ));

    let mut downgraded = signed_pairing.clone();
    downgraded.manifest.protocol_version = 1;
    assert!(matches!(
        verify_pairing_manifest(&downgraded, &policy),
        Err(PqcError::DowngradeRejected(_))
    ));

    let mut weak_suite = signed_pairing.clone();
    weak_suite.manifest.suite = "AES-128-GCM-RSA2048".into();
    assert!(matches!(
        verify_pairing_manifest(&weak_suite, &policy),
        Err(PqcError::DowngradeRejected(_))
    ));

    let mut tampered_slh = signed_pairing.clone();
    tampered_slh.slh_dsa_root_sig[0] ^= 0x80;
    assert_eq!(
        verify_pairing_manifest(&tampered_slh, &policy),
        Err(PqcError::SignatureInvalid("SLH-DSA-SHA2-256f"))
    );

    // 5. Dual-signed release manifest (Hybrid ML-DSA-87+Ed25519 + SLH-DSA FIPS 205)
    let release_json = format!(
        r#"{{"format":1,"version":"0.2.0","revision":"{}","builds":{{"arm64":{{"file":"sds-0.2.0-arm64.zip","sha256":"{}","bytes":1024}}}}}}"#,
        "b".repeat(40),
        "c".repeat(64)
    );
    let release_sig =
        sign_release_manifest_bytes(release_json.as_bytes(), 12, &host_sig, &root_slh).unwrap();
    let verified_manifest = parse_and_verify_signed_release_manifest(
        release_json.as_bytes(),
        &release_sig,
        12,
        host_sig.public_key(),
        root_slh.public_key(),
    )
    .unwrap();
    assert_eq!(verified_manifest.version, "0.2.0");

    assert!(parse_and_verify_signed_release_manifest(
        release_json.as_bytes(),
        &release_sig,
        13,
        host_sig.public_key(),
        root_slh.public_key(),
    )
    .is_err());
}

#[test]
fn verify_archive_with_signed_manifest_and_fail_closed_policy() {
    use sds_installer::archive::{
        verify_archive_with_signed_manifest, PqcReleaseVerificationInput, SignedReleaseTrustPolicy,
        MAX_ARCHIVE_BYTES,
    };
    use sds_installer::pqc::{sign_release_manifest_bytes, HybridSigKeypair, SlhDsaRootKeypair};

    let dir = tempdir().unwrap();
    let archive_path = dir.path().join("sds-0.3.0-arm64.zip");
    std::fs::write(&archive_path, b"dummy-signed-release-payload").unwrap();
    let sha256 = compute_file_sha256(&archive_path).unwrap();

    let host_sig = HybridSigKeypair::generate().unwrap();
    let root_slh = SlhDsaRootKeypair::generate().unwrap();

    let manifest_bytes = format!(
        r#"{{"format":1,"version":"0.3.0","revision":"{}","builds":{{"arm64":{{"file":"sds-0.3.0-arm64.zip","sha256":"{}","bytes":{}}}}}}}"#,
        "d".repeat(40),
        sha256,
        std::fs::metadata(&archive_path).unwrap().len()
    );
    let sig_bundle =
        sign_release_manifest_bytes(manifest_bytes.as_bytes(), 5, &host_sig, &root_slh).unwrap();
    let trust_policy = SignedReleaseTrustPolicy {
        min_epoch: 5,
        pinned_hybrid_pk: host_sig.public_key().clone(),
        pinned_slh_pk: root_slh.public_key().clone(),
    };

    let manifest_path = dir.path().join("release.manifest.json");
    let sig_path = dir.path().join("release.sigbundle.json");
    let policy_path = dir.path().join("release.trustpolicy.json");
    std::fs::write(&manifest_path, manifest_bytes.as_bytes()).unwrap();
    std::fs::write(&sig_path, serde_json::to_vec(&sig_bundle).unwrap()).unwrap();
    std::fs::write(&policy_path, serde_json::to_vec(&trust_policy).unwrap()).unwrap();

    let verified = verify_archive_with_signed_manifest(
        &archive_path,
        &sha256,
        MAX_ARCHIVE_BYTES,
        &PqcReleaseVerificationInput {
            manifest_path: Some(&manifest_path),
            sig_bundle_path: Some(&sig_path),
            trust_policy_path: Some(&policy_path),
            require_signed: true,
        },
    )
    .unwrap();
    assert_eq!(verified.2.unwrap().version, "0.3.0");

    // Missing signed metadata must fail closed when require_signed = true
    assert!(verify_archive_with_signed_manifest(
        &archive_path,
        &sha256,
        MAX_ARCHIVE_BYTES,
        &PqcReleaseVerificationInput {
            manifest_path: None,
            sig_bundle_path: None,
            trust_policy_path: None,
            require_signed: true,
        },
    )
    .is_err());

    // Downgrade epoch must fail closed
    let higher_policy = SignedReleaseTrustPolicy {
        min_epoch: 6,
        ..trust_policy
    };
    std::fs::write(&policy_path, serde_json::to_vec(&higher_policy).unwrap()).unwrap();
    assert!(verify_archive_with_signed_manifest(
        &archive_path,
        &sha256,
        MAX_ARCHIVE_BYTES,
        &PqcReleaseVerificationInput {
            manifest_path: Some(&manifest_path),
            sig_bundle_path: Some(&sig_path),
            trust_policy_path: Some(&policy_path),
            require_signed: true,
        },
    )
    .is_err());
}

#[tokio::test]
async fn probe_host_never_marks_pq_tls13_ok_when_handshake_incomplete() {
    // Bind a TCP listener that immediately drops after ClientHello (handshake never completes).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 512];
            let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;
            drop(stream);
        }
    });

    let rep = probe_host(&HostProbeRequest {
        host: "127.0.0.1".into(),
        https_port: port,
        http_port: alloc_closed_port(),
        webui_port: alloc_closed_port(),
        rtsp_port: alloc_closed_port(),
        ssh_target: None,
        require_pq_ssh: false,
        strict_ssh_host_key: false,
        ssh_cert_path: None,
    })
    .await
    .unwrap();
    assert!(!rep.pq_tls13_ok);
    h.abort();
}

#[test]
fn cpp_openssl4_rust_pqc_cross_verification_interop() {
    use sds_installer::pqc::{
        aes256_gcm_seal, hybrid_kem_encapsulate, hybrid_sig_verify, slh_dsa_verify,
        HybridKemKeypair, HybridSigKeypair, HybridSigPublicKey, HybridSignature, SlhDsaRootKeypair,
        SlhDsaRootPublicKey,
    };

    // Assert source parity in sunshine/src/crypto.cpp as well.
    let crypto_cpp = Path::new(env!("CARGO_MANIFEST_DIR")).join("../sunshine/src/crypto.cpp");
    if crypto_cpp.is_file() {
        let src = std::fs::read_to_string(&crypto_cpp).unwrap();
        assert!(src.contains(r#"HYBRID_SIG_DOMAIN {"sds-cnsa2-hybrid-sig-v2\0", 24}"#));
        assert!(src.contains(r#"SLH_DSA_CONTEXT {"sds-cnsa2-root-v2"}"#));
        assert!(src.contains("OSSL_SIGNATURE_PARAM_CONTEXT_STRING"));
    }

    let openssl_inc = Path::new("/opt/homebrew/opt/openssl@4/include");
    let openssl_lib = Path::new("/opt/homebrew/opt/openssl@4/lib");
    if !openssl_inc.is_dir() || !openssl_lib.is_dir() {
        eprintln!("Skipping OpenSSL 4.x C++<->Rust interop test (OpenSSL 4 not found at /opt/homebrew/opt/openssl@4)");
        return;
    }

    let dir = tempdir().unwrap();
    let cpp_path = dir.path().join("interop.cpp");
    let bin_path = dir.path().join("interop");
    let cpp_src = r#"
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static std::vector<unsigned char> from_hex(const char *s) {
  std::vector<unsigned char> out;
  size_t len = strlen(s);
  for (size_t i = 0; i + 1 < len; i += 2) {
    unsigned int v = 0;
    sscanf(s + i, "%2x", &v);
    out.push_back(static_cast<unsigned char>(v));
  }
  return out;
}
static void to_hex(const std::vector<unsigned char> &v) {
  for (auto b : v) printf("%02x", b);
  printf("\n");
}
static std::vector<unsigned char> hkdf_sha384(const std::vector<unsigned char> &ikm) {
  const char salt[] = "sds-cnsa2-hybrid-kem-v2";
  const char info[] = "ML-KEM-1024+X25519";
  char dig[] = "SHA384";
  EVP_KDF *kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
  EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
  EVP_KDF_free(kdf);
  OSSL_PARAM params[5] = {
    OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, dig, 0),
    OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm.data(), ikm.size()),
    OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, sizeof(salt) - 1),
    OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, sizeof(info) - 1),
    OSSL_PARAM_construct_end()
  };
  std::vector<unsigned char> out(32);
  if (EVP_KDF_derive(kctx, out.data(), out.size(), params) != 1) out.clear();
  EVP_KDF_CTX_free(kctx);
  return out;
}
int main(int argc, char **argv) {
  std::string cmd = argv[1];
  if (cmd == "slh-sign") {
    auto msg = from_hex(argv[2]);
    EVP_PKEY *pk_obj = EVP_PKEY_Q_keygen(nullptr, nullptr, "SLH-DSA-SHA2-256f");
    size_t pk_len = 0;
    EVP_PKEY_get_raw_public_key(pk_obj, nullptr, &pk_len);
    std::vector<unsigned char> pk(pk_len);
    EVP_PKEY_get_raw_public_key(pk_obj, pk.data(), &pk_len);
    const char ctx[] = "sds-cnsa2-root-v2";
    OSSL_PARAM params[2] = {
      OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx, sizeof(ctx) - 1),
      OSSL_PARAM_construct_end()
    };
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    if (EVP_DigestSignInit_ex(m, nullptr, nullptr, nullptr, nullptr, pk_obj, params) != 1) return 11;
    size_t sl = 0;
    EVP_DigestSign(m, nullptr, &sl, msg.data(), msg.size());
    std::vector<unsigned char> sig(sl);
    if (EVP_DigestSign(m, sig.data(), &sl, msg.data(), msg.size()) != 1) return 12;
    sig.resize(sl);
    to_hex(pk);
    to_hex(sig);
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(pk_obj);
    return 0;
  }
  if (cmd == "slh-verify") {
    auto pk = from_hex(argv[2]);
    auto msg = from_hex(argv[3]);
    auto sig = from_hex(argv[4]);
    EVP_PKEY *p = EVP_PKEY_new_raw_public_key_ex(nullptr, "SLH-DSA-SHA2-256f", nullptr, pk.data(), pk.size());
    const char ctx[] = "sds-cnsa2-root-v2";
    OSSL_PARAM params[2] = {
      OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx, sizeof(ctx) - 1),
      OSSL_PARAM_construct_end()
    };
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    if (!p || EVP_DigestVerifyInit_ex(m, nullptr, nullptr, nullptr, nullptr, p, params) != 1) return 21;
    int ok = EVP_DigestVerify(m, sig.data(), sig.size(), msg.data(), msg.size());
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(p);
    return ok == 1 ? 0 : 22;
  }
  if (cmd == "hybrid-sign") {
    auto msg = from_hex(argv[2]);
    std::vector<unsigned char> dmsg;
    const char dom[] = "sds-cnsa2-hybrid-sig-v2";
    dmsg.insert(dmsg.end(), dom, dom + sizeof(dom)); // includes trailing NUL
    dmsg.insert(dmsg.end(), msg.begin(), msg.end());
    auto sign_one = [&](const char *alg, std::vector<unsigned char> &pk_out, std::vector<unsigned char> &sig_out) -> bool {
      EVP_PKEY *k = EVP_PKEY_Q_keygen(nullptr, nullptr, alg);
      size_t pl = 0; EVP_PKEY_get_raw_public_key(k, nullptr, &pl);
      pk_out.resize(pl); EVP_PKEY_get_raw_public_key(k, pk_out.data(), &pl);
      EVP_MD_CTX *m = EVP_MD_CTX_new();
      if (EVP_DigestSignInit_ex(m, nullptr, nullptr, nullptr, nullptr, k, nullptr) != 1) return false;
      size_t sl = 0; EVP_DigestSign(m, nullptr, &sl, dmsg.data(), dmsg.size());
      sig_out.resize(sl);
      bool ok = EVP_DigestSign(m, sig_out.data(), &sl, dmsg.data(), dmsg.size()) == 1;
      sig_out.resize(sl);
      EVP_MD_CTX_free(m); EVP_PKEY_free(k);
      return ok;
    };
    std::vector<unsigned char> ml_pk, ml_sig, ed_pk, ed_sig;
    if (!sign_one("ML-DSA-87", ml_pk, ml_sig) || !sign_one("ED25519", ed_pk, ed_sig)) return 31;
    to_hex(ml_pk); to_hex(ml_sig); to_hex(ed_pk); to_hex(ed_sig);
    return 0;
  }
  if (cmd == "hybrid-verify") {
    auto ml_pk = from_hex(argv[2]);
    auto ml_sig = from_hex(argv[3]);
    auto ed_pk = from_hex(argv[4]);
    auto ed_sig = from_hex(argv[5]);
    auto msg = from_hex(argv[6]);
    std::vector<unsigned char> dmsg;
    const char dom[] = "sds-cnsa2-hybrid-sig-v2";
    dmsg.insert(dmsg.end(), dom, dom + sizeof(dom));
    dmsg.insert(dmsg.end(), msg.begin(), msg.end());
    auto ver_one = [&](const char *alg, const std::vector<unsigned char> &pk, const std::vector<unsigned char> &sig) -> bool {
      EVP_PKEY *p = EVP_PKEY_new_raw_public_key_ex(nullptr, alg, nullptr, pk.data(), pk.size());
      EVP_MD_CTX *m = EVP_MD_CTX_new();
      bool ok = p && EVP_DigestVerifyInit_ex(m, nullptr, nullptr, nullptr, nullptr, p, nullptr) == 1 &&
                EVP_DigestVerify(m, sig.data(), sig.size(), dmsg.data(), dmsg.size()) == 1;
      EVP_MD_CTX_free(m); EVP_PKEY_free(p);
      return ok;
    };
    return (ver_one("ML-DSA-87", ml_pk, ml_sig) && ver_one("ED25519", ed_pk, ed_sig)) ? 0 : 41;
  }
  if (cmd == "kem-encap") {
    auto ml_ek = from_hex(argv[2]);
    auto x_pk = from_hex(argv[3]);
    EVP_PKEY *peer_ml = EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-KEM-1024", nullptr, ml_ek.data(), ml_ek.size());
    EVP_PKEY *peer_x = EVP_PKEY_new_raw_public_key_ex(nullptr, "X25519", nullptr, x_pk.data(), x_pk.size());
    EVP_PKEY_CTX *ec = EVP_PKEY_CTX_new_from_pkey(nullptr, peer_ml, nullptr);
    EVP_PKEY_encapsulate_init(ec, nullptr);
    size_t ct_l = 0, ss_l = 0;
    EVP_PKEY_encapsulate(ec, nullptr, &ct_l, nullptr, &ss_l);
    std::vector<unsigned char> ct(ct_l), ml_ss(ss_l);
    EVP_PKEY_encapsulate(ec, ct.data(), &ct_l, ml_ss.data(), &ss_l);
    EVP_PKEY *eph = EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519");
    size_t eph_l = 0; EVP_PKEY_get_raw_public_key(eph, nullptr, &eph_l);
    std::vector<unsigned char> eph_pub(eph_l);
    EVP_PKEY_get_raw_public_key(eph, eph_pub.data(), &eph_l);
    EVP_PKEY_CTX *dc = EVP_PKEY_CTX_new_from_pkey(nullptr, eph, nullptr);
    EVP_PKEY_derive_init(dc); EVP_PKEY_derive_set_peer(dc, peer_x);
    size_t x_l = 0; EVP_PKEY_derive(dc, nullptr, &x_l);
    std::vector<unsigned char> x_ss(x_l); EVP_PKEY_derive(dc, x_ss.data(), &x_l);
    std::vector<unsigned char> ikm;
    ikm.insert(ikm.end(), ml_ss.begin(), ml_ss.end());
    ikm.insert(ikm.end(), x_ss.begin(), x_ss.end());
    ikm.insert(ikm.end(), ct.begin(), ct.end());
    ikm.insert(ikm.end(), eph_pub.begin(), eph_pub.end());
    ikm.insert(ikm.end(), ml_ek.begin(), ml_ek.end());
    ikm.insert(ikm.end(), x_pk.begin(), x_pk.end());
    auto shared = hkdf_sha384(ikm);
    to_hex(ct); to_hex(eph_pub); to_hex(shared);
    EVP_PKEY_CTX_free(ec); EVP_PKEY_CTX_free(dc);
    EVP_PKEY_free(eph); EVP_PKEY_free(peer_ml); EVP_PKEY_free(peer_x);
    return 0;
  }
  if (cmd == "gcm-open") {
    auto key = from_hex(argv[2]);
    auto iv = from_hex(argv[3]);
    auto aad = from_hex(argv[4]);
    auto ct_tag = from_hex(argv[5]);
    size_t clen = ct_tag.size() - 16;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, (int)iv.size(), nullptr);
    EVP_DecryptInit_ex(c, nullptr, nullptr, key.data(), iv.data());
    int outl = 0;
    EVP_DecryptUpdate(c, nullptr, &outl, aad.data(), (int)aad.size());
    std::vector<unsigned char> pt(clen);
    EVP_DecryptUpdate(c, pt.data(), &outl, ct_tag.data(), (int)clen);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, ct_tag.data() + clen);
    int fl = 0;
    int ok = EVP_DecryptFinal_ex(c, pt.data() + outl, &fl);
    EVP_CIPHER_CTX_free(c);
    if (ok != 1) return 51;
    pt.resize(outl + fl);
    to_hex(pt);
    return 0;
  }
  return 99;
}
"#;
    std::fs::write(&cpp_path, cpp_src).unwrap();
    let compile = std::process::Command::new("clang++")
        .args([
            "-std=c++20",
            &format!("-I{}", openssl_inc.display()),
            &format!("-L{}", openssl_lib.display()),
            &format!("-Wl,-rpath,{}", openssl_lib.display()),
            "-lcrypto",
        ])
        .arg(&cpp_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .unwrap();
    assert!(
        compile.status.success(),
        "clang++ failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let msg = b"cross-lang-cnsa2-interop-payload";
    let msg_hex = hex::encode(msg);

    // 1. C++ SLH-DSA sign -> Rust verify
    let out = std::process::Command::new(&bin_path)
        .args(["slh-sign", &msg_hex])
        .output()
        .unwrap();
    assert!(out.status.success());
    let lines: Vec<String> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    let cpp_slh_pk = SlhDsaRootPublicKey {
        bytes: hex::decode(&lines[0]).unwrap(),
    };
    let cpp_slh_sig = hex::decode(&lines[1]).unwrap();
    slh_dsa_verify(&cpp_slh_pk, msg, &cpp_slh_sig).unwrap();

    // 2. Rust SLH-DSA sign -> C++ verify
    let rust_slh = SlhDsaRootKeypair::generate().unwrap();
    let rust_slh_sig = rust_slh.sign(msg).unwrap();
    let ver_slh = std::process::Command::new(&bin_path)
        .args([
            "slh-verify",
            &hex::encode(&rust_slh.public_key().bytes),
            &msg_hex,
            &hex::encode(&rust_slh_sig),
        ])
        .output()
        .unwrap();
    assert!(ver_slh.status.success());

    // 3. C++ Hybrid Sign (ML-DSA-87 + Ed25519) -> Rust verify
    let out = std::process::Command::new(&bin_path)
        .args(["hybrid-sign", &msg_hex])
        .output()
        .unwrap();
    assert!(out.status.success());
    let lines: Vec<String> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    let cpp_hyb_pk = HybridSigPublicKey {
        ml_dsa_87_pk: hex::decode(&lines[0]).unwrap(),
        ed25519_pk: hex::decode(&lines[2]).unwrap(),
    };
    let cpp_hyb_sig = HybridSignature {
        ml_dsa_87_sig: hex::decode(&lines[1]).unwrap(),
        ed25519_sig: hex::decode(&lines[3]).unwrap(),
    };
    hybrid_sig_verify(&cpp_hyb_pk, msg, &cpp_hyb_sig).unwrap();

    // 4. Rust Hybrid Sign -> C++ verify
    let rust_hyb = HybridSigKeypair::generate().unwrap();
    let rust_hyb_sig = rust_hyb.sign(msg).unwrap();
    let ver_hyb = std::process::Command::new(&bin_path)
        .args([
            "hybrid-verify",
            &hex::encode(&rust_hyb.public_key().ml_dsa_87_pk),
            &hex::encode(&rust_hyb_sig.ml_dsa_87_sig),
            &hex::encode(&rust_hyb.public_key().ed25519_pk),
            &hex::encode(&rust_hyb_sig.ed25519_sig),
            &msg_hex,
        ])
        .output()
        .unwrap();
    assert!(ver_hyb.status.success());

    // 5. Rust Hybrid KEM Keypair <-> C++ Hybrid KEM encapsulate + HKDF-SHA384
    let rust_kem = HybridKemKeypair::generate().unwrap();
    let out = std::process::Command::new(&bin_path)
        .args([
            "kem-encap",
            &hex::encode(&rust_kem.public_key().ml_kem_1024_ek),
            &hex::encode(&rust_kem.public_key().x25519_pk),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let lines: Vec<String> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    let ct = sds_installer::pqc::HybridKemCiphertext {
        ml_kem_ct: hex::decode(&lines[0]).unwrap(),
        x25519_eph_pk: hex::decode(&lines[1]).unwrap(),
    };
    let cpp_ss = hex::decode(&lines[2]).unwrap();
    let rust_ss = rust_kem.decapsulate(&ct).unwrap();
    assert_eq!(rust_ss.as_slice(), cpp_ss.as_slice());

    // Also test Rust encapsulate -> key bytes non-empty
    let (_ct2, ss2) = hybrid_kem_encapsulate(rust_kem.public_key()).unwrap();
    assert_eq!(ss2.len(), 32);

    // 6. Rust AES-256-GCM seal -> C++ OpenSSL 4.1.0 decrypt
    let nonce = random_test_bytes::<12>();
    let aad = b"cnsa2-aad-interop";
    let sealed = aes256_gcm_seal(&rust_ss, &nonce, aad, msg).unwrap();
    let gcm_out = std::process::Command::new(&bin_path)
        .args([
            "gcm-open",
            &hex::encode(rust_ss.as_slice()),
            &hex::encode(nonce),
            &hex::encode(aad),
            &hex::encode(&sealed),
        ])
        .output()
        .unwrap();
    assert!(gcm_out.status.success());
    let dec_hex = String::from_utf8(gcm_out.stdout).unwrap();
    assert_eq!(hex::decode(dec_hex.trim()).unwrap(), msg);
}

// ---------------------------------------------------------------------------------------------
// Remote access over a tailnet: `--tailnet-client-ip`
// ---------------------------------------------------------------------------------------------

const TAILNET_A: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 10);
const TAILNET_B: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 7);

fn lan_controller() -> IpAddr {
    "192.168.10.20".parse().unwrap()
}

fn tailnet_params(
    profile: HostProfileKind,
    backend: FirewallBackend,
    tailnet: &[&str],
) -> HostConfigParams {
    HostConfigParams {
        tailnet_client_ips: tailnet.iter().map(|s| s.to_string()).collect(),
        instance_name: "sds-host".into(),
        profile,
        controller_ip: "192.168.10.20".into(),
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
        firewall_backend: backend,
        require_cnsa2: true,
        install_dir: None,
    }
}

#[test]
fn tailnet_ufw_rules_mirror_controller_rules_per_tailnet_ip() {
    let fw = generate_firewall_commands_with_tailnet(
        FirewallBackend::Ufw,
        lan_controller(),
        true,
        &[TAILNET_A, TAILNET_B],
    );
    let expected = vec![
        r#"sudo ufw allow in from 192.168.10.20 to any port 47984 proto tcp comment "sds-https""#,
        r#"sudo ufw allow in from 192.168.10.20 to any port 48010 proto tcp comment "sds-rtsp""#,
        r#"sudo ufw allow in from 192.168.10.20 to any port 47998:48000 proto udp comment "sds-av""#,
        r#"sudo ufw allow in from 192.168.10.20 to any port 48002 proto udp comment "sds-mic""#,
        r#"sudo ufw allow in from 100.64.0.10 to any port 47984 proto tcp comment "sds-https-tailnet""#,
        r#"sudo ufw allow in from 100.64.0.10 to any port 48010 proto tcp comment "sds-rtsp-tailnet""#,
        r#"sudo ufw allow in from 100.64.0.10 to any port 47998:48000 proto udp comment "sds-av-tailnet""#,
        r#"sudo ufw allow in from 100.64.0.10 to any port 48002 proto udp comment "sds-mic-tailnet""#,
        r#"sudo ufw allow in from 100.100.100.7 to any port 47984 proto tcp comment "sds-https-tailnet""#,
        r#"sudo ufw allow in from 100.100.100.7 to any port 48010 proto tcp comment "sds-rtsp-tailnet""#,
        r#"sudo ufw allow in from 100.100.100.7 to any port 47998:48000 proto udp comment "sds-av-tailnet""#,
        r#"sudo ufw allow in from 100.100.100.7 to any port 48002 proto udp comment "sds-mic-tailnet""#,
        r#"sudo ufw deny in to any port 47990 proto tcp comment "sds-block-webui""#,
    ];
    assert_eq!(fw.setup_streaming, expected);
    // Pairing (47989) stays LAN-controller only.
    assert_eq!(fw.open_pairing_47989.len(), 1);
    assert!(fw.open_pairing_47989[0].contains("192.168.10.20"));
    assert!(!fw.open_pairing_47989.join("\n").contains("100.64"));
}

#[test]
fn tailnet_ufw_rules_omit_mic_rule_when_mic_disabled() {
    let fw = generate_firewall_commands_with_tailnet(
        FirewallBackend::Ufw,
        lan_controller(),
        false,
        &[TAILNET_A],
    );
    let all = fw.setup_streaming.join("\n");
    assert!(all.contains("sds-av-tailnet"));
    assert!(!all.contains("48002"));
    assert!(!all.contains("sds-mic-tailnet"));
}

#[test]
fn tailnet_nftables_rules_precede_the_drop_rules() {
    let fw = generate_firewall_commands_with_tailnet(
        FirewallBackend::Nftables,
        lan_controller(),
        true,
        &[TAILNET_A],
    );
    let s = &fw.setup_streaming;
    let pos = |needle: &str| {
        s.iter()
            .position(|c| c.contains(needle))
            .unwrap_or_else(|| panic!("missing {needle}"))
    };
    assert_eq!(
        s[pos("sds-tcp-tailnet")],
        r#"sudo nft add rule inet sds_filter input ip saddr 100.64.0.10 tcp dport { 47984, 48010 } accept comment "sds-tcp-tailnet""#
    );
    assert_eq!(
        s[pos("sds-av-tailnet")],
        r#"sudo nft add rule inet sds_filter input ip saddr 100.64.0.10 udp dport 47998-48000 accept comment "sds-av-tailnet""#
    );
    assert_eq!(
        s[pos("sds-mic-tailnet")],
        r#"sudo nft add rule inet sds_filter input ip saddr 100.64.0.10 udp dport 48002 accept comment "sds-mic-tailnet""#
    );
    let first_drop = pos("sds-drop-other-tcp");
    assert!(pos("sds-tcp-tailnet") < first_drop);
    assert!(pos("sds-av-tailnet") < first_drop);
    assert!(pos("sds-mic-tailnet") < first_drop);
    // Cleanup deletes the whole table, which holds the tailnet rules too.
    assert_eq!(
        fw.remove_firewall,
        vec!["sudo nft delete table inet sds_filter".to_string()]
    );
}

#[test]
fn tailnet_firewalld_rules_are_scoped_to_each_tailnet_ip_only() {
    let fw = generate_firewall_commands_with_tailnet(
        FirewallBackend::Firewalld,
        lan_controller(),
        true,
        &[TAILNET_A],
    );
    let all = fw.setup_streaming.join("\n");
    for (port, proto) in [
        ("47984", "tcp"),
        ("48010", "tcp"),
        ("47998-48000", "udp"),
        ("48002", "udp"),
    ] {
        let rule = format!(
            "rule family=\"ipv4\" source address=\"100.64.0.10/32\" port port=\"{port}\" protocol=\"{proto}\" accept"
        );
        assert!(all.contains(&rule), "missing {rule}");
    }
    assert!(!all.contains("100.64.0.0/10"));
    // The cleanup matches by port, so it removes the tailnet rich rules as well.
    let cleanup = fw.remove_firewall.join("\n");
    for port in ["47984", "48010", "47998-48000", "48002"] {
        assert!(cleanup.contains(&format!("port=\"{port}\"")));
    }
    // The reload stays the last setup command, after the tailnet rules.
    assert_eq!(
        fw.setup_streaming.last().unwrap(),
        "sudo firewall-cmd --reload"
    );
}

#[test]
fn tailnet_ufw_cleanup_pattern_matches_every_tailnet_comment() {
    let fw = generate_firewall_commands_with_tailnet(
        FirewallBackend::Ufw,
        lan_controller(),
        true,
        &[TAILNET_A],
    );
    let cleanup = fw.remove_firewall.join("\n");
    let start = cleanup.find("/sds-(").expect("alternation present") + "/sds-(".len();
    let alternation: Vec<&str> = cleanup[start..]
        .split(')')
        .next()
        .unwrap()
        .split('|')
        .collect();
    let mut seen = 0;
    for cmd in &fw.setup_streaming {
        if let Some(c) = cmd.split("comment \"").nth(1) {
            let comment = c.trim_end_matches('"');
            if comment.ends_with("-tailnet") {
                seen += 1;
                // awk matches `sds-(alt)` as a substring of the comment text.
                assert!(
                    alternation
                        .iter()
                        .any(|alt| comment.starts_with(&format!("sds-{alt}"))),
                    "cleanup pattern misses {comment}"
                );
            }
        }
    }
    assert_eq!(seen, 4);
}

#[test]
fn tailnet_windows_script_and_commands_carry_the_tailnet_clients() {
    let fw = generate_firewall_commands_with_tailnet(
        FirewallBackend::Windows,
        lan_controller(),
        true,
        &[TAILNET_A, TAILNET_B],
    );
    assert_eq!(
        fw.setup_streaming,
        vec!["powershell -ExecutionPolicy Bypass -File configure-windows-host.ps1 -ControllerIp 192.168.10.20 -TailnetClientIp 100.64.0.10,100.100.100.7".to_string()]
    );
    assert_eq!(
        fw.open_pairing_47989,
        vec!["powershell -ExecutionPolicy Bypass -File configure-windows-host.ps1 -ControllerIp 192.168.10.20 -OpenPairing".to_string()]
    );
    assert_eq!(
        fw.remove_firewall,
        vec![
            "powershell -ExecutionPolicy Bypass -File configure-windows-host.ps1 -Uninstall"
                .to_string()
        ]
    );

    let bundle = generate_host_bundle(&tailnet_params(
        HostProfileKind::WindowsHost,
        FirewallBackend::Auto,
        &["100.64.0.10", "100.100.100.7"],
    ))
    .unwrap();
    let script = &bundle.files["configure-windows-host.ps1"].content;
    assert!(
        script.contains("    [string[]]$TailnetClientIp = @('100.64.0.10', '100.100.100.7'),\n")
    );
    for name in [
        "SDS-Allow-HTTPS-47984-Tailnet",
        "SDS-Allow-RTSP-48010-Tailnet",
        "SDS-Allow-Stream-UDP-Tailnet",
        "SDS-Allow-Mic-48002-Tailnet",
    ] {
        assert!(script.contains(name), "missing rule {name}");
    }
    // -Uninstall removes every SDS-* rule, which includes the tailnet rules.
    assert!(script.contains("Get-NetFirewallRule -DisplayName 'SDS-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"));
    // Block rules must exclude the tailnet clients; they are never allowed as a whole range.
    assert!(script.contains(
        "Get-NonControllerRange ([System.Net.IPAddress[]]@(@($controllers) + @($tailnetClients)))"
    ));
    assert!(script.contains("Test-TailnetAddress"));
    assert!(!script.contains("100.64.0.0/10'"));
    assert_eq!(bundle.firewall.setup_streaming, fw.setup_streaming);
}

#[test]
fn tailnet_flag_absent_leaves_firewall_output_unchanged() {
    for backend in [
        FirewallBackend::Ufw,
        FirewallBackend::Firewalld,
        FirewallBackend::Nftables,
        FirewallBackend::Windows,
    ] {
        for mic in [true, false] {
            let plain = generate_firewall_commands(backend, lan_controller(), mic);
            let with_empty =
                generate_firewall_commands_with_tailnet(backend, lan_controller(), mic, &[]);
            assert_eq!(
                serde_json::to_string(&plain).unwrap(),
                serde_json::to_string(&with_empty).unwrap(),
                "{backend:?} mic={mic}"
            );
            let all = serde_json::to_string(&plain).unwrap().to_lowercase();
            assert!(!all.contains("tailnet"), "{backend:?} leaks tailnet rules");
            assert!(!all.contains("100.64"));
        }
    }
    // Golden: the exact pre-existing ufw / nftables / Windows output.
    let ufw = generate_firewall_commands(FirewallBackend::Ufw, lan_controller(), true);
    assert_eq!(
        ufw.setup_streaming,
        vec![
            r#"sudo ufw allow in from 192.168.10.20 to any port 47984 proto tcp comment "sds-https""#,
            r#"sudo ufw allow in from 192.168.10.20 to any port 48010 proto tcp comment "sds-rtsp""#,
            r#"sudo ufw allow in from 192.168.10.20 to any port 47998:48000 proto udp comment "sds-av""#,
            r#"sudo ufw allow in from 192.168.10.20 to any port 48002 proto udp comment "sds-mic""#,
            r#"sudo ufw deny in to any port 47990 proto tcp comment "sds-block-webui""#,
        ]
    );
    let win = generate_firewall_commands(FirewallBackend::Windows, lan_controller(), true);
    assert_eq!(
        win.setup_streaming,
        vec!["powershell -ExecutionPolicy Bypass -File configure-windows-host.ps1 -ControllerIp 192.168.10.20".to_string()]
    );

    // Bundles: an empty list generates exactly what the default params generate, and the
    // Windows script keeps its empty tailnet default.
    for (profile, backend) in [
        (HostProfileKind::LinuxVirtualX11, FirewallBackend::Ufw),
        (HostProfileKind::LinuxVirtualX11, FirewallBackend::Nftables),
        (HostProfileKind::LinuxVirtualX11, FirewallBackend::Firewalld),
        (HostProfileKind::WindowsHost, FirewallBackend::Auto),
    ] {
        let bundle = generate_host_bundle(&tailnet_params(profile, backend, &[])).unwrap();
        let fw = serde_json::to_string(&bundle.firewall)
            .unwrap()
            .to_lowercase();
        assert!(!fw.contains("tailnet"));
        assert!(!bundle
            .commands_preview
            .join("\n")
            .to_lowercase()
            .contains("tailnet"));
        for (name, file) in &bundle.files {
            if name == "configure-windows-host.ps1" {
                assert!(file
                    .content
                    .contains("    [string[]]$TailnetClientIp = @(),\n"));
            } else {
                assert!(
                    !file.content.to_lowercase().contains("tailnet"),
                    "{name} mentions tailnet without the flag"
                );
            }
        }
    }
}

#[test]
fn tailnet_bundle_rejects_invalid_addresses_and_dedupes() {
    for bad in [
        "8.8.8.8",
        "192.168.10.30",
        "127.0.0.1",
        "100.64.0.0",
        "100.127.255.255",
        "100.100.100.100",
        "fd7a:115c:a1e0::1",
        "not-an-ip",
    ] {
        let err = generate_host_bundle(&tailnet_params(
            HostProfileKind::LinuxVirtualX11,
            FirewallBackend::Ufw,
            &[bad],
        ))
        .expect_err(bad);
        assert!(!err.is_empty());
    }
    let bundle = generate_host_bundle(&tailnet_params(
        HostProfileKind::LinuxVirtualX11,
        FirewallBackend::Ufw,
        &["100.64.0.10", "100.64.0.10"],
    ))
    .unwrap();
    let n = bundle
        .firewall
        .setup_streaming
        .iter()
        .filter(|c| c.contains("sds-https-tailnet"))
        .count();
    assert_eq!(n, 1, "duplicate tailnet IPs must collapse to one rule set");
    assert_eq!(bundle.controller_ip, "192.168.10.20");
}

#[test]
fn tailnet_client_ips_default_to_empty_when_deserializing_old_params() {
    let mut value = serde_json::to_value(tailnet_params(
        HostProfileKind::LinuxVirtualX11,
        FirewallBackend::Ufw,
        &[],
    ))
    .unwrap();
    value.as_object_mut().unwrap().remove("tailnet_client_ips");
    let parsed: HostConfigParams = serde_json::from_value(value).unwrap();
    assert!(parsed.tailnet_client_ips.is_empty());
}

#[test]
fn gen_config_cli_accepts_repeatable_tailnet_client_ip() {
    use clap::Parser;
    let parsed = Cli::try_parse_from([
        "sds-installer",
        "gen-config",
        "--profile",
        "linux-virtual-x11",
        "--controller-ip",
        "192.168.1.10",
        "--tailnet-client-ip",
        "100.64.0.10",
        "--tailnet-client-ip",
        "100.100.100.7",
        "--out",
        "/tmp/out",
    ])
    .unwrap();
    match parsed.command.unwrap() {
        Commands::GenConfig {
            tailnet_client_ip, ..
        } => assert_eq!(tailnet_client_ip, vec!["100.64.0.10", "100.100.100.7"]),
        other => panic!("unexpected parsed command: {other:?}"),
    }
    let none = Cli::try_parse_from([
        "sds-installer",
        "gen-config",
        "--profile",
        "linux-virtual-x11",
        "--controller-ip",
        "192.168.1.10",
        "--out",
        "/tmp/out",
    ])
    .unwrap();
    match none.command.unwrap() {
        Commands::GenConfig {
            tailnet_client_ip, ..
        } => assert!(tailnet_client_ip.is_empty()),
        other => panic!("unexpected parsed command: {other:?}"),
    }
}

#[test]
fn gen_config_cli_writes_tailnet_rules_and_rejects_bad_tailnet_ip() {
    let dir = tempdir().unwrap();
    let run = |tailnet: &[&str], out: &Path| {
        let mut args = vec![
            "sds-installer",
            "gen-config",
            "--profile",
            "linux-virtual-x11",
            "--controller-ip",
            "192.168.10.20",
            "--firewall",
            "ufw",
            "--out",
            out.to_str().unwrap(),
        ];
        for ip in tailnet {
            args.push("--tailnet-client-ip");
            args.push(ip);
        }
        run_cli_status(<Cli as clap::Parser>::try_parse_from(args).unwrap())
    };

    let with_out = dir.path().join("with");
    assert_eq!(run(&["100.64.0.10"], &with_out), 0);
    let fw = std::fs::read_to_string(with_out.join("firewall-commands.json")).unwrap();
    assert!(fw.contains(
        "from 100.64.0.10 to any port 47984 proto tcp comment \\\"sds-https-tailnet\\\""
    ));

    let without_out = dir.path().join("without");
    assert_eq!(run(&[], &without_out), 0);
    let fw = std::fs::read_to_string(without_out.join("firewall-commands.json")).unwrap();
    assert!(!fw.contains("tailnet"));

    for bad in [
        "8.8.8.8",
        "192.168.10.30",
        "fd7a:115c:a1e0::1",
        "100.64.0.0",
    ] {
        let bad_out = dir.path().join("bad");
        assert_eq!(run(&[bad], &bad_out), 1, "{bad} must be refused");
        assert!(!bad_out.exists(), "nothing is written for {bad}");
    }
}

#[test]
fn host_config_require_cnsa2_defaults_enabled_and_supports_override() {
    let mut value = serde_json::to_value(tailnet_params(
        HostProfileKind::LinuxVirtualX11,
        FirewallBackend::Ufw,
        &[],
    ))
    .unwrap();
    value.as_object_mut().unwrap().remove("require_cnsa2");
    let parsed: HostConfigParams = serde_json::from_value(value).unwrap();
    assert!(parsed.require_cnsa2);

    let default_bundle = generate_host_bundle(&parsed).unwrap();
    assert!(default_bundle.files["sunshine.conf"]
        .content
        .contains("require_cnsa2 = enabled"));

    let mut disabled = parsed;
    disabled.require_cnsa2 = false;
    let disabled_bundle = generate_host_bundle(&disabled).unwrap();
    assert!(disabled_bundle.files["sunshine.conf"]
        .content
        .contains("require_cnsa2 = disabled"));
}

#[test]
fn gen_config_cli_require_cnsa2_defaults_enabled_and_allows_override() {
    use clap::Parser;
    let dir = tempfile::tempdir().unwrap();
    let default_out = dir.path().join("default");
    assert_eq!(
        run_cli_status(
            Cli::try_parse_from([
                "sds-installer",
                "gen-config",
                "--profile",
                "linux-virtual-wayland",
                "--controller-ip",
                "192.168.10.20",
                "--out",
                default_out.to_str().unwrap(),
            ])
            .unwrap()
        ),
        0
    );
    let default_conf = std::fs::read_to_string(default_out.join("sunshine.conf")).unwrap();
    assert!(default_conf.contains("require_cnsa2 = enabled"));

    let disabled_out = dir.path().join("disabled");
    assert_eq!(
        run_cli_status(
            Cli::try_parse_from([
                "sds-installer",
                "gen-config",
                "--profile",
                "linux-virtual-wayland",
                "--controller-ip",
                "192.168.10.20",
                "--no-require-cnsa2",
                "--out",
                disabled_out.to_str().unwrap(),
            ])
            .unwrap()
        ),
        0
    );
    let disabled_conf = std::fs::read_to_string(disabled_out.join("sunshine.conf")).unwrap();
    assert!(disabled_conf.contains("require_cnsa2 = disabled"));

    assert!(Cli::try_parse_from([
        "sds-installer",
        "gen-config",
        "--profile",
        "linux-virtual-wayland",
        "--controller-ip",
        "192.168.10.20",
        "--require-cnsa2",
        "--no-require-cnsa2",
        "--out",
        default_out.to_str().unwrap(),
    ])
    .is_err());
}

#[tokio::test]
async fn linux_physical_gnome_profile_parity_cli_deploy_and_deps_work() {
    use clap::Parser;

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let profile_dir = repo_root.join("profiles/linux-physical-gnome");

    // 1. Generated default sds-host bundle matches profiles/linux-physical-gnome templates verbatim where applicable
    let params = HostConfigParams {
        tailnet_client_ips: Vec::new(),
        instance_name: "sds-host".into(),
        controller_ip: "192.168.10.20".into(),
        profile: HostProfileKind::LinuxPhysicalGnome,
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
        firewall_backend: FirewallBackend::Auto,
        require_cnsa2: true,
        install_dir: None,
    };
    let bundle = generate_host_bundle(&params).unwrap();
    assert_eq!(bundle.install_dir, "/opt/secure-desktop-stream-sds-host");

    let expected_unit =
        std::fs::read_to_string(profile_dir.join("systemd/sds-host-sunshine.service"))
            .unwrap()
            .replace("\r\n", "\n");
    assert_eq!(
        bundle.files["systemd/sds-host-sunshine.service"]
            .content
            .replace("\r\n", "\n"),
        expected_unit
    );

    let expected_udev = std::fs::read_to_string(profile_dir.join("60-sds-uinput.rules"))
        .unwrap()
        .replace("\r\n", "\n");
    assert_eq!(
        bundle.files["60-sds-uinput.rules"].content.trim_end(),
        expected_udev.trim_end()
    );

    let template_conf =
        std::fs::read_to_string(profile_dir.join("sunshine.conf.template")).unwrap();
    for required_line in template_conf
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        assert!(
            bundle.files["sunshine.conf"]
                .content
                .lines()
                .any(|l| l.trim() == required_line),
            "Missing template config line '{required_line}' in generated sunshine.conf:\n{}",
            bundle.files["sunshine.conf"].content
        );
    }

    // 2. CLI gen-config supports --profile linux-physical-gnome
    let gen_dir = tempfile::tempdir().unwrap();
    assert_eq!(
        run_cli_status(
            Cli::try_parse_from([
                "sds-installer",
                "gen-config",
                "--profile",
                "linux-physical-gnome",
                "--controller-ip",
                "192.168.10.20",
                "--out",
                gen_dir.path().to_str().unwrap(),
            ])
            .unwrap()
        ),
        0
    );
    assert!(gen_dir
        .path()
        .join("systemd/sds-host-sunshine.service")
        .is_file());
    assert!(gen_dir.path().join("60-sds-uinput.rules").is_file());

    // 3. Dry-run install-host & deploy-ssh include udevadm reload/trigger in elevated commands
    let emit = ProgressEmitter::new(None);
    let local_dry = install_host_local(
        &LocalHostInstallRequest {
            config: params.clone(),
            archive_path: Some("/tmp/sunshine.tar.gz".into()),
            archive_sha256: Some("a".repeat(64)),
            from_source: false,
            repo_root: None,
            include_storage_tools: false,
            execute_sudo: false,
            auto_deps: false,
            dry_run: true,
            pqc_manifest_path: None,
            pqc_sig_bundle_path: None,
            pqc_trust_policy_path: None,
            require_pqc_manifest: false,
        },
        &emit,
    )
    .await
    .unwrap();
    assert!(local_dry
        .elevated_commands
        .iter()
        .any(|c| c.contains("udevadm trigger /dev/uinput")));

    let ssh_dry = deploy_host_ssh(
        &SshDeployRequest {
            ssh_target: "user@linux-host".into(),
            host_ip: "192.168.10.50".into(),
            require_pq_ssh: true,
            strict_ssh_host_key: false,
            config: params.clone(),
            archive_path: Some("/tmp/sunshine-linux.tar.gz".into()),
            archive_sha256: Some("b".repeat(64)),
            include_storage_tools: false,
            execute_sudo: false,
            auto_deps: false,
            dry_run: true,
            pqc_manifest_path: None,
            pqc_sig_bundle_path: None,
            pqc_trust_policy_path: None,
            require_pqc_manifest: false,
        },
        &emit,
    )
    .await
    .unwrap();
    assert!(ssh_dry
        .elevated_commands
        .iter()
        .any(|c| c.contains("udevadm trigger /dev/uinput")));

    // 4. Cross-OS non-dry-run guard rejects linux-physical-gnome on non-Linux hosts
    #[cfg(not(target_os = "linux"))]
    {
        let err_cross = install_host_local(
            &LocalHostInstallRequest {
                config: params,
                archive_path: None,
                archive_sha256: None,
                from_source: false,
                repo_root: None,
                include_storage_tools: false,
                execute_sudo: false,
                auto_deps: false,
                dry_run: false,
                pqc_manifest_path: None,
                pqc_sig_bundle_path: None,
                pqc_trust_policy_path: None,
                require_pqc_manifest: false,
            },
            &emit,
        )
        .await
        .unwrap_err();
        assert!(err_cross.contains("linux-physical-gnome"));
    }

    // 5. CLI deps check --role host-physical-gnome parses cleanly and maps to HostPhysicalGnome
    use sds_installer::deps::{check_dependencies, DependencyCheckRequest, DependencyRole};
    let parsed_deps = Cli::try_parse_from([
        "sds-installer",
        "deps",
        "check",
        "--role",
        "host-physical-gnome",
    ])
    .unwrap();
    let parsed_role = match parsed_deps.command {
        Some(sds_installer::cli::Commands::Deps {
            action: sds_installer::cli::DepsAction::Check { role, .. },
        }) => DependencyRole::from(role),
        other => panic!("Unexpected parsed CLI command: {other:?}"),
    };
    assert_eq!(parsed_role, DependencyRole::HostPhysicalGnome);
    let _ = check_dependencies(&DependencyCheckRequest {
        role: parsed_role,
        ssh_target: None,
        require_pq_ssh: true,
        strict_ssh_host_key: false,
    })
    .await
    .unwrap();
}
