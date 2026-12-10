//! Ed25519 release-bundle signing and verification for Sunshine host deployments.

use crate::archive::{compute_file_sha256, write_atomic};
use crate::validation::{
    constant_time_hex_eq, validate_build_version, validate_git_commit_hex, validate_sha256_hex,
};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostReleaseManifest {
    pub version: u32,
    pub source_repo: String,
    pub branch: String,
    pub commit: String,
    pub pr_head: Option<String>,
    pub build_version: String,
    pub built_utc: String,
    pub sunshine_sha256: String,
    pub assets_manifest_sha256: String,
    pub archive_sha256: String,
    pub archive_filename: String,
    pub signer_pubkey_hex: String,
}

/// Loads an existing owner-only Ed25519 release signing keypair or creates a new one atomically.
pub fn load_or_create_signing_keypair(dir: &Path) -> Result<(Ed25519KeyPair, Vec<u8>), String> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing symlinked signing key directory {}",
                dir.display()
            ));
        }
    }
    fs::create_dir_all(dir).map_err(|e| format!("create key dir {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {}: {e}", dir.display()))?;
    }

    let key_path = dir.join("release-signing.pkcs8");
    let pub_path = dir.join("release-signing.pub");
    let existing_meta = match fs::symlink_metadata(&key_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Refusing symlinked signing key {}",
                    key_path.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "Refusing non-regular signing key {}",
                    key_path.display()
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode();
                if mode & 0o077 != 0 {
                    return Err(format!(
                        "Refusing signing key {} with loose permissions {:04o}; expected 0600",
                        key_path.display(),
                        mode & 0o777
                    ));
                }
            }
            Some(meta)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("stat {}: {e}", key_path.display())),
    };

    let keypair = if existing_meta.is_some() {
        let mut pkcs8 =
            fs::read(&key_path).map_err(|e| format!("read {}: {e}", key_path.display()))?;
        let parsed = Ed25519KeyPair::from_pkcs8(&pkcs8);
        for b in &mut pkcs8 {
            // Zeroize key material before returning or dropping.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        parsed.map_err(|_| format!("Invalid Ed25519 PKCS#8 key at {}", key_path.display()))?
    } else {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| "Failed generating Ed25519 release signing keypair".to_string())?;
        write_atomic(&key_path, pkcs8.as_ref(), false)
            .map_err(|e| format!("write {}: {e}", key_path.display()))?;
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| "Failed loading newly generated Ed25519 keypair".to_string())?
    };

    let pub_bytes = keypair.public_key().as_ref().to_vec();
    let pub_hex = hex::encode(&pub_bytes);
    write_atomic(&pub_path, format!("{pub_hex}\n").as_bytes(), false)
        .map_err(|e| format!("write {}: {e}", pub_path.display()))?;

    Ok((keypair, pub_bytes))
}

/// Signs a validated `HostReleaseManifest`, returning `(canonical_json_bytes, sig_bytes)`.
pub fn sign_release_manifest(
    keypair: &Ed25519KeyPair,
    manifest: &HostReleaseManifest,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    validate_manifest_fields(manifest)?;
    let expected_pub = hex::encode(keypair.public_key().as_ref());
    if !constant_time_hex_eq(&manifest.signer_pubkey_hex, &expected_pub) {
        return Err("Manifest signer_pubkey_hex does not match signing keypair".into());
    }
    let json_bytes =
        serde_json::to_vec_pretty(manifest).map_err(|e| format!("serialize manifest: {e}"))?;
    let sig = keypair.sign(&json_bytes);
    Ok((json_bytes, sig.as_ref().to_vec()))
}

/// Verifies an Ed25519 detached signature and validates all fields of `HostReleaseManifest`.
pub fn verify_release_manifest_bytes(
    json_bytes: &[u8],
    sig_bytes: &[u8],
    expected_pubkey_bytes: &[u8],
) -> Result<HostReleaseManifest, String> {
    if expected_pubkey_bytes.len() != 32 {
        return Err("Expected 32-byte Ed25519 public key".into());
    }
    if sig_bytes.len() != 64 {
        return Err("Expected 64-byte Ed25519 signature".into());
    }
    let verifier = UnparsedPublicKey::new(&ED25519, expected_pubkey_bytes);
    verifier
        .verify(json_bytes, sig_bytes)
        .map_err(|_| "Ed25519 manifest signature verification failed".to_string())?;

    let manifest: HostReleaseManifest =
        serde_json::from_slice(json_bytes).map_err(|e| format!("parse release manifest: {e}"))?;
    validate_manifest_fields(&manifest)?;
    let expected_pub_hex = hex::encode(expected_pubkey_bytes);
    if !constant_time_hex_eq(&manifest.signer_pubkey_hex, &expected_pub_hex) {
        return Err("Manifest signer_pubkey_hex mismatch".into());
    }
    Ok(manifest)
}

fn validate_manifest_fields(manifest: &HostReleaseManifest) -> Result<(), String> {
    if manifest.version != 1 {
        return Err(format!("Unsupported manifest version {}", manifest.version));
    }
    let check_token = |label: &str,
                       val: &str,
                       min_len: usize,
                       max_len: usize,
                       allow_colon: bool|
     -> Result<(), String> {
        let s = val.trim();
        if s.len() < min_len
            || s.len() > max_len
            || s != val
            || s.contains("..")
            || s.starts_with('-')
            || !s.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, '.' | '_' | '-' | '/')
                    || (allow_colon && c == ':')
            })
        {
            return Err(format!("Unsafe manifest field {label}: '{val}'"));
        }
        Ok(())
    };
    check_token("source_repo", &manifest.source_repo, 1, 128, false)?;
    check_token("branch", &manifest.branch, 1, 64, false)?;
    if manifest.built_utc.len() < 10
        || manifest.built_utc.len() > 40
        || !manifest
            .built_utc
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '-' | 'T' | ':' | 'Z' | '.' | '+'))
    {
        return Err(format!("Unsafe built_utc '{}'", manifest.built_utc));
    }
    validate_git_commit_hex(&manifest.commit).map_err(|e| e.to_string())?;
    if let Some(ref pr) = manifest.pr_head {
        validate_git_commit_hex(pr).map_err(|e| e.to_string())?;
    }
    validate_build_version(&manifest.build_version).map_err(|e| e.to_string())?;
    validate_sha256_hex(&manifest.sunshine_sha256).map_err(|e| e.to_string())?;
    validate_sha256_hex(&manifest.assets_manifest_sha256).map_err(|e| e.to_string())?;
    validate_sha256_hex(&manifest.archive_sha256).map_err(|e| e.to_string())?;
    if manifest.archive_filename.is_empty()
        || manifest.archive_filename.len() > 128
        || manifest.archive_filename.starts_with('-')
        || manifest.archive_filename.contains('/')
        || manifest.archive_filename.contains('\\')
        || manifest.archive_filename.contains("..")
        || !manifest.archive_filename.ends_with(".tar.gz")
        || !manifest
            .archive_filename
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "Unsafe release archive filename '{}'",
            manifest.archive_filename
        ));
    }
    if manifest.signer_pubkey_hex.len() != 64
        || !manifest
            .signer_pubkey_hex
            .chars()
            .all(|c| c.is_ascii_hexdigit())
    {
        return Err("Invalid signer_pubkey_hex".into());
    }
    Ok(())
}

/// Computes the deterministic manifest SHA-256 of every regular file under `assets_dir`:
/// equivalent to `(cd assets && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum)`.
/// Refuses symlinks anywhere inside `assets_dir`.
pub fn compute_assets_manifest_sha256(assets_dir: &Path) -> Result<String, String> {
    let dir_meta = fs::symlink_metadata(assets_dir)
        .map_err(|e| format!("stat assets dir {}: {e}", assets_dir.display()))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(format!(
            "Assets directory {} must be a real non-symlink directory",
            assets_dir.display()
        ));
    }
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    collect_assets_recursive(assets_dir, assets_dir, &mut entries)?;
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    let mut manifest_hasher = Sha256::new();
    for (rel_dot_path, abs_path) in entries {
        let file_sha = compute_file_sha256(&abs_path)
            .map_err(|e| format!("hash asset {}: {e}", abs_path.display()))?;
        let line = format!("{file_sha}  {rel_dot_path}\n");
        manifest_hasher.update(line.as_bytes());
    }
    Ok(hex::encode(manifest_hasher.finalize()))
}

fn collect_assets_recursive(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    for entry in fs::read_dir(cur).map_err(|e| format!("read dir {}: {e}", cur.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("Refusing symlink in assets: {}", path.display()));
        }
        if meta.is_dir() {
            collect_assets_recursive(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((format!("./{rel}"), path));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn signing_keypair_rejects_loose_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let (_, _) = load_or_create_signing_keypair(tmp.path()).unwrap();
        let key_path = tmp.path().join("release-signing.pkcs8");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();

        let err = load_or_create_signing_keypair(tmp.path()).unwrap_err();
        assert!(err.contains("loose permissions"), "got: {err}");
    }
}
