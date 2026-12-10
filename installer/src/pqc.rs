//! CNSA 2.0 / Post-Quantum Cryptography primitives and fail-closed verification:
//! - Hybrid KEM: ML-KEM-1024 + X25519 combined via HKDF-SHA384
//! - Hybrid Signatures: ML-DSA-87 + Ed25519 (both must verify)
//! - Stateless Hash-Based Root Redundancy: SLH-DSA-SHA2-256f (NIST FIPS 205)
//! - Symmetric AEAD: AES-256-GCM
//! - Digest / KDF: SHA-384 / HKDF-SHA384
//! - Signed Pairing & Release Manifests with strict anti-downgrade enforcement

use crate::validation::{constant_time_hex_eq, validate_sha384_hex};
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::agreement;
use aws_lc_rs::digest::{self, SHA384};
use aws_lc_rs::hkdf::{self, KeyType, HKDF_SHA384};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_1024};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    self, Ed25519KeyPair, KeyPair, PqdsaKeyPair, UnparsedPublicKey, ED25519, ML_DSA_87,
    ML_DSA_87_SIGNING,
};
use fips205::slh_dsa_sha2_256f::{self, PrivateKey as SlhPrivateKey, PublicKey as SlhPublicKey};
use fips205::traits::{SerDes, Signer, Verifier};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

pub const CNSA2_PROTOCOL_VERSION: u32 = 2;
pub const CNSA2_SUITE_ID: &str =
    "CNSA-2.0-MLKEM1024-X25519-MLDSA87-ED25519-SLHDSA256F-AES256GCM-SHA384";
pub const AES256_KEY_LEN: usize = 32;
pub const AES_GCM_NONCE_LEN: usize = 12;
pub const AES_GCM_TAG_LEN: usize = 16;
pub const SHA384_LEN: usize = 48;

const HYBRID_KEM_SALT: &[u8] = b"sds-cnsa2-hybrid-kem-v2";
const HYBRID_KEM_INFO: &[u8] = b"ML-KEM-1024+X25519";
const HYBRID_SIG_DOMAIN: &[u8] = b"sds-cnsa2-hybrid-sig-v2\x00";
const SLH_DSA_CONTEXT: &[u8] = b"sds-cnsa2-root-v2";
const PAIRING_MANIFEST_DOMAIN: &[u8] = b"sds-cnsa2-pairing-manifest-v2\x00";
const RELEASE_MANIFEST_DOMAIN: &[u8] = b"sds-cnsa2-release-manifest-v2\x00";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PqcError {
    #[error("cryptographic operation failed")]
    CryptoFailure,
    #[error("invalid key material or key size")]
    InvalidKey,
    #[error("invalid ciphertext or AEAD tag verification failed")]
    AuthenticationFailed,
    #[error("signature verification failed for {0}")]
    SignatureInvalid(&'static str),
    #[error("downgrade rejected: {0}")]
    DowngradeRejected(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

struct ExactLen(usize);

impl KeyType for ExactLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Computes SHA-384 digest bytes.
pub fn sha384(data: &[u8]) -> [u8; SHA384_LEN] {
    let d = digest::digest(&SHA384, data);
    let mut out = [0u8; SHA384_LEN];
    out.copy_from_slice(d.as_ref());
    out
}

/// Computes lowercase 96-character SHA-384 hex digest.
pub fn sha384_hex(data: &[u8]) -> String {
    hex::encode(sha384(data))
}

/// Derives key material using HKDF-SHA384.
pub fn hkdf_sha384(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), PqcError> {
    if out.is_empty() {
        return Err(PqcError::InvalidKey);
    }
    let prk = hkdf::Salt::new(HKDF_SHA384, salt).extract(ikm);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, ExactLen(out.len()))
        .map_err(|_| PqcError::CryptoFailure)?;
    okm.fill(out).map_err(|_| PqcError::CryptoFailure)
}

/// Per-channel 256-bit AES-GCM keys derived from a master hybrid KEM secret via HKDF-SHA384.
pub struct SessionStreamKeys {
    pub control_key: Zeroizing<[u8; AES256_KEY_LEN]>,
    pub video_key: Zeroizing<[u8; AES256_KEY_LEN]>,
    pub audio_key: Zeroizing<[u8; AES256_KEY_LEN]>,
    pub mic_key: Zeroizing<[u8; AES256_KEY_LEN]>,
}

/// Derives independent AES-256-GCM channel keys from a 32-byte master secret and session nonce.
pub fn derive_session_stream_keys(
    master_secret: &[u8; AES256_KEY_LEN],
    session_salt: &[u8],
) -> Result<SessionStreamKeys, PqcError> {
    let mut control_key = Zeroizing::new([0u8; AES256_KEY_LEN]);
    let mut video_key = Zeroizing::new([0u8; AES256_KEY_LEN]);
    let mut audio_key = Zeroizing::new([0u8; AES256_KEY_LEN]);
    let mut mic_key = Zeroizing::new([0u8; AES256_KEY_LEN]);

    hkdf_sha384(
        master_secret,
        session_salt,
        b"sds-stream-control-v2",
        control_key.as_mut(),
    )?;
    hkdf_sha384(
        master_secret,
        session_salt,
        b"sds-stream-video-v2",
        video_key.as_mut(),
    )?;
    hkdf_sha384(
        master_secret,
        session_salt,
        b"sds-stream-audio-v2",
        audio_key.as_mut(),
    )?;
    hkdf_sha384(
        master_secret,
        session_salt,
        b"sds-stream-mic-v2",
        mic_key.as_mut(),
    )?;

    Ok(SessionStreamKeys {
        control_key,
        video_key,
        audio_key,
        mic_key,
    })
}

/// Encrypts `plaintext` with AES-256-GCM and AAD, returning `ciphertext || 16-byte tag`.
pub fn aes256_gcm_seal(
    key: &[u8; AES256_KEY_LEN],
    nonce: &[u8; AES_GCM_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, PqcError> {
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| PqcError::InvalidKey)?;
    let aead_key = LessSafeKey::new(unbound);
    let mut in_out = plaintext.to_vec();
    aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut in_out,
        )
        .map_err(|_| PqcError::CryptoFailure)?;
    Ok(in_out)
}

/// Authenticates and decrypts `ciphertext || 16-byte tag` using AES-256-GCM and AAD.
pub fn aes256_gcm_open(
    key: &[u8; AES256_KEY_LEN],
    nonce: &[u8; AES_GCM_NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, PqcError> {
    if ciphertext_and_tag.len() < AES_GCM_TAG_LEN {
        return Err(PqcError::AuthenticationFailed);
    }
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| PqcError::InvalidKey)?;
    let aead_key = LessSafeKey::new(unbound);
    let mut buf = ciphertext_and_tag.to_vec();
    let plain = aead_key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| PqcError::AuthenticationFailed)?;
    Ok(plain.to_vec())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridKemPublicKey {
    pub ml_kem_1024_ek: Vec<u8>,
    pub x25519_pk: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridKemCiphertext {
    pub ml_kem_ct: Vec<u8>,
    pub x25519_eph_pk: Vec<u8>,
}

/// Hybrid KEM keypair combining NIST FIPS 203 ML-KEM-1024 with X25519.
pub struct HybridKemKeypair {
    ml_kem_dk_bytes: Zeroizing<Vec<u8>>,
    x25519_sk_bytes: Zeroizing<[u8; 32]>,
    public_key: HybridKemPublicKey,
}

impl HybridKemKeypair {
    pub fn generate() -> Result<Self, PqcError> {
        let dk = DecapsulationKey::generate(&ML_KEM_1024).map_err(|_| PqcError::CryptoFailure)?;
        let ek = dk
            .encapsulation_key()
            .map_err(|_| PqcError::CryptoFailure)?;
        let ek_bytes = ek.key_bytes().map_err(|_| PqcError::CryptoFailure)?;
        let dk_bytes = dk.key_bytes().map_err(|_| PqcError::CryptoFailure)?;

        let rng = SystemRandom::new();
        let mut x_sk = Zeroizing::new([0u8; 32]);
        rng.fill(x_sk.as_mut())
            .map_err(|_| PqcError::CryptoFailure)?;
        let x_priv = agreement::PrivateKey::from_private_key(&agreement::X25519, x_sk.as_ref())
            .map_err(|_| PqcError::CryptoFailure)?;
        let x_pub = x_priv
            .compute_public_key()
            .map_err(|_| PqcError::CryptoFailure)?;

        Ok(Self {
            ml_kem_dk_bytes: Zeroizing::new(dk_bytes.as_ref().to_vec()),
            x25519_sk_bytes: x_sk,
            public_key: HybridKemPublicKey {
                ml_kem_1024_ek: ek_bytes.as_ref().to_vec(),
                x25519_pk: x_pub.as_ref().to_vec(),
            },
        })
    }

    pub fn public_key(&self) -> &HybridKemPublicKey {
        &self.public_key
    }

    pub fn decapsulate(
        &self,
        ct: &HybridKemCiphertext,
    ) -> Result<Zeroizing<[u8; AES256_KEY_LEN]>, PqcError> {
        if ct.ml_kem_ct.is_empty() || ct.x25519_eph_pk.len() != 32 {
            return Err(PqcError::AuthenticationFailed);
        }
        let dk = DecapsulationKey::new(&ML_KEM_1024, self.ml_kem_dk_bytes.as_ref())
            .map_err(|_| PqcError::InvalidKey)?;
        let ml_ss = dk
            .decapsulate(Ciphertext::from(ct.ml_kem_ct.as_slice()))
            .map_err(|_| PqcError::AuthenticationFailed)?;

        let x_priv = agreement::PrivateKey::from_private_key(
            &agreement::X25519,
            self.x25519_sk_bytes.as_ref(),
        )
        .map_err(|_| PqcError::InvalidKey)?;
        let peer_eph = agreement::UnparsedPublicKey::new(&agreement::X25519, &ct.x25519_eph_pk);
        let x_ss = agreement::agree(
            &x_priv,
            peer_eph,
            PqcError::AuthenticationFailed,
            |shared| {
                let mut buf = Zeroizing::new(vec![0u8; shared.len()]);
                buf.copy_from_slice(shared);
                Ok(buf)
            },
        )?;

        combine_hybrid_kem_secret(
            ml_ss.as_ref(),
            x_ss.as_ref(),
            &ct.ml_kem_ct,
            &ct.x25519_eph_pk,
            &self.public_key.ml_kem_1024_ek,
            &self.public_key.x25519_pk,
        )
    }
}

/// Encapsulates a 32-byte master secret to a peer's ML-KEM-1024 + X25519 public key bundle.
pub fn hybrid_kem_encapsulate(
    peer: &HybridKemPublicKey,
) -> Result<(HybridKemCiphertext, Zeroizing<[u8; AES256_KEY_LEN]>), PqcError> {
    if peer.ml_kem_1024_ek.is_empty() || peer.x25519_pk.len() != 32 {
        return Err(PqcError::InvalidKey);
    }
    let ek = EncapsulationKey::new(&ML_KEM_1024, &peer.ml_kem_1024_ek)
        .map_err(|_| PqcError::InvalidKey)?;
    let (ml_ct, ml_ss) = ek.encapsulate().map_err(|_| PqcError::CryptoFailure)?;

    let rng = SystemRandom::new();
    let eph_priv = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)
        .map_err(|_| PqcError::CryptoFailure)?;
    let eph_pub = eph_priv
        .compute_public_key()
        .map_err(|_| PqcError::CryptoFailure)?;
    let peer_x = agreement::UnparsedPublicKey::new(&agreement::X25519, &peer.x25519_pk);
    let x_ss = agreement::agree_ephemeral(eph_priv, peer_x, PqcError::InvalidKey, |shared| {
        let mut buf = Zeroizing::new(vec![0u8; shared.len()]);
        buf.copy_from_slice(shared);
        Ok(buf)
    })?;

    let shared = combine_hybrid_kem_secret(
        ml_ss.as_ref(),
        x_ss.as_ref(),
        ml_ct.as_ref(),
        eph_pub.as_ref(),
        &peer.ml_kem_1024_ek,
        &peer.x25519_pk,
    )?;

    Ok((
        HybridKemCiphertext {
            ml_kem_ct: ml_ct.as_ref().to_vec(),
            x25519_eph_pk: eph_pub.as_ref().to_vec(),
        },
        shared,
    ))
}

fn combine_hybrid_kem_secret(
    ml_ss: &[u8],
    x_ss: &[u8],
    ml_ct: &[u8],
    x_eph_pk: &[u8],
    ml_ek: &[u8],
    x_pk: &[u8],
) -> Result<Zeroizing<[u8; AES256_KEY_LEN]>, PqcError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(
        ml_ss.len() + x_ss.len() + ml_ct.len() + x_eph_pk.len() + ml_ek.len() + x_pk.len(),
    ));
    ikm.extend_from_slice(ml_ss);
    ikm.extend_from_slice(x_ss);
    ikm.extend_from_slice(ml_ct);
    ikm.extend_from_slice(x_eph_pk);
    ikm.extend_from_slice(ml_ek);
    ikm.extend_from_slice(x_pk);

    let mut out = Zeroizing::new([0u8; AES256_KEY_LEN]);
    hkdf_sha384(ikm.as_ref(), HYBRID_KEM_SALT, HYBRID_KEM_INFO, out.as_mut())?;
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridSigPublicKey {
    pub ml_dsa_87_pk: Vec<u8>,
    pub ed25519_pk: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridSignature {
    pub ml_dsa_87_sig: Vec<u8>,
    pub ed25519_sig: Vec<u8>,
}

/// Hybrid signing keypair combining FIPS 204 ML-DSA-87 and Ed25519.
pub struct HybridSigKeypair {
    ml_dsa_pkcs8: Zeroizing<Vec<u8>>,
    ed25519_pkcs8: Zeroizing<Vec<u8>>,
    public_key: HybridSigPublicKey,
}

impl HybridSigKeypair {
    pub fn generate() -> Result<Self, PqcError> {
        let mldsa =
            PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| PqcError::CryptoFailure)?;
        let mldsa_pkcs8 = mldsa.to_pkcs8v1().map_err(|_| PqcError::CryptoFailure)?;
        let mldsa_pk = mldsa.public_key().as_ref().to_vec();

        let rng = SystemRandom::new();
        let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| PqcError::CryptoFailure)?;
        let ed_kp =
            Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).map_err(|_| PqcError::CryptoFailure)?;
        let ed_pk = ed_kp.public_key().as_ref().to_vec();

        Ok(Self {
            ml_dsa_pkcs8: Zeroizing::new(mldsa_pkcs8.as_ref().to_vec()),
            ed25519_pkcs8: Zeroizing::new(ed_pkcs8.as_ref().to_vec()),
            public_key: HybridSigPublicKey {
                ml_dsa_87_pk: mldsa_pk,
                ed25519_pk: ed_pk,
            },
        })
    }

    pub fn public_key(&self) -> &HybridSigPublicKey {
        &self.public_key
    }

    pub fn sign(&self, message: &[u8]) -> Result<HybridSignature, PqcError> {
        let domain_msg = domain_separated(HYBRID_SIG_DOMAIN, message);
        let mldsa = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, self.ml_dsa_pkcs8.as_ref())
            .map_err(|_| PqcError::InvalidKey)?;
        let mut mldsa_sig = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
        let actual_len = mldsa
            .sign(&domain_msg, &mut mldsa_sig)
            .map_err(|_| PqcError::CryptoFailure)?;
        mldsa_sig.truncate(actual_len);

        let ed_kp = Ed25519KeyPair::from_pkcs8(self.ed25519_pkcs8.as_ref())
            .map_err(|_| PqcError::InvalidKey)?;
        let ed_sig = ed_kp.sign(&domain_msg).as_ref().to_vec();

        Ok(HybridSignature {
            ml_dsa_87_sig: mldsa_sig,
            ed25519_sig: ed_sig,
        })
    }
}

/// Verifies a hybrid signature. Fails closed if EITHER ML-DSA-87 or Ed25519 fails.
pub fn hybrid_sig_verify(
    pk: &HybridSigPublicKey,
    message: &[u8],
    sig: &HybridSignature,
) -> Result<(), PqcError> {
    if pk.ml_dsa_87_pk.is_empty()
        || pk.ed25519_pk.len() != 32
        || sig.ml_dsa_87_sig.is_empty()
        || sig.ed25519_sig.len() != 64
    {
        return Err(PqcError::SignatureInvalid(
            "malformed hybrid signature or key",
        ));
    }
    let domain_msg = domain_separated(HYBRID_SIG_DOMAIN, message);

    UnparsedPublicKey::new(&ML_DSA_87, &pk.ml_dsa_87_pk)
        .verify(&domain_msg, &sig.ml_dsa_87_sig)
        .map_err(|_| PqcError::SignatureInvalid("ML-DSA-87"))?;

    UnparsedPublicKey::new(&ED25519, &pk.ed25519_pk)
        .verify(&domain_msg, &sig.ed25519_sig)
        .map_err(|_| PqcError::SignatureInvalid("Ed25519"))?;

    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlhDsaRootPublicKey {
    pub bytes: Vec<u8>,
}

/// Stateless hash-based NIST FIPS 205 SLH-DSA-SHA2-256f root signing keypair.
pub struct SlhDsaRootKeypair {
    sk_bytes: Zeroizing<Vec<u8>>,
    public_key: SlhDsaRootPublicKey,
}

impl SlhDsaRootKeypair {
    pub fn generate() -> Result<Self, PqcError> {
        let (pk, sk) = slh_dsa_sha2_256f::try_keygen().map_err(|_| PqcError::CryptoFailure)?;
        let pk_bytes = pk.into_bytes().to_vec();
        let sk_bytes = Zeroizing::new(sk.into_bytes().to_vec());
        Ok(Self {
            sk_bytes,
            public_key: SlhDsaRootPublicKey { bytes: pk_bytes },
        })
    }

    pub fn public_key(&self) -> &SlhDsaRootPublicKey {
        &self.public_key
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, PqcError> {
        let sk_arr: [u8; slh_dsa_sha2_256f::SK_LEN] = self
            .sk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| PqcError::InvalidKey)?;
        let sk = SlhPrivateKey::try_from_bytes(sk_arr).map_err(|_| PqcError::InvalidKey)?;
        let sig = sk
            .try_sign(message, SLH_DSA_CONTEXT, true)
            .map_err(|_| PqcError::CryptoFailure)?;
        Ok(sig.to_vec())
    }
}

/// Verifies a NIST FIPS 205 SLH-DSA-SHA2-256f signature.
pub fn slh_dsa_verify(
    pk: &SlhDsaRootPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), PqcError> {
    let pk_arr: [u8; slh_dsa_sha2_256f::PK_LEN] = pk
        .bytes
        .as_slice()
        .try_into()
        .map_err(|_| PqcError::SignatureInvalid("SLH-DSA-SHA2-256f key size"))?;
    let sig_arr: [u8; slh_dsa_sha2_256f::SIG_LEN] = signature
        .try_into()
        .map_err(|_| PqcError::SignatureInvalid("SLH-DSA-SHA2-256f sig size"))?;
    let parsed_pk = SlhPublicKey::try_from_bytes(pk_arr)
        .map_err(|_| PqcError::SignatureInvalid("SLH-DSA-SHA2-256f key"))?;
    if !parsed_pk.verify(message, &sig_arr, SLH_DSA_CONTEXT) {
        return Err(PqcError::SignatureInvalid("SLH-DSA-SHA2-256f"));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairingManifest {
    pub protocol_version: u32,
    pub epoch: u64,
    pub host_id: String,
    pub suite: String,
    pub cert_sha384_hex: String,
    pub host_kem_pk: HybridKemPublicKey,
    pub host_sig_pk: HybridSigPublicKey,
    pub root_slh_dsa_pk: SlhDsaRootPublicKey,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedPairingManifest {
    pub manifest: PairingManifest,
    pub hybrid_sig: HybridSignature,
    pub slh_dsa_root_sig: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct PairingVerificationPolicy<'a> {
    pub min_epoch: u64,
    pub expected_host_id: &'a str,
    pub expected_cert_sha384_hex: Option<&'a str>,
    pub pinned_root_slh_dsa_pk: &'a SlhDsaRootPublicKey,
    pub pinned_host_sig_pk: Option<&'a HybridSigPublicKey>,
}

pub fn canonical_pairing_payload(manifest: &PairingManifest) -> Result<Vec<u8>, PqcError> {
    let body = serde_json::to_vec(manifest).map_err(|e| PqcError::Serialization(e.to_string()))?;
    Ok(domain_separated(PAIRING_MANIFEST_DOMAIN, &body))
}

/// Signs a pairing manifest with both the host hybrid signing key (ML-DSA-87+Ed25519)
/// and the root SLH-DSA (FIPS 205) key for stateless cryptographic redundancy.
pub fn sign_pairing_manifest(
    manifest: PairingManifest,
    host_sig: &HybridSigKeypair,
    root_slh: &SlhDsaRootKeypair,
) -> Result<SignedPairingManifest, PqcError> {
    if manifest.protocol_version != CNSA2_PROTOCOL_VERSION {
        return Err(PqcError::DowngradeRejected(format!(
            "unsupported protocol_version {}",
            manifest.protocol_version
        )));
    }
    if manifest.suite != CNSA2_SUITE_ID {
        return Err(PqcError::DowngradeRejected(format!(
            "unsupported suite {}",
            manifest.suite
        )));
    }
    validate_sha384_hex(&manifest.cert_sha384_hex).map_err(|_| PqcError::InvalidKey)?;
    let payload = canonical_pairing_payload(&manifest)?;
    let hybrid_sig = host_sig.sign(&payload)?;
    let slh_dsa_root_sig = root_slh.sign(&payload)?;
    Ok(SignedPairingManifest {
        manifest,
        hybrid_sig,
        slh_dsa_root_sig,
    })
}

/// Verifies a signed pairing manifest fail-closed:
/// enforces CNSA 2.0 suite + version, monotonic `min_epoch` anti-downgrade,
/// dual verification (SLH-DSA FIPS 205 root AND ML-DSA-87+Ed25519 hybrid),
/// and constant-time SHA-384 cert fingerprint comparison.
pub fn verify_pairing_manifest(
    signed: &SignedPairingManifest,
    policy: &PairingVerificationPolicy<'_>,
) -> Result<(), PqcError> {
    let m = &signed.manifest;
    if m.protocol_version < CNSA2_PROTOCOL_VERSION {
        return Err(PqcError::DowngradeRejected(format!(
            "protocol_version {} < {}",
            m.protocol_version, CNSA2_PROTOCOL_VERSION
        )));
    }
    if m.suite != CNSA2_SUITE_ID {
        return Err(PqcError::DowngradeRejected(format!(
            "unexpected cipher suite '{}'",
            m.suite
        )));
    }
    if m.epoch < policy.min_epoch {
        return Err(PqcError::DowngradeRejected(format!(
            "manifest epoch {} < minimum {}",
            m.epoch, policy.min_epoch
        )));
    }
    if m.host_id != policy.expected_host_id {
        return Err(PqcError::DowngradeRejected("host_id mismatch".into()));
    }
    let normalized_cert_sha = validate_sha384_hex(&m.cert_sha384_hex)
        .map_err(|_| PqcError::DowngradeRejected("invalid cert SHA-384 digest".into()))?;
    if let Some(expected_cert) = policy.expected_cert_sha384_hex {
        let expected_norm = validate_sha384_hex(expected_cert).map_err(|_| PqcError::InvalidKey)?;
        if !constant_time_hex_eq(&normalized_cert_sha, &expected_norm) {
            return Err(PqcError::DowngradeRejected("cert SHA-384 mismatch".into()));
        }
    }
    if &m.root_slh_dsa_pk != policy.pinned_root_slh_dsa_pk {
        return Err(PqcError::SignatureInvalid("unpinned SLH-DSA root key"));
    }
    if let Some(pinned_host_sig) = policy.pinned_host_sig_pk {
        if &m.host_sig_pk != pinned_host_sig {
            return Err(PqcError::SignatureInvalid("unpinned host hybrid sig key"));
        }
    }

    let payload = canonical_pairing_payload(m)?;
    slh_dsa_verify(
        policy.pinned_root_slh_dsa_pk,
        &payload,
        &signed.slh_dsa_root_sig,
    )?;
    hybrid_sig_verify(&m.host_sig_pk, &payload, &signed.hybrid_sig)?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseSignatureBundle {
    pub protocol_version: u32,
    pub epoch: u64,
    pub manifest_sha384_hex: String,
    pub hybrid_sig: HybridSignature,
    pub slh_dsa_sig: Vec<u8>,
}

/// Signs raw release manifest bytes with both Hybrid (ML-DSA-87+Ed25519) and SLH-DSA (FIPS 205).
pub fn sign_release_manifest_bytes(
    manifest_bytes: &[u8],
    epoch: u64,
    hybrid_kp: &HybridSigKeypair,
    slh_kp: &SlhDsaRootKeypair,
) -> Result<ReleaseSignatureBundle, PqcError> {
    let manifest_sha384_hex = sha384_hex(manifest_bytes);
    let msg = release_signing_payload(CNSA2_PROTOCOL_VERSION, epoch, &manifest_sha384_hex);
    let hybrid_sig = hybrid_kp.sign(&msg)?;
    let slh_dsa_sig = slh_kp.sign(&msg)?;
    Ok(ReleaseSignatureBundle {
        protocol_version: CNSA2_PROTOCOL_VERSION,
        epoch,
        manifest_sha384_hex,
        hybrid_sig,
        slh_dsa_sig,
    })
}

/// Verifies a release manifest against both pinned Hybrid and SLH-DSA keys with anti-downgrade epoch.
pub fn verify_release_manifest_bytes(
    manifest_bytes: &[u8],
    bundle: &ReleaseSignatureBundle,
    min_epoch: u64,
    pinned_hybrid_pk: &HybridSigPublicKey,
    pinned_slh_pk: &SlhDsaRootPublicKey,
) -> Result<(), PqcError> {
    if bundle.protocol_version < CNSA2_PROTOCOL_VERSION {
        return Err(PqcError::DowngradeRejected(format!(
            "release bundle protocol_version {} < {}",
            bundle.protocol_version, CNSA2_PROTOCOL_VERSION
        )));
    }
    if bundle.epoch < min_epoch {
        return Err(PqcError::DowngradeRejected(format!(
            "release epoch {} < min_epoch {}",
            bundle.epoch, min_epoch
        )));
    }
    let actual_sha384 = sha384_hex(manifest_bytes);
    let claimed_sha384 = validate_sha384_hex(&bundle.manifest_sha384_hex)
        .map_err(|_| PqcError::DowngradeRejected("invalid release manifest SHA-384".into()))?;
    if !constant_time_hex_eq(&actual_sha384, &claimed_sha384) {
        return Err(PqcError::AuthenticationFailed);
    }

    let msg = release_signing_payload(bundle.protocol_version, bundle.epoch, &actual_sha384);
    slh_dsa_verify(pinned_slh_pk, &msg, &bundle.slh_dsa_sig)?;
    hybrid_sig_verify(pinned_hybrid_pk, &msg, &bundle.hybrid_sig)?;
    Ok(())
}

fn release_signing_payload(protocol_version: u32, epoch: u64, sha384_hex_str: &str) -> Vec<u8> {
    let body = format!("{protocol_version}:{epoch}:{sha384_hex_str}");
    domain_separated(RELEASE_MANIFEST_DOMAIN, body.as_bytes())
}

fn domain_separated(domain: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + body.len());
    out.extend_from_slice(domain);
    out.extend_from_slice(body);
    out
}

/// Signs SHA-384 release message or verifies constant-time hex comparison.
pub fn verify_sha384_bytes(bytes: &[u8], expected_sha384_hex: &str) -> Result<(), PqcError> {
    let expected = validate_sha384_hex(expected_sha384_hex).map_err(|_| PqcError::InvalidKey)?;
    let actual = sha384_hex(bytes);
    if !constant_time_hex_eq(&actual, &expected) {
        return Err(PqcError::AuthenticationFailed);
    }
    Ok(())
}

/// Checks if a TLS 1.3 cipher suite name is CNSA 2.0 compatible (`TLS13_AES_256_GCM_SHA384`).
pub fn is_strong_tls13_cipher_name(name: &str) -> bool {
    name.contains("AES_256_GCM_SHA384")
}

/// Checks whether a rustls signature scheme meets CNSA 2.0 / SHA-384+ / Ed25519+ / PQC policy.
pub fn is_strong_sig_scheme(scheme: rustls::SignatureScheme) -> bool {
    let _ = signature::ECDSA_P384_SHA384_ASN1;
    matches!(
        scheme,
        rustls::SignatureScheme::ECDSA_NISTP384_SHA384
            | rustls::SignatureScheme::ECDSA_NISTP521_SHA512
            | rustls::SignatureScheme::RSA_PSS_SHA384
            | rustls::SignatureScheme::RSA_PSS_SHA512
            | rustls::SignatureScheme::ED25519
            | rustls::SignatureScheme::ED448
            | rustls::SignatureScheme::ML_DSA_44
            | rustls::SignatureScheme::ML_DSA_65
            | rustls::SignatureScheme::ML_DSA_87
    )
}
