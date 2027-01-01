//! Encrypted Portable `.mind` Archive Export & Import (100% Pure-Rust, Zero External Server).
//!
//! Enables moving your sovereign `.mind` knowledge cleanly between your own machines
//! (even 100% air-gapped) without any cloud database or external server:
//! - Format: `"takt-mind-archive/2"` JSON envelope using standard audited `ring` cryptography:
//!   - KDF: `PBKDF2-HMAC-SHA256` (`600,000` rounds, OWASP 2023+ recommended floor; enforced `600,000..=2,000,000` on import)
//!   - AEAD: `ChaCha20-Poly1305` (RFC 8439) with canonical header metadata bound in AAD
//!   - CSPRNG: `ring::rand::SystemRandom` (OS CSPRNG for 16-byte salt & 12-byte nonce)
//! - Read-only backward compatibility for legacy `"takt-mind-archive/1"` archives on import.
//! - Privacy walls:
//!   - `MemoryScope::Private` frames are EXCLUDED by default (`include_private: false`).
//!   - `Quarantined`, `Forgotten`, and `Tombstoned` frames are NEVER exported.
//!   - Imported frames pass through `SovereignMemoryHub::commit` (`SecretAirlock` + `EgressCeiling`
//!     preserved strictly, so `LocalOnly` frames NEVER downgrade to `CloudAllowed`!).

use crate::SovereignMemoryHub;
use crate::types::{
    EgressCeiling, FrameKind, FrameStatus, FrameType, MemoryFrame, MemoryScope, NewFrame,
    Provenance,
};
use anyhow::{Context, Result, anyhow};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::num::NonZeroU32;
use std::path::Path;

pub const MIND_ARCHIVE_FORMAT: &str = "takt-mind-archive/2";
const MIND_ARCHIVE_FORMAT_V1: &str = "takt-mind-archive/1";
const KDF_NAME_V2: &str = "pbkdf2-hmac-sha256";
const CIPHER_NAME_V2: &str = "chacha20-poly1305";
const KDF_ROUNDS_V2: u32 = 600_000;
const KDF_ROUNDS_MIN_V2: u32 = 600_000;
const KDF_ROUNDS_MAX_V2: u32 = 2_000_000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortableExportOptions {
    /// Explicitly include `MemoryScope::Private` vault frames (default: `false` — excluded!).
    #[serde(default)]
    pub include_private: bool,
    /// Optional Trust Group filter (if set, exports only matching trust-group & personal frames).
    #[serde(default)]
    pub trust_group: Option<String>,
    /// Maximum frames per store to include (`0` = unlimited, export every active entry).
    #[serde(default)]
    pub limit_per_store: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableExportReport {
    pub archive_path: String,
    pub format: String,
    pub frames_exported: usize,
    pub private_frames_included: usize,
    pub private_frames_skipped: usize,
    pub bytes_written: usize,
    pub archive_blake3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableImportReport {
    pub archive_path: String,
    pub frames_imported: usize,
    pub private_frames_skipped: usize,
    pub local_only_preserved: usize,
    pub mac_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PortableFramePayload {
    scope: MemoryScope,
    trust_group: Option<String>,
    gop_key: String,
    frame_type: FrameType,
    kind: FrameKind,
    subject: String,
    content: String,
    provenance: Provenance,
    egress_ceiling: EgressCeiling,
    importance: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PortablePlaintextBundle {
    format: String,
    exported_at_utc: String,
    frames: Vec<PortableFramePayload>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedArchiveEnvelope {
    format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cipher: Option<String>,
    kdf: String,
    kdf_rounds: u32,
    salt_hex: String,
    nonce_hex: String,
    ciphertext_hex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    mac_hex: String,
}

fn fill_csprng(buf: &mut [u8]) -> Result<()> {
    let rng = SystemRandom::new();
    rng.fill(buf)
        .map_err(|_| anyhow!("OS CSPRNG failure while generating cryptographic random bytes"))
}

fn canonical_aad_v2(rounds: u32, salt_hex: &str, nonce_hex: &str) -> Vec<u8> {
    format!("{MIND_ARCHIVE_FORMAT}|{KDF_NAME_V2}|{rounds}|{CIPHER_NAME_V2}|{salt_hex}|{nonce_hex}")
        .into_bytes()
}

fn derive_aead_key_v2(passphrase: &str, salt: &[u8], rounds: u32) -> Result<LessSafeKey> {
    let iter = NonZeroU32::new(rounds).ok_or_else(|| anyhow!("invalid kdf_rounds=0"))?;
    let mut key_bytes = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iter,
        salt,
        passphrase.as_bytes(),
        &mut key_bytes,
    );
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
        .map_err(|_| anyhow!("failed initializing ChaCha20-Poly1305 key"))?;
    Ok(LessSafeKey::new(unbound))
}

// Legacy v1 read-only helpers (for importing older takt-mind-archive/1 archives only)
fn derive_keys_v1(passphrase: &str, salt: &[u8], rounds: u32) -> ([u8; 32], [u8; 32]) {
    let mut h = blake3::Hasher::new();
    h.update(b"takt-mind-kdf-v1\n");
    h.update(salt);
    h.update(b"\n");
    h.update(passphrase.as_bytes());
    let mut state = *h.finalize().as_bytes();
    for i in 0..rounds {
        let mut rh = blake3::Hasher::new();
        rh.update(&state);
        rh.update(salt);
        rh.update(&i.to_le_bytes());
        state = *rh.finalize().as_bytes();
    }
    let enc_key = *blake3::keyed_hash(&state, b"takt-mind-enc-key-v1").as_bytes();
    let mac_key = *blake3::keyed_hash(&state, b"takt-mind-mac-key-v1").as_bytes();
    (enc_key, mac_key)
}

fn apply_keystream_v1(enc_key: &[u8; 32], nonce: &[u8], data: &[u8]) -> Vec<u8> {
    let mut xof = blake3::Hasher::new_keyed(enc_key);
    xof.update(b"takt-mind-xof-v1\n");
    xof.update(nonce);
    let mut reader = xof.finalize_xof();
    let mut stream = vec![0u8; data.len()];
    reader.fill(&mut stream);
    data.iter().zip(stream.iter()).map(|(a, b)| a ^ b).collect()
}

fn compute_mac_v1(mac_key: &[u8; 32], salt: &[u8], nonce: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(mac_key);
    h.update(MIND_ARCHIVE_FORMAT_V1.as_bytes());
    h.update(b"\n");
    h.update(salt);
    h.update(nonce);
    h.update(&(ciphertext.len() as u64).to_le_bytes());
    h.update(ciphertext);
    *h.finalize().as_bytes()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let raw = s.trim();
    if !raw.len().is_multiple_of(2) {
        return Err(anyhow!("invalid hex length"));
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.as_bytes().as_chunks::<2>().0 {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| anyhow!("invalid hex char"))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| anyhow!("invalid hex char"))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

/// Exports active sovereign `.mind` frames into a standard AEAD-encrypted (`ChaCha20-Poly1305` +
/// `PBKDF2-HMAC-SHA256`) portable archive (`takt-mind-archive/2`).
pub fn export_encrypted_mind_archive(
    hub: &SovereignMemoryHub,
    dest_path: &Path,
    passphrase: &str,
    opts: &PortableExportOptions,
) -> Result<PortableExportReport> {
    if passphrase.len() < 8 {
        return Err(anyhow!(
            "passphrase must be at least 8 characters for encrypted .mind archive export"
        ));
    }

    let limit_opt = (opts.limit_per_store > 0).then_some(opts.limit_per_store);
    let mut all_frames: Vec<MemoryFrame> =
        hub.project_store.list_all_frames(None, false, limit_opt)?;
    if let Ok(pers) = hub.personal_store.list_all_frames(None, false, limit_opt) {
        all_frames.extend(pers);
    }

    let mut seen = HashSet::new();
    let mut payload_frames = Vec::new();
    let mut private_included = 0usize;
    let mut private_skipped = 0usize;

    for f in all_frames {
        if f.status != FrameStatus::Active {
            continue;
        }
        if !seen.insert(f.content_hash.clone()) {
            continue;
        }
        if f.scope.is_private() {
            if !opts.include_private {
                private_skipped += 1;
                continue;
            }
            private_included += 1;
        }
        if let Some(ref tg) = opts.trust_group {
            let tg_match = f
                .trust_group
                .as_deref()
                .is_some_and(|ftg| ftg.eq_ignore_ascii_case(tg));
            if !tg_match && f.scope != MemoryScope::Personal {
                continue;
            }
        }
        payload_frames.push(PortableFramePayload {
            scope: f.scope,
            trust_group: f.trust_group,
            gop_key: f.gop_key,
            frame_type: f.frame_type,
            kind: f.kind,
            subject: f.subject,
            content: f.content,
            provenance: f.provenance,
            egress_ceiling: f.egress_ceiling,
            importance: f.importance,
        });
    }

    let bundle = PortablePlaintextBundle {
        format: MIND_ARCHIVE_FORMAT.to_string(),
        exported_at_utc: chrono::Utc::now().to_rfc3339(),
        frames: payload_frames,
    };
    let mut in_out = serde_json::to_vec(&bundle)?;

    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    fill_csprng(&mut salt)?;
    fill_csprng(&mut nonce_bytes)?;
    let salt_hex = hex_encode(&salt);
    let nonce_hex = hex_encode(&nonce_bytes);

    let key = derive_aead_key_v2(passphrase, &salt, KDF_ROUNDS_V2)?;
    let aad_bytes = canonical_aad_v2(KDF_ROUNDS_V2, &salt_hex, &nonce_hex);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    key.seal_in_place_append_tag(nonce, Aad::from(&aad_bytes), &mut in_out)
        .map_err(|_| anyhow!("AEAD ChaCha20-Poly1305 encryption failed"))?;

    let env = EncryptedArchiveEnvelope {
        format: MIND_ARCHIVE_FORMAT.to_string(),
        cipher: Some(CIPHER_NAME_V2.to_string()),
        kdf: KDF_NAME_V2.to_string(),
        kdf_rounds: KDF_ROUNDS_V2,
        salt_hex,
        nonce_hex,
        ciphertext_hex: hex_encode(&in_out),
        mac_hex: String::new(),
    };
    let out_bytes = serde_json::to_vec_pretty(&env)?;
    if let Some(parent) = dest_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(dest_path, &out_bytes)
        .with_context(|| format!("failed writing archive {}", dest_path.display()))?;
    let archive_blake3 = blake3::hash(&out_bytes).to_hex().to_string();

    Ok(PortableExportReport {
        archive_path: dest_path.to_string_lossy().to_string(),
        format: MIND_ARCHIVE_FORMAT.to_string(),
        frames_exported: bundle.frames.len(),
        private_frames_included: private_included,
        private_frames_skipped: private_skipped,
        bytes_written: out_bytes.len(),
        archive_blake3,
    })
}

/// Verifies AEAD tag (or legacy v1 MAC) fail-closed, decrypts, and imports portable `.mind` frames
/// into `hub`, enforcing `SecretAirlock`, `EgressCeiling` preservation, and opt-in private acceptance.
pub fn import_encrypted_mind_archive(
    hub: &SovereignMemoryHub,
    src_path: &Path,
    passphrase: &str,
    allow_private: bool,
) -> Result<PortableImportReport> {
    let raw = std::fs::read(src_path)
        .with_context(|| format!("failed reading archive {}", src_path.display()))?;
    let env: EncryptedArchiveEnvelope =
        serde_json::from_slice(&raw).map_err(|e| anyhow!("invalid .mind archive envelope: {e}"))?;

    let plaintext = match env.format.as_str() {
        MIND_ARCHIVE_FORMAT => {
            if env.kdf != KDF_NAME_V2 {
                return Err(anyhow!("unsupported kdf `{}` in v2 archive", env.kdf));
            }
            if env.cipher.as_deref() != Some(CIPHER_NAME_V2) {
                return Err(anyhow!(
                    "unsupported cipher `{:?}` in v2 archive",
                    env.cipher
                ));
            }
            if !(KDF_ROUNDS_MIN_V2..=KDF_ROUNDS_MAX_V2).contains(&env.kdf_rounds) {
                return Err(anyhow!(
                    "kdf_rounds {} outside safe bounds ({}..={})",
                    env.kdf_rounds,
                    KDF_ROUNDS_MIN_V2,
                    KDF_ROUNDS_MAX_V2
                ));
            }
            let salt = hex_decode(&env.salt_hex)?;
            if salt.len() != 16 {
                return Err(anyhow!("invalid salt length in v2 archive"));
            }
            let nonce_vec = hex_decode(&env.nonce_hex)?;
            let nonce_arr: [u8; 12] = nonce_vec
                .try_into()
                .map_err(|_| anyhow!("invalid 12-byte nonce in v2 archive"))?;
            let mut buf = hex_decode(&env.ciphertext_hex)?;
            let key = derive_aead_key_v2(passphrase, &salt, env.kdf_rounds)?;
            let aad_bytes = canonical_aad_v2(env.kdf_rounds, &env.salt_hex, &env.nonce_hex);
            let nonce = Nonce::assume_unique_for_key(nonce_arr);
            let opened = key
                .open_in_place(nonce, Aad::from(&aad_bytes), &mut buf)
                .map_err(|_| {
                    anyhow!(
                        "AEAD authentication failed: wrong passphrase or tampered encrypted .mind archive"
                    )
                })?;
            opened.to_vec()
        }
        MIND_ARCHIVE_FORMAT_V1 => {
            let salt = hex_decode(&env.salt_hex)?;
            let nonce = hex_decode(&env.nonce_hex)?;
            let ciphertext = hex_decode(&env.ciphertext_hex)?;
            let expected_mac = hex_decode(&env.mac_hex)?;
            let (enc_key, mac_key) =
                derive_keys_v1(passphrase, &salt, env.kdf_rounds.clamp(1000, 500_000));
            let actual_mac = compute_mac_v1(&mac_key, &salt, &nonce, &ciphertext);
            if !constant_time_eq(&actual_mac, &expected_mac) {
                return Err(anyhow!(
                    "MAC verification failed: wrong passphrase or tampered encrypted .mind archive"
                ));
            }
            apply_keystream_v1(&enc_key, &nonce, &ciphertext)
        }
        other => {
            return Err(anyhow!(
                "unsupported .mind archive format `{other}` (expected `{MIND_ARCHIVE_FORMAT}`)"
            ));
        }
    };

    let bundle: PortablePlaintextBundle = serde_json::from_slice(&plaintext)
        .map_err(|e| anyhow!("decrypted .mind payload corrupted: {e}"))?;

    let mut imported = 0usize;
    let mut private_skipped = 0usize;
    let mut local_only_preserved = 0usize;

    for f in bundle.frames {
        if f.scope.is_private() && !allow_private {
            private_skipped += 1;
            continue;
        }
        let egress = if f.scope.is_private() {
            EgressCeiling::LocalOnly
        } else {
            f.egress_ceiling
        };
        if egress == EgressCeiling::LocalOnly {
            local_only_preserved += 1;
        }
        hub.commit(NewFrame {
            scope: f.scope,
            trust_group: f.trust_group,
            gop_key: f.gop_key,
            frame_type: f.frame_type,
            kind: f.kind,
            subject: f.subject,
            content: f.content,
            base_frame_id: None,
            provenance: f.provenance,
            egress_ceiling: egress,
            importance: f.importance,
            valid_from: None,
        })?;
        imported += 1;
    }

    Ok(PortableImportReport {
        archive_path: src_path.to_string_lossy().to_string(),
        frames_imported: imported,
        private_frames_skipped: private_skipped,
        local_only_preserved,
        mac_verified: true,
    })
}
