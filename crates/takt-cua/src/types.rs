//! Core types for `takt-cua` — External Desktop Computer Use via native OS Accessibility Trees.
//!
//! Architecture invariants (Blueprint Phase 5 + WO-010 3.8):
//! - Strictly for external desktop apps; TAKT Studio iframe Click-to-Edit uses `preview_proxy.rs`.
//! - Depends ONLY on `takt-core`, `takt-sec`, and `takt-decide` (zero upward deps, zero cycles).
//! - Hard candidate cap (`<= 32` including `reobserve` & `abstain`) — System-1 can ONLY pick an
//!   opaque ID from the prevalidated Safe Candidate Table.
//! - Dedicated OS thread with hard `500 ms` watchdog for all UIA / AXUIElement / AT-SPI2 probes.
//! - Fail-closed out-of-band **Ed25519 asymmetric cryptographic approval receipt** for
//!   Send / Delete / Pay / Auth / Credentials / Security (unforgeable without the authority private key!).

use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use takt_decide::CuaRiskClass;

/// Hard maximum total candidates sent to System-1 (30 UI actions + `reobserve` + `abstain` = 32).
pub const MAX_UI_CANDIDATES: usize = 30;
pub const MAX_TOTAL_CANDIDATES: usize = 32;
/// Hard watchdog timeout for dedicated OS accessibility thread calls (Blueprint Phase 5: 500 ms).
pub const A11Y_WATCHDOG_MS: u64 = 500;
/// KeyStore slot holding the PKCS#8 Ed25519 private key for CUA human approval receipts.
pub const CUA_APPROVAL_KEY_SLOT: &str = "cua_approval_ed25519_pkcs8";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopPlatform {
    WindowsUia,
    MacOsAx,
    LinuxAtSpi2,
    Virtual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityDegradeReason {
    WindowsUipiElevatedTarget,
    MacOsTccAccessibilityDenied,
    MacOsTccScreenRecordingDenied,
    LinuxWaylandPortalRestricted,
    LinuxAtSpi2Unavailable,
    HeadlessNoDisplay,
    UnsignedBinaryReleaseWarning,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigningPosture {
    pub platform: String,
    pub release_signing_verified: bool,
    pub note: String,
}

/// Result of OS capability pre-flight probe (`UIPI` / `TCC` / `Wayland` / `AT-SPI2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CuaPreflightReport {
    pub platform: DesktopPlatform,
    pub ready_for_live_desktop: bool,
    pub least_privilege_worker: bool,
    pub uipi_elevated_process: bool,
    pub macos_tcc_accessibility: Option<bool>,
    pub linux_session_type: Option<String>,
    pub linux_atspi2_available: Option<bool>,
    pub watchdog_timeout_ms: u64,
    pub signing: SigningPosture,
    pub degraded_reasons: Vec<CapabilityDegradeReason>,
    pub remediation: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct UiBounds {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

/// One node observed from the native OS accessibility tree (UIAutomation / AXUIElement / AT-SPI2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct A11yElement {
    pub ref_id: String,
    pub window_id: String,
    pub app_name: String,
    pub role: String,
    pub label: String,
    #[serde(default)]
    pub value_redacted: bool,
    pub interactive: bool,
    pub enabled: bool,
    #[serde(default)]
    pub is_password_field: bool,
    #[serde(default)]
    pub elevated_window: bool,
    #[serde(default)]
    pub bounds: UiBounds,
}

/// Optional pixel visual fallback metadata (`BUADive`/`cua` MIT pattern), strictly privacy-redacted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisualFallbackHint {
    pub region_id: String,
    pub bounds: UiBounds,
    pub confidence: f32,
    pub redacted_sensitive_regions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct A11yObservation {
    pub observation_id: String,
    pub platform: DesktopPlatform,
    pub focused_app: String,
    pub focused_window_title: String,
    pub elevated_target: bool,
    pub elements: Vec<A11yElement>,
    #[serde(default)]
    pub visual_fallbacks: Vec<VisualFallbackHint>,
    pub elapsed_us: u128,
    pub timed_out: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CuaActionVerb {
    Click,
    Focus,
    Toggle,
    Select,
    TypeText,
    Scroll,
}

/// Prevalidated safe action row in the bounded Safe Candidate Table (`<= 32` total).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeCandidateRow {
    pub id: String,
    pub element_ref: String,
    pub verb: CuaActionVerb,
    pub label: String,
    pub role: String,
    pub risk_class: CuaRiskClass,
    pub sensitive_categories: Vec<String>,
    pub requires_human_approval: bool,
    /// Optional dictated text (strictly user-supplied, never scraped from untrusted screen).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_payload: Option<String>,
}

/// Out-of-band Ed25519-signed approval receipt bound to one exact `(observation_id, action_id, label)`.
///
/// Unforgeable without the authority Ed25519 private key stored in the OS KeyStore (or the
/// process-scoped ephemeral CSPRNG authority keypair when running headless without a keystore).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HumanApprovalReceipt {
    pub observation_id: String,
    pub action_id: String,
    pub approved_by: String,
    /// 128-hex Ed25519 signature over canonical approval message (kept field name for compatibility).
    pub approval_digest: String,
    #[serde(default)]
    pub public_key_hex: String,
    #[serde(default)]
    pub signature_alg: String,
    pub issued_at_utc: String,
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let t = s.trim();
    if !t.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(t.len() / 2);
    for i in (0..t.len()).step_by(2) {
        out.push(u8::from_str_radix(&t[i..i + 2], 16).ok()?);
    }
    Some(out)
}

fn process_authority_keypair() -> &'static Ed25519KeyPair {
    static KP: OnceLock<Ed25519KeyPair> = OnceLock::new();
    KP.get_or_init(|| {
        let store = takt_sec::default_key_store();
        if let Ok(Some(hex)) = store.get_key(CUA_APPROVAL_KEY_SLOT)
            && let Some(bytes) = decode_hex(&hex)
            && let Ok(kp) = Ed25519KeyPair::from_pkcs8(&bytes)
        {
            return kp;
        }
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("CSPRNG Ed25519 generation");
        let _ = store.set_key(CUA_APPROVAL_KEY_SLOT, &encode_hex(pkcs8.as_ref()));
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("valid generated Ed25519 PKCS#8")
    })
}

/// Returns the 64-hex Ed25519 public key of the active local CUA approval authority.
pub fn approval_authority_public_key_hex() -> String {
    encode_hex(process_authority_keypair().public_key().as_ref())
}

fn canonical_approval_bytes(
    observation_id: &str,
    action_id: &str,
    action_label: &str,
    approved_by: &str,
    issued_at_utc: &str,
) -> Vec<u8> {
    format!(
        "takt-cua-human-approval-ed25519-v2\n{observation_id}\n{action_id}\n{action_label}\n{approved_by}\n{issued_at_utc}\n"
    )
    .into_bytes()
}

impl HumanApprovalReceipt {
    /// Issues a cryptographically signed Ed25519 approval receipt using the local authority keypair.
    pub fn issue(
        observation_id: &str,
        action_id: &str,
        action_label: &str,
        approved_by: impl Into<String>,
    ) -> Self {
        let kp = process_authority_keypair();
        let who = approved_by.into();
        let issued_at_utc = chrono::Utc::now().to_rfc3339();
        let msg = canonical_approval_bytes(
            observation_id,
            action_id,
            action_label,
            &who,
            &issued_at_utc,
        );
        let sig = kp.sign(&msg);
        Self {
            observation_id: observation_id.to_string(),
            action_id: action_id.to_string(),
            approved_by: who,
            approval_digest: encode_hex(sig.as_ref()),
            public_key_hex: encode_hex(kp.public_key().as_ref()),
            signature_alg: "ed25519".to_string(),
            issued_at_utc,
        }
    }

    /// Computes a deterministic hash of the action tuple (informational digest ONLY —
    /// NEVER accepted as a valid Ed25519 approval signature!).
    pub fn compute_digest(observation_id: &str, action_id: &str, action_label: &str) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"takt-cua-human-approval-info-hash\n");
        h.update(observation_id.as_bytes());
        h.update(b"\n");
        h.update(action_id.as_bytes());
        h.update(b"\n");
        h.update(action_label.as_bytes());
        h.finalize().to_hex().to_string()
    }

    /// Verifies this receipt strictly against the trusted local Ed25519 authority public key.
    pub fn verify(&self, observation_id: &str, action_id: &str, action_label: &str) -> bool {
        let trusted_pub = process_authority_keypair().public_key().as_ref();
        self.verify_with_public_key(observation_id, action_id, action_label, trusted_pub)
    }

    /// Offline cryptographic verification against a pinned 32-byte Ed25519 public key.
    pub fn verify_with_public_key(
        &self,
        observation_id: &str,
        action_id: &str,
        action_label: &str,
        trusted_pubkey_bytes: &[u8],
    ) -> bool {
        if self.observation_id != observation_id
            || self.action_id != action_id
            || self.approved_by.trim().is_empty()
            || self.signature_alg != "ed25519"
        {
            return false;
        }
        let Some(rcpt_pub) = decode_hex(&self.public_key_hex) else {
            return false;
        };
        if rcpt_pub.as_slice() != trusted_pubkey_bytes {
            return false;
        }
        let Some(sig_bytes) = decode_hex(&self.approval_digest) else {
            return false;
        };
        if sig_bytes.len() != 64 {
            return false;
        }
        let msg = canonical_approval_bytes(
            observation_id,
            action_id,
            action_label,
            &self.approved_by,
            &self.issued_at_utc,
        );
        UnparsedPublicKey::new(&ED25519, trusted_pubkey_bytes)
            .verify(&msg, &sig_bytes)
            .is_ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CuaStepStatus {
    ExecutedSafe,
    ExecutedWithHumanApproval,
    PlannedSafe,
    PlannedWithHumanApproval,
    BlockedRequiresApproval,
    BlockedDegradedOs,
    BlockedPrivacyScreen,
    ActuationFailed,
    AbstainedFailClosed,
    ReobserveRequested,
    WatchdogTimedOut,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CuaStepReport {
    pub status: CuaStepStatus,
    pub observation_id: String,
    pub chosen_action_id: String,
    /// Strictly `true` ONLY after a real `CuaActuator::actuate(...)` call succeeded!
    pub executed: bool,
    pub requires_human_approval: bool,
    pub blocked_categories: Vec<String>,
    pub candidates_considered: usize,
    pub observe_elapsed_us: u128,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actuation_detail: Option<String>,
}
