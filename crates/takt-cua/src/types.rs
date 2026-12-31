//! Core types for `takt-cua` — External Desktop Computer Use via native OS Accessibility Trees.
//!
//! Architecture invariants (Blueprint Phase 5):
//! - Strictly for external desktop apps; TAKT Studio iframe Click-to-Edit uses `preview_proxy.rs`.
//! - Depends ONLY on `takt-core`, `takt-sec`, and `takt-decide` (zero upward deps, zero cycles).
//! - Hard candidate cap (`<= 32` including `reobserve` & `abstain`) — System-1 can ONLY pick an
//!   opaque ID from the prevalidated Safe Candidate Table.
//! - Dedicated OS thread with hard `500 ms` watchdog for all UIA / AXUIElement / AT-SPI2 probes.
//! - Fail-closed out-of-band human approval for Send / Delete / Pay / Auth / Credentials / Security.

use serde::{Deserialize, Serialize};
use takt_decide::CuaRiskClass;

/// Hard maximum total candidates sent to System-1 (30 UI actions + `reobserve` + `abstain` = 32).
pub const MAX_UI_CANDIDATES: usize = 30;
pub const MAX_TOTAL_CANDIDATES: usize = 32;
/// Hard watchdog timeout for dedicated OS accessibility thread calls (Blueprint Phase 5: 500 ms).
pub const A11Y_WATCHDOG_MS: u64 = 500;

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

/// Out-of-band cryptographic approval receipt bound to one exact `(observation_id, action_id, label)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HumanApprovalReceipt {
    pub observation_id: String,
    pub action_id: String,
    pub approved_by: String,
    pub approval_digest: String,
    pub issued_at_utc: String,
}

impl HumanApprovalReceipt {
    pub fn issue(
        observation_id: &str,
        action_id: &str,
        action_label: &str,
        approved_by: impl Into<String>,
    ) -> Self {
        let digest = Self::compute_digest(observation_id, action_id, action_label);
        Self {
            observation_id: observation_id.to_string(),
            action_id: action_id.to_string(),
            approved_by: approved_by.into(),
            approval_digest: digest,
            issued_at_utc: chrono::Utc::now().to_rfc3339(),
        }
    }

    pub fn compute_digest(observation_id: &str, action_id: &str, action_label: &str) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"takt-cua-human-approval-v1\n");
        h.update(observation_id.as_bytes());
        h.update(b"\n");
        h.update(action_id.as_bytes());
        h.update(b"\n");
        h.update(action_label.as_bytes());
        h.finalize().to_hex().to_string()
    }

    pub fn verify(&self, observation_id: &str, action_id: &str, action_label: &str) -> bool {
        self.observation_id == observation_id
            && self.action_id == action_id
            && !self.approved_by.trim().is_empty()
            && self.approval_digest == Self::compute_digest(observation_id, action_id, action_label)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CuaStepStatus {
    ExecutedSafe,
    ExecutedWithHumanApproval,
    BlockedRequiresApproval,
    BlockedDegradedOs,
    BlockedPrivacyScreen,
    AbstainedFailClosed,
    ReobserveRequested,
    WatchdogTimedOut,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CuaStepReport {
    pub status: CuaStepStatus,
    pub observation_id: String,
    pub chosen_action_id: String,
    pub executed: bool,
    pub requires_human_approval: bool,
    pub blocked_categories: Vec<String>,
    pub candidates_considered: usize,
    pub observe_elapsed_us: u128,
    pub reason: String,
}
