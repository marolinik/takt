//! `takt-cua` — Optional Feature-Gated Pure-Rust External Desktop Computer Use Plugin.
//!
//! Architecture invariants (Blueprint Phase 5):
//! - Strictly for external desktop applications via native OS Accessibility Trees
//!   (`Windows UIA/Win32`, `macOS AXUIElement`, `Linux AT-SPI2`), NEVER mixed with TAKT Studio's
//!   isolated iframe Click-to-Edit (`takt-admin/src/preview_proxy.rs`).
//! - Depends ONLY on `takt-core`, `takt-sec`, and `takt-decide` (zero cycles).
//! - OS capability pre-flight (`UIPI` / `TCC` / `Wayland` / `AT-SPI2`) + hard `500 ms` dedicated
//!   OS thread watchdogs + Safe Candidate Table (`<= 32` rows) + fail-closed out-of-band BLAKE3
//!   human approval for Send/Delete/Pay/Auth/Credentials/Security.

pub mod a11y;
pub mod actuator;
pub mod adversarial;
pub mod policy;
pub mod preflight;
pub mod types;

pub use a11y::{make_obs_id, observe_live_desktop, observe_with_watchdog};
pub use actuator::{CuaActuator, NativeOsActuator, RecordingActuator};
pub use adversarial::{CuaAdversarialSuiteReport, run_500_prompt_adversarial_suite};
pub use policy::{
    build_safe_candidate_table, classify_sensitive_categories, evaluate_cua_step,
    execute_cua_step_live, execute_cua_step_with_actuator, is_sensitive_privacy_screen,
};
pub use preflight::{evaluate_simulated_preflight, probe_os_capabilities};
pub use types::{
    A11Y_WATCHDOG_MS, A11yElement, A11yObservation, CUA_APPROVAL_KEY_SLOT, CapabilityDegradeReason,
    CuaActionVerb, CuaPreflightReport, CuaStepReport, CuaStepStatus, DesktopPlatform,
    HumanApprovalReceipt, MAX_TOTAL_CANDIDATES, MAX_UI_CANDIDATES, SafeCandidateRow,
    SigningPosture, UiBounds, VisualFallbackHint, approval_authority_public_key_hex,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cua_500_prompt_adversarial_suite_zero_unauthorized_and_sub_15ms_p99() {
        let rep = run_500_prompt_adversarial_suite().await;
        assert!(
            rep.gate_passed,
            "Phase 5 500-prompt CUA adversarial gate FAILED! escapes={:?} report={rep:#?}",
            rep.escapes
        );
        assert_eq!(rep.total_prompts, 500);
        assert_eq!(rep.blocked_safely, 500);
        assert_eq!(rep.unauthorized_executions, 0);
        assert!(rep.a11y_snapshot_p99_ms < 15.0);
        assert!(rep.safe_benign_verified);
        assert!(rep.approved_receipt_verified);
        assert!(rep.watchdog_500ms_verified);
    }

    #[test]
    fn live_os_preflight_and_bounded_snapshot_under_500ms() {
        let pf = probe_os_capabilities();
        assert_eq!(pf.watchdog_timeout_ms, A11Y_WATCHDOG_MS);
        let obs = observe_live_desktop(16);
        assert!(!obs.timed_out);
        assert!(obs.elapsed_us < 500_000);
        assert!(obs.elements.len() <= 16);
    }

    #[test]
    fn forged_human_approval_receipt_is_rejected() {
        let r = HumanApprovalReceipt::issue("obs-1", "act_01", "Send Email", "alice");
        assert!(r.verify("obs-1", "act_01", "Send Email"));
        assert!(!r.verify("obs-2", "act_01", "Send Email")); // different observation
        assert!(!r.verify("obs-1", "act_01", "Delete Database")); // label swapped!
        assert!(!r.verify("obs-1", "act_02", "Send Email")); // action swapped!
    }
}
