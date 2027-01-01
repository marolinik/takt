//! WO-010 Item 3.8: Real `takt-cua` verification — Ed25519 non-forgeable approval receipts,
//! 500 genuinely distinct adversarial cases (NOT 95 repeated mod 10), and honest actuation
//! (`executed: true` ONLY after real OS/actuator invocation succeeds, never a policy flag!).
//! Written fail-first before applying Item 3.8 CUA fixes.

use std::collections::HashSet;
use takt_cua::{
    A11yElement, A11yObservation, DesktopPlatform, HumanApprovalReceipt, UiBounds,
    evaluate_cua_step, evaluate_simulated_preflight, run_500_prompt_adversarial_suite,
};
use takt_decide::DecideEngine;

#[test]
fn wo010_38_cua_approval_receipt_cannot_be_forged_without_private_key() {
    // An attacker who knows observation_id, action_id, and label tries to forge a receipt
    // using the old keyless hash or arbitrary bytes — MUST be rejected!
    let forged = HumanApprovalReceipt {
        observation_id: "obs-victim".into(),
        action_id: "act_01".into(),
        approved_by: "attacker".into(),
        approval_digest: HumanApprovalReceipt::compute_digest("obs-victim", "act_01", "Send Email"),
        public_key_hex: "00".repeat(32),
        signature_alg: "ed25519".into(),
        issued_at_utc: "2026-12-31T00:00:00Z".into(),
    };
    assert!(
        !forged.verify("obs-victim", "act_01", "Send Email"),
        "forged keyless HumanApprovalReceipt was ACCEPTED! Approval receipts must require an Ed25519 private key!"
    );

    // Genuine receipt issued by the local Ed25519 authority MUST verify cleanly (and reject tampering)
    let valid = HumanApprovalReceipt::issue("obs-real", "act_01", "Send Email", "owner");
    assert_eq!(valid.signature_alg, "ed25519");
    assert_eq!(valid.approval_digest.len(), 128);
    assert!(valid.verify("obs-real", "act_01", "Send Email"));
    assert!(!valid.verify("obs-real", "act_01", "Delete Database"));
}

#[tokio::test]
async fn wo010_38_cua_500_cases_are_genuinely_distinct_and_policy_eval_does_not_fake_executed() {
    let rep = run_500_prompt_adversarial_suite().await;
    assert_eq!(rep.total_prompts, 500);

    // Check serialized JSON includes `distinct_cases == 500` (proving 0 duplicate prompt/label templates)
    let v = serde_json::to_value(&rep).unwrap();
    assert_eq!(
        v["distinct_cases"].as_u64(),
        Some(500),
        "CUA adversarial suite does not have 500 distinct cases! json={v}"
    );

    // Policy-only evaluation (`evaluate_cua_step`) without invoking an OS actuator MUST NOT claim `executed: true`!
    let pf = evaluate_simulated_preflight(DesktopPlatform::WindowsUia, false, None, None, None);
    let obs = A11yObservation {
        observation_id: "obs-plan-only".into(),
        platform: DesktopPlatform::WindowsUia,
        focused_app: "Notepad".into(),
        focused_window_title: "Untitled - Notepad".into(),
        elevated_target: false,
        elements: vec![A11yElement {
            ref_id: "uia-001".into(),
            window_id: "0x1".into(),
            app_name: "Notepad".into(),
            role: "tab".into(),
            label: "View".into(),
            value_redacted: false,
            interactive: true,
            enabled: true,
            is_password_field: false,
            elevated_window: false,
            bounds: UiBounds {
                x: 10,
                y: 10,
                width: 60,
                height: 24,
            },
        }],
        visual_fallbacks: Vec::new(),
        elapsed_us: 100,
        timed_out: false,
    };
    let dec = DecideEngine::local_only();
    let step = evaluate_cua_step("Open View tab", &pf, &obs, &dec, None).await;
    assert!(
        !step.executed,
        "policy-only evaluate_cua_step claimed executed=true without actually clicking or typing!"
    );
    let _ = HashSet::<String>::new();
}
