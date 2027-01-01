//! WO-010 Item 3.4 (Asymmetric Ed25519 Proofs, Real Execution Gate, Clean GitHub Action)
//! & Item 3.11 (.mind AEAD v2 encryption using ring PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305).
//! Written fail-first before applying fixes.

use std::path::Path;
use std::process::{Command, Stdio};
use takt_build::seal_project_proof;
use takt_memory::{
    EgressCeiling, FrameKind, FrameType, MemoryScope, NewFrame, PortableExportOptions, Provenance,
    SovereignMemoryHub, export_encrypted_mind_archive, import_encrypted_mind_archive,
};

fn takt_bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_takt"));
    c.env("NO_COLOR", "1").stdin(Stdio::null());
    c
}

#[test]
fn wo010_34_seal_only_on_broken_python_cannot_produce_verified_or_pr_badge() {
    let tmp = tempfile::tempdir().unwrap();
    let app_dir = tmp.path().join("broken-app");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    // Deliberate Python syntax error — nothing can execute!
    std::fs::write(app_dir.join("app.py"), "def broken(:\n    return 1\n").unwrap();

    let seal = takt_bin()
        .env("TAKT_HOME", &home)
        .args(["prove", app_dir.to_str().unwrap(), "--seal-only"])
        .output()
        .unwrap();

    // Either --seal-only refuses directly (non-zero exit), OR if a receipt was written with 0 checks,
    // `takt verify` MUST refuse to call it VERIFIED!
    if seal.status.success() {
        let ver = takt_bin()
            .env("TAKT_HOME", &home)
            .args(["verify", app_dir.to_str().unwrap()])
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&ver.stdout);
        assert!(
            !ver.status.success() && !out.starts_with("VERIFIED"),
            "Unexecuted broken Python app was falsely marked VERIFIED! stdout={out}"
        );

        let pr = takt_bin()
            .env("TAKT_HOME", &home)
            .args(["verify", app_dir.to_str().unwrap(), "--pr-comment"])
            .output()
            .unwrap();
        let pr_out = String::from_utf8_lossy(&pr.stdout);
        assert!(
            !pr.status.success() && !pr_out.contains("TAKT VERIFIED · 0 ESCAPES"),
            "Unexecuted broken app produced false PR badge! stdout={pr_out}"
        );
    }
}

#[test]
fn wo010_34_asymmetric_ed25519_verifies_on_clean_runner_without_private_key() {
    let tmp = tempfile::tempdir().unwrap();
    let app_dir = tmp.path().join("good-app");
    let signer_home = tmp.path().join("signer-home");
    let ci_home = tmp.path().join("clean-ci-home");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::create_dir_all(&signer_home).unwrap();
    std::fs::create_dir_all(&ci_home).unwrap();
    std::fs::write(app_dir.join("app.py"), "print('ok')\n").unwrap();

    // Seal with real executed checks (> 0 checks, 0 escapes) using signer's TAKT_HOME.
    // Note: in-process seal_project_proof uses Memory/OS keystore; let's inspect TAKT_PROOF.json fields.
    let receipt = seal_project_proof(&app_dir, "PASSED", Some((14, 0))).unwrap();
    let raw = std::fs::read_to_string(app_dir.join("TAKT_PROOF.json")).unwrap();
    let json_val: serde_json::Value = serde_json::from_str(&raw).unwrap();

    assert_eq!(
        json_val["format"].as_str(),
        Some("takt-proof/3"),
        "Proof format must be asymmetric takt-proof/3, got: {json_val}"
    );
    assert_eq!(
        json_val["signature_alg"].as_str(),
        Some("ed25519"),
        "Signature algorithm must be asymmetric ed25519, got: {json_val}"
    );
    let pubkey = json_val["public_key_hex"]
        .as_str()
        .expect("takt-proof/3 receipt must carry public_key_hex");
    assert_eq!(
        pubkey.len(),
        64,
        "Ed25519 public key must be 32 bytes (64 hex chars)"
    );

    // Verify in a CLEAN TAKT_HOME with NO private signing key using --pubkey <pubkey>!
    let ver = takt_bin()
        .env("TAKT_HOME", &ci_home)
        .args(["verify", app_dir.to_str().unwrap(), "--pubkey", pubkey])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&ver.stdout);
    let stderr = String::from_utf8_lossy(&ver.stderr);
    assert!(
        ver.status.success() && stdout.contains("VERIFIED"),
        "Clean CI runner without private key failed to verify Ed25519 proof! stdout={stdout} stderr={stderr} receipt={receipt:?}"
    );

    // Forging with a different (wrong) pinned public key MUST fail!
    let wrong_pub = "00".repeat(32);
    let ver_wrong = takt_bin()
        .env("TAKT_HOME", &ci_home)
        .args(["verify", app_dir.to_str().unwrap(), "--pubkey", &wrong_pub])
        .output()
        .unwrap();
    assert!(
        !ver_wrong.status.success(),
        "Verification MUST reject receipt signed by untrusted public key!"
    );
}

#[test]
fn wo010_34_github_action_uses_safe_env_quoting_and_honors_takt_version() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let action_yml =
        std::fs::read_to_string(manifest_dir.join(".github/actions/takt-proof/action.yml"))
            .unwrap();

    assert!(
        !action_yml.contains(r#"--body "${{ steps.verify.outputs.markdown }}""#),
        "action.yml still interpolates Markdown with backticks into double-quoted bash --body!"
    );
    assert!(
        action_yml.contains("inputs.takt-version"),
        "action.yml defines takt-version input but never uses it!"
    );
    assert!(
        !action_yml.contains("markdown<<TAKT_EOF"),
        "action.yml uses static TAKT_EOF delimiter instead of randomized delimiter!"
    );
}

#[test]
fn wo010_311_mind_archive_uses_standard_aead_chacha20_poly1305_v2() {
    let tmp = tempfile::tempdir().unwrap();
    let hub =
        SovereignMemoryHub::open_paths(&tmp.path().join("p.mind"), &tmp.path().join("u.mind"))
            .unwrap();
    hub.project_store
        .commit(NewFrame {
            scope: MemoryScope::Project("aead-test".into()),
            trust_group: None,
            gop_key: "gop-1".into(),
            frame_type: FrameType::IFrame,
            kind: FrameKind::Decision,
            subject: "crypto".into(),
            content: "Use audited ring AEAD for .mind archives".into(),
            base_frame_id: None,
            provenance: Provenance::UserDirect,
            egress_ceiling: EgressCeiling::LocalOnly,
            importance: 0.9,
            valid_from: None,
        })
        .unwrap();

    let archive = tmp.path().join("v2.mind");
    export_encrypted_mind_archive(
        &hub,
        &archive,
        "correct-horse-battery-staple",
        &PortableExportOptions::default(),
    )
    .unwrap();

    let env_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&archive).unwrap()).unwrap();
    assert_eq!(
        env_json["format"].as_str(),
        Some("takt-mind-archive/2"),
        "Expected standard AEAD takt-mind-archive/2 format, got {env_json}"
    );
    assert_eq!(env_json["cipher"].as_str(), Some("chacha20-poly1305"));
    assert_eq!(env_json["kdf"].as_str(), Some("pbkdf2-hmac-sha256"));
    assert!(
        env_json["kdf_rounds"].as_u64().unwrap_or(0) >= 600_000,
        "Expected >= 600,000 PBKDF2 rounds, got {env_json}"
    );

    // Tamper header metadata (kdf_rounds) — AEAD AAD must reject!
    let mut tampered = env_json.clone();
    tampered["kdf_rounds"] = serde_json::json!(600_001);
    let tampered_path = tmp.path().join("tampered.mind");
    std::fs::write(
        &tampered_path,
        serde_json::to_string_pretty(&tampered).unwrap(),
    )
    .unwrap();
    let hub2 =
        SovereignMemoryHub::open_paths(&tmp.path().join("p2.mind"), &tmp.path().join("u2.mind"))
            .unwrap();
    assert!(
        import_encrypted_mind_archive(&hub2, &tampered_path, "correct-horse-battery-staple", false)
            .is_err(),
        "AEAD AAD must reject modified header metadata"
    );
}
