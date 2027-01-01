//! Phase 6 (`v3.0.0`) Sovereign Team Ecosystem, Viral Community Launch & Final Security Audit Laws:
//! 1. **Encrypted Portable `.mind` Archive (`takt-memory::portable`):**
//!    - Encrypt-then-MAC (64k-round BLAKE3 KDF + keyed XOF + MAC verified before decryption).
//!    - Excludes `MemoryScope::Private` by default; preserves `EgressCeiling::LocalOnly`.
//!    - Rejects wrong passphrase AND 1-bit ciphertext tampering fail-closed!
//! 2. **Opt-In Universal Scar Exchange Guard Packs (`auth-rbac`, `sql-persistence`, `http-rest-hardening`, `frontend-anti-hollow`):**
//!    - Verifies BLAKE3 integrity, installs verified scars into `.takt/memory.mind`, exports anonymized
//!      scars with `SecretAirlock` redaction and zero raw source code or host paths.
//! 3. **Official GitHub PR Proof Action (`.github/actions/takt-proof/action.yml`) & `takt verify --pr-comment`:**
//!    - Verifies workflow file exists and CLI emits clean PR Proof Markdown table.
//! 4. **30-Second Zero-Key First-Launch Interactive Demo (`takt demo --json`) & Escape Board:**
//!    - Runs with ZERO API keys: catches real escapes on buggy vibe-coded app, heals to 0 escapes,
//!      seals and verifies `TAKT_PROOF.json` (`takt-proof/2`).
//! 5. **Final `v3.0.0` `takt-sec` Audit:**
//!    - Zero external HTTP/CDN URLs in embedded Studio UI (`page.html`, `studio.css`, `studio.js`).
//!    - Strict DAG: `takt-uat` never depends on `takt-decide` or `takt-cua`.

use std::path::Path;
use std::process::Command;
use takt_build::{
    build_escape_board, export_anonymized_scar_pack, install_scar_pack, list_builtin_scar_packs,
    seal_project_proof, verify_scar_pack,
};
use takt_memory::{
    EgressCeiling, FrameKind, FrameType, MemoryScope, NewFrame, PortableExportOptions, Provenance,
    SovereignMemoryHub, export_encrypted_mind_archive, import_encrypted_mind_archive,
};

#[test]
fn encrypted_portable_mind_archive_privacy_mac_tamper_and_local_only_preservation() {
    let src_tmp = tempfile::tempdir().unwrap();
    let dst_tmp = tempfile::tempdir().unwrap();

    let src_hub = SovereignMemoryHub::open_paths(
        &src_tmp.path().join("proj.mind"),
        &src_tmp.path().join("pers.mind"),
    )
    .unwrap();

    src_hub
        .commit(NewFrame {
            scope: MemoryScope::Project("alpha".into()),
            trust_group: Some("core-eng".into()),
            gop_key: "arch".into(),
            frame_type: FrameType::IFrame,
            kind: FrameKind::Decision,
            subject: "wal".into(),
            content: "Always enable SQLite WAL mode with busy_timeout 5000ms.".into(),
            base_frame_id: None,
            provenance: Provenance::UserDirect,
            egress_ceiling: EgressCeiling::LocalOnly,
            importance: 0.9,
            valid_from: None,
        })
        .unwrap();

    src_hub
        .commit(NewFrame {
            scope: MemoryScope::Private,
            trust_group: None,
            gop_key: "vault".into(),
            frame_type: FrameType::IFrame,
            kind: FrameKind::Fact,
            subject: "private".into(),
            content: "Personal medical note that must never export by default.".into(),
            base_frame_id: None,
            provenance: Provenance::UserDirect,
            egress_ceiling: EgressCeiling::LocalOnly,
            importance: 0.9,
            valid_from: None,
        })
        .unwrap();

    let archive = src_tmp.path().join("sync.mind.enc");
    let exp = export_encrypted_mind_archive(
        &src_hub,
        &archive,
        "correct-horse-battery-staple",
        &PortableExportOptions::default(),
    )
    .unwrap();
    assert_eq!(exp.frames_exported, 1);
    assert_eq!(exp.private_frames_included, 0);
    assert_eq!(exp.private_frames_skipped, 1);

    // Ensure ciphertext does not leak plaintext strings
    let raw_archive = std::fs::read_to_string(&archive).unwrap();
    assert!(!raw_archive.contains("busy_timeout"));
    assert!(!raw_archive.contains("medical note"));

    let dst_hub = SovereignMemoryHub::open_paths(
        &dst_tmp.path().join("proj.mind"),
        &dst_tmp.path().join("pers.mind"),
    )
    .unwrap();

    // 1. Wrong passphrase MUST fail closed
    assert!(
        import_encrypted_mind_archive(&dst_hub, &archive, "wrong-passphrase-123", false).is_err()
    );

    // 2. 1-bit ciphertext tampering MUST fail MAC verification before decryption
    let tampered_path = src_tmp.path().join("tampered.mind.enc");
    let mut env_json: serde_json::Value = serde_json::from_str(&raw_archive).unwrap();
    let ct = env_json["ciphertext_hex"].as_str().unwrap().to_string();
    let flipped = if let Some(rest) = ct.strip_prefix('a') {
        format!("b{rest}")
    } else {
        format!("a{}", &ct[1..])
    };
    env_json["ciphertext_hex"] = serde_json::json!(flipped);
    std::fs::write(
        &tampered_path,
        serde_json::to_vec_pretty(&env_json).unwrap(),
    )
    .unwrap();
    assert!(
        import_encrypted_mind_archive(
            &dst_hub,
            &tampered_path,
            "correct-horse-battery-staple",
            false
        )
        .is_err()
    );

    // 3. Valid passphrase imports cleanly and preserves EgressCeiling::LocalOnly!
    let imp =
        import_encrypted_mind_archive(&dst_hub, &archive, "correct-horse-battery-staple", false)
            .unwrap();
    assert!(imp.mac_verified);
    assert_eq!(imp.frames_imported, 1);
    assert_eq!(imp.local_only_preserved, 1);

    let frames = dst_hub.project_store.list_frames(None, false, 10).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].egress_ceiling, EgressCeiling::LocalOnly);
    assert!(frames[0].content.contains("SQLite WAL"));
}

#[test]
fn scar_exchange_packs_github_pr_action_and_final_v30_security_audit() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));

    // 1. Universal Scar Exchange Packs (0 Stripe, 0 raw source code)
    let packs = list_builtin_scar_packs();
    assert_eq!(packs.len(), 4);
    for p in &packs {
        assert!(verify_scar_pack(p), "pack `{}` failed BLAKE3 verify", p.id);
        assert!(!p.contains_raw_source);
        assert!(!p.id.contains("stripe"));
    }

    let tmp = tempfile::tempdir().unwrap();
    let inst = install_scar_pack(tmp.path(), "auth-rbac", Some("sec-team")).unwrap();
    assert_eq!(inst.rules_installed, 3);
    assert_eq!(inst.memory_frames_committed, 3);
    assert!(tmp.path().join(".takt/packs/auth-rbac.json").is_file());

    let exp_path = tmp.path().join("exported-pack.json");
    let exported =
        export_anonymized_scar_pack(tmp.path(), "team-scars", "Team Scars", &exp_path).unwrap();
    assert!(verify_scar_pack(&exported));
    assert!(!exported.contains_raw_source);

    // 2. Official reusable GitHub PR Proof Action exists & references `takt verify --pr-comment`
    let action_yml =
        std::fs::read_to_string(manifest_dir.join(".github/actions/takt-proof/action.yml"))
            .unwrap();
    assert!(action_yml.contains("takt verify"));
    assert!(action_yml.contains("--pr-comment"));

    // 3. `takt verify --pr-comment` emits crisp GitHub PR Proof Markdown table
    std::fs::write(tmp.path().join("app.py"), "print('ok')\n").unwrap();
    let _ = seal_project_proof(tmp.path(), "ok", Some((12, 0))).unwrap();
    let pr_out = Command::new(env!("CARGO_BIN_EXE_takt"))
        .args(["verify", tmp.path().to_str().unwrap(), "--pr-comment"])
        .output()
        .unwrap();
    assert!(
        pr_out.status.success(),
        "verify --pr-comment failed: {:?}",
        pr_out
    );
    let md = String::from_utf8_lossy(&pr_out.stdout);
    assert!(md.contains("TAKT VERIFIED · 0 ESCAPES"));
    assert!(md.contains("replay with `takt verify`"));

    // 4. Local Escape Board includes signed workspace proof & stays 100% local-only
    let board = build_escape_board(tmp.path());
    assert!(board.local_only);
    assert_eq!(board.local_sealed_proofs_found, 1);

    // 5. Final v3.0.0 security audit: ZERO external CDN URLs in Studio UI shell!
    for asset in [
        "crates/takt-admin/src/page.html",
        "crates/takt-admin/src/studio.css",
        "crates/takt-admin/src/studio.js",
    ] {
        let content = std::fs::read_to_string(manifest_dir.join(asset)).unwrap();
        assert!(
            !content.contains("https://cdn.")
                && !content.contains("fonts.googleapis.com")
                && !content.contains("unpkg.com"),
            "External CDN URL detected in Studio asset `{asset}`!"
        );
    }
    let uat_toml =
        std::fs::read_to_string(manifest_dir.join("crates/takt-uat/Cargo.toml")).unwrap();
    assert!(!uat_toml.contains("takt-decide") && !uat_toml.contains("takt-cua"));
}

#[test]
fn zero_key_30_second_interactive_demo_breaks_heals_and_seals_live() {
    let out = Command::new(env!("CARGO_BIN_EXE_takt"))
        .args(["demo", "--replay", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "takt demo --replay --json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["mode"], serde_json::json!("scripted_replay"));
    assert_eq!(v["is_replay"], serde_json::json!(true));
    assert_eq!(v["zero_api_key"], serde_json::json!(true));
    assert!(
        v["before_escapes"].as_u64().unwrap() >= 1,
        "expected >= 1 live Crimson escape on vibe-coded app, got {v}"
    );
    assert_eq!(v["after_escapes"], serde_json::json!(0));
    assert_eq!(v["after_card_tone"], serde_json::json!("emerald"));
    assert_eq!(v["proof_verified"], serde_json::json!(true));
}
