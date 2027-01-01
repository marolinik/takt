//! TAKT Phase 2 (`v2.2.0`) end-to-end CLI & security verification laws:
//! - `takt memory add / search / stats / forget` over real `.takt/memory.mind` + `~/.takt/personal.mind`
//!   (verifying secret redaction before SQLite commit).
//! - `takt cocoon advisor --json` & `takt cocoon status --json` (pinned SHA-256 manifest + GPU fit).
//! - `takt verify` rejecting missing receipt, accepting sealed receipt, and REJECTING tampering!

use std::path::PathBuf;
use std::process::Command;

fn takt_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_takt"))
}

#[test]
fn phase2_cli_memory_cocoon_and_signed_proof_tamper_detection() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("app");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(dir.join("server.py"), "print('ok')\n").unwrap();

    // 1. `takt memory add` redacts secrets before SQLite commit + `search` finds the clean frame
    let synthetic_secret = format!("sk-{}", "xY9zA1bC2dE3fG4hI5jK6lM7nO8pQ9rS");
    let add = Command::new(takt_bin())
        .current_dir(&dir)
        .env("TAKT_HOME", &home)
        .args([
            "memory",
            "add",
            &format!("Always use WAL mode and never expose {synthetic_secret}"),
            "--scope",
            "project",
            "--kind",
            "decision",
        ])
        .output()
        .unwrap();
    assert_eq!(
        add.status.code(),
        Some(0),
        "memory add failed: {}",
        String::from_utf8_lossy(&add.stderr)
    );
    let add_out = String::from_utf8_lossy(&add.stdout);
    assert!(
        add_out.contains("secrets_redacted=1"),
        "expected secret redaction, got: {add_out}"
    );

    let search = Command::new(takt_bin())
        .current_dir(&dir)
        .env("TAKT_HOME", &home)
        .args(["memory", "search", "WAL mode", "--json"])
        .output()
        .unwrap();
    assert_eq!(search.status.code(), Some(0));
    let search_txt = String::from_utf8_lossy(&search.stdout);
    assert!(
        search_txt.contains("Always use WAL mode"),
        "search missed frame: {search_txt}"
    );
    assert!(
        !search_txt.contains(&synthetic_secret),
        "secret leaked into memory store!"
    );

    let stats = Command::new(takt_bin())
        .current_dir(&dir)
        .env("TAKT_HOME", &home)
        .args(["memory", "stats", "--json"])
        .output()
        .unwrap();
    assert_eq!(stats.status.code(), Some(0));
    let sv: serde_json::Value = serde_json::from_slice(&stats.stdout).unwrap();
    assert_eq!(sv["project"]["active_frames"], 1);

    // 2. `takt cocoon advisor --json` & `takt cocoon status --json`
    let adv = Command::new(takt_bin())
        .current_dir(&dir)
        .env("TAKT_HOME", &home)
        .args(["cocoon", "advisor", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        adv.status.code(),
        Some(0),
        "cocoon advisor failed: {}",
        String::from_utf8_lossy(&adv.stderr)
    );
    let av: serde_json::Value = serde_json::from_slice(&adv.stdout).unwrap();
    assert!(av["models"].as_array().unwrap().len() >= 6);
    assert!(!av["top_model_id"].as_str().unwrap_or("").is_empty());

    let cst = Command::new(takt_bin())
        .current_dir(&dir)
        .env("TAKT_HOME", &home)
        .args(["cocoon", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(cst.status.code(), Some(0));
    let cv: serde_json::Value = serde_json::from_slice(&cst.stdout).unwrap();
    assert_eq!(cv["pinned_version"], "0.9.0");

    // 3. `takt verify` rejects missing receipt, accepts freshly sealed receipt, and rejects post-seal edits!
    let miss = Command::new(takt_bin())
        .current_dir(&dir)
        .env("TAKT_HOME", &home)
        .args(["verify", ".", "--json"])
        .output()
        .unwrap();
    assert_eq!(miss.status.code(), Some(1), "missing receipt must exit 1");

    // WO-010 3.4: `--seal-only` MUST refuse to seal when 0 checks were executed!
    let zero_seal = Command::new(takt_bin())
        .current_dir(&dir)
        .env("TAKT_HOME", &home)
        .args(["prove", ".", "--seal-only", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        zero_seal.status.code(),
        Some(1),
        "prove --seal-only on 0-check repo MUST refuse to seal: stdout={}",
        String::from_utf8_lossy(&zero_seal.stdout)
    );

    // Record a passing verification run, then seal via `takt prove . --seal-only --json`
    // (produces an asymmetric Ed25519 128-hex signature verifiable by public key).
    let db = takt_build::StudioDb::open(&dir).unwrap();
    db.save_roast_run(takt_build::RoastRunRecord {
        id: "roast-phase2-1".into(),
        project_id: "phase2-app".into(),
        status: "passed".into(),
        escapes_found: 0,
        attacks_ran: 12,
        proof_hash: None,
        report_json: "{}".into(),
        created_at: "2026-12-31T00:00:00Z".into(),
    })
    .unwrap();

    let seal = Command::new(takt_bin())
        .current_dir(&dir)
        .env("TAKT_HOME", &home)
        .args(["prove", ".", "--seal-only", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        seal.status.code(),
        Some(0),
        "prove --seal-only failed after recorded check run: stdout={} stderr={}",
        String::from_utf8_lossy(&seal.stdout),
        String::from_utf8_lossy(&seal.stderr)
    );
    let sv_seal: serde_json::Value = serde_json::from_slice(&seal.stdout).unwrap();
    assert_eq!(sv_seal["signature"].as_str().unwrap_or("").len(), 128);
    assert_eq!(sv_seal["public_key_hex"].as_str().unwrap_or("").len(), 64);

    let ok = Command::new(takt_bin())
        .current_dir(&dir)
        .env("TAKT_HOME", &home)
        .args(["verify", ".", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        ok.status.code(),
        Some(0),
        "freshly signed proof must verify: stdout={} stderr={}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
    let ov: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(ov["valid"], true);
    assert_eq!(ov["signature_valid"], true);

    // Mutate source code after sealing -> `takt verify` MUST immediately reject!
    std::fs::write(dir.join("server.py"), "print('tampered after seal')\n").unwrap();
    let bad = Command::new(takt_bin())
        .current_dir(&dir)
        .env("TAKT_HOME", &home)
        .args(["verify", ".", "--json"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1), "post-seal tamper must exit 1");
    let bv: serde_json::Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(bv["valid"], false);
    assert_eq!(bv["source_tree_matches"], false);
}
