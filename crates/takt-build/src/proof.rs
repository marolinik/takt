//! Asymmetrically Signed TAKT Proof Receipts (`takt-proof/3`, Ed25519) & Standalone Offline Verifier (`takt verify`).
//!
//! Security properties:
//! 1. **Asymmetric Ed25519 (`ring::signature::Ed25519KeyPair` + `ring::rand::SystemRandom`):**
//!    - Private signing key lives strictly outside the repo in the OS Credential Store
//!      (`takt_sec::default_key_store()`) or `<TAKT_HOME>/proof-ed25519.key` (`0600` on headless Unix).
//!    - Anyone with the 32-byte Ed25519 public key (`--pubkey`, `TAKT_TRUSTED_PUBKEYS`, or
//!      `.takt/trusted-signers.json`) can verify offline on a clean CI runner with ZERO private key.
//!    - Nobody without the private key can forge or alter a receipt.
//! 2. **Mandatory Execution Gate:**
//!    - `seal_project_proof*` refuses to seal if `checks_executed == 0` or `probe_died > 0`.
//!    - `verify_project_proof*` refuses to mark `valid = true` unless `checks_executed > 0`,
//!      `probe_died == 0`, Ed25519 signature verifies, `source_tree_hash` matches, `project.json`
//!      matches, and every locked guard BLAKE3 digest matches on disk.
//! 3. **Zero-TOFU CI Pinning (`--ci` / `--pubkey` / `TAKT_TRUSTED_PUBKEYS` / `.takt/trusted-signers.json`):**
//!    - In `--ci` mode (or whenever trusted pubkeys are supplied), receipts signed by an unpinned
//!      attacker-generated keypair fail closed with `UNTRUSTED_SIGNER`.

use crate::model::now_rfc3339_utc;
use crate::project::{MilestoneStatus, ProjectRecord, load_project, project_record_path};
use anyhow::{Context, Result, bail};
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use takt_sec::{KeyStore, default_key_store};
use walkdir::WalkDir;

pub const PROOF_RECEIPT_FORMAT: &str = "takt-proof/3";
pub const PROOF_SIGNING_KEY_SLOT: &str = "proof_ed25519_pkcs8_key";
pub const PROOF_RECEIPT_FILENAME: &str = "TAKT_PROOF.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedGuardEntry {
    pub milestone_id: String,
    pub guard_path: String,
    pub recorded_hash: String,
    pub file_blake3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofPayload {
    pub format: String,
    pub project_id: String,
    pub project_name: String,
    pub stack: String,
    pub created_at: String,
    pub source_tree_hash: String,
    pub project_json_hash: Option<String>,
    pub guards: Vec<SignedGuardEntry>,
    pub milestones_locked: usize,
    pub milestones_total: usize,
    pub visible_passed: usize,
    pub sealed_passed: usize,
    pub probe_ran: usize,
    pub probe_died: usize,
    #[serde(default)]
    pub checks_executed: usize,
    #[serde(default)]
    pub executed_checks: Vec<String>,
    #[serde(default = "default_isolation_level")]
    pub isolation_level: String,
    #[serde(default)]
    pub contract_amendments: Vec<String>,
    pub browser_verdict: String,
}

fn default_isolation_level() -> String {
    "unverified".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedProofReceipt {
    #[serde(flatten)]
    pub payload: ProofPayload,
    pub key_id: String,
    #[serde(default)]
    pub public_key_hex: String,
    pub signature_alg: String,
    pub signature: String,
}

#[derive(Debug, Clone, Default)]
pub struct ProofVerifyOptions {
    /// Pinned 64-hex Ed25519 public keys trusted to sign receipts.
    pub trusted_pubkeys: Vec<String>,
    /// When true (e.g. `takt verify --ci`), refuse verification unless the receipt's public key
    /// matches a pinned trusted key (blocks TOFU self-signed PR forgery).
    pub require_trusted_signer: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofVerificationResult {
    pub valid: bool,
    pub receipt_path: String,
    pub project_name: String,
    pub key_id: String,
    #[serde(default)]
    pub public_key_hex: String,
    pub signature_valid: bool,
    #[serde(default)]
    pub signer_trusted: bool,
    pub source_tree_matches: bool,
    pub project_json_matches: bool,
    pub guards_verified: usize,
    pub guards_failed: usize,
    #[serde(default)]
    pub checks_executed: usize,
    #[serde(default)]
    pub executed_checks: Vec<String>,
    pub reasons: Vec<String>,
    pub receipt: Option<SignedProofReceipt>,
}

enum GitProofEntry {
    Path(String),
    Gitlink { rel_path: String, oid: String },
}

/// Collects repository-relative entries to hash when `project_dir` is inside a git work tree
/// (supporting repo roots, monorepo subdirectories, and git worktrees):
/// - Every tracked file/symlink and submodule gitlink (`git ls-files --stage -z`, hashing
///   `gitlink:<commit-oid>` for mode `160000` so submodule repoints cannot bypass `--ci`), PLUS
/// - Every untracked non-ignored file/symlink (`git ls-files --others --exclude-standard -z`).
///
/// Local gitignored build caches never break fresh-checkout `--ci` verification, while any
/// committed file, symlink, submodule pointer, or newly added non-ignored file is bound.
fn git_entries_for_proof_hash(project_dir: &Path) -> Option<Vec<GitProofEntry>> {
    let inside = std::process::Command::new("git")
        .arg("-C")
        .arg(project_dir)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output()
        .ok()?;
    if !inside.status.success() || String::from_utf8_lossy(&inside.stdout).trim() != "true" {
        return None;
    }
    let staged = std::process::Command::new("git")
        .arg("-C")
        .arg(project_dir)
        .args(["ls-files", "--stage", "-z"])
        .output()
        .ok()?;
    if !staged.status.success() {
        return None;
    }
    let untracked = std::process::Command::new("git")
        .arg("-C")
        .arg(project_dir)
        .args(["ls-files", "--others", "--exclude-standard", "-z"])
        .output()
        .ok()?;
    if !untracked.status.success() {
        return None;
    }
    let mut entries: BTreeMap<String, GitProofEntry> = BTreeMap::new();
    for raw in staged.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let line = String::from_utf8_lossy(raw);
        let Some((meta, path_part)) = line.split_once('\t') else {
            continue;
        };
        let rel_s = path_part.replace('\\', "/");
        if is_proof_hash_excluded(&rel_s) {
            continue;
        }
        let mut parts = meta.split_whitespace();
        let mode = parts.next().unwrap_or("");
        let oid = parts.next().unwrap_or("");
        if mode == "160000" && !oid.is_empty() {
            entries.insert(
                rel_s.clone(),
                GitProofEntry::Gitlink {
                    rel_path: rel_s,
                    oid: oid.to_string(),
                },
            );
        } else {
            entries.insert(rel_s.clone(), GitProofEntry::Path(rel_s));
        }
    }
    for raw in untracked.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let rel_s = String::from_utf8_lossy(raw).replace('\\', "/");
        if !is_proof_hash_excluded(&rel_s) {
            entries
                .entry(rel_s.clone())
                .or_insert(GitProofEntry::Path(rel_s));
        }
    }
    Some(entries.into_values().collect())
}

fn hash_single_entry(abs_path: &Path, rel_s: &str) -> Result<Option<String>> {
    let Ok(meta) = std::fs::symlink_metadata(abs_path) else {
        return Ok(None);
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        let target = std::fs::read_link(abs_path).with_context(|| {
            format!("failed reading symlink `{rel_s}` while computing proof hash")
        })?;
        let target_s = target.to_string_lossy();
        return Ok(Some(format!(
            "symlink:{}",
            blake3::hash(target_s.as_bytes()).to_hex()
        )));
    }
    if ft.is_file() {
        let bytes = std::fs::read(abs_path)
            .with_context(|| format!("failed reading `{rel_s}` while computing proof hash"))?;
        // Normalize CRLF -> LF for valid UTF-8 text files (no NUL bytes) so receipts sealed
        // on Windows (`core.autocrlf=true`) verify identically on Linux/macOS CI checkouts,
        // while binary files remain hashed byte-for-byte.
        if !bytes.contains(&0)
            && let Ok(text) = std::str::from_utf8(&bytes)
            && text.contains("\r\n")
        {
            let normalized = text.replace("\r\n", "\n");
            return Ok(Some(
                blake3::hash(normalized.as_bytes()).to_hex().to_string(),
            ));
        }
        return Ok(Some(blake3::hash(&bytes).to_hex().to_string()));
    }
    Ok(None)
}

/// Computes a deterministic BLAKE3 Merkle hash over all project files, symlinks, and submodules.
/// Inside a git repository (root, subdirectory, or worktree), hashes all git-tracked files,
/// symlinks, submodule gitlink OIDs, and untracked non-ignored files so fresh `git clone`
/// checkouts verify identically while committed files under `target/`, `node_modules/`, `.venv/`,
/// symlinks, and submodule repoints cannot slip past `--ci`.
pub fn compute_source_tree_hash(project_dir: &Path) -> Result<String> {
    let mut entries: BTreeMap<String, String> = BTreeMap::new();
    if let Some(git_entries) = git_entries_for_proof_hash(project_dir) {
        for item in git_entries {
            match item {
                GitProofEntry::Gitlink { rel_path, oid } => {
                    entries.insert(rel_path, format!("gitlink:{oid}"));
                }
                GitProofEntry::Path(rel_s) => {
                    let abs = project_dir.join(&rel_s);
                    if let Some(h) = hash_single_entry(&abs, &rel_s)? {
                        entries.insert(rel_s, h);
                    }
                }
            }
        }
    } else {
        let walker = WalkDir::new(project_dir)
            .min_depth(1)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|e| {
                let Ok(rel) = e.path().strip_prefix(project_dir) else {
                    return true;
                };
                let rel_s = rel.to_string_lossy().replace('\\', "/");
                !is_proof_hash_excluded(&rel_s)
            });
        for entry in walker {
            let Ok(entry) = entry else { continue };
            let Ok(rel) = entry.path().strip_prefix(project_dir) else {
                continue;
            };
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            if is_proof_hash_excluded(&rel_s) {
                continue;
            }
            if let Some(h) = hash_single_entry(entry.path(), &rel_s)? {
                entries.insert(rel_s, h);
            }
        }
    }

    let mut hasher = blake3::Hasher::new();
    for (rel, h) in &entries {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(h.as_bytes());
        hasher.update(b"\n");
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn is_proof_hash_excluded(rel: &str) -> bool {
    rel == ".takt"
        || rel.starts_with(".takt/")
        || rel == ".git"
        || rel.starts_with(".git/")
        || rel == PROOF_RECEIPT_FILENAME
        || rel == "TAKT_PROOF.svg"
        || rel == "TAKT_ROAST.svg"
}

fn fallback_key_path() -> std::path::PathBuf {
    takt_memory::takt_home_dir().join("proof-ed25519.key")
}

fn parse_pkcs8_hex(hex: &str) -> Option<Ed25519KeyPair> {
    let bytes = decode_hex(hex.trim())?;
    Ed25519KeyPair::from_pkcs8(&bytes).ok()
}

fn explicit_takt_home_set() -> bool {
    std::env::var("TAKT_HOME")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
}

fn load_or_create_signing_keypair(store: &dyn KeyStore) -> Result<Ed25519KeyPair> {
    let isolated_home = explicit_takt_home_set();
    if !isolated_home
        && let Ok(Some(hex)) = store.get_key(PROOF_SIGNING_KEY_SLOT)
        && let Some(kp) = parse_pkcs8_hex(&hex)
    {
        return Ok(kp);
    }

    let fallback_path = fallback_key_path();
    if fallback_path.is_file()
        && let Ok(existing) = std::fs::read_to_string(&fallback_path)
        && let Some(kp) = parse_pkcs8_hex(&existing)
    {
        return Ok(kp);
    }

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating Ed25519 signing keypair"))?;
    let hex = encode_hex(pkcs8.as_ref());
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| anyhow::anyhow!("failed parsing generated Ed25519 PKCS#8 keypair"))?;

    if !isolated_home && store.is_available() {
        store.set_key(PROOF_SIGNING_KEY_SLOT, &hex).map_err(|e| {
            anyhow::anyhow!("failed saving Ed25519 signing key in OS keystore: {e}")
        })?;
        return Ok(kp);
    }

    if let Some(parent) = fallback_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    write_secret_file_strict(&fallback_path, &hex)?;
    Ok(kp)
}

fn write_secret_file_strict(path: &Path, contents: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(contents.as_bytes())?;
        return Ok(());
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, contents)?;
        Ok(())
    }
}

/// Returns the local signer's 64-hex Ed25519 public key (creating the keypair if needed).
pub fn local_proof_public_key_hex() -> Result<String> {
    let kp = load_or_create_signing_keypair(default_key_store().as_ref())?;
    Ok(encode_hex(kp.public_key().as_ref()))
}

fn try_load_local_public_key_hex(store: &dyn KeyStore) -> Option<String> {
    let isolated_home = explicit_takt_home_set();
    if !isolated_home
        && let Ok(Some(hex)) = store.get_key(PROOF_SIGNING_KEY_SLOT)
        && let Some(kp) = parse_pkcs8_hex(&hex)
    {
        return Some(encode_hex(kp.public_key().as_ref()));
    }
    let fallback_path = fallback_key_path();
    if fallback_path.is_file()
        && let Ok(existing) = std::fs::read_to_string(&fallback_path)
        && let Some(kp) = parse_pkcs8_hex(&existing)
    {
        return Some(encode_hex(kp.public_key().as_ref()));
    }
    None
}

fn key_id_for_pubkey(pubkey_bytes: &[u8]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"takt-proof-ed25519-key-id-v3:");
    h.update(pubkey_bytes);
    h.finalize().to_hex().to_string()[..16].to_string()
}

fn sign_payload_ed25519(kp: &Ed25519KeyPair, payload: &ProofPayload) -> Result<String> {
    let canonical = serde_json::to_vec(payload)?;
    let sig = kp.sign(&canonical);
    Ok(encode_hex(sig.as_ref()))
}

/// Seals and signs an asymmetric Ed25519 `TAKT_PROOF.json` receipt (`takt-proof/3`).
/// Refuses to seal if 0 checks were executed or if any escape (`probe_died > 0`) occurred!
pub fn seal_project_proof(
    project_dir: &Path,
    browser_verdict: &str,
    roast_stats: Option<(usize, usize)>,
) -> Result<SignedProofReceipt> {
    seal_project_proof_with_store(
        project_dir,
        browser_verdict,
        roast_stats,
        default_key_store().as_ref(),
    )
}

pub fn seal_project_proof_with_store(
    project_dir: &Path,
    browser_verdict: &str,
    roast_stats: Option<(usize, usize)>,
    store: &dyn KeyStore,
) -> Result<SignedProofReceipt> {
    let source_tree_hash = compute_source_tree_hash(project_dir)?;

    let payload = if let Ok(rec) = load_project(project_dir) {
        build_project_payload(
            project_dir,
            &rec,
            source_tree_hash,
            browser_verdict,
            roast_stats,
        )?
    } else {
        let name = project_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("app")
            .to_string();
        let (ran, died) = roast_stats.unwrap_or((0, 0));
        let mut executed_checks = Vec::new();
        if ran > 0 {
            executed_checks.push(format!("http_hostile_probe:{ran}"));
        }
        if !browser_verdict.is_empty() && browser_verdict != "NOT_RUN" && ran > 0 {
            executed_checks.push(format!("browser:{browser_verdict}"));
        }
        ProofPayload {
            format: PROOF_RECEIPT_FORMAT.into(),
            project_id: name.clone(),
            project_name: name,
            stack: "auto".into(),
            created_at: now_rfc3339_utc(),
            source_tree_hash,
            project_json_hash: None,
            guards: Vec::new(),
            milestones_locked: 0,
            milestones_total: 0,
            visible_passed: 0,
            sealed_passed: 0,
            probe_ran: ran,
            probe_died: died,
            checks_executed: ran,
            executed_checks,
            isolation_level: current_host_isolation_label().to_string(),
            contract_amendments: Vec::new(),
            browser_verdict: browser_verdict.to_string(),
        }
    };

    if payload.checks_executed == 0 {
        bail!(
            "refusing to seal TAKT_PROOF.json: 0 checks were executed (run `takt prove` or verify milestones before sealing)"
        );
    }
    if payload.probe_died > 0 {
        bail!(
            "refusing to seal TAKT_PROOF.json: {} hostile probe escape(s) detected",
            payload.probe_died
        );
    }

    let kp = load_or_create_signing_keypair(store)?;
    let pubkey_bytes = kp.public_key().as_ref();
    let public_key_hex = encode_hex(pubkey_bytes);
    let key_id = key_id_for_pubkey(pubkey_bytes);
    let signature = sign_payload_ed25519(&kp, &payload)?;

    let receipt = SignedProofReceipt {
        payload,
        key_id,
        public_key_hex,
        signature_alg: "ed25519".into(),
        signature,
    };

    let receipt_path = project_dir.join(PROOF_RECEIPT_FILENAME);
    std::fs::write(&receipt_path, serde_json::to_string_pretty(&receipt)?)?;
    Ok(receipt)
}

pub fn current_host_isolation_label() -> &'static str {
    if takt_sandbox::has_os_read_isolation() {
        "staged_os_isolated"
    } else {
        "staged_host_no_os_sandbox"
    }
}

fn build_project_payload(
    project_dir: &Path,
    rec: &ProjectRecord,
    source_tree_hash: String,
    browser_verdict: &str,
    roast_stats: Option<(usize, usize)>,
) -> Result<ProofPayload> {
    let pj_bytes = std::fs::read(project_record_path(project_dir))?;
    let project_json_hash = Some(blake3::hash(&pj_bytes).to_hex().to_string());

    let mut guards = Vec::new();
    let mut locked = 0usize;
    let mut visible_passed = 0usize;
    let mut sealed_passed = 0usize;
    let mut probe_ran = 0usize;
    let mut probe_died = 0usize;

    for m in &rec.milestones {
        if m.status == MilestoneStatus::Accepted {
            locked += 1;
            let rel = crate::project::milestone_guard_rel_path(&m.id);
            let full = project_dir.join(&rel);
            let bytes = std::fs::read(&full)
                .with_context(|| format!("missing locked guard `{rel}` for milestone {}", m.id))?;
            let actual = blake3::hash(&bytes).to_hex().to_string();
            let recorded = m.guard_hash.clone().unwrap_or_default();
            if actual != recorded {
                bail!(
                    "refusing to sign proof: locked guard `{rel}` hash mismatch (recorded `{recorded}`, disk `{actual}`)"
                );
            }
            guards.push(SignedGuardEntry {
                milestone_id: m.id.clone(),
                guard_path: rel,
                recorded_hash: recorded,
                file_blake3: actual,
            });
        }
        if let Some(ref v) = m.last_verification {
            if v.own_visible_failed > 0 || v.own_sealed_failed > 0 || !v.accepted {
                bail!(
                    "refusing to sign proof: milestone `{}` has failing or unaccepted verification (visible_failed={}, sealed_failed={}, accepted={})",
                    m.id,
                    v.own_visible_failed,
                    v.own_sealed_failed,
                    v.accepted
                );
            }
            visible_passed += v.own_visible_passed;
            sealed_passed += v.own_sealed_passed;
            probe_ran += v.probe_ran.unwrap_or(0);
            probe_died += v.probe_died.unwrap_or(0);
        }
    }

    if let Some((r, d)) = roast_stats {
        probe_ran = probe_ran.max(r);
        probe_died = d;
    }

    let checks_executed = visible_passed + sealed_passed + probe_ran;
    let mut executed_checks = Vec::new();
    if visible_passed > 0 {
        executed_checks.push(format!("visible_uat:{visible_passed}"));
    }
    if sealed_passed > 0 {
        executed_checks.push(format!("sealed_uat:{sealed_passed}"));
    }
    if probe_ran > 0 {
        executed_checks.push(format!("http_hostile_probe:{probe_ran}"));
    }
    if locked > 0 {
        executed_checks.push(format!("locked_guards:{locked}"));
    }
    if !browser_verdict.is_empty() && browser_verdict != "NOT_RUN" && checks_executed > 0 {
        executed_checks.push(format!("browser:{browser_verdict}"));
    }

    Ok(ProofPayload {
        format: PROOF_RECEIPT_FORMAT.into(),
        project_id: rec.id.clone(),
        project_name: rec.name.clone(),
        stack: rec.stack.as_str().to_string(),
        created_at: now_rfc3339_utc(),
        source_tree_hash,
        project_json_hash,
        guards,
        milestones_locked: locked,
        milestones_total: rec.milestones.len(),
        visible_passed,
        sealed_passed,
        probe_ran,
        probe_died,
        checks_executed,
        executed_checks,
        isolation_level: current_host_isolation_label().to_string(),
        contract_amendments: Vec::new(),
        browser_verdict: browser_verdict.to_string(),
    })
}

/// Loads out-of-band trusted Ed25519 signer public keys.
/// SECURITY (CRITICAL-1): NEVER reads `<project_dir>/.takt/trusted-signers.json` from inside an
/// untrusted repository checkout, because `.takt/` is outside `source_tree_hash` and a malicious PR
/// could otherwise add its own attacker key and self-sign a forged `VERIFIED` proof.
/// Trusted keys come strictly from CLI `--pubkey`, `TAKT_TRUSTED_PUBKEYS`, or the user's out-of-repo
/// `<TAKT_HOME>/trusted-signers.json` (disabled when `--pubkey` / `TAKT_TRUSTED_PUBKEYS` is set or `--ci` is active).
fn load_trusted_pubkeys(_project_dir: &Path, opts: &ProofVerifyOptions) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    for raw in &opts.trusted_pubkeys {
        for part in raw.split(',') {
            let k = part.trim().to_ascii_lowercase();
            if !k.is_empty() && !keys.contains(&k) {
                keys.push(k);
            }
        }
    }
    if let Ok(env_val) = std::env::var("TAKT_TRUSTED_PUBKEYS") {
        for part in env_val.split(',') {
            let k = part.trim().to_ascii_lowercase();
            if !k.is_empty() && !keys.contains(&k) {
                keys.push(k);
            }
        }
    }
    if keys.is_empty() && !opts.require_trusted_signer {
        let home_file = takt_memory::takt_home_dir().join("trusted-signers.json");
        if home_file.is_file()
            && let Ok(raw) = std::fs::read_to_string(&home_file)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        {
            let arr_opt = val
                .as_array()
                .or_else(|| val.get("pubkeys").and_then(|v| v.as_array()));
            if let Some(arr) = arr_opt {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        let k = s.trim().to_ascii_lowercase();
                        if !k.is_empty() && !keys.contains(&k) {
                            keys.push(k);
                        }
                    }
                }
            }
        }
    }
    keys
}

/// Cryptographically verifies a signed `TAKT_PROOF.json` receipt offline using its Ed25519
/// public key (no private key required!).
pub fn verify_project_proof(target: &Path) -> Result<ProofVerificationResult> {
    verify_project_proof_with_options(target, &ProofVerifyOptions::default())
}

pub fn verify_project_proof_with_store(
    target: &Path,
    store: &dyn KeyStore,
) -> Result<ProofVerificationResult> {
    verify_project_proof_inner(target, &ProofVerifyOptions::default(), Some(store))
}

pub fn verify_project_proof_with_options(
    target: &Path,
    opts: &ProofVerifyOptions,
) -> Result<ProofVerificationResult> {
    verify_project_proof_inner(target, opts, Some(default_key_store().as_ref()))
}

fn verify_project_proof_inner(
    target: &Path,
    opts: &ProofVerifyOptions,
    store: Option<&dyn KeyStore>,
) -> Result<ProofVerificationResult> {
    let (project_dir, receipt_path) = if target.is_file() {
        let dir = target.parent().unwrap_or_else(|| Path::new("."));
        (dir.to_path_buf(), target.to_path_buf())
    } else {
        (target.to_path_buf(), target.join(PROOF_RECEIPT_FILENAME))
    };

    if !receipt_path.is_file() {
        return Ok(ProofVerificationResult {
            valid: false,
            receipt_path: receipt_path.to_string_lossy().to_string(),
            project_name: project_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string(),
            key_id: String::new(),
            public_key_hex: String::new(),
            signature_valid: false,
            signer_trusted: false,
            source_tree_matches: false,
            project_json_matches: false,
            guards_verified: 0,
            guards_failed: 0,
            checks_executed: 0,
            executed_checks: Vec::new(),
            reasons: vec![format!(
                "signed receipt not found at {}",
                receipt_path.display()
            )],
            receipt: None,
        });
    }

    let raw = std::fs::read_to_string(&receipt_path)?;
    let receipt: SignedProofReceipt = serde_json::from_str(&raw)
        .with_context(|| format!("malformed receipt JSON at {}", receipt_path.display()))?;
    let mut reasons = Vec::new();

    if receipt.payload.format != PROOF_RECEIPT_FORMAT {
        reasons.push(format!(
            "unsupported receipt format `{}` (expected `{PROOF_RECEIPT_FORMAT}`)",
            receipt.payload.format
        ));
    }
    if receipt.signature_alg != "ed25519" {
        reasons.push(format!(
            "unsupported signature algorithm `{}` (expected asymmetric `ed25519`)",
            receipt.signature_alg
        ));
    }

    // 1. Offline asymmetric Ed25519 verification (no private key needed!)
    let mut signature_valid = false;
    let pubkey_hex_norm = receipt.public_key_hex.trim().to_ascii_lowercase();
    match (decode_hex(&pubkey_hex_norm), decode_hex(&receipt.signature)) {
        (Some(pub_bytes), Some(sig_bytes)) if pub_bytes.len() == 32 && sig_bytes.len() == 64 => {
            let expected_kid = key_id_for_pubkey(&pub_bytes);
            if expected_kid != receipt.key_id {
                reasons.push(format!(
                    "key_id mismatch (receipt `{}`, derived from public_key_hex `{expected_kid}`)",
                    receipt.key_id
                ));
            }
            let canonical = serde_json::to_vec(&receipt.payload)?;
            let verifier = UnparsedPublicKey::new(&ED25519, &pub_bytes);
            if verifier.verify(&canonical, &sig_bytes).is_ok() {
                signature_valid = true;
            } else {
                reasons.push(
                    "SIGNATURE INVALID: Ed25519 signature verification failed (receipt payload was tampered or forged)"
                        .into(),
                );
            }
        }
        _ => {
            reasons.push(
                "missing or malformed Ed25519 public_key_hex (32B) or signature (64B)".into(),
            );
        }
    }

    // 2. Signer trust check (defeats TOFU attacker self-signing in BOTH CI and local verify!)
    let pinned_keys = load_trusted_pubkeys(&project_dir, opts);
    let local_pubkey = store.and_then(try_load_local_public_key_hex);
    let signer_trusted = if !pinned_keys.is_empty() {
        let ok = pinned_keys.iter().any(|k| k == &pubkey_hex_norm);
        if !ok {
            reasons.push(format!(
                "UNTRUSTED_SIGNER: receipt public key `{}` does not match any pinned trusted key",
                &pubkey_hex_norm[..pubkey_hex_norm.len().min(16)]
            ));
        }
        ok
    } else if opts.require_trusted_signer {
        reasons.push(
            "UNTRUSTED_SIGNER: --ci verification requires an out-of-band pinned public key (--pubkey or TAKT_TRUSTED_PUBKEYS)"
                .into(),
        );
        false
    } else {
        let ok = local_pubkey
            .as_deref()
            .is_some_and(|lk| lk.eq_ignore_ascii_case(&pubkey_hex_norm));
        if !ok {
            reasons.push(format!(
                "UNTRUSTED_SIGNER: receipt public key `{}` is not trusted locally (pass --pubkey <hex> or set TAKT_TRUSTED_PUBKEYS to verify a third-party proof)",
                &pubkey_hex_norm[..pubkey_hex_norm.len().min(16)]
            ));
        }
        ok
    };

    // 3. Real Execution Gate: VERIFIED requires >0 checks executed and 0 escapes!
    let effective_checks = receipt.payload.checks_executed.max(
        receipt.payload.visible_passed + receipt.payload.sealed_passed + receipt.payload.probe_ran,
    );
    if effective_checks == 0 {
        reasons.push(
            "NO_CHECKS_EXECUTED: receipt records 0 executed checks and cannot be VERIFIED".into(),
        );
    }
    if receipt.payload.probe_died > 0 {
        reasons.push(format!(
            "ESCAPES_PRESENT: receipt records {} hostile probe escape(s)",
            receipt.payload.probe_died
        ));
    }

    // 4. Verify live source tree hash matches signed snapshot
    let actual_tree = compute_source_tree_hash(&project_dir)?;
    let source_tree_matches = actual_tree == receipt.payload.source_tree_hash;
    if !source_tree_matches {
        reasons.push(format!(
            "source tree modified since sealing (signed `{}`, current `{}`)",
            &receipt.payload.source_tree_hash[..12.min(receipt.payload.source_tree_hash.len())],
            &actual_tree[..12.min(actual_tree.len())]
        ));
    }

    // 5. Verify project.json exact hash (defeats dual-mutation of project.json + guards!)
    let mut project_json_matches = true;
    if let Some(ref signed_pj_hash) = receipt.payload.project_json_hash {
        let pj_path = project_record_path(&project_dir);
        match std::fs::read(&pj_path) {
            Ok(bytes) => {
                let actual_pj = blake3::hash(&bytes).to_hex().to_string();
                if &actual_pj != signed_pj_hash {
                    project_json_matches = false;
                    reasons.push("project.json was modified after receipt signing".into());
                }
            }
            Err(_) => {
                project_json_matches = false;
                reasons.push("project.json missing on disk".into());
            }
        }
    }

    // 6. Verify every signed guard file on disk
    let mut guards_verified = 0usize;
    let mut guards_failed = 0usize;
    for g in &receipt.payload.guards {
        let full = project_dir.join(&g.guard_path);
        match std::fs::read(&full) {
            Ok(bytes) => {
                let actual = blake3::hash(&bytes).to_hex().to_string();
                if actual == g.file_blake3 && actual == g.recorded_hash {
                    guards_verified += 1;
                } else {
                    guards_failed += 1;
                    reasons.push(format!(
                        "guard `{}` tampered on disk (signed `{}`, disk `{}`)",
                        g.guard_path,
                        &g.file_blake3[..12.min(g.file_blake3.len())],
                        &actual[..12]
                    ));
                }
            }
            Err(_) => {
                guards_failed += 1;
                reasons.push(format!("guard `{}` deleted or unreadable", g.guard_path));
            }
        }
    }

    let valid = signature_valid
        && signer_trusted
        && source_tree_matches
        && project_json_matches
        && guards_failed == 0
        && effective_checks > 0
        && receipt.payload.probe_died == 0
        && reasons.is_empty();

    Ok(ProofVerificationResult {
        valid,
        receipt_path: receipt_path.to_string_lossy().to_string(),
        project_name: receipt.payload.project_name.clone(),
        key_id: receipt.key_id.clone(),
        public_key_hex: pubkey_hex_norm,
        signature_valid,
        signer_trusted,
        source_tree_matches,
        project_json_matches,
        guards_verified,
        guards_failed,
        checks_executed: effective_checks,
        executed_checks: receipt.payload.executed_checks.clone(),
        reasons,
        receipt: Some(receipt),
    })
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let raw = hex.trim();
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for i in (0..raw.len()).step_by(2) {
        out.push(u8::from_str_radix(&raw[i..i + 2], 16).ok()?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::{StackProfile, init_project, milestone_guard_rel_path, save_project};
    use takt_sec::MemoryKeyStore;

    #[test]
    fn signed_proof_rejects_dual_mutation_of_project_json_and_guard_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let store = MemoryKeyStore::new();

        std::fs::write(dir.join("app.py"), "print('verified app')\n").unwrap();
        let mut rec = init_project(dir, "demo-proof", StackProfile::PythonFastapi, "Demo").unwrap();
        let guard_rel = milestone_guard_rel_path("M1");
        let guard_path = dir.join(&guard_rel);
        std::fs::create_dir_all(guard_path.parent().unwrap()).unwrap();
        let guard_bytes = br#"{"format":"takt-uat/2","cases":[{"id":"AC-1"}]}"#;
        std::fs::write(&guard_path, guard_bytes).unwrap();
        let gh = blake3::hash(guard_bytes).to_hex().to_string();

        rec.milestones.push(crate::project::MilestoneRecord {
            id: "M1".into(),
            title: "Core".into(),
            goal: "Core".into(),
            depends_on: vec![],
            uat_file: Some(guard_rel.clone()),
            status: MilestoneStatus::Accepted,
            guard_hash: Some(gh),
            accepted_at: Some(now_rfc3339_utc()),
            last_verification: None,
        });
        save_project(dir, &rec).unwrap();

        // 1. Seal & verify cleanly with asymmetric Ed25519
        let receipt = seal_project_proof_with_store(dir, "PASSED", Some((38, 0)), &store).unwrap();
        assert_eq!(receipt.signature_alg, "ed25519");
        assert_eq!(receipt.signature.len(), 128);
        assert_eq!(receipt.public_key_hex.len(), 64);

        let ok = verify_project_proof_with_options(
            dir,
            &ProofVerifyOptions {
                trusted_pubkeys: vec![receipt.public_key_hex.clone()],
                require_trusted_signer: true,
            },
        )
        .unwrap();
        assert!(
            ok.valid,
            "freshly signed receipt must verify: {:?}",
            ok.reasons
        );
        assert!(ok.signature_valid);
        assert!(ok.signer_trusted);
        assert!(ok.source_tree_matches);
        assert!(ok.project_json_matches);
        assert_eq!(ok.guards_verified, 1);

        // 2. Dual-Mutation Attack: attacker rewrites BOTH guard file AND project.json guard_hash!
        let weakened_guard = br#"{"format":"takt-uat/2","cases":[]}"#;
        std::fs::write(&guard_path, weakened_guard).unwrap();
        let forged_hash = blake3::hash(weakened_guard).to_hex().to_string();
        rec.milestones[0].guard_hash = Some(forged_hash.clone());
        save_project(dir, &rec).unwrap();

        let tampered = verify_project_proof_with_store(dir, &store).unwrap();
        assert!(!tampered.valid, "dual-mutation attack MUST be rejected!");
        assert!(!tampered.project_json_matches);
        assert_eq!(tampered.guards_failed, 1);

        // 3. Even if attacker ALSO edits TAKT_PROOF.json hashes to match, Ed25519 signature fails!
        let mut forged_receipt = receipt.clone();
        forged_receipt.payload.guards[0].recorded_hash = forged_hash.clone();
        forged_receipt.payload.guards[0].file_blake3 = forged_hash;
        forged_receipt.payload.project_json_hash = Some(
            blake3::hash(&std::fs::read(project_record_path(dir)).unwrap())
                .to_hex()
                .to_string(),
        );
        std::fs::write(
            dir.join(PROOF_RECEIPT_FILENAME),
            serde_json::to_string_pretty(&forged_receipt).unwrap(),
        )
        .unwrap();

        let forged = verify_project_proof_with_store(dir, &store).unwrap();
        assert!(
            !forged.valid,
            "forged receipt payload MUST fail Ed25519 verification!"
        );
        assert!(!forged.signature_valid);
    }
}
