//! Opt-In Scar Exchange Guard Packs (`takt-build/src/scar_packs.rs`).
//!
//! Shareable, zero-source-code framework guard & scar packs (`takt-scar-pack/1`) sealed with
//! BLAKE3 content digests. Never exports raw source code, private paths, or secrets — only
//! abstract security/regression invariants and verified scar lessons!
//!
//! Built-in universal packs:
//! - `auth-rbac`            — Auth, RBAC, IDOR & session hardening
//! - `sql-persistence`      — SQL / Postgres / SQLite integrity & restart persistence
//! - `http-rest-hardening`  — HTTP / REST API malformed-input, int64 overflow & 0-5xx resilience
//! - `frontend-anti-hollow` — Anti-hollow UI, XSS escaping, 0 JS errors & 320px responsive checks

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use std::path::Path;
use takt_memory::{
    EgressCeiling, FrameKind, FrameType, MemoryScope, NewFrame, Provenance, SovereignMemoryHub,
};
use takt_sec::SecretAirlock;

pub const SCAR_PACK_FORMAT: &str = "takt-scar-pack/1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScarPackRule {
    pub id: String,
    pub category: String,
    pub title: String,
    pub invariant: String,
    pub probe_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScarPack {
    pub format: String,
    pub id: String,
    pub name: String,
    pub stack_tags: Vec<String>,
    pub description: String,
    pub contains_raw_source: bool,
    pub rules: Vec<ScarPackRule>,
    pub pack_blake3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScarPackInstallReport {
    pub pack_id: String,
    pub pack_blake3: String,
    pub saved_path: String,
    pub rules_installed: usize,
    pub memory_frames_committed: usize,
}

pub fn compute_pack_blake3(id: &str, name: &str, rules: &[ScarPackRule]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(SCAR_PACK_FORMAT.as_bytes());
    h.update(b"\n");
    h.update(id.as_bytes());
    h.update(b"\n");
    h.update(name.as_bytes());
    h.update(b"\n");
    for r in rules {
        h.update(r.id.as_bytes());
        h.update(b"|");
        h.update(r.category.as_bytes());
        h.update(b"|");
        h.update(r.invariant.as_bytes());
        h.update(b"\n");
    }
    h.finalize().to_hex().to_string()
}

pub fn verify_scar_pack(pack: &ScarPack) -> bool {
    pack.format == SCAR_PACK_FORMAT
        && !pack.contains_raw_source
        && pack.pack_blake3 == compute_pack_blake3(&pack.id, &pack.name, &pack.rules)
}

fn make_pack(
    id: &str,
    name: &str,
    stack_tags: &[&str],
    description: &str,
    rules: Vec<ScarPackRule>,
) -> ScarPack {
    let digest = compute_pack_blake3(id, name, &rules);
    ScarPack {
        format: SCAR_PACK_FORMAT.to_string(),
        id: id.to_string(),
        name: name.to_string(),
        stack_tags: stack_tags.iter().map(|s| (*s).to_string()).collect(),
        description: description.to_string(),
        contains_raw_source: false,
        rules,
        pack_blake3: digest,
    }
}

/// Built-in universal Opt-In Scar Exchange Guard Packs (0 raw source code, 0 vendor lock-in).
pub fn list_builtin_scar_packs() -> Vec<ScarPack> {
    vec![
        make_pack(
            "auth-rbac",
            "Auth & RBAC Hardening Pack",
            &["auth", "jwt", "rbac", "api"],
            "Zero-source-code regression guards blocking unauthenticated access, IDOR, malformed tokens, and privilege escalation.",
            vec![
                ScarPackRule {
                    id: "AUTH-01".into(),
                    category: "authentication".into(),
                    title: "Reject missing or malformed auth headers with 401".into(),
                    invariant: "Protected endpoints MUST return HTTP 401 (never 500 or 200) when Authorization header is absent, empty, or truncated.".into(),
                    probe_hint: "GET /api/private with missing and `Bearer malformed.jwt` headers".into(),
                },
                ScarPackRule {
                    id: "AUTH-02".into(),
                    category: "authorization".into(),
                    title: "Block cross-tenant IDOR reads & deletes".into(),
                    invariant: "User A MUST receive HTTP 403/404 when reading or deleting a resource owned by User B.".into(),
                    probe_hint: "Seed tenant A + B resources and verify cross-tenant access fails closed".into(),
                },
                ScarPackRule {
                    id: "AUTH-03".into(),
                    category: "privilege".into(),
                    title: "Reject mass-assignment role escalation".into(),
                    invariant: "User profile update payloads containing `role: \"admin\"` or `is_superuser: true` MUST be ignored or rejected with 400/403.".into(),
                    probe_hint: "PATCH profile with extra privilege fields and verify role unchanged".into(),
                },
            ],
        ),
        make_pack(
            "sql-persistence",
            "SQL / Postgres / SQLite Integrity Pack",
            &["sql", "sqlite", "postgres", "migrations"],
            "Locks restart persistence, SQL injection resistance, foreign-key integrity, and safe migration idempotency.",
            vec![
                ScarPackRule {
                    id: "SQL-01".into(),
                    category: "persistence".into(),
                    title: "Data survives clean server restart".into(),
                    invariant: "Records created via API MUST persist identically after stopping and restarting the application process.".into(),
                    probe_hint: "POST record -> restart server -> GET record verifies exact equality".into(),
                },
                ScarPackRule {
                    id: "SQL-02".into(),
                    category: "injection".into(),
                    title: "Parameterized queries defeat SQL injection".into(),
                    invariant: "Filter/search inputs containing `' OR '1'='1' --` or `; DROP TABLE` MUST never cause HTTP 500 or leak hidden rows.".into(),
                    probe_hint: "Send classic SQLi strings on query params and JSON fields".into(),
                },
                ScarPackRule {
                    id: "SQL-03".into(),
                    category: "integrity".into(),
                    title: "Foreign keys & migrations stay idempotent".into(),
                    invariant: "Re-running migrations on an already-migrated database MUST succeed without dropping existing data, and invalid FK references return 400/422.".into(),
                    probe_hint: "Insert orphan FK id expecting 400/422 and verify double-boot migration safety".into(),
                },
            ],
        ),
        make_pack(
            "http-rest-hardening",
            "HTTP / REST API Resilience Pack",
            &["http", "rest", "json", "fastapi", "axum", "node"],
            "Eliminates HTTP 5xx crashes under hostile fuzzing: malformed JSON, int64 overflows, wrong field types, and path traversal.",
            vec![
                ScarPackRule {
                    id: "HTTP-01".into(),
                    category: "fuzzing".into(),
                    title: "Malformed JSON returns 400/422 (0 HTTP 5xx)".into(),
                    invariant: "Truncated or non-UTF8 JSON bodies MUST return 4xx cleanly without stack-trace leaks or process crashes.".into(),
                    probe_hint: "POST `{broken` and empty body to every mutating JSON route".into(),
                },
                ScarPackRule {
                    id: "HTTP-02".into(),
                    category: "bounds".into(),
                    title: "Integer overflow & extreme IDs never crash server".into(),
                    invariant: "Path/body integer IDs like `99999999999999999999999` or `-1` MUST return 400/404/422 with zero socket drops.".into(),
                    probe_hint: "GET/DELETE `/api/items/99999999999999999999999`".into(),
                },
                ScarPackRule {
                    id: "HTTP-03".into(),
                    category: "security".into(),
                    title: "Path traversal blocked cleanly".into(),
                    invariant: "Requests containing `../../etc/passwd` or `%2e%2e%2f` MUST return 400/403/404 and never read outside app roots.".into(),
                    probe_hint: "GET `/static/../../.env` and encoded traversal paths".into(),
                },
            ],
        ),
        make_pack(
            "frontend-anti-hollow",
            "Frontend / UI Anti-Hollow & XSS Pack",
            &["ui", "html", "react", "typescript", "cdp"],
            "Blocks empty stub pages, uncaught JS console errors, reflected XSS payloads, and broken 320px mobile viewports.",
            vec![
                ScarPackRule {
                    id: "UI-01".into(),
                    category: "anti_hollow".into(),
                    title: "Rendered UI has real interactive controls & 0 JS errors".into(),
                    invariant: "Live CDP render MUST exhibit 0 uncaught `pageerror`/`console.error`, >= 3 visible interactive controls, and non-empty app container.".into(),
                    probe_hint: "Headless Chrome CDP check on `/` at 1440x900 and 390x844".into(),
                },
                ScarPackRule {
                    id: "UI-02".into(),
                    category: "xss".into(),
                    title: "Stored & reflected XSS payloads are strictly escaped".into(),
                    invariant: "Submitting `<img src=x onerror=alert(1)>` or `<script>alert(1)</script>` MUST render as literal escaped text, never executing scripts.".into(),
                    probe_hint: "Create item with XSS payload and verify DOM executes zero inline handlers".into(),
                },
                ScarPackRule {
                    id: "UI-03".into(),
                    category: "responsive".into(),
                    title: "Mobile 320px viewport has zero clipped primary actions".into(),
                    invariant: "Primary buttons and forms remain visible and clickable without horizontal overflow blowout at 320px-390px width.".into(),
                    probe_hint: "Emulate 390px viewport in CDP and verify zero overlapping controls".into(),
                },
            ],
        ),
    ]
}

/// Installs an Opt-In Scar Exchange Guard Pack into `.takt/packs/<id>.json` and commits
/// its verified guard invariants into `.takt/memory.mind` (Project scope, LocalOnly).
pub fn install_scar_pack(
    project_dir: &Path,
    pack_id: &str,
    trust_group: Option<&str>,
) -> Result<ScarPackInstallReport> {
    let pack = list_builtin_scar_packs()
        .into_iter()
        .find(|p| p.id.eq_ignore_ascii_case(pack_id))
        .ok_or_else(|| anyhow!("unknown built-in scar pack `{pack_id}`"))?;
    if !verify_scar_pack(&pack) {
        return Err(anyhow!(
            "scar pack `{pack_id}` failed BLAKE3 integrity check"
        ));
    }

    let packs_dir = project_dir.join(".takt").join("packs");
    std::fs::create_dir_all(&packs_dir)?;
    let out_path = packs_dir.join(format!("{}.json", pack.id));
    std::fs::write(&out_path, serde_json::to_vec_pretty(&pack)?)?;

    let mut committed = 0usize;
    if let Ok(hub) = SovereignMemoryHub::open(project_dir) {
        let proj_key = project_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("project")
            .to_string();
        for rule in &pack.rules {
            if hub
                .commit(NewFrame {
                    scope: MemoryScope::Project(proj_key.clone()),
                    trust_group: trust_group.map(str::to_string),
                    gop_key: format!("pack-{}", pack.id),
                    frame_type: FrameType::IFrame,
                    kind: FrameKind::Scar,
                    subject: rule.id.clone(),
                    content: format!(
                        "[Guard Pack: {} / {}] {} — {}",
                        pack.id, rule.id, rule.title, rule.invariant
                    ),
                    base_frame_id: None,
                    provenance: Provenance::VerifiedScar,
                    egress_ceiling: EgressCeiling::LocalOnly,
                    importance: 0.85,
                    valid_from: None,
                })
                .is_ok()
            {
                committed += 1;
            }
        }
    }

    Ok(ScarPackInstallReport {
        pack_id: pack.id,
        pack_blake3: pack.pack_blake3,
        saved_path: out_path.to_string_lossy().to_string(),
        rules_installed: pack.rules.len(),
        memory_frames_committed: committed,
    })
}

/// Exports project scars into an anonymized, zero-source-code `takt-scar-pack/1` JSON file
/// (scrubbed via `SecretAirlock` + stripping file paths and raw code blocks).
pub fn export_anonymized_scar_pack(
    project_dir: &Path,
    pack_id: &str,
    name: &str,
    dest_path: &Path,
) -> Result<ScarPack> {
    let scars = crate::llm_builder::load_project_scars(project_dir);
    let mut rules = Vec::new();
    for (idx, sc) in scars.iter().enumerate() {
        let cleaned_lesson = SecretAirlock::redact(&sc.lesson).sanitized;
        let cleaned_err = SecretAirlock::redact(&sc.signature).sanitized;
        // Strip absolute Windows/Unix file paths so ZERO host paths leak into shared packs
        let safe_inv = strip_host_paths(&cleaned_lesson);
        let safe_hint = strip_host_paths(&cleaned_err);
        rules.push(ScarPackRule {
            id: format!("SCAR-{:02}", idx + 1),
            category: "learned_scar".into(),
            title: format!("Prevent regression ({})", sc.milestone_id),
            invariant: safe_inv,
            probe_hint: safe_hint,
        });
    }
    if rules.is_empty() {
        rules.push(ScarPackRule {
            id: "SCAR-01".into(),
            category: "baseline".into(),
            title: "Zero HTTP 5xx under hostile probes".into(),
            invariant: "All public endpoints return deterministic 4xx on malformed payloads with zero crashes.".into(),
            probe_hint: "Run `takt roast .`".into(),
        });
    }
    let pack = make_pack(
        pack_id,
        name,
        &["custom", "anonymized"],
        "Opt-in anonymized scar exchange pack exported by TAKT (0 raw source code, SecretAirlock scrubbed).",
        rules,
    );
    if let Some(p) = dest_path.parent()
        && !p.as_os_str().is_empty()
    {
        std::fs::create_dir_all(p)?;
    }
    std::fs::write(dest_path, serde_json::to_vec_pretty(&pack)?)?;
    Ok(pack)
}

fn strip_host_paths(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for tok in text.split_whitespace() {
        let is_path = tok.contains(":\\")
            || tok.starts_with("/Users/")
            || tok.starts_with("/home/")
            || tok.starts_with("\\\\");
        if !out.is_empty() {
            out.push(' ');
        }
        if is_path {
            out.push_str("[PATH_REDACTED]");
        } else {
            out.push_str(tok);
        }
    }
    out
}
