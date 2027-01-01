//! TAKT Studio v2.2 API handlers (Phase 2):
//! - Native Pure-Rust GluoMem `.mind` Memory Drawer (`/api/memory/*`)
//! - Hardware Advisor & Managed Apache-2.0 Kvark Cocoon Sidecar (`/api/cocoon/*`)
//! - Cryptographically Signed Proof Receipts & Tamper-Detection (`/api/proof/*`)
//! - Full Mutating Git Branch / Worktree / Commit / Confirmed Push / PR (`/api/git/*`)

use crate::studio::{
    doctor_hardware_report, git_branches_and_worktrees, git_checkout_branch, git_create_pr,
    git_create_worktree, git_push_branch, strip_unc_prefix,
};
use crate::{AdminState, find_project_record, parse_query_param, write_json};
use anyhow::Result;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use takt_build::{LiveLogEvent, sanitize_capability_id, seal_project_proof, verify_project_proof};
use takt_cocoon_mgr::{HardwareProfile, download_and_verify_cocoon, recommend_models};
use takt_core::TaktConfig;
use takt_memory::{
    EgressCeiling, FrameKind, FrameType, MemoryScope, NewFrame, Provenance, SovereignMemoryHub,
};
use tokio::net::TcpStream;

pub(crate) fn resolve_target_dir_and_id(
    state: &Arc<AdminState>,
    project_id: Option<&str>,
) -> (PathBuf, String, String) {
    if let Some(pid) = project_id.map(str::trim).filter(|s| !s.is_empty())
        && let Some((pdir, rec)) = find_project_record(state, pid)
    {
        return (pdir, rec.id, rec.name);
    }
    let ws = state.current_workspace();
    let name = ws
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("workspace")
        .to_string();
    (ws, format!("ws-{}", sanitize_capability_id(&name)), name)
}

// ---------------------------------------------------------------------------
// 1. Native Pure-Rust GluoMem `.mind` Memory APIs
// ---------------------------------------------------------------------------

pub(crate) async fn handle_get_memory_stats(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    query: &str,
) -> Result<()> {
    let pid_opt = parse_query_param(query, "project");
    let (dir, pid, pname) = resolve_target_dir_and_id(state, pid_opt.as_deref());
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let hub = SovereignMemoryHub::open(&dir)?;
        let proj = hub.project_store.stats()?;
        let pers = hub.personal_store.stats()?;
        Ok(json!({
            "project_id": pid,
            "project_name": pname,
            "project_mind": strip_unc_prefix(hub.project_store.path()),
            "personal_mind": strip_unc_prefix(hub.personal_store.path()),
            "project": proj,
            "personal": pers,
        }))
    })
    .await?;
    match res {
        Ok(v) => write_json(stream, 200, "OK", &v).await,
        Err(e) => {
            write_json(
                stream,
                500,
                "Internal Server Error",
                &json!({"error": e.to_string()}),
            )
            .await
        }
    }
}

pub(crate) async fn handle_get_memory_frames(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    query: &str,
) -> Result<()> {
    let pid_opt = parse_query_param(query, "project");
    let scope_q = parse_query_param(query, "scope");
    let search_q = parse_query_param(query, "q").unwrap_or_default();
    let trust_group = parse_query_param(query, "trust_group").filter(|s| !s.trim().is_empty());
    let (dir, pid, _) = resolve_target_dir_and_id(state, pid_opt.as_deref());
    let ws_id = strip_unc_prefix(&state.current_workspace());

    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let hub = SovereignMemoryHub::open(&dir)?;
        if !search_q.trim().is_empty() {
            let hits = hub.recall(
                &search_q,
                &pid,
                &ws_id,
                trust_group.as_deref(),
                EgressCeiling::LocalOnly,
                25,
            )?;
            let frames: Vec<Value> = hits
                .into_iter()
                .map(|h| {
                    json!({
                        "frame": h.frame,
                        "fusion_score": h.fusion_score,
                        "final_score": h.final_score,
                        "cosine_sim": h.cosine_sim,
                    })
                })
                .collect();
            return Ok(json!({ "mode": "search", "query": search_q, "items": frames }));
        }

        let mut frames = Vec::new();
        match scope_q.as_deref().unwrap_or("all") {
            "personal" => {
                frames.extend(hub.personal_store.list_frames(
                    Some(&MemoryScope::Personal),
                    false,
                    80,
                )?);
            }
            "private" => {
                frames.extend(hub.personal_store.list_frames(
                    Some(&MemoryScope::Private),
                    false,
                    80,
                )?);
            }
            "project" => {
                frames.extend(hub.project_store.list_frames(None, false, 80)?);
            }
            _ => {
                frames.extend(hub.project_store.list_frames(None, false, 50)?);
                frames.extend(hub.personal_store.list_frames(None, false, 50)?);
                frames.sort_by_key(|b| std::cmp::Reverse(b.updated_at));
                frames.truncate(80);
            }
        }
        let items: Vec<Value> = frames.into_iter().map(|f| json!({ "frame": f })).collect();
        Ok(json!({ "mode": "list", "items": items }))
    })
    .await?;

    match res {
        Ok(v) => write_json(stream, 200, "OK", &v).await,
        Err(e) => {
            write_json(
                stream,
                500,
                "Internal Server Error",
                &json!({"error": e.to_string()}),
            )
            .await
        }
    }
}

#[derive(Deserialize)]
struct CommitMemoryBody {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    scope: Option<String>, // "project" | "workspace" | "personal" | "private"
    #[serde(default)]
    trust_group: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    content: String,
    #[serde(default)]
    egress_ceiling: Option<String>, // "local_only" | "cloud_allowed"
    #[serde(default)]
    importance: Option<f64>,
}

pub(crate) async fn handle_post_memory_commit(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: CommitMemoryBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    if parsed.content.trim().is_empty() {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "content cannot be empty"}),
        )
        .await;
    }
    let (dir, pid, _) = resolve_target_dir_and_id(state, parsed.project_id.as_deref());
    let ws_id = strip_unc_prefix(&state.current_workspace());

    let scope = match parsed
        .scope
        .as_deref()
        .unwrap_or("project")
        .to_ascii_lowercase()
        .as_str()
    {
        "personal" => MemoryScope::Personal,
        "private" => MemoryScope::Private,
        "workspace" => MemoryScope::Workspace(ws_id),
        _ => MemoryScope::Project(pid),
    };
    let kind = FrameKind::parse(parsed.kind.as_deref().unwrap_or("fact"));
    let egress = EgressCeiling::parse(parsed.egress_ceiling.as_deref().unwrap_or("local_only"));
    let subject = parsed.subject.unwrap_or_default();
    let gop_key = if subject.trim().is_empty() {
        kind.as_str().to_string()
    } else {
        sanitize_capability_id(&subject)
    };

    let nf = NewFrame {
        scope,
        trust_group: parsed.trust_group.filter(|s| !s.trim().is_empty()),
        gop_key,
        frame_type: FrameType::IFrame,
        kind,
        subject,
        content: parsed.content,
        base_frame_id: None,
        provenance: Provenance::UserDirect,
        egress_ceiling: egress,
        importance: parsed.importance.unwrap_or(0.85),
        valid_from: None,
    };

    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let hub = SovereignMemoryHub::open(&dir)?;
        let saved = hub.commit(nf)?;
        Ok(json!({ "ok": true, "frame": saved }))
    })
    .await?;

    match res {
        Ok(v) => write_json(stream, 201, "Created", &v).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

#[derive(Deserialize)]
struct MemoryFrameActionBody {
    #[serde(default)]
    project_id: Option<String>,
    frame_id: String,
    #[serde(default)]
    content: Option<String>,
}

pub(crate) async fn handle_post_memory_action(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
    action: &str,
) -> Result<()> {
    let parsed: MemoryFrameActionBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let (dir, _, _) = resolve_target_dir_and_id(state, parsed.project_id.as_deref());
    let fid = parsed.frame_id.clone();
    let new_content = parsed.content.clone();
    let act = action.to_string();

    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let hub = SovereignMemoryHub::open(&dir)?;
        match act.as_str() {
            "forget" => {
                let n1 = hub.project_store.forget(&fid).unwrap_or(0);
                let n2 = hub.personal_store.forget(&fid).unwrap_or(0);
                Ok(json!({ "ok": (n1 + n2) > 0, "updated": n1 + n2 }))
            }
            "lock_private" => {
                let n1 = hub.project_store.lock_private(&fid).unwrap_or(0);
                let n2 = hub.personal_store.lock_private(&fid).unwrap_or(0);
                Ok(json!({ "ok": (n1 + n2) > 0, "updated": n1 + n2 }))
            }
            "correct" => {
                let txt = new_content
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| anyhow::anyhow!("corrected content cannot be empty"))?;
                let frame = hub
                    .project_store
                    .correct(&fid, txt, Provenance::UserDirect)
                    .or_else(|_| {
                        hub.personal_store
                            .correct(&fid, txt, Provenance::UserDirect)
                    })?;
                Ok(json!({ "ok": true, "frame": frame }))
            }
            other => anyhow::bail!("unknown memory action `{other}`"),
        }
    })
    .await?;

    match res {
        Ok(v) => write_json(stream, 200, "OK", &v).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

pub(crate) async fn handle_post_memory_sync_scars(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let val: Value = serde_json::from_str(body).unwrap_or_else(|_| json!({}));
    let pid_opt = val.get("project_id").and_then(|v| v.as_str());
    let tg = val
        .get("trust_group")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let (dir, pid, _) = resolve_target_dir_and_id(state, pid_opt);

    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let hub = SovereignMemoryHub::open(&dir)?;
        let scars = takt_scars::ScarStore::open(&dir)?;
        let n = hub.project_store.sync_from_scar_store(&scars, &pid, tg)?;
        Ok(json!({ "ok": true, "synced_scars": n }))
    })
    .await?;
    match res {
        Ok(v) => write_json(stream, 200, "OK", &v).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

// ---------------------------------------------------------------------------
// 2. Hardware Advisor & Managed Apache-2.0 Kvark Cocoon Sidecar APIs
// ---------------------------------------------------------------------------

pub(crate) async fn handle_get_cocoon_advisor(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
) -> Result<()> {
    let ws = state.current_workspace();
    let cocoon_status = state.cocoon.status();
    let advice = tokio::task::spawn_blocking(move || {
        let doc = doctor_hardware_report(&ws);
        let profile = HardwareProfile::from_doctor_json(&doc);
        recommend_models(&profile)
    })
    .await?;
    write_json(
        stream,
        200,
        "OK",
        &json!({
            "advice": advice,
            "sidecar": cocoon_status,
        }),
    )
    .await
}

pub(crate) async fn handle_post_cocoon_install(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let val: Value = serde_json::from_str(body).unwrap_or_else(|_| json!({}));
    let force = val.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
    let jobs = Arc::clone(&state.jobs);
    let events = Arc::clone(&state.events);
    let job_id = jobs.start(
        "cocoon_install",
        "kvark-cocoon",
        "Downloading & verifying pinned SHA-256 kvark-cocoon v0.9.0...",
    );
    let jid = job_id.clone();

    tokio::spawn(async move {
        match download_and_verify_cocoon(force).await {
            Ok(res) => {
                events.publish("cocoon_status", json!({ "installed": true, "result": res }));
                jobs.push(
                    &jid,
                    LiveLogEvent::new(
                        "done",
                        format!(
                            "Verified SHA-256 {} -> {}",
                            &res.sha256[..16],
                            res.binary_path
                        ),
                        None,
                    ),
                );
                jobs.finish(
                    &jid,
                    true,
                    format!("Installed kvark-cocoon v{}", res.version),
                );
            }
            Err(e) => {
                jobs.push(&jid, LiveLogEvent::new("error", e.to_string(), None));
                jobs.finish(&jid, false, e.to_string());
            }
        }
    });

    write_json(stream, 202, "Accepted", &json!({ "job_id": job_id })).await
}

#[derive(Deserialize)]
struct CocoonStartBody {
    model: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    max_seq: Option<usize>,
    #[serde(default = "default_true")]
    bind_gear1: bool,
}

fn default_true() -> bool {
    true
}

pub(crate) async fn handle_post_cocoon_start(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: CocoonStartBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let sup = Arc::clone(&state.cocoon);
    let ws = state.current_workspace();
    let ks = Arc::clone(&state.key_store);
    let model = parsed.model.clone();
    let port = parsed.port;
    let max_seq = parsed
        .max_seq
        .unwrap_or(takt_cocoon_mgr::DEFAULT_COCOON_MAX_SEQ);
    let bind_g1 = parsed.bind_gear1;
    let events = Arc::clone(&state.events);

    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let opts = takt_cocoon_mgr::CocoonStartOptions {
            requested_port: port,
            max_seq,
            ..Default::default()
        };
        let (endpoint, api_key, payload) = sup.start_model_with_options(&model, opts, |line| {
            events.publish("cocoon_progress", json!({ "line": line }));
        })?;
        if bind_g1 {
            // Load strictly from trusted `<TAKT_HOME>/takt.toml` — NEVER from an untrusted
            // workspace `.takt/takt.toml` so repo endpoints cannot poison home config.
            let _ = &ws;
            let mut cfg = TaktConfig::load_home_or_default().unwrap_or_default();
            cfg.gearbox.gear1_local.endpoint = endpoint;
            cfg.gearbox.gear1_local.model = payload["model"].as_str().unwrap_or(&model).to_string();
            cfg.gearbox.gear1_local.context_length = payload["context_length"]
                .as_u64()
                .map(|v| v as usize)
                .or(Some(max_seq));
            let _ = cfg.save_to_home();
            let _ = ks.set_key("gear1_local", &api_key);
        }
        Ok(payload)
    })
    .await?;

    match res {
        Ok(v) => {
            state.events.publish("cocoon_status", v.clone());
            write_json(stream, 200, "OK", &v).await
        }
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

pub(crate) async fn handle_post_cocoon_stop(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
) -> Result<()> {
    let v = state.cocoon.stop();
    state.events.publish("cocoon_status", state.cocoon.status());
    write_json(stream, 200, "OK", &v).await
}

// ---------------------------------------------------------------------------
// 3. Cryptographically Signed Proof Receipts & Standalone Verification APIs
// ---------------------------------------------------------------------------

pub(crate) async fn handle_post_proof_seal(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let val: Value = serde_json::from_str(body).unwrap_or_else(|_| json!({}));
    let pid_opt = val.get("project_id").and_then(|v| v.as_str());
    let (dir, _, _) = resolve_target_dir_and_id(state, pid_opt);
    let ks = Arc::clone(&state.key_store);
    let res = tokio::task::spawn_blocking(move || {
        let latest_roast = takt_build::StudioDb::open(&dir)
            .ok()
            .and_then(|db| db.list_roast_runs("", 1).ok())
            .and_then(|mut rows| rows.pop())
            .filter(|r| r.attacks_ran > 0);
        let (stats, bv) = if let Some(r) = latest_roast {
            let bv_str = r
                .report_json
                .get("browser_verdict")
                .and_then(|v| v.as_str())
                .unwrap_or("NOT_APPLICABLE")
                .to_string();
            (Some((r.attacks_ran, r.escapes_found)), bv_str)
        } else {
            (None, "NOT_APPLICABLE".to_string())
        };
        takt_build::seal_project_proof_with_store(&dir, &bv, stats, ks.as_ref())
    })
    .await?;

    match res {
        Ok(receipt) => {
            write_json(
                stream,
                200,
                "OK",
                &json!({ "ok": true, "receipt": receipt }),
            )
            .await
        }
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

pub(crate) async fn handle_get_proof_verify(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    query: &str,
) -> Result<()> {
    let pid_opt = parse_query_param(query, "project");
    let (dir, _, _) = resolve_target_dir_and_id(state, pid_opt.as_deref());
    let ks = Arc::clone(&state.key_store);
    let res = tokio::task::spawn_blocking(move || {
        takt_build::verify_project_proof_with_store(&dir, ks.as_ref())
    })
    .await?;
    match res {
        Ok(ver) => write_json(stream, 200, "OK", &json!(ver)).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

// ---------------------------------------------------------------------------
// 4. Full Mutating Git Branch / Worktree / Confirmed Push / Verified PR APIs
// ---------------------------------------------------------------------------

pub(crate) async fn handle_get_git_branches(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    query: &str,
) -> Result<()> {
    let pid_opt = parse_query_param(query, "project");
    let (dir, _, _) = resolve_target_dir_and_id(state, pid_opt.as_deref());
    let res = tokio::task::spawn_blocking(move || git_branches_and_worktrees(&dir)).await?;
    match res {
        Ok(v) => write_json(stream, 200, "OK", &v).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

#[derive(Deserialize)]
struct GitCheckoutBody {
    #[serde(default)]
    project_id: Option<String>,
    branch: String,
    #[serde(default)]
    create: bool,
}

pub(crate) async fn handle_post_git_checkout(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: GitCheckoutBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let (dir, _, _) = resolve_target_dir_and_id(state, parsed.project_id.as_deref());
    let res = tokio::task::spawn_blocking(move || {
        git_checkout_branch(&dir, &parsed.branch, parsed.create)
    })
    .await?;
    match res {
        Ok(v) => write_json(stream, 200, "OK", &v).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

#[derive(Deserialize)]
struct GitWorktreeBody {
    #[serde(default)]
    project_id: Option<String>,
    branch: String,
    #[serde(default)]
    path: Option<String>,
}

pub(crate) async fn handle_post_git_worktree(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: GitWorktreeBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let (dir, _, _) = resolve_target_dir_and_id(state, parsed.project_id.as_deref());
    let res = tokio::task::spawn_blocking(move || {
        git_create_worktree(&dir, &parsed.branch, parsed.path.as_deref())
    })
    .await?;
    match res {
        Ok(v) => write_json(stream, 201, "Created", &v).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

#[derive(Deserialize)]
struct GitPushBody {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default = "default_origin")]
    remote: String,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    confirmed: bool,
}

fn default_origin() -> String {
    "origin".into()
}

pub(crate) async fn handle_post_git_push(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: GitPushBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let (dir, _, _) = resolve_target_dir_and_id(state, parsed.project_id.as_deref());
    let res = tokio::task::spawn_blocking(move || {
        git_push_branch(
            &dir,
            &parsed.remote,
            parsed.branch.as_deref(),
            parsed.confirmed,
        )
    })
    .await?;
    match res {
        Ok(v) => write_json(stream, 200, "OK", &v).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

#[derive(Deserialize)]
struct GitPrBody {
    #[serde(default)]
    project_id: Option<String>,
    title: String,
    #[serde(default = "default_main")]
    base: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    confirmed: bool,
}

fn default_main() -> String {
    "main".into()
}

pub(crate) async fn handle_post_git_pr(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: GitPrBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let (dir, _, _) = resolve_target_dir_and_id(state, parsed.project_id.as_deref());
    let res = tokio::task::spawn_blocking(move || {
        git_create_pr(
            &dir,
            &parsed.title,
            &parsed.base,
            &parsed.body,
            parsed.confirmed,
        )
    })
    .await?;
    match res {
        Ok(v) => write_json(stream, 201, "Created", &v).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

// ---------------------------------------------------------------------------
// 5. Incremental Enterprise 100k-LOC AST + SQL Graph Stats (`/api/graph/stats`)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_get_graph_stats(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    query: &str,
) -> Result<()> {
    let pid_opt = parse_query_param(query, "project");
    let (dir, pid, pname) = resolve_target_dir_and_id(state, pid_opt.as_deref());
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let pol = takt_core::PolicyConfig::load_or_default(&dir).unwrap_or_default();
        let sync = takt_graph::sync_incremental_graph(&dir, &pol)?;
        let sql_files = sync
            .graph
            .files
            .values()
            .filter(|f| f.language == "sql")
            .count();
        let reverse_edges: usize = sync.graph.reverse_deps.values().map(Vec::len).sum();
        Ok(json!({
            "project_id": pid,
            "project_name": pname,
            "stats": sync.stats,
            "sql_files": sql_files,
            "reverse_dep_edges": reverse_edges,
        }))
    })
    .await?;
    match res {
        Ok(v) => write_json(stream, 200, "OK", &v).await,
        Err(e) => {
            write_json(
                stream,
                500,
                "Internal Server Error",
                &json!({"error": e.to_string()}),
            )
            .await
        }
    }
}

// Keep unused imports clean if needed
#[allow(dead_code)]
fn _seal_and_verify_linked() {
    let _ = seal_project_proof;
    let _ = verify_project_proof;
}
