//! TAKT Phase 4 (`v2.4.0`) Admin API Handlers:
//! 1. Integral CPU-Pinned System-1 (`takt-decide` / Laya-Jev):
//!    `GET /api/decide/status`, `POST /api/decide/route`, `GET /api/decide/eval`
//! 2. Authoritative Transactional `/goal` Ledger & Morning Progress Replay (`takt-goal`):
//!    `GET /api/goals`, `POST /api/goals`, `GET /api/goals/{id}`,
//!    `POST /api/goals/{id}/resume`, `POST /api/goals/{id}/cancel`

use crate::{AdminState, parse_query_param, v22_api::resolve_target_dir_and_id, write_json};
use anyhow::Result;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use takt_core::{Gear, TaktConfig};
use takt_decide::{
    DecideConfig, DecideEngine, RouteRequest, probe_laya_status, run_locked_offline_eval,
};
use takt_goal::{GoalBudget, GoalLedger, GoalPhaseSpec};
use tokio::net::TcpStream;

// ---------------------------------------------------------------------------
// 1. Integral CPU-Pinned System-1 (`takt-decide`)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_get_decide_status(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
) -> Result<()> {
    let cfg = TaktConfig::load_or_default(&state.current_workspace()).unwrap_or_default();
    let dcfg = DecideConfig::default();
    let home = takt_memory::takt_home_dir();
    let laya = probe_laya_status(&home, &dcfg.laya_endpoint).await;
    let eval = tokio::task::spawn_blocking(run_locked_offline_eval).await?;
    let effective_egress = if cfg.general.is_llm_local_only() {
        takt_core::LlmEgressPolicy::LocalOnly
    } else {
        takt_core::LlmEgressPolicy::CloudAllowed
    };
    write_json(
        stream,
        200,
        "OK",
        &json!({
            "mode": dcfg.mode,
            "llm_egress": effective_egress,
            "laya": laya,
            "offline_eval": eval,
            "law1_never_skips_guards": true,
        }),
    )
    .await
}

pub(crate) async fn handle_get_decide_eval(stream: &mut TcpStream) -> Result<()> {
    let eval = tokio::task::spawn_blocking(run_locked_offline_eval).await?;
    write_json(stream, 200, "OK", &json!(eval)).await
}

#[derive(Deserialize)]
struct DecideRouteBody {
    prompt: String,
    #[serde(default)]
    context_tokens: usize,
    #[serde(default)]
    has_images: bool,
    #[serde(default)]
    profile: Option<String>,
}

pub(crate) async fn handle_post_decide_route(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: DecideRouteBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let cfg = TaktConfig::load_or_default(&state.current_workspace()).unwrap_or_default();
    let effective_egress = if cfg.general.is_llm_local_only() {
        takt_core::LlmEgressPolicy::LocalOnly
    } else {
        takt_core::LlmEgressPolicy::CloudAllowed
    };
    let eng = DecideEngine::new(DecideConfig::default(), effective_egress);
    let decision = eng
        .route_turn(&RouteRequest {
            prompt: parsed.prompt,
            current_gear: Some(Gear::G1Local),
            context_tokens: parsed.context_tokens,
            profile: parsed.profile,
            has_images: parsed.has_images,
            ..Default::default()
        })
        .await;
    write_json(stream, 200, "OK", &json!(decision)).await
}

// ---------------------------------------------------------------------------
// 2. Transactional `/goal` Engine & Morning Progress Replay (`takt-goal`)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_get_goals(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    query: &str,
) -> Result<()> {
    let pid_opt = parse_query_param(query, "project");
    let (dir, pid, pname) = resolve_target_dir_and_id(state, pid_opt.as_deref());
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let ledger = GoalLedger::open(&dir)?;
        let goals = ledger.list_goals()?;
        Ok(json!({
            "project_id": pid,
            "project_name": pname,
            "goals": goals,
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

#[derive(Deserialize)]
struct CreateGoalBody {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    title: Option<String>,
    objective: String,
    #[serde(default)]
    phases: Vec<GoalPhaseSpec>,
    #[serde(default)]
    max_hours: Option<u64>,
    #[serde(default)]
    max_cost_usd: Option<f64>,
    #[serde(default)]
    max_tokens: Option<u64>,
    #[serde(default = "default_goal_auto_run")]
    auto_run: bool,
    #[serde(default)]
    oracle: Option<String>,
}

fn default_goal_auto_run() -> bool {
    true
}

pub(crate) async fn handle_post_create_goal(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: CreateGoalBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let objective = parsed.objective.trim().to_string();
    if objective.is_empty() {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "objective cannot be empty"}),
        )
        .await;
    }
    let title = parsed
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| objective.chars().take(64).collect());

    let phases = if parsed.phases.is_empty() {
        vec![
            GoalPhaseSpec {
                phase_id: "P1".into(),
                title: "Architecture & Contracts".into(),
                objective: format!("Decompose and lock baseline guards for: {objective}"),
                depends_on: vec![],
            },
            GoalPhaseSpec {
                phase_id: "P2".into(),
                title: "Core Implementation & Hardening".into(),
                objective: format!(
                    "Implement core modules and pass mandatory sweep for: {objective}"
                ),
                depends_on: vec!["P1".into()],
            },
            GoalPhaseSpec {
                phase_id: "P3".into(),
                title: "Final Verification & Seal".into(),
                objective: format!(
                    "Run full regression sweep & seal signed TAKT_PROOF.json for: {objective}"
                ),
                depends_on: vec!["P2".into()],
            },
        ]
    } else {
        parsed.phases
    };

    let mut budget = GoalBudget::default();
    if let Some(h) = parsed.max_hours {
        budget.max_wall_clock_secs = h.clamp(1, 168) * 3600;
    }
    if let Some(c) = parsed.max_cost_usd {
        budget.max_cost_usd = c.max(0.0);
    }
    if let Some(t) = parsed.max_tokens {
        budget.max_tokens = t.max(1000);
    }

    let (dir, _, _) = resolve_target_dir_and_id(state, parsed.project_id.as_deref());
    let dir_bg = dir.clone();
    let auto_run = parsed.auto_run;
    let oracle_bg = parsed.oracle.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let ledger = GoalLedger::open(&dir)?;
        let goal = ledger.create_goal(title, objective, phases, budget)?;
        let replay = ledger.morning_replay(&goal.id)?;
        Ok(json!({ "goal": goal, "replay": replay, "worker_spawned": auto_run }))
    })
    .await?;
    match res {
        Ok(v) => {
            if auto_run && let Some(gid) = v["goal"]["id"].as_str().map(str::to_string) {
                let events = Arc::clone(&state.events);
                tokio::spawn(async move {
                    let cfg = TaktConfig::load_or_default(&dir_bg).unwrap_or_default();
                    let egress = if cfg.general.is_llm_local_only() {
                        takt_core::LlmEgressPolicy::LocalOnly
                    } else {
                        takt_core::LlmEgressPolicy::CloudAllowed
                    };
                    let exec = takt_build::LlmGoalPhaseExecutor::new(cfg).with_oracle(oracle_bg);
                    let opts = takt_build::GoalDriveOptions {
                        llm_egress: egress,
                        ..Default::default()
                    };
                    match takt_build::drive_goal_autonomous(&dir_bg, &gid, &exec, &opts).await {
                        Ok(rep) => {
                            events.publish(
                                "goal_update",
                                json!({ "goal": rep.goal, "replay": rep.replay }),
                            );
                        }
                        Err(e) => {
                            events.publish(
                                "goal_error",
                                json!({ "goal_id": gid, "error": e.to_string() }),
                            );
                        }
                    }
                });
            }
            write_json(stream, 201, "Created", &v).await
        }
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

pub(crate) async fn handle_get_goal_detail(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    goal_id: &str,
    query: &str,
) -> Result<()> {
    let pid_opt = parse_query_param(query, "project");
    let (dir, _, _) = resolve_target_dir_and_id(state, pid_opt.as_deref());
    let gid = goal_id.to_string();
    let res = tokio::task::spawn_blocking(move || -> Result<Option<Value>> {
        let ledger = GoalLedger::open(&dir)?;
        let Some(goal) = ledger.get_goal(&gid)? else {
            return Ok(None);
        };
        let replay = ledger.morning_replay(&gid)?;
        Ok(Some(json!({ "goal": goal, "replay": replay })))
    })
    .await?;
    match res {
        Ok(Some(v)) => write_json(stream, 200, "OK", &v).await,
        Ok(None) => {
            write_json(
                stream,
                404,
                "Not Found",
                &json!({"error": "goal not found"}),
            )
            .await
        }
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

#[derive(Deserialize, Default)]
struct GoalActionBody {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

pub(crate) async fn handle_post_goal_resume(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    goal_id: &str,
    body: &str,
) -> Result<()> {
    let parsed: GoalActionBody = serde_json::from_str(body).unwrap_or_default();
    let (dir, _, _) = resolve_target_dir_and_id(state, parsed.project_id.as_deref());
    let dir_bg = dir.clone();
    let gid = goal_id.to_string();
    let gid_bg = gid.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let ledger = GoalLedger::open(&dir)?;
        let recovery = ledger.recover_after_crash(&gid, std::process::id())?;
        let goal = ledger.get_goal(&gid)?;
        let replay = ledger.morning_replay(&gid)?;
        Ok(json!({ "recovery": recovery, "goal": goal, "replay": replay }))
    })
    .await?;
    match res {
        Ok(v) => {
            let is_terminal = matches!(
                v["goal"]["status"].as_str(),
                Some("completed" | "cancelled" | "failed")
            );
            if !is_terminal {
                let events = Arc::clone(&state.events);
                tokio::spawn(async move {
                    let cfg = TaktConfig::load_or_default(&dir_bg).unwrap_or_default();
                    let egress = if cfg.general.is_llm_local_only() {
                        takt_core::LlmEgressPolicy::LocalOnly
                    } else {
                        takt_core::LlmEgressPolicy::CloudAllowed
                    };
                    let exec = takt_build::LlmGoalPhaseExecutor::new(cfg);
                    let opts = takt_build::GoalDriveOptions {
                        llm_egress: egress,
                        auto_recover: false,
                        ..Default::default()
                    };
                    if let Ok(rep) =
                        takt_build::drive_goal_autonomous(&dir_bg, &gid_bg, &exec, &opts).await
                    {
                        events.publish(
                            "goal_update",
                            json!({ "goal": rep.goal, "replay": rep.replay }),
                        );
                    }
                });
            }
            write_json(stream, 200, "OK", &v).await
        }
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

pub(crate) async fn handle_post_goal_cancel(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    goal_id: &str,
    body: &str,
) -> Result<()> {
    let parsed: GoalActionBody = serde_json::from_str(body).unwrap_or_default();
    let (dir, _, _) = resolve_target_dir_and_id(state, parsed.project_id.as_deref());
    let gid = goal_id.to_string();
    let reason = parsed
        .reason
        .unwrap_or_else(|| "cancelled from TAKT Studio".into());
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let ledger = GoalLedger::open(&dir)?;
        let goal = ledger.cancel_goal(&gid, reason)?;
        let replay = ledger.morning_replay(&gid)?;
        Ok(json!({ "goal": goal, "replay": replay }))
    })
    .await?;
    match res {
        Ok(v) => write_json(stream, 200, "OK", &v).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

// ---------------------------------------------------------------------------
// 3. Feature-Gated External Desktop Computer Use (`takt-cua`, `--features cua`)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_get_cua_status(stream: &mut TcpStream) -> Result<()> {
    #[cfg(feature = "cua")]
    {
        let preflight = tokio::task::spawn_blocking(takt_cua::probe_os_capabilities).await?;
        write_json(
            stream,
            200,
            "OK",
            &json!({
                "enabled": true,
                "plugin": "takt-cua",
                "preflight": preflight,
                "fail_closed_approval": true,
                "max_candidates": takt_cua::MAX_TOTAL_CANDIDATES,
                "watchdog_ms": takt_cua::A11Y_WATCHDOG_MS,
            }),
        )
        .await
    }
    #[cfg(not(feature = "cua"))]
    {
        write_json(
            stream,
            200,
            "OK",
            &json!({
                "enabled": false,
                "plugin": "takt-cua",
                "note": "Optional pure-Rust Desktop CUA plugin is feature-gated (--features cua) to keep base takt < 16 MiB and gated on Authenticode / Apple Developer ID signing.",
                "fail_closed_approval": true,
            }),
        )
        .await
    }
}

// ---------------------------------------------------------------------------
// 4. Phase 6 (`v3.0.0`): Zero-Key Demo, Escape Board, Scar Packs & Portable .mind
// ---------------------------------------------------------------------------

pub(crate) async fn handle_post_run_demo(stream: &mut TcpStream) -> Result<()> {
    let res = tokio::task::spawn_blocking(takt_build::run_zero_key_interactive_demo).await?;
    match res {
        Ok(rep) => write_json(stream, 200, "OK", &json!(rep)).await,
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

pub(crate) async fn handle_get_escape_board(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
) -> Result<()> {
    let dir = state.current_workspace();
    let board = tokio::task::spawn_blocking(move || takt_build::build_escape_board(&dir)).await?;
    write_json(stream, 200, "OK", &json!(board)).await
}

pub(crate) async fn handle_get_packs(stream: &mut TcpStream) -> Result<()> {
    let packs = takt_build::list_builtin_scar_packs();
    write_json(stream, 200, "OK", &json!({ "packs": packs })).await
}

#[derive(Deserialize)]
struct InstallPackBody {
    #[serde(default)]
    project_id: Option<String>,
    pack_id: String,
    #[serde(default)]
    trust_group: Option<String>,
}

pub(crate) async fn handle_post_install_pack(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: InstallPackBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let (dir, _, _) = resolve_target_dir_and_id(state, parsed.project_id.as_deref());
    let res = tokio::task::spawn_blocking(move || {
        takt_build::install_scar_pack(&dir, &parsed.pack_id, parsed.trust_group.as_deref())
    })
    .await?;
    match res {
        Ok(rep) => write_json(stream, 200, "OK", &json!(rep)).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

#[derive(Deserialize)]
struct MindExportBody {
    #[serde(default)]
    project_id: Option<String>,
    passphrase: String,
    #[serde(default)]
    include_private: bool,
    #[serde(default)]
    trust_group: Option<String>,
    #[serde(default)]
    filename: Option<String>,
}

pub(crate) async fn handle_post_memory_export(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: MindExportBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let (dir, _, _) = resolve_target_dir_and_id(state, parsed.project_id.as_deref());
    let fname = parsed
        .filename
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains("..") && !s.contains('/') && !s.contains('\\'))
        .unwrap_or("memory-export.mind.enc")
        .to_string();
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let hub = takt_memory::SovereignMemoryHub::open(&dir)?;
        let out_path = dir.join(".takt").join("exports").join(fname);
        let rep = takt_memory::export_encrypted_mind_archive(
            &hub,
            &out_path,
            &parsed.passphrase,
            &takt_memory::PortableExportOptions {
                include_private: parsed.include_private,
                trust_group: parsed.trust_group,
                limit_per_store: 0,
            },
        )?;
        Ok(json!(rep))
    })
    .await?;
    match res {
        Ok(v) => write_json(stream, 200, "OK", &v).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

#[derive(Deserialize)]
struct MindImportBody {
    #[serde(default)]
    project_id: Option<String>,
    archive_path: String,
    passphrase: String,
    #[serde(default)]
    allow_private: bool,
}

pub(crate) async fn handle_post_memory_import(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: MindImportBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let (dir, _, _) = resolve_target_dir_and_id(state, parsed.project_id.as_deref());
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let hub = takt_memory::SovereignMemoryHub::open(&dir)?;
        let rep = takt_memory::import_encrypted_mind_archive(
            &hub,
            std::path::Path::new(&parsed.archive_path),
            &parsed.passphrase,
            parsed.allow_private,
        )?;
        Ok(json!(rep))
    })
    .await?;
    match res {
        Ok(v) => write_json(stream, 200, "OK", &v).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}
