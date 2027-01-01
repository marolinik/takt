//! Transactional Multi-Day Autonomous `/goal` Phase Runner (`takt-build/src/goal_runner.rs`).
//!
//! Connects:
//! - Authoritative `takt_goal::GoalLedger` (`.takt/goals.db` SQLite WAL + BLAKE3 journal chain),
//! - `takt_graph::sync_incremental_graph` + `build_repo_symbol_capsule`,
//! - Safe content-addressed blob checkpoints (`checkpoint.rs`, zero NTFS hard links),
//! - Sound coarse-grain Merkle parallel guard engine with **Law 1 Mandatory Full Sweep**
//!   (`mandatory_full_sweep = true`) before accepting/sealing any phase,
//! - `takt_decide::DecideEngine` (advisory routing & thrash watchdog — NEVER skips guards!),
//! - `takt_memory::SovereignMemoryHub` (authoritative resume context + screened memory recall).

use crate::checkpoint::{capture_blob_checkpoint, restore_blob_checkpoint};
use crate::guard_engine::{GuardRunOptions, run_locked_guards_smart};
use crate::project::{MilestoneRecord, MilestoneStatus, load_project};
use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use takt_core::{Gear, LlmEgressPolicy, PolicyConfig};
use takt_decide::{
    DecideConfig, DecideEngine, GoalWatchdogInput, PassageCandidate, RouteRequest, WatchdogAction,
};
use takt_goal::{
    BudgetVerdict, GoalLedger, GoalPhaseRecord, GoalRecord, GoalStatus, MorningReplayReport,
    compute_outage_park,
};
use takt_graph::{build_repo_symbol_capsule, sync_incremental_graph};
use takt_memory::{
    EgressCeiling, FrameKind, FrameType, MemoryScope, NewFrame, Provenance, SovereignMemoryHub,
};

#[derive(Debug, Clone)]
pub struct PhaseExecContext {
    pub goal: GoalRecord,
    pub phase: GoalPhaseRecord,
    pub recommended_gear: Gear,
    pub authoritative_resume_context: String,
    pub repo_capsule: String,
    pub memory_context: String,
}

#[derive(Debug, Clone)]
pub enum PhaseExecOutcome {
    /// Phase work succeeded and produced/updated code & a BLAKE3 guard hash ready for full sweep.
    ReadyToVerify {
        guard_hash: String,
        prompt_tokens: u64,
        completion_tokens: u64,
        cost_usd: f64,
        elapsed_secs: u64,
    },
    /// Provider returned transient HTTP 429/502/503/504 outage (with optional `Retry-After`).
    ProviderOutage {
        http_status: Option<u16>,
        retry_after: Option<String>,
        elapsed_secs: u64,
    },
    /// Phase attempt failed deterministically (syntax/test/logic failure).
    AttemptFailed {
        error: String,
        failure_sig: String,
        prompt_tokens: u64,
        completion_tokens: u64,
        cost_usd: f64,
        elapsed_secs: u64,
    },
}

/// Pluggable executor for a single `/goal` phase step (production LLM builder or deterministic test harness).
pub trait GoalPhaseExecutor: Send + Sync {
    fn execute<'a>(
        &'a self,
        project_dir: &'a Path,
        ctx: &'a PhaseExecContext,
    ) -> Pin<Box<dyn Future<Output = Result<PhaseExecOutcome>> + Send + 'a>>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoalDriveOptions {
    pub llm_egress: LlmEgressPolicy,
    /// Maximum phase steps to execute in one `drive_goal` invocation (safety bound).
    pub max_steps: usize,
    /// If true, run `recover_after_crash` automatically before claiming phases.
    pub auto_recover: bool,
    /// If true, honor `ProviderOutage` by parking and returning immediately so caller/cron resumes later.
    pub park_and_return_on_outage: bool,
}

impl Default for GoalDriveOptions {
    fn default() -> Self {
        Self {
            llm_egress: LlmEgressPolicy::LocalOnly,
            max_steps: 64,
            auto_recover: true,
            park_and_return_on_outage: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoalDriveReport {
    pub goal: GoalRecord,
    pub replay: MorningReplayReport,
    pub steps_executed: usize,
    pub mandatory_full_sweeps_run: usize,
    pub watchdog_actions: Vec<String>,
}

/// Drives a transactional `/goal` from its authoritative SQLite WAL `GoalLedger` until
/// completion, budget circuit-breaker pause, outage park, human pause, or `max_steps`.
pub async fn drive_goal_autonomous<E: GoalPhaseExecutor>(
    project_dir: &Path,
    goal_id: &str,
    executor: &E,
    opts: &GoalDriveOptions,
) -> Result<GoalDriveReport> {
    let ledger = GoalLedger::open(project_dir)?;
    let pid = std::process::id();

    if opts.auto_recover {
        let g0 = ledger
            .get_goal(goal_id)?
            .ok_or_else(|| anyhow!("goal `{goal_id}` not found"))?;
        if matches!(
            g0.status,
            GoalStatus::Running | GoalStatus::ParkedOutage | GoalStatus::PausedHuman
        ) {
            let _ = ledger.recover_after_crash(goal_id, pid)?;
        }
    }

    let decide = DecideEngine::new(DecideConfig::default(), opts.llm_egress);
    let policy = PolicyConfig::load_or_default(project_dir).unwrap_or_default();
    let mut steps_executed = 0usize;
    let mut mandatory_full_sweeps_run = 0usize;
    let mut watchdog_actions = Vec::new();
    let mut consecutive_outages = 0u32;
    let mut last_failure_sig: Option<String> = None;
    let mut repeated_failures = 0usize;

    while steps_executed < opts.max_steps {
        let Some(phase) = ledger.claim_next_runnable_phase(goal_id, pid)? else {
            break;
        };
        steps_executed += 1;
        let goal = ledger
            .get_goal(goal_id)?
            .ok_or_else(|| anyhow!("goal `{goal_id}` vanished"))?;

        // 1. Capture safe `.gitignore`-aware content-addressed blob checkpoint BEFORE edits!
        let ckpt = capture_blob_checkpoint(
            project_dir,
            &format!("goal-{}-{}-a{}", goal.id, phase.phase_id, phase.attempts),
        )?;

        // 2. Build fresh authoritative context strictly from GoalLedger + incremental AST graph
        //    + injection-screened Sovereign Memory (Law 2: NEVER from degraded chat compaction!)
        let authoritative_resume_context = takt_goal::build_authoritative_resume_context(&goal);
        let sync = sync_incremental_graph(project_dir, &policy)?;
        let (repo_capsule, _) = build_repo_symbol_capsule(
            &sync.graph,
            project_dir,
            &format!("{} {}", phase.title, phase.objective),
            &sync.stats.changed_files,
            24_000,
        );

        let route = decide
            .route_turn(&RouteRequest {
                prompt: format!("{}: {}", phase.title, phase.objective),
                current_gear: Some(Gear::G1Local),
                ..Default::default()
            })
            .await;

        let mut memory_context = String::new();
        if let Ok(hub) = SovereignMemoryHub::open(project_dir) {
            let egress_ceiling = if route.recommended_gear == Gear::G1Local {
                EgressCeiling::LocalOnly
            } else {
                EgressCeiling::CloudAllowed
            };
            if let Ok(hits) =
                hub.recall(&phase.objective, &goal.id, "goal", None, egress_ceiling, 6)
                && !hits.is_empty()
            {
                let cands: Vec<PassageCandidate> = hits
                    .iter()
                    .map(|h| PassageCandidate {
                        id: h.frame.id.clone(),
                        text: h.frame.content.clone(),
                        source_untrusted: h.frame.provenance == Provenance::ExternalUntrusted,
                        private_scope: h.frame.scope == MemoryScope::Private,
                    })
                    .collect();
                let screened = decide.screen_passages(&phase.objective, &cands, 5).await;
                let kept: Vec<_> = hits
                    .into_iter()
                    .filter(|h| screened.selected_ids.contains(&h.frame.id))
                    .collect();
                if !kept.is_empty() {
                    memory_context = SovereignMemoryHub::format_recall_prompt(&kept);
                }
            }
        }

        let ctx = PhaseExecContext {
            goal: goal.clone(),
            phase: phase.clone(),
            recommended_gear: route.recommended_gear,
            authoritative_resume_context,
            repo_capsule,
            memory_context,
        };

        // 3. Execute phase step via pluggable executor
        match executor.execute(project_dir, &ctx).await? {
            PhaseExecOutcome::ProviderOutage {
                http_status,
                retry_after,
                elapsed_secs,
            } => {
                consecutive_outages = consecutive_outages.saturating_add(1);
                let _ = restore_blob_checkpoint(project_dir, &ckpt);
                let _ = ledger.record_spend(goal_id, 0, 0, 0.0, elapsed_secs)?;
                let park = compute_outage_park(
                    consecutive_outages,
                    http_status,
                    retry_after.as_deref(),
                    route.recommended_gear,
                    opts.llm_egress,
                );
                let _ = ledger.park_for_outage(goal_id, Some(&phase.phase_id), park)?;
                if opts.park_and_return_on_outage {
                    break;
                }
            }
            PhaseExecOutcome::AttemptFailed {
                error,
                failure_sig,
                prompt_tokens,
                completion_tokens,
                cost_usd,
                elapsed_secs,
            } => {
                consecutive_outages = 0;
                let _ = restore_blob_checkpoint(project_dir, &ckpt);
                if last_failure_sig.as_deref() == Some(failure_sig.as_str()) {
                    repeated_failures += 1;
                } else {
                    last_failure_sig = Some(failure_sig.clone());
                    repeated_failures = 1;
                }
                let budget_v = ledger.record_spend(
                    goal_id,
                    prompt_tokens,
                    completion_tokens,
                    cost_usd,
                    elapsed_secs,
                )?;
                let _ = ledger.record_phase_attempt_failure(
                    goal_id,
                    &phase.phase_id,
                    &error,
                    &failure_sig,
                )?;
                if matches!(budget_v, BudgetVerdict::Exceeded { .. }) {
                    break;
                }

                // Consult System-1 progress watchdog (Law 1: NEVER skips guards!)
                let updated = ledger.get_goal(goal_id)?.unwrap();
                let spend_ratio = if updated.budget.max_tokens > 0 {
                    updated.spend.total_tokens() as f32 / updated.budget.max_tokens as f32
                } else {
                    0.0
                };
                let wall_ratio = if updated.budget.max_wall_clock_secs > 0 {
                    updated.spend.elapsed_secs as f32 / updated.budget.max_wall_clock_secs as f32
                } else {
                    0.0
                };
                let wd = decide.watchdog_goal_progress(&GoalWatchdogInput {
                    phase_id: phase.phase_id.clone(),
                    attempt: phase.attempts as usize,
                    max_attempts: updated.budget.max_attempts_per_phase as usize,
                    repeated_failure_count: repeated_failures,
                    failure_signature: Some(failure_sig),
                    spend_ratio,
                    wall_clock_ratio: wall_ratio,
                    consecutive_outages: consecutive_outages as usize,
                });
                debug_assert!(!wd.may_skip_guards);
                watchdog_actions.push(format!(
                    "{}: {:?} ({})",
                    phase.phase_id, wd.action, wd.reason
                ));
                if wd.action == WatchdogAction::PauseForHuman {
                    let _ = ledger.pause_for_human(goal_id, Some(&phase.phase_id), &wd.reason)?;
                    break;
                }
            }
            PhaseExecOutcome::ReadyToVerify {
                guard_hash,
                prompt_tokens,
                completion_tokens,
                cost_usd,
                elapsed_secs,
            } => {
                consecutive_outages = 0;
                // Record spend FIRST so budget circuit breaker is always respected
                let budget_v = ledger.record_spend(
                    goal_id,
                    prompt_tokens,
                    completion_tokens,
                    cost_usd,
                    elapsed_secs,
                )?;

                // LAW 1 MANDATORY FULL SWEEP: bypass ALL Merkle cache hits before sealing Accepted!
                let mut sweep_ok = true;
                let mut sweep_err = String::new();
                if let Ok(proj) = load_project(project_dir) {
                    let locked: Vec<MilestoneRecord> = proj
                        .milestones
                        .into_iter()
                        .filter(|m| m.status == MilestoneStatus::Accepted)
                        .collect();
                    if !locked.is_empty() {
                        let rep = run_locked_guards_smart(
                            project_dir,
                            &locked,
                            None,
                            &GuardRunOptions {
                                allow_merkle_cache: true,
                                mandatory_full_sweep: true, // Law 1 hard bypass!
                                max_workers: 4,
                                fail_fast: false,
                                cancel: None,
                            },
                        )?;
                        mandatory_full_sweeps_run += 1;
                        if rep.results.iter().any(|r| !r.ok) {
                            sweep_ok = false;
                            let bad: Vec<String> = rep
                                .results
                                .iter()
                                .filter(|r| !r.ok)
                                .map(|r| format!("{}: {}", r.milestone_id, r.summary))
                                .collect();
                            sweep_err = format!(
                                "mandatory full sweep rejected phase `{}` due to regression: {}",
                                phase.phase_id,
                                bad.join("; ")
                            );
                        }
                    }
                }

                if !sweep_ok {
                    // Roll back unsafe edit via safe blob checkpoint (0 NTFS hard links)!
                    let _ = restore_blob_checkpoint(project_dir, &ckpt);
                    let _ = ledger.record_phase_attempt_failure(
                        goal_id,
                        &phase.phase_id,
                        &sweep_err,
                        "mandatory_full_sweep_regression",
                    )?;
                    if matches!(budget_v, BudgetVerdict::Exceeded { .. }) {
                        break;
                    }
                    continue;
                }

                // Seal accepted phase atomically in GoalLedger + record I-frame in Sovereign Memory
                let _ = ledger.accept_phase(goal_id, &phase.phase_id, &guard_hash, &ckpt.id)?;
                last_failure_sig = None;
                repeated_failures = 0;

                if let Ok(hub) = SovereignMemoryHub::open(project_dir) {
                    let _ = hub.commit(NewFrame {
                        scope: MemoryScope::Project(goal.id.clone()),
                        trust_group: None,
                        gop_key: format!("goal-{}", goal.id),
                        frame_type: FrameType::IFrame,
                        kind: FrameKind::Decision,
                        subject: phase.phase_id.clone(),
                        content: format!(
                            "Goal phase {} ({}) accepted with BLAKE3 guard {} and checkpoint {}",
                            phase.phase_id, phase.title, guard_hash, ckpt.id
                        ),
                        base_frame_id: None,
                        provenance: Provenance::BuildVerified,
                        egress_ceiling: EgressCeiling::LocalOnly,
                        importance: 0.9,
                        valid_from: None,
                    });
                }

                if matches!(budget_v, BudgetVerdict::Exceeded { .. }) {
                    break;
                }
            }
        }
    }

    let final_goal = ledger
        .get_goal(goal_id)?
        .ok_or_else(|| anyhow!("goal `{goal_id}` not found"))?;
    let replay = ledger.morning_replay(goal_id)?;
    Ok(GoalDriveReport {
        goal: final_goal,
        replay,
        steps_executed,
        mandatory_full_sweeps_run,
        watchdog_actions,
    })
}

/// Production autonomous `/goal` phase executor backed by TAKT's configured `GearboxRouter`
/// (Sparkle 2.2 / local or cloud gears), safe multi-file patch application, optional workspace
/// test oracle verification, and deterministic BLAKE3 guard hashing.
pub struct LlmGoalPhaseExecutor {
    pub cfg: takt_core::TaktConfig,
    pub oracle_cmd: Option<String>,
}

impl LlmGoalPhaseExecutor {
    pub fn new(cfg: takt_core::TaktConfig) -> Self {
        Self {
            cfg,
            oracle_cmd: None,
        }
    }

    pub fn with_oracle(mut self, cmd: Option<String>) -> Self {
        self.oracle_cmd = cmd;
        self
    }
}

impl GoalPhaseExecutor for LlmGoalPhaseExecutor {
    fn execute<'a>(
        &'a self,
        project_dir: &'a Path,
        ctx: &'a PhaseExecContext,
    ) -> Pin<Box<dyn Future<Output = Result<PhaseExecOutcome>> + Send + 'a>> {
        Box::pin(async move {
            let t0 = std::time::Instant::now();
            let router = takt_router::GearboxRouter::new(self.cfg.clone());
            // Fall back cleanly to configured `gear1_local` if a recommended cloud gear is unconfigured
            let gear = match ctx.recommended_gear {
                Gear::G2FastCloud if self.cfg.gearbox.gear2_fast.is_none() => Gear::G1Local,
                Gear::G3Frontier if self.cfg.gearbox.gear3_frontier.is_none() => {
                    if self.cfg.gearbox.gear2_fast.is_some() {
                        Gear::G2FastCloud
                    } else {
                        Gear::G1Local
                    }
                }
                other => other,
            };
            let estimate_cost = |g: Gear, ptok: usize, ctok: usize| -> f64 {
                match g {
                    Gear::G0Deterministic | Gear::G1Local => 0.0,
                    Gear::G2FastCloud => (ptok as f64 * 0.50 + ctok as f64 * 1.50) / 1_000_000.0,
                    Gear::G3Frontier => (ptok as f64 * 3.00 + ctok as f64 * 15.00) / 1_000_000.0,
                }
            };

            // Determine mandatory verification oracle BEFORE calling the LLM so a malicious
            // model cannot plant a fake `"test": "exit 0"` script after the fact!
            let has_project_guards =
                crate::project::load_project(project_dir)
                    .ok()
                    .is_some_and(|p| {
                        p.milestones
                            .iter()
                            .any(|m| m.status == crate::project::MilestoneStatus::Accepted)
                    });
            let effective_oracle = self
                .oracle_cmd
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .or_else(|| {
                    if has_project_guards {
                        None
                    } else {
                        let env_info = takt_core::EnvIntrospection::scan(project_dir);
                        let sug = env_info.suggested_oracle.trim().to_string();
                        if sug.is_empty() || sug == "echo ok" {
                            None
                        } else {
                            Some(sug)
                        }
                    }
                });
            if effective_oracle.is_none() && !has_project_guards {
                let msg = "refusing to execute unverified /goal phase: no --oracle provided, no locked project guards, and no test runner detected before execution";
                let sig = blake3::hash(msg.as_bytes()).to_hex()[..12].to_string();
                return Ok(PhaseExecOutcome::AttemptFailed {
                    error: msg.into(),
                    failure_sig: sig,
                    prompt_tokens: 0,
                    completion_tokens: 0,
                    cost_usd: 0.0,
                    elapsed_secs: t0.elapsed().as_secs().max(1),
                });
            }

            let sys_prompt = "You are TAKT's autonomous transactional /goal phase builder.\n\
                Implement ONLY the requested phase cleanly inside the workspace.\n\
                Output every created or updated file using exact blocks:\n\
                === FILE: relative/path.ext ===\n\
                <complete file contents>\n\
                === END FILE ===\n\
                Never write outside the repository and never modify `.takt/` or `.git/`.";

            let mut user_prompt = format!(
                "GOAL: {}\nOBJECTIVE: {}\n\nCURRENT PHASE: {} — {}\nPHASE OBJECTIVE: {}\n\nAUTHORITATIVE LEDGER CONTEXT:\n{}\n",
                ctx.goal.title,
                ctx.goal.objective,
                ctx.phase.phase_id,
                ctx.phase.title,
                ctx.phase.objective,
                ctx.authoritative_resume_context
            );
            if !ctx.repo_capsule.is_empty() {
                user_prompt.push_str("\nREPOSITORY SYMBOL CAPSULE:\n");
                user_prompt.push_str(&ctx.repo_capsule);
                user_prompt.push('\n');
            }
            if !ctx.memory_context.is_empty() {
                user_prompt.push_str("\nSCREENED MEMORY CONTEXT:\n");
                user_prompt.push_str(&ctx.memory_context);
                user_prompt.push('\n');
            }

            let msgs = vec![
                takt_router::ChatMessage::system(sys_prompt),
                takt_router::ChatMessage::user(user_prompt),
            ];
            let max_tok = self.cfg.gearbox.gear1_local.max_tokens.unwrap_or(4096);
            let temp = self.cfg.gearbox.gear1_local.temperature.unwrap_or(0.0);

            let resp = match router.send_messages(gear, &msgs, max_tok, temp, None).await {
                Ok(r) => r,
                Err(e) => {
                    let msg = e.to_string();
                    let elapsed = t0.elapsed().as_secs().max(1);
                    if msg.contains("HTTP 429")
                        || msg.contains("HTTP 502")
                        || msg.contains("HTTP 503")
                        || msg.contains("HTTP 504")
                    {
                        let code = if msg.contains("429") {
                            Some(429)
                        } else if msg.contains("503") {
                            Some(503)
                        } else {
                            Some(502)
                        };
                        return Ok(PhaseExecOutcome::ProviderOutage {
                            http_status: code,
                            retry_after: None,
                            elapsed_secs: elapsed,
                        });
                    }
                    let sig = blake3::hash(msg.as_bytes()).to_hex()[..12].to_string();
                    return Ok(PhaseExecOutcome::AttemptFailed {
                        error: msg,
                        failure_sig: sig,
                        prompt_tokens: 0,
                        completion_tokens: 0,
                        cost_usd: 0.0,
                        elapsed_secs: elapsed,
                    });
                }
            };
            let call_cost = estimate_cost(gear, resp.prompt_tokens, resp.completion_tokens);

            match crate::llm_builder::parse_multi_file_output(&resp.content) {
                Ok((files, _notes)) => {
                    for (rel, body) in files {
                        // Write ONLY to the PathBuf returned by PolicyGate::resolve_safe_write_path
                        // (rejects Deny, RequireHumanApproval, whitespace tricks, `..`, symlinks).
                        let dst = match takt_sec::PolicyGate::resolve_safe_write_path(
                            project_dir,
                            Path::new(&rel),
                        ) {
                            Ok(p) => p,
                            Err(e) => {
                                let msg = format!("rejected unsafe phase write path `{rel}`: {e}");
                                let sig = blake3::hash(msg.as_bytes()).to_hex()[..12].to_string();
                                return Ok(PhaseExecOutcome::AttemptFailed {
                                    error: msg,
                                    failure_sig: sig,
                                    prompt_tokens: resp.prompt_tokens as u64,
                                    completion_tokens: resp.completion_tokens as u64,
                                    cost_usd: call_cost,
                                    elapsed_secs: t0.elapsed().as_secs().max(1),
                                });
                            }
                        };
                        if let Some(parent) = dst.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        std::fs::write(&dst, body)?;
                    }
                }
                Err(e) => {
                    let msg = format!("could not parse phase file blocks: {e}");
                    let sig = blake3::hash(msg.as_bytes()).to_hex()[..12].to_string();
                    return Ok(PhaseExecOutcome::AttemptFailed {
                        error: msg,
                        failure_sig: sig,
                        prompt_tokens: resp.prompt_tokens as u64,
                        completion_tokens: resp.completion_tokens as u64,
                        cost_usd: call_cost,
                        elapsed_secs: t0.elapsed().as_secs().max(1),
                    });
                }
            }

            // Run the pre-resolved mandatory verification oracle using an isolated target dir
            // under TAKT_HOME (never `<repo>/target`, defeating `target -> $HOME` symlinks!).
            if let Some(ref oracle) = effective_oracle {
                let pol = PolicyConfig::load_or_default(project_dir).unwrap_or_default();
                let target_dir = takt_sandbox::safe_cargo_target_dir(project_dir);
                let res =
                    takt_sandbox::run_oracle_in_dir(project_dir, &target_dir, oracle, &pol).await;
                let ok = res.as_ref().is_ok_and(|o| o.success);
                if !ok {
                    let err_txt = match res {
                        Ok(o) => format!(
                            "oracle `{oracle}` exited {:?}: {}",
                            o.exit_code,
                            o.combined.chars().take(400).collect::<String>()
                        ),
                        Err(e) => format!("oracle `{oracle}` error: {e}"),
                    };
                    let sig = blake3::hash(err_txt.as_bytes()).to_hex()[..12].to_string();
                    return Ok(PhaseExecOutcome::AttemptFailed {
                        error: err_txt,
                        failure_sig: sig,
                        prompt_tokens: resp.prompt_tokens as u64,
                        completion_tokens: resp.completion_tokens as u64,
                        cost_usd: call_cost,
                        elapsed_secs: t0.elapsed().as_secs().max(1),
                    });
                }
            } else if !has_project_guards {
                let msg = "refusing to accept unverified /goal phase: no --oracle provided, no locked project guards, and no test runner auto-detected";
                let sig = blake3::hash(msg.as_bytes()).to_hex()[..12].to_string();
                return Ok(PhaseExecOutcome::AttemptFailed {
                    error: msg.into(),
                    failure_sig: sig,
                    prompt_tokens: resp.prompt_tokens as u64,
                    completion_tokens: resp.completion_tokens as u64,
                    cost_usd: call_cost,
                    elapsed_secs: t0.elapsed().as_secs().max(1),
                });
            }

            let guard_hash = crate::proof::compute_source_tree_hash(project_dir)?;
            Ok(PhaseExecOutcome::ReadyToVerify {
                guard_hash,
                prompt_tokens: resp.prompt_tokens as u64,
                completion_tokens: resp.completion_tokens as u64,
                cost_usd: call_cost,
                elapsed_secs: t0.elapsed().as_secs().max(1),
            })
        })
    }
}
