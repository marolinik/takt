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
            if let Ok(hits) = hub.recall(
                &phase.objective,
                &goal.id,
                "goal",
                None,
                egress_ceiling,
                6,
            ) && !hits.is_empty()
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
