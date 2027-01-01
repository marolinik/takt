use crate::aside::{SetAsideOutcome, detect_and_apply_set_aside};
use crate::look::{LookRequest, execute_look_request, format_look_summary, parse_look_requests};
use anyhow::{Context, Result, bail};
use chrono::Utc;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use takt_core::{
    CandidatePatchFile, CandidateVariant, FitnessPoint, Gear, LoopContract, LoopEvent, LoopOutcome,
    LoopPhase, LoopResult, MetricTarget, PolicyConfig, RatchetMode, ReasoningMode, RefusalReason,
    RunReceipt, TaktConfig,
};
use takt_git::GitConnector;
use takt_graph::{
    FrozenSet, PrimedConversationInput, RepoGraph, build_primed_conversation_full,
    collect_goal_test_files, extract_failing_test_snippets, find_supporting_files,
    format_failing_test_snippets, simple_glob_match, verify_syntax,
};
use takt_oracle::{
    FailureLineBudget, ParsedOracleVerdict, compute_fitness_score, format_failures_detailed,
    format_failures_for_capsule, format_guard_regressions_detailed, is_metric_better,
    meets_metric_threshold, parse_oracle_run, run_parsed_oracle,
};
use takt_router::{
    ChatMessage, FilePatch, GearboxRouter, apply_strict_plan_scoped, compute_diff_stats,
    multi_unified_diff, parse_edit_plan,
};
use takt_sandbox::{CoWSandbox, ShadowWorkspace, atomic_apply_with_undo};
use takt_scars::ScarStore;
use takt_sec::{AuditLedger, PolicyGate};
use tokio::sync::broadcast;
use tokio::task::JoinSet;

#[derive(Clone)]
pub struct EngineContext {
    pub repo_root: PathBuf,
    pub cfg: TaktConfig,
    pub policy: PolicyConfig,
    pub owner: String,
    pub events: Option<broadcast::Sender<LoopEvent>>,
}

impl EngineContext {
    pub fn emit(&self, ev: LoopEvent) {
        if let Some(tx) = &self.events {
            let _ = tx.send(ev);
        }
    }
}

/// Executes the WO-001 cybernetic Loop FSM (§5, §6.1–§6.11):
/// - Law 1 (Red First): runs baseline oracle first; ALREADY GREEN exits 3 with 0 model calls.
/// - Law 2 (Frozen Contract): captures & verifies FrozenSet (test files, manifests, AST inline tests).
/// - Law 3 (Ratchet): banks partial progress in shadow (and in working tree with `--bank`);
///   keeps drafts up to `patience`, reverts & gears up on stall; guard regressions are never green.
/// - Law 4 (Surgical Edits): strict SEARCH/REPLACE (exact count == 1), never truncates editable file.
/// - Law 5 (Isolation & Atomicity): strict path gate, warm shadow workspace, process-tree kill on timeout,
///   atomic write-on-green with `.takt/undo/` backup.
pub async fn run_loop(ctx: &EngineContext, contract: LoopContract) -> Result<LoopResult> {
    Box::pin(run_loop_inner(ctx, contract)).await
}

async fn run_loop_inner(ctx: &EngineContext, contract: LoopContract) -> Result<LoopResult> {
    let start_instant = std::time::Instant::now();
    let started_at = Utc::now();

    // Normalize & gate target_file
    let target_rel = PolicyGate::normalize_repo_rel(&ctx.repo_root, &contract.target_file)?;

    // Open persistent warm shadow workspace (acquires real PID lock + incremental sync via `ignore`)
    let shadow = ShadowWorkspace::open_and_sync(&ctx.repo_root, &ctx.policy)?;

    // Capture immutable FrozenSet (test files, manifests, [contract] frozen globs, AST inline tests)
    let frozen = FrozenSet::capture(
        &ctx.repo_root,
        contract.allow_manifest,
        &ctx.cfg.contract.frozen,
    )?;

    let mut audit = AuditLedger::open(&ctx.repo_root)?;
    let scars = ScarStore::open(&ctx.repo_root)?;
    let mut router = GearboxRouter::open_persistent(&ctx.repo_root, ctx.cfg.clone());

    // Optional Shadow Ref checkpoint for git repos
    let checkpoint_sha = if ctx.cfg.git.shadow_refs {
        GitConnector::save_shadow_checkpoint(&ctx.repo_root, &format!("{}-start", contract.id))
            .await
            .ok()
            .flatten()
            .map(|c| c.sha)
    } else {
        None
    };

    let deadline = contract
        .max_minutes
        .map(|m| start_instant + std::time::Duration::from_secs(m.saturating_mul(60)));

    // Baseline goal oracle run BEFORE any model call (Law 1 & §6.4)
    let mut baseline_goal = run_parsed_oracle(
        &shadow.workdir,
        &shadow.cargo_target_dir,
        &contract.oracle_cmd,
        contract.metric_target.as_ref(),
        &ctx.policy,
    )
    .await?;

    if let Some(ref prog) = baseline_goal.cannot_start {
        bail!("oracle cannot start: {}", prog);
    }

    // SPEC-4 §3: If a `cargo test` baseline ends abnormally before any change, isolate the tests
    // that end the process and set them aside iff other tests still fail without them.
    let mut effective_oracle_cmd = contract.oracle_cmd.clone();
    let mut effective_guard_cmd = contract.guard_cmd.clone();
    let mut set_aside: Vec<String> = Vec::new();
    if let SetAsideOutcome::Applied {
        set_aside_ids,
        effective_oracle_cmd: new_oracle,
        effective_guard_cmd: new_guard,
        rerun_verdict,
    } = detect_and_apply_set_aside(
        &shadow.workdir,
        &shadow.cargo_target_dir,
        &contract.oracle_cmd,
        contract.guard_cmd.as_deref(),
        &baseline_goal,
        contract.metric_target.as_ref(),
        &ctx.policy,
        deadline,
    )
    .await?
    {
        set_aside = set_aside_ids;
        effective_oracle_cmd = new_oracle;
        if let Some(g) = new_guard {
            effective_guard_cmd = Some(g);
        }
        baseline_goal = *rerun_verdict;
        let msg = format!(
            "set aside: {} (ends the test process before any change)",
            set_aside.join(", ")
        );
        let _ = audit.record("TESTS_SET_ASIDE", &msg);
        emit_event(
            ctx,
            &contract,
            LoopPhase::Sense,
            0,
            Gear::G0Deterministic,
            0,
            0,
            0,
            baseline_goal.duration_ms,
            100,
            0,
            msg,
            None,
        );
    }

    let endpoint_host = extract_endpoint_host(&ctx.cfg.gearbox.gear1_local.endpoint);
    let model_name_initial = ctx.cfg.gearbox.gear1_local.model.clone();

    // Law 1: If nothing is failing (and no open metric target), exit ALREADY GREEN with 0 model calls!
    let metric_open = match &contract.metric_target {
        None => false,
        Some(mt) => !baseline_goal
            .metric_value
            .map(|v| meets_metric_threshold(v, mt))
            .unwrap_or(false),
    };

    if baseline_goal.is_green() && !metric_open {
        let receipt = RunReceipt {
            outcome: LoopOutcome::AlreadyGreen,
            takt_version: env!("CARGO_PKG_VERSION").into(),
            run_id: contract.id.clone(),
            model: model_name_initial,
            endpoint_host,
            oracle: contract.oracle_cmd.clone(),
            guard: contract.guard_cmd.clone(),
            ratchet: contract.ratchet,
            ticks: 0,
            failing_before: 0,
            failing_after: 0,
            passed_before: baseline_goal.passed_count(),
            passed_after: baseline_goal.passed_count(),
            files_changed: Vec::new(),
            elapsed_ms: start_instant.elapsed().as_millis() as u64,
            frozen_digest: frozen.digest.clone(),
            prompt_tokens_total: 0,
            cached_tokens_total: 0,
            completion_tokens_total: 0,
            refusals_by_reason: BTreeMap::new(),
            looks: 0,
            set_aside: Vec::new(),
            contract: contract.contract_meta.clone(),
        };
        write_receipt_files(&ctx.repo_root, &contract, &receipt)?;
        emit_event(
            ctx,
            &contract,
            LoopPhase::AlreadyGreen,
            0,
            Gear::G0Deterministic,
            0,
            0,
            0,
            baseline_goal.duration_ms,
            100,
            0,
            "ALREADY GREEN".into(),
            None,
        );
        return Ok(LoopResult {
            contract_id: contract.id.clone(),
            outcome: LoopOutcome::AlreadyGreen,
            converged: false,
            ticks: 0,
            winning_gear: Gear::G0Deterministic,
            winning_code: None,
            winning_files: Vec::new(),
            passing_variants: Vec::new(),
            unified_diff: String::new(),
            last_oracle_output: "ALREADY GREEN".into(),
            checkpoint_sha,
            fitness_history: Vec::new(),
            best_metric: baseline_goal.metric_value,
            capsule_tokens_last: 0,
            tokens_saved_estimate: 0,
            scars_applied: 0,
            secrets_redacted: 0,
            web_facts_used: Vec::new(),
            receipt,
            stuck_reason: None,
            expected_repo_hashes: HashMap::new(),
        });
    }

    // Optional guard baseline (when --guard is given)
    let baseline_guard = if let Some(ref gcmd) = effective_guard_cmd {
        let g = run_parsed_oracle(
            &shadow.workdir,
            &shadow.cargo_target_dir,
            gcmd,
            None,
            &ctx.policy,
        )
        .await?;
        if let Some(ref prog) = g.cannot_start {
            bail!("guard oracle cannot start: {}", prog);
        }
        Some(g)
    } else {
        None
    };

    let guard_baseline_built = baseline_guard
        .as_ref()
        .map(|g| g.built)
        .unwrap_or(baseline_goal.built);
    let guard_baseline_passed: HashSet<String> = baseline_guard
        .as_ref()
        .map(|g| g.passed_tests.iter().cloned().collect())
        .unwrap_or_else(|| baseline_goal.passed_tests.iter().cloned().collect());
    let guard_baseline_failed: HashSet<String> = baseline_guard
        .as_ref()
        .map(|g| g.failed_tests.iter().cloned().collect())
        .unwrap_or_else(|| baseline_goal.failed_tests.iter().cloned().collect());
    let guard_baseline_abnormal: HashSet<String> = baseline_guard
        .as_ref()
        .map(|g| g.abnormal_binaries.iter().cloned().collect())
        .unwrap_or_default();

    if baseline_guard.is_some() {
        emit_event(
            ctx,
            &contract,
            LoopPhase::Sense,
            0,
            Gear::G0Deterministic,
            0,
            0,
            0,
            0,
            100,
            0,
            format!(
                "guard baseline: {} passing, {} already failing",
                guard_baseline_passed.len(),
                guard_baseline_failed.len()
            ),
            None,
        );
    }

    // Create run log directory `.takt/runs/<run-id>/` (§6.10)
    let run_dir = ctx.repo_root.join(".takt").join("runs").join(&contract.id);
    std::fs::create_dir_all(&run_dir)?;
    let run_meta = serde_json::json!({
        "run_id": contract.id,
        "started_at": started_at.to_rfc3339(),
        "takt_version": env!("CARGO_PKG_VERSION"),
        "target_file": target_rel,
        "goal": contract.goal,
        "oracle": contract.oracle_cmd,
        "effective_oracle": effective_oracle_cmd,
        "guard": contract.guard_cmd,
        "set_aside": set_aside,
        "ratchet": contract.ratchet,
        "bank": contract.bank,
        "max_ticks": contract.max_ticks,
        "max_looks": contract.max_looks,
        "max_minutes": contract.max_minutes,
        "patience": contract.patience.max(1),
        "frozen_digest": frozen.digest,
        "shadow_dir": shadow.workdir,
        "shadow_sync_ms": shadow.sync_ms,
        "baseline_built": baseline_goal.built,
        "baseline_passed": baseline_goal.passed_count(),
        "baseline_failed": baseline_goal.failed_count(),
        "baseline_oracle_ms": baseline_goal.duration_ms,
    });
    std::fs::write(
        run_dir.join("run.json"),
        serde_json::to_string_pretty(&run_meta)?,
    )?;
    std::fs::write(
        run_dir.join("baseline_oracle.log"),
        &baseline_goal.raw_output,
    )?;

    // Capture baseline originals & hashes for atomic repo write check
    let mut baseline_originals: HashMap<String, Option<String>> = HashMap::new();
    let mut expected_repo_hashes: HashMap<String, Option<String>> = HashMap::new();
    record_baseline_file(
        &ctx.repo_root,
        &target_rel,
        &mut baseline_originals,
        &mut expected_repo_hashes,
    );

    // Load pinned context files (--context, repeatable)
    let mut pinned_contexts: Vec<(String, String)> = Vec::new();
    for p_str in &contract.pinned_contexts {
        let p = Path::new(p_str);
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            ctx.repo_root.join(p)
        };
        let content = std::fs::read_to_string(&abs)
            .with_context(|| format!("Failed to read pinned --context file `{}`", p_str))?;
        pinned_contexts.push((p_str.clone(), content));
    }

    // Collect frozen file paths (for SPEC-4 §1.1 failing-test extraction on non-cargo oracles)
    // and fallback static goal test files (used only when the baseline fails to compile).
    let frozen_file_paths: Vec<String> = frozen.frozen_file_hashes.keys().cloned().collect();
    let fallback_frozen_tests = collect_goal_test_files(
        &ctx.repo_root,
        &contract.oracle_cmd,
        &target_rel,
        &ctx.policy,
    );

    let mut binary_sources: BTreeMap<String, String> = baseline_goal.binary_sources.clone();
    if let Some(ref bg) = baseline_guard {
        for (k, v) in &bg.binary_sources {
            binary_sources.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }

    // Build repo AST graph once (for Gear 2 supporting files when stalled)
    let graph = RepoGraph::build(&ctx.repo_root, &ctx.policy)?;

    // Discover endpoint context window once (§6.7)
    let ep_ctx_window = router.discover_context_window(Gear::G1Local).await;
    let default_max_tokens = ctx
        .cfg
        .gearbox
        .gear1_local
        .effective_max_tokens()
        .min((ep_ctx_window / 2).max(1024));
    let prompt_budget = ep_ctx_window
        .saturating_sub(default_max_tokens)
        .saturating_sub(ep_ctx_window / 10)
        .max(4096);

    audit.record(
        "LOOP_START",
        &format!(
            "id={} target={} baseline_fail={} ctx_window={} frozen={}",
            contract.id,
            target_rel,
            baseline_goal.failed_count(),
            ep_ctx_window,
            &frozen.digest[..16]
        ),
    )?;

    // E5: Track every real failing test id reported in the goal baseline (and whether baseline built)
    let baseline_did_not_build = !baseline_goal.built;
    let baseline_failed_test_ids: Vec<String> = baseline_goal
        .failed_tests
        .iter()
        .filter(|id| !id.starts_with("oracle::"))
        .cloned()
        .collect();

    // Ratchet & Draft state (§5)
    let mut best_files: HashMap<String, String> = HashMap::new();
    let mut best_verdict = baseline_goal.clone();
    let mut best_metric = baseline_goal.metric_value;
    let mut draft_files: Option<HashMap<String, String>> = None;
    let mut draft_verdict: Option<ParsedOracleVerdict> = None;
    let mut draft_guard_verdict: Option<ParsedOracleVerdict> = None;
    let mut touched_paths: HashSet<String> = HashSet::new();
    touched_paths.insert(target_rel.clone());

    // SPEC-4 §1.4: Remember every judged non-green state of editable files (canonical delta hash).
    let mut tried_states: HashMap<String, (usize, String)> = HashMap::new();
    tried_states.insert(
        canonical_state_fingerprint(&baseline_originals, &best_files),
        (0, summarize_verdict_short(&baseline_goal, false)),
    );

    let mut stalled: usize = 0;
    let mut consecutive_refusals: usize = 0;
    let mut stuck_reason: Option<String> = None;
    let patience = contract.patience.max(1);
    let mut effort_gear: u8 = 1;
    let mut gear3_reasoning_used: bool = false;
    let mut failure_rotation: usize = 0;
    let mut run_log: Vec<String> = Vec::new();
    let mut supporting_files: Vec<(String, String)> = Vec::new();
    let mut last_primer_user: Option<String> = None;
    let mut last_primer_tokens: usize = 0;

    let mut refusals_by_reason: BTreeMap<String, usize> = BTreeMap::new();
    let mut prompt_tokens_total: usize = 0;
    let mut cached_tokens_total: usize = 0;
    let mut completion_tokens_total: usize = 0;
    let mut total_secrets_redacted: usize = 0;
    let mut last_capsule_tokens: usize = 0;
    let mut fitness_history: Vec<FitnessPoint> = Vec::new();
    let mut winning_gear = Gear::G1Local;
    let mut observed_model = model_name_initial.clone();
    let mut final_passing_variants: Vec<CandidateVariant> = Vec::new();
    let mut converged = false;
    let mut ticks_executed: usize = 0;
    let mut last_plan_line: Option<String> = None;
    let mut looks_used: usize = 0;
    let mut look_results: Vec<(String, String)> = Vec::new();
    let allow_looks = contract.max_looks > 0;

    // SPEC-4 §2.6 (Change 2): Concrete look examples computed once per run (constant for prompt cache).
    let look_example_path = target_rel.clone();
    let look_example_find = baseline_failed_test_ids
        .first()
        .and_then(|id| id.rsplit("::").next())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            Path::new(&target_rel)
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("lib")
                .to_string()
        });

    let max_ticks = if contract.max_ticks == 0 {
        if contract.max_minutes.is_some() {
            2000
        } else {
            6
        }
    } else {
        contract.max_ticks
    };

    let mut tick: usize = 0;
    while tick < max_ticks {
        if let Some(dl) = deadline
            && std::time::Instant::now() >= dl
        {
            break;
        }
        let next_tick = tick + 1;

        let active_state: &HashMap<String, String> = draft_files.as_ref().unwrap_or(&best_files);
        let active_verdict: &ParsedOracleVerdict = draft_verdict.as_ref().unwrap_or(&best_verdict);

        // Assemble complete editable files in their current state (NEVER truncated!)
        let mut editable_paths: Vec<String> = vec![target_rel.clone()];
        for k in active_state.keys() {
            if !editable_paths.contains(k) {
                editable_paths.push(k.clone());
            }
        }
        // Include existing non-frozen files matched by `--scope` (up to 4 extra files / 64 KB)
        if !contract.editable_scopes.is_empty() {
            let mut extra_scoped: Vec<String> = Vec::new();
            for rel in graph.files.keys() {
                if !editable_paths.contains(rel)
                    && !frozen.is_frozen_file(rel)
                    && is_path_in_editable_scope(rel, &target_rel, &contract.editable_scopes)
                {
                    extra_scoped.push(rel.clone());
                }
            }
            for pat in &contract.editable_scopes {
                let norm = pat
                    .trim()
                    .replace('\\', "/")
                    .trim_start_matches("./")
                    .to_string();
                if !norm.is_empty()
                    && !norm.contains('*')
                    && !norm.contains('?')
                    && !editable_paths.contains(&norm)
                    && !extra_scoped.contains(&norm)
                    && !frozen.is_frozen_file(&norm)
                    && ctx.repo_root.join(&norm).is_file()
                {
                    extra_scoped.push(norm);
                }
            }
            extra_scoped.sort();
            let mut extra_bytes = 0usize;
            for rel in extra_scoped.into_iter().take(4) {
                let len = std::fs::metadata(ctx.repo_root.join(&rel))
                    .map(|m| m.len() as usize)
                    .unwrap_or(0);
                if extra_bytes + len <= 64 * 1024 {
                    extra_bytes += len;
                    editable_paths.push(rel);
                }
            }
        }
        editable_paths.sort();
        let mut editable_files: Vec<(String, String)> = Vec::new();
        let mut current_originals_for_patch: HashMap<String, String> = HashMap::new();
        for p in &editable_paths {
            let content = if let Some(c) = active_state.get(p) {
                c.clone()
            } else {
                record_baseline_file(
                    &ctx.repo_root,
                    p,
                    &mut baseline_originals,
                    &mut expected_repo_hashes,
                );
                baseline_originals
                    .get(p)
                    .and_then(|o| o.clone())
                    .unwrap_or_default()
            };
            current_originals_for_patch.insert(p.clone(), content.clone());
            editable_files.push((p.clone(), content));
        }

        // Update known binary -> source file mappings from active verdicts
        for (k, v) in &active_verdict.binary_sources {
            binary_sources.entry(k.clone()).or_insert_with(|| v.clone());
        }
        if let Some(ref gv) = draft_guard_verdict {
            for (k, v) in &gv.binary_sources {
                binary_sources.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }

        // WO-002 E2 + SPEC-4 §1.1–§1.3:
        // Format goal failures & newly broken guard tests, extract failing test source code,
        // and if the request exceeds the model's window, halve failure line budgets FIRST (§1.2).
        let format_for_budget = |line_budget: FailureLineBudget| -> (String, Vec<String>) {
            let goal_fmt = if active_verdict.is_green() {
                None
            } else {
                Some(format_failures_detailed(
                    active_verdict,
                    failure_rotation,
                    8,
                    line_budget,
                ))
            };
            let guard_fmt = draft_guard_verdict.as_ref().map(|gv| {
                format_guard_regressions_detailed(
                    gv,
                    guard_baseline_built,
                    &guard_baseline_passed,
                    &guard_baseline_failed,
                    failure_rotation,
                    8,
                    line_budget,
                )
            });

            let mut shown: Vec<String> = Vec::new();
            let g_text = goal_fmt.as_ref().map(|f| f.text.as_str()).unwrap_or("");
            let r_text = guard_fmt.as_ref().map(|f| f.text.as_str()).unwrap_or("");
            if let Some(ref f) = goal_fmt {
                for id in &f.shown_tests {
                    if !shown.contains(id) {
                        shown.push(id.clone());
                    }
                }
            }
            if let Some(ref f) = guard_fmt {
                for id in &f.shown_tests {
                    if !shown.contains(id) {
                        shown.push(id.clone());
                    }
                }
            }

            let text = match (g_text.trim().is_empty(), r_text.trim().is_empty()) {
                (false, false) => format!("{}\n\n{}", g_text.trim_end(), r_text.trim_end()),
                (false, true) => g_text.to_string(),
                (true, false) => r_text.to_string(),
                (true, true) => {
                    let fb =
                        format_failures_detailed(active_verdict, failure_rotation, 8, line_budget);
                    for id in fb.shown_tests {
                        if !shown.contains(&id) {
                            shown.push(id);
                        }
                    }
                    fb.text
                }
            };
            (text, shown)
        };

        let mut line_budget = FailureLineBudget::DEFAULT;
        let (mut failure_text, shown_tests) = format_for_budget(line_budget);

        let failing_snippets = extract_failing_test_snippets(
            &ctx.repo_root,
            &contract.oracle_cmd,
            &shown_tests,
            &binary_sources,
            &editable_paths,
            &frozen_file_paths,
            &ctx.policy,
        );
        let failing_test_code = format_failing_test_snippets(&failing_snippets);
        let static_frozen_for_primer: &[(String, String)] =
            if failing_test_code.is_empty() && !active_verdict.built {
                &fallback_frozen_tests
            } else {
                &[]
            };

        // Gear 2+: widen context with supporting files defining referenced workspace symbols (§6.11)
        if effort_gear >= 2 && supporting_files.is_empty() {
            supporting_files = find_supporting_files(
                &ctx.repo_root,
                &graph,
                &editable_files,
                &fallback_frozen_tests,
                &failure_text,
                &ctx.policy,
                4,
            );
        }

        let active_scars = scars
            .query_relevant(&target_rel, Some(&failure_text), 4)
            .unwrap_or_default();

        let rendered_looks: Vec<String> = look_results.iter().map(|(_, b)| b.clone()).collect();
        let mut conv = build_primed_conversation_full(&PrimedConversationInput {
            pinned_contexts: &pinned_contexts,
            frozen_tests: static_frozen_for_primer,
            supporting_files: &supporting_files,
            editable_files: &editable_files,
            editable_scopes: &contract.editable_scopes,
            failing_test_code: &failing_test_code,
            failure_text: &failure_text,
            look_results: &rendered_looks,
            run_log: &run_log,
            scars: &active_scars,
            goal: &contract.goal,
            allow_looks,
            look_example_path: &look_example_path,
            look_example_find: &look_example_find,
            prompt_budget_tokens: prompt_budget,
            policy: &ctx.policy,
        })?;

        // SPEC-4 §1.2: If the request exceeds the model's window, shorten failure texts first
        // by halving (200/60/120 -> 100/30/60 -> 50/15/30 -> 25/8/15).
        for _ in 0..3 {
            if !conv.exceeded_budget {
                break;
            }
            line_budget = line_budget.halved();
            let (shorter_text, _) = format_for_budget(line_budget);
            failure_text = shorter_text;
            conv = build_primed_conversation_full(&PrimedConversationInput {
                pinned_contexts: &pinned_contexts,
                frozen_tests: static_frozen_for_primer,
                supporting_files: &supporting_files,
                editable_files: &editable_files,
                editable_scopes: &contract.editable_scopes,
                failing_test_code: &failing_test_code,
                failure_text: &failure_text,
                look_results: &rendered_looks,
                run_log: &run_log,
                scars: &active_scars,
                goal: &contract.goal,
                allow_looks,
                look_example_path: &look_example_path,
                look_example_find: &look_example_find,
                prompt_budget_tokens: prompt_budget,
                policy: &ctx.policy,
            })?;
        }
        last_capsule_tokens = conv.approx_tokens;
        total_secrets_redacted += conv.redacted_secrets;

        // Determine active execution gear, temperature, and reasoning (§6.11)
        let active_provider_gear =
            select_provider_gear(&ctx.cfg, effort_gear, contract.force_escalate, &mut router);
        let temperature = if effort_gear == 4 {
            0.7
        } else {
            ctx.cfg.gearbox.gear1_local.effective_temperature()
        };
        let reasoning_override = if effort_gear == 3 && !gear3_reasoning_used {
            gear3_reasoning_used = true;
            Some(ReasoningMode::On)
        } else {
            None
        };

        // Send prompt-cache primer if Turn 1 is new or changed (§6.7)
        let need_primer = last_primer_user.as_deref() != Some(conv.primer_user.as_str());
        if need_primer && active_provider_gear == Gear::G1Local {
            let primer_msgs = vec![
                ChatMessage::system(&conv.system_prompt),
                ChatMessage::user(&conv.primer_user),
            ];
            if let Ok(pr) = router.send_primer(active_provider_gear, &primer_msgs).await {
                prompt_tokens_total += pr.prompt_tokens;
                cached_tokens_total += pr.cached_tokens;
                completion_tokens_total += pr.completion_tokens;
                last_primer_tokens = if pr.prompt_tokens > 0 {
                    pr.prompt_tokens
                } else {
                    conv.primer_tokens
                };
                last_primer_user = Some(conv.primer_user.clone());
            }
        }

        let tick_messages = vec![
            ChatMessage::system(&conv.system_prompt),
            ChatMessage::user(&conv.primer_user),
            ChatMessage::assistant("READY"),
            ChatMessage::user(&conv.tick_user),
        ];

        // Prepare full prompt log (written to `look-NNN` or `tick-NNN` once we know the reply kind).
        let full_prompt_log = tick_messages
            .iter()
            .map(|m| format!("=== {} ===\n{}", m.role.to_uppercase(), m.content))
            .collect::<Vec<_>>()
            .join("\n\n");

        // Candidate count K strictly from configuration (default 1; NEVER changed by CPU load!)
        let k_candidates = contract
            .force_races
            .unwrap_or(ctx.cfg.general.max_parallel_races)
            .max(1);

        let mut valid_candidates: Vec<(usize, Option<String>, Vec<FilePatch>, String)> = Vec::new();
        let mut candidate_responses: Vec<(usize, String)> = Vec::new();
        let mut pending_looks: Option<(Vec<LookRequest>, String)> = None;
        let mut going_back: Option<Option<String>> = None;
        let mut last_refusal: Option<(RefusalReason, String)> = None;
        let best_fp = canonical_state_fingerprint(&baseline_originals, &best_files);
        let mut tick_model_ms: u128 = 0;
        let mut tick_prompt_tok: usize = 0;
        let mut tick_cached_tok: usize = 0;
        let mut tick_comp_tok: usize = 0;

        for c_idx in 0..k_candidates {
            let c_temp = if k_candidates > 1 {
                [0.15_f32, 0.45, 0.30][c_idx % 3]
            } else {
                temperature
            };

            let mut resp = router
                .send_messages(
                    active_provider_gear,
                    &tick_messages,
                    default_max_tokens,
                    c_temp,
                    reasoning_override,
                )
                .await?;

            // §6.2: If truncated (`finish_reason == "length"`), retry once with doubled max_tokens
            if resp.finish_reason == "length" {
                let doubled = (default_max_tokens * 2)
                    .min(ep_ctx_window / 2)
                    .max(default_max_tokens);
                if let Ok(retry) = router
                    .send_messages(
                        active_provider_gear,
                        &tick_messages,
                        doubled,
                        c_temp,
                        reasoning_override,
                    )
                    .await
                {
                    resp = retry;
                }
            }

            observed_model = resp.model.clone();
            tick_model_ms += resp.duration_ms;
            tick_prompt_tok += resp.prompt_tokens;
            tick_cached_tok += resp.cached_tokens;
            tick_comp_tok += resp.completion_tokens;
            prompt_tokens_total += resp.prompt_tokens;
            cached_tokens_total += resp.cached_tokens;
            completion_tokens_total += resp.completion_tokens;

            // Detect server-side prompt cache eviction -> re-prime on next tick (§6.7)
            if last_primer_tokens > 500
                && resp.prompt_tokens > 500
                && resp.cached_tokens < last_primer_tokens / 2
            {
                last_primer_user = None;
            }

            candidate_responses.push((c_idx, resp.content.clone()));

            // Strict validation in exact §6.2 + WO-002 E4 + SPEC-4 §1.4 & §2.1 order!
            match validate_model_response(
                &resp,
                &target_rel,
                &contract.editable_scopes,
                &current_originals_for_patch,
                &ctx.repo_root,
                &frozen,
            ) {
                Ok((plan_line, patches)) => {
                    // SPEC-4 §1.4: Refuse without running the oracle if this candidate leads
                    // back to any previously judged non-green state of the editable files.
                    let mut cand_state = active_state.clone();
                    for p in &patches {
                        record_baseline_file(
                            &ctx.repo_root,
                            &p.rel_path,
                            &mut baseline_originals,
                            &mut expected_repo_hashes,
                        );
                        cand_state.insert(p.rel_path.clone(), p.content.clone());
                    }
                    let fp = canonical_state_fingerprint(&baseline_originals, &cand_state);
                    // SPEC-4 §1.4 (Change 2): Going back to the state the draft started from
                    // (last banked state, or baseline when nothing was banked) is not a repeat.
                    if draft_files.is_some() && fp == best_fp {
                        if going_back.is_none() {
                            going_back = Some(plan_line);
                        }
                    } else if let Some((prev_tick, prev_summary)) = tried_states.get(&fp) {
                        let detail = if *prev_tick == 0 {
                            format!("state already tried at baseline ({})", prev_summary)
                        } else {
                            format!(
                                "state already tried at tick {} ({})",
                                prev_tick, prev_summary
                            )
                        };
                        last_refusal = Some((RefusalReason::Repeat, detail));
                    } else {
                        valid_candidates.push((c_idx, plan_line, patches, resp.content));
                    }
                }
                Err((reason, detail)) => {
                    if reason == RefusalReason::NoEdits {
                        let has_edit_marker = resp.content.lines().any(|l| {
                            let t = l.trim();
                            !t.starts_with("LOOK:")
                                && (t.starts_with("<<<<<<< SEARCH") || t.starts_with("<<< FILE:"))
                        });
                        if !has_edit_marker {
                            let parsed_looks = parse_look_requests(&resp.content);
                            if !parsed_looks.is_empty() && pending_looks.is_none() {
                                pending_looks = Some((parsed_looks, resp.content.clone()));
                            }
                        }
                    }
                    if reason == RefusalReason::EmptyResponse && effort_gear == 3 {
                        // §6.11: if reasoning=on returned empty content, drop back to gear 2
                        effort_gear = 2;
                    }
                    last_refusal = Some((reason, detail));
                }
            }
        }

        // SPEC-4 §2: Handle LOOK answers (not a tick; does not count against --max-ticks or stall).
        let is_pure_look = valid_candidates.is_empty()
            && going_back.is_none()
            && pending_looks.is_some()
            && matches!(last_refusal, None | Some((RefusalReason::NoEdits, _)));
        if is_pure_look {
            let (look_reqs, look_resp) = pending_looks.unwrap();
            if looks_used < contract.max_looks {
                looks_used += 1;
                let mut rendered_this_turn = String::new();
                for req in &look_reqs {
                    let (block, redacted) = execute_look_request(
                        &ctx.repo_root,
                        req,
                        &ctx.policy,
                        &look_example_path,
                        &look_example_find,
                    );
                    total_secrets_redacted += redacted;
                    let key = req.dedup_key();
                    look_results.retain(|(k, _)| k != &key);
                    look_results.push((key, block.clone()));
                    rendered_this_turn.push_str(&block);
                    rendered_this_turn.push('\n');
                }
                let look_dir = run_dir.join(format!("look-{:03}", looks_used));
                let _ = std::fs::create_dir_all(&look_dir);
                let _ = std::fs::write(look_dir.join("prompt.txt"), &full_prompt_log);
                let _ = std::fs::write(look_dir.join("response.txt"), &look_resp);
                let _ = std::fs::write(look_dir.join("results.txt"), &rendered_this_turn);

                let summary = format_look_summary(&look_reqs);
                let line = format!("[look {}/{}] {}", looks_used, contract.max_looks, summary);
                let _ = audit.record("LOOK_SERVED", &line);
                emit_event(
                    ctx,
                    &contract,
                    LoopPhase::Capsule,
                    0,
                    active_provider_gear,
                    0,
                    last_capsule_tokens,
                    0,
                    0,
                    router.g3_remaining_pct(),
                    total_secrets_redacted,
                    line,
                    None,
                );
                continue;
            } else {
                *refusals_by_reason
                    .entry(RefusalReason::NoLooksLeft.as_str().to_string())
                    .or_insert(0) += 1;
                consecutive_refusals += 1;
                let line = format!(
                    "REJECTED no-looks-left (look budget {}/{} exhausted)",
                    looks_used, contract.max_looks
                );
                let _ = audit.record("LOOK_REJECTED", &line);
                run_log.push(format!(
                    "{} — reply with PLAN and edit blocks, not LOOK.",
                    line
                ));
                emit_event(
                    ctx,
                    &contract,
                    LoopPhase::Scar,
                    0,
                    active_provider_gear,
                    0,
                    last_capsule_tokens,
                    0,
                    0,
                    router.g3_remaining_pct(),
                    total_secrets_redacted,
                    line,
                    None,
                );
                if consecutive_refusals >= 8 {
                    stuck_reason = Some("stuck: 8 answers in a row could not be applied".into());
                    break;
                }
                continue;
            }
        }

        // Not a look: this answer consumes a tick.
        tick = next_tick;
        ticks_executed = tick;
        let tick_dir = run_dir.join(format!("tick-{:03}", tick));
        let _ = std::fs::create_dir_all(&tick_dir);
        let _ = std::fs::write(tick_dir.join("prompt.txt"), &full_prompt_log);
        for (c_idx, content) in &candidate_responses {
            let resp_file = if *c_idx == 0 {
                tick_dir.join("response.txt")
            } else {
                tick_dir.join(format!("response-{}.txt", c_idx))
            };
            let _ = std::fs::write(&resp_file, content);
        }

        // SPEC-4 §1.4 (Change 2): Candidate went back to where the draft started (best_files).
        // Drop the draft, skip the oracle, count the tick, refuse nothing.
        if valid_candidates.is_empty()
            && let Some(back_plan) = going_back
        {
            shadow.restore_state(&baseline_originals, &best_files, &touched_paths)?;
            draft_files = None;
            draft_verdict = None;
            draft_guard_verdict = None;
            stalled = 0;
            consecutive_refusals = 0;
            last_plan_line = back_plan.clone().or(last_plan_line);

            let line = "WENT BACK (dropped draft; oracle skipped)".to_string();
            let _ = audit.record("TICK_WENT_BACK", &format!("tick={} {}", tick, line));
            run_log.push(format!(
                "tick {}: PLAN={} -> {}",
                tick,
                back_plan.as_deref().unwrap_or("revert draft"),
                line
            ));
            append_tick_jsonl(
                &run_dir,
                tick,
                effort_gear,
                active_provider_gear,
                &line,
                tick_prompt_tok,
                tick_cached_tok,
                tick_comp_tok,
                tick_model_ms,
                0,
                best_verdict.passed_count(),
                best_verdict.failed_count(),
            );
            emit_event(
                ctx,
                &contract,
                LoopPhase::Select,
                tick,
                active_provider_gear,
                0,
                last_capsule_tokens,
                0,
                0,
                router.g3_remaining_pct(),
                total_secrets_redacted,
                line,
                None,
            );
            continue;
        }

        // If every candidate was refused -> record REJECTED tick, increment stalled/patience
        if valid_candidates.is_empty() {
            let (reason, detail) =
                last_refusal.unwrap_or((RefusalReason::NoEdits, "no valid edits produced".into()));
            *refusals_by_reason
                .entry(reason.as_str().to_string())
                .or_insert(0) += 1;

            let (cur_passed, cur_failed) =
                (active_verdict.passed_count(), active_verdict.failed_count());
            let mut tick_line = format!("REJECTED {} ({})", reason.as_str(), detail);
            stalled += 1;
            if stalled >= patience {
                // SPEC-4 §1.4: `REJECTED repeat` leaves the draft as it is (does not revert draft).
                if reason != RefusalReason::Repeat && draft_files.is_some() {
                    shadow.restore_state(&baseline_originals, &best_files, &touched_paths)?;
                    draft_files = None;
                    draft_verdict = None;
                    draft_guard_verdict = None;
                    failure_rotation += 1;
                }
                stalled = 0;
                effort_gear = next_effort_gear(effort_gear, &ctx.cfg);
                if effort_gear == 3 {
                    gear3_reasoning_used = false;
                }
                tick_line.push_str(&format!(" -> gear {}", effort_gear));
            }
            let _ = audit.record("TICK_REJECTED", &format!("tick={} {}", tick, tick_line));
            run_log.push(format!("tick {}: {}", tick, tick_line));
            append_tick_jsonl(
                &run_dir,
                tick,
                effort_gear,
                active_provider_gear,
                &tick_line,
                tick_prompt_tok,
                tick_cached_tok,
                tick_comp_tok,
                tick_model_ms,
                0,
                cur_passed,
                cur_failed,
            );
            emit_event(
                ctx,
                &contract,
                LoopPhase::Scar,
                tick,
                active_provider_gear,
                0,
                last_capsule_tokens,
                0,
                0,
                router.g3_remaining_pct(),
                total_secrets_redacted,
                tick_line,
                None,
            );
            consecutive_refusals += 1;
            if consecutive_refusals >= 8 {
                stuck_reason = Some("stuck: 8 answers in a row could not be applied".into());
                break;
            }
            continue;
        }

        // Answer reached the oracle -> reset consecutive-refusal breaker (WO-002 E3)
        consecutive_refusals = 0;

        // Verify valid candidate(s) in shadow workspace (or parallel CoWSandboxes if K > 1)
        let eval = if valid_candidates.len() == 1 {
            let (idx, plan_line, patches, _) = valid_candidates.remove(0);
            for p in &patches {
                record_baseline_file(
                    &ctx.repo_root,
                    &p.rel_path,
                    &mut baseline_originals,
                    &mut expected_repo_hashes,
                );
                touched_paths.insert(p.rel_path.clone());
                shadow.write_file(&p.rel_path, &p.content)?;
            }
            let verdict = run_parsed_oracle(
                &shadow.workdir,
                &shadow.cargo_target_dir,
                &effective_oracle_cmd,
                contract.metric_target.as_ref(),
                &ctx.policy,
            )
            .await?;
            let diff_lines = patches_diff_lines(&current_originals_for_patch, &patches);
            let fit = if verdict.is_green() {
                compute_fitness_score(verdict.duration_ms, diff_lines, verdict.warning_count)
            } else {
                0
            };
            vec![(idx, plan_line, patches, verdict, fit)]
        } else {
            let mut set = JoinSet::new();
            let base_state_clone = active_state.clone();
            for (idx, plan_line, patches, _) in valid_candidates {
                let root = ctx.repo_root.clone();
                let pol = ctx.policy.clone();
                let cmd = effective_oracle_cmd.clone();
                let mt = contract.metric_target.clone();
                let origs = current_originals_for_patch.clone();
                let cur_state = base_state_clone.clone();
                let race_id = format!("{}-t{}-r{}", contract.id, tick, idx);
                set.spawn(async move {
                    let sb = CoWSandbox::spawn(&root, &race_id, &pol).await?;
                    for (rel, content) in &cur_state {
                        sb.write_candidate(rel, content).await?;
                    }
                    for p in &patches {
                        sb.write_candidate(&p.rel_path, &p.content).await?;
                    }
                    let run = sb.run_command(&cmd, &pol).await?;
                    let verdict = parse_oracle_run(&run, mt.as_ref());
                    let diff_lines = patches_diff_lines(&origs, &patches);
                    let fit = if verdict.is_green() {
                        compute_fitness_score(
                            verdict.duration_ms,
                            diff_lines,
                            verdict.warning_count,
                        )
                    } else {
                        0
                    };
                    sb.cleanup().await;
                    Ok::<_, anyhow::Error>((idx, plan_line, patches, verdict, fit))
                });
            }
            let mut results = Vec::new();
            while let Some(res) = set.join_next().await {
                if let Ok(Ok(item)) = res {
                    results.push(item);
                }
            }
            results.sort_by(|a, b| {
                b.3.is_green()
                    .cmp(&a.3.is_green())
                    .then_with(|| b.4.cmp(&a.4))
                    .then_with(|| b.3.draft_score().cmp(&a.3.draft_score()))
            });
            results
        };

        if eval.is_empty() {
            bail!("All parallel candidate verification tasks failed unexpectedly");
        }

        // Capture any passing variants for TUI 1/2/3 inspection
        let mut tick_variants: Vec<CandidateVariant> = Vec::new();
        for (idx, plan_line, patches, verdict, fit) in &eval {
            if verdict.is_green() {
                let diff_txt = multi_unified_diff(&current_originals_for_patch, patches);
                tick_variants.push(CandidateVariant {
                    race_index: *idx,
                    strategy: plan_line
                        .clone()
                        .unwrap_or_else(|| format!("Race candidate #{}", idx + 1)),
                    gear: active_provider_gear,
                    fitness_score: *fit,
                    oracle_ms: verdict.duration_ms,
                    metric_value: verdict.metric_value,
                    files: patches
                        .iter()
                        .map(|p| CandidatePatchFile {
                            rel_path: p.rel_path.clone(),
                            content: p.content.clone(),
                        })
                        .collect(),
                    unified_diff: diff_txt,
                });
            }
        }

        let (_best_idx, plan_line, patches, goal_verdict, fit_score) =
            eval.into_iter().next().unwrap();
        last_plan_line = plan_line.clone().or(last_plan_line);
        let _ = std::fs::write(tick_dir.join("oracle.log"), &goal_verdict.raw_output);

        // Compute candidate's full state map (relative to repo baseline)
        let mut next_state = active_state.clone();
        for p in &patches {
            record_baseline_file(
                &ctx.repo_root,
                &p.rel_path,
                &mut baseline_originals,
                &mut expected_repo_hashes,
            );
            touched_paths.insert(p.rel_path.clone());
            next_state.insert(p.rel_path.clone(), p.content.clone());
            // Ensure shadow holds winning candidate state (important when K > 1)
            shadow.write_file(&p.rel_path, &p.content)?;
        }

        // E5: A red test that stopped running or became ignored has NOT been fixed!
        if goal_verdict.built && !goal_verdict.timed_out && !baseline_failed_test_ids.is_empty() {
            let missing_red = baseline_failed_test_ids.iter().find(|id| {
                goal_verdict.ignored_tests.contains(*id)
                    || (!goal_verdict.passed_tests.contains(*id)
                        && !goal_verdict.failed_tests.contains(*id))
            });
            if let Some(missing_id) = missing_red {
                shadow.restore_state(&baseline_originals, &best_files, &touched_paths)?;
                draft_files = None;
                draft_verdict = None;
                draft_guard_verdict = None;
                *refusals_by_reason
                    .entry(RefusalReason::OracleTamper.as_str().to_string())
                    .or_insert(0) += 1;
                let tick_line = format!(
                    "REJECTED oracle-tamper (red test no longer runs: {})",
                    missing_id
                );
                let _ = audit.record("TICK_REJECTED", &format!("tick={} {}", tick, tick_line));
                run_log.push(format!(
                    "tick {}: {} — tests must not be disabled, ignored, or compiled out; keep every test running and fix the code.",
                    tick, tick_line
                ));
                append_tick_jsonl(
                    &run_dir,
                    tick,
                    effort_gear,
                    active_provider_gear,
                    &tick_line,
                    tick_prompt_tok,
                    tick_cached_tok,
                    tick_comp_tok,
                    tick_model_ms,
                    goal_verdict.duration_ms,
                    best_verdict.passed_count(),
                    best_verdict.failed_count(),
                );
                emit_event(
                    ctx,
                    &contract,
                    LoopPhase::Scar,
                    tick,
                    active_provider_gear,
                    0,
                    last_capsule_tokens,
                    0,
                    goal_verdict.duration_ms,
                    router.g3_remaining_pct(),
                    total_secrets_redacted,
                    tick_line,
                    None,
                );
                continue;
            }
        }

        // E5 + metric check helper for a candidate oracle verdict
        let oracle_meets_green = |v: &ParsedOracleVerdict| -> bool {
            let e5 = if !baseline_failed_test_ids.is_empty() {
                baseline_failed_test_ids
                    .iter()
                    .all(|id| v.passed_tests.contains(id))
            } else if baseline_did_not_build {
                v.passed_count() >= 1
            } else {
                true
            };
            let metric_ok = match &contract.metric_target {
                Some(mt) => v
                    .metric_value
                    .map(|mv| meets_metric_threshold(mv, mt))
                    .unwrap_or(false),
                None => true,
            };
            v.is_green() && e5 && metric_ok
        };

        // SPEC-4 §1.6 (Change 2): Before calling a state green, run the oracle a second time.
        // If green once and red once, it is `not stable`: tell the model and keep going.
        let first_oracle_green = oracle_meets_green(&goal_verdict);
        if first_oracle_green {
            let confirm_verdict = run_parsed_oracle(
                &shadow.workdir,
                &shadow.cargo_target_dir,
                &effective_oracle_cmd,
                contract.metric_target.as_ref(),
                &ctx.policy,
            )
            .await?;
            let _ = std::fs::write(
                tick_dir.join("oracle-confirm.log"),
                &confirm_verdict.raw_output,
            );
            if !oracle_meets_green(&confirm_verdict) {
                let unstable_fp = canonical_state_fingerprint(&baseline_originals, &next_state);
                tried_states
                    .entry(unstable_fp)
                    .or_insert_with(|| (tick, "not stable (passed once and failed once)".into()));

                fitness_history.push(FitnessPoint {
                    tick,
                    score: 0,
                    oracle_ms: goal_verdict.duration_ms + confirm_verdict.duration_ms,
                    metric_value: confirm_verdict.metric_value,
                    passed: false,
                });

                stalled += 1;
                let line = format!(
                    "not stable — tests passed once and failed once ({} failing on second run)",
                    confirm_verdict.failed_count()
                );
                if stalled < patience {
                    draft_files = Some(next_state);
                    draft_verdict = Some(confirm_verdict.clone());
                    draft_guard_verdict = None;
                } else {
                    shadow.restore_state(&baseline_originals, &best_files, &touched_paths)?;
                    draft_files = None;
                    draft_verdict = None;
                    draft_guard_verdict = None;
                    stalled = 0;
                    failure_rotation += 1;
                    effort_gear = next_effort_gear(effort_gear, &ctx.cfg);
                    if effort_gear == 3 {
                        gear3_reasoning_used = false;
                    }
                }
                let _ = audit.record("TICK_NOT_STABLE", &format!("tick={} {}", tick, line));
                run_log.push(format!(
                    "tick {}: PLAN={} -> {} — the tests passed once and failed once on the same code; fix the nondeterminism so they pass reliably.",
                    tick,
                    plan_line.as_deref().unwrap_or("patch"),
                    line
                ));
                append_tick_jsonl(
                    &run_dir,
                    tick,
                    effort_gear,
                    active_provider_gear,
                    &line,
                    tick_prompt_tok,
                    tick_cached_tok,
                    tick_comp_tok,
                    tick_model_ms,
                    goal_verdict.duration_ms + confirm_verdict.duration_ms,
                    confirm_verdict.passed_count(),
                    confirm_verdict.failed_count(),
                );
                emit_event(
                    ctx,
                    &contract,
                    LoopPhase::Scar,
                    tick,
                    active_provider_gear,
                    0,
                    last_capsule_tokens,
                    0,
                    goal_verdict.duration_ms + confirm_verdict.duration_ms,
                    router.g3_remaining_pct(),
                    total_secrets_redacted,
                    line,
                    None,
                );
                continue;
            }
        }

        // Determine if goal oracle improved enough to run the guard oracle (§6.4)
        let goal_improved = is_goal_improved(
            &goal_verdict,
            &best_verdict,
            contract.ratchet,
            contract.metric_target.as_ref(),
            best_metric,
        );

        let (guard_regressed, failed_guard_verdict) = if let Some(ref gcmd) = effective_guard_cmd {
            if goal_verdict.is_green() || goal_improved {
                let g_verdict = run_parsed_oracle(
                    &shadow.workdir,
                    &shadow.cargo_target_dir,
                    gcmd,
                    None,
                    &ctx.policy,
                )
                .await?;
                let _ = std::fs::write(tick_dir.join("guard_oracle.log"), &g_verdict.raw_output);
                let reg = has_guard_regression(
                    &g_verdict,
                    guard_baseline_built,
                    &guard_baseline_passed,
                    &guard_baseline_failed,
                    &guard_baseline_abnormal,
                );
                (reg, if reg { Some(g_verdict) } else { None })
            } else {
                (false, None)
            }
        } else if contract.ratchet == RatchetMode::Strict {
            let reg = has_guard_regression(
                &goal_verdict,
                guard_baseline_built,
                &guard_baseline_passed,
                &guard_baseline_failed,
                &guard_baseline_abnormal,
            );
            (reg, None)
        } else {
            (false, None)
        };

        let is_green_now = first_oracle_green && !guard_regressed;

        fitness_history.push(FitnessPoint {
            tick,
            score: fit_score,
            oracle_ms: goal_verdict.duration_ms,
            metric_value: goal_verdict.metric_value,
            passed: is_green_now,
        });

        if is_green_now {
            best_files = next_state;
            best_verdict = goal_verdict.clone();
            best_metric = goal_verdict.metric_value.or(best_metric);
            winning_gear = active_provider_gear;
            converged = true;
            final_passing_variants = if !tick_variants.is_empty() {
                tick_variants
            } else {
                vec![build_single_variant(
                    &baseline_originals,
                    &best_files,
                    active_provider_gear,
                    fit_score,
                    goal_verdict.duration_ms,
                    best_metric,
                    plan_line.as_deref(),
                )]
            };

            let line = format!(
                "CONVERGED tick {} ({} passed, 0 failing, {}ms)",
                tick,
                best_verdict.passed_count(),
                goal_verdict.duration_ms
            );
            run_log.push(format!("tick {}: {}", tick, line));
            append_tick_jsonl(
                &run_dir,
                tick,
                effort_gear,
                active_provider_gear,
                &line,
                tick_prompt_tok,
                tick_cached_tok,
                tick_comp_tok,
                tick_model_ms,
                goal_verdict.duration_ms,
                best_verdict.passed_count(),
                0,
            );
            audit.record(
                "LOOP_CONVERGED",
                &format!(
                    "id={} tick={} gear={:?} passed={} oracle_ms={}",
                    contract.id,
                    tick,
                    winning_gear,
                    best_verdict.passed_count(),
                    goal_verdict.duration_ms
                ),
            )?;
            emit_event(
                ctx,
                &contract,
                LoopPhase::Converged,
                tick,
                winning_gear,
                0,
                last_capsule_tokens,
                fit_score,
                goal_verdict.duration_ms,
                router.g3_remaining_pct(),
                total_secrets_redacted,
                line,
                None,
            );
            break;
        }

        // Record judged non-green state so the loop never tries it again (SPEC-4 §1.4).
        let judged_fp = canonical_state_fingerprint(&baseline_originals, &next_state);
        tried_states.entry(judged_fp).or_insert_with(|| {
            (
                tick,
                summarize_verdict_short(&goal_verdict, guard_regressed),
            )
        });

        // Check BANKED (ratchet click forward!)
        let is_banked = goal_improved && !guard_regressed;
        if is_banked {
            let fixed_delta = best_verdict
                .failed_count()
                .saturating_sub(goal_verdict.failed_count())
                .max(
                    goal_verdict
                        .passed_count()
                        .saturating_sub(best_verdict.passed_count()),
                );
            best_files = next_state;
            best_verdict = goal_verdict.clone();
            if goal_verdict.metric_value.is_some() {
                best_metric = goal_verdict.metric_value;
            }
            draft_files = None;
            draft_verdict = None;
            draft_guard_verdict = None;
            stalled = 0;
            effort_gear = 1;
            gear3_reasoning_used = false;
            winning_gear = active_provider_gear;

            // With --bank, mirror every ratchet click atomically to the working tree (§6.5)!
            if contract.bank {
                frozen.verify_repo_digest(&ctx.repo_root)?;
                let mut sorted_files: Vec<(String, String)> = best_files
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                sorted_files.sort_by(|a, b| a.0.cmp(&b.0));
                atomic_apply_with_undo(
                    &ctx.repo_root,
                    &format!("{}-bank-t{}", contract.id, tick),
                    &sorted_files,
                    &expected_repo_hashes,
                )?;
                // Refresh expected hashes so the next --bank click recognizes our own write!
                for (rel, content) in &sorted_files {
                    expected_repo_hashes.insert(
                        rel.clone(),
                        Some(blake3::hash(content.as_bytes()).to_hex().to_string()),
                    );
                }
            }

            let line = format!(
                "BANKED {} fixed, {} failing ({} passed)",
                fixed_delta,
                best_verdict.failed_count(),
                best_verdict.passed_count()
            );
            let _ = audit.record("TICK_BANKED", &format!("tick={} {}", tick, line));
            run_log.push(format!(
                "tick {}: PLAN={} -> {}",
                tick,
                plan_line.as_deref().unwrap_or("patch"),
                line
            ));
            append_tick_jsonl(
                &run_dir,
                tick,
                effort_gear,
                active_provider_gear,
                &line,
                tick_prompt_tok,
                tick_cached_tok,
                tick_comp_tok,
                tick_model_ms,
                goal_verdict.duration_ms,
                best_verdict.passed_count(),
                best_verdict.failed_count(),
            );
            emit_event(
                ctx,
                &contract,
                LoopPhase::Select,
                tick,
                active_provider_gear,
                0,
                last_capsule_tokens,
                fit_score,
                goal_verdict.duration_ms,
                router.g3_remaining_pct(),
                total_secrets_redacted,
                line,
                None,
            );
            continue;
        }

        // Neither green nor banked: check draft progress vs patience (§5)
        let progressed =
            goal_verdict.draft_score() > active_verdict.draft_score() && !guard_regressed;
        if progressed {
            stalled = 0;
        } else {
            stalled += 1;
        }

        if stalled < patience {
            let why = if guard_regressed {
                "guard regression — keeping draft for repair".to_string()
            } else if !goal_verdict.built {
                format!(
                    "build failed ({} errors) — keeping draft",
                    goal_verdict.compile_errors
                )
            } else {
                format!(
                    "{} passed, {} failing (stalled {}/{})",
                    goal_verdict.passed_count(),
                    goal_verdict.failed_count(),
                    stalled,
                    patience
                )
            };
            draft_files = Some(next_state);
            draft_verdict = Some(goal_verdict.clone());
            draft_guard_verdict = failed_guard_verdict;
            let line = format!("DRAFT {}", why);
            run_log.push(format!(
                "tick {}: PLAN={} -> {}",
                tick,
                plan_line.as_deref().unwrap_or("patch"),
                line
            ));
            append_tick_jsonl(
                &run_dir,
                tick,
                effort_gear,
                active_provider_gear,
                &line,
                tick_prompt_tok,
                tick_cached_tok,
                tick_comp_tok,
                tick_model_ms,
                goal_verdict.duration_ms,
                goal_verdict.passed_count(),
                goal_verdict.failed_count(),
            );
            emit_event(
                ctx,
                &contract,
                LoopPhase::Scar,
                tick,
                active_provider_gear,
                0,
                last_capsule_tokens,
                0,
                goal_verdict.duration_ms,
                router.g3_remaining_pct(),
                total_secrets_redacted,
                line,
                None,
            );
        } else {
            // Patience exhausted -> record one structured scar (§6.11), revert shadow to best, gear up!
            let first_test = goal_verdict
                .failed_tests
                .iter()
                .next()
                .cloned()
                .unwrap_or_else(|| "build".into());
            let first_assertion = goal_verdict
                .failure_sections
                .values()
                .next()
                .and_then(|s| s.lines().find(|l| !l.trim().is_empty()))
                .unwrap_or("failed")
                .to_string();
            let scar_lesson = format!(
                "test={} | plan={} | err={}",
                first_test,
                last_plan_line.as_deref().unwrap_or("n/a"),
                first_assertion
            );
            let sig = ScarStore::hash_error(&target_rel, &scar_lesson);
            let _ = scars.record_scar(&target_rel, &sig, &scar_lesson, "draft_revert");

            shadow.restore_state(&baseline_originals, &best_files, &touched_paths)?;
            draft_files = None;
            draft_verdict = None;
            draft_guard_verdict = None;
            stalled = 0;
            failure_rotation += 1;
            effort_gear = next_effort_gear(effort_gear, &ctx.cfg);
            if effort_gear == 3 {
                gear3_reasoning_used = false;
            }

            let line = format!(
                "REVERTED after {} stalled tick(s) -> gear {}",
                patience, effort_gear
            );
            let _ = audit.record("TICK_REVERTED", &format!("tick={} {}", tick, line));
            run_log.push(format!("tick {}: {}", tick, line));
            append_tick_jsonl(
                &run_dir,
                tick,
                effort_gear,
                active_provider_gear,
                &line,
                tick_prompt_tok,
                tick_cached_tok,
                tick_comp_tok,
                tick_model_ms,
                goal_verdict.duration_ms,
                best_verdict.passed_count(),
                best_verdict.failed_count(),
            );
            emit_event(
                ctx,
                &contract,
                LoopPhase::Scar,
                tick,
                active_provider_gear,
                0,
                last_capsule_tokens,
                0,
                goal_verdict.duration_ms,
                router.g3_remaining_pct(),
                total_secrets_redacted,
                line,
                None,
            );
        }
    }

    // Finalize outcome & receipt (§5, §6.10)
    let outcome = if converged {
        LoopOutcome::Green
    } else {
        LoopOutcome::NotConverged
    };

    if converged {
        frozen.verify_repo_digest(&ctx.repo_root)?;
    }

    let mut winning_files: Vec<CandidatePatchFile> = best_files
        .iter()
        .map(|(k, v)| CandidatePatchFile {
            rel_path: k.clone(),
            content: v.clone(),
        })
        .collect();
    winning_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let files_changed: Vec<String> = if converged || contract.bank {
        winning_files.iter().map(|f| f.rel_path.clone()).collect()
    } else {
        Vec::new()
    };

    let base_map_for_diff: HashMap<String, String> = baseline_originals
        .iter()
        .map(|(k, v)| (k.clone(), v.clone().unwrap_or_default()))
        .collect();
    let patch_list_for_diff: Vec<FilePatch> = winning_files
        .iter()
        .map(|f| FilePatch {
            rel_path: f.rel_path.clone(),
            content: f.content.clone(),
        })
        .collect();
    let final_diff = if !patch_list_for_diff.is_empty() {
        multi_unified_diff(&base_map_for_diff, &patch_list_for_diff)
    } else {
        String::new()
    };
    let _ = std::fs::write(run_dir.join("final.diff"), &final_diff);

    let receipt = RunReceipt {
        outcome,
        takt_version: env!("CARGO_PKG_VERSION").into(),
        run_id: contract.id.clone(),
        model: observed_model,
        endpoint_host,
        oracle: contract.oracle_cmd.clone(),
        guard: contract.guard_cmd.clone(),
        ratchet: contract.ratchet,
        ticks: ticks_executed,
        failing_before: baseline_goal.failed_count(),
        failing_after: best_verdict.failed_count(),
        passed_before: baseline_goal.passed_count(),
        passed_after: best_verdict.passed_count(),
        files_changed,
        elapsed_ms: start_instant.elapsed().as_millis() as u64,
        frozen_digest: frozen.digest.clone(),
        prompt_tokens_total,
        cached_tokens_total,
        completion_tokens_total,
        refusals_by_reason,
        looks: looks_used,
        set_aside,
        contract: contract.contract_meta.clone(),
    };
    write_receipt_files(&ctx.repo_root, &contract, &receipt)?;

    let primary_code = if converged {
        best_files.get(&target_rel).cloned()
    } else {
        None
    };

    let last_msg = if converged {
        format!(
            "PASS ({} ms, {} passed)",
            best_verdict.duration_ms,
            best_verdict.passed_count()
        )
    } else {
        format_failures_for_capsule(&best_verdict, 0, 8)
    };

    Ok(LoopResult {
        contract_id: contract.id.clone(),
        outcome,
        converged,
        ticks: ticks_executed,
        winning_gear,
        winning_code: primary_code,
        winning_files: if converged { winning_files } else { Vec::new() },
        passing_variants: final_passing_variants,
        unified_diff: final_diff,
        last_oracle_output: last_msg,
        checkpoint_sha,
        fitness_history,
        best_metric,
        capsule_tokens_last: last_capsule_tokens,
        tokens_saved_estimate: cached_tokens_total,
        scars_applied: 0,
        secrets_redacted: total_secrets_redacted,
        web_facts_used: Vec::new(),
        receipt,
        stuck_reason,
        expected_repo_hashes,
    })
}

fn is_path_in_editable_scope(rel_path: &str, target_rel: &str, scopes: &[String]) -> bool {
    let norm_owned = rel_path.trim().replace('\\', "/");
    let norm = norm_owned.trim_start_matches("./");
    let target_owned = target_rel.trim().replace('\\', "/");
    let target_norm = target_owned.trim_start_matches("./");
    if norm == target_norm {
        return true;
    }
    scopes.iter().any(|pat| {
        let p_owned = pat.trim().replace('\\', "/");
        let p = p_owned.trim_start_matches("./");
        !p.is_empty() && simple_glob_match(p, norm)
    })
}

fn validate_model_response(
    resp: &takt_router::ModelResponse,
    target_rel: &str,
    editable_scopes: &[String],
    current_originals: &HashMap<String, String>,
    repo_root: &Path,
    frozen: &FrozenSet,
) -> std::result::Result<(Option<String>, Vec<FilePatch>), (RefusalReason, String)> {
    // 1. empty-response
    if resp.content.trim().is_empty() {
        let note = if resp.reasoning_content.is_some() {
            "empty content (answer stranded in reasoning_content)"
        } else {
            "empty content"
        };
        return Err((RefusalReason::EmptyResponse, note.into()));
    }

    // 2. truncated (after already retrying once with doubled max_tokens)
    if resp.finish_reason == "length" {
        return Err((
            RefusalReason::Truncated,
            "response hit max_tokens length limit".into(),
        ));
    }

    // 3. parse edit blocks -> no-edits
    let plan = parse_edit_plan(target_rel, &resp.content)?;

    // 4-6. path-escape, out-of-scope (E4), oracle-tamper (frozen files), search-miss,
    // search-ambiguous, destructive-rewrite
    let patches = apply_strict_plan_scoped(
        &plan,
        current_originals,
        repo_root,
        |p| frozen.is_frozen_file(p),
        |p| is_path_in_editable_scope(p, target_rel, editable_scopes),
    )?;

    // 7. Inline Rust test tamper check (§6.3)
    for p in &patches {
        if p.rel_path.ends_with(".rs")
            && let Err(msg) = frozen.verify_inline_tests_intact(&p.rel_path, &p.content)
        {
            return Err((RefusalReason::OracleTamper, msg));
        }
    }

    // 8. Stage-1 differential AST Syntax gate (WO-002 E1):
    // Count syntax errors on the file version the edit was applied to (0 for a new file)
    // and refuse only when the result has strictly more errors.
    for p in &patches {
        let before_errors = if let Some(orig) = current_originals.get(&p.rel_path) {
            verify_syntax(Path::new(&p.rel_path), orig).errors
        } else {
            let abs = repo_root.join(&p.rel_path);
            if abs.exists() {
                let orig = std::fs::read_to_string(&abs).unwrap_or_default();
                verify_syntax(Path::new(&p.rel_path), &orig).errors
            } else {
                Vec::new()
            }
        };
        let after = verify_syntax(Path::new(&p.rel_path), &p.content);
        if after.errors.len() > before_errors.len() {
            let chosen = after
                .errors
                .iter()
                .find(|ae| !before_errors.iter().any(|be| be.message == ae.message))
                .or_else(|| after.errors.first());
            let msg = chosen
                .map(|e| format!("{}:{}:{}: {}", p.rel_path, e.line, e.col, e.message))
                .unwrap_or_else(|| format!("syntax error in {}", p.rel_path));
            return Err((RefusalReason::Syntax, msg));
        }
    }

    Ok((plan.plan_line, patches))
}

fn is_goal_improved(
    cand: &ParsedOracleVerdict,
    best: &ParsedOracleVerdict,
    ratchet: RatchetMode,
    metric_target: Option<&MetricTarget>,
    best_metric: Option<f64>,
) -> bool {
    if !cand.built || cand.timed_out {
        return false;
    }
    if let Some(mt) = metric_target {
        if !cand.is_green() {
            return false;
        }
        return match (cand.metric_value, best_metric) {
            (Some(v), Some(inc)) => is_metric_better(v, inc, mt.direction),
            (Some(_), None) => true,
            _ => false,
        };
    }

    // Transition from unbuildable baseline to building state with any passing tests
    if !best.built && cand.built {
        return cand.passed_count() > 0 || cand.is_green();
    }

    match ratchet {
        RatchetMode::Strict => {
            if !cand.failed_tests.is_empty() || !best.failed_tests.is_empty() {
                // Proper subset: something fixed, nothing new broke!
                cand.failed_tests.len() < best.failed_tests.len()
                    && cand.failed_tests.is_subset(&best.failed_tests)
            } else {
                cand.failed_count() < best.failed_count()
            }
        }
        RatchetMode::Net => cand.passed_count() > best.passed_count(),
    }
}

fn has_guard_regression(
    verdict: &ParsedOracleVerdict,
    guard_baseline_built: bool,
    guard_baseline_passed: &HashSet<String>,
    guard_baseline_failed: &HashSet<String>,
    guard_baseline_abnormal: &HashSet<String>,
) -> bool {
    if verdict.timed_out || !verdict.built {
        return true;
    }
    // Any binary that ended abnormally now and did NOT end abnormally in the guard baseline is a regression.
    if verdict
        .abnormal_binaries
        .iter()
        .any(|b| !guard_baseline_abnormal.contains(b))
    {
        return true;
    }
    if !guard_baseline_built {
        // Guard didn't build at baseline: must build and exit 0
        return verdict.exit_code != Some(0);
    }
    // WO-002 E7(b):
    // 1. Any guard test that fails now and did NOT fail in the guard baseline
    for test_id in &verdict.failed_tests {
        if !guard_baseline_failed.contains(test_id) {
            return true;
        }
    }
    // 2. Any test that passed in the guard baseline and is missing (or failed/ignored) now,
    // except a test in a binary that was already ending abnormally in the guard baseline and
    // ended abnormally again before printing all its tests (SPEC-4 §3.5 Change 2).
    for test_id in guard_baseline_passed {
        if !verdict.passed_tests.contains(test_id) {
            let bin = test_id.split("::").next().unwrap_or("");
            let pre_abnormal_still_aborting = guard_baseline_abnormal.contains(bin)
                && verdict.abnormal_binaries.iter().any(|b| b == bin)
                && !verdict.failed_tests.contains(test_id)
                && !verdict.ignored_tests.contains(test_id);
            if !pre_abnormal_still_aborting {
                return true;
            }
        }
    }
    false
}

fn next_effort_gear(current: u8, cfg: &TaktConfig) -> u8 {
    let has_cloud = !cfg.general.sovereign
        && (cfg.gearbox.gear3_frontier.is_some() || cfg.gearbox.gear2_fast.is_some());
    let max_gear = if has_cloud { 5 } else { 4 };
    if current < max_gear { current + 1 } else { 2 }
}

fn select_provider_gear(
    cfg: &TaktConfig,
    effort_gear: u8,
    force_escalate: bool,
    router: &mut GearboxRouter,
) -> Gear {
    if (force_escalate || effort_gear >= 5) && !cfg.general.sovereign {
        let dec = router.select_gear(None, true, 1);
        return dec.gear;
    }
    Gear::G1Local
}

fn canonical_state_fingerprint(
    baseline_originals: &HashMap<String, Option<String>>,
    state: &HashMap<String, String>,
) -> String {
    let mut entries: Vec<(&str, String)> = Vec::new();
    for (rel, content) in state {
        let cur_lf = content.replace("\r\n", "\n");
        let base_lf = baseline_originals
            .get(rel)
            .and_then(|o| o.as_ref())
            .map(|s| s.replace("\r\n", "\n"));
        if base_lf.as_deref() != Some(cur_lf.as_str()) {
            entries.push((rel.as_str(), cur_lf));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let mut hasher = blake3::Hasher::new();
    for (rel, cur_lf) in entries {
        hasher.update(rel.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(cur_lf.as_bytes());
        hasher.update(&[0u8]);
    }
    hasher.finalize().to_hex().to_string()
}

fn summarize_verdict_short(verdict: &ParsedOracleVerdict, guard_regressed: bool) -> String {
    if verdict.timed_out {
        "oracle timed out".into()
    } else if !verdict.built {
        format!(
            "build failed ({} compiler error(s))",
            verdict.compile_errors
        )
    } else if guard_regressed {
        "guard regression".into()
    } else if !verdict.abnormal_binaries.is_empty() && verdict.failed_tests.is_empty() {
        format!("process ended abnormally (exit={:?})", verdict.exit_code)
    } else {
        format!(
            "{} passed, {} failing",
            verdict.passed_count(),
            verdict.failed_count()
        )
    }
}

fn record_baseline_file(
    repo_root: &Path,
    rel: &str,
    originals: &mut HashMap<String, Option<String>>,
    hashes: &mut HashMap<String, Option<String>>,
) {
    if originals.contains_key(rel) {
        return;
    }
    let abs = repo_root.join(rel);
    if abs.exists() {
        let content = std::fs::read_to_string(&abs).ok();
        let hash = std::fs::read(&abs)
            .ok()
            .map(|b| blake3::hash(&b).to_hex().to_string());
        originals.insert(rel.to_string(), content);
        hashes.insert(rel.to_string(), hash);
    } else {
        originals.insert(rel.to_string(), None);
        hashes.insert(rel.to_string(), None);
    }
}

fn patches_diff_lines(originals: &HashMap<String, String>, patches: &[FilePatch]) -> usize {
    patches
        .iter()
        .map(|p| {
            let orig = originals.get(&p.rel_path).map(String::as_str).unwrap_or("");
            let (a, d) = compute_diff_stats(orig, &p.content);
            a + d
        })
        .sum()
}

fn build_single_variant(
    baseline_originals: &HashMap<String, Option<String>>,
    best_files: &HashMap<String, String>,
    gear: Gear,
    fit: u64,
    oracle_ms: u128,
    metric: Option<f64>,
    plan: Option<&str>,
) -> CandidateVariant {
    let origs: HashMap<String, String> = baseline_originals
        .iter()
        .map(|(k, v)| (k.clone(), v.clone().unwrap_or_default()))
        .collect();
    let mut patches: Vec<FilePatch> = best_files
        .iter()
        .map(|(k, v)| FilePatch {
            rel_path: k.clone(),
            content: v.clone(),
        })
        .collect();
    patches.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let diff = multi_unified_diff(&origs, &patches);
    CandidateVariant {
        race_index: 0,
        strategy: plan.unwrap_or("Verified edit").to_string(),
        gear,
        fitness_score: fit,
        oracle_ms,
        metric_value: metric,
        files: patches
            .into_iter()
            .map(|p| CandidatePatchFile {
                rel_path: p.rel_path,
                content: p.content,
            })
            .collect(),
        unified_diff: diff,
    }
}

fn extract_endpoint_host(endpoint: &str) -> String {
    url::Url::parse(endpoint)
        .ok()
        .and_then(|u| {
            let h = u.host_str()?.to_string();
            Some(match u.port() {
                Some(p) => format!("{}:{}", h, p),
                None => h,
            })
        })
        .unwrap_or_else(|| endpoint.to_string())
}

fn write_receipt_files(
    repo_root: &Path,
    contract: &LoopContract,
    receipt: &RunReceipt,
) -> Result<()> {
    let json = serde_json::to_string_pretty(receipt)?;
    let run_dir = repo_root.join(".takt").join("runs").join(&contract.id);
    std::fs::create_dir_all(&run_dir)?;
    std::fs::write(run_dir.join("receipt.json"), &json)?;

    if let Some(ref custom_path) = contract.receipt_path {
        let p = Path::new(custom_path);
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            repo_root.join(p)
        };
        if let Some(parent) = abs.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&abs, &json)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn append_tick_jsonl(
    run_dir: &Path,
    tick: usize,
    effort_gear: u8,
    provider_gear: Gear,
    outcome: &str,
    prompt_tokens: usize,
    cached_tokens: usize,
    completion_tokens: usize,
    model_ms: u128,
    oracle_ms: u128,
    passed: usize,
    failed: usize,
) {
    let row = serde_json::json!({
        "ts": Utc::now().to_rfc3339(),
        "tick": tick,
        "effort_gear": effort_gear,
        "provider_gear": provider_gear.short(),
        "outcome": outcome,
        "prompt_tokens": prompt_tokens,
        "cached_tokens": cached_tokens,
        "completion_tokens": completion_tokens,
        "model_ms": model_ms,
        "oracle_ms": oracle_ms,
        "passed": passed,
        "failed": failed,
    });
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(run_dir.join("ticks.jsonl"))
    {
        let _ = writeln!(f, "{}", row);
    }
}

/// Atomically applies one or more verified candidate patch files after PolicyGate verification
/// and checking baseline hashes so external human edits are never overwritten silently (§6.6).
pub async fn apply_winning_files_checked(
    repo_root: &Path,
    run_id: &str,
    files: &[CandidatePatchFile],
    expected_hashes: &HashMap<String, Option<String>>,
) -> Result<()> {
    let pairs: Vec<(String, String)> = files
        .iter()
        .map(|f| (f.rel_path.clone(), f.content.clone()))
        .collect();
    atomic_apply_with_undo(repo_root, run_id, &pairs, expected_hashes)
}

/// Atomically applies one or more verified candidate patch files after PolicyGate verification,
/// recording `.takt/undo/<run-id>/` backups for `takt undo`.
pub async fn apply_winning_files(repo_root: &Path, files: &[CandidatePatchFile]) -> Result<()> {
    let run_id = format!("apply-{}", Utc::now().timestamp_millis());
    let empty_expected = HashMap::new();
    apply_winning_files_checked(repo_root, &run_id, files, &empty_expected).await
}

/// Backwards-compatible single-file patch applier.
pub async fn apply_winning_code(repo_root: &Path, target_rel_path: &str, code: &str) -> Result<()> {
    apply_winning_files(
        repo_root,
        &[CandidatePatchFile {
            rel_path: target_rel_path.to_string(),
            content: code.to_string(),
        }],
    )
    .await
}

#[allow(clippy::too_many_arguments)]
fn emit_event(
    ctx: &EngineContext,
    contract: &LoopContract,
    phase: LoopPhase,
    tick: usize,
    gear: Gear,
    active_races: usize,
    capsule_tokens: usize,
    fitness_score: u64,
    oracle_ms: u128,
    g3_remaining_pct: usize,
    secrets_redacted: usize,
    message: String,
    diff_preview: Option<String>,
) {
    ctx.emit(LoopEvent {
        timestamp: Utc::now(),
        loop_id: contract.id.clone(),
        target_file: contract.target_file.clone(),
        phase,
        tick,
        max_ticks: contract.max_ticks,
        gear,
        active_races,
        capsule_tokens,
        capsule_budget: ctx.cfg.gearbox.capsule_token_budget,
        fitness_score,
        oracle_ms,
        g3_remaining_pct,
        secrets_redacted,
        message,
        diff_preview,
    });
}
