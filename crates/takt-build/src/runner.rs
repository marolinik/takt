//! Outer-loop build orchestration (`takt build`, SPEC §§2, 3, 5, 7).

use crate::asked::{ASKED_FORMAT_ID, AskedLog, AskedRecord, AskedSlotGuard};
use crate::model::{
    Answer, AnswersDecision, BuildPhase, BuildRecord, ConfirmationMeta, Counts, CriteriaDecision,
    CriterionRecord, DisputedCaseRecord, PlanStep, ProbeRecord, Question, RepairAttempt,
    RepairRecord, SetAsideEntry, StepRecord, UatMeta, VerdictRecord, build_root_dir, make_build_id,
    now_rfc3339_utc, render_report_md, save_record,
};
use crate::prompts::{
    append_correction, build_check_messages, build_criteria_messages, build_plan_messages,
    build_questions_messages, build_uat_messages, build_uat_refill_messages, extract_json_object,
    extract_rust_code_block, render_context_md,
};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use takt_core::{Gear, LoopContract, LoopOutcome, PolicyConfig, RatchetMode, TaktConfig};
use takt_engine::{EngineContext, apply_winning_files_checked, run_loop};
use takt_router::{ChatMessage, GearboxRouter, ModelResponse};
use takt_sec::SovereignGuard;
use takt_uat::{RunSummary, SetFilter, StepActual, UatCase, UatCriterion, UatDoc, UatRunReport};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;

/// Error differentiating pre-flight refusal (exit 3) from runtime failure (exit 1).
#[derive(Debug)]
pub enum BuildStartError {
    Refused(String),
    Other(anyhow::Error),
}

impl From<anyhow::Error> for BuildStartError {
    fn from(e: anyhow::Error) -> Self {
        Self::Other(e)
    }
}

/// Callback / interaction interface allowing CLI (`--auto` or terminal) and `takt admin`
/// to share the exact same build state machine.
pub trait BuildInteraction: Send + Sync {
    fn on_phase(&self, _phase: BuildPhase, _msg: &str) {}
    fn on_step_done(&self, _step: &StepRecord, _elapsed_secs: f64) {}
    fn is_auto(&self) -> bool;
    fn approved_by_label(&self) -> &'static str {
        if self.is_auto() { "auto" } else { "person" }
    }
    fn ask_answers<'a>(
        &'a self,
        rec: &'a BuildRecord,
    ) -> Pin<Box<dyn Future<Output = Result<AnswersDecision>> + Send + 'a>>;
    fn review_criteria<'a>(
        &'a self,
        rec: &'a BuildRecord,
        round: usize,
    ) -> Pin<Box<dyn Future<Output = Result<CriteriaDecision>> + Send + 'a>>;
}

/// Non-interactive `--auto` mode: accepts every default answer and accepts criteria immediately.
pub struct AutoInteraction {
    pub quiet_progress: bool,
}

impl AutoInteraction {
    pub fn cli() -> Self {
        Self {
            quiet_progress: false,
        }
    }

    pub fn silent() -> Self {
        Self {
            quiet_progress: true,
        }
    }
}

impl BuildInteraction for AutoInteraction {
    fn on_phase(&self, phase: BuildPhase, msg: &str) {
        if !self.quiet_progress {
            println!("[{}] {}", phase.as_str(), msg);
        }
    }

    fn on_step_done(&self, step: &StepRecord, elapsed_secs: f64) {
        if !self.quiet_progress {
            println!(
                "  step {} [{}]: {} ({:.1}s)",
                step.id,
                step.criteria.join(","),
                step.result,
                elapsed_secs
            );
        }
    }

    fn is_auto(&self) -> bool {
        true
    }

    fn ask_answers<'a>(
        &'a self,
        rec: &'a BuildRecord,
    ) -> Pin<Box<dyn Future<Output = Result<AnswersDecision>> + Send + 'a>> {
        let mut map = BTreeMap::new();
        for q in &rec.questions {
            map.insert(q.id.clone(), q.default.clone());
        }
        Box::pin(async move { Ok(AnswersDecision::Provided(map)) })
    }

    fn review_criteria<'a>(
        &'a self,
        _rec: &'a BuildRecord,
        _round: usize,
    ) -> Pin<Box<dyn Future<Output = Result<CriteriaDecision>> + Send + 'a>> {
        Box::pin(async move { Ok(CriteriaDecision::Accept) })
    }
}

/// Interactive CLI terminal mode.
pub struct TerminalInteraction;

impl BuildInteraction for TerminalInteraction {
    fn on_phase(&self, phase: BuildPhase, msg: &str) {
        println!("[{}] {}", phase.as_str(), msg);
    }

    fn on_step_done(&self, step: &StepRecord, elapsed_secs: f64) {
        println!(
            "  step {} [{}]: {} ({:.1}s)",
            step.id,
            step.criteria.join(","),
            step.result,
            elapsed_secs
        );
    }

    fn is_auto(&self) -> bool {
        false
    }

    fn ask_answers<'a>(
        &'a self,
        rec: &'a BuildRecord,
    ) -> Pin<Box<dyn Future<Output = Result<AnswersDecision>> + Send + 'a>> {
        let questions = rec.questions.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let mut answers = BTreeMap::new();
                println!("\nClarifying questions (press Enter to accept the proposed answer):");
                for q in &questions {
                    println!("  {}: {}", q.id, q.text);
                    print!("  [{}]: ", q.default);
                    let _ = io::stdout().flush();
                    let mut line = String::new();
                    if io::stdin().read_line(&mut line)? == 0 {
                        answers.insert(q.id.clone(), q.default.clone());
                        continue;
                    }
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        answers.insert(q.id.clone(), q.default.clone());
                    } else {
                        answers.insert(q.id.clone(), trimmed.to_string());
                    }
                }
                Ok(AnswersDecision::Provided(answers))
            })
            .await?
        })
    }

    fn review_criteria<'a>(
        &'a self,
        rec: &'a BuildRecord,
        round: usize,
    ) -> Pin<Box<dyn Future<Output = Result<CriteriaDecision>> + Send + 'a>> {
        let criteria = rec.criteria.clone();
        let program = rec.name.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                println!("\nAcceptance criteria for `{program}`:");
                for (idx, c) in criteria.iter().enumerate() {
                    println!("  {}. [{}] {}", idx + 1, c.id, c.text);
                }
                if round >= 3 {
                    print!("\nPress Enter/a to accept, or 'stop' to cancel (max correction rounds reached): ");
                } else {
                    print!("\nPress Enter/a to accept, type one sentence to correct, or 'stop' to cancel: ");
                }
                let _ = io::stdout().flush();
                let mut line = String::new();
                if io::stdin().read_line(&mut line)? == 0 {
                    return Ok(CriteriaDecision::Stop);
                }
                let t = line.trim();
                if t.is_empty() || t.eq_ignore_ascii_case("a") || t.eq_ignore_ascii_case("accept") || t.eq_ignore_ascii_case("y") || t.eq_ignore_ascii_case("yes") {
                    Ok(CriteriaDecision::Accept)
                } else if t.eq_ignore_ascii_case("s") || t.eq_ignore_ascii_case("stop") || t.eq_ignore_ascii_case("q") {
                    Ok(CriteriaDecision::Stop)
                } else {
                    Ok(CriteriaDecision::Correct(t.to_string()))
                }
            })
            .await?
        })
    }
}

pub fn gear_name_to_enum(name: &str) -> Result<Gear> {
    match name {
        "gear1_local" => Ok(Gear::G1Local),
        "gear2_fast" => Ok(Gear::G2FastCloud),
        "gear3_frontier" => Ok(Gear::G3Frontier),
        other => anyhow::bail!("unknown gear `{other}`"),
    }
}

/// Validates configured gears and sovereign constraints for BOTH roles BEFORE any model call.
pub fn validate_sovereign_and_gears(cfg: &TaktConfig) -> Result<(), String> {
    for (role, gear_name) in [
        ("analyst", cfg.build.analyst.as_str()),
        ("builder", cfg.build.builder.as_str()),
    ] {
        let ep = cfg
            .gear_endpoint(gear_name)
            .map_err(|e| format!("refused ({role} gear `{gear_name}`): {e}"))?;
        SovereignGuard::check_endpoint(&ep.endpoint, cfg.general.sovereign)
            .map_err(|e| format!("refused ({role} gear `{gear_name}`): {e}"))?;
    }
    Ok(())
}

/// Validates that the build directory holds nothing other than `.takt/` and (optionally)
/// the specification file itself (SPEC §2).
pub fn validate_build_folder(dir: &Path, spec_file_path: Option<&Path>) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    if !dir.is_dir() {
        return Err(format!(
            "refused: build target `{}` exists and is not a directory",
            dir.display()
        ));
    }
    let spec_canon = spec_file_path.and_then(|p| p.canonicalize().ok());
    let spec_name_in_dir = spec_file_path.and_then(|p| {
        let parent_same = p.parent().and_then(|d| d.canonicalize().ok()) == dir.canonicalize().ok();
        if parent_same {
            p.file_name().map(|n| n.to_os_string())
        } else {
            None
        }
    });

    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("refused: cannot read folder `{}`: {e}", dir.display()))?;
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let fname = entry.file_name();
        if fname == ".takt" {
            continue;
        }
        if let Some(ref sn) = spec_name_in_dir
            && &fname == sn
        {
            continue;
        }
        if let Some(ref sc) = spec_canon
            && entry.path().canonicalize().ok().as_ref() == Some(sc)
        {
            continue;
        }
        return Err(format!(
            "refused: build folder `{}` is not empty (contains `{}`)",
            dir.display(),
            fname.to_string_lossy()
        ));
    }
    Ok(())
}

/// Validates a program name per SPEC §8 (`1..=32` of `a-z`, `0-9`, `-`, `_`, starting with `a-z`).
pub fn is_valid_program_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

pub fn sanitize_program_name(raw: &str) -> Option<String> {
    let mut s = String::new();
    for ch in raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '-' || lower == '_' {
            s.push(lower);
        } else if lower.is_whitespace() {
            s.push('-');
        }
    }
    let trimmed = s.trim_matches(|c| c == '-' || c == '_').to_string();
    let mut candidate = if trimmed.starts_with(|c: char| c.is_ascii_lowercase()) {
        trimmed
    } else if !trimmed.is_empty() {
        format!("p-{trimmed}")
    } else {
        return None;
    };
    candidate.truncate(32);
    if is_valid_program_name(&candidate) {
        Some(candidate)
    } else {
        None
    }
}

fn clean_path_str(p: &Path) -> String {
    let s = p.to_string_lossy();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

fn absolute_clean(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|d| d.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    };
    PathBuf::from(clean_path_str(&abs))
}

fn builder_config_for(cfg: &TaktConfig) -> Result<TaktConfig> {
    let builder_gear = cfg.build.builder.clone();
    let ep = cfg.gear_endpoint(&builder_gear)?.clone();
    let mut bcfg = cfg.clone();
    bcfg.gearbox.gear1_local = ep;
    bcfg.gearbox.gear2_fast = None;
    bcfg.gearbox.gear3_frontier = None;
    bcfg.git.shadow_refs = false;
    bcfg.git.auto_mine_scars = false;
    bcfg.gear1_credential_override = Some(builder_gear);
    Ok(bcfg)
}

/// Starts a fresh build: validates folder + sovereign/gears, initializes `.takt/build/<id>/`,
/// and runs the build state machine to completion.
#[allow(clippy::too_many_arguments)]
pub async fn start_new_build(
    project_dir: &Path,
    spec_text: &str,
    spec_file_path: Option<&Path>,
    explicit_name: Option<&str>,
    cfg: &TaktConfig,
    policy: &PolicyConfig,
    interaction: &dyn BuildInteraction,
) -> std::result::Result<BuildRecord, BuildStartError> {
    start_new_build_with_exe(
        project_dir,
        spec_text,
        spec_file_path,
        explicit_name,
        cfg,
        policy,
        interaction,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn start_new_build_with_exe(
    project_dir: &Path,
    spec_text: &str,
    spec_file_path: Option<&Path>,
    explicit_name: Option<&str>,
    cfg: &TaktConfig,
    policy: &PolicyConfig,
    interaction: &dyn BuildInteraction,
    takt_exe: Option<&Path>,
) -> std::result::Result<BuildRecord, BuildStartError> {
    validate_build_folder(project_dir, spec_file_path).map_err(BuildStartError::Refused)?;
    validate_sovereign_and_gears(cfg).map_err(BuildStartError::Refused)?;

    let abs_dir = absolute_clean(project_dir);
    std::fs::create_dir_all(&abs_dir).map_err(|e| BuildStartError::Other(e.into()))?;

    let id = make_build_id(spec_text);
    let initial_name = explicit_name
        .and_then(sanitize_program_name)
        .or_else(|| {
            abs_dir
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(sanitize_program_name)
        })
        .unwrap_or_else(|| "app".into());

    let mut rec = BuildRecord::new(id.clone(), initial_name, &abs_dir, spec_text, cfg)?;
    let bdir = build_root_dir(&abs_dir, &id);
    std::fs::create_dir_all(bdir.join("steps")).map_err(|e| BuildStartError::Other(e.into()))?;
    std::fs::write(bdir.join("spec.md"), spec_text)
        .map_err(|e| BuildStartError::Other(e.into()))?;
    save_record(&abs_dir, &rec)?;

    drive_build_with_exe(
        &abs_dir,
        spec_text,
        explicit_name.is_some(),
        &mut rec,
        cfg,
        policy,
        interaction,
        takt_exe,
    )
    .await
    .map_err(BuildStartError::Other)?;
    Ok(rec)
}

/// Prepares `.takt/build/<id>/` synchronously (used by `takt admin` `POST /api/builds` so it
/// can return `201 {"id": "..."}` immediately and then drive the build in a background task).
pub fn prepare_new_build(
    project_dir: &Path,
    spec_text: &str,
    explicit_name: &str,
    cfg: &TaktConfig,
) -> std::result::Result<(PathBuf, BuildRecord), BuildStartError> {
    validate_build_folder(project_dir, None).map_err(BuildStartError::Refused)?;
    validate_sovereign_and_gears(cfg).map_err(BuildStartError::Refused)?;

    let abs_dir = absolute_clean(project_dir);
    std::fs::create_dir_all(&abs_dir).map_err(|e| BuildStartError::Other(e.into()))?;

    let id = make_build_id(spec_text);
    let name = sanitize_program_name(explicit_name).unwrap_or_else(|| "app".into());
    let rec = BuildRecord::new(id.clone(), name, &abs_dir, spec_text, cfg)?;
    let bdir = build_root_dir(&abs_dir, &id);
    std::fs::create_dir_all(bdir.join("steps")).map_err(|e| BuildStartError::Other(e.into()))?;
    std::fs::write(bdir.join("spec.md"), spec_text)
        .map_err(|e| BuildStartError::Other(e.into()))?;
    save_record(&abs_dir, &rec)?;
    Ok((abs_dir, rec))
}

/// Resumes an existing build record from after its last finished phase.
pub async fn resume_existing_build(
    project_dir: &Path,
    id: Option<&str>,
    cfg: &TaktConfig,
    policy: &PolicyConfig,
    interaction: &dyn BuildInteraction,
) -> std::result::Result<BuildRecord, BuildStartError> {
    validate_sovereign_and_gears(cfg).map_err(BuildStartError::Refused)?;
    let abs_dir = absolute_clean(project_dir);
    let (bdir, mut rec) = crate::model::load_record(&abs_dir, id)?;
    if rec.phase == BuildPhase::Accepted || rec.phase == BuildPhase::NotAccepted {
        return Ok(rec);
    }
    let spec_text = std::fs::read_to_string(bdir.join("spec.md"))
        .with_context(|| format!("missing spec.md in {}", bdir.display()))?;
    if rec.phase == BuildPhase::Stopped {
        rec.stop_reason = None;
    }
    drive_build(
        &abs_dir,
        &spec_text,
        false,
        &mut rec,
        cfg,
        policy,
        interaction,
    )
    .await
    .map_err(BuildStartError::Other)?;
    Ok(rec)
}

/// Core resumable state machine executing all phases of SPEC §2.
pub async fn drive_build(
    project_dir: &Path,
    spec_text: &str,
    keep_explicit_name: bool,
    rec: &mut BuildRecord,
    cfg: &TaktConfig,
    policy: &PolicyConfig,
    interaction: &dyn BuildInteraction,
) -> Result<()> {
    drive_build_with_exe(
        project_dir,
        spec_text,
        keep_explicit_name,
        rec,
        cfg,
        policy,
        interaction,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn drive_build_with_exe(
    project_dir: &Path,
    spec_text: &str,
    keep_explicit_name: bool,
    rec: &mut BuildRecord,
    cfg: &TaktConfig,
    policy: &PolicyConfig,
    interaction: &dyn BuildInteraction,
    takt_exe_override: Option<&Path>,
) -> Result<()> {
    let bdir = build_root_dir(project_dir, &rec.id);
    let analyst_gear = gear_name_to_enum(&cfg.build.analyst)?;
    let router = Arc::new(GearboxRouter::open_persistent(project_dir, cfg.clone()));
    let asked_log = AskedLog::open(&bdir);
    let (notice_tx, mut notice_rx) = mpsc::unbounded_channel::<(BuildPhase, String)>();
    let pool = AnalystPool::new(
        Arc::clone(&router),
        analyst_gear,
        Arc::clone(&asked_log),
        cfg.build.effective_side_by_side(),
        notice_tx,
    );

    // -------------------------------------------------------------------------
    // Phase 1: Questions
    // -------------------------------------------------------------------------
    if !rec.questions_done {
        rec.phase = BuildPhase::Questions;
        rec.waiting_for = None;
        save_record(project_dir, rec)?;
        interaction.on_phase(
            BuildPhase::Questions,
            "analyzing specification for questions",
        );

        if rec.questions.is_empty() {
            let q_res = ask_questions(&pool, spec_text).await?;
            sync_analyst_state(rec, &pool);
            drain_notices(&mut notice_rx, interaction);
            match q_res {
                Ok(qs) => {
                    rec.questions = qs;
                    save_record(project_dir, rec)?;
                }
                Err(stop_msg) => {
                    finish_stopped(project_dir, &bdir, rec, stop_msg)?;
                    return Ok(());
                }
            }
        }

        if rec.questions.is_empty() {
            rec.answers = Vec::new();
            rec.questions_done = true;
            save_record(project_dir, rec)?;
        } else {
            if !interaction.is_auto() {
                rec.waiting_for = Some("answers".into());
                save_record(project_dir, rec)?;
            }
            match interaction.ask_answers(rec).await? {
                AnswersDecision::Provided(provided) => {
                    rec.waiting_for = None;
                    rec.answers = rec
                        .questions
                        .iter()
                        .map(|q| {
                            let ans = provided
                                .get(&q.id)
                                .map(|s| s.trim())
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .unwrap_or_else(|| q.default.clone());
                            Answer {
                                id: q.id.clone(),
                                text: q.text.clone(),
                                answer: ans,
                            }
                        })
                        .collect();
                    rec.questions_done = true;
                    save_record(project_dir, rec)?;
                }
                AnswersDecision::Stop => {
                    rec.waiting_for = None;
                    finish_stopped(project_dir, &bdir, rec, "stopped during questions".into())?;
                    return Ok(());
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Phase 2: Criteria (with up to 3 correction rounds)
    // -------------------------------------------------------------------------
    if !rec.criteria_approved {
        rec.phase = BuildPhase::Criteria;
        rec.waiting_for = None;
        save_record(project_dir, rec)?;
        interaction.on_phase(BuildPhase::Criteria, "drafting acceptance criteria");

        if rec.criteria.is_empty() {
            let c_res = ask_criteria(&pool, spec_text, &rec.answers, None, None).await?;
            sync_analyst_state(rec, &pool);
            drain_notices(&mut notice_rx, interaction);
            match c_res {
                Ok((prog, crits)) => {
                    if !keep_explicit_name {
                        rec.name = prog;
                    }
                    rec.criteria = crits;
                    save_record(project_dir, rec)?;
                }
                Err(stop_msg) => {
                    finish_stopped(project_dir, &bdir, rec, stop_msg)?;
                    return Ok(());
                }
            }
        }

        loop {
            if !interaction.is_auto() {
                rec.waiting_for = Some("criteria".into());
                save_record(project_dir, rec)?;
            }
            let decision = interaction
                .review_criteria(rec, rec.correction_rounds)
                .await?;
            rec.waiting_for = None;
            match decision {
                CriteriaDecision::Accept => {
                    rec.approved_by = Some(interaction.approved_by_label().into());
                    rec.criteria_approved = true;
                    save_record(project_dir, rec)?;
                    break;
                }
                CriteriaDecision::Stop => {
                    finish_stopped(
                        project_dir,
                        &bdir,
                        rec,
                        "criteria rejected by person".into(),
                    )?;
                    return Ok(());
                }
                CriteriaDecision::Correct(correction) => {
                    if rec.correction_rounds >= 3 {
                        finish_stopped(
                            project_dir,
                            &bdir,
                            rec,
                            "exceeded maximum 3 criteria correction rounds".into(),
                        )?;
                        return Ok(());
                    }
                    rec.correction_rounds += 1;
                    save_record(project_dir, rec)?;
                    interaction.on_phase(
                        BuildPhase::Criteria,
                        &format!("revising criteria (round {})", rec.correction_rounds),
                    );
                    let prior = rec.criteria.clone();
                    let c_res = ask_criteria(
                        &pool,
                        spec_text,
                        &rec.answers,
                        Some(&prior),
                        Some(&correction),
                    )
                    .await?;
                    sync_analyst_state(rec, &pool);
                    drain_notices(&mut notice_rx, interaction);
                    match c_res {
                        Ok((prog, crits)) => {
                            if !keep_explicit_name {
                                rec.name = prog;
                            }
                            rec.criteria = crits;
                            save_record(project_dir, rec)?;
                        }
                        Err(stop_msg) => {
                            finish_stopped(project_dir, &bdir, rec, stop_msg)?;
                            return Ok(());
                        }
                    }
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Phase 3 & 3b: Acceptance tests + Confirmation (SPEC-3 §1, L8, L9, L10:
    // generated, run against independent check program -> confirmed or disputed;
    // disputed cases stay hidden and hashed alongside sealed cases until settling)
    // -------------------------------------------------------------------------
    let visible_path = bdir.join("uat.visible.json");
    let sealed_dir = bdir.join("sealed");
    let sealed_path = sealed_dir.join("uat.sealed.json");
    let disputed_path = sealed_dir.join("uat.disputed.json");
    let set_aside_path = bdir.join("uat.set_aside.json");
    let context_path = bdir.join("context.md");

    let mut deferred_plan_failure: Option<String> = None;

    let (visible_doc, mut sealed_doc, disputed_records) = if rec.uat.is_none()
        || !visible_path.exists()
        || !sealed_path.exists()
    {
        rec.phase = BuildPhase::Tests;
        save_record(project_dir, rec)?;
        interaction.on_phase(
            BuildPhase::Tests,
            &format!(
                "generating acceptance cases for {} criteria",
                rec.criteria.len()
            ),
        );

        let program_name = rec.name.clone();
        let answers_snapshot = rec.answers.clone();
        let criteria_snapshot = rec.criteria.clone();
        let spec_owned = spec_text.to_string();
        let check_dir = bdir.join("check");
        let check_target = check_dir.join("target");
        let need_plan = rec.plan.is_empty();

        // SPEC-6 §2.1: Once criteria stand, ask for every criterion's cases, the check program
        // (compiling it on its way), and the plan (if not already present) side by side.
        enum Wave1Item {
            Uat(usize, std::result::Result<Vec<UatCase>, String>),
            Check(std::result::Result<PathBuf, String>),
            Plan(std::result::Result<Vec<PlanStep>, String>),
        }

        let mut wave1: JoinSet<Result<Wave1Item>> = JoinSet::new();
        for (idx, crit) in criteria_snapshot.iter().enumerate() {
            let pool_c = Arc::clone(&pool);
            let prog_c = program_name.clone();
            let spec_c = spec_owned.clone();
            let ans_c = answers_snapshot.clone();
            let all_c = criteria_snapshot.clone();
            let target_c = crit.clone();
            wave1.spawn(async move {
                let res =
                    ask_uat_for_criterion(&pool_c, &prog_c, &spec_c, &ans_c, &all_c, &target_c)
                        .await?;
                Ok(Wave1Item::Uat(idx, res))
            });
        }
        {
            let pool_c = Arc::clone(&pool);
            let prog_c = program_name.clone();
            let spec_c = spec_owned.clone();
            let ans_c = answers_snapshot.clone();
            let all_c = criteria_snapshot.clone();
            let check_dir_c = check_dir.clone();
            let check_target_c = check_target.clone();
            wave1.spawn(async move {
                let res = build_check_program(
                    &pool_c,
                    &prog_c,
                    &spec_c,
                    &ans_c,
                    &all_c,
                    &check_dir_c,
                    &check_target_c,
                )
                .await?;
                Ok(Wave1Item::Check(res))
            });
        }
        if need_plan {
            let pool_c = Arc::clone(&pool);
            let prog_c = program_name.clone();
            let spec_c = spec_owned.clone();
            let ans_c = answers_snapshot.clone();
            let all_c = criteria_snapshot.clone();
            wave1.spawn(async move {
                let res = ask_plan(&pool_c, &prog_c, &spec_c, &ans_c, &all_c).await?;
                Ok(Wave1Item::Plan(res))
            });
        }

        let mut uat_by_crit: Vec<Option<std::result::Result<Vec<UatCase>, String>>> =
            vec![None; criteria_snapshot.len()];
        let mut check_res: Option<std::result::Result<PathBuf, String>> = None;
        let mut plan_res: Option<std::result::Result<Vec<PlanStep>, String>> = None;

        while !wave1.is_empty() {
            tokio::select! {
                Some((phase, msg)) = notice_rx.recv() => {
                    interaction.on_phase(phase, &msg);
                }
                Some(joined) = wave1.join_next() => {
                    match joined {
                        Ok(Ok(Wave1Item::Uat(idx, r))) => uat_by_crit[idx] = Some(r),
                        Ok(Ok(Wave1Item::Check(r))) => check_res = Some(r),
                        Ok(Ok(Wave1Item::Plan(r))) => plan_res = Some(r),
                        Ok(Err(e)) => {
                            wave1.abort_all();
                            drain_notices(&mut notice_rx, interaction);
                            sync_analyst_state(rec, &pool);
                            return Err(e);
                        }
                        Err(join_err) => {
                            wave1.abort_all();
                            drain_notices(&mut notice_rx, interaction);
                            sync_analyst_state(rec, &pool);
                            return Err(anyhow::anyhow!("analyst task failed: {join_err}"));
                        }
                    }
                }
            }
        }
        drain_notices(&mut notice_rx, interaction);
        sync_analyst_state(rec, &pool);

        // SPEC-6 §2.3: Assemble cases strictly in criteria order, regardless of arrival order.
        let mut candidate_cases: Vec<UatCase> = Vec::new();
        for (crit, slot) in criteria_snapshot.iter().zip(uat_by_crit) {
            match slot {
                Some(Ok(cases)) => candidate_cases.extend(cases),
                Some(Err(_)) | None => {
                    // SPEC-6 §1.3: A criterion whose cases cannot be read does not stop the build.
                    interaction.on_phase(
                        BuildPhase::Tests,
                        &format!(
                            "the cases of {} could not be read; the build goes on without them",
                            crit.id
                        ),
                    );
                }
            }
        }

        if let Some(pr) = plan_res {
            match pr {
                Ok(steps) => rec.plan = steps,
                Err(stop_msg) => deferred_plan_failure = Some(stop_msg),
            }
        }

        // Phase 3b: Confirmation against independent check program (SPEC-3 §1, no referee)
        rec.phase = BuildPhase::Confirming;
        save_record(project_dir, rec)?;
        interaction.on_phase(
            BuildPhase::Confirming,
            "confirming cases against independent check program",
        );

        let check_exe = match check_res {
            Some(Ok(exe)) => exe,
            Some(Err(_)) | None => {
                let _ = std::fs::remove_dir_all(&check_target);
                let _ = std::fs::write(&set_aside_path, "[]\n");
                finish_not_confirmed(
                    project_dir,
                    &bdir,
                    rec,
                    UatMeta {
                        visible_cases: 0,
                        sealed_cases: 0,
                        sealed_hash: String::new(),
                        sealed_at: String::new(),
                        confirmation: Some(ConfirmationMeta {
                            check_program: "none".into(),
                            confirmed: Vec::new(),
                            disputed: Vec::new(),
                            upheld: Vec::new(),
                            set_aside: Vec::new(),
                            undecided: Vec::new(),
                            asked_again: Vec::new(),
                        }),
                    },
                    "tests not confirmed: no check program".into(),
                )?;
                return Ok(());
            }
        };

        let mut confirmed_cases: Vec<UatCase> = Vec::new();
        let mut disputed_recs: Vec<DisputedCaseRecord> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        let mut asked_again: Vec<String> = Vec::new();

        classify_cases_against_check(
            &candidate_cases,
            &check_exe,
            &mut confirmed_cases,
            &mut disputed_recs,
            &mut seen_keys,
        );

        // SPEC-3 §1 step 2 + SPEC-6 §2.1 & §2.3: Ask `uat` once more for every criterion short
        // of 1 confirmed visible or 2 confirmed sealed cases, side by side, then classify in
        // criteria order regardless of arrival order.
        let mut refill_targets: Vec<(CriterionRecord, usize, usize)> = Vec::new();
        for crit in &criteria_snapshot {
            let (vis_n, sea_n) = count_binding_for_criterion(&confirmed_cases, &crit.id);
            if vis_n < 1 || sea_n < 2 {
                let need_vis = 1usize.saturating_sub(vis_n);
                let need_sea = 2usize.saturating_sub(sea_n);
                asked_again.push(crit.id.clone());
                refill_targets.push((crit.clone(), need_vis, need_sea));
            }
        }

        if !refill_targets.is_empty() {
            type Wave2Out = (usize, std::result::Result<Vec<UatCase>, String>);
            let mut wave2: JoinSet<Result<Wave2Out>> = JoinSet::new();
            for (idx, (crit, need_vis, need_sea)) in refill_targets.iter().enumerate() {
                let pool_c = Arc::clone(&pool);
                let prog_c = program_name.clone();
                let spec_c = spec_owned.clone();
                let ans_c = answers_snapshot.clone();
                let all_c = criteria_snapshot.clone();
                let target_c = crit.clone();
                let nv = *need_vis;
                let ns = *need_sea;
                wave2.spawn(async move {
                    let res = ask_uat_refill(
                        &pool_c, &prog_c, &spec_c, &ans_c, &all_c, &target_c, nv, ns,
                    )
                    .await?;
                    Ok((idx, res))
                });
            }

            let mut refill_by_idx: Vec<Option<Vec<UatCase>>> = vec![None; refill_targets.len()];
            while !wave2.is_empty() {
                tokio::select! {
                    Some((phase, msg)) = notice_rx.recv() => {
                        interaction.on_phase(phase, &msg);
                    }
                    Some(joined) = wave2.join_next() => {
                        match joined {
                            Ok(Ok((idx, Ok(more_cases)))) => refill_by_idx[idx] = Some(more_cases),
                            Ok(Ok((_, Err(_)))) => {}
                            Ok(Err(e)) => {
                                wave2.abort_all();
                                drain_notices(&mut notice_rx, interaction);
                                sync_analyst_state(rec, &pool);
                                return Err(e);
                            }
                            Err(join_err) => {
                                wave2.abort_all();
                                drain_notices(&mut notice_rx, interaction);
                                sync_analyst_state(rec, &pool);
                                return Err(anyhow::anyhow!("refill task failed: {join_err}"));
                            }
                        }
                    }
                }
            }
            drain_notices(&mut notice_rx, interaction);
            sync_analyst_state(rec, &pool);

            for more_cases in refill_by_idx.into_iter().flatten() {
                classify_cases_against_check(
                    &more_cases,
                    &check_exe,
                    &mut confirmed_cases,
                    &mut disputed_recs,
                    &mut seen_keys,
                );
            }
        }

        // Remove temporary cargo target artifacts of the check program (keep check/Cargo.toml + src/main.rs).
        let _ = std::fs::remove_dir_all(&check_target);

        // SPEC-3 §1 steps 3-4: Build goes on even if a criterion is short; number confirmed and
        // disputed cases, hide disputed cases alongside sealed cases, and hash both BEFORE plan/code.
        let (named_confirmed, named_disputed) =
            renumber_confirmed_and_disputed(&criteria_snapshot, confirmed_cases, disputed_recs);

        let full_doc = UatDoc {
            format: takt_uat::FORMAT_ID.into(),
            program: rec.name.clone(),
            criteria: rec
                .criteria
                .iter()
                .map(|c| UatCriterion {
                    id: c.id.clone(),
                    text: c.text.clone(),
                })
                .collect(),
            cases: named_confirmed,
        };
        let full_val = serde_json::to_value(&full_doc)?;
        let probs = takt_uat::validate_value(&full_val, true);
        if !probs.is_empty() {
            finish_stopped(
                project_dir,
                &bdir,
                rec,
                format!(
                    "combined acceptance tests failed check: {}",
                    probs.join("; ")
                ),
            )?;
            return Ok(());
        }

        let (vis, sea) = takt_uat::split_visible_and_sealed(&full_doc);
        let confirmed_ids: Vec<String> = vis
            .cases
            .iter()
            .chain(sea.cases.iter())
            .map(|c| c.id.clone())
            .collect();
        let disputed_ids: Vec<String> = named_disputed.iter().map(|d| d.case.id.clone()).collect();

        interaction.on_phase(
            BuildPhase::Confirming,
            &format!(
                "confirmed {}, disputed {}",
                confirmed_ids.len(),
                disputed_ids.len()
            ),
        );

        let vis_json = serde_json::to_string_pretty(&vis)?;
        let sea_json = serde_json::to_string_pretty(&sea)?;
        let disp_json = serde_json::to_string_pretty(&named_disputed)?;

        std::fs::create_dir_all(&sealed_dir)?;
        std::fs::write(&visible_path, &vis_json)?;
        std::fs::write(&sealed_path, &sea_json)?;
        std::fs::write(&disputed_path, &disp_json)?;

        let mut hasher = blake3::Hasher::new();
        hasher.update(sea_json.as_bytes());
        hasher.update(b"\n--disputed--\n");
        hasher.update(disp_json.as_bytes());
        let sealed_hash = hasher.finalize().to_hex().to_string();
        let sealed_at = now_rfc3339_utc();

        rec.uat = Some(UatMeta {
            visible_cases: vis.cases.len(),
            sealed_cases: sea.cases.len(),
            sealed_hash,
            sealed_at,
            confirmation: Some(ConfirmationMeta {
                check_program: "built".into(),
                confirmed: confirmed_ids,
                disputed: disputed_ids,
                upheld: Vec::new(),
                set_aside: Vec::new(),
                undecided: Vec::new(),
                asked_again,
            }),
        });

        // Write pinned builder context file (STRICTLY confirmed visible cases only — L8, L10!)
        let ctx_md = render_context_md(spec_text, &rec.answers, &rec.criteria, &vis);
        std::fs::write(&context_path, ctx_md)?;
        save_record(project_dir, rec)?;
        (vis, sea, named_disputed)
    } else {
        let vis = takt_uat::load_and_validate(&visible_path, true)
            .map_err(|p| anyhow::anyhow!("invalid visible UAT: {}", p.join("; ")))?;
        let sea = takt_uat::load_and_validate(&sealed_path, true)
            .map_err(|p| anyhow::anyhow!("invalid sealed UAT: {}", p.join("; ")))?;
        let disp: Vec<DisputedCaseRecord> = std::fs::read_to_string(&disputed_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        if !context_path.exists() {
            let ctx_md = render_context_md(spec_text, &rec.answers, &rec.criteria, &vis);
            std::fs::write(&context_path, ctx_md)?;
        }
        (vis, sea, disp)
    };

    // -------------------------------------------------------------------------
    // Phase 4: Plan (already fetched alongside cases unless resumed after sealing)
    // -------------------------------------------------------------------------
    if let Some(stop_msg) = deferred_plan_failure {
        finish_stopped(project_dir, &bdir, rec, stop_msg)?;
        return Ok(());
    }
    if rec.plan.is_empty() {
        rec.phase = BuildPhase::Plan;
        save_record(project_dir, rec)?;
        interaction.on_phase(BuildPhase::Plan, "planning implementation steps");

        let p_res = ask_plan(&pool, &rec.name, spec_text, &rec.answers, &rec.criteria).await?;
        sync_analyst_state(rec, &pool);
        drain_notices(&mut notice_rx, interaction);
        match p_res {
            Ok(steps) => {
                rec.plan = steps;
                save_record(project_dir, rec)?;
            }
            Err(stop_msg) => {
                finish_stopped(project_dir, &bdir, rec, stop_msg)?;
                return Ok(());
            }
        }
    }

    // -------------------------------------------------------------------------
    // Phase 5: Scaffold (no model call, strictly AFTER sealing — L9!)
    // -------------------------------------------------------------------------
    let cargo_toml_path = project_dir.join("Cargo.toml");
    let main_rs_path = project_dir.join("src").join("main.rs");
    if !cargo_toml_path.exists() {
        let manifest = format!(
            "[package]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
            rec.name
        );
        std::fs::write(&cargo_toml_path, manifest)?;
    }
    if !main_rs_path.exists() {
        std::fs::create_dir_all(project_dir.join("src"))?;
        std::fs::write(&main_rs_path, "fn main() {\n    todo!()\n}\n")?;
    }

    // -------------------------------------------------------------------------
    // Phase 6: Building steps (via existing takt_engine::run_loop unchanged!)
    // -------------------------------------------------------------------------
    let takt_exe = match takt_exe_override {
        Some(p) => clean_path_str(p),
        None => clean_path_str(&std::env::current_exe().context("locate takt binary")?),
    };
    let visible_uat_str = clean_path_str(&visible_path);
    let sealed_uat_str = clean_path_str(&sealed_path);
    let context_rel = format!(".takt/build/{}/context.md", rec.id);

    let builder_cfg = builder_config_for(cfg)?;
    let builder_ctx = EngineContext {
        repo_root: project_dir.to_path_buf(),
        cfg: builder_cfg,
        policy: policy.clone(),
        owner: format!("takt-build-{}", rec.id),
        events: None,
    };

    let completed_ids: HashSet<String> = rec.steps.iter().map(|s| s.id.clone()).collect();
    if rec.steps.len() < rec.plan.len() {
        rec.phase = BuildPhase::Building;
        save_record(project_dir, rec)?;
        interaction.on_phase(
            BuildPhase::Building,
            &format!("building {} step(s)", rec.plan.len()),
        );
    }

    let mut earlier_criteria: Vec<String> = Vec::new();
    let plan_snapshot = rec.plan.clone();
    for step in &plan_snapshot {
        if completed_ids.contains(&step.id) {
            for cid in &step.criteria {
                if !earlier_criteria.contains(cid)
                    && visible_doc.cases.iter().any(|c| &c.criterion == cid)
                {
                    earlier_criteria.push(cid.clone());
                }
            }
            continue;
        }

        let t0 = Instant::now();
        let started_at = now_rfc3339_utc();

        // SPEC-3 §1 step 3: A step whose criteria have no confirmed visible case has no test
        // to build against and is skipped; the record says so.
        let has_visible = visible_doc
            .cases
            .iter()
            .any(|c| step.criteria.contains(&c.criterion));
        if !has_visible {
            let step_rec = StepRecord {
                id: step.id.clone(),
                criteria: step.criteria.clone(),
                started_at,
                ended_at: now_rfc3339_utc(),
                result: "skipped".into(),
            };
            interaction.on_step_done(&step_rec, 0.0);
            rec.steps.push(step_rec);
            save_record(project_dir, rec)?;
            continue;
        }

        let step_crit_lines: Vec<String> = step
            .criteria
            .iter()
            .filter_map(|cid| {
                rec.criteria
                    .iter()
                    .find(|c| &c.id == cid)
                    .map(|c| format!("- {}: {}", c.id, c.text))
            })
            .collect();
        let goal = format!(
            "{}\n\nCriteria for this step:\n{}\n\nFollow every explicit rule in the specification literally rather than relying on standard-library defaults that differ (for example, exact accepted input syntax, exact rounding direction, exact whitespace/newline handling, exact 1-based line or item numbering across skipped lines, and exact exit codes). Keep every other behaviour of this code exactly as it is and change as few lines as possible.",
            step.goal,
            step_crit_lines.join("\n")
        );

        let oracle_cmd = format!(
            "\"{takt_exe}\" uat run --uat \"{visible_uat_str}\" --cargo --only {}",
            step.criteria.join(",")
        );
        let guard_cmd = if earlier_criteria.is_empty() {
            None
        } else {
            Some(format!(
                "\"{takt_exe}\" uat run --uat \"{visible_uat_str}\" --cargo --only {}",
                earlier_criteria.join(",")
            ))
        };

        let mut contract = LoopContract::new(
            format!("build-{}-{}", rec.id, step.id),
            "src/main.rs",
            goal,
            oracle_cmd,
        );
        contract.guard_cmd = guard_cmd;
        contract.pinned_contexts = vec![context_rel.clone()];
        contract.editable_scopes = vec!["src/**".into()];
        contract.ratchet = RatchetMode::Strict;
        contract.bank = false;
        contract.max_ticks = cfg.build.max_ticks.max(1);
        contract.max_minutes = Some(cfg.build.max_minutes.max(1));
        contract.receipt_path = Some(
            bdir.join("steps")
                .join(format!("{}.receipt.json", step.id))
                .to_string_lossy()
                .to_string(),
        );

        let res = run_loop(&builder_ctx, contract).await?;
        rec.model_requests.builder += res.ticks;
        if !res.receipt.model.is_empty() && res.ticks > 0 {
            rec.models.builder.model = res.receipt.model.clone();
        }

        let result_label = match res.outcome {
            LoopOutcome::Green => {
                if !res.winning_files.is_empty() {
                    apply_winning_files_checked(
                        project_dir,
                        &res.contract_id,
                        &res.winning_files,
                        &res.expected_repo_hashes,
                    )
                    .await?;
                }
                "green"
            }
            LoopOutcome::AlreadyGreen => "already_green",
            LoopOutcome::NotConverged => "not_converged",
        };

        let step_rec = StepRecord {
            id: step.id.clone(),
            criteria: step.criteria.clone(),
            started_at,
            ended_at: now_rfc3339_utc(),
            result: result_label.into(),
        };
        interaction.on_step_done(&step_rec, t0.elapsed().as_secs_f64());
        rec.steps.push(step_rec);
        save_record(project_dir, rec)?;

        for cid in &step.criteria {
            if !earlier_criteria.contains(cid)
                && visible_doc.cases.iter().any(|c| &c.criterion == cid)
            {
                earlier_criteria.push(cid.clone());
            }
        }
    }

    // -------------------------------------------------------------------------
    // Phase 7: Settling (once, on first clean build) + Verdict (L7 Acceptance)
    // -------------------------------------------------------------------------
    rec.phase = BuildPhase::Verdict;
    save_record(project_dir, rec)?;
    interaction.on_phase(
        BuildPhase::Verdict,
        "running clean release verdict on all visible and sealed cases",
    );

    let (mut clean_tmp, mut clean_exe) = build_clean_release(project_dir, &rec.name)?;

    let already_settled = rec
        .uat
        .as_ref()
        .and_then(|u| u.confirmation.as_ref())
        .is_some_and(|c| {
            c.disputed.is_empty()
                || (c.upheld.len() + c.set_aside.len() + c.undecided.len() >= c.disputed.len())
        });

    if !already_settled {
        let mut upheld_ids: Vec<String> = Vec::new();
        let mut set_aside_ids: Vec<String> = Vec::new();
        let mut undecided_ids: Vec<String> = Vec::new();
        let mut set_aside_entries: Vec<SetAsideEntry> = Vec::new();

        for disp in &disputed_records {
            if let Ok(ref exe) = clean_exe {
                let prog_outcome = takt_uat::run_case(&disp.case, exe);
                if prog_outcome.passed {
                    // Upheld: case and built program agree against the check program -> binds as sealed!
                    upheld_ids.push(disp.case.id.clone());
                    let mut upheld_case = disp.case.clone();
                    upheld_case.sealed = true;
                    sealed_doc.cases.push(upheld_case);
                } else if same_failure_output(
                    &disp.case,
                    disp.failed_step,
                    disp.reason.as_deref(),
                    disp.check_output.as_ref(),
                    &prog_outcome,
                ) {
                    // Set aside: built program and check program give the same against the case.
                    set_aside_ids.push(disp.case.id.clone());
                    set_aside_entries.push(SetAsideEntry {
                        case: disp.case.clone(),
                        status: "set_aside".into(),
                        failed_step: disp.failed_step,
                        reason: disp.reason.clone(),
                        check_output: disp.check_output.clone(),
                        program_output: prog_outcome.actual.clone(),
                    });
                } else {
                    // Undecided: all three voices differ -> does not bind.
                    undecided_ids.push(disp.case.id.clone());
                    set_aside_entries.push(SetAsideEntry {
                        case: disp.case.clone(),
                        status: "undecided".into(),
                        failed_step: prog_outcome.failed_step.or(disp.failed_step),
                        reason: prog_outcome.reason.clone().or_else(|| disp.reason.clone()),
                        check_output: disp.check_output.clone(),
                        program_output: prog_outcome.actual.clone(),
                    });
                }
            } else {
                // Built program did not compile cleanly -> cannot uphold or match check program.
                undecided_ids.push(disp.case.id.clone());
                set_aside_entries.push(SetAsideEntry {
                    case: disp.case.clone(),
                    status: "undecided".into(),
                    failed_step: disp.failed_step,
                    reason: disp.reason.clone(),
                    check_output: disp.check_output.clone(),
                    program_output: None,
                });
            }
        }

        if !upheld_ids.is_empty() {
            let updated_sea_json = serde_json::to_string_pretty(&sealed_doc)?;
            std::fs::write(&sealed_path, &updated_sea_json)?;
        }
        std::fs::write(
            &set_aside_path,
            serde_json::to_string_pretty(&set_aside_entries)?,
        )?;

        let u_n = upheld_ids.len();
        let s_n = set_aside_ids.len();
        let un_n = undecided_ids.len();

        if let Some(ref mut uat) = rec.uat {
            uat.sealed_cases = sealed_doc.cases.len();
            if let Some(ref mut conf) = uat.confirmation {
                conf.upheld = upheld_ids;
                conf.set_aside = set_aside_ids;
                conf.undecided = undecided_ids;
            }
        }

        let settled_line = if un_n > 0 {
            format!("settled: {u_n} upheld, {s_n} set aside, {un_n} undecided")
        } else {
            format!("settled: {u_n} upheld, {s_n} set aside")
        };
        interaction.on_phase(BuildPhase::Verdict, &settled_line);
        save_record(project_dir, rec)?;
    } else if !set_aside_path.exists() {
        let _ = std::fs::write(&set_aside_path, "[]\n");
    }

    let mut eval = evaluate_verdict_on_exe(&visible_doc, &sealed_doc, clean_exe.as_deref().ok())?;
    apply_verdict_to_record(rec, &eval);
    save_record(project_dir, rec)?;

    // -------------------------------------------------------------------------
    // Phase 8: Repair (ONLY when sealed cases fail, at most repair_rounds,
    // each attempt capped at 3 ticks and repair_minutes — SPEC-3 §3!)
    // -------------------------------------------------------------------------
    let max_rounds = cfg.build.repair_rounds;
    if eval.verdict.sealed.failed > 0 && max_rounds > 0 {
        for round in 1..=max_rounds {
            if eval.verdict.sealed.failed == 0 {
                break;
            }
            let failed_sealed: Vec<(String, usize, usize)> = eval.failed_sealed_criteria();
            if failed_sealed.is_empty() {
                break;
            }
            rec.phase = BuildPhase::Repair;
            save_record(project_dir, rec)?;
            interaction.on_phase(
                BuildPhase::Repair,
                &format!(
                    "repair round {round}/{max_rounds} ({} criteria with failing sealed cases)",
                    failed_sealed.len()
                ),
            );

            let round_started = now_rfc3339_utc();
            let mut attempts = Vec::new();
            let targeted_ids: Vec<String> =
                failed_sealed.iter().map(|(c, _, _)| c.clone()).collect();

            for (cid, sea_passed, sea_total) in failed_sealed {
                let crit_text = rec
                    .criteria
                    .iter()
                    .find(|c| c.id == cid)
                    .map(|c| c.text.as_str())
                    .unwrap_or("");
                let a_start = now_rfc3339_utc();

                // L8: Only counts per criterion reach the model; oracle runs with `--quiet`!
                let goal = format!(
                    "Fix criterion {cid} ({crit_text}) so all acceptance cases pass (currently {sea_passed}/{sea_total} sealed cases passing). Audit your implementation line by line against the specification for subtle bugs or standard-library shortcuts (exact accepted input syntax, exact rounding direction, edge/empty inputs, whitespace/newline handling, exact 1-based numbering, and exact error messages/exit codes). Keep every other behaviour of this code exactly as it is and change as few lines as possible."
                );
                let oracle_cmd = format!(
                    "\"{takt_exe}\" uat run --uat \"{sealed_uat_str}\" --cargo --only {cid} --quiet"
                );
                let guard_cmd = if visible_doc.cases.is_empty() {
                    None
                } else {
                    Some(format!(
                        "\"{takt_exe}\" uat run --uat \"{visible_uat_str}\" --cargo"
                    ))
                };

                let mut contract = LoopContract::new(
                    format!("build-{}-repair-r{}-{}", rec.id, round, cid),
                    "src/main.rs",
                    goal,
                    oracle_cmd,
                );
                contract.guard_cmd = guard_cmd;
                contract.pinned_contexts = vec![context_rel.clone()];
                contract.editable_scopes = vec!["src/**".into()];
                contract.ratchet = RatchetMode::Strict;
                contract.bank = false;
                contract.max_ticks = cfg.build.max_ticks.clamp(1, 3);
                contract.max_minutes = Some(cfg.build.repair_minutes.max(1));
                contract.receipt_path = Some(
                    bdir.join("steps")
                        .join(format!("repair-r{round}-{cid}.receipt.json"))
                        .to_string_lossy()
                        .to_string(),
                );

                let res = run_loop(&builder_ctx, contract).await?;
                rec.model_requests.builder += res.ticks;
                if !res.receipt.model.is_empty() && res.ticks > 0 {
                    rec.models.builder.model = res.receipt.model.clone();
                }

                let res_lbl = match res.outcome {
                    LoopOutcome::Green => {
                        if !res.winning_files.is_empty() {
                            apply_winning_files_checked(
                                project_dir,
                                &res.contract_id,
                                &res.winning_files,
                                &res.expected_repo_hashes,
                            )
                            .await?;
                        }
                        "green"
                    }
                    LoopOutcome::AlreadyGreen => "already_green",
                    LoopOutcome::NotConverged => "not_converged",
                };
                attempts.push(RepairAttempt {
                    criterion: cid,
                    started_at: a_start,
                    ended_at: now_rfc3339_utc(),
                    result: res_lbl.into(),
                });
            }

            // Re-run clean release verdict after repair round (upheld cases stay in `sealed_doc`!).
            rec.phase = BuildPhase::Verdict;
            save_record(project_dir, rec)?;
            let (new_tmp, new_exe) = build_clean_release(project_dir, &rec.name)?;
            clean_tmp = new_tmp;
            clean_exe = new_exe;
            eval = evaluate_verdict_on_exe(&visible_doc, &sealed_doc, clean_exe.as_deref().ok())?;
            apply_verdict_to_record(rec, &eval);
            rec.repairs.push(RepairRecord {
                round,
                started_at: round_started,
                ended_at: now_rfc3339_utc(),
                criteria: targeted_ids,
                attempts,
                sealed_after: eval.verdict.sealed,
            });
            save_record(project_dir, rec)?;
            if eval.verdict.accepted {
                break;
            }
        }
    }

    // -------------------------------------------------------------------------
    // Phase 8b: Hostile-input probe & probe repair (SPEC-5 §2)
    // Calls are made from the visible cases of the build and from no other case.
    // -------------------------------------------------------------------------
    let mut probe_died_refusal: Option<(usize, usize)> = None;
    let initial_probe_exe = clean_exe.as_ref().ok().cloned();
    if let Some(exe) = initial_probe_exe {
        let mut last_probe = takt_uat::run_probe(&visible_doc, &exe, SetFilter::Visible);
        interaction.on_phase(
            BuildPhase::Verdict,
            &format!(
                "probe: {} planned, {} ran, {} died",
                last_probe.planned, last_probe.ran, last_probe.died
            ),
        );
        let died_at_first = last_probe.died;
        let mut probe_repairs = 0usize;

        rec.probe = Some(make_probe_record(&last_probe, died_at_first, probe_repairs));
        save_record(project_dir, rec)?;

        // SPEC-5 §2.2 & §2.4: Repair ONLY if the cases would accept the build AND a call died.
        if eval.verdict.accepted && last_probe.died > 0 && max_rounds > 0 {
            for round in 1..=max_rounds {
                if !eval.verdict.accepted || last_probe.died == 0 {
                    break;
                }
                rec.phase = BuildPhase::Repair;
                save_record(project_dir, rec)?;
                interaction.on_phase(
                    BuildPhase::Repair,
                    &format!(
                        "probe repair round {round}/{max_rounds} ({} of {} probe calls died)",
                        last_probe.died, last_probe.ran
                    ),
                );

                let detail =
                    takt_uat::format_probe_calls_detail(&last_probe.calls, last_probe.died, 8);
                let goal = format!(
                    "Fix the program so that it ends by itself (cleanly, without panicking, crashing, or timing out) on every hostile call below, while keeping all visible acceptance cases passing.\n\nCalls that died in the probe ({} of {} calls died; showing up to 8):\n{}\nAudit argument parsing, number parsing, indexing, arithmetic, and standard-input reading in `src/main.rs` so invalid, empty, oversized, non-UTF-8, or extreme inputs are handled cleanly (printing an error and exiting with a non-zero code, or ending normally) instead of panicking or hanging. Keep every other behaviour of this code exactly as it is and change as few lines as possible.",
                    last_probe.died, last_probe.ran, detail
                );
                let oracle_cmd =
                    format!("\"{takt_exe}\" uat probe --uat \"{visible_uat_str}\" --cargo");
                let guard_cmd = if visible_doc.cases.is_empty() {
                    None
                } else {
                    Some(format!(
                        "\"{takt_exe}\" uat run --uat \"{visible_uat_str}\" --cargo"
                    ))
                };

                let mut contract = LoopContract::new(
                    format!("build-{}-probe-repair-r{round}", rec.id),
                    "src/main.rs",
                    goal,
                    oracle_cmd,
                );
                contract.guard_cmd = guard_cmd;
                contract.pinned_contexts = vec![context_rel.clone()];
                contract.editable_scopes = vec!["src/**".into()];
                contract.ratchet = RatchetMode::Strict;
                contract.bank = false;
                contract.max_ticks = cfg.build.max_ticks.clamp(1, 3);
                contract.max_minutes = Some(cfg.build.repair_minutes.max(1));
                contract.receipt_path = Some(
                    bdir.join("steps")
                        .join(format!("probe-repair-r{round}.receipt.json"))
                        .to_string_lossy()
                        .to_string(),
                );

                let res = run_loop(&builder_ctx, contract).await?;
                probe_repairs += 1;
                rec.model_requests.builder += res.ticks;
                if !res.receipt.model.is_empty() && res.ticks > 0 {
                    rec.models.builder.model = res.receipt.model.clone();
                }

                if res.outcome == LoopOutcome::Green && !res.winning_files.is_empty() {
                    apply_winning_files_checked(
                        project_dir,
                        &res.contract_id,
                        &res.winning_files,
                        &res.expected_repo_hashes,
                    )
                    .await?;
                }

                // SPEC-5 §2.2: After each round the verdict over all cases, visible and sealed,
                // is taken again, and the probe is run again.
                rec.phase = BuildPhase::Verdict;
                save_record(project_dir, rec)?;
                let (new_tmp, new_exe) = build_clean_release(project_dir, &rec.name)?;
                clean_tmp = new_tmp;
                clean_exe = new_exe;
                eval =
                    evaluate_verdict_on_exe(&visible_doc, &sealed_doc, clean_exe.as_deref().ok())?;
                apply_verdict_to_record(rec, &eval);

                if let Ok(ref rebuilt_exe) = clean_exe {
                    last_probe = takt_uat::run_probe(&visible_doc, rebuilt_exe, SetFilter::Visible);
                    interaction.on_phase(
                        BuildPhase::Verdict,
                        &format!(
                            "probe: {} planned, {} ran, {} died",
                            last_probe.planned, last_probe.ran, last_probe.died
                        ),
                    );
                    rec.probe = Some(make_probe_record(&last_probe, died_at_first, probe_repairs));
                } else {
                    rec.probe = None;
                }
                save_record(project_dir, rec)?;

                if eval.verdict.accepted && rec.probe.as_ref().is_some_and(|p| p.died == 0) {
                    break;
                }
            }
        }

        if eval.verdict.accepted
            && let Some(ref p) = rec.probe
            && p.died > 0
        {
            probe_died_refusal = Some((p.died, p.ran));
        }
    } else {
        // SPEC-5 §2.5: Where there is no program to run there is no probe, and the record holds `"probe": null`.
        rec.probe = None;
        save_record(project_dir, rec)?;
    }

    // -------------------------------------------------------------------------
    // Phase 9: End
    // -------------------------------------------------------------------------
    let final_accepted = eval.verdict.accepted && probe_died_refusal.is_none();
    if let Some(ref mut v) = rec.verdict {
        v.accepted = final_accepted;
    }
    if final_accepted {
        if let Ok(ref exe) = clean_exe {
            // SPEC-2 §3: An accepted build leaves the release program at `target/release/<program>`.
            let dst = project_dir.join(crate::model::release_binary_rel_path(&rec.name));
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::copy(exe, &dst)?;
        }
        rec.phase = BuildPhase::Accepted;
        rec.stop_reason = None;
    } else {
        rec.phase = BuildPhase::NotAccepted;
        if let Some((died, ran)) = probe_died_refusal {
            rec.stop_reason = Some(format!("the program dies on {died} of {ran} probe calls"));
        } else if !eval.short_criteria.is_empty() {
            rec.stop_reason = Some(format!(
                "tests not confirmed: {}",
                eval.short_criteria.join(", ")
            ));
        } else {
            rec.stop_reason = None;
        }
    }
    drop(clean_tmp);
    rec.waiting_for = None;
    rec.ended_at = Some(now_rfc3339_utc());
    save_record(project_dir, rec)?;
    std::fs::write(bdir.join("REPORT.md"), render_report_md(rec))?;
    Ok(())
}

fn finish_stopped(
    project_dir: &Path,
    bdir: &Path,
    rec: &mut BuildRecord,
    reason: String,
) -> Result<()> {
    rec.phase = BuildPhase::Stopped;
    rec.waiting_for = None;
    rec.stop_reason = Some(reason);
    rec.ended_at = Some(now_rfc3339_utc());
    save_record(project_dir, rec)?;
    std::fs::write(bdir.join("REPORT.md"), render_report_md(rec))?;
    Ok(())
}

fn finish_not_confirmed(
    project_dir: &Path,
    bdir: &Path,
    rec: &mut BuildRecord,
    uat_meta: UatMeta,
    reason: String,
) -> Result<()> {
    for c in &mut rec.criteria {
        c.status = "failed".into();
    }
    rec.uat = Some(uat_meta);
    rec.verdict = Some(VerdictRecord {
        accepted: false,
        visible: Counts::default(),
        sealed: Counts::default(),
    });
    rec.phase = BuildPhase::NotAccepted;
    rec.waiting_for = None;
    rec.stop_reason = Some(reason);
    rec.ended_at = Some(now_rfc3339_utc());
    save_record(project_dir, rec)?;
    std::fs::write(bdir.join("REPORT.md"), render_report_md(rec))?;
    Ok(())
}

fn case_dedup_key(c: &UatCase) -> String {
    serde_json::to_string(&(&c.files, &c.steps)).unwrap_or_default()
}

fn count_binding_for_criterion(cases: &[UatCase], cid: &str) -> (usize, usize) {
    let mut vis = 0usize;
    let mut sea = 0usize;
    for c in cases {
        if c.criterion == cid {
            if c.sealed {
                sea += 1;
            } else {
                vis += 1;
            }
        }
    }
    (vis, sea)
}

fn renumber_confirmed_and_disputed(
    criteria: &[CriterionRecord],
    confirmed: Vec<UatCase>,
    disputed: Vec<DisputedCaseRecord>,
) -> (Vec<UatCase>, Vec<DisputedCaseRecord>) {
    let mut out_conf = Vec::with_capacity(confirmed.len());
    let mut out_disp = Vec::with_capacity(disputed.len());
    for crit in criteria {
        let mut vis_n = 0usize;
        let mut sea_n = 0usize;
        for c in confirmed.iter().filter(|c| c.criterion == crit.id) {
            let mut renamed = c.clone();
            if renamed.sealed {
                sea_n += 1;
                renamed.id = format!("{}.s{sea_n}", crit.id);
            } else {
                vis_n += 1;
                renamed.id = format!("{}.v{vis_n}", crit.id);
            }
            out_conf.push(renamed);
        }
        for d in disputed.iter().filter(|d| d.case.criterion == crit.id) {
            let mut renamed = d.clone();
            sea_n += 1;
            renamed.case.id = format!("{}.s{sea_n}", crit.id);
            out_disp.push(renamed);
        }
    }
    (out_conf, out_disp)
}

fn classify_cases_against_check(
    cases: &[UatCase],
    check_exe: &Path,
    confirmed: &mut Vec<UatCase>,
    disputed: &mut Vec<DisputedCaseRecord>,
    seen_keys: &mut HashSet<String>,
) {
    for case in cases {
        let key = case_dedup_key(case);
        if !seen_keys.insert(key) {
            continue;
        }
        let outcome = takt_uat::run_case(case, check_exe);
        if outcome.passed {
            confirmed.push(case.clone());
        } else {
            disputed.push(DisputedCaseRecord {
                case: case.clone(),
                failed_step: outcome.failed_step,
                reason: outcome.reason.clone(),
                check_output: outcome.actual.clone(),
            });
        }
    }
}

/// SPEC-3 §1 step 5: True iff the built program failed at the same step as the check program
/// and gave the same there (same exit code and same text/file where the case checks one, with
/// line endings normalized).
fn same_failure_output(
    case: &UatCase,
    check_step: Option<usize>,
    check_reason: Option<&str>,
    check_actual: Option<&StepActual>,
    prog_outcome: &takt_uat::CaseOutcome,
) -> bool {
    let (Some(cs), Some(ps)) = (check_step, prog_outcome.failed_step) else {
        return false;
    };
    if cs != ps || cs == 0 {
        return false;
    }
    let Some(step) = case.steps.get(cs - 1) else {
        return false;
    };
    let (Some(ca), Some(pa)) = (check_actual, prog_outcome.actual.as_ref()) else {
        return false;
    };
    if ca.timed_out || pa.timed_out {
        return ca.timed_out && pa.timed_out;
    }
    if ca.output_exceeded || pa.output_exceeded {
        return ca.output_exceeded && pa.output_exceeded;
    }
    if check_reason == Some("spawn") || prog_outcome.reason.as_deref() == Some("spawn") {
        return false;
    }
    if ca.exit != pa.exit {
        return false;
    }
    if step.expect.stdout.is_some() && takt_uat::norm(&ca.stdout) != takt_uat::norm(&pa.stdout) {
        return false;
    }
    if step.expect.stderr.is_some() && takt_uat::norm(&ca.stderr) != takt_uat::norm(&pa.stderr) {
        return false;
    }
    for rel in step.expect.files.keys() {
        let cf = ca
            .files
            .get(rel)
            .and_then(|o| o.as_deref())
            .or_else(|| {
                if ca.file_path.as_deref() == Some(rel.as_str()) {
                    ca.file_content.as_deref()
                } else {
                    None
                }
            })
            .map(takt_uat::norm);
        let pf = pa
            .files
            .get(rel)
            .and_then(|o| o.as_deref())
            .or_else(|| {
                if pa.file_path.as_deref() == Some(rel.as_str()) {
                    pa.file_content.as_deref()
                } else {
                    None
                }
            })
            .map(takt_uat::norm);
        if cf != pf {
            return false;
        }
    }
    true
}

struct PoolState {
    limit: usize,
    in_flight: usize,
    fell_back: bool,
    overlap_epoch: u64,
}

/// Coordinates concurrent analyst requests over one shared `GearboxRouter` (preserving one open
/// pacer), caps in-flight HTTP calls at `side_by_side` (SPEC-6 §2.2), and falls back to one at a
/// time if the server refuses a request made beside others (SPEC-6 §2.4).
struct AnalystPool {
    router: Arc<GearboxRouter>,
    gear: Gear,
    asked_log: Arc<AskedLog>,
    state: Mutex<PoolState>,
    notify: Notify,
    last_model: Mutex<Option<String>>,
    notices: mpsc::UnboundedSender<(BuildPhase, String)>,
}

struct InFlightGuard {
    pool: Arc<AnalystPool>,
    active: bool,
}

impl InFlightGuard {
    fn new(pool: Arc<AnalystPool>) -> Self {
        Self { pool, active: true }
    }

    fn release_and_check_overlap(mut self, started_with_others: bool, start_epoch: u64) -> bool {
        self.active = false;
        let mut st = self.pool.state.lock().unwrap();
        let overlapped = started_with_others || st.overlap_epoch != start_epoch || st.in_flight > 1;
        st.in_flight = st.in_flight.saturating_sub(1);
        self.pool.notify.notify_waiters();
        overlapped
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            let mut st = self.pool.state.lock().unwrap();
            st.in_flight = st.in_flight.saturating_sub(1);
            self.pool.notify.notify_waiters();
        }
    }
}

impl AnalystPool {
    fn new(
        router: Arc<GearboxRouter>,
        gear: Gear,
        asked_log: Arc<AskedLog>,
        side_by_side: usize,
        notices: mpsc::UnboundedSender<(BuildPhase, String)>,
    ) -> Arc<Self> {
        Arc::new(Self {
            router,
            gear,
            asked_log,
            state: Mutex::new(PoolState {
                limit: side_by_side.clamp(1, 16),
                in_flight: 0,
                fell_back: false,
                overlap_epoch: 0,
            }),
            notify: Notify::new(),
            last_model: Mutex::new(None),
            notices,
        })
    }

    fn total_written(&self) -> usize {
        self.asked_log.total_written()
    }

    fn last_model(&self) -> Option<String> {
        self.last_model.lock().unwrap().clone()
    }

    async fn acquire_slot(self: &Arc<Self>) -> (InFlightGuard, u64, bool, bool) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut st = self.state.lock().unwrap();
                if st.in_flight < st.limit {
                    st.in_flight += 1;
                    let overlapped_now = st.in_flight > 1;
                    if overlapped_now {
                        st.overlap_epoch = st.overlap_epoch.wrapping_add(1);
                    }
                    let epoch = st.overlap_epoch;
                    let sequential = st.limit <= 1;
                    return (
                        InFlightGuard::new(Arc::clone(self)),
                        epoch,
                        overlapped_now,
                        sequential,
                    );
                }
            }
            notified.await;
        }
    }

    fn trigger_sequential_fallback(&self, phase: BuildPhase) {
        let should_announce = {
            let mut st = self.state.lock().unwrap();
            st.limit = 1;
            let first = !st.fell_back;
            st.fell_back = true;
            self.notify.notify_waiters();
            first
        };
        if should_announce {
            let _ = self.notices.send((
                phase,
                "the model server did not take requests side by side; asking one at a time".into(),
            ));
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_once(
        self: &Arc<Self>,
        role: &str,
        criterion: Option<&str>,
        refill: bool,
        attempt: usize,
        messages: &[ChatMessage],
        max_tokens: usize,
        allow_concurrent: bool,
        phase: BuildPhase,
    ) -> Result<AnalystReply> {
        loop {
            let (in_flight_guard, start_epoch, started_with_others, sequential) =
                self.acquire_slot().await;
            let ask_guard = self.asked_log.reserve();
            let started_at = now_rfc3339_utc();
            let t0 = Instant::now();

            if sequential || !allow_concurrent {
                let res = self
                    .router
                    .send_messages(self.gear, messages, max_tokens, 0.2, None)
                    .await;
                let seconds = (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
                drop(in_flight_guard);
                let resp = res?;
                if !resp.model.is_empty() {
                    *self.last_model.lock().unwrap() = Some(resp.model.clone());
                }
                return Ok(AnalystReply {
                    guard: ask_guard,
                    role: role.to_string(),
                    criterion: criterion.map(str::to_string),
                    refill,
                    attempt,
                    started_at,
                    seconds,
                    messages: messages.to_vec(),
                    resp,
                });
            }

            let res = self
                .router
                .send_messages_no_retry(self.gear, messages, max_tokens, 0.2, None)
                .await;
            let seconds = (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
            let ran_beside_others =
                in_flight_guard.release_and_check_overlap(started_with_others, start_epoch);

            match res {
                Ok(resp) => {
                    if !resp.model.is_empty() {
                        *self.last_model.lock().unwrap() = Some(resp.model.clone());
                    }
                    return Ok(AnalystReply {
                        guard: ask_guard,
                        role: role.to_string(),
                        criterion: criterion.map(str::to_string),
                        refill,
                        attempt,
                        started_at,
                        seconds,
                        messages: messages.to_vec(),
                        resp,
                    });
                }
                Err(_) if ran_beside_others => {
                    // SPEC-6 §2.4: Discard failed concurrent attempt, switch to one at a time,
                    // wait for in-flight requests to finish via acquire_slot(), and retry alone.
                    ask_guard.discard();
                    self.trigger_sequential_fallback(phase);
                    continue;
                }
                Err(_err) => {
                    // Failed while completely alone: keep the single transport retry as before.
                    ask_guard.discard();
                    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                    let (retry_guard, retry_epoch, retry_overlapped, _) = self.acquire_slot().await;
                    let retry_ask_guard = self.asked_log.reserve();
                    let retry_started = now_rfc3339_utc();
                    let t1 = Instant::now();
                    let retry_res = self
                        .router
                        .send_messages_no_retry(self.gear, messages, max_tokens, 0.2, None)
                        .await;
                    let retry_secs = (t1.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
                    let retry_beside =
                        retry_guard.release_and_check_overlap(retry_overlapped, retry_epoch);
                    match retry_res {
                        Ok(resp) => {
                            if !resp.model.is_empty() {
                                *self.last_model.lock().unwrap() = Some(resp.model.clone());
                            }
                            return Ok(AnalystReply {
                                guard: retry_ask_guard,
                                role: role.to_string(),
                                criterion: criterion.map(str::to_string),
                                refill,
                                attempt,
                                started_at: retry_started,
                                seconds: retry_secs,
                                messages: messages.to_vec(),
                                resp,
                            });
                        }
                        Err(_) if retry_beside => {
                            retry_ask_guard.discard();
                            self.trigger_sequential_fallback(phase);
                            continue;
                        }
                        Err(final_err) => return Err(final_err),
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_attempt(
        self: &Arc<Self>,
        role: &str,
        criterion: Option<&str>,
        refill: bool,
        attempt: usize,
        messages: &[ChatMessage],
        allow_concurrent: bool,
        phase: BuildPhase,
    ) -> Result<AnalystReply> {
        let ep_max = self
            .router
            .endpoint_for(self.gear)
            .map(|e| e.effective_max_tokens())
            .unwrap_or(4096);
        let max_tok = ep_max.clamp(2048, 8192);
        let reply = self
            .send_once(
                role,
                criterion,
                refill,
                attempt,
                messages,
                max_tok,
                allow_concurrent,
                phase,
            )
            .await?;
        if reply.resp.finish_reason == "length" {
            reply.finish(false, Some("answer cut off at length limit".into()))?;
            let bigger = (max_tok * 2).min(16384);
            return self
                .send_once(
                    role,
                    criterion,
                    refill,
                    attempt,
                    messages,
                    bigger,
                    allow_concurrent,
                    phase,
                )
                .await;
        }
        Ok(reply)
    }
}

fn sync_analyst_state(rec: &mut BuildRecord, pool: &AnalystPool) {
    rec.model_requests.analyst = pool.total_written();
    if let Some(m) = pool.last_model() {
        rec.models.analyst.model = m;
    }
}

fn drain_notices(
    rx: &mut mpsc::UnboundedReceiver<(BuildPhase, String)>,
    interaction: &dyn BuildInteraction,
) {
    while let Ok((phase, msg)) = rx.try_recv() {
        interaction.on_phase(phase, &msg);
    }
}

struct AnalystReply {
    guard: AskedSlotGuard,
    role: String,
    criterion: Option<String>,
    refill: bool,
    attempt: usize,
    started_at: String,
    seconds: f64,
    messages: Vec<ChatMessage>,
    resp: ModelResponse,
}

impl AnalystReply {
    fn finish(self, usable: bool, fault: Option<String>) -> Result<()> {
        self.guard.finish(AskedRecord {
            format: ASKED_FORMAT_ID.into(),
            n: 0,
            role: self.role,
            criterion: self.criterion,
            refill: self.refill,
            attempt: self.attempt,
            started_at: self.started_at,
            seconds: self.seconds,
            messages: self.messages,
            answer: self.resp.content,
            finish_reason: self.resp.finish_reason,
            prompt_tokens: self.resp.prompt_tokens,
            completion_tokens: self.resp.completion_tokens,
            usable,
            fault,
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn build_check_program(
    pool: &Arc<AnalystPool>,
    program: &str,
    spec: &str,
    answers: &[Answer],
    criteria: &[CriterionRecord],
    check_dir: &Path,
    check_target: &Path,
) -> Result<std::result::Result<PathBuf, String>> {
    std::fs::create_dir_all(check_dir.join("src"))?;
    let manifest = format!(
        "[package]\nname = \"{program}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n"
    );
    std::fs::write(check_dir.join("Cargo.toml"), manifest)?;

    let mut msgs = build_check_messages(program, spec, answers, criteria);
    for attempt in 1..=3 {
        let reply = pool
            .send_attempt(
                "check",
                None,
                false,
                attempt,
                &msgs,
                true,
                BuildPhase::Tests,
            )
            .await?;
        let raw = reply.resp.content.clone();
        let code = match extract_rust_code_block(&raw) {
            Ok(c) => c,
            Err(err) => {
                reply.finish(false, Some(err.clone()))?;
                if attempt == 3 {
                    return Ok(Err(err));
                }
                append_correction(&mut msgs, "check", &raw, &err);
                continue;
            }
        };
        std::fs::write(check_dir.join("src").join("main.rs"), &code)?;
        // SPEC-6 §2.1: Compile on a blocking worker outside the request concurrency slot so
        // requests under way beside it are never held up.
        let check_dir_owned = check_dir.to_path_buf();
        let check_target_owned = check_target.to_path_buf();
        let program_owned = program.to_string();
        let compiled = tokio::task::spawn_blocking(move || {
            takt_uat::build_cargo_binary(
                &check_dir_owned,
                Some(&program_owned),
                Some(&check_target_owned),
                false,
            )
        })
        .await
        .map_err(|e| anyhow::anyhow!("check build task failed: {e}"))?;
        match compiled {
            Ok(exe) => {
                reply.finish(true, None)?;
                return Ok(Ok(exe));
            }
            Err(build_err) => {
                let mut msg = build_err.message;
                if msg.chars().count() > 3500 {
                    msg = msg.chars().take(3500).collect::<String>() + "\n...(truncated)";
                }
                let fault = format!("Rust compiler error:\n{msg}");
                reply.finish(false, Some(fault.clone()))?;
                if attempt == 3 {
                    return Ok(Err(format!("check program did not compile: {msg}")));
                }
                append_correction(&mut msgs, "check", &raw, &fault);
            }
        }
    }
    unreachable!()
}

#[allow(clippy::too_many_arguments)]
async fn ask_uat_refill(
    pool: &Arc<AnalystPool>,
    program: &str,
    spec: &str,
    answers: &[Answer],
    all_criteria: &[CriterionRecord],
    target: &CriterionRecord,
    missing_visible: usize,
    missing_sealed: usize,
) -> Result<std::result::Result<Vec<UatCase>, String>> {
    let mut msgs = build_uat_refill_messages(
        program,
        spec,
        answers,
        all_criteria,
        target,
        missing_visible,
        missing_sealed,
    );
    for attempt in 1..=3 {
        let reply = pool
            .send_attempt(
                "uat",
                Some(&target.id),
                true,
                attempt,
                &msgs,
                true,
                BuildPhase::Confirming,
            )
            .await?;
        let raw = reply.resp.content.clone();
        match parse_and_check_uat_refill(&raw, program, target) {
            Ok(cases) => {
                reply.finish(true, None)?;
                return Ok(Ok(cases));
            }
            Err(err) => {
                reply.finish(false, Some(err.clone()))?;
                if attempt == 3 {
                    return Ok(Err(format!(
                        "could not read valid refill `uat` answer for `{}`: {err}",
                        target.id
                    )));
                }
                append_correction(&mut msgs, "uat", &raw, &err);
            }
        }
    }
    unreachable!()
}

fn parse_and_check_uat_refill(
    raw: &str,
    program: &str,
    target: &CriterionRecord,
) -> std::result::Result<Vec<UatCase>, String> {
    let val = extract_json_object(raw)?;
    let arr = val
        .get("cases")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing `cases` array".to_string())?;
    if arr.is_empty() {
        return Err("cases array is empty".into());
    }
    let mut normalized = Vec::with_capacity(arr.len());
    let mut vis_n = 0usize;
    let mut sea_n = 0usize;
    for item in arr {
        let mut cloned = item.clone();
        if let Some(obj) = cloned.as_object_mut() {
            obj.insert("criterion".into(), json!(target.id));
            match obj.get("sealed").and_then(Value::as_bool) {
                Some(false) => {
                    vis_n += 1;
                    obj.insert("id".into(), json!(format!("{}.rv{vis_n}", target.id)));
                }
                Some(true) => {
                    sea_n += 1;
                    obj.insert("id".into(), json!(format!("{}.rs{sea_n}", target.id)));
                }
                None => {}
            }
        }
        normalized.push(cloned);
    }

    let wrapped = json!({
        "format": takt_uat::FORMAT_ID,
        "program": program,
        "criteria": [{"id": target.id, "text": target.text}],
        "cases": normalized,
    });
    // SPEC-6 §1.3: Too few cases of a kind is no fault; validate format leniently.
    let probs = takt_uat::validate_value(&wrapped, true);
    if !probs.is_empty() {
        return Err(probs.join("\n"));
    }
    let doc: UatDoc = serde_json::from_value(wrapped)
        .map_err(|e| format!("failed deserializing validated refill UAT cases: {e}"))?;
    Ok(doc.cases)
}

async fn ask_questions(
    pool: &Arc<AnalystPool>,
    spec: &str,
) -> Result<std::result::Result<Vec<Question>, String>> {
    let mut msgs = build_questions_messages(spec);
    for attempt in 1..=3 {
        let reply = pool
            .send_attempt(
                "questions",
                None,
                false,
                attempt,
                &msgs,
                false,
                BuildPhase::Questions,
            )
            .await?;
        let raw = reply.resp.content.clone();
        match parse_questions_answer(&raw) {
            Ok(qs) => {
                reply.finish(true, None)?;
                return Ok(Ok(qs));
            }
            Err(err) => {
                reply.finish(false, Some(err.clone()))?;
                if attempt == 3 {
                    return Ok(Err(format!("could not read `questions` answer: {err}")));
                }
                append_correction(&mut msgs, "questions", &raw, &err);
            }
        }
    }
    unreachable!()
}

fn parse_questions_answer(raw: &str) -> std::result::Result<Vec<Question>, String> {
    let val = extract_json_object(raw)?;
    let arr = val
        .get("questions")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing `questions` array".to_string())?;
    if arr.len() > 5 {
        return Err(format!("at most 5 questions allowed (got {})", arr.len()));
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (idx, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| format!("question {} must be an object", idx + 1))?;
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("Q{}", idx + 1));
        if !seen.insert(id.clone()) {
            return Err(format!("duplicate question id `{id}`"));
        }
        let text = obj
            .get("text")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("question `{id}` is missing text"))?
            .to_string();
        let default = obj
            .get("default")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("question `{id}` is missing a default answer"))?
            .to_string();
        out.push(Question { id, text, default });
    }
    Ok(out)
}

async fn ask_criteria(
    pool: &Arc<AnalystPool>,
    spec: &str,
    answers: &[Answer],
    prior: Option<&[CriterionRecord]>,
    correction: Option<&str>,
) -> Result<std::result::Result<(String, Vec<CriterionRecord>), String>> {
    let mut msgs = build_criteria_messages(spec, answers, prior, correction);
    for attempt in 1..=3 {
        let reply = pool
            .send_attempt(
                "criteria",
                None,
                false,
                attempt,
                &msgs,
                false,
                BuildPhase::Criteria,
            )
            .await?;
        let raw = reply.resp.content.clone();
        match parse_criteria_answer(&raw) {
            Ok(res) => {
                reply.finish(true, None)?;
                return Ok(Ok(res));
            }
            Err(err) => {
                reply.finish(false, Some(err.clone()))?;
                if attempt == 3 {
                    return Ok(Err(format!("could not read `criteria` answer: {err}")));
                }
                append_correction(&mut msgs, "criteria", &raw, &err);
            }
        }
    }
    unreachable!()
}

fn parse_criteria_answer(raw: &str) -> std::result::Result<(String, Vec<CriterionRecord>), String> {
    let val = extract_json_object(raw)?;
    let raw_prog = val
        .get("program")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing `program` string".to_string())?;
    let program = sanitize_program_name(raw_prog)
        .ok_or_else(|| format!("invalid program name `{raw_prog}`"))?;
    let arr = val
        .get("criteria")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing `criteria` array".to_string())?;
    if arr.is_empty() || arr.len() > 12 {
        return Err(format!(
            "criteria must have 1 to 12 entries (got {})",
            arr.len()
        ));
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (idx, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| format!("criterion {} must be an object", idx + 1))?;
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| takt_uat::valid_id(s))
            .ok_or_else(|| format!("criterion {} has missing or invalid id", idx + 1))?
            .to_string();
        if !seen.insert(id.clone()) {
            return Err(format!("duplicate criterion id `{id}`"));
        }
        let text = obj
            .get("text")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("criterion `{id}` is missing text"))?
            .to_string();
        out.push(CriterionRecord {
            id,
            text,
            status: "pending".into(),
        });
    }
    Ok((program, out))
}

#[allow(clippy::too_many_arguments)]
async fn ask_uat_for_criterion(
    pool: &Arc<AnalystPool>,
    program: &str,
    spec: &str,
    answers: &[Answer],
    all_criteria: &[CriterionRecord],
    target: &CriterionRecord,
) -> Result<std::result::Result<Vec<UatCase>, String>> {
    let mut msgs = build_uat_messages(program, spec, answers, all_criteria, target);
    for attempt in 1..=3 {
        let reply = pool
            .send_attempt(
                "uat",
                Some(&target.id),
                false,
                attempt,
                &msgs,
                true,
                BuildPhase::Tests,
            )
            .await?;
        let raw = reply.resp.content.clone();
        match parse_and_check_uat_cases(&raw, program, target) {
            Ok(cases) => {
                reply.finish(true, None)?;
                return Ok(Ok(cases));
            }
            Err(err) => {
                reply.finish(false, Some(err.clone()))?;
                if attempt == 3 {
                    return Ok(Err(format!(
                        "could not read valid `uat` answer for `{}`: {err}",
                        target.id
                    )));
                }
                append_correction(&mut msgs, "uat", &raw, &err);
            }
        }
    }
    unreachable!()
}

fn parse_and_check_uat_cases(
    raw: &str,
    program: &str,
    target: &CriterionRecord,
) -> std::result::Result<Vec<UatCase>, String> {
    let val = extract_json_object(raw)?;
    let arr = val
        .get("cases")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing `cases` array".to_string())?;
    if arr.is_empty() {
        return Err("cases array is empty".into());
    }

    // SPEC §2: takt names cases `<criterion>.v<n>` and `<criterion>.s<n>`.
    let mut normalized = Vec::with_capacity(arr.len());
    let mut vis_n = 0usize;
    let mut sea_n = 0usize;
    for item in arr {
        let mut cloned = item.clone();
        if let Some(obj) = cloned.as_object_mut() {
            if !obj.contains_key("criterion") {
                obj.insert("criterion".into(), json!(target.id));
            }
            match obj.get("sealed").and_then(Value::as_bool) {
                Some(false) => {
                    vis_n += 1;
                    obj.insert("id".into(), json!(format!("{}.v{vis_n}", target.id)));
                }
                Some(true) => {
                    sea_n += 1;
                    obj.insert("id".into(), json!(format!("{}.s{sea_n}", target.id)));
                }
                None => {}
            }
        }
        normalized.push(cloned);
    }

    let wrapped = json!({
        "format": takt_uat::FORMAT_ID,
        "program": program,
        "criteria": [{"id": target.id, "text": target.text}],
        "cases": normalized,
    });
    // SPEC-6 §1.3: Too few cases of a kind is no fault; validate format leniently.
    let probs = takt_uat::validate_value(&wrapped, true);
    if !probs.is_empty() {
        return Err(probs.join("\n"));
    }
    let doc: UatDoc = serde_json::from_value(wrapped)
        .map_err(|e| format!("failed deserializing validated UAT cases: {e}"))?;
    Ok(doc.cases)
}

async fn ask_plan(
    pool: &Arc<AnalystPool>,
    program: &str,
    spec: &str,
    answers: &[Answer],
    criteria: &[CriterionRecord],
) -> Result<std::result::Result<Vec<PlanStep>, String>> {
    let mut msgs = build_plan_messages(program, spec, answers, criteria);
    for attempt in 1..=3 {
        let reply = pool
            .send_attempt("plan", None, false, attempt, &msgs, true, BuildPhase::Tests)
            .await?;
        let raw = reply.resp.content.clone();
        match parse_plan_answer(&raw, criteria) {
            Ok(steps) => {
                reply.finish(true, None)?;
                return Ok(Ok(steps));
            }
            Err(err) => {
                reply.finish(false, Some(err.clone()))?;
                if attempt == 3 {
                    return Ok(Err(format!("could not read `plan` answer: {err}")));
                }
                append_correction(&mut msgs, "plan", &raw, &err);
            }
        }
    }
    unreachable!()
}

fn parse_plan_answer(
    raw: &str,
    criteria: &[CriterionRecord],
) -> std::result::Result<Vec<PlanStep>, String> {
    let val = extract_json_object(raw)?;
    let arr = val
        .get("steps")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing `steps` array".to_string())?;
    if arr.is_empty() {
        return Err("steps array must not be empty".into());
    }
    let valid_crits: HashSet<&str> = criteria.iter().map(|c| c.id.as_str()).collect();
    let mut covered: HashSet<String> = HashSet::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut steps = Vec::new();
    for (idx, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| format!("step {} must be an object", idx + 1))?;
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("S{}", idx + 1));
        if !seen_ids.insert(id.clone()) {
            return Err(format!("duplicate step id `{id}`"));
        }
        let goal = obj
            .get("goal")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("step `{id}` is missing goal"))?
            .to_string();
        let c_arr = obj
            .get("criteria")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("step `{id}` is missing criteria array"))?;
        if c_arr.is_empty() {
            return Err(format!("step `{id}` must name at least one criterion"));
        }
        let mut step_crits = Vec::new();
        for c in c_arr {
            let cid = c
                .as_str()
                .ok_or_else(|| format!("step `{id}` criteria must be strings"))?;
            if !valid_crits.contains(cid) {
                return Err(format!("step `{id}` references unknown criterion `{cid}`"));
            }
            covered.insert(cid.to_string());
            if !step_crits.iter().any(|x| x == cid) {
                step_crits.push(cid.to_string());
            }
        }
        steps.push(PlanStep {
            id,
            criteria: step_crits,
            goal,
        });
    }
    let missing: Vec<&str> = criteria
        .iter()
        .map(|c| c.id.as_str())
        .filter(|cid| !covered.contains(*cid))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "plan must cover every criterion; missing: {}",
            missing.join(", ")
        ));
    }
    Ok(steps)
}

struct VerdictEval {
    verdict: VerdictRecord,
    per_criterion_visible: BTreeMap<String, (usize, usize)>,
    per_criterion_sealed: BTreeMap<String, (usize, usize)>,
    criterion_order: Vec<String>,
    short_criteria: Vec<String>,
}

impl VerdictEval {
    fn failed_sealed_criteria(&self) -> Vec<(String, usize, usize)> {
        let mut out = Vec::new();
        for cid in &self.criterion_order {
            if let Some(&(passed, total)) = self.per_criterion_sealed.get(cid)
                && passed < total
            {
                out.push((cid.clone(), passed, total));
            }
        }
        out
    }
}

fn copy_program_to_clean_dir(project_dir: &Path, clean_dir: &Path) -> Result<()> {
    let cargo_toml = project_dir.join("Cargo.toml");
    if cargo_toml.is_file() {
        std::fs::copy(&cargo_toml, clean_dir.join("Cargo.toml"))?;
    }
    let cargo_lock = project_dir.join("Cargo.lock");
    if cargo_lock.is_file() {
        std::fs::copy(&cargo_lock, clean_dir.join("Cargo.lock"))?;
    }
    let src_dir = project_dir.join("src");
    if src_dir.is_dir() {
        for entry in walkdir::WalkDir::new(&src_dir)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let p = entry.path();
            let rel = p.strip_prefix(project_dir)?;
            let dst = clean_dir.join(rel);
            if entry.file_type().is_dir() {
                std::fs::create_dir_all(&dst)?;
            } else if entry.file_type().is_file() {
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::copy(p, &dst)?;
            }
        }
    }
    Ok(())
}

fn tally_by_criterion(
    doc: &UatDoc,
    rep: Option<&UatRunReport>,
) -> BTreeMap<String, (usize, usize)> {
    let mut map: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for c in &doc.cases {
        map.entry(c.criterion.clone()).or_insert((0, 0)).1 += 1;
    }
    if let Some(r) = rep {
        for row in &r.cases {
            if row.passed {
                map.entry(row.criterion.clone()).or_insert((0, 0)).0 += 1;
            }
        }
    }
    map
}

fn run_doc_or_empty(doc: &UatDoc, exe: &Path) -> Result<UatRunReport> {
    if doc.cases.is_empty() {
        return Ok(UatRunReport {
            format: takt_uat::RESULT_FORMAT_ID.into(),
            cases: Vec::new(),
            summary: RunSummary {
                passed: 0,
                failed: 0,
            },
        });
    }
    takt_uat::run_selected(doc, exe, SetFilter::All, None)
        .map_err(|m| anyhow::anyhow!("UAT run failed: {m}"))
}

fn build_clean_release(
    project_dir: &Path,
    program: &str,
) -> Result<(tempfile::TempDir, std::result::Result<PathBuf, String>)> {
    let tmp = tempfile::Builder::new().prefix("takt-verdict-").tempdir()?;
    let clean_src = tmp.path().join("pkg");
    let clean_target = tmp.path().join("target");
    std::fs::create_dir_all(&clean_src)?;
    copy_program_to_clean_dir(project_dir, &clean_src)?;
    let res = takt_uat::build_cargo_binary(&clean_src, Some(program), Some(&clean_target), true)
        .map_err(|e| e.message);
    Ok((tmp, res))
}

fn find_short_criteria(
    criterion_order: &[String],
    per_sea: &BTreeMap<String, (usize, usize)>,
) -> Vec<String> {
    criterion_order
        .iter()
        .filter(|cid| {
            let st = per_sea.get(*cid).map(|&(_, t)| t).unwrap_or(0);
            st < 2
        })
        .cloned()
        .collect()
}

fn make_probe_record(
    report: &takt_uat::ProbeReport,
    died_at_first: usize,
    repairs: usize,
) -> ProbeRecord {
    ProbeRecord {
        planned: report.planned,
        ran: report.ran,
        died: report.died,
        died_at_first,
        repairs,
        calls: report
            .calls
            .iter()
            .take(takt_uat::PROBE_ENOUGH_DIED)
            .cloned()
            .collect(),
    }
}

fn evaluate_verdict_on_exe(
    visible_doc: &UatDoc,
    sealed_doc: &UatDoc,
    exe_opt: Option<&Path>,
) -> Result<VerdictEval> {
    let criterion_order: Vec<String> = visible_doc.criteria.iter().map(|c| c.id.clone()).collect();

    match exe_opt {
        Some(exe) => {
            let vis_rep = run_doc_or_empty(visible_doc, exe)?;
            let sea_rep = run_doc_or_empty(sealed_doc, exe)?;

            let per_vis = tally_by_criterion(visible_doc, Some(&vis_rep));
            let per_sea = tally_by_criterion(sealed_doc, Some(&sea_rep));
            let short_criteria = find_short_criteria(&criterion_order, &per_sea);
            let accepted = vis_rep.summary.failed == 0
                && sea_rep.summary.failed == 0
                && short_criteria.is_empty();
            Ok(VerdictEval {
                verdict: VerdictRecord {
                    accepted,
                    visible: Counts {
                        passed: vis_rep.summary.passed,
                        failed: vis_rep.summary.failed,
                    },
                    sealed: Counts {
                        passed: sea_rep.summary.passed,
                        failed: sea_rep.summary.failed,
                    },
                },
                per_criterion_visible: per_vis,
                per_criterion_sealed: per_sea,
                criterion_order,
                short_criteria,
            })
        }
        None => {
            // Release build failed -> all cases count as failed (L7).
            let per_vis = tally_by_criterion(visible_doc, None);
            let per_sea = tally_by_criterion(sealed_doc, None);
            let short_criteria = find_short_criteria(&criterion_order, &per_sea);
            Ok(VerdictEval {
                verdict: VerdictRecord {
                    accepted: false,
                    visible: Counts {
                        passed: 0,
                        failed: visible_doc.cases.len(),
                    },
                    sealed: Counts {
                        passed: 0,
                        failed: sealed_doc.cases.len(),
                    },
                },
                per_criterion_visible: per_vis,
                per_criterion_sealed: per_sea,
                criterion_order,
                short_criteria,
            })
        }
    }
}

fn apply_verdict_to_record(rec: &mut BuildRecord, eval: &VerdictEval) {
    for c in &mut rec.criteria {
        let (vp, vt) = eval
            .per_criterion_visible
            .get(&c.id)
            .copied()
            .unwrap_or((0, 0));
        let (sp, st) = eval
            .per_criterion_sealed
            .get(&c.id)
            .copied()
            .unwrap_or((0, 0));
        // SPEC-3 §1 step 7 (WO-006 Change 1): A criterion needs >= 2 binding cases the builder
        // has not seen (confirmed sealed + upheld); no visible case is required, and every
        // binding case of the criterion must pass.
        let ok = st >= 2 && vp == vt && sp == st;
        c.status = if ok { "passed".into() } else { "failed".into() };
    }
    rec.verdict = Some(eval.verdict.clone());
}

#[cfg(test)]
mod tests {
    use super::*;
    use takt_uat::{CaseOutcome, ExitSpec, TextMatcher, UatExpect, UatStep};

    fn sample_case() -> UatCase {
        let mut files = BTreeMap::new();
        files.insert(
            "out.txt".to_string(),
            Some(TextMatcher {
                equals: Some("expected\n".into()),
                ..Default::default()
            }),
        );
        UatCase {
            id: "AC-1.s3".into(),
            criterion: "AC-1".into(),
            sealed: true,
            files: BTreeMap::new(),
            steps: vec![UatStep {
                args: vec!["Bob".into()],
                stdin: String::new(),
                timeout_s: 10,
                expect: UatExpect {
                    exit: ExitSpec::Code(0),
                    stdout: Some(TextMatcher {
                        equals: Some("Hello, Bobby!\n".into()),
                        ..Default::default()
                    }),
                    stderr: None,
                    files,
                },
            }],
        }
    }

    #[test]
    fn same_failure_output_normalizes_crlf_and_checks_only_checked_channels() {
        let case = sample_case();
        let mut check_files = BTreeMap::new();
        check_files.insert("out.txt".into(), Some("actual\r\n".into()));
        let check_actual = StepActual {
            exit: Some(0),
            stdout: "Hello, Bob!\r\n".into(),
            stderr: "ignored-a".into(),
            file_path: None,
            file_content: None,
            files: check_files,
            timed_out: false,
            output_exceeded: false,
        };
        let mut prog_files = BTreeMap::new();
        prog_files.insert("out.txt".into(), Some("actual\n".into()));
        let prog_outcome = CaseOutcome {
            id: case.id.clone(),
            criterion: case.criterion.clone(),
            sealed: case.sealed,
            passed: false,
            failed_step: Some(1),
            reason: Some("stdout".into()),
            explanation: None,
            actual: Some(StepActual {
                exit: Some(0),
                stdout: "Hello, Bob!\n".into(),
                stderr: "ignored-b".into(),
                file_path: None,
                file_content: None,
                files: prog_files,
                timed_out: false,
                output_exceeded: false,
            }),
        };
        assert!(same_failure_output(
            &case,
            Some(1),
            Some("stdout"),
            Some(&check_actual),
            &prog_outcome
        ));

        // Different stdout -> undecided (not same_failure_output)
        let mut diff_prog = prog_outcome.clone();
        diff_prog.actual.as_mut().unwrap().stdout = "Hi, Bob!\n".into();
        assert!(!same_failure_output(
            &case,
            Some(1),
            Some("stdout"),
            Some(&check_actual),
            &diff_prog
        ));
    }

    #[tokio::test]
    async fn analyst_pool_propagates_error_when_request_fails_alone() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let mut cfg = TaktConfig::default();
        cfg.gearbox.gear1_local.endpoint = format!("http://{addr}/v1");
        cfg.gearbox.gear1_local.model = "dead-model".into();

        let tmp = tempfile::tempdir().unwrap();
        let router = Arc::new(GearboxRouter::new(cfg));
        let asked_log = AskedLog::open(tmp.path());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let pool = AnalystPool::new(router, Gear::G1Local, asked_log, 4, tx);

        let msgs = vec![ChatMessage::system("sys"), ChatMessage::user("hi")];
        let res = pool
            .send_attempt(
                "uat",
                Some("AC-1"),
                false,
                1,
                &msgs,
                true,
                BuildPhase::Tests,
            )
            .await;
        assert!(
            res.is_err(),
            "a request that fails alone must end the build"
        );
        assert!(
            rx.try_recv().is_err(),
            "failing alone must not emit side-by-side fallback notice"
        );
        assert_eq!(pool.total_written(), 0);
    }
}
