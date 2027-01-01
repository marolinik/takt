use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, Paragraph, Sparkline, Wrap};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use takt_core::{
    AltitudeMode, CandidateVariant, EnvIntrospection, Gear, HardwareSnapshot, LoopContract,
    LoopEvent, LoopOutcome, LoopPhase, LoopResult, OutcomeCard, OutcomeStatus, PolicyConfig,
    RunReceipt, TaktConfig, ThermalGovernor,
};
use takt_engine::{
    EngineContext, JanitorProposal, apply_winning_files, run_loop, scan_janitor_proposals,
};
use takt_git::GitConnector;
use takt_graph::{LoopTrigger, RepoGraph};
use takt_router::GearboxRouter;
use takt_scars::{Scar, ScarStore};
use tokio::sync::{broadcast, mpsc};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ActiveAltitude {
    Vibe,
    Code,
}

#[derive(Clone)]
pub struct TrackRow {
    pub loop_id: String,
    pub target_file: String,
    pub phase: LoopPhase,
    pub tick: usize,
    pub max_ticks: usize,
    pub gear: Gear,
    pub active_races: usize,
    pub capsule_tokens: usize,
    pub capsule_budget: usize,
    pub oracle_ms: u128,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OracleWatchStatus {
    Unchecked,
    Green,
    Red {
        failing_count: usize,
        failing_tests: Vec<String>,
    },
}

impl OracleWatchStatus {
    pub fn badge(&self) -> String {
        match self {
            OracleWatchStatus::Unchecked => "IDLE".into(),
            OracleWatchStatus::Green => "GREEN".into(),
            OracleWatchStatus::Red { failing_count, .. } => format!("RED({})", failing_count),
        }
    }
}

pub struct AppState {
    pub repo_root: PathBuf,
    pub cfg: TaktConfig,
    pub policy: PolicyConfig,
    pub altitude: ActiveAltitude,
    pub introspection: EnvIntrospection,
    pub triggers: Vec<LoopTrigger>,
    pub selected_trigger: usize,
    pub janitor_proposals: Vec<JanitorProposal>,
    pub selected_janitor: usize,
    pub show_janitor_panel: bool,
    pub cards: Vec<OutcomeCard>,
    pub selected_card: usize,
    pub tracks: Vec<TrackRow>,
    pub fitness_series: Vec<u64>,
    pub best_metric: Option<f64>,
    pub event_log: VecDeque<String>,
    pub tick_lines: VecDeque<String>,
    pub oracle_status: OracleWatchStatus,
    pub last_green_summary: Option<String>,
    pub today_receipt_summary: Option<String>,
    pub scars: Vec<Scar>,
    pub checkpoints_count: usize,
    pub last_checkpoint: Option<String>,
    pub hw: HardwareSnapshot,
    pub capsule_tokens: usize,
    pub g3_remaining_pct: usize,
    pub secrets_redacted: usize,
    pub pending_variants: Vec<CandidateVariant>,
    pub selected_variant: usize,
    pub pending_target_file: Option<String>,
    pub impulse_mode: bool,
    pub impulse_input: String,
    pub status_banner: String,
    pub show_web_panel: bool,
    pub web_facts: Vec<String>,
    pub pulse_frame: usize,
}

impl AppState {
    pub fn bootstrap(
        repo_root: PathBuf,
        cfg: TaktConfig,
        policy: PolicyConfig,
        initial_cards: Vec<OutcomeCard>,
    ) -> Self {
        let introspection = EnvIntrospection::scan(&repo_root);
        let triggers = RepoGraph::scan_triggers(&repo_root, &policy).unwrap_or_default();
        let janitor_proposals = scan_janitor_proposals(&repo_root, &policy).unwrap_or_default();
        let scars = ScarStore::open(&repo_root)
            .and_then(|s| s.list_all_active(8))
            .unwrap_or_default();
        let mut thermal = ThermalGovernor::new(
            cfg.general.thermal_cpu_ceiling,
            cfg.general.max_parallel_races,
        );
        let hw = thermal.sample();

        let altitude = match cfg.general.default_altitude {
            AltitudeMode::Vibe => ActiveAltitude::Vibe,
            AltitudeMode::Code => ActiveAltitude::Code,
            AltitudeMode::Auto => {
                if !initial_cards.is_empty()
                    || (triggers.is_empty() && introspection.detected_manifests.is_empty())
                {
                    ActiveAltitude::Vibe
                } else if !triggers.is_empty() {
                    ActiveAltitude::Code
                } else {
                    ActiveAltitude::Vibe
                }
            }
        };

        let cards = if !initial_cards.is_empty() {
            initial_cards
        } else if !triggers.is_empty() {
            triggers
                .iter()
                .enumerate()
                .take(6)
                .map(|(i, t)| OutcomeCard {
                    id: format!("trig-{}", i + 1),
                    title: format!("{} ({}:L{})", t.goal, t.rel_path, t.line),
                    target_file: t.rel_path.clone(),
                    oracle_cmd: introspection.suggested_oracle.clone(),
                    status: OutcomeStatus::Pending,
                    ticks: 0,
                    preview_ports: vec![],
                    checkpoint_sha: None,
                })
                .collect()
        } else {
            vec![OutcomeCard {
                id: "ready-1".into(),
                title: "Press [i] to type a 1-sentence goal, or add `// @loop:` in code".into(),
                target_file: "src/main.rs".into(),
                oracle_cmd: introspection.suggested_oracle.clone(),
                status: OutcomeStatus::Pending,
                ticks: 0,
                preview_ports: vec![],
                checkpoint_sha: None,
            }]
        };

        let mut event_log = VecDeque::with_capacity(24);
        event_log.push_back(format!(
            "Introspected repo in {}ms -> {}",
            introspection.scan_ms,
            introspection.summary_line()
        ));
        if !janitor_proposals.is_empty() {
            event_log.push_back(format!(
                "Background Janitor found {} code-health proposal(s) — press [g] to inspect",
                janitor_proposals.len()
            ));
        }

        let today_receipt_summary = summarize_today_receipts(&repo_root);

        Self {
            repo_root,
            cfg,
            policy,
            altitude,
            introspection,
            triggers,
            selected_trigger: 0,
            janitor_proposals,
            selected_janitor: 0,
            show_janitor_panel: false,
            cards,
            selected_card: 0,
            tracks: Vec::new(),
            fitness_series: Vec::new(),
            best_metric: None,
            event_log,
            tick_lines: VecDeque::with_capacity(32),
            oracle_status: OracleWatchStatus::Unchecked,
            last_green_summary: None,
            today_receipt_summary,
            scars,
            checkpoints_count: 0,
            last_checkpoint: None,
            hw,
            capsule_tokens: 0,
            g3_remaining_pct: 100,
            secrets_redacted: 0,
            pending_variants: Vec::new(),
            selected_variant: 0,
            pending_target_file: None,
            impulse_mode: false,
            impulse_input: String::new(),
            status_banner: "IDLE — waiting for oracle check or save".into(),
            show_web_panel: false,
            web_facts: Vec::new(),
            pulse_frame: 0,
        }
    }

    pub fn active_variant(&self) -> Option<&CandidateVariant> {
        self.pending_variants
            .get(self.selected_variant)
            .or_else(|| self.pending_variants.first())
    }

    pub fn select_variant_by_key(&mut self, one_based: usize) {
        if self.pending_variants.is_empty() {
            self.status_banner = format!(
                "Selected live preview slot #{} (run [f] Fork 3x to generate parallel race variants)",
                one_based
            );
            return;
        }
        let idx = one_based.saturating_sub(1);
        if idx < self.pending_variants.len() {
            self.selected_variant = idx;
            let v = &self.pending_variants[idx];
            self.status_banner = format!(
                "Inspecting Variant #{}/{} ({} | fitness={} | {}ms | {}) — press [Enter] to merge",
                one_based,
                self.pending_variants.len(),
                v.gear.short(),
                v.fitness_score,
                v.oracle_ms,
                v.strategy
            );
        }
    }

    pub fn apply_event(&mut self, ev: LoopEvent) {
        self.capsule_tokens = ev.capsule_tokens;
        self.g3_remaining_pct = ev.g3_remaining_pct;
        self.secrets_redacted = ev.secrets_redacted;
        if ev.fitness_score > 0 {
            self.fitness_series.push(ev.fitness_score);
            if self.fitness_series.len() > 40 {
                self.fitness_series.remove(0);
            }
        }

        let row = TrackRow {
            loop_id: ev.loop_id.clone(),
            target_file: ev.target_file.clone(),
            phase: ev.phase,
            tick: ev.tick,
            max_ticks: ev.max_ticks,
            gear: ev.gear,
            active_races: ev.active_races,
            capsule_tokens: ev.capsule_tokens,
            capsule_budget: ev.capsule_budget,
            oracle_ms: ev.oracle_ms,
            message: ev.message.clone(),
        };

        if let Some(existing) = self.tracks.iter_mut().find(|t| t.loop_id == ev.loop_id) {
            *existing = row;
        } else {
            self.tracks.insert(0, row);
            self.tracks.truncate(8);
        }

        if let Some(card) = self.cards.iter_mut().find(|c| c.id == ev.loop_id) {
            card.ticks = ev.tick;
            card.status = match ev.phase {
                LoopPhase::Converged => OutcomeStatus::Passed,
                LoopPhase::Failed => OutcomeStatus::Failed,
                LoopPhase::Scar => OutcomeStatus::SelfHealing,
                _ => OutcomeStatus::Running,
            };
        }

        if ev.message.starts_with("REJECTED")
            || ev.message.starts_with("BANKED")
            || ev.message.starts_with("DRAFT")
            || ev.message.starts_with("REVERTED")
            || ev.message.starts_with("CONVERGED")
        {
            if self.tick_lines.len() >= 32 {
                self.tick_lines.pop_front();
            }
            self.tick_lines
                .push_back(format!("t{}: {}", ev.tick, ev.message));
        }

        self.status_banner = format!(
            "[{} | {}] {}",
            ev.phase.label(),
            ev.gear.short(),
            ev.message
        );
        self.push_log(self.status_banner.clone());
    }

    pub fn apply_loop_result(&mut self, res: LoopResult, target_file: String) {
        if let Some(sha) = res.checkpoint_sha.clone() {
            self.last_checkpoint = Some(sha);
            self.checkpoints_count += 1;
        }
        if res.best_metric.is_some() {
            self.best_metric = res.best_metric;
        }
        if !res.web_facts_used.is_empty() {
            self.web_facts = res.web_facts_used;
        }
        if res.outcome == LoopOutcome::AlreadyGreen {
            self.oracle_status = OracleWatchStatus::Green;
            self.status_banner = "GREEN (already passing)".into();
        } else if res.converged {
            let (added, deleted) = count_diff_add_del(&res.unified_diff);
            let files_n = res.receipt.files_changed.len().max(res.winning_files.len());
            let summary =
                format_green_summary(res.receipt.elapsed_ms, res.ticks, files_n, added, deleted);
            self.oracle_status = OracleWatchStatus::Green;
            self.last_green_summary = Some(summary.clone());
            self.today_receipt_summary = summarize_today_receipts(&self.repo_root);
            if !res.passing_variants.is_empty() {
                self.pending_variants = res.passing_variants;
                self.selected_variant = 0;
                self.pending_target_file = Some(target_file);
            }
            self.status_banner = summary;
        } else {
            self.oracle_status = OracleWatchStatus::Red {
                failing_count: res.receipt.failing_after.max(1),
                failing_tests: extract_failing_test_names(&res.last_oracle_output),
            };
            self.status_banner = format!(
                "RED({}) on {} after {} ticks",
                res.receipt.failing_after, target_file, res.ticks
            );
        }
        if let Ok(store) = ScarStore::open(&self.repo_root)
            && let Ok(list) = store.list_all_active(8)
        {
            self.scars = list;
        }
    }

    pub fn push_log(&mut self, msg: String) {
        if self.event_log.len() >= 24 {
            self.event_log.pop_front();
        }
        self.event_log.push_back(msg);
    }
}

pub async fn run_tui(
    repo_root: PathBuf,
    cfg: TaktConfig,
    policy: PolicyConfig,
    initial_cards: Vec<OutcomeCard>,
) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    crossterm::execute!(stdout, EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;

    let mut state = AppState::bootstrap(
        repo_root.clone(),
        cfg.clone(),
        policy.clone(),
        initial_cards,
    );
    if let Ok(cps) = GitConnector::list_shadow_checkpoints(&repo_root).await {
        state.checkpoints_count = cps.len();
        state.last_checkpoint = cps.first().map(|c| c.ref_name.clone());
    }

    let (ev_tx, mut ev_rx) = broadcast::channel::<LoopEvent>(128);
    let (done_tx, mut done_rx) = mpsc::channel::<(String, Result<LoopResult>)>(16);

    let engine_ctx = EngineContext {
        repo_root: repo_root.clone(),
        cfg: cfg.clone(),
        policy: policy.clone(),
        owner: "tui-local".into(),
        events: Some(ev_tx),
    };

    let mut thermal = ThermalGovernor::new(
        cfg.general.thermal_cpu_ceiling,
        cfg.general.max_parallel_races,
    );
    let mut last_hw_tick = Instant::now();

    let run_res: Result<()> = loop {
        while let Ok(ev) = ev_rx.try_recv() {
            state.apply_event(ev);
        }
        while let Ok((target, res)) = done_rx.try_recv() {
            match res {
                Ok(loop_res) => state.apply_loop_result(loop_res, target),
                Err(e) => state.status_banner = format!("Loop error on {}: {}", target, e),
            }
        }

        if last_hw_tick.elapsed() >= Duration::from_secs(2) {
            state.hw = thermal.sample();
            last_hw_tick = Instant::now();
        }
        state.pulse_frame = state.pulse_frame.wrapping_add(1);

        if let Err(e) = terminal.draw(|f| draw_ui(f, &state)) {
            break Err(e.into());
        }

        if event::poll(Duration::from_millis(33))?
            && let Event::Key(key) = event::read()?
        {
            if key.kind != KeyEventKind::Press {
                continue;
            }

            if state.impulse_mode {
                match key.code {
                    KeyCode::Esc => {
                        state.impulse_mode = false;
                        state.impulse_input.clear();
                    }
                    KeyCode::Backspace => {
                        state.impulse_input.pop();
                    }
                    KeyCode::Enter => {
                        let prompt = state.impulse_input.trim().to_string();
                        state.impulse_mode = false;
                        state.impulse_input.clear();
                        if !prompt.is_empty() {
                            let mut router =
                                GearboxRouter::open_persistent(&state.repo_root, state.cfg.clone());
                            let new_cards = router
                                .decompose_vibe_impulse(&prompt, &state.introspection)
                                .await;
                            state.status_banner = format!(
                                "Decomposed impulse into {} Outcome Card(s) — press [Enter] to run",
                                new_cards.len()
                            );
                            state.cards = new_cards;
                            state.selected_card = 0;
                        }
                    }
                    KeyCode::Char(c) => state.impulse_input.push(c),
                    _ => {}
                }
                continue;
            }

            match key.code {
                KeyCode::Char('q') => break Ok(()),
                KeyCode::Tab => {
                    state.altitude = match state.altitude {
                        ActiveAltitude::Vibe => ActiveAltitude::Code,
                        ActiveAltitude::Code => ActiveAltitude::Vibe,
                    };
                }
                KeyCode::Char('i') | KeyCode::Char('/') => {
                    state.impulse_mode = true;
                    state.impulse_input.clear();
                }
                KeyCode::Char('w') => {
                    state.show_web_panel = !state.show_web_panel;
                    state.show_janitor_panel = false;
                }
                KeyCode::Char('g') => {
                    state.show_janitor_panel = !state.show_janitor_panel;
                    state.show_web_panel = false;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    if state.show_janitor_panel && !state.janitor_proposals.is_empty() {
                        state.selected_janitor =
                            (state.selected_janitor + 1) % state.janitor_proposals.len();
                    } else if state.altitude == ActiveAltitude::Vibe && !state.cards.is_empty() {
                        state.selected_card = (state.selected_card + 1) % state.cards.len();
                    } else if !state.triggers.is_empty() {
                        state.selected_trigger =
                            (state.selected_trigger + 1) % state.triggers.len();
                    }
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    if state.show_janitor_panel && !state.janitor_proposals.is_empty() {
                        state.selected_janitor = state
                            .selected_janitor
                            .checked_sub(1)
                            .unwrap_or(state.janitor_proposals.len() - 1);
                    } else if state.altitude == ActiveAltitude::Vibe && !state.cards.is_empty() {
                        state.selected_card = state
                            .selected_card
                            .checked_sub(1)
                            .unwrap_or(state.cards.len() - 1);
                    } else if !state.triggers.is_empty() {
                        state.selected_trigger = state
                            .selected_trigger
                            .checked_sub(1)
                            .unwrap_or(state.triggers.len() - 1);
                    }
                }
                KeyCode::Enter => {
                    if let Some(variant) = state.active_variant().cloned() {
                        match apply_winning_files(&state.repo_root, &variant.files).await {
                            Ok(()) => {
                                let files_list: Vec<&str> =
                                    variant.files.iter().map(|f| f.rel_path.as_str()).collect();
                                state.status_banner = format!(
                                    "MERGED Variant #{} ({} file(s): {}) via {}",
                                    state.selected_variant + 1,
                                    files_list.len(),
                                    files_list.join(", "),
                                    variant.gear.short()
                                );
                                state.push_log(state.status_banner.clone());
                                state.pending_variants.clear();
                                state.pending_target_file = None;
                            }
                            Err(e) => {
                                state.status_banner = format!("Apply blocked: {}", e);
                            }
                        }
                    } else {
                        spawn_selected_loop(&mut state, &engine_ctx, &done_tx, false, None);
                    }
                }
                KeyCode::Char('e') => {
                    spawn_selected_loop(&mut state, &engine_ctx, &done_tx, true, Some(1));
                }
                KeyCode::Char('f') => {
                    spawn_selected_loop(&mut state, &engine_ctx, &done_tx, false, Some(3));
                }
                KeyCode::Char('d') => {
                    if let Some(target_file) = state.pending_target_file.take() {
                        state.pending_variants.clear();
                        if let Ok(store) = ScarStore::open(&state.repo_root) {
                            let sig = ScarStore::hash_error(&target_file, "human_rejected_diff");
                            let _ = store.record_scar(
                                    &target_file,
                                    &sig,
                                    "Human rejected previous candidate diff — try a simpler or cleaner approach",
                                    "human_reject",
                                );
                            state.scars = store.list_all_active(8).unwrap_or_default();
                        }
                        state.status_banner = format!(
                            "DISCARDED candidate for {} and recorded permanent human scar",
                            target_file
                        );
                    }
                }
                KeyCode::Char('r') => {
                    if let Some(ref cp) = state.last_checkpoint.clone() {
                        match GitConnector::rewind_to_checkpoint(&state.repo_root, cp).await {
                            Ok(()) => {
                                state.pending_variants.clear();
                                state.pending_target_file = None;
                                state.status_banner =
                                    format!("TIME-TRAVEL REWIND complete -> {}", cp);
                                state.push_log(state.status_banner.clone());
                            }
                            Err(e) => state.status_banner = format!("Rewind failed: {}", e),
                        }
                    } else {
                        state.status_banner =
                            "No Shadow Ref checkpoint available yet (run a loop first)".into();
                    }
                }
                KeyCode::Char('1') => state.select_variant_by_key(1),
                KeyCode::Char('2') => state.select_variant_by_key(2),
                KeyCode::Char('3') => state.select_variant_by_key(3),
                _ => {}
            }
        }
    };

    disable_raw_mode()?;
    crossterm::execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    run_res
}

fn spawn_selected_loop(
    state: &mut AppState,
    ctx: &EngineContext,
    done_tx: &mpsc::Sender<(String, Result<LoopResult>)>,
    force_escalate: bool,
    force_races: Option<usize>,
) {
    let contract = if state.show_janitor_panel && !state.janitor_proposals.is_empty() {
        let prop = &state.janitor_proposals[state
            .selected_janitor
            .min(state.janitor_proposals.len() - 1)];
        let mut c = prop.to_contract(&state.introspection.suggested_oracle);
        c.force_escalate = force_escalate;
        c.force_races = force_races;
        c
    } else if state.altitude == ActiveAltitude::Code && !state.triggers.is_empty() {
        let trig = &state.triggers[state.selected_trigger.min(state.triggers.len() - 1)];
        let mut c = LoopContract::new(
            format!("loop-{}", chrono::Utc::now().timestamp()),
            trig.rel_path.clone(),
            trig.goal.clone(),
            state.introspection.suggested_oracle.clone(),
        );
        c.force_escalate = force_escalate;
        c.force_races = force_races;
        c
    } else if let Some(card) = state.cards.get_mut(state.selected_card) {
        card.status = OutcomeStatus::Running;
        let mut c = LoopContract::new(
            card.id.clone(),
            card.target_file.clone(),
            card.title.clone(),
            card.oracle_cmd.clone(),
        );
        c.force_escalate = force_escalate;
        c.force_races = force_races;
        c
    } else {
        return;
    };

    let target = contract.target_file.clone();
    state.status_banner = format!("Launched verification loop on {}...", target);
    let ctx_clone = ctx.clone();
    let tx_clone = done_tx.clone();

    tokio::spawn(async move {
        let res = run_loop(&ctx_clone, contract).await;
        let _ = tx_clone.send((target, res)).await;
    });
}

/// Pure render function testable headlessly with `ratatui::backend::TestBackend`.
pub fn draw_ui(f: &mut Frame<'_>, state: &AppState) {
    let area = f.area();
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(3),
            Constraint::Length(2),
        ])
        .split(area);

    let (alt_badge, alt_color) = match state.altitude {
        ActiveAltitude::Vibe => (" VIBE ALTITUDE ", Color::LightMagenta),
        ActiveAltitude::Code => (" CODE COCKPIT ", Color::Cyan),
    };
    let sov_badge = if state.cfg.general.sovereign {
        "SOVEREIGN:ON"
    } else {
        "SOVEREIGN:OFF"
    };
    let metric_badge = state
        .best_metric
        .map(|m| format!(" | METRIC:{:.3}", m))
        .unwrap_or_default();

    let oracle_badge = state.oracle_status.badge();
    let oracle_color = match state.oracle_status {
        OracleWatchStatus::Green => Color::Green,
        OracleWatchStatus::Red { .. } => Color::Red,
        OracleWatchStatus::Unchecked => Color::DarkGray,
    };

    let header_line = Line::from(vec![
        Span::styled(
            " TAKT v1.0 ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            format!(" {} ", oracle_badge),
            Style::default()
                .fg(Color::Black)
                .bg(oracle_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            alt_badge,
            Style::default()
                .fg(Color::Black)
                .bg(alt_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "  {} | REPO: {} | ORACLE: `{}`{}",
            sov_badge,
            state.repo_root.display(),
            state.introspection.suggested_oracle,
            metric_badge
        )),
    ]);
    let header = Paragraph::new(header_line).block(Block::default().borders(Borders::ALL));
    f.render_widget(header, outer[0]);

    match state.altitude {
        ActiveAltitude::Vibe => draw_vibe_body(f, outer[1], state),
        ActiveAltitude::Code => draw_code_body(f, outer[1], state),
    }

    let mid_title = if state.impulse_mode {
        " Impulse Input (Enter to decompose into Outcome Cards, Esc to cancel) "
    } else {
        " Live Pulse "
    };
    let mid_text = if state.impulse_mode {
        format!("> {}_", state.impulse_input)
    } else if let Some(ref green) = state.last_green_summary {
        if let Some(ref today) = state.today_receipt_summary {
            format!("{}  |  {}", green, today)
        } else {
            green.clone()
        }
    } else {
        let spinner = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧"][state.pulse_frame % 8];
        if let Some(ref today) = state.today_receipt_summary {
            format!("{} {}  |  {}", spinner, state.status_banner, today)
        } else {
            format!("{} {}", spinner, state.status_banner)
        }
    };
    let mid_color = if state.impulse_mode {
        Color::Yellow
    } else {
        Color::LightGreen
    };
    let pulse = Paragraph::new(mid_text)
        .style(Style::default().fg(mid_color))
        .block(Block::default().title(mid_title).borders(Borders::ALL));
    f.render_widget(pulse, outer[2]);

    let footer_text = format!(
        " [Tab] Zoom | [Enter] Run/Merge | [1/2/3] Variants({}) | [i] Impulse | [f] Fork 3x | [e] G3 | [g] Janitor({}) | [r] Rewind({}) | [d] Scar | [q] Quit || CPU:{:.0}% RAM:{:.0}MB AIRLOCK:{} G3:{}% ",
        state.pending_variants.len(),
        state.janitor_proposals.len(),
        state.checkpoints_count,
        state.hw.cpu_usage_pct,
        state.hw.process_ram_mb,
        state.secrets_redacted,
        state.g3_remaining_pct
    );
    let footer = Paragraph::new(footer_text).style(Style::default().fg(Color::Gray));
    f.render_widget(footer, outer[3]);
}

fn draw_vibe_body(f: &mut Frame<'_>, area: Rect, state: &AppState) {
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(65), Constraint::Percentage(35)])
        .split(area);

    let items: Vec<ListItem> = state
        .cards
        .iter()
        .enumerate()
        .map(|(idx, c)| {
            let (icon, color) = match c.status {
                OutcomeStatus::Passed => ("✓", Color::Green),
                OutcomeStatus::Running => ("●", Color::Cyan),
                OutcomeStatus::SelfHealing => ("↻", Color::Yellow),
                OutcomeStatus::Failed => ("✕", Color::Red),
                OutcomeStatus::Pending => ("○", Color::DarkGray),
            };
            let marker = if idx == state.selected_card {
                "▶ "
            } else {
                "  "
            };
            let ports = if c.preview_ports.is_empty() {
                String::new()
            } else {
                let p = c
                    .preview_ports
                    .iter()
                    .enumerate()
                    .map(|(i, port)| format!("[{}] :{}", i + 1, port))
                    .collect::<Vec<_>>()
                    .join(" ");
                format!("  {}", p)
            };
            ListItem::new(Line::from(vec![
                Span::styled(marker, Style::default().fg(Color::LightMagenta)),
                Span::styled(
                    format!("[{}] ", icon),
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!("{}  ", c.title)),
                Span::styled(
                    format!("({})", c.target_file),
                    Style::default().fg(Color::DarkGray),
                ),
                Span::styled(ports, Style::default().fg(Color::Cyan)),
            ]))
        })
        .collect();

    let card_list = List::new(items).block(
        Block::default()
            .title(" Outcome Cards (Self-Healing Live Contracts) ")
            .borders(Borders::ALL),
    );
    f.render_widget(card_list, split[0]);

    let lower = if let Some(var) = state.active_variant() {
        let variant_tabs: String = state
            .pending_variants
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let mark = if i == state.selected_variant { "*" } else { "" };
                format!(
                    "[{}{}] fit={} ({}ms)",
                    i + 1,
                    mark,
                    v.fitness_score,
                    v.oracle_ms
                )
            })
            .collect::<Vec<_>>()
            .join("  ");
        Paragraph::new(format!(
            "Passing variants: {}\nStrategy: {} ({}) — {} file(s)\nPress [1/2/3] to compare, [Enter] to apply, [d] reject & scar, or [r] time-travel undo.",
            variant_tabs,
            var.strategy,
            var.gear.short(),
            var.files.len()
        ))
        .style(Style::default().fg(Color::Green))
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .title(" Verified Parallel Race Winner ")
                .borders(Borders::ALL),
        )
    } else {
        let log_lines: String = state
            .event_log
            .iter()
            .rev()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n");
        Paragraph::new(log_lines).wrap(Wrap { trim: true }).block(
            Block::default()
                .title(" Zero-Nagging Sandbox Activity ")
                .borders(Borders::ALL),
        )
    };
    f.render_widget(lower, split[1]);
}

fn draw_code_body(f: &mut Frame<'_>, area: Rect, state: &AppState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
        .split(area);

    let left = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(38),
            Constraint::Percentage(34),
            Constraint::Percentage(28),
        ])
        .split(cols[0]);

    let track_items: Vec<ListItem> = if state.tracks.is_empty() {
        vec![ListItem::new(
            "  No active loops — select a trigger below and press [Enter]",
        )]
    } else {
        state
            .tracks
            .iter()
            .map(|t| {
                let color = match t.phase {
                    LoopPhase::Converged => Color::Green,
                    LoopPhase::Failed | LoopPhase::Scar => Color::Red,
                    LoopPhase::Verify | LoopPhase::Race => Color::Yellow,
                    _ => Color::Cyan,
                };
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[{:^9}] ", t.phase.label()),
                        Style::default().fg(color).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{} ", t.gear.short()),
                        Style::default().fg(Color::LightMagenta),
                    ),
                    Span::raw(format!(
                        "{} (t{}/{} | {}x | {}tok)",
                        t.target_file, t.tick, t.max_ticks, t.active_races, t.capsule_tokens
                    )),
                ]))
            })
            .collect()
    };
    f.render_widget(
        List::new(track_items).block(
            Block::default()
                .title(" Loop Tracks ")
                .borders(Borders::ALL),
        ),
        left[0],
    );

    let trig_items: Vec<ListItem> = if state.triggers.is_empty() {
        vec![ListItem::new(
            "  Add `// @loop: <invariant>` or `todo!()` in code",
        )]
    } else {
        state
            .triggers
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let prefix = if i == state.selected_trigger {
                    "▶ "
                } else {
                    "  "
                };
                ListItem::new(format!("{}{}:L{} — {}", prefix, t.rel_path, t.line, t.goal))
            })
            .collect()
    };
    f.render_widget(
        List::new(trig_items).block(
            Block::default()
                .title(" Tree-Sitter Triggers (// @loop & todo!) ")
                .borders(Borders::ALL),
        ),
        left[1],
    );

    let scar_items: Vec<ListItem> = if state.scars.is_empty() {
        vec![ListItem::new("  .takt/scars.db clean (0 scars)")]
    } else {
        state
            .scars
            .iter()
            .take(5)
            .map(|s| ListItem::new(format!("[{}x] {}: {}", s.hits, s.symbol_scope, s.lesson)))
            .collect()
    };
    f.render_widget(
        List::new(scar_items).block(
            Block::default()
                .title(" Bitemporal Scars (.takt/scars.db) ")
                .borders(Borders::ALL),
        ),
        left[2],
    );

    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Length(3),
            Constraint::Min(6),
        ])
        .split(cols[1]);

    if state.fitness_series.is_empty() {
        let empty = Paragraph::new("No measured ticks yet")
            .style(Style::default().fg(Color::DarkGray))
            .block(
                Block::default()
                    .title(" Measured Fitness Series ")
                    .borders(Borders::ALL),
            );
        f.render_widget(empty, right[0]);
    } else {
        let spark = Sparkline::default()
            .block(
                Block::default()
                    .title(" Measured Fitness Series ")
                    .borders(Borders::ALL),
            )
            .data(&state.fitness_series)
            .max(1000)
            .style(Style::default().fg(Color::Green));
        f.render_widget(spark, right[0]);
    }

    let budget = state.cfg.gearbox.capsule_token_budget.max(1);
    let pct = ((state.capsule_tokens * 100) / budget).min(100) as u16;
    let gauge = Gauge::default()
        .block(
            Block::default()
                .title(format!(
                    " Surgical Capsule Budget ({}/{} tok) | G3 Pacer Reserve: {}% ",
                    state.capsule_tokens, budget, state.g3_remaining_pct
                ))
                .borders(Borders::ALL),
        )
        .gauge_style(Style::default().fg(Color::Cyan))
        .percent(pct);
    f.render_widget(gauge, right[1]);

    if state.show_janitor_panel {
        let items: Vec<ListItem> = if state.janitor_proposals.is_empty() {
            vec![ListItem::new(
                "  Repo is sparkling clean — 0 Background Janitor findings",
            )]
        } else {
            state
                .janitor_proposals
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    let mark = if i == state.selected_janitor {
                        "▶ "
                    } else {
                        "  "
                    };
                    ListItem::new(format!(
                        "{}[{:?} | {}] {}:L{} — {}",
                        mark, p.severity, p.category, p.rel_path, p.line, p.summary
                    ))
                })
                .collect()
        };
        f.render_widget(
            List::new(items).block(
                Block::default()
                    .title(" Background Janitor Proposals [g] — [Enter] to auto-fix ")
                    .borders(Borders::ALL),
            ),
            right[2],
        );
    } else if state.show_web_panel {
        let txt = if state.web_facts.is_empty() {
            "No Web Fact Capsules loaded in current session. Press [w] to close.".to_string()
        } else {
            state.web_facts.join("\n\n")
        };
        f.render_widget(
            Paragraph::new(txt).wrap(Wrap { trim: true }).block(
                Block::default()
                    .title(" Quarantined Web Fact Capsules [w] ")
                    .borders(Borders::ALL),
            ),
            right[2],
        );
    } else if let Some(var) = state.active_variant() {
        let diff_lines: Vec<Line> = var
            .unified_diff
            .lines()
            .take(30)
            .map(|l| {
                let style = if l.starts_with('+') && !l.starts_with("+++") {
                    Style::default().fg(Color::Green)
                } else if l.starts_with('-') && !l.starts_with("---") {
                    Style::default().fg(Color::Red)
                } else if l.starts_with("@@") {
                    Style::default().fg(Color::Cyan)
                } else {
                    Style::default().fg(Color::Gray)
                };
                Line::from(Span::styled(l.to_string(), style))
            })
            .collect();
        f.render_widget(
            Paragraph::new(diff_lines).block(
                Block::default()
                    .title(format!(
                        " Variant #{}/{} (fit={} | {}ms) — [1/2/3] Switch | [Enter] Merge | [d] Scar ",
                        state.selected_variant + 1,
                        state.pending_variants.len(),
                        var.fitness_score,
                        var.oracle_ms
                    ))
                    .borders(Borders::ALL),
            ),
            right[2],
        );
    } else {
        let mut lines: Vec<String> = Vec::new();
        if let OracleWatchStatus::Red {
            ref failing_tests, ..
        } = state.oracle_status
            && !failing_tests.is_empty()
        {
            lines.push(format!("Failing tests: {}", failing_tests.join(", ")));
        }
        if !state.tick_lines.is_empty() {
            for tl in &state.tick_lines {
                lines.push(tl.clone());
            }
        } else {
            for l in &state.event_log {
                lines.push(l.clone());
            }
        }
        let logs = lines.join("\n");
        f.render_widget(
            Paragraph::new(logs).wrap(Wrap { trim: true }).block(
                Block::default()
                    .title(" Measured Tick & Oracle Log ")
                    .borders(Borders::ALL),
            ),
            right[2],
        );
    }
}

/// Formats the honest single-line green summary per WO-001 §7 P3 #5:
/// `GREEN in <t> · <ticks> ticks · <files> files · +a −b · frozen ✓`
pub fn format_green_summary(
    elapsed_ms: u64,
    ticks: usize,
    files: usize,
    added: usize,
    deleted: usize,
) -> String {
    let time_str = if elapsed_ms >= 60_000 {
        format!("{}m{}s", elapsed_ms / 60_000, (elapsed_ms % 60_000) / 1000)
    } else if elapsed_ms >= 1000 {
        format!("{:.1}s", elapsed_ms as f64 / 1000.0)
    } else {
        format!("{}ms", elapsed_ms)
    };
    format!(
        "GREEN in {} · {} ticks · {} files · +{} −{} · frozen ✓",
        time_str, ticks, files, added, deleted
    )
}

pub fn count_diff_add_del(unified_diff: &str) -> (usize, usize) {
    let mut added = 0usize;
    let mut deleted = 0usize;
    for line in unified_diff.lines() {
        if line.starts_with('+') && !line.starts_with("+++") {
            added += 1;
        } else if line.starts_with('-') && !line.starts_with("---") {
            deleted += 1;
        }
    }
    (added, deleted)
}

fn extract_failing_test_names(oracle_text: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in oracle_text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("---- ")
            && let Some(name) = rest.strip_suffix(" ----")
        {
            names.push(name.to_string());
        }
    }
    names
}

/// Reads today's green receipts from `.takt/runs/*/receipt.json` and summarizes count + median time.
/// Returns `None` if no green runs exist today (never fabricates metrics).
pub fn summarize_today_receipts(repo_root: &Path) -> Option<String> {
    let runs_dir = repo_root.join(".takt").join("runs");
    let entries = std::fs::read_dir(&runs_dir).ok()?;
    let today_start = chrono::Utc::now()
        .date_naive()
        .and_hms_opt(0, 0, 0)?
        .and_utc()
        .timestamp();

    let mut elapsed_list: Vec<u64> = Vec::new();
    for entry in entries.flatten() {
        let rpath = entry.path().join("receipt.json");
        if !rpath.is_file() {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&rpath) else {
            continue;
        };
        let Ok(mtime) = meta.modified() else {
            continue;
        };
        let secs = mtime
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if secs < today_start {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&rpath) else {
            continue;
        };
        if let Ok(rec) = serde_json::from_str::<RunReceipt>(&raw)
            && rec.outcome == LoopOutcome::Green
        {
            elapsed_list.push(rec.elapsed_ms);
        }
    }

    if elapsed_list.is_empty() {
        return None;
    }
    elapsed_list.sort_unstable();
    let median_ms = elapsed_list[elapsed_list.len() / 2];
    let med_str = if median_ms >= 1000 {
        format!("{:.1}s", median_ms as f64 / 1000.0)
    } else {
        format!("{}ms", median_ms)
    };
    Some(format!(
        "Today: {} green run(s) · median {}",
        elapsed_list.len(),
        med_str
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use takt_core::CandidatePatchFile;

    #[test]
    fn renders_vibe_code_janitor_and_switches_race_variants() {
        let tmp = tempfile::tempdir().unwrap();
        let mut state = AppState::bootstrap(
            tmp.path().to_path_buf(),
            TaktConfig::default(),
            PolicyConfig::default(),
            vec![],
        );
        state.pending_variants = vec![
            CandidateVariant {
                race_index: 0,
                strategy: "Minimal diff".into(),
                gear: Gear::G1Local,
                fitness_score: 960,
                oracle_ms: 80,
                metric_value: Some(1.5),
                files: vec![CandidatePatchFile {
                    rel_path: "src/lib.rs".into(),
                    content: "pub fn x() -> i32 { 2 }".into(),
                }],
                unified_diff: "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-1\n+2\n".into(),
            },
            CandidateVariant {
                race_index: 1,
                strategy: "Defensive".into(),
                gear: Gear::G1Local,
                fitness_score: 910,
                oracle_ms: 110,
                metric_value: Some(1.9),
                files: vec![CandidatePatchFile {
                    rel_path: "src/lib.rs".into(),
                    content: "pub fn x() -> i32 { 2 }".into(),
                }],
                unified_diff: "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-1\n+2 // safe\n"
                    .into(),
            },
        ];

        let backend = TestBackend::new(130, 34);
        let mut term = Terminal::new(backend).unwrap();

        state.altitude = ActiveAltitude::Vibe;
        term.draw(|f| draw_ui(f, &state)).unwrap();
        assert!(format!("{:?}", term.backend().buffer()).contains("VIBE ALTITUDE"));

        state.select_variant_by_key(2);
        assert_eq!(state.selected_variant, 1);

        state.altitude = ActiveAltitude::Code;
        term.draw(|f| draw_ui(f, &state)).unwrap();
        let code_buf = format!("{:?}", term.backend().buffer());
        assert!(code_buf.contains("CODE COCKPIT"));
        assert!(code_buf.contains("Variant #2/2"));

        state.show_janitor_panel = true;
        term.draw(|f| draw_ui(f, &state)).unwrap();
        assert!(format!("{:?}", term.backend().buffer()).contains("Background Janitor"));
    }

    #[test]
    fn tui_shows_only_measured_values_red_green_tick_lines_and_today_receipts() {
        let tmp = tempfile::tempdir().unwrap();
        let mut state = AppState::bootstrap(
            tmp.path().to_path_buf(),
            TaktConfig::default(),
            PolicyConfig::default(),
            vec![],
        );
        // No seeded fake series or preview ports!
        assert!(
            state.fitness_series.is_empty(),
            "fitness_series must start empty (no seeded data)"
        );
        assert!(
            state.today_receipt_summary.is_none(),
            "no fake receipt stats when none exist"
        );

        let backend = TestBackend::new(140, 34);
        let mut term = Terminal::new(backend).unwrap();
        state.altitude = ActiveAltitude::Code;
        term.draw(|f| draw_ui(f, &state)).unwrap();
        let initial = format!("{:?}", term.backend().buffer());
        assert!(
            initial.contains("No measured ticks yet"),
            "empty series must say so honestly"
        );

        // Record RED(2) with failing tests and §6.9 tick lines
        state.oracle_status = OracleWatchStatus::Red {
            failing_count: 2,
            failing_tests: vec!["one_is_one".into(), "two_is_two".into()],
        };
        state.apply_event(LoopEvent {
            timestamp: chrono::Utc::now(),
            loop_id: "r1".into(),
            target_file: "src/lib.rs".into(),
            phase: LoopPhase::Select,
            tick: 1,
            max_ticks: 6,
            gear: Gear::G1Local,
            active_races: 1,
            capsule_tokens: 400,
            capsule_budget: 32768,
            fitness_score: 0,
            oracle_ms: 120,
            g3_remaining_pct: 100,
            secrets_redacted: 0,
            message: "BANKED 1 fixed, 1 failing (1 passed)".into(),
            diff_preview: None,
        });
        term.draw(|f| draw_ui(f, &state)).unwrap();
        let red_buf = format!("{:?}", term.backend().buffer());
        assert!(red_buf.contains("RED(2)"), "header must show RED(2)");
        assert!(red_buf.contains("one_is_one"), "must show failing tests");
        assert!(
            red_buf.contains("BANKED 1 fixed"),
            "must show §6.9 tick line"
        );

        // Write a real green receipt for today and apply a green LoopResult
        let run_dir = tmp.path().join(".takt").join("runs").join("run-today");
        std::fs::create_dir_all(&run_dir).unwrap();
        let receipt = RunReceipt {
            outcome: LoopOutcome::Green,
            takt_version: "1.0.0-rc.1".into(),
            run_id: "run-today".into(),
            model: "local".into(),
            endpoint_host: "127.0.0.1:8080".into(),
            oracle: "cargo test".into(),
            guard: None,
            ratchet: takt_core::RatchetMode::Strict,
            ticks: 2,
            failing_before: 2,
            failing_after: 0,
            passed_before: 0,
            passed_after: 2,
            files_changed: vec!["src/lib.rs".into()],
            elapsed_ms: 3400,
            frozen_digest: "abcdef0123456789".into(),
            prompt_tokens_total: 1000,
            cached_tokens_total: 500,
            completion_tokens_total: 200,
            refusals_by_reason: std::collections::BTreeMap::new(),
            looks: 0,
            set_aside: Vec::new(),
            contract: None,
        };
        std::fs::write(
            run_dir.join("receipt.json"),
            serde_json::to_string_pretty(&receipt).unwrap(),
        )
        .unwrap();

        state.apply_loop_result(
            LoopResult {
                contract_id: "run-today".into(),
                outcome: LoopOutcome::Green,
                converged: true,
                ticks: 2,
                winning_gear: Gear::G1Local,
                winning_code: Some("pub fn one() -> i32 { 1 }\n".into()),
                winning_files: vec![CandidatePatchFile {
                    rel_path: "src/lib.rs".into(),
                    content: "pub fn one() -> i32 { 1 }\n".into(),
                }],
                passing_variants: vec![],
                unified_diff: "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-todo!()\n+1\n+2\n"
                    .into(),
                last_oracle_output: "PASS".into(),
                checkpoint_sha: None,
                fitness_history: vec![],
                best_metric: None,
                capsule_tokens_last: 400,
                tokens_saved_estimate: 500,
                scars_applied: 0,
                secrets_redacted: 0,
                web_facts_used: vec![],
                receipt,
                stuck_reason: None,
                expected_repo_hashes: std::collections::HashMap::new(),
            },
            "src/lib.rs".into(),
        );

        term.draw(|f| draw_ui(f, &state)).unwrap();
        let green_buf = format!("{:?}", term.backend().buffer());
        assert!(
            green_buf.contains("GREEN in 3.4s · 2 ticks · 1 files · +2 −1 · frozen ✓"),
            "missing exact §7 P3 #5 green summary line in buffer:\n{}",
            green_buf
        );
        assert!(
            green_buf.contains("Today: 1 green run(s) · median 3.4s"),
            "missing today's receipt summary line in buffer"
        );
    }
}
