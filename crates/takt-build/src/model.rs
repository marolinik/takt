//! Data model, persistence, and report rendering for `takt build` (SPEC §7).

use anyhow::{Context, Result};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use takt_core::TaktConfig;
use url::Url;

pub fn now_rfc3339_utc() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub fn make_build_id(spec_text: &str) -> String {
    let ts = Utc::now().format("%Y%m%d-%H%M%S");
    let nanos = Utc::now().timestamp_subsec_nanos();
    let pid = std::process::id();
    let seed = format!("{ts}-{nanos}-{pid}-{spec_text}");
    let h = blake3::hash(seed.as_bytes()).to_hex().to_string();
    format!("{ts}-{}", &h[..6])
}

pub fn endpoint_host(endpoint: &str) -> String {
    Url::parse(endpoint)
        .ok()
        .and_then(|u| match (u.host_str(), u.port()) {
            (Some(h), Some(p)) => Some(format!("{h}:{p}")),
            (Some(h), None) => Some(h.to_string()),
            _ => None,
        })
        .unwrap_or_else(|| endpoint.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildPhase {
    Questions,
    Criteria,
    Tests,
    Confirming,
    Plan,
    Building,
    Verdict,
    Repair,
    Accepted,
    NotAccepted,
    Stopped,
}

impl BuildPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Questions => "questions",
            Self::Criteria => "criteria",
            Self::Tests => "tests",
            Self::Confirming => "confirming",
            Self::Plan => "plan",
            Self::Building => "building",
            Self::Verdict => "verdict",
            Self::Repair => "repair",
            Self::Accepted => "accepted",
            Self::NotAccepted => "not_accepted",
            Self::Stopped => "stopped",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Accepted | Self::NotAccepted | Self::Stopped)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Question {
    pub id: String,
    pub text: String,
    pub default: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Answer {
    pub id: String,
    pub text: String,
    pub answer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CriterionRecord {
    pub id: String,
    pub text: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfirmationMeta {
    pub check_program: String,
    #[serde(default)]
    pub confirmed: Vec<String>,
    #[serde(default)]
    pub disputed: Vec<String>,
    #[serde(default)]
    pub upheld: Vec<String>,
    #[serde(default)]
    pub set_aside: Vec<String>,
    #[serde(default)]
    pub undecided: Vec<String>,
    #[serde(default)]
    pub asked_again: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisputedCaseRecord {
    pub case: takt_uat::UatCase,
    pub failed_step: Option<usize>,
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_output: Option<takt_uat::StepActual>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetAsideEntry {
    pub case: takt_uat::UatCase,
    pub status: String,
    pub failed_step: Option<usize>,
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_output: Option<takt_uat::StepActual>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_output: Option<takt_uat::StepActual>,
}

impl SetAsideEntry {
    /// Returns `(case_expected, check_program_gave, built_program_gave)` in plain words (SPEC-3 §2).
    pub fn three_voices_plain(&self) -> (String, String, String) {
        let step_idx = self.failed_step.unwrap_or(1).saturating_sub(1);
        match self.case.steps.get(step_idx) {
            Some(step) => (
                takt_uat::format_step_expected_plain(step),
                takt_uat::format_step_actual_plain(step, self.check_output.as_ref()),
                takt_uat::format_step_actual_plain(step, self.program_output.as_ref()),
            ),
            None => (
                "(no step)".into(),
                "(unavailable)".into(),
                "(unavailable)".into(),
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UatMeta {
    pub visible_cases: usize,
    pub sealed_cases: usize,
    pub sealed_hash: String,
    pub sealed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation: Option<ConfirmationMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanStep {
    pub id: String,
    pub criteria: Vec<String>,
    pub goal: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepRecord {
    pub id: String,
    pub criteria: Vec<String>,
    pub started_at: String,
    pub ended_at: String,
    pub result: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairAttempt {
    pub criterion: String,
    pub started_at: String,
    pub ended_at: String,
    pub result: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairRecord {
    pub round: usize,
    pub started_at: String,
    pub ended_at: String,
    pub criteria: Vec<String>,
    pub attempts: Vec<RepairAttempt>,
    pub sealed_after: Counts,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct Counts {
    pub passed: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerdictRecord {
    pub accepted: bool,
    pub visible: Counts,
    pub sealed: Counts,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeRecord {
    pub planned: usize,
    pub ran: usize,
    pub died: usize,
    pub died_at_first: usize,
    pub repairs: usize,
    pub calls: Vec<takt_uat::ProbeDiedCall>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleModelInfo {
    pub gear: String,
    pub model: String,
    pub host: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildModels {
    pub analyst: RoleModelInfo,
    pub builder: RoleModelInfo,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RoleRequestCounts {
    pub analyst: usize,
    pub builder: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildRecord {
    pub id: String,
    pub name: String,
    pub dir: String,
    pub phase: BuildPhase,
    pub waiting_for: Option<String>,
    pub started_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<String>,
    pub spec_hash: String,
    pub questions: Vec<Question>,
    pub answers: Vec<Answer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    pub criteria: Vec<CriterionRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uat: Option<UatMeta>,
    #[serde(default)]
    pub plan: Vec<PlanStep>,
    pub steps: Vec<StepRecord>,
    pub repairs: Vec<RepairRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<VerdictRecord>,
    #[serde(default)]
    pub probe: Option<ProbeRecord>,
    pub models: BuildModels,
    pub sovereign: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    #[serde(default)]
    pub correction_rounds: usize,
    #[serde(default)]
    pub model_requests: RoleRequestCounts,
    #[serde(default)]
    pub questions_done: bool,
    #[serde(default)]
    pub criteria_approved: bool,
}

impl BuildRecord {
    pub fn new(
        id: String,
        initial_name: String,
        dir: &Path,
        spec_text: &str,
        cfg: &TaktConfig,
    ) -> Result<Self> {
        let analyst_ep = cfg.gear_endpoint(&cfg.build.analyst)?;
        let builder_ep = cfg.gear_endpoint(&cfg.build.builder)?;
        Ok(Self {
            id,
            name: initial_name,
            dir: dir.to_string_lossy().to_string(),
            phase: BuildPhase::Questions,
            waiting_for: None,
            started_at: now_rfc3339_utc(),
            ended_at: None,
            spec_hash: blake3::hash(spec_text.as_bytes()).to_hex().to_string(),
            questions: Vec::new(),
            answers: Vec::new(),
            approved_by: None,
            criteria: Vec::new(),
            uat: None,
            plan: Vec::new(),
            steps: Vec::new(),
            repairs: Vec::new(),
            verdict: None,
            probe: None,
            models: BuildModels {
                analyst: RoleModelInfo {
                    gear: cfg.build.analyst.clone(),
                    model: analyst_ep.model.clone(),
                    host: endpoint_host(&analyst_ep.endpoint),
                },
                builder: RoleModelInfo {
                    gear: cfg.build.builder.clone(),
                    model: builder_ep.model.clone(),
                    host: endpoint_host(&builder_ep.endpoint),
                },
            },
            sovereign: cfg.general.sovereign,
            stop_reason: None,
            correction_rounds: 0,
            model_requests: RoleRequestCounts::default(),
            questions_done: false,
            criteria_approved: false,
        })
    }

    pub fn passed_criteria_count(&self) -> usize {
        self.criteria
            .iter()
            .filter(|c| c.status == "passed")
            .count()
    }

    pub fn total_criteria_count(&self) -> usize {
        self.criteria.len()
    }

    pub fn refused_because_program_dies(&self) -> bool {
        self.phase == BuildPhase::NotAccepted
            && self.probe.as_ref().is_some_and(|p| p.died > 0)
            && self
                .stop_reason
                .as_deref()
                .is_some_and(|r| r.contains("dies"))
    }

    pub fn final_verdict_line(&self) -> String {
        let k = self.passed_criteria_count();
        let n = self.total_criteria_count();
        if self.phase == BuildPhase::Accepted {
            format!("ACCEPTED {n}/{n} criteria")
        } else if self.refused_because_program_dies() {
            format!("NOT ACCEPTED {n}/{n} criteria, the program dies")
        } else {
            format!("NOT ACCEPTED {k}/{n} criteria")
        }
    }

    pub fn exit_code(&self) -> i32 {
        if self.phase == BuildPhase::Accepted {
            0
        } else {
            2
        }
    }
}

pub fn build_root_dir(project_dir: &Path, id: &str) -> PathBuf {
    project_dir.join(".takt").join("build").join(id)
}

pub fn release_binary_rel_path(program: &str) -> PathBuf {
    let fname = if cfg!(windows) {
        format!("{program}.exe")
    } else {
        program.to_string()
    };
    PathBuf::from("target").join("release").join(fname)
}

pub fn latest_id_path(project_dir: &Path) -> PathBuf {
    project_dir.join(".takt").join("build").join("latest")
}

pub fn save_record(project_dir: &Path, rec: &BuildRecord) -> Result<()> {
    let dir = build_root_dir(project_dir, &rec.id);
    std::fs::create_dir_all(dir.join("steps"))?;
    let json = serde_json::to_string_pretty(rec)?;
    let target = dir.join("build.json");
    let tmp = dir.join(format!(".build.json.tmp-{}", std::process::id()));
    std::fs::write(&tmp, &json)?;
    if std::fs::rename(&tmp, &target).is_err() {
        let _ = std::fs::copy(&tmp, &target);
        let _ = std::fs::remove_file(&tmp);
    }
    std::fs::write(latest_id_path(project_dir), format!("{}\n", rec.id))?;
    Ok(())
}

pub fn load_record(project_dir: &Path, id: Option<&str>) -> Result<(PathBuf, BuildRecord)> {
    let resolved_id = match id {
        Some(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => {
            let p = latest_id_path(project_dir);
            std::fs::read_to_string(&p)
                .with_context(|| format!("no build found (missing {})", p.display()))?
                .trim()
                .to_string()
        }
    };
    let dir = build_root_dir(project_dir, &resolved_id);
    let raw = std::fs::read_to_string(dir.join("build.json"))
        .with_context(|| format!("could not read build record for `{resolved_id}`"))?;
    let rec: BuildRecord = serde_json::from_str(&raw)?;
    Ok((dir, rec))
}

pub fn render_report_md(rec: &BuildRecord) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# Build Report: `{}` (`{}`)\n\n",
        rec.name, rec.id
    ));
    out.push_str(&format!("- **Verdict:** `{}`\n", rec.final_verdict_line()));
    out.push_str(&format!("- **Phase:** `{}`\n", rec.phase.as_str()));
    out.push_str(&format!(
        "- **Approved by:** `{}`\n",
        rec.approved_by.as_deref().unwrap_or("none")
    ));
    out.push_str(&format!("- **Started:** `{}`\n", rec.started_at));
    if let Some(ref end) = rec.ended_at {
        out.push_str(&format!("- **Ended:** `{end}`\n"));
    }
    out.push_str(&format!("- **Sovereign:** `{}`\n", rec.sovereign));
    out.push_str(&format!(
        "- **Analyst model:** `{}` ({} @ {})\n",
        rec.models.analyst.model, rec.models.analyst.gear, rec.models.analyst.host
    ));
    out.push_str(&format!(
        "- **Builder model:** `{}` ({} @ {})\n",
        rec.models.builder.model, rec.models.builder.gear, rec.models.builder.host
    ));
    out.push_str(&format!(
        "- **Model requests:** analyst={}, builder={}\n",
        rec.model_requests.analyst, rec.model_requests.builder
    ));
    if let Some(ref reason) = rec.stop_reason {
        out.push_str(&format!("- **Stop reason:** {reason}\n"));
    }
    out.push('\n');

    if let Some(ref v) = rec.verdict {
        out.push_str("## Verdict\n\n");
        out.push_str(&format!(
            "- Visible cases: {} passed, {} failed\n",
            v.visible.passed, v.visible.failed
        ));
        out.push_str(&format!(
            "- Sealed cases: {} passed, {} failed\n",
            v.sealed.passed, v.sealed.failed
        ));
        out.push_str(&format!("- Repair rounds: {}\n", rec.repairs.len()));
        if v.accepted && !rec.repairs.is_empty() {
            out.push_str(
                "- Note: accepted after repair (weaker than first-pass acceptance because sealed case counts steered repair).\n",
            );
        }
        out.push('\n');
    }

    if let Some(ref p) = rec.probe {
        out.push_str("## Probe\n\n");
        out.push_str(&format!(
            "- Calls: {} planned, {} ran, {} died (first probe: {} died; probe repair rounds: {})\n",
            p.planned, p.ran, p.died, p.died_at_first, p.repairs
        ));
        if !p.calls.is_empty() {
            out.push('\n');
            for call in p.calls.iter().take(8) {
                out.push_str(&format!(
                    "- `{}` — {}: {}\n",
                    takt_uat::format_dies_command(&rec.name, call),
                    call.how,
                    call.said
                ));
            }
            if p.died > 8 {
                out.push_str(&format!("- ... and {} more\n", p.died - 8));
            }
        }
        out.push('\n');
    }

    if let Some(ref uat) = rec.uat {
        out.push_str("## Acceptance Suite\n\n");
        out.push_str(&format!("- Visible cases: {}\n", uat.visible_cases));
        out.push_str(&format!("- Sealed cases: {}\n", uat.sealed_cases));
        if let Some(ref conf) = uat.confirmation {
            out.push_str(&format!(
                "- Confirmation: check program `{}`, {} confirmed, {} disputed ({} upheld, {} set aside, {} undecided)",
                conf.check_program,
                conf.confirmed.len(),
                conf.disputed.len(),
                conf.upheld.len(),
                conf.set_aside.len(),
                conf.undecided.len()
            ));
            if !conf.asked_again.is_empty() {
                out.push_str(&format!(" (asked again: {})", conf.asked_again.join(", ")));
            }
            out.push('\n');
        }
        if !uat.sealed_at.is_empty() {
            out.push_str(&format!("- Sealed at: `{}`\n", uat.sealed_at));
        }
        if !uat.sealed_hash.is_empty() {
            out.push_str(&format!("- Sealed hash: `{}`\n", uat.sealed_hash));
        }
        out.push('\n');
    }

    out.push_str("## Criteria\n\n");
    if rec.criteria.is_empty() {
        out.push_str("_No criteria generated._\n\n");
    } else {
        out.push_str("| ID | Status | Criterion |\n| --- | --- | --- |\n");
        for c in &rec.criteria {
            let escaped = c.text.replace('|', "\\|").replace('\n', " ");
            out.push_str(&format!("| {} | {} | {} |\n", c.id, c.status, escaped));
        }
        out.push('\n');
    }

    out.push_str("## Steps\n\n");
    if rec.steps.is_empty() {
        out.push_str("_No steps executed._\n\n");
    } else {
        out.push_str(
            "| Step | Criteria | Result | Started | Ended |\n| --- | --- | --- | --- | --- |\n",
        );
        for s in &rec.steps {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                s.id,
                s.criteria.join(", "),
                s.result,
                s.started_at,
                s.ended_at
            ));
        }
        out.push('\n');
    }

    if !rec.repairs.is_empty() {
        out.push_str("## Repairs\n\n");
        for r in &rec.repairs {
            out.push_str(&format!(
                "- Round {}: targeted [{}], sealed after: {}/{} passed\n",
                r.round,
                r.criteria.join(", "),
                r.sealed_after.passed,
                r.sealed_after.passed + r.sealed_after.failed
            ));
        }
        out.push('\n');
    }

    // SPEC-2 §3: Render visible cases (and after verdict, set-aside cases) in plain sentences.
    let bdir = build_root_dir(Path::new(&rec.dir), &rec.id);
    if let Ok(vis) = takt_uat::load_and_validate(&bdir.join("uat.visible.json"), true)
        && !vis.cases.is_empty()
    {
        out.push_str("## Visible Cases\n\n");
        for c in &vis.cases {
            out.push_str(&format!(
                "- {}\n",
                takt_uat::format_case_sentence(&vis.program, c)
            ));
        }
        out.push('\n');
    }
    if matches!(rec.phase, BuildPhase::Accepted | BuildPhase::NotAccepted)
        && let Ok(raw_aside) = std::fs::read_to_string(bdir.join("uat.set_aside.json"))
        && let Ok(aside) = serde_json::from_str::<Vec<SetAsideEntry>>(&raw_aside)
        && !aside.is_empty()
    {
        out.push_str("## Set-Aside and Undecided Cases\n\n");
        for entry in &aside {
            let status_sentence = if entry.status == "undecided" {
                "Undecided (case, check program, and built program all differed)"
            } else {
                "Set aside (built program and check program agreed against the case)"
            };
            let step_note = match (entry.failed_step, entry.reason.as_deref()) {
                (Some(s), Some(r)) => format!(" at step {s} ({r})"),
                (Some(s), None) => format!(" at step {s}"),
                _ => String::new(),
            };
            out.push_str(&format!(
                "### `{}` — {}{}\n\n",
                entry.case.id, status_sentence, step_note
            ));
            out.push_str(&format!(
                "{}\n\n",
                takt_uat::format_case_sentence(&rec.name, &entry.case)
            ));
            let (exp_p, chk_p, prog_p) = entry.three_voices_plain();
            let esc = |s: String| s.replace('|', "\\|").replace('\n', " ");
            out.push_str("| Case expected | Check program gave | Built program gave |\n");
            out.push_str("| --- | --- | --- |\n");
            out.push_str(&format!(
                "| {} | {} | {} |\n\n",
                esc(exp_p),
                esc(chk_p),
                esc(prog_p)
            ));
        }
    }

    let failed_criteria: Vec<&CriterionRecord> = rec
        .criteria
        .iter()
        .filter(|c| c.status != "passed")
        .collect();
    if !failed_criteria.is_empty() || rec.stop_reason.is_some() {
        out.push_str("## What Was Not Done\n\n");
        if let Some(ref reason) = rec.stop_reason {
            out.push_str(&format!("- Stopped early: {reason}\n"));
        }
        for c in failed_criteria {
            out.push_str(&format!("- `{}` ({}): {}\n", c.id, c.status, c.text));
        }
    }

    out
}

pub fn format_status_short(rec: &BuildRecord) -> String {
    let mut lines = vec![
        format!("Build:     {} ({})", rec.id, rec.name),
        format!("Dir:       {}", rec.dir),
        format!("Phase:     {}", rec.phase.as_str()),
    ];
    if let Some(ref wf) = rec.waiting_for {
        lines.push(format!("Waiting:   {wf}"));
    }
    lines.push(format!(
        "Criteria:  {}/{} passed",
        rec.passed_criteria_count(),
        rec.total_criteria_count()
    ));
    if let Some(ref uat) = rec.uat {
        let mut line = format!(
            "Cases:     {} visible, {} sealed",
            uat.visible_cases, uat.sealed_cases
        );
        if let Some(ref conf) = uat.confirmation {
            line.push_str(&format!(
                " (check={}, confirmed={}, disputed={}, upheld={}, set_aside={}, undecided={})",
                conf.check_program,
                conf.confirmed.len(),
                conf.disputed.len(),
                conf.upheld.len(),
                conf.set_aside.len(),
                conf.undecided.len()
            ));
        }
        lines.push(line);
    }
    lines.push(format!(
        "Steps:     {}/{} done | Repairs: {}",
        rec.steps.len(),
        rec.plan.len().max(rec.steps.len()),
        rec.repairs.len()
    ));
    lines.push(format!(
        "Models:    analyst={} ({}) | builder={} ({}) | sovereign={}",
        rec.models.analyst.model,
        rec.models.analyst.gear,
        rec.models.builder.model,
        rec.models.builder.gear,
        rec.sovereign
    ));
    if let Some(ref v) = rec.verdict {
        lines.push(format!(
            "Verdict:   {} (visible {}/{}, sealed {}/{})",
            if v.accepted {
                "ACCEPTED"
            } else if rec.refused_because_program_dies() {
                "NOT ACCEPTED, the program dies"
            } else {
                "NOT ACCEPTED"
            },
            v.visible.passed,
            v.visible.passed + v.visible.failed,
            v.sealed.passed,
            v.sealed.passed + v.sealed.failed,
        ));
    }
    if let Some(ref p) = rec.probe {
        lines.push(format!(
            "Probe:     {}/{} calls, {} died (first {}, repairs {})",
            p.ran, p.planned, p.died, p.died_at_first, p.repairs
        ));
    }
    if let Some(ref r) = rec.stop_reason {
        lines.push(format!("Reason:    {r}"));
    }
    lines.join("\n")
}

/// Decision returned when reviewing criteria.
#[derive(Debug, Clone)]
pub enum CriteriaDecision {
    Accept,
    Correct(String),
    Stop,
}

/// Outcome of a human answers prompt.
#[derive(Debug, Clone)]
pub enum AnswersDecision {
    Provided(BTreeMap<String, String>),
    Stop,
}

#[cfg(test)]
mod tests {
    use super::*;
    use takt_uat::ProbeDiedCall;

    fn sample_record() -> BuildRecord {
        let cfg = TaktConfig::default();
        let mut rec = BuildRecord::new(
            "20261214-000000-abcdef".into(),
            "twice".into(),
            Path::new("."),
            "# twice\n",
            &cfg,
        )
        .unwrap();
        rec.criteria = vec![
            CriterionRecord {
                id: "AC-1".into(),
                text: "doubles".into(),
                status: "passed".into(),
            },
            CriterionRecord {
                id: "AC-2".into(),
                text: "errors".into(),
                status: "passed".into(),
            },
        ];
        rec
    }

    #[test]
    fn build_record_serializes_probe_null_when_absent() {
        let rec = sample_record();
        let v = serde_json::to_value(&rec).unwrap();
        assert!(v.as_object().unwrap().contains_key("probe"));
        assert!(v["probe"].is_null());
    }

    #[test]
    fn verdict_line_and_report_distinguish_dies_refusal_from_case_refusal() {
        let mut rec = sample_record();
        rec.phase = BuildPhase::NotAccepted;
        rec.verdict = Some(VerdictRecord {
            accepted: false,
            visible: Counts {
                passed: 2,
                failed: 0,
            },
            sealed: Counts {
                passed: 4,
                failed: 0,
            },
        });
        rec.probe = Some(ProbeRecord {
            planned: 48,
            ran: 48,
            died: 6,
            died_at_first: 6,
            repairs: 2,
            calls: vec![ProbeDiedCall {
                from: "AC-1.v1".into(),
                step: 1,
                args: vec!["99999999999999999999".into()],
                stdin: None,
                how: "panic".into(),
                said: "thread 'main' panicked at src/main.rs:3:1".into(),
            }],
        });
        rec.stop_reason = Some("the program dies on 6 of 48 probe calls".into());
        assert!(rec.refused_because_program_dies());
        assert_eq!(
            rec.final_verdict_line(),
            "NOT ACCEPTED 2/2 criteria, the program dies"
        );
        let md = render_report_md(&rec);
        assert!(md.contains("NOT ACCEPTED 2/2 criteria, the program dies"));
        assert!(md.contains("## Probe"));
        assert!(md.contains("dies: twice 99999999999999999999"));

        // When cases refused (not probe), final line stays `NOT ACCEPTED k/n criteria`
        rec.criteria[0].status = "failed".into();
        rec.verdict.as_mut().unwrap().sealed.failed = 1;
        rec.stop_reason = None;
        assert!(!rec.refused_because_program_dies());
        assert_eq!(rec.final_verdict_line(), "NOT ACCEPTED 1/2 criteria");
    }
}
