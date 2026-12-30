use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LoopPhase {
    Sense,
    Contract,
    Capsule,
    Race,
    Verify,
    Select,
    Scar,
    Converged,
    AlreadyGreen,
    Failed,
}

impl LoopPhase {
    pub fn label(self) -> &'static str {
        match self {
            Self::Sense => "SENSE",
            Self::Contract => "CONTRACT",
            Self::Capsule => "CAPSULE",
            Self::Race => "RACE",
            Self::Verify => "VERIFY",
            Self::Select => "SELECT",
            Self::Scar => "SCAR",
            Self::Converged => "CONVERGED",
            Self::AlreadyGreen => "ALREADY GREEN",
            Self::Failed => "FAILED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoopOutcome {
    Green,
    NotConverged,
    AlreadyGreen,
}

impl LoopOutcome {
    pub fn exit_code(self) -> i32 {
        match self {
            Self::Green => 0,
            Self::NotConverged => 2,
            Self::AlreadyGreen => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RatchetMode {
    Strict,
    Net,
}

impl Default for RatchetMode {
    fn default() -> Self {
        Self::Strict
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Gear {
    G0Deterministic,
    G1Local,
    G2FastCloud,
    G3Frontier,
}

impl Gear {
    pub fn short(self) -> &'static str {
        match self {
            Self::G0Deterministic => "G0:AST",
            Self::G1Local => "G1:LOCAL",
            Self::G2FastCloud => "G2:FAST",
            Self::G3Frontier => "G3:FRONTIER",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RefusalReason {
    EmptyResponse,
    Truncated,
    NoEdits,
    PathEscape,
    OutOfScope,
    OracleTamper,
    SearchMiss,
    SearchAmbiguous,
    DestructiveRewrite,
    Syntax,
    Repeat,
    NoLooksLeft,
}

impl RefusalReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EmptyResponse => "empty-response",
            Self::Truncated => "truncated",
            Self::NoEdits => "no-edits",
            Self::PathEscape => "path-escape",
            Self::OutOfScope => "out-of-scope",
            Self::OracleTamper => "oracle-tamper",
            Self::SearchMiss => "search-miss",
            Self::SearchAmbiguous => "search-ambiguous",
            Self::DestructiveRewrite => "destructive-rewrite",
            Self::Syntax => "syntax",
            Self::Repeat => "repeat",
            Self::NoLooksLeft => "no-looks-left",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricDirection {
    Minimize,
    Maximize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricTarget {
    pub name: String,
    pub direction: MetricDirection,
    pub threshold: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidatePatchFile {
    pub rel_path: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateVariant {
    pub race_index: usize,
    pub strategy: String,
    pub gear: Gear,
    pub fitness_score: u64,
    pub oracle_ms: u128,
    pub metric_value: Option<f64>,
    pub files: Vec<CandidatePatchFile>,
    pub unified_diff: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopContract {
    pub id: String,
    pub target_file: String,
    pub goal: String,
    pub oracle_cmd: String,
    #[serde(default)]
    pub guard_cmd: Option<String>,
    #[serde(default)]
    pub pinned_contexts: Vec<String>,
    #[serde(default)]
    pub editable_scopes: Vec<String>,
    #[serde(default)]
    pub ratchet: RatchetMode,
    #[serde(default)]
    pub bank: bool,
    #[serde(default)]
    pub allow_manifest: bool,
    #[serde(default = "default_patience")]
    pub patience: usize,
    #[serde(default)]
    pub max_minutes: Option<u64>,
    #[serde(default)]
    pub http_probe_url: Option<String>,
    #[serde(default)]
    pub web_query: Option<String>,
    #[serde(default = "default_max_ticks")]
    pub max_ticks: usize,
    #[serde(default = "default_max_looks")]
    pub max_looks: usize,
    #[serde(default)]
    pub blast_radius: Vec<String>,
    #[serde(default)]
    pub force_escalate: bool,
    #[serde(default)]
    pub force_races: Option<usize>,
    #[serde(default)]
    pub metric_target: Option<MetricTarget>,
    #[serde(default)]
    pub receipt_path: Option<String>,
    #[serde(default)]
    pub contract_meta: Option<ContractMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractMeta {
    pub test_file: String,
    pub reviewed_by_human: bool,
}

fn default_max_ticks() -> usize {
    6
}

fn default_max_looks() -> usize {
    12
}

fn default_patience() -> usize {
    3
}

impl LoopContract {
    pub fn new(
        id: impl Into<String>,
        target_file: impl Into<String>,
        goal: impl Into<String>,
        oracle_cmd: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            target_file: target_file.into(),
            goal: goal.into(),
            oracle_cmd: oracle_cmd.into(),
            guard_cmd: None,
            pinned_contexts: Vec::new(),
            editable_scopes: Vec::new(),
            ratchet: RatchetMode::Strict,
            bank: false,
            allow_manifest: false,
            patience: 3,
            max_minutes: None,
            http_probe_url: None,
            web_query: None,
            max_ticks: 6,
            max_looks: default_max_looks(),
            blast_radius: Vec::new(),
            force_escalate: false,
            force_races: None,
            metric_target: None,
            receipt_path: None,
            contract_meta: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutcomeStatus {
    Pending,
    Running,
    SelfHealing,
    Passed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutcomeCard {
    pub id: String,
    pub title: String,
    pub target_file: String,
    pub oracle_cmd: String,
    pub status: OutcomeStatus,
    pub ticks: usize,
    pub preview_ports: Vec<u16>,
    pub checkpoint_sha: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FitnessPoint {
    pub tick: usize,
    pub score: u64,
    pub oracle_ms: u128,
    pub metric_value: Option<f64>,
    pub passed: bool,
}

/// Receipt written by `--receipt <path>` and into `.takt/runs/<run-id>/receipt.json` (WO-001 §6.10).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunReceipt {
    pub outcome: LoopOutcome,
    pub takt_version: String,
    pub run_id: String,
    pub model: String,
    pub endpoint_host: String,
    pub oracle: String,
    pub guard: Option<String>,
    pub ratchet: RatchetMode,
    pub ticks: usize,
    pub failing_before: usize,
    pub failing_after: usize,
    pub passed_before: usize,
    pub passed_after: usize,
    pub files_changed: Vec<String>,
    pub elapsed_ms: u64,
    pub frozen_digest: String,
    pub prompt_tokens_total: usize,
    pub cached_tokens_total: usize,
    pub completion_tokens_total: usize,
    pub refusals_by_reason: BTreeMap<String, usize>,
    #[serde(default)]
    pub looks: usize,
    #[serde(default)]
    pub set_aside: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract: Option<ContractMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopResult {
    pub contract_id: String,
    pub outcome: LoopOutcome,
    pub converged: bool,
    pub ticks: usize,
    pub winning_gear: Gear,
    pub winning_code: Option<String>,
    pub winning_files: Vec<CandidatePatchFile>,
    pub passing_variants: Vec<CandidateVariant>,
    pub unified_diff: String,
    pub last_oracle_output: String,
    pub checkpoint_sha: Option<String>,
    pub fitness_history: Vec<FitnessPoint>,
    pub best_metric: Option<f64>,
    pub capsule_tokens_last: usize,
    pub tokens_saved_estimate: usize,
    pub scars_applied: usize,
    pub secrets_redacted: usize,
    pub web_facts_used: Vec<String>,
    pub receipt: RunReceipt,
    #[serde(default)]
    pub stuck_reason: Option<String>,
    #[serde(skip)]
    pub expected_repo_hashes: std::collections::HashMap<String, Option<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopEvent {
    pub timestamp: DateTime<Utc>,
    pub loop_id: String,
    pub target_file: String,
    pub phase: LoopPhase,
    pub tick: usize,
    pub max_ticks: usize,
    pub gear: Gear,
    pub active_races: usize,
    pub capsule_tokens: usize,
    pub capsule_budget: usize,
    pub fitness_score: u64,
    pub oracle_ms: u128,
    pub g3_remaining_pct: usize,
    pub secrets_redacted: usize,
    pub message: String,
    pub diff_preview: Option<String>,
}
