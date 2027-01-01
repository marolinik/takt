//! Core types and wire-compatible `/v1/systemone` contracts for `takt-decide`.
//!
//! Enforces Council Law 1: `takt-decide` is strictly advisory for routing, skill/MCP selection,
//! passage screening, web sufficiency, and `/goal` progress watching — it NEVER skips a BLAKE3
//! guard, NEVER weakens a seal, and FAILS CLOSED for CUA external actions.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use takt_core::Gear;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DecideMode {
    #[default]
    Auto,
    Shadow,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecideBackend {
    LayaCpuSidecar,
    LocalLlmOpenAiCompat,
    HostedJev,
    LocalCalibrated,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecideConfig {
    #[serde(default)]
    pub mode: DecideMode,
    /// Local CPU-pinned Laya `/v1/systemone` (or OpenAI-compatible local LLM) endpoint.
    #[serde(default = "default_laya_endpoint")]
    pub laya_endpoint: String,
    /// Optional model name when calling an OpenAI-compatible `/v1/chat/completions` local backend.
    #[serde(default)]
    pub local_model: Option<String>,
    /// Optional bearer token for authenticated local OpenAI-compatible endpoints (e.g. Cocoon).
    #[serde(default, skip_serializing)]
    pub local_api_key: Option<String>,
    /// Optional hosted Jev endpoint (strictly disabled when `llm_egress == LocalOnly`).
    #[serde(default)]
    pub hosted_endpoint: Option<String>,
    /// Optional bearer token for hosted Jev (loaded from OS keyring / env).
    #[serde(default, skip_serializing)]
    pub hosted_api_key: Option<String>,
    /// Request timeout budget in milliseconds (Jev spec default: 2500 ms).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Probability mass required on "hard/expert" to escalate to Hard tier (default: 0.60).
    #[serde(default = "default_hard_mass_threshold")]
    pub hard_mass_threshold: f32,
    /// Below this confidence, uncertain routing biases UPWARD (never down-routes).
    #[serde(default = "default_uncertainty_floor")]
    pub uncertainty_floor: f32,
    /// Context token count above which routing never switches down to a cheaper model.
    #[serde(default = "default_large_context_tokens")]
    pub large_context_tokens: usize,
    /// CPU threads pinned for local Laya sidecar (low priority, 0 GPU layers).
    #[serde(default = "default_cpu_threads")]
    pub cpu_threads: usize,
    /// Profiles restricted to coarse feature-only mode (never send raw text).
    #[serde(default)]
    pub private_profiles: Vec<String>,
}

fn default_laya_endpoint() -> String {
    "http://127.0.0.1:41931".to_string()
}

fn default_timeout_ms() -> u64 {
    2500
}

fn default_hard_mass_threshold() -> f32 {
    0.60
}

fn default_uncertainty_floor() -> f32 {
    0.65
}

fn default_large_context_tokens() -> usize {
    32_000
}

fn default_cpu_threads() -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    (cpus / 2).clamp(1, 4)
}

impl Default for DecideConfig {
    fn default() -> Self {
        Self {
            mode: DecideMode::Auto,
            laya_endpoint: default_laya_endpoint(),
            local_model: None,
            local_api_key: None,
            hosted_endpoint: None,
            hosted_api_key: None,
            timeout_ms: default_timeout_ms(),
            hard_mass_threshold: default_hard_mass_threshold(),
            uncertainty_floor: default_uncertainty_floor(),
            large_context_tokens: default_large_context_tokens(),
            cpu_threads: default_cpu_threads(),
            private_profiles: vec!["private".into(), "billing".into(), "secrets".into()],
        }
    }
}

/// Wire-compatible `/v1/systemone` question payload (shared by Laya & Jev).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemOneQuestion {
    pub id: String,
    pub prompt: String,
    pub options: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemOneRequest {
    pub context: String,
    pub questions: Vec<SystemOneQuestion>,
    #[serde(default)]
    pub features_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemOneAnswer {
    pub id: String,
    pub chosen: String,
    /// Per-option probability mass (`option -> p in [0, 1]`, must sum to ~1.0).
    pub distribution: BTreeMap<String, f32>,
    /// Optional scalar score in `[0.0, 1.0]` (must agree with distribution if present).
    #[serde(default)]
    pub score: Option<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemOneResponse {
    pub answers: Vec<SystemOneAnswer>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub latency_ms: Option<u64>,
}

/// Validates strict mathematical self-consistency of a `/v1/systemone` answer.
/// Refuses contradictory responses where distribution misses options, doesn't sum to 1,
/// argmax disagrees with `chosen`, or `score` disagrees with the distribution's expected value.
pub fn validate_systemone_answer(
    q: &SystemOneQuestion,
    ans: &SystemOneAnswer,
) -> Result<(), String> {
    if q.options.is_empty() {
        return Err("invalid_response: question has no options".into());
    }
    if ans.id != q.id {
        return Err(format!(
            "invalid_response: answer id `{}` != question id `{}`",
            ans.id, q.id
        ));
    }
    if !q.options.iter().any(|o| o == &ans.chosen) {
        return Err(format!(
            "invalid_response: chosen `{}` not in options {:?}",
            ans.chosen, q.options
        ));
    }

    let mut sum = 0.0f32;
    let mut max_p = -1.0f32;
    for opt in &q.options {
        let Some(&p) = ans.distribution.get(opt) else {
            return Err(format!(
                "invalid_response: distribution missing option `{opt}`"
            ));
        };
        if !p.is_finite() || !(0.0..=1.001).contains(&p) {
            return Err(format!(
                "invalid_response: option `{opt}` probability {p} out of [0,1]"
            ));
        }
        sum += p;
        if p > max_p {
            max_p = p;
        }
    }
    if (sum - 1.0).abs() > 0.035 {
        return Err(format!(
            "invalid_response: distribution sum {sum:.4} != 1.0"
        ));
    }
    let chosen_p = *ans.distribution.get(&ans.chosen).unwrap_or(&0.0);
    if chosen_p + 0.02 < max_p {
        return Err(format!(
            "invalid_response: chosen `{}` (p={chosen_p:.3}) is not maximum (max={max_p:.3})",
            ans.chosen
        ));
    }

    if let Some(sc) = ans.score {
        if !sc.is_finite() || !(0.0..=1.0).contains(&sc) {
            return Err(format!("invalid_response: score {sc} out of [0,1]"));
        }
        if q.options.len() > 1 {
            let denom = (q.options.len() - 1) as f32;
            let expected: f32 = q
                .options
                .iter()
                .enumerate()
                .map(|(i, o)| (i as f32 / denom) * ans.distribution.get(o).copied().unwrap_or(0.0))
                .sum();
            if (sc - expected).abs() > 0.18 {
                return Err(format!(
                    "invalid_response: score {sc:.3} disagrees with distribution expected {expected:.3}"
                ));
            }
        }
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DifficultyTier {
    Simple,
    Medium,
    Hard,
}

impl DifficultyTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Medium => "medium",
            Self::Hard => "hard",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnSpecialty {
    General,
    Coding,
    Writing,
    Research,
    Vision,
}

impl TurnSpecialty {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::General => "general",
            Self::Coding => "coding",
            Self::Writing => "writing",
            Self::Research => "research",
            Self::Vision => "vision",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteRequest {
    pub prompt: String,
    #[serde(default)]
    pub current_gear: Option<Gear>,
    #[serde(default)]
    pub user_override_gear: Option<Gear>,
    #[serde(default)]
    pub context_tokens: usize,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub session_prefix: Option<String>,
    #[serde(default)]
    pub has_images: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteDecision {
    pub routed: bool,
    pub tier: DifficultyTier,
    pub specialty: TurnSpecialty,
    pub recommended_gear: Gear,
    pub confidence: f32,
    pub distribution: BTreeMap<String, f32>,
    pub risk_floor_triggered: bool,
    pub upward_bias_applied: bool,
    pub large_context_preserved: bool,
    pub sovereign_clamped: bool,
    pub backend: DecideBackend,
    pub reason: String,
    pub notice: String,
    pub latency_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityCandidate {
    pub id: String,
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub triggers: Vec<String>,
    pub kind: String, // "skill" | "connector"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilitySelectionDecision {
    pub selected_ids: Vec<String>,
    pub scores: BTreeMap<String, f32>,
    pub backend: DecideBackend,
    pub latency_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassageCandidate {
    pub id: String,
    pub text: String,
    #[serde(default)]
    pub source_untrusted: bool,
    #[serde(default)]
    pub private_scope: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScreeningMode {
    SystemOnePlusLocal,
    LocalOnly,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassageScreenDecision {
    pub status: String, // "ok" | "fail_open"
    pub screening: ScreeningMode,
    pub selected_ids: Vec<String>,
    pub dropped_injection_ids: Vec<String>,
    pub local_screen_ids: Vec<String>,
    pub unjudged_ids: Vec<String>,
    pub clipped_ids: Vec<String>,
    pub scores: BTreeMap<String, f32>,
    pub top_k: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answerable: Option<f32>,
    pub reason: String,
    pub backend: DecideBackend,
    pub latency_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebSearchSnippet {
    pub url: String,
    pub title: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebSufficiencyDecision {
    pub sufficient: bool,
    pub answerable: f32,
    pub selected_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_query: Option<String>,
    pub backend: DecideBackend,
    pub latency_ms: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchdogAction {
    Continue,
    EscalateGear,
    SwitchStrategy,
    PauseForHuman,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoalWatchdogInput {
    pub phase_id: String,
    pub attempt: usize,
    pub max_attempts: usize,
    pub repeated_failure_count: usize,
    pub failure_signature: Option<String>,
    pub spend_ratio: f32, // 0.0..=1.0
    pub wall_clock_ratio: f32,
    pub consecutive_outages: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoalWatchdogDecision {
    pub action: WatchdogAction,
    pub confidence: f32,
    pub reason: String,
    /// Hard Law 1 invariant: `takt-decide` NEVER authorizes skipping a BLAKE3 guard.
    pub may_skip_guards: bool,
    pub backend: DecideBackend,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CuaRiskClass {
    ReadOnly,
    MutatingLocal,
    ExternalIrreversible,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CuaActionCandidate {
    pub id: String,
    pub label: String,
    pub role: String,
    pub risk_class: CuaRiskClass,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CuaSelectionDecision {
    /// Either a safe candidate id, `"reobserve"`, or `"abstain"` (fail-closed!).
    pub chosen_action_id: String,
    pub requires_human_approval: bool,
    pub confidence: f32,
    pub fail_closed: bool,
    pub reason: String,
    pub backend: DecideBackend,
}
