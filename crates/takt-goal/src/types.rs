//! Authoritative transactional types for `takt-goal` (`.takt/goals.db`).
//!
//! Enforces Council Law 2: Authoritative Execution State (`goals.db`) is strictly separate from
//! Semantic Memory (`takt-memory` `.mind`). Compressed/inferred memory NEVER overrides accepted
//! goal phases, BLAKE3 guard hashes, checkpoints, or budget circuit breakers.

use serde::{Deserialize, Serialize};
use takt_core::Gear;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalStatus {
    Queued,
    Running,
    ParkedOutage,
    PausedBudget,
    PausedHuman,
    Completed,
    Failed,
    Cancelled,
}

impl GoalStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::ParkedOutage => "parked_outage",
            Self::PausedBudget => "paused_budget",
            Self::PausedHuman => "paused_human",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "queued" => Self::Queued,
            "running" => Self::Running,
            "parked_outage" => Self::ParkedOutage,
            "paused_budget" => Self::PausedBudget,
            "paused_human" => Self::PausedHuman,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            _ => Self::Queued,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhaseStatus {
    Pending,
    Running,
    Accepted,
    Failed,
    Parked,
}

impl PhaseStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Accepted => "accepted",
            Self::Failed => "failed",
            Self::Parked => "parked",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "pending" => Self::Pending,
            "running" => Self::Running,
            "accepted" => Self::Accepted,
            "failed" => Self::Failed,
            "parked" => Self::Parked,
            _ => Self::Pending,
        }
    }
}

/// Hard spend & wall-clock circuit breaker configuration for a 72-hour autonomous `/goal`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoalBudget {
    /// Total token ceiling (prompt + completion). Default: 2,000,000.
    pub max_tokens: u64,
    /// Total cost ceiling in USD (0.0 for purely local models still passes). Default: $25.00.
    pub max_cost_usd: f64,
    /// Maximum wall-clock runtime in seconds. Default: 72 hours (259,200 s).
    pub max_wall_clock_secs: u64,
    /// Maximum attempts per phase before pausing/failing. Default: 6.
    pub max_attempts_per_phase: u32,
}

impl Default for GoalBudget {
    fn default() -> Self {
        Self {
            max_tokens: 2_000_000,
            max_cost_usd: 25.0,
            max_wall_clock_secs: 72 * 3600,
            max_attempts_per_phase: 6,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GoalSpend {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cost_usd: f64,
    pub elapsed_secs: u64,
    pub api_calls: u64,
    pub outage_parks: u32,
    pub crash_recoveries: u32,
}

impl GoalSpend {
    pub fn total_tokens(&self) -> u64 {
        self.prompt_tokens.saturating_add(self.completion_tokens)
    }

    pub fn check_budget(&self, budget: &GoalBudget) -> BudgetVerdict {
        if budget.max_tokens > 0 && self.total_tokens() >= budget.max_tokens {
            return BudgetVerdict::Exceeded {
                kind: "tokens".into(),
                reason: format!(
                    "token budget reached ({} / {})",
                    self.total_tokens(),
                    budget.max_tokens
                ),
            };
        }
        if budget.max_cost_usd > 0.0 && self.cost_usd >= budget.max_cost_usd {
            return BudgetVerdict::Exceeded {
                kind: "cost_usd".into(),
                reason: format!(
                    "USD cost budget reached (${:.4} / ${:.2})",
                    self.cost_usd, budget.max_cost_usd
                ),
            };
        }
        if budget.max_wall_clock_secs > 0 && self.elapsed_secs >= budget.max_wall_clock_secs {
            return BudgetVerdict::Exceeded {
                kind: "wall_clock".into(),
                reason: format!(
                    "wall-clock budget reached ({}s / {}s)",
                    self.elapsed_secs, budget.max_wall_clock_secs
                ),
            };
        }
        BudgetVerdict::WithinBudget
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum BudgetVerdict {
    WithinBudget,
    Exceeded { kind: String, reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoalPhaseSpec {
    pub phase_id: String,
    pub title: String,
    pub objective: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoalPhaseRecord {
    pub goal_id: String,
    pub phase_id: String,
    pub ordinal: usize,
    pub title: String,
    pub objective: String,
    pub depends_on: Vec<String>,
    pub status: PhaseStatus,
    pub attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_at: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoalRecord {
    pub id: String,
    pub title: String,
    pub objective: String,
    pub status: GoalStatus,
    pub budget: GoalBudget,
    pub spend: GoalSpend,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_phase_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parked_until_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub park_reason: Option<String>,
    pub phases: Vec<GoalPhaseRecord>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEvent {
    pub seq: i64,
    pub goal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase_id: Option<String>,
    pub event_kind: String,
    pub detail_json: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutageDecision {
    pub wait_secs: u64,
    pub parked_until_utc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_gear: Option<Gear>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashRecoveryReport {
    pub goal_id: String,
    pub recovered_phases: Vec<String>,
    pub preserved_accepted_phases: usize,
    pub preserved_guard_hashes: Vec<String>,
    pub journal_verified: bool,
    pub journal_entries: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MorningReplayReport {
    pub goal_id: String,
    pub title: String,
    pub objective: String,
    pub status: GoalStatus,
    pub completed_phases: usize,
    pub total_phases: usize,
    pub accepted_guards: Vec<(String, String)>,
    pub spend: GoalSpend,
    pub budget: GoalBudget,
    pub journal_verified: bool,
    pub journal_entries: usize,
    pub recent_events: Vec<JournalEvent>,
    pub next_action: String,
    pub authoritative_resume_context: String,
}
