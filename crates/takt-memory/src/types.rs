//! Strongly-typed schema types for `takt-memory` (pure-Rust GluoMem `.mind` engine).

use serde::{Deserialize, Serialize};

pub const MEMORY_SCHEMA_VERSION: u32 = 1;

/// Isolation boundary for every memory frame and knowledge-graph relation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum MemoryScope {
    /// User's personal cross-session preferences, coding style, and workflow facts.
    Personal,
    /// Strictly private vault — NEVER shared cross-workspace or sent to cloud gears.
    Private,
    /// Scoped to one specific project ID.
    Project(String),
    /// Scoped to a workspace root (shared by projects inside the same workspace).
    Workspace(String),
}

impl MemoryScope {
    pub fn to_key(&self) -> String {
        match self {
            Self::Personal => "personal".to_string(),
            Self::Private => "private".to_string(),
            Self::Project(id) => format!("project:{}", id.trim()),
            Self::Workspace(id) => format!("workspace:{}", id.trim()),
        }
    }

    pub fn from_key(key: &str) -> Self {
        if key == "personal" {
            Self::Personal
        } else if key == "private" {
            Self::Private
        } else if let Some(rest) = key.strip_prefix("project:") {
            Self::Project(rest.to_string())
        } else if let Some(rest) = key.strip_prefix("workspace:") {
            Self::Workspace(rest.to_string())
        } else {
            Self::Project(key.to_string())
        }
    }

    pub fn is_private(&self) -> bool {
        matches!(self, Self::Private)
    }
}

/// Video-codec memory frame classification:
/// - `IFrame`: Self-contained fact, content-hash deduplicated per GOP.
/// - `PFrame`: Incremental delta refinement anchored to a base I-frame.
/// - `BFrame`: Contradiction correction / human override superseding a prior frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameType {
    IFrame,
    PFrame,
    BFrame,
}

impl FrameType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IFrame => "I",
            Self::PFrame => "P",
            Self::BFrame => "B",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "P" | "p_frame" => Self::PFrame,
            "B" | "b_frame" => Self::BFrame,
            _ => Self::IFrame,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameKind {
    Fact,
    Profile,
    Preference,
    Decision,
    Procedure,
    Episode,
    Correction,
    Summary,
    Scar,
}

impl FrameKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fact => "fact",
            Self::Profile => "profile",
            Self::Preference => "preference",
            Self::Decision => "decision",
            Self::Procedure => "procedure",
            Self::Episode => "episode",
            Self::Correction => "correction",
            Self::Summary => "summary",
            Self::Scar => "scar",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "profile" => Self::Profile,
            "preference" => Self::Preference,
            "decision" => Self::Decision,
            "procedure" => Self::Procedure,
            "episode" => Self::Episode,
            "correction" => Self::Correction,
            "summary" => Self::Summary,
            "scar" => Self::Scar,
            _ => Self::Fact,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameStatus {
    Active,
    Superseded,
    Forgotten,
    Quarantined,
    Tombstoned,
}

impl FrameStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Superseded => "superseded",
            Self::Forgotten => "forgotten",
            Self::Quarantined => "quarantined",
            Self::Tombstoned => "tombstoned",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "superseded" => Self::Superseded,
            "forgotten" => Self::Forgotten,
            "quarantined" => Self::Quarantined,
            "tombstoned" => Self::Tombstoned,
            _ => Self::Active,
        }
    }
}

/// Immutable provenance / taint tag recorded on every frame at admission time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    /// Directly authored or confirmed by the human operator.
    UserDirect,
    /// Deterministic scar learned from verified UAT/compiler/hostile probe failure.
    VerifiedScar,
    /// Extracted from a verified local build / accepted milestone.
    BuildVerified,
    /// Originated from external web/MCP/repo text — NEVER auto-promotes out of project scope.
    ExternalUntrusted,
}

impl Provenance {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UserDirect => "user_direct",
            Self::VerifiedScar => "verified_scar",
            Self::BuildVerified => "build_verified",
            Self::ExternalUntrusted => "external_untrusted",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "user_direct" => Self::UserDirect,
            "verified_scar" => Self::VerifiedScar,
            "build_verified" => Self::BuildVerified,
            _ => Self::ExternalUntrusted,
        }
    }
}

/// Egress ceiling enforced by SQL `WHERE` before `LIMIT`:
/// `LocalOnly` frames NEVER enter prompts routed to cloud gears (`G2FastCloud` / `G3Frontier`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressCeiling {
    LocalOnly,
    CloudAllowed,
}

impl EgressCeiling {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalOnly => "local_only",
            Self::CloudAllowed => "cloud_allowed",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "cloud_allowed" => Self::CloudAllowed,
            _ => Self::LocalOnly,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewFrame {
    pub scope: MemoryScope,
    #[serde(default)]
    pub trust_group: Option<String>,
    pub gop_key: String,
    pub frame_type: FrameType,
    pub kind: FrameKind,
    #[serde(default)]
    pub subject: String,
    pub content: String,
    #[serde(default)]
    pub base_frame_id: Option<String>,
    pub provenance: Provenance,
    pub egress_ceiling: EgressCeiling,
    #[serde(default = "default_importance")]
    pub importance: f64,
    #[serde(default)]
    pub valid_from: Option<i64>,
}

fn default_importance() -> f64 {
    0.7
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryFrame {
    pub id: String,
    pub scope: MemoryScope,
    pub trust_group: Option<String>,
    pub gop_key: String,
    pub frame_type: FrameType,
    pub kind: FrameKind,
    pub status: FrameStatus,
    pub subject: String,
    pub content: String,
    pub content_hash: String,
    pub base_frame_id: Option<String>,
    pub provenance: Provenance,
    pub egress_ceiling: EgressCeiling,
    pub importance: f64,
    pub hits: i64,
    pub valid_from: i64,
    pub valid_to: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    pub secrets_redacted: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelationRecord {
    pub id: String,
    pub scope_key: String,
    pub subject: String,
    pub predicate: String,
    pub object: String,
    pub valid_from: i64,
    pub valid_to: Option<i64>,
    pub confidence: f64,
    pub provenance: Provenance,
    pub egress_ceiling: EgressCeiling,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryQuery {
    pub text: String,
    /// Explicit scopes permitted for this lookup (e.g. `[Project("crm"), Workspace("ws"), Personal]`).
    pub scopes: Vec<MemoryScope>,
    /// Optional opt-in cross-workspace Trust Group (only active non-private, non-untrusted frames
    /// tagged with this exact trust group are eligible).
    #[serde(default)]
    pub trust_group: Option<String>,
    /// Target model egress destination: passing `CloudAllowed` strictly excludes all `LocalOnly`
    /// and `Private` frames inside SQL before `LIMIT`.
    pub egress_target: EgressCeiling,
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default)]
    pub min_fusion_score: f64,
    /// Injectable UTC epoch seconds clock for deterministic temporal recency scoring.
    #[serde(default)]
    pub now_ts: Option<i64>,
}

fn default_limit() -> usize {
    8
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoredMemory {
    pub frame: MemoryFrame,
    pub fusion_score: f64,
    pub final_score: f64,
    pub fts_rank: Option<usize>,
    pub vec_rank: Option<usize>,
    pub cosine_sim: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbstentionDecision {
    pub abstained: bool,
    pub reason: String,
    pub score_scale: String,
    pub top_score: f64,
    pub threshold: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResponse {
    pub hits: Vec<ScoredMemory>,
    pub abstention: AbstentionDecision,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryStats {
    pub schema_version: u32,
    pub embedder_fingerprint: String,
    pub active_frames: usize,
    pub superseded_frames: usize,
    pub quarantined_frames: usize,
    pub forgotten_frames: usize,
    pub active_relations: usize,
    pub relation_history_count: usize,
    pub lineage_edges: usize,
}
