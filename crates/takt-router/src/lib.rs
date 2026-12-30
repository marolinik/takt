pub mod discover;
pub mod pacer;
pub mod patch;
pub mod router;
pub mod thrash;

pub use discover::{DiscoveredEndpoint, DiscoveredProviders, discover_providers};
pub use pacer::SubscriptionPacer;
pub use patch::{
    EditOp, FilePatch, ParsedEditPlan, STUB_MAX_LINES, apply_model_output,
    apply_multi_file_output, apply_strict_plan, apply_strict_plan_scoped, compute_diff_stats,
    multi_unified_diff, parse_edit_plan, unified_diff,
};
pub use router::{
    ChatMessage, GearDecision, GearboxRouter, ModelResponse, ModelTestResult, format_model_list,
};
pub use thrash::{ThrashDetector, ThrashState};
