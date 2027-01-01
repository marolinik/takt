pub mod discover;
pub mod pacer;
pub mod patch;
pub mod router;
pub mod thrash;

pub use discover::{DiscoveredEndpoint, DiscoveredProviders, discover_providers};
pub use pacer::SubscriptionPacer;
pub use patch::{
    EditOp, FilePatch, ParsedEditPlan, STUB_MAX_LINES, apply_model_output, apply_multi_file_output,
    apply_strict_plan, apply_strict_plan_scoped, compute_diff_stats, multi_unified_diff,
    parse_edit_plan, unified_diff,
};
pub use router::{
    ChatMessage, GearDecision, GearboxRouter, ModelResponse, ModelTestResult, format_model_list,
};
pub use thrash::{ThrashDetector, ThrashState};

/// Advisory System-1 gear recommendation via `takt-decide` strictly obeying `llm_egress`.
pub async fn recommend_gear_system_one(
    prompt: &str,
    current_gear: takt_core::Gear,
    context_tokens: usize,
    llm_egress: takt_core::LlmEgressPolicy,
) -> takt_decide::RouteDecision {
    let eng = takt_decide::DecideEngine::new(takt_decide::DecideConfig::default(), llm_egress);
    eng.route_turn(&takt_decide::RouteRequest {
        prompt: prompt.to_string(),
        current_gear: Some(current_gear),
        context_tokens,
        ..Default::default()
    })
    .await
}
