//! Outer-loop specification-to-program build orchestration (`takt build`).

pub mod agent_chat;
pub mod asked;
pub mod backend;
pub mod capabilities;
pub mod checkpoint;
pub mod demo;
pub mod design_kits;
pub mod goal_runner;
pub mod guard_engine;
pub mod llm_builder;
pub mod model;
pub mod project;
pub mod prompts;
pub mod proof;
pub mod roast;
pub mod runner;
pub mod scar_packs;
pub mod studio_db;

pub use agent_chat::{
    AgentChatReply, AgentChatRequest, ChatIntent, InspectedElementContext, classify_chat_intent,
    run_agent_chat_turn,
};
pub use checkpoint::{BlobCheckpoint, capture_blob_checkpoint, restore_blob_checkpoint};
pub use demo::{
    DemoBeat, EscapeBoardEntry, EscapeBoardReport, InteractiveDemoReport, build_escape_board,
    format_pr_proof_comment, run_live_model_demo, run_zero_key_interactive_demo,
};
pub use design_kits::DesignKit;
pub use goal_runner::{
    GoalDriveOptions, GoalDriveReport, GoalPhaseExecutor, LlmGoalPhaseExecutor, PhaseExecContext,
    PhaseExecOutcome, drive_goal_autonomous,
};
pub use guard_engine::{
    CachedGuardEntry, GuardCacheFile, GuardRunOptions, ParallelGuardRunReport,
    compute_global_invalidation_digest, compute_guard_dependency_closure, compute_guard_merkle_key,
    is_global_invalidation_file, run_locked_guards_smart,
};
pub use proof::{
    PROOF_RECEIPT_FILENAME, PROOF_RECEIPT_FORMAT, PROOF_SIGNING_KEY_SLOT, ProofPayload,
    ProofVerificationResult, ProofVerifyOptions, SignedGuardEntry, SignedProofReceipt,
    compute_source_tree_hash, current_host_isolation_label, local_proof_public_key_hex,
    seal_project_proof, seal_project_proof_with_store, verify_project_proof,
    verify_project_proof_with_options, verify_project_proof_with_store,
};
pub use roast::{
    DiscoveredRoastTarget, RoastEscape, RoastReport, compute_roast_proof_hash,
    discover_roast_target, heal_roast_escapes, roast_directory,
};
pub use scar_packs::{
    SCAR_PACK_FORMAT, ScarPack, ScarPackInstallReport, ScarPackRule, compute_pack_blake3,
    export_anonymized_scar_pack, install_scar_pack, list_builtin_scar_packs, verify_scar_pack,
};
pub use studio_db::{
    ChatChip, ChatTurnRecord, CheckpointSummary, RoastRunRecord, STUDIO_DB_SCHEMA_VERSION, StudioDb,
};

pub use asked::{ASKED_FORMAT_ID, AskedLog, AskedRecord, asked_filename};
pub use backend::{
    BuilderAttemptResult, BuilderBackend, ExternalCommandBackend, MilestoneBuildInput,
    MilestoneRunSummary, format_safe_repair_feedback, run_project_all, run_project_milestone,
    strip_sealed_v2,
};
pub use capabilities::{
    ActiveConnector, ActiveSkill, CapabilityMode, CapabilitySelection, ConnectorCallRequest,
    ConnectorCallResult, ConnectorDef, ConnectorKind, ConnectorProbeResult, ConnectorToolSchema,
    ResolvedCapabilities, SkillDef, SkillScope, builtin_skills, connector_sovereign_locked,
    connector_templates, delete_connector, delete_skill, execute_connector_call,
    execute_resolved_connector_call, execute_resolved_connector_call_for_config,
    extract_inline_mentions, format_connectors_prompt_section, format_skills_prompt_section,
    import_skills_from_dir, is_valid_capability_id, load_all_connectors, load_all_skills,
    parse_connector_calls, parse_skill_markdown, probe_connector, render_skill_markdown,
    resolve_capabilities, sanitize_capability_id, save_connector, save_skill, set_connector_mode,
    set_skill_mode,
};
pub use llm_builder::{
    ContractAuditDecision, LiveLogEvent, LlmMilestoneBuildReport, MilestoneBuildOptions,
    ProjectBuildAllReport, ProjectScar, build_milestone_self_healing, build_milestone_with_llm,
    build_project_all_with_llm, capture_source_snapshot, failure_signature,
    generate_milestone_uat_with_llm, load_project_scars, next_escalation_gear,
    parse_contract_audit_decision, parse_multi_file_output, record_project_scar,
    regenerate_milestone_uat_with_llm, restore_source_snapshot, send_with_inline_connectors,
    verification_fitness,
};
pub use project::{
    GuardCheckResult, MilestonePlanPayload, MilestoneRecord, MilestoneStatus,
    MilestoneVerificationReport, PROJECT_FORMAT_ID, PROJECT_PLAN_SYSTEM, PlannedMilestoneSpec,
    ProjectRecord, StackProfile, add_milestone, append_feature_milestone, attach_milestone_uat,
    audit_locked_guards, format_project_status_plain, init_project, is_valid_milestone_id,
    load_project, milestone_guard_rel_path, milestone_uat_rel_path, next_ready_milestone,
    parse_milestone_plan_json, plan_project_with_llm, plan_project_with_llm_and_capabilities,
    project_meta_dir, project_record_path, render_project_report_md, save_project,
    scan_workspace_projects, verify_milestone,
};
pub use takt_engine;

pub use model::{
    Answer, AnswersDecision, BuildModels, BuildPhase, BuildRecord, ConfirmationMeta, Counts,
    CriteriaDecision, CriterionRecord, DisputedCaseRecord, PlanStep, ProbeRecord, Question,
    RepairAttempt, RepairRecord, RoleModelInfo, RoleRequestCounts, SetAsideEntry, StepRecord,
    UatMeta, VerdictRecord, build_root_dir, endpoint_host, format_status_short, latest_id_path,
    load_record, make_build_id, now_rfc3339_utc, release_binary_rel_path, render_report_md,
    save_record,
};
pub use prompts::{
    CHECK_SYSTEM, CRITERIA_SYSTEM, PLAN_SYSTEM, QUESTIONS_SYSTEM, UAT_SYSTEM, extract_json_object,
    extract_rust_code_block, render_context_md,
};
pub use runner::{
    AutoInteraction, BuildInteraction, BuildStartError, TerminalInteraction, drive_build,
    drive_build_with_exe, gear_name_to_enum, is_valid_program_name, prepare_new_build,
    resume_existing_build, sanitize_program_name, start_new_build, start_new_build_with_exe,
    validate_build_folder, validate_sovereign_and_gears,
};
pub use takt_uat;
