pub mod capsule;
pub mod ego_graph;
pub mod failing_tests;
pub mod frozen;
pub mod incremental;
pub mod languages;
pub mod parser;

pub use capsule::{
    CapsuleRequest, ContextCapsule, PrimedConversation, PrimedConversationInput,
    REPAIR_SYSTEM_PROMPT, STUB_MAX_LINES, build_primed_conversation,
    build_primed_conversation_full, build_surgical_capsule, collect_goal_test_files,
    estimate_tokens, find_supporting_files, format_look_system_addendum,
};
pub use ego_graph::{FileNode, LoopTrigger, RepoGraph, TriggerKind};
pub use incremental::{
    GRAPH_INDEX_SCHEMA_VERSION, IncrementalIndexStats, IncrementalSyncResult,
    build_repo_symbol_capsule, sync_incremental_graph,
};
pub use failing_tests::{
    FailingTestSnippet, MAX_FAILING_TEST_CODE_LINES, WHOLE_TEST_FILE_MAX_LINES,
    extract_failing_test_snippets, format_failing_test_snippets, is_cargo_test_oracle,
};
pub use frozen::{
    FrozenSet, InlineTestRange, extract_rust_inline_tests, is_frozen_path, simple_glob_match,
};
pub use languages::SupportedLang;
pub use parser::{SymbolInfo, SyntaxErrorInfo, SyntaxVerdict, extract_symbols, verify_syntax};
