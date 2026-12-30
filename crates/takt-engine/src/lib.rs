pub mod aside;
pub mod fsm;
pub mod gear0;
pub mod janitor;
pub mod look;
pub mod watcher;

pub use aside::{
    SetAsideOutcome, append_cargo_skips, detect_and_apply_set_aside, is_cargo_test_oracle,
};

pub use fsm::{
    EngineContext, apply_winning_code, apply_winning_files, apply_winning_files_checked, run_loop,
};
pub use janitor::{JanitorProposal, JanitorSeverity, scan_janitor_proposals};
pub use look::{
    LookRequest, execute_look_request, format_look_summary, parse_look_requests,
};
pub use watcher::watch_for_triggers;

use anyhow::Result;
use std::path::Path;
use takt_core::PolicyConfig;
use takt_oracle::{ParsedOracleVerdict, run_parsed_oracle};
use takt_sandbox::ShadowWorkspace;

/// Warms the persistent shadow workspace without calling any model (§7 P1):
/// syncs files and builds/runs the oracle target once so subsequent loop ticks are fast.
pub async fn warm_shadow(
    repo_root: &Path,
    oracle_cmd: &str,
    policy: &PolicyConfig,
) -> Result<(u128, ParsedOracleVerdict)> {
    let shadow = ShadowWorkspace::open_and_sync(repo_root, policy)?;
    let verdict = run_parsed_oracle(
        &shadow.workdir,
        &shadow.cargo_target_dir,
        oracle_cmd,
        None,
        policy,
    )
    .await?;
    Ok((shadow.sync_ms, verdict))
}
