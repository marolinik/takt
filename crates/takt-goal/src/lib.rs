//! `takt-goal` — Authoritative Transactional SQLite WAL `/goal` Engine (`.takt/goals.db`).
//!
//! Strictly separate from semantic memory (`takt-memory` `.mind`) per Council Law 2.
//! Provides:
//! - Single-writer SQLite WAL `GoalLedger` + BLAKE3 hash-chained `RunJournal`.
//! - DAG phase claiming & deterministic `kill -9` crash recovery (`takt resume --goal-id`).
//! - Hard token, USD cost, and wall-clock (default 72h) circuit breakers.
//! - `Retry-After` + exponential backoff provider outage parking & sovereign-safe fallback.
//! - Torn-free `VACUUM INTO` backups and Morning Progress Replay reports.

pub mod ledger;
pub mod outage;
pub mod types;

pub use ledger::{GOAL_LEDGER_SCHEMA_VERSION, GoalLedger, build_authoritative_resume_context};
pub use outage::{compute_outage_park, parse_retry_after_secs};
pub use types::{
    BudgetVerdict, CrashRecoveryReport, GoalBudget, GoalPhaseRecord, GoalPhaseSpec, GoalRecord,
    GoalSpend, GoalStatus, JournalEvent, MorningReplayReport, OutageDecision, PhaseStatus,
};

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use takt_core::{Gear, LlmEgressPolicy};

    #[test]
    fn ledger_dag_crash_recovery_budget_outage_and_blake3_journal_chain() {
        let tmp = tempfile::tempdir().unwrap();
        let ledger = GoalLedger::open(tmp.path()).unwrap();

        let goal = ledger
            .create_goal(
                "72h Enterprise Billing Refactor",
                "Migrate invoices to bitemporal ledger with 0 regressions",
                vec![
                    GoalPhaseSpec {
                        phase_id: "P1".into(),
                        title: "Schema migration".into(),
                        objective: "Add bitemporal columns".into(),
                        depends_on: vec![],
                    },
                    GoalPhaseSpec {
                        phase_id: "P2".into(),
                        title: "Billing API".into(),
                        objective: "Update invoice service".into(),
                        depends_on: vec!["P1".into()],
                    },
                    GoalPhaseSpec {
                        phase_id: "P3".into(),
                        title: "UI + E2E".into(),
                        objective: "Update dashboard".into(),
                        depends_on: vec!["P2".into()],
                    },
                ],
                GoalBudget {
                    max_tokens: 100_000,
                    max_cost_usd: 5.0,
                    max_wall_clock_secs: 72 * 3600,
                    max_attempts_per_phase: 4,
                },
            )
            .unwrap();

        // 1. DAG enforcement: only P1 is runnable first
        let p1 = ledger
            .claim_next_runnable_phase(&goal.id, 1111)
            .unwrap()
            .unwrap();
        assert_eq!(p1.phase_id, "P1");
        assert_eq!(p1.attempts, 1);
        assert!(
            ledger
                .claim_next_runnable_phase(&goal.id, 1111)
                .unwrap()
                .is_none()
        );

        // Accept P1 with BLAKE3 guard hash + checkpoint
        let g = ledger
            .accept_phase(&goal.id, "P1", "blake3_p1_sealed_abc123", "ckpt-p1")
            .unwrap();
        assert_eq!(g.status, GoalStatus::Running);

        // 2. Claim P2, simulate mid-phase hard crash (`kill -9`)!
        let p2 = ledger
            .claim_next_runnable_phase(&goal.id, 2222)
            .unwrap()
            .unwrap();
        assert_eq!(p2.phase_id, "P2");

        // Re-open fresh ledger handle (simulating new OS process after `kill -9`)
        let ledger2 = GoalLedger::open(tmp.path()).unwrap();
        let rec = ledger2.recover_after_crash(&goal.id, 3333).unwrap();
        assert_eq!(rec.recovered_phases, vec!["P2".to_string()]);
        assert_eq!(rec.preserved_accepted_phases, 1);
        assert!(rec.journal_verified);
        assert_eq!(
            rec.preserved_guard_hashes,
            vec!["P1:blake3_p1_sealed_abc123".to_string()]
        );

        // 3. Simulate HTTP 429 provider outage with Retry-After header
        let park = compute_outage_park(
            1,
            Some(429),
            Some("30"),
            Gear::G2FastCloud,
            LlmEgressPolicy::LocalOnly,
        );
        assert_eq!(park.wait_secs, 30);
        assert_eq!(park.fallback_gear, Some(Gear::G1Local)); // Law 6: stays local!
        let parked = ledger2.park_for_outage(&goal.id, Some("P2"), park).unwrap();
        assert_eq!(parked.status, GoalStatus::ParkedOutage);
        assert_eq!(parked.spend.outage_parks, 1);

        // Resume after outage and finish P2
        ledger2.recover_after_crash(&goal.id, 4444).unwrap();
        let p2_again = ledger2
            .claim_next_runnable_phase(&goal.id, 4444)
            .unwrap()
            .unwrap();
        assert_eq!(p2_again.phase_id, "P2");
        assert_eq!(p2_again.attempts, 2);
        ledger2
            .accept_phase(&goal.id, "P2", "blake3_p2_sealed_def456", "ckpt-p2")
            .unwrap();

        // 4. Hard budget circuit breaker: exceeding token cap pauses goal cleanly!
        let v1 = ledger2
            .record_spend(&goal.id, 40_000, 10_000, 0.50, 120)
            .unwrap();
        assert_eq!(v1, BudgetVerdict::WithinBudget);
        let v2 = ledger2
            .record_spend(&goal.id, 45_000, 10_000, 0.50, 120)
            .unwrap();
        assert!(matches!(v2, BudgetVerdict::Exceeded { ref kind, .. } if kind == "tokens"));
        // Cannot claim P3 while PausedBudget!
        assert!(
            ledger2
                .claim_next_runnable_phase(&goal.id, 4444)
                .unwrap()
                .is_none()
        );

        // 5. Morning Progress Replay + torn-free VACUUM INTO backup + BLAKE3 journal chain
        let replay = ledger2.morning_replay(&goal.id).unwrap();
        assert_eq!(replay.completed_phases, 2);
        assert_eq!(replay.total_phases, 3);
        assert!(replay.journal_verified);
        assert!(replay.authoritative_resume_context.contains("blake3_p1_se"));
        assert!(replay.authoritative_resume_context.contains("blake3_p2_se"));

        let backup = tmp.path().join("goals_backup.db");
        ledger2.backup_vacuum_into(&backup).unwrap();
        let b_ledger = GoalLedger::open_path(backup).unwrap();
        let b_goal = b_ledger.get_goal(&goal.id).unwrap().unwrap();
        assert_eq!(b_goal.phases.len(), 3);
        assert_eq!(b_goal.phases[0].status, PhaseStatus::Accepted);
        assert_eq!(b_goal.phases[1].status, PhaseStatus::Accepted);
    }

    #[test]
    fn retry_after_parses_seconds_and_http_date() {
        let now = Utc::now();
        assert_eq!(parse_retry_after_secs("120", now), Some(120));
        let future = (now + chrono::Duration::seconds(90)).to_rfc2822();
        let parsed = parse_retry_after_secs(&future, now).unwrap();
        assert!((85..=95).contains(&parsed), "got {parsed}");
    }

    #[test]
    fn single_writer_actor_handles_8_concurrent_threads_with_zero_sqlite_busy() {
        let tmp = tempfile::tempdir().unwrap();
        let ledger = GoalLedger::open(tmp.path()).unwrap();
        let g = ledger
            .create_goal(
                "Concurrency Stress",
                "8 writers zero busy",
                vec![GoalPhaseSpec {
                    phase_id: "P1".into(),
                    title: "Work".into(),
                    objective: "Run".into(),
                    depends_on: vec![],
                }],
                GoalBudget::default(),
            )
            .unwrap();

        std::thread::scope(|s| {
            for _ in 0..8 {
                let l = ledger.clone();
                let gid = g.id.clone();
                s.spawn(move || {
                    for _ in 0..20 {
                        let v = l.record_spend(&gid, 10, 5, 0.001, 1).unwrap();
                        assert_eq!(v, BudgetVerdict::WithinBudget);
                    }
                });
            }
        });

        let final_g = ledger.get_goal(&g.id).unwrap().unwrap();
        assert_eq!(final_g.spend.api_calls, 160);
        assert_eq!(final_g.spend.prompt_tokens, 1600);
        assert_eq!(final_g.spend.completion_tokens, 800);
    }
}
