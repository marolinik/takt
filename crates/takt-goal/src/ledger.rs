//! Transactional SQLite WAL `GoalLedger` + BLAKE3 `RunJournal` (Single-Writer Actor).
//!
//! Stores authoritative `/goal` state in `.takt/goals.db` with:
//! - `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`, `PRAGMA user_version=1`,
//!   `PRAGMA busy_timeout=5000`, `PRAGMA wal_autocheckpoint=1000`.
//! - Dedicated single-writer actor thread eliminating `SQLITE_BUSY` under parallel Studio/CLI access.
//! - Tamper-evident BLAKE3 hash-chained `goal_journal` verifying every state transition.
//! - Torn-free `VACUUM INTO` backups and deterministic `kill -9` crash recovery preserving 100%
//!   of accepted phases and BLAKE3 guard hashes.

use crate::types::{
    BudgetVerdict, CrashRecoveryReport, GoalBudget, GoalPhaseRecord, GoalPhaseSpec, GoalRecord,
    GoalSpend, GoalStatus, JournalEvent, MorningReplayReport, OutageDecision, PhaseStatus,
};
use anyhow::{Context, Result, anyhow};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Sender};

pub const GOAL_LEDGER_SCHEMA_VERSION: u32 = 1;

enum LedgerOp {
    CreateGoal {
        title: String,
        objective: String,
        phases: Vec<GoalPhaseSpec>,
        budget: GoalBudget,
        reply: Sender<Result<GoalRecord>>,
    },
    ListGoals {
        reply: Sender<Result<Vec<GoalRecord>>>,
    },
    GetGoal {
        goal_id: String,
        reply: Sender<Result<Option<GoalRecord>>>,
    },
    ClaimNextPhase {
        goal_id: String,
        owner_pid: u32,
        reply: Sender<Result<Option<GoalPhaseRecord>>>,
    },
    RecordSpend {
        goal_id: String,
        prompt_tokens: u64,
        completion_tokens: u64,
        cost_usd: f64,
        elapsed_delta_secs: u64,
        reply: Sender<Result<BudgetVerdict>>,
    },
    RecordPhaseFailure {
        goal_id: String,
        phase_id: String,
        error: String,
        failure_sig: String,
        reply: Sender<Result<GoalPhaseRecord>>,
    },
    AcceptPhase {
        goal_id: String,
        phase_id: String,
        guard_hash: String,
        checkpoint_id: String,
        reply: Sender<Result<GoalRecord>>,
    },
    ParkOutage {
        goal_id: String,
        phase_id: Option<String>,
        decision: OutageDecision,
        reply: Sender<Result<GoalRecord>>,
    },
    PauseHuman {
        goal_id: String,
        phase_id: Option<String>,
        reason: String,
        reply: Sender<Result<GoalRecord>>,
    },
    CancelGoal {
        goal_id: String,
        reason: String,
        reply: Sender<Result<GoalRecord>>,
    },
    RecoverCrash {
        goal_id: String,
        new_owner_pid: u32,
        reply: Sender<Result<CrashRecoveryReport>>,
    },
    VerifyJournal {
        goal_id: String,
        reply: Sender<Result<(bool, usize)>>,
    },
    MorningReplay {
        goal_id: String,
        reply: Sender<Result<MorningReplayReport>>,
    },
    BackupVacuumInto {
        dest: PathBuf,
        reply: Sender<Result<()>>,
    },
}

/// Cloneable thread-safe handle to the single-writer `.takt/goals.db` transactional actor.
#[derive(Clone)]
pub struct GoalLedger {
    tx: Sender<LedgerOp>,
    db_path: PathBuf,
}

impl GoalLedger {
    pub fn open(project_dir: &Path) -> Result<Self> {
        let dir = project_dir.join(".takt");
        std::fs::create_dir_all(&dir)?;
        let db_path = dir.join("goals.db");
        Self::open_path(db_path)
    }

    pub fn open_path(db_path: PathBuf) -> Result<Self> {
        if let Some(p) = db_path.parent() {
            std::fs::create_dir_all(p)?;
        }
        // Validate schema creation eagerly on calling thread before spawning actor
        {
            let _ = init_connection(&db_path)?;
        }

        let (tx, rx) = mpsc::channel::<LedgerOp>();
        let actor_path = db_path.clone();
        std::thread::Builder::new()
            .name("takt-goal-ledger".into())
            .spawn(move || {
                let Ok(mut conn) = init_connection(&actor_path) else {
                    return;
                };
                while let Ok(op) = rx.recv() {
                    match op {
                        LedgerOp::CreateGoal {
                            title,
                            objective,
                            phases,
                            budget,
                            reply,
                        } => {
                            let _ = reply.send(db_create_goal(
                                &mut conn, &title, &objective, &phases, &budget,
                            ));
                        }
                        LedgerOp::ListGoals { reply } => {
                            let _ = reply.send(db_list_goals(&conn));
                        }
                        LedgerOp::GetGoal { goal_id, reply } => {
                            let _ = reply.send(db_get_goal(&conn, &goal_id));
                        }
                        LedgerOp::ClaimNextPhase {
                            goal_id,
                            owner_pid,
                            reply,
                        } => {
                            let _ = reply.send(db_claim_next_phase(&mut conn, &goal_id, owner_pid));
                        }
                        LedgerOp::RecordSpend {
                            goal_id,
                            prompt_tokens,
                            completion_tokens,
                            cost_usd,
                            elapsed_delta_secs,
                            reply,
                        } => {
                            let _ = reply.send(db_record_spend(
                                &mut conn,
                                &goal_id,
                                prompt_tokens,
                                completion_tokens,
                                cost_usd,
                                elapsed_delta_secs,
                            ));
                        }
                        LedgerOp::RecordPhaseFailure {
                            goal_id,
                            phase_id,
                            error,
                            failure_sig,
                            reply,
                        } => {
                            let _ = reply.send(db_record_phase_failure(
                                &mut conn,
                                &goal_id,
                                &phase_id,
                                &error,
                                &failure_sig,
                            ));
                        }
                        LedgerOp::AcceptPhase {
                            goal_id,
                            phase_id,
                            guard_hash,
                            checkpoint_id,
                            reply,
                        } => {
                            let _ = reply.send(db_accept_phase(
                                &mut conn,
                                &goal_id,
                                &phase_id,
                                &guard_hash,
                                &checkpoint_id,
                            ));
                        }
                        LedgerOp::ParkOutage {
                            goal_id,
                            phase_id,
                            decision,
                            reply,
                        } => {
                            let _ = reply.send(db_park_outage(
                                &mut conn,
                                &goal_id,
                                phase_id.as_deref(),
                                &decision,
                            ));
                        }
                        LedgerOp::PauseHuman {
                            goal_id,
                            phase_id,
                            reason,
                            reply,
                        } => {
                            let _ = reply.send(db_pause_human(
                                &mut conn,
                                &goal_id,
                                phase_id.as_deref(),
                                &reason,
                            ));
                        }
                        LedgerOp::CancelGoal {
                            goal_id,
                            reason,
                            reply,
                        } => {
                            let _ = reply.send(db_cancel_goal(&mut conn, &goal_id, &reason));
                        }
                        LedgerOp::RecoverCrash {
                            goal_id,
                            new_owner_pid,
                            reply,
                        } => {
                            let _ =
                                reply.send(db_recover_crash(&mut conn, &goal_id, new_owner_pid));
                        }
                        LedgerOp::VerifyJournal { goal_id, reply } => {
                            let _ = reply.send(db_verify_journal(&conn, &goal_id));
                        }
                        LedgerOp::MorningReplay { goal_id, reply } => {
                            let _ = reply.send(db_morning_replay(&conn, &goal_id));
                        }
                        LedgerOp::BackupVacuumInto { dest, reply } => {
                            let _ = reply.send(db_backup_vacuum_into(&conn, &dest));
                        }
                    }
                }
            })
            .context("failed to spawn takt-goal-ledger actor thread")?;

        Ok(Self { tx, db_path })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn create_goal(
        &self,
        title: impl Into<String>,
        objective: impl Into<String>,
        phases: Vec<GoalPhaseSpec>,
        budget: GoalBudget,
    ) -> Result<GoalRecord> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(LedgerOp::CreateGoal {
                title: title.into(),
                objective: objective.into(),
                phases,
                budget,
                reply: rtx,
            })
            .map_err(|_| anyhow!("goal ledger actor closed"))?;
        rrx.recv()?
    }

    pub fn list_goals(&self) -> Result<Vec<GoalRecord>> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(LedgerOp::ListGoals { reply: rtx })
            .map_err(|_| anyhow!("goal ledger actor closed"))?;
        rrx.recv()?
    }

    pub fn get_goal(&self, goal_id: &str) -> Result<Option<GoalRecord>> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(LedgerOp::GetGoal {
                goal_id: goal_id.to_string(),
                reply: rtx,
            })
            .map_err(|_| anyhow!("goal ledger actor closed"))?;
        rrx.recv()?
    }

    pub fn claim_next_runnable_phase(
        &self,
        goal_id: &str,
        owner_pid: u32,
    ) -> Result<Option<GoalPhaseRecord>> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(LedgerOp::ClaimNextPhase {
                goal_id: goal_id.to_string(),
                owner_pid,
                reply: rtx,
            })
            .map_err(|_| anyhow!("goal ledger actor closed"))?;
        rrx.recv()?
    }

    pub fn record_spend(
        &self,
        goal_id: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
        cost_usd: f64,
        elapsed_delta_secs: u64,
    ) -> Result<BudgetVerdict> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(LedgerOp::RecordSpend {
                goal_id: goal_id.to_string(),
                prompt_tokens,
                completion_tokens,
                cost_usd,
                elapsed_delta_secs,
                reply: rtx,
            })
            .map_err(|_| anyhow!("goal ledger actor closed"))?;
        rrx.recv()?
    }

    pub fn record_phase_attempt_failure(
        &self,
        goal_id: &str,
        phase_id: &str,
        error: impl Into<String>,
        failure_sig: impl Into<String>,
    ) -> Result<GoalPhaseRecord> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(LedgerOp::RecordPhaseFailure {
                goal_id: goal_id.to_string(),
                phase_id: phase_id.to_string(),
                error: error.into(),
                failure_sig: failure_sig.into(),
                reply: rtx,
            })
            .map_err(|_| anyhow!("goal ledger actor closed"))?;
        rrx.recv()?
    }

    pub fn accept_phase(
        &self,
        goal_id: &str,
        phase_id: &str,
        guard_hash: impl Into<String>,
        checkpoint_id: impl Into<String>,
    ) -> Result<GoalRecord> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(LedgerOp::AcceptPhase {
                goal_id: goal_id.to_string(),
                phase_id: phase_id.to_string(),
                guard_hash: guard_hash.into(),
                checkpoint_id: checkpoint_id.into(),
                reply: rtx,
            })
            .map_err(|_| anyhow!("goal ledger actor closed"))?;
        rrx.recv()?
    }

    pub fn park_for_outage(
        &self,
        goal_id: &str,
        phase_id: Option<&str>,
        decision: OutageDecision,
    ) -> Result<GoalRecord> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(LedgerOp::ParkOutage {
                goal_id: goal_id.to_string(),
                phase_id: phase_id.map(String::from),
                decision,
                reply: rtx,
            })
            .map_err(|_| anyhow!("goal ledger actor closed"))?;
        rrx.recv()?
    }

    pub fn pause_for_human(
        &self,
        goal_id: &str,
        phase_id: Option<&str>,
        reason: impl Into<String>,
    ) -> Result<GoalRecord> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(LedgerOp::PauseHuman {
                goal_id: goal_id.to_string(),
                phase_id: phase_id.map(String::from),
                reason: reason.into(),
                reply: rtx,
            })
            .map_err(|_| anyhow!("goal ledger actor closed"))?;
        rrx.recv()?
    }

    pub fn cancel_goal(&self, goal_id: &str, reason: impl Into<String>) -> Result<GoalRecord> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(LedgerOp::CancelGoal {
                goal_id: goal_id.to_string(),
                reason: reason.into(),
                reply: rtx,
            })
            .map_err(|_| anyhow!("goal ledger actor closed"))?;
        rrx.recv()?
    }

    /// Deterministic crash-recovery for `takt resume --goal-id <id>`:
    /// resets interrupted `running`/`parked` phases back to `pending` while preserving 100% of
    /// `accepted` phases and BLAKE3 guard hashes, and verifies the journal chain.
    pub fn recover_after_crash(
        &self,
        goal_id: &str,
        new_owner_pid: u32,
    ) -> Result<CrashRecoveryReport> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(LedgerOp::RecoverCrash {
                goal_id: goal_id.to_string(),
                new_owner_pid,
                reply: rtx,
            })
            .map_err(|_| anyhow!("goal ledger actor closed"))?;
        rrx.recv()?
    }

    pub fn verify_journal_chain(&self, goal_id: &str) -> Result<(bool, usize)> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(LedgerOp::VerifyJournal {
                goal_id: goal_id.to_string(),
                reply: rtx,
            })
            .map_err(|_| anyhow!("goal ledger actor closed"))?;
        rrx.recv()?
    }

    pub fn morning_replay(&self, goal_id: &str) -> Result<MorningReplayReport> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(LedgerOp::MorningReplay {
                goal_id: goal_id.to_string(),
                reply: rtx,
            })
            .map_err(|_| anyhow!("goal ledger actor closed"))?;
        rrx.recv()?
    }

    pub fn backup_vacuum_into(&self, dest: &Path) -> Result<()> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(LedgerOp::BackupVacuumInto {
                dest: dest.to_path_buf(),
                reply: rtx,
            })
            .map_err(|_| anyhow!("goal ledger actor closed"))?;
        rrx.recv()?
    }
}

fn now_utc() -> String {
    Utc::now().to_rfc3339()
}

fn make_goal_id(title: &str) -> String {
    let ts = Utc::now().format("%Y%m%d-%H%M%S");
    let salt = format!(
        "{}-{:?}-{}",
        title,
        std::time::Instant::now(),
        std::process::id()
    );
    let h = blake3::hash(salt.as_bytes()).to_hex();
    format!("goal-{ts}-{}", &h[..8])
}

fn init_connection(db_path: &Path) -> Result<Connection> {
    let conn = Connection::open(db_path)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=FULL;
         PRAGMA busy_timeout=5000;
         PRAGMA wal_autocheckpoint=1000;
         PRAGMA foreign_keys=ON;",
    )?;
    let ver: u32 = conn.query_row("PRAGMA user_version;", [], |r| r.get(0))?;
    if ver == 0 {
        conn.execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS goals (
                id               TEXT PRIMARY KEY,
                title            TEXT NOT NULL,
                objective        TEXT NOT NULL,
                status           TEXT NOT NULL,
                budget_json      TEXT NOT NULL,
                spend_json       TEXT NOT NULL,
                active_phase_id  TEXT,
                owner_pid        INTEGER,
                parked_until_utc TEXT,
                park_reason      TEXT,
                created_at       TEXT NOT NULL,
                updated_at       TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS goal_phases (
                goal_id       TEXT NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
                phase_id      TEXT NOT NULL,
                ordinal       INTEGER NOT NULL,
                title         TEXT NOT NULL,
                objective     TEXT NOT NULL,
                depends_on    TEXT NOT NULL,
                status        TEXT NOT NULL,
                attempts      INTEGER NOT NULL DEFAULT 0,
                guard_hash    TEXT,
                checkpoint_id TEXT,
                last_error    TEXT,
                accepted_at   TEXT,
                updated_at    TEXT NOT NULL,
                PRIMARY KEY (goal_id, phase_id)
            );
            CREATE TABLE IF NOT EXISTS goal_journal (
                seq         INTEGER PRIMARY KEY AUTOINCREMENT,
                goal_id     TEXT NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
                phase_id    TEXT,
                event_kind  TEXT NOT NULL,
                detail_json TEXT NOT NULL,
                prev_hash   TEXT NOT NULL,
                entry_hash  TEXT NOT NULL,
                created_at  TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_goal_journal_goal ON goal_journal(goal_id, seq);
            PRAGMA user_version = {GOAL_LEDGER_SCHEMA_VERSION};"
        ))?;
    } else if ver != GOAL_LEDGER_SCHEMA_VERSION {
        return Err(anyhow!(
            "unsupported goals.db schema version {ver} (expected {GOAL_LEDGER_SCHEMA_VERSION})"
        ));
    }
    Ok(conn)
}

fn compute_journal_hash(
    prev_hash: &str,
    goal_id: &str,
    phase_id: Option<&str>,
    event_kind: &str,
    detail_json: &str,
    created_at: &str,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"takt-goal-journal-v1\n");
    h.update(prev_hash.as_bytes());
    h.update(b"\n");
    h.update(goal_id.as_bytes());
    h.update(b"\n");
    h.update(phase_id.unwrap_or("").as_bytes());
    h.update(b"\n");
    h.update(event_kind.as_bytes());
    h.update(b"\n");
    h.update(detail_json.as_bytes());
    h.update(b"\n");
    h.update(created_at.as_bytes());
    h.finalize().to_hex().to_string()
}

fn append_journal_tx(
    tx: &rusqlite::Transaction<'_>,
    goal_id: &str,
    phase_id: Option<&str>,
    event_kind: &str,
    detail: &serde_json::Value,
) -> Result<()> {
    let prev_hash: String = tx
        .query_row(
            "SELECT entry_hash FROM goal_journal WHERE goal_id = ?1 ORDER BY seq DESC LIMIT 1",
            params![goal_id],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or_else(|| "GENESIS".to_string());
    let detail_json = serde_json::to_string(detail)?;
    let created_at = now_utc();
    let entry_hash = compute_journal_hash(
        &prev_hash,
        goal_id,
        phase_id,
        event_kind,
        &detail_json,
        &created_at,
    );
    tx.execute(
        "INSERT INTO goal_journal (goal_id, phase_id, event_kind, detail_json, prev_hash, entry_hash, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![goal_id, phase_id, event_kind, detail_json, prev_hash, entry_hash, created_at],
    )?;
    Ok(())
}

fn db_create_goal(
    conn: &mut Connection,
    title: &str,
    objective: &str,
    phases: &[GoalPhaseSpec],
    budget: &GoalBudget,
) -> Result<GoalRecord> {
    if phases.is_empty() {
        return Err(anyhow!("a /goal must contain at least one phase"));
    }
    let id = make_goal_id(title);
    let now = now_utc();
    let spend = GoalSpend::default();
    let budget_json = serde_json::to_string(budget)?;
    let spend_json = serde_json::to_string(&spend)?;

    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO goals (id, title, objective, status, budget_json, spend_json, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            id,
            title,
            objective,
            GoalStatus::Queued.as_str(),
            budget_json,
            spend_json,
            now,
            now
        ],
    )?;
    for (idx, p) in phases.iter().enumerate() {
        let deps_json = serde_json::to_string(&p.depends_on)?;
        tx.execute(
            "INSERT INTO goal_phases (goal_id, phase_id, ordinal, title, objective, depends_on, status, attempts, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)",
            params![
                id,
                p.phase_id,
                idx as i64,
                p.title,
                p.objective,
                deps_json,
                PhaseStatus::Pending.as_str(),
                now
            ],
        )?;
    }
    append_journal_tx(
        &tx,
        &id,
        None,
        "goal_created",
        &serde_json::json!({
            "title": title,
            "phases": phases.len(),
            "max_tokens": budget.max_tokens,
            "max_cost_usd": budget.max_cost_usd,
            "max_wall_clock_secs": budget.max_wall_clock_secs
        }),
    )?;
    tx.commit()?;
    db_get_goal(conn, &id)?.ok_or_else(|| anyhow!("newly created goal disappeared"))
}

fn load_phases(conn: &Connection, goal_id: &str) -> Result<Vec<GoalPhaseRecord>> {
    let mut stmt = conn.prepare(
        "SELECT goal_id, phase_id, ordinal, title, objective, depends_on, status, attempts,
                guard_hash, checkpoint_id, last_error, accepted_at, updated_at
         FROM goal_phases WHERE goal_id = ?1 ORDER BY ordinal ASC",
    )?;
    let rows = stmt.query_map(params![goal_id], |r| {
        let deps_raw: String = r.get(5)?;
        let status_raw: String = r.get(6)?;
        Ok(GoalPhaseRecord {
            goal_id: r.get(0)?,
            phase_id: r.get(1)?,
            ordinal: r.get::<_, i64>(2)? as usize,
            title: r.get(3)?,
            objective: r.get(4)?,
            depends_on: serde_json::from_str(&deps_raw).unwrap_or_default(),
            status: PhaseStatus::parse(&status_raw),
            attempts: r.get::<_, i64>(7)? as u32,
            guard_hash: r.get(8)?,
            checkpoint_id: r.get(9)?,
            last_error: r.get(10)?,
            accepted_at: r.get(11)?,
            updated_at: r.get(12)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn db_get_goal(conn: &Connection, goal_id: &str) -> Result<Option<GoalRecord>> {
    let row = conn
        .query_row(
            "SELECT id, title, objective, status, budget_json, spend_json, active_phase_id,
                    owner_pid, parked_until_utc, park_reason, created_at, updated_at
             FROM goals WHERE id = ?1",
            params![goal_id],
            |r| {
                let status_raw: String = r.get(3)?;
                let budget_raw: String = r.get(4)?;
                let spend_raw: String = r.get(5)?;
                Ok(GoalRecord {
                    id: r.get(0)?,
                    title: r.get(1)?,
                    objective: r.get(2)?,
                    status: GoalStatus::parse(&status_raw),
                    budget: serde_json::from_str(&budget_raw).unwrap_or_default(),
                    spend: serde_json::from_str(&spend_raw).unwrap_or_default(),
                    active_phase_id: r.get(6)?,
                    owner_pid: r.get::<_, Option<i64>>(7)?.map(|v| v as u32),
                    parked_until_utc: r.get(8)?,
                    park_reason: r.get(9)?,
                    phases: Vec::new(),
                    created_at: r.get(10)?,
                    updated_at: r.get(11)?,
                })
            },
        )
        .optional()?;
    match row {
        Some(mut g) => {
            g.phases = load_phases(conn, &g.id)?;
            Ok(Some(g))
        }
        None => Ok(None),
    }
}

fn db_list_goals(conn: &Connection) -> Result<Vec<GoalRecord>> {
    let mut stmt = conn.prepare("SELECT id FROM goals ORDER BY created_at DESC")?;
    let ids: Vec<String> = stmt
        .query_map([], |r| r.get(0))?
        .filter_map(Result::ok)
        .collect();
    let mut out = Vec::new();
    for id in ids {
        if let Some(g) = db_get_goal(conn, &id)? {
            out.push(g);
        }
    }
    Ok(out)
}

fn db_claim_next_phase(
    conn: &mut Connection,
    goal_id: &str,
    owner_pid: u32,
) -> Result<Option<GoalPhaseRecord>> {
    let Some(goal) = db_get_goal(conn, goal_id)? else {
        return Err(anyhow!("goal `{goal_id}` not found"));
    };
    if matches!(
        goal.status,
        GoalStatus::Completed | GoalStatus::Cancelled | GoalStatus::PausedBudget
    ) {
        return Ok(None);
    }
    // Hard budget check BEFORE claiming next phase
    if let BudgetVerdict::Exceeded { kind, reason } = goal.spend.check_budget(&goal.budget) {
        let now = now_utc();
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE goals SET status = ?1, park_reason = ?2, updated_at = ?3 WHERE id = ?4",
            params![GoalStatus::PausedBudget.as_str(), reason, now, goal_id],
        )?;
        append_journal_tx(
            &tx,
            goal_id,
            None,
            "budget_circuit_breaker",
            &serde_json::json!({ "kind": kind, "reason": reason }),
        )?;
        tx.commit()?;
        return Ok(None);
    }

    let accepted: HashSet<&str> = goal
        .phases
        .iter()
        .filter(|p| p.status == PhaseStatus::Accepted)
        .map(|p| p.phase_id.as_str())
        .collect();

    let next = goal.phases.iter().find(|p| {
        p.status == PhaseStatus::Pending
            && p.depends_on.iter().all(|d| accepted.contains(d.as_str()))
    });
    let Some(chosen) = next else {
        return Ok(None);
    };

    let now = now_utc();
    let tx = conn.transaction()?;
    tx.execute(
        "UPDATE goal_phases SET status = ?1, attempts = attempts + 1, updated_at = ?2
         WHERE goal_id = ?3 AND phase_id = ?4",
        params![PhaseStatus::Running.as_str(), now, goal_id, chosen.phase_id],
    )?;
    tx.execute(
        "UPDATE goals SET status = ?1, active_phase_id = ?2, owner_pid = ?3,
                          parked_until_utc = NULL, park_reason = NULL, updated_at = ?4
         WHERE id = ?5",
        params![
            GoalStatus::Running.as_str(),
            chosen.phase_id,
            owner_pid as i64,
            now,
            goal_id
        ],
    )?;
    append_journal_tx(
        &tx,
        goal_id,
        Some(&chosen.phase_id),
        "phase_started",
        &serde_json::json!({
            "attempt": chosen.attempts + 1,
            "owner_pid": owner_pid
        }),
    )?;
    tx.commit()?;

    let updated = db_get_goal(conn, goal_id)?
        .and_then(|g| g.phases.into_iter().find(|p| p.phase_id == chosen.phase_id));
    Ok(updated)
}

fn db_record_spend(
    conn: &mut Connection,
    goal_id: &str,
    prompt_tokens: u64,
    completion_tokens: u64,
    cost_usd: f64,
    elapsed_delta_secs: u64,
) -> Result<BudgetVerdict> {
    let Some(mut goal) = db_get_goal(conn, goal_id)? else {
        return Err(anyhow!("goal `{goal_id}` not found"));
    };
    goal.spend.prompt_tokens = goal.spend.prompt_tokens.saturating_add(prompt_tokens);
    goal.spend.completion_tokens = goal
        .spend
        .completion_tokens
        .saturating_add(completion_tokens);
    goal.spend.cost_usd += cost_usd.max(0.0);
    goal.spend.elapsed_secs = goal.spend.elapsed_secs.saturating_add(elapsed_delta_secs);
    goal.spend.api_calls = goal.spend.api_calls.saturating_add(1);

    let verdict = goal.spend.check_budget(&goal.budget);
    let now = now_utc();
    let spend_json = serde_json::to_string(&goal.spend)?;
    let tx = conn.transaction()?;
    match &verdict {
        BudgetVerdict::WithinBudget => {
            tx.execute(
                "UPDATE goals SET spend_json = ?1, updated_at = ?2 WHERE id = ?3",
                params![spend_json, now, goal_id],
            )?;
        }
        BudgetVerdict::Exceeded { kind, reason } => {
            tx.execute(
                "UPDATE goals SET spend_json = ?1, status = ?2, park_reason = ?3, updated_at = ?4 WHERE id = ?5",
                params![spend_json, GoalStatus::PausedBudget.as_str(), reason, now, goal_id],
            )?;
            append_journal_tx(
                &tx,
                goal_id,
                goal.active_phase_id.as_deref(),
                "budget_circuit_breaker",
                &serde_json::json!({
                    "kind": kind,
                    "reason": reason,
                    "total_tokens": goal.spend.total_tokens(),
                    "cost_usd": goal.spend.cost_usd,
                    "elapsed_secs": goal.spend.elapsed_secs
                }),
            )?;
        }
    }
    tx.commit()?;
    Ok(verdict)
}

fn db_record_phase_failure(
    conn: &mut Connection,
    goal_id: &str,
    phase_id: &str,
    error: &str,
    failure_sig: &str,
) -> Result<GoalPhaseRecord> {
    let Some(goal) = db_get_goal(conn, goal_id)? else {
        return Err(anyhow!("goal `{goal_id}` not found"));
    };
    let Some(phase) = goal.phases.iter().find(|p| p.phase_id == phase_id) else {
        return Err(anyhow!("phase `{phase_id}` not found in goal `{goal_id}`"));
    };
    let next_status = if phase.attempts >= goal.budget.max_attempts_per_phase {
        PhaseStatus::Failed
    } else {
        PhaseStatus::Pending
    };
    let now = now_utc();
    let tx = conn.transaction()?;
    tx.execute(
        "UPDATE goal_phases SET status = ?1, last_error = ?2, updated_at = ?3
         WHERE goal_id = ?4 AND phase_id = ?5",
        params![next_status.as_str(), error, now, goal_id, phase_id],
    )?;
    if next_status == PhaseStatus::Failed {
        tx.execute(
            "UPDATE goals SET status = ?1, park_reason = ?2, updated_at = ?3 WHERE id = ?4",
            params![GoalStatus::Failed.as_str(), error, now, goal_id],
        )?;
    }
    append_journal_tx(
        &tx,
        goal_id,
        Some(phase_id),
        "phase_attempt_failed",
        &serde_json::json!({
            "attempt": phase.attempts,
            "next_status": next_status.as_str(),
            "failure_sig": failure_sig,
            "error": error
        }),
    )?;
    tx.commit()?;
    db_get_goal(conn, goal_id)?
        .and_then(|g| g.phases.into_iter().find(|p| p.phase_id == phase_id))
        .ok_or_else(|| anyhow!("phase disappeared"))
}

fn db_accept_phase(
    conn: &mut Connection,
    goal_id: &str,
    phase_id: &str,
    guard_hash: &str,
    checkpoint_id: &str,
) -> Result<GoalRecord> {
    let now = now_utc();
    let tx = conn.transaction()?;
    let n = tx.execute(
        "UPDATE goal_phases
         SET status = ?1, guard_hash = ?2, checkpoint_id = ?3, last_error = NULL,
             accepted_at = ?4, updated_at = ?4
         WHERE goal_id = ?5 AND phase_id = ?6",
        params![
            PhaseStatus::Accepted.as_str(),
            guard_hash,
            checkpoint_id,
            now,
            goal_id,
            phase_id
        ],
    )?;
    if n == 0 {
        return Err(anyhow!("phase `{phase_id}` not found in goal `{goal_id}`"));
    }

    let remaining: i64 = tx.query_row(
        "SELECT COUNT(*) FROM goal_phases WHERE goal_id = ?1 AND status != ?2",
        params![goal_id, PhaseStatus::Accepted.as_str()],
        |r| r.get(0),
    )?;
    let cur_status_raw: String = tx.query_row(
        "SELECT status FROM goals WHERE id = ?1",
        params![goal_id],
        |r| r.get(0),
    )?;
    let cur_status = GoalStatus::parse(&cur_status_raw);
    let new_goal_status = if remaining == 0 {
        GoalStatus::Completed
    } else if cur_status == GoalStatus::PausedBudget {
        GoalStatus::PausedBudget
    } else {
        GoalStatus::Running
    };
    tx.execute(
        "UPDATE goals SET status = ?1, active_phase_id = NULL, updated_at = ?2 WHERE id = ?3",
        params![new_goal_status.as_str(), now, goal_id],
    )?;
    append_journal_tx(
        &tx,
        goal_id,
        Some(phase_id),
        "phase_accepted",
        &serde_json::json!({
            "guard_hash": guard_hash,
            "checkpoint_id": checkpoint_id,
            "remaining_phases": remaining
        }),
    )?;
    tx.commit()?;
    db_get_goal(conn, goal_id)?.ok_or_else(|| anyhow!("goal disappeared"))
}

fn db_park_outage(
    conn: &mut Connection,
    goal_id: &str,
    phase_id: Option<&str>,
    decision: &OutageDecision,
) -> Result<GoalRecord> {
    let Some(mut goal) = db_get_goal(conn, goal_id)? else {
        return Err(anyhow!("goal `{goal_id}` not found"));
    };
    goal.spend.outage_parks = goal.spend.outage_parks.saturating_add(1);
    let spend_json = serde_json::to_string(&goal.spend)?;
    let now = now_utc();

    let tx = conn.transaction()?;
    if let Some(pid) = phase_id {
        tx.execute(
            "UPDATE goal_phases SET status = ?1, updated_at = ?2
             WHERE goal_id = ?3 AND phase_id = ?4 AND status != ?5",
            params![
                PhaseStatus::Parked.as_str(),
                now,
                goal_id,
                pid,
                PhaseStatus::Accepted.as_str()
            ],
        )?;
    }
    tx.execute(
        "UPDATE goals SET status = ?1, spend_json = ?2, parked_until_utc = ?3,
                          park_reason = ?4, updated_at = ?5
         WHERE id = ?6",
        params![
            GoalStatus::ParkedOutage.as_str(),
            spend_json,
            decision.parked_until_utc,
            decision.reason,
            now,
            goal_id
        ],
    )?;
    append_journal_tx(
        &tx,
        goal_id,
        phase_id,
        "parked_outage",
        &serde_json::json!({
            "wait_secs": decision.wait_secs,
            "parked_until_utc": decision.parked_until_utc,
            "fallback_gear": decision.fallback_gear.map(|g| g.short().to_string()),
            "reason": decision.reason
        }),
    )?;
    tx.commit()?;
    db_get_goal(conn, goal_id)?.ok_or_else(|| anyhow!("goal disappeared"))
}

fn db_pause_human(
    conn: &mut Connection,
    goal_id: &str,
    phase_id: Option<&str>,
    reason: &str,
) -> Result<GoalRecord> {
    let now = now_utc();
    let tx = conn.transaction()?;
    if let Some(pid) = phase_id {
        tx.execute(
            "UPDATE goal_phases SET status = ?1, updated_at = ?2
             WHERE goal_id = ?3 AND phase_id = ?4 AND status != ?5",
            params![
                PhaseStatus::Parked.as_str(),
                now,
                goal_id,
                pid,
                PhaseStatus::Accepted.as_str()
            ],
        )?;
    }
    tx.execute(
        "UPDATE goals SET status = ?1, park_reason = ?2, updated_at = ?3 WHERE id = ?4",
        params![GoalStatus::PausedHuman.as_str(), reason, now, goal_id],
    )?;
    append_journal_tx(
        &tx,
        goal_id,
        phase_id,
        "paused_for_human",
        &serde_json::json!({ "reason": reason }),
    )?;
    tx.commit()?;
    db_get_goal(conn, goal_id)?.ok_or_else(|| anyhow!("goal disappeared"))
}

fn db_cancel_goal(conn: &mut Connection, goal_id: &str, reason: &str) -> Result<GoalRecord> {
    let now = now_utc();
    let tx = conn.transaction()?;
    tx.execute(
        "UPDATE goals SET status = ?1, active_phase_id = NULL, park_reason = ?2, updated_at = ?3 WHERE id = ?4",
        params![GoalStatus::Cancelled.as_str(), reason, now, goal_id],
    )?;
    append_journal_tx(
        &tx,
        goal_id,
        None,
        "goal_cancelled",
        &serde_json::json!({ "reason": reason }),
    )?;
    tx.commit()?;
    db_get_goal(conn, goal_id)?.ok_or_else(|| anyhow!("goal disappeared"))
}

fn db_recover_crash(
    conn: &mut Connection,
    goal_id: &str,
    new_owner_pid: u32,
) -> Result<CrashRecoveryReport> {
    let Some(mut goal) = db_get_goal(conn, goal_id)? else {
        return Err(anyhow!("goal `{goal_id}` not found"));
    };
    let mut recovered_phases = Vec::new();
    let mut preserved_guard_hashes = Vec::new();
    for p in &goal.phases {
        if p.status == PhaseStatus::Accepted {
            if let Some(ref gh) = p.guard_hash {
                preserved_guard_hashes.push(format!("{}:{}", p.phase_id, gh));
            }
        } else if matches!(p.status, PhaseStatus::Running | PhaseStatus::Parked) {
            recovered_phases.push(p.phase_id.clone());
        }
    }

    // Terminal and budget-paused states MUST NEVER be silently resurrected into Queued!
    if matches!(
        goal.status,
        GoalStatus::Completed
            | GoalStatus::Cancelled
            | GoalStatus::Failed
            | GoalStatus::PausedBudget
    ) {
        let (journal_verified, journal_entries) = db_verify_journal(conn, goal_id)?;
        return Ok(CrashRecoveryReport {
            goal_id: goal_id.to_string(),
            recovered_phases: Vec::new(),
            preserved_accepted_phases: preserved_guard_hashes.len(),
            preserved_guard_hashes,
            journal_verified,
            journal_entries,
        });
    }

    goal.spend.crash_recoveries = goal.spend.crash_recoveries.saturating_add(1);
    let spend_json = serde_json::to_string(&goal.spend)?;
    let now = now_utc();

    let tx = conn.transaction()?;
    for pid in &recovered_phases {
        tx.execute(
            "UPDATE goal_phases SET status = ?1, updated_at = ?2
             WHERE goal_id = ?3 AND phase_id = ?4 AND status != ?5",
            params![
                PhaseStatus::Pending.as_str(),
                now,
                goal_id,
                pid,
                PhaseStatus::Accepted.as_str()
            ],
        )?;
    }
    let next_goal_status = GoalStatus::Queued;
    tx.execute(
        "UPDATE goals SET status = ?1, spend_json = ?2, active_phase_id = NULL,
                          owner_pid = ?3, parked_until_utc = NULL, park_reason = NULL, updated_at = ?4
         WHERE id = ?5",
        params![
            next_goal_status.as_str(),
            spend_json,
            new_owner_pid as i64,
            now,
            goal_id
        ],
    )?;
    append_journal_tx(
        &tx,
        goal_id,
        None,
        "crash_recovered",
        &serde_json::json!({
            "recovered_phases": recovered_phases,
            "preserved_accepted": preserved_guard_hashes.len(),
            "new_owner_pid": new_owner_pid
        }),
    )?;
    tx.commit()?;

    let (journal_verified, journal_entries) = db_verify_journal(conn, goal_id)?;
    Ok(CrashRecoveryReport {
        goal_id: goal_id.to_string(),
        recovered_phases,
        preserved_accepted_phases: preserved_guard_hashes.len(),
        preserved_guard_hashes,
        journal_verified,
        journal_entries,
    })
}

fn db_verify_journal(conn: &Connection, goal_id: &str) -> Result<(bool, usize)> {
    let mut stmt = conn.prepare(
        "SELECT seq, goal_id, phase_id, event_kind, detail_json, prev_hash, entry_hash, created_at
         FROM goal_journal WHERE goal_id = ?1 ORDER BY seq ASC",
    )?;
    let rows = stmt.query_map(params![goal_id], |r| {
        Ok(JournalEvent {
            seq: r.get(0)?,
            goal_id: r.get(1)?,
            phase_id: r.get(2)?,
            event_kind: r.get(3)?,
            detail_json: r.get(4)?,
            prev_hash: r.get(5)?,
            entry_hash: r.get(6)?,
            created_at: r.get(7)?,
        })
    })?;
    let mut expected_prev = "GENESIS".to_string();
    let mut count = 0usize;
    for row in rows {
        let ev = row?;
        count += 1;
        if ev.prev_hash != expected_prev {
            return Ok((false, count));
        }
        let recomputed = compute_journal_hash(
            &ev.prev_hash,
            &ev.goal_id,
            ev.phase_id.as_deref(),
            &ev.event_kind,
            &ev.detail_json,
            &ev.created_at,
        );
        if recomputed != ev.entry_hash {
            return Ok((false, count));
        }
        expected_prev = ev.entry_hash;
    }
    Ok((true, count))
}

/// Builds clean, non-degraded resume context strictly from authoritative `GoalLedger` rows
/// (Law 2: NEVER relies on degraded chat compaction!).
pub fn build_authoritative_resume_context(goal: &GoalRecord) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "=== AUTHORITATIVE GOAL LEDGER ({}) ===\nTitle: {}\nObjective: {}\nStatus: {}\nSpend: {} tokens / ${:.4} / {}s (outage parks: {}, crash recoveries: {})\n\nPhases:\n",
        goal.id,
        goal.title,
        goal.objective,
        goal.status.as_str(),
        goal.spend.total_tokens(),
        goal.spend.cost_usd,
        goal.spend.elapsed_secs,
        goal.spend.outage_parks,
        goal.spend.crash_recoveries
    ));
    for p in &goal.phases {
        let guard_info = p
            .guard_hash
            .as_deref()
            .map(|h| format!(" | guard={}", &h[..h.len().min(12)]))
            .unwrap_or_default();
        let ck_info = p
            .checkpoint_id
            .as_deref()
            .map(|c| format!(" | ckpt={c}"))
            .unwrap_or_default();
        let err_info = p
            .last_error
            .as_deref()
            .map(|e| format!(" | last_err={e}"))
            .unwrap_or_default();
        out.push_str(&format!(
            "- {} [{}] {} (attempts={}){}{}{}\n  Objective: {}\n",
            p.phase_id,
            p.status.as_str(),
            p.title,
            p.attempts,
            guard_info,
            ck_info,
            err_info,
            p.objective
        ));
    }
    out
}

fn db_morning_replay(conn: &Connection, goal_id: &str) -> Result<MorningReplayReport> {
    let Some(goal) = db_get_goal(conn, goal_id)? else {
        return Err(anyhow!("goal `{goal_id}` not found"));
    };
    let (journal_verified, journal_entries) = db_verify_journal(conn, goal_id)?;
    let mut stmt = conn.prepare(
        "SELECT seq, goal_id, phase_id, event_kind, detail_json, prev_hash, entry_hash, created_at
         FROM goal_journal WHERE goal_id = ?1 ORDER BY seq DESC LIMIT 20",
    )?;
    let mut recent_events: Vec<JournalEvent> = stmt
        .query_map(params![goal_id], |r| {
            Ok(JournalEvent {
                seq: r.get(0)?,
                goal_id: r.get(1)?,
                phase_id: r.get(2)?,
                event_kind: r.get(3)?,
                detail_json: r.get(4)?,
                prev_hash: r.get(5)?,
                entry_hash: r.get(6)?,
                created_at: r.get(7)?,
            })
        })?
        .filter_map(Result::ok)
        .collect();
    recent_events.reverse();

    let accepted_guards: Vec<(String, String)> = goal
        .phases
        .iter()
        .filter(|p| p.status == PhaseStatus::Accepted)
        .map(|p| {
            (
                p.phase_id.clone(),
                p.guard_hash.clone().unwrap_or_else(|| "sealed".into()),
            )
        })
        .collect();
    let completed_phases = accepted_guards.len();
    let total_phases = goal.phases.len();
    let next_action = match goal.status {
        GoalStatus::Completed => {
            "All phases accepted and BLAKE3 guards sealed. Ready to ship!".into()
        }
        GoalStatus::PausedBudget => format!(
            "Budget circuit breaker tripped ({}). Review spend or raise budget before running `takt resume --goal-id {}`.",
            goal.park_reason.as_deref().unwrap_or("cap reached"),
            goal.id
        ),
        GoalStatus::ParkedOutage => format!(
            "Parked for provider outage until {}. Run `takt resume --goal-id {}` to resume automatically.",
            goal.parked_until_utc
                .as_deref()
                .unwrap_or("backoff expires"),
            goal.id
        ),
        GoalStatus::PausedHuman => format!(
            "Paused for operator input ({}). Run `takt resume --goal-id {}` once resolved.",
            goal.park_reason.as_deref().unwrap_or("review requested"),
            goal.id
        ),
        GoalStatus::Cancelled => "Goal cancelled by operator.".into(),
        _ => format!(
            "Run `takt resume --goal-id {}` to continue ({completed_phases}/{total_phases} phases sealed).",
            goal.id
        ),
    };
    let authoritative_resume_context = build_authoritative_resume_context(&goal);

    Ok(MorningReplayReport {
        goal_id: goal.id,
        title: goal.title,
        objective: goal.objective,
        status: goal.status,
        completed_phases,
        total_phases,
        accepted_guards,
        spend: goal.spend,
        budget: goal.budget,
        journal_verified,
        journal_entries,
        recent_events,
        next_action,
        authoritative_resume_context,
    })
}

fn db_backup_vacuum_into(conn: &Connection, dest: &Path) -> Result<()> {
    if dest.exists() {
        let _ = std::fs::remove_file(dest);
    }
    if let Some(p) = dest.parent() {
        std::fs::create_dir_all(p)?;
    }
    let escaped = dest.to_string_lossy().replace('\'', "''");
    conn.execute_batch(&format!("VACUUM INTO '{escaped}';"))?;
    Ok(())
}
