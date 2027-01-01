use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, params};
use std::collections::VecDeque;
use std::path::Path;
use std::sync::Mutex;
use takt_core::PacerMode;

struct PacerState {
    ledger: VecDeque<(DateTime<Utc>, usize)>,
    db: Option<Connection>,
}

/// Persistent Sliding-Window Subscription Pacer:
/// Tracks Frontier (Gear 3) token spend over a rolling N-hour window (default 5h)
/// backed by `.takt/pacer.db` (SQLite WAL) so quota awareness survives across CLI runs
/// and daemon restarts. Interior synchronization allows concurrent requests on one
/// shared `GearboxRouter` without reopening the database file per request.
pub struct SubscriptionPacer {
    mode: PacerMode,
    window_budget_tokens: Option<usize>,
    window_hours: i64,
    state: Mutex<PacerState>,
}

impl SubscriptionPacer {
    pub fn new(
        mode: PacerMode,
        window_budget_tokens: Option<usize>,
        window_hours: Option<u64>,
    ) -> Self {
        Self {
            mode,
            window_budget_tokens,
            window_hours: window_hours.unwrap_or(5).max(1) as i64,
            state: Mutex::new(PacerState {
                ledger: VecDeque::new(),
                db: None,
            }),
        }
    }

    /// Opens a persistent SQLite-backed Subscription Pacer at `<repo>/.takt/pacer.db`.
    pub fn open(
        repo_root: &Path,
        mode: PacerMode,
        window_budget_tokens: Option<usize>,
        window_hours: Option<u64>,
    ) -> Result<Self> {
        let dir = repo_root.join(".takt");
        std::fs::create_dir_all(&dir)?;
        let conn = Connection::open(dir.join("pacer.db"))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS pacer_usage (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                tokens INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_pacer_ts ON pacer_usage(ts);",
        )?;

        let hours = window_hours.unwrap_or(5).max(1) as i64;
        let cutoff = (Utc::now() - Duration::hours(hours)).timestamp();
        let _ = conn.execute("DELETE FROM pacer_usage WHERE ts < ?1", params![cutoff]);

        let mut ledger = VecDeque::new();
        {
            let mut stmt = conn.prepare("SELECT ts, tokens FROM pacer_usage ORDER BY ts ASC")?;
            let rows = stmt.query_map([], |r| {
                let ts: i64 = r.get(0)?;
                let toks: i64 = r.get(1)?;
                Ok((ts, toks.max(0) as usize))
            })?;
            for row in rows.flatten() {
                if let Some(dt) = DateTime::<Utc>::from_timestamp(row.0, 0) {
                    ledger.push_back((dt, row.1));
                }
            }
        }

        Ok(Self {
            mode,
            window_budget_tokens,
            window_hours: hours,
            state: Mutex::new(PacerState {
                ledger,
                db: Some(conn),
            }),
        })
    }

    pub fn record_usage(&self, tokens: usize) {
        let mut st = self.state.lock().unwrap();
        self.prune_locked(&mut st);
        let now = Utc::now();
        st.ledger.push_back((now, tokens));
        if let Some(ref conn) = st.db {
            let _ = conn.execute(
                "INSERT INTO pacer_usage (ts, tokens) VALUES (?1, ?2)",
                params![now.timestamp(), tokens as i64],
            );
        }
    }

    pub fn used_in_window(&self) -> usize {
        let mut st = self.state.lock().unwrap();
        self.prune_locked(&mut st);
        st.ledger.iter().map(|(_, t)| *t).sum()
    }

    pub fn remaining_pct(&self) -> usize {
        let Some(budget) = self.window_budget_tokens else {
            return 100;
        };
        if budget == 0 {
            return 0;
        }
        let used = self.used_in_window();
        if used >= budget {
            0
        } else {
            ((budget - used) * 100) / budget
        }
    }

    pub fn allow_auto_escalation(&self) -> bool {
        let Some(budget) = self.window_budget_tokens else {
            return true;
        };
        if budget == 0 {
            return false;
        }
        let used_pct = (self.used_in_window() * 100) / budget;
        used_pct < self.mode.throttle_threshold_pct()
    }

    pub fn allow_manual_escalation(&self) -> bool {
        let Some(budget) = self.window_budget_tokens else {
            return true;
        };
        self.used_in_window() < budget
    }

    fn prune_locked(&self, st: &mut PacerState) {
        let cutoff = Utc::now() - Duration::hours(self.window_hours);
        while let Some((ts, _)) = st.ledger.front() {
            if *ts < cutoff {
                st.ledger.pop_front();
            } else {
                break;
            }
        }
        if let Some(ref conn) = st.db {
            let _ = conn.execute(
                "DELETE FROM pacer_usage WHERE ts < ?1",
                params![cutoff.timestamp()],
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacer_throttles_auto_escalation_while_keeping_manual_reserve() {
        let pacer = SubscriptionPacer::new(PacerMode::Balanced, Some(100_000), Some(5));
        assert!(pacer.allow_auto_escalation());
        pacer.record_usage(76_000);
        assert!(!pacer.allow_auto_escalation());
        assert!(pacer.allow_manual_escalation());
        assert_eq!(pacer.remaining_pct(), 24);
    }

    #[test]
    fn persistent_pacer_retains_usage_across_restarts() {
        let tmp = tempfile::tempdir().unwrap();
        {
            let p1 = SubscriptionPacer::open(tmp.path(), PacerMode::Eco, Some(100_000), Some(5))
                .unwrap();
            p1.record_usage(65_000);
            assert!(!p1.allow_auto_escalation());
        }
        let p2 =
            SubscriptionPacer::open(tmp.path(), PacerMode::Eco, Some(100_000), Some(5)).unwrap();
        assert_eq!(p2.used_in_window(), 65_000);
        assert_eq!(p2.remaining_pct(), 35);
        assert!(!p2.allow_auto_escalation());
    }

    #[test]
    fn shared_pacer_counts_concurrent_usage_accurately() {
        let tmp = tempfile::tempdir().unwrap();
        let p = std::sync::Arc::new(
            SubscriptionPacer::open(tmp.path(), PacerMode::Balanced, Some(100_000), Some(5))
                .unwrap(),
        );
        let mut handles = Vec::new();
        for _ in 0..8 {
            let pc = std::sync::Arc::clone(&p);
            handles.push(std::thread::spawn(move || {
                for _ in 0..10 {
                    pc.record_usage(100);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(p.used_in_window(), 8_000);
        drop(p);
        let reopened =
            SubscriptionPacer::open(tmp.path(), PacerMode::Balanced, Some(100_000), Some(5))
                .unwrap();
        assert_eq!(reopened.used_in_window(), 8_000);
    }
}
