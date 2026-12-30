//! Versioned SQLite WAL Studio State Envelope (`.takt/studio.db`).
//!
//! - Uses a dedicated single-writer actor thread (`mpsc::sync_channel`) with
//!   `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;
//!    PRAGMA wal_autocheckpoint=1000; PRAGMA user_version=1;` — zero `SQLITE_BUSY` contention.
//! - Stores persistent conversational agent turns (`chat_turns`), content-addressed
//!   blob-backed Undo checkpoints (`checkpoints`, ZERO NTFS hard links!), and
//!   `⚡ Roast & Heal` autopsy runs (`roast_runs`).
//! - Provides torn-free online snapshots via SQLite `VACUUM INTO`.

use anyhow::{Context, Result, bail};
use chrono::Utc;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use walkdir::WalkDir;

pub const STUDIO_DB_SCHEMA_VERSION: u32 = 1;
const MAX_CHECKPOINT_FILE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatChip {
    pub kind: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatTurnRecord {
    pub id: String,
    pub workspace_id: String,
    pub project_id: String,
    pub role: String,
    pub mode: String,
    pub content: String,
    #[serde(default)]
    pub chips: Vec<ChatChip>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointSummary {
    pub id: String,
    pub project_id: String,
    pub label: String,
    pub file_count: usize,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoastRunRecord {
    pub id: String,
    pub project_id: String,
    pub status: String,
    pub escapes_found: usize,
    pub attacks_ran: usize,
    pub report_json: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_hash: Option<String>,
    pub created_at: String,
}

enum DbReq {
    AppendTurn {
        turn: ChatTurnRecord,
        reply: mpsc::SyncSender<Result<()>>,
    },
    ListTurns {
        project_id: String,
        limit: usize,
        reply: mpsc::SyncSender<Result<Vec<ChatTurnRecord>>>,
    },
    ClearTurns {
        project_id: String,
        reply: mpsc::SyncSender<Result<()>>,
    },
    SaveCheckpoint {
        id: String,
        project_id: String,
        label: String,
        files_json: String,
        created_at: String,
        reply: mpsc::SyncSender<Result<()>>,
    },
    GetCheckpointFiles {
        id: String,
        reply: mpsc::SyncSender<Result<Option<BTreeMap<String, String>>>>,
    },
    ListCheckpoints {
        project_id: String,
        limit: usize,
        reply: mpsc::SyncSender<Result<Vec<CheckpointSummary>>>,
    },
    SaveRoastRun {
        rec: RoastRunRecord,
        reply: mpsc::SyncSender<Result<()>>,
    },
    ListRoastRuns {
        project_id: String,
        limit: usize,
        reply: mpsc::SyncSender<Result<Vec<RoastRunRecord>>>,
    },
    VacuumBackup {
        dest: PathBuf,
        reply: mpsc::SyncSender<Result<()>>,
    },
    SchemaVersion {
        reply: mpsc::SyncSender<Result<u32>>,
    },
}

/// Handle to a dedicated single-writer SQLite WAL actor for a project's `.takt/studio.db`.
#[derive(Clone)]
pub struct StudioDb {
    project_dir: PathBuf,
    tx: mpsc::SyncSender<DbReq>,
}

impl StudioDb {
    pub fn open(project_dir: &Path) -> Result<Self> {
        let takt_dir = project_dir.join(".takt");
        std::fs::create_dir_all(&takt_dir)?;
        let db_path = takt_dir.join("studio.db");
        let db_path_thread = db_path.clone();

        let (tx, rx) = mpsc::sync_channel::<DbReq>(256);
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<()>>(1);

        std::thread::Builder::new()
            .name("takt-studio-db-writer".into())
            .spawn(move || {
                let conn = match open_and_migrate(&db_path_thread) {
                    Ok(c) => {
                        let _ = init_tx.send(Ok(()));
                        c
                    }
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                        return;
                    }
                };
                run_writer_loop(conn, rx);
            })
            .context("failed spawning StudioDb single-writer thread")?;

        init_rx
            .recv()
            .map_err(|_| anyhow::anyhow!("StudioDb writer thread exited during init"))??;

        Ok(Self {
            project_dir: project_dir.to_path_buf(),
            tx,
        })
    }

    pub fn schema_version(&self) -> Result<u32> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(DbReq::SchemaVersion { reply })
            .map_err(|_| anyhow::anyhow!("StudioDb actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("StudioDb actor disconnected"))?
    }

    pub fn append_turn(&self, turn: ChatTurnRecord) -> Result<()> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(DbReq::AppendTurn { turn, reply })
            .map_err(|_| anyhow::anyhow!("StudioDb actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("StudioDb actor disconnected"))?
    }

    pub fn list_turns(&self, project_id: &str, limit: usize) -> Result<Vec<ChatTurnRecord>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(DbReq::ListTurns {
                project_id: project_id.to_string(),
                limit: limit.clamp(1, 500),
                reply,
            })
            .map_err(|_| anyhow::anyhow!("StudioDb actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("StudioDb actor disconnected"))?
    }

    pub fn clear_turns(&self, project_id: &str) -> Result<()> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(DbReq::ClearTurns {
                project_id: project_id.to_string(),
                reply,
            })
            .map_err(|_| anyhow::anyhow!("StudioDb actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("StudioDb actor disconnected"))?
    }

    /// Captures a content-addressed blob checkpoint under `.takt/blobs/<blake3>` (NEVER NTFS
    /// hard links!) and records the manifest inside `studio.db`.
    pub fn capture_checkpoint(
        &self,
        project_id: &str,
        label: &str,
    ) -> Result<CheckpointSummary> {
        let blobs_dir = self.project_dir.join(".takt").join("blobs");
        std::fs::create_dir_all(&blobs_dir)?;
        let mut manifest: BTreeMap<String, String> = BTreeMap::new();

        for entry in WalkDir::new(&self.project_dir)
            .min_depth(1)
            .sort_by_file_name()
        {
            let Ok(entry) = entry else { continue };
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok(rel) = entry.path().strip_prefix(&self.project_dir) else {
                continue;
            };
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            if is_checkpoint_excluded(&rel_s) {
                continue;
            }
            let Ok(bytes) = std::fs::read(entry.path()) else {
                continue;
            };
            if bytes.len() > MAX_CHECKPOINT_FILE_BYTES {
                continue;
            }
            let hash = blake3::hash(&bytes).to_hex().to_string();
            let blob_path = blobs_dir.join(&hash);
            if !blob_path.exists() {
                std::fs::write(&blob_path, &bytes)?;
            }
            manifest.insert(rel_s, hash);
        }

        let created_at = Utc::now().to_rfc3339();
        let id = format!(
            "chk-{}",
            &blake3::hash(format!("{project_id}|{label}|{created_at}|{}", manifest.len()).as_bytes())
                .to_hex()
                .to_string()[..12]
        );
        let files_json = serde_json::to_string(&manifest)?;
        let file_count = manifest.len();

        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(DbReq::SaveCheckpoint {
                id: id.clone(),
                project_id: project_id.to_string(),
                label: label.to_string(),
                files_json,
                created_at: created_at.clone(),
                reply,
            })
            .map_err(|_| anyhow::anyhow!("StudioDb actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("StudioDb actor disconnected"))??;

        Ok(CheckpointSummary {
            id,
            project_id: project_id.to_string(),
            label: label.to_string(),
            file_count,
            created_at,
        })
    }

    /// Restores the workspace source tree to a previously saved content-addressed checkpoint.
    pub fn restore_checkpoint(&self, checkpoint_id: &str) -> Result<usize> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(DbReq::GetCheckpointFiles {
                id: checkpoint_id.to_string(),
                reply,
            })
            .map_err(|_| anyhow::anyhow!("StudioDb actor closed"))?;
        let Some(manifest) = rx
            .recv()
            .map_err(|_| anyhow::anyhow!("StudioDb actor disconnected"))??
        else {
            bail!("checkpoint `{checkpoint_id}` not found");
        };

        let blobs_dir = self.project_dir.join(".takt").join("blobs");
        // Remove tracked files added after the checkpoint
        for entry in WalkDir::new(&self.project_dir).min_depth(1) {
            let Ok(entry) = entry else { continue };
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok(rel) = entry.path().strip_prefix(&self.project_dir) else {
                continue;
            };
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            if is_checkpoint_excluded(&rel_s) {
                continue;
            }
            if !manifest.contains_key(&rel_s) {
                let _ = std::fs::remove_file(entry.path());
            }
        }

        // Write every blob copy back (fresh independent file, zero shared inodes)
        let mut restored = 0usize;
        for (rel_s, hash) in &manifest {
            let blob_path = blobs_dir.join(hash);
            let bytes = std::fs::read(&blob_path)
                .with_context(|| format!("missing checkpoint blob `{hash}` for `{rel_s}`"))?;
            let dst = self.project_dir.join(rel_s);
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&dst, bytes)?;
            restored += 1;
        }
        Ok(restored)
    }

    pub fn list_checkpoints(
        &self,
        project_id: &str,
        limit: usize,
    ) -> Result<Vec<CheckpointSummary>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(DbReq::ListCheckpoints {
                project_id: project_id.to_string(),
                limit: limit.clamp(1, 100),
                reply,
            })
            .map_err(|_| anyhow::anyhow!("StudioDb actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("StudioDb actor disconnected"))?
    }

    pub fn save_roast_run(&self, rec: RoastRunRecord) -> Result<()> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(DbReq::SaveRoastRun { rec, reply })
            .map_err(|_| anyhow::anyhow!("StudioDb actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("StudioDb actor disconnected"))?
    }

    pub fn list_roast_runs(&self, project_id: &str, limit: usize) -> Result<Vec<RoastRunRecord>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(DbReq::ListRoastRuns {
                project_id: project_id.to_string(),
                limit: limit.clamp(1, 50),
                reply,
            })
            .map_err(|_| anyhow::anyhow!("StudioDb actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("StudioDb actor disconnected"))?
    }

    /// Creates a crash-consistent snapshot of `studio.db` using SQLite `VACUUM INTO`
    /// (never copies open WAL files directly).
    pub fn backup_to(&self, dest: &Path) -> Result<()> {
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(DbReq::VacuumBackup {
                dest: dest.to_path_buf(),
                reply,
            })
            .map_err(|_| anyhow::anyhow!("StudioDb actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("StudioDb actor disconnected"))?
    }
}

fn is_checkpoint_excluded(rel_norm: &str) -> bool {
    rel_norm == ".takt"
        || rel_norm.starts_with(".takt/")
        || rel_norm == ".git"
        || rel_norm.starts_with(".git/")
        || rel_norm.starts_with("target/")
        || rel_norm.starts_with("node_modules/")
        || rel_norm.starts_with("__pycache__/")
        || rel_norm.contains("/__pycache__/")
        || rel_norm.starts_with(".venv/")
        || rel_norm.starts_with("venv/")
        || rel_norm.ends_with(".pyc")
        || rel_norm.ends_with(".sqlite")
        || rel_norm.ends_with(".sqlite-wal")
        || rel_norm.ends_with(".sqlite-shm")
        || rel_norm.ends_with(".db")
        || rel_norm.ends_with(".db-wal")
        || rel_norm.ends_with(".db-shm")
}

fn open_and_migrate(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA busy_timeout=5000;
         PRAGMA wal_autocheckpoint=1000;
         CREATE TABLE IF NOT EXISTS chat_turns (
            seq           INTEGER PRIMARY KEY AUTOINCREMENT,
            id            TEXT UNIQUE NOT NULL,
            workspace_id  TEXT NOT NULL,
            project_id    TEXT NOT NULL,
            role          TEXT NOT NULL,
            mode          TEXT NOT NULL DEFAULT 'chat',
            content       TEXT NOT NULL,
            chips_json    TEXT NOT NULL DEFAULT '[]',
            checkpoint_id TEXT,
            created_at    TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_chat_turns_project ON chat_turns(project_id, seq);
         CREATE TABLE IF NOT EXISTS checkpoints (
            seq           INTEGER PRIMARY KEY AUTOINCREMENT,
            id            TEXT UNIQUE NOT NULL,
            project_id    TEXT NOT NULL,
            label         TEXT NOT NULL,
            files_json    TEXT NOT NULL,
            created_at    TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_checkpoints_project ON checkpoints(project_id, seq);
         CREATE TABLE IF NOT EXISTS roast_runs (
            seq           INTEGER PRIMARY KEY AUTOINCREMENT,
            id            TEXT UNIQUE NOT NULL,
            project_id    TEXT NOT NULL,
            status        TEXT NOT NULL,
            escapes_found INTEGER NOT NULL DEFAULT 0,
            attacks_ran   INTEGER NOT NULL DEFAULT 0,
            report_json   TEXT NOT NULL,
            proof_hash    TEXT,
            created_at    TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_roast_runs_project ON roast_runs(project_id, seq);
         PRAGMA user_version=1;",
    )?;
    Ok(conn)
}

fn run_writer_loop(conn: Connection, rx: mpsc::Receiver<DbReq>) {
    while let Ok(req) = rx.recv() {
        match req {
            DbReq::SchemaVersion { reply } => {
                let res = conn
                    .query_row("PRAGMA user_version;", [], |r| r.get::<_, u32>(0))
                    .map_err(anyhow::Error::from);
                let _ = reply.send(res);
            }
            DbReq::AppendTurn { turn, reply } => {
                let chips_json =
                    serde_json::to_string(&turn.chips).unwrap_or_else(|_| "[]".into());
                let res = conn
                    .execute(
                        "INSERT OR REPLACE INTO chat_turns
                         (id, workspace_id, project_id, role, mode, content, chips_json, checkpoint_id, created_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                        params![
                            turn.id,
                            turn.workspace_id,
                            turn.project_id,
                            turn.role,
                            turn.mode,
                            turn.content,
                            chips_json,
                            turn.checkpoint_id,
                            turn.created_at
                        ],
                    )
                    .map(|_| ())
                    .map_err(anyhow::Error::from);
                let _ = reply.send(res);
            }
            DbReq::ListTurns {
                project_id,
                limit,
                reply,
            } => {
                let res = (|| -> Result<Vec<ChatTurnRecord>> {
                    let mut stmt = conn.prepare(
                        "SELECT id, workspace_id, project_id, role, mode, content, chips_json, checkpoint_id, created_at
                         FROM (
                           SELECT seq, id, workspace_id, project_id, role, mode, content, chips_json, checkpoint_id, created_at
                           FROM chat_turns
                           WHERE project_id = ?1
                           ORDER BY seq DESC
                           LIMIT ?2
                         ) ORDER BY seq ASC",
                    )?;
                    let rows = stmt.query_map(params![project_id, limit as i64], |r| {
                        let chips_raw: String = r.get(6)?;
                        let chips: Vec<ChatChip> =
                            serde_json::from_str(&chips_raw).unwrap_or_default();
                        Ok(ChatTurnRecord {
                            id: r.get(0)?,
                            workspace_id: r.get(1)?,
                            project_id: r.get(2)?,
                            role: r.get(3)?,
                            mode: r.get(4)?,
                            content: r.get(5)?,
                            chips,
                            checkpoint_id: r.get(7)?,
                            created_at: r.get(8)?,
                        })
                    })?;
                    let mut out = Vec::new();
                    for item in rows {
                        out.push(item?);
                    }
                    Ok(out)
                })();
                let _ = reply.send(res);
            }
            DbReq::ClearTurns { project_id, reply } => {
                let res = conn
                    .execute(
                        "DELETE FROM chat_turns WHERE project_id = ?1",
                        params![project_id],
                    )
                    .map(|_| ())
                    .map_err(anyhow::Error::from);
                let _ = reply.send(res);
            }
            DbReq::SaveCheckpoint {
                id,
                project_id,
                label,
                files_json,
                created_at,
                reply,
            } => {
                let res = conn
                    .execute(
                        "INSERT OR REPLACE INTO checkpoints (id, project_id, label, files_json, created_at)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![id, project_id, label, files_json, created_at],
                    )
                    .map(|_| ())
                    .map_err(anyhow::Error::from);
                let _ = reply.send(res);
            }
            DbReq::GetCheckpointFiles { id, reply } => {
                let res = (|| -> Result<Option<BTreeMap<String, String>>> {
                    let raw: Option<String> = match conn.query_row(
                        "SELECT files_json FROM checkpoints WHERE id = ?1",
                        params![id],
                        |r| r.get(0),
                    ) {
                        Ok(s) => Some(s),
                        Err(rusqlite::Error::QueryReturnedNoRows) => None,
                        Err(e) => return Err(e.into()),
                    };
                    match raw {
                        Some(s) => Ok(Some(serde_json::from_str(&s)?)),
                        None => Ok(None),
                    }
                })();
                let _ = reply.send(res);
            }
            DbReq::ListCheckpoints {
                project_id,
                limit,
                reply,
            } => {
                let res = (|| -> Result<Vec<CheckpointSummary>> {
                    let mut stmt = conn.prepare(
                        "SELECT id, project_id, label, files_json, created_at
                         FROM checkpoints
                         WHERE project_id = ?1
                         ORDER BY seq DESC
                         LIMIT ?2",
                    )?;
                    let rows = stmt.query_map(params![project_id, limit as i64], |r| {
                        let raw: String = r.get(3)?;
                        let map: BTreeMap<String, String> =
                            serde_json::from_str(&raw).unwrap_or_default();
                        Ok(CheckpointSummary {
                            id: r.get(0)?,
                            project_id: r.get(1)?,
                            label: r.get(2)?,
                            file_count: map.len(),
                            created_at: r.get(4)?,
                        })
                    })?;
                    let mut out = Vec::new();
                    for item in rows {
                        out.push(item?);
                    }
                    Ok(out)
                })();
                let _ = reply.send(res);
            }
            DbReq::SaveRoastRun { rec, reply } => {
                let report_s =
                    serde_json::to_string(&rec.report_json).unwrap_or_else(|_| "{}".into());
                let res = conn
                    .execute(
                        "INSERT OR REPLACE INTO roast_runs
                         (id, project_id, status, escapes_found, attacks_ran, report_json, proof_hash, created_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        params![
                            rec.id,
                            rec.project_id,
                            rec.status,
                            rec.escapes_found as i64,
                            rec.attacks_ran as i64,
                            report_s,
                            rec.proof_hash,
                            rec.created_at
                        ],
                    )
                    .map(|_| ())
                    .map_err(anyhow::Error::from);
                let _ = reply.send(res);
            }
            DbReq::ListRoastRuns {
                project_id,
                limit,
                reply,
            } => {
                let res = (|| -> Result<Vec<RoastRunRecord>> {
                    let mut stmt = conn.prepare(
                        "SELECT id, project_id, status, escapes_found, attacks_ran, report_json, proof_hash, created_at
                         FROM roast_runs
                         WHERE project_id = ?1
                         ORDER BY seq DESC
                         LIMIT ?2",
                    )?;
                    let rows = stmt.query_map(params![project_id, limit as i64], |r| {
                        let raw: String = r.get(5)?;
                        let report_json: Value =
                            serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
                        Ok(RoastRunRecord {
                            id: r.get(0)?,
                            project_id: r.get(1)?,
                            status: r.get(2)?,
                            escapes_found: r.get::<_, i64>(3)?.max(0) as usize,
                            attacks_ran: r.get::<_, i64>(4)?.max(0) as usize,
                            report_json,
                            proof_hash: r.get(6)?,
                            created_at: r.get(7)?,
                        })
                    })?;
                    let mut out = Vec::new();
                    for item in rows {
                        out.push(item?);
                    }
                    Ok(out)
                })();
                let _ = reply.send(res);
            }
            DbReq::VacuumBackup { dest, reply } => {
                if dest.exists() {
                    let _ = std::fs::remove_file(&dest);
                }
                let escaped = dest.to_string_lossy().replace('\'', "''");
                let res = conn
                    .execute_batch(&format!("VACUUM INTO '{escaped}';"))
                    .map_err(anyhow::Error::from);
                let _ = reply.send(res);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn studio_db_wal_actor_chat_checkpoints_and_vacuum_backup() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("app.py"), "print('v1')").unwrap();
        let db = StudioDb::open(tmp.path()).unwrap();
        assert_eq!(db.schema_version().unwrap(), STUDIO_DB_SCHEMA_VERSION);

        let chk = db.capture_checkpoint("demo", "initial").unwrap();
        assert_eq!(chk.file_count, 1);

        // Mutate file in place + add extra file
        std::fs::write(tmp.path().join("app.py"), "print('v2-broken')").unwrap();
        std::fs::write(tmp.path().join("extra.txt"), "junk").unwrap();

        // Restore checkpoint (content-addressed blobs, zero hard-link aliasing!)
        let restored = db.restore_checkpoint(&chk.id).unwrap();
        assert_eq!(restored, 1);
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("app.py")).unwrap(),
            "print('v1')"
        );
        assert!(!tmp.path().join("extra.txt").exists());

        // Persist chat turn + verify order & reload
        db.append_turn(ChatTurnRecord {
            id: "t1".into(),
            workspace_id: "ws-1".into(),
            project_id: "demo".into(),
            role: "user".into(),
            mode: "chat".into(),
            content: "Make the timer bigger".into(),
            chips: vec![ChatChip {
                kind: "diff".into(),
                label: "app.py +4/-1".into(),
                detail: None,
                status: Some("ok".into()),
            }],
            checkpoint_id: Some(chk.id.clone()),
            created_at: Utc::now().to_rfc3339(),
        })
        .unwrap();
        let turns = db.list_turns("demo", 20).unwrap();
        assert_eq!(turns.len(), 1);
        assert_eq!(turns[0].content, "Make the timer bigger");

        // Verify torn-free VACUUM INTO snapshot
        let backup = tmp.path().join(".takt").join("studio.backup.db");
        db.backup_to(&backup).unwrap();
        assert!(backup.is_file());
        let bconn = Connection::open(&backup).unwrap();
        let cnt: i64 = bconn
            .query_row("SELECT COUNT(*) FROM chat_turns", [], |r| r.get(0))
            .unwrap();
        assert_eq!(cnt, 1);
    }
}
