//! Dedicated single-writer SQLite WAL `.mind` engine (`MemoryStore`).
//!
//! Guarantees:
//! - Zero `SQLITE_BUSY` across concurrent threads (`mpsc::sync_channel` single-writer actor +
//!   `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;
//!    PRAGMA wal_autocheckpoint=1000; PRAGMA user_version=1;`).
//! - Fail-closed embedder fingerprint check stored in `mind_meta`.
//! - Video-codec I/P/B frames + GOP compaction with `frame_lineage` provenance.
//! - Bitemporal Knowledge Graph (`relations` + `relation_history`) with `as_of()` gap precision.
//! - Hybrid FTS5 BM25 + exact pure-Rust cosine vector KNN + RRF + 4-signal relevance + abstention,
//!   with scope, trust-group, provenance, and egress-ceiling pushed into SQL BEFORE `LIMIT`.

use crate::embed::{DEFAULT_EMBEDDER_FINGERPRINT, dot_blob, embed_text, encode_vec_blob};
use crate::safety::{admit_frame, redact_text};
use crate::types::{
    AbstentionDecision, EgressCeiling, FrameKind, FrameStatus, FrameType, MEMORY_SCHEMA_VERSION,
    MemoryFrame, MemoryQuery, MemoryScope, MemoryStats, NewFrame, Provenance, RelationRecord,
    ScoredMemory, SearchResponse,
};
use anyhow::{Context, Result, bail};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params, types::Value as SqlValue};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Instant;
use takt_scars::ScarStore;

const RRF_K: f64 = 60.0;
const FTS_CANDIDATES: usize = 64;
const VEC_FULL_SCAN_LIMIT: usize = 1_024;

enum MemReq {
    CommitFrame {
        frame: NewFrame,
        reply: mpsc::SyncSender<Result<MemoryFrame>>,
    },
    CommitBatch {
        frames: Vec<NewFrame>,
        reply: mpsc::SyncSender<Result<usize>>,
    },
    CorrectFrame {
        target_id: String,
        corrected_content: String,
        provenance: Provenance,
        reply: mpsc::SyncSender<Result<MemoryFrame>>,
    },
    SetStatus {
        frame_id: String,
        status: FrameStatus,
        reply: mpsc::SyncSender<Result<usize>>,
    },
    LockPrivate {
        frame_id: String,
        reply: mpsc::SyncSender<Result<usize>>,
    },
    CompactGop {
        scope_key: String,
        gop_key: String,
        summary_content: Option<String>,
        reply: mpsc::SyncSender<Result<Option<MemoryFrame>>>,
    },
    UpsertRelation {
        scope: MemoryScope,
        subject: String,
        predicate: String,
        object: String,
        valid_from: i64,
        confidence: f64,
        provenance: Provenance,
        egress_ceiling: EgressCeiling,
        reply: mpsc::SyncSender<Result<RelationRecord>>,
    },
    RetireRelation {
        scope_key: String,
        subject: String,
        predicate: String,
        object: String,
        retired_at: i64,
        reply: mpsc::SyncSender<Result<usize>>,
    },
    RelationAsOf {
        scope_key: String,
        subject: String,
        predicate: String,
        as_of_ts: i64,
        egress_target: EgressCeiling,
        reply: mpsc::SyncSender<Result<Vec<RelationRecord>>>,
    },
    Search {
        query: MemoryQuery,
        reply: mpsc::SyncSender<Result<SearchResponse>>,
    },
    ListFrames {
        scope_filter: Option<String>,
        include_inactive: bool,
        limit: usize,
        reply: mpsc::SyncSender<Result<Vec<MemoryFrame>>>,
    },
    Stats {
        reply: mpsc::SyncSender<Result<MemoryStats>>,
    },
    VacuumBackup {
        dest: PathBuf,
        reply: mpsc::SyncSender<Result<()>>,
    },
}

#[derive(Clone)]
pub struct MemoryStore {
    path: PathBuf,
    tx: mpsc::SyncSender<MemReq>,
}

impl MemoryStore {
    /// Opens or creates a versioned `.mind` SQLite WAL store backed by a dedicated writer actor.
    pub fn open(mind_path: &Path) -> Result<Self> {
        if let Some(parent) = mind_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let path_owned = mind_path.to_path_buf();
        let path_thread = path_owned.clone();

        let (tx, rx) = mpsc::sync_channel::<MemReq>(512);
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<()>>(1);

        std::thread::Builder::new()
            .name("takt-memory-writer".into())
            .spawn(move || {
                let conn = match open_and_init(&path_thread) {
                    Ok(c) => {
                        let _ = init_tx.send(Ok(()));
                        c
                    }
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                        return;
                    }
                };
                run_actor(conn, rx);
            })
            .context("failed spawning takt-memory writer thread")?;

        init_rx
            .recv()
            .map_err(|_| anyhow::anyhow!("takt-memory writer thread exited during init"))??;

        Ok(Self {
            path: path_owned,
            tx,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn commit(&self, frame: NewFrame) -> Result<MemoryFrame> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(MemReq::CommitFrame { frame, reply })
            .map_err(|_| anyhow::anyhow!("takt-memory actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("takt-memory actor disconnected"))?
    }

    /// High-throughput single-transaction batch commit (for migrations, imports, and 100k benchmarks).
    pub fn commit_batch(&self, frames: Vec<NewFrame>) -> Result<usize> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(MemReq::CommitBatch { frames, reply })
            .map_err(|_| anyhow::anyhow!("takt-memory actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("takt-memory actor disconnected"))?
    }

    /// Writes a B-frame correction superseding `target_id` while keeping full lineage.
    pub fn correct(
        &self,
        target_id: &str,
        corrected_content: &str,
        provenance: Provenance,
    ) -> Result<MemoryFrame> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(MemReq::CorrectFrame {
                target_id: target_id.to_string(),
                corrected_content: corrected_content.to_string(),
                provenance,
                reply,
            })
            .map_err(|_| anyhow::anyhow!("takt-memory actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("takt-memory actor disconnected"))?
    }

    pub fn forget(&self, frame_id: &str) -> Result<usize> {
        self.set_status(frame_id, FrameStatus::Forgotten)
    }

    pub fn set_status(&self, frame_id: &str, status: FrameStatus) -> Result<usize> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(MemReq::SetStatus {
                frame_id: frame_id.to_string(),
                status,
                reply,
            })
            .map_err(|_| anyhow::anyhow!("takt-memory actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("takt-memory actor disconnected"))?
    }

    /// Promotes any frame into the strictly `Private` + `LocalOnly` vault (zero trust_group, zero cloud egress).
    pub fn lock_private(&self, frame_id: &str) -> Result<usize> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(MemReq::LockPrivate {
                frame_id: frame_id.to_string(),
                reply,
            })
            .map_err(|_| anyhow::anyhow!("takt-memory actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("takt-memory actor disconnected"))?
    }

    /// Compacts all active I/P frames inside `(scope_key, gop_key)` into a single fresh I-frame
    /// while recording every merged frame in `frame_lineage` and superseding the originals.
    pub fn compact_gop(
        &self,
        scope: &MemoryScope,
        gop_key: &str,
        summary_content: Option<String>,
    ) -> Result<Option<MemoryFrame>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(MemReq::CompactGop {
                scope_key: scope.to_key(),
                gop_key: gop_key.to_string(),
                summary_content,
                reply,
            })
            .map_err(|_| anyhow::anyhow!("takt-memory actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("takt-memory actor disconnected"))?
    }

    /// Asserts a bitemporal knowledge-graph relation `(subject, predicate, object)` valid from `valid_from`.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_relation(
        &self,
        scope: MemoryScope,
        subject: &str,
        predicate: &str,
        object: &str,
        valid_from: i64,
        confidence: f64,
        provenance: Provenance,
        egress_ceiling: EgressCeiling,
    ) -> Result<RelationRecord> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(MemReq::UpsertRelation {
                scope,
                subject: subject.to_string(),
                predicate: predicate.to_string(),
                object: object.to_string(),
                valid_from,
                confidence,
                provenance,
                egress_ceiling,
                reply,
            })
            .map_err(|_| anyhow::anyhow!("takt-memory actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("takt-memory actor disconnected"))?
    }

    /// Retires an active relation at `retired_at` and preserves its exact validity interval
    /// in `relation_history` so later re-assertions keep the historical gap intact.
    pub fn retire_relation(
        &self,
        scope: &MemoryScope,
        subject: &str,
        predicate: &str,
        object: &str,
        retired_at: i64,
    ) -> Result<usize> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(MemReq::RetireRelation {
                scope_key: scope.to_key(),
                subject: subject.to_string(),
                predicate: predicate.to_string(),
                object: object.to_string(),
                retired_at,
                reply,
            })
            .map_err(|_| anyhow::anyhow!("takt-memory actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("takt-memory actor disconnected"))?
    }

    /// Queries bitemporal relations valid at exact UTC timestamp `as_of_ts`
    /// (`valid_from <= as_of_ts && (valid_to IS NULL || as_of_ts < valid_to)`),
    /// ordering conflicts by valid time and respecting `egress_target`.
    pub fn relations_as_of(
        &self,
        scope: &MemoryScope,
        subject: &str,
        predicate: &str,
        as_of_ts: i64,
        egress_target: EgressCeiling,
    ) -> Result<Vec<RelationRecord>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(MemReq::RelationAsOf {
                scope_key: scope.to_key(),
                subject: subject.to_string(),
                predicate: predicate.to_string(),
                as_of_ts,
                egress_target,
                reply,
            })
            .map_err(|_| anyhow::anyhow!("takt-memory actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("takt-memory actor disconnected"))?
    }

    pub fn search(&self, query: MemoryQuery) -> Result<SearchResponse> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(MemReq::Search { query, reply })
            .map_err(|_| anyhow::anyhow!("takt-memory actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("takt-memory actor disconnected"))?
    }

    pub fn list_frames(
        &self,
        scope_filter: Option<&MemoryScope>,
        include_inactive: bool,
        limit: usize,
    ) -> Result<Vec<MemoryFrame>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(MemReq::ListFrames {
                scope_filter: scope_filter.map(MemoryScope::to_key),
                include_inactive,
                limit: limit.clamp(1, 500),
                reply,
            })
            .map_err(|_| anyhow::anyhow!("takt-memory actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("takt-memory actor disconnected"))?
    }

    /// Lists every frame matching the filter without any silent 500-row truncation.
    /// Pass `limit == Some(n)` (with `n > 0`) to cap explicitly, or `None` for all matching frames.
    pub fn list_all_frames(
        &self,
        scope_filter: Option<&MemoryScope>,
        include_inactive: bool,
        limit: Option<usize>,
    ) -> Result<Vec<MemoryFrame>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(MemReq::ListFrames {
                scope_filter: scope_filter.map(MemoryScope::to_key),
                include_inactive,
                limit: limit.unwrap_or(0),
                reply,
            })
            .map_err(|_| anyhow::anyhow!("takt-memory actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("takt-memory actor disconnected"))?
    }

    pub fn stats(&self) -> Result<MemoryStats> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(MemReq::Stats { reply })
            .map_err(|_| anyhow::anyhow!("takt-memory actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("takt-memory actor disconnected"))?
    }

    pub fn vacuum_backup(&self, dest: &Path) -> Result<()> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(MemReq::VacuumBackup {
                dest: dest.to_path_buf(),
                reply,
            })
            .map_err(|_| anyhow::anyhow!("takt-memory actor closed"))?;
        rx.recv()
            .map_err(|_| anyhow::anyhow!("takt-memory actor disconnected"))?
    }

    /// Unifies active `takt-scars` lessons into this `.mind` store as `VerifiedScar` I-frames.
    pub fn sync_from_scar_store(
        &self,
        scars: &ScarStore,
        project_id: &str,
        trust_group: Option<String>,
    ) -> Result<usize> {
        let active = scars.list_all_active(500)?;
        if active.is_empty() {
            return Ok(0);
        }
        let frames: Vec<NewFrame> = active
            .into_iter()
            .map(|s| NewFrame {
                scope: MemoryScope::Project(project_id.to_string()),
                trust_group: trust_group.clone(),
                gop_key: format!("scar:{}", s.symbol_scope),
                frame_type: FrameType::IFrame,
                kind: FrameKind::Scar,
                subject: s.symbol_scope,
                content: format!("[scar:{}] {}", s.error_signature, s.lesson),
                base_frame_id: None,
                provenance: Provenance::VerifiedScar,
                egress_ceiling: EgressCeiling::LocalOnly,
                importance: s.confidence.clamp(0.5, 1.0),
                valid_from: Some(s.valid_from),
            })
            .collect();
        self.commit_batch(frames)
    }
}

fn open_and_init(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA busy_timeout=5000;
         PRAGMA wal_autocheckpoint=1000;
         PRAGMA foreign_keys=ON;",
    )?;

    let user_ver: u32 = conn.query_row("PRAGMA user_version;", [], |r| r.get(0))?;
    if user_ver > MEMORY_SCHEMA_VERSION {
        bail!(
            "memory store {} has newer schema version {user_ver} (supported <= {MEMORY_SCHEMA_VERSION})",
            path.display()
        );
    }

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS mind_meta (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS frames (
            id               TEXT PRIMARY KEY,
            scope_key        TEXT NOT NULL,
            trust_group      TEXT,
            gop_key          TEXT NOT NULL,
            frame_type       TEXT NOT NULL,
            kind             TEXT NOT NULL,
            status           TEXT NOT NULL,
            subject          TEXT NOT NULL,
            content          TEXT NOT NULL,
            content_hash     TEXT NOT NULL,
            base_frame_id    TEXT,
            provenance       TEXT NOT NULL,
            egress_ceiling   TEXT NOT NULL,
            importance       REAL NOT NULL DEFAULT 0.7,
            hits             INTEGER NOT NULL DEFAULT 0,
            valid_from       INTEGER NOT NULL,
            valid_to         INTEGER,
            created_at       INTEGER NOT NULL,
            updated_at       INTEGER NOT NULL,
            secrets_redacted INTEGER NOT NULL DEFAULT 0,
            embedding        BLOB NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_frames_scope_active
            ON frames(status, scope_key, egress_ceiling, importance DESC, updated_at DESC);
         CREATE INDEX IF NOT EXISTS idx_frames_trust_active
            ON frames(status, trust_group, egress_ceiling, importance DESC, updated_at DESC);
         CREATE INDEX IF NOT EXISTS idx_frames_gop
            ON frames(scope_key, gop_key, status);
         CREATE INDEX IF NOT EXISTS idx_frames_dedup
            ON frames(scope_key, gop_key, content_hash, status);

         CREATE VIRTUAL TABLE IF NOT EXISTS frames_fts USING fts5(
            subject,
            content,
            gop_key,
            content='frames',
            content_rowid='rowid'
         );
         CREATE TRIGGER IF NOT EXISTS frames_ai AFTER INSERT ON frames BEGIN
            INSERT INTO frames_fts(rowid, subject, content, gop_key)
            VALUES (new.rowid, new.subject, new.content, new.gop_key);
         END;
         CREATE TRIGGER IF NOT EXISTS frames_ad AFTER DELETE ON frames BEGIN
            INSERT INTO frames_fts(frames_fts, rowid, subject, content, gop_key)
            VALUES ('delete', old.rowid, old.subject, old.content, old.gop_key);
         END;
         CREATE TRIGGER IF NOT EXISTS frames_au AFTER UPDATE ON frames BEGIN
            INSERT INTO frames_fts(frames_fts, rowid, subject, content, gop_key)
            VALUES ('delete', old.rowid, old.subject, old.content, old.gop_key);
            INSERT INTO frames_fts(rowid, subject, content, gop_key)
            VALUES (new.rowid, new.subject, new.content, new.gop_key);
         END;

         CREATE TABLE IF NOT EXISTS frame_lineage (
            child_frame_id  TEXT NOT NULL,
            parent_frame_id TEXT NOT NULL,
            relation        TEXT NOT NULL,
            created_at      INTEGER NOT NULL,
            PRIMARY KEY (child_frame_id, parent_frame_id)
         );

         CREATE TABLE IF NOT EXISTS relations (
            id             TEXT PRIMARY KEY,
            scope_key      TEXT NOT NULL,
            subject        TEXT NOT NULL,
            predicate      TEXT NOT NULL,
            object         TEXT NOT NULL,
            valid_from     INTEGER NOT NULL,
            valid_to       INTEGER,
            confidence     REAL NOT NULL DEFAULT 0.8,
            provenance     TEXT NOT NULL,
            egress_ceiling TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_rel_lookup
            ON relations(scope_key, subject, predicate, valid_from DESC);

         CREATE TABLE IF NOT EXISTS relation_history (
            history_id     INTEGER PRIMARY KEY AUTOINCREMENT,
            relation_id    TEXT NOT NULL,
            scope_key      TEXT NOT NULL,
            subject        TEXT NOT NULL,
            predicate      TEXT NOT NULL,
            object         TEXT NOT NULL,
            valid_from     INTEGER NOT NULL,
            valid_to       INTEGER NOT NULL,
            confidence     REAL NOT NULL,
            provenance     TEXT NOT NULL,
            egress_ceiling TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_rel_hist_lookup
            ON relation_history(scope_key, subject, predicate, valid_from DESC);",
    )?;

    // Fail-closed embedder fingerprint validation
    let existing_fp: Option<String> = conn
        .query_row(
            "SELECT v FROM mind_meta WHERE k = 'embedder_fingerprint'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    match existing_fp {
        None => {
            conn.execute(
                "INSERT INTO mind_meta (k, v) VALUES ('embedder_fingerprint', ?1)",
                params![DEFAULT_EMBEDDER_FINGERPRINT],
            )?;
        }
        Some(fp) if fp != DEFAULT_EMBEDDER_FINGERPRINT => {
            bail!(
                "embedder fingerprint mismatch in {}: file uses `{fp}`, runtime expects `{DEFAULT_EMBEDDER_FINGERPRINT}` (rebuild vectors explicitly before opening)",
                path.display()
            );
        }
        _ => {}
    }

    if user_ver < MEMORY_SCHEMA_VERSION {
        conn.execute_batch(&format!("PRAGMA user_version = {MEMORY_SCHEMA_VERSION};"))?;
    }
    Ok(conn)
}

fn run_actor(mut conn: Connection, rx: mpsc::Receiver<MemReq>) {
    while let Ok(req) = rx.recv() {
        match req {
            MemReq::CommitFrame { frame, reply } => {
                let _ = reply.send(commit_one(&conn, &frame));
            }
            MemReq::CommitBatch { frames, reply } => {
                let res = (|| -> Result<usize> {
                    let tx = conn.transaction()?;
                    let mut count = 0usize;
                    for f in &frames {
                        commit_one(&tx, f)?;
                        count += 1;
                    }
                    tx.commit()?;
                    Ok(count)
                })();
                let _ = reply.send(res);
            }
            MemReq::CorrectFrame {
                target_id,
                corrected_content,
                provenance,
                reply,
            } => {
                let _ = reply.send(correct_one(
                    &mut conn,
                    &target_id,
                    &corrected_content,
                    provenance,
                ));
            }
            MemReq::SetStatus {
                frame_id,
                status,
                reply,
            } => {
                let now = Utc::now().timestamp();
                let valid_to = if status == FrameStatus::Active {
                    None
                } else {
                    Some(now)
                };
                let res = conn
                    .execute(
                        "UPDATE frames SET status = ?1, valid_to = ?2, updated_at = ?3 WHERE id = ?4",
                        params![status.as_str(), valid_to, now, frame_id],
                    )
                    .map_err(anyhow::Error::from);
                let _ = reply.send(res);
            }
            MemReq::LockPrivate { frame_id, reply } => {
                let now = Utc::now().timestamp();
                let res = conn
                    .execute(
                        "UPDATE frames
                         SET scope_key = 'private',
                             trust_group = NULL,
                             egress_ceiling = 'local_only',
                             updated_at = ?1
                         WHERE id = ?2",
                        params![now, frame_id],
                    )
                    .map_err(anyhow::Error::from);
                let _ = reply.send(res);
            }
            MemReq::CompactGop {
                scope_key,
                gop_key,
                summary_content,
                reply,
            } => {
                let _ = reply.send(compact_gop_tx(
                    &mut conn,
                    &scope_key,
                    &gop_key,
                    summary_content.as_deref(),
                ));
            }
            MemReq::UpsertRelation {
                scope,
                subject,
                predicate,
                object,
                valid_from,
                confidence,
                provenance,
                egress_ceiling,
                reply,
            } => {
                let _ = reply.send(upsert_relation_one(
                    &conn,
                    scope,
                    &subject,
                    &predicate,
                    &object,
                    valid_from,
                    confidence,
                    provenance,
                    egress_ceiling,
                ));
            }
            MemReq::RetireRelation {
                scope_key,
                subject,
                predicate,
                object,
                retired_at,
                reply,
            } => {
                let _ = reply.send(retire_relation_tx(
                    &mut conn, &scope_key, &subject, &predicate, &object, retired_at,
                ));
            }
            MemReq::RelationAsOf {
                scope_key,
                subject,
                predicate,
                as_of_ts,
                egress_target,
                reply,
            } => {
                let _ = reply.send(query_relations_as_of(
                    &conn,
                    &scope_key,
                    &subject,
                    &predicate,
                    as_of_ts,
                    egress_target,
                ));
            }
            MemReq::Search { query, reply } => {
                let _ = reply.send(search_hybrid(&conn, &query));
            }
            MemReq::ListFrames {
                scope_filter,
                include_inactive,
                limit,
                reply,
            } => {
                let _ = reply.send(list_frames_db(
                    &conn,
                    scope_filter.as_deref(),
                    include_inactive,
                    limit,
                ));
            }
            MemReq::Stats { reply } => {
                let _ = reply.send(read_stats(&conn));
            }
            MemReq::VacuumBackup { dest, reply } => {
                let res = (|| -> Result<()> {
                    if let Some(parent) = dest.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    if dest.exists() {
                        let _ = std::fs::remove_file(&dest);
                    }
                    let escaped = dest.to_string_lossy().replace('\'', "''");
                    conn.execute_batch(&format!("VACUUM INTO '{escaped}';"))?;
                    Ok(())
                })();
                let _ = reply.send(res);
            }
        }
    }
}

fn commit_one(conn: &Connection, raw: &NewFrame) -> Result<MemoryFrame> {
    let admitted = admit_frame(raw);
    let scope_key = admitted.scope.to_key();
    let gop = if raw.gop_key.trim().is_empty() {
        "general".to_string()
    } else {
        raw.gop_key.trim().to_string()
    };
    let now = Utc::now().timestamp();
    let valid_from = raw.valid_from.unwrap_or(now);

    let normalized_for_hash = format!(
        "{}|{}",
        admitted.subject.trim().to_ascii_lowercase(),
        admitted.content.trim()
    );
    let content_hash = blake3::hash(normalized_for_hash.as_bytes())
        .to_hex()
        .to_string();

    // Content-hash deduplication per GOP for active I-frames
    if raw.frame_type == FrameType::IFrame && admitted.status == FrameStatus::Active {
        let existing: Option<MemoryFrame> = conn
            .query_row(
                "SELECT id, scope_key, trust_group, gop_key, frame_type, kind, status, subject, content,
                        content_hash, base_frame_id, provenance, egress_ceiling, importance, hits,
                        valid_from, valid_to, created_at, updated_at, secrets_redacted
                 FROM frames
                 WHERE scope_key = ?1 AND gop_key = ?2 AND content_hash = ?3 AND status = 'active'
                 LIMIT 1",
                params![scope_key, gop, content_hash],
                row_to_frame,
            )
            .optional()?;
        if let Some(mut f) = existing {
            conn.execute(
                "UPDATE frames SET hits = hits + 1, updated_at = ?1, importance = MAX(importance, ?2) WHERE id = ?3",
                params![now, raw.importance.clamp(0.0, 1.0), f.id],
            )?;
            f.hits += 1;
            f.updated_at = now;
            f.importance = f.importance.max(raw.importance.clamp(0.0, 1.0));
            return Ok(f);
        }
    }

    let id = format!(
        "mf-{}",
        &blake3::hash(
            format!(
                "{scope_key}|{gop}|{content_hash}|{now}|{}",
                raw.frame_type.as_str()
            )
            .as_bytes()
        )
        .to_hex()[..20]
    );
    let embed_input = if admitted.subject.is_empty() {
        admitted.content.clone()
    } else {
        format!("{} {}", admitted.subject, admitted.content)
    };
    let blob = encode_vec_blob(&embed_text(&embed_input));

    let importance = raw.importance.clamp(0.0, 1.0);
    conn.execute(
        "INSERT OR REPLACE INTO frames (
            id, scope_key, trust_group, gop_key, frame_type, kind, status, subject, content,
            content_hash, base_frame_id, provenance, egress_ceiling, importance, hits,
            valid_from, valid_to, created_at, updated_at, secrets_redacted, embedding
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
            ?10, ?11, ?12, ?13, ?14, 0,
            ?15, NULL, ?16, ?16, ?17, ?18
         )",
        params![
            id,
            scope_key,
            admitted.trust_group,
            gop,
            raw.frame_type.as_str(),
            raw.kind.as_str(),
            admitted.status.as_str(),
            admitted.subject,
            admitted.content,
            content_hash,
            raw.base_frame_id,
            raw.provenance.as_str(),
            admitted.egress_ceiling.as_str(),
            importance,
            valid_from,
            now,
            admitted.secrets_redacted as i64,
            blob,
        ],
    )?;

    if let Some(ref parent) = raw.base_frame_id {
        let rel = match raw.frame_type {
            FrameType::BFrame => "corrects",
            FrameType::PFrame => "refines",
            FrameType::IFrame => "derived_from",
        };
        let _ = conn.execute(
            "INSERT OR IGNORE INTO frame_lineage (child_frame_id, parent_frame_id, relation, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![id, parent, rel, now],
        );
    }

    Ok(MemoryFrame {
        id,
        scope: admitted.scope,
        trust_group: admitted.trust_group,
        gop_key: gop,
        frame_type: raw.frame_type,
        kind: raw.kind,
        status: admitted.status,
        subject: admitted.subject,
        content: admitted.content,
        content_hash,
        base_frame_id: raw.base_frame_id.clone(),
        provenance: raw.provenance,
        egress_ceiling: admitted.egress_ceiling,
        importance,
        hits: 0,
        valid_from,
        valid_to: None,
        created_at: now,
        updated_at: now,
        secrets_redacted: admitted.secrets_redacted,
    })
}

fn correct_one(
    conn: &mut Connection,
    target_id: &str,
    corrected_content: &str,
    provenance: Provenance,
) -> Result<MemoryFrame> {
    let orig: MemoryFrame = conn
        .query_row(
            "SELECT id, scope_key, trust_group, gop_key, frame_type, kind, status, subject, content,
                    content_hash, base_frame_id, provenance, egress_ceiling, importance, hits,
                    valid_from, valid_to, created_at, updated_at, secrets_redacted
             FROM frames WHERE id = ?1",
            params![target_id],
            row_to_frame,
        )
        .with_context(|| format!("frame `{target_id}` not found"))?;

    let tx = conn.transaction()?;
    let now = Utc::now().timestamp();
    tx.execute(
        "UPDATE frames SET status = 'superseded', valid_to = ?1, updated_at = ?1 WHERE id = ?2",
        params![now, target_id],
    )?;

    let b_frame = NewFrame {
        scope: orig.scope,
        trust_group: orig.trust_group,
        gop_key: orig.gop_key,
        frame_type: FrameType::BFrame,
        kind: FrameKind::Correction,
        subject: orig.subject,
        content: corrected_content.to_string(),
        base_frame_id: Some(orig.id.clone()),
        provenance,
        egress_ceiling: orig.egress_ceiling,
        importance: (orig.importance + 0.1).min(1.0),
        valid_from: Some(now),
    };
    let committed = commit_one(&tx, &b_frame)?;
    tx.commit()?;
    Ok(committed)
}

fn compact_gop_tx(
    conn: &mut Connection,
    scope_key: &str,
    gop_key: &str,
    summary_override: Option<&str>,
) -> Result<Option<MemoryFrame>> {
    let active: Vec<MemoryFrame> = {
        let mut stmt = conn.prepare(
            "SELECT id, scope_key, trust_group, gop_key, frame_type, kind, status, subject, content,
                    content_hash, base_frame_id, provenance, egress_ceiling, importance, hits,
                    valid_from, valid_to, created_at, updated_at, secrets_redacted
             FROM frames
             WHERE scope_key = ?1 AND gop_key = ?2 AND status = 'active'
             ORDER BY valid_from ASC, created_at ASC",
        )?;
        stmt.query_map(params![scope_key, gop_key], row_to_frame)?
            .collect::<std::result::Result<Vec<_>, _>>()?
    };

    if active.len() < 2 {
        return Ok(None);
    }

    let merged_text = match summary_override {
        Some(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => active
            .iter()
            .map(|f| f.content.trim())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" | "),
    };
    // Conservative ceilings: if ANY input frame is LocalOnly or ExternalUntrusted, keep strict ceiling
    let egress = if active
        .iter()
        .any(|f| f.egress_ceiling == EgressCeiling::LocalOnly)
    {
        EgressCeiling::LocalOnly
    } else {
        EgressCeiling::CloudAllowed
    };
    let provenance = if active
        .iter()
        .any(|f| f.provenance == Provenance::ExternalUntrusted)
    {
        Provenance::ExternalUntrusted
    } else {
        active.last().unwrap().provenance
    };
    let trust_group = active.iter().find_map(|f| f.trust_group.clone());
    let subject = active
        .iter()
        .find(|f| !f.subject.is_empty())
        .map(|f| f.subject.clone())
        .unwrap_or_default();
    let max_imp = active.iter().map(|f| f.importance).fold(0.7f64, f64::max);

    let tx = conn.transaction()?;
    let now = Utc::now().timestamp();
    for f in &active {
        tx.execute(
            "UPDATE frames SET status = 'superseded', valid_to = ?1, updated_at = ?1 WHERE id = ?2",
            params![now, f.id],
        )?;
    }

    let compacted = commit_one(
        &tx,
        &NewFrame {
            scope: MemoryScope::from_key(scope_key),
            trust_group,
            gop_key: gop_key.to_string(),
            frame_type: FrameType::IFrame,
            kind: FrameKind::Summary,
            subject,
            content: merged_text,
            base_frame_id: None,
            provenance,
            egress_ceiling: egress,
            importance: max_imp,
            valid_from: Some(now),
        },
    )?;

    for f in &active {
        tx.execute(
            "INSERT OR IGNORE INTO frame_lineage (child_frame_id, parent_frame_id, relation, created_at)
             VALUES (?1, ?2, 'compacted_from', ?3)",
            params![compacted.id, f.id, now],
        )?;
    }
    tx.commit()?;
    Ok(Some(compacted))
}

#[allow(clippy::too_many_arguments)]
fn upsert_relation_one(
    conn: &Connection,
    scope: MemoryScope,
    subject: &str,
    predicate: &str,
    object: &str,
    valid_from: i64,
    confidence: f64,
    provenance: Provenance,
    egress_ceiling: EgressCeiling,
) -> Result<RelationRecord> {
    let (clean_s, _) = redact_text(subject.trim());
    let (clean_p, _) = redact_text(predicate.trim());
    let (clean_o, _) = redact_text(object.trim());
    let egress = if scope.is_private() {
        EgressCeiling::LocalOnly
    } else {
        egress_ceiling
    };
    let scope_key = scope.to_key();
    let id = format!(
        "rel-{}",
        &blake3::hash(format!("{scope_key}|{clean_s}|{clean_p}|{clean_o}").as_bytes()).to_hex()
            [..20]
    );
    conn.execute(
        "INSERT INTO relations (
            id, scope_key, subject, predicate, object, valid_from, valid_to, confidence, provenance, egress_ceiling
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, ?8, ?9)
         ON CONFLICT(id) DO UPDATE SET
            valid_from = excluded.valid_from,
            valid_to = NULL,
            confidence = excluded.confidence,
            provenance = excluded.provenance,
            egress_ceiling = excluded.egress_ceiling",
        params![
            id,
            scope_key,
            clean_s,
            clean_p,
            clean_o,
            valid_from,
            confidence.clamp(0.0, 1.0),
            provenance.as_str(),
            egress.as_str(),
        ],
    )?;

    Ok(RelationRecord {
        id,
        scope_key,
        subject: clean_s,
        predicate: clean_p,
        object: clean_o,
        valid_from,
        valid_to: None,
        confidence: confidence.clamp(0.0, 1.0),
        provenance,
        egress_ceiling: egress,
    })
}

fn retire_relation_tx(
    conn: &mut Connection,
    scope_key: &str,
    subject: &str,
    predicate: &str,
    object: &str,
    retired_at: i64,
) -> Result<usize> {
    let tx = conn.transaction()?;
    let existing: Option<RelationRecord> = tx
        .query_row(
            "SELECT id, scope_key, subject, predicate, object, valid_from, valid_to, confidence, provenance, egress_ceiling
             FROM relations
             WHERE scope_key = ?1 AND subject = ?2 AND predicate = ?3 AND object = ?4 AND valid_to IS NULL",
            params![scope_key, subject.trim(), predicate.trim(), object.trim()],
            row_to_relation,
        )
        .optional()?;

    let Some(rel) = existing else {
        return Ok(0);
    };
    let end_ts = retired_at.max(rel.valid_from);
    tx.execute(
        "INSERT INTO relation_history (
            relation_id, scope_key, subject, predicate, object, valid_from, valid_to, confidence, provenance, egress_ceiling
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            rel.id,
            rel.scope_key,
            rel.subject,
            rel.predicate,
            rel.object,
            rel.valid_from,
            end_ts,
            rel.confidence,
            rel.provenance.as_str(),
            rel.egress_ceiling.as_str(),
        ],
    )?;
    let n = tx.execute(
        "UPDATE relations SET valid_to = ?1 WHERE id = ?2",
        params![end_ts, rel.id],
    )?;
    tx.commit()?;
    Ok(n)
}

fn query_relations_as_of(
    conn: &Connection,
    scope_key: &str,
    subject: &str,
    predicate: &str,
    as_of_ts: i64,
    egress_target: EgressCeiling,
) -> Result<Vec<RelationRecord>> {
    let egress_sql = if egress_target == EgressCeiling::CloudAllowed {
        "AND egress_ceiling = 'cloud_allowed' AND scope_key != 'private'"
    } else {
        ""
    };

    let sql = format!(
        "SELECT id, scope_key, subject, predicate, object, valid_from, valid_to, confidence, provenance, egress_ceiling
         FROM (
            SELECT id, scope_key, subject, predicate, object, valid_from, valid_to, confidence, provenance, egress_ceiling
            FROM relations
            WHERE scope_key = ?1 AND subject = ?2 AND predicate = ?3
              AND valid_from <= ?4 AND (valid_to IS NULL OR ?4 < valid_to)
              {egress_sql}
            UNION ALL
            SELECT relation_id AS id, scope_key, subject, predicate, object, valid_from, valid_to, confidence, provenance, egress_ceiling
            FROM relation_history
            WHERE scope_key = ?1 AND subject = ?2 AND predicate = ?3
              AND valid_from <= ?4 AND ?4 < valid_to
              {egress_sql}
         )
         ORDER BY valid_from DESC, confidence DESC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for rec in stmt
        .query_map(
            params![scope_key, subject.trim(), predicate.trim(), as_of_ts],
            row_to_relation,
        )?
        .flatten()
    {
        if seen.insert((rec.object.clone(), rec.valid_from, rec.valid_to)) {
            out.push(rec);
        }
    }
    Ok(out)
}

fn build_scope_sql_and_params(
    alias: &str,
    query: &MemoryQuery,
    params_out: &mut Vec<SqlValue>,
) -> String {
    let mut branches = Vec::new();
    let allowed_scopes: Vec<String> = query
        .scopes
        .iter()
        .filter(|s| {
            // Private scope NEVER allowed when targeting CloudAllowed egress
            !(query.egress_target == EgressCeiling::CloudAllowed && s.is_private())
        })
        .map(MemoryScope::to_key)
        .collect();

    if !allowed_scopes.is_empty() {
        let mut placeholders = Vec::with_capacity(allowed_scopes.len());
        for sk in allowed_scopes {
            params_out.push(SqlValue::Text(sk));
            placeholders.push(format!("?{}", params_out.len()));
        }
        branches.push(format!(
            "{alias}.scope_key IN ({})",
            placeholders.join(", ")
        ));
    }

    // Opt-in cross-workspace Trust Group branch:
    // NEVER includes `private` scope, NEVER includes `external_untrusted` frames!
    if let Some(ref tg) = query.trust_group
        && !tg.trim().is_empty()
    {
        params_out.push(SqlValue::Text(tg.trim().to_string()));
        let idx = params_out.len();
        branches.push(format!(
            "({alias}.trust_group = ?{idx} AND {alias}.scope_key != 'private' AND {alias}.provenance != 'external_untrusted')"
        ));
    }

    if branches.is_empty() {
        return "0 = 1".to_string();
    }
    let scope_expr = format!("({})", branches.join(" OR "));
    let egress_expr = if query.egress_target == EgressCeiling::CloudAllowed {
        format!(" AND {alias}.egress_ceiling = 'cloud_allowed' AND {alias}.scope_key != 'private'")
    } else {
        String::new()
    };
    format!("{alias}.status = 'active' AND {scope_expr}{egress_expr}")
}

fn search_hybrid(conn: &Connection, query: &MemoryQuery) -> Result<SearchResponse> {
    let t0 = Instant::now();
    let limit = query.limit.clamp(1, 50);
    let now_ts = query.now_ts.unwrap_or_else(|| Utc::now().timestamp());
    let q_vec = embed_text(&query.text);
    let fts_q = build_fts_query(&query.text);

    // 1. Scoped FTS5 BM25 retrieval (scope + egress pushed into SQL BEFORE LIMIT)
    let mut fts_ranks: HashMap<String, usize> = HashMap::new();
    let mut candidate_frames: HashMap<String, (MemoryFrame, Vec<u8>)> = HashMap::new();

    if !fts_q.is_empty() {
        let mut sql_params = vec![SqlValue::Text(fts_q)];
        let where_clause = build_scope_sql_and_params("m", query, &mut sql_params);
        sql_params.push(SqlValue::Integer(FTS_CANDIDATES as i64));
        let lim_idx = sql_params.len();
        let sql = format!(
            "SELECT m.id, m.scope_key, m.trust_group, m.gop_key, m.frame_type, m.kind, m.status,
                    m.subject, m.content, m.content_hash, m.base_frame_id, m.provenance,
                    m.egress_ceiling, m.importance, m.hits, m.valid_from, m.valid_to,
                    m.created_at, m.updated_at, m.secrets_redacted, m.embedding
             FROM frames_fts f
             JOIN frames m ON m.rowid = f.rowid
             WHERE frames_fts MATCH ?1 AND {where_clause}
             ORDER BY bm25(frames_fts), m.importance DESC
             LIMIT ?{lim_idx}"
        );
        if let Ok(mut stmt) = conn.prepare(&sql)
            && let Ok(rows) = stmt.query_map(
                rusqlite::params_from_iter(sql_params),
                row_to_frame_with_emb,
            )
        {
            for (rank, item) in rows.flatten().enumerate() {
                fts_ranks.insert(item.0.id.clone(), rank + 1);
                candidate_frames.insert(item.0.id.clone(), item);
            }
        }
    }

    // 2. Scoped exact cosine vector KNN retrieval (scope + egress pushed into SQL BEFORE LIMIT)
    {
        let mut sql_params = Vec::new();
        let where_clause = build_scope_sql_and_params("m", query, &mut sql_params);
        sql_params.push(SqlValue::Integer(VEC_FULL_SCAN_LIMIT as i64));
        let lim_idx = sql_params.len();
        let sql = format!(
            "SELECT m.id, m.scope_key, m.trust_group, m.gop_key, m.frame_type, m.kind, m.status,
                    m.subject, m.content, m.content_hash, m.base_frame_id, m.provenance,
                    m.egress_ceiling, m.importance, m.hits, m.valid_from, m.valid_to,
                    m.created_at, m.updated_at, m.secrets_redacted, m.embedding
             FROM frames m
             WHERE {where_clause}
             ORDER BY m.importance DESC, m.updated_at DESC
             LIMIT ?{lim_idx}"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(
            rusqlite::params_from_iter(sql_params),
            row_to_frame_with_emb,
        )?;
        for item in rows.flatten() {
            candidate_frames.entry(item.0.id.clone()).or_insert(item);
        }
    }

    if candidate_frames.is_empty() {
        return Ok(SearchResponse {
            hits: Vec::new(),
            abstention: AbstentionDecision {
                abstained: true,
                reason: "no_eligible_evidence".into(),
                score_scale: "rrf_fusion".into(),
                top_score: 0.0,
                threshold: query.min_fusion_score,
            },
            elapsed_ms: t0.elapsed().as_millis(),
        });
    }

    // Exact cosine similarity ranking over all eligible candidates
    let mut vec_scored: Vec<(String, f32)> = candidate_frames
        .iter()
        .map(|(id, (_, blob))| (id.clone(), dot_blob(&q_vec, blob)))
        .collect();
    vec_scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut vec_ranks: HashMap<String, (usize, f32)> = HashMap::new();
    for (idx, (id, sim)) in vec_scored.into_iter().enumerate() {
        vec_ranks.insert(id, (idx + 1, sim));
    }

    let primary_scope_keys: Vec<String> = query.scopes.iter().map(MemoryScope::to_key).collect();
    let mut scored: Vec<ScoredMemory> = Vec::with_capacity(candidate_frames.len());

    for (id, (frame, _)) in candidate_frames {
        let f_rank = fts_ranks.get(&id).copied();
        let (v_rank, cos) = vec_ranks.get(&id).copied().unwrap_or((usize::MAX, 0.0));
        // Skip zero-overlap items when query has text and neither FTS nor cosine matches
        if f_rank.is_none() && cos <= 0.05 && !query.text.trim().is_empty() {
            continue;
        }
        let rrf_fts = f_rank.map(|r| 1.0 / (RRF_K + r as f64)).unwrap_or(0.0);
        let rrf_vec = if v_rank < usize::MAX && cos > 0.05 {
            (1.0 / (RRF_K + v_rank as f64)) * (0.5 + 0.5 * (cos as f64).clamp(0.0, 1.0))
        } else {
            0.0
        };
        let fusion_score = rrf_fts + rrf_vec;

        // 4-signal relevance model: temporal recency + popularity + contextual scope + importance
        let age_days = ((now_ts - frame.updated_at).max(0) as f64) / 86_400.0;
        let temporal = 0.75 + 0.25 * (-age_days / 90.0).exp();
        let popularity = 1.0 + 0.08 * ((frame.hits.max(0) as f64) + 1.0).ln();
        let sk = frame.scope.to_key();
        let contextual = if primary_scope_keys.iter().any(|p| p == &sk) {
            if sk.starts_with("project:") {
                1.25
            } else if sk == "private" {
                1.15
            } else if sk.starts_with("workspace:") {
                1.10
            } else {
                1.05
            }
        } else {
            0.95 // cross-workspace trust-group hit
        };
        let importance = 0.65 + 0.55 * frame.importance.clamp(0.0, 1.0);
        let final_score = fusion_score * temporal * popularity * contextual * importance;

        scored.push(ScoredMemory {
            frame,
            fusion_score,
            final_score,
            fts_rank: f_rank,
            vec_rank: if v_rank < usize::MAX {
                Some(v_rank)
            } else {
                None
            },
            cosine_sim: cos,
        });
    }

    scored.sort_by(|a, b| {
        b.final_score
            .total_cmp(&a.final_score)
            .then_with(|| b.fusion_score.total_cmp(&a.fusion_score))
            .then_with(|| a.frame.id.cmp(&b.frame.id))
    });
    scored.truncate(limit);

    let top_fusion = scored.first().map(|s| s.fusion_score).unwrap_or(0.0);
    let abstained = scored.is_empty() || top_fusion < query.min_fusion_score;
    let reason = if scored.is_empty() {
        "no_matching_evidence"
    } else if abstained {
        "below_fusion_threshold"
    } else {
        "sufficient_evidence"
    };

    if !abstained {
        for hit in &scored {
            let _ = conn.execute(
                "UPDATE frames SET hits = hits + 1 WHERE id = ?1",
                params![hit.frame.id],
            );
        }
    }

    Ok(SearchResponse {
        hits: if abstained { Vec::new() } else { scored },
        abstention: AbstentionDecision {
            abstained,
            reason: reason.into(),
            score_scale: "rrf_fusion".into(),
            top_score: top_fusion,
            threshold: query.min_fusion_score,
        },
        elapsed_ms: t0.elapsed().as_millis(),
    })
}

fn list_frames_db(
    conn: &Connection,
    scope_filter: Option<&str>,
    include_inactive: bool,
    limit: usize,
) -> Result<Vec<MemoryFrame>> {
    let mut clauses = Vec::new();
    let mut sql_params: Vec<SqlValue> = Vec::new();
    if !include_inactive {
        clauses.push("status = 'active'".to_string());
    }
    if let Some(sk) = scope_filter {
        sql_params.push(SqlValue::Text(sk.to_string()));
        clauses.push(format!("scope_key = ?{}", sql_params.len()));
    }
    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    let limit_clause = if limit > 0 {
        sql_params.push(SqlValue::Integer(limit as i64));
        let lim_idx = sql_params.len();
        format!("LIMIT ?{lim_idx}")
    } else {
        String::new()
    };
    let sql = format!(
        "SELECT id, scope_key, trust_group, gop_key, frame_type, kind, status, subject, content,
                content_hash, base_frame_id, provenance, egress_ceiling, importance, hits,
                valid_from, valid_to, created_at, updated_at, secrets_redacted
         FROM frames
         {where_sql}
         ORDER BY updated_at DESC, importance DESC
         {limit_clause}"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(sql_params), row_to_frame)?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn read_stats(conn: &Connection) -> Result<MemoryStats> {
    let count_status = |st: &str| -> usize {
        conn.query_row(
            "SELECT COUNT(*) FROM frames WHERE status = ?1",
            params![st],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0) as usize
    };
    let active_relations = conn
        .query_row(
            "SELECT COUNT(*) FROM relations WHERE valid_to IS NULL",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0) as usize;
    let relation_history_count = conn
        .query_row("SELECT COUNT(*) FROM relation_history", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap_or(0) as usize;
    let lineage_edges = conn
        .query_row("SELECT COUNT(*) FROM frame_lineage", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap_or(0) as usize;
    let schema_version: u32 = conn
        .query_row("PRAGMA user_version;", [], |r| r.get(0))
        .unwrap_or(MEMORY_SCHEMA_VERSION);
    let embedder_fingerprint: String = conn
        .query_row(
            "SELECT v FROM mind_meta WHERE k = 'embedder_fingerprint'",
            [],
            |r| r.get(0),
        )
        .unwrap_or_else(|_| DEFAULT_EMBEDDER_FINGERPRINT.to_string());

    Ok(MemoryStats {
        schema_version,
        embedder_fingerprint,
        active_frames: count_status("active"),
        superseded_frames: count_status("superseded"),
        quarantined_frames: count_status("quarantined"),
        forgotten_frames: count_status("forgotten"),
        active_relations,
        relation_history_count,
        lineage_edges,
    })
}

fn build_fts_query(raw: &str) -> String {
    let tokens: Vec<String> = raw
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() >= 2)
        .take(10)
        .collect();
    if tokens.is_empty() {
        return String::new();
    }
    tokens
        .into_iter()
        .map(|t| format!("\"{t}\""))
        .collect::<Vec<_>>()
        .join(" OR ")
}

fn row_to_frame(r: &rusqlite::Row<'_>) -> rusqlite::Result<MemoryFrame> {
    Ok(MemoryFrame {
        id: r.get(0)?,
        scope: MemoryScope::from_key(&r.get::<_, String>(1)?),
        trust_group: r.get(2)?,
        gop_key: r.get(3)?,
        frame_type: FrameType::parse(&r.get::<_, String>(4)?),
        kind: FrameKind::parse(&r.get::<_, String>(5)?),
        status: FrameStatus::parse(&r.get::<_, String>(6)?),
        subject: r.get(7)?,
        content: r.get(8)?,
        content_hash: r.get(9)?,
        base_frame_id: r.get(10)?,
        provenance: Provenance::parse(&r.get::<_, String>(11)?),
        egress_ceiling: EgressCeiling::parse(&r.get::<_, String>(12)?),
        importance: r.get(13)?,
        hits: r.get(14)?,
        valid_from: r.get(15)?,
        valid_to: r.get(16)?,
        created_at: r.get(17)?,
        updated_at: r.get(18)?,
        secrets_redacted: r.get::<_, i64>(19)?.max(0) as usize,
    })
}

fn row_to_frame_with_emb(r: &rusqlite::Row<'_>) -> rusqlite::Result<(MemoryFrame, Vec<u8>)> {
    let frame = row_to_frame(r)?;
    let emb: Vec<u8> = r.get(20)?;
    Ok((frame, emb))
}

fn row_to_relation(r: &rusqlite::Row<'_>) -> rusqlite::Result<RelationRecord> {
    Ok(RelationRecord {
        id: r.get(0)?,
        scope_key: r.get(1)?,
        subject: r.get(2)?,
        predicate: r.get(3)?,
        object: r.get(4)?,
        valid_from: r.get(5)?,
        valid_to: r.get(6)?,
        confidence: r.get(7)?,
        provenance: Provenance::parse(&r.get::<_, String>(8)?),
        egress_ceiling: EgressCeiling::parse(&r.get::<_, String>(9)?),
    })
}
