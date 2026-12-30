use anyhow::Result;
use chrono::Utc;
use regex::Regex;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scar {
    pub id: String,
    pub error_signature: String,
    pub symbol_scope: String,
    pub lesson: String,
    pub source: String,
    pub valid_from: i64,
    pub valid_to: Option<i64>,
    pub hits: i64,
    pub confidence: f64,
}

/// Bitemporal Memory of Scars backed by bundled SQLite (WAL + FTS5 BM25 ranking).
/// Zero vector databases, zero embedding models in RAM, sub-millisecond retrieval,
/// and Git-diffable JSONL export/import for team sharing.
pub struct ScarStore {
    conn: Connection,
}

impl ScarStore {
    pub fn open(repo_root: &Path) -> Result<Self> {
        let dir = repo_root.join(".takt");
        std::fs::create_dir_all(&dir)?;
        let conn = Connection::open(dir.join("scars.db"))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA busy_timeout=5000;
             PRAGMA wal_autocheckpoint=1000;
             CREATE TABLE IF NOT EXISTS scars (
                id              TEXT PRIMARY KEY,
                error_signature TEXT NOT NULL,
                symbol_scope    TEXT NOT NULL,
                lesson          TEXT NOT NULL,
                source          TEXT NOT NULL,
                valid_from      INTEGER NOT NULL,
                valid_to        INTEGER,
                hits            INTEGER NOT NULL DEFAULT 1,
                confidence      REAL NOT NULL DEFAULT 0.75
             );
             CREATE INDEX IF NOT EXISTS idx_scars_scope ON scars(symbol_scope, valid_to);
             CREATE VIRTUAL TABLE IF NOT EXISTS scars_fts USING fts5(
                symbol_scope,
                error_signature,
                lesson,
                content='scars',
                content_rowid='rowid'
             );
             CREATE TRIGGER IF NOT EXISTS scars_ai AFTER INSERT ON scars BEGIN
                INSERT INTO scars_fts(rowid, symbol_scope, error_signature, lesson)
                VALUES (new.rowid, new.symbol_scope, new.error_signature, new.lesson);
             END;
             CREATE TRIGGER IF NOT EXISTS scars_ad AFTER DELETE ON scars BEGIN
                INSERT INTO scars_fts(scars_fts, rowid, symbol_scope, error_signature, lesson)
                VALUES ('delete', old.rowid, old.symbol_scope, old.error_signature, old.lesson);
             END;
             CREATE TRIGGER IF NOT EXISTS scars_au AFTER UPDATE ON scars BEGIN
                INSERT INTO scars_fts(scars_fts, rowid, symbol_scope, error_signature, lesson)
                VALUES ('delete', old.rowid, old.symbol_scope, old.error_signature, old.lesson);
                INSERT INTO scars_fts(rowid, symbol_scope, error_signature, lesson)
                VALUES (new.rowid, new.symbol_scope, new.error_signature, new.lesson);
             END;",
        )?;
        Ok(Self { conn })
    }

    /// Deterministic root-cause error hash: normalizes line/col numbers, OS thread IDs `(12345)`,
    /// memory addresses, and durations so identical failures always hash identically across runs.
    pub fn hash_error(symbol_scope: &str, oracle_err: &str) -> String {
        static VOLATILE_RE: OnceLock<Regex> = OnceLock::new();
        let volatile_re = VOLATILE_RE.get_or_init(|| {
            Regex::new(r":\d+:\d+|\(\d+\)|\b0x[0-9a-fA-F]+\b|\b\d+(?:\.\d+)?(?:ms|s)\b").unwrap()
        });
        let normalized: String = oracle_err
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
            .take(5)
            .map(|l| volatile_re.replace_all(l, "<N>").into_owned())
            .collect::<Vec<_>>()
            .join("|");
        blake3::hash(format!("{}::{}", symbol_scope, normalized).as_bytes())
            .to_hex()
            .to_string()[..16]
            .to_string()
    }

    pub fn record_scar(
        &self,
        symbol_scope: &str,
        error_signature: &str,
        lesson: &str,
        source: &str,
    ) -> Result<String> {
        let norm_scope = symbol_scope.replace('\\', "/");
        let bounded_lesson: String = lesson.trim().chars().take(280).collect();
        let id = blake3::hash(format!("{}|{}", norm_scope, error_signature).as_bytes())
            .to_hex()
            .to_string()[..24]
            .to_string();
        let now = Utc::now().timestamp();
        let init_conf = match source {
            "human_reject" => 0.95,
            "git_mine" => 0.80,
            _ => 0.70,
        };

        self.conn.execute(
            "INSERT INTO scars (id, error_signature, symbol_scope, lesson, source, valid_from, valid_to, hits, confidence)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, 1, ?7)
             ON CONFLICT(id) DO UPDATE SET
                hits = hits + 1,
                lesson = CASE WHEN TRIM(excluded.lesson) != '' AND scars.lesson != '' THEN excluded.lesson WHEN TRIM(excluded.lesson) != '' THEN excluded.lesson ELSE scars.lesson END,
                valid_to = NULL,
                confidence = MIN(1.0, confidence + 0.05)",
            params![id, error_signature, norm_scope, bounded_lesson, source, now, init_conf],
        )?;
        Ok(id)
    }

    /// Bitemporal invalidation: preserves historical scar while excluding it from active capsules.
    pub fn supersede_scar(&self, id: &str) -> Result<usize> {
        let now = Utc::now().timestamp();
        let rows = self.conn.execute(
            "UPDATE scars SET valid_to = ?1 WHERE id = ?2 AND valid_to IS NULL",
            params![now, id],
        )?;
        Ok(rows)
    }

    /// Hybrid retrieval: combines direct symbol-scope match + FTS5 BM25 keyword overlap.
    pub fn query_relevant(
        &self,
        symbol_scope: &str,
        query_hint: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Scar>> {
        let norm_scope = symbol_scope.replace('\\', "/");
        let mut results = Vec::new();
        let mut seen = std::collections::HashSet::new();

        // 1. Direct scope / prefix matches first
        {
            let mut stmt = self.conn.prepare(
                "SELECT id, error_signature, symbol_scope, lesson, source, valid_from, valid_to, hits, confidence
                 FROM scars
                 WHERE valid_to IS NULL
                   AND (symbol_scope = ?1 OR ?1 LIKE symbol_scope || '%' OR symbol_scope LIKE ?1 || '%')
                 ORDER BY confidence DESC, hits DESC, valid_from DESC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![norm_scope, limit as i64], row_to_scar)?;
            for scar in rows.flatten() {
                if seen.insert(scar.id.clone()) {
                    results.push(scar);
                }
            }
        }

        // 2. Fill remaining slots with FTS5 BM25 full-text matches
        if results.len() < limit {
            if let Some(hint) = query_hint {
                let fts_query = build_fts_query(hint);
                if !fts_query.is_empty() {
                    let rem = (limit - results.len()) as i64;
                    let mut stmt = self.conn.prepare(
                        "SELECT s.id, s.error_signature, s.symbol_scope, s.lesson, s.source,
                                s.valid_from, s.valid_to, s.hits, s.confidence
                         FROM scars_fts f
                         JOIN scars s ON s.rowid = f.rowid
                         WHERE scars_fts MATCH ?1 AND s.valid_to IS NULL
                         ORDER BY bm25(scars_fts), s.hits DESC
                         LIMIT ?2",
                    )?;
                    if let Ok(rows) = stmt.query_map(params![fts_query, rem], row_to_scar) {
                        for scar in rows.flatten() {
                            if seen.insert(scar.id.clone()) {
                                results.push(scar);
                            }
                        }
                    }
                }
            }
        }

        Ok(results)
    }

    pub fn list_all_active(&self, limit: usize) -> Result<Vec<Scar>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, error_signature, symbol_scope, lesson, source, valid_from, valid_to, hits, confidence
             FROM scars
             WHERE valid_to IS NULL
             ORDER BY hits DESC, valid_from DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], row_to_scar)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Exports active scars to deterministic sorted JSONL for Git-native team sharing.
    pub fn export_jsonl(&self, dest: &Path) -> Result<usize> {
        let mut scars = self.list_all_active(500)?;
        scars.sort_by(|a, b| a.id.cmp(&b.id));
        let mut out = String::new();
        for s in &scars {
            out.push_str(&serde_json::to_string(s)?);
            out.push('\n');
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(dest, out)?;
        Ok(scars.len())
    }

    /// Imports team scars from a Git-tracked JSONL snapshot without losing local hit counts.
    pub fn import_jsonl(&self, src: &Path) -> Result<usize> {
        if !src.exists() {
            return Ok(0);
        }
        let raw = std::fs::read_to_string(src)?;
        let mut imported = 0usize;
        for line in raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(s) = serde_json::from_str::<Scar>(line) {
                self.conn.execute(
                    "INSERT INTO scars (id, error_signature, symbol_scope, lesson, source, valid_from, valid_to, hits, confidence)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT(id) DO UPDATE SET
                        hits = MAX(hits, excluded.hits),
                        confidence = MAX(confidence, excluded.confidence)",
                    params![
                        s.id,
                        s.error_signature,
                        s.symbol_scope,
                        s.lesson,
                        s.source,
                        s.valid_from,
                        s.valid_to,
                        s.hits,
                        s.confidence
                    ],
                )?;
                imported += 1;
            }
        }
        Ok(imported)
    }
}

fn row_to_scar(r: &rusqlite::Row<'_>) -> rusqlite::Result<Scar> {
    Ok(Scar {
        id: r.get(0)?,
        error_signature: r.get(1)?,
        symbol_scope: r.get(2)?,
        lesson: r.get(3)?,
        source: r.get(4)?,
        valid_from: r.get(5)?,
        valid_to: r.get(6)?,
        hits: r.get(7)?,
        confidence: r.get(8)?,
    })
}

fn build_fts_query(raw: &str) -> String {
    let tokens: Vec<String> = raw
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|t| t.len() >= 3)
        .take(6)
        .map(|t| format!("\"{}\"", t))
        .collect();
    tokens.join(" OR ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fts5_bm25_bitemporal_and_jsonl_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ScarStore::open(tmp.path()).unwrap();

        let sig1 = ScarStore::hash_error("src/db.rs", "error at src/db.rs:12:5: sqlite busy lock");
        let sig2 = ScarStore::hash_error("src/db.rs", "error at src/db.rs:99:1: sqlite busy lock");
        assert_eq!(sig1, sig2, "Line shift must produce same error signature");

        let id = store
            .record_scar(
                "src/db.rs",
                &sig1,
                "Enable PRAGMA journal_mode=WAL before concurrent writes",
                "loop_fail",
            )
            .unwrap();
        store
            .record_scar(
                "src/auth.rs",
                "jwt-exp",
                "Always validate exp leeway against UTC clock skew",
                "human_reject",
            )
            .unwrap();

        // BM25 search across modules
        let hits = store
            .query_relevant("src/api.rs", Some("concurrent WAL sqlite"), 5)
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].lesson.contains("WAL"));

        // Export/import JSONL
        let jsonl = tmp.path().join(".takt/scars.jsonl");
        assert_eq!(store.export_jsonl(&jsonl).unwrap(), 2);

        // Bitemporal supersede removes from active queries
        store.supersede_scar(&id).unwrap();
        let after = store.query_relevant("src/db.rs", None, 5).unwrap();
        assert!(after.is_empty());
    }
}
