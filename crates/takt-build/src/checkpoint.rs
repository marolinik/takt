//! Safe `.gitignore`-Aware Content-Addressed Blob Checkpoints (`takt-build/src/checkpoint.rs`).
//!
//! Replaces the legacy 512 KB RAM `BTreeMap` snapshot in `llm_builder.rs`:
//! - Streams arbitrary-size project files (no silent >512 KB file drops!) into content-addressed
//!   `.takt/blobs/<blake3>` immutable objects — **strictly ZERO NTFS hard links** on mutable
//!   workspace files (preventing silent cross-checkpoint corruption when editors write in place!).
//! - Respects `.gitignore` via `ignore::WalkBuilder`, skipping `.git/`, `.takt/`, `target/`,
//!   `node_modules/`, `__pycache__/`, `.venv/`.
//! - Snapshots SQLite databases (`.sqlite`, `.sqlite3`, `.db`) exclusively via SQLite's online
//!   `VACUUM INTO` API (never raw byte copies of a live WAL database!).

use anyhow::{Context, Result};
use ignore::WalkBuilder;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Hard per-file safety cap (64 MiB) to avoid ingesting huge accidental model weights or ISO files.
const MAX_BLOB_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobCheckpoint {
    pub id: String,
    pub label: String,
    /// Relative POSIX path -> BLAKE3 hex digest of content stored under `.takt/blobs/<hash>`.
    pub files: BTreeMap<String, String>,
    /// SQLite databases captured safely via `VACUUM INTO` (rel path -> BLAKE3 hex digest of clean snapshot).
    #[serde(default)]
    pub sqlite_dbs: BTreeMap<String, String>,
    pub total_bytes: u64,
}

fn blobs_dir(project_dir: &Path) -> PathBuf {
    project_dir.join(".takt").join("blobs")
}

fn is_skipped_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | ".takt"
            | "target"
            | "node_modules"
            | "__pycache__"
            | ".venv"
            | "venv"
            | ".wt"
            | "dist"
            | "build"
    )
}

fn is_sqlite_sidecar(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    low.ends_with("-wal")
        || low.ends_with("-shm")
        || low.ends_with("-journal")
        || low.ends_with(".pyc")
}

fn is_sqlite_db_file(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
        return false;
    };
    if !matches!(
        ext.to_ascii_lowercase().as_str(),
        "db" | "sqlite" | "sqlite3"
    ) {
        return false;
    }
    // Check SQLite magic header `SQLite format 3\0`
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 16];
    f.read_exact(&mut magic).is_ok() && &magic == b"SQLite format 3\0"
}

fn stream_blake3(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn store_blob_copy(src: &Path, blobs: &Path, hash: &str) -> Result<()> {
    let dst = blobs.join(hash);
    if dst.is_file() {
        return Ok(());
    }
    // Write to temp then rename atomically; strictly `fs::copy` (NEVER `fs::hard_link`!)
    let tmp = blobs.join(format!("{hash}.tmp.{}", std::process::id()));
    std::fs::copy(src, &tmp).with_context(|| format!("copying blob for {}", src.display()))?;
    if std::fs::rename(&tmp, &dst).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    Ok(())
}

/// Captures a `.gitignore`-aware, content-addressed blob checkpoint with zero NTFS hard links
/// and torn-free SQLite `VACUUM INTO` database backups.
pub fn capture_blob_checkpoint(project_dir: &Path, label: &str) -> Result<BlobCheckpoint> {
    let blobs = blobs_dir(project_dir);
    std::fs::create_dir_all(&blobs)?;

    let mut files: BTreeMap<String, String> = BTreeMap::new();
    let mut sqlite_dbs: BTreeMap<String, String> = BTreeMap::new();
    let mut total_bytes = 0u64;

    let walker = WalkBuilder::new(project_dir)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_some_and(|ft| ft.is_dir()) {
                return !is_skipped_dir(e.file_name().to_str().unwrap_or(""));
            }
            true
        })
        .build();

    for entry in walker.flatten() {
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let path = entry.path();
        let Ok(rel_obj) = path.strip_prefix(project_dir) else {
            continue;
        };
        let rel = rel_obj.to_string_lossy().replace('\\', "/");
        if is_sqlite_sidecar(&rel) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.len() > MAX_BLOB_FILE_BYTES {
            continue;
        }

        if is_sqlite_db_file(path) {
            // Torn-free SQLite snapshot via `VACUUM INTO`
            let tmp_db = blobs.join(format!(
                "vacuum-{}-{}.sqlite",
                std::process::id(),
                sqlite_dbs.len()
            ));
            let _ = std::fs::remove_file(&tmp_db);
            let ok = Connection::open(path).and_then(|conn| {
                let _ = conn.execute_batch("PRAGMA busy_timeout=5000;");
                let escaped = tmp_db.to_string_lossy().replace('\'', "''");
                conn.execute_batch(&format!("VACUUM INTO '{escaped}';"))
            });
            if ok.is_ok() && tmp_db.is_file() {
                if let Ok(h) = stream_blake3(&tmp_db) {
                    let _ = store_blob_copy(&tmp_db, &blobs, &h);
                    total_bytes += std::fs::metadata(&tmp_db).map(|m| m.len()).unwrap_or(0);
                    sqlite_dbs.insert(rel, h);
                }
                let _ = std::fs::remove_file(&tmp_db);
            }
            continue;
        }

        let Ok(hash) = stream_blake3(path) else {
            continue;
        };
        store_blob_copy(path, &blobs, &hash)?;
        total_bytes += meta.len();
        files.insert(rel, hash);
    }

    let mut id_hasher = blake3::Hasher::new();
    id_hasher.update(label.as_bytes());
    for (k, v) in &files {
        id_hasher.update(k.as_bytes());
        id_hasher.update(v.as_bytes());
    }
    for (k, v) in &sqlite_dbs {
        id_hasher.update(k.as_bytes());
        id_hasher.update(v.as_bytes());
    }
    let id = format!("bchk-{}", &id_hasher.finalize().to_hex()[..16]);

    Ok(BlobCheckpoint {
        id,
        label: label.to_string(),
        files,
        sqlite_dbs,
        total_bytes,
    })
}

/// Restores workspace files & SQLite databases cleanly from a `BlobCheckpoint` (removing files
/// created since the checkpoint, restoring modified/deleted files via independent copies —
/// NEVER hard links — and removing stale `-wal`/`-shm` sidecars before restoring SQLite DBs).
pub fn restore_blob_checkpoint(project_dir: &Path, checkpoint: &BlobCheckpoint) -> Result<usize> {
    let blobs = blobs_dir(project_dir);

    // 1. Remove tracked non-ignored files that did not exist at checkpoint time
    let current = capture_blob_checkpoint(project_dir, "pre-restore-scan")?;
    for rel in current.files.keys() {
        if !checkpoint.files.contains_key(rel) && !checkpoint.sqlite_dbs.contains_key(rel) {
            let _ = std::fs::remove_file(project_dir.join(rel));
        }
    }

    let mut restored = 0usize;

    // 2. Restore regular files (skip unchanged files matching hash for instant rewind!)
    for (rel, expected_hash) in &checkpoint.files {
        if current.files.get(rel) == Some(expected_hash) {
            continue;
        }
        let blob = blobs.join(expected_hash);
        if !blob.is_file() {
            continue;
        }
        let dst = project_dir.join(rel);
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(&blob, &dst)
            .with_context(|| format!("restoring blob `{expected_hash}` to `{rel}`"))?;
        restored += 1;
    }

    // 3. Restore SQLite databases cleanly (removing stale WAL/SHM before copying clean VACUUM snapshot)
    for (rel, expected_hash) in &checkpoint.sqlite_dbs {
        let blob = blobs.join(expected_hash);
        if !blob.is_file() {
            continue;
        }
        let dst = project_dir.join(rel);
        let _ = std::fs::remove_file(format!("{}-wal", dst.display()));
        let _ = std::fs::remove_file(format!("{}-shm", dst.display()));
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(&blob, &dst)
            .with_context(|| format!("restoring sqlite snapshot `{expected_hash}` to `{rel}`"))?;
        restored += 1;
    }

    Ok(restored)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_checkpoint_handles_large_files_gitignore_sqlite_vacuum_and_no_hardlink_aliasing() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();

        // Initialize git repo so `.gitignore` rules are honored by `ignore::WalkBuilder`
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::write(dir.join(".gitignore"), "ignored_cache/\n*.tmp\n").unwrap();
        std::fs::create_dir_all(dir.join("ignored_cache")).unwrap();
        std::fs::write(dir.join("ignored_cache/skip.txt"), "do not checkpoint").unwrap();

        // 1. File > 512 KB (legacy RAM snapshot silently dropped this!)
        let big_payload = vec![b'A'; 700 * 1024];
        std::fs::write(dir.join("large_asset.txt"), &big_payload).unwrap();

        // 2. Live WAL SQLite database
        let db_path = dir.join("app.sqlite");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);
                 INSERT INTO items VALUES (1, 'before_edit');",
            )
            .unwrap();
        }

        let chk = capture_blob_checkpoint(dir, "baseline").unwrap();
        assert!(
            chk.files.contains_key("large_asset.txt"),
            ">512KB file must be checkpointed"
        );
        assert!(
            !chk.files.contains_key("ignored_cache/skip.txt"),
            ".gitignore must be honored"
        );
        assert!(
            chk.sqlite_dbs.contains_key("app.sqlite"),
            "SQLite DB must be captured via VACUUM INTO"
        );

        // Mutate BOTH the large file in-place (verifying zero hard-link corruption of the blob!)
        // AND mutate the SQLite database AND create an extra stray file.
        std::fs::write(dir.join("large_asset.txt"), vec![b'Z'; 700 * 1024]).unwrap();
        std::fs::write(dir.join("stray.txt"), "remove me on restore").unwrap();
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute("UPDATE items SET name = 'corrupted' WHERE id = 1", [])
                .unwrap();
        }

        let restored = restore_blob_checkpoint(dir, &chk).unwrap();
        assert!(restored >= 2);
        assert_eq!(
            std::fs::read(dir.join("large_asset.txt")).unwrap(),
            big_payload
        );
        assert!(!dir.join("stray.txt").exists());
        {
            let conn = Connection::open(&db_path).unwrap();
            let name: String = conn
                .query_row("SELECT name FROM items WHERE id = 1", [], |r| r.get(0))
                .unwrap();
            assert_eq!(
                name, "before_edit",
                "VACUUM INTO snapshot must restore clean DB state"
            );
        }
    }
}
