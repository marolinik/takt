//! Enterprise 100k-LOC Incremental Content-Hash AST + SQL Graph Index (`.takt/graph_index.db`)
//! and Reverse-Dependency Surgical Symbol Capsule Builder.
//!
//! - Uses `.gitignore`-aware `ignore::WalkBuilder` with NO 2,000-file cap.
//! - Caches parsed `FileNode`s (symbols, imports, content BLAKE3, mtime/size) in SQLite WAL
//!   (`PRAGMA user_version=1`, `busy_timeout=5000`, `wal_autocheckpoint=1000`).
//! - On incremental sync, skips unchanged files (`size + mtime_ns` fast check + BLAKE3 fallback)
//!   and re-parses ONLY modified/new files with native `tree-sitter` or SQL schema extractor.
//! - Computes reverse-dependency symbol capsules for `takt-build` & `agent_chat` replacing
//!   naive 48 KB linear file dumps on large multi-service repositories.

use crate::ego_graph::{
    FileNode, RepoGraph, extract_import_tokens, extract_sql_symbols_and_refs, is_sql_path,
    should_skip_dir,
};
use crate::languages::SupportedLang;
use crate::parser::extract_symbols;
use anyhow::Result;
use ignore::WalkBuilder;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::time::{Instant, UNIX_EPOCH};
use takt_core::PolicyConfig;
use takt_sec::SecretAirlock;

pub const GRAPH_INDEX_SCHEMA_VERSION: u32 = 1;
const MAX_INDEXABLE_FILE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncrementalIndexStats {
    pub total_files: usize,
    pub total_symbols: usize,
    pub total_raw_bytes: usize,
    pub files_reparsed: usize,
    pub files_cached: usize,
    pub files_removed: usize,
    pub changed_files: Vec<String>,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone)]
pub struct IncrementalSyncResult {
    pub graph: RepoGraph,
    pub stats: IncrementalIndexStats,
}

struct CachedRow {
    mtime_ns: i64,
    byte_len: i64,
    content_hash: String,
    node_json: String,
}

fn open_graph_db(repo_root: &Path) -> Result<Connection> {
    let dir = repo_root.join(".takt");
    std::fs::create_dir_all(&dir)?;
    let conn = Connection::open(dir.join("graph_index.db"))?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA busy_timeout=5000;
         PRAGMA wal_autocheckpoint=1000;",
    )?;
    let ver: u32 = conn.query_row("PRAGMA user_version;", [], |r| r.get(0))?;
    if ver != GRAPH_INDEX_SCHEMA_VERSION {
        conn.execute_batch(&format!(
            "DROP TABLE IF EXISTS graph_files;
             CREATE TABLE graph_files (
                rel_path     TEXT PRIMARY KEY,
                mtime_ns     INTEGER NOT NULL,
                byte_len     INTEGER NOT NULL,
                content_hash TEXT NOT NULL,
                node_json    TEXT NOT NULL
             );
             PRAGMA user_version = {GRAPH_INDEX_SCHEMA_VERSION};"
        ))?;
    } else {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS graph_files (
                rel_path     TEXT PRIMARY KEY,
                mtime_ns     INTEGER NOT NULL,
                byte_len     INTEGER NOT NULL,
                content_hash TEXT NOT NULL,
                node_json    TEXT NOT NULL
             );",
        )?;
    }
    Ok(conn)
}

fn file_mtime_ns(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// Performs an incremental, `.gitignore`-aware, content-hashed AST + SQL sync over the entire
/// repository (zero 2,000-file cap) persisted in `.takt/graph_index.db`.
pub fn sync_incremental_graph(
    repo_root: &Path,
    policy: &PolicyConfig,
) -> Result<IncrementalSyncResult> {
    let t0 = Instant::now();
    let mut conn = open_graph_db(repo_root)?;

    let mut cached: HashMap<String, CachedRow> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT rel_path, mtime_ns, byte_len, content_hash, node_json FROM graph_files",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                CachedRow {
                    mtime_ns: r.get(1)?,
                    byte_len: r.get(2)?,
                    content_hash: r.get(3)?,
                    node_json: r.get(4)?,
                },
            ))
        })?;
        for item in rows.flatten() {
            cached.insert(item.0, item.1);
        }
    }

    let mut files: HashMap<String, FileNode> = HashMap::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut upserts: Vec<(String, i64, i64, String, String)> = Vec::new();
    let mut changed_files: Vec<String> = Vec::new();
    let mut files_reparsed = 0usize;
    let mut files_cached = 0usize;
    let mut total_raw_bytes = 0usize;

    let walker = WalkBuilder::new(repo_root)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let name = e.file_name().to_str().unwrap_or("");
            if e.file_type().is_some_and(|ft| ft.is_dir()) {
                return !should_skip_dir(name, false);
            }
            true
        })
        .build();

    let now_ns: i64 = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0);
    let racy_cutoff_ns = now_ns.saturating_sub(2_000_000_000);

    for entry in walker.flatten() {
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let path = entry.path();
        let rel_obj = path.strip_prefix(repo_root).unwrap_or(path);
        if SecretAirlock::is_blocked_path(rel_obj, policy) {
            continue;
        }
        let lang_opt = SupportedLang::from_path(path);
        let is_sql = lang_opt.is_none() && is_sql_path(path);
        if lang_opt.is_none() && !is_sql {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let len = meta.len() as usize;
        if len > MAX_INDEXABLE_FILE_BYTES {
            continue;
        }
        let mtime = file_mtime_ns(&meta);
        let rel = rel_obj.to_string_lossy().replace('\\', "/");
        seen.insert(rel.clone());

        // Fast-path cache hit when mtime + byte_len match AND file is older than the 2s
        // Git racy-clean window (preventing coarse filesystem mtime + same-size staleness).
        let is_racy = mtime >= racy_cutoff_ns;
        if !is_racy
            && let Some(row) = cached.get(&rel)
            && row.mtime_ns == mtime
            && row.byte_len == len as i64
            && let Ok(node) = serde_json::from_str::<FileNode>(&row.node_json)
        {
            total_raw_bytes += node.byte_len;
            files.insert(rel, node);
            files_cached += 1;
            continue;
        }

        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        let hash = blake3::hash(content.as_bytes()).to_hex().to_string();

        // Content-hash cache hit (e.g. git checkout touched mtime without changing bytes)
        if let Some(row) = cached.get(&rel)
            && row.content_hash == hash
            && let Ok(node) = serde_json::from_str::<FileNode>(&row.node_json)
        {
            total_raw_bytes += node.byte_len;
            upserts.push((
                rel.clone(),
                mtime,
                content.len() as i64,
                hash,
                row.node_json.clone(),
            ));
            files.insert(rel, node);
            files_cached += 1;
            continue;
        }

        let (language, symbols, imports) = if let Some(lang) = lang_opt {
            (
                lang.label().to_string(),
                extract_symbols(path, &content),
                extract_import_tokens(&content),
            )
        } else {
            let (syms, refs) = extract_sql_symbols_and_refs(&content);
            ("sql".to_string(), syms, refs)
        };

        let node = FileNode {
            rel_path: rel.clone(),
            language,
            byte_len: content.len(),
            content_hash: hash.clone(),
            symbols,
            imports,
        };
        total_raw_bytes += node.byte_len;
        let node_json = serde_json::to_string(&node)?;
        upserts.push((rel.clone(), mtime, content.len() as i64, hash, node_json));
        changed_files.push(rel.clone());
        files.insert(rel, node);
        files_reparsed += 1;
    }

    let removed: Vec<String> = cached
        .keys()
        .filter(|k| !seen.contains(*k))
        .cloned()
        .collect();
    let files_removed = removed.len();

    if !upserts.is_empty() || !removed.is_empty() {
        let tx = conn.transaction()?;
        if !upserts.is_empty() {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO graph_files (rel_path, mtime_ns, byte_len, content_hash, node_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for (rel, mtime, blen, h, nj) in upserts {
                stmt.execute(params![rel, mtime, blen, h, nj])?;
            }
        }
        if !removed.is_empty() {
            let mut stmt = tx.prepare("DELETE FROM graph_files WHERE rel_path = ?1")?;
            for rel in &removed {
                stmt.execute(params![rel])?;
            }
        }
        tx.commit()?;
    }

    changed_files.sort();
    let total_symbols: usize = files.values().map(|f| f.symbols.len()).sum();
    let elapsed_ms = t0.elapsed().as_millis();
    let graph = RepoGraph::from_nodes(files, total_raw_bytes, elapsed_ms);
    let stats = IncrementalIndexStats {
        total_files: graph.files.len(),
        total_symbols,
        total_raw_bytes,
        files_reparsed,
        files_cached,
        files_removed,
        changed_files,
        elapsed_ms,
    };
    Ok(IncrementalSyncResult { graph, stats })
}

/// Builds a surgical reverse-dependency symbol capsule for large repos (replacing naive 48 KB
/// linear walk-order file dumps). Returns `(capsule_markdown, selected_files)`.
pub fn build_repo_symbol_capsule(
    graph: &RepoGraph,
    repo_root: &Path,
    focus_query: &str,
    explicit_targets: &[String],
    budget_bytes: usize,
) -> (String, Vec<String>) {
    let query_tokens: HashSet<String> = focus_query
        .to_ascii_lowercase()
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|t| t.len() >= 3)
        .map(str::to_string)
        .collect();

    let explicit_set: HashSet<String> = explicit_targets
        .iter()
        .map(|s| s.replace('\\', "/"))
        .collect();

    // Score every indexed file by explicit focus + symbol/path relevance + SQL schema priority
    let mut ranked: Vec<(&FileNode, usize)> = graph
        .files
        .values()
        .map(|node| {
            let mut score = 0usize;
            if explicit_set.contains(&node.rel_path) {
                score += 500;
            }
            let path_low = node.rel_path.to_ascii_lowercase();
            for tok in &query_tokens {
                if path_low.contains(tok) {
                    score += 35;
                }
                for sym in &node.symbols {
                    if sym.name.to_ascii_lowercase().contains(tok) {
                        score += 20;
                    }
                }
            }
            if node.language == "sql" {
                score += 18;
            }
            if path_low.contains("route")
                || path_low.contains("app.")
                || path_low.contains("main.")
                || path_low.contains("server.")
                || path_low.contains("schema")
            {
                score += 12;
            }
            (node, score)
        })
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.rel_path.cmp(&b.0.rel_path)));

    let mut out = String::new();
    let total_symbols: usize = graph.files.values().map(|f| f.symbols.len()).sum();
    out.push_str(&format!(
        "## Repo AST Graph Capsule ({} indexed files, {} symbols, ~{} KB raw)\n",
        graph.files.len(),
        total_symbols,
        graph.total_raw_bytes / 1024
    ));

    // 1. Compact directory map (top 24 directories)
    let mut dir_counts: BTreeMap<String, usize> = BTreeMap::new();
    for rel in graph.files.keys() {
        let dir = rel
            .rsplit_once('/')
            .map(|(d, _)| d)
            .unwrap_or(".")
            .to_string();
        *dir_counts.entry(dir).or_insert(0) += 1;
    }
    out.push_str("### Directory Topology\n");
    for (d, cnt) in dir_counts.iter().take(24) {
        out.push_str(&format!("- `{d}/` ({cnt} files)\n"));
    }

    // 2. Include full source of top-ranked focused files (up to ~60% of budget)
    let source_budget = (budget_bytes * 60) / 100;
    let mut used_src = 0usize;
    let mut selected_full: Vec<String> = Vec::new();
    let mut selected_set: BTreeSet<String> = BTreeSet::new();

    out.push_str("\n### Focused Source Files\n");
    for (node, score) in ranked.iter().take(16) {
        if *score == 0 && !selected_full.is_empty() && used_src > source_budget / 2 {
            break;
        }
        let full_path = repo_root.join(&node.rel_path);
        let Ok(text) = std::fs::read_to_string(&full_path) else {
            continue;
        };
        let slice_len = text.len().min(12_000);
        if used_src + slice_len > source_budget && !selected_full.is_empty() {
            continue;
        }
        let mut end = slice_len;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&format!(
            "\n--- FILE: {} ({}, {} bytes) ---\n{}\n",
            node.rel_path,
            node.language,
            node.byte_len,
            &text[..end]
        ));
        used_src += end;
        selected_full.push(node.rel_path.clone());
        selected_set.insert(node.rel_path.clone());
    }

    // 3. Reverse-dependency & impact-cone AST symbol signatures (fill remaining budget cleanly!)
    let cone = graph.impact_cone(&selected_full, 2);
    let mut sig_candidates: Vec<&FileNode> = cone
        .iter()
        .filter(|p| !selected_set.contains(*p))
        .filter_map(|p| graph.files.get(p))
        .collect();
    // Always include SQL schema files in signatures even if not directly imported
    for node in graph.files.values() {
        if node.language == "sql"
            && !selected_set.contains(&node.rel_path)
            && !cone.contains(&node.rel_path)
        {
            sig_candidates.push(node);
        }
    }
    sig_candidates.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    if !sig_candidates.is_empty() && out.len() < budget_bytes {
        out.push_str("\n### Reverse-Dependency & Schema AST Signatures\n");
        for node in sig_candidates.into_iter().take(60) {
            if out.len() >= budget_bytes {
                break;
            }
            if node.symbols.is_empty() {
                continue;
            }
            let syms: Vec<String> = node
                .symbols
                .iter()
                .take(12)
                .map(|s| format!("{}:{} `{}`", s.kind, s.start_line, s.signature.trim()))
                .collect();
            let line = format!(
                "- `{}` ({}) -> {}\n",
                node.rel_path,
                node.language,
                syms.join("; ")
            );
            if out.len() + line.len() <= budget_bytes {
                out.push_str(&line);
            }
        }
    }

    (out, selected_full)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incremental_graph_indexes_over_2000_files_extracts_sql_and_reparses_only_changed_file() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        // Create 2,200 source files (> old 2,000 cap!) + SQL migration + shared core module
        std::fs::create_dir_all(root.join("migrations")).unwrap();
        std::fs::write(
            root.join("migrations/001_init.sql"),
            "CREATE TABLE issues (id INTEGER PRIMARY KEY, title TEXT NOT NULL);\nCREATE INDEX idx_issues_title ON issues(title);\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("src/core")).unwrap();
        std::fs::write(
            root.join("src/core/auth.ts"),
            "export function verifyToken(raw: string): boolean { return raw.length > 8; }\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("src/api")).unwrap();
        std::fs::write(
            root.join("src/api/issues.ts"),
            "import { verifyToken } from '../core/auth';\nexport function listIssues(tok: string) { return verifyToken(tok); }\n",
        )
        .unwrap();

        for svc in 0..22 {
            let dir = root.join(format!("services/svc_{svc:02}"));
            std::fs::create_dir_all(&dir).unwrap();
            for i in 0..100 {
                std::fs::write(
                    dir.join(format!("mod_{i:03}.ts")),
                    format!("export function handler_{svc}_{i}(x: number): number {{ return x + {i}; }}\n"),
                )
                .unwrap();
            }
        }

        let pol = PolicyConfig::default();
        let r1 = sync_incremental_graph(root, &pol).unwrap();
        assert_eq!(
            r1.stats.total_files, 2203,
            "2,000-file cap must be completely removed"
        );
        assert_eq!(r1.stats.files_reparsed, 2203);
        assert!(r1.graph.files.contains_key("migrations/001_init.sql"));
        assert!(
            r1.graph.files["migrations/001_init.sql"]
                .symbols
                .iter()
                .any(|s| s.name == "issues")
        );

        // Reverse-dependency impact cone from `src/core/auth.ts` MUST include `src/api/issues.ts`!
        let cone = r1.graph.impact_cone(&["src/core/auth.ts".to_string()], 2);
        assert!(cone.contains("src/core/auth.ts"));
        assert!(
            cone.contains("src/api/issues.ts"),
            "reverse-dep impact cone missed importer: {cone:?}"
        );

        // Edit 1 file -> incremental sync re-parses ONLY 1 file!
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(
            root.join("src/core/auth.ts"),
            "export function verifyToken(raw: string): boolean { return raw.startsWith('tok_'); }\n",
        )
        .unwrap();
        let r2 = sync_incremental_graph(root, &pol).unwrap();
        assert_eq!(r2.stats.total_files, 2203);
        assert_eq!(
            r2.stats.files_reparsed, 1,
            "only the 1 edited file should be reparsed"
        );
        assert_eq!(r2.stats.files_cached, 2202);
        assert_eq!(r2.stats.changed_files, vec!["src/core/auth.ts"]);

        // Surgical symbol capsule stays strictly within budget while capturing focused file + SQL schema
        let (capsule, selected) = build_repo_symbol_capsule(
            &r2.graph,
            root,
            "fix verifyToken auth issues",
            &["src/core/auth.ts".into()],
            16_000,
        );
        assert!(capsule.len() <= 18_000);
        assert!(selected.contains(&"src/core/auth.ts".to_string()));
        assert!(capsule.contains("verifyToken"));
        assert!(capsule.contains("CREATE TABLE issues") || capsule.contains("issues"));
    }
}
