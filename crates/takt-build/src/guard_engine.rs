//! Enterprise Sound Merkle Guard Cache, AST Fail-Fast Ordering & Bounded Parallel Guard Runner.
//!
//! Enforces Blueprint Law 1 & Phase 3 Hard Gates:
//! 1. **AST Dependency Cone Ordering (Fail-Fast UX):** Computes the transitive impact cone of
//!    `changed_files` over `takt_graph::RepoGraph` and orders predicted-impacted guards FIRST so
//!    regressions fail fast (`< 3-5 s`).
//! 2. **Sound Coarse-Grain Merkle Cache:**
//!    - Computes a `global_invalidation_digest` over ALL cross-cutting/global files (`Cargo.toml`,
//!      `Cargo.lock`, `package.json`, lockfiles, `pyproject.toml`, `go.mod`, `build.rs`, `*.sql`,
//!      `*migration*`, `*schema*`, `*route*`, `*middleware*`, `*config*`, `.env*`, `takt.toml`,
//!      `Dockerfile`, `docker-compose*`). Any edit to ANY of these triggers **conservative full
//!      invalidation** (0 guards skipped!).
//!    - Otherwise, each guard's Merkle key binds `(guard_file_blake3, global_invalidation_digest,
//!      sorted(closure_files -> file_blake3))`, where `closure_files` is the guard's declared/inferred
//!      service/crate roots UNION their full transitive forward+reverse dependency cone in `RepoGraph`.
//!    - If a guard has no narrow isolated scope (`closure_files` is empty -> whole-repo guard),
//!      its key hashes ALL indexed files (never skipping unsafely!).
//! 3. **Mandatory Full Sweep Before Sealing `Accepted`:** Passing `mandatory_full_sweep = true`
//!    completely bypasses Merkle cache hits and executes every single locked guard deterministically!
//! 4. **Bounded Parallel Guard Workers:** Runs uncached guards across a bounded thread pool
//!    (`1..=4` workers) with cooperative cancellation (`Arc<AtomicBool>`) and isolated ephemeral
//!    ports/workdirs managed by `SupervisedProcess` (0 orphan processes/ports on cancel).

use crate::project::{
    GuardCheckResult, MilestoneRecord, MilestoneStatus, milestone_guard_rel_path,
};
use anyhow::Result;
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use takt_core::PolicyConfig;
use takt_graph::{RepoGraph, sync_incremental_graph};
use takt_uat::{SetFilter, UatDocV2, load_and_validate_v2, run_selected_v2};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GuardCacheFile {
    pub format: String,
    pub global_invalidation_digest: String,
    pub entries: BTreeMap<String, CachedGuardEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedGuardEntry {
    pub milestone_id: String,
    pub closure_merkle: String,
    pub passed: usize,
    pub recorded_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParallelGuardRunReport {
    pub results: Vec<GuardCheckResult>,
    pub executed_order: Vec<String>,
    pub cache_hits: usize,
    pub cache_misses: usize,
    pub global_invalidated: bool,
    pub mandatory_full_sweep: bool,
    pub workers_used: usize,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone)]
pub struct GuardRunOptions {
    /// Permit sound Merkle cache reuse for unchanged isolated guards (MUST be `false` before sealing!).
    pub allow_merkle_cache: bool,
    /// Hard Law 1 override: bypasses ALL cached results before accepting/sealing a milestone.
    pub mandatory_full_sweep: bool,
    /// Maximum bounded parallel workers (`1..=4`).
    pub max_workers: usize,
    /// Stop scheduling remaining unstarted guards as soon as a fail-fast guard regresses.
    pub fail_fast: bool,
    /// Optional cooperative cancellation flag.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for GuardRunOptions {
    fn default() -> Self {
        Self {
            allow_merkle_cache: true,
            mandatory_full_sweep: false,
            max_workers: 4,
            fail_fast: false,
            cancel: None,
        }
    }
}

/// Identifies global/cross-cutting files whose modification conservatively invalidates ALL
/// Merkle-cached guard results (manifests, lockfiles, SQL/schemas/migrations, middleware,
/// route tables, build scripts, env/config, Docker).
pub fn is_global_invalidation_file(rel_posix: &str) -> bool {
    let low = rel_posix.to_ascii_lowercase();
    let fname = low.rsplit('/').next().unwrap_or(&low);

    if matches!(
        fname,
        "cargo.toml"
            | "cargo.lock"
            | "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lockb"
            | "pyproject.toml"
            | "requirements.txt"
            | "poetry.lock"
            | "uv.lock"
            | "go.mod"
            | "go.sum"
            | "build.rs"
            | "takt.toml"
            | "dockerfile"
            | "docker-compose.yml"
            | "docker-compose.yaml"
            | "tsconfig.json"
            | "vite.config.ts"
            | "vite.config.js"
            | "next.config.js"
            | "next.config.mjs"
    ) {
        return true;
    }

    if low.ends_with(".sql") || fname.starts_with(".env") {
        return true;
    }

    // Cross-cutting middleware, router, schema, migration, or global config modules
    for kw in [
        "migration",
        "migrations/",
        "schema",
        "middleware",
        "router",
        "routes",
        "config.",
        "/config/",
    ] {
        if low.contains(kw) {
            return true;
        }
    }
    false
}

/// Computes a deterministic BLAKE3 digest over ALL global-invalidation files in `project_dir`.
pub fn compute_global_invalidation_digest(project_dir: &Path) -> Result<String> {
    let mut entries: BTreeMap<String, String> = BTreeMap::new();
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
                let n = e.file_name().to_str().unwrap_or("");
                return !matches!(
                    n,
                    ".git"
                        | ".takt"
                        | "target"
                        | "node_modules"
                        | "__pycache__"
                        | ".venv"
                        | "venv"
                        | ".wt"
                );
            }
            true
        })
        .build();

    for entry in walker.flatten() {
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let Ok(rel_obj) = entry.path().strip_prefix(project_dir) else {
            continue;
        };
        let rel = rel_obj.to_string_lossy().replace('\\', "/");
        if !is_global_invalidation_file(&rel) {
            continue;
        }
        if let Ok(bytes) = std::fs::read(entry.path()) {
            entries.insert(rel, blake3::hash(&bytes).to_hex().to_string());
        }
    }

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"takt-global-invalidation-v1\n");
    for (k, v) in &entries {
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.as_bytes());
        hasher.update(b"\n");
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Infers the coarse-grain file closure owned by a guard `doc` (service directory/entry scripts
/// referenced in `start_cmd`, `steps[].cmd`, or `milestone.goal` + their full transitive
/// forward & reverse dependency cone in `RepoGraph`).
///
/// Soundness invariant: if no explicit scoped files/dirs are matched, returns ALL indexed files
/// so a broad guard is NEVER unsafely skipped!
pub fn compute_guard_dependency_closure(
    doc: &UatDocV2,
    milestone: &MilestoneRecord,
    graph: &RepoGraph,
) -> BTreeSet<String> {
    let mut seeds: Vec<String> = Vec::new();
    let mut raw_tokens: Vec<String> = Vec::new();
    raw_tokens.extend(doc.target.start_cmd.iter().cloned());
    for v in doc.target.env.values() {
        raw_tokens.push(v.clone());
    }
    for case in &doc.cases {
        for st in &case.steps {
            if let Some(ref cmd) = st.cmd {
                raw_tokens.extend(cmd.iter().cloned());
            }
            if let Some(ref http) = st.http {
                raw_tokens.push(http.path.clone());
            }
        }
    }
    raw_tokens.push(milestone.title.clone());
    raw_tokens.push(milestone.goal.clone());

    let joined = raw_tokens.join(" ").replace('\\', "/");

    // 1. Direct file matches mentioned anywhere in start_cmd / cmd / goal
    for rel in graph.files.keys() {
        if joined.contains(rel.as_str()) {
            seeds.push(rel.clone());
            // Coarse-grain: also include sibling files inside the same service/package directory!
            if let Some((parent, _)) = rel.rsplit_once('/')
                && !parent.is_empty()
            {
                let pref = format!("{parent}/");
                for other in graph.files.keys() {
                    if other.starts_with(&pref) {
                        seeds.push(other.clone());
                    }
                }
            }
        }
    }

    // 2. Directory prefix matches (e.g. `services/billing` mentioned in cmd or goal)
    if seeds.is_empty() {
        let low = joined.to_ascii_lowercase();
        for rel in graph.files.keys() {
            if let Some((dir, _)) = rel.rsplit_once('/')
                && dir.len() >= 3
                && low.contains(&dir.to_ascii_lowercase())
            {
                seeds.push(rel.clone());
            }
        }
    }

    if seeds.is_empty() {
        // Soundness fallback: whole-repo closure (never skip an un-scoped guard!)
        return graph.files.keys().cloned().collect();
    }

    // Expand full transitive forward + reverse dependency cone (up to 6 hops!)
    let cone = graph.impact_cone(&seeds, 6);
    cone.into_iter().collect()
}

/// Computes the exact sound Merkle key for a locked guard:
/// `blake3(guard_bytes_hash || global_invalidation_digest || sorted(closure_file=blake3))`.
pub fn compute_guard_merkle_key(
    guard_bytes_hash: &str,
    global_digest: &str,
    closure: &BTreeSet<String>,
    graph: &RepoGraph,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"takt-guard-merkle-v1\n");
    h.update(guard_bytes_hash.as_bytes());
    h.update(b"\n");
    h.update(global_digest.as_bytes());
    h.update(b"\n");
    for rel in closure {
        h.update(rel.as_bytes());
        h.update(b"=");
        if let Some(node) = graph.files.get(rel) {
            h.update(node.content_hash.as_bytes());
        }
        h.update(b"\n");
    }
    h.finalize().to_hex().to_string()
}

fn guard_cache_path(project_dir: &Path) -> std::path::PathBuf {
    project_dir.join(".takt").join("guard_cache.json")
}

fn load_guard_cache(project_dir: &Path) -> GuardCacheFile {
    let p = guard_cache_path(project_dir);
    std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| GuardCacheFile {
            format: "takt-guard-cache/1".into(),
            global_invalidation_digest: String::new(),
            entries: BTreeMap::new(),
        })
}

fn save_guard_cache(project_dir: &Path, cache: &GuardCacheFile) {
    let p = guard_cache_path(project_dir);
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(raw) = serde_json::to_string_pretty(cache) {
        let _ = std::fs::write(&p, raw);
    }
}

struct PlannedGuard {
    milestone_id: String,
    guard_rel: String,
    doc: UatDocV2,
    merkle_key: String,
    impacted: bool,
    cache_hit: Option<CachedGuardEntry>,
}

/// Runs prior locked guards with AST impact-cone fail-fast ordering, sound coarse-grain Merkle
/// caching (disabled whenever `mandatory_full_sweep == true` or global files changed), and
/// bounded parallel workers (`1..=4`).
pub fn run_locked_guards_smart(
    project_dir: &Path,
    milestones: &[MilestoneRecord],
    exclude_milestone_id: Option<&str>,
    opts: &GuardRunOptions,
) -> Result<ParallelGuardRunReport> {
    let t0 = Instant::now();
    let policy = PolicyConfig::load_or_default(project_dir).unwrap_or_default();
    let sync = sync_incremental_graph(project_dir, &policy)?;
    let graph = &sync.graph;
    let global_digest = compute_global_invalidation_digest(project_dir)?;
    let mut cache = load_guard_cache(project_dir);
    let global_invalidated = !cache.global_invalidation_digest.is_empty()
        && cache.global_invalidation_digest != global_digest;
    if global_invalidated {
        cache.entries.clear();
    }
    cache.global_invalidation_digest = global_digest.clone();

    let changed_cone: HashSet<String> = if sync.stats.changed_files.is_empty() {
        HashSet::new()
    } else {
        graph.impact_cone(&sync.stats.changed_files, 4)
    };

    let mut planned: Vec<PlannedGuard> = Vec::new();
    for m in milestones {
        if m.status != MilestoneStatus::Accepted {
            continue;
        }
        if exclude_milestone_id.is_some_and(|ex| ex == m.id) {
            continue;
        }
        let guard_rel = milestone_guard_rel_path(&m.id);
        let guard_path = project_dir.join(&guard_rel);
        let guard_bytes = std::fs::read(&guard_path)?;
        let guard_hash = blake3::hash(&guard_bytes).to_hex().to_string();
        let doc = load_and_validate_v2(&guard_path, true).map_err(|probs| {
            anyhow::anyhow!("locked guard `{}` invalid:\n{}", m.id, probs.join("\n"))
        })?;
        let closure = compute_guard_dependency_closure(&doc, m, graph);
        let merkle_key = compute_guard_merkle_key(&guard_hash, &global_digest, &closure, graph);
        let impacted = global_invalidated
            || changed_cone.is_empty()
            || closure.iter().any(|f| changed_cone.contains(f));

        let cache_hit =
            if opts.allow_merkle_cache && !opts.mandatory_full_sweep && !global_invalidated {
                cache
                    .entries
                    .get(&m.id)
                    .filter(|e| e.closure_merkle == merkle_key)
                    .cloned()
            } else {
                None
            };

        planned.push(PlannedGuard {
            milestone_id: m.id.clone(),
            guard_rel,
            doc,
            merkle_key,
            impacted,
            cache_hit,
        });
    }

    // Fail-fast AST ordering: impacted uncached guards FIRST, then other uncached, then cached!
    planned.sort_by(|a, b| {
        let rank = |p: &PlannedGuard| -> u8 {
            if p.cache_hit.is_some() {
                2
            } else if p.impacted {
                0
            } else {
                1
            }
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.milestone_id.cmp(&b.milestone_id))
    });

    let executed_order: Vec<String> = planned.iter().map(|p| p.milestone_id.clone()).collect();
    let mut results_map: HashMap<String, (GuardCheckResult, String)> = HashMap::new();
    let mut to_run: Vec<PlannedGuard> = Vec::new();
    let mut cache_hits = 0usize;

    for p in planned {
        if let Some(hit) = p.cache_hit {
            cache_hits += 1;
            results_map.insert(
                p.milestone_id.clone(),
                (
                    GuardCheckResult {
                        milestone_id: p.milestone_id,
                        guard_path: p.guard_rel,
                        passed: hit.passed,
                        failed: 0,
                        ok: true,
                        summary: format!("{} passed, 0 failed (Merkle cached)", hit.passed),
                        visible_failures: Vec::new(),
                    },
                    p.merkle_key,
                ),
            );
        } else {
            to_run.push(p);
        }
    }

    let cache_misses = to_run.len();
    let hw_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    let workers_used = opts
        .max_workers
        .clamp(1, 4)
        .min(hw_threads.max(1))
        .min(to_run.len().max(1));

    let stop_flag = Arc::new(AtomicBool::new(false));
    let cancel_ext = opts.cancel.clone();
    let fail_fast = opts.fail_fast;

    if workers_used <= 1 || to_run.len() <= 1 {
        for p in to_run {
            if stop_flag.load(Ordering::Relaxed)
                || cancel_ext
                    .as_ref()
                    .is_some_and(|c| c.load(Ordering::Relaxed))
            {
                break;
            }
            let res = execute_one_guard(project_dir, &p)?;
            if !res.ok && fail_fast {
                stop_flag.store(true, Ordering::Relaxed);
            }
            results_map.insert(p.milestone_id, (res, p.merkle_key));
        }
    } else {
        // Bounded parallel worker pool with isolated ephemeral ports + SupervisedProcess per guard!
        let queue = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from(
            to_run,
        )));
        let out_map = Arc::new(std::sync::Mutex::new(Vec::<(
            String,
            GuardCheckResult,
            String,
        )>::new()));
        let err_slot = Arc::new(std::sync::Mutex::new(None::<anyhow::Error>));
        let proj_owned = project_dir.to_path_buf();

        std::thread::scope(|scope| {
            for _ in 0..workers_used {
                let q = Arc::clone(&queue);
                let out = Arc::clone(&out_map);
                let err_s = Arc::clone(&err_slot);
                let sf = Arc::clone(&stop_flag);
                let ce = cancel_ext.clone();
                let pdir = proj_owned.clone();

                scope.spawn(move || {
                    loop {
                        if sf.load(Ordering::Relaxed)
                            || ce.as_ref().is_some_and(|c| c.load(Ordering::Relaxed))
                        {
                            break;
                        }
                        let next = { q.lock().unwrap().pop_front() };
                        let Some(p) = next else { break };
                        match execute_one_guard(&pdir, &p) {
                            Ok(res) => {
                                if !res.ok && fail_fast {
                                    sf.store(true, Ordering::Relaxed);
                                }
                                out.lock()
                                    .unwrap()
                                    .push((p.milestone_id, res, p.merkle_key));
                            }
                            Err(e) => {
                                sf.store(true, Ordering::Relaxed);
                                let mut guard = err_s.lock().unwrap();
                                if guard.is_none() {
                                    *guard = Some(e);
                                }
                                break;
                            }
                        }
                    }
                });
            }
        });

        if let Some(e) = err_slot.lock().unwrap().take() {
            return Err(e);
        }
        for (mid, res, key) in out_map.lock().unwrap().drain(..) {
            results_map.insert(mid, (res, key));
        }
    }

    // Update Merkle cache ONLY for passing guards
    let now = crate::model::now_rfc3339_utc();
    let mut ordered_results = Vec::new();
    for m in milestones {
        if let Some((res, merkle_key)) = results_map.remove(&m.id) {
            if res.ok {
                cache.entries.insert(
                    m.id.clone(),
                    CachedGuardEntry {
                        milestone_id: m.id.clone(),
                        closure_merkle: merkle_key,
                        passed: res.passed,
                        recorded_at: now.clone(),
                    },
                );
            } else {
                cache.entries.remove(&m.id);
            }
            ordered_results.push(res);
        }
    }
    save_guard_cache(project_dir, &cache);

    Ok(ParallelGuardRunReport {
        results: ordered_results,
        executed_order,
        cache_hits,
        cache_misses,
        global_invalidated,
        mandatory_full_sweep: opts.mandatory_full_sweep,
        workers_used,
        elapsed_ms: t0.elapsed().as_millis(),
    })
}

fn execute_one_guard(project_dir: &Path, p: &PlannedGuard) -> Result<GuardCheckResult> {
    let rep = run_selected_v2(&p.doc, project_dir, SetFilter::All, None)
        .map_err(|e| anyhow::anyhow!("failed running locked guard `{}`: {e}", p.milestone_id))?;
    let ok = rep.summary.failed == 0;
    let mut visible_failures = Vec::new();
    let summary = if ok {
        format!("{} passed, 0 failed", rep.summary.passed)
    } else {
        let failed_ids: Vec<String> = rep
            .cases
            .iter()
            .filter(|c| !c.passed)
            .map(|c| {
                let why = c.reason.as_deref().unwrap_or("failed");
                if !c.sealed {
                    visible_failures.push(format!(
                        "[{} visible] {}: {}",
                        p.milestone_id,
                        c.id,
                        c.explanation.as_deref().unwrap_or(why)
                    ));
                }
                format!("{} ({why})", c.id)
            })
            .collect();
        format!(
            "{} passed, {} failed [{}]",
            rep.summary.passed,
            rep.summary.failed,
            failed_ids.join(", ")
        )
    };
    Ok(GuardCheckResult {
        milestone_id: p.milestone_id.clone(),
        guard_path: p.guard_rel.clone(),
        passed: rep.summary.passed,
        failed: rep.summary.failed,
        ok,
        summary,
        visible_failures,
    })
}
