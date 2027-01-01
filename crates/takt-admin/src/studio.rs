//! Real Workspace Studio backend services for `takt admin`:
//! - Folder browser (disk navigation + drives + git/project detection)
//! - Project file explorer (recursive tree + safe file viewer)
//! - Real Git integration (`status`, `diff`, `log`, `init`, `commit`)
//! - Real live job registry streaming AI milestone builds, repo tests, and `takt_engine::run_loop`

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use takt_build::{LiveLogEvent, make_build_id, now_rfc3339_utc, takt_uat};
use takt_sandbox::SupervisedProcess;

const MAX_TREE_FILES: usize = 400;
const MAX_READ_BYTES: usize = 200 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveJob {
    pub id: String,
    pub kind: String,
    pub target: String,
    pub status: String, // "running" | "succeeded" | "failed"
    pub started_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    pub events: Vec<LiveLogEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

#[derive(Default)]
pub struct JobRegistry {
    inner: Mutex<HashMap<String, LiveJob>>,
    cancels: Mutex<HashMap<String, Arc<AtomicBool>>>,
    events: Mutex<Option<Arc<crate::events::EventBus>>>,
}

impl JobRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn with_event_bus(bus: Arc<crate::events::EventBus>) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(HashMap::new()),
            cancels: Mutex::new(HashMap::new()),
            events: Mutex::new(Some(bus)),
        })
    }

    fn emit(&self, kind: &str, payload: Value) {
        if let Some(bus) = self.events.lock().unwrap().as_ref() {
            bus.publish(kind, payload);
        }
    }

    pub fn start(
        &self,
        kind: &str,
        target: impl Into<String>,
        initial_msg: impl Into<String>,
    ) -> String {
        let target_s = target.into();
        let initial_s = initial_msg.into();
        let id = make_build_id(&format!("{kind}-{target_s}"));
        let now = now_rfc3339_utc();
        let first_ev = LiveLogEvent::new("start", initial_s, None);
        let job = LiveJob {
            id: id.clone(),
            kind: kind.to_string(),
            target: target_s.clone(),
            status: "running".to_string(),
            started_at: now,
            finished_at: None,
            events: vec![first_ev.clone()],
            summary: None,
        };
        self.inner.lock().unwrap().insert(id.clone(), job);
        self.cancels
            .lock()
            .unwrap()
            .insert(id.clone(), Arc::new(AtomicBool::new(false)));
        self.emit(
            "job_start",
            json!({ "job_id": id, "kind": kind, "target": target_s, "event": first_ev }),
        );
        id
    }

    pub fn cancel_token(&self, id: &str) -> Option<Arc<AtomicBool>> {
        self.cancels.lock().unwrap().get(id).cloned()
    }

    pub fn cancel(&self, id: &str) -> bool {
        let Some(flag) = self.cancels.lock().unwrap().get(id).cloned() else {
            return false;
        };
        flag.store(true, Ordering::Relaxed);
        self.push(
            id,
            LiveLogEvent::new(
                "cancelled",
                "Stop requested — halting after current step...",
                None,
            ),
        );
        true
    }

    pub fn push(&self, id: &str, ev: LiveLogEvent) {
        let ev_clone = ev.clone();
        if let Some(job) = self.inner.lock().unwrap().get_mut(id) {
            job.events.push(ev);
        }
        self.emit("job_event", json!({ "job_id": id, "event": ev_clone }));
    }

    pub fn finish(&self, id: &str, ok: bool, summary: impl Into<String>) {
        let sum_s = summary.into();
        let status = if ok { "succeeded" } else { "failed" };
        if let Some(job) = self.inner.lock().unwrap().get_mut(id) {
            job.status = status.to_string();
            job.finished_at = Some(now_rfc3339_utc());
            job.summary = Some(sum_s.clone());
        }
        self.cancels.lock().unwrap().remove(id);
        self.emit(
            "job_finish",
            json!({ "job_id": id, "ok": ok, "status": status, "summary": sum_s }),
        );
    }

    pub fn get(&self, id: &str) -> Option<LiveJob> {
        self.inner.lock().unwrap().get(id).cloned()
    }

    pub fn list(&self) -> Vec<LiveJob> {
        let mut items: Vec<LiveJob> = self.inner.lock().unwrap().values().cloned().collect();
        items.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        items.truncate(30);
        items
    }
}

// ---------------------------------------------------------------------------
// Real Folder Browser & File Explorer
// ---------------------------------------------------------------------------

fn available_drives() -> Vec<String> {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetLogicalDrives() -> u32;
            fn GetDriveTypeA(lp_root_path_name: *const u8) -> u32;
        }
        const DRIVE_REMOVABLE: u32 = 2;
        const DRIVE_FIXED: u32 = 3;
        let mask = unsafe { GetLogicalDrives() };
        let mut out = Vec::new();
        for i in 0..26u32 {
            if (mask & (1 << i)) != 0 {
                let letter = (b'A' + i as u8) as char;
                let c_root = format!("{letter}:\\\0");
                let dtype = unsafe { GetDriveTypeA(c_root.as_ptr()) };
                if dtype == DRIVE_FIXED || dtype == DRIVE_REMOVABLE {
                    out.push(format!("{letter}:\\"));
                }
            }
        }
        out
    }
    #[cfg(not(windows))]
    {
        vec!["/".to_string()]
    }
}

fn fast_detect_project(dir: &Path) -> (&'static str, &'static str) {
    if dir.join("Cargo.toml").is_file() {
        ("Rust / Cargo", "cargo test")
    } else if dir.join("package.json").is_file() {
        ("Node / TypeScript", "npm test")
    } else if dir.join("pyproject.toml").is_file()
        || dir.join("pytest.ini").is_file()
        || dir.join("requirements.txt").is_file()
    {
        ("Python", "pytest")
    } else if dir.join("go.mod").is_file() {
        ("Go", "go test ./...")
    } else {
        ("Workspace Folder", "")
    }
}

pub fn browse_directory(path: &Path) -> Result<Value> {
    if !path.is_dir() {
        bail!("folder does not exist: {}", path.display());
    }
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let clean_path = strip_unc_prefix(&canon);
    let parent = Path::new(&clean_path)
        .parent()
        .map(|p| p.to_string_lossy().to_string());

    let mut folders = Vec::new();
    let mut files = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&canon) {
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name().to_string_lossy().to_ascii_lowercase());
        for entry in entries {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                if name == "System Volume Information" || name == "$RECYCLE.BIN" {
                    continue;
                }
                let is_git = p.join(".git").exists();
                let is_takt_project = p
                    .join(".takt")
                    .join("project")
                    .join("project.json")
                    .exists();
                let has_takt_build = p.join(".takt").join("build").is_dir();
                folders.push(json!({
                    "name": name,
                    "path": strip_unc_prefix(&p),
                    "is_git": is_git,
                    "is_takt_project": is_takt_project,
                    "has_takt_build": has_takt_build,
                }));
            } else if meta.is_file() {
                files.push(json!({
                    "name": name,
                    "size": meta.len(),
                }));
            }
        }
    }

    let (project_kind, suggested_oracle) = fast_detect_project(&canon);
    Ok(json!({
        "path": clean_path,
        "parent": parent,
        "drives": available_drives(),
        "is_git": canon.join(".git").exists(),
        "is_takt_project": canon.join(".takt").join("project").join("project.json").exists(),
        "project_kind": project_kind,
        "suggested_oracle": suggested_oracle,
        "folders": folders,
        "files": files,
    }))
}

pub fn strip_unc_prefix(p: &Path) -> String {
    let s = p.to_string_lossy();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

fn is_skipped_dir_name(name: &str) -> bool {
    matches!(
        name,
        ".git" | "target" | "node_modules" | "__pycache__" | ".venv" | ".wt" | "dist" | "build"
    )
}

pub fn read_file_tree(dir: &Path) -> Result<Value> {
    if !dir.is_dir() {
        bail!("directory not found: {}", dir.display());
    }
    let git_map = git_porcelain_map(dir);
    let mut items = Vec::new();
    collect_tree_rec(dir, dir, &git_map, &mut items);
    Ok(json!({
        "dir": strip_unc_prefix(dir),
        "truncated": items.len() >= MAX_TREE_FILES,
        "files": items,
    }))
}

fn collect_tree_rec(
    root: &Path,
    cur: &Path,
    git_map: &HashMap<String, String>,
    out: &mut Vec<Value>,
) {
    if out.len() >= MAX_TREE_FILES {
        return;
    }
    let Ok(rd) = std::fs::read_dir(cur) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by(|a, b| {
        let a_dir = a.file_type().map(|t| t.is_dir()).unwrap_or(false);
        let b_dir = b.file_type().map(|t| t.is_dir()).unwrap_or(false);
        b_dir.cmp(&a_dir).then_with(|| {
            a.file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .cmp(&b.file_name().to_string_lossy().to_ascii_lowercase())
        })
    });

    for entry in entries {
        if out.len() >= MAX_TREE_FILES {
            return;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let path = entry.path();
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_dir() {
            if is_skipped_dir_name(&name) {
                continue;
            }
            // Allow showing `.takt/project/guards` & `milestones` metadata cleanly, skip internal scratch dirs
            if name == "shadow" || name == "undo" || name == "preview-data" {
                continue;
            }
            collect_tree_rec(root, &path, git_map, out);
        } else if ft.is_file() {
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            let low = rel_s.to_ascii_lowercase();
            // Never expose raw sealed test files (takt-uat/1 `/sealed/` or takt-uat/2
            // `.takt/project/milestones/*.uat.json` and `.takt/project/guards/*.uat.json`)!
            if low.contains("/sealed/")
                || low.starts_with(".takt/project/milestones/")
                || low.starts_with(".takt/project/guards/")
                || (low.starts_with(".takt/") && low.ends_with(".uat.json"))
            {
                continue;
            }
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            let git_status = git_map.get(&rel_s).cloned().unwrap_or_default();
            out.push(json!({
                "path": rel_s,
                "size": size,
                "git_status": git_status,
            }));
        }
    }
}

pub fn read_safe_file(dir: &Path, rel_path: &str) -> Result<Value> {
    let clean = rel_path.trim().replace('\\', "/");
    let low = clean.to_ascii_lowercase();
    if clean.is_empty()
        || clean.starts_with('/')
        || clean.contains(':')
        || clean.split('/').any(|s| s == "..")
        || low.contains("/sealed/")
        || low.starts_with(".takt/project/milestones/")
        || low.starts_with(".takt/project/guards/")
        || (low.starts_with(".takt/") && low.ends_with(".uat.json"))
    {
        bail!("invalid or restricted file path `{rel_path}`");
    }
    let canon_dir = std::fs::canonicalize(dir).with_context(|| "invalid base dir")?;
    let target = canon_dir.join(&clean);
    let canon_target =
        std::fs::canonicalize(&target).with_context(|| format!("file not found: `{clean}`"))?;
    if !canon_target.starts_with(&canon_dir) {
        bail!("path escapes project directory");
    }
    let bytes = std::fs::read(&canon_target)?;
    let truncated = bytes.len() > MAX_READ_BYTES;
    let slice = &bytes[..bytes.len().min(MAX_READ_BYTES)];
    let is_binary = slice.iter().take(4096).any(|&b| b == 0);
    if is_binary {
        return Ok(json!({
            "path": clean,
            "size": bytes.len(),
            "binary": true,
            "truncated": false,
            "content": "(binary file)",
        }));
    }
    let content = String::from_utf8_lossy(slice).to_string();
    Ok(json!({
        "path": clean,
        "size": bytes.len(),
        "binary": false,
        "truncated": truncated,
        "content": content,
    }))
}

pub fn write_safe_file(dir: &Path, rel_path: &str, content: &str) -> Result<Value> {
    let clean = rel_path.trim().replace('\\', "/");
    if clean.is_empty()
        || clean.starts_with('/')
        || clean.contains(':')
        || clean.split('/').any(|s| s == "..")
        || clean == ".takt"
        || clean.starts_with(".takt/")
        || clean == ".git"
        || clean.starts_with(".git/")
        || clean.contains("/sealed/")
    {
        bail!("cannot write restricted or protected path `{rel_path}`");
    }
    let canon_dir = std::fs::canonicalize(dir).with_context(|| "invalid base dir")?;
    let target = canon_dir.join(&clean);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
        let canon_parent = std::fs::canonicalize(parent)?;
        if !canon_parent.starts_with(&canon_dir) {
            bail!("path escapes project directory");
        }
    }
    std::fs::write(&target, content.as_bytes())?;
    Ok(json!({
        "ok": true,
        "path": clean,
        "size": content.len(),
    }))
}

// ---------------------------------------------------------------------------
// Real Git Integration
// ---------------------------------------------------------------------------

fn run_git(dir: &Path, args: &[&str]) -> Result<(i32, String, String)> {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| "failed to run `git` (is Git installed on PATH?)")?;
    Ok((
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    ))
}

fn git_porcelain_map(dir: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    // Scope strictly to `dir` (`-- .`) and omit `-uall` so huge untracked folders never hang git.
    let Ok((code, stdout, _)) = run_git(dir, &["status", "--porcelain=v1", "--", "."]) else {
        return map;
    };
    if code != 0 {
        return map;
    }
    for line in stdout.lines() {
        if line.len() < 4 {
            continue;
        }
        let status = line[..2].trim().to_string();
        let path = line[3..].trim().trim_matches('"').replace('\\', "/");
        if !path.is_empty() {
            map.insert(path, status);
        }
    }
    map
}

pub fn git_status_report(dir: &Path) -> Result<Value> {
    if !dir.is_dir() {
        bail!("directory does not exist: {}", dir.display());
    }
    // Check if `dir` itself (or a legitimate repo root) is a git work tree without walking above TEMP.
    let Ok((code, inside, _)) = run_git(dir, &["rev-parse", "--is-inside-work-tree"]) else {
        return Ok(json!({
            "git_available": false,
            "is_repo": false,
            "dir": strip_unc_prefix(dir),
        }));
    };
    if code != 0 || inside.trim() != "true" {
        return Ok(json!({
            "git_available": true,
            "is_repo": false,
            "dir": strip_unc_prefix(dir),
            "branch": null,
            "dirty_files": [],
            "commits": [],
        }));
    }

    let branch = run_git(dir, &["rev-parse", "--abbrev-ref", "HEAD"])
        .ok()
        .filter(|(c, _, _)| *c == 0)
        .map(|(_, s, _)| s.trim().to_string())
        .or_else(|| {
            run_git(dir, &["symbolic-ref", "--short", "HEAD"])
                .ok()
                .filter(|(c, _, _)| *c == 0)
                .map(|(_, s, _)| s.trim().to_string())
        })
        .unwrap_or_else(|| "main (no commits yet)".to_string());

    let mut dirty_files = Vec::new();
    if let Ok((0, st_out, _)) = run_git(dir, &["status", "--porcelain=v1", "--", "."]) {
        for line in st_out.lines() {
            if line.len() < 4 {
                continue;
            }
            let code_s = line[..2].trim().to_string();
            let path = line[3..].trim().trim_matches('"').replace('\\', "/");
            if !path.is_empty() {
                dirty_files.push(json!({ "code": code_s, "path": path }));
            }
        }
    }

    let mut commits = Vec::new();
    if let Ok((0, log_out, _)) = run_git(dir, &["log", "-n", "15", "--pretty=format:%h\t%cr\t%s"]) {
        for line in log_out.lines() {
            let mut parts = line.splitn(3, '\t');
            let hash = parts.next().unwrap_or("").trim();
            let age = parts.next().unwrap_or("").trim();
            let subject = parts.next().unwrap_or("").trim();
            if !hash.is_empty() {
                commits.push(json!({ "hash": hash, "age": age, "subject": subject }));
            }
        }
    }

    Ok(json!({
        "git_available": true,
        "is_repo": true,
        "dir": strip_unc_prefix(dir),
        "branch": branch,
        "dirty_files": dirty_files,
        "commits": commits,
    }))
}

pub fn git_diff_report(dir: &Path, file: Option<&str>) -> Result<Value> {
    if !dir.is_dir() {
        bail!("directory does not exist");
    }
    let has_head = run_git(dir, &["rev-parse", "--verify", "HEAD"])
        .map(|(c, _, _)| c == 0)
        .unwrap_or(false);

    let mut diff_text = String::new();
    if let Some(f) = file.filter(|s| !s.trim().is_empty()) {
        let clean = f.trim().replace('\\', "/");
        if clean.starts_with('/') || clean.split('/').any(|s| s == "..") {
            bail!("invalid file path");
        }
        let args: Vec<&str> = if has_head {
            vec!["diff", "HEAD", "--", &clean]
        } else {
            vec!["diff", "--", &clean]
        };
        if let Ok((_, out, _)) = run_git(dir, &args) {
            diff_text.push_str(&out);
        }
        // If empty, check if it's an untracked new file and synthesize a `+` diff preview!
        if diff_text.trim().is_empty() {
            let full = dir.join(&clean);
            if full.is_file()
                && let Ok(content) = std::fs::read_to_string(&full)
            {
                diff_text.push_str(&format!("--- /dev/null\n+++ b/{clean}\n"));
                for line in content.lines().take(400) {
                    diff_text.push('+');
                    diff_text.push_str(line);
                    diff_text.push('\n');
                }
            }
        }
    } else {
        let args = if has_head {
            vec!["diff", "HEAD"]
        } else {
            vec!["diff"]
        };
        if let Ok((_, out, _)) = run_git(dir, &args) {
            diff_text.push_str(&out);
        }
        // Append preview of untracked files (up to 5) so brand-new AI files show in diff!
        let status_map = git_porcelain_map(dir);
        let mut untracked: Vec<String> = status_map
            .into_iter()
            .filter(|(p, st)| st == "??" && !p.starts_with(".takt/"))
            .map(|(p, _)| p)
            .collect();
        untracked.sort();
        for rel in untracked.into_iter().take(5) {
            let full = dir.join(&rel);
            if full.is_file()
                && let Ok(content) = std::fs::read_to_string(&full)
            {
                diff_text.push_str(&format!("\n--- /dev/null\n+++ b/{rel}\n"));
                for line in content.lines().take(120) {
                    diff_text.push('+');
                    diff_text.push_str(line);
                    diff_text.push('\n');
                }
            }
        }
    }

    if diff_text.len() > MAX_READ_BYTES {
        diff_text.truncate(MAX_READ_BYTES);
        diff_text.push_str("\n... [diff truncated]\n");
    }
    Ok(json!({
        "dir": strip_unc_prefix(dir),
        "file": file,
        "diff": diff_text,
    }))
}

pub fn git_init_repo(dir: &Path) -> Result<Value> {
    if !dir.is_dir() {
        bail!("directory does not exist");
    }
    let (code, stdout, stderr) = run_git(dir, &["init"])?;
    if code != 0 {
        bail!("git init failed: {stderr}");
    }
    Ok(json!({
        "ok": true,
        "output": stdout.trim(),
    }))
}

pub fn git_commit_all(dir: &Path, message: &str) -> Result<Value> {
    if !dir.is_dir() {
        bail!("directory does not exist");
    }
    let msg = message.trim();
    if msg.is_empty() {
        bail!("commit message cannot be empty");
    }
    let (c_add, _, e_add) = run_git(dir, &["add", "-A"])?;
    if c_add != 0 {
        bail!("git add failed: {e_add}");
    }
    let (c_com, out_com, err_com) = run_git(dir, &["commit", "-m", msg])?;
    if c_com != 0 {
        let combined = format!("{out_com} {err_com}");
        bail!("git commit failed: {}", combined.trim());
    }
    let hash = run_git(dir, &["rev-parse", "--short", "HEAD"])
        .ok()
        .map(|(_, s, _)| s.trim().to_string())
        .unwrap_or_default();
    Ok(json!({
        "ok": true,
        "hash": hash,
        "output": out_com.trim(),
    }))
}

pub fn git_revert_all(dir: &Path) -> Result<Value> {
    if !dir.is_dir() {
        bail!("directory does not exist");
    }
    let (hc, _, _) = run_git(dir, &["rev-parse", "--verify", "HEAD"])?;
    if hc != 0 {
        bail!("no commit exists yet to revert to");
    }
    let (code, stdout, stderr) = run_git(dir, &["checkout", "--", "."])?;
    if code != 0 {
        bail!("git checkout failed: {stderr}");
    }
    Ok(json!({
        "ok": true,
        "output": stdout.trim(),
    }))
}

fn is_safe_git_ref(name: &str) -> bool {
    let s = name.trim();
    !s.is_empty()
        && s.len() <= 80
        && !s.starts_with('-')
        && !s.contains("..")
        && !s.contains(' ')
        && !s.contains('\t')
        && !s.contains('\n')
        && !s.contains('\r')
        && !s.contains('\\')
        && !s.ends_with('/')
        && !s.ends_with(".lock")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
}

pub fn git_branches_and_worktrees(dir: &Path) -> Result<Value> {
    if !dir.is_dir() {
        bail!("directory does not exist");
    }
    let current = run_git(dir, &["rev-parse", "--abbrev-ref", "HEAD"])
        .ok()
        .filter(|(c, _, _)| *c == 0)
        .map(|(_, s, _)| s.trim().to_string())
        .unwrap_or_default();

    let mut branches = Vec::new();
    if let Ok((0, out, _)) = run_git(dir, &["branch", "--format=%(refname:short)"]) {
        for line in out.lines() {
            let b = line.trim();
            if !b.is_empty() {
                branches.push(json!({
                    "name": b,
                    "current": b == current,
                }));
            }
        }
    }

    let mut remotes = Vec::new();
    if let Ok((0, out, _)) = run_git(dir, &["remote"]) {
        for line in out.lines() {
            let r = line.trim();
            if !r.is_empty() {
                remotes.push(r.to_string());
            }
        }
    }

    let mut worktrees = Vec::new();
    if let Ok((0, out, _)) = run_git(dir, &["worktree", "list", "--porcelain"]) {
        let mut cur_path: Option<String> = None;
        let mut cur_branch: Option<String> = None;
        for line in out.lines().chain(std::iter::once("")) {
            if line.trim().is_empty() {
                if let Some(p) = cur_path.take() {
                    worktrees.push(json!({
                        "path": p,
                        "branch": cur_branch.take().unwrap_or_else(|| "detached".into()),
                    }));
                }
            } else if let Some(p) = line.strip_prefix("worktree ") {
                cur_path = Some(p.trim().to_string());
            } else if let Some(b) = line.strip_prefix("branch refs/heads/") {
                cur_branch = Some(b.trim().to_string());
            }
        }
    }

    Ok(json!({
        "ok": true,
        "current": current,
        "branches": branches,
        "remotes": remotes,
        "worktrees": worktrees,
    }))
}

pub fn git_checkout_branch(dir: &Path, branch: &str, create: bool) -> Result<Value> {
    if !dir.is_dir() {
        bail!("directory does not exist");
    }
    let clean = branch.trim();
    if !is_safe_git_ref(clean) {
        bail!("invalid branch name `{branch}`");
    }
    let args: Vec<&str> = if create {
        vec!["checkout", "-b", clean]
    } else {
        vec!["checkout", clean]
    };
    let (code, stdout, stderr) = run_git(dir, &args)?;
    if code != 0 {
        bail!(
            "git checkout failed: {}",
            format!("{stdout} {stderr}").trim()
        );
    }
    Ok(json!({
        "ok": true,
        "branch": clean,
        "created": create,
        "output": format!("{stdout}\n{stderr}").trim(),
    }))
}

pub fn git_create_worktree(dir: &Path, branch: &str, custom_path: Option<&str>) -> Result<Value> {
    if !dir.is_dir() {
        bail!("directory does not exist");
    }
    let clean_branch = branch.trim();
    if !is_safe_git_ref(clean_branch) {
        bail!("invalid branch name `{branch}`");
    }
    let safe_dir_name = clean_branch.replace('/', "-");
    let wt_path = match custom_path.map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => PathBuf::from(p),
        None => dir.join(".wt").join(&safe_dir_name),
    };
    if let Some(parent) = wt_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let wt_str = wt_path.to_string_lossy().to_string();
    // Check if branch already exists; if so attach it, otherwise create `-b`
    let branch_exists = run_git(
        dir,
        &[
            "show-ref",
            "--verify",
            "--quiet",
            &format!("refs/heads/{clean_branch}"),
        ],
    )
    .map(|(c, _, _)| c == 0)
    .unwrap_or(false);
    let args: Vec<&str> = if branch_exists {
        vec!["worktree", "add", &wt_str, clean_branch]
    } else {
        vec!["worktree", "add", "-b", clean_branch, &wt_str]
    };
    let (code, stdout, stderr) = run_git(dir, &args)?;
    if code != 0 {
        bail!(
            "git worktree add failed: {}",
            format!("{stdout} {stderr}").trim()
        );
    }
    Ok(json!({
        "ok": true,
        "branch": clean_branch,
        "path": strip_unc_prefix(&wt_path),
        "output": format!("{stdout}\n{stderr}").trim(),
    }))
}

pub fn git_push_branch(
    dir: &Path,
    remote: &str,
    branch: Option<&str>,
    confirmed: bool,
) -> Result<Value> {
    if !confirmed {
        bail!("git push requires explicit confirmation (`confirmed: true`)");
    }
    if !dir.is_dir() {
        bail!("directory does not exist");
    }
    let clean_remote = remote.trim();
    if !is_safe_git_ref(clean_remote) {
        bail!("invalid remote `{remote}`");
    }
    let target_branch = match branch.map(str::trim).filter(|s| !s.is_empty()) {
        Some(b) => {
            if !is_safe_git_ref(b) {
                bail!("invalid branch `{b}`");
            }
            b.to_string()
        }
        None => {
            let (c, out, _) = run_git(dir, &["rev-parse", "--abbrev-ref", "HEAD"])?;
            if c != 0 || out.trim().is_empty() || out.trim() == "HEAD" {
                bail!("cannot determine current branch to push");
            }
            out.trim().to_string()
        }
    };
    // Strictly NEVER --force!
    let (code, stdout, stderr) = run_git(dir, &["push", "-u", clean_remote, &target_branch])?;
    if code != 0 {
        bail!("git push failed: {}", format!("{stdout} {stderr}").trim());
    }
    Ok(json!({
        "ok": true,
        "remote": clean_remote,
        "branch": target_branch,
        "output": format!("{stdout}\n{stderr}").trim(),
    }))
}

pub fn git_create_pr(
    dir: &Path,
    title: &str,
    base: &str,
    body: &str,
    confirmed: bool,
) -> Result<Value> {
    if !confirmed {
        bail!("opening a Pull Request requires explicit confirmation (`confirmed: true`)");
    }
    let clean_title = title.trim();
    let clean_base = base.trim();
    if clean_title.is_empty() {
        bail!("PR title cannot be empty");
    }
    if !is_safe_git_ref(clean_base) {
        bail!("invalid base branch `{base}`");
    }
    let mut full_body = body.trim().to_string();
    if let Ok(ver) = takt_build::verify_project_proof(dir)
        && ver.valid
    {
        full_body.push_str(&format!(
            "\n\n---\n### TAKT Signed Proof Receipt\n- **Status:** VERIFIED (`takt-proof/3`, Ed25519)\n- **Signing Key ID:** `{}`\n- **Public Key:** `{}`\n- **Locked Guards Verified:** {}\n- **Replay locally:** `takt verify . --pubkey {}`\n",
            ver.key_id, ver.public_key_hex, ver.guards_verified, ver.public_key_hex
        ));
    }
    let out = Command::new("gh")
        .args([
            "pr",
            "create",
            "--title",
            clean_title,
            "--base",
            clean_base,
            "--body",
            &full_body,
        ])
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .with_context(
            || "failed running `gh pr create` (is GitHub CLI `gh` installed and authenticated?)",
        )?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if !out.status.success() {
        bail!(
            "gh pr create failed: {}",
            format!("{stdout} {stderr}").trim()
        );
    }
    Ok(json!({
        "ok": true,
        "url": stdout.trim(),
    }))
}

/// Runs an arbitrary test command inside `dir` synchronously and captures output for live log display.
pub fn run_workspace_test_cmd(dir: &Path, cmd_str: &str) -> Result<(i32, String)> {
    let trimmed = cmd_str.trim();
    if trimmed.is_empty() {
        bail!("test command cannot be empty");
    }
    #[cfg(windows)]
    let out = {
        use std::os::windows::process::CommandExt;
        Command::new("cmd")
            .arg("/C")
            .raw_arg(trimmed)
            .current_dir(dir)
            .env("NO_COLOR", "1")
            .env("CARGO_TERM_COLOR", "never")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .with_context(|| format!("failed to run `{trimmed}`"))?
    };
    #[cfg(not(windows))]
    let out = Command::new("sh")
        .args(["-c", trimmed])
        .current_dir(dir)
        .env("NO_COLOR", "1")
        .env("CARGO_TERM_COLOR", "never")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| format!("failed to run `{trimmed}`"))?;

    let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
    let err = String::from_utf8_lossy(&out.stderr);
    if !err.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&err);
    }
    Ok((out.status.code().unwrap_or(-1), combined))
}

// ---------------------------------------------------------------------------
// Live Built-App Preview Runner (Launch / Health-Check / Open / Stop)
// ---------------------------------------------------------------------------

struct RunningPreview {
    project_id: String,
    project_name: String,
    port: u16,
    url: String,
    child: SupervisedProcess,
    stderr_log: PathBuf,
}

#[derive(Default)]
pub struct AppPreviewManager {
    active: Mutex<Option<RunningPreview>>,
}

impl AppPreviewManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn status(&self) -> Value {
        let mut guard = self.active.lock().unwrap();
        if let Some(ref mut p) = *guard {
            if matches!(p.child.try_wait(), Ok(None)) {
                return json!({
                    "running": true,
                    "project_id": p.project_id,
                    "project_name": p.project_name,
                    "port": p.port,
                    "url": p.url,
                    "pid": p.child.id(),
                });
            }
            *guard = None;
        }
        json!({ "running": false })
    }

    pub fn stop(&self) -> Value {
        let mut guard = self.active.lock().unwrap();
        if let Some(mut p) = guard.take() {
            p.child.terminate();
            return json!({ "ok": true, "stopped": p.project_name });
        }
        json!({ "ok": true, "stopped": null })
    }

    pub fn start_project(
        &self,
        project_dir: &Path,
        project_id: &str,
        project_name: &str,
        uat_files: &[String],
    ) -> Result<Value> {
        let _ = self.stop();

        // Discover start_cmd, health_path, and env from latest milestone UAT contract (or sensible default)
        let mut start_cmd: Option<Vec<String>> = None;
        let mut health_path = "/health".to_string();
        let mut extra_env: BTreeMap<String, String> = BTreeMap::new();
        for rel in uat_files.iter().rev() {
            let p = project_dir.join(rel);
            if let Ok(doc) = takt_uat::load_and_validate_v2(&p, true)
                && !doc.target.start_cmd.is_empty()
            {
                start_cmd = Some(doc.target.start_cmd);
                health_path = doc.target.health_path;
                extra_env = doc.target.env;
                break;
            }
        }
        let cmd_parts = match start_cmd {
            Some(c) => c,
            None => match takt_build::discover_roast_target(project_dir) {
                Ok(t) => {
                    health_path = t.health_path;
                    extra_env = t.env;
                    t.start_cmd
                }
                Err(_) => bail!(
                    "no runnable server entrypoint found (build at least M1 or open a web app folder)"
                ),
            },
        };

        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();
        drop(listener);

        let data_dir = project_dir.join(".takt").join("preview-data");
        std::fs::create_dir_all(&data_dir)?;
        let stderr_log = data_dir.join("preview.stderr.log");
        let subst = |s: &str| {
            s.replace("${PORT}", &port.to_string())
                .replace("${WORKDIR}", &data_dir.to_string_lossy())
                .replace("${PROJECT_DIR}", &project_dir.to_string_lossy())
        };

        let program = subst(&cmd_parts[0]);
        let args: Vec<String> = cmd_parts[1..].iter().map(|a| subst(a)).collect();
        let stderr_cfg = std::fs::File::create(&stderr_log)
            .map(Stdio::from)
            .unwrap_or_else(|_| Stdio::null());

        let mut cmd = Command::new(&program);
        cmd.args(&args)
            .current_dir(project_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr_cfg)
            .env("PORT", port.to_string())
            .env("TAKT_WORKDIR", &data_dir)
            .env("NO_COLOR", "1");
        for (k, v) in &extra_env {
            cmd.env(k, subst(v));
        }

        let mut child = SupervisedProcess::spawn(cmd, true, 0)
            .with_context(|| format!("failed launching `{program}`"))?;

        let wait_secs = if program.eq_ignore_ascii_case("cargo") {
            30
        } else {
            12
        };
        let deadline = Instant::now() + Duration::from_secs(wait_secs);
        let mut ready = false;
        while Instant::now() < deadline {
            if let Ok(Some(st)) = child.try_wait() {
                let tail = std::fs::read_to_string(&stderr_log).unwrap_or_default();
                let tail_short: String = tail
                    .chars()
                    .rev()
                    .take(800)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect();
                bail!("app exited early ({st}): {tail_short}");
            }
            if probe_loopback_http(port, &health_path) {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        if !ready {
            child.terminate();
            bail!("app did not respond on `GET {health_path}` within {wait_secs}s");
        }

        let url = format!("http://127.0.0.1:{port}/");
        let pid = child.id();
        *self.active.lock().unwrap() = Some(RunningPreview {
            project_id: project_id.to_string(),
            project_name: project_name.to_string(),
            port,
            url: url.clone(),
            child,
            stderr_log,
        });
        Ok(json!({
            "running": true,
            "project_id": project_id,
            "project_name": project_name,
            "port": port,
            "url": url,
            "pid": pid,
        }))
    }
}

impl Drop for AppPreviewManager {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active.lock()
            && let Some(mut p) = guard.take()
        {
            p.child.terminate();
            let _ = p.stderr_log;
        }
    }
}

fn probe_loopback_http(port: u16, path: &str) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(300)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 64];
    let Ok(n) = stream.read(&mut buf) else {
        return false;
    };
    let line = String::from_utf8_lossy(&buf[..n]);
    line.contains(" 200 ") || line.contains(" 204 ") || line.contains(" 302 ")
}

/// Fetches the list of served models from any OpenAI-compatible `/v1` endpoint (local/LAN GPU
/// servers, Cocoon, Ollama, vLLM, LM Studio, llama.cpp) using direct HTTP with proxy bypass.
pub fn probe_openai_endpoint_models(endpoint: &str) -> Result<Value> {
    let base = endpoint.trim().trim_end_matches('/');
    if base.is_empty() {
        bail!("endpoint URL is empty");
    }
    let rest = base
        .strip_prefix("http://")
        .ok_or_else(|| anyhow::anyhow!("direct model fetch supports plain http:// local/LAN endpoints (use Test Connection for HTTPS cloud APIs)"))?;
    let (host_port, base_path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, String::new()),
    };
    let path = if base_path.ends_with("/models") {
        base_path
    } else if base_path.is_empty() {
        "/v1/models".to_string()
    } else {
        format!("{base_path}/models")
    };

    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(80)),
        None => (host_port, 80),
    };
    let mut addrs = std::net::ToSocketAddrs::to_socket_addrs(&(host, port))
        .with_context(|| format!("cannot resolve `{host}:{port}`"))?;
    let addr = addrs
        .next()
        .ok_or_else(|| anyhow::anyhow!("no socket address for `{host}:{port}`"))?;
    if !takt_sec::sovereign::is_local_ip(addr.ip()) {
        bail!(
            "SSRF blocked: direct model probe only permits loopback or RFC1918 LAN addresses (resolved `{}` is not local/LAN; cloud metadata 169.254.x.x and public hosts are blocked)",
            addr.ip()
        );
    }
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(4))
        .with_context(|| format!("cannot connect to `{host}:{port}`"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or(&text)
        .trim();
    // Handle chunked encoding cleanly if server sent chunked response
    let json_slice = match (body.find('{'), body.rfind('}')) {
        (Some(s), Some(e)) if s < e => &body[s..=e],
        _ => body,
    };
    let parsed: Value = serde_json::from_str(json_slice)
        .with_context(|| "endpoint did not return a JSON models list")?;

    let mut models = Vec::new();
    if let Some(arr) = parsed.get("data").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(id) = item.get("id").and_then(|v| v.as_str())
                && !models.iter().any(|m: &String| m == id)
            {
                models.push(id.to_string());
            }
        }
    }
    if let Some(arr) = parsed.get("models").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(id) = item
                .get("model")
                .or_else(|| item.get("name"))
                .and_then(|v| v.as_str())
                && !models.iter().any(|m: &String| m == id)
            {
                models.push(id.to_string());
            }
        }
    }
    Ok(json!({
        "ok": true,
        "endpoint": base,
        "models": models,
    }))
}

// ---------------------------------------------------------------------------
// Hardware & Browser Pre-Flight Probe (`takt doctor --json` & `/api/doctor`)
// ---------------------------------------------------------------------------

fn probe_nvidia_gpus() -> Vec<Value> {
    let Ok(out) = Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,memory.total,memory.free",
            "--format=csv,noheader,nounits",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split(',').map(str::trim).collect();
            if parts.len() < 3 {
                return None;
            }
            Some(json!({
                "name": parts[0],
                "vram_total_mb": parts[1].parse::<u64>().unwrap_or(0),
                "vram_free_mb": parts[2].parse::<u64>().unwrap_or(0),
            }))
        })
        .collect()
}

fn has_command_on_path(bin: &str) -> bool {
    takt_sandbox::resolve_program_on_path(bin, Path::new(".")).is_some()
}

/// Probes OS, RAM, CPU cores, local NVIDIA GPUs, installed Chrome/Edge, and key runtimes.
/// Used by both `takt doctor --json` and Studio's `/api/doctor` pre-flight check.
pub fn doctor_hardware_report(workspace: &Path) -> Value {
    let mut sys = sysinfo::System::new();
    sys.refresh_memory();
    sys.refresh_cpu_all();
    let total_ram_mb = sys.total_memory() / (1024 * 1024);
    let avail_ram_mb = sys.available_memory() / (1024 * 1024);
    let cpu_cores = sys.cpus().len();
    let gpus = probe_nvidia_gpus();
    let browser_bin = takt_uat::discover_browser_binary();
    let browser_ready = browser_bin.is_some();

    json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "workspace": strip_unc_prefix(workspace),
        "cpu_cores": cpu_cores,
        "ram_total_mb": total_ram_mb,
        "ram_available_mb": avail_ram_mb,
        "gpus": gpus,
        "browser": {
            "ready": browser_ready,
            "path": browser_bin.map(|p| strip_unc_prefix(&p)),
            "verdict": if browser_ready { "READY" } else { "DEGRADED_NO_BROWSER" },
        },
        "toolchains": {
            "git": has_command_on_path("git"),
            "cargo": has_command_on_path("cargo"),
            "python": has_command_on_path("python") || has_command_on_path("python3"),
            "node": has_command_on_path("node"),
        }
    })
}

/// Builds a shareable 1200×675 SVG social card for `⚡ Roast & Heal Any Vibe-Coded App`
/// transitioning from CRIMSON (escapes found) to EMERALD (0 escapes · BLAKE3 sealed).
pub fn build_roast_autopsy_card(
    project_name: &str,
    stack: &str,
    attacks_ran: usize,
    escapes_found: usize,
    healed: bool,
    highlights: &[String],
    proof_hash: Option<&str>,
) -> String {
    let clean = escapes_found == 0;
    let accent = if clean { "#10b981" } else { "#e11d48" };
    let accent_hi = if clean { "#68dba9" } else { "#ffb4ab" };
    let pill_bg = if clean { "#052e20" } else { "#3b0a14" };
    let badge = if clean && healed {
        "HEALED & BLAKE3 SEALED"
    } else if clean {
        "0 ESCAPES · SURVIVED ALL ATTACKS"
    } else {
        "VIBE-CODE AUTOPSY · CRACKS FOUND"
    };
    let headline = if clean {
        format!("{attacks_ran}/{attacks_ran} ATTACKS SURVIVED · 0 ESCAPES")
    } else {
        format!(
            "{escapes_found} ESCAPE{} CAUGHT IN LIVE BREAK-IT",
            if escapes_found == 1 { "" } else { "S" }
        )
    };
    let survived = attacks_ran.saturating_sub(escapes_found);
    let short_hash: String = proof_hash.unwrap_or("unsealed").chars().take(18).collect();

    let mut rows_svg = String::new();
    for (i, line) in highlights.iter().take(4).enumerate() {
        let y = 396 + (i as i32) * 44;
        let dot = if clean { "#4edea3" } else { "#fb7185" };
        let clipped: String = line.chars().take(88).collect();
        rows_svg.push_str(&format!(
            "<rect x=\"48\" y=\"{}\" width=\"1104\" height=\"36\" rx=\"8\" fill=\"#181a24\" stroke=\"#282b3a\"/>\
             <circle cx=\"68\" cy=\"{}\" r=\"5\" fill=\"{dot}\"/>\
             <text x=\"86\" y=\"{}\" fill=\"#e3e1ec\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"15\">{}</text>",
            y - 24,
            y - 6,
            y,
            xml_escape(&clipped)
        ));
    }

    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"1200\" height=\"675\" viewBox=\"0 0 1200 675\">\
         <defs><linearGradient id=\"bg\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0%\" stop-color=\"#0d0e15\"/><stop offset=\"100%\" stop-color=\"#151724\"/></linearGradient></defs>\
         <rect x=\"2\" y=\"2\" width=\"1196\" height=\"671\" rx=\"22\" fill=\"url(#bg)\" stroke=\"{accent}\" stroke-width=\"2.5\"/>\
         <rect x=\"48\" y=\"44\" width=\"42\" height=\"42\" rx=\"10\" fill=\"{accent}\"/>\
         <text x=\"69\" y=\"72\" text-anchor=\"middle\" fill=\"#07120e\" font-family=\"system-ui,Segoe UI,sans-serif\" font-size=\"22\" font-weight=\"900\">T</text>\
         <text x=\"106\" y=\"64\" fill=\"#f8fafc\" font-family=\"system-ui,Segoe UI,sans-serif\" font-size=\"24\" font-weight=\"800\">{}</text>\
         <text x=\"106\" y=\"86\" fill=\"#94a3b8\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"14\">TAKT Studio v2.1 · stack: {} · zero-config Break It</text>\
         <rect x=\"772\" y=\"44\" width=\"380\" height=\"40\" rx=\"20\" fill=\"{pill_bg}\" stroke=\"{accent}\" stroke-width=\"1.5\"/>\
         <text x=\"962\" y=\"69\" text-anchor=\"middle\" fill=\"{accent_hi}\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"14\" font-weight=\"800\">{}</text>\
         <text x=\"48\" y=\"174\" fill=\"{accent_hi}\" font-family=\"system-ui,Segoe UI,sans-serif\" font-size=\"42\" font-weight=\"900\">{}</text>\
         <rect x=\"48\" y=\"208\" width=\"352\" height=\"126\" rx=\"14\" fill=\"#12131a\" stroke=\"#292931\"/>\
         <text x=\"72\" y=\"240\" fill=\"#94a3b8\" font-family=\"system-ui,sans-serif\" font-size=\"14\" font-weight=\"700\">HOSTILE ATTACKS</text>\
         <text x=\"72\" y=\"296\" fill=\"#f8fafc\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"44\" font-weight=\"800\">{survived}/{attacks_ran}</text>\
         <text x=\"72\" y=\"320\" fill=\"#64748b\" font-family=\"system-ui,sans-serif\" font-size=\"14\">malformed JSON, XSS, crash probes</text>\
         <rect x=\"424\" y=\"208\" width=\"352\" height=\"126\" rx=\"14\" fill=\"#12131a\" stroke=\"#292931\"/>\
         <text x=\"448\" y=\"240\" fill=\"#94a3b8\" font-family=\"system-ui,sans-serif\" font-size=\"14\" font-weight=\"700\">ESCAPES CAUGHT</text>\
         <text x=\"448\" y=\"296\" fill=\"{accent_hi}\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"44\" font-weight=\"800\">{escapes_found}</text>\
         <text x=\"448\" y=\"320\" fill=\"#64748b\" font-family=\"system-ui,sans-serif\" font-size=\"14\">5xx, crashes, JS errors, hollow UI</text>\
         <rect x=\"800\" y=\"208\" width=\"352\" height=\"126\" rx=\"14\" fill=\"#12131a\" stroke=\"#292931\"/>\
         <text x=\"824\" y=\"240\" fill=\"#94a3b8\" font-family=\"system-ui,sans-serif\" font-size=\"14\" font-weight=\"700\">BLAKE3 RECEIPT</text>\
         <text x=\"824\" y=\"290\" fill=\"{accent_hi}\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"22\" font-weight=\"800\">{short_hash}</text>\
         <text x=\"824\" y=\"320\" fill=\"#64748b\" font-family=\"system-ui,sans-serif\" font-size=\"14\">deterministic local verification</text>\
         <text x=\"48\" y=\"360\" fill=\"#94a3b8\" font-family=\"system-ui,sans-serif\" font-size=\"13\" font-weight=\"700\">LIVE AUTOPSY LOG</text>\
         {rows_svg}\
         <line x1=\"48\" y1=\"596\" x2=\"1152\" y2=\"596\" stroke=\"#252734\" stroke-width=\"1\"/>\
         <text x=\"48\" y=\"634\" fill=\"#94a3b8\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"15\">AI built it. TAKT tried to break it.</text>\
         <text x=\"1152\" y=\"634\" text-anchor=\"end\" fill=\"#64748b\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"15\">github.com/marolinik/takt</text>\
         </svg>",
        xml_escape(project_name),
        xml_escape(stack),
        xml_escape(badge),
        xml_escape(&headline),
    )
}

/// Derives a clean 1..32 char project slug (`a-z0-9-`) from a free-form prompt.
pub fn slugify_project_prompt(raw: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in raw.to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
        if slug.len() >= 24 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-').to_string();
    if trimmed.is_empty() || !trimmed.chars().next().unwrap().is_ascii_alphabetic() {
        format!("app-{}", make_build_id("app")[..6].to_ascii_lowercase())
    } else {
        trimmed
    }
}

// ---------------------------------------------------------------------------
// Verifiable Proof Card (SVG + Markdown + JSON) & Standalone Docker Export
// ---------------------------------------------------------------------------

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn build_proof_card(project_dir: &Path, rec: &takt_build::ProjectRecord) -> Value {
    let total = rec.milestones.len();
    let locked = rec
        .milestones
        .iter()
        .filter(|m| m.status == takt_build::MilestoneStatus::Accepted)
        .count();
    let mut visible_passed = 0usize;
    let mut sealed_passed = 0usize;
    let mut probe_ran = 0usize;
    let mut probe_died = 0usize;
    let mut guard_regressions = 0usize;
    let mut hash_material = String::new();

    for m in &rec.milestones {
        if let Some(ref h) = m.guard_hash {
            hash_material.push_str(&format!("{}:{h}\n", m.id));
        }
        if let Some(ref v) = m.last_verification {
            visible_passed += v.own_visible_passed;
            sealed_passed += v.own_sealed_passed;
            probe_ran += v.probe_ran.unwrap_or(0);
            probe_died += v.probe_died.unwrap_or(0);
            guard_regressions += v.prior_guards.iter().filter(|g| !g.ok).count();
        }
    }
    let scars_count = takt_build::load_project_scars(project_dir).len();
    let master_hash = if hash_material.is_empty() {
        "unsealed".to_string()
    } else {
        blake3::hash(hash_material.as_bytes()).to_hex().to_string()
    };
    let short_hash: String = master_hash.chars().take(16).collect();
    let verified_all = total > 0 && locked == total && probe_died == 0 && guard_regressions == 0;
    let badge_text = if verified_all {
        "VERIFIED & GUARD LOCKED"
    } else if locked > 0 {
        "PARTIALLY LOCKED"
    } else {
        "IN PROGRESS"
    };
    let accent = if verified_all { "#10b981" } else { "#f59e0b" };
    let accent_soft = if verified_all {
        "rgba(16,185,129,0.14)"
    } else {
        "rgba(245,158,11,0.14)"
    };
    let probe_survived = probe_ran.saturating_sub(probe_died);

    let mut pill_svg = String::new();
    for (idx, m) in rec.milestones.iter().take(8).enumerate() {
        let x = 28 + (idx as i32) * 94;
        let ok = m.status == takt_build::MilestoneStatus::Accepted;
        let stroke = if ok { "#10b981" } else { "#334155" };
        let fill = if ok { "#0c241d" } else { "#141820" };
        let txt = if ok { "#6ee7b7" } else { "#94a3b8" };
        let label = format!("{} {}", m.id, if ok { "OK" } else { ".." });
        pill_svg.push_str(&format!(
            "<rect x=\"{x}\" y=\"216\" width=\"86\" height=\"26\" rx=\"6\" fill=\"{fill}\" stroke=\"{stroke}\" stroke-width=\"1\"/>\
             <text x=\"{}\" y=\"233\" text-anchor=\"middle\" fill=\"{txt}\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"11\" font-weight=\"700\">{}</text>",
            x + 43,
            xml_escape(&label)
        ));
    }

    let svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"820\" height=\"304\" viewBox=\"0 0 820 304\">\
         <defs><linearGradient id=\"g\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0%\" stop-color=\"#0d1117\"/><stop offset=\"100%\" stop-color=\"#111824\"/></linearGradient></defs>\
         <rect x=\"1\" y=\"1\" width=\"818\" height=\"302\" rx=\"14\" fill=\"url(#g)\" stroke=\"#232c3d\" stroke-width=\"1.5\"/>\
         <rect x=\"28\" y=\"24\" width=\"30\" height=\"30\" rx=\"7\" fill=\"#10b981\"/>\
         <text x=\"43\" y=\"44\" text-anchor=\"middle\" fill=\"#04120d\" font-family=\"system-ui,Segoe UI,sans-serif\" font-size=\"16\" font-weight=\"800\">T</text>\
         <text x=\"68\" y=\"38\" fill=\"#e8edf5\" font-family=\"system-ui,Segoe UI,sans-serif\" font-size=\"16\" font-weight=\"800\">{}</text>\
         <text x=\"68\" y=\"54\" fill=\"#7d8ba3\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"11\">TAKT Proof Receipt | stack: {} | {}</text>\
         <rect x=\"576\" y=\"24\" width=\"216\" height=\"28\" rx=\"14\" fill=\"{accent_soft}\" stroke=\"{accent}\" stroke-width=\"1\"/>\
         <text x=\"684\" y=\"42\" text-anchor=\"middle\" fill=\"{accent}\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"11\" font-weight=\"700\">{badge_text}</text>\
         <line x1=\"28\" y1=\"72\" x2=\"792\" y2=\"72\" stroke=\"#1f2735\" stroke-width=\"1\"/>\
         <rect x=\"28\" y=\"88\" width=\"178\" height=\"98\" rx=\"9\" fill=\"#0a0d12\" stroke=\"#1f2735\"/>\
         <text x=\"42\" y=\"110\" fill=\"#7d8ba3\" font-family=\"system-ui,sans-serif\" font-size=\"10.5\" font-weight=\"700\">BLAKE3 GUARDS</text>\
         <text x=\"42\" y=\"150\" fill=\"#6ee7b7\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"30\" font-weight=\"800\">{locked}/{total}</text>\
         <text x=\"42\" y=\"172\" fill=\"#64748b\" font-family=\"system-ui,sans-serif\" font-size=\"11\">immutable locks</text>\
         <rect x=\"222\" y=\"88\" width=\"178\" height=\"98\" rx=\"9\" fill=\"#0a0d12\" stroke=\"#1f2735\"/>\
         <text x=\"236\" y=\"110\" fill=\"#7d8ba3\" font-family=\"system-ui,sans-serif\" font-size=\"10.5\" font-weight=\"700\">HOSTILE PROBES</text>\
         <text x=\"236\" y=\"150\" fill=\"#e8edf5\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"30\" font-weight=\"800\">{probe_survived}/{probe_ran}</text>\
         <text x=\"236\" y=\"172\" fill=\"#64748b\" font-family=\"system-ui,sans-serif\" font-size=\"11\">{probe_died} crashes or 5xx</text>\
         <rect x=\"416\" y=\"88\" width=\"178\" height=\"98\" rx=\"9\" fill=\"#0a0d12\" stroke=\"#1f2735\"/>\
         <text x=\"430\" y=\"110\" fill=\"#7d8ba3\" font-family=\"system-ui,sans-serif\" font-size=\"10.5\" font-weight=\"700\">HIDDEN + VISIBLE</text>\
         <text x=\"430\" y=\"150\" fill=\"#e8edf5\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"30\" font-weight=\"800\">{}</text>\
         <text x=\"430\" y=\"172\" fill=\"#64748b\" font-family=\"system-ui,sans-serif\" font-size=\"11\">{visible_passed} vis + {sealed_passed} sealed</text>\
         <rect x=\"610\" y=\"88\" width=\"182\" height=\"98\" rx=\"9\" fill=\"#0a0d12\" stroke=\"#1f2735\"/>\
         <text x=\"624\" y=\"110\" fill=\"#7d8ba3\" font-family=\"system-ui,sans-serif\" font-size=\"10.5\" font-weight=\"700\">REGRESSIONS / SCARS</text>\
         <text x=\"624\" y=\"150\" fill=\"#6ee7b7\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"30\" font-weight=\"800\">{guard_regressions} / {scars_count}</text>\
         <text x=\"624\" y=\"172\" fill=\"#64748b\" font-family=\"system-ui,sans-serif\" font-size=\"11\">0 prior guard breaks</text>\
         <text x=\"28\" y=\"207\" fill=\"#7d8ba3\" font-family=\"system-ui,sans-serif\" font-size=\"10.5\" font-weight=\"700\">MILESTONE PIPELINE</text>\
         {pill_svg}\
         <line x1=\"28\" y1=\"258\" x2=\"792\" y2=\"258\" stroke=\"#1f2735\" stroke-width=\"1\"/>\
         <text x=\"28\" y=\"280\" fill=\"#7d8ba3\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"11\">BLAKE3 Root: {short_hash}...</text>\
         <text x=\"792\" y=\"280\" text-anchor=\"end\" fill=\"#64748b\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"11\">Built with TAKT Studio | {}</text>\
         </svg>",
        xml_escape(&rec.name),
        xml_escape(rec.stack.as_str()),
        xml_escape(&rec.updated_at.chars().take(19).collect::<String>()),
        visible_passed + sealed_passed,
        xml_escape(&now_rfc3339_utc().chars().take(10).collect::<String>())
    );

    let markdown = format!(
        "### TAKT Verifiable Proof Receipt — `{}` (`{}`)\n\n\
         | Metric | Verified Result |\n\
         | :--- | :--- |\n\
         | **Status** | `{badge_text}` |\n\
         | **BLAKE3 Guards Locked** | **{locked}/{total}** |\n\
         | **Hostile HTTP Probe** | **{probe_survived}/{probe_ran} survived** (`{probe_died}` crashes/5xx) |\n\
         | **Acceptance Checks** | **{visible_passed} visible + {sealed_passed} sealed hidden** passed |\n\
         | **Prior Guard Regressions** | **{guard_regressions}** |\n\
         | **BLAKE3 Master Digest** | `{short_hash}...` |\n",
        rec.name,
        rec.stack.as_str()
    );

    json!({
        "project_id": rec.id,
        "project_name": rec.name,
        "stack": rec.stack.as_str(),
        "verified_all": verified_all,
        "badge_text": badge_text,
        "master_hash": master_hash,
        "stats": {
            "milestones_locked": locked,
            "milestones_total": total,
            "visible_passed": visible_passed,
            "sealed_passed": sealed_passed,
            "probe_ran": probe_ran,
            "probe_died": probe_died,
            "guard_regressions": guard_regressions,
            "scars_learned": scars_count,
        },
        "svg": svg,
        "markdown": markdown,
    })
}

pub fn export_standalone_bundle(
    project_dir: &Path,
    rec: &takt_build::ProjectRecord,
) -> Result<Value> {
    let mut written = Vec::new();
    let (dockerfile, start_sh, start_ps1) = match rec.stack {
        takt_build::StackProfile::NodeTsSqlite => (
            "FROM node:22-slim\nWORKDIR /app\nCOPY . .\nENV PORT=8080\nENV DB_PATH=/app/data.json\nEXPOSE 8080\nCMD [\"node\", \"server.mjs\", \"8080\"]\n".to_string(),
            "#!/usr/bin/env sh\nset -eu\nPORT=\"${PORT:-8080}\"\nexport DB_PATH=\"${DB_PATH:-./data.json}\"\nexec node server.mjs \"$PORT\"\n".to_string(),
            "$Port = if ($env:PORT) { $env:PORT } else { '8080' }\nif (-not $env:DB_PATH) { $env:DB_PATH = '.\\data.json' }\nnode server.mjs $Port\n".to_string(),
        ),
        takt_build::StackProfile::RustAxumSqlite | takt_build::StackProfile::RustCli => (
            "FROM rust:1.85-slim AS build\nWORKDIR /app\nCOPY . .\nRUN cargo build --release\nFROM debian:bookworm-slim\nWORKDIR /app\nCOPY --from=build /app/target/release/ /app/\nENV PORT=8080\nENV DB_PATH=/app/data.json\nEXPOSE 8080\nCMD [\"sh\", \"-c\", \"cargo run --release -- ${PORT:-8080}\"]\n".to_string(),
            "#!/usr/bin/env sh\nset -eu\nPORT=\"${PORT:-8080}\"\nexport DB_PATH=\"${DB_PATH:-./data.json}\"\nexec cargo run --release -- \"$PORT\"\n".to_string(),
            "$Port = if ($env:PORT) { $env:PORT } else { '8080' }\nif (-not $env:DB_PATH) { $env:DB_PATH = '.\\data.json' }\ncargo run --release -- $Port\n".to_string(),
        ),
        _ => (
            "FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nENV PORT=8080\nENV DB_PATH=/app/app.sqlite\nEXPOSE 8080\nCMD [\"python\", \"app.py\", \"8080\"]\n".to_string(),
            "#!/usr/bin/env sh\nset -eu\nPORT=\"${PORT:-8080}\"\nexport DB_PATH=\"${DB_PATH:-./app.sqlite}\"\nexec python3 app.py \"$PORT\"\n".to_string(),
            "$Port = if ($env:PORT) { $env:PORT } else { '8080' }\nif (-not $env:DB_PATH) { $env:DB_PATH = '.\\app.sqlite' }\npython app.py $Port\n".to_string(),
        ),
    };

    for (name, body) in [
        ("Dockerfile", dockerfile),
        ("start.sh", start_sh),
        ("start.ps1", start_ps1),
    ] {
        std::fs::write(project_dir.join(name), body.as_bytes())?;
        written.push(name.to_string());
    }
    let proof = build_proof_card(project_dir, rec);
    let md = proof["markdown"].as_str().unwrap_or("");
    let deploy_md = format!(
        "# {} — Standalone Run & Verification Guide\n\n{}\n\n## Run Locally\n\n- **Linux / macOS:** `./start.sh`\n- **Windows PowerShell:** `.\\start.ps1`\n- **Docker:** `docker build -t {} . && docker run -p 8080:8080 {}`\n",
        rec.name, md, rec.name, rec.name
    );
    std::fs::write(project_dir.join("DEPLOY.md"), deploy_md.as_bytes())?;
    written.push("DEPLOY.md".to_string());

    if let Some(svg) = proof["svg"].as_str() {
        std::fs::write(project_dir.join("TAKT_PROOF.svg"), svg.as_bytes())?;
        written.push("TAKT_PROOF.svg".to_string());
    }

    Ok(json!({
        "ok": true,
        "files_written": written,
        "dir": strip_unc_prefix(project_dir),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_report_ssrf_probe_and_roast_card() {
        assert_eq!(
            slugify_project_prompt("Build a Mini-Linear App!"),
            "build-a-mini-linear-app"
        );

        // Cloud metadata SSRF must be rejected before connecting!
        let err =
            probe_openai_endpoint_models("http://169.254.169.254/latest/meta-data").unwrap_err();
        assert!(err.to_string().contains("SSRF blocked"), "got: {err}");

        let tmp = tempfile::tempdir().unwrap();
        let doc = doctor_hardware_report(tmp.path());
        assert!(doc["cpu_cores"].as_u64().unwrap_or(0) >= 1);
        assert!(doc["browser"]["verdict"].as_str().is_some());

        let svg_red = build_roast_autopsy_card(
            "demo-app",
            "python-fastapi",
            42,
            3,
            false,
            &["POST /api/items crashed with HTTP 500 on null JSON".into()],
            None,
        );
        assert!(svg_red.contains("#e11d48"));
        assert!(svg_red.contains("3 ESCAPES"));

        let svg_green = build_roast_autopsy_card(
            "demo-app",
            "python-fastapi",
            42,
            0,
            true,
            &["42/42 hostile probes survived".into()],
            Some("abcdef0123456789"),
        );
        assert!(svg_green.contains("#10b981"));
        assert!(svg_green.contains("HEALED &amp; BLAKE3 SEALED"));
    }
}
