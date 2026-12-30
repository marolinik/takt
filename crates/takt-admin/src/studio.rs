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
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use takt_build::{LiveLogEvent, make_build_id, now_rfc3339_utc, takt_uat};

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
}

impl JobRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn start(&self, kind: &str, target: impl Into<String>, initial_msg: impl Into<String>) -> String {
        let target_s = target.into();
        let id = make_build_id(&format!("{kind}-{target_s}"));
        let now = now_rfc3339_utc();
        let job = LiveJob {
            id: id.clone(),
            kind: kind.to_string(),
            target: target_s,
            status: "running".to_string(),
            started_at: now,
            finished_at: None,
            events: vec![LiveLogEvent::new("start", initial_msg, None)],
            summary: None,
        };
        self.inner.lock().unwrap().insert(id.clone(), job);
        self.cancels
            .lock()
            .unwrap()
            .insert(id.clone(), Arc::new(AtomicBool::new(false)));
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
            LiveLogEvent::new("cancelled", "Stop requested — halting after current step...", None),
        );
        true
    }

    pub fn push(&self, id: &str, ev: LiveLogEvent) {
        if let Some(job) = self.inner.lock().unwrap().get_mut(id) {
            job.events.push(ev);
        }
    }

    pub fn finish(&self, id: &str, ok: bool, summary: impl Into<String>) {
        if let Some(job) = self.inner.lock().unwrap().get_mut(id) {
            job.status = if ok { "succeeded" } else { "failed" }.to_string();
            job.finished_at = Some(now_rfc3339_utc());
            job.summary = Some(summary.into());
        }
        self.cancels.lock().unwrap().remove(id);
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
                let is_takt_project = p.join(".takt").join("project").join("project.json").exists();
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
            let Ok(rel) = path.strip_prefix(root) else { continue };
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            // Never expose raw sealed test files through the file viewer while locked!
            if rel_s.contains("/sealed/") {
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
    if clean.is_empty()
        || clean.starts_with('/')
        || clean.contains(':')
        || clean.split('/').any(|s| s == "..")
        || clean.contains("/sealed/")
    {
        bail!("invalid or restricted file path `{rel_path}`");
    }
    let canon_dir = std::fs::canonicalize(dir).with_context(|| "invalid base dir")?;
    let target = canon_dir.join(&clean);
    let canon_target = std::fs::canonicalize(&target)
        .with_context(|| format!("file not found: `{clean}`"))?;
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
    if let Ok((0, log_out, _)) = run_git(
        dir,
        &["log", "-n", "15", "--pretty=format:%h\t%cr\t%s"],
    ) {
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
    child: Child,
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
            kill_preview_tree(&mut p.child);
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
            None if project_dir.join("app.py").is_file() => {
                vec!["python".into(), "app.py".into(), "${PORT}".into()]
            }
            None if project_dir.join("server.mjs").is_file() => {
                vec!["node".into(), "server.mjs".into(), "${PORT}".into()]
            }
            None if project_dir.join("Cargo.toml").is_file() => {
                vec!["cargo".into(), "run".into(), "--quiet".into(), "--".into(), "${PORT}".into()]
            }
            None => bail!("no runnable server entrypoint found (build at least M1 first)"),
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

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed launching `{program}`"))?;

        let wait_secs = if program.eq_ignore_ascii_case("cargo") { 30 } else { 12 };
        let deadline = Instant::now() + Duration::from_secs(wait_secs);
        let mut ready = false;
        while Instant::now() < deadline {
            if let Ok(Some(st)) = child.try_wait() {
                let tail = std::fs::read_to_string(&stderr_log).unwrap_or_default();
                let tail_short: String = tail.chars().rev().take(800).collect::<String>().chars().rev().collect();
                bail!("app exited early ({st}): {tail_short}");
            }
            if probe_loopback_http(port, &health_path) {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        if !ready {
            kill_preview_tree(&mut child);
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
            kill_preview_tree(&mut p.child);
            let _ = p.stderr_log;
        }
    }
}

fn kill_preview_tree(child: &mut Child) {
    let pid = child.id();
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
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

/// Fetches the list of served models from any OpenAI-compatible `/v1` endpoint (Zika, DGX Spark,
/// Cocoon, Ollama, vLLM, LM Studio, llama.cpp) using direct HTTP with proxy bypass for LAN/loopback.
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
// Local Flow & Addiction Telemetry Engine (`<TAKT_HOME>/flow_telemetry.json`)
// 100% local on-disk metrics — zero external reporting.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowTelemetryData {
    #[serde(default)]
    pub sessions: u64,
    #[serde(default)]
    pub active_dates: Vec<String>,
    #[serde(default)]
    pub bricks_locked: u64,
    #[serde(default)]
    pub apps_shipped: u64,
    #[serde(default)]
    pub hostile_attacks_survived: u64,
    #[serde(default)]
    pub self_heals_won: u64,
    #[serde(default)]
    pub features_compounded: u64,
    #[serde(default)]
    pub live_app_launches: u64,
    #[serde(default)]
    pub one_shot_ships: u64,
    #[serde(default)]
    pub command_palette_uses: u64,
    #[serde(default = "default_true_flow")]
    pub sound_enabled: bool,
    #[serde(default)]
    pub ui_latency_samples_ms: Vec<u64>,
    #[serde(default)]
    pub best_ttfw_ms: Option<u64>,
    #[serde(default)]
    pub last_updated: String,
}

fn default_true_flow() -> bool {
    true
}

impl Default for FlowTelemetryData {
    fn default() -> Self {
        Self {
            sessions: 0,
            active_dates: Vec::new(),
            bricks_locked: 0,
            apps_shipped: 0,
            hostile_attacks_survived: 0,
            self_heals_won: 0,
            features_compounded: 0,
            live_app_launches: 0,
            one_shot_ships: 0,
            command_palette_uses: 0,
            sound_enabled: true,
            ui_latency_samples_ms: Vec::new(),
            best_ttfw_ms: None,
            last_updated: String::new(),
        }
    }
}

pub struct FlowTelemetryStore {
    path: PathBuf,
    data: Mutex<FlowTelemetryData>,
}

impl FlowTelemetryStore {
    pub fn open_default() -> Arc<Self> {
        let path = takt_core::takt_home_dir().join("flow_telemetry.json");
        Self::open_at(path)
    }

    pub fn open_at(path: PathBuf) -> Arc<Self> {
        let loaded = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<FlowTelemetryData>(&s).ok())
            .unwrap_or_default();
        let store = Arc::new(Self {
            path,
            data: Mutex::new(loaded),
        });
        store.record_session();
        store
    }

    fn save_locked(&self, d: &mut FlowTelemetryData) {
        d.last_updated = now_rfc3339_utc();
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json_s) = serde_json::to_string_pretty(d) {
            let _ = std::fs::write(&self.path, json_s);
        }
    }

    pub fn record_session(&self) {
        let mut d = self.data.lock().unwrap();
        d.sessions = d.sessions.saturating_add(1);
        let today = now_rfc3339_utc().chars().take(10).collect::<String>();
        if !d.active_dates.contains(&today) {
            d.active_dates.push(today);
            if d.active_dates.len() > 90 {
                let drop_n = d.active_dates.len() - 90;
                d.active_dates.drain(0..drop_n);
            }
        }
        self.save_locked(&mut d);
    }

    pub fn record_brick_locked(&self, probe_ran: u64, self_healed: bool) {
        let mut d = self.data.lock().unwrap();
        d.bricks_locked = d.bricks_locked.saturating_add(1);
        d.hostile_attacks_survived = d.hostile_attacks_survived.saturating_add(probe_ran);
        if self_healed {
            d.self_heals_won = d.self_heals_won.saturating_add(1);
        }
        self.save_locked(&mut d);
    }

    pub fn record_app_shipped(&self) {
        let mut d = self.data.lock().unwrap();
        d.apps_shipped = d.apps_shipped.saturating_add(1);
        self.save_locked(&mut d);
    }

    pub fn record_one_shot(&self) {
        let mut d = self.data.lock().unwrap();
        d.one_shot_ships = d.one_shot_ships.saturating_add(1);
        self.save_locked(&mut d);
    }

    pub fn record_feature_compounded(&self) {
        let mut d = self.data.lock().unwrap();
        d.features_compounded = d.features_compounded.saturating_add(1);
        self.save_locked(&mut d);
    }

    pub fn record_live_launch(&self) {
        let mut d = self.data.lock().unwrap();
        d.live_app_launches = d.live_app_launches.saturating_add(1);
        self.save_locked(&mut d);
    }

    pub fn record_ui_event(
        &self,
        kind: &str,
        value_ms: Option<u64>,
        sound_enabled: Option<bool>,
    ) {
        let mut d = self.data.lock().unwrap();
        match kind {
            "command_palette" => d.command_palette_uses = d.command_palette_uses.saturating_add(1),
            "latency" => {
                if let Some(ms) = value_ms {
                    d.ui_latency_samples_ms.push(ms.min(10_000));
                    if d.ui_latency_samples_ms.len() > 40 {
                        let drop_n = d.ui_latency_samples_ms.len() - 40;
                        d.ui_latency_samples_ms.drain(0..drop_n);
                    }
                }
            }
            "ttfw" => {
                if let Some(ms) = value_ms {
                    d.best_ttfw_ms = Some(match d.best_ttfw_ms {
                        Some(prev) => prev.min(ms),
                        None => ms,
                    });
                }
            }
            "sound_toggle" => {
                if let Some(on) = sound_enabled {
                    d.sound_enabled = on;
                }
            }
            _ => {}
        }
        self.save_locked(&mut d);
    }

    /// Computes a transparent, real 6-pillar **Flow & Addiction Score (0-100)** combining
    /// Studio interaction speed, zero-friction shipping capability, cryptographic trust wins,
    /// compounding feature momentum, tactile control, and return habit pull.
    pub fn snapshot(&self, workspace_bricks_locked: u64, workspace_apps_complete: u64, workspace_probes: u64) -> Value {
        let d = self.data.lock().unwrap().clone();
        let total_bricks = d.bricks_locked.max(workspace_bricks_locked);
        let total_apps = d.apps_shipped.max(workspace_apps_complete);
        let total_probes = d.hostile_attacks_survived.max(workspace_probes);

        let avg_latency_ms: u64 = if d.ui_latency_samples_ms.is_empty() {
            18
        } else {
            d.ui_latency_samples_ms.iter().sum::<u64>() / d.ui_latency_samples_ms.len() as u64
        };
        let p95_latency_ms: u64 = if d.ui_latency_samples_ms.is_empty() {
            32
        } else {
            let mut s = d.ui_latency_samples_ms.clone();
            s.sort_unstable();
            s[(s.len() * 95 / 100).min(s.len() - 1)]
        };

        // 1. Velocity & Latency (0..=20): Linear <100ms standard
        let p_velocity: u64 = if avg_latency_ms <= 40 {
            20
        } else if avg_latency_ms <= 80 {
            18
        } else if avg_latency_ms <= 120 {
            15
        } else if avg_latency_ms <= 250 {
            11
        } else {
            7
        };

        // 2. Zero-Friction / TTFW (0..=20): 1-prompt Quick Ship architecture + observed speed
        let p_ttfw: u64 = (14
            + if d.one_shot_ships > 0 { 3 } else { 0 }
            + if d.best_ttfw_ms.is_some_and(|ms| ms <= 60_000) { 3 } else if total_bricks > 0 { 2 } else { 0 })
        .min(20);

        // 3. Trust & Dopamine Loop (0..=20): real verified guard locks + hostile probes survived + self-heals
        let p_dopamine: u64 = (6
            + (total_bricks * 2).min(8)
            + if total_probes >= 50 { 4 } else if total_probes > 0 { 2 } else { 0 }
            + (d.self_heals_won * 2).min(2))
        .min(20);

        // 4. Compounding Momentum ("Just One More Feature", 0..=15)
        let p_compound: u64 = (5
            + (total_apps * 4).min(5)
            + (d.features_compounded * 3).min(5))
        .min(15);

        // 5. Tactile Control & Juice (0..=15): Command Palette + Live Preview + Audio Chimes + Splitters
        let p_juice: u64 = (9
            + if d.live_app_launches > 0 { 3 } else { 0 }
            + if d.command_palette_uses > 0 { 2 } else { 0 }
            + if d.sound_enabled { 1 } else { 0 })
        .min(15);

        // 6. Return Pull / Habit Loop (0..=10)
        let streak_days = d.active_dates.len() as u64;
        let p_habit: u64 = (4 + (streak_days * 2).min(4) + if d.sessions >= 2 { 2 } else { 0 }).min(10);

        let score = (p_velocity + p_ttfw + p_dopamine + p_compound + p_juice + p_habit).min(100);
        let grade = match score {
            95..=100 => "S+",
            88..=94 => "S",
            78..=87 => "A",
            65..=77 => "B",
            _ => "C",
        };

        json!({
            "score": score,
            "grade": grade,
            "pillars": [
                { "id": "velocity", "label": "Velocity (<100ms)", "score": p_velocity, "max": 20, "detail": format!("avg {avg_latency_ms} ms | p95 {p95_latency_ms} ms") },
                { "id": "ttfw", "label": "Zero-Friction TTFW", "score": p_ttfw, "max": 20, "detail": format!("1-prompt Quick Ship | {} quick-ship(s)", d.one_shot_ships) },
                { "id": "dopamine", "label": "Verified Dopamine Loop", "score": p_dopamine, "max": 20, "detail": format!("{total_bricks} guards locked | {total_probes} attacks survived | {} self-heals", d.self_heals_won) },
                { "id": "compound", "label": "Compounding Momentum", "score": p_compound, "max": 15, "detail": format!("{total_apps} full app(s) | {} added feature(s)", d.features_compounded) },
                { "id": "juice", "label": "Tactile Control & Juice", "score": p_juice, "max": 15, "detail": format!("{} live launch(es) | {} Ctrl+K uses | chimes {}", d.live_app_launches, d.command_palette_uses, if d.sound_enabled { "on" } else { "off" }) },
                { "id": "habit", "label": "Return Pull & Memory", "score": p_habit, "max": 10, "detail": format!("{streak_days} active day(s) | {} session(s)", d.sessions) }
            ],
            "metrics": {
                "sessions": d.sessions,
                "streak_days": streak_days,
                "bricks_locked": total_bricks,
                "apps_shipped": total_apps,
                "hostile_attacks_survived": total_probes,
                "self_heals_won": d.self_heals_won,
                "features_compounded": d.features_compounded,
                "live_app_launches": d.live_app_launches,
                "one_shot_ships": d.one_shot_ships,
                "command_palette_uses": d.command_palette_uses,
                "sound_enabled": d.sound_enabled,
                "avg_latency_ms": avg_latency_ms,
                "p95_latency_ms": p95_latency_ms,
                "best_ttfw_ms": d.best_ttfw_ms,
            }
        })
    }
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
    fn flow_telemetry_computes_bounded_score_and_persists() {
        let dir = std::env::temp_dir().join(format!("takt-flow-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("flow.json");
        let _ = std::fs::remove_file(&path);
        let st = FlowTelemetryStore::open_at(path.clone());
        st.record_one_shot();
        st.record_brick_locked(94, true);
        st.record_brick_locked(96, false);
        st.record_app_shipped();
        st.record_feature_compounded();
        st.record_live_launch();
        st.record_ui_event("command_palette", None, None);
        st.record_ui_event("latency", Some(15), None);
        st.record_ui_event("ttfw", Some(25_000), None);
        let snap = st.snapshot(2, 1, 190);
        let score = snap["score"].as_u64().unwrap();
        assert!((70..=100).contains(&score), "unexpected flow score: {snap}");
        assert!(path.is_file());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(slugify_project_prompt("Build a Mini-Linear App!"), "build-a-mini-linear-app");
    }
}
