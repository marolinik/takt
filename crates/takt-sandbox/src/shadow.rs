use anyhow::{Context, Result, bail};
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use takt_core::PolicyConfig;
use takt_sec::{PolicyGate, SecretAirlock};

/// Persistent warm shadow workspace stored outside the repository:
/// - Windows: `%LOCALAPPDATA%\takt\shadow\<repo-id>`
/// - Other OS: `~/.cache/takt/shadow/<repo-id>`
/// - Override: `TAKT_HOME` -> `<TAKT_HOME>/shadow/<repo-id>`
///
/// Keeps a warm `.takt-target` Cargo build directory across runs so dependencies never recompile.
pub struct ShadowWorkspace {
    pub repo_root: PathBuf,
    pub workdir: PathBuf,
    pub cargo_target_dir: PathBuf,
    pub sync_ms: u128,
    pub files_copied: usize,
    pub files_removed: usize,
    _lock: RepoPidLock,
}

pub struct RepoPidLock {
    lock_path: PathBuf,
}

impl RepoPidLock {
    pub fn acquire(shadow_parent: &Path, repo_id: &str) -> Result<Self> {
        std::fs::create_dir_all(shadow_parent)?;
        let lock_path = shadow_parent.join(format!("{}.lock", repo_id));

        for attempt in 0..2 {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let _ = writeln!(f, "{}", std::process::id());
                    return Ok(Self { lock_path });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if let Ok(raw) = std::fs::read_to_string(&lock_path)
                        && let Ok(pid) = raw.trim().parse::<u32>()
                        && pid_is_alive(pid)
                        && attempt == 0
                    {
                        // Brief wait in case another short invocation is finishing
                        std::thread::sleep(std::time::Duration::from_millis(150));
                        if pid_is_alive(pid) {
                            bail!(
                                "Another takt run (PID {}) is currently active on this repository (lock: {})",
                                pid,
                                lock_path.display()
                            );
                        }
                    }
                    // Stale lock (PID no longer alive): remove and retry once
                    let _ = std::fs::remove_file(&lock_path);
                }
                Err(e) => return Err(e.into()),
            }
        }
        bail!(
            "Failed to acquire repository lock at {}",
            lock_path.display()
        );
    }
}

impl Drop for RepoPidLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.lock_path);
    }
}

fn pid_is_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return false;
            }
            let mut code: u32 = 0;
            let ok = GetExitCodeProcess(h, &mut code);
            CloseHandle(h);
            ok != 0 && code == STILL_ACTIVE as u32
        }
    }
    #[cfg(unix)]
    {
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }
    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

pub fn takt_home_dir() -> PathBuf {
    takt_core::takt_home_dir()
}

pub fn repo_id_for(repo_root: &Path) -> String {
    let canon = repo_root
        .canonicalize()
        .unwrap_or_else(|_| repo_root.to_path_buf());
    blake3::hash(canon.to_string_lossy().as_bytes())
        .to_hex()
        .to_string()[..12]
        .to_string()
}

impl ShadowWorkspace {
    /// Opens (or creates) the persistent warm shadow workspace for `repo_root` and
    /// incrementally syncs changed/removed files while preserving the warm Cargo target dir.
    pub fn open_and_sync(repo_root: &Path, policy: &PolicyConfig) -> Result<Self> {
        let t0 = std::time::Instant::now();
        let home = takt_home_dir();
        let shadow_parent = home.join("shadow");
        let repo_id = repo_id_for(repo_root);
        let lock = RepoPidLock::acquire(&shadow_parent, &repo_id)?;

        let workdir = shadow_parent.join(&repo_id);
        let cargo_target_dir = home.join("t").join(&repo_id);
        std::fs::create_dir_all(&workdir)?;
        std::fs::create_dir_all(&cargo_target_dir)?;

        let (files_copied, files_removed) = sync_repo_to_shadow(repo_root, &workdir, policy)?;

        Ok(Self {
            repo_root: repo_root.to_path_buf(),
            workdir,
            cargo_target_dir,
            sync_ms: t0.elapsed().as_millis(),
            files_copied,
            files_removed,
            _lock: lock,
        })
    }

    /// Writes a validated repository-relative file inside the shadow workspace only.
    pub fn write_file(&self, rel_path: &str, content: &str) -> Result<()> {
        let _ = PolicyGate::resolve_safe_write_path(&self.repo_root, Path::new(rel_path))
            .map_err(|e| anyhow::anyhow!("Shadow workspace blocked write to `{rel_path}`: {e}"))?;
        let abs = PolicyGate::resolve_safe_write_path(&self.workdir, Path::new(rel_path))
            .map_err(|e| anyhow::anyhow!("Shadow workspace blocked write to `{rel_path}`: {e}"))?;
        if let Some(parent) = abs.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&abs, content)
            .with_context(|| format!("Failed writing shadow file {}", abs.display()))?;
        Ok(())
    }

    pub fn remove_file(&self, rel_path: &str) -> Result<()> {
        let _ = PolicyGate::resolve_safe_write_path(&self.repo_root, Path::new(rel_path))
            .map_err(|e| anyhow::anyhow!("Shadow workspace blocked remove of `{rel_path}`: {e}"))?;
        let abs = PolicyGate::resolve_safe_write_path(&self.workdir, Path::new(rel_path))
            .map_err(|e| anyhow::anyhow!("Shadow workspace blocked remove of `{rel_path}`: {e}"))?;
        if abs.exists() {
            let _ = std::fs::remove_file(&abs);
        }
        Ok(())
    }

    /// Restores the shadow workspace's modified files to match `state_files` (relative to baseline).
    pub fn restore_state(
        &self,
        baseline_files: &HashMap<String, Option<String>>,
        target_state: &HashMap<String, String>,
        touched_paths: &HashSet<String>,
    ) -> Result<()> {
        for rel in touched_paths {
            if let Some(content) = target_state.get(rel) {
                self.write_file(rel, content)?;
            } else if let Some(Some(orig)) = baseline_files.get(rel) {
                self.write_file(rel, orig)?;
            } else {
                // File did not exist at baseline and is not in target_state
                self.remove_file(rel)?;
            }
        }
        Ok(())
    }
}

fn sync_repo_to_shadow(
    repo_root: &Path,
    workdir: &Path,
    policy: &PolicyConfig,
) -> Result<(usize, usize)> {
    let mut expected_files: HashSet<String> = HashSet::new();
    let mut copied = 0usize;

    let mut builder = WalkBuilder::new(repo_root);
    builder
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .filter_entry(|e| {
            let name = e.file_name().to_str().unwrap_or("");
            !matches!(
                name,
                ".git" | ".takt" | "target" | "node_modules" | ".venv" | "venv" | "__pycache__"
            )
        });

    for entry in builder.build().filter_map(|e| e.ok()) {
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let src = entry.path();
        let Ok(rel) = src.strip_prefix(repo_root) else {
            continue;
        };
        if rel.as_os_str().is_empty() || SecretAirlock::is_blocked_path(rel, policy) {
            continue;
        }
        let rel_norm = rel.to_string_lossy().replace('\\', "/");
        expected_files.insert(rel_norm);

        let dst = workdir.join(rel);
        let src_bytes = std::fs::read(src)?;
        if !shadow_has_same_bytes(&dst, &src_bytes) {
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            // WO-005 SPEC-2 §1: Replace differing/missing files with repo bytes carrying
            // current time (never `fs::copy` or `set_modified`, which preserve stale repo mtime
            // on Windows and hide reverted candidates from Cargo).
            std::fs::write(&dst, &src_bytes)?;
            copied += 1;
        }
    }

    // Remove stale files in shadow that no longer exist in repo (preserving `.takt-target`!)
    let mut removed = 0usize;
    for entry in walkdir::WalkDir::new(workdir)
        .into_iter()
        .filter_entry(|e| e.file_name().to_str().unwrap_or("") != ".takt-target")
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(workdir) else {
            continue;
        };
        let rel_norm = rel.to_string_lossy().replace('\\', "/");
        if !expected_files.contains(&rel_norm) {
            let _ = std::fs::remove_file(entry.path());
            removed += 1;
        }
    }

    Ok((copied, removed))
}

fn shadow_has_same_bytes(dst: &Path, src_bytes: &[u8]) -> bool {
    let Ok(dst_meta) = std::fs::metadata(dst) else {
        return false;
    };
    if !dst_meta.is_file() || dst_meta.len() != src_bytes.len() as u64 {
        return false;
    }
    std::fs::read(dst)
        .map(|dst_bytes| dst_bytes == src_bytes)
        .unwrap_or(false)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UndoManifest {
    pub run_id: String,
    pub files: Vec<UndoFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UndoFileEntry {
    pub rel_path: String,
    pub existed_before: bool,
    pub after_hash: String,
}

/// Atomically writes changed files into `repo_root` (§6.6):
/// 1. Validates every path via `PolicyGate`.
/// 2. Checks that every existing target file still matches `expected_baseline_hashes`
///    (otherwise aborts with `repository changed during the run`).
/// 3. Saves originals under `.takt/undo/<run-id>/` for `takt undo`.
/// 4. Writes via temp file + atomic rename.
pub fn atomic_apply_with_undo(
    repo_root: &Path,
    run_id: &str,
    files: &[(String, String)],
    expected_baseline_hashes: &HashMap<String, Option<String>>,
) -> Result<()> {
    // 1. Validate all paths & check concurrent user modifications before touching a single file
    let mut validated: Vec<(String, PathBuf, String)> = Vec::with_capacity(files.len());
    for (rel, new_content) in files {
        let abs = PolicyGate::resolve_safe_write_path(repo_root, Path::new(rel))
            .map_err(|e| anyhow::anyhow!("Blocked applying patch to `{rel}`: {e}"))?;
        if abs.is_dir() {
            bail!(
                "Blocked applying patch to `{}`: the path is a directory",
                rel
            );
        }
        if let Some(expected_hash) = expected_baseline_hashes.get(rel) {
            let current_hash = if abs.exists() {
                let bytes = std::fs::read(&abs)?;
                Some(blake3::hash(&bytes).to_hex().to_string())
            } else {
                None
            };
            if &current_hash != expected_hash {
                bail!(
                    "repository changed during the run: `{}` was modified externally",
                    rel
                );
            }
        }
        validated.push((rel.clone(), abs, new_content.clone()));
    }

    // 2. Save originals for `takt undo`
    let undo_dir = repo_root.join(".takt").join("undo").join(run_id);
    std::fs::create_dir_all(&undo_dir)?;
    let mut entries = Vec::new();
    // (absolute path, original bytes or None when the file was created) for every file written.
    let mut landed: Vec<(std::path::PathBuf, Option<Vec<u8>>)> = Vec::new();
    let mut failure: Option<anyhow::Error> = None;
    for (rel, abs, new_content) in &validated {
        match apply_one_file(abs, &undo_dir, rel, new_content) {
            Ok((entry, original)) => {
                landed.push((abs.clone(), original));
                entries.push(entry);
            }
            Err(e) => {
                failure = Some(e);
                break;
            }
        }
    }
    if let Some(e) = failure {
        // All or nothing: put back what was written, drop what was created, keep no undo record.
        for (abs, original) in landed.into_iter().rev() {
            match original {
                Some(bytes) => {
                    let _ = std::fs::write(&abs, bytes);
                }
                None => {
                    let _ = std::fs::remove_file(&abs);
                }
            }
        }
        let _ = std::fs::remove_dir_all(&undo_dir);
        return Err(e.context("apply aborted, repository restored"));
    }

    let manifest = UndoManifest {
        run_id: run_id.to_string(),
        files: entries,
    };
    std::fs::write(
        undo_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest)?,
    )?;
    std::fs::write(repo_root.join(".takt").join("undo").join("latest"), run_id)?;
    Ok(())
}

fn apply_one_file(
    abs: &Path,
    undo_dir: &Path,
    rel: &str,
    new_content: &str,
) -> Result<(UndoFileEntry, Option<Vec<u8>>)> {
    let existed_before = abs.exists();
    let original = if existed_before {
        let orig_bytes = std::fs::read(abs)?;
        let backup_path = undo_dir.join("orig").join(rel);
        if let Some(p) = backup_path.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::write(&backup_path, &orig_bytes)?;
        Some(orig_bytes)
    } else {
        None
    };

    if let Some(parent) = abs.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        ".{}.takt-tmp-{}",
        abs.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id()
    );
    let tmp_path = abs.with_file_name(tmp_name);
    std::fs::write(&tmp_path, new_content.as_bytes())?;
    if std::fs::rename(&tmp_path, abs).is_err() {
        // Fallback on Windows if destination exists & rename hits replace restriction
        let copied = std::fs::copy(&tmp_path, abs);
        let _ = std::fs::remove_file(&tmp_path);
        copied?;
    }

    let after_hash = blake3::hash(new_content.as_bytes()).to_hex().to_string();
    Ok((
        UndoFileEntry {
            rel_path: rel.to_string(),
            existed_before,
            after_hash,
        },
        original,
    ))
}

fn is_symlink_or_reparse(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn ensure_no_symlink_under(base: &Path, rel: &Path) -> Result<()> {
    let mut cur = base.to_path_buf();
    if is_symlink_or_reparse(&cur) {
        bail!("Undo refused: symlinked base directory `{}`", cur.display());
    }
    for comp in rel.components() {
        cur.push(comp);
        if is_symlink_or_reparse(&cur) {
            bail!(
                "Undo refused: symlinked snapshot component `{}`",
                cur.display()
            );
        }
    }
    let canon_base = std::fs::canonicalize(base)?;
    let canon_target = std::fs::canonicalize(&cur)?;
    if !canon_target.starts_with(&canon_base) {
        bail!(
            "Undo refused: snapshot `{}` resolves outside `{}`",
            cur.display(),
            base.display()
        );
    }
    Ok(())
}

/// Restores the working tree from the last applied run (`takt undo`).
/// Refuses if any file was edited since it was applied, or if the undo manifest or snapshot
/// tree contains any path-traversal, symlink, or protected control-directory target.
pub fn undo_last_applied(repo_root: &Path) -> Result<UndoManifest> {
    let undo_root = repo_root.join(".takt").join("undo");
    let latest_path = undo_root.join("latest");
    if !latest_path.exists() {
        bail!("Nothing to undo (no applied TAKT run recorded under .takt/undo/)");
    }
    if is_symlink_or_reparse(&repo_root.join(".takt"))
        || is_symlink_or_reparse(&undo_root)
        || is_symlink_or_reparse(&latest_path)
    {
        bail!("Cannot undo: symlinked .takt/undo metadata is not allowed");
    }
    let run_id = std::fs::read_to_string(&latest_path)?.trim().to_string();
    if run_id.is_empty()
        || run_id.contains('/')
        || run_id.contains('\\')
        || run_id.contains("..")
        || run_id.contains('\0')
        || run_id.contains(':')
    {
        bail!(
            "Cannot undo: invalid run id `{}` in .takt/undo/latest",
            run_id
        );
    }
    let undo_dir = undo_root.join(&run_id);
    ensure_no_symlink_under(&undo_root, Path::new(&run_id))?;
    ensure_no_symlink_under(&undo_dir, Path::new("manifest.json"))?;
    let raw = std::fs::read_to_string(undo_dir.join("manifest.json"))?;
    let manifest: UndoManifest = serde_json::from_str(&raw)?;
    let orig_root = undo_dir.join("orig");

    // Gate EVERY entry path and verify every snapshot file before modifying anything on disk.
    let mut resolved_entries: Vec<(&UndoFileEntry, PathBuf)> =
        Vec::with_capacity(manifest.files.len());
    for entry in &manifest.files {
        let abs = PolicyGate::resolve_safe_write_path(repo_root, Path::new(&entry.rel_path))
            .map_err(|e| {
                anyhow::anyhow!(
                    "Cannot undo run `{run_id}`: forbidden or out-of-repo path `{}` in undo manifest: {e}",
                    entry.rel_path
                )
            })?;
        if !abs.exists() {
            bail!(
                "Cannot undo run `{}`: `{}` was deleted since it was applied",
                run_id,
                entry.rel_path
            );
        }
        let current_hash = blake3::hash(&std::fs::read(&abs)?).to_hex().to_string();
        if current_hash != entry.after_hash {
            bail!(
                "Cannot undo run `{}`: `{}` has been edited since it was applied",
                run_id,
                entry.rel_path
            );
        }
        if entry.existed_before {
            ensure_no_symlink_under(&orig_root, Path::new(&entry.rel_path))?;
        }
        resolved_entries.push((entry, abs));
    }

    // Restore originals or delete newly created files using strictly the gate-resolved PathBuf.
    for (entry, abs) in resolved_entries {
        if entry.existed_before {
            let orig = orig_root.join(&entry.rel_path);
            let bytes = std::fs::read(&orig)?;
            std::fs::write(&abs, bytes)?;
        } else if abs.exists() {
            let _ = std::fs::remove_file(&abs);
        }
    }

    let _ = std::fs::remove_file(&latest_path);
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_apply_and_undo_refuses_external_edit() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        let lib = src.join("lib.rs");
        std::fs::write(&lib, "pub fn a() -> i32 { 1 }\n").unwrap();

        let mut base = HashMap::new();
        base.insert(
            "src/lib.rs".into(),
            Some(
                blake3::hash(b"pub fn a() -> i32 { 1 }\n")
                    .to_hex()
                    .to_string(),
            ),
        );

        atomic_apply_with_undo(
            tmp.path(),
            "run-1",
            &[("src/lib.rs".into(), "pub fn a() -> i32 { 2 }\n".into())],
            &base,
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(&lib).unwrap(),
            "pub fn a() -> i32 { 2 }\n"
        );

        // External edit makes undo refuse!
        std::fs::write(&lib, "pub fn a() -> i32 { 3 }\n").unwrap();
        assert!(undo_last_applied(tmp.path()).is_err());

        // Restore exact applied bytes -> undo succeeds and brings back `1`!
        std::fs::write(&lib, "pub fn a() -> i32 { 2 }\n").unwrap();
        undo_last_applied(tmp.path()).unwrap();
        assert_eq!(
            std::fs::read_to_string(&lib).unwrap(),
            "pub fn a() -> i32 { 1 }\n"
        );
    }

    #[test]
    fn shadow_sync_compares_bytes_and_gives_replaced_files_current_time() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let work = tmp.path().join("shadow");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        let src_a = repo.join("src/a.rs");
        let src_b = repo.join("src/b.rs");
        std::fs::write(&src_a, "pub fn a() -> u32 { 1 }\n").unwrap();
        std::fs::write(&src_b, "pub fn b() -> u32 { 1 }\n").unwrap();

        // Back-date repo files by 10 seconds so any accidental mtime copy is obvious.
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&src_a)
            .unwrap()
            .set_modified(old)
            .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&src_b)
            .unwrap()
            .set_modified(old)
            .unwrap();

        let pol = PolicyConfig::default();
        let (copied, removed) = sync_repo_to_shadow(&repo, &work, &pol).unwrap();
        assert_eq!((copied, removed), (2, 0));

        let dst_a = work.join("src/a.rs");
        let dst_b = work.join("src/b.rs");
        let mtime_b_before = std::fs::metadata(&dst_b).unwrap().modified().unwrap();
        assert!(
            mtime_b_before > old,
            "shadow file must never inherit old repo mtime"
        );

        // Simulate a failed candidate modifying shadow/src/a.rs with same byte length.
        std::thread::sleep(std::time::Duration::from_millis(50));
        std::fs::write(&dst_a, "pub fn a() -> u32 { 2 }\n").unwrap();
        let mtime_a_candidate = std::fs::metadata(&dst_a).unwrap().modified().unwrap();

        std::thread::sleep(std::time::Duration::from_millis(50));
        let (copied2, removed2) = sync_repo_to_shadow(&repo, &work, &pol).unwrap();
        assert_eq!((copied2, removed2), (1, 0));
        assert_eq!(
            std::fs::read_to_string(&dst_a).unwrap(),
            "pub fn a() -> u32 { 1 }\n"
        );
        let mtime_a_reverted = std::fs::metadata(&dst_a).unwrap().modified().unwrap();
        assert!(
            mtime_a_reverted >= mtime_a_candidate && mtime_a_reverted > old,
            "reverted shadow file must carry current time, not old repo time"
        );
        let mtime_b_after = std::fs::metadata(&dst_b).unwrap().modified().unwrap();
        assert_eq!(
            mtime_b_before, mtime_b_after,
            "unchanged shadow file keeps its time"
        );
    }
}
