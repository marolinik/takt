pub mod isolation;
#[cfg(windows)]
mod job_win;
pub mod preview;
pub mod shadow;
pub mod supervisor;

pub use isolation::{
    allow_unsandboxed_override, build_linux_bwrap_args, build_linux_bwrap_args_with_target,
    build_macos_seatbelt_profile, build_macos_seatbelt_profile_with_target,
    build_sandboxed_program_command, is_symlink_or_reparse, safe_cargo_target_dir,
    try_build_linux_bwrap_args_with_target, try_build_macos_seatbelt_profile_with_target,
    validate_safe_extra_write_dir,
};
pub use preview::PreviewSlot;
pub use shadow::{
    RepoPidLock, ShadowWorkspace, UndoFileEntry, UndoManifest, atomic_apply_with_undo, repo_id_for,
    takt_home_dir, undo_last_applied,
};
pub use supervisor::{
    ProcessTreeGuard, SECRET_ENV_VARS, SupervisedProcess, configure_std_process_group,
    configure_tokio_process_group, scrub_std_command_env, scrub_tokio_command_env,
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use anyhow::bail;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use takt_core::PolicyConfig;
use takt_sec::{PolicyGate, SecretAirlock};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time::{Duration, timeout};
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct SandboxRunResult {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub duration_ms: u128,
    pub timed_out: bool,
    pub cannot_start: Option<String>,
    pub stdout: String,
    pub stderr: String,
    pub combined: String,
}

/// Runs an Oracle command inside `workdir` with `cargo_target_dir` following WO-001 §6.4:
/// - Direct spawn without a shell when no shell metacharacters are present (bypasses Windows
///   `cmd.exe` 8,191-char PATH limit completely!)
/// - Returns `cannot_start = Some(program)` when the program cannot be found or spawned
///   (never mistaken for a red test!)
/// - Sets `CARGO_TARGET_DIR`, `RUST_BACKTRACE=0`, `CARGO_TERM_COLOR=never`, `NO_COLOR=1`
/// - On timeout kills the entire process tree (Win32 Job Object `TerminateJobObject` on Windows;
///   process group `killpg` on Unix).
pub async fn run_oracle_in_dir(
    workdir: &Path,
    cargo_target_dir: &Path,
    cmd_str: &str,
    policy: &PolicyConfig,
) -> Result<SandboxRunResult> {
    let t0 = std::time::Instant::now();
    let trimmed = cmd_str.trim();
    if trimmed.is_empty() {
        return Ok(SandboxRunResult {
            success: false,
            exit_code: None,
            duration_ms: 0,
            timed_out: false,
            cannot_start: Some("<empty oracle command>".into()),
            stdout: String::new(),
            stderr: "ERROR oracle cannot start: empty command".into(),
            combined: "ERROR oracle cannot start: empty command".into(),
        });
    }

    let mut cmd = if contains_shell_syntax(trimmed) {
        let adjusted = ensure_cargo_test_no_fail_fast_str(trimmed);
        build_shell_command(workdir, cargo_target_dir, &adjusted, policy)?
    } else {
        let parts = split_command_args(trimmed);
        let Some((prog, args_slice)) = parts.split_first() else {
            return Ok(SandboxRunResult {
                success: false,
                exit_code: None,
                duration_ms: 0,
                timed_out: false,
                cannot_start: Some(trimmed.into()),
                stdout: String::new(),
                stderr: format!("ERROR oracle cannot start: {}", trimmed),
                combined: format!("ERROR oracle cannot start: {}", trimmed),
            });
        };
        let prog = prog.clone();
        let mut args: Vec<String> = args_slice.to_vec();
        ensure_cargo_test_no_fail_fast_args(&prog, &mut args);

        // Resolve program directly on PATH (works even when PATH > 10,000 chars on Windows!)
        let Some(resolved) = resolve_program_on_path(&prog, workdir) else {
            let msg = format!("ERROR oracle cannot start: {}", prog);
            return Ok(SandboxRunResult {
                success: false,
                exit_code: None,
                duration_ms: t0.elapsed().as_millis(),
                timed_out: false,
                cannot_start: Some(prog.clone()),
                stdout: String::new(),
                stderr: msg.clone(),
                combined: msg,
            });
        };

        build_direct_sandboxed_command(workdir, cargo_target_dir, &resolved, &args, policy)?
    };

    cmd.current_dir(workdir)
        .env("CARGO_TARGET_DIR", cargo_target_dir)
        .env("RUST_BACKTRACE", "0")
        .env("CARGO_TERM_COLOR", "never")
        .env("NO_COLOR", "1")
        .env("TAKT_SANDBOX", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Strip sensitive API / forge keys while inheriting all normal toolchain & test env vars.
    for secret_var in [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "TAKT_GEAR2_KEY",
        "TAKT_GEAR3_KEY",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITLAB_TOKEN",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "BRAVE_API_KEY",
    ] {
        cmd.env_remove(secret_var);
    }

    // On Unix put the oracle in its own process group so timeout kills the entire tree via killpg.
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let prog_name = split_command_args(trimmed)
                .into_iter()
                .next()
                .unwrap_or_else(|| trimmed.to_string());
            let msg = format!("ERROR oracle cannot start: {} ({})", prog_name, e);
            return Ok(SandboxRunResult {
                success: false,
                exit_code: None,
                duration_ms: t0.elapsed().as_millis(),
                timed_out: false,
                cannot_start: Some(prog_name),
                stdout: String::new(),
                stderr: msg.clone(),
                combined: msg,
            });
        }
    };

    let child_pid = child.id();

    #[cfg(windows)]
    let job_guard = child_pid
        .and_then(|pid| job_win::WinJobGuard::attach(pid, policy.sandbox.max_memory_mb).ok());

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut s) = stdout_pipe {
            let _ = s.read_to_end(&mut buf).await;
        }
        String::from_utf8_lossy(&buf).to_string()
    });
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut s) = stderr_pipe {
            let _ = s.read_to_end(&mut buf).await;
        }
        String::from_utf8_lossy(&buf).to_string()
    });

    let secs = policy.sandbox.timeout_secs.max(1);
    match timeout(Duration::from_secs(secs), child.wait()).await {
        Ok(Ok(status)) => {
            let stdout = out_task.await.unwrap_or_default();
            let stderr = err_task.await.unwrap_or_default();
            let mut combined = stdout.clone();
            if !stderr.is_empty() {
                if !combined.is_empty() && !combined.ends_with('\n') {
                    combined.push('\n');
                }
                combined.push_str(&stderr);
            }
            Ok(SandboxRunResult {
                success: status.success(),
                exit_code: status.code(),
                duration_ms: t0.elapsed().as_millis(),
                timed_out: false,
                cannot_start: None,
                stdout,
                stderr,
                combined,
            })
        }
        Ok(Err(e)) => {
            let msg = format!("Oracle wait failed: {}", e);
            Ok(SandboxRunResult {
                success: false,
                exit_code: None,
                duration_ms: t0.elapsed().as_millis(),
                timed_out: false,
                cannot_start: None,
                stdout: String::new(),
                stderr: msg.clone(),
                combined: msg,
            })
        }
        Err(_) => {
            // Hard process-tree termination before returning!
            #[cfg(windows)]
            if let Some(ref jg) = job_guard {
                jg.terminate();
            }
            #[cfg(unix)]
            if let Some(pid) = child_pid {
                unsafe {
                    let _ = libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                }
            }
            let _ = child.kill().await;
            let _ = timeout(Duration::from_secs(3), child.wait()).await;
            out_task.abort();
            err_task.abort();
            #[cfg(windows)]
            drop(job_guard);

            let msg = format!("oracle-timeout: exceeded {}s limit", secs);
            Ok(SandboxRunResult {
                success: false,
                exit_code: None,
                duration_ms: t0.elapsed().as_millis(),
                timed_out: true,
                cannot_start: None,
                stdout: String::new(),
                stderr: msg.clone(),
                combined: msg,
            })
        }
    }
}

/// WO-002 E7(a): Ensures `cargo test` commands include `--no-fail-fast` before any standalone `--`.
fn ensure_cargo_test_no_fail_fast_args(prog: &str, args: &mut Vec<String>) {
    let base = Path::new(prog)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(prog)
        .to_ascii_lowercase();
    if base != "cargo" && base != "cargo.exe" {
        return;
    }
    let first_sub = args.iter().position(|a| !a.starts_with('+'));
    if first_sub.and_then(|i| args.get(i)).map(|s| s.as_str()) != Some("test") {
        return;
    }
    let sep = args.iter().position(|a| a == "--").unwrap_or(args.len());
    if args[..sep].iter().any(|a| a == "--no-fail-fast") {
        return;
    }
    args.insert(sep, "--no-fail-fast".to_string());
}

fn ensure_cargo_test_no_fail_fast_str(cmd: &str) -> String {
    let trimmed = cmd.trim();
    if !(trimmed.starts_with("cargo test") || trimmed.starts_with("cargo.exe test")) {
        return trimmed.to_string();
    }
    if trimmed.contains("--no-fail-fast") {
        return trimmed.to_string();
    }
    if let Some((before, after)) = trimmed.split_once(" -- ") {
        format!("{} --no-fail-fast -- {}", before, after)
    } else if let Some(before) = trimmed.strip_suffix(" --") {
        format!("{} --no-fail-fast --", before)
    } else {
        format!("{} --no-fail-fast", trimmed)
    }
}

fn contains_shell_syntax(cmd: &str) -> bool {
    cmd.contains('|')
        || cmd.contains("&&")
        || cmd.contains("||")
        || cmd.contains(';')
        || cmd.contains('>')
        || cmd.contains('<')
        || cmd.contains('$')
        || cmd.contains('%')
        || cmd.contains('`')
        || cmd.contains('\n')
        || cmd.contains('*')
        || cmd.contains('?')
}

/// Splits a command line into argv tokens respecting single and double quotes.
pub fn split_command_args(cmd: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut has_content = false;

    for ch in cmd.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {
                cur.push(ch);
                has_content = true;
            }
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                has_content = true;
            }
            None if ch.is_whitespace() => {
                if has_content {
                    args.push(std::mem::take(&mut cur));
                    has_content = false;
                }
            }
            None => {
                cur.push(ch);
                has_content = true;
            }
        }
    }
    if has_content {
        args.push(cur);
    }
    args
}

/// Resolves an executable directly on `PATH` (with `PATHEXT` on Windows), completely bypassing
/// `cmd.exe`'s 8,191-character PATH length limit.
pub fn resolve_program_on_path(program: &str, workdir: &Path) -> Option<PathBuf> {
    let p = Path::new(program);
    if p.components().count() > 1 || p.is_absolute() {
        let candidate = if p.is_absolute() {
            p.to_path_buf()
        } else {
            workdir.join(p)
        };
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            for ext in windows_pathext() {
                let with_ext = PathBuf::from(format!("{}{}", candidate.display(), ext));
                if with_ext.is_file() {
                    return Some(with_ext);
                }
            }
        }
        return None;
    }

    let path_var = std::env::var_os("PATH")?;
    #[cfg(windows)]
    let exts = windows_pathext();

    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let direct = dir.join(program);
        if direct.is_file() {
            return Some(direct);
        }
        #[cfg(windows)]
        {
            for ext in &exts {
                let with_ext = dir.join(format!("{}{}", program, ext));
                if with_ext.is_file() {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

#[cfg(windows)]
fn windows_pathext() -> Vec<String> {
    std::env::var("PATHEXT")
        .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into())
        .split(';')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

#[cfg(windows)]
fn dedup_windows_path() -> Option<String> {
    let raw = std::env::var("PATH").ok()?;
    let mut seen = std::collections::HashSet::new();
    let mut kept = Vec::new();
    for entry in raw.split(';') {
        let t = entry.trim();
        if t.is_empty() {
            continue;
        }
        if seen.insert(t.to_ascii_lowercase()) {
            kept.push(t);
        }
    }
    Some(kept.join(";"))
}

/// Kills a spawned `std::process::Child` and its entire Unix process group (if spawned with
/// `process_group(0)`) so no child processes survive a timeout or hold stdout/stderr pipes open.
pub fn kill_std_child_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pid = child.id() as libc::pid_t;
        if pid > 0 {
            unsafe {
                let _ = libc::kill(-pid, libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Reports whether this host OS has a kernel-enforced filesystem read-isolation sandbox
/// (`bwrap` on Linux, `sandbox-exec` on macOS) capable of blocking target processes from
/// reading outside a staged verification directory.
pub fn has_os_read_isolation() -> bool {
    #[cfg(target_os = "linux")]
    {
        static BWRAP_USABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *BWRAP_USABLE.get_or_init(|| {
            has_bin("bwrap")
                && std::process::Command::new("bwrap")
                    .args([
                        "--ro-bind",
                        "/",
                        "/",
                        "--unshare-net",
                        "--unshare-pid",
                        "--",
                        "/bin/true",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
        })
    }
    #[cfg(target_os = "macos")]
    {
        static SEATBELT_USABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *SEATBELT_USABLE.get_or_init(|| {
            has_bin("sandbox-exec")
                && std::process::Command::new("sandbox-exec")
                    .args(["-p", "(version 1)(allow default)", "/usr/bin/true"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

/// Returns true when the oracle command invokes TAKT's own trusted `takt uat (run|probe)`
/// verifier binary. Wrapping `takt uat` itself in an outer `bwrap` hides its `--uat` path under
/// `--tmpfs /tmp` and prevents `takt uat` from launching its own inner OS sandbox around the
/// untrusted target application.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_self_takt_uat_verifier(workdir: &Path, resolved: &Path, args: &[String]) -> bool {
    if args.first().map(String::as_str) != Some("uat")
        || !matches!(args.get(1).map(String::as_str), Some("run" | "probe"))
    {
        return false;
    }
    let canon_res = std::fs::canonicalize(resolved).unwrap_or_else(|_| resolved.to_path_buf());
    let canon_wd = std::fs::canonicalize(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    // Never trust a binary living inside the untrusted repo/sandbox workdir.
    if canon_res.starts_with(&canon_wd) {
        return false;
    }
    let Ok(me) = std::env::current_exe() else {
        return false;
    };
    let canon_me = std::fs::canonicalize(&me).unwrap_or(me);
    if canon_res == canon_me {
        return true;
    }
    // Support in-process integration tests (`target/debug/deps/<test>` or `target/debug/build/takt/...`)
    // invoking the sibling compiled `takt` binary from the same Cargo target tree.
    let res_name = canon_res.file_name().and_then(|s| s.to_str());
    if res_name == Some("takt")
        && let Some(res_dir) = canon_res.parent()
        && canon_me.starts_with(res_dir)
    {
        return true;
    }
    false
}

fn build_direct_sandboxed_command(
    workdir: &Path,
    cargo_target_dir: &Path,
    resolved: &Path,
    args: &[String],
    policy: &PolicyConfig,
) -> Result<Command> {
    #[cfg(target_os = "linux")]
    {
        if !policy.sandbox.allow_network_during_verify
            && !is_self_takt_uat_verifier(workdir, resolved, args)
        {
            if has_os_read_isolation() {
                let mut bwrap_args =
                    build_linux_bwrap_args_prefix(workdir, Some(cargo_target_dir), false)?;
                bwrap_args.push("--".to_string());
                bwrap_args.push(resolved.to_string_lossy().to_string());
                bwrap_args.extend(args.iter().cloned());
                let mut c = Command::new("bwrap");
                c.args(&bwrap_args);
                return Ok(c);
            }
            if !allow_unsandboxed_override() {
                bail!(
                    "Linux OS sandbox (`bwrap`) is unavailable; refusing to execute verification command `{}` unsandboxed. Install/enable `bwrap` or set `TAKT_ALLOW_UNSANDBOXED=1` to explicitly opt out.",
                    resolved.display()
                );
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if !policy.sandbox.allow_network_during_verify
            && !is_self_takt_uat_verifier(workdir, resolved, args)
        {
            if has_os_read_isolation() {
                let profile = try_build_macos_seatbelt_profile_with_target(
                    workdir,
                    Some(cargo_target_dir),
                    false,
                )?;
                let mut c = Command::new("sandbox-exec");
                c.args(["-p", &profile]);
                c.arg(resolved);
                c.args(args);
                return Ok(c);
            }
            if !allow_unsandboxed_override() {
                bail!(
                    "macOS OS sandbox (`sandbox-exec`) is unavailable; refusing to execute verification command `{}` unsandboxed. Set `TAKT_ALLOW_UNSANDBOXED=1` to explicitly opt out.",
                    resolved.display()
                );
            }
        }
    }
    let _ = (workdir, cargo_target_dir, policy);
    let mut c = Command::new(resolved);
    c.args(args);
    Ok(c)
}

#[cfg(target_os = "linux")]
fn build_linux_bwrap_args_prefix(
    workdir: &Path,
    extra_write_dir: Option<&Path>,
    allow_net: bool,
) -> Result<Vec<String>> {
    let full = try_build_linux_bwrap_args_with_target(workdir, extra_write_dir, "", allow_net)?;
    // Strip trailing `-- sh -c ""` so callers append `-- <prog> <args...>` cleanly (never `-- --`!)
    let cut = full.iter().rposition(|a| a == "--").unwrap_or(full.len());
    Ok(full[..cut].to_vec())
}

fn build_shell_command(
    workdir: &Path,
    cargo_target_dir: &Path,
    cmd_str: &str,
    policy: &PolicyConfig,
) -> Result<Command> {
    #[cfg(target_os = "windows")]
    {
        let _ = (workdir, cargo_target_dir, policy);
        let mut c = Command::new("cmd");
        c.args(["/C", cmd_str]);
        if let Some(deduped) = dedup_windows_path() {
            c.env("PATH", deduped);
        }
        Ok(c)
    }
    #[cfg(target_os = "linux")]
    {
        if !policy.sandbox.allow_network_during_verify {
            if has_os_read_isolation() {
                let mut c = Command::new("bwrap");
                c.args(try_build_linux_bwrap_args_with_target(
                    workdir,
                    Some(cargo_target_dir),
                    cmd_str,
                    false,
                )?);
                return Ok(c);
            }
            if !allow_unsandboxed_override() {
                bail!(
                    "Linux OS sandbox (`bwrap`) is unavailable; refusing to execute shell verification command unsandboxed. Install/enable `bwrap` or set `TAKT_ALLOW_UNSANDBOXED=1` to explicitly opt out."
                );
            }
        }
        let mut c = Command::new("sh");
        c.args(["-c", cmd_str]);
        Ok(c)
    }
    #[cfg(target_os = "macos")]
    {
        if !policy.sandbox.allow_network_during_verify {
            if has_os_read_isolation() {
                let profile = try_build_macos_seatbelt_profile_with_target(
                    workdir,
                    Some(cargo_target_dir),
                    false,
                )?;
                let mut c = Command::new("sandbox-exec");
                c.args(["-p", &profile, "sh", "-c", cmd_str]);
                return Ok(c);
            }
            if !allow_unsandboxed_override() {
                bail!(
                    "macOS OS sandbox (`sandbox-exec`) is unavailable; refusing to execute shell verification command unsandboxed. Set `TAKT_ALLOW_UNSANDBOXED=1` to explicitly opt out."
                );
            }
        }
        let mut c = Command::new("sh");
        c.args(["-c", cmd_str]);
        Ok(c)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = (workdir, cargo_target_dir, policy);
        let mut c = Command::new("sh");
        c.args(["-c", cmd_str]);
        Ok(c)
    }
}

/// Throwaway isolated workspace copy (kept for parallel races & preview slots; labelled honestly as `copy`).
pub struct CoWSandbox {
    pub workdir: PathBuf,
    pub repo_root: PathBuf,
    pub shared_cargo_target: PathBuf,
    pub strategy: &'static str,
    pub spawn_ms: u128,
}

impl CoWSandbox {
    pub async fn spawn(repo_root: &Path, race_id: &str, policy: &PolicyConfig) -> Result<Self> {
        let t0 = std::time::Instant::now();
        let base = takt_home_dir()
            .join("sandboxes")
            .join(repo_id_for(repo_root));
        tokio::fs::create_dir_all(&base).await?;

        let safe_id: String = race_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let workdir = base.join(safe_id);
        if workdir.exists() {
            let _ = tokio::fs::remove_dir_all(&workdir).await;
        }
        tokio::fs::create_dir_all(&workdir).await?;
        let isolated_cargo_target = workdir.join(".takt-target");
        tokio::fs::create_dir_all(&isolated_cargo_target).await?;

        let root_owned = repo_root.to_path_buf();
        let dest_owned = workdir.to_path_buf();
        let pol_owned = policy.clone();
        tokio::task::spawn_blocking(move || fast_copy_tree(&root_owned, &dest_owned, &pol_owned))
            .await??;

        Ok(Self {
            workdir,
            repo_root: repo_root.to_path_buf(),
            shared_cargo_target: isolated_cargo_target,
            strategy: "copy",
            spawn_ms: t0.elapsed().as_millis(),
        })
    }

    pub async fn write_candidate(&self, rel_path: &str, content: &str) -> Result<()> {
        let abs = PolicyGate::resolve_safe_write_path(&self.workdir, Path::new(rel_path))
            .map_err(|e| anyhow::anyhow!("Sandbox blocked candidate write: {e}"))?;
        if let Some(parent) = abs.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(&abs, content)
            .await
            .with_context(|| format!("Failed writing candidate {}", abs.display()))?;
        Ok(())
    }

    pub async fn run_command(
        &self,
        cmd_str: &str,
        policy: &PolicyConfig,
    ) -> Result<SandboxRunResult> {
        run_oracle_in_dir(&self.workdir, &self.shared_cargo_target, cmd_str, policy).await
    }

    pub async fn cleanup(self) {
        let _ = tokio::fs::remove_dir_all(&self.workdir).await;
    }
}

fn fast_copy_tree(repo_root: &Path, workdir: &Path, policy: &PolicyConfig) -> Result<()> {
    for entry in WalkDir::new(repo_root)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_str().unwrap_or("");
            !matches!(
                name,
                ".git" | ".takt" | "target" | "node_modules" | ".venv" | "venv" | "__pycache__"
            )
        })
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        let Ok(rel) = path.strip_prefix(repo_root) else {
            continue;
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        if entry.file_type().is_file() && SecretAirlock::is_blocked_path(rel, policy) {
            continue;
        }
        let dest = workdir.join(rel);
        if entry.file_type().is_dir() {
            std::fs::create_dir_all(&dest)?;
        } else if entry.file_type().is_file() {
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::copy(path, &dest)?;
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn has_bin(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|dir| dir.join(name).is_file()))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sandbox_isolates_secrets_blocks_traversal_and_runs_oracle() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("hello.txt"), "original").unwrap();
        std::fs::write(tmp.path().join(".env"), "TOP_SECRET=12345").unwrap();

        let pol = PolicyConfig::default();
        let sb = CoWSandbox::spawn(tmp.path(), "test-race-1", &pol)
            .await
            .unwrap();

        assert!(!sb.workdir.join(".env").exists());
        assert!(sb.workdir.join("hello.txt").exists());
        assert!(sb.write_candidate("../../escape.txt", "pwn").await.is_err());

        sb.write_candidate("hello.txt", "mutated").await.unwrap();
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("hello.txt")).unwrap(),
            "original"
        );

        let verdict = sb.run_command("cargo --version", &pol).await.unwrap();
        assert!(verdict.success);
        assert!(verdict.stdout.contains("cargo"));

        let bad = sb
            .run_command("wo001-definitely-missing-bin --version", &pol)
            .await
            .unwrap();
        assert!(bad.cannot_start.is_some());

        let wd = sb.workdir.clone();
        sb.cleanup().await;
        assert!(!wd.exists());
    }
}
