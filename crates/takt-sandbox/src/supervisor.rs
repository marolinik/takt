//! Cross-OS Process Tree Supervisor (Win32 `KILL_ON_JOB_CLOSE` + Unix `process_group`/`killpg`
//! + environment secret scrubbing).
//!
//! Shared across `takt-uat`, `takt-build`, `takt-admin`, and `takt-sandbox` so preview apps,
//! UAT servers, headless Chrome CDP sessions, MCP stdio servers, and CLI tools never leak
//! orphaned descendant processes or inherit sensitive API tokens.

use anyhow::{Context, Result};
use std::process::{Child, Command, ExitStatus};

/// Sensitive API, cloud, and forge credentials scrubbed from child subprocess environments
/// unless explicitly re-injected by user configuration.
pub const SECRET_ENV_VARS: &[&str] = &[
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENROUTER_API_KEY",
    "XAI_API_KEY",
    "DEEPSEEK_API_KEY",
    "HF_TOKEN",
    "HUGGING_FACE_HUB_TOKEN",
    "TAKT_GEAR2_KEY",
    "TAKT_GEAR3_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "BRAVE_API_KEY",
];

/// Removes sensitive API/cloud/forge tokens from a `std::process::Command`.
pub fn scrub_std_command_env(cmd: &mut Command) {
    for var in SECRET_ENV_VARS {
        cmd.env_remove(var);
    }
}

/// Removes sensitive API/cloud/forge tokens from a `tokio::process::Command`.
pub fn scrub_tokio_command_env(cmd: &mut tokio::process::Command) {
    for var in SECRET_ENV_VARS {
        cmd.env_remove(var);
    }
}

/// Places a `std::process::Command` in its own OS process group on Unix so `killpg` kills
/// the entire descendant tree.
pub fn configure_std_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    {
        let _ = cmd;
    }
}

/// Places a `tokio::process::Command` in its own OS process group on Unix so `killpg` kills
/// the entire descendant tree.
pub fn configure_tokio_process_group(cmd: &mut tokio::process::Command) {
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    {
        let _ = cmd;
    }
}

/// Guard binding an already-spawned OS child PID (sync or tokio) to a Win32 Job Object
/// (`KILL_ON_JOB_CLOSE`) on Windows or process-group `killpg` on Unix.
/// Dropping the guard deterministically terminates the entire process tree.
pub struct ProcessTreeGuard {
    pid: u32,
    #[cfg(windows)]
    job: Option<crate::job_win::WinJobGuard>,
    terminated: bool,
}

impl ProcessTreeGuard {
    pub fn attach(pid: u32, max_memory_mb: usize) -> Self {
        #[cfg(windows)]
        let job = crate::job_win::WinJobGuard::attach(pid, max_memory_mb).ok();
        #[cfg(not(windows))]
        let _ = max_memory_mb;

        Self {
            pid,
            #[cfg(windows)]
            job,
            terminated: false,
        }
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Deterministically terminates the child and all of its descendants.
    pub fn terminate(&mut self) {
        if self.terminated {
            return;
        }
        self.terminated = true;
        #[cfg(windows)]
        {
            if let Some(ref jg) = self.job {
                jg.terminate();
            }
        }
        #[cfg(unix)]
        {
            if self.pid > 0 {
                unsafe {
                    let _ = libc::kill(-(self.pid as libc::pid_t), libc::SIGKILL);
                }
            }
        }
    }

    /// Disarms automatic termination on drop once the child has already exited cleanly.
    pub fn disarm(&mut self) {
        self.terminated = true;
    }
}

impl Drop for ProcessTreeGuard {
    fn drop(&mut self) {
        self.terminate();
    }
}

/// Owned, supervised `std::process::Child` bound to a `ProcessTreeGuard`.
/// Replaces raw `Child` + `taskkill` clones across preview servers, UAT targets, and CDP browsers.
pub struct SupervisedProcess {
    child: Child,
    guard: ProcessTreeGuard,
}

impl SupervisedProcess {
    /// Scrubs secrets (unless `scrub_env == false`), puts the process in its own process group,
    /// spawns it, and attaches a Win32 Job Object / Unix process-group guard.
    pub fn spawn(
        mut cmd: Command,
        scrub_env: bool,
        max_memory_mb: usize,
    ) -> Result<Self> {
        if scrub_env {
            scrub_std_command_env(&mut cmd);
        }
        configure_std_process_group(&mut cmd);
        let child = cmd.spawn().context("failed spawning supervised child process")?;
        let pid = child.id();
        let guard = ProcessTreeGuard::attach(pid, max_memory_mb);
        Ok(Self { child, guard })
    }

    pub fn id(&self) -> u32 {
        self.child.id()
    }

    pub fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        let status = self.child.try_wait()?;
        if status.is_some() {
            self.guard.disarm();
        }
        Ok(status)
    }

    pub fn is_alive(&mut self) -> bool {
        matches!(self.try_wait(), Ok(None))
    }

    pub fn terminate(&mut self) {
        self.guard.terminate();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for SupervisedProcess {
    fn drop(&mut self) {
        self.terminate();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;

    #[test]
    fn supervised_process_scrubs_secrets_and_terminates_cleanly() {
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("cmd");
            c.args(["/C", "echo %OPENAI_API_KEY%"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("sh");
            c.args(["-c", "printf '%s' \"$OPENAI_API_KEY\""]);
            c
        };

        cmd.env("OPENAI_API_KEY", "sk-should-be-scrubbed-12345")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        scrub_std_command_env(&mut cmd);
        let out = cmd.output().expect("command should run");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            !text.contains("sk-should-be-scrubbed-12345"),
            "secret env var must be scrubbed, got: {text}"
        );
    }

    #[test]
    fn supervised_process_kills_long_running_child_on_drop() {
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("ping");
            c.args(["-n", "30", "127.0.0.1"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("sleep");
            c.arg("30");
            c
        };
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let mut proc = SupervisedProcess::spawn(cmd, true, 0).expect("spawn");
        assert!(proc.is_alive());
        proc.terminate();
        assert!(!proc.is_alive());
    }
}
