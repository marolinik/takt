use crate::CoWSandbox;
#[cfg(windows)]
use crate::job_win::WinJobGuard;
use anyhow::Result;
use std::net::TcpListener;
use std::path::Path;
use std::process::Stdio;
use takt_core::PolicyConfig;
use tokio::process::{Child, Command};

/// Live Vibe Parallel Preview Slot:
/// Runs an isolated web app variant on a dedicated localhost port (`:3001`, `:3002`, `:3003`
/// or an ephemeral free port), bound to a Win32 Job Object on Windows so dropping/killing a
/// losing variant immediately terminates the entire process tree with zero zombie dev servers.
pub struct PreviewSlot {
    pub index: usize,
    pub port: u16,
    pub url: String,
    pub sandbox: CoWSandbox,
    child: Child,
    #[cfg(windows)]
    _job: Option<WinJobGuard>,
}

impl PreviewSlot {
    pub async fn spawn(
        repo_root: &Path,
        slot_index: usize,
        preferred_port: Option<u16>,
        start_cmd: &str,
        files: &[(String, String)],
        policy: &PolicyConfig,
    ) -> Result<Self> {
        let port = pick_free_port(preferred_port);
        let sandbox =
            CoWSandbox::spawn(repo_root, &format!("preview-slot-{}", slot_index), policy).await?;
        for (rel, content) in files {
            sandbox.write_candidate(rel, content).await?;
        }

        let cmd_with_port = start_cmd.replace("{PORT}", &port.to_string());
        #[cfg(target_os = "windows")]
        let mut cmd = {
            let mut c = Command::new("cmd");
            c.args(["/C", &cmd_with_port]);
            c
        };
        #[cfg(not(target_os = "windows"))]
        let mut cmd = {
            let mut c = Command::new("sh");
            c.args(["-c", &cmd_with_port]);
            c
        };

        cmd.current_dir(&sandbox.workdir)
            .env("PORT", port.to_string())
            .env("TAKT_PREVIEW_PORT", port.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let child = cmd.spawn()?;
        #[cfg(windows)]
        let _job = child
            .id()
            .and_then(|pid| WinJobGuard::attach(pid, policy.sandbox.max_memory_mb).ok());

        Ok(Self {
            index: slot_index,
            port,
            url: format!("http://127.0.0.1:{}", port),
            sandbox,
            child,
            #[cfg(windows)]
            _job,
        })
    }

    pub async fn shutdown(mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
        #[cfg(windows)]
        drop(self._job);
        self.sandbox.cleanup().await;
    }
}

fn pick_free_port(preferred: Option<u16>) -> u16 {
    if let Some(p) = preferred
        && TcpListener::bind(("127.0.0.1", p)).is_ok()
    {
        return p;
    }
    TcpListener::bind(("127.0.0.1", 0))
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(3001)
}
