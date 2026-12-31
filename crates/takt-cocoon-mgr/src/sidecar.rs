//! Verified installation and supervised lifecycle management for the Apache-2.0
//! `kvark-cocoon` (`cocoon-serve`) deterministic GPU inference sidecar.

use crate::manifest::{
    COCOON_VERSION, PinnedReleaseAsset, current_platform_asset, verify_archive_sha256,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use takt_sandbox::SupervisedProcess;

pub fn takt_engines_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("TAKT_HOME")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom).join("engines");
    }
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        return PathBuf::from(home).join(".takt").join("engines");
    }
    PathBuf::from(".takt").join("engines")
}

pub fn installed_cocoon_binary() -> Option<PathBuf> {
    let bin_name = if cfg!(windows) {
        "cocoon-serve.exe"
    } else {
        "cocoon-serve"
    };
    let managed_dir = takt_engines_dir().join(format!("kvark-cocoon-v{COCOON_VERSION}"));
    for cand in [
        managed_dir.join(bin_name),
        managed_dir.join("bin").join(bin_name),
    ] {
        if cand.is_file() {
            return Some(cand);
        }
    }
    // Check nested single-directory archive layouts inside managed_dir
    if let Ok(rd) = std::fs::read_dir(&managed_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let nested = p.join(bin_name);
                if nested.is_file() {
                    return Some(nested);
                }
            }
        }
    }
    takt_sandbox::resolve_program_on_path(bin_name, Path::new("."))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CocoonInstallResult {
    pub version: String,
    pub binary_path: String,
    pub sha256: String,
    pub already_installed: bool,
}

/// Downloads official Apache-2.0 `kvark-cocoon v0.9.0` for the current platform, verifies the
/// pinned SHA-256 digest BEFORE extraction (fail-closed!), and extracts to `~/.takt/engines/`.
pub async fn download_and_verify_cocoon(force_reinstall: bool) -> Result<CocoonInstallResult> {
    let asset: &PinnedReleaseAsset = current_platform_asset().ok_or_else(|| {
        anyhow::anyhow!(
            "no official prebuilt kvark-cocoon v{COCOON_VERSION} binary for {}/{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
    })?;

    if !force_reinstall && let Some(existing) = installed_cocoon_binary() {
        return Ok(CocoonInstallResult {
            version: asset.version.to_string(),
            binary_path: existing.to_string_lossy().to_string(),
            sha256: asset.sha256.to_string(),
            already_installed: true,
        });
    }

    let install_dir = takt_engines_dir().join(format!("kvark-cocoon-v{}", asset.version));
    std::fs::create_dir_all(&install_dir)?;
    let archive_path = install_dir.join(asset.filename);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .user_agent("takt-studio/2.2")
        .build()?;
    let url = asset.download_url();
    let resp = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("failed downloading {url}"))?;
    if !resp.status().is_success() {
        bail!("failed downloading {url}: HTTP {}", resp.status());
    }
    let bytes = resp.bytes().await?;
    std::fs::write(&archive_path, &bytes)?;

    // Fail-closed SHA-256 verification before any extraction!
    let verified_sha = verify_archive_sha256(&archive_path, asset.sha256)?;

    extract_archive_safely(&archive_path, &install_dir)?;
    let _ = std::fs::remove_file(&archive_path);

    let bin = installed_cocoon_binary().ok_or_else(|| {
        anyhow::anyhow!(
            "verified archive extracted into {}, but `{}` was not found inside",
            install_dir.display(),
            asset.binary_name
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(&bin) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            let _ = std::fs::set_permissions(&bin, perms);
        }
    }

    Ok(CocoonInstallResult {
        version: asset.version.to_string(),
        binary_path: bin.to_string_lossy().to_string(),
        sha256: verified_sha,
        already_installed: false,
    })
}

fn extract_archive_safely(archive: &Path, dest_dir: &Path) -> Result<()> {
    let fname = archive
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    if fname.ends_with(".zip") {
        #[cfg(windows)]
        {
            // Windows 10/11 built-in bsdtar extracts zip archives cleanly without PowerShell profile overhead.
            let st = Command::new("tar")
                .args(["-xf"])
                .arg(archive)
                .arg("-C")
                .arg(dest_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()
                .with_context(|| "failed running `tar -xf` to extract kvark-cocoon zip")?;
            if !st.status.success() {
                bail!(
                    "failed extracting zip archive: {}",
                    String::from_utf8_lossy(&st.stderr)
                );
            }
            return Ok(());
        }
        #[cfg(not(windows))]
        {
            let st = Command::new("unzip")
                .args(["-o"])
                .arg(archive)
                .arg("-d")
                .arg(dest_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()?;
            if !st.status.success() {
                bail!("unzip failed: {}", String::from_utf8_lossy(&st.stderr));
            }
            return Ok(());
        }
    }

    let st = Command::new("tar")
        .args(["-xzf"])
        .arg(archive)
        .arg("-C")
        .arg(dest_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| "failed running `tar -xzf` to extract kvark-cocoon archive")?;
    if !st.status.success() {
        bail!(
            "tar extraction failed: {}",
            String::from_utf8_lossy(&st.stderr)
        );
    }
    Ok(())
}

struct RunningCocoon {
    model: String,
    port: u16,
    endpoint: String,
    api_key: String,
    numeric_profile_sha256: Option<String>,
    child: SupervisedProcess,
}

/// Manages a single loopback `cocoon-serve` sidecar bound directly to TAKT's `gear1_local`.
#[derive(Default)]
pub struct CocoonSupervisor {
    active: Mutex<Option<RunningCocoon>>,
}

impl CocoonSupervisor {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn status(&self) -> Value {
        let bin = installed_cocoon_binary();
        let asset = current_platform_asset();
        let mut guard = self.active.lock().unwrap();
        if let Some(ref mut r) = *guard {
            if matches!(r.child.try_wait(), Ok(None)) {
                return json!({
                    "installed": bin.is_some(),
                    "binary_path": bin.map(|p| p.to_string_lossy().to_string()),
                    "pinned_version": COCOON_VERSION,
                    "pinned_sha256": asset.map(|a| a.sha256),
                    "running": true,
                    "model": r.model,
                    "port": r.port,
                    "endpoint": r.endpoint,
                    "numeric_profile_sha256": r.numeric_profile_sha256,
                    "pid": r.child.id(),
                });
            }
            *guard = None;
        }
        json!({
            "installed": bin.is_some(),
            "binary_path": bin.map(|p| p.to_string_lossy().to_string()),
            "pinned_version": COCOON_VERSION,
            "pinned_sha256": asset.map(|a| a.sha256),
            "running": false,
        })
    }

    pub fn stop(&self) -> Value {
        let mut guard = self.active.lock().unwrap();
        if let Some(mut r) = guard.take() {
            r.child.terminate();
            return json!({ "ok": true, "stopped_model": r.model });
        }
        json!({ "ok": true, "stopped_model": null })
    }

    pub fn active_api_key(&self) -> Option<String> {
        self.active
            .lock()
            .unwrap()
            .as_ref()
            .map(|r| r.api_key.clone())
    }

    /// Launches `cocoon-serve` in attested deterministic mode on an authenticated loopback port.
    /// Returns `(endpoint_url, api_key, status_json)` so the caller can auto-bind `gear1_local`.
    pub fn start_model(&self, hf_model_uri: &str, requested_port: Option<u16>) -> Result<(String, String, Value)> {
        let bin = installed_cocoon_binary().ok_or_else(|| {
            anyhow::anyhow!("kvark-cocoon binary not installed yet (click Install Kvark Cocoon v{COCOON_VERSION} first)")
        })?;
        let model = hf_model_uri.trim();
        if model.is_empty() || model.starts_with('-') {
            bail!("invalid model URI `{model}`");
        }
        let _ = self.stop();

        let port = match requested_port.filter(|&p| p > 0) {
            Some(p) => p,
            None => {
                let l = TcpListener::bind(("127.0.0.1", 0))?;
                l.local_addr()?.port()
            }
        };

        let api_key = format!(
            "cocoon-{}",
            &blake3::hash(format!("takt-cocoon-{port}-{}", chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)).as_bytes())
                .to_hex()[..24]
        );
        let log_dir = takt_engines_dir().join("logs");
        std::fs::create_dir_all(&log_dir)?;
        let stderr_path = log_dir.join("cocoon-serve.stderr.log");
        let stderr_file = std::fs::File::create(&stderr_path)
            .map(Stdio::from)
            .unwrap_or_else(|_| Stdio::null());

        let mut cmd = Command::new(&bin);
        cmd.args([
            "--pull",
            model,
            "--profile",
            "attested",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--api-key",
            &api_key,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr_file);

        let mut child = SupervisedProcess::spawn(cmd, true, 0)
            .with_context(|| format!("failed launching {}", bin.display()))?;

        // Wait up to 45s for health ready (first pull/load can take longer, returns early if process crashes)
        let deadline = Instant::now() + Duration::from_secs(45);
        let mut profile_sha: Option<String> = None;
        let mut ready = false;
        while Instant::now() < deadline {
            if let Ok(Some(st)) = child.try_wait() {
                let tail = std::fs::read_to_string(&stderr_path).unwrap_or_default();
                let short: String = tail.chars().rev().take(600).collect::<String>().chars().rev().collect();
                bail!("cocoon-serve exited early ({st}): {short}");
            }
            if let Some(health) = probe_cocoon_health(port) {
                profile_sha = health
                    .get("numeric_profile_sha256")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }

        if !ready {
            child.terminate();
            bail!("cocoon-serve did not become healthy on 127.0.0.1:{port} within 45s");
        }

        let endpoint = format!("http://127.0.0.1:{port}/v1");
        let pid = child.id();
        *self.active.lock().unwrap() = Some(RunningCocoon {
            model: model.to_string(),
            port,
            endpoint: endpoint.clone(),
            api_key: api_key.clone(),
            numeric_profile_sha256: profile_sha.clone(),
            child,
        });

        let payload = json!({
            "ok": true,
            "running": true,
            "model": model,
            "port": port,
            "endpoint": endpoint,
            "numeric_profile_sha256": profile_sha,
            "pid": pid,
        });
        Ok((endpoint, api_key, payload))
    }
}

impl Drop for CocoonSupervisor {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active.lock()
            && let Some(mut r) = guard.take()
        {
            r.child.terminate();
        }
    }
}

fn probe_cocoon_health(port: u16) -> Option<Value> {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(300)).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_millis(400)));
    let req = format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let txt = String::from_utf8_lossy(&raw);
    let (head, body) = txt.split_once("\r\n\r\n")?;
    if !head.contains(" 200 ") {
        return None;
    }
    serde_json::from_str(body.trim()).ok().or_else(|| Some(json!({ "status": "ok" })))
}
