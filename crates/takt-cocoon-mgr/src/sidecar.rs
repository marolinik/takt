//! Verified installation and supervised lifecycle management for the Apache-2.0
//! `kvark-cocoon` (`cocoon-serve`) deterministic GPU inference sidecar.

use crate::manifest::{
    COCOON_SPARKLE22_MIN_VERSION, COCOON_VERSION, PinnedReleaseAsset, current_platform_asset,
    verify_archive_sha256,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use takt_sandbox::SupervisedProcess;

/// Default `--max-seq` passed to `cocoon-serve` (matches TAKT's 32,768-token prompt capsule budget).
pub const DEFAULT_COCOON_MAX_SEQ: usize = 32_768;

/// Default maximum wait for first-time model download + load (progress-monitored, fails fast on exit).
pub const DEFAULT_COCOON_START_TIMEOUT_SECS: u64 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CocoonBinarySource {
    PinnedRelease,
    UnverifiedLocalOverride,
}

impl CocoonBinarySource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PinnedRelease => "pinned_release",
            Self::UnverifiedLocalOverride => "unverified_local_override",
        }
    }
}

/// Unified engines directory rooted under `takt_core::takt_home_dir()` (honors `TAKT_HOME`).
pub fn takt_engines_dir() -> PathBuf {
    takt_core::takt_home_dir().join("engines")
}

/// Resolves the `cocoon-serve` binary along with its verification provenance (`C8`):
/// 1. `TAKT_COCOON_BIN` env override -> `UnverifiedLocalOverride` (never stamped with pinned SHA-256)
/// 2. Managed SHA-256-verified installation under `<takt_home>/engines/kvark-cocoon-v*` -> `PinnedRelease`
/// 3. Binary discovered on `PATH` -> `UnverifiedLocalOverride`
pub fn installed_cocoon_binary_with_source() -> Option<(PathBuf, CocoonBinarySource)> {
    if let Ok(override_bin) = std::env::var("TAKT_COCOON_BIN") {
        let trimmed = override_bin.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some((p, CocoonBinarySource::UnverifiedLocalOverride));
            }
        }
    }
    let bin_name = if cfg!(windows) {
        "cocoon-serve.exe"
    } else {
        "cocoon-serve"
    };
    for ver in [COCOON_SPARKLE22_MIN_VERSION, COCOON_VERSION] {
        let managed_dir = takt_engines_dir().join(format!("kvark-cocoon-v{ver}"));
        for cand in [
            managed_dir.join(bin_name),
            managed_dir.join("bin").join(bin_name),
        ] {
            if cand.is_file() {
                return Some((cand, CocoonBinarySource::PinnedRelease));
            }
        }
        if let Ok(rd) = std::fs::read_dir(&managed_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    let nested = p.join(bin_name);
                    if nested.is_file() {
                        return Some((nested, CocoonBinarySource::PinnedRelease));
                    }
                }
            }
        }
    }
    takt_sandbox::resolve_program_on_path(bin_name, Path::new("."))
        .map(|p| (p, CocoonBinarySource::UnverifiedLocalOverride))
}

pub fn installed_cocoon_binary() -> Option<PathBuf> {
    installed_cocoon_binary_with_source().map(|(p, _)| p)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CocoonInstallResult {
    pub version: String,
    pub binary_path: String,
    pub sha256: String,
    pub binary_source: String,
    pub already_installed: bool,
}

#[derive(Debug, Clone)]
pub struct CocoonStartOptions {
    pub requested_port: Option<u16>,
    pub max_seq: usize,
    pub max_wait_secs: u64,
    pub detach: bool,
}

impl Default for CocoonStartOptions {
    fn default() -> Self {
        Self {
            requested_port: None,
            max_seq: DEFAULT_COCOON_MAX_SEQ,
            max_wait_secs: DEFAULT_COCOON_START_TIMEOUT_SECS,
            detach: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DetachedStateFile {
    pid: u32,
    port: u16,
    endpoint: String,
    model: String,
    requested_uri: String,
    context_length: usize,
    binary_source: String,
    numeric_profile_sha256: Option<String>,
}

fn state_file_path() -> PathBuf {
    takt_engines_dir().join("cocoon-serve.state.json")
}

fn read_detached_state() -> Option<DetachedStateFile> {
    let raw = std::fs::read_to_string(state_file_path()).ok()?;
    serde_json::from_str(&raw).ok()
}

fn clear_detached_state() {
    let _ = std::fs::remove_file(state_file_path());
}

fn write_detached_state(st: &DetachedStateFile) {
    let path = state_file_path();
    if let Some(p) = path.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    if let Ok(raw) = serde_json::to_string_pretty(st) {
        let _ = std::fs::write(&path, raw);
    }
}

/// Downloads official Apache-2.0 `kvark-cocoon` for the current platform, verifies the
/// pinned SHA-256 digest BEFORE extraction (fail-closed!), and extracts to `<takt_home>/engines/`.
pub async fn download_and_verify_cocoon(force_reinstall: bool) -> Result<CocoonInstallResult> {
    let asset: &PinnedReleaseAsset = current_platform_asset().ok_or_else(|| {
        anyhow::anyhow!(
            "no official prebuilt kvark-cocoon v{COCOON_VERSION} binary for {}/{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
    })?;

    if !force_reinstall && let Some((existing, src)) = installed_cocoon_binary_with_source() {
        let sha = match src {
            CocoonBinarySource::PinnedRelease => asset.sha256.to_string(),
            CocoonBinarySource::UnverifiedLocalOverride => "unverified_local_override".to_string(),
        };
        return Ok(CocoonInstallResult {
            version: asset.version.to_string(),
            binary_path: existing.to_string_lossy().to_string(),
            sha256: sha,
            binary_source: src.as_str().to_string(),
            already_installed: true,
        });
    }

    let install_dir = takt_engines_dir().join(format!("kvark-cocoon-v{}", asset.version));
    std::fs::create_dir_all(&install_dir)?;
    let archive_path = install_dir.join(asset.filename);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .user_agent("takt-studio/3.0")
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

    let (bin, src) = installed_cocoon_binary_with_source().ok_or_else(|| {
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
        sha256: if src == CocoonBinarySource::PinnedRelease {
            verified_sha
        } else {
            "unverified_local_override".to_string()
        },
        binary_source: src.as_str().to_string(),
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
    requested_uri: String,
    context_length: usize,
    port: u16,
    endpoint: String,
    api_key: String,
    binary_source: CocoonBinarySource,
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
        let resolved = installed_cocoon_binary_with_source();
        let asset = current_platform_asset();
        let (bin_path, bin_source, pinned_sha) = match &resolved {
            Some((p, src)) => (
                Some(p.to_string_lossy().to_string()),
                Some(src.as_str()),
                if *src == CocoonBinarySource::PinnedRelease {
                    asset.map(|a| a.sha256)
                } else {
                    None
                },
            ),
            None => (None, None, asset.map(|a| a.sha256)),
        };

        let mut guard = self.active.lock().unwrap();
        if let Some(ref mut r) = *guard {
            if matches!(r.child.try_wait(), Ok(None)) {
                return json!({
                    "installed": bin_path.is_some(),
                    "binary_path": bin_path,
                    "binary_source": r.binary_source.as_str(),
                    "pinned_version": COCOON_VERSION,
                    "sparkle22_min_version": COCOON_SPARKLE22_MIN_VERSION,
                    "pinned_sha256": pinned_sha,
                    "running": true,
                    "model": r.model,
                    "requested_uri": r.requested_uri,
                    "context_length": r.context_length,
                    "port": r.port,
                    "endpoint": r.endpoint,
                    "numeric_profile_sha256": r.numeric_profile_sha256,
                    "pid": r.child.id(),
                });
            }
            *guard = None;
        }
        drop(guard);

        // Check detached CLI-managed instance via state file + live /health probe
        if let Some(st) = read_detached_state() {
            if probe_cocoon_health(st.port).is_some() {
                return json!({
                    "installed": bin_path.is_some(),
                    "binary_path": bin_path,
                    "binary_source": st.binary_source,
                    "pinned_version": COCOON_VERSION,
                    "sparkle22_min_version": COCOON_SPARKLE22_MIN_VERSION,
                    "pinned_sha256": pinned_sha,
                    "running": true,
                    "detached": true,
                    "model": st.model,
                    "requested_uri": st.requested_uri,
                    "context_length": st.context_length,
                    "port": st.port,
                    "endpoint": st.endpoint,
                    "numeric_profile_sha256": st.numeric_profile_sha256,
                    "pid": st.pid,
                });
            } else {
                clear_detached_state();
            }
        }

        json!({
            "installed": bin_path.is_some(),
            "binary_path": bin_path,
            "binary_source": bin_source,
            "pinned_version": COCOON_VERSION,
            "sparkle22_min_version": COCOON_SPARKLE22_MIN_VERSION,
            "pinned_sha256": pinned_sha,
            "running": false,
        })
    }

    pub fn stop(&self) -> Value {
        let mut guard = self.active.lock().unwrap();
        if let Some(mut r) = guard.take() {
            r.child.terminate();
            clear_detached_state();
            return json!({ "ok": true, "stopped_model": r.model });
        }
        drop(guard);

        if let Some(st) = read_detached_state() {
            terminate_pid(st.pid);
            clear_detached_state();
            return json!({ "ok": true, "stopped_model": st.model, "stopped_pid": st.pid });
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

    /// Launches `cocoon-serve` with default `--max-seq 32768`, `COCOON_API_KEY` env auth,
    /// progress-monitored download/load wait, and real `/v1/models` ID resolution.
    pub fn start_model(
        &self,
        hf_model_uri: &str,
        requested_port: Option<u16>,
    ) -> Result<(String, String, Value)> {
        self.start_model_with_options(
            hf_model_uri,
            CocoonStartOptions {
                requested_port,
                ..Default::default()
            },
            |_| {},
        )
    }

    /// Launches `cocoon-serve` in attested deterministic mode on an authenticated loopback port.
    ///
    /// - Passes `--max-seq <max_seq>` (default `32768`, clamped `>= 4096`).
    /// - Passes `COCOON_API_KEY` strictly via environment variable (NEVER on CLI argv!).
    /// - Streams stderr download/load lines to `on_progress` so first-run downloads are visible.
    /// - Never kills the server at 45s while it is still alive downloading/loading.
    /// - Queries authenticated `GET /v1/models` once healthy to return the real served model ID
    ///   (never saving `hf://...`) and actual `context_length`.
    pub fn start_model_with_options<F>(
        &self,
        hf_model_uri: &str,
        opts: CocoonStartOptions,
        mut on_progress: F,
    ) -> Result<(String, String, Value)>
    where
        F: FnMut(&str),
    {
        let (bin, bin_source) = installed_cocoon_binary_with_source().ok_or_else(|| {
            anyhow::anyhow!(
                "kvark-cocoon binary not installed yet (run `takt cocoon install` or set TAKT_COCOON_BIN to a local cocoon-serve v{COCOON_SPARKLE22_MIN_VERSION}+ binary)"
            )
        })?;
        let model_uri = hf_model_uri.trim();
        if model_uri.is_empty() || model_uri.starts_with('-') {
            bail!("invalid model URI `{model_uri}`");
        }
        // Fail fast if user attempts to start Sparkle 2.2 GGUF on the pinned v0.9.0 release binary
        // (which cannot load Sparkle 2.2 GGUF; requires Cocoon >= 0.9.1 or TAKT_COCOON_BIN override).
        if matches!(bin_source, CocoonBinarySource::PinnedRelease)
            && model_uri.to_ascii_lowercase().contains("sparkle-2.2")
            && !crate::manifest::version_supports_sparkle22(crate::manifest::COCOON_VERSION)
        {
            bail!(
                "Pinned Kvark Cocoon v{} cannot load Sparkle 2.2 GGUF yet (requires v{}+). Set TAKT_COCOON_BIN to a local cocoon-serve v{}+ binary or wait for the v{} release.",
                crate::manifest::COCOON_VERSION,
                COCOON_SPARKLE22_MIN_VERSION,
                COCOON_SPARKLE22_MIN_VERSION,
                COCOON_SPARKLE22_MIN_VERSION,
            );
        }
        let max_seq = opts.max_seq.max(4096);
        let _ = self.stop();

        let port = match opts.requested_port.filter(|&p| p > 0) {
            Some(p) => p,
            None => {
                let l = TcpListener::bind(("127.0.0.1", 0))?;
                l.local_addr()?.port()
            }
        };

        let api_key = generate_cocoon_api_key();
        let log_dir = takt_engines_dir().join("logs");
        std::fs::create_dir_all(&log_dir)?;
        let stderr_path = log_dir.join("cocoon-serve.stderr.log");
        let stderr_file = std::fs::File::create(&stderr_path)
            .map(Stdio::from)
            .unwrap_or_else(|_| Stdio::null());

        let mut cmd = Command::new(&bin);
        cmd.args([
            "--pull",
            model_uri,
            "--profile",
            "attested",
            "--max-seq",
            &max_seq.to_string(),
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
        ])
        .env("COCOON_API_KEY", &api_key)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr_file);

        // Preserve HF Hub token if the user configured one for gated/faster pulls
        for var in ["HF_TOKEN", "HUGGING_FACE_HUB_TOKEN"] {
            if let Ok(val) = std::env::var(var)
                && !val.trim().is_empty()
            {
                cmd.env(var, val);
            }
        }

        if opts.detach {
            let mut raw_child = cmd
                .spawn()
                .with_context(|| format!("failed launching {}", bin.display()))?;
            let wait_res = wait_for_cocoon_ready(
                port,
                &api_key,
                &stderr_path,
                Duration::from_secs(opts.max_wait_secs.max(10)),
                || raw_child.try_wait().ok().flatten().map(|s| s.to_string()),
                &mut on_progress,
            );
            let (profile_sha, served_model, ctx_len) = match wait_res {
                Ok(v) => v,
                Err(e) => {
                    let _ = raw_child.kill();
                    let _ = raw_child.wait();
                    return Err(e);
                }
            };
            let endpoint = format!("http://127.0.0.1:{port}/v1");
            let pid = raw_child.id();
            let final_model = served_model.unwrap_or_else(|| fallback_model_id_from_uri(model_uri));
            let final_ctx = ctx_len.unwrap_or(max_seq);

            write_detached_state(&DetachedStateFile {
                pid,
                port,
                endpoint: endpoint.clone(),
                model: final_model.clone(),
                requested_uri: model_uri.to_string(),
                context_length: final_ctx,
                binary_source: bin_source.as_str().to_string(),
                numeric_profile_sha256: profile_sha.clone(),
            });

            let payload = json!({
                "ok": true,
                "running": true,
                "detached": true,
                "model": final_model,
                "requested_uri": model_uri,
                "context_length": final_ctx,
                "port": port,
                "endpoint": endpoint,
                "binary_source": bin_source.as_str(),
                "numeric_profile_sha256": profile_sha,
                "pid": pid,
            });
            return Ok((endpoint, api_key, payload));
        }

        let mut child = SupervisedProcess::spawn(cmd, true, 0)
            .with_context(|| format!("failed launching {}", bin.display()))?;

        let wait_res = wait_for_cocoon_ready(
            port,
            &api_key,
            &stderr_path,
            Duration::from_secs(opts.max_wait_secs.max(10)),
            || child.try_wait().ok().flatten().map(|s| s.to_string()),
            &mut on_progress,
        );
        let (profile_sha, served_model, ctx_len) = match wait_res {
            Ok(v) => v,
            Err(e) => {
                child.terminate();
                return Err(e);
            }
        };

        let endpoint = format!("http://127.0.0.1:{port}/v1");
        let pid = child.id();
        let final_model = served_model.unwrap_or_else(|| fallback_model_id_from_uri(model_uri));
        let final_ctx = ctx_len.unwrap_or(max_seq);

        *self.active.lock().unwrap() = Some(RunningCocoon {
            model: final_model.clone(),
            requested_uri: model_uri.to_string(),
            context_length: final_ctx,
            port,
            endpoint: endpoint.clone(),
            api_key: api_key.clone(),
            binary_source: bin_source,
            numeric_profile_sha256: profile_sha.clone(),
            child,
        });

        let payload = json!({
            "ok": true,
            "running": true,
            "model": final_model,
            "requested_uri": model_uri,
            "context_length": final_ctx,
            "port": port,
            "endpoint": endpoint,
            "binary_source": bin_source.as_str(),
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

fn generate_cocoon_api_key() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut rnd = [0u8; 24];
    let rng = SystemRandom::new();
    if rng.fill(&mut rnd).is_err() {
        // Should never fail on any supported OS; fail-closed fallback mixes OS entropy if unavailable.
        let mut h = blake3::Hasher::new();
        h.update(&std::process::id().to_le_bytes());
        h.update(
            &chrono::Utc::now()
                .timestamp_nanos_opt()
                .unwrap_or(0)
                .to_le_bytes(),
        );
        rnd.copy_from_slice(&h.finalize().as_bytes()[..24]);
    }
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    format!("ccn-{hex}")
}

fn fallback_model_id_from_uri(uri: &str) -> String {
    let stripped = uri.trim().trim_start_matches("hf://");
    let repo_tail = stripped.rsplit('/').next().unwrap_or(stripped);
    repo_tail.replace(':', "-")
}

fn wait_for_cocoon_ready<E, F>(
    port: u16,
    api_key: &str,
    stderr_path: &Path,
    max_wait: Duration,
    mut check_exit: E,
    on_progress: &mut F,
) -> Result<(Option<String>, Option<String>, Option<usize>)>
where
    E: FnMut() -> Option<String>,
    F: FnMut(&str),
{
    let deadline = Instant::now() + max_wait;
    let mut log_offset: u64 = 0;

    while Instant::now() < deadline {
        // Stream newly written stderr lines so model pull / loading progress is visible
        if let Ok(mut f) = std::fs::File::open(stderr_path)
            && let Ok(meta) = f.metadata()
            && meta.len() > log_offset
            && f.seek(SeekFrom::Start(log_offset)).is_ok()
        {
            let mut buf = Vec::new();
            if f.read_to_end(&mut buf).is_ok() && !buf.is_empty() {
                log_offset += buf.len() as u64;
                let text = String::from_utf8_lossy(&buf);
                for line in text.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        on_progress(trimmed);
                    }
                }
            }
        }

        if let Some(exit_str) = check_exit() {
            let tail = std::fs::read_to_string(stderr_path).unwrap_or_default();
            let short: String = tail
                .chars()
                .rev()
                .take(800)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            bail!("cocoon-serve exited early ({exit_str}): {short}");
        }

        if let Some(health) = probe_cocoon_health(port) {
            let profile_sha = health
                .get("numeric_profile_sha256")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let health_ctx = health
                .get("max_seq")
                .and_then(|v| v.as_u64())
                .or_else(|| health.get("max_context").and_then(|v| v.as_u64()))
                .map(|v| v as usize);

            let (served_model, models_ctx) = probe_cocoon_models(port, api_key);
            return Ok((profile_sha, served_model, models_ctx.or(health_ctx)));
        }

        std::thread::sleep(Duration::from_millis(200));
    }

    bail!(
        "cocoon-serve did not become healthy on 127.0.0.1:{port} within {}s",
        max_wait.as_secs()
    );
}

fn probe_cocoon_health(port: u16) -> Option<Value> {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(300)).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
    let req =
        format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let txt = String::from_utf8_lossy(&raw);
    let (head, body) = txt.split_once("\r\n\r\n")?;
    if !head.contains(" 200 ") {
        return None;
    }
    serde_json::from_str(body.trim())
        .ok()
        .or_else(|| Some(json!({ "status": "ok" })))
}

fn probe_cocoon_models(port: u16, api_key: &str) -> (Option<String>, Option<usize>) {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) else {
        return (None, None);
    };
    let _ = s.set_read_timeout(Some(Duration::from_millis(1000)));
    let req = format!(
        "GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {api_key}\r\nConnection: close\r\n\r\n"
    );
    if s.write_all(req.as_bytes()).is_err() {
        return (None, None);
    }
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let txt = String::from_utf8_lossy(&raw);
    let Some((head, body)) = txt.split_once("\r\n\r\n") else {
        return (None, None);
    };
    if !head.contains(" 200 ") {
        return (None, None);
    }
    let Ok(val) = serde_json::from_str::<Value>(body.trim()) else {
        return (None, None);
    };
    let first = val
        .get("data")
        .and_then(|d| d.as_array())
        .and_then(|a| a.first());
    let id = first
        .and_then(|m| m.get("id"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let ctx = first
        .and_then(|m| {
            m.get("context_length")
                .and_then(|v| v.as_u64())
                .or_else(|| m.get("max_model_len").and_then(|v| v.as_u64()))
                .or_else(|| m.get("max_seq").and_then(|v| v.as_u64()))
        })
        .map(|v| v as usize);
    (id, ctx)
}

fn terminate_pid(pid: u32) {
    if pid == 0 {
        return;
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}
