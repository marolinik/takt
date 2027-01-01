//! Local single-page admin server (`takt admin`, SPEC §8).
//!
//! Serves strictly on `127.0.0.1` with a fresh cryptographic per-start token,
//! `Host` header validation on mutating requests, zero external network assets,
//! and OS credential store integration for model API keys.

pub mod events;
pub mod preview_proxy;
pub mod studio;
pub mod v21_api;
pub mod v22_api;
pub mod v24_api;

use crate::events::EventBus;
use crate::preview_proxy::PreviewInspectorProxy;
use crate::studio::{
    AppPreviewManager, JobRegistry, browse_directory, build_proof_card, doctor_hardware_report,
    export_standalone_bundle, git_commit_all, git_diff_report, git_init_repo, git_revert_all,
    git_status_report, probe_openai_endpoint_models, read_file_tree, read_safe_file,
    run_workspace_test_cmd, slugify_project_prompt, strip_unc_prefix, write_safe_file,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use takt_build::{
    AnswersDecision, AutoInteraction, BuildInteraction, BuildPhase, BuildRecord, BuildStartError,
    CapabilityMode, CapabilitySelection, ConnectorDef, ConnectorKind, CriteriaDecision,
    LiveLogEvent, MilestoneBuildOptions, MilestoneStatus, ProjectRecord, SetAsideEntry, SkillDef,
    SkillScope, StackProfile, append_feature_milestone, build_milestone_self_healing,
    build_project_all_with_llm, build_root_dir, connector_sovereign_locked, connector_templates,
    delete_connector, delete_skill, drive_build, execute_connector_call,
    format_skills_prompt_section, import_skills_from_dir, init_project, is_valid_program_name,
    load_all_connectors, load_all_skills, load_project_scars,
    plan_project_with_llm_and_capabilities, prepare_new_build, probe_connector,
    regenerate_milestone_uat_with_llm, render_project_report_md, resolve_capabilities,
    save_connector, save_skill, scan_workspace_projects, set_connector_mode, set_skill_mode,
    strip_sealed_v2, takt_engine, takt_uat, validate_build_folder, verify_milestone,
};
use takt_core::{
    EndpointConfig, LlmEgressPolicy, LoopContract, LoopEvent, LoopOutcome, PolicyConfig,
    ProviderKind, RatchetMode, TaktConfig, WebAccessPolicy,
};
use takt_router::{GearboxRouter, discover_providers};
use takt_sec::{KeyStore, SovereignGuard, default_key_store, key_source};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore};

pub const ADMIN_PAGE_HTML: &str = include_str!("page.html");
pub const STUDIO_CSS: &str = include_str!("studio.css");
pub const STUDIO_JS: &str = include_str!("studio.js");

const STUDIO_CSP_HEADER: &str = "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-src http://127.0.0.1:* http://localhost:*; base-uri 'none'; object-src 'none'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n";

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_REQ_BYTES: usize = 4 * 1024 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONCURRENT_CONNS: usize = 128;

struct BuildInbox {
    answers: Mutex<Option<BTreeMap<String, String>>>,
    criteria: Mutex<Option<CriteriaDecision>>,
    notify: Notify,
}

impl BuildInbox {
    fn new() -> Self {
        Self {
            answers: Mutex::new(None),
            criteria: Mutex::new(None),
            notify: Notify::new(),
        }
    }
}

struct AdminInteraction {
    inbox: Arc<BuildInbox>,
}

impl BuildInteraction for AdminInteraction {
    fn is_auto(&self) -> bool {
        false
    }

    fn ask_answers<'a>(
        &'a self,
        _rec: &'a BuildRecord,
    ) -> Pin<Box<dyn Future<Output = Result<AnswersDecision>> + Send + 'a>> {
        Box::pin(async move {
            loop {
                let notified = self.inbox.notify.notified();
                if let Some(map) = self.inbox.answers.lock().unwrap().take() {
                    return Ok(AnswersDecision::Provided(map));
                }
                notified.await;
            }
        })
    }

    fn review_criteria<'a>(
        &'a self,
        _rec: &'a BuildRecord,
        _round: usize,
    ) -> Pin<Box<dyn Future<Output = Result<CriteriaDecision>> + Send + 'a>> {
        Box::pin(async move {
            loop {
                let notified = self.inbox.notify.notified();
                if let Some(dec) = self.inbox.criteria.lock().unwrap().take() {
                    return Ok(dec);
                }
                notified.await;
            }
        })
    }
}

struct ActiveBuild {
    project_dir: PathBuf,
    inbox: Arc<BuildInbox>,
}

pub(crate) struct AdminState {
    pub(crate) workspace: Mutex<PathBuf>,
    pub(crate) port: u16,
    pub(crate) token: String,
    pub(crate) key_store: Arc<dyn KeyStore>,
    active: Mutex<HashMap<String, ActiveBuild>>,
    pub(crate) events: Arc<EventBus>,
    pub(crate) jobs: Arc<JobRegistry>,
    pub(crate) preview: Arc<AppPreviewManager>,
    pub(crate) preview_proxy: Arc<PreviewInspectorProxy>,
    pub(crate) cocoon: Arc<takt_cocoon_mgr::CocoonSupervisor>,
}

impl AdminState {
    pub(crate) fn current_workspace(&self) -> PathBuf {
        self.workspace.lock().unwrap().clone()
    }
}

pub struct StartedAdmin {
    pub port: u16,
    pub token: String,
    pub url: String,
}

/// Runs `takt studio` (alias `takt admin`) on `127.0.0.1:<port>`, printing
/// `ADMIN http://127.0.0.1:<port>/?token=<token>` as the first line of stdout.
pub async fn run_admin_server(workspace: PathBuf, port: u16, no_open: bool) -> Result<()> {
    run_studio_server(workspace, port, no_open, false).await
}

/// Runs TAKT Studio with optional native chromeless desktop-app launch (`--app=<url>`).
pub async fn run_studio_server(
    workspace: PathBuf,
    port: u16,
    no_open: bool,
    force_browser_tab: bool,
) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    let actual_port = listener.local_addr()?.port();
    let token = generate_token()?;
    let inspector_nonce = generate_token()?;
    let preview_proxy = PreviewInspectorProxy::start(actual_port, inspector_nonce).await?;
    let events = EventBus::new();
    let jobs = JobRegistry::with_event_bus(Arc::clone(&events));
    let url = format!("http://127.0.0.1:{actual_port}/?token={token}");

    println!("ADMIN {url}");
    let _ = std::io::stdout().flush();

    if !no_open {
        open_studio_window(&url, force_browser_tab);
    }

    let state = Arc::new(AdminState {
        workspace: Mutex::new(workspace),
        port: actual_port,
        token,
        key_store: default_key_store(),
        active: Mutex::new(HashMap::new()),
        events,
        jobs,
        preview: AppPreviewManager::new(),
        preview_proxy,
        cocoon: takt_cocoon_mgr::CocoonSupervisor::new(),
    });

    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            res = listener.accept() => {
                let Ok((stream, _peer)) = res else {
                    break;
                };
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_conn(stream, st).await;
                });
            }
        }
    }

    Ok(())
}

fn open_studio_window(url: &str, force_browser_tab: bool) {
    if !force_browser_tab && try_open_desktop_app_window(url) {
        return;
    }
    open_browser(url);
}

fn try_open_desktop_app_window(url: &str) -> bool {
    let app_arg = format!("--app={url}");
    #[cfg(windows)]
    {
        let candidates = [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
        ];
        for bin in candidates {
            if Path::new(bin).is_file()
                && std::process::Command::new(bin)
                    .args([&app_arg, "--window-size=1440,920", "--new-window"])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .is_ok()
            {
                return true;
            }
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        let candidates = [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ];
        for bin in candidates {
            if Path::new(bin).is_file()
                && std::process::Command::new(bin)
                    .args([&app_arg, "--window-size=1440,920"])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .is_ok()
            {
                return true;
            }
        }
        false
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for bin in [
            "google-chrome",
            "chromium",
            "chromium-browser",
            "brave-browser",
            "microsoft-edge",
        ] {
            if std::process::Command::new(bin)
                .args([&app_arg, "--window-size=1440,920"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .is_ok()
            {
                return true;
            }
        }
        false
    }
}

fn open_browser(url: &str) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open")
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open")
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}

/// Generates a 32-hex-character (128-bit) random token from OS cryptographic entropy.
fn generate_token() -> Result<String> {
    let mut bytes = [0u8; 16];
    fill_os_random(&mut bytes)?;
    let mut hex = String::with_capacity(32);
    for b in bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

#[cfg(windows)]
fn fill_os_random(buf: &mut [u8]) -> Result<()> {
    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut std::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        anyhow::bail!("BCryptGenRandom failed (status {status:#x})");
    }
    Ok(())
}

#[cfg(unix)]
fn fill_os_random(buf: &mut [u8]) -> Result<()> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom")?;
    f.read_exact(buf)?;
    Ok(())
}

#[cfg(not(any(windows, unix)))]
fn fill_os_random(buf: &mut [u8]) -> Result<()> {
    let seed = format!("{:?}-{}", std::time::SystemTime::now(), std::process::id());
    let h = blake3::hash(seed.as_bytes());
    buf.copy_from_slice(&h.as_bytes()[..buf.len()]);
    Ok(())
}

fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_local_host_header(host: &str, port: u16) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let allowed = [
        "127.0.0.1".to_string(),
        format!("127.0.0.1:{port}"),
        "localhost".to_string(),
        format!("localhost:{port}"),
        "[::1]".to_string(),
        format!("[::1]:{port}"),
    ];
    allowed.iter().any(|a| a == &h)
}

fn is_local_origin_header(origin: &str, port: u16) -> bool {
    let o = origin.trim().trim_end_matches('/').to_ascii_lowercase();
    let allowed = [
        format!("http://127.0.0.1:{port}"),
        format!("http://localhost:{port}"),
        format!("http://[::1]:{port}"),
    ];
    allowed.iter().any(|a| a == &o)
}

pub(crate) fn parse_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(val) = u8::from_str_radix(hex, 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: String,
}

enum HttpReadError {
    BadRequest(&'static str),
    PayloadTooLarge(&'static str),
    Timeout,
    Io(std::io::Error),
}

async fn read_request(
    stream: &mut TcpStream,
) -> std::result::Result<Option<HttpRequest>, HttpReadError> {
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    let mut hdr_end: Option<usize> = None;
    let mut content_len = 0usize;

    let read_res = tokio::time::timeout(READ_TIMEOUT, async {
        loop {
            let n = stream.read(&mut chunk).await.map_err(HttpReadError::Io)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if hdr_end.is_none() {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    if pos > MAX_HEADER_BYTES {
                        return Err(HttpReadError::BadRequest("request headers too large"));
                    }
                    hdr_end = Some(pos);
                    let head = String::from_utf8_lossy(&buf[..pos]);
                    let mut seen_cl: Option<usize> = None;
                    for line in head.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            let raw_v = v.trim();
                            if raw_v.is_empty() || !raw_v.bytes().all(|b| b.is_ascii_digit()) {
                                return Err(HttpReadError::BadRequest(
                                    "invalid Content-Length header",
                                ));
                            }
                            let parsed = raw_v.parse::<usize>().map_err(|_| {
                                HttpReadError::PayloadTooLarge("Content-Length exceeds limit")
                            })?;
                            if parsed > MAX_REQ_BYTES {
                                return Err(HttpReadError::PayloadTooLarge(
                                    "Content-Length exceeds maximum allowed request size",
                                ));
                            }
                            if let Some(prev) = seen_cl
                                && prev != parsed
                            {
                                return Err(HttpReadError::BadRequest(
                                    "conflicting Content-Length headers",
                                ));
                            }
                            seen_cl = Some(parsed);
                            content_len = parsed;
                        }
                    }
                } else if buf.len() > MAX_HEADER_BYTES {
                    return Err(HttpReadError::BadRequest("request headers too large"));
                }
            }
            if buf.len() > MAX_HEADER_BYTES + 4 + MAX_REQ_BYTES {
                return Err(HttpReadError::PayloadTooLarge(
                    "request body exceeds maximum allowed size",
                ));
            }
            if let Some(end) = hdr_end {
                let total_needed = end
                    .checked_add(4)
                    .and_then(|s| s.checked_add(content_len))
                    .ok_or(HttpReadError::PayloadTooLarge("Content-Length overflow"))?;
                if buf.len() >= total_needed {
                    break;
                }
            }
        }
        Ok(())
    })
    .await;

    match read_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(HttpReadError::Timeout),
    }

    let Some(end) = hdr_end else {
        return Ok(None);
    };
    let head = String::from_utf8_lossy(&buf[..end]);
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let raw_target = parts.next().unwrap_or("/");
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_target.to_string(), String::new()),
    };

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let body_start = end + 4;
    let body_end = body_start
        .checked_add(content_len)
        .ok_or(HttpReadError::PayloadTooLarge("Content-Length overflow"))?
        .min(buf.len());
    let body = String::from_utf8_lossy(&buf[body_start..body_end]).to_string();

    Ok(Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
) -> Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n{extra_headers}Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

pub(crate) async fn write_json(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    val: &Value,
) -> Result<()> {
    let body = serde_json::to_string(val)?;
    write_response(
        stream,
        status,
        reason,
        "application/json; charset=utf-8",
        "",
        body.as_bytes(),
    )
    .await
}

async fn handle_conn(mut stream: TcpStream, state: Arc<AdminState>) -> Result<()> {
    let req = match read_request(&mut stream).await {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()),
        Err(HttpReadError::BadRequest(msg)) => {
            let _ = write_json(&mut stream, 400, "Bad Request", &json!({"error": msg})).await;
            return Ok(());
        }
        Err(HttpReadError::PayloadTooLarge(msg)) => {
            let _ = write_json(
                &mut stream,
                413,
                "Payload Too Large",
                &json!({"error": msg}),
            )
            .await;
            return Ok(());
        }
        Err(HttpReadError::Timeout) => {
            let _ = write_json(
                &mut stream,
                408,
                "Request Timeout",
                &json!({"error": "request read timeout"}),
            )
            .await;
            return Ok(());
        }
        Err(HttpReadError::Io(e)) => return Err(e.into()),
    };

    // Static Studio shell assets (`/__takt/studio.css`, `/__takt/studio.js`) carry zero secrets
    // or workspace data; allow loopback `GET` so `<link>` / `<script>` tags load cleanly after
    // `history.replaceState` scrubs `?token=` from the URL bar.
    if req.method == "GET"
        && matches!(
            req.path.as_str(),
            "/__takt/studio.css" | "/__takt/studio.js"
        )
    {
        let host_ok = req
            .headers
            .get("host")
            .is_some_and(|h| is_local_host_header(h, state.port));
        if !host_ok {
            return write_json(
                &mut stream,
                403,
                "Forbidden",
                &json!({"error": "Host header must be this machine"}),
            )
            .await;
        }
        return if req.path == "/__takt/studio.css" {
            write_response(
                &mut stream,
                200,
                "OK",
                "text/css; charset=utf-8",
                "X-Content-Type-Options: nosniff\r\n",
                STUDIO_CSS.as_bytes(),
            )
            .await
        } else {
            write_response(
                &mut stream,
                200,
                "OK",
                "application/javascript; charset=utf-8",
                "X-Content-Type-Options: nosniff\r\n",
                STUDIO_JS.as_bytes(),
            )
            .await
        };
    }

    let is_mutating = matches!(req.method.as_str(), "POST" | "PUT" | "DELETE" | "PATCH");
    let hdr_tok = req.headers.get("x-takt-token").map(String::as_str);
    let qs_tok = parse_query_param(&req.query, "token");

    // SPEC §8: Every request needs the token; mutating requests take it in X-Takt-Token header
    // and are refused with 403 when Host is not this machine.
    let token_ok = if is_mutating {
        hdr_tok.is_some_and(|t| ct_eq(t, &state.token))
    } else {
        hdr_tok.is_some_and(|t| ct_eq(t, &state.token))
            || qs_tok.as_deref().is_some_and(|t| ct_eq(t, &state.token))
    };
    if !token_ok {
        return write_json(
            &mut stream,
            401,
            "Unauthorized",
            &json!({"error": "missing or invalid token"}),
        )
        .await;
    }

    if is_mutating {
        let host_ok = req
            .headers
            .get("host")
            .is_some_and(|h| is_local_host_header(h, state.port));
        if !host_ok {
            return write_json(
                &mut stream,
                403,
                "Forbidden",
                &json!({"error": "Host header must be this machine"}),
            )
            .await;
        }
        if let Some(origin) = req.headers.get("origin")
            && !is_local_origin_header(origin, state.port)
        {
            return write_json(
                &mut stream,
                403,
                "Forbidden",
                &json!({"error": "Origin header does not match Studio loopback origin"}),
            )
            .await;
        }
    }

    // Route dispatch
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => {
            write_response(
                &mut stream,
                200,
                "OK",
                "text/html; charset=utf-8",
                STUDIO_CSP_HEADER,
                ADMIN_PAGE_HTML.as_bytes(),
            )
            .await
        }
        ("GET", "/__takt/studio.css") => {
            write_response(
                &mut stream,
                200,
                "OK",
                "text/css; charset=utf-8",
                "X-Content-Type-Options: nosniff\r\n",
                STUDIO_CSS.as_bytes(),
            )
            .await
        }
        ("GET", "/__takt/studio.js") => {
            write_response(
                &mut stream,
                200,
                "OK",
                "application/javascript; charset=utf-8",
                "X-Content-Type-Options: nosniff\r\n",
                STUDIO_JS.as_bytes(),
            )
            .await
        }
        ("GET", "/api/events") => handle_get_events_sse(&mut stream, &state, &req).await,
        ("GET", "/api/health") => {
            write_json(
                &mut stream,
                200,
                "OK",
                &json!({"ok": true, "version": env!("CARGO_PKG_VERSION")}),
            )
            .await
        }
        ("GET", "/api/builds") => {
            let mut builds = scan_workspace_builds(&state.current_workspace());
            builds.sort_by(|a, b| b.started_at.cmp(&a.started_at));
            let active_ids: std::collections::HashSet<String> =
                state.active.lock().unwrap().keys().cloned().collect();
            let rows: Vec<Value> = builds
                .into_iter()
                .map(|r| {
                    let interrupted = !r.phase.is_terminal()
                        && r.waiting_for.is_none()
                        && !active_ids.contains(&r.id);
                    json!({
                        "id": r.id,
                        "name": r.name,
                        "phase": r.phase,
                        "waiting_for": r.waiting_for,
                        "interrupted": interrupted,
                        "started_at": r.started_at,
                    })
                })
                .collect();
            write_json(&mut stream, 200, "OK", &json!({"builds": rows})).await
        }
        ("POST", "/api/builds") => handle_post_build(&mut stream, &state, &req.body).await,
        ("GET", "/api/projects") => handle_get_projects(&mut stream, &state).await,
        ("POST", "/api/projects") => handle_post_project(&mut stream, &state, &req.body).await,
        ("POST", "/api/projects/quick-ship") => {
            handle_post_project_quick_ship(&mut stream, &state, &req.body).await
        }
        ("GET", "/api/doctor") => handle_get_doctor(&mut stream, &state).await,
        ("GET", "/api/design-kits") => v21_api::handle_get_design_kits(&mut stream).await,
        ("GET", "/api/chat/turns") => {
            v21_api::handle_get_chat_turns(&mut stream, &state, &req.query).await
        }
        ("POST", "/api/chat/send") => {
            v21_api::handle_post_chat_send(&mut stream, &state, &req.body).await
        }
        ("POST", "/api/chat/undo") => {
            v21_api::handle_post_chat_undo(&mut stream, &state, &req.body).await
        }
        ("POST", "/api/roast") => {
            v21_api::handle_post_roast(&mut stream, &state, &req.body, false).await
        }
        ("POST", "/api/roast/heal") => {
            v21_api::handle_post_roast(&mut stream, &state, &req.body, true).await
        }
        ("POST", "/api/preview/start-workspace") => {
            v21_api::handle_post_preview_start_workspace(&mut stream, &state, &req.body).await
        }
        ("POST", "/api/capabilities/paste-preview") => {
            v21_api::handle_post_paste_preview(&mut stream, &req.body).await
        }
        ("POST", "/api/capabilities/paste-install") => {
            v21_api::handle_post_paste_install(&mut stream, &state, &req.body).await
        }
        ("GET", "/api/memory/stats") => {
            v22_api::handle_get_memory_stats(&mut stream, &state, &req.query).await
        }
        ("GET", "/api/memory/frames") => {
            v22_api::handle_get_memory_frames(&mut stream, &state, &req.query).await
        }
        ("POST", "/api/memory/frames") => {
            v22_api::handle_post_memory_commit(&mut stream, &state, &req.body).await
        }
        ("POST", "/api/memory/forget") => {
            v22_api::handle_post_memory_action(&mut stream, &state, &req.body, "forget").await
        }
        ("POST", "/api/memory/lock-private") => {
            v22_api::handle_post_memory_action(&mut stream, &state, &req.body, "lock_private").await
        }
        ("POST", "/api/memory/correct") => {
            v22_api::handle_post_memory_action(&mut stream, &state, &req.body, "correct").await
        }
        ("POST", "/api/memory/sync-scars") => {
            v22_api::handle_post_memory_sync_scars(&mut stream, &state, &req.body).await
        }
        ("GET", "/api/cocoon/advisor") => {
            v22_api::handle_get_cocoon_advisor(&mut stream, &state).await
        }
        ("POST", "/api/cocoon/install") => {
            v22_api::handle_post_cocoon_install(&mut stream, &state, &req.body).await
        }
        ("POST", "/api/cocoon/start") => {
            v22_api::handle_post_cocoon_start(&mut stream, &state, &req.body).await
        }
        ("POST", "/api/cocoon/stop") => v22_api::handle_post_cocoon_stop(&mut stream, &state).await,
        ("POST", "/api/proof/seal") => {
            v22_api::handle_post_proof_seal(&mut stream, &state, &req.body).await
        }
        ("GET", "/api/proof/verify") => {
            v22_api::handle_get_proof_verify(&mut stream, &state, &req.query).await
        }
        ("GET", "/api/git/branches") => {
            v22_api::handle_get_git_branches(&mut stream, &state, &req.query).await
        }
        ("POST", "/api/git/checkout") => {
            v22_api::handle_post_git_checkout(&mut stream, &state, &req.body).await
        }
        ("POST", "/api/git/worktree") => {
            v22_api::handle_post_git_worktree(&mut stream, &state, &req.body).await
        }
        ("POST", "/api/git/push") => {
            v22_api::handle_post_git_push(&mut stream, &state, &req.body).await
        }
        ("POST", "/api/git/pr") => {
            v22_api::handle_post_git_pr(&mut stream, &state, &req.body).await
        }
        ("GET", "/api/graph/stats") => {
            v22_api::handle_get_graph_stats(&mut stream, &state, &req.query).await
        }
        ("GET", "/api/decide/status") => {
            v24_api::handle_get_decide_status(&mut stream, &state).await
        }
        ("GET", "/api/decide/eval") => v24_api::handle_get_decide_eval(&mut stream).await,
        ("POST", "/api/decide/route") => {
            v24_api::handle_post_decide_route(&mut stream, &state, &req.body).await
        }
        ("GET", "/api/goals") => v24_api::handle_get_goals(&mut stream, &state, &req.query).await,
        ("POST", "/api/goals") => {
            v24_api::handle_post_create_goal(&mut stream, &state, &req.body).await
        }
        ("GET", "/api/cua/status") => v24_api::handle_get_cua_status(&mut stream).await,
        ("POST", "/api/demo/run") => v24_api::handle_post_run_demo(&mut stream).await,
        ("GET", "/api/escape-board") => v24_api::handle_get_escape_board(&mut stream, &state).await,
        ("GET", "/api/packs") => v24_api::handle_get_packs(&mut stream).await,
        ("POST", "/api/packs/install") => {
            v24_api::handle_post_install_pack(&mut stream, &state, &req.body).await
        }
        ("POST", "/api/memory/export") => {
            v24_api::handle_post_memory_export(&mut stream, &state, &req.body).await
        }
        ("POST", "/api/memory/import") => {
            v24_api::handle_post_memory_import(&mut stream, &state, &req.body).await
        }
        ("GET", "/api/capabilities") => {
            handle_get_capabilities(&mut stream, &state, &req.query).await
        }
        ("POST", "/api/skills") => handle_post_skill(&mut stream, &state, &req.body).await,
        ("POST", "/api/skills/import") => handle_post_skills_import(&mut stream, &req.body).await,
        ("POST", "/api/connectors") => handle_post_connector(&mut stream, &state, &req.body).await,
        ("GET", "/api/workspace") => handle_get_workspace(&mut stream, &state).await,
        ("POST", "/api/workspace") => handle_post_workspace(&mut stream, &state, &req.body).await,
        ("POST", "/api/workspace/test") => {
            handle_post_workspace_test(&mut stream, &state, &req.body).await
        }
        ("POST", "/api/workspace/loop") => {
            handle_post_workspace_loop(&mut stream, &state, &req.body).await
        }
        ("GET", "/api/fs/browse") => handle_get_fs_browse(&mut stream, &state, &req.query).await,
        ("GET", "/api/fs/tree") => handle_get_fs_tree(&mut stream, &state, &req.query).await,
        ("GET", "/api/fs/file") => handle_get_fs_file(&mut stream, &state, &req.query).await,
        ("PUT", "/api/fs/file") => handle_put_fs_file(&mut stream, &state, &req.body).await,
        ("GET", "/api/git/status") => handle_get_git_status(&mut stream, &state, &req.query).await,
        ("GET", "/api/git/diff") => handle_get_git_diff(&mut stream, &state, &req.query).await,
        ("POST", "/api/git/init") => handle_post_git_init(&mut stream, &state, &req.body).await,
        ("POST", "/api/git/commit") => handle_post_git_commit(&mut stream, &state, &req.body).await,
        ("POST", "/api/git/revert") => handle_post_git_revert(&mut stream, &state, &req.body).await,
        ("GET", "/api/jobs") => {
            let list = state.jobs.list();
            write_json(&mut stream, 200, "OK", &json!({"jobs": list})).await
        }
        ("GET", "/api/preview/status") => {
            let mut st = state.preview.status();
            let app_port = st.get("port").and_then(|v| v.as_u64()).map(|p| p as u16);
            state.preview_proxy.set_target_port(app_port);
            if let Some(obj) = st.as_object_mut() {
                obj.insert("proxy_url".into(), json!(state.preview_proxy.preview_url()));
                obj.insert(
                    "proxy_origin".into(),
                    json!(state.preview_proxy.proxy_origin()),
                );
                obj.insert("inspector_nonce".into(), json!(state.preview_proxy.nonce()));
            }
            write_json(&mut stream, 200, "OK", &st).await
        }
        ("POST", "/api/preview/stop") => {
            state.preview_proxy.set_target_port(None);
            let res = state.preview.stop();
            write_json(&mut stream, 200, "OK", &res).await
        }
        ("GET", "/api/models") => handle_get_models(&mut stream, &state).await,
        ("PUT", "/api/models") => handle_put_model_roles(&mut stream, &req.body).await,
        ("POST", "/api/models/discover") => handle_post_models_discover(&mut stream).await,
        ("POST", "/api/models/probe-endpoint") => {
            handle_post_models_probe_endpoint(&mut stream, &req.body).await
        }
        ("GET", "/api/limits") => handle_get_limits(&mut stream).await,
        ("PUT", "/api/limits") => handle_put_limits(&mut stream, &req.body).await,
        _ => handle_dynamic_route(&mut stream, &state, &req).await,
    }
}

async fn handle_dynamic_route(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    req: &HttpRequest,
) -> Result<()> {
    let segs: Vec<&str> = req
        .path
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    match (req.method.as_str(), segs.as_slice()) {
        ("GET", ["api", "goals", id]) => {
            let id = percent_decode(id);
            v24_api::handle_get_goal_detail(stream, state, &id, &req.query).await
        }
        ("POST", ["api", "goals", id, "resume"]) => {
            let id = percent_decode(id);
            v24_api::handle_post_goal_resume(stream, state, &id, &req.body).await
        }
        ("POST", ["api", "goals", id, "cancel"]) => {
            let id = percent_decode(id);
            v24_api::handle_post_goal_cancel(stream, state, &id, &req.body).await
        }
        ("GET", ["api", "builds", id]) => {
            let id = percent_decode(id);
            match find_build_record(state, &id) {
                Some((_, rec)) => {
                    let interrupted = !rec.phase.is_terminal()
                        && rec.waiting_for.is_none()
                        && !state.active.lock().unwrap().contains_key(&rec.id);
                    let mut val = serde_json::to_value(&rec)?;
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("interrupted".into(), json!(interrupted));
                    }
                    write_json(stream, 200, "OK", &val).await
                }
                None => {
                    write_json(
                        stream,
                        404,
                        "Not Found",
                        &json!({"error": "build not found"}),
                    )
                    .await
                }
            }
        }
        ("POST", ["api", "builds", id, "answers"]) => {
            let id = percent_decode(id);
            handle_post_answers(stream, state, &id, &req.body).await
        }
        ("POST", ["api", "builds", id, "criteria"]) => {
            let id = percent_decode(id);
            handle_post_criteria(stream, state, &id, &req.body).await
        }
        ("POST", ["api", "builds", id, "resume"]) => {
            let id = percent_decode(id);
            handle_post_resume(stream, state, &id).await
        }
        ("GET", ["api", "builds", id, "sealed"]) => {
            let id = percent_decode(id);
            let Some((proj_dir, rec)) = find_build_record(state, &id) else {
                return write_json(
                    stream,
                    404,
                    "Not Found",
                    &json!({"error": "build not found"}),
                )
                .await;
            };
            if rec.phase != BuildPhase::Accepted && rec.phase != BuildPhase::NotAccepted {
                return write_json(
                    stream,
                    409,
                    "Conflict",
                    &json!({"error": "sealed cases are locked until after the verdict"}),
                )
                .await;
            }
            let sealed_path = build_root_dir(&proj_dir, &id)
                .join("sealed")
                .join("uat.sealed.json");
            match load_uat_json_with_sentences(&sealed_path) {
                Some(val) => write_json(stream, 200, "OK", &val).await,
                None => {
                    write_json(
                        stream,
                        404,
                        "Not Found",
                        &json!({"error": "sealed cases file not found"}),
                    )
                    .await
                }
            }
        }
        ("GET", ["api", "builds", id, "visible"]) => {
            let id = percent_decode(id);
            let Some((proj_dir, _)) = find_build_record(state, &id) else {
                return write_json(
                    stream,
                    404,
                    "Not Found",
                    &json!({"error": "build not found"}),
                )
                .await;
            };
            let vis_path = build_root_dir(&proj_dir, &id).join("uat.visible.json");
            match load_uat_json_with_sentences(&vis_path) {
                Some(val) => write_json(stream, 200, "OK", &val).await,
                None => {
                    write_json(
                        stream,
                        404,
                        "Not Found",
                        &json!({"error": "visible cases not available yet"}),
                    )
                    .await
                }
            }
        }
        ("GET", ["api", "builds", id, "set-aside"]) => {
            let id = percent_decode(id);
            let Some((proj_dir, rec)) = find_build_record(state, &id) else {
                return write_json(
                    stream,
                    404,
                    "Not Found",
                    &json!({"error": "build not found"}),
                )
                .await;
            };
            if rec.phase != BuildPhase::Accepted && rec.phase != BuildPhase::NotAccepted {
                return write_json(
                    stream,
                    409,
                    "Conflict",
                    &json!({"error": "set-aside cases are locked until after the verdict"}),
                )
                .await;
            }
            let aside_path = build_root_dir(&proj_dir, &id).join("uat.set_aside.json");
            let entries: Vec<SetAsideEntry> = std::fs::read_to_string(&aside_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            let items: Vec<Value> = entries
                .iter()
                .map(|e| {
                    let (expected_plain, check_plain, program_plain) = e.three_voices_plain();
                    json!({
                        "id": e.case.id,
                        "criterion": e.case.criterion,
                        "sealed": e.case.sealed,
                        "status": e.status,
                        "sentence": takt_uat::format_case_sentence(&rec.name, &e.case),
                        "failed_step": e.failed_step,
                        "reason": e.reason,
                        "expected_plain": expected_plain,
                        "check_plain": check_plain,
                        "program_plain": program_plain,
                        "check_output": e.check_output,
                        "program_output": e.program_output,
                        "case": e.case,
                    })
                })
                .collect();
            write_json(stream, 200, "OK", &json!({"cases": items})).await
        }
        ("GET", ["api", "builds", id, "report"]) => {
            let id = percent_decode(id);
            let Some((proj_dir, rec)) = find_build_record(state, &id) else {
                return write_json(
                    stream,
                    404,
                    "Not Found",
                    &json!({"error": "build not found"}),
                )
                .await;
            };
            let rep_path = build_root_dir(&proj_dir, &id).join("REPORT.md");
            match std::fs::read_to_string(&rep_path) {
                Ok(md) => {
                    let hdr = format!(
                        "Content-Disposition: attachment; filename=\"{}-{}-REPORT.md\"\r\n",
                        rec.name, rec.id
                    );
                    write_response(
                        stream,
                        200,
                        "OK",
                        "text/markdown; charset=utf-8",
                        &hdr,
                        md.as_bytes(),
                    )
                    .await
                }
                Err(_) => {
                    write_json(
                        stream,
                        404,
                        "Not Found",
                        &json!({"error": "report not written yet"}),
                    )
                    .await
                }
            }
        }
        ("GET", ["api", "projects", id]) => {
            let id = percent_decode(id);
            handle_get_project_detail(stream, state, &id).await
        }
        ("POST", ["api", "projects", id, "plan"]) => {
            let id = percent_decode(id);
            handle_post_project_plan(stream, state, &id).await
        }
        ("POST", ["api", "projects", id, "build-all"]) => {
            let id = percent_decode(id);
            handle_post_project_build_all(stream, state, &id, &req.body).await
        }
        ("POST", ["api", "projects", id, "features"]) => {
            let id = percent_decode(id);
            handle_post_project_add_feature(stream, state, &id, &req.body).await
        }
        ("POST", ["api", "projects", id, "preview", "start"]) => {
            let id = percent_decode(id);
            handle_post_project_preview_start(stream, state, &id).await
        }
        ("GET", ["api", "projects", id, "milestones", mid, "visible"]) => {
            let id = percent_decode(id);
            let mid = percent_decode(mid);
            handle_get_project_milestone_visible(stream, state, &id, &mid).await
        }
        ("POST", ["api", "projects", id, "milestones", mid, "build"]) => {
            let id = percent_decode(id);
            let mid = percent_decode(mid);
            handle_post_project_milestone_build(stream, state, &id, &mid, &req.body).await
        }
        ("POST", ["api", "projects", id, "milestones", mid, "regen-uat"]) => {
            let id = percent_decode(id);
            let mid = percent_decode(mid);
            handle_post_project_milestone_regen_uat(stream, state, &id, &mid, &req.body).await
        }
        ("POST", ["api", "projects", id, "milestones", mid, "verify"]) => {
            let id = percent_decode(id);
            let mid = percent_decode(mid);
            handle_post_project_verify(stream, state, &id, &mid).await
        }
        ("GET", ["api", "projects", id, "report"]) => {
            let id = percent_decode(id);
            handle_get_project_report(stream, state, &id).await
        }
        ("GET", ["api", "projects", id, "proof-card"]) => {
            let id = percent_decode(id);
            handle_get_project_proof_card(stream, state, &id, &req.query).await
        }
        ("POST", ["api", "projects", id, "export-standalone"]) => {
            let id = percent_decode(id);
            handle_post_project_export_standalone(stream, state, &id).await
        }
        ("GET", ["api", "jobs", id]) => {
            let id = percent_decode(id);
            match state.jobs.get(&id) {
                Some(j) => write_json(stream, 200, "OK", &serde_json::to_value(&j)?).await,
                None => {
                    write_json(stream, 404, "Not Found", &json!({"error": "job not found"})).await
                }
            }
        }
        ("POST", ["api", "jobs", id, "cancel"]) => {
            let id = percent_decode(id);
            if state.jobs.cancel(&id) {
                write_json(stream, 200, "OK", &json!({"ok": true, "cancelled": id})).await
            } else {
                write_json(
                    stream,
                    404,
                    "Not Found",
                    &json!({"error": "running job not found"}),
                )
                .await
            }
        }
        ("PUT", ["api", "models", gear]) => {
            let gear = percent_decode(gear);
            handle_put_gear(stream, state, &gear, &req.body).await
        }
        ("POST", ["api", "models", gear, "test"]) => {
            let gear = percent_decode(gear);
            handle_test_gear(stream, state, &gear).await
        }
        ("POST", ["api", "skills", id, "mode"]) => {
            let id = percent_decode(id);
            handle_post_skill_mode(stream, state, &id, &req.body).await
        }
        ("DELETE", ["api", "skills", id]) => {
            let id = percent_decode(id);
            handle_delete_skill(stream, state, &id, &req.query).await
        }
        ("POST", ["api", "connectors", id, "mode"]) => {
            let id = percent_decode(id);
            handle_post_connector_mode(stream, state, &id, &req.body).await
        }
        ("POST", ["api", "connectors", id, "test"]) => {
            let id = percent_decode(id);
            handle_post_connector_test(stream, state, &id, &req.body).await
        }
        ("POST", ["api", "connectors", id, "call"]) => {
            let id = percent_decode(id);
            handle_post_connector_call(stream, state, &id, &req.body).await
        }
        ("DELETE", ["api", "connectors", id]) => {
            let id = percent_decode(id);
            handle_delete_connector(stream, state, &id, &req.query).await
        }
        _ => write_json(stream, 404, "Not Found", &json!({"error": "not found"})).await,
    }
}

#[derive(Deserialize)]
struct PostBuildBody {
    name: String,
    spec: String,
    #[serde(default)]
    auto: bool,
}

async fn handle_post_build(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: PostBuildBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(
                stream,
                400,
                "Bad Request",
                &json!({"error": format!("invalid request body: {e}")}),
            )
            .await;
        }
    };

    if !is_valid_program_name(&parsed.name) {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "program name must be 1 to 32 characters of a-z, 0-9, '-', '_', starting with a letter"}),
        )
        .await;
    }
    if parsed.spec.trim().is_empty() {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "specification text must not be empty"}),
        )
        .await;
    }

    let proj_dir = state.current_workspace().join(&parsed.name);
    if validate_build_folder(&proj_dir, None).is_err() {
        return write_json(
            stream,
            409,
            "Conflict",
            &json!({"error": format!("folder `{}` already exists and is not empty", parsed.name)}),
        )
        .await;
    }

    let cfg = match TaktConfig::load_or_default(&proj_dir) {
        Ok(c) => c,
        Err(e) => {
            return write_json(
                stream,
                500,
                "Internal Server Error",
                &json!({"error": format!("failed loading configuration: {e}")}),
            )
            .await;
        }
    };
    let policy = PolicyConfig::load_or_default(&proj_dir).unwrap_or_default();

    let (abs_dir, rec) = match prepare_new_build(&proj_dir, &parsed.spec, &parsed.name, &cfg) {
        Ok(pair) => pair,
        Err(BuildStartError::Refused(msg)) => {
            let status = if msg.contains("not empty") { 409 } else { 400 };
            let reason = if status == 409 {
                "Conflict"
            } else {
                "Bad Request"
            };
            return write_json(stream, status, reason, &json!({"error": msg})).await;
        }
        Err(BuildStartError::Other(e)) => {
            return write_json(
                stream,
                500,
                "Internal Server Error",
                &json!({"error": e.to_string()}),
            )
            .await;
        }
    };

    let build_id = rec.id.clone();
    let inbox = Arc::new(BuildInbox::new());
    spawn_admin_build_task(
        state,
        abs_dir,
        rec,
        parsed.spec,
        cfg,
        policy,
        parsed.auto,
        inbox,
    );

    write_json(stream, 201, "Created", &json!({"id": build_id})).await
}

#[allow(clippy::too_many_arguments)]
fn spawn_admin_build_task(
    state: &Arc<AdminState>,
    abs_dir: PathBuf,
    mut rec: BuildRecord,
    spec_owned: String,
    cfg: TaktConfig,
    policy: PolicyConfig,
    is_auto: bool,
    inbox: Arc<BuildInbox>,
) {
    let build_id = rec.id.clone();
    state.active.lock().unwrap().insert(
        build_id.clone(),
        ActiveBuild {
            project_dir: abs_dir.clone(),
            inbox: Arc::clone(&inbox),
        },
    );

    let state_bg = Arc::clone(state);
    let id_bg = build_id;
    tokio::spawn(async move {
        let res = if is_auto {
            let inter = AutoInteraction::silent();
            drive_build(&abs_dir, &spec_owned, true, &mut rec, &cfg, &policy, &inter).await
        } else {
            let inter = AdminInteraction { inbox };
            drive_build(&abs_dir, &spec_owned, true, &mut rec, &cfg, &policy, &inter).await
        };
        if let Err(e) = res {
            rec.phase = BuildPhase::Stopped;
            rec.waiting_for = None;
            rec.stop_reason = Some(e.to_string());
            rec.ended_at = Some(takt_build::now_rfc3339_utc());
            let _ = takt_build::save_record(&abs_dir, &rec);
            let _ = std::fs::write(
                build_root_dir(&abs_dir, &rec.id).join("REPORT.md"),
                takt_build::render_report_md(&rec),
            );
        }
        state_bg.active.lock().unwrap().remove(&id_bg);
    });
}

fn load_uat_json_with_sentences(path: &Path) -> Option<Value> {
    let raw = std::fs::read_to_string(path).ok()?;
    let mut val = serde_json::from_str::<Value>(&raw).ok()?;
    if let Ok(doc) = takt_uat::parse_and_validate(&raw, true) {
        let sentences: Vec<Value> = doc
            .cases
            .iter()
            .map(|c| {
                json!({
                    "id": c.id,
                    "criterion": c.criterion,
                    "sealed": c.sealed,
                    "text": takt_uat::format_case_sentence(&doc.program, c),
                })
            })
            .collect();
        if let Some(obj) = val.as_object_mut() {
            obj.insert("sentences".into(), json!(sentences));
        }
    }
    Some(val)
}

#[derive(Deserialize)]
struct PostAnswersBody {
    #[serde(default)]
    answers: BTreeMap<String, String>,
}

async fn handle_post_answers(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
    body: &str,
) -> Result<()> {
    let Some((proj_dir, rec)) = find_build_record(state, id) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "build not found"}),
        )
        .await;
    };
    if rec.waiting_for.as_deref() != Some("answers") {
        return write_json(
            stream,
            409,
            "Conflict",
            &json!({"error": "build is not waiting for answers"}),
        )
        .await;
    }
    let parsed: PostAnswersBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(
                stream,
                400,
                "Bad Request",
                &json!({"error": format!("invalid answers JSON: {e}")}),
            )
            .await;
        }
    };

    let existing_inbox = {
        let guard = state.active.lock().unwrap();
        guard.get(id).map(|a| Arc::clone(&a.inbox))
    };

    if let Some(inbox) = existing_inbox {
        let already = {
            let mut slot = inbox.answers.lock().unwrap();
            if slot.is_some() {
                true
            } else {
                *slot = Some(parsed.answers);
                false
            }
        };
        if already {
            return write_json(
                stream,
                409,
                "Conflict",
                &json!({"error": "answers already submitted"}),
            )
            .await;
        }
        inbox.notify.notify_one();
        return write_json(stream, 200, "OK", &json!({"ok": true})).await;
    }

    // SPEC-2 §4 / Law a3: Build waited across a restart of `takt admin` — rehydrate and resume.
    let spec_path = build_root_dir(&proj_dir, id).join("spec.md");
    let spec_text = match std::fs::read_to_string(&spec_path) {
        Ok(s) => s,
        Err(e) => {
            return write_json(
                stream,
                500,
                "Internal Server Error",
                &json!({"error": format!("could not read saved specification: {e}")}),
            )
            .await;
        }
    };
    let cfg = match TaktConfig::load_or_default(&proj_dir) {
        Ok(c) => c,
        Err(e) => {
            return write_json(
                stream,
                500,
                "Internal Server Error",
                &json!({"error": format!("failed loading configuration: {e}")}),
            )
            .await;
        }
    };
    let policy = PolicyConfig::load_or_default(&proj_dir).unwrap_or_default();
    let inbox = Arc::new(BuildInbox::new());
    *inbox.answers.lock().unwrap() = Some(parsed.answers);
    spawn_admin_build_task(state, proj_dir, rec, spec_text, cfg, policy, false, inbox);
    write_json(stream, 200, "OK", &json!({"ok": true})).await
}

#[derive(Deserialize)]
struct PostCriteriaBody {
    #[serde(default)]
    accept: bool,
    #[serde(default)]
    correction: Option<String>,
    #[serde(default)]
    stop: bool,
}

async fn handle_post_criteria(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
    body: &str,
) -> Result<()> {
    let Some((proj_dir, rec)) = find_build_record(state, id) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "build not found"}),
        )
        .await;
    };
    if rec.waiting_for.as_deref() != Some("criteria") {
        return write_json(
            stream,
            409,
            "Conflict",
            &json!({"error": "build is not waiting for criteria approval"}),
        )
        .await;
    }
    let parsed: PostCriteriaBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(
                stream,
                400,
                "Bad Request",
                &json!({"error": format!("invalid criteria body: {e}")}),
            )
            .await;
        }
    };

    let decision = if parsed.accept {
        CriteriaDecision::Accept
    } else if parsed.stop {
        CriteriaDecision::Stop
    } else if let Some(corr) = parsed.correction.filter(|s| !s.trim().is_empty()) {
        CriteriaDecision::Correct(corr)
    } else {
        CriteriaDecision::Stop
    };

    let existing_inbox = {
        let guard = state.active.lock().unwrap();
        guard.get(id).map(|a| Arc::clone(&a.inbox))
    };

    if let Some(inbox) = existing_inbox {
        let already = {
            let mut slot = inbox.criteria.lock().unwrap();
            if slot.is_some() {
                true
            } else {
                *slot = Some(decision);
                false
            }
        };
        if already {
            return write_json(
                stream,
                409,
                "Conflict",
                &json!({"error": "criteria decision already submitted"}),
            )
            .await;
        }
        inbox.notify.notify_one();
        return write_json(stream, 200, "OK", &json!({"ok": true})).await;
    }

    // SPEC-2 §4 / Law a3: Build waited for criteria approval across a restart — rehydrate and resume.
    let spec_path = build_root_dir(&proj_dir, id).join("spec.md");
    let spec_text = match std::fs::read_to_string(&spec_path) {
        Ok(s) => s,
        Err(e) => {
            return write_json(
                stream,
                500,
                "Internal Server Error",
                &json!({"error": format!("could not read saved specification: {e}")}),
            )
            .await;
        }
    };
    let cfg = match TaktConfig::load_or_default(&proj_dir) {
        Ok(c) => c,
        Err(e) => {
            return write_json(
                stream,
                500,
                "Internal Server Error",
                &json!({"error": format!("failed loading configuration: {e}")}),
            )
            .await;
        }
    };
    let policy = PolicyConfig::load_or_default(&proj_dir).unwrap_or_default();
    let inbox = Arc::new(BuildInbox::new());
    *inbox.criteria.lock().unwrap() = Some(decision);
    spawn_admin_build_task(state, proj_dir, rec, spec_text, cfg, policy, false, inbox);
    write_json(stream, 200, "OK", &json!({"ok": true})).await
}

async fn handle_post_resume(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
) -> Result<()> {
    let Some((proj_dir, rec)) = find_build_record(state, id) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "build not found"}),
        )
        .await;
    };
    if rec.phase.is_terminal() {
        return write_json(
            stream,
            409,
            "Conflict",
            &json!({"error": "build is already finished"}),
        )
        .await;
    }
    if rec.waiting_for.is_some() {
        return write_json(
            stream,
            409,
            "Conflict",
            &json!({"error": "build is waiting for your input"}),
        )
        .await;
    }
    if state.active.lock().unwrap().contains_key(id) {
        return write_json(
            stream,
            409,
            "Conflict",
            &json!({"error": "build is already running"}),
        )
        .await;
    }
    let spec_path = build_root_dir(&proj_dir, id).join("spec.md");
    let spec_text = match std::fs::read_to_string(&spec_path) {
        Ok(s) => s,
        Err(e) => {
            return write_json(
                stream,
                500,
                "Internal Server Error",
                &json!({"error": format!("could not read saved specification: {e}")}),
            )
            .await;
        }
    };
    let cfg = match TaktConfig::load_or_default(&proj_dir) {
        Ok(c) => c,
        Err(e) => {
            return write_json(
                stream,
                500,
                "Internal Server Error",
                &json!({"error": format!("failed loading configuration: {e}")}),
            )
            .await;
        }
    };
    let policy = PolicyConfig::load_or_default(&proj_dir).unwrap_or_default();
    let inbox = Arc::new(BuildInbox::new());
    spawn_admin_build_task(state, proj_dir, rec, spec_text, cfg, policy, false, inbox);
    write_json(stream, 200, "OK", &json!({"ok": true})).await
}

fn gear_json(name: &str, ep: Option<&EndpointConfig>, store: &dyn KeyStore) -> Value {
    let env_name = ep.and_then(|e| e.api_key_env.as_deref());
    let src = key_source(name, env_name, store);
    match ep {
        Some(e) => json!({
            "configured": true,
            "provider": e.provider,
            "endpoint": e.endpoint,
            "model": e.model,
            "api_key_env": e.api_key_env,
            "key_set": src.is_some(),
            "key_source": src,
        }),
        None => json!({
            "configured": false,
            "provider": "open_ai_compat",
            "endpoint": "",
            "model": "",
            "api_key_env": null,
            "key_set": src.is_some(),
            "key_source": src,
        }),
    }
}

async fn handle_get_models(stream: &mut TcpStream, state: &Arc<AdminState>) -> Result<()> {
    let cfg = TaktConfig::load_home_or_default().unwrap_or_default();
    let store = state.key_store.as_ref();
    let home_cfg_exists = takt_core::takt_home_dir().join("takt.toml").is_file();
    let env_configured = std::env::var("TAKT_ENDPOINT")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
        || std::env::var("OPENAI_API_KEY")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
        || std::env::var("ANTHROPIC_API_KEY")
            .ok()
            .is_some_and(|v| !v.trim().is_empty());
    let needs_setup = !home_cfg_exists && !env_configured;
    let payload = json!({
        "needs_setup": needs_setup,
        "sovereign": cfg.general.is_llm_local_only(),
        "llm_egress": if cfg.general.is_llm_local_only() { "local_only" } else { "cloud_allowed" },
        "web_access": if cfg.general.is_web_air_gapped() { "air_gapped" } else { "safe_public" },
        "air_gapped": cfg.general.air_gapped,
        "web_enabled": cfg.web.enabled && !cfg.general.is_web_air_gapped(),
        "web_provider": cfg.web.provider,
        "analyst": cfg.build.analyst,
        "builder": cfg.build.builder,
        "keystore": {
            "available": store.is_available(),
            "backend": store.backend_name(),
        },
        "gears": {
            "gear1_local": gear_json("gear1_local", Some(&cfg.gearbox.gear1_local), store),
            "gear2_fast": gear_json("gear2_fast", cfg.gearbox.gear2_fast.as_ref(), store),
            "gear3_frontier": gear_json("gear3_frontier", cfg.gearbox.gear3_frontier.as_ref(), store),
        }
    });
    write_json(stream, 200, "OK", &payload).await
}

#[derive(Deserialize)]
struct PutModelRolesBody {
    sovereign: Option<bool>,
    llm_egress: Option<String>,
    web_access: Option<String>,
    air_gapped: Option<bool>,
    web_enabled: Option<bool>,
    analyst: Option<String>,
    builder: Option<String>,
}

async fn handle_put_model_roles(stream: &mut TcpStream, body: &str) -> Result<()> {
    let parsed: PutModelRolesBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(
                stream,
                400,
                "Bad Request",
                &json!({"error": format!("invalid JSON: {e}")}),
            )
            .await;
        }
    };
    let mut cfg = TaktConfig::load_home_or_default().unwrap_or_default();
    if let Some(sov) = parsed.sovereign {
        cfg.general.sovereign = sov;
        cfg.general.llm_egress = Some(if sov {
            LlmEgressPolicy::LocalOnly
        } else {
            LlmEgressPolicy::CloudAllowed
        });
    }
    if let Some(ref le) = parsed.llm_egress {
        match le.as_str() {
            "local_only" => {
                cfg.general.sovereign = true;
                cfg.general.llm_egress = Some(LlmEgressPolicy::LocalOnly);
            }
            "cloud_allowed" => {
                cfg.general.sovereign = false;
                cfg.general.llm_egress = Some(LlmEgressPolicy::CloudAllowed);
            }
            _ => {}
        }
    }
    if let Some(ag) = parsed.air_gapped {
        cfg.general.air_gapped = ag;
        if ag {
            cfg.general.web_access = WebAccessPolicy::AirGapped;
        }
    }
    if let Some(ref wa) = parsed.web_access {
        match wa.as_str() {
            "safe_public" => {
                cfg.general.web_access = WebAccessPolicy::SafePublic;
                cfg.general.air_gapped = false;
            }
            "air_gapped" => {
                cfg.general.web_access = WebAccessPolicy::AirGapped;
            }
            _ => {}
        }
    }
    if let Some(web_on) = parsed.web_enabled {
        // Neon Law 0.6: Toggling Web On/Off NEVER relaxes `llm_egress: LocalOnly`!
        cfg.web.enabled = web_on;
        if web_on {
            cfg.general.web_access = WebAccessPolicy::SafePublic;
            cfg.general.air_gapped = false;
        } else {
            cfg.general.web_access = WebAccessPolicy::AirGapped;
        }
        let _ = set_connector_mode(
            "web",
            if web_on {
                CapabilityMode::Auto
            } else {
                CapabilityMode::Off
            },
            None,
        );
    }
    for (role, val) in [("analyst", parsed.analyst), ("builder", parsed.builder)] {
        if let Some(g) = val {
            if !matches!(g.as_str(), "gear1_local" | "gear2_fast" | "gear3_frontier") {
                return write_json(
                    stream,
                    400,
                    "Bad Request",
                    &json!({"error": format!("unknown gear `{g}` for {role}")}),
                )
                .await;
            }
            if role == "analyst" {
                cfg.build.analyst = g;
            } else {
                cfg.build.builder = g;
            }
        }
    }
    cfg.save_to_home()?;
    write_json(stream, 200, "OK", &json!({"ok": true})).await
}

#[derive(Deserialize)]
struct PutGearBody {
    provider: Option<ProviderKind>,
    endpoint: Option<String>,
    model: Option<String>,
    api_key_env: Option<Option<String>>,
    api_key: Option<String>,
    #[serde(default)]
    clear_key: bool,
}

async fn handle_put_gear(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    gear: &str,
    body: &str,
) -> Result<()> {
    if !matches!(gear, "gear1_local" | "gear2_fast" | "gear3_frontier") {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": format!("unknown gear `{gear}`")}),
        )
        .await;
    }
    let parsed: PutGearBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(
                stream,
                400,
                "Bad Request",
                &json!({"error": format!("invalid gear JSON: {e}")}),
            )
            .await;
        }
    };

    // Handle write-only key operations strictly through the OS key store (NEVER written to files!)
    if parsed.clear_key
        && let Err(e) = state.key_store.delete_key(gear)
    {
        return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
    }
    if let Some(ref secret) = parsed.api_key
        && !secret.is_empty()
    {
        if !state.key_store.is_available() {
            return write_json(
                stream,
                400,
                "Bad Request",
                &json!({"error": "no OS credential store available on this system; configure api_key_env instead"}),
            )
            .await;
        }
        if let Err(e) = state.key_store.set_key(gear, secret) {
            return write_json(
                stream,
                500,
                "Internal Server Error",
                &json!({"error": e.to_string()}),
            )
            .await;
        }
    }

    let mut cfg = TaktConfig::load_home_or_default().unwrap_or_default();
    let has_ep_fields = parsed.provider.is_some()
        || parsed.endpoint.is_some()
        || parsed.model.is_some()
        || parsed.api_key_env.is_some();

    if has_ep_fields {
        let mut ep = match gear {
            "gear1_local" => cfg.gearbox.gear1_local.clone(),
            "gear2_fast" => cfg.gearbox.gear2_fast.clone().unwrap_or(EndpointConfig {
                provider: ProviderKind::OpenAiCompat,
                endpoint: String::new(),
                model: String::new(),
                api_key_env: None,
                window_budget_tokens: None,
                window_hours: None,
                reasoning: None,
                max_tokens: None,
                context_length: None,
                temperature: None,
            }),
            _ => cfg
                .gearbox
                .gear3_frontier
                .clone()
                .unwrap_or(EndpointConfig {
                    provider: ProviderKind::OpenAiCompat,
                    endpoint: String::new(),
                    model: String::new(),
                    api_key_env: None,
                    window_budget_tokens: None,
                    window_hours: None,
                    reasoning: None,
                    max_tokens: None,
                    context_length: None,
                    temperature: None,
                }),
        };
        if let Some(p) = parsed.provider {
            ep.provider = p;
        }
        if let Some(e) = parsed.endpoint {
            ep.endpoint = e;
        }
        if let Some(m) = parsed.model {
            ep.model = m;
        }
        if let Some(env_opt) = parsed.api_key_env {
            ep.api_key_env = env_opt.filter(|s| !s.trim().is_empty());
        }
        match gear {
            "gear1_local" => cfg.gearbox.gear1_local = ep,
            "gear2_fast" => {
                if ep.endpoint.is_empty() && ep.model.is_empty() {
                    cfg.gearbox.gear2_fast = None;
                } else {
                    cfg.gearbox.gear2_fast = Some(ep);
                }
            }
            _ => {
                if ep.endpoint.is_empty() && ep.model.is_empty() {
                    cfg.gearbox.gear3_frontier = None;
                } else {
                    cfg.gearbox.gear3_frontier = Some(ep);
                }
            }
        }
        cfg.save_to_home()?;
    }

    let ep_ref = match gear {
        "gear1_local" => Some(&cfg.gearbox.gear1_local),
        "gear2_fast" => cfg.gearbox.gear2_fast.as_ref(),
        _ => cfg.gearbox.gear3_frontier.as_ref(),
    };
    write_json(
        stream,
        200,
        "OK",
        &gear_json(gear, ep_ref, state.key_store.as_ref()),
    )
    .await
}

async fn handle_test_gear(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    gear: &str,
) -> Result<()> {
    if !matches!(gear, "gear1_local" | "gear2_fast" | "gear3_frontier") {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": format!("unknown gear `{gear}`")}),
        )
        .await;
    }
    let cfg = TaktConfig::load_home_or_default().unwrap_or_default();
    let ep = match cfg.gear_endpoint(gear) {
        Ok(e) => e,
        Err(e) => {
            return write_json(
                stream,
                200,
                "OK",
                &json!({"ok": false, "gear": gear, "error": e.to_string()}),
            )
            .await;
        }
    };
    if let Err(e) = SovereignGuard::check_endpoint(&ep.endpoint, cfg.general.is_llm_local_only()) {
        return write_json(
            stream,
            200,
            "OK",
            &json!({"ok": false, "gear": gear, "error": e.to_string()}),
        )
        .await;
    }
    let router = GearboxRouter::new(cfg).with_key_store(Arc::clone(&state.key_store));
    match router.test_gear(gear).await {
        Ok(res) => {
            write_json(
                stream,
                200,
                "OK",
                &json!({
                    "ok": true,
                    "gear": res.gear,
                    "model": res.model,
                    "duration_ms": res.duration_ms,
                }),
            )
            .await
        }
        Err(e) => {
            write_json(
                stream,
                200,
                "OK",
                &json!({"ok": false, "gear": gear, "error": e.to_string()}),
            )
            .await
        }
    }
}

#[derive(Serialize, Deserialize)]
struct LimitsPayload {
    max_ticks: usize,
    max_minutes: u64,
    repair_rounds: usize,
    #[serde(default)]
    repair_minutes: Option<u64>,
}

async fn handle_get_limits(stream: &mut TcpStream) -> Result<()> {
    let cfg = TaktConfig::load_home_or_default().unwrap_or_default();
    write_json(
        stream,
        200,
        "OK",
        &serde_json::to_value(LimitsPayload {
            max_ticks: cfg.build.max_ticks,
            max_minutes: cfg.build.max_minutes,
            repair_rounds: cfg.build.repair_rounds,
            repair_minutes: Some(cfg.build.repair_minutes),
        })?,
    )
    .await
}

async fn handle_put_limits(stream: &mut TcpStream, body: &str) -> Result<()> {
    let parsed: LimitsPayload = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => {
            return write_json(
                stream,
                400,
                "Bad Request",
                &json!({"error": format!("invalid limits JSON: {e}")}),
            )
            .await;
        }
    };
    if !(1..=100).contains(&parsed.max_ticks) {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "max_ticks must be between 1 and 100"}),
        )
        .await;
    }
    if !(1..=240).contains(&parsed.max_minutes) {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "max_minutes must be between 1 and 240"}),
        )
        .await;
    }
    if parsed.repair_rounds > 10 {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "repair_rounds must be between 0 and 10"}),
        )
        .await;
    }
    if let Some(rm) = parsed.repair_minutes
        && !(1..=60).contains(&rm)
    {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "repair_minutes must be between 1 and 60"}),
        )
        .await;
    }
    let mut cfg = TaktConfig::load_home_or_default().unwrap_or_default();
    cfg.build.max_ticks = parsed.max_ticks;
    cfg.build.max_minutes = parsed.max_minutes;
    cfg.build.repair_rounds = parsed.repair_rounds;
    if let Some(rm) = parsed.repair_minutes {
        cfg.build.repair_minutes = rm;
    }
    cfg.save_to_home()?;
    write_json(
        stream,
        200,
        "OK",
        &serde_json::to_value(LimitsPayload {
            max_ticks: cfg.build.max_ticks,
            max_minutes: cfg.build.max_minutes,
            repair_rounds: cfg.build.repair_rounds,
            repair_minutes: Some(cfg.build.repair_minutes),
        })?,
    )
    .await
}

fn read_build_record_retry(rec_path: &Path) -> Option<BuildRecord> {
    for attempt in 0..5 {
        if let Ok(raw) = std::fs::read_to_string(rec_path)
            && let Ok(rec) = serde_json::from_str::<BuildRecord>(&raw)
        {
            return Some(rec);
        }
        if attempt < 4 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    None
}

fn scan_builds_in_project(proj_dir: &Path, out: &mut Vec<(PathBuf, BuildRecord)>) {
    let build_base = proj_dir.join(".takt").join("build");
    let Ok(rd) = std::fs::read_dir(&build_base) else {
        return;
    };
    for entry in rd.filter_map(|e| e.ok()) {
        if !entry.path().is_dir() {
            continue;
        }
        let rec_path = entry.path().join("build.json");
        if let Some(rec) = read_build_record_retry(&rec_path) {
            out.push((proj_dir.to_path_buf(), rec));
        }
    }
}

fn scan_workspace_builds(workspace: &Path) -> Vec<BuildRecord> {
    let mut found = Vec::new();
    scan_builds_in_project(workspace, &mut found);
    if let Ok(rd) = std::fs::read_dir(workspace) {
        for entry in rd.filter_map(|e| e.ok()) {
            let p = entry.path();
            if p.is_dir() && entry.file_name() != ".takt" {
                scan_builds_in_project(&p, &mut found);
            }
        }
    }
    found.into_iter().map(|(_, r)| r).collect()
}

fn find_build_record(state: &AdminState, id: &str) -> Option<(PathBuf, BuildRecord)> {
    if let Some(proj_dir) = state
        .active
        .lock()
        .unwrap()
        .get(id)
        .map(|a| a.project_dir.clone())
    {
        let rec_path = build_root_dir(&proj_dir, id).join("build.json");
        if let Some(rec) = read_build_record_retry(&rec_path) {
            return Some((proj_dir, rec));
        }
    }
    let mut found = Vec::new();
    let ws = state.current_workspace();
    scan_builds_in_project(&ws, &mut found);
    if let Ok(rd) = std::fs::read_dir(&ws) {
        for entry in rd.filter_map(|e| e.ok()) {
            let p = entry.path();
            if p.is_dir() && entry.file_name() != ".takt" {
                scan_builds_in_project(&p, &mut found);
            }
        }
    }
    found.into_iter().find(|(_, r)| r.id == id)
}

pub(crate) fn find_project_record(
    state: &AdminState,
    id: &str,
) -> Option<(PathBuf, ProjectRecord)> {
    scan_workspace_projects(&state.current_workspace())
        .into_iter()
        .find(|(_, r)| r.id == id || r.name == id)
}

async fn handle_get_projects(stream: &mut TcpStream, state: &Arc<AdminState>) -> Result<()> {
    let projects = scan_workspace_projects(&state.current_workspace());
    let rows: Vec<Value> = projects
        .into_iter()
        .map(|(dir, r)| {
            let accepted = r
                .milestones
                .iter()
                .filter(|m| m.status == MilestoneStatus::Accepted)
                .count();
            json!({
                "id": r.id,
                "name": r.name,
                "stack": r.stack.as_str(),
                "goal": r.goal,
                "dir": dir.to_string_lossy(),
                "milestones_total": r.milestones.len(),
                "milestones_accepted": accepted,
                "updated_at": r.updated_at,
            })
        })
        .collect();
    write_json(stream, 200, "OK", &json!({"projects": rows})).await
}

#[derive(Deserialize)]
struct PostProjectBody {
    name: String,
    goal: String,
    #[serde(default)]
    stack: Option<String>,
}

async fn handle_post_project(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: PostProjectBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(
                stream,
                400,
                "Bad Request",
                &json!({"error": format!("invalid request body: {e}")}),
            )
            .await;
        }
    };
    if !is_valid_program_name(&parsed.name) {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "project name must be 1 to 32 characters of a-z, 0-9, '-', '_', starting with a letter"}),
        )
        .await;
    }
    if parsed.goal.trim().is_empty() {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "project description must not be empty"}),
        )
        .await;
    }
    let stack = match parsed.stack.as_deref() {
        Some(s) if !s.trim().is_empty() => match StackProfile::parse(s) {
            Ok(p) => p,
            Err(e) => {
                return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()}))
                    .await;
            }
        },
        _ => StackProfile::RustAxumSqlite,
    };
    let proj_dir = state.current_workspace().join(&parsed.name);
    if proj_dir
        .join(".takt")
        .join("project")
        .join("project.json")
        .exists()
    {
        return write_json(
            stream,
            409,
            "Conflict",
            &json!({"error": format!("project `{}` already exists", parsed.name)}),
        )
        .await;
    }
    if let Err(e) = std::fs::create_dir_all(&proj_dir) {
        return write_json(
            stream,
            500,
            "Internal Server Error",
            &json!({"error": format!("cannot create project folder: {e}")}),
        )
        .await;
    }
    match init_project(&proj_dir, &parsed.name, stack, &parsed.goal) {
        Ok(rec) => write_json(stream, 201, "Created", &serde_json::to_value(&rec)?).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

async fn handle_get_project_detail(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
) -> Result<()> {
    let Some((proj_dir, rec)) = find_project_record(state, id) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "project not found"}),
        )
        .await;
    };
    let arch_md = std::fs::read_to_string(proj_dir.join(&rec.architecture_doc)).unwrap_or_default();
    let scars = load_project_scars(&proj_dir);
    let mut val = serde_json::to_value(&rec)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("dir".into(), json!(proj_dir.to_string_lossy()));
        obj.insert("architecture_md".into(), json!(arch_md));
        obj.insert("scars".into(), serde_json::to_value(&scars)?);
    }
    write_json(stream, 200, "OK", &val).await
}

async fn handle_post_project_plan(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
) -> Result<()> {
    let Some((proj_dir, rec)) = find_project_record(state, id) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "project not found"}),
        )
        .await;
    };
    let job_id = state.jobs.start(
        "project_plan",
        rec.name.clone(),
        format!(
            "Designing ARCHITECTURE.md and vertical milestones for `{}`",
            rec.name
        ),
    );
    let cfg = TaktConfig::load_or_default(&proj_dir).unwrap_or_default();
    let jobs_plan = Arc::clone(&state.jobs);
    let jid_plan = job_id.clone();
    match plan_project_with_llm_and_capabilities(
        &proj_dir,
        &cfg,
        &CapabilitySelection::default(),
        &move |ev| {
            jobs_plan.push(&jid_plan, ev);
        },
    )
    .await
    {
        Ok(rec) => {
            let names: Vec<String> = rec
                .milestones
                .iter()
                .map(|m| format!("{}: {}", m.id, m.title))
                .collect();
            state.jobs.push(
                &job_id,
                LiveLogEvent::new(
                    "done",
                    format!(
                        "Generated {} milestone(s) + ARCHITECTURE.md",
                        rec.milestones.len()
                    ),
                    Some(names.join("\n")),
                ),
            );
            state.jobs.finish(
                &job_id,
                true,
                format!("{} milestones planned", rec.milestones.len()),
            );
            write_json(stream, 200, "OK", &serde_json::to_value(&rec)?).await
        }
        Err(e) => {
            state
                .jobs
                .push(&job_id, LiveLogEvent::new("error", e.to_string(), None));
            state.jobs.finish(&job_id, false, e.to_string());
            write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await
        }
    }
}

async fn handle_post_project_verify(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
    mid: &str,
) -> Result<()> {
    let Some((proj_dir, rec)) = find_project_record(state, id) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "project not found"}),
        )
        .await;
    };
    let job_id = state.jobs.start(
        "milestone_verify",
        format!("{} / {}", rec.name, mid),
        format!("Verifying {} milestone {mid} against locked guards, visible/hidden UAT, and hostile probe", rec.name),
    );
    let mid_owned = mid.to_string();
    let res =
        tokio::task::spawn_blocking(move || verify_milestone(&proj_dir, &mid_owned, true)).await?;
    match res {
        Ok(report) => {
            let summary = if report.accepted {
                format!(
                    "ACCEPTED & GUARD LOCKED (visible {}/{}, hidden {}/{})",
                    report.own_visible_passed,
                    report.own_visible_passed + report.own_visible_failed,
                    report.own_sealed_passed,
                    report.own_sealed_passed + report.own_sealed_failed
                )
            } else {
                report
                    .refusal_reason
                    .clone()
                    .unwrap_or_else(|| "Verification failed".to_string())
            };
            let detail = if report.accepted {
                None
            } else {
                Some(takt_build::format_safe_repair_feedback(&report))
            };
            state.jobs.push(
                &job_id,
                LiveLogEvent::new(
                    if report.accepted { "done" } else { "verify" },
                    summary.clone(),
                    detail,
                ),
            );
            state.jobs.finish(&job_id, report.accepted, summary);
            write_json(stream, 200, "OK", &serde_json::to_value(&report)?).await
        }
        Err(e) => {
            state
                .jobs
                .push(&job_id, LiveLogEvent::new("error", e.to_string(), None));
            state.jobs.finish(&job_id, false, e.to_string());
            write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await
        }
    }
}

async fn handle_get_project_report(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
) -> Result<()> {
    let Some((_, rec)) = find_project_record(state, id) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "project not found"}),
        )
        .await;
    };
    let md = render_project_report_md(&rec);
    let hdr = format!(
        "Content-Disposition: attachment; filename=\"{}-PROJECT-REPORT.md\"\r\n",
        rec.name
    );
    write_response(
        stream,
        200,
        "OK",
        "text/markdown; charset=utf-8",
        &hdr,
        md.as_bytes(),
    )
    .await
}

// ---------------------------------------------------------------------------
// Workspace Studio, File Explorer, Git & Live Job Endpoints
// ---------------------------------------------------------------------------

fn resolve_target_dir(state: &AdminState, raw: Option<String>) -> PathBuf {
    match raw {
        Some(s) if !s.trim().is_empty() => PathBuf::from(s.trim()),
        _ => state.current_workspace(),
    }
}

async fn handle_get_workspace(stream: &mut TcpStream, state: &Arc<AdminState>) -> Result<()> {
    let ws = state.current_workspace();
    let res = tokio::task::spawn_blocking(move || browse_directory(&ws)).await?;
    match res {
        Ok(val) => write_json(stream, 200, "OK", &val).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

#[derive(Deserialize)]
struct PostWorkspaceBody {
    path: String,
}

async fn handle_post_workspace(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: PostWorkspaceBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let p = PathBuf::from(parsed.path.trim());
    if !p.is_dir() {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": format!("folder does not exist: {}", p.display())}),
        )
        .await;
    }
    let canon = std::fs::canonicalize(&p).unwrap_or(p);
    let clean = PathBuf::from(strip_unc_prefix(&canon));
    *state.workspace.lock().unwrap() = clean.clone();
    let res = tokio::task::spawn_blocking(move || browse_directory(&clean)).await?;
    match res {
        Ok(val) => write_json(stream, 200, "OK", &val).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

async fn handle_get_fs_browse(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    query: &str,
) -> Result<()> {
    let target = resolve_target_dir(state, parse_query_param(query, "path"));
    let res = tokio::task::spawn_blocking(move || browse_directory(&target)).await?;
    match res {
        Ok(val) => write_json(stream, 200, "OK", &val).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

async fn handle_get_fs_tree(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    query: &str,
) -> Result<()> {
    let target = resolve_target_dir(state, parse_query_param(query, "dir"));
    let res = tokio::task::spawn_blocking(move || read_file_tree(&target)).await?;
    match res {
        Ok(val) => write_json(stream, 200, "OK", &val).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

async fn handle_get_fs_file(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    query: &str,
) -> Result<()> {
    let target = resolve_target_dir(state, parse_query_param(query, "dir"));
    let rel = parse_query_param(query, "path").unwrap_or_default();
    match read_safe_file(&target, &rel) {
        Ok(val) => write_json(stream, 200, "OK", &val).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

#[derive(Deserialize)]
struct PutFileBody {
    #[serde(default)]
    dir: Option<String>,
    path: String,
    content: String,
}

async fn handle_put_fs_file(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: PutFileBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let target = resolve_target_dir(state, parsed.dir);
    let rel = parsed.path;
    let content = parsed.content;
    let res = tokio::task::spawn_blocking(move || write_safe_file(&target, &rel, &content)).await?;
    match res {
        Ok(val) => write_json(stream, 200, "OK", &val).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

async fn handle_get_git_status(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    query: &str,
) -> Result<()> {
    let target = resolve_target_dir(state, parse_query_param(query, "dir"));
    let res = tokio::task::spawn_blocking(move || git_status_report(&target)).await?;
    match res {
        Ok(val) => write_json(stream, 200, "OK", &val).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

async fn handle_get_git_diff(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    query: &str,
) -> Result<()> {
    let target = resolve_target_dir(state, parse_query_param(query, "dir"));
    let file = parse_query_param(query, "file");
    let res =
        tokio::task::spawn_blocking(move || git_diff_report(&target, file.as_deref())).await?;
    match res {
        Ok(val) => write_json(stream, 200, "OK", &val).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

#[derive(Deserialize)]
struct GitDirBody {
    #[serde(default)]
    dir: Option<String>,
}

async fn handle_post_git_init(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: GitDirBody = serde_json::from_str(body).unwrap_or(GitDirBody { dir: None });
    let target = resolve_target_dir(state, parsed.dir);
    let res = tokio::task::spawn_blocking(move || git_init_repo(&target)).await?;
    match res {
        Ok(val) => write_json(stream, 200, "OK", &val).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

#[derive(Deserialize)]
struct GitCommitBody {
    #[serde(default)]
    dir: Option<String>,
    message: String,
}

async fn handle_post_git_commit(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: GitCommitBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let target = resolve_target_dir(state, parsed.dir);
    let msg = parsed.message;
    let res = tokio::task::spawn_blocking(move || git_commit_all(&target, &msg)).await?;
    match res {
        Ok(val) => write_json(stream, 200, "OK", &val).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

async fn handle_post_git_revert(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: GitDirBody = serde_json::from_str(body).unwrap_or(GitDirBody { dir: None });
    let target = resolve_target_dir(state, parsed.dir);
    let res = tokio::task::spawn_blocking(move || git_revert_all(&target)).await?;
    match res {
        Ok(val) => write_json(stream, 200, "OK", &val).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

#[derive(Deserialize, Default)]
struct MilestoneBuildBody {
    #[serde(default)]
    hint: Option<String>,
    #[serde(default)]
    gear: Option<String>,
    #[serde(default)]
    max_attempts: Option<usize>,
    #[serde(default)]
    skills: Vec<String>,
    #[serde(default)]
    connectors: Vec<String>,
    #[serde(default)]
    disabled_capabilities: Vec<String>,
}

async fn handle_post_project_milestone_build(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
    mid: &str,
    body: &str,
) -> Result<()> {
    let Some((proj_dir, rec)) = find_project_record(state, id) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "project not found"}),
        )
        .await;
    };
    let parsed: MilestoneBuildBody = serde_json::from_str(body).unwrap_or_default();
    let jobs = Arc::clone(&state.jobs);
    let job_id = jobs.start(
        "milestone_build",
        format!("{} / {}", rec.name, mid),
        format!(
            "Starting self-healing AI loop for {} milestone {mid}",
            rec.name
        ),
    );
    let cancel_tok = jobs.cancel_token(&job_id);
    let jid = job_id.clone();
    let mid_owned = mid.to_string();
    let capabilities = CapabilitySelection {
        explicit_skills: parsed.skills,
        explicit_connectors: parsed.connectors,
        disabled_ids: parsed.disabled_capabilities,
    };
    tokio::spawn(async move {
        let cfg = TaktConfig::load_or_default(&proj_dir).unwrap_or_default();
        let opts = MilestoneBuildOptions {
            max_attempts: parsed.max_attempts.unwrap_or(10).clamp(1, 25),
            run_probe: true,
            user_hint: parsed.hint,
            gear_override: parsed.gear,
            auto_escalate: true,
            allow_contract_heal: false,
            cancel: cancel_tok,
            capabilities,
        };
        let jobs_cb = Arc::clone(&jobs);
        let jid_cb = jid.clone();
        let res = build_milestone_self_healing(&proj_dir, &mid_owned, &cfg, opts, &move |ev| {
            jobs_cb.push(&jid_cb, ev);
        })
        .await;
        match res {
            Ok(rep) => {
                let msg = if rep.accepted {
                    format!(
                        "Milestone {mid_owned} ACCEPTED & GUARD LOCKED ({} file(s), {} attempt(s))",
                        rep.files_written.len(),
                        rep.attempts
                    )
                } else if rep.cancelled {
                    format!("Stopped by user after {} attempt(s)", rep.attempts)
                } else {
                    rep.verification
                        .as_ref()
                        .and_then(|v| v.refusal_reason.clone())
                        .unwrap_or_else(|| format!("Milestone {mid_owned} was not accepted"))
                };
                jobs.finish(&jid, rep.accepted, msg);
            }
            Err(e) => {
                jobs.push(&jid, LiveLogEvent::new("error", e.to_string(), None));
                jobs.finish(&jid, false, e.to_string());
            }
        }
    });
    write_json(stream, 202, "Accepted", &json!({"job_id": job_id})).await
}

async fn handle_post_project_build_all(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
    body: &str,
) -> Result<()> {
    let Some((proj_dir, rec)) = find_project_record(state, id) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "project not found"}),
        )
        .await;
    };
    let parsed: MilestoneBuildBody = serde_json::from_str(body).unwrap_or_default();
    let jobs = Arc::clone(&state.jobs);
    let job_id = jobs.start(
        "project_build_all",
        rec.name.clone(),
        format!(
            "Starting autonomous self-healing loop across all pending bricks of `{}`",
            rec.name
        ),
    );
    let cancel_tok = jobs.cancel_token(&job_id);
    let jid = job_id.clone();
    let capabilities = CapabilitySelection {
        explicit_skills: parsed.skills,
        explicit_connectors: parsed.connectors,
        disabled_ids: parsed.disabled_capabilities,
    };
    tokio::spawn(async move {
        let cfg = TaktConfig::load_or_default(&proj_dir).unwrap_or_default();
        let opts = MilestoneBuildOptions {
            max_attempts: parsed.max_attempts.unwrap_or(10).clamp(1, 25),
            run_probe: true,
            user_hint: parsed.hint,
            gear_override: parsed.gear,
            auto_escalate: true,
            allow_contract_heal: false,
            cancel: cancel_tok,
            capabilities,
        };
        let jobs_cb = Arc::clone(&jobs);
        let jid_cb = jid.clone();
        let res = build_project_all_with_llm(&proj_dir, &cfg, opts, &move |ev| {
            jobs_cb.push(&jid_cb, ev);
        })
        .await;
        match res {
            Ok(rep) => {
                let msg = if rep.all_accepted {
                    format!(
                        "All {} completed milestone(s) ACCEPTED & GUARD LOCKED",
                        rep.completed.len()
                    )
                } else if rep.cancelled {
                    format!("Stopped by user ({} milestone(s) run)", rep.completed.len())
                } else {
                    format!(
                        "Paused at {} — use Steer/Hint, Escalate Model, or Edit Code to unblock",
                        rep.stopped_at.as_deref().unwrap_or("milestone")
                    )
                };
                jobs.finish(&jid, rep.all_accepted, msg);
            }
            Err(e) => {
                jobs.push(&jid, LiveLogEvent::new("error", e.to_string(), None));
                jobs.finish(&jid, false, e.to_string());
            }
        }
    });
    write_json(stream, 202, "Accepted", &json!({"job_id": job_id})).await
}

#[derive(Deserialize, Default)]
struct RegenUatBody {
    #[serde(default)]
    hint: Option<String>,
}

async fn handle_post_project_milestone_regen_uat(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
    mid: &str,
    body: &str,
) -> Result<()> {
    let Some((proj_dir, rec)) = find_project_record(state, id) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "project not found"}),
        )
        .await;
    };
    let parsed: RegenUatBody = serde_json::from_str(body).unwrap_or_default();
    let jobs = Arc::clone(&state.jobs);
    let job_id = jobs.start(
        "regen_uat",
        format!("{} / {}", rec.name, mid),
        format!("Regenerating acceptance contract for unlocked milestone {mid}"),
    );
    let jid = job_id.clone();
    let mid_owned = mid.to_string();
    tokio::spawn(async move {
        let cfg = TaktConfig::load_or_default(&proj_dir).unwrap_or_default();
        let jobs_cb = Arc::clone(&jobs);
        let jid_cb = jid.clone();
        let res = regenerate_milestone_uat_with_llm(
            &proj_dir,
            &mid_owned,
            &cfg,
            parsed.hint.as_deref(),
            &move |ev| {
                jobs_cb.push(&jid_cb, ev);
            },
        )
        .await;
        match res {
            Ok(()) => {
                jobs.push(
                    &jid,
                    LiveLogEvent::new(
                        "done",
                        format!("Contract for {mid_owned} regenerated. Click Verify Only or Retry Self-Heal Loop."),
                        None,
                    ),
                );
                jobs.finish(&jid, true, format!("Contract regenerated for {mid_owned}"));
            }
            Err(e) => {
                jobs.push(&jid, LiveLogEvent::new("error", e.to_string(), None));
                jobs.finish(&jid, false, e.to_string());
            }
        }
    });
    write_json(stream, 202, "Accepted", &json!({"job_id": job_id})).await
}

#[derive(Deserialize)]
struct RunTestBody {
    #[serde(default)]
    dir: Option<String>,
    cmd: String,
}

async fn handle_post_workspace_test(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: RunTestBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let dir = resolve_target_dir(state, parsed.dir);
    let cmd_str = parsed.cmd;
    let jobs = Arc::clone(&state.jobs);
    let job_id = jobs.start(
        "repo_test",
        strip_unc_prefix(&dir),
        format!("Running `{cmd_str}` in {}", dir.display()),
    );
    let jid = job_id.clone();
    tokio::spawn(async move {
        let res = tokio::task::spawn_blocking(move || run_workspace_test_cmd(&dir, &cmd_str)).await;
        match res {
            Ok(Ok((code, output))) => {
                let tail: String = output
                    .chars()
                    .rev()
                    .take(6000)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect();
                jobs.push(
                    &jid,
                    LiveLogEvent::new(
                        if code == 0 { "done" } else { "verify" },
                        format!("Command exited with code {code}"),
                        Some(tail),
                    ),
                );
                jobs.finish(&jid, code == 0, format!("exit code {code}"));
            }
            Ok(Err(e)) => {
                jobs.push(&jid, LiveLogEvent::new("error", e.to_string(), None));
                jobs.finish(&jid, false, e.to_string());
            }
            Err(e) => {
                jobs.finish(&jid, false, e.to_string());
            }
        }
    });
    write_json(stream, 202, "Accepted", &json!({"job_id": job_id})).await
}

#[derive(Deserialize)]
struct RunLoopBody {
    #[serde(default)]
    dir: Option<String>,
    file: String,
    goal: String,
    oracle: String,
    #[serde(default = "default_true")]
    apply: bool,
    #[serde(default)]
    skills: Vec<String>,
    #[serde(default)]
    connectors: Vec<String>,
    #[serde(default)]
    disabled_capabilities: Vec<String>,
}

fn default_true() -> bool {
    true
}

async fn handle_post_workspace_loop(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: RunLoopBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    if parsed.file.trim().is_empty()
        || parsed.goal.trim().is_empty()
        || parsed.oracle.trim().is_empty()
    {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "file, goal, and test command (oracle) are all required"}),
        )
        .await;
    }
    let dir = resolve_target_dir(state, parsed.dir);
    let jobs = Arc::clone(&state.jobs);
    let job_id = jobs.start(
        "repo_loop",
        format!("{} ({})", parsed.file, strip_unc_prefix(&dir)),
        format!(
            "Starting TAKT verification loop on `{}` with oracle `{}`",
            parsed.file, parsed.oracle
        ),
    );
    let jid = job_id.clone();
    tokio::spawn(async move {
        let cfg = TaktConfig::load_or_default(&dir).unwrap_or_default();
        let policy = PolicyConfig::load_or_default(&dir).unwrap_or_default();
        let (tx, mut rx) = tokio::sync::broadcast::channel::<LoopEvent>(128);
        let jobs_ev = Arc::clone(&jobs);
        let jid_ev = jid.clone();
        let fwd = tokio::spawn(async move {
            while let Ok(ev) = rx.recv().await {
                jobs_ev.push(
                    &jid_ev,
                    LiveLogEvent::new(
                        "loop",
                        format!(
                            "Tick {}/{} [{:?}]: {} ({} ms)",
                            ev.tick, ev.max_ticks, ev.phase, ev.message, ev.oracle_ms
                        ),
                        ev.diff_preview,
                    ),
                );
            }
        });
        let ctx = takt_engine::EngineContext {
            repo_root: dir.clone(),
            cfg,
            policy,
            owner: "takt-admin".into(),
            events: Some(tx),
        };
        let cap_sel = CapabilitySelection {
            explicit_skills: parsed.skills,
            explicit_connectors: parsed.connectors,
            disabled_ids: parsed.disabled_capabilities,
        };
        let resolved_caps =
            resolve_capabilities(Some(&dir), &parsed.goal, Some(&parsed.file), &cap_sel);
        let mut enriched_goal = parsed.goal.trim().to_string();
        if !resolved_caps.is_empty() {
            jobs.push(
                &jid,
                LiveLogEvent::new(
                    "skills",
                    format!("Inline loop context: {}", resolved_caps.summary_line()),
                    None,
                ),
            );
            enriched_goal.push_str(&format_skills_prompt_section(&resolved_caps));
            for active in &resolved_caps.connectors {
                if active.reason == "@mention"
                    || active.reason == "pinned"
                    || active.reason == "always"
                {
                    let (tool_name, tool_args) =
                        if active.connector.kind == ConnectorKind::BuiltinWeb {
                            let maybe_url = parsed
                                .goal
                                .split_whitespace()
                                .find(|w| w.starts_with("http://") || w.starts_with("https://"))
                                .map(|w| w.trim_end_matches(&[',', '.', ')', ']'][..]).to_string());
                            if let Some(u) = maybe_url {
                                ("fetch_url", json!({"url": u}))
                            } else {
                                ("web_search", json!({"query": parsed.goal.trim()}))
                            }
                        } else {
                            let tn = active
                                .connector
                                .tools
                                .first()
                                .map(|t| t.name.as_str())
                                .unwrap_or("fetch");
                            (tn, json!({}))
                        };
                    let sov = connector_sovereign_locked(&ctx.cfg.general, active.connector.kind);
                    let res = execute_connector_call(
                        &active.connector,
                        tool_name,
                        &tool_args,
                        Some(&dir),
                        sov,
                    )
                    .await;
                    jobs.push(
                        &jid,
                        LiveLogEvent::new(
                            "connector",
                            format!(
                                "Pre-fetched @{}.{} -> {} ({} ms)",
                                res.connector,
                                res.tool,
                                if res.ok { "OK" } else { "ERROR" },
                                res.latency_ms
                            ),
                            Some(res.output.chars().take(360).collect()),
                        ),
                    );
                    if res.ok {
                        enriched_goal.push_str(&format!(
                            "\n## Live Connector Data (@{}.{})\n{}\n",
                            res.connector, res.tool, res.output
                        ));
                    }
                }
            }
        }
        let mut contract = LoopContract::new(
            format!("admin-{}", jid),
            parsed.file.trim().to_string(),
            enriched_goal,
            parsed.oracle.trim().to_string(),
        );
        contract.ratchet = RatchetMode::Strict;
        contract.max_ticks = 8;
        let target_file_name = contract.target_file.clone();
        let res = takt_engine::run_loop(&ctx, contract).await;
        drop(ctx);
        let _ = fwd.await;
        match res {
            Ok(lr) => {
                let mut msg = format!(
                    "Outcome: {:?} ({} tick(s), {} ms)",
                    lr.outcome, lr.ticks, lr.receipt.elapsed_ms
                );
                if lr.outcome == LoopOutcome::Green && parsed.apply && !lr.winning_files.is_empty()
                {
                    match takt_engine::apply_winning_files_checked(
                        &dir,
                        &target_file_name,
                        &lr.winning_files,
                        &lr.expected_repo_hashes,
                    )
                    .await
                    {
                        Ok(()) => {
                            let names: Vec<String> = lr
                                .winning_files
                                .iter()
                                .map(|f| f.rel_path.clone())
                                .collect();
                            msg.push_str(&format!(" - applied {} file(s)", names.len()));
                            jobs.push(
                                &jid,
                                LiveLogEvent::new(
                                    "done",
                                    format!(
                                        "Applied verified changes to disk: {}",
                                        names.join(", ")
                                    ),
                                    if lr.unified_diff.is_empty() {
                                        None
                                    } else {
                                        Some(lr.unified_diff)
                                    },
                                ),
                            );
                        }
                        Err(e) => {
                            jobs.push(
                                &jid,
                                LiveLogEvent::new("error", format!("Apply failed: {e}"), None),
                            );
                        }
                    }
                } else {
                    let detail = lr.stuck_reason.clone().or_else(|| {
                        if lr.last_oracle_output.is_empty() {
                            None
                        } else {
                            Some(lr.last_oracle_output.chars().take(4000).collect())
                        }
                    });
                    jobs.push(&jid, LiveLogEvent::new("done", msg.clone(), detail));
                }
                jobs.finish(&jid, lr.outcome == LoopOutcome::Green, msg);
            }
            Err(e) => {
                jobs.push(&jid, LiveLogEvent::new("error", e.to_string(), None));
                jobs.finish(&jid, false, e.to_string());
            }
        }
    });
    write_json(stream, 202, "Accepted", &json!({"job_id": job_id})).await
}

async fn handle_post_models_discover(stream: &mut TcpStream) -> Result<()> {
    let found = discover_providers().await;
    let first = found.local_runtimes.first();
    write_json(
        stream,
        200,
        "OK",
        &json!({
            "local_runtimes": found.local_runtimes,
            "local_endpoint": first.map(|r| r.endpoint.clone()),
            "local_model": first.map(|r| r.recommended_model.clone()),
            "cloud_keys": found.detected_cloud_keys.iter().map(|(k, _, _, _)| k).collect::<Vec<_>>(),
        }),
    )
    .await
}

#[derive(Deserialize)]
struct ProbeEndpointBody {
    endpoint: String,
}

async fn handle_post_models_probe_endpoint(stream: &mut TcpStream, body: &str) -> Result<()> {
    let parsed: ProbeEndpointBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let ep = parsed.endpoint;
    let res = tokio::task::spawn_blocking(move || probe_openai_endpoint_models(&ep)).await?;
    match res {
        Ok(val) => write_json(stream, 200, "OK", &val).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

async fn handle_post_project_preview_start(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
) -> Result<()> {
    let Some((proj_dir, rec)) = find_project_record(state, id) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "project not found"}),
        )
        .await;
    };
    let uat_files: Vec<String> = rec
        .milestones
        .iter()
        .filter_map(|m| m.uat_file.clone())
        .collect();
    let preview = Arc::clone(&state.preview);
    let pid = rec.id.clone();
    let pname = rec.name.clone();
    let res = tokio::task::spawn_blocking(move || {
        preview.start_project(&proj_dir, &pid, &pname, &uat_files)
    })
    .await?;
    match res {
        Ok(mut val) => {
            let app_port = val.get("port").and_then(|v| v.as_u64()).map(|p| p as u16);
            state.preview_proxy.set_target_port(app_port);
            if let Some(obj) = val.as_object_mut() {
                obj.insert("proxy_url".into(), json!(state.preview_proxy.preview_url()));
                obj.insert(
                    "proxy_origin".into(),
                    json!(state.preview_proxy.proxy_origin()),
                );
                obj.insert("inspector_nonce".into(), json!(state.preview_proxy.nonce()));
            }
            state.events.publish("preview_ready", val.clone());
            write_json(stream, 200, "OK", &val).await
        }
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

async fn handle_get_events_sse(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    req: &HttpRequest,
) -> Result<()> {
    let last_id: u64 = req
        .headers
        .get("last-event-id")
        .and_then(|s| s.trim().parse().ok())
        .or_else(|| parse_query_param(&req.query, "last_event_id").and_then(|s| s.parse().ok()))
        .unwrap_or(0);

    let head = "HTTP/1.1 200 OK\r\n\
                Content-Type: text/event-stream; charset=utf-8\r\n\
                Cache-Control: no-cache, no-store\r\n\
                X-Accel-Buffering: no\r\n\
                Connection: keep-alive\r\n\r\n";
    stream.write_all(head.as_bytes()).await?;
    let hello = format!(
        "event: ready\ndata: {}\n\n",
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "proxy_origin": state.preview_proxy.proxy_origin(),
        })
    );
    stream.write_all(hello.as_bytes()).await?;
    if last_id > 0 {
        for ev in state.events.replay_since(last_id) {
            stream.write_all(ev.to_sse_frame().as_bytes()).await?;
        }
    }
    stream.flush().await?;

    let mut rx = state.events.subscribe();
    let mut keepalive = tokio::time::interval(std::time::Duration::from_secs(15));
    keepalive.tick().await;
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
                if stream.write_all(b": keepalive\n\n").await.is_err() {
                    break;
                }
                let _ = stream.flush().await;
            }
            msg = rx.recv() => {
                match msg {
                    Ok(ev) => {
                        if stream.write_all(ev.to_sse_frame().as_bytes()).await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        if stream.write_all(b"event: resync\ndata: {}\n\n").await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
    Ok(())
}

async fn handle_get_doctor(stream: &mut TcpStream, state: &Arc<AdminState>) -> Result<()> {
    let ws = state.current_workspace();
    let rep = tokio::task::spawn_blocking(move || doctor_hardware_report(&ws)).await?;
    write_json(stream, 200, "OK", &rep).await
}

#[derive(Deserialize)]
struct QuickShipBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    stack: Option<String>,
    goal: String,
    #[serde(default)]
    auto_build: Option<bool>,
    #[serde(default)]
    skills: Vec<String>,
    #[serde(default)]
    connectors: Vec<String>,
    #[serde(default)]
    disabled_capabilities: Vec<String>,
}

async fn handle_post_project_quick_ship(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: QuickShipBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let goal = parsed.goal.trim().to_string();
    if goal.is_empty() {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "describe what you want to build first"}),
        )
        .await;
    }
    let stack = match parsed.stack.as_deref() {
        Some(s) if !s.trim().is_empty() => {
            StackProfile::parse(s).unwrap_or(StackProfile::PythonFastapi)
        }
        _ => StackProfile::PythonFastapi,
    };

    let base_name = parsed
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && is_valid_program_name(s))
        .map(String::from)
        .unwrap_or_else(|| slugify_project_prompt(&goal));

    // Find a unique folder name inside current workspace so Quick Ship never hits 409 friction!
    let ws = state.current_workspace();
    let mut final_name = base_name.clone();
    let mut suffix = 2usize;
    while ws
        .join(&final_name)
        .join(".takt")
        .join("project")
        .join("project.json")
        .exists()
    {
        let prefix: String = base_name.chars().take(27).collect();
        final_name = format!("{prefix}-{suffix}");
        suffix += 1;
    }
    let proj_dir = ws.join(&final_name);
    if let Err(e) = std::fs::create_dir_all(&proj_dir) {
        return write_json(
            stream,
            500,
            "Internal Server Error",
            &json!({"error": format!("cannot create project folder: {e}")}),
        )
        .await;
    }
    let rec = match init_project(&proj_dir, &final_name, stack, &goal) {
        Ok(r) => r,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };

    let auto_build = parsed.auto_build.unwrap_or(true);
    let jobs = Arc::clone(&state.jobs);
    let preview_bg = Arc::clone(&state.preview);
    let proxy_bg = Arc::clone(&state.preview_proxy);
    let events_bg = Arc::clone(&state.events);
    let job_id = jobs.start(
        "quick_ship",
        rec.name.clone(),
        format!(
            "One-Shot Quick Ship started for `{}` ({}) — planning architecture & vertical bricks...",
            rec.name,
            rec.stack.as_str()
        ),
    );
    let cancel_tok = jobs.cancel_token(&job_id);
    let jid = job_id.clone();
    let pid = rec.id.clone();
    let pname = rec.name.clone();

    let cap_sel = CapabilitySelection {
        explicit_skills: parsed.skills,
        explicit_connectors: parsed.connectors,
        disabled_ids: parsed.disabled_capabilities,
    };

    tokio::spawn(async move {
        let cfg = TaktConfig::load_or_default(&proj_dir).unwrap_or_default();
        let jobs_plan = Arc::clone(&jobs);
        let jid_plan = jid.clone();
        match plan_project_with_llm_and_capabilities(&proj_dir, &cfg, &cap_sel, &move |ev| {
            jobs_plan.push(&jid_plan, ev);
        })
        .await
        {
            Ok(planned) => {
                let list: Vec<String> = planned
                    .milestones
                    .iter()
                    .map(|m| format!("{}: {}", m.id, m.title))
                    .collect();
                jobs.push(
                    &jid,
                    LiveLogEvent::new(
                        "plan",
                        format!(
                            "Planned {} vertical brick(s) + ARCHITECTURE.md",
                            planned.milestones.len()
                        ),
                        Some(list.join("\n")),
                    ),
                );
                if !auto_build {
                    jobs.finish(
                        &jid,
                        true,
                        format!("Planned {} bricks for `{pname}`", planned.milestones.len()),
                    );
                    return;
                }
                let opts = MilestoneBuildOptions {
                    max_attempts: 10,
                    run_probe: true,
                    user_hint: None,
                    gear_override: None,
                    auto_escalate: true,
                    allow_contract_heal: false,
                    cancel: cancel_tok,
                    capabilities: cap_sel,
                };
                let jobs_cb = Arc::clone(&jobs);
                let jid_cb = jid.clone();
                match build_project_all_with_llm(&proj_dir, &cfg, opts, &move |ev| {
                    jobs_cb.push(&jid_cb, ev);
                })
                .await
                {
                    Ok(rep) => {
                        if rep.all_accepted {
                            // Auto-launch Live App Preview when every brick locks!
                            let uat_files: Vec<String> = takt_build::load_project(&proj_dir)
                                .map(|p| {
                                    p.milestones
                                        .into_iter()
                                        .filter_map(|m| m.uat_file)
                                        .collect()
                                })
                                .unwrap_or_default();
                            let pdir2 = proj_dir.clone();
                            let pid2 = pid.clone();
                            let pname2 = pname.clone();
                            if let Ok(Ok(mut pv)) = tokio::task::spawn_blocking(move || {
                                preview_bg.start_project(&pdir2, &pid2, &pname2, &uat_files)
                            })
                            .await
                            {
                                let app_port =
                                    pv.get("port").and_then(|v| v.as_u64()).map(|p| p as u16);
                                proxy_bg.set_target_port(app_port);
                                if let Some(obj) = pv.as_object_mut() {
                                    obj.insert("proxy_url".into(), json!(proxy_bg.preview_url()));
                                    obj.insert(
                                        "proxy_origin".into(),
                                        json!(proxy_bg.proxy_origin()),
                                    );
                                    obj.insert("inspector_nonce".into(), json!(proxy_bg.nonce()));
                                }
                                events_bg.publish("preview_ready", pv.clone());
                                jobs.push(
                                    &jid,
                                    LiveLogEvent::new(
                                        "done",
                                        format!(
                                            "Built app `{pname}` auto-launched in Live App preview on port {}",
                                            pv["port"]
                                        ),
                                        pv["url"].as_str().map(String::from),
                                    ),
                                );
                            }
                            jobs.finish(
                                &jid,
                                true,
                                format!(
                                    "SHIPPED `{pname}`: all {} brick(s) GUARD LOCKED!",
                                    rep.completed.len()
                                ),
                            );
                        } else if rep.cancelled {
                            jobs.finish(&jid, false, "Stopped by user");
                        } else {
                            jobs.finish(
                                &jid,
                                false,
                                format!(
                                    "Paused at {} — use Steer/Hint or Edit Code to unblock",
                                    rep.stopped_at.as_deref().unwrap_or("milestone")
                                ),
                            );
                        }
                    }
                    Err(e) => {
                        jobs.push(&jid, LiveLogEvent::new("error", e.to_string(), None));
                        jobs.finish(&jid, false, e.to_string());
                    }
                }
            }
            Err(e) => {
                jobs.push(&jid, LiveLogEvent::new("error", e.to_string(), None));
                jobs.finish(&jid, false, e.to_string());
            }
        }
    });

    write_json(
        stream,
        202,
        "Accepted",
        &json!({
            "project_id": rec.id,
            "project_name": rec.name,
            "job_id": job_id,
        }),
    )
    .await
}

#[derive(Deserialize)]
struct AddFeatureBody {
    #[serde(default)]
    title: String,
    goal: String,
    #[serde(default = "default_true")]
    auto_build: bool,
    #[serde(default)]
    skills: Vec<String>,
    #[serde(default)]
    connectors: Vec<String>,
    #[serde(default)]
    disabled_capabilities: Vec<String>,
}

async fn handle_post_project_add_feature(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
    body: &str,
) -> Result<()> {
    let Some((proj_dir, rec)) = find_project_record(state, id) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "project not found"}),
        )
        .await;
    };
    let parsed: AddFeatureBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let (_, added) = match append_feature_milestone(&proj_dir, &parsed.title, &parsed.goal) {
        Ok(pair) => pair,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let mut job_id_opt = None;
    if parsed.auto_build {
        let jobs = Arc::clone(&state.jobs);
        let mid = added.id.clone();
        let jid = jobs.start(
            "feature_extend",
            format!("{} / {}", rec.name, mid),
            format!(
                "Compounding feature {mid} ({}) on `{}` — all prior BLAKE3 guards stay locked!",
                added.title, rec.name
            ),
        );
        let cancel_tok = jobs.cancel_token(&jid);
        let jid_bg = jid.clone();
        let mid_bg = mid.clone();
        let cap_sel = CapabilitySelection {
            explicit_skills: parsed.skills,
            explicit_connectors: parsed.connectors,
            disabled_ids: parsed.disabled_capabilities,
        };
        tokio::spawn(async move {
            let cfg = TaktConfig::load_or_default(&proj_dir).unwrap_or_default();
            let opts = MilestoneBuildOptions {
                max_attempts: 10,
                run_probe: true,
                user_hint: None,
                gear_override: None,
                auto_escalate: true,
                allow_contract_heal: false,
                cancel: cancel_tok,
                capabilities: cap_sel,
            };
            let jobs_cb = Arc::clone(&jobs);
            let jid_cb = jid_bg.clone();
            match build_milestone_self_healing(&proj_dir, &mid_bg, &cfg, opts, &move |ev| {
                jobs_cb.push(&jid_cb, ev);
            })
            .await
            {
                Ok(rep) => {
                    let msg = if rep.accepted {
                        format!(
                            "Feature {mid_bg} ACCEPTED & GUARD LOCKED ({} attempt(s))",
                            rep.attempts
                        )
                    } else if rep.cancelled {
                        "Stopped by user".to_string()
                    } else {
                        rep.verification
                            .as_ref()
                            .and_then(|v| v.refusal_reason.clone())
                            .unwrap_or_else(|| format!("Feature {mid_bg} was not accepted"))
                    };
                    jobs.finish(&jid_bg, rep.accepted, msg);
                }
                Err(e) => {
                    jobs.push(&jid_bg, LiveLogEvent::new("error", e.to_string(), None));
                    jobs.finish(&jid_bg, false, e.to_string());
                }
            }
        });
        job_id_opt = Some(jid);
    }

    write_json(
        stream,
        201,
        "Created",
        &json!({
            "milestone": added,
            "job_id": job_id_opt,
        }),
    )
    .await
}

async fn handle_get_project_milestone_visible(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
    mid: &str,
) -> Result<()> {
    let Some((proj_dir, rec)) = find_project_record(state, id) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "project not found"}),
        )
        .await;
    };
    let Some(m) = rec.milestones.iter().find(|m| m.id == mid) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "milestone not found"}),
        )
        .await;
    };
    let Some(ref uat_rel) = m.uat_file else {
        return write_json(
            stream,
            200,
            "OK",
            &json!({
                "milestone_id": m.id,
                "has_contract": false,
                "visible_text": "No contract generated yet. Click Build & Verify with AI to generate visible + hidden checks.",
                "criteria": [],
            }),
        )
        .await;
    };
    let full_path = proj_dir.join(uat_rel);
    match takt_uat::load_and_validate_v2(&full_path, true) {
        Ok(doc) => {
            let vis = strip_sealed_v2(&doc);
            let plain = takt_uat::format_show_v2(&vis, takt_uat::SetFilter::Visible);
            let vis_count = doc.cases.iter().filter(|c| !c.sealed).count();
            let sea_count = doc.cases.iter().filter(|c| c.sealed).count();
            write_json(
                stream,
                200,
                "OK",
                &json!({
                    "milestone_id": m.id,
                    "has_contract": true,
                    "visible_count": vis_count,
                    "sealed_count": sea_count,
                    "guard_hash": m.guard_hash,
                    "criteria": vis.criteria,
                    "visible_text": plain,
                }),
            )
            .await
        }
        Err(probs) => {
            write_json(
                stream,
                400,
                "Bad Request",
                &json!({"error": probs.join("; ")}),
            )
            .await
        }
    }
}

// ---------------------------------------------------------------------------
// Inline Skills & Connectors API Handlers
// ---------------------------------------------------------------------------

fn parse_csv_param(query: &str, key: &str) -> Vec<String> {
    parse_query_param(query, key)
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn resolve_cap_project_dir(state: &Arc<AdminState>, project_id: Option<&str>) -> Option<PathBuf> {
    if let Some(pid) = project_id.map(str::trim).filter(|s| !s.is_empty())
        && let Some((pdir, _)) = find_project_record(state, pid)
    {
        return Some(pdir);
    }
    Some(state.current_workspace())
}

async fn handle_get_capabilities(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    query: &str,
) -> Result<()> {
    let project_param = parse_query_param(query, "project");
    let pdir = resolve_cap_project_dir(state, project_param.as_deref());
    let skills = load_all_skills(pdir.as_deref());
    let connectors = load_all_connectors(pdir.as_deref());
    let q = parse_query_param(query, "q").unwrap_or_default();
    let stack = parse_query_param(query, "stack");
    let selection = CapabilitySelection {
        explicit_skills: parse_csv_param(query, "skills"),
        explicit_connectors: parse_csv_param(query, "connectors"),
        disabled_ids: parse_csv_param(query, "disabled"),
    };
    let resolved = resolve_capabilities(pdir.as_deref(), &q, stack.as_deref(), &selection);
    write_json(
        stream,
        200,
        "OK",
        &json!({
            "skills": skills,
            "connectors": connectors,
            "templates": connector_templates(),
            "resolved": resolved,
        }),
    )
    .await
}

#[derive(Deserialize)]
struct SaveSkillBody {
    #[serde(default)]
    id: String,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    triggers: Vec<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
    instructions: String,
}

async fn handle_post_skill(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: SaveSkillBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let scope = match parsed.scope.as_deref().unwrap_or("global") {
        "project" => SkillScope::Project,
        _ => SkillScope::Global,
    };
    let pdir = resolve_cap_project_dir(state, parsed.project_id.as_deref());
    let sk = SkillDef {
        id: parsed.id,
        name: parsed.name,
        description: parsed.description,
        triggers: parsed
            .triggers
            .into_iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect(),
        mode: parsed
            .mode
            .as_deref()
            .map(CapabilityMode::parse)
            .unwrap_or(CapabilityMode::Auto),
        scope,
        instructions: parsed.instructions,
        source_path: None,
    };
    match save_skill(sk, pdir.as_deref()) {
        Ok(saved) => write_json(stream, 200, "OK", &json!({"skill": saved})).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

#[derive(Deserialize)]
struct ModeBody {
    mode: String,
    #[serde(default)]
    project_id: Option<String>,
}

async fn handle_post_skill_mode(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
    body: &str,
) -> Result<()> {
    let parsed: ModeBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let pdir = resolve_cap_project_dir(state, parsed.project_id.as_deref());
    match set_skill_mode(id, CapabilityMode::parse(&parsed.mode), pdir.as_deref()) {
        Ok(saved) => write_json(stream, 200, "OK", &json!({"skill": saved})).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

async fn handle_delete_skill(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
    query: &str,
) -> Result<()> {
    let pid = parse_query_param(query, "project");
    let pdir = resolve_cap_project_dir(state, pid.as_deref());
    match delete_skill(id, pdir.as_deref()) {
        Ok(()) => write_json(stream, 200, "OK", &json!({"ok": true, "deleted": id})).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

#[derive(Deserialize)]
struct ImportSkillsBody {
    dir: String,
}

async fn handle_post_skills_import(stream: &mut TcpStream, body: &str) -> Result<()> {
    let parsed: ImportSkillsBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let dir = PathBuf::from(parsed.dir.trim());
    let res = tokio::task::spawn_blocking(move || import_skills_from_dir(&dir)).await?;
    match res {
        Ok(list) => {
            write_json(
                stream,
                200,
                "OK",
                &json!({"imported_count": list.len(), "skills": list}),
            )
            .await
        }
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

#[derive(Deserialize)]
struct SaveConnectorBody {
    #[serde(default)]
    id: String,
    name: String,
    kind: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    triggers: Vec<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    env_vars: BTreeMap<String, String>,
    #[serde(default)]
    timeout_s: Option<u64>,
}

async fn handle_post_connector(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: SaveConnectorBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let kind = match ConnectorKind::parse(&parsed.kind) {
        Ok(k) => k,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let scope = match parsed.scope.as_deref().unwrap_or("global") {
        "project" => SkillScope::Project,
        _ => SkillScope::Global,
    };
    let pdir = resolve_cap_project_dir(state, parsed.project_id.as_deref());
    let conn = ConnectorDef {
        id: parsed.id,
        name: parsed.name,
        kind,
        description: parsed.description,
        triggers: parsed
            .triggers
            .into_iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect(),
        mode: parsed
            .mode
            .as_deref()
            .map(CapabilityMode::parse)
            .unwrap_or(CapabilityMode::Auto),
        scope,
        command: parsed.command.filter(|s| !s.trim().is_empty()),
        args: parsed.args,
        url: parsed.url.filter(|s| !s.trim().is_empty()),
        method: parsed.method.filter(|s| !s.trim().is_empty()),
        headers: parsed.headers,
        env_vars: parsed.env_vars,
        timeout_s: parsed.timeout_s.unwrap_or(15),
        tools: Vec::new(),
        last_status: None,
        last_latency_ms: None,
        last_checked: None,
    };
    match save_connector(conn, pdir.as_deref()) {
        Ok(saved) => write_json(stream, 200, "OK", &json!({"connector": saved})).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

async fn handle_post_connector_mode(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
    body: &str,
) -> Result<()> {
    let parsed: ModeBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let pdir = resolve_cap_project_dir(state, parsed.project_id.as_deref());
    match set_connector_mode(id, CapabilityMode::parse(&parsed.mode), pdir.as_deref()) {
        Ok(saved) => write_json(stream, 200, "OK", &json!({"connector": saved})).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

#[derive(Deserialize, Default)]
struct ProjectScopeBody {
    #[serde(default)]
    project_id: Option<String>,
}

async fn handle_post_connector_test(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
    body: &str,
) -> Result<()> {
    let parsed: ProjectScopeBody = serde_json::from_str(body).unwrap_or_default();
    let pdir = resolve_cap_project_dir(state, parsed.project_id.as_deref());
    let all = load_all_connectors(pdir.as_deref());
    let Some(conn) = all.into_iter().find(|c| c.id == id) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "connector not found"}),
        )
        .await;
    };
    let cfg = pdir
        .as_deref()
        .and_then(|d| TaktConfig::load_or_default(d).ok())
        .or_else(|| TaktConfig::load_home_or_default().ok())
        .unwrap_or_default();
    let sov = connector_sovereign_locked(&cfg.general, conn.kind);
    let res = probe_connector(&conn, pdir.as_deref(), sov).await;
    write_json(stream, 200, "OK", &serde_json::to_value(&res)?).await
}

#[derive(Deserialize, Default)]
struct ConnectorCallBody {
    #[serde(default)]
    tool: Option<String>,
    #[serde(default)]
    arguments: Value,
    #[serde(default)]
    project_id: Option<String>,
}

async fn handle_post_connector_call(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
    body: &str,
) -> Result<()> {
    let parsed: ConnectorCallBody = serde_json::from_str(body).unwrap_or_default();
    let pdir = resolve_cap_project_dir(state, parsed.project_id.as_deref());
    let all = load_all_connectors(pdir.as_deref());
    let Some(conn) = all.into_iter().find(|c| c.id == id) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "connector not found"}),
        )
        .await;
    };
    let cfg = pdir
        .as_deref()
        .and_then(|d| TaktConfig::load_or_default(d).ok())
        .or_else(|| TaktConfig::load_home_or_default().ok())
        .unwrap_or_default();
    let tool = parsed
        .tool
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| conn.tools.first().map(|t| t.name.as_str()))
        .unwrap_or("fetch");
    let args = if parsed.arguments.is_null() {
        if conn.kind == ConnectorKind::BuiltinWeb && tool == "web_search" {
            json!({"query": "Rust programming language"})
        } else {
            json!({})
        }
    } else {
        parsed.arguments
    };
    let sov = connector_sovereign_locked(&cfg.general, conn.kind);
    let res = execute_connector_call(&conn, tool, &args, pdir.as_deref(), sov).await;
    write_json(stream, 200, "OK", &serde_json::to_value(&res)?).await
}

async fn handle_delete_connector(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
    query: &str,
) -> Result<()> {
    let pid = parse_query_param(query, "project");
    let pdir = resolve_cap_project_dir(state, pid.as_deref());
    match delete_connector(id, pdir.as_deref()) {
        Ok(()) => write_json(stream, 200, "OK", &json!({"ok": true, "deleted": id})).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

async fn handle_get_project_proof_card(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
    query: &str,
) -> Result<()> {
    let Some((proj_dir, rec)) = find_project_record(state, id) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "project not found"}),
        )
        .await;
    };
    let card = build_proof_card(&proj_dir, &rec);
    match parse_query_param(query, "format").as_deref() {
        Some("svg") => {
            let svg = card["svg"].as_str().unwrap_or("");
            let hdr = format!(
                "Content-Disposition: attachment; filename=\"{}-TAKT-PROOF.svg\"\r\n",
                rec.name
            );
            write_response(
                stream,
                200,
                "OK",
                "image/svg+xml; charset=utf-8",
                &hdr,
                svg.as_bytes(),
            )
            .await
        }
        Some("md") | Some("markdown") => {
            let md = card["markdown"].as_str().unwrap_or("");
            write_response(
                stream,
                200,
                "OK",
                "text/markdown; charset=utf-8",
                "",
                md.as_bytes(),
            )
            .await
        }
        _ => write_json(stream, 200, "OK", &card).await,
    }
}

async fn handle_post_project_export_standalone(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    id: &str,
) -> Result<()> {
    let Some((proj_dir, rec)) = find_project_record(state, id) else {
        return write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "project not found"}),
        )
        .await;
    };
    let res =
        tokio::task::spawn_blocking(move || export_standalone_bundle(&proj_dir, &rec)).await?;
    match res {
        Ok(val) => write_json(stream, 200, "OK", &val).await,
        Err(e) => write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_header_and_token_checks() {
        assert!(is_local_host_header("127.0.0.1:8080", 8080));
        assert!(is_local_host_header("localhost:8080", 8080));
        assert!(is_local_host_header("127.0.0.1", 8080));
        assert!(!is_local_host_header("evil.com", 8080));
        assert!(!is_local_host_header("127.0.0.1.evil.com:8080", 8080));
        assert!(is_local_origin_header("http://127.0.0.1:8080", 8080));
        assert!(is_local_origin_header("http://localhost:8080", 8080));
        assert!(!is_local_origin_header("http://127.0.0.1:9999", 8080));
        assert!(!is_local_origin_header("https://evil.example", 8080));

        let tok = generate_token().unwrap();
        assert_eq!(tok.len(), 32);
        assert!(ct_eq(&tok, &tok));
        assert!(!ct_eq(&tok, "wrong"));
    }

    #[test]
    fn embedded_assets_have_no_external_urls() {
        for (name, asset) in [
            ("page.html", ADMIN_PAGE_HTML),
            ("studio.css", STUDIO_CSS),
            ("studio.js", STUDIO_JS),
        ] {
            assert!(
                asset.len() < 350 * 1024,
                "asset {name} unexpectedly large ({} bytes)",
                asset.len()
            );
            let low = asset.to_ascii_lowercase();
            assert!(!low.contains("http://"), "external http:// in {name}");
            assert!(!low.contains("https://"), "external https:// in {name}");
        }
    }
}
