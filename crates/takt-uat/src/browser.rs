//! Pure-Rust Headless Browser E2E Verifier over Chrome DevTools Protocol (TAKT v2 Phase 4).
//!
//! Zero external npm packages and zero extra Cargo dependencies:
//! - Auto-discovers installed Chrome / Edge / Playwright Chromium (`TAKT_BROWSER_PATH` override).
//! - Drives real headless Chromium over loopback RFC 6455 WebSocket + CDP (`Page`, `Runtime`, `Network`).
//! - Automatically audits every user journey for uncaught JS exceptions (`pageerror`),
//!   `console.error` calls, and HTTP `5xx` network responses.

use crate::v2::{HttpError, http_roundtrip_raw};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserFillV2 {
    pub selector: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserPressV2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    pub key: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BrowserActionV2 {
    /// Navigate to a path (resolved against the managed server) or full URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goto: Option<String>,
    /// Fill an `<input>` or `<textarea>` matching `selector` with `value` (fires `input` & `change`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fill: Option<BrowserFillV2>,
    /// Set a `<select>` element matching `selector` to `value` (fires `change`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub select: Option<BrowserFillV2>,
    /// Click an element matching this CSS selector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub click: Option<String>,
    /// Dispatch a keyboard press (`Enter`, `Escape`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub press: Option<BrowserPressV2>,
    /// Reload the current page and wait for load completion.
    #[serde(default, skip_serializing_if = "is_false")]
    pub reload: bool,
    /// Wait until a CSS selector exists and is visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_for: Option<String>,
    /// Evaluate a JS expression returning a value (stored via `extract` under `"eval"` or JSON path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eval: Option<String>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl BrowserActionV2 {
    pub fn action_count(&self) -> usize {
        usize::from(self.goto.is_some())
            + usize::from(self.fill.is_some())
            + usize::from(self.select.is_some())
            + usize::from(self.click.is_some())
            + usize::from(self.press.is_some())
            + usize::from(self.reload)
            + usize::from(self.wait_for.is_some())
            + usize::from(self.eval.is_some())
    }

    pub fn describe_plain(&self) -> String {
        if let Some(ref u) = self.goto {
            format!("open `{u}` in browser")
        } else if let Some(ref f) = self.fill {
            format!("fill `{}` with `{}`", f.selector, f.value)
        } else if let Some(ref s) = self.select {
            format!("select `{}` in `{}`", s.value, s.selector)
        } else if let Some(ref c) = self.click {
            format!("click `{c}`")
        } else if let Some(ref p) = self.press {
            format!("press `{}`", p.key)
        } else if self.reload {
            "reload the browser page".into()
        } else if let Some(ref w) = self.wait_for {
            format!("wait for `{w}`")
        } else if self.eval.is_some() {
            "evaluate browser script".into()
        } else {
            "browser step".into()
        }
    }
}

/// Discovers an installed Chromium-based browser binary (Chrome, Edge, or Playwright Chromium).
pub fn discover_browser_binary() -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("TAKT_BROWSER_PATH") {
        let p = PathBuf::from(custom.trim());
        if p.is_file() {
            return Some(p);
        }
    }

    #[cfg(windows)]
    {
        let fixed = [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        ];
        for cand in fixed {
            let p = PathBuf::from(cand);
            if p.is_file() {
                return Some(p);
            }
        }
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            let pw_root = PathBuf::from(&local_app).join("ms-playwright");
            if let Ok(rd) = std::fs::read_dir(&pw_root) {
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.starts_with("chromium-") {
                        for sub in ["chrome-win/chrome.exe", "chrome-win64/chrome.exe"] {
                            let cand = entry.path().join(sub);
                            if cand.is_file() {
                                return Some(cand);
                            }
                        }
                    }
                }
            }
            let user_chrome = PathBuf::from(local_app)
                .join("Google")
                .join("Chrome")
                .join("Application")
                .join("chrome.exe");
            if user_chrome.is_file() {
                return Some(user_chrome);
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        for cand in [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ] {
            let p = PathBuf::from(cand);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(path_var) = std::env::var("PATH") {
            for name in [
                "google-chrome",
                "chromium",
                "chromium-browser",
                "microsoft-edge",
            ] {
                for dir in std::env::split_paths(&path_var) {
                    let p = dir.join(name);
                    if p.is_file() {
                        return Some(p);
                    }
                }
            }
        }
    }

    None
}

fn kill_browser_tree(child: &mut Child) {
    #[cfg(windows)]
    {
        let pid = child.id();
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[derive(Debug, Default, Clone)]
pub struct BrowserAudit {
    pub page_errors: Vec<String>,
    pub console_errors: Vec<String>,
    pub http_5xx: Vec<String>,
}

impl BrowserAudit {
    pub fn clear(&mut self) {
        self.page_errors.clear();
        self.console_errors.clear();
        self.http_5xx.clear();
    }

    pub fn has_errors(&self) -> bool {
        !self.page_errors.is_empty()
            || !self.console_errors.is_empty()
            || !self.http_5xx.is_empty()
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        for e in &self.page_errors {
            parts.push(format!("pageerror: {e}"));
        }
        for e in &self.console_errors {
            parts.push(format!("console.error: {e}"));
        }
        for e in &self.http_5xx {
            parts.push(format!("network 5xx: {e}"));
        }
        parts.join(" ; ")
    }
}

/// Minimal pure-std RFC 6455 loopback WebSocket client for Chrome DevTools Protocol.
struct WsClient {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl WsClient {
    fn connect(port: u16, path: &str, timeout: Duration) -> Result<Self, String> {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .map_err(|e| format!("CDP ws connect failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGFrdC1jZHAtMTIzNDU2Nw==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("CDP ws handshake write failed: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("CDP ws handshake flush failed: {e}"))?;

        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 2048];
        let hdr_end = loop {
            let n = stream
                .read(&mut tmp)
                .map_err(|e| format!("CDP ws handshake read failed: {e}"))?;
            if n == 0 {
                return Err("CDP ws closed during handshake".into());
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if buf.len() > 65536 {
                return Err("CDP ws handshake header too large".into());
            }
        };
        let head = String::from_utf8_lossy(&buf[..hdr_end]);
        let status_line = head.lines().next().unwrap_or("");
        if !status_line.contains(" 101 ") {
            return Err(format!("CDP ws upgrade rejected: `{status_line}`"));
        }
        let leftover = buf[hdr_end + 4..].to_vec();
        Ok(Self {
            stream,
            buf: leftover,
        })
    }

    fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | (opcode & 0x0f));
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | (len as u8));
        } else if len <= 65535 {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        let mask: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
        self.stream
            .write_all(&frame)
            .map_err(|e| format!("CDP ws write failed: {e}"))?;
        self.stream
            .flush()
            .map_err(|e| format!("CDP ws flush failed: {e}"))?;
        Ok(())
    }

    fn send_text(&mut self, text: &str) -> Result<(), String> {
        self.send_frame(0x1, text.as_bytes())
    }

    fn ensure_bytes(&mut self, need: usize, deadline: Instant) -> Result<(), String> {
        let mut tmp = [0u8; 8192];
        while self.buf.len() < need {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err("timeout".into());
            }
            let _ = self
                .stream
                .set_read_timeout(Some(rem.min(Duration::from_millis(200))));
            match self.stream.read(&mut tmp) {
                Ok(0) => return Err("CDP ws closed".into()),
                Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    if Instant::now() >= deadline {
                        return Err("timeout".into());
                    }
                }
                Err(e) => return Err(format!("CDP ws read error: {e}")),
            }
        }
        Ok(())
    }

    fn recv_text(&mut self, timeout: Duration) -> Result<String, String> {
        let deadline = Instant::now() + timeout;
        let mut message = Vec::new();
        loop {
            self.ensure_bytes(2, deadline)?;
            let b0 = self.buf[0];
            let b1 = self.buf[1];
            let fin = (b0 & 0x80) != 0;
            let opcode = b0 & 0x0f;
            let masked = (b1 & 0x80) != 0;
            let len7 = (b1 & 0x7f) as usize;

            let mut hdr_len = 2usize;
            let payload_len = if len7 < 126 {
                len7
            } else if len7 == 126 {
                self.ensure_bytes(4, deadline)?;
                hdr_len = 4;
                u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize
            } else {
                self.ensure_bytes(10, deadline)?;
                hdr_len = 10;
                u64::from_be_bytes([
                    self.buf[2],
                    self.buf[3],
                    self.buf[4],
                    self.buf[5],
                    self.buf[6],
                    self.buf[7],
                    self.buf[8],
                    self.buf[9],
                ]) as usize
            };

            let mask_offset = hdr_len;
            if masked {
                hdr_len += 4;
            }
            let total = hdr_len + payload_len;
            self.ensure_bytes(total, deadline)?;

            let mut payload = self.buf[hdr_len..total].to_vec();
            if masked {
                let m = &self.buf[mask_offset..mask_offset + 4];
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i & 3];
                }
            }
            self.buf.drain(..total);

            match opcode {
                0x8 => return Err("CDP ws received close frame".into()),
                0x9 => {
                    let _ = self.send_frame(0xA, &payload);
                    continue;
                }
                0xA => continue,
                0x0..=0x2 => {
                    message.extend_from_slice(&payload);
                    if fin {
                        return String::from_utf8(message)
                            .map_err(|e| format!("CDP ws invalid utf-8: {e}"));
                    }
                }
                _ => continue,
            }
        }
    }
}

pub struct CdpSession {
    child: Child,
    _profile_dir: tempfile::TempDir,
    ws: WsClient,
    next_id: u64,
    pub audit: BrowserAudit,
}

impl CdpSession {
    pub fn launch(ready_timeout_s: u64) -> Result<Self, String> {
        let browser_bin = discover_browser_binary().ok_or_else(|| {
            "no Chromium/Chrome/Edge browser found (install Chrome/Edge or set TAKT_BROWSER_PATH)"
                .to_string()
        })?;
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("failed to pick ephemeral CDP port: {e}"))?;
        let cdp_port = listener
            .local_addr()
            .map_err(|e| format!("failed to get CDP local addr: {e}"))?
            .port();
        drop(listener);

        let profile_dir = tempfile::Builder::new()
            .prefix("takt-cdp-profile-")
            .tempdir()
            .map_err(|e| format!("cannot create browser profile dir: {e}"))?;

        let mut cmd = Command::new(&browser_bin);
        cmd.args([
            "--headless=new",
            &format!("--remote-debugging-port={cdp_port}"),
            &format!("--user-data-dir={}", profile_dir.path().display()),
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-gpu",
            "--disable-extensions",
            "--disable-background-networking",
            "--disable-sync",
            "--metrics-recording-only",
            "--mute-audio",
            "--window-size=1280,800",
            "about:blank",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

        #[cfg(all(unix, not(target_os = "macos")))]
        {
            cmd.arg("--no-sandbox");
        }

        let mut child = cmd.spawn().map_err(|e| {
            format!(
                "failed to launch headless browser `{}`: {e}",
                browser_bin.display()
            )
        })?;

        let deadline = Instant::now() + Duration::from_secs(ready_timeout_s.max(10));
        let ws_path = loop {
            if let Ok(Some(st)) = child.try_wait() {
                return Err(format!(
                    "headless browser exited early with {st} before CDP became ready"
                ));
            }
            if Instant::now() >= deadline {
                kill_browser_tree(&mut child);
                return Err(format!(
                    "headless browser CDP did not become ready on port {cdp_port}"
                ));
            }
            match http_roundtrip_raw(
                cdp_port,
                "GET",
                "/json/list",
                &BTreeMap::new(),
                &[],
                Duration::from_secs(2),
            ) {
                Ok(resp) if resp.status == 200 => {
                    if let Ok(Value::Array(arr)) = serde_json::from_slice::<Value>(&resp.body)
                        && let Some(url) = arr.iter().find_map(|item| {
                            if item.get("type").and_then(Value::as_str) == Some("page") {
                                item.get("webSocketDebuggerUrl")
                                    .and_then(Value::as_str)
                                    .map(String::from)
                            } else {
                                None
                            }
                        })
                        && let Some(idx) = url.find("/devtools/")
                    {
                        break url[idx..].to_string();
                    }
                }
                Ok(_) | Err(HttpError::Connection(_)) | Err(HttpError::Timeout) => {}
                Err(HttpError::Malformed(_)) => {}
            }
            std::thread::sleep(Duration::from_millis(80));
        };

        let ws = match WsClient::connect(cdp_port, &ws_path, Duration::from_secs(10)) {
            Ok(w) => w,
            Err(e) => {
                kill_browser_tree(&mut child);
                return Err(e);
            }
        };

        let mut sess = Self {
            child,
            _profile_dir: profile_dir,
            ws,
            next_id: 1,
            audit: BrowserAudit::default(),
        };
        sess.call("Page.enable", json!({}), Duration::from_secs(5))?;
        sess.call("Runtime.enable", json!({}), Duration::from_secs(5))?;
        sess.call("Network.enable", json!({}), Duration::from_secs(5))?;
        Ok(sess)
    }

    fn record_event(&mut self, msg: &Value) {
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            return;
        };
        let params = msg.get("params").unwrap_or(&Value::Null);
        match method {
            "Runtime.exceptionThrown" => {
                let details = params.get("exceptionDetails").unwrap_or(&Value::Null);
                let text = details
                    .get("exception")
                    .and_then(|e| e.get("description"))
                    .and_then(Value::as_str)
                    .or_else(|| details.get("text").and_then(Value::as_str))
                    .unwrap_or("uncaught exception");
                self.audit.page_errors.push(text.to_string());
            }
            "Runtime.consoleAPICalled" => {
                if params.get("type").and_then(Value::as_str) == Some("error") {
                    let args_txt = params
                        .get("args")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|a| {
                                    a.get("value")
                                        .and_then(Value::as_str)
                                        .map(String::from)
                                        .or_else(|| {
                                            a.get("description")
                                                .and_then(Value::as_str)
                                                .map(String::from)
                                        })
                                        .or_else(|| a.get("value").map(|v| v.to_string()))
                                })
                                .collect::<Vec<_>>()
                                .join(" ")
                        })
                        .unwrap_or_else(|| "console.error".into());
                    self.audit.console_errors.push(args_txt);
                }
            }
            "Network.responseReceived" => {
                let resp = params.get("response").unwrap_or(&Value::Null);
                let status = resp.get("status").and_then(Value::as_u64).unwrap_or(0);
                if status >= 500 {
                    let url = resp.get("url").and_then(Value::as_str).unwrap_or("?");
                    self.audit.http_5xx.push(format!("HTTP {status} {url}"));
                }
            }
            _ => {}
        }
    }

    pub fn call(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = json!({ "id": id, "method": method, "params": params }).to_string();
        self.ws.send_text(&payload)?;
        let deadline = Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!("CDP `{method}` timed out"));
            }
            let raw = self.ws.recv_text(rem)?;
            let Ok(msg) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            if msg.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(err) = msg.get("error") {
                    return Err(format!("CDP `{method}` error: {err}"));
                }
                return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
            }
            self.record_event(&msg);
        }
    }

    pub fn drain_events(&mut self, dur: Duration) {
        let deadline = Instant::now() + dur;
        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            match self.ws.recv_text(rem.min(Duration::from_millis(50))) {
                Ok(raw) => {
                    if let Ok(msg) = serde_json::from_str::<Value>(&raw) {
                        self.record_event(&msg);
                    }
                }
                Err(_) => break,
            }
        }
    }

    pub fn eval_value(&mut self, expr: &str, timeout: Duration) -> Result<Value, String> {
        let res = self.call(
            "Runtime.evaluate",
            json!({
                "expression": expr,
                "returnByValue": true,
                "awaitPromise": true
            }),
            timeout,
        )?;
        if let Some(exc) = res.get("exceptionDetails") {
            let msg = exc
                .get("exception")
                .and_then(|e| e.get("description"))
                .and_then(Value::as_str)
                .or_else(|| exc.get("text").and_then(Value::as_str))
                .unwrap_or("JS evaluation error");
            return Err(msg.to_string());
        }
        Ok(res
            .get("result")
            .and_then(|r| r.get("value"))
            .cloned()
            .unwrap_or(Value::Null))
    }

    pub fn wait_document_ready(&mut self, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let v = self.eval_value("document.readyState", Duration::from_secs(3))?;
            if v.as_str() == Some("complete") {
                self.drain_events(Duration::from_millis(120));
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err("document did not reach readyState=complete in time".into())
    }

    pub fn navigate(&mut self, url: &str, timeout: Duration) -> Result<(), String> {
        self.call("Page.navigate", json!({ "url": url }), timeout)?;
        std::thread::sleep(Duration::from_millis(80));
        self.wait_document_ready(timeout)
    }

    pub fn reload(&mut self, timeout: Duration) -> Result<(), String> {
        self.call("Page.reload", json!({ "ignoreCache": true }), timeout)?;
        std::thread::sleep(Duration::from_millis(80));
        self.wait_document_ready(timeout)
    }

    pub fn wait_for_selector(&mut self, selector: &str, timeout: Duration) -> Result<(), String> {
        let sel_js = serde_json::to_string(selector).unwrap_or_else(|_| "\"\"".into());
        let expr = format!(
            "(() => {{ const el = document.querySelector({sel_js}); \
             if (!el) return false; \
             const st = window.getComputedStyle(el); \
             if (st.display === 'none' || st.visibility === 'hidden') return false; \
             return el.offsetWidth > 0 || el.offsetHeight > 0 || el.getClientRects().length > 0; }})()"
        );
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self
                .eval_value(&expr, Duration::from_secs(3))
                .ok()
                .and_then(|v| v.as_bool())
                == Some(true)
            {
                return Ok(());
            }
            self.drain_events(Duration::from_millis(60));
        }
        Err(format!("selector `{selector}` not visible within timeout"))
    }

    pub fn fill(&mut self, selector: &str, value: &str, timeout: Duration) -> Result<(), String> {
        self.wait_for_selector(selector, timeout)?;
        let sel_js = serde_json::to_string(selector).unwrap();
        let val_js = serde_json::to_string(value).unwrap();
        let expr = format!(
            "(() => {{ \
               const el = document.querySelector({sel_js}); \
               if (!el) throw new Error('missing selector'); \
               el.focus(); \
               const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype; \
               const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set; \
               if (setter) setter.call(el, {val_js}); else el.value = {val_js}; \
               el.dispatchEvent(new Event('input', {{ bubbles: true }})); \
               el.dispatchEvent(new Event('change', {{ bubbles: true }})); \
               return true; \
             }})()"
        );
        self.eval_value(&expr, timeout)?;
        self.drain_events(Duration::from_millis(80));
        Ok(())
    }

    pub fn select(&mut self, selector: &str, value: &str, timeout: Duration) -> Result<(), String> {
        self.wait_for_selector(selector, timeout)?;
        let sel_js = serde_json::to_string(selector).unwrap();
        let val_js = serde_json::to_string(value).unwrap();
        let expr = format!(
            "(() => {{ \
               const el = document.querySelector({sel_js}); \
               if (!el) throw new Error('missing selector'); \
               el.value = {val_js}; \
               el.dispatchEvent(new Event('input', {{ bubbles: true }})); \
               el.dispatchEvent(new Event('change', {{ bubbles: true }})); \
               return el.value; \
             }})()"
        );
        self.eval_value(&expr, timeout)?;
        self.drain_events(Duration::from_millis(80));
        Ok(())
    }

    pub fn click(&mut self, selector: &str, timeout: Duration) -> Result<(), String> {
        self.wait_for_selector(selector, timeout)?;
        let sel_js = serde_json::to_string(selector).unwrap();
        let expr = format!(
            "(() => {{ \
               const el = document.querySelector({sel_js}); \
               if (!el) throw new Error('missing selector'); \
               el.scrollIntoView({{ block: 'center' }}); \
               el.click(); \
               return true; \
             }})()"
        );
        self.eval_value(&expr, timeout)?;
        self.drain_events(Duration::from_millis(150));
        Ok(())
    }

    pub fn press(
        &mut self,
        selector: Option<&str>,
        key: &str,
        timeout: Duration,
    ) -> Result<(), String> {
        if let Some(sel) = selector {
            self.wait_for_selector(sel, timeout)?;
            let sel_js = serde_json::to_string(sel).unwrap();
            let _ = self.eval_value(
                &format!("document.querySelector({sel_js})?.focus()"),
                Duration::from_secs(3),
            );
        }
        let key_js = serde_json::to_string(key).unwrap();
        let expr = format!(
            "(() => {{ \
               const el = document.activeElement || document.body; \
               const opts = {{ key: {key_js}, bubbles: true, cancelable: true }}; \
               el.dispatchEvent(new KeyboardEvent('keydown', opts)); \
               el.dispatchEvent(new KeyboardEvent('keyup', opts)); \
               if ({key_js} === 'Enter' && el.form && el.form.requestSubmit) el.form.requestSubmit(); \
               return true; \
             }})()"
        );
        self.eval_value(&expr, timeout)?;
        self.drain_events(Duration::from_millis(150));
        Ok(())
    }

    pub fn body_text(&mut self) -> Result<String, String> {
        let v = self.eval_value(
            "document.body ? document.body.innerText : ''",
            Duration::from_secs(3),
        )?;
        Ok(v.as_str().unwrap_or("").to_string())
    }

    pub fn current_url(&mut self) -> Result<String, String> {
        let v = self.eval_value("window.location.href", Duration::from_secs(3))?;
        Ok(v.as_str().unwrap_or("").to_string())
    }

    pub fn selector_count(&mut self, selector: &str) -> Result<usize, String> {
        let sel_js = serde_json::to_string(selector).unwrap();
        let v = self.eval_value(
            &format!("document.querySelectorAll({sel_js}).length"),
            Duration::from_secs(3),
        )?;
        Ok(v.as_u64().unwrap_or(0) as usize)
    }
}

impl Drop for CdpSession {
    fn drop(&mut self) {
        kill_browser_tree(&mut self.child);
    }
}

/// Resolves a relative path (like `"/"` or `"/issues"`) against `base_url` or returns full URLs as-is.
pub fn resolve_browser_url(raw: &str, base_url: Option<&str>) -> Result<String, String> {
    if raw.starts_with("http://") || raw.starts_with("https://") {
        return Ok(raw.to_string());
    }
    let Some(base) = base_url else {
        return Err(format!(
            "relative browser URL `{raw}` requires a managed server (`start_cmd`) or `target.base_url`"
        ));
    };
    let clean_base = base.trim_end_matches('/');
    if raw.starts_with('/') {
        Ok(format!("{clean_base}{raw}"))
    } else {
        Ok(format!("{clean_base}/{raw}"))
    }
}

/// Returns true if a supported Chromium/Chrome/Edge browser is available on this machine.
pub fn has_local_browser() -> bool {
    discover_browser_binary().is_some()
}

/// Ensures `path` exists as a safe relative or absolute screenshot output if needed.
pub fn save_failure_screenshot(session: &mut CdpSession, dst: &Path) -> Result<(), String> {
    let res = session.call(
        "Page.captureScreenshot",
        json!({ "format": "png" }),
        Duration::from_secs(5),
    )?;
    let Some(b64) = res.get("data").and_then(Value::as_str) else {
        return Err("no screenshot data returned".into());
    };
    if let Some(parent) = dst.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // Store base64 data URI text if needed or raw b64; pure-std base64 decode for real PNG bytes!
    let bytes = decode_base64(b64)?;
    std::fs::write(dst, bytes).map_err(|e| format!("failed to write screenshot: {e}"))
}

fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut val = 0u32;
    let mut bits = -8i32;
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let d = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => return Err("invalid base64 character".into()),
        };
        val = (val << 6) | d;
        bits += 6;
        if bits >= 0 {
            out.push(((val >> bits) & 0xff) as u8);
            bits -= 8;
        }
    }
    Ok(out)
}
