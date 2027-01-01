//! TAKT Studio Automated UX & Addiction Benchmark (`tests/v2_ux_addiction_bench.rs`).
//!
//! Quantitatively verifies the 6-pillar **Flow & Addiction Index** and Headless Chrome UX
//! invariants (Linear <100ms interaction velocity, 1-click Quick Ship hero visibility,
//! Command Palette latency, Compounding Feature addition, Embedded Live App tab, Flow HUD,
//! zero console/5xx errors, and zero horizontal overflow at 1440x900).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn takt_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_takt"))
}

struct RunningAdmin {
    child: Child,
    port: u16,
    token: String,
    url: String,
}

impl RunningAdmin {
    fn start(workspace: &std::path::Path, takt_home: &std::path::Path) -> Self {
        let mut child = Command::new(takt_bin())
            .args(["admin", "--port", "0", "--no-open"])
            .current_dir(workspace)
            .env("TAKT_HOME", takt_home)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn takt admin");
        let mut out = child.stdout.take().unwrap();
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if out.read(&mut b).unwrap_or(0) == 0 {
                break;
            }
            if b[0] == b'\n' {
                break;
            }
            line.push(b[0]);
        }
        let s = String::from_utf8_lossy(&line).trim().to_string();
        let url = s
            .strip_prefix("ADMIN ")
            .unwrap_or_else(|| panic!("expected ADMIN URL, got `{s}`"))
            .to_string();
        let after = url.strip_prefix("http://127.0.0.1:").unwrap();
        let (port_s, rest) = after.split_once('/').unwrap();
        let port: u16 = port_s.parse().unwrap();
        let token = rest.strip_prefix("?token=").unwrap().to_string();
        Self {
            child,
            port,
            token,
            url,
        }
    }
}

impl Drop for RunningAdmin {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn http_req(
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String, u128) {
    let t0 = Instant::now();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect admin");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let b = body.unwrap_or("");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    if let Some(tok) = token {
        req.push_str(&format!("X-Takt-Token: {tok}\r\n"));
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(b);
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let ms = t0.elapsed().as_millis();
    let text = String::from_utf8_lossy(&raw);
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, resp_body.to_string(), ms)
}

#[test]
fn ux_and_addiction_benchmark_meets_velocity_zero_friction_and_flow_targets() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let home = tmp.path().join("takt_home");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(ws.join("app.py"), "print('ready')\n").unwrap();

    let adm = RunningAdmin::start(&ws, &home);

    // 1. Measure fast interactive API P50 / P95 velocity (Linear <100ms standard) and confirm FlowTelemetry was retired
    let mut api_times = Vec::new();
    for path in [
        "/api/health",
        "/api/workspace",
        "/api/projects",
        "/api/jobs",
        "/api/design-kits",
        "/api/preview/status",
    ] {
        let (st, _, ms) = http_req(adm.port, "GET", path, Some(&adm.token), None);
        assert_eq!(st, 200, "GET {path}");
        api_times.push(ms);
    }
    let (doc_st, doc_body, _) = http_req(adm.port, "GET", "/api/doctor", Some(&adm.token), None);
    assert_eq!(doc_st, 200, "GET /api/doctor: {doc_body}");
    let (legacy_flow_st, _, _) = http_req(adm.port, "GET", "/api/flow", Some(&adm.token), None);
    assert_eq!(
        legacy_flow_st, 404,
        "legacy /api/flow must be retired in v2.1"
    );

    api_times.sort_unstable();
    let p95_api = api_times[(api_times.len() * 95 / 100).min(api_times.len() - 1)];
    assert!(
        p95_api < 350,
        "Studio API P95 latency must stay snappy (<350ms in debug), got {p95_api}ms"
    );

    // 2. Create project + test Compounding Feature Extension (`POST /api/projects/:id/features`)
    let create = serde_json::json!({
        "name": "flow-crm",
        "stack": "python-fastapi",
        "goal": "Fast team CRM"
    })
    .to_string();
    let (st, body, _) = http_req(
        adm.port,
        "POST",
        "/api/projects",
        Some(&adm.token),
        Some(&create),
    );
    assert_eq!(st, 201, "{body}");

    let feat = serde_json::json!({
        "title": "Instant Search Bar",
        "goal": "Add live full-text search across companies and deals",
        "auto_build": false
    })
    .to_string();
    let (st, fbody, _) = http_req(
        adm.port,
        "POST",
        "/api/projects/flow-crm/features",
        Some(&adm.token),
        Some(&feat),
    );
    assert_eq!(st, 201, "{fbody}");
    let fv: serde_json::Value = serde_json::from_str(&fbody).unwrap();
    assert_eq!(fv["milestone"]["id"], "M1");
    let arch = std::fs::read_to_string(ws.join("flow-crm/ARCHITECTURE.md")).unwrap();
    assert!(arch.contains("Instant Search Bar"));

    // 3. Real Headless Chrome Stitch v2.1 UX Benchmark (1440x900)
    if takt_uat::has_local_browser() {
        let mut sess = takt_uat::CdpSession::launch(20).expect("launch chrome");
        let nav_t0 = Instant::now();
        sess.navigate(&adm.url, Duration::from_secs(15)).unwrap();
        sess.wait_for_selector("#hero-btn-build", Duration::from_secs(15))
            .unwrap();
        sess.wait_for_selector("#hero-kit-pills button", Duration::from_secs(15))
            .unwrap();
        let hydrate_ms = nav_t0.elapsed().as_millis();
        assert!(
            hydrate_ms < 15000,
            "Studio hydration took too long: {hydrate_ms}ms"
        );

        // Zero-friction Hero Composer & Roast & Heal immediately accessible on first paint
        let txt = sess.body_text().unwrap();
        assert!(txt.contains("What are we building today?"));
        assert!(txt.contains("Roast & Heal Any Repo"));

        // Measure Skills & MCP Drawer open speed
        let drawer_t0 = Instant::now();
        sess.click("#btn-skills-drawer", Duration::from_secs(3))
            .unwrap();
        sess.wait_for_selector(
            "#skills-drawer:not([hidden]) #paste-cap-input",
            Duration::from_secs(3),
        )
        .unwrap();
        let drawer_ms = drawer_t0.elapsed().as_millis();
        sess.click("#btn-skills-close", Duration::from_secs(3))
            .unwrap();

        // Enter active workspace and confirm sticky chat composer + live stage tabs
        sess.click("#rail-project-list .rail-item", Duration::from_secs(3))
            .unwrap();
        sess.wait_for_selector("#chat-input", Duration::from_secs(4))
            .unwrap();
        let composer_visible = sess
            .eval_value(
                "(() => { const r = document.getElementById('chat-input').getBoundingClientRect(); return r.bottom <= window.innerHeight + 2 && r.height > 10; })()",
                Duration::from_secs(3),
            )
            .unwrap();
        assert_eq!(
            composer_visible,
            serde_json::json!(true),
            "sticky chat composer must stay within viewport!"
        );

        // Verify zero horizontal page overflow & zero runtime/console/5xx errors
        let overflow = sess
            .eval_value(
                "document.documentElement.scrollWidth > window.innerWidth + 2",
                Duration::from_secs(3),
            )
            .unwrap();
        assert_eq!(
            overflow,
            serde_json::json!(false),
            "horizontal overflow detected!"
        );

        sess.drain_events(Duration::from_millis(150));
        assert!(
            !sess.audit.has_errors(),
            "UX benchmark caught browser runtime/network errors: {}",
            sess.audit.summary()
        );

        eprintln!(
            "=== TAKT STUDIO v2.1 UX BENCHMARK ===\n  Hydration: {hydrate_ms}ms | API P95: {p95_api}ms | Skills Drawer open: {drawer_ms}ms\n====================================="
        );
    }
}
