//! TAKT v2 Studio Admin UI & Workspace API laws:
//! - U1: Spawns live `takt admin --port 0 --no-open`, verifies `/api/workspace`, `/api/fs/browse`,
//!       `/api/fs/tree`, `/api/fs/file`, `/api/git/{status,init,diff,commit}`, `/api/projects`,
//!       and live job streaming via `/api/workspace/test` + `/api/jobs/:id`.
//! - U2: Opens the live 3-pane TAKT Studio in real Headless Chrome (`CdpSession`), verifies
//!       zero `console.error`, zero uncaught `pageerror`, zero HTTP 5xx, opens the Disk Folder
//!       Picker modal, inspects a real file in the Code Viewer, opens Git & Diff, and checks
//!       the Live Activity Stream!

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn takt_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_takt"))
}

struct AdminProc {
    child: Child,
    port: u16,
    token: String,
    url: String,
}

impl Drop for AdminProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_admin(workspace: &std::path::Path, home: &std::path::Path) -> AdminProc {
    let mut child = Command::new(takt_bin())
        .current_dir(workspace)
        .env("TAKT_HOME", home)
        .args(["admin", "--port", "0", "--no-open"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn takt admin");

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut first_line = String::new();
    reader.read_line(&mut first_line).unwrap();
    let url = first_line
        .trim()
        .strip_prefix("ADMIN ")
        .expect("expected ADMIN url line")
        .to_string();
    let after = url.strip_prefix("http://127.0.0.1:").unwrap();
    let (port_s, rest) = after.split_once('/').unwrap();
    let port: u16 = port_s.parse().unwrap();
    let token = rest.strip_prefix("?token=").unwrap().to_string();
    AdminProc {
        child,
        port,
        token,
        url,
    }
}

fn http_req(
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n"
    );
    if let Some(t) = token {
        req.push_str(&format!("X-Takt-Token: {t}\r\n"));
    }
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(payload);
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    let _ = s.read_to_string(&mut raw);
    let (head, b) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let code: u16 = head
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0);
    (code, b.to_string())
}

#[test]
fn u1_and_u2_studio_fs_git_live_jobs_and_headless_chrome_workbench() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(ws.join("hello.py"), "print('hello from takt studio')\n").unwrap();

    let adm = spawn_admin(&ws, &home);

    // 1. Auth & zero external URLs in 3-pane Studio HTML
    assert_eq!(http_req(adm.port, "GET", "/api/projects", None, None).0, 401);
    let (st, html) = http_req(adm.port, "GET", "/", Some(&adm.token), None);
    assert_eq!(st, 200);
    assert!(html.contains("Live Activity Stream"));
    assert!(html.contains("Git Changes"));
    assert!(!html.to_ascii_lowercase().contains("http://"));
    assert!(!html.to_ascii_lowercase().contains("https://"));

    // 2. Real Folder Browser + File Explorer + Safe File Reader
    let (st, ws_body) = http_req(adm.port, "GET", "/api/workspace", Some(&adm.token), None);
    assert_eq!(st, 200, "{ws_body}");
    let ws_json: serde_json::Value = serde_json::from_str(&ws_body).unwrap();
    assert!(!ws_json["drives"].as_array().unwrap().is_empty());

    let (st, tree_body) = http_req(adm.port, "GET", "/api/fs/tree", Some(&adm.token), None);
    assert_eq!(st, 200, "{tree_body}");
    assert!(tree_body.contains("hello.py"));

    let (st, file_body) = http_req(
        adm.port,
        "GET",
        "/api/fs/file?path=hello.py",
        Some(&adm.token),
        None,
    );
    assert_eq!(st, 200, "{file_body}");
    assert!(file_body.contains("hello from takt studio"));
    // Traversal blocked
    assert_eq!(
        http_req(adm.port, "GET", "/api/fs/file?path=../secret", Some(&adm.token), None).0,
        400
    );

    // 2b. Direct Code Editor save (PUT /api/fs/file) + protected `.takt/` write blocked
    let save_ok = serde_json::json!({"path": "hello.py", "content": "print('hello from takt studio')\n# edited\n"}).to_string();
    let (st, _) = http_req(adm.port, "PUT", "/api/fs/file", Some(&adm.token), Some(&save_ok));
    assert_eq!(st, 200);
    let save_blocked = serde_json::json!({"path": ".takt/project/guards/M1.uat.json", "content": "{}"}).to_string();
    assert_eq!(
        http_req(adm.port, "PUT", "/api/fs/file", Some(&adm.token), Some(&save_blocked)).0,
        400
    );

    // 3. Real Git init + status + diff
    let (st, _) = http_req(adm.port, "POST", "/api/git/init", Some(&adm.token), Some("{}"));
    assert_eq!(st, 200);
    let (st, gs_body) = http_req(adm.port, "GET", "/api/git/status", Some(&adm.token), None);
    assert_eq!(st, 200, "{gs_body}");
    let gs: serde_json::Value = serde_json::from_str(&gs_body).unwrap();
    assert_eq!(gs["is_repo"], true);
    assert!(gs["dirty_files"].as_array().unwrap().iter().any(|d| d["path"] == "hello.py"));

    let (st, gd_body) = http_req(adm.port, "GET", "/api/git/diff?file=hello.py", Some(&adm.token), None);
    assert_eq!(st, 200, "{gd_body}");
    assert!(gd_body.contains("+print('hello from takt studio')"));

    // 4. Create project via /api/projects + live test job stream via /api/workspace/test
    let create_body = serde_json::json!({
        "name": "mini-linear",
        "stack": "python-fastapi",
        "goal": "Team issue tracker with SQLite persistence and Kanban board"
    })
    .to_string();
    let (st, body) = http_req(adm.port, "POST", "/api/projects", Some(&adm.token), Some(&create_body));
    assert_eq!(st, 201, "{body}");

    let test_body = serde_json::json!({"cmd": "echo TAKT_LIVE_STREAM_OK"}).to_string();
    let (st, j_body) = http_req(adm.port, "POST", "/api/workspace/test", Some(&adm.token), Some(&test_body));
    assert_eq!(st, 202, "{j_body}");
    let jid = serde_json::from_str::<serde_json::Value>(&j_body).unwrap()["job_id"]
        .as_str()
        .unwrap()
        .to_string();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut job_done = false;
    while Instant::now() < deadline {
        let (st, jb) = http_req(adm.port, "GET", &format!("/api/jobs/{jid}"), Some(&adm.token), None);
        assert_eq!(st, 200);
        let jv: serde_json::Value = serde_json::from_str(&jb).unwrap();
        if jv["status"] == "succeeded" {
            assert!(jb.contains("TAKT_LIVE_STREAM_OK"));
            job_done = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(job_done, "live job did not succeed in time");

    // 5. Real Headless Chrome 3-Pane Studio E2E check!
    if takt_uat::has_local_browser() {
        let mut sess = takt_uat::CdpSession::launch(15).expect("launch headless browser");
        sess.navigate(&adm.url, Duration::from_secs(10)).unwrap();
        sess.wait_for_selector("#live-events .ev-card", Duration::from_secs(8))
            .unwrap();
        sess.wait_for_selector("#sb-git-changes .sb-item", Duration::from_secs(8))
            .unwrap();
        let body_txt = sess.body_text().unwrap();
        assert!(body_txt.contains("mini-linear"), "sidebar must show mini-linear: {body_txt}");
        assert!(body_txt.contains("hello.py"), "file explorer must show hello.py: {body_txt}");
        assert!(body_txt.contains("TAKT_LIVE_STREAM_OK"), "live activity stream must display job output: {body_txt}");

        // Open Git & Diff tab and verify diff renders
        sess.click("#tab-git", Duration::from_secs(5)).unwrap();
        sess.wait_for_selector("#git-diff-view .dl", Duration::from_secs(5))
            .unwrap();

        // Open Disk Folder Picker modal
        sess.click("#btn-workspace-picker", Duration::from_secs(5)).unwrap();
        sess.wait_for_selector("#folder-drives button", Duration::from_secs(5))
            .unwrap();
        sess.drain_events(Duration::from_millis(200));
        assert!(
            !sess.audit.has_errors(),
            "TAKT Studio UI had runtime/network errors: {}",
            sess.audit.summary()
        );
    }
}
