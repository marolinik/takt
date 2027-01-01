//! Additional WO-004 tests covering `takt admin` Host-403 protection, limits & model API,
//! criteria correction rounds, `takt build` refusal/status/resume, and `takt uat --cargo`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn takt() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_takt"));
    c.env("NO_COLOR", "1")
        .env_remove("TAKT_ENDPOINT")
        .env_remove("TAKT_MODEL")
        .stdin(Stdio::null());
    c
}

fn http_with_host(
    port: u16,
    method: &str,
    path: &str,
    host: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let _ = s.set_read_timeout(Some(Duration::from_secs(60)));
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("X-Takt-Token: {t}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        ));
    }
    req.push_str("\r\n");
    if let Some(b) = body {
        req.push_str(b);
    }
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, String::from_utf8_lossy(&raw[split..]).to_string())
}

struct AdminProc {
    child: std::process::Child,
    _out: BufReader<std::process::ChildStdout>,
    port: u16,
    token: String,
}

impl Drop for AdminProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_admin(workspace: &Path, home: &Path) -> AdminProc {
    let mut child = takt()
        .current_dir(workspace)
        .args(["admin", "--port", "0", "--no-open"])
        .env("TAKT_HOME", home)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    let rest = line
        .trim()
        .strip_prefix("ADMIN http://127.0.0.1:")
        .expect("ADMIN line");
    let (p, t) = rest.split_once("/?token=").unwrap();
    AdminProc {
        child,
        _out: out,
        port: p.parse().unwrap(),
        token: t.to_string(),
    }
}

#[test]
fn admin_rejects_foreign_host_and_persists_limits_and_models() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let adm = spawn_admin(&ws, &home);
    let local_host = format!("127.0.0.1:{}", adm.port);

    // Mutating request with foreign Host -> 403
    let (st, _) = http_with_host(
        adm.port,
        "PUT",
        "/api/limits",
        "evil.example.com",
        Some(&adm.token),
        Some(r#"{"max_ticks":8,"max_minutes":15,"repair_rounds":1}"#),
    );
    assert_eq!(
        st, 403,
        "mutating request with non-local Host must return 403"
    );

    // Mutating request with query token only (not header) -> 401
    let (st, _) = http_with_host(
        adm.port,
        "PUT",
        &format!("/api/limits?token={}", adm.token),
        &local_host,
        None,
        Some(r#"{"max_ticks":8,"max_minutes":15,"repair_rounds":1}"#),
    );
    assert_eq!(
        st, 401,
        "mutating request must require token in X-Takt-Token header"
    );

    // Valid PUT /api/limits -> 200 and persisted in home/takt.toml
    let (st, body) = http_with_host(
        adm.port,
        "PUT",
        "/api/limits",
        &local_host,
        Some(&adm.token),
        Some(r#"{"max_ticks":8,"max_minutes":15,"repair_rounds":1,"repair_minutes":4}"#),
    );
    assert_eq!(st, 200, "{body}");
    let (st, body) = http_with_host(
        adm.port,
        "GET",
        "/api/limits",
        &local_host,
        Some(&adm.token),
        None,
    );
    assert_eq!(st, 200);
    let lim: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(lim["max_ticks"], 8);
    assert_eq!(lim["max_minutes"], 15);
    assert_eq!(lim["repair_rounds"], 1);
    assert_eq!(lim["repair_minutes"], 4);
    assert!(home.join("takt.toml").exists());

    // PUT /api/models/gear2_fast + GET /api/models
    let (st, body) = http_with_host(
        adm.port,
        "PUT",
        "/api/models/gear2_fast",
        &local_host,
        Some(&adm.token),
        Some(
            r#"{"provider":"open_ai_compat","endpoint":"http://127.0.0.1:9999/v1","model":"fast-m"}"#,
        ),
    );
    assert_eq!(st, 200, "{body}");
    let (st, body) = http_with_host(
        adm.port,
        "GET",
        "/api/models",
        &local_host,
        Some(&adm.token),
        None,
    );
    assert_eq!(st, 200);
    let mods: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(mods["gears"]["gear2_fast"]["model"], "fast-m");
}

#[test]
fn build_refuses_non_empty_folder_and_no_terminal_without_auto() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    // Non-empty folder -> exit 3
    let dirty = tmp.path().join("dirty");
    std::fs::create_dir_all(&dirty).unwrap();
    std::fs::write(dirty.join("spec.md"), "# app\nPrint hi.\n").unwrap();
    std::fs::write(dirty.join("existing.txt"), "already here").unwrap();
    let out = takt()
        .current_dir(&dirty)
        .args(["build", "spec.md", "--auto"])
        .env("TAKT_HOME", &home)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3), "non-empty folder must exit 3");

    // Empty folder, stdin is null (not a tty), no --auto -> exit 3
    let clean = tmp.path().join("clean");
    std::fs::create_dir_all(&clean).unwrap();
    std::fs::write(clean.join("spec.md"), "# app\nPrint hi.\n").unwrap();
    let out2 = takt()
        .current_dir(&clean)
        .args(["build", "spec.md"])
        .env("TAKT_HOME", &home)
        .output()
        .unwrap();
    assert_eq!(
        out2.status.code(),
        Some(3),
        "no terminal without --auto must exit 3"
    );
}

#[test]
fn uat_run_cargo_build_failure_prints_compiler_diagnostics_even_with_quiet() {
    let tmp = tempfile::tempdir().unwrap();
    let pkg = tmp.path().join("brokenpkg");
    std::fs::create_dir_all(pkg.join("src")).unwrap();
    std::fs::write(
        pkg.join("Cargo.toml"),
        "[package]\nname = \"brokenpkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        pkg.join("src/main.rs"),
        "fn main() { let x: i32 = \"nope\"; }\n",
    )
    .unwrap();
    let uat = tmp.path().join("uat.json");
    std::fs::write(
        &uat,
        r#"{"format":"takt-uat/1","program":"brokenpkg","criteria":[{"id":"AC-1","text":"runs"}],"cases":[{"id":"AC-1.v1","criterion":"AC-1","sealed":false,"steps":[{"args":[],"expect":{"exit":0}}]}]}"#,
    )
    .unwrap();

    let out = takt()
        .current_dir(&pkg)
        .args(["uat", "run", "--uat"])
        .arg(&uat)
        .args(["--cargo", "--quiet"])
        .env("CARGO_TARGET_DIR", tmp.path().join("target"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("error[E0308]") || combined.contains("mismatched types"),
        "compiler error must be printed even with --quiet:\n{combined}"
    );
}

#[test]
fn admin_criteria_correction_and_build_status_work() {
    // Mock model whose `criteria` call checks for correction text
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let saw_correction = Arc::new(Mutex::new(false));
    let saw_t = Arc::clone(&saw_correction);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let saw = Arc::clone(&saw_t);
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let (mut bs, mut cl) = (None, 0usize);
                loop {
                    let n = match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    if bs.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        bs = Some(pos + 4);
                        let h = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
                        cl = h
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                    }
                    if let Some(s) = bs
                        && buf.len() >= s + cl
                    {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..bs.unwrap_or(buf.len())]).to_string();
                let line = head.lines().next().unwrap_or("");
                let body = bs
                    .map(|s| String::from_utf8_lossy(&buf[s..]).to_string())
                    .unwrap_or_default();
                let payload = if line.starts_with("POST") {
                    let req: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                    let all: String = req["messages"]
                        .as_array()
                        .map(|m| {
                            m.iter()
                                .filter_map(|x| x["content"].as_str())
                                .collect::<Vec<_>>()
                                .join("\n")
                        })
                        .unwrap_or_default();
                    let first = all.lines().next().unwrap_or("").trim();
                    let reply = if first.starts_with("TAKT-BUILD-ROLE: questions") {
                        r#"{"questions": []}"#.to_string()
                    } else if first.starts_with("TAKT-BUILD-ROLE: criteria") {
                        if all.contains("use exit 0 on empty") {
                            *saw.lock().unwrap() = true;
                            r#"{"program":"echoer","criteria":[{"id":"AC-1","text":"prints ok and exits 0 on empty"}]}"#.to_string()
                        } else {
                            r#"{"program":"echoer","criteria":[{"id":"AC-1","text":"prints ok"}]}"#
                                .to_string()
                        }
                    } else if first.starts_with("TAKT-BUILD-ROLE: uat") {
                        r#"{"cases":[
                            {"id":"AC-1.v1","criterion":"AC-1","sealed":false,"steps":[{"args":[],"expect":{"exit":0,"stdout":{"equals":"ok\n"}}}]},
                            {"id":"AC-1.s1","criterion":"AC-1","sealed":true,"steps":[{"args":[],"expect":{"exit":0,"stdout":{"contains":["ok"]}}}]},
                            {"id":"AC-1.s2","criterion":"AC-1","sealed":true,"steps":[{"args":[],"expect":{"exit":0,"stderr":{"equals":""}}}]}
                        ]}"#.to_string()
                    } else if first.starts_with("TAKT-BUILD-ROLE: check") {
                        "```rust\nfn main() {\n    println!(\"ok\");\n}\n```".to_string()
                    } else if first.starts_with("TAKT-BUILD-ROLE: plan") {
                        r#"{"steps":[{"id":"S1","criteria":["AC-1"],"goal":"Print ok"}]}"#
                            .to_string()
                    } else if req["max_tokens"].as_u64().is_some_and(|n| n <= 16) {
                        "READY".to_string()
                    } else {
                        "<<<<<<< SEARCH\n    todo!()\n=======\n    println!(\"ok\");\n>>>>>>> REPLACE".to_string()
                    };
                    serde_json::json!({
                        "id":"m","object":"chat.completion","model":"mock",
                        "choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":reply}}],
                        "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}
                    }).to_string()
                } else {
                    serde_json::json!({"object":"list","data":[{"id":"mock","context_length":65536}]}).to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        home.join("takt.toml"),
        format!(
            "[general]\nsovereign = true\nmax_parallel_races = 1\n\n\
             [gearbox.gear1_local]\nprovider = \"open_ai_compat\"\nendpoint = \"{endpoint}\"\nmodel = \"mock\"\n\n\
             [web]\nenabled = false\n\n[git]\nshadow_refs = false\nauto_mine_scars = false\n"
        ),
    )
    .unwrap();

    let adm = spawn_admin(&ws, &home);
    let host = format!("127.0.0.1:{}", adm.port);
    let (st, body) = http_with_host(
        adm.port,
        "POST",
        "/api/builds",
        &host,
        Some(&adm.token),
        Some(r#"{"name":"echoer","spec":"Print ok.","auto":false}"#),
    );
    assert_eq!(st, 201, "{body}");
    let id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Since questions returned [], build goes straight to waiting_for = criteria
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let (_, b) = http_with_host(
            adm.port,
            "GET",
            &format!("/api/builds/{id}"),
            &host,
            Some(&adm.token),
            None,
        );
        let r: serde_json::Value = serde_json::from_str(&b).unwrap();
        if r["waiting_for"] == "criteria" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for criteria: {r}"
        );
        std::thread::sleep(Duration::from_millis(150));
    }

    // Request a correction round
    let (st, _) = http_with_host(
        adm.port,
        "POST",
        &format!("/api/builds/{id}/criteria"),
        &host,
        Some(&adm.token),
        Some(r#"{"accept":false,"correction":"use exit 0 on empty"}"#),
    );
    assert_eq!(st, 200);

    // Wait for revised criteria
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let (_, b) = http_with_host(
            adm.port,
            "GET",
            &format!("/api/builds/{id}"),
            &host,
            Some(&adm.token),
            None,
        );
        let r: serde_json::Value = serde_json::from_str(&b).unwrap();
        if r["waiting_for"] == "criteria" && r["correction_rounds"] == 1 {
            assert!(
                r["criteria"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("exits 0 on empty")
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for revised criteria: {r}"
        );
        std::thread::sleep(Duration::from_millis(150));
    }
    assert!(*saw_correction.lock().unwrap());

    // Accept revised criteria and wait for accepted
    let (st, _) = http_with_host(
        adm.port,
        "POST",
        &format!("/api/builds/{id}/criteria"),
        &host,
        Some(&adm.token),
        Some(r#"{"accept":true}"#),
    );
    assert_eq!(st, 200);

    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let (_, b) = http_with_host(
            adm.port,
            "GET",
            &format!("/api/builds/{id}"),
            &host,
            Some(&adm.token),
            None,
        );
        let r: serde_json::Value = serde_json::from_str(&b).unwrap();
        if r["phase"] == "accepted" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for accepted: {r}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }

    // Check `takt build --status` on the resulting project directory
    let status_out = takt()
        .current_dir(ws.join("echoer"))
        .args(["build", "--status"])
        .env("TAKT_HOME", &home)
        .output()
        .unwrap();
    assert_eq!(status_out.status.code(), Some(0));
    let stxt = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        stxt.contains("echoer") && stxt.contains("accepted"),
        "status:\n{stxt}"
    );
}

#[test]
fn build_succeeds_when_nested_inside_parent_cargo_workspace() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let (mut bs, mut cl) = (None, 0usize);
                loop {
                    let n = match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    if bs.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        bs = Some(pos + 4);
                        let h = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
                        cl = h
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                    }
                    if let Some(s) = bs
                        && buf.len() >= s + cl
                    {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..bs.unwrap_or(buf.len())]).to_string();
                let line = head.lines().next().unwrap_or("");
                let body = bs
                    .map(|s| String::from_utf8_lossy(&buf[s..]).to_string())
                    .unwrap_or_default();
                let payload = if line.starts_with("POST") {
                    let req: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                    let all: String = req["messages"]
                        .as_array()
                        .map(|m| {
                            m.iter()
                                .filter_map(|x| x["content"].as_str())
                                .collect::<Vec<_>>()
                                .join("\n")
                        })
                        .unwrap_or_default();
                    let first = all.lines().next().unwrap_or("").trim();
                    let reply = if first.starts_with("TAKT-BUILD-ROLE: questions") {
                        r#"{"questions": []}"#
                    } else if first.starts_with("TAKT-BUILD-ROLE: criteria") {
                        r#"{"program":"nested","criteria":[{"id":"AC-1","text":"prints ok"}]}"#
                    } else if first.starts_with("TAKT-BUILD-ROLE: uat") {
                        r#"{"cases":[
                            {"id":"AC-1.v1","criterion":"AC-1","sealed":false,"steps":[{"args":[],"expect":{"exit":0,"stdout":{"equals":"ok\n"}}}]},
                            {"id":"AC-1.s1","criterion":"AC-1","sealed":true,"steps":[{"args":[],"expect":{"exit":0,"stdout":{"contains":["ok"]}}}]},
                            {"id":"AC-1.s2","criterion":"AC-1","sealed":true,"steps":[{"args":[],"expect":{"exit":0,"stderr":{"equals":""}}}]}
                        ]}"#
                    } else if first.starts_with("TAKT-BUILD-ROLE: check") {
                        "```rust\nfn main() {\n    println!(\"ok\");\n}\n```"
                    } else if first.starts_with("TAKT-BUILD-ROLE: plan") {
                        r#"{"steps":[{"id":"S1","criteria":["AC-1"],"goal":"Print ok"}]}"#
                    } else if req["max_tokens"].as_u64().is_some_and(|n| n <= 16) {
                        "READY"
                    } else {
                        "<<<<<<< SEARCH\n    todo!()\n=======\n    println!(\"ok\");\n>>>>>>> REPLACE"
                    };
                    serde_json::json!({
                        "id":"m","object":"chat.completion","model":"mock",
                        "choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":reply}}],
                        "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}
                    }).to_string()
                } else {
                    serde_json::json!({"object":"list","data":[{"id":"mock","context_length":65536}]}).to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            });
        }
    });

    // Outer directory has a Cargo `[workspace]` manifest (like D:\Projects\TAKT\Cargo.toml)
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("Cargo.toml"), "[workspace]\nmembers = []\n").unwrap();
    let home = tmp.path().join("nested-home");
    let proj = tmp.path().join("nested-proj");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        home.join("takt.toml"),
        format!(
            "[general]\nsovereign = true\nmax_parallel_races = 1\n\n\
             [gearbox.gear1_local]\nprovider = \"open_ai_compat\"\nendpoint = \"{endpoint}\"\nmodel = \"mock\"\n\n\
             [web]\nenabled = false\n\n[git]\nshadow_refs = false\nauto_mine_scars = false\n"
        ),
    )
    .unwrap();

    let out = takt()
        .current_dir(tmp.path())
        .args(["build", "Print ok.", "--dir"])
        .arg(&proj)
        .arg("--auto")
        .env("TAKT_HOME", &home)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "build nested inside parent Cargo workspace must succeed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn admin_set_aside_and_interrupted_resume_and_uat_show_invalid() {
    // 1. `takt uat show` refuses invalid file with exit 2.
    let tmp = tempfile::tempdir().unwrap();
    let bad = tmp.path().join("bad.json");
    std::fs::write(&bad, "{not valid json").unwrap();
    let out = takt().args(["uat", "show"]).arg(&bad).output().unwrap();
    assert_eq!(out.status.code(), Some(2));

    // 2. Mock model with one wrong visible case set aside by three voices (program + check program agree)
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let (mut bs, mut cl) = (None, 0usize);
                loop {
                    let n = match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    if bs.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        bs = Some(pos + 4);
                        let h = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
                        cl = h
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                    }
                    if let Some(s) = bs
                        && buf.len() >= s + cl
                    {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..bs.unwrap_or(buf.len())]).to_string();
                let line = head.lines().next().unwrap_or("");
                let body = bs
                    .map(|s| String::from_utf8_lossy(&buf[s..]).to_string())
                    .unwrap_or_default();
                let payload = if line.starts_with("POST") {
                    let req: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                    let all: String = req["messages"]
                        .as_array()
                        .map(|m| {
                            m.iter()
                                .filter_map(|x| x["content"].as_str())
                                .collect::<Vec<_>>()
                                .join("\n")
                        })
                        .unwrap_or_default();
                    let first = all.lines().next().unwrap_or("").trim();
                    let reply = if first.starts_with("TAKT-BUILD-ROLE: questions") {
                        r#"{"questions": []}"#
                    } else if first.starts_with("TAKT-BUILD-ROLE: criteria") {
                        r#"{"program":"echoer","criteria":[{"id":"AC-1","text":"prints ok"}]}"#
                    } else if first.starts_with("TAKT-BUILD-ROLE: uat") {
                        r#"{"cases":[
                            {"id":"AC-1.v1","criterion":"AC-1","sealed":false,"steps":[{"args":[],"expect":{"exit":0,"stdout":{"equals":"ok\n"}}}]},
                            {"id":"AC-1.v2","criterion":"AC-1","sealed":false,"steps":[{"args":[],"expect":{"exit":0,"stdout":{"equals":"WRONG\n"}}}]},
                            {"id":"AC-1.s1","criterion":"AC-1","sealed":true,"steps":[{"args":[],"expect":{"exit":0,"stdout":{"contains":["ok"]}}}]},
                            {"id":"AC-1.s2","criterion":"AC-1","sealed":true,"steps":[{"args":[],"expect":{"exit":0,"stderr":{"equals":""}}}]}
                        ]}"#
                    } else if first.starts_with("TAKT-BUILD-ROLE: check") {
                        "```rust\nfn main() {\n    println!(\"ok\");\n}\n```"
                    } else if first.starts_with("TAKT-BUILD-ROLE: plan") {
                        r#"{"steps":[{"id":"S1","criteria":["AC-1"],"goal":"Print ok"}]}"#
                    } else if req["max_tokens"].as_u64().is_some_and(|n| n <= 16) {
                        "READY"
                    } else {
                        "<<<<<<< SEARCH\n    todo!()\n=======\n    println!(\"ok\");\n>>>>>>> REPLACE"
                    };
                    serde_json::json!({
                        "id":"m","object":"chat.completion","model":"mock",
                        "choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":reply}}],
                        "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}
                    }).to_string()
                } else {
                    serde_json::json!({"object":"list","data":[{"id":"mock","context_length":65536}]}).to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            });
        }
    });

    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        home.join("takt.toml"),
        format!(
            "[general]\nsovereign = true\nmax_parallel_races = 1\n\n\
             [gearbox.gear1_local]\nprovider = \"open_ai_compat\"\nendpoint = \"{endpoint}\"\nmodel = \"mock\"\n\n\
             [web]\nenabled = false\n\n[git]\nshadow_refs = false\nauto_mine_scars = false\n"
        ),
    )
    .unwrap();

    // Seed an interrupted build record on disk (working in `plan` phase with no active task)
    let proj = ws.join("echoer");
    let bdir = proj.join(".takt/build/20261211-000000-abcdef");
    std::fs::create_dir_all(bdir.join("steps")).unwrap();
    std::fs::write(bdir.join("spec.md"), "Print ok.").unwrap();
    let rec = serde_json::json!({
        "id": "20261211-000000-abcdef",
        "name": "echoer",
        "dir": proj.to_string_lossy(),
        "phase": "tests",
        "waiting_for": null,
        "started_at": "2026-12-11T00:00:00.000Z",
        "spec_hash": "abc",
        "questions": [],
        "answers": [],
        "approved_by": "person",
        "criteria": [{"id": "AC-1", "text": "prints ok", "status": "pending"}],
        "plan": [],
        "steps": [],
        "repairs": [],
        "models": {
            "analyst": {"gear": "gear1_local", "model": "mock", "host": "127.0.0.1"},
            "builder": {"gear": "gear1_local", "model": "mock", "host": "127.0.0.1"}
        },
        "sovereign": true,
        "correction_rounds": 0,
        "model_requests": {"analyst": 0, "builder": 0},
        "questions_done": true,
        "criteria_approved": true
    });
    std::fs::write(bdir.join("build.json"), rec.to_string()).unwrap();

    let adm = spawn_admin(&ws, &home);
    let host = format!("127.0.0.1:{}", adm.port);
    let id = "20261211-000000-abcdef";

    // Build is detected as interrupted, and /set-aside is 409 before verdict.
    let (st, b) = http_with_host(
        adm.port,
        "GET",
        &format!("/api/builds/{id}"),
        &host,
        Some(&adm.token),
        None,
    );
    assert_eq!(st, 200);
    let rv: serde_json::Value = serde_json::from_str(&b).unwrap();
    assert_eq!(rv["interrupted"], true);
    let (st, _) = http_with_host(
        adm.port,
        "GET",
        &format!("/api/builds/{id}/set-aside"),
        &host,
        Some(&adm.token),
        None,
    );
    assert_eq!(st, 409, "set-aside must return 409 before verdict");

    // Resume via POST /api/builds/{id}/resume and wait for accepted.
    let (st, body) = http_with_host(
        adm.port,
        "POST",
        &format!("/api/builds/{id}/resume"),
        &host,
        Some(&adm.token),
        Some("{}"),
    );
    assert_eq!(st, 200, "{body}");

    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let (_, b) = http_with_host(
            adm.port,
            "GET",
            &format!("/api/builds/{id}"),
            &host,
            Some(&adm.token),
            None,
        );
        let r: serde_json::Value = serde_json::from_str(&b).unwrap();
        if r["phase"] == "accepted" {
            assert_eq!(
                r["uat"]["confirmation"]["disputed"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
            assert_eq!(
                r["uat"]["confirmation"]["set_aside"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
            assert_eq!(
                r["uat"]["confirmation"]["upheld"].as_array().unwrap().len(),
                0
            );
            assert_eq!(
                r["uat"]["confirmation"]["undecided"]
                    .as_array()
                    .unwrap()
                    .len(),
                0
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for resumed build: {r}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }

    // After verdict, /set-aside returns 200 with plain sentence + three voices side by side!
    let (st, b) = http_with_host(
        adm.port,
        "GET",
        &format!("/api/builds/{id}/set-aside"),
        &host,
        Some(&adm.token),
        None,
    );
    assert_eq!(st, 200, "{b}");
    let av: serde_json::Value = serde_json::from_str(&b).unwrap();
    let arr = av["cases"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["status"], "set_aside");
    assert!(arr[0]["sentence"].as_str().unwrap().contains("WRONG"));
    assert!(arr[0]["expected_plain"].as_str().unwrap().contains("WRONG"));
    assert!(arr[0]["check_plain"].as_str().unwrap().contains("ok"));
    assert!(arr[0]["program_plain"].as_str().unwrap().contains("ok"));
}
