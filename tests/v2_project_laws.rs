//! TAKT v2 Phase 2 laws — `takt project` Milestone Orchestrator & Cumulative Locked Guards (L8-Multi):
//! - P1: Initializing a project, adding M1 & M2, blocking M2 before M1 is accepted, accepting &
//!   sealing M1 into `.takt/project/guards/M1.uat.json` (BLAKE3), REFUSING M2 when it breaks
//!   M1's locked guard even though M2's own tests pass, ACCEPTING M2 once fixed, and catching
//!   cryptographic tampering of a locked guard file.
//! - P2: LLM milestone planner (`takt project plan`) decomposes a complex spec into `ARCHITECTURE.md`
//!   and ordered milestones via the configured analyst model.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;

fn takt_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_takt"))
}

fn python_cmd() -> &'static str {
    for cand in ["python3", "python"] {
        if let Ok(o) = Command::new(cand).arg("--version").output()
            && o.status.success()
            && String::from_utf8_lossy(&o.stdout).starts_with("Python 3")
        {
            return cand;
        }
    }
    "python3"
}

/// M1 server: issue CRUD with persistence across restarts (hardened against hostile inputs).
const SERVER_M1_PY: &str = r#"
import http.server, json, os, sys
PORT = int(sys.argv[1])
DB = os.environ["DB_PATH"]

def load():
    if os.path.exists(DB):
        with open(DB, "r", encoding="utf-8") as f:
            return json.load(f)
    return {"next": 1, "issues": []}

def save(d):
    with open(DB, "w", encoding="utf-8") as f:
        json.dump(d, f)

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, code, obj):
        b = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if p == "/health":
            return self.reply(200, {"ok": True})
        if p == "/api/issues":
            return self.reply(200, {"items": load()["issues"]})
        self.reply(404, {"error": "not found"})
    def do_POST(self):
        p = self.path.split("?", 1)[0]
        if p != "/api/issues":
            return self.reply(404, {"error": "not found"})
        n = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(n)
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            return self.reply(400, {"error": "bad json"})
        if not isinstance(body, dict) or not isinstance(body.get("title"), str) or not body["title"].strip():
            return self.reply(400, {"error": "bad title"})
        d = load()
        item = {"id": f"LIN-{d['next']}", "title": body["title"].strip(), "status": "todo"}
        d["next"] += 1
        d["issues"].append(item)
        save(d)
        self.reply(201, item)

import socketserver as _ss
_ss.ThreadingTCPServer.allow_reuse_address = True
_ss.ThreadingTCPServer(("127.0.0.1", PORT), H).serve_forever()
"#;

/// M2 server WITH REGRESSION: adds `/api/search` (passing M2 tests!), but forgets to save DB
/// to disk on POST /api/issues (breaking M1's locked persistence guard!).
const SERVER_M2_REGRESSED_PY: &str = r#"
import http.server, json, os, sys, urllib.parse
PORT = int(sys.argv[1])
MEM = {"next": 1, "issues": []}

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, code, obj):
        b = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        if u.path == "/health":
            return self.reply(200, {"ok": True})
        if u.path == "/api/issues":
            return self.reply(200, {"items": MEM["issues"]})
        if u.path == "/api/search":
            q = urllib.parse.parse_qs(u.query).get("q", [""])[0].lower()
            hits = [it for it in MEM["issues"] if q in it["title"].lower()]
            return self.reply(200, {"items": hits})
        self.reply(404, {"error": "not found"})
    def do_POST(self):
        p = self.path.split("?", 1)[0]
        if p != "/api/issues":
            return self.reply(404, {"error": "not found"})
        n = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(n)
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            return self.reply(400, {"error": "bad json"})
        if not isinstance(body, dict) or not isinstance(body.get("title"), str) or not body["title"].strip():
            return self.reply(400, {"error": "bad title"})
        item = {"id": f"LIN-{MEM['next']}", "title": body["title"].strip(), "status": "todo"}
        MEM["next"] += 1
        MEM["issues"].append(item)
        # BUG: forgot to persist to DB_PATH!
        self.reply(201, item)

import socketserver as _ss
_ss.ThreadingTCPServer.allow_reuse_address = True
_ss.ThreadingTCPServer(("127.0.0.1", PORT), H).serve_forever()
"#;

/// M2 server FIXED: persists to DB_PATH AND supports `/api/search`.
const SERVER_M2_FIXED_PY: &str = r#"
import http.server, json, os, sys, urllib.parse
PORT = int(sys.argv[1])
DB = os.environ["DB_PATH"]

def load():
    if os.path.exists(DB):
        with open(DB, "r", encoding="utf-8") as f:
            return json.load(f)
    return {"next": 1, "issues": []}

def save(d):
    with open(DB, "w", encoding="utf-8") as f:
        json.dump(d, f)

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, code, obj):
        b = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        if u.path == "/health":
            return self.reply(200, {"ok": True})
        if u.path == "/api/issues":
            return self.reply(200, {"items": load()["issues"]})
        if u.path == "/api/search":
            q = urllib.parse.parse_qs(u.query).get("q", [""])[0].lower()
            hits = [it for it in load()["issues"] if q in it["title"].lower()]
            return self.reply(200, {"items": hits})
        self.reply(404, {"error": "not found"})
    def do_POST(self):
        p = self.path.split("?", 1)[0]
        if p != "/api/issues":
            return self.reply(404, {"error": "not found"})
        n = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(n)
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            return self.reply(400, {"error": "bad json"})
        if not isinstance(body, dict) or not isinstance(body.get("title"), str) or not body["title"].strip():
            return self.reply(400, {"error": "bad title"})
        d = load()
        item = {"id": f"LIN-{d['next']}", "title": body["title"].strip(), "status": "todo"}
        d["next"] += 1
        d["issues"].append(item)
        save(d)
        self.reply(201, item)

import socketserver as _ss
_ss.ThreadingTCPServer.allow_reuse_address = True
_ss.ThreadingTCPServer(("127.0.0.1", PORT), H).serve_forever()
"#;

#[test]
fn p1_milestone_acceptance_locks_guard_and_blocks_cross_milestone_regression() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let py = python_cmd();

    // 1. Initialize project
    let init = Command::new(takt_bin())
        .args([
            "project",
            "init",
            "mini-linear",
            "--stack",
            "python-fastapi",
            "--goal",
            "Multi-milestone Mini-Linear issue tracker",
            "--dir",
        ])
        .arg(dir)
        .output()
        .unwrap();
    assert_eq!(
        init.status.code(),
        Some(0),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(dir.join("ARCHITECTURE.md").exists());

    // 2. Write M1 and M2 takt-uat/2 contracts
    let m1_uat = serde_json::json!({
        "format": "takt-uat/2",
        "project": "mini-linear",
        "target": {
            "kind": "http",
            "start_cmd": [py, "server.py", "${PORT}"],
            "health_path": "/health",
            "env": { "DB_PATH": "${WORKDIR}/db.json" }
        },
        "criteria": [
            { "id": "AC-1", "text": "Created issues persist across server restart." }
        ],
        "cases": [
            {
                "id": "AC-1.v1",
                "criterion": "AC-1",
                "sealed": false,
                "steps": [
                    {
                        "http": { "method": "POST", "path": "/api/issues", "json": { "title": "Initial task" } },
                        "expect": { "status": 201, "json_contains": { "title": "Initial task" } }
                    }
                ]
            },
            {
                "id": "AC-1.s1",
                "criterion": "AC-1",
                "sealed": true,
                "steps": [
                    {
                        "http": { "method": "POST", "path": "/api/issues", "json": { "title": "Survives restart" } },
                        "expect": { "status": 201 }
                    },
                    { "restart": true },
                    {
                        "http": { "method": "GET", "path": "/api/issues" },
                        "expect": {
                            "status": 200,
                            "json_paths": {
                                "$.items.length": { "equals": 1 },
                                "$.items[0].title": { "equals": "Survives restart" }
                            }
                        }
                    }
                ]
            }
        ]
    });

    let m2_uat = serde_json::json!({
        "format": "takt-uat/2",
        "project": "mini-linear",
        "target": {
            "kind": "http",
            "start_cmd": [py, "server.py", "${PORT}"],
            "health_path": "/health",
            "env": { "DB_PATH": "${WORKDIR}/db.json" }
        },
        "criteria": [
            { "id": "AC-2", "text": "Issues can be searched case-insensitively." }
        ],
        "cases": [
            {
                "id": "AC-2.v1",
                "criterion": "AC-2",
                "sealed": false,
                "steps": [
                    {
                        "http": { "method": "POST", "path": "/api/issues", "json": { "title": "Fix Kanban drag" } },
                        "expect": { "status": 201 }
                    },
                    {
                        "http": { "method": "GET", "path": "/api/search?q=kanban" },
                        "expect": {
                            "status": 200,
                            "json_paths": { "$.items.length": { "equals": 1 } }
                        }
                    }
                ]
            },
            {
                "id": "AC-2.s1",
                "criterion": "AC-2",
                "sealed": true,
                "steps": [
                    {
                        "http": { "method": "GET", "path": "/api/search?q=nonexistent" },
                        "expect": {
                            "status": 200,
                            "json_paths": { "$.items.length": { "equals": 0 } }
                        }
                    }
                ]
            }
        ]
    });

    let m1_src = dir.join("m1.uat.json");
    let m2_src = dir.join("m2.uat.json");
    std::fs::write(&m1_src, serde_json::to_string_pretty(&m1_uat).unwrap()).unwrap();
    std::fs::write(&m2_src, serde_json::to_string_pretty(&m2_uat).unwrap()).unwrap();

    for (id, title, goal, deps, uat_p) in [
        (
            "M1",
            "Core Issue API",
            "Create and persist issues",
            None,
            &m1_src,
        ),
        (
            "M2",
            "Search API",
            "Search issues by title",
            Some("M1"),
            &m2_src,
        ),
    ] {
        let mut cmd = Command::new(takt_bin());
        cmd.args([
            "project",
            "add-milestone",
            id,
            "--title",
            title,
            "--goal",
            goal,
            "--uat",
        ])
        .arg(uat_p)
        .arg("--dir")
        .arg(dir);
        if let Some(d) = deps {
            cmd.args(["--depends-on", d]);
        }
        let out = cmd.output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "add {id} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 3. Cannot verify M2 before dependency M1 is accepted
    let early_m2 = Command::new(takt_bin())
        .args(["project", "verify", "M2", "--dir"])
        .arg(dir)
        .output()
        .unwrap();
    assert_eq!(early_m2.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&early_m2.stderr).contains("dependency `M1` is not accepted yet"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&early_m2.stderr)
    );

    // 4. Implement M1 and verify -> ACCEPTED & GUARD LOCKED
    std::fs::write(dir.join("server.py"), SERVER_M1_PY).unwrap();
    let v1 = Command::new(takt_bin())
        .args(["project", "verify", "M1", "--dir"])
        .arg(dir)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(
        v1.status.code(),
        Some(0),
        "M1 verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&v1.stdout),
        String::from_utf8_lossy(&v1.stderr)
    );
    let v1_json: serde_json::Value = serde_json::from_slice(&v1.stdout).unwrap();
    assert_eq!(v1_json["accepted"], true);
    assert_eq!(v1_json["probe_died"], 0);
    let m1_guard = dir.join(".takt/project/guards/M1.uat.json");
    assert!(m1_guard.exists(), "M1 guard must be locked on disk");

    // 5. Implement M2 WITH A REGRESSION (breaks M1's locked persistence guard, even though M2's own tests pass!)
    std::fs::write(dir.join("server.py"), SERVER_M2_REGRESSED_PY).unwrap();
    let v2_bad = Command::new(takt_bin())
        .args(["project", "verify", "M2", "--dir"])
        .arg(dir)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(
        v2_bad.status.code(),
        Some(1),
        "M2 with M1 regression MUST be refused! stdout={}",
        String::from_utf8_lossy(&v2_bad.stdout)
    );
    let v2_bad_json: serde_json::Value = serde_json::from_slice(&v2_bad.stdout).unwrap();
    assert_eq!(v2_bad_json["accepted"], false);
    assert_eq!(v2_bad_json["own_visible_failed"], 0);
    assert_eq!(v2_bad_json["own_sealed_failed"], 0);
    assert_eq!(v2_bad_json["prior_guards"][0]["milestone_id"], "M1");
    assert_eq!(v2_bad_json["prior_guards"][0]["ok"], false);
    assert!(
        v2_bad_json["refusal_reason"]
            .as_str()
            .unwrap()
            .contains("regression in locked prior guard"),
        "expected regression refusal: {v2_bad_json}"
    );

    // 6. Fix M2 so M1 locked guard + M2 contract + HTTP hostile probe ALL pass -> ACCEPTED!
    std::fs::write(dir.join("server.py"), SERVER_M2_FIXED_PY).unwrap();
    let v2_ok = Command::new(takt_bin())
        .args(["project", "verify", "M2", "--dir"])
        .arg(dir)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(
        v2_ok.status.code(),
        Some(0),
        "fixed M2 verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&v2_ok.stdout),
        String::from_utf8_lossy(&v2_ok.stderr)
    );
    let v2_ok_json: serde_json::Value = serde_json::from_slice(&v2_ok.stdout).unwrap();
    assert_eq!(v2_ok_json["accepted"], true);
    assert_eq!(v2_ok_json["prior_guards"][0]["ok"], true);
    assert_eq!(v2_ok_json["probe_died"], 0);
    assert!(dir.join(".takt/project/guards/M2.uat.json").exists());

    // 7. Tampering with a locked guard file is caught immediately by BLAKE3 audit!
    std::fs::write(&m1_guard, b"{\"tampered\": true}").unwrap();
    let m3_add = Command::new(takt_bin())
        .args([
            "project",
            "add-milestone",
            "M3",
            "--title",
            "Extra",
            "--goal",
            "Extra",
            "--depends-on",
            "M2",
            "--uat",
        ])
        .arg(&m2_src)
        .arg("--dir")
        .arg(dir)
        .output()
        .unwrap();
    assert_eq!(m3_add.status.code(), Some(0));
    let v3_tamper = Command::new(takt_bin())
        .args(["project", "verify", "M3", "--dir"])
        .arg(dir)
        .output()
        .unwrap();
    assert_eq!(v3_tamper.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&v3_tamper.stderr).contains("locked guard tampered"),
        "expected tamper error: {}",
        String::from_utf8_lossy(&v3_tamper.stderr)
    );
}

#[test]
fn p2_llm_project_plan_decomposes_spec_into_milestones_and_architecture() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 8192];
            let _ = stream.read(&mut buf);
            let plan_content = serde_json::json!({
                "architecture_md": "# Mini-Linear Architecture\n\n- SQLite storage\n- REST API + Kanban UI\n",
                "milestones": [
                    { "id": "M1", "title": "Issue CRUD & SQLite", "goal": "Create/list/update issues persisted in SQLite", "depends_on": [] },
                    { "id": "M2", "title": "Auth & Teams", "goal": "Login tokens and team isolation", "depends_on": ["M1"] },
                    { "id": "M3", "title": "Kanban Board UI", "goal": "Interactive status board and instant search", "depends_on": ["M2"] }
                ]
            })
            .to_string();
            let resp_body = serde_json::json!({
                "id": "chatcmpl-plan-1",
                "object": "chat.completion",
                "model": "mock-architect",
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": plan_content },
                    "finish_reason": "stop"
                }],
                "usage": { "prompt_tokens": 50, "completion_tokens": 80, "total_tokens": 130 }
            })
            .to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = stream.write_all(http.as_bytes());
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("proj");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        home.join("takt.toml"),
        format!(
            r#"[general]
sovereign = true

[gearbox.gear1_local]
provider = "open_ai_compat"
endpoint = "http://127.0.0.1:{port}/v1"
model = "mock-architect"
"#
        ),
    )
    .unwrap();

    let init = Command::new(takt_bin())
        .env("TAKT_HOME", &home)
        .args([
            "project",
            "init",
            "linear-clone",
            "--goal",
            "Build a Linear-style issue tracker with teams, search, and Kanban board",
            "--dir",
        ])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));

    let plan = Command::new(takt_bin())
        .env("TAKT_HOME", &home)
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .args(["project", "plan", "--dir"])
        .arg(&dir)
        .output()
        .unwrap();
    let _ = handle.join();
    assert_eq!(
        plan.status.code(),
        Some(0),
        "plan failed: stdout={} stderr={}",
        String::from_utf8_lossy(&plan.stdout),
        String::from_utf8_lossy(&plan.stderr)
    );

    let arch = std::fs::read_to_string(dir.join("ARCHITECTURE.md")).unwrap();
    assert!(arch.contains("Mini-Linear Architecture"));

    let st = Command::new(takt_bin())
        .args(["project", "status", "--dir"])
        .arg(&dir)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(val["milestones"].as_array().unwrap().len(), 3);
    assert_eq!(val["milestones"][2]["depends_on"][0], "M2");
}
