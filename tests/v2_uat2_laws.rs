//! TAKT v2 Phase 1 integration laws for `takt-uat/2`:
//! - HTTP/service managed lifecycle (ephemeral loopback port, health check, cleanup)
//! - Variable extraction (`$.id`, `header:...`) & `{{var}}` interpolation
//! - Persistence across `restart: true` in the same workdir
//! - HTTP Hostile Probe catching `500 Internal Server Error` vs hardened server passing `0 died`
//! - Arbitrary multi-step `command` target oracles
//! - Full CLI round-trip (`takt uat check`, `show`, `run`, `probe`)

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

/// Minimal Mini-Linear HTTP issue server written in stdlib Python.
/// When `BUGGY=1`, malformed JSON or huge integer fields trigger an unhandled 500.
/// When `BUGGY=0`, all hostile inputs return orderly 400/404/401 responses.
const MINI_LINEAR_SERVER_PY: &str = r#"
import http.server
import json
import os
import sys

PORT = int(sys.argv[1])
DB_PATH = os.environ["DB_PATH"]
BUGGY = os.environ.get("BUGGY", "0") == "1"

def load_db():
    if os.path.exists(DB_PATH):
        with open(DB_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {"next_id": 1, "issues": {}}

def save_db(db):
    with open(DB_PATH, "w", encoding="utf-8") as f:
        json.dump(db, f)

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def send_json(self, code, payload, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self.send_json(200, {"status": "ok"})
            return
        if path == "/api/issues":
            db = load_db()
            self.send_json(200, {"items": list(db["issues"].values())})
            return
        if path.startswith("/api/issues/"):
            iid = path[len("/api/issues/"):]
            if self.headers.get("Authorization") != "Bearer tok-linear-1":
                self.send_json(401, {"error": "unauthorized"})
                return
            db = load_db()
            item = db["issues"].get(iid)
            if not item:
                self.send_json(404, {"error": "not found"})
                return
            self.send_json(200, item)
            return
        self.send_json(404, {"error": "unknown route"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/login":
            self.send_json(200, {"ok": True}, {"X-Auth-Token": "tok-linear-1"})
            return
        if path == "/api/issues":
            if self.headers.get("Authorization") != "Bearer tok-linear-1":
                self.send_json(401, {"error": "unauthorized"})
                return
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length)
            if BUGGY:
                # Deliberate crash / 500 on malformed JSON or non-dict payload
                data = json.loads(raw.decode("utf-8"))
                title = data["title"].strip()
            else:
                try:
                    data = json.loads(raw.decode("utf-8"))
                except Exception:
                    self.send_json(400, {"error": "bad json"})
                    return
                if not isinstance(data, dict) or not isinstance(data.get("title"), str) or not data["title"].strip():
                    self.send_json(400, {"error": "bad title"})
                    return
                title = data["title"].strip()
            db = load_db()
            iid = f"LIN-{db['next_id']}"
            db["next_id"] += 1
            item = {"id": iid, "title": title, "status": "todo"}
            db["issues"][iid] = item
            save_db(db)
            self.send_json(201, item)
            return
        self.send_json(404, {"error": "unknown route"})

import socketserver as _ss
_ss.ThreadingTCPServer.allow_reuse_address = True
_ss.ThreadingTCPServer(("127.0.0.1", PORT), Handler).serve_forever()
"#;

#[test]
fn u2_http_crud_extract_restart_persistence_and_hostile_probe() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::write(dir.join("server.py"), MINI_LINEAR_SERVER_PY).unwrap();

    let py = python_cmd();
    let uat_json = serde_json::json!({
        "format": "takt-uat/2",
        "project": "mini-linear",
        "target": {
            "kind": "http",
            "start_cmd": [py, "server.py", "${PORT}"],
            "health_path": "/health",
            "ready_timeout_s": 15,
            "env": {
                "DB_PATH": "${WORKDIR}/linear.json",
                "BUGGY": "0"
            }
        },
        "criteria": [
            { "id": "AC-1", "text": "Created issues persist across server restarts and require authentication." }
        ],
        "cases": [
            {
                "id": "AC-1.v1",
                "criterion": "AC-1",
                "sealed": false,
                "steps": [
                    {
                        "http": { "method": "POST", "path": "/api/login" },
                        "extract": { "tok": "header:x-auth-token" },
                        "expect": { "status": 200 }
                    },
                    {
                        "http": {
                            "method": "POST",
                            "path": "/api/issues",
                            "headers": { "Authorization": "Bearer {{tok}}" },
                            "json": { "title": "Build Kanban board" }
                        },
                        "extract": { "issue_id": "$.id" },
                        "expect": {
                            "status": 201,
                            "json_contains": { "title": "Build Kanban board", "status": "todo" },
                            "json_paths": { "$.id": { "not_empty": true } }
                        }
                    },
                    { "restart": true },
                    {
                        "http": {
                            "method": "GET",
                            "path": "/api/issues/{{issue_id}}",
                            "headers": { "Authorization": "Bearer {{tok}}" }
                        },
                        "expect": {
                            "status": 200,
                            "json_contains": { "id": "{{issue_id}}", "title": "Build Kanban board", "status": "todo" }
                        }
                    }
                ]
            },
            {
                "id": "AC-1.s1",
                "criterion": "AC-1",
                "sealed": true,
                "steps": [
                    {
                        "http": { "method": "GET", "path": "/api/issues/LIN-1" },
                        "expect": { "status": 401 }
                    }
                ]
            },
            {
                "id": "AC-1.s2",
                "criterion": "AC-1",
                "sealed": true,
                "steps": [
                    {
                        "http": { "method": "GET", "path": "/api/issues" },
                        "expect": {
                            "status": "2xx",
                            "json_paths": { "$.items.length": { "equals": 0 } }
                        }
                    }
                ]
            }
        ]
    });

    let uat_path = dir.join("linear.uat.json");
    std::fs::write(&uat_path, serde_json::to_string_pretty(&uat_json).unwrap()).unwrap();

    // 1. `takt uat check` strict validation passes
    let chk = Command::new(takt_bin())
        .args(["uat", "check"])
        .arg(&uat_path)
        .output()
        .unwrap();
    assert_eq!(
        chk.status.code(),
        Some(0),
        "check failed: {}",
        String::from_utf8_lossy(&chk.stdout)
    );
    assert!(String::from_utf8_lossy(&chk.stdout).contains("valid (http): 1 criteria, 3 cases"));

    // 2. `takt uat show` renders plain English sentences
    let shw = Command::new(takt_bin())
        .args(["uat", "show"])
        .arg(&uat_path)
        .output()
        .unwrap();
    assert_eq!(shw.status.code(), Some(0));
    let show_txt = String::from_utf8_lossy(&shw.stdout);
    assert!(
        show_txt.contains("restart the server"),
        "missing restart text: {show_txt}"
    );
    assert!(
        show_txt.contains("POST /api/issues"),
        "missing route text: {show_txt}"
    );

    // 3. `takt uat run` passes all 3 cases (including restart persistence & sealed auth check!)
    let run = Command::new(takt_bin())
        .args(["uat", "run", "--uat"])
        .arg(&uat_path)
        .arg("--dir")
        .arg(dir)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(
        run.status.code(),
        Some(0),
        "run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let rep: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(rep["summary"]["passed"], 3);
    assert_eq!(rep["summary"]["failed"], 0);

    // 4. `takt uat probe` passes on hardened server (0 deaths / 0 HTTP 5xx)
    let prb_ok = Command::new(takt_bin())
        .args(["uat", "probe", "--uat"])
        .arg(&uat_path)
        .arg("--dir")
        .arg(dir)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(
        prb_ok.status.code(),
        Some(0),
        "hardened probe failed: {}",
        String::from_utf8_lossy(&prb_ok.stdout)
    );
    let prb_ok_val: serde_json::Value = serde_json::from_slice(&prb_ok.stdout).unwrap();
    assert!(prb_ok_val["ran"].as_u64().unwrap() > 10);
    assert_eq!(prb_ok_val["died"], 0);

    // 5. `takt uat probe` CATCHES buggy server returning 500 on hostile JSON!
    let mut buggy_uat = uat_json.clone();
    buggy_uat["target"]["env"]["BUGGY"] = serde_json::json!("1");
    let buggy_path = dir.join("linear-buggy.uat.json");
    std::fs::write(
        &buggy_path,
        serde_json::to_string_pretty(&buggy_uat).unwrap(),
    )
    .unwrap();

    let prb_bad = Command::new(takt_bin())
        .args(["uat", "probe", "--uat"])
        .arg(&buggy_path)
        .arg("--dir")
        .arg(dir)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(
        prb_bad.status.code(),
        Some(1),
        "buggy server should fail probe: {}",
        String::from_utf8_lossy(&prb_bad.stdout)
    );
    let prb_bad_val: serde_json::Value = serde_json::from_slice(&prb_bad.stdout).unwrap();
    assert!(
        prb_bad_val["died"].as_u64().unwrap() >= 1,
        "expected >= 1 HTTP 500 death, got: {prb_bad_val}"
    );
}

#[test]
fn u2_command_target_runs_multi_step_arbitrary_oracle() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let py = python_cmd();

    let uat_json = serde_json::json!({
        "format": "takt-uat/2",
        "project": "polyglot-app",
        "target": { "kind": "command" },
        "criteria": [
            { "id": "AC-1", "text": "Arbitrary command oracle creates state and validates output." }
        ],
        "cases": [
            {
                "id": "AC-1.v1",
                "criterion": "AC-1",
                "sealed": false,
                "files": { "seed.txt": "hello-v2" },
                "steps": [
                    {
                        "cmd": [py, "-c", "import pathlib; s=pathlib.Path('seed.txt').read_text(); pathlib.Path('out.txt').write_text(s.upper()); print('DONE:' + s)"],
                        "expect": {
                            "exit": 0,
                            "stdout": { "contains": ["DONE:hello-v2"] },
                            "files": { "out.txt": { "equals_trimmed": "HELLO-V2" } }
                        }
                    }
                ]
            }
        ]
    });

    let uat_path = dir.join("cmd.uat.json");
    std::fs::write(&uat_path, serde_json::to_string_pretty(&uat_json).unwrap()).unwrap();

    let run = Command::new(takt_bin())
        .args(["uat", "run", "--uat"])
        .arg(&uat_path)
        .arg("--dir")
        .arg(dir)
        .arg("--quiet")
        .output()
        .unwrap();
    assert_eq!(
        run.status.code(),
        Some(0),
        "command uat failed: {} / {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(String::from_utf8_lossy(&run.stdout).contains("AC-1: 1/1"));
    assert!(String::from_utf8_lossy(&run.stderr).contains("TAKT_METRIC failed=0"));
}
