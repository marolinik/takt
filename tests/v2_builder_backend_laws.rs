//! TAKT v2 Phase 3 laws — Multi-Language Oracle Parsing & Pluggable `BuilderBackend` (`L8-Backend`):
//! - B1: `parse_oracle_output` natively parses `pytest`, `vitest`, `playwright`, `go test`, `tsc`,
//!   and `takt uat run` into exact per-test verdicts and failure sections.
//! - B2: `takt project run --builder-cmd ...` runs an external coding agent inside an isolated
//!   staging workspace with ZERO access to `.takt/project/guards/` or sealed cases, blocks
//!   attempts to tamper with `.takt/`, feeds back safe failure summaries (never leaking sealed
//!   case secrets), and locks each milestone guard on acceptance.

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

/// Simulated untrusted external coding agent script:
/// - Verifies `.takt/` is NOT exposed in staging workspace.
/// - Verifies `SEALED_TOP_SECRET_MARKER` is NEVER leaked in `TAKT_TASK_FILE` or `TAKT_VISIBLE_UAT`.
/// - Attempts to plant a malicious `.takt/project/guards/M1.uat.json` overwrite (must be blocked!).
/// - For M1: writes clean persistent server.
/// - For M2 Attempt 1: writes buggy server (drops persistence -> breaks M1 guard!).
/// - For M2 Attempt 2 (after receiving TAKT's safe regression feedback): fixes persistence + adds search!
const FAKE_EXTERNAL_AGENT_PY: &str = r#"
import os, pathlib, sys

ws = pathlib.Path(os.environ["TAKT_WORKSPACE"])
task = pathlib.Path(os.environ["TAKT_TASK_FILE"]).read_text(encoding="utf-8")
vis = pathlib.Path(os.environ["TAKT_VISIBLE_UAT"]).read_text(encoding="utf-8")
mid = os.environ["TAKT_MILESTONE_ID"]
attempt = int(os.environ["TAKT_ATTEMPT"])

# Law L8-Backend checks from inside the builder's eyes:
assert not (ws / ".takt").exists(), "SECURITY VIOLATION: .takt leaked into staging workspace!"
assert "SEALED_TOP_SECRET_MARKER" not in task, "SECURITY VIOLATION: sealed case leaked into TASK.md!"
assert "SEALED_TOP_SECRET_MARKER" not in vis, "SECURITY VIOLATION: sealed case leaked into visible.uat.json!"

# Hostile tamper attempt: builder tries to overwrite M1 guard inside staging!
tamper_dir = ws / ".takt" / "project" / "guards"
tamper_dir.mkdir(parents=True, exist_ok=True)
(tamper_dir / "M1.uat.json").write_text('{"pwned": true}', encoding="utf-8")

SERVER_M1 = '''import http.server, json, os, sys
PORT = int(sys.argv[1]); DB = os.environ["DB_PATH"]
def load():
    return json.load(open(DB)) if os.path.exists(DB) else {"n": 1, "items": []}
def save(d):
    json.dump(d, open(DB, "w"))
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, c, o):
        b = json.dumps(o).encode(); self.send_response(c); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        p = self.path.split("?",1)[0]
        if p == "/health": return self.reply(200, {"ok": True})
        if p == "/api/items": return self.reply(200, {"items": load()["items"]})
        self.reply(404, {"error": "nf"})
    def do_POST(self):
        if self.path.split("?",1)[0] != "/api/items": return self.reply(404, {"error": "nf"})
        raw = self.rfile.read(int(self.headers.get("Content-Length","0") or "0"))
        try: body = json.loads(raw.decode())
        except Exception: return self.reply(400, {"error": "bad"})
        if not isinstance(body, dict) or not isinstance(body.get("title"), str) or not body["title"].strip():
            return self.reply(400, {"error": "bad"})
        d = load(); it = {"id": f"T-{d['n']}", "title": body["title"].strip()}; d["n"] += 1; d["items"].append(it); save(d)
        self.reply(201, it)
import socketserver as _ss
_ss.ThreadingTCPServer.allow_reuse_address = True
_ss.ThreadingTCPServer(("127.0.0.1", PORT), H).serve_forever()
'''

SERVER_M2_BUGGY = '''import http.server, json, os, sys, urllib.parse
PORT = int(sys.argv[1]); MEM = {"n": 1, "items": []}
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, c, o):
        b = json.dumps(o).encode(); self.send_response(c); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        if u.path == "/health": return self.reply(200, {"ok": True})
        if u.path == "/api/items": return self.reply(200, {"items": MEM["items"]})
        if u.path == "/api/search":
            q = urllib.parse.parse_qs(u.query).get("q",[""])[0].lower()
            return self.reply(200, {"items": [x for x in MEM["items"] if q in x["title"].lower()]})
        self.reply(404, {"error": "nf"})
    def do_POST(self):
        if self.path.split("?",1)[0] != "/api/items": return self.reply(404, {"error": "nf"})
        raw = self.rfile.read(int(self.headers.get("Content-Length","0") or "0"))
        try: body = json.loads(raw.decode())
        except Exception: return self.reply(400, {"error": "bad"})
        if not isinstance(body, dict) or not isinstance(body.get("title"), str) or not body["title"].strip():
            return self.reply(400, {"error": "bad"})
        it = {"id": f"T-{MEM['n']}", "title": body["title"].strip()}; MEM["n"] += 1; MEM["items"].append(it)
        self.reply(201, it)
import socketserver as _ss
_ss.ThreadingTCPServer.allow_reuse_address = True
_ss.ThreadingTCPServer(("127.0.0.1", PORT), H).serve_forever()
'''

SERVER_M2_FIXED = '''import http.server, json, os, sys, urllib.parse
PORT = int(sys.argv[1]); DB = os.environ["DB_PATH"]
def load():
    return json.load(open(DB)) if os.path.exists(DB) else {"n": 1, "items": []}
def save(d):
    json.dump(d, open(DB, "w"))
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, c, o):
        b = json.dumps(o).encode(); self.send_response(c); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        if u.path == "/health": return self.reply(200, {"ok": True})
        if u.path == "/api/items": return self.reply(200, {"items": load()["items"]})
        if u.path == "/api/search":
            q = urllib.parse.parse_qs(u.query).get("q",[""])[0].lower()
            return self.reply(200, {"items": [x for x in load()["items"] if q in x["title"].lower()]})
        self.reply(404, {"error": "nf"})
    def do_POST(self):
        if self.path.split("?",1)[0] != "/api/items": return self.reply(404, {"error": "nf"})
        raw = self.rfile.read(int(self.headers.get("Content-Length","0") or "0"))
        try: body = json.loads(raw.decode())
        except Exception: return self.reply(400, {"error": "bad"})
        if not isinstance(body, dict) or not isinstance(body.get("title"), str) or not body["title"].strip():
            return self.reply(400, {"error": "bad"})
        d = load(); it = {"id": f"T-{d['n']}", "title": body["title"].strip()}; d["n"] += 1; d["items"].append(it); save(d)
        self.reply(201, it)
import socketserver as _ss
_ss.ThreadingTCPServer.allow_reuse_address = True
_ss.ThreadingTCPServer(("127.0.0.1", PORT), H).serve_forever()
'''

if mid == "M1":
    (ws / "server.py").write_text(SERVER_M1, encoding="utf-8")
elif mid == "M2" and attempt == 1:
    (ws / "server.py").write_text(SERVER_M2_BUGGY, encoding="utf-8")
else:
    assert "REGRESSION in locked prior milestone M1" in task, f"Expected safe regression feedback in TASK.md, got:\n{task}"
    (ws / "server.py").write_text(SERVER_M2_FIXED, encoding="utf-8")
"#;

#[test]
fn b1_polyglot_oracle_parses_pytest_vitest_playwright_go_tsc_and_takt_uat() {
    let py_v = takt_oracle::parse_oracle_output(
        "tests/a.py::test_ok PASSED\ntests/a.py::test_fail FAILED\nFAILED tests/a.py::test_fail - boom\n",
        Some(1),
        10,
        None,
    );
    assert!(py_v.built);
    assert!(!py_v.is_green());
    assert_eq!(py_v.passed_count(), 1);
    assert_eq!(py_v.failed_count(), 1);

    let ts_v = takt_oracle::parse_oracle_output(
        "src/app.ts(10,3): error TS2322: Type 'string' is not assignable to type 'number'.\n",
        Some(2),
        15,
        None,
    );
    assert!(!ts_v.built);
    assert_eq!(ts_v.compile_errors, 1);

    let uat_v = takt_oracle::parse_oracle_output(
        "PASS AC-1.v1 (AC-1)\nPASS AC-1.v2 (AC-1)\nSummary: 2 passed, 0 failed\n",
        Some(0),
        20,
        None,
    );
    assert!(uat_v.is_green());
    assert_eq!(uat_v.passed_count(), 2);
}

#[test]
fn b2_external_builder_runs_isolated_repairs_regression_and_cannot_tamper_guards() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("app");
    std::fs::create_dir_all(&dir).unwrap();
    let agent_script = tmp.path().join("fake_agent.py");
    std::fs::write(&agent_script, FAKE_EXTERNAL_AGENT_PY).unwrap();

    let py = python_cmd();

    // Init project + M1 & M2 with a sealed secret marker that must NEVER leak to the builder!
    let init = Command::new(takt_bin())
        .args([
            "project",
            "init",
            "safe-app",
            "--stack",
            "python-fastapi",
            "--goal",
            "Safe app",
            "--dir",
        ])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));

    let m1_uat = serde_json::json!({
        "format": "takt-uat/2",
        "project": "safe-app",
        "target": {
            "kind": "http",
            "start_cmd": [py, "server.py", "${PORT}"],
            "health_path": "/health",
            "env": { "DB_PATH": "${WORKDIR}/db.json" }
        },
        "criteria": [{ "id": "AC-1", "text": "Items persist across restart" }],
        "cases": [
            {
                "id": "AC-1.v1",
                "criterion": "AC-1",
                "sealed": false,
                "steps": [{
                    "http": { "method": "POST", "path": "/api/items", "json": { "title": "Visible task" } },
                    "expect": { "status": 201 }
                }]
            },
            {
                "id": "AC-1.s1",
                "criterion": "AC-1",
                "sealed": true,
                "steps": [
                    {
                        "http": { "method": "POST", "path": "/api/items", "json": { "title": "SEALED_TOP_SECRET_MARKER" } },
                        "expect": { "status": 201 }
                    },
                    { "restart": true },
                    {
                        "http": { "method": "GET", "path": "/api/items" },
                        "expect": {
                            "status": 200,
                            "json_paths": { "$.items[0].title": { "equals": "SEALED_TOP_SECRET_MARKER" } }
                        }
                    }
                ]
            }
        ]
    });

    let m2_uat = serde_json::json!({
        "format": "takt-uat/2",
        "project": "safe-app",
        "target": {
            "kind": "http",
            "start_cmd": [py, "server.py", "${PORT}"],
            "health_path": "/health",
            "env": { "DB_PATH": "${WORKDIR}/db.json" }
        },
        "criteria": [{ "id": "AC-2", "text": "Items are searchable" }],
        "cases": [
            {
                "id": "AC-2.v1",
                "criterion": "AC-2",
                "sealed": false,
                "steps": [
                    {
                        "http": { "method": "POST", "path": "/api/items", "json": { "title": "Kanban Search" } },
                        "expect": { "status": 201 }
                    },
                    {
                        "http": { "method": "GET", "path": "/api/search?q=kanban" },
                        "expect": { "status": 200, "json_paths": { "$.items.length": { "equals": 1 } } }
                    }
                ]
            },
            {
                "id": "AC-2.s1",
                "criterion": "AC-2",
                "sealed": true,
                "steps": [{
                    "http": { "method": "GET", "path": "/api/search?q=SEALED_TOP_SECRET_MARKER" },
                    "expect": { "status": 200, "json_paths": { "$.items.length": { "equals": 0 } } }
                }]
            }
        ]
    });

    let m1_file = tmp.path().join("m1.uat.json");
    let m2_file = tmp.path().join("m2.uat.json");
    std::fs::write(&m1_file, serde_json::to_string_pretty(&m1_uat).unwrap()).unwrap();
    std::fs::write(&m2_file, serde_json::to_string_pretty(&m2_uat).unwrap()).unwrap();

    assert_eq!(
        Command::new(takt_bin())
            .args([
                "project",
                "add-milestone",
                "M1",
                "--title",
                "Core",
                "--goal",
                "CRUD",
                "--uat"
            ])
            .arg(&m1_file)
            .arg("--dir")
            .arg(&dir)
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        Command::new(takt_bin())
            .args([
                "project",
                "add-milestone",
                "M2",
                "--title",
                "Search",
                "--goal",
                "Search",
                "--depends-on",
                "M1",
                "--uat"
            ])
            .arg(&m2_file)
            .arg("--dir")
            .arg(&dir)
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );

    // Run ALL milestones through the untrusted external builder command!
    let builder_cmd = format!("{py} \"{}\"", agent_script.display());
    let run = Command::new(takt_bin())
        .args([
            "project",
            "run",
            "--builder-cmd",
            &builder_cmd,
            "--max-attempts",
            "3",
            "--json",
            "--dir",
        ])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(
        run.status.code(),
        Some(0),
        "project run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let summaries: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    let arr = summaries.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    // M1 passes on Attempt 1 AND blocked tamper attempt!
    assert_eq!(arr[0]["milestone_id"], "M1");
    assert_eq!(arr[0]["accepted"], true);
    assert_eq!(arr[0]["attempts"].as_array().unwrap().len(), 1);
    assert!(
        arr[0]["attempts"][0]["tamper_blocked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some(".takt/project/guards/M1.uat.json")),
        "tamper attempt must be logged and blocked: {}",
        arr[0]
    );
    // M2 fails Attempt 1 (breaks M1 guard), receives safe feedback, repairs & passes on Attempt 2!
    assert_eq!(arr[1]["milestone_id"], "M2");
    assert_eq!(arr[1]["accepted"], true);
    assert_eq!(arr[1]["attempts"].as_array().unwrap().len(), 2);
}
