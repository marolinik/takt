//! TAKT v2 Phase 4 laws — Native Headless CDP Browser E2E Verifier (`target.kind == "browser"`):
//! - E1: Real headless Chrome/Edge interacts with a full-stack Mini-Linear Kanban web app:
//!       navigates, creates an issue via form input + click, moves it across columns, searches,
//!       restarts the backend server (`restart: true`), reloads the browser (`reload: true`), and
//!       verifies DOM persistence with 0 console errors, 0 page errors, and 0 HTTP 5xx!
//! - E2: When a buggy frontend throws an uncaught JS `TypeError` or triggers a backend HTTP `500`,
//!       TAKT's automatic browser audit IMMEDIATELY catches and refuses the case!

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

/// Full-stack Mini-Linear web app (HTML/CSS/JS Kanban UI + REST API + JSON disk persistence).
/// When `BUGGY_UI=1`, clicking `#bug-btn` throws an uncaught JS error AND hits a 500 endpoint.
const FULLSTACK_KANBAN_PY: &str = r#"
import http.server, json, os, socketserver, sys

PORT = int(sys.argv[1])
DB = os.environ["DB_PATH"]
BUGGY_UI = os.environ.get("BUGGY_UI", "0") == "1"

HTML = """<!doctype html>
<html>
<head><meta charset="utf-8"><title>Mini-Linear</title></head>
<body>
  <h1>Mini-Linear Board</h1>
  <input id="new-title" placeholder="Issue title">
  <button id="create-btn" onclick="createIssue()">Create Issue</button>
  <input id="search-box" placeholder="Search" oninput="render()">
  <button id="bug-btn" onclick="triggerBug()">Crash Action</button>
  <div id="board"></div>
  <script>
    let allIssues = [];
    async function load() {
      const r = await fetch('/api/issues');
      const d = await r.json();
      allIssues = d.items || [];
      render();
    }
    function render() {
      const q = (document.getElementById('search-box').value || '').toLowerCase();
      const board = document.getElementById('board');
      const list = allIssues.filter(i => i.title.toLowerCase().includes(q));
      board.innerHTML = list.map(i =>
        `<div class="card" data-id="${i.id}" data-status="${i.status}">
           <span class="title">${i.title}</span>
           <span class="status">[${i.status}]</span>
           <button class="advance" onclick="advance('${i.id}')">Start</button>
         </div>`
      ).join('');
    }
    async function createIssue() {
      const title = document.getElementById('new-title').value.trim();
      if (!title) return;
      await fetch('/api/issues', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title })
      });
      document.getElementById('new-title').value = '';
      await load();
    }
    async function advance(id) {
      await fetch('/api/issues/' + id, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: 'in_progress' })
      });
      await load();
    }
    async function triggerBug() {
      await fetch('/api/explode');
      setTimeout(() => { throw new TypeError('broken Kanban reducer'); }, 10);
    }
    load();
  </script>
</body>
</html>
"""

def load_db():
    if os.path.exists(DB):
        with open(DB, "r", encoding="utf-8") as f:
            return json.load(f)
    return {"n": 1, "issues": []}

def save_db(d):
    with open(DB, "w", encoding="utf-8") as f:
        json.dump(d, f)

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_bytes(self, code, ct, data):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def send_json(self, code, obj):
        self.send_bytes(code, "application/json", json.dumps(obj).encode("utf-8"))
    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if p == "/health":
            return self.send_json(200, {"ok": True})
        if p == "/":
            return self.send_bytes(200, "text/html; charset=utf-8", HTML.encode("utf-8"))
        if p == "/api/issues":
            return self.send_json(200, {"items": load_db()["issues"]})
        if p == "/api/explode":
            if BUGGY_UI:
                return self.send_json(500, {"error": "internal explosion"})
            return self.send_json(200, {"ok": True})
        self.send_json(404, {"error": "not found"})
    def do_POST(self):
        p = self.path.split("?", 1)[0]
        if p != "/api/issues":
            return self.send_json(404, {"error": "not found"})
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0") or "0"))
        body = json.loads(raw.decode("utf-8"))
        d = load_db()
        it = {"id": f"LIN-{d['n']}", "title": body["title"], "status": "todo"}
        d["n"] += 1
        d["issues"].append(it)
        save_db(d)
        self.send_json(201, it)
    def do_PATCH(self):
        p = self.path.split("?", 1)[0]
        if not p.startswith("/api/issues/"):
            return self.send_json(404, {"error": "not found"})
        iid = p[len("/api/issues/"):]
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0") or "0"))
        body = json.loads(raw.decode("utf-8"))
        d = load_db()
        for it in d["issues"]:
            if it["id"] == iid:
                it["status"] = body.get("status", it["status"])
                save_db(d)
                return self.send_json(200, it)
        self.send_json(404, {"error": "not found"})

class FastSrv(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name = "127.0.0.1"
        self.server_port = self.server_address[1]

FastSrv(("127.0.0.1", PORT), H).serve_forever()
"#;

#[test]
fn e1_and_e2_headless_browser_verifies_kanban_persistence_and_catches_js_5xx_errors() {
    if !takt_uat::has_local_browser() {
        eprintln!("SKIP: no local Chrome/Edge/Chromium installed");
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::write(dir.join("app.py"), FULLSTACK_KANBAN_PY).unwrap();
    let py = python_cmd();

    // E1: Full real-browser Kanban workflow + server restart + browser reload persistence
    let uat_ok = serde_json::json!({
        "format": "takt-uat/2",
        "project": "mini-linear-ui",
        "target": {
            "kind": "browser",
            "start_cmd": [py, "app.py", "${PORT}"],
            "health_path": "/health",
            "ready_timeout_s": 15,
            "env": { "DB_PATH": "${WORKDIR}/kanban.json", "BUGGY_UI": "0" }
        },
        "criteria": [
            { "id": "AC-UI", "text": "Creating and advancing an issue in the browser persists across server restart and reload." }
        ],
        "cases": [
            {
                "id": "AC-UI.v1",
                "criterion": "AC-UI",
                "sealed": false,
                "steps": [
                    {
                        "browser": { "goto": "/" },
                        "expect": { "text_contains": "Mini-Linear Board", "selector_visible": "#create-btn" }
                    },
                    {
                        "browser": { "fill": { "selector": "#new-title", "value": "Ship browser verifier" } }
                    },
                    {
                        "browser": { "click": "#create-btn" },
                        "expect": {
                            "text_contains": "Ship browser verifier",
                            "selector_count": { ".card": 1 }
                        }
                    },
                    {
                        "browser": { "click": ".advance" },
                        "expect": { "text_contains": "[in_progress]" }
                    },
                    { "restart": true },
                    {
                        "browser": { "reload": true },
                        "expect": {
                            "text_contains": "Ship browser verifier",
                            "selector_count": { ".card": 1 }
                        }
                    }
                ]
            },
            {
                "id": "AC-UI.s1",
                "criterion": "AC-UI",
                "sealed": true,
                "steps": [
                    { "browser": { "goto": "/" } },
                    { "browser": { "fill": { "selector": "#new-title", "value": "Alpha bug" } } },
                    { "browser": { "click": "#create-btn" }, "expect": { "selector_count": { ".card": 1 } } },
                    { "browser": { "fill": { "selector": "#new-title", "value": "Beta feature" } } },
                    { "browser": { "click": "#create-btn" }, "expect": { "selector_count": { ".card": 2 } } },
                    {
                        "browser": { "fill": { "selector": "#search-box", "value": "beta" } },
                        "expect": {
                            "selector_count": { ".card": 1 },
                            "text_contains": "Beta feature",
                            "text_not_contains": "Alpha bug"
                        }
                    }
                ]
            }
        ]
    });

    let ok_path = dir.join("kanban.uat.json");
    std::fs::write(&ok_path, serde_json::to_string_pretty(&uat_ok).unwrap()).unwrap();

    let run_ok = Command::new(takt_bin())
        .args(["uat", "run", "--uat"])
        .arg(&ok_path)
        .arg("--dir")
        .arg(dir)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(
        run_ok.status.code(),
        Some(0),
        "browser E1 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&run_ok.stdout),
        String::from_utf8_lossy(&run_ok.stderr)
    );
    let rep_ok: serde_json::Value = serde_json::from_slice(&run_ok.stdout).unwrap();
    assert_eq!(rep_ok["summary"]["passed"], 2);
    assert_eq!(rep_ok["summary"]["failed"], 0);

    // E2: Buggy UI throwing uncaught TypeError + backend HTTP 500 MUST fail automatically!
    let uat_bad = serde_json::json!({
        "format": "takt-uat/2",
        "project": "mini-linear-ui",
        "target": {
            "kind": "browser",
            "start_cmd": [py, "app.py", "${PORT}"],
            "health_path": "/health",
            "ready_timeout_s": 15,
            "env": { "DB_PATH": "${WORKDIR}/kanban-bad.json", "BUGGY_UI": "1" }
        },
        "criteria": [
            { "id": "AC-ERR", "text": "No console errors, uncaught JS exceptions, or HTTP 500 responses." }
        ],
        "cases": [
            {
                "id": "AC-ERR.v1",
                "criterion": "AC-ERR",
                "sealed": false,
                "steps": [
                    { "browser": { "goto": "/" } },
                    { "browser": { "click": "#bug-btn" } }
                ]
            },
            {
                "id": "AC-ERR.s1",
                "criterion": "AC-ERR",
                "sealed": true,
                "steps": [
                    { "browser": { "goto": "/" }, "expect": { "text_contains": "Mini-Linear Board" } }
                ]
            }
        ]
    });

    let bad_path = dir.join("kanban-bad.uat.json");
    std::fs::write(&bad_path, serde_json::to_string_pretty(&uat_bad).unwrap()).unwrap();

    let run_bad = Command::new(takt_bin())
        .args(["uat", "run", "--uat"])
        .arg(&bad_path)
        .arg("--dir")
        .arg(dir)
        .output()
        .unwrap();
    assert_eq!(
        run_bad.status.code(),
        Some(1),
        "buggy UI MUST fail browser audit: {}",
        String::from_utf8_lossy(&run_bad.stdout)
    );
    let human_bad = String::from_utf8_lossy(&run_bad.stdout);
    assert!(
        human_bad.contains("pageerror: TypeError: broken Kanban reducer"),
        "expected uncaught pageerror diagnostic, got:\n{human_bad}"
    );
    assert!(
        human_bad.contains("network 5xx: HTTP 500"),
        "expected HTTP 500 network diagnostic, got:\n{human_bad}"
    );
}
