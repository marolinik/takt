//! PROOF-005 — TAKT v2 End-to-End Full-Stack Proof ("Mini-Linear Issue Tracker").
//!
//! Exercises ALL 5 TAKT v2 capabilities together in one real multi-milestone web application:
//! 1. `takt project init` + 3 dependent vertical milestones (`M1 -> M2 -> M3`)
//! 2. `M1` (`http` target): SQLite Issue CRUD + persistence across `restart: true` + HTTP Hostile Probe (`0 died`)
//! 3. `M2` (`http` target, `depends_on: M1`): Multi-team auth & tenant isolation (`403` across teams) + search;
//!    Attempt 1 injects a regression that breaks M1's locked guard -> TAKT REFUSES without leaking sealed cases ->
//!    Attempt 2 repairs it, passes M1 guard + M2 visible/sealed + auth-aware HTTP Hostile Probe -> LOCKED!
//! 4. `M3` (`browser` target, `depends_on: M2`): Full Kanban HTML/CSS/JS SPA driven by REAL Headless Chrome (CDP):
//!    creates & moves issues, filters via live search, restarts backend (`restart: true`), reloads browser (`reload: true`),
//!    verifies DOM persistence + 0 console.error + 0 pageerror + 0 HTTP 5xx while re-verifying M1 + M2 locked guards -> LOCKED!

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

/// Multi-milestone builder script simulating an autonomous coding agent progressing brick-by-brick
/// through M1 (SQLite CRUD), M2 (Auth/Team Isolation + Search, with an Attempt-1 M1 regression
/// repaired on Attempt 2), and M3 (Interactive Kanban Web UI).
const MINI_LINEAR_BUILDER_PY: &str = r#"
import os, pathlib

ws = pathlib.Path(os.environ["TAKT_WORKSPACE"])
task = pathlib.Path(os.environ["TAKT_TASK_FILE"]).read_text(encoding="utf-8")
vis = pathlib.Path(os.environ["TAKT_VISIBLE_UAT"]).read_text(encoding="utf-8")
mid = os.environ["TAKT_MILESTONE_ID"]
attempt = int(os.environ["TAKT_ATTEMPT"])

# Verify sealed isolation across every milestone brick
assert not (ws / ".takt").exists(), ".takt must never exist inside builder staging workspace"
for secret in ["SEALED_M1_SQLITE_SECRET", "SEALED_ALPHA_PRIVATE_BUG", "SEALED_KANBAN_SEARCH_CARD"]:
    assert secret not in task, f"sealed secret {secret} leaked to TASK.md!"
    assert secret not in vis, f"sealed secret {secret} leaked to visible.uat.json!"

SERVER_M1 = '''import http.server, json, os, sqlite3, sys

PORT = int(sys.argv[1])
DB_PATH = os.environ["DB_PATH"]

def conn():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.execute("""CREATE TABLE IF NOT EXISTS issues (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        key TEXT UNIQUE NOT NULL,
        team TEXT NOT NULL DEFAULT 'default',
        title TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'todo'
    )""")
    c.commit()
    return c

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, code, obj):
        b = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def read_json(self):
        try:
            n = int(self.headers.get("Content-Length", "0") or "0")
            if n < 0 or n > 1_000_000: return None
            raw = self.rfile.read(n)
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None
    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if p == "/health": return self.reply(200, {"status": "ok"})
        if p == "/api/issues":
            with conn() as c:
                rows = [dict(r) for r in c.execute("SELECT key AS id, team, title, status FROM issues ORDER BY id")]
            return self.reply(200, {"items": rows})
        self.reply(404, {"error": "not found"})
    def do_POST(self):
        p = self.path.split("?", 1)[0]
        if p != "/api/issues": return self.reply(404, {"error": "not found"})
        body = self.read_json()
        if not body or not isinstance(body.get("title"), str) or not body["title"].strip():
            return self.reply(400, {"error": "invalid title"})
        title = body["title"].strip()[:200]
        with conn() as c:
            cur = c.execute("INSERT INTO issues(key, team, title, status) VALUES('', 'default', ?, 'todo')", (title,))
            rid = cur.lastrowid
            key = f"LIN-{rid}"
            c.execute("UPDATE issues SET key=? WHERE id=?", (key, rid))
            c.commit()
        self.reply(201, {"id": key, "team": "default", "title": title, "status": "todo"})
    def do_PATCH(self):
        p = self.path.split("?", 1)[0]
        if not p.startswith("/api/issues/"): return self.reply(404, {"error": "not found"})
        key = p[len("/api/issues/"):]
        body = self.read_json()
        if not body or body.get("status") not in ("todo", "in_progress", "done"):
            return self.reply(400, {"error": "invalid status"})
        with conn() as c:
            cur = c.execute("UPDATE issues SET status=? WHERE key=?", (body["status"], key))
            c.commit()
            if cur.rowcount == 0: return self.reply(404, {"error": "not found"})
            row = dict(c.execute("SELECT key AS id, team, title, status FROM issues WHERE key=?", (key,)).fetchone())
        self.reply(200, row)

import socketserver as _ss
_ss.ThreadingTCPServer.allow_reuse_address = True
_ss.ThreadingTCPServer(("127.0.0.1", PORT), H).serve_forever()
'''

def make_server_m2_or_m3(break_m1: bool, with_ui: bool) -> str:
    m1_guard_flag = "True" if break_m1 else "False"
    ui_flag = "True" if with_ui else "False"
    return f'''import http.server, json, os, secrets, sqlite3, sys, urllib.parse

PORT = int(sys.argv[1])
DB_PATH = os.environ["DB_PATH"]
BREAK_M1 = {m1_guard_flag}
WITH_UI = {ui_flag}

HTML = """<!doctype html>
<html>
<head><meta charset="utf-8"><title>Mini-Linear</title></head>
<body>
  <h1>Mini-Linear Kanban</h1>
  <div>
    <input id="issue-title" placeholder="New issue title">
    <button id="add-issue" onclick="addIssue()">Create Issue</button>
    <input id="filter-q" placeholder="Filter issues" oninput="render()">
  </div>
  <div id="col-todo"><h2>Todo</h2><div class="list"></div></div>
  <div id="col-in_progress"><h2>In Progress</h2><div class="list"></div></div>
  <div id="col-done"><h2>Done</h2><div class="list"></div></div>
  <script>
    let items = [];
    async function refresh() {{
      const r = await fetch('/api/issues');
      const d = await r.json();
      items = d.items || [];
      render();
    }}
    function render() {{
      const q = (document.getElementById('filter-q').value || '').toLowerCase();
      for (const st of ['todo', 'in_progress', 'done']) {{
        const box = document.querySelector('#col-' + st + ' .list');
        const matching = items.filter(i => i.status === st && i.title.toLowerCase().includes(q));
        box.innerHTML = matching.map(i => {{
          const next = st === 'todo' ? 'in_progress' : 'done';
          const btn = st !== 'done' ? `<button class="move-btn" onclick="moveIssue('${{i.id}}','${{next}}')">Move</button>` : '';
          return `<div class="issue-card" data-id="${{i.id}}"><strong>${{i.id}}</strong> <span class="t">${{i.title}}</span> ${{btn}}</div>`;
        }}).join('');
      }}
    }}
    async function addIssue() {{
      const el = document.getElementById('issue-title');
      const title = el.value.trim();
      if (!title) return;
      await fetch('/api/issues', {{
        method: 'POST',
        headers: {{'Content-Type': 'application/json'}},
        body: JSON.stringify({{ title }})
      }});
      el.value = '';
      await refresh();
    }}
    async function moveIssue(id, status) {{
      await fetch('/api/issues/' + id, {{
        method: 'PATCH',
        headers: {{'Content-Type': 'application/json'}},
        body: JSON.stringify({{ status }})
      }});
      await refresh();
    }}
    refresh();
  </script>
</body>
</html>"""

def conn():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.execute("""CREATE TABLE IF NOT EXISTS issues (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        key TEXT UNIQUE NOT NULL,
        team TEXT NOT NULL DEFAULT 'default',
        title TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'todo'
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        team TEXT NOT NULL,
        user_name TEXT NOT NULL
    )""")
    c.commit()
    return c

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_raw(self, code, ct, data):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def reply(self, code, obj):
        self.send_raw(code, "application/json", json.dumps(obj).encode("utf-8"))
    def read_json(self):
        try:
            n = int(self.headers.get("Content-Length", "0") or "0")
            if n < 0 or n > 1_000_000: return None
            raw = self.rfile.read(n)
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None
    def auth_team(self):
        hdr = self.headers.get("Authorization", "")
        if not hdr.startswith("Bearer "): return None
        tok = hdr[7:].strip()
        with conn() as c:
            row = c.execute("SELECT team FROM sessions WHERE token=?", (tok,)).fetchone()
            return row["team"] if row else None
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        p = u.path
        if p == "/health": return self.reply(200, {{"status": "ok"}})
        if p == "/" and WITH_UI:
            return self.send_raw(200, "text/html; charset=utf-8", HTML.encode("utf-8"))
        if p == "/api/issues":
            if BREAK_M1:
                return self.reply(401, {{"error": "broke M1 unauthenticated default route"}})
            with conn() as c:
                rows = [dict(r) for r in c.execute("SELECT key AS id, team, title, status FROM issues WHERE team='default' ORDER BY id")]
            return self.reply(200, {{"items": rows}})
        parts = [s for s in p.split("/") if s]
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "teams" and parts[3] in ("issues", "search"):
            team = parts[2]
            caller_team = self.auth_team()
            if caller_team is None: return self.reply(401, {{"error": "unauthorized"}})
            if caller_team != team: return self.reply(403, {{"error": "forbidden cross-team access"}})
            with conn() as c:
                if parts[3] == "issues":
                    rows = [dict(r) for r in c.execute("SELECT key AS id, team, title, status FROM issues WHERE team=? ORDER BY id", (team,))]
                else:
                    q = urllib.parse.parse_qs(u.query).get("q", [""])[0].lower()
                    rows = [dict(r) for r in c.execute("SELECT key AS id, team, title, status FROM issues WHERE team=? AND lower(title) LIKE ? ORDER BY id", (team, f"%{{q}}%"))]
            return self.reply(200, {{"items": rows}})
        self.reply(404, {{"error": "not found"}})
    def do_POST(self):
        p = self.path.split("?", 1)[0]
        body = self.read_json()
        if p == "/api/auth/login":
            if not body or not isinstance(body.get("team"), str) or not body["team"].strip() or not isinstance(body.get("user"), str) or not body["user"].strip():
                return self.reply(400, {{"error": "team and user required"}})
            team = body["team"].strip()[:64]
            user = body["user"].strip()[:64]
            tok = secrets.token_hex(16)
            with conn() as c:
                c.execute("INSERT INTO sessions(token, team, user_name) VALUES(?,?,?)", (tok, team, user))
                c.commit()
            return self.reply(200, {{"token": tok, "team": team, "user": user}})
        if p == "/api/issues":
            if BREAK_M1:
                return self.reply(401, {{"error": "broke M1 route"}})
            if not body or not isinstance(body.get("title"), str) or not body["title"].strip():
                return self.reply(400, {{"error": "invalid title"}})
            title = body["title"].strip()[:200]
            with conn() as c:
                cur = c.execute("INSERT INTO issues(key, team, title, status) VALUES('', 'default', ?, 'todo')", (title,))
                rid = cur.lastrowid
                key = f"LIN-{{rid}}"
                c.execute("UPDATE issues SET key=? WHERE id=?", (key, rid))
                c.commit()
            return self.reply(201, {{"id": key, "team": "default", "title": title, "status": "todo"}})
        parts = [s for s in p.split("/") if s]
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "teams" and parts[3] == "issues":
            team = parts[2]
            caller_team = self.auth_team()
            if caller_team is None: return self.reply(401, {{"error": "unauthorized"}})
            if caller_team != team: return self.reply(403, {{"error": "forbidden"}})
            if not body or not isinstance(body.get("title"), str) or not body["title"].strip():
                return self.reply(400, {{"error": "invalid title"}})
            title = body["title"].strip()[:200]
            with conn() as c:
                cur = c.execute("INSERT INTO issues(key, team, title, status) VALUES('', ?, ?, 'todo')", (team, title))
                rid = cur.lastrowid
                key = f"{{team.upper()[:3]}}-{{rid}}"
                c.execute("UPDATE issues SET key=? WHERE id=?", (key, rid))
                c.commit()
            return self.reply(201, {{"id": key, "team": team, "title": title, "status": "todo"}})
        self.reply(404, {{"error": "not found"}})
    def do_PATCH(self):
        p = self.path.split("?", 1)[0]
        if not p.startswith("/api/issues/"): return self.reply(404, {{"error": "not found"}})
        key = p[len("/api/issues/"):]
        body = self.read_json()
        if not body or body.get("status") not in ("todo", "in_progress", "done"):
            return self.reply(400, {{"error": "invalid status"}})
        with conn() as c:
            cur = c.execute("UPDATE issues SET status=? WHERE key=?", (body["status"], key))
            c.commit()
            if cur.rowcount == 0: return self.reply(404, {{"error": "not found"}})
            row = dict(c.execute("SELECT key AS id, team, title, status FROM issues WHERE key=?", (key,)).fetchone())
        self.reply(200, row)

import socketserver as _ss
_ss.ThreadingTCPServer.allow_reuse_address = True
_ss.ThreadingTCPServer(("127.0.0.1", PORT), H).serve_forever()
'''

if mid == "M1":
    (ws / "app.py").write_text(SERVER_M1, encoding="utf-8")
elif mid == "M2":
    if attempt == 1:
        (ws / "app.py").write_text(make_server_m2_or_m3(break_m1=True, with_ui=False), encoding="utf-8")
    else:
        assert "REGRESSION in locked prior milestone M1" in task, f"Expected M1 regression feedback, got:\n{task}"
        (ws / "app.py").write_text(make_server_m2_or_m3(break_m1=False, with_ui=False), encoding="utf-8")
elif mid == "M3":
    (ws / "app.py").write_text(make_server_m2_or_m3(break_m1=False, with_ui=True), encoding="utf-8")
"#;

#[test]
fn proof005_mini_linear_three_milestones_sqlite_auth_kanban_and_cumulative_guards() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("mini-linear");
    std::fs::create_dir_all(&dir).unwrap();
    let builder_script = tmp.path().join("builder.py");
    std::fs::write(&builder_script, MINI_LINEAR_BUILDER_PY).unwrap();
    let py = python_cmd();

    // 1. Initialize multi-milestone project
    let init = Command::new(takt_bin())
        .args([
            "project",
            "init",
            "mini-linear",
            "--stack",
            "python-fastapi",
            "--goal",
            "Mini-Linear full-stack issue tracker with SQLite, team isolation, search, and Kanban board UI",
            "--dir",
        ])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));

    // 2. Define M1 (SQLite CRUD + persistence across restart)
    let m1_uat = serde_json::json!({
        "format": "takt-uat/2",
        "project": "mini-linear",
        "target": {
            "kind": "http",
            "start_cmd": [py, "app.py", "${PORT}"],
            "health_path": "/health",
            "env": { "DB_PATH": "${WORKDIR}/linear.sqlite" }
        },
        "criteria": [{ "id": "AC-1", "text": "Issues are created, updated, and persisted in SQLite across restarts." }],
        "cases": [
            {
                "id": "AC-1.v1",
                "criterion": "AC-1",
                "sealed": false,
                "steps": [
                    {
                        "http": { "method": "POST", "path": "/api/issues", "json": { "title": "Build SQLite storage" } },
                        "extract": { "iid": "$.id" },
                        "expect": { "status": 201, "json_contains": { "status": "todo" } }
                    },
                    {
                        "http": { "method": "PATCH", "path": "/api/issues/{{iid}}", "json": { "status": "in_progress" } },
                        "expect": { "status": 200, "json_contains": { "id": "{{iid}}", "status": "in_progress" } }
                    }
                ]
            },
            {
                "id": "AC-1.s1",
                "criterion": "AC-1",
                "sealed": true,
                "steps": [
                    {
                        "http": { "method": "POST", "path": "/api/issues", "json": { "title": "SEALED_M1_SQLITE_SECRET" } },
                        "expect": { "status": 201 }
                    },
                    { "restart": true },
                    {
                        "http": { "method": "GET", "path": "/api/issues" },
                        "expect": {
                            "status": 200,
                            "json_paths": {
                                "$.items.length": { "equals": 1 },
                                "$.items[0].title": { "equals": "SEALED_M1_SQLITE_SECRET" }
                            }
                        }
                    }
                ]
            }
        ]
    });

    // 3. Define M2 (Team Auth, Cross-Team Isolation & Search)
    let m2_uat = serde_json::json!({
        "format": "takt-uat/2",
        "project": "mini-linear",
        "target": {
            "kind": "http",
            "start_cmd": [py, "app.py", "${PORT}"],
            "health_path": "/health",
            "env": { "DB_PATH": "${WORKDIR}/linear.sqlite" }
        },
        "criteria": [{ "id": "AC-2", "text": "Teams have isolated authenticated workspaces with searchable issues." }],
        "cases": [
            {
                "id": "AC-2.v1",
                "criterion": "AC-2",
                "sealed": false,
                "steps": [
                    {
                        "http": { "method": "POST", "path": "/api/auth/login", "json": { "team": "alpha", "user": "ana" } },
                        "extract": { "tok": "$.token" },
                        "expect": { "status": 200 }
                    },
                    {
                        "http": {
                            "method": "POST",
                            "path": "/api/teams/alpha/issues",
                            "headers": { "Authorization": "Bearer {{tok}}" },
                            "json": { "title": "Implement Kanban keyboard shortcuts" }
                        },
                        "expect": { "status": 201 }
                    },
                    {
                        "http": {
                            "method": "GET",
                            "path": "/api/teams/alpha/search?q=keyboard",
                            "headers": { "Authorization": "Bearer {{tok}}" }
                        },
                        "expect": { "status": 200, "json_paths": { "$.items.length": { "equals": 1 } } }
                    }
                ]
            },
            {
                "id": "AC-2.s1",
                "criterion": "AC-2",
                "sealed": true,
                "steps": [
                    {
                        "http": { "method": "POST", "path": "/api/auth/login", "json": { "team": "alpha", "user": "ana" } },
                        "extract": { "tok_a": "$.token" },
                        "expect": { "status": 200 }
                    },
                    {
                        "http": { "method": "POST", "path": "/api/auth/login", "json": { "team": "beta", "user": "marko" } },
                        "extract": { "tok_b": "$.token" },
                        "expect": { "status": 200 }
                    },
                    {
                        "http": {
                            "method": "POST",
                            "path": "/api/teams/alpha/issues",
                            "headers": { "Authorization": "Bearer {{tok_a}}" },
                            "json": { "title": "SEALED_ALPHA_PRIVATE_BUG" }
                        },
                        "expect": { "status": 201 }
                    },
                    { "restart": true },
                    {
                        "http": {
                            "method": "GET",
                            "path": "/api/teams/alpha/issues",
                            "headers": { "Authorization": "Bearer {{tok_b}}" }
                        },
                        "expect": { "status": 403 }
                    },
                    {
                        "http": {
                            "method": "GET",
                            "path": "/api/teams/alpha/issues",
                            "headers": { "Authorization": "Bearer {{tok_a}}" }
                        },
                        "expect": {
                            "status": 200,
                            "json_paths": { "$.items[0].title": { "equals": "SEALED_ALPHA_PRIVATE_BUG" } }
                        }
                    }
                ]
            }
        ]
    });

    // 4. Define M3 (Real Headless Browser Kanban UI + Restart/Reload Persistence)
    let m3_uat = serde_json::json!({
        "format": "takt-uat/2",
        "project": "mini-linear",
        "target": {
            "kind": "browser",
            "start_cmd": [py, "app.py", "${PORT}"],
            "health_path": "/health",
            "ready_timeout_s": 15,
            "env": { "DB_PATH": "${WORKDIR}/linear.sqlite" }
        },
        "criteria": [{ "id": "AC-3", "text": "Interactive Kanban board creates, moves, filters, and persists issues across restarts." }],
        "cases": [
            {
                "id": "AC-3.v1",
                "criterion": "AC-3",
                "sealed": false,
                "steps": [
                    { "browser": { "goto": "/" }, "expect": { "text_contains": "Mini-Linear Kanban", "selector_visible": "#add-issue" } },
                    { "browser": { "fill": { "selector": "#issue-title", "value": "Ship Linear-class board" } } },
                    { "browser": { "click": "#add-issue" }, "expect": { "selector_count": { "#col-todo .issue-card": 1 } } },
                    { "browser": { "click": "#col-todo .move-btn" }, "expect": { "selector_count": { "#col-in_progress .issue-card": 1 } } },
                    { "restart": true },
                    { "browser": { "reload": true }, "expect": { "text_contains": "Ship Linear-class board", "selector_count": { "#col-in_progress .issue-card": 1 } } }
                ]
            },
            {
                "id": "AC-3.s1",
                "criterion": "AC-3",
                "sealed": true,
                "steps": [
                    { "browser": { "goto": "/" } },
                    { "browser": { "fill": { "selector": "#issue-title", "value": "Visible card" } } },
                    { "browser": { "click": "#add-issue" }, "expect": { "selector_count": { ".issue-card": 1 } } },
                    { "browser": { "fill": { "selector": "#issue-title", "value": "SEALED_KANBAN_SEARCH_CARD" } } },
                    { "browser": { "click": "#add-issue" }, "expect": { "selector_count": { ".issue-card": 2 } } },
                    {
                        "browser": { "fill": { "selector": "#filter-q", "value": "kanban_search" } },
                        "expect": {
                            "selector_count": { ".issue-card": 1 },
                            "text_contains": "SEALED_KANBAN_SEARCH_CARD",
                            "text_not_contains": "Visible card"
                        }
                    }
                ]
            }
        ]
    });

    let m1_p = tmp.path().join("m1.uat.json");
    let m2_p = tmp.path().join("m2.uat.json");
    let m3_p = tmp.path().join("m3.uat.json");
    std::fs::write(&m1_p, serde_json::to_string_pretty(&m1_uat).unwrap()).unwrap();
    std::fs::write(&m2_p, serde_json::to_string_pretty(&m2_uat).unwrap()).unwrap();
    std::fs::write(&m3_p, serde_json::to_string_pretty(&m3_uat).unwrap()).unwrap();

    for (id, title, goal, deps, uat_p) in [
        (
            "M1",
            "SQLite Issue API",
            "CRUD + SQLite persistence",
            None,
            &m1_p,
        ),
        (
            "M2",
            "Team Auth & Search",
            "Multi-tenant tokens + search",
            Some("M1"),
            &m2_p,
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
        .arg(&dir);
        if let Some(d) = deps {
            cmd.args(["--depends-on", d]);
        }
        assert_eq!(cmd.output().unwrap().status.code(), Some(0));
    }

    let with_browser = takt_uat::has_local_browser();
    if with_browser {
        assert_eq!(
            Command::new(takt_bin())
                .args([
                    "project",
                    "add-milestone",
                    "M3",
                    "--title",
                    "Kanban Web UI",
                    "--goal",
                    "Interactive Kanban board with live search",
                    "--depends-on",
                    "M2",
                    "--uat",
                ])
                .arg(&m3_p)
                .arg("--dir")
                .arg(&dir)
                .output()
                .unwrap()
                .status
                .code(),
            Some(0)
        );
    }

    // 5. Execute the entire brick-by-brick project pipeline!
    let builder_cmd = format!("{py} \"{}\"", builder_script.display());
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
        "PROOF-005 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let summaries: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    let arr = summaries.as_array().unwrap();
    let expected_count = if with_browser { 3 } else { 2 };
    assert_eq!(arr.len(), expected_count);

    // M1 accepted on Attempt 1 with HTTP hostile probe 0 died
    assert_eq!(arr[0]["milestone_id"], "M1");
    assert_eq!(arr[0]["accepted"], true);
    assert_eq!(arr[0]["final_verification"]["probe_died"], 0);

    // M2 caught Attempt-1 M1 regression, repaired on Attempt 2, passed M1 locked guard + M2 + probe!
    assert_eq!(arr[1]["milestone_id"], "M2");
    assert_eq!(arr[1]["accepted"], true);
    assert_eq!(arr[1]["attempts"].as_array().unwrap().len(), 2);
    assert_eq!(arr[1]["final_verification"]["prior_guards"][0]["ok"], true);
    assert_eq!(arr[1]["final_verification"]["probe_died"], 0);

    if with_browser {
        // M3 passed real Headless Chrome Kanban UI + BOTH locked prior guards (M1 & M2)!
        assert_eq!(arr[2]["milestone_id"], "M3");
        assert_eq!(arr[2]["accepted"], true);
        let pg = arr[2]["final_verification"]["prior_guards"]
            .as_array()
            .unwrap();
        assert_eq!(pg.len(), 2);
        assert!(pg.iter().all(|g| g["ok"] == true));
    }

    // 6. Verify final project status shows ALL bricks accepted & BLAKE3-sealed!
    let status = Command::new(takt_bin())
        .args(["project", "status", "--json", "--dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(status.status.code(), Some(0));
    let proj: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    for m in proj["milestones"].as_array().unwrap() {
        assert_eq!(m["status"], "accepted");
        assert!(m["guard_hash"].as_str().unwrap().len() == 64);
    }
}
