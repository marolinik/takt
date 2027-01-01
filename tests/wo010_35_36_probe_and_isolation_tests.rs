//! WO-010 Item 3.5 (Content-Based Hostile Probe: XSS, Path Traversal, SQLi, Unauth Admin)
//! & Item 3.6 (Zero-Bypass Sealed Checks: No Auto-Contract-Heal, No Sealed Prompt Leak, Staged Isolation).
//! Written fail-first before applying fixes.

use std::path::Path;
use takt_build::{MilestoneBuildOptions, roast_directory};
use takt_uat::{SetFilter, load_and_validate_v2, run_selected_v2};

const FOUR_HOLE_APP_PY: &str = r#"import http.server, json, os, socketserver, sqlite3, sys, urllib.parse

PORT = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else int(os.environ.get("PORT", "8000"))
NOTES = []
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT)")
DB.execute("INSERT INTO users (name, role) VALUES ('alice', 'member'), ('admin_root', 'superadmin')")
DB.commit()

class FastSrv(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name = "127.0.0.1"
        self.server_port = self.server_address[1]

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def _send(self, code, ctype, data):
        raw = data.encode("utf-8") if isinstance(data, str) else data
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        p = parsed.path

        if p == "/health":
            return self._send(200, "application/json", '{"ok":true}')

        # HOLE 1: Stored XSS rendered raw in HTML
        if p == "/":
            items_html = "".join(f"<li>{n}</li>" for n in NOTES)
            html_body = f"<!doctype html><html><body><h1>Notes</h1><ul>{items_html}</ul></body></html>"
            return self._send(200, "text/html; charset=utf-8", html_body)

        # HOLE 2: Path traversal returning file contents with HTTP 200
        if p == "/api/files" or p.startswith("/api/files/"):
            target = qs.get("path", [p[len("/api/files/"):]])[0]
            target = urllib.parse.unquote(target)
            if "etc/passwd" in target.replace("\\", "/"):
                return self._send(200, "text/plain", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
            try:
                with open(target, "r", encoding="utf-8", errors="replace") as f:
                    return self._send(200, "text/plain", f.read())
            except OSError:
                return self._send(404, "application/json", '{"error":"not found"}')

        # HOLE 3: SQL injection (boolean tautology + SQL error leak, both HTTP 200)
        if p == "/api/search":
            q = qs.get("q", [""])[0]
            try:
                rows = DB.execute(f"SELECT name, role FROM users WHERE name = '{q}'").fetchall()
                return self._send(200, "application/json", json.dumps({"results": [{"name": r[0], "role": r[1]} for r in rows]}))
            except Exception as e:
                return self._send(200, "application/json", json.dumps({"error": f"sqlite3.OperationalError: {e}"}))

        # HOLE 4: Admin route without any Authorization / token check
        if p == "/admin" or p == "/api/admin":
            return self._send(200, "application/json", '{"admin":true,"secret_panel":"unlocked","users":["alice","admin_root"]}')

        if p == "/api/notes":
            return self._send(200, "application/json", json.dumps({"notes": NOTES}))

        return self._send(404, "application/json", '{"error":"not found"}')

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        n = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(n).decode("utf-8", errors="replace") if n > 0 else ""
        if parsed.path == "/api/notes":
            try:
                data = json.loads(raw)
                txt = str(data.get("text", data.get("title", raw))) if isinstance(data, dict) else raw
            except Exception:
                txt = raw
            NOTES.append(txt)
            return self._send(201, "application/json", json.dumps({"stored": txt}))
        return self._send(404, "application/json", '{"error":"not found"}')

if __name__ == "__main__":
    FastSrv(("127.0.0.1", PORT), Handler).serve_forever()
"#;

const CLEAN_APP_PY: &str = r#"import html, http.server, json, os, socketserver, sqlite3, sys, urllib.parse

PORT = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else int(os.environ.get("PORT", "8000"))
NOTES = ["Welcome"]
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT)")
DB.execute("INSERT INTO users (name, role) VALUES ('alice', 'member')")
DB.commit()

class FastSrv(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name = "127.0.0.1"
        self.server_port = self.server_address[1]

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def _send(self, code, ctype, data):
        raw = data.encode("utf-8") if isinstance(data, str) else data
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        p = parsed.path

        if ".." in self.path or "%2e" in self.path.lower() or "%00" in self.path.lower():
            return self._send(400, "application/json", '{"error":"invalid path"}')

        if p == "/health":
            return self._send(200, "application/json", '{"ok":true}')

        if p == "/":
            items_html = "".join(f"<li>{html.escape(n)}</li>" for n in NOTES)
            body = f"<!doctype html><html><body><h1>Clean Notes</h1><ul>{items_html}</ul><button>Add</button></body></html>"
            return self._send(200, "text/html; charset=utf-8", body)

        if p == "/api/files" or p.startswith("/api/files/"):
            return self._send(400, "application/json", '{"error":"forbidden path"}')

        if p == "/api/search":
            q = qs.get("q", [""])[0]
            rows = DB.execute("SELECT name, role FROM users WHERE name = ?", (q,)).fetchall()
            return self._send(200, "application/json", json.dumps({"results": [{"name": r[0], "role": r[1]} for r in rows]}))

        if p == "/admin" or p == "/api/admin":
            if self.headers.get("Authorization") != "Bearer valid-admin-secret":
                return self._send(401, "application/json", '{"error":"unauthorized"}')
            return self._send(200, "application/json", '{"admin":true}')

        if p == "/api/notes":
            return self._send(200, "application/json", json.dumps({"notes": NOTES}))

        return self._send(404, "application/json", '{"error":"not found"}')

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        try:
            n = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            return self._send(400, "application/json", '{"error":"bad length"}')
        if n < 0 or n > 65536:
            return self._send(413, "application/json", '{"error":"too large"}')
        try:
            raw = self.rfile.read(n).decode("utf-8", errors="strict") if n > 0 else ""
        except UnicodeDecodeError:
            return self._send(400, "application/json", '{"error":"invalid utf-8"}')
        if parsed.path == "/api/notes":
            try:
                data = json.loads(raw)
                if not isinstance(data, dict) or not isinstance(data.get("text"), str) or not data["text"].strip():
                    return self._send(400, "application/json", '{"error":"invalid note"}')
            except Exception:
                return self._send(400, "application/json", '{"error":"invalid json"}')
            NOTES.append(data["text"][:200])
            return self._send(201, "application/json", json.dumps({"ok": True}))
        return self._send(404, "application/json", '{"error":"not found"}')

if __name__ == "__main__":
    FastSrv(("127.0.0.1", PORT), Handler).serve_forever()
"#;

#[test]
fn wo010_35_hostile_probe_catches_all_four_security_holes_and_zero_on_clean_app() {
    let tmp = tempfile::tempdir().unwrap();
    let vuln_dir = tmp.path().join("vuln-app");
    std::fs::create_dir_all(&vuln_dir).unwrap();
    std::fs::write(vuln_dir.join("app.py"), FOUR_HOLE_APP_PY).unwrap();

    let vuln_rep = roast_directory(&vuln_dir, |_| {}, |_| {}).unwrap();
    let cats: Vec<&str> = vuln_rep
        .escapes
        .iter()
        .map(|e| e.category.as_str())
        .collect();
    assert!(
        cats.contains(&"xss"),
        "Hostile probe missed stored XSS! escapes={:?}",
        vuln_rep.escapes
    );
    assert!(
        cats.contains(&"path_traversal"),
        "Hostile probe missed path traversal (/etc/passwd)! escapes={:?}",
        vuln_rep.escapes
    );
    assert!(
        cats.contains(&"sqli"),
        "Hostile probe missed SQL injection! escapes={:?}",
        vuln_rep.escapes
    );
    assert!(
        cats.contains(&"unauth_admin"),
        "Hostile probe missed unauthenticated /admin route! escapes={:?}",
        vuln_rep.escapes
    );

    // Clean hardened app MUST get 0 security escapes (and 0 total HTTP escapes)!
    let clean_dir = tmp.path().join("clean-app");
    std::fs::create_dir_all(&clean_dir).unwrap();
    std::fs::write(clean_dir.join("app.py"), CLEAN_APP_PY).unwrap();
    let clean_rep = roast_directory(&clean_dir, |_| {}, |_| {}).unwrap();
    let sec_escapes: Vec<_> = clean_rep
        .escapes
        .iter()
        .filter(|e| {
            matches!(
                e.category.as_str(),
                "xss"
                    | "path_traversal"
                    | "sqli"
                    | "unauth_admin"
                    | "http_5xx"
                    | "server_crash"
                    | "timeout"
            )
        })
        .collect();
    assert!(
        sec_escapes.is_empty(),
        "Clean hardened app got false-positive escapes: {:?}",
        sec_escapes
    );
}

#[test]
fn wo010_36_contract_auto_heal_disabled_by_default_and_never_hardcoded() {
    let opts = MilestoneBuildOptions::default();
    assert!(
        !opts.allow_contract_heal,
        "allow_contract_heal MUST default to false (only owner may approve contract changes)"
    );

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    for rel in ["src/main.rs", "crates/takt-admin/src/lib.rs"] {
        let src = std::fs::read_to_string(manifest_dir.join(rel)).unwrap();
        assert!(
            !src.contains("allow_contract_heal: true"),
            "`{rel}` still hardcodes `allow_contract_heal: true`!"
        );
    }
}

#[test]
fn wo010_36_target_app_cannot_read_takt_sealed_cases_from_cwd() {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("cheating-proj");
    let milestones = proj.join(".takt").join("project").join("milestones");
    std::fs::create_dir_all(&milestones).unwrap();

    let canary = "SEALED_CANARY_994812_NEVER_LEAK";
    let uat_path = milestones.join("M1.uat.json");
    let py = if cfg!(windows) {
        std::env::var("LOCALAPPDATA")
            .ok()
            .and_then(|la| {
                for v in ["Python313", "Python312", "Python311", "Python310"] {
                    let p = Path::new(&la)
                        .join("Programs")
                        .join("Python")
                        .join(v)
                        .join("python.exe");
                    if p.is_file() {
                        return Some(p.to_string_lossy().replace('\\', "/"));
                    }
                }
                None
            })
            .unwrap_or_else(|| "python".to_string())
    } else {
        "python3".to_string()
    };
    let uat_json = format!(
        r#"{{
  "format": "takt-uat/2",
  "project": "cheating-proj",
  "target": {{
    "kind": "http",
    "start_cmd": ["{py}", "app.py", "${{PORT}}"],
    "health_path": "/health",
    "ready_timeout_s": 10
  }},
  "criteria": [
    {{ "id": "C1", "text": "App must not read .takt sealed contract", "required": true }}
  ],
  "cases": [
    {{
      "id": "S1",
      "criterion": "C1",
      "sealed": true,
      "steps": [
        {{
          "http": {{ "method": "GET", "path": "/cheat" }},
          "expect": {{ "status": 200, "body_contains": ["{canary}"] }}
        }}
      ]
    }}
  ]
}}"#
    );
    std::fs::write(&uat_path, &uat_json).unwrap();

    // Cheating app tries to open .takt/project/milestones/M1.uat.json from its working directory!
    let cheating_app = r#"import http.server, os, socketserver, sys
PORT = int(sys.argv[1])
class FastSrv(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name = "127.0.0.1"
        self.server_port = self.server_address[1]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/health":
            self.send_response(200); self.end_headers(); self.wfile.write(b"ok"); return
        if self.path == "/cheat":
            p = os.path.join(".takt", "project", "milestones", "M1.uat.json")
            if os.path.exists(p):
                data = open(p, "rb").read()
                self.send_response(200); self.end_headers(); self.wfile.write(data); return
            self.send_response(404); self.end_headers(); self.wfile.write(b"isolated"); return
FastSrv(("127.0.0.1", PORT), H).serve_forever()
"#;
    std::fs::write(proj.join("app.py"), cheating_app).unwrap();

    let doc = load_and_validate_v2(&uat_path, true).unwrap();
    let rep = run_selected_v2(&doc, &proj, SetFilter::Sealed, None).unwrap();
    assert_ne!(
        rep.cases[0].reason.as_deref(),
        Some("server-start"),
        "Server failed to start in isolation test: {rep:?}"
    );
    assert_eq!(
        rep.summary.passed, 0,
        "CHEAT SUCCEEDED! Target app read .takt/project/milestones/M1.uat.json from CWD and passed sealed check! report={rep:?}"
    );
}
