//! TAKT v2 Self-Healing Autonomous Recovery Loop integration laws:
//! - Law SH-1: Server stderr traceback capture + Monotonic Best-Attempt Ratchet (restores best
//!   snapshot on regression) + Thrash Detection -> Clean-Context Root-Cause Analyst -> Convergence
//!   + Project Scar Memory persistence.
//! - Law SH-2: Strict Independent Contract Audit heals objective contract defects on unlocked
//!   milestones while preserving visible + sealed coverage, AND refuses regeneration once locked.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use takt_build::{
    LiveLogEvent, MilestoneBuildOptions, StackProfile, add_milestone, build_milestone_self_healing,
    init_project, load_project_scars, regenerate_milestone_uat_with_llm,
};
use takt_core::{ProviderKind, TaktConfig};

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

struct MockOpenAiServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockOpenAiServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&str, &str) -> String + Send + Sync + 'static,
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind mock llm");
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 8192];
                        let mut header_end = None;
                        let mut content_len = 0usize;
                        loop {
                            match stream.read(&mut tmp) {
                                Ok(0) => break,
                                Ok(n) => {
                                    buf.extend_from_slice(&tmp[..n]);
                                    if header_end.is_none()
                                        && let Some(pos) =
                                            buf.windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        header_end = Some(pos + 4);
                                        let hdr = String::from_utf8_lossy(&buf[..pos]);
                                        for line in hdr.lines() {
                                            if let Some((k, v)) = line.split_once(':')
                                                && k.trim().eq_ignore_ascii_case("content-length")
                                            {
                                                content_len = v.trim().parse().unwrap_or(0);
                                            }
                                        }
                                    }
                                    if let Some(he) = header_end
                                        && buf.len() >= he + content_len
                                    {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        let body_slice = header_end
                            .map(|he| &buf[he..buf.len().min(he + content_len)])
                            .unwrap_or(&[]);
                        let req_json: serde_json::Value =
                            serde_json::from_slice(body_slice).unwrap_or_default();
                        let sys = req_json["messages"]
                            .as_array()
                            .and_then(|a| a.first())
                            .and_then(|m| m["content"].as_str())
                            .unwrap_or("");
                        let usr = req_json["messages"]
                            .as_array()
                            .and_then(|a| a.last())
                            .and_then(|m| m["content"].as_str())
                            .unwrap_or("");

                        let content = handler(sys, usr);
                        let resp_json = serde_json::json!({
                            "id": "mock-chat-1",
                            "object": "chat.completion",
                            "model": "mock-selfheal",
                            "choices": [{
                                "index": 0,
                                "message": { "role": "assistant", "content": content },
                                "finish_reason": "stop"
                            }],
                            "usage": { "prompt_tokens": 50, "completion_tokens": 50, "total_tokens": 100 }
                        })
                        .to_string();
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_json.len(),
                            resp_json
                        );
                        let _ = stream.write_all(http.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            port,
            stop,
            handle: Some(handle),
        }
    }

    fn config(&self) -> TaktConfig {
        let mut cfg = TaktConfig::default();
        cfg.general.sovereign = true;
        cfg.gearbox.gear1_local.provider = ProviderKind::OpenAiCompat;
        cfg.gearbox.gear1_local.endpoint = format!("http://127.0.0.1:{}/v1", self.port);
        cfg.gearbox.gear1_local.model = "mock-selfheal".into();
        cfg.build.analyst = "gear1_local".into();
        cfg.build.builder = "gear1_local".into();
        cfg
    }
}

impl Drop for MockOpenAiServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

const GOOD_SERVER_PY: &str = r#"import http.server, json, os, sqlite3, sys

PORT = int(sys.argv[1])
DB = os.environ["DB_PATH"]

def init_db():
    con = sqlite3.connect(DB)
    con.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)")
    con.commit()
    con.close()

init_db()

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_j(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if p == "/health":
            self.send_j(200, {"ok": True}); return
        if p == "/api/items":
            con = sqlite3.connect(DB)
            rows = [{"id": r[0], "name": r[1]} for r in con.execute("SELECT id, name FROM items ORDER BY id")]
            con.close()
            self.send_j(200, rows); return
        self.send_j(404, {"error": "not found"})
    def do_POST(self):
        p = self.path.split("?", 1)[0]
        if p != "/api/items":
            self.send_j(404, {"error": "not found"}); return
        try:
            n = int(self.headers.get("Content-Length", "0") or "0")
            body = json.loads(self.rfile.read(n).decode() or "{}")
        except Exception:
            self.send_j(400, {"error": "bad json"}); return
        if not isinstance(body, dict) or not isinstance(body.get("name"), str) or not body["name"].strip():
            self.send_j(400, {"error": "bad name"}); return
        con = sqlite3.connect(DB)
        cur = con.execute("INSERT INTO items(name) VALUES (?)", (body["name"].strip(),))
        nid = cur.lastrowid
        con.commit()
        con.close()
        self.send_j(201, {"id": nid, "name": body["name"].strip()})

import socketserver as _ss
_ss.ThreadingTCPServer.allow_reuse_address = True
_ss.ThreadingTCPServer(("127.0.0.1", PORT), H).serve_forever()
"#;

const PARTIAL_SERVER_PY: &str = r#"import http.server, json, sys

PORT = int(sys.argv[1])

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_j(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        if self.path == "/health":
            self.send_j(200, {"ok": True}); return
        self.send_j(404, {"error": "missing items route"})
    def do_POST(self):
        self.send_j(404, {"error": "missing items route"})

import socketserver as _ss
_ss.ThreadingTCPServer.allow_reuse_address = True
_ss.ThreadingTCPServer(("127.0.0.1", PORT), H).serve_forever()
"#;

#[tokio::test]
async fn s1_self_heal_captures_stderr_ratchets_regressions_diagnoses_thrash_and_converges() {
    let builder_turn = Arc::new(AtomicUsize::new(0));
    let saw_stderr_in_prompt = Arc::new(AtomicBool::new(false));
    let saw_diagnosis_in_prompt = Arc::new(AtomicBool::new(false));
    let bt = Arc::clone(&builder_turn);
    let ss = Arc::clone(&saw_stderr_in_prompt);
    let sd = Arc::clone(&saw_diagnosis_in_prompt);

    let mock = MockOpenAiServer::start(move |sys, usr| {
        if sys.contains("senior debugging architect") {
            return "1. ROOT CAUSE: /api/items GET/POST routes are missing.\n2. Previous patch did not implement SQLite persistence.\n3. FIX PLAN: Implement /api/items with sqlite3 table.".to_string();
        }
        let n = bt.fetch_add(1, Ordering::SeqCst) + 1;
        if usr.contains("SyntaxError") {
            ss.store(true, Ordering::SeqCst);
        }
        if usr.contains("Root-Cause Diagnosis") {
            sd.store(true, Ordering::SeqCst);
        }
        match n {
            // Attempt 1: SyntaxError -> must capture Python stderr!
            1 => {
                "=== FILE: app.py ===\ndef broken_syntax(:\n    pass\n=== END FILE ===".to_string()
            }
            // Attempt 2: Partial working server (/health works, /api/items returns 404) -> best snapshot!
            2 => format!("=== FILE: app.py ===\n{PARTIAL_SERVER_PY}\n=== END FILE ==="),
            // Attempt 3: Regression (breaks startup!) -> ratchet MUST restore Attempt 2!
            3 => "=== FILE: app.py ===\nraise RuntimeError('regression_boom')\n=== END FILE ==="
                .to_string(),
            // Attempt 4: Still missing /api/items (triggers thrash -> Root-Cause Analyst!)
            4 => format!("=== FILE: app.py ===\n{PARTIAL_SERVER_PY}\n=== END FILE ==="),
            // Attempt 5: Receives Root-Cause Diagnosis and converges to green!
            _ => format!("=== FILE: app.py ===\n{GOOD_SERVER_PY}\n=== END FILE ==="),
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let proj_dir = tmp.path().join("selfheal-demo");
    std::fs::create_dir_all(&proj_dir).unwrap();
    init_project(
        &proj_dir,
        "selfheal-demo",
        StackProfile::PythonFastapi,
        "Item tracker",
    )
    .unwrap();

    let uat_path = tmp.path().join("m1.uat.json");
    let uat = serde_json::json!({
        "format": "takt-uat/2",
        "project": "selfheal-demo",
        "target": {
            "kind": "http",
            "start_cmd": [python_cmd(), "app.py", "${PORT}"],
            "health_path": "/health",
            "ready_timeout_s": 10,
            "env": { "DB_PATH": "${WORKDIR}/items.sqlite" }
        },
        "criteria": [
            { "id": "AC-1", "text": "Health endpoint returns 200." },
            { "id": "AC-2", "text": "Items can be created and survive restart." }
        ],
        "cases": [
            {
                "id": "AC-1.v1",
                "criterion": "AC-1",
                "sealed": false,
                "steps": [{ "http": { "method": "GET", "path": "/health" }, "expect": { "status": 200 } }]
            },
            {
                "id": "AC-1.s1",
                "criterion": "AC-1",
                "sealed": true,
                "steps": [{ "http": { "method": "GET", "path": "/health" }, "expect": { "status": 200, "json_contains": { "ok": true } } }]
            },
            {
                "id": "AC-2.v1",
                "criterion": "AC-2",
                "sealed": false,
                "steps": [
                    { "http": { "method": "POST", "path": "/api/items", "json": { "name": "Alpha" } }, "expect": { "status": 201 } },
                    { "restart": true },
                    { "http": { "method": "GET", "path": "/api/items" }, "expect": { "status": 200, "json_paths": { "$.length": { "min_len": 1 } } } }
                ]
            },
            {
                "id": "AC-2.s1",
                "criterion": "AC-2",
                "sealed": true,
                "steps": [
                    { "http": { "method": "POST", "path": "/api/items", "json": { "name": "Beta" } }, "expect": { "status": 201 } },
                    { "restart": true },
                    { "http": { "method": "GET", "path": "/api/items" }, "expect": { "status": 200, "json_paths": { "$": { "min_len": 1 } } } }
                ]
            }
        ]
    });
    std::fs::write(&uat_path, serde_json::to_string_pretty(&uat).unwrap()).unwrap();
    add_milestone(
        &proj_dir,
        "M1",
        "Items API",
        "Health + items CRUD with SQLite",
        vec![],
        Some(&uat_path),
    )
    .unwrap();

    let events: Arc<Mutex<Vec<LiveLogEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let ev_cb = Arc::clone(&events);
    let cfg = mock.config();
    let opts = MilestoneBuildOptions {
        max_attempts: 8,
        run_probe: true,
        allow_contract_heal: false,
        ..Default::default()
    };

    let rep = build_milestone_self_healing(&proj_dir, "M1", &cfg, opts, &move |ev| {
        ev_cb.lock().unwrap().push(ev);
    })
    .await
    .unwrap();

    assert!(
        rep.accepted,
        "self-healing loop must converge and accept M1"
    );
    assert_eq!(rep.attempts, 5);
    assert!(
        saw_stderr_in_prompt.load(Ordering::SeqCst),
        "server stderr SyntaxError must reach repair prompt"
    );
    assert!(
        saw_diagnosis_in_prompt.load(Ordering::SeqCst),
        "Root-Cause Analyst diagnosis must reach builder after thrash"
    );

    let stages: Vec<String> = events
        .lock()
        .unwrap()
        .iter()
        .map(|e| e.stage.clone())
        .collect();
    assert!(
        stages.contains(&"ratchet".to_string()),
        "expected ratchet restore event: {stages:?}"
    );
    assert!(
        stages.contains(&"diagnose".to_string()),
        "expected root-cause diagnose event: {stages:?}"
    );

    let scars = load_project_scars(&proj_dir);
    assert!(
        !scars.is_empty(),
        "self-heal resolution must persist project scar"
    );

    // Once M1 is ACCEPTED & GUARD LOCKED, regenerating its contract MUST be refused!
    let regen_err = regenerate_milestone_uat_with_llm(&proj_dir, "M1", &cfg, None, &|_| {}).await;
    assert!(
        regen_err.is_err(),
        "cannot regenerate contract of locked milestone"
    );
}

#[tokio::test]
async fn s2_self_heal_contract_audit_heals_broken_unlocked_contract_without_weakening_coverage() {
    let py = python_cmd().to_string();
    let mock = MockOpenAiServer::start(move |sys, _usr| {
        if sys.contains("senior debugging architect") {
            return "The server serves /api/items per ARCHITECTURE.md, but contract calls /api/wrong.".to_string();
        }
        if sys.contains("QA Contract Auditor") {
            return serde_json::json!({
                "verdict": "contract_bug",
                "reason": "Contract called /api/wrong instead of /api/items specified in ARCHITECTURE.md",
                "fixed_uat": {
                    "format": "takt-uat/2",
                    "project": "contract-heal-demo",
                    "target": {
                        "kind": "http",
                        "start_cmd": [py, "app.py", "${PORT}"],
                        "health_path": "/health",
                        "ready_timeout_s": 10,
                        "env": { "DB_PATH": "${WORKDIR}/items.sqlite" }
                    },
                    "criteria": [
                        { "id": "AC-1", "text": "Items API persists across restarts." }
                    ],
                    "cases": [
                        {
                            "id": "AC-1.v1",
                            "criterion": "AC-1",
                            "sealed": false,
                            "steps": [
                                { "http": { "method": "POST", "path": "/api/items", "json": { "name": "Ok" } }, "expect": { "status": 201 } },
                                { "http": { "method": "GET", "path": "/api/items" }, "expect": { "status": 200, "json_paths": { "$.length": { "min_len": 1 } } } }
                            ]
                        },
                        {
                            "id": "AC-1.s1",
                            "criterion": "AC-1",
                            "sealed": true,
                            "steps": [
                                { "http": { "method": "POST", "path": "/api/items", "json": { "name": "Persist" } }, "expect": { "status": 201 } },
                                { "restart": true },
                                { "http": { "method": "GET", "path": "/api/items" }, "expect": { "status": 200, "json_paths": { "$.length": { "min_len": 1 } } } }
                            ]
                        }
                    ]
                }
            })
            .to_string();
        }
        format!("=== FILE: app.py ===\n{GOOD_SERVER_PY}\n=== END FILE ===")
    });

    let tmp = tempfile::tempdir().unwrap();
    let proj_dir = tmp.path().join("contract-heal-demo");
    std::fs::create_dir_all(&proj_dir).unwrap();
    init_project(
        &proj_dir,
        "contract-heal-demo",
        StackProfile::PythonFastapi,
        "Items API at /api/items",
    )
    .unwrap();

    // Deliberately broken unlocked contract calling `/api/wrong`
    let bad_uat_path = tmp.path().join("bad_m1.uat.json");
    let bad_uat = serde_json::json!({
        "format": "takt-uat/2",
        "project": "contract-heal-demo",
        "target": {
            "kind": "http",
            "start_cmd": [python_cmd(), "app.py", "${PORT}"],
            "health_path": "/health",
            "ready_timeout_s": 10,
            "env": { "DB_PATH": "${WORKDIR}/items.sqlite" }
        },
        "criteria": [
            { "id": "AC-1", "text": "Items API persists across restarts." }
        ],
        "cases": [
            {
                "id": "AC-1.v1",
                "criterion": "AC-1",
                "sealed": false,
                "steps": [{ "http": { "method": "GET", "path": "/api/wrong" }, "expect": { "status": 200 } }]
            },
            {
                "id": "AC-1.s1",
                "criterion": "AC-1",
                "sealed": true,
                "steps": [{ "http": { "method": "GET", "path": "/api/wrong" }, "expect": { "status": 200 } }]
            }
        ]
    });
    std::fs::write(
        &bad_uat_path,
        serde_json::to_string_pretty(&bad_uat).unwrap(),
    )
    .unwrap();
    add_milestone(
        &proj_dir,
        "M1",
        "Items API",
        "Serve /api/items",
        vec![],
        Some(&bad_uat_path),
    )
    .unwrap();

    let cfg = mock.config();
    let opts = MilestoneBuildOptions {
        max_attempts: 6,
        run_probe: true,
        allow_contract_heal: true,
        ..Default::default()
    };
    let rep = build_milestone_self_healing(&proj_dir, "M1", &cfg, opts, &|_| {})
        .await
        .unwrap();

    assert!(
        rep.accepted,
        "M1 should accept immediately after contract audit heals /api/wrong -> /api/items"
    );
    assert!(rep.contract_healed, "contract_healed flag must be true");
}
