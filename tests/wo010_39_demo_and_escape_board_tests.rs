//! WO-010 Item 3.9: `takt demo` repairs with a live model (or explicitly declares `--replay`
//! scripted replay), and `build_escape_board` builds strictly from stored local runs / verified
//! proofs with ZERO hardcoded rows!
//! Written fail-first before applying Item 3.9 fixes.

use std::process::Command;
use takt_build::{RoastRunRecord, StudioDb, build_escape_board, seal_project_proof};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn takt_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_takt"))
}

#[test]
fn wo010_39_escape_board_has_zero_hardcoded_rows_and_builds_from_stored_runs() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Fresh empty workspace MUST have 0 entries (ZERO hardcoded fabricated leaderboard rows!)
    let empty_board = build_escape_board(tmp.path());
    assert!(
        empty_board.entries.is_empty(),
        "empty workspace EscapeBoard must have 0 hardcoded rows, got {} rows: {:?}",
        empty_board.entries.len(),
        empty_board.entries
    );

    // 2. Persisted StudioDb roast run + verified TAKT_PROOF.json appear strictly from real storage
    let db = StudioDb::open(tmp.path()).unwrap();
    db.save_roast_run(RoastRunRecord {
        id: "roast-real-1".into(),
        project_id: "real-app".into(),
        status: "clean".into(),
        escapes_found: 0,
        attacks_ran: 42,
        report_json: serde_json::json!({"browser_verdict": "NOT_APPLICABLE"}),
        proof_hash: Some("deadbeef12345678".into()),
        created_at: "2026-12-31T12:00:00Z".into(),
    })
    .unwrap();
    std::fs::write(tmp.path().join("app.py"), "print('ok')\n").unwrap();
    let _ = seal_project_proof(tmp.path(), "NOT_APPLICABLE", Some((42, 0))).unwrap();

    let populated = build_escape_board(tmp.path());
    assert_eq!(populated.local_sealed_proofs_found, 1);
    assert!(
        populated.entries.len() >= 2,
        "expected both stored roast run and verified proof on board, got {:?}",
        populated.entries
    );
    assert!(
        populated
            .entries
            .iter()
            .any(|e| e.challenge.contains("real-app") && e.checks_passed.contains("42")),
        "stored roast run missing from EscapeBoard: {:?}",
        populated.entries
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wo010_39_demo_repairs_with_live_model_and_replay_is_explicitly_labeled() {
    // 1. `--replay` must be explicitly labeled as a scripted replay (no LLM call)
    let rep_out = takt_bin()
        .args(["demo", "--replay", "--json"])
        .output()
        .unwrap();
    assert!(
        rep_out.status.success(),
        "`takt demo --replay --json` failed: {}",
        String::from_utf8_lossy(&rep_out.stderr)
    );
    let rep_v: serde_json::Value = serde_json::from_slice(&rep_out.stdout).unwrap();
    assert_eq!(rep_v["mode"].as_str(), Some("scripted_replay"));
    assert_eq!(rep_v["is_replay"].as_bool(), Some(true));

    // 2. Default `takt demo --json` MUST call the live configured LLM to repair the broken app!
    let healed_py = r#"import html, http.server, json, os, socketserver, sys
PORT = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else int(os.environ.get("PORT", "8000"))
ITEMS = [{"id": 1, "title": "Verified Task"}]
class FastSrv(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _json(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type","application/json"); self.send_header("X-Content-Type-Options","nosniff"); self.send_header("Content-Length",str(len(b))); self.end_headers()
        if self.command != "HEAD": self.wfile.write(b)
    def _bad(self):
        l = self.path.lower()
        return ".." in l or "%2e" in l or "%00" in l or "\x00" in self.path
    def do_HEAD(self): self.do_GET()
    def do_GET(self):
        if self._bad(): return self._json(400, {"error":"bad"})
        p = self.path.split("?",1)[0]
        if p == "/health": return self._json(200, {"ok": True})
        if p == "/api/items": return self._json(200, {"items": ITEMS})
        if p.startswith("/api/items/"):
            try: i = int(p.split("/api/items/",1)[1])
            except ValueError: return self._json(400, {"error":"bad id"})
            for it in ITEMS:
                if it["id"] == i: return self._json(200, it)
            return self._json(404, {"error":"not found"})
        if p == "/": return self._json(200, {"ok": True, "service": "task-api"})
        return self._json(404, {"error":"not found"})
    def do_POST(self):
        if self._bad(): return self._json(400, {"error":"bad"})
        try: n = int(self.headers.get("Content-Length","0"))
        except ValueError: return self._json(400, {"error":"bad len"})
        if n < 0 or n > 65536: return self._json(400, {"error":"bad len"})
        raw = self.rfile.read(n) if n > 0 else b""
        if self.path.split("?",1)[0] != "/api/items": return self._json(404, {"error":"not found"})
        try: data = json.loads(raw.decode("utf-8"))
        except Exception: return self._json(400, {"error":"bad json"})
        if not isinstance(data, dict) or not isinstance(data.get("title"), str) or not data["title"].strip():
            return self._json(422, {"error":"invalid title"})
        it = {"id": len(ITEMS)+1, "title": html.escape(data["title"].strip()[:120])}
        ITEMS.append(it); return self._json(201, it)
if __name__ == "__main__":
    FastSrv(("127.0.0.1", PORT), Handler).serve_forever()
"#;

    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_bg = calls.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 32768];
            let _ = sock.read(&mut buf).await;
            calls_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let body = serde_json::json!({
                "id": "demo-heal-1",
                "model": "Kvark-Sparkle-2.2-35B-A3B-UD-Q4_K_XL",
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": format!("=== FILE: app.py ===\n{healed_py}\n=== END FILE ===")
                    },
                    "finish_reason": "stop"
                }],
                "usage": {"prompt_tokens": 500, "completion_tokens": 350}
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let tmp_home = tempfile::tempdir().unwrap();
    let live_out = takt_bin()
        .env("TAKT_HOME", tmp_home.path())
        .env("TAKT_ENDPOINT", format!("http://127.0.0.1:{port}/v1"))
        .env("TAKT_MODEL", "Kvark-Sparkle-2.2-35B-A3B-UD-Q4_K_XL")
        .args(["demo", "--json"])
        .output()
        .unwrap();
    assert!(
        live_out.status.success(),
        "`takt demo --json` live model heal failed: {}",
        String::from_utf8_lossy(&live_out.stderr)
    );
    let lv: serde_json::Value = serde_json::from_slice(&live_out.stdout).unwrap();
    assert_eq!(lv["mode"].as_str(), Some("live_model"));
    assert_eq!(lv["is_replay"].as_bool(), Some(false));
    assert!(
        calls.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "live `takt demo` did NOT call the configured LLM!"
    );
    assert!(lv["before_escapes"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(lv["after_escapes"].as_u64(), Some(0));
    assert_eq!(lv["proof_verified"].as_bool(), Some(true));

    srv.abort();
}
