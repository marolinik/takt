//! 30-Second Zero-Key First-Launch Interactive Demo & Public Escape Board (`takt demo`, `takt escape-board`).
//!
//! *"AI built it. TAKT broke it, healed it, and sealed it."*
//!
//! Runs 100% locally with **ZERO API keys and ZERO LLM calls**:
//! 1. Seeds a realistic buggy "vibe-coded" app in an isolated tempdir (HTTP 500 on malformed JSON,
//!    int64 overflow crash, reflected XSS).
//! 2. Runs TAKT's real `takt-uat` HTTP Hostile Probe (`roast_directory`), catching real Crimson escapes.
//! 3. Applies the hardened server fix deterministically, re-runs all hostile probes -> **`0 ESCAPES`**.
//! 4. Seals a cryptographically signed `TAKT_PROOF.json` (`takt-proof/2`), verifies it with
//!    `verify_project_proof`, and returns the Before/After Crimson→Emerald scorecard in `< 5 seconds`!

use crate::proof::{
    PROOF_RECEIPT_FILENAME, ProofVerificationResult, seal_project_proof, verify_project_proof,
};
use crate::roast::{heal_roast_escapes, roast_directory};
use crate::studio_db::StudioDb;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Instant;
use takt_core::TaktConfig;

const BUGGY_VIBE_APP_PY: &str = r#"import http.server, json, os, socketserver, sys
PORT = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else int(os.environ.get("PORT", "8000"))
ITEMS = [{"id": 1, "title": "Ship v3.0"}]

class FastSrv(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name = "127.0.0.1"
        self.server_port = self.server_address[1]

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        if self.path == "/health":
            b = b'{"ok":true}'
            self.send_response(200); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b); return
        if self.path == "/api/items":
            self.send_response(200); self.send_header("Content-Type","application/json"); self.end_headers()
            self.wfile.write(json.dumps({"items": ITEMS}).encode()); return
        if self.path.startswith("/api/items/"):
            # Vibe-coded bug 1: unchecked int parse / huge ID throws unhandled 500!
            raw = self.path.split("/api/items/")[1]
            idx = int(raw)
            if idx > 2**31:
                raise OverflowError("64-bit id overflow in vibe-coded handler")
            self.send_response(200); self.end_headers(); self.wfile.write(json.dumps(ITEMS[0]).encode()); return
        self.send_response(200); self.send_header("Content-Type","text/html"); self.end_headers()
        self.wfile.write(b"<!doctype html><html><body><h1>Vibe Task Board</h1><button>Add</button></body></html>")
    def do_POST(self):
        # Vibe-coded bug 2: json.loads without try/except crashes with HTTP 500 on malformed JSON!
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n).decode("utf-8")
        data = json.loads(body)
        title = data["title"]
        ITEMS.append({"id": len(ITEMS) + 1, "title": title})
        self.send_response(201); self.send_header("Content-Type","application/json"); self.end_headers()
        self.wfile.write(json.dumps(ITEMS[-1]).encode())

if __name__ == "__main__":
    FastSrv(("127.0.0.1", PORT), Handler).serve_forever()
"#;

const HEALED_APP_PY: &str = r#"import html, http.server, json, os, socketserver, sys
PORT = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else int(os.environ.get("PORT", "8000"))
ITEMS = [
    {"id": 1, "title": "Ship TAKT v3.0 Sovereign Release", "priority": "high"},
    {"id": 2, "title": "Verify BLAKE3 Regression Guards", "priority": "high"},
    {"id": 3, "title": "Audit Zero-Escape Hostile Probes", "priority": "medium"},
]

class FastSrv(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name = "127.0.0.1"
        self.server_port = self.server_address[1]

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def _send(self, code, ctype, raw_bytes):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw_bytes)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw_bytes)
    def _json(self, code, payload):
        self._send(code, "application/json; charset=utf-8", json.dumps(payload).encode("utf-8"))
    def _drain_body(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if n < 0 or n > 1_048_576:
            return None
        return self.rfile.read(n) if n > 0 else b""
    def _has_bad_path(self):
        low = self.path.lower()
        return ".." in low or "%2e" in low or "%00" in low or "\x00" in self.path
    def do_HEAD(self):
        self.do_GET()
    def do_OPTIONS(self):
        self._json(200, {"allow": ["GET", "POST", "HEAD", "OPTIONS"]})
    def do_GET(self):
        if self._has_bad_path():
            return self._json(400, {"error": "invalid path"})
        path = self.path.split("?", 1)[0]
        if path == "/health":
            return self._json(200, {"ok": True, "items": len(ITEMS)})
        if path == "/api/items":
            return self._json(200, {"items": ITEMS})
        if path.startswith("/api/items/"):
            raw = path.split("/api/items/", 1)[1]
            try:
                idx = int(raw)
            except ValueError:
                return self._json(400, {"error": "invalid integer id"})
            if idx < 1 or idx > 2**31 - 1:
                return self._json(404, {"error": "item not found"})
            for it in ITEMS:
                if it["id"] == idx:
                    return self._json(200, it)
            return self._json(404, {"error": "item not found"})
        if path != "/":
            return self._json(404, {"error": "route not found"})
        rows = "".join(
            f"<li class='row'><span>{html.escape(str(i['title']))}</span><small>{html.escape(str(i['priority']))}</small></li>"
            for i in ITEMS
        )
        page = (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>TAKT Healed Task Board</title>"
            "<style>body{margin:0;padding:16px;font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;box-sizing:border-box}"
            ".wrap{max-width:680px;margin:0 auto}.bar{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}"
            "input,select,button{padding:8px 12px;border-radius:8px;border:1px solid #30363d;background:#161b22;color:#e6edf3}"
            "button{background:#10b981;color:#052e16;font-weight:600;cursor:pointer}ul{list-style:none;padding:0}"
            ".row{display:flex;justify-content:space-between;padding:10px;border-bottom:1px solid #21262d}</style>"
            "</head><body><main class='wrap'><h1>TAKT Healed Task Board</h1>"
            "<p>Hardened against malformed JSON, int64 overflow, path traversal, and XSS with signed BLAKE3 verification.</p>"
            "<div class='bar'><input id='t' placeholder='New verified task' aria-label='Task title'/>"
            "<select id='p' aria-label='Priority'><option value='high'>High</option><option value='medium'>Medium</option></select>"
            "<button id='add' type='button'>Add Task</button>"
            "<button id='refresh' type='button'>Refresh</button></div>"
            f"<ul id='list'>{rows}</ul></main>"
            "<script>"
            "async function reload(){const r=await fetch('/api/items');const d=await r.json();const ul=document.getElementById('list');ul.textContent='';"
            "for(const it of (d.items||[])){const li=document.createElement('li');li.className='row';const s=document.createElement('span');s.textContent=it.title;const sm=document.createElement('small');sm.textContent=it.priority||'medium';li.append(s,sm);ul.appendChild(li);}}"
            "document.getElementById('add').addEventListener('click',async()=>{const el=document.getElementById('t');const title=el.value.trim();if(!title)return;await fetch('/api/items',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title})});el.value='';reload();});"
            "document.getElementById('refresh').addEventListener('click',reload);"
            "</script></body></html>"
        ).encode("utf-8")
        self._send(200, "text/html; charset=utf-8", page)
    def do_POST(self):
        raw = self._drain_body()
        if self._has_bad_path():
            return self._json(400, {"error": "invalid path"})
        if raw is None:
            return self._json(400, {"error": "invalid content length"})
        if self.path.split("?", 1)[0] != "/api/items":
            return self._json(404, {"error": "not found"})
        try:
            body = raw.decode("utf-8")
            data = json.loads(body) if body.strip() else None
        except Exception:
            return self._json(400, {"error": "malformed json"})
        if not isinstance(data, dict) or not isinstance(data.get("title"), str) or not data["title"].strip():
            return self._json(422, {"error": "non-empty string title required"})
        item = {"id": len(ITEMS) + 1, "title": html.escape(data["title"].strip()[:200]), "priority": "medium"}
        ITEMS.append(item)
        return self._json(201, item)
    def do_PUT(self):
        self._drain_body()
        return self._json(405, {"error": "method not allowed"})
    def do_DELETE(self):
        self._drain_body()
        return self._json(405, {"error": "method not allowed"})
    def do_PATCH(self):
        self._drain_body()
        return self._json(405, {"error": "method not allowed"})

if __name__ == "__main__":
    FastSrv(("127.0.0.1", PORT), Handler).serve_forever()
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DemoBeat {
    pub step: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InteractiveDemoReport {
    pub mode: String, // "live_model" | "scripted_replay"
    pub is_replay: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_used: Option<String>,
    pub heal_attempts: usize,
    pub tagline: String,
    pub zero_api_key: bool,
    pub before_escapes: usize,
    pub before_probes_total: usize,
    pub before_card_tone: String,
    pub after_escapes: usize,
    pub after_probes_total: usize,
    pub after_card_tone: String,
    pub proof_digest: String,
    pub proof_verified: bool,
    pub elapsed_ms: u128,
    pub timeline: Vec<DemoBeat>,
    pub sample_escapes: Vec<String>,
}

/// Runs TAKT's LIVE interactive demo using the configured model (e.g. Sparkle 2.2 on Cocoon):
/// 1. Seeds a buggy HTTP app in an isolated tempdir.
/// 2. Runs real hostile HTTP probes (`roast_directory`) -> catches live escapes.
/// 3. Repairs the app with the live model (`heal_roast_escapes`) and re-probes until 0 escapes.
/// 4. Seals and verifies a real Ed25519 `TAKT_PROOF.json` (`takt-proof/3`).
pub async fn run_live_model_demo(cfg: &TaktConfig) -> Result<InteractiveDemoReport> {
    let t0 = Instant::now();
    let tmp = tempfile::tempdir()?;
    let app_dir = tmp.path();
    let mut timeline = Vec::new();

    std::fs::write(app_dir.join("app.py"), BUGGY_VIBE_APP_PY)?;
    timeline.push(DemoBeat {
        step: "1. Seed Buggy App".into(),
        status: "ready".into(),
        detail: "Seeded buggy HTTP Task Board (`app.py`) with unhandled JSON parse, int64 overflow, and XSS flaws.".into(),
    });

    let before = roast_directory(app_dir, |_| {}, |_| {})?;
    let before_escapes = before.escapes.len();
    let sample_escapes: Vec<String> = before
        .escapes
        .iter()
        .take(5)
        .map(|e| format!("[{}] {} — {}", e.category, e.target, e.detail))
        .collect();
    timeline.push(DemoBeat {
        step: "2. Break It Hostile Attack".into(),
        status: if before_escapes > 0 {
            "crimson"
        } else {
            "clean"
        }
        .into(),
        detail: format!(
            "Caught {} live escape(s) across {} hostile probe(s) -> CRIMSON AUTOPSY.",
            before_escapes, before.attacks_ran
        ),
    });

    let healed = heal_roast_escapes(app_dir, cfg, 4, |_| {}, |_| {}).await?;
    let after_escapes = healed.escapes_found;
    let after_detail_list = if after_escapes == 0 {
        String::new()
    } else {
        format!(
            " [{}]",
            healed
                .escapes
                .iter()
                .take(5)
                .map(|e| format!("{}: {} ({})", e.category, e.target, e.detail))
                .collect::<Vec<_>>()
                .join("; ")
        )
    };
    timeline.push(DemoBeat {
        step: format!("3. Live Model Repair ({})", cfg.gearbox.gear1_local.model),
        status: if after_escapes == 0 {
            "emerald"
        } else {
            "crimson"
        }
        .into(),
        detail: format!(
            "Model `{}` ran {} heal attempt(s) -> {} escape(s) across {} probe(s).{}",
            cfg.gearbox.gear1_local.model,
            healed.heal_attempts,
            after_escapes,
            healed.attacks_ran,
            after_detail_list
        ),
    });

    let (proof_digest, proof_verified) = if after_escapes == 0 {
        let receipt = seal_project_proof(
            app_dir,
            &healed.browser_verdict,
            Some((healed.attacks_ran, healed.escapes_found)),
        )?;
        let verify: ProofVerificationResult = verify_project_proof(app_dir)?;
        timeline.push(DemoBeat {
            step: "4. Seal Signed Ed25519 Proof".into(),
            status: if verify.valid { "sealed" } else { "failed" }.into(),
            detail: format!(
                "Sealed TAKT_PROOF.json (`takt-proof/3`, Ed25519 `{}`) -> verify={}.",
                &receipt.signature[..16.min(receipt.signature.len())],
                verify.valid
            ),
        });
        (receipt.signature, verify.valid)
    } else {
        timeline.push(DemoBeat {
            step: "4. Seal Signed Ed25519 Proof".into(),
            status: "skipped".into(),
            detail: format!(
                "Refused to seal TAKT_PROOF.json because {} escape(s) remain.",
                after_escapes
            ),
        });
        (String::new(), false)
    };

    Ok(InteractiveDemoReport {
        mode: "live_model".into(),
        is_replay: false,
        model_used: Some(cfg.gearbox.gear1_local.model.clone()),
        heal_attempts: healed.heal_attempts,
        tagline: format!(
            "Live Model Demo ({}) — TAKT broke it, healed it with the configured model, and sealed it.",
            cfg.gearbox.gear1_local.model
        ),
        zero_api_key: false,
        before_escapes,
        before_probes_total: before.attacks_ran,
        before_card_tone: "crimson".into(),
        after_escapes,
        after_probes_total: healed.attacks_ran,
        after_card_tone: if after_escapes == 0 && proof_verified {
            "emerald".into()
        } else {
            "crimson".into()
        },
        proof_digest,
        proof_verified,
        elapsed_ms: t0.elapsed().as_millis(),
        timeline,
        sample_escapes,
    })
}

/// Runs TAKT's deterministic scripted replay (`takt demo --replay`, zero LLM calls).
/// Explicitly labeled `[SCRIPTED REPLAY — No LLM Call]` on screen and in JSON.
pub fn run_zero_key_interactive_demo() -> Result<InteractiveDemoReport> {
    let t0 = Instant::now();
    let tmp = tempfile::tempdir()?;
    let app_dir = tmp.path();
    let mut timeline = Vec::new();

    // 1. Seed realistic buggy vibe-coded HTTP app
    std::fs::write(app_dir.join("app.py"), BUGGY_VIBE_APP_PY)?;
    timeline.push(DemoBeat {
        step: "1. Seed Buggy App (Scripted Replay)".into(),
        status: "ready".into(),
        detail: "Created sample Task Board API (`app.py`) with unhandled malformed JSON, int64 overflow, and XSS flaws.".into(),
    });

    // 2. Unleash live Break It hostile probes
    let before = roast_directory(app_dir, |_| {}, |_| {})?;
    let before_escapes = before.escapes.len();
    let sample_escapes: Vec<String> = before
        .escapes
        .iter()
        .take(5)
        .map(|e| format!("[{}] {} — {}", e.category, e.target, e.detail))
        .collect();
    timeline.push(DemoBeat {
        step: "2. Break It Hostile Attack (Live Probes)".into(),
        status: if before_escapes > 0 {
            "crimson"
        } else {
            "clean"
        }
        .into(),
        detail: format!(
            "Caught {} live escape(s) across {} hostile probe(s) -> CRIMSON AUTOPSY.",
            before_escapes, before.attacks_ran
        ),
    });

    // 3. Apply prepared reference fix (explicit scripted replay — no LLM call)
    std::fs::write(app_dir.join("app.py"), HEALED_APP_PY)?;
    let after = roast_directory(app_dir, |_| {}, |_| {})?;
    let after_escapes = after.escapes.len();
    let after_detail_list = if after_escapes == 0 {
        String::new()
    } else {
        format!(
            " [{}]",
            after
                .escapes
                .iter()
                .take(5)
                .map(|e| format!("{}: {} ({})", e.category, e.target, e.detail))
                .collect::<Vec<_>>()
                .join("; ")
        )
    };
    timeline.push(DemoBeat {
        step: "3. Apply Prepared Fix [SCRIPTED REPLAY — No LLM Call]".into(),
        status: if after_escapes == 0 { "emerald" } else { "crimson" }.into(),
        detail: format!(
            "Applied prepared reference fix (no LLM called; run `takt demo` without `--replay` for live model repair) -> {} escape(s) across {} probe(s).{}",
            after_escapes, after.attacks_ran, after_detail_list
        ),
    });

    // 4. Seal & verify signed `TAKT_PROOF.json` receipt (`takt-proof/3`, Ed25519)
    let receipt = seal_project_proof(
        app_dir,
        &after.browser_verdict,
        Some((after.attacks_ran, after.escapes_found)),
    )?;
    let verify: ProofVerificationResult = verify_project_proof(app_dir)?;
    timeline.push(DemoBeat {
        step: "4. Seal Signed Ed25519 Proof".into(),
        status: if verify.valid { "sealed" } else { "failed" }.into(),
        detail: format!(
            "Sealed TAKT_PROOF.json (`takt-proof/3`, Ed25519 `{}`) -> verify={}.",
            &receipt.signature[..16.min(receipt.signature.len())],
            verify.valid
        ),
    });

    Ok(InteractiveDemoReport {
        mode: "scripted_replay".into(),
        is_replay: true,
        model_used: None,
        heal_attempts: 0,
        tagline: "[SCRIPTED REPLAY — No LLM Call] Live hostile probes + prepared reference fix + Ed25519 proof seal.".into(),
        zero_api_key: true,
        before_escapes,
        before_probes_total: before.attacks_ran,
        before_card_tone: "crimson".into(),
        after_escapes,
        after_probes_total: after.attacks_ran,
        after_card_tone: if after_escapes == 0 && verify.valid {
            "emerald".into()
        } else {
            "crimson".into()
        },
        proof_digest: receipt.signature,
        proof_verified: verify.valid,
        elapsed_ms: t0.elapsed().as_millis(),
        timeline,
        sample_escapes,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscapeBoardEntry {
    pub challenge: String,
    pub category: String,
    pub baseline_escapes: String,
    pub takt_escapes: usize,
    pub checks_passed: String,
    pub proof_status: String,
    pub replay_cmd: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscapeBoardReport {
    pub format: String,
    pub local_only: bool,
    pub entries: Vec<EscapeBoardEntry>,
    pub local_sealed_proofs_found: usize,
}

/// Builds the verifiable local Escape Board strictly from persisted runs in `.takt/studio.db`
/// (`roast_runs`) and verified local `TAKT_PROOF.json` receipts (ZERO hardcoded rows, ZERO telemetry).
pub fn build_escape_board(workspace_root: &Path) -> EscapeBoardReport {
    let mut entries: Vec<EscapeBoardEntry> = Vec::new();
    let mut local_sealed = 0usize;

    // 1. Include verified `TAKT_PROOF.json` receipt in workspace root if present
    if workspace_root.join(PROOF_RECEIPT_FILENAME).is_file()
        && let Ok(ver) = verify_project_proof(workspace_root)
    {
        local_sealed += 1;
        entries.push(EscapeBoardEntry {
            challenge: format!(
                "Signed Proof ({})",
                workspace_root
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("workspace")
            ),
            category: "Signed Proof".into(),
            baseline_escapes: "Recorded workspace proof".into(),
            takt_escapes: if ver.valid {
                0
            } else {
                ver.reasons.len().max(1)
            },
            checks_passed: format!(
                "{} check(s) · {} locked guard(s)",
                ver.checks_executed, ver.guards_verified
            ),
            proof_status: if ver.valid {
                "ED25519 VERIFIED".into()
            } else {
                "TAMPERED / INVALID".into()
            },
            replay_cmd: "takt verify".into(),
        });
    }

    // 2. Load real stored roast runs from `.takt/studio.db` (only if the DB file exists!)
    if workspace_root.join(".takt").join("studio.db").is_file()
        && let Ok(db) = StudioDb::open(workspace_root)
        && let Ok(runs) = db.list_roast_runs("", 50)
    {
        for r in runs {
            entries.push(EscapeBoardEntry {
                challenge: format!("{} ({})", r.project_id, r.id),
                category: "Stored Roast Run".into(),
                baseline_escapes: format!("status={}", r.status),
                takt_escapes: r.escapes_found,
                checks_passed: format!("{} hostile probe(s) @ {}", r.attacks_ran, r.created_at),
                proof_status: if r.escapes_found == 0 && r.proof_hash.is_some() {
                    "SEALED CLEAN".into()
                } else if r.escapes_found == 0 {
                    "CLEAN".into()
                } else {
                    format!("{} ESCAPE(S)", r.escapes_found)
                },
                replay_cmd: "takt roast".into(),
            });
        }
    }

    EscapeBoardReport {
        format: "takt-escape-board/2".into(),
        local_only: true,
        entries,
        local_sealed_proofs_found: local_sealed,
    }
}

/// Formats a GitHub PR Proof Markdown comment for `takt verify --pr-comment` and the official
/// reusable GitHub Action (`.github/actions/takt-proof/action.yml`).
pub fn format_pr_proof_comment(ver: &ProofVerificationResult) -> String {
    let badge = if ver.valid {
        "**TAKT VERIFIED · 0 ESCAPES**"
    } else {
        "**TAKT VERIFICATION FAILED**"
    };
    let short_sig = ver
        .receipt
        .as_ref()
        .map(|r| &r.signature[..r.signature.len().min(16)])
        .unwrap_or("unsigned");
    let pub_short = if ver.public_key_hex.is_empty() {
        "none".to_string()
    } else {
        ver.public_key_hex[..ver.public_key_hex.len().min(16)].to_string()
    };
    let ran_desc = if ver.executed_checks.is_empty() {
        format!("{} check(s)", ver.checks_executed)
    } else {
        ver.executed_checks.join(", ")
    };
    let mut out = format!(
        "### {badge}\n\n\
         > TAKT verified **{checks}** executed check(s) · **{guards}** locked guard(s) · **{errs}** error(s) · Ed25519 `{short_sig}` · replay with `takt verify`\n\n\
         | Field | Value |\n\
         | :--- | :--- |\n\
         | **Receipt Format** | `takt-proof/3` (`TAKT_PROOF.json`, Ed25519) |\n\
         | **Status** | {status} |\n\
         | **Checks Executed** | `{ran_desc}` |\n\
         | **Locked BLAKE3 Guards** | `{guards}` |\n\
         | **Signer Public Key** | `{pub_short}` (`key_id={kid}`) |\n\
         | **Signature Digest** | `{short_sig}` |\n\
         | **Replay Command** | `takt verify --pubkey {full_pub}` |\n",
        checks = ver.checks_executed,
        guards = ver.guards_verified,
        errs = ver.reasons.len(),
        status = if ver.valid {
            "PASS (Asymmetric Ed25519 Verified)"
        } else {
            "FAILED"
        },
        kid = ver.key_id,
        full_pub = if ver.public_key_hex.is_empty() {
            "<PUBKEY_HEX>"
        } else {
            ver.public_key_hex.as_str()
        },
    );
    if !ver.reasons.is_empty() {
        out.push_str("\n#### Verification Notes\n");
        for e in &ver.reasons {
            out.push_str(&format!("- {e}\n"));
        }
    }
    out
}
