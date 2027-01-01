//! WO-010 Item 3.7: Roast auto-detection & live verdict across all 6 real-world app frameworks:
//! 1. Vite + React
//! 2. Next.js
//! 3. TanStack Start
//! 4. FastAPI without `uvicorn.run`
//! 5. Flask on its default port
//! 6. Express API without HTML pages (must get ZERO false `ui_hollow` escapes!)
//!
//! Written fail-first before applying fixes.

use takt_build::{discover_roast_target, roast_directory};

#[test]
fn wo010_37_discovers_vite_nextjs_and_tanstack_start() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Vite + React
    let vite_dir = tmp.path().join("vite-react");
    std::fs::create_dir_all(vite_dir.join("src")).unwrap();
    std::fs::write(
        vite_dir.join("package.json"),
        r#"{"name":"vite-app","scripts":{"dev":"vite","build":"vite build","preview":"vite preview"},"dependencies":{"react":"^19.0.0"},"devDependencies":{"vite":"^6.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        vite_dir.join("index.html"),
        "<!doctype html><html><body><div id=\"root\"></div></body></html>",
    )
    .unwrap();
    let vt = discover_roast_target(&vite_dir).expect("must auto-detect Vite + React");
    assert!(
        vt.stack.contains("vite"),
        "expected vite stack, got {}",
        vt.stack
    );
    assert!(
        vt.ui_path.is_some(),
        "Vite+React with index.html should have ui_path"
    );

    // 2. Next.js (App Router API route)
    let next_dir = tmp.path().join("next-app");
    std::fs::create_dir_all(next_dir.join("app/api/health")).unwrap();
    std::fs::write(
        next_dir.join("package.json"),
        r#"{"name":"next-app","scripts":{"dev":"next dev","start":"next start"},"dependencies":{"next":"^15.0.0","react":"^19.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        next_dir.join("app/api/health/route.ts"),
        "export async function GET() { return Response.json({ ok: true }); }\n",
    )
    .unwrap();
    let nt = discover_roast_target(&next_dir).expect("must auto-detect Next.js");
    assert!(
        nt.stack.contains("next"),
        "expected nextjs stack, got {}",
        nt.stack
    );
    assert!(
        nt.discovered_routes
            .iter()
            .any(|(m, p)| m == "GET" && p == "/api/health"),
        "expected Next.js App Router route /api/health, got {:?}",
        nt.discovered_routes
    );

    // 3. TanStack Start
    let ts_dir = tmp.path().join("tanstack-start");
    std::fs::create_dir_all(ts_dir.join("src/routes")).unwrap();
    std::fs::write(
        ts_dir.join("package.json"),
        r#"{"name":"lovable-start","scripts":{"dev":"vite dev","start":"node .output/server/index.mjs"},"dependencies":{"@tanstack/react-start":"^1.0.0","react":"^19.0.0"}}"#,
    )
    .unwrap();
    let tt = discover_roast_target(&ts_dir).expect("must auto-detect TanStack Start");
    assert!(
        tt.stack.contains("tanstack"),
        "expected tanstack-start stack, got {}",
        tt.stack
    );
}

#[test]
fn wo010_37_discovers_fastapi_without_uvicorn_run_and_flask_default_port() {
    let tmp = tempfile::tempdir().unwrap();

    // 4. FastAPI without `uvicorn.run`
    let fa_dir = tmp.path().join("fastapi-no-main");
    std::fs::create_dir_all(&fa_dir).unwrap();
    std::fs::write(
        fa_dir.join("main.py"),
        "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/health')\ndef health():\n    return {'ok': True}\n",
    )
    .unwrap();
    let fat = discover_roast_target(&fa_dir).expect("must detect FastAPI without uvicorn.run");
    let joined_fa = fat.start_cmd.join(" ");
    assert!(
        joined_fa.contains("uvicorn")
            && joined_fa.contains("main:app")
            && joined_fa.contains("${PORT}"),
        "FastAPI without uvicorn.run must launch via uvicorn main:app --port ${{PORT}}, got: {joined_fa}"
    );
    assert!(
        fat.ui_path.is_none(),
        "JSON-only FastAPI API must not set ui_path"
    );

    // 5. Flask with default port (`app.run()` ignoring PORT)
    let fl_dir = tmp.path().join("flask-default");
    std::fs::create_dir_all(&fl_dir).unwrap();
    std::fs::write(
        fl_dir.join("app.py"),
        "from flask import Flask, jsonify\napp = Flask(__name__)\n\n@app.route('/health')\ndef health():\n    return jsonify(ok=True)\n\nif __name__ == '__main__':\n    app.run()\n",
    )
    .unwrap();
    let flt = discover_roast_target(&fl_dir).expect("must detect Flask app");
    let joined_fl = flt.start_cmd.join(" ");
    assert!(
        joined_fl.contains("flask") && joined_fl.contains("${PORT}"),
        "Flask app must launch bound to ${{PORT}} (not hardcoded 5000), got: {joined_fl}"
    );
    assert!(
        flt.ui_path.is_none(),
        "JSON-only Flask API must not set ui_path"
    );
}

#[test]
fn wo010_37_express_json_api_without_html_gets_zero_hollow_ui_escapes() {
    let tmp = tempfile::tempdir().unwrap();
    let api_dir = tmp.path().join("express-json-api");
    std::fs::create_dir_all(&api_dir).unwrap();

    // Pure JSON Node/Express-style API server (using built-in http so test has 0 npm install deps)
    // returning JSON on /health and /api/items, with NO HTML pages!
    std::fs::write(
        api_dir.join("package.json"),
        r#"{"name":"express-json-api","main":"server.js","scripts":{"start":"node server.js"},"dependencies":{"express":"^4.19.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        api_dir.join("server.js"),
        r#"const http = require('http');
const port = Number(process.env.PORT || 3000);
const items = [{ id: 1, name: 'alpha' }];
// Route declarations matching Express patterns:
// app.get('/health', ...)
// app.get('/api/items', ...)
// app.post('/api/items', ...)
const srv = http.createServer((req, res) => {
  const url = (req.url || '/').split('?')[0];
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (req.url.includes('..') || req.url.toLowerCase().includes('%2e') || req.url.toLowerCase().includes('%00')) {
    res.statusCode = 400; return res.end(JSON.stringify({ error: 'bad path' }));
  }
  if (req.method === 'GET' && url === '/health') {
    res.statusCode = 200; return res.end(JSON.stringify({ ok: true }));
  }
  if (req.method === 'GET' && url === '/api/items') {
    res.statusCode = 200; return res.end(JSON.stringify({ items }));
  }
  if (req.method === 'POST' && url === '/api/items') {
    let raw = '';
    req.on('data', c => raw += c);
    req.on('end', () => {
      try {
        const j = JSON.parse(raw);
        if (!j || typeof j !== 'object' || typeof j.title !== 'string') {
          res.statusCode = 400; return res.end(JSON.stringify({ error: 'invalid' }));
        }
        items.push({ id: items.length + 1, name: j.title.slice(0, 80) });
        res.statusCode = 201; return res.end(JSON.stringify({ ok: true }));
      } catch {
        res.statusCode = 400; return res.end(JSON.stringify({ error: 'bad json' }));
      }
    });
    return;
  }
  res.statusCode = 404; res.end(JSON.stringify({ error: 'not found' }));
});
srv.listen(port, '127.0.0.1');
"#,
    )
    .unwrap();

    let target = discover_roast_target(&api_dir).expect("must detect Express JSON API");
    assert!(
        target.ui_path.is_none(),
        "Express JSON API with no HTML pages MUST have ui_path=None, got {:?}",
        target.ui_path
    );

    let rep =
        roast_directory(&api_dir, |_| {}, |_| {}).expect("roast must succeed on Express JSON API");
    let hollow: Vec<_> = rep
        .escapes
        .iter()
        .filter(|e| e.category == "ui_hollow")
        .collect();
    assert!(
        hollow.is_empty(),
        "Express JSON API got false hollow UI escapes: {hollow:?}"
    );
    assert_eq!(
        rep.escapes_found, 0,
        "Clean Express JSON API should have 0 escapes, got {:?}",
        rep.escapes
    );
    assert_eq!(rep.browser_verdict, "NOT_APPLICABLE");
}

#[test]
fn wo010_37_live_fastapi_without_uvicorn_run_and_json_root_with_stray_html_and_node_modules() {
    let tmp = tempfile::tempdir().unwrap();

    // A. Live FastAPI app without `uvicorn.run` (run when uvicorn + fastapi are available)
    let fa_dir = tmp.path().join("live-fastapi");
    std::fs::create_dir_all(&fa_dir).unwrap();
    std::fs::write(
        fa_dir.join("main.py"),
        r#"from fastapi import FastAPI
app = FastAPI()

@app.get("/health")
def health():
    return {"ok": True}

@app.get("/api/ping")
def ping():
    return {"pong": 1}
"#,
    )
    .unwrap();
    let target = discover_roast_target(&fa_dir).expect("detect FastAPI");
    let py = &target.start_cmd[0];
    let has_fa = std::process::Command::new(py)
        .args(["-c", "import fastapi, uvicorn"])
        .status()
        .is_ok_and(|s| s.success());
    if has_fa {
        let rep = roast_directory(&fa_dir, |_| {}, |_| {})
            .expect("live FastAPI without uvicorn.run must boot and roast cleanly");
        assert_eq!(
            rep.escapes_found, 0,
            "Clean FastAPI app should have 0 escapes, got {:?}",
            rep.escapes
        );
        assert_eq!(rep.browser_verdict, "NOT_APPLICABLE");
        assert!(rep.attacks_ran > 0);
    }

    // B. Node API with `node_modules` dependency + stray `docs/readme.html` serving JSON on `/`
    let nm_dir = tmp.path().join("node-nm-api");
    std::fs::create_dir_all(nm_dir.join("node_modules/myhelper")).unwrap();
    std::fs::create_dir_all(nm_dir.join("docs")).unwrap();
    std::fs::write(
        nm_dir.join("docs/readme.html"),
        "<html><body>docs only</body></html>",
    )
    .unwrap();
    std::fs::write(
        nm_dir.join("node_modules/myhelper/index.js"),
        "module.exports = { tag: 'ok-from-nm' };\n",
    )
    .unwrap();
    std::fs::write(
        nm_dir.join("package.json"),
        r#"{"name":"node-nm-api","main":"server.js","dependencies":{"express":"^4.19.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        nm_dir.join("server.js"),
        r#"const http = require('http');
const helper = require('myhelper');
const port = Number(process.env.PORT || 3000);
// app.get('/', ...)
// app.get('/health', ...)
http.createServer((req, res) => {
  const url = (req.url || '/').split('?')[0];
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (req.url.includes('..') || req.url.toLowerCase().includes('%2e')) {
    res.statusCode = 400; return res.end('{"error":"bad"}');
  }
  if (url === '/' || url === '/health') {
    res.statusCode = 200; return res.end(JSON.stringify({ ok: true, tag: helper.tag }));
  }
  res.statusCode = 404; res.end('{"error":"not found"}');
}).listen(port, '127.0.0.1');
"#,
    )
    .unwrap();
    let rep_nm = roast_directory(&nm_dir, |_| {}, |_| {})
        .expect("Node API with node_modules and JSON root must roast cleanly");
    assert_eq!(rep_nm.browser_verdict, "NOT_APPLICABLE");
    assert_eq!(
        rep_nm.escapes_found, 0,
        "JSON API with stray HTML must not get hollow UI escapes: {:?}",
        rep_nm.escapes
    );
    // Verify TempDir cleanup never touched real project node_modules!
    assert!(
        nm_dir.join("node_modules/myhelper/index.js").is_file(),
        "staging cleanup must never delete real project node_modules!"
    );
}
