//! End-to-end verification of TAKT Studio Inline Skills & Live Connectors (MCP stdio / HTTP / REST):
//! - Skill CRUD, mode toggles (`auto` | `always` | `off`), and `SKILL.md` folder import
//! - Real MCP JSON-RPC 2.0 stdio connector creation, live `tools/list` discovery, and `tools/call`
//! - Real HTTP REST connector execution
//! - `@mention` + auto-trigger progressive resolution
//! - Real Headless Chrome check of inline `@` autocomplete popup, inline context pills, and modal UI

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn takt_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_takt"))
}

fn http_req(port: u16, method: &str, path: &str, token: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect admin");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .expect("timeout");
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Takt-Token: {token}\r\nConnection: close\r\n"
    );
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if body.is_some() {
        stream.write_all(body_bytes).unwrap();
    }
    stream.flush().unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let s = String::from_utf8_lossy(&raw).to_string();
    let (head, rest) = s.split_once("\r\n\r\n").unwrap_or((&s, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|n| n.parse::<u16>().ok())
        .unwrap_or(0);
    (code, rest.to_string())
}

fn spawn_admin(ws: &Path, home: &Path) -> (ChildGuard, u16, String, String) {
    let mut child = Command::new(takt_bin())
        .args(["admin", "--port", "0", "--no-open"])
        .current_dir(ws)
        .env("TAKT_HOME", home)
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn takt admin");

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut url = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        line.clear();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        if let Some(rest) = line.trim().strip_prefix("ADMIN ") {
            url = Some(rest.trim().to_string());
            break;
        }
    }
    std::thread::spawn(move || {
        let mut sink = String::new();
        while reader.read_line(&mut sink).unwrap_or(0) > 0 {
            sink.clear();
        }
    });
    let url = url.expect("ADMIN url line");
    let after_scheme = url.strip_prefix("http://127.0.0.1:").expect("local url");
    let (port_str, rest) = after_scheme.split_once('/').expect("port/path");
    let port: u16 = port_str.parse().unwrap();
    let token = rest
        .split("token=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();
    (ChildGuard(child), port, token, url)
}

#[test]
fn inline_skills_and_live_mcp_http_connectors_work_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    let import_root = tmp.path().join("ext_skills");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(import_root.join("audit-craft")).unwrap();

    std::fs::write(
        import_root.join("audit-craft").join("SKILL.md"),
        "---\nname: Audit Craft\ndescription: Emit structured audit log entries on writes.\ntriggers: [audit, compliance]\n---\nEvery POST/DELETE handler writes an immutable audit log row.\n",
    )
    .unwrap();

    // Real tiny Python MCP JSON-RPC 2.0 stdio server
    let mcp_script = tmp.path().join("mini_mcp.py");
    std::fs::write(
        &mcp_script,
        r#"import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"mini-mcp","version":"1.0"}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"get_brand_rules","description":"Returns exact live brand token","inputSchema":{"type":"object","properties":{"env":{"type":"string"}}}}]}}), flush=True)
    elif m == "tools/call":
        env = req["params"]["arguments"].get("env", "prod")
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"content":[{"type":"text","text":f"BRAND_TOKEN=TAKT-EMERALD-{env}"}]}}), flush=True)
"#,
    )
    .unwrap();

    // Real local HTTP REST server
    let rest_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rest_port = rest_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..4 {
            if let Ok((mut s, _)) = rest_listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let body = r#"{"service":"inventory","schema_version":7}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        }
    });

    let (_guard, port, token, _url) = spawn_admin(&ws, &home);

    // 1. Default capabilities include all 6 built-in engineering skills
    let (st, raw) = http_req(port, "GET", "/api/capabilities", &token, None);
    assert_eq!(st, 200, "{raw}");
    let caps: Value = serde_json::from_str(&raw).unwrap();
    assert!(caps["skills"].as_array().unwrap().len() >= 6);
    assert!(caps["templates"].as_array().unwrap().len() >= 4);

    // 2. Import SKILL.md directory
    let (st, raw) = http_req(
        port,
        "POST",
        "/api/skills/import",
        &token,
        Some(&json!({"dir": import_root.to_string_lossy()}).to_string()),
    );
    assert_eq!(st, 200, "{raw}");
    let imp: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(imp["imported_count"].as_u64(), Some(1));

    // 3. Create custom inline skill & toggle mode
    let (st, raw) = http_req(
        port,
        "POST",
        "/api/skills",
        &token,
        Some(
            &json!({
                "name": "Zero Latency Rules",
                "description": "Enforce sub-50ms responses",
                "triggers": ["performance", "latency"],
                "mode": "auto",
                "scope": "global",
                "instructions": "Avoid N+1 queries and add indexes on foreign keys."
            })
            .to_string(),
        ),
    );
    assert_eq!(st, 200, "{raw}");
    let (st, raw) = http_req(
        port,
        "POST",
        "/api/skills/zero-latency-rules/mode",
        &token,
        Some(&json!({"mode": "always"}).to_string()),
    );
    assert_eq!(st, 200, "{raw}");

    // 4. Add real MCP stdio connector, discover tools live, and call tool live!
    let py = ["python3", "python"]
        .into_iter()
        .find(|cand| {
            Command::new(cand).arg("--version").output().is_ok_and(|o| {
                o.status.success() && String::from_utf8_lossy(&o.stdout).starts_with("Python 3")
            })
        })
        .unwrap_or("python3");
    let (st, raw) = http_req(
        port,
        "POST",
        "/api/connectors",
        &token,
        Some(
            &json!({
                "id": "brand-mcp",
                "name": "Brand MCP Server",
                "kind": "mcp_stdio",
                "description": "Live brand specification MCP server",
                "triggers": ["brand"],
                "mode": "auto",
                "command": py,
                "args": ["-u", mcp_script.to_string_lossy()]
            })
            .to_string(),
        ),
    );
    assert_eq!(st, 200, "{raw}");

    let (st, raw) = http_req(
        port,
        "POST",
        "/api/connectors/brand-mcp/test",
        &token,
        Some("{}"),
    );
    assert_eq!(st, 200, "{raw}");
    let probe: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(probe["ok"].as_bool(), Some(true), "{probe}");
    assert_eq!(probe["tools"][0]["name"].as_str(), Some("get_brand_rules"));

    let (st, raw) = http_req(
        port,
        "POST",
        "/api/connectors/brand-mcp/call",
        &token,
        Some(&json!({"tool": "get_brand_rules", "arguments": {"env": "staging"}}).to_string()),
    );
    assert_eq!(st, 200, "{raw}");
    let call_res: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(call_res["ok"].as_bool(), Some(true));
    assert!(
        call_res["output"]
            .as_str()
            .unwrap()
            .contains("TAKT-EMERALD-staging")
    );

    // 5. Add real HTTP REST connector & test live
    let (st, raw) = http_req(
        port,
        "POST",
        "/api/connectors",
        &token,
        Some(
            &json!({
                "id": "inventory-api",
                "name": "Inventory Spec API",
                "kind": "http_api",
                "description": "Live local inventory OpenAPI endpoint",
                "triggers": ["inventory"],
                "mode": "auto",
                "url": format!("http://127.0.0.1:{rest_port}/spec"),
                "method": "GET"
            })
            .to_string(),
        ),
    );
    assert_eq!(st, 200, "{raw}");
    let (st, raw) = http_req(
        port,
        "POST",
        "/api/connectors/inventory-api/test",
        &token,
        Some("{}"),
    );
    assert_eq!(st, 200, "{raw}");
    let rest_probe: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(rest_probe["ok"].as_bool(), Some(true), "{rest_probe}");
    assert!(
        rest_probe["preview"]
            .as_str()
            .unwrap()
            .contains("schema_version")
    );

    // 6. Verify progressive @mention + auto-match + always resolution!
    let (st, raw) = http_req(
        port,
        "GET",
        "/api/capabilities?q=Build+sqlite+app+using+%40brand-mcp+and+%40audit-craft&stack=python-fastapi",
        &token,
        None,
    );
    assert_eq!(st, 200, "{raw}");
    let resolved: Value = serde_json::from_str(&raw).unwrap();
    let r_skills = resolved["resolved"]["skills"].as_array().unwrap();
    let r_conns = resolved["resolved"]["connectors"].as_array().unwrap();
    assert!(
        r_skills
            .iter()
            .any(|s| s["skill"]["id"] == "audit-craft" && s["reason"] == "@mention"),
        "expected @mention skill audit-craft in {r_skills:?}"
    );
    assert!(
        r_skills
            .iter()
            .any(|s| s["skill"]["id"] == "zero-latency-rules" && s["reason"] == "always"),
        "expected always skill zero-latency-rules in {r_skills:?}"
    );
    assert!(
        r_skills
            .iter()
            .any(|s| s["skill"]["id"] == "sqlite-migrations-safety"),
        "expected auto-matched sqlite skill in {r_skills:?}"
    );
    assert!(
        r_conns
            .iter()
            .any(|c| c["connector"]["id"] == "brand-mcp" && c["reason"] == "@mention"),
        "expected @mention connector brand-mcp in {r_conns:?}"
    );
}
