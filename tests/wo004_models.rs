//! WO-004 Slice 3 (Gate 3) tests: model role routing, settings precedence, sovereign lock
//! for both roles, and stand-in key store non-leakage.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use takt_build::{
    AutoInteraction, BuildPhase, start_new_build_with_exe, validate_sovereign_and_gears,
};
use takt_core::{EndpointConfig, PolicyConfig, ProviderKind, TaktConfig};
use takt_router::{GearboxRouter, format_model_list};
use takt_sec::{KeyStore, MemoryKeyStore, install_key_store_override};

struct RecordedReq {
    role: String,
    auth: Option<String>,
}

struct MockServer {
    endpoint: String,
    model_name: String,
    reqs: Arc<Mutex<Vec<RecordedReq>>>,
}

fn spawn_mock(model_name: &str, builder_reply: &str) -> MockServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let reqs = Arc::new(Mutex::new(Vec::new()));
    let reqs_t = Arc::clone(&reqs);
    let model_t = model_name.to_string();
    let builder_t = builder_reply.to_string();

    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let reqs = Arc::clone(&reqs_t);
            let model = model_t.clone();
            let builder = builder_t.clone();
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let mut buf = Vec::new();
                let mut chunk = [0u8; 16 * 1024];
                let (mut body_start, mut content_len) = (None, 0usize);
                loop {
                    let n = match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    if body_start.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        body_start = Some(pos + 4);
                        let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
                        content_len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                    }
                    if let Some(start) = body_start
                        && buf.len() >= start + content_len
                    {
                        break;
                    }
                }
                let head =
                    String::from_utf8_lossy(&buf[..body_start.unwrap_or(buf.len())]).to_string();
                let first_line = head.lines().next().unwrap_or("").to_string();
                let auth = head.lines().find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("authorization") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                });
                let body = body_start
                    .map(|s| String::from_utf8_lossy(&buf[s..]).to_string())
                    .unwrap_or_default();

                let (status, payload) = if first_line.starts_with("POST")
                    && first_line.contains("/chat/completions")
                {
                    let req: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                    let texts: Vec<String> = req["messages"]
                        .as_array()
                        .map(|m| {
                            m.iter()
                                .filter_map(|x| x["content"].as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let all = texts.join("\n\n");
                    let first = texts
                        .first()
                        .and_then(|t| t.lines().next())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let is_primer = req["max_tokens"].as_u64().is_some_and(|n| n <= 16);
                    let is_test = all.contains("Reply with the single word OK.");
                    let role = match first.strip_prefix("TAKT-BUILD-ROLE:") {
                        Some(r) => r.trim().to_string(),
                        None if is_primer => "primer".to_string(),
                        None if is_test => "test".to_string(),
                        None => "builder".to_string(),
                    };
                    let reply = match role.as_str() {
                        "primer" => "READY".to_string(),
                        "test" => "OK".to_string(),
                        "questions" => r#"{"questions": []}"#.to_string(),
                        "criteria" => r#"{"program": "hi", "criteria": [{"id": "AC-1", "text": "prints hi"}]}"#.to_string(),
                        "uat" => r#"{"cases": [
                            {"id": "AC-1.v1", "criterion": "AC-1", "sealed": false, "steps": [{"args": [], "expect": {"exit": 0, "stdout": {"equals": "hi\n"}}}]},
                            {"id": "AC-1.s1", "criterion": "AC-1", "sealed": true, "steps": [{"args": [], "expect": {"exit": 0, "stdout": {"contains": ["hi"]}}}]},
                            {"id": "AC-1.s2", "criterion": "AC-1", "sealed": true, "steps": [{"args": [], "expect": {"exit": 0, "stderr": {"equals": ""}}}]}
                        ]}"#.to_string(),
                        "check" => "```rust\nfn main() {\n    println!(\"hi\");\n}\n```".to_string(),
                        "plan" => r#"{"steps": [{"id": "S1", "criteria": ["AC-1"], "goal": "Print hi"}]}"#.to_string(),
                        "builder" => builder,
                        _ => String::new(),
                    };
                    reqs.lock().unwrap().push(RecordedReq { role, auth });
                    let p = serde_json::json!({
                        "id": "m",
                        "object": "chat.completion",
                        "model": model,
                        "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": reply}}],
                        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
                    });
                    ("200 OK", p.to_string())
                } else if first_line.starts_with("GET") && first_line.contains("/models") {
                    let p = serde_json::json!({
                        "object": "list",
                        "data": [{"id": model, "object": "model", "context_length": 65536}]
                    });
                    ("200 OK", p.to_string())
                } else {
                    ("404 Not Found", r#"{"error":"not found"}"#.to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            });
        }
    });

    MockServer {
        endpoint,
        model_name: model_name.to_string(),
        reqs,
    }
}

const HI_FIX: &str = "<<<<<<< SEARCH\n    todo!()\n=======\n    println!(\"hi\");\n>>>>>>> REPLACE";

fn takt_cmd() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_takt"));
    c.env("NO_COLOR", "1")
        .env_remove("TAKT_ENDPOINT")
        .env_remove("TAKT_MODEL")
        .stdin(Stdio::null());
    c
}

#[test]
fn m1_each_role_routes_to_its_own_gear() {
    let analyst_srv = spawn_mock("analyst-model-a", HI_FIX);
    let builder_srv = spawn_mock("builder-model-b", HI_FIX);

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("hi");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(root.join(".takt")).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(root.join("spec.md"), "# hi\nPrint `hi` and exit 0.\n").unwrap();
    std::fs::write(
        root.join(".takt/takt.toml"),
        format!(
            "[general]\nsovereign = true\nmax_parallel_races = 1\n\n\
             [gearbox.gear1_local]\nprovider = \"open_ai_compat\"\nendpoint = \"{}\"\nmodel = \"{}\"\n\n\
             [gearbox.gear2_fast]\nprovider = \"open_ai_compat\"\nendpoint = \"{}\"\nmodel = \"{}\"\n\n\
             [build]\nanalyst = \"gear2_fast\"\nbuilder = \"gear1_local\"\n\n\
             [web]\nenabled = false\n\n[git]\nshadow_refs = false\nauto_mine_scars = false\n",
            builder_srv.endpoint, builder_srv.model_name, analyst_srv.endpoint, analyst_srv.model_name
        ),
    )
    .unwrap();

    let out = takt_cmd()
        .current_dir(&root)
        .args(["build", "spec.md", "--auto"])
        .env("TAKT_HOME", &home)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let a_roles: Vec<String> = analyst_srv
        .reqs
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.role.clone())
        .collect();
    let b_roles: Vec<String> = builder_srv
        .reqs
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.role.clone())
        .collect();

    for r in ["questions", "criteria", "uat", "check", "plan"] {
        assert!(
            a_roles.iter().any(|x| x == r),
            "analyst endpoint missing role {r}: {a_roles:?}"
        );
        assert!(
            !b_roles.iter().any(|x| x == r),
            "builder endpoint unexpectedly received analyst role {r}: {b_roles:?}"
        );
    }
    assert!(
        b_roles.iter().any(|x| x == "builder"),
        "builder endpoint missing builder calls: {b_roles:?}"
    );
    assert!(
        !a_roles.iter().any(|x| x == "builder"),
        "analyst endpoint unexpectedly received builder call: {a_roles:?}"
    );

    let id = std::fs::read_to_string(root.join(".takt/build/latest")).unwrap();
    let rec: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root.join(".takt/build").join(id.trim()).join("build.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rec["models"]["analyst"]["gear"], "gear2_fast");
    assert_eq!(rec["models"]["analyst"]["model"], "analyst-model-a");
    assert_eq!(rec["models"]["builder"]["gear"], "gear1_local");
    assert_eq!(rec["models"]["builder"]["model"], "builder-model-b");
}

#[test]
fn m2_settings_precedence_folder_else_home_else_defaults_and_env_overrides() {
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("proj");
    let home = tmp.path().join("takt-home");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&home).unwrap();

    // 1. Neither folder nor home -> built-in defaults
    let def_out = takt_cmd()
        .current_dir(&work)
        .args(["model", "list"])
        .env("TAKT_HOME", &home)
        .output()
        .unwrap();
    assert_eq!(def_out.status.code(), Some(0));
    let def_txt = String::from_utf8_lossy(&def_out.stdout);
    assert!(
        def_txt.contains("Kvark-Sparkle-2.2-35B-A3B-UD-Q4_K_XL"),
        "expected default model, got:\n{def_txt}"
    );
    assert!(
        def_txt.contains("http://127.0.0.1:8080/v1"),
        "expected default endpoint, got:\n{def_txt}"
    );

    // 2. Home file exists, no folder file -> home file applies
    std::fs::write(
        home.join("takt.toml"),
        "[general]\nsovereign = true\n\n\
         [gearbox.gear1_local]\nprovider = \"open_ai_compat\"\nendpoint = \"http://127.0.0.1:19001/v1\"\nmodel = \"home-model\"\n\n\
         [gearbox.gear2_fast]\nprovider = \"open_ai_compat\"\nendpoint = \"http://127.0.0.1:19002/v1\"\nmodel = \"home-g2\"\n\n\
         [build]\nanalyst = \"gear2_fast\"\nbuilder = \"gear1_local\"\n",
    )
    .unwrap();
    let home_out = takt_cmd()
        .current_dir(&work)
        .args(["model", "list"])
        .env("TAKT_HOME", &home)
        .output()
        .unwrap();
    assert_eq!(home_out.status.code(), Some(0));
    let home_txt = String::from_utf8_lossy(&home_out.stdout);
    assert!(
        home_txt.contains("home-model"),
        "expected home model, got:\n{home_txt}"
    );
    assert!(
        home_txt.contains("home-g2"),
        "expected home gear2, got:\n{home_txt}"
    );

    // 3. Folder file exists -> folder file ALONE applies (home gear2 does NOT leak in)
    std::fs::create_dir_all(work.join(".takt")).unwrap();
    std::fs::write(
        work.join(".takt/takt.toml"),
        "[general]\nsovereign = true\n\n\
         [gearbox.gear1_local]\nprovider = \"open_ai_compat\"\nendpoint = \"http://127.0.0.1:19999/v1\"\nmodel = \"folder-model\"\n",
    )
    .unwrap();
    let folder_out = takt_cmd()
        .current_dir(&work)
        .args(["model", "list"])
        .env("TAKT_HOME", &home)
        .output()
        .unwrap();
    assert_eq!(folder_out.status.code(), Some(0));
    let folder_txt = String::from_utf8_lossy(&folder_out.stdout);
    assert!(
        folder_txt.contains("folder-model"),
        "expected folder model, got:\n{folder_txt}"
    );
    assert!(
        !folder_txt.contains("home-g2"),
        "folder file must be used alone, got:\n{folder_txt}"
    );

    // 4. TAKT_ENDPOINT and TAKT_MODEL override on top of folder file
    let env_out = takt_cmd()
        .current_dir(&work)
        .args(["model", "list"])
        .env("TAKT_HOME", &home)
        .env("TAKT_ENDPOINT", "http://127.0.0.1:20000/v1")
        .env("TAKT_MODEL", "env-override-model")
        .output()
        .unwrap();
    assert_eq!(env_out.status.code(), Some(0));
    let env_txt = String::from_utf8_lossy(&env_out.stdout);
    assert!(
        env_txt.contains("env-override-model"),
        "expected env model override, got:\n{env_txt}"
    );
    assert!(
        env_txt.contains("http://127.0.0.1:20000/v1"),
        "expected env endpoint override, got:\n{env_txt}"
    );
}

#[test]
fn m3_sovereign_private_passes_and_public_refused_for_either_role() {
    // Private RFC1918 addresses pass for both analyst and builder when sovereign = true
    let mut cfg = TaktConfig::default();
    cfg.general.sovereign = true;
    cfg.gearbox.gear1_local.endpoint = "http://10.1.2.3:8080/v1".into();
    cfg.gearbox.gear2_fast = Some(EndpointConfig {
        provider: ProviderKind::OpenAiCompat,
        endpoint: "http://192.168.10.20:8000/v1".into(),
        model: "lan-model".into(),
        api_key_env: None,
        window_budget_tokens: None,
        window_hours: None,
        reasoning: None,
        max_tokens: None,
        context_length: None,
        temperature: None,
    });
    cfg.build.analyst = "gear2_fast".into();
    cfg.build.builder = "gear1_local".into();
    assert!(validate_sovereign_and_gears(&cfg).is_ok());

    // Public host refused for EITHER analyst OR builder via real `takt build` (exit 3, 0 requests)
    for role in ["analyst", "builder"] {
        let local = spawn_mock("local-ok", HI_FIX);
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("proj");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(root.join(".takt")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(root.join("spec.md"), "# hi\nPrint hi.\n").unwrap();
        let (a_gear, b_gear) = if role == "analyst" {
            ("gear3_frontier", "gear1_local")
        } else {
            ("gear1_local", "gear3_frontier")
        };
        std::fs::write(
            root.join(".takt/takt.toml"),
            format!(
                "[general]\nsovereign = true\n\n\
                 [gearbox.gear1_local]\nprovider = \"open_ai_compat\"\nendpoint = \"{}\"\nmodel = \"local-ok\"\n\n\
                 [gearbox.gear3_frontier]\nprovider = \"open_ai_compat\"\nendpoint = \"https://api.public-host.invalid/v1\"\nmodel = \"cloud\"\n\n\
                 [build]\nanalyst = \"{a_gear}\"\nbuilder = \"{b_gear}\"\n",
                local.endpoint
            ),
        )
        .unwrap();

        let out = takt_cmd()
            .current_dir(&root)
            .args(["build", "spec.md", "--auto"])
            .env("TAKT_HOME", &home)
            .output()
            .unwrap();
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.status.code(),
            Some(3),
            "role={role} must exit 3:\n{combined}"
        );
        assert!(
            combined.to_lowercase().contains("sovereign"),
            "role={role} must mention sovereign:\n{combined}"
        );
        assert!(
            local.reqs.lock().unwrap().is_empty(),
            "role={role} must send nothing before refusal"
        );
        assert!(
            !root.join("Cargo.toml").exists(),
            "role={role} must write nothing before refusal"
        );
    }
}

fn dir_contains_secret(root: &Path, secret: &str) -> Option<String> {
    let Ok(rd) = std::fs::read_dir(root) else {
        return None;
    };
    for entry in rd.filter_map(|e| e.ok()) {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = dir_contains_secret(&path, secret) {
                return Some(found);
            }
        } else if path.is_file()
            && let Ok(bytes) = std::fs::read(&path)
            && String::from_utf8_lossy(&bytes).contains(secret)
        {
            return Some(path.display().to_string());
        }
    }
    None
}

#[tokio::test]
async fn m4_standin_keystore_authenticates_and_never_leaks_to_files_or_output() {
    const SECRET: &str = "sk-wo004-secret-SENTINEL-987654321";

    let srv = spawn_mock("secured-model", HI_FIX);
    let store = Arc::new(MemoryKeyStore::new());
    store.set_key("gear2_fast", SECRET).unwrap();
    install_key_store_override(Some(store.clone()));

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("hi");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&home).unwrap();

    let mut cfg = TaktConfig::default();
    cfg.general.sovereign = true;
    cfg.general.max_parallel_races = 1;
    cfg.gearbox.gear1_local.endpoint = srv.endpoint.clone();
    cfg.gearbox.gear1_local.model = srv.model_name.clone();
    cfg.gearbox.gear2_fast = Some(EndpointConfig {
        provider: ProviderKind::OpenAiCompat,
        endpoint: srv.endpoint.clone(),
        model: srv.model_name.clone(),
        api_key_env: None,
        window_budget_tokens: None,
        window_hours: None,
        reasoning: None,
        max_tokens: None,
        context_length: None,
        temperature: None,
    });
    cfg.build.analyst = "gear2_fast".into();
    cfg.build.builder = "gear2_fast".into();
    cfg.web.enabled = false;
    cfg.git.shadow_refs = false;
    cfg.git.auto_mine_scars = false;

    // Persist config into home dir (as admin page does) and verify secret is never written.
    std::fs::write(
        home.join("takt.toml"),
        toml::to_string_pretty(&cfg).unwrap(),
    )
    .unwrap();

    // 1. model list shows `set (store)` and never prints the secret
    let list_out = format_model_list(&cfg, store.as_ref());
    assert!(list_out.contains("gear2_fast"));
    assert!(list_out.contains("set (store)"));
    assert!(!list_out.contains(SECRET));
    assert!(!list_out.contains("SENTINEL"));

    // 2. model test sends the key in Authorization header and never prints it
    let router = GearboxRouter::new(cfg.clone()).with_key_store(store.clone());
    let test_res = router.test_gear("gear2_fast").await.unwrap();
    assert_eq!(test_res.model, "secured-model");
    assert!(!format!("{test_res:?}").contains(SECRET));

    // 3. Full build with both roles on gear2_fast uses the stand-in key store and succeeds
    let policy = PolicyConfig::default();
    let inter = AutoInteraction::silent();
    let rec = start_new_build_with_exe(
        &root,
        "# hi\nPrint hi.\n",
        None,
        Some("hi"),
        &cfg,
        &policy,
        &inter,
        Some(Path::new(env!("CARGO_BIN_EXE_takt"))),
    )
    .await
    .unwrap();
    install_key_store_override(None);

    assert_eq!(rec.phase, BuildPhase::Accepted);
    let recorded = srv.reqs.lock().unwrap();
    assert!(!recorded.is_empty());
    assert!(
        recorded
            .iter()
            .all(|r| r.auth.as_deref() == Some("Bearer sk-wo004-secret-SENTINEL-987654321")),
        "every request to gear2_fast must carry the key from the store"
    );

    // 4. Secret must appear in NO file under project folder OR takt home
    assert_eq!(
        dir_contains_secret(&root, "SENTINEL"),
        None,
        "secret leaked into project folder!"
    );
    assert_eq!(
        dir_contains_secret(&home, "SENTINEL"),
        None,
        "secret leaked into takt home!"
    );
}

#[test]
fn m5_cli_model_test_reports_model_and_latency() {
    let srv = spawn_mock("cli-test-model", HI_FIX);
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        home.join("takt.toml"),
        format!(
            "[general]\nsovereign = true\n\n\
             [gearbox.gear1_local]\nprovider = \"open_ai_compat\"\nendpoint = \"{}\"\nmodel = \"cli-test-model\"\n",
            srv.endpoint
        ),
    )
    .unwrap();

    let out = takt_cmd()
        .current_dir(tmp.path())
        .args(["model", "test", "gear1_local"])
        .env("TAKT_HOME", &home)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("cli-test-model"), "stdout:\n{stdout}");
    assert!(stdout.contains("ms"), "stdout:\n{stdout}");
}
