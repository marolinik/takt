use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use takt_core::{
    EndpointConfig, Gear, LoopContract, LoopOutcome, PolicyConfig, ProviderKind, TaktConfig,
};
use takt_engine::{EngineContext, apply_winning_code, run_loop};
use takt_git::GitConnector;
use takt_scars::ScarStore;
use takt_sec::AuditLedger;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_mock_openai_server<F>(handler: F) -> String
where
    F: Fn(String, usize) -> String + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let counter = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let counter_clone = Arc::clone(&counter);
            let h = Arc::clone(&handler);

            tokio::spawn(async move {
                let mut buf = vec![0u8; 262144];
                let mut total = 0usize;
                // Read headers + body
                while total < buf.len() {
                    let Ok(n) = stream.read(&mut buf[total..]).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    total += n;
                    let text = String::from_utf8_lossy(&buf[..total]);
                    if let Some(hdr_end) = text.find("\r\n\r\n") {
                        let headers = &text[..hdr_end];
                        let content_len = headers
                            .lines()
                            .find_map(|l| {
                                let lower = l.to_ascii_lowercase();
                                lower
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if total >= hdr_end + 4 + content_len {
                            break;
                        }
                    }
                }
                let req_str = String::from_utf8_lossy(&buf[..total]).to_string();
                let req_line = req_str.lines().next().unwrap_or("");
                let body = req_str
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b.to_string())
                    .unwrap_or_default();

                let (status, resp_json) = if req_line.starts_with("GET")
                    && req_line.contains("/models")
                {
                    (
                        "200 OK",
                        serde_json::json!({
                            "object": "list",
                            "data": [{"id": "mock", "context_length": 131072}]
                        })
                        .to_string(),
                    )
                } else if req_line.starts_with("POST") && req_line.contains("/chat/completions") {
                    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                    let is_primer = parsed["max_tokens"]
                        .as_u64()
                        .map(|n| n <= 16)
                        .unwrap_or(false);
                    let content = if is_primer {
                        "READY".to_string()
                    } else {
                        let call_num = counter_clone.fetch_add(1, Ordering::SeqCst) + 1;
                        h(body, call_num)
                    };
                    (
                        "200 OK",
                        serde_json::json!({
                            "choices": [{"finish_reason": "stop", "message": {"content": content}}],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 20}
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", r#"{"error":"not found"}"#.to_string())
                };
                let http_resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    resp_json.len(),
                    resp_json
                );
                let _ = stream.write_all(http_resp.as_bytes()).await;
            });
        }
    });

    format!("http://{}/v1", addr)
}

#[tokio::test]
async fn full_cybernetic_loop_ast_failfast_thrash_escalation_airlock_audit_and_rewind() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    // Initialize a real Git repo with a real zero-dependency Rust crate
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .unwrap()
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.email", "takt@example.com"]);
    git(&["config", "user.name", "TAKT Test"]);

    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"demo_fib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();

    // Include an accidental API secret in a comment to prove Egress Secret Airlock redacts it!
    let initial_src = r#"// leaked token test: sk-proj-9999888877776666555544443333
// @loop: implement fibonacci cleanly with zero overflows for n <= 30
pub fn fib(n: u32) -> u32 {
    todo!()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fib_values() {
        assert_eq!(fib(0), 0);
        assert_eq!(fib(1), 1);
        assert_eq!(fib(10), 55);
    }
}
"#;
    std::fs::write(root.join("src/lib.rs"), initial_src).unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "initial todo stub"]);

    let g1_saw_secret = Arc::new(AtomicUsize::new(0));
    let g1_saw_secret_clone = Arc::clone(&g1_saw_secret);
    let g1_saw_full_file = Arc::new(AtomicUsize::new(0));
    let g1_saw_full_file_clone = Arc::clone(&g1_saw_full_file);

    // Mock Gear 1 Local:
    // - Tick 1: emits broken syntax via SEARCH/REPLACE (preserving inline tests) -> caught by AST Fail-Fast!
    // - Ticks 2..4: emits failing logic -> triggers §6.11 effort gears 2, 3, 4 -> escalates to configured cloud endpoint!
    let g1_url = spawn_mock_openai_server(move |body, call| {
        if body.contains("sk-proj-99998888") {
            g1_saw_secret_clone.fetch_add(1, Ordering::SeqCst);
        }
        if body.contains("pub fn fib(n: u32) -> u32") && body.contains("assert_eq!(fib(10), 55)") {
            g1_saw_full_file_clone.fetch_add(1, Ordering::SeqCst);
        }
        if call == 1 {
            "<<<<<<< SEARCH\n    todo!()\n=======\n    let broken = ;\n>>>>>>> REPLACE".to_string()
        } else {
            "<<<<<<< SEARCH\n    todo!()\n=======\n    n + 1\n>>>>>>> REPLACE".to_string()
        }
    })
    .await;

    let g3_saw_scar = Arc::new(AtomicUsize::new(0));
    let g3_saw_scar_clone = Arc::clone(&g3_saw_scar);
    let g3_saw_secret = Arc::new(AtomicUsize::new(0));
    let g3_saw_secret_clone = Arc::clone(&g3_saw_secret);

    // Mock Gear 3 Frontier Surgeon:
    // Verifies Bitemporal Scars arrived in the Surgical Capsule & no secret leaked,
    // then outputs a surgical SEARCH/REPLACE patch that passes real `cargo test`!
    let g3_url = spawn_mock_openai_server(move |body, _call| {
        if body.contains("BITEMPORAL SCARS") {
            g3_saw_scar_clone.fetch_add(1, Ordering::SeqCst);
        }
        if body.contains("sk-proj-99998888") {
            g3_saw_secret_clone.fetch_add(1, Ordering::SeqCst);
        }
        "<<<<<<< SEARCH\n    todo!()\n=======\n    match n {\n        0 => 0,\n        1 => 1,\n        _ => {\n            let (mut a, mut b) = (0u32, 1u32);\n            for _ in 2..=n {\n                let next = a + b;\n                a = b;\n                b = next;\n            }\n            b\n        }\n    }\n>>>>>>> REPLACE".to_string()
    })
    .await;

    let mut cfg = TaktConfig::default();
    cfg.general.sovereign = false; // Explicitly allow configured frontier endpoint (§6.11)
    cfg.general.max_parallel_races = 1; // Deterministic tick progression for escalation test
    cfg.gearbox.gear1_local = EndpointConfig {
        provider: ProviderKind::OpenAiCompat,
        endpoint: g1_url,
        model: "local-32b".into(),
        api_key_env: None,
        window_budget_tokens: None,
        window_hours: None,
        reasoning: None,
        max_tokens: None,
        context_length: None,
        temperature: None,
    };
    cfg.gearbox.gear3_frontier = Some(EndpointConfig {
        provider: ProviderKind::OpenAiCompat,
        endpoint: g3_url,
        model: "frontier-surgeon".into(),
        api_key_env: None,
        window_budget_tokens: Some(100_000),
        window_hours: Some(5),
        reasoning: None,
        max_tokens: None,
        context_length: None,
        temperature: None,
    });

    let ctx = EngineContext {
        repo_root: root.to_path_buf(),
        cfg,
        policy: PolicyConfig::default(),
        owner: "e2e-runner".into(),
        events: None,
    };

    let mut contract = LoopContract::new(
        "e2e-fib",
        "src/lib.rs",
        "Implement fib(n) so all tests pass",
        "cargo test",
    );
    contract.patience = 1; // Step through §6.11 gears 1->2->3->4->cloud deterministically
    contract.max_ticks = 6;

    let res = run_loop(&ctx, contract).await.unwrap();

    assert!(
        res.converged,
        "Loop should converge! Last err: {}",
        res.last_oracle_output
    );
    assert_eq!(
        res.winning_gear,
        Gear::G3Frontier,
        "§6.11 gear progression must escalate to configured frontier endpoint"
    );
    assert!(
        res.ticks >= 3,
        "Expected AST fail + repeated logic fail -> G3 win"
    );
    assert!(
        res.secrets_redacted >= 1,
        "Airlock must redact embedded secret"
    );
    assert_eq!(
        g1_saw_secret.load(Ordering::SeqCst),
        0,
        "Secret leaked to Gear 1!"
    );
    assert_eq!(
        g3_saw_secret.load(Ordering::SeqCst),
        0,
        "Secret leaked to Gear 3!"
    );
    assert!(
        g3_saw_scar.load(Ordering::SeqCst) >= 1,
        "Gear 3 capsule must contain Bitemporal Scars!"
    );
    assert!(
        g1_saw_full_file.load(Ordering::SeqCst) >= 1,
        "Editable file must be sent completely in capsule"
    );
    assert!(
        res.capsule_tokens_last > 0 && res.capsule_tokens_last <= 131_072,
        "Capsule must fit endpoint budget"
    );
    assert!(res.unified_diff.contains("+    match n {"));

    // Verify BLAKE3 cryptographic audit ledger integrity
    let audit_check = AuditLedger::verify_chain(root).unwrap();
    assert!(audit_check.valid);
    assert!(audit_check.entries_checked >= 4);

    // Verify Bitemporal Scars were persisted in SQLite WAL + FTS5
    let scars = ScarStore::open(root).unwrap().list_all_active(10).unwrap();
    assert!(!scars.is_empty());

    // Apply winning code to repo and verify it passes
    let code = res.winning_code.unwrap();
    apply_winning_code(root, "src/lib.rs", &code).await.unwrap();
    assert!(
        !std::fs::read_to_string(root.join("src/lib.rs"))
            .unwrap()
            .contains("todo!()")
    );

    // Verify 1-keystroke Shadow-Ref Time-Travel Rewind restores original `todo!()` state!
    let cp_sha = res.checkpoint_sha.expect("Shadow checkpoint must exist");
    GitConnector::rewind_to_checkpoint(root, &cp_sha)
        .await
        .unwrap();
    assert!(
        std::fs::read_to_string(root.join("src/lib.rs"))
            .unwrap()
            .contains("todo!()")
    );
}

#[tokio::test]
async fn speculative_3x_parallel_race_picks_highest_fitness_winner_and_gear0_uses_zero_tokens() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"race_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/lib.rs"),
        "pub fn double(x: i32) -> i32 {\n    todo!()\n}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn ok() { assert_eq!(double(21), 42); }\n}\n",
    )
    .unwrap();

    // 3x parallel race:
    // Candidate 1 fails tests, Candidate 2 passes with big noisy diff + warning,
    // Candidate 3 passes with tiny 1-line surgical diff -> Fitness scorer MUST pick Candidate 3!
    let g1_url = spawn_mock_openai_server(move |_body, call| match call {
        1 => "<<<<<<< SEARCH\n    todo!()\n=======\n    x + 1\n>>>>>>> REPLACE".into(),
        2 => "<<<<<<< SEARCH\n    todo!()\n=======\n    let unused_var = 123;\n    let a = x;\n    let b = x;\n    a + b\n>>>>>>> REPLACE".into(),
        _ => "<<<<<<< SEARCH\n    todo!()\n=======\n    x * 2\n>>>>>>> REPLACE".into(),
    })
    .await;

    let mut cfg = TaktConfig::default();
    cfg.general.max_parallel_races = 3;
    cfg.general.sovereign = true; // Sovereign mode allows 127.0.0.1!
    cfg.gearbox.gear1_local = EndpointConfig {
        provider: ProviderKind::OpenAiCompat,
        endpoint: g1_url,
        model: "local-parallel".into(),
        api_key_env: None,
        window_budget_tokens: None,
        window_hours: None,
        reasoning: None,
        max_tokens: None,
        context_length: None,
        temperature: None,
    };

    let ctx = EngineContext {
        repo_root: root.to_path_buf(),
        cfg: cfg.clone(),
        policy: PolicyConfig::default(),
        owner: "race-runner".into(),
        events: None,
    };

    let contract = LoopContract::new("race-3x", "src/lib.rs", "Implement double(x)", "cargo test");
    let res = run_loop(&ctx, contract).await.unwrap();

    assert!(res.converged);
    assert_eq!(res.ticks, 1, "3x parallel race should converge in tick 1!");
    assert_eq!(res.winning_gear, Gear::G1Local);
    let winning = res.winning_code.unwrap();
    assert!(
        winning.contains("x * 2"),
        "Fitness scorer must select the minimal zero-warning candidate `x * 2`, got:\n{}",
        winning
    );

    // Apply winning code, then re-run loop -> Law 1 MUST return ALREADY GREEN with 0 ticks / 0 LLM tokens!
    apply_winning_code(root, "src/lib.rs", &winning)
        .await
        .unwrap();
    let g0_contract = LoopContract::new("g0-check", "src/lib.rs", "Verify double(x)", "cargo test");
    let g0_res = run_loop(&ctx, g0_contract).await.unwrap();
    assert_eq!(g0_res.outcome, LoopOutcome::AlreadyGreen);
    assert!(!g0_res.converged);
    assert_eq!(g0_res.ticks, 0);
    assert_eq!(g0_res.winning_gear, Gear::G0Deterministic);
}

#[tokio::test]
async fn hill_climbing_metric_loop_retains_only_improving_mutations_and_supports_multifile() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"hill_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    // Baseline simulates latency metric = 12.0ms
    std::fs::write(
        root.join("src/lib.rs"),
        "pub fn latency_ms() -> f64 { 12.0 }\npub fn answer() -> i32 { 42 }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/bench.rs"),
        "#[test]\nfn bench_metric() {\n    assert_eq!(hill_demo::answer(), 42);\n    println!(\"BENCH_METRIC={:.2}\", hill_demo::latency_ms());\n}\n",
    )
    .unwrap();

    // Tick 1: regresses to 18.0ms (rejected as worse than 12.0ms!)
    // Tick 2: improves to 4.5ms (kept as new champion, still > 2.0ms target!)
    // Tick 3: multi-file patch drops latency to 1.4ms (<= 2.0ms target!) AND updates tests/bench.rs!
    let g1_url = spawn_mock_openai_server(move |_body, call| match call {
        1 => "```rust\npub fn latency_ms() -> f64 { 18.0 }\npub fn answer() -> i32 { 42 }\n```".into(),
        2 => "```rust\npub fn latency_ms() -> f64 { 4.5 }\npub fn answer() -> i32 { 42 }\n```".into(),
        _ => "<<< FILE: src/lib.rs >>>\n```rust\npub fn latency_ms() -> f64 { 1.4 }\npub fn answer() -> i32 { 42 }\n```\n<<< FILE: tests/bench.rs >>>\n```rust\n#[test]\nfn bench_metric() {\n    assert_eq!(hill_demo::answer(), 42);\n    println!(\"BENCH_METRIC={:.2}\", hill_demo::latency_ms());\n}\n```\n".into(),
    })
    .await;

    let mut cfg = TaktConfig::default();
    cfg.general.max_parallel_races = 1;
    cfg.gearbox.gear1_local = EndpointConfig {
        provider: ProviderKind::OpenAiCompat,
        endpoint: g1_url,
        model: "local-optimizer".into(),
        api_key_env: None,
        window_budget_tokens: None,
        window_hours: None,
        reasoning: None,
        max_tokens: None,
        context_length: None,
        temperature: None,
    };

    let ctx = EngineContext {
        repo_root: root.to_path_buf(),
        cfg,
        policy: PolicyConfig::default(),
        owner: "hill-runner".into(),
        events: None,
    };

    let mut contract = LoopContract::new(
        "hill-1",
        "src/lib.rs",
        "Minimize p99 latency under 2.0ms while keeping answer() == 42",
        "cargo test -- --nocapture",
    );
    contract.metric_target = Some(takt_core::MetricTarget {
        name: "p99".into(),
        direction: takt_core::MetricDirection::Minimize,
        threshold: Some(2.0),
    });
    contract.max_ticks = 5;

    let res = run_loop(&ctx, contract).await.unwrap();
    assert!(res.converged);
    assert_eq!(
        res.ticks, 3,
        "Should converge on tick 3 when metric drops to 1.4 <= 2.0"
    );
    assert_eq!(res.best_metric, Some(1.4));
    assert_eq!(
        res.winning_files.len(),
        1,
        "Byte-identical rewrite of frozen tests/bench.rs is dropped silently (§6.2); only src/lib.rs changes"
    );
    assert!(res.winning_code.unwrap().contains("1.4"));
}
