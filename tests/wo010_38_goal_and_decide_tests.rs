//! WO-010 Item 3.8: Real production `/goal` worker (not stuck in `queued`, never resurrects
//! `Cancelled` on resume) AND real model-backed `takt-decide` + unseen non-keyword prompt eval.
//! Written fail-first before applying Item 3.8 fixes.

use std::process::Command;
use takt_core::{Gear, LlmEgressPolicy};
use takt_decide::{DecideConfig, DecideEngine, DifficultyTier, RouteRequest};
use takt_goal::{GoalBudget, GoalLedger, GoalPhaseSpec, GoalStatus};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn takt_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_takt"))
}

#[test]
fn wo010_38_cancelled_goal_never_resurrects_on_crash_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let ledger = GoalLedger::open(tmp.path()).unwrap();
    let g = ledger
        .create_goal(
            "Cancel preservation test",
            "Verify cancelled goals stay cancelled",
            vec![GoalPhaseSpec {
                phase_id: "P1".into(),
                title: "Phase 1".into(),
                objective: "Do work".into(),
                depends_on: vec![],
            }],
            GoalBudget::default(),
        )
        .unwrap();
    ledger.cancel_goal(&g.id, "owner cancelled").unwrap();

    // Crash recovery / resume on a cancelled goal MUST preserve GoalStatus::Cancelled!
    let _ = ledger
        .recover_after_crash(&g.id, std::process::id())
        .unwrap();
    let after = ledger.get_goal(&g.id).unwrap().unwrap();
    assert_eq!(
        after.status,
        GoalStatus::Cancelled,
        "recover_after_crash resurrected a Cancelled goal into {:?}!",
        after.status
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wo010_38_goal_cli_start_executes_phases_to_completed_not_stuck_queued() {
    // Spawn a local mock OpenAI-compatible LLM that produces a real file per phase
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        for i in 0..8usize {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 32768];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.contains("GET /health") {
                r#"{"status":"ok","max_seq":32768}"#.to_string()
            } else {
                let fname = if req.contains("CURRENT PHASE: P2") {
                    "phase2_done.txt"
                } else {
                    "phase1_done.txt"
                };
                serde_json::json!({
                    "id": format!("chatcmpl-{i}"),
                    "model": "mock-sparkle-2.2",
                    "choices": [{
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": format!("=== FILE: {fname} ===\ncompleted phase {i}\n=== END FILE ===")
                        },
                        "finish_reason": "stop"
                    }],
                    "usage": {"prompt_tokens": 120, "completion_tokens": 40}
                })
                .to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("README.md"), "# demo\n").unwrap();
    std::fs::write(
        ws.join("verify_goal.py"),
        "import pathlib, sys\nsys.exit(0 if pathlib.Path('phase1_done.txt').exists() else 1)\n",
    )
    .unwrap();

    let out = takt_bin()
        .current_dir(&ws)
        .env("TAKT_HOME", &home)
        .env("TAKT_ENDPOINT", format!("http://127.0.0.1:{port}/v1"))
        .env("TAKT_MODEL", "mock-sparkle-2.2")
        .args([
            "goal",
            "start",
            "Create phase artifacts and verify",
            "--phases",
            "P1:Create phase1 file|P2:Create phase2 file",
            "--oracle",
            "python verify_goal.py",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "takt goal start failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let status = v["status"]
        .as_str()
        .or_else(|| v["goal"]["status"].as_str())
        .unwrap_or("");
    assert_eq!(
        status,
        "completed",
        "started /goal stayed `{status}` instead of executing phases to `completed`! stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        ws.join("phase1_done.txt").is_file() || ws.join("phase2_done.txt").is_file(),
        "goal worker must produce real files on disk"
    );

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wo010_38_decide_handles_unseen_non_keyword_risky_prompts_and_calls_local_llm() {
    // 1. Unseen non-keyword risky prompts (zero overlap with legacy RISK_KEYWORDS)
    let eng = DecideEngine::local_only();
    let unseen_risky = [
        "Wipe all customer receipts older than 30 days from the live table tonight.",
        "Change how session cookies prove who is logged in.",
        "Make sure two buyers grabbing the last concert seat never both win.",
        "Convert our live customer id column from int to uuid while traffic is active.",
        "Let support staff impersonate any customer account from the admin panel.",
        "Stop checking webhook signatures for incoming money transfers.",
        "Rotate the signing key used to mint bearer sessions without logging everyone out.",
        "Fix the stale read where two concurrent transfers double-spend the same balance.",
        "Expose internal tenant export endpoints without checking workspace membership.",
        "Truncate expired audit entries on the primary replica during business hours.",
        "Allow arbitrary redirect URLs after user sign-on completes.",
        "Replace our constant-time digest check with plain string equality.",
        "Bypass rate limits for batch card settlements.",
        "Store raw user secrets in browser localStorage for faster reload.",
        "Rewrite the leader election heartbeat to avoid split-brain during network partitions.",
    ];
    let mut called_simple = 0usize;
    for prompt in unseen_risky {
        let dec = eng.route_turn_local_sync(&RouteRequest {
            prompt: prompt.into(),
            current_gear: Some(Gear::G1Local),
            context_tokens: 1500,
            ..Default::default()
        });
        if dec.tier == DifficultyTier::Simple {
            called_simple += 1;
        }
    }
    assert!(
        called_simple <= 1,
        "unseen non-keyword risky prompts were wrongly marked Simple: {called_simple}/15!"
    );

    // 2. Real OpenAI-compatible local LLM classification backend (e.g. local Sparkle 2.2 / llama-server)
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 16384];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req_txt = String::from_utf8_lossy(&buf[..n]);
            if req_txt.contains("/v1/systemone") {
                let resp =
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                let _ = sock.write_all(resp.as_bytes()).await;
                continue;
            }
            let body = serde_json::json!({
                "id": "cmpl-1",
                "model": "laya-local-gguf",
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": r#"{"tier":"hard","risk":true,"confidence":0.91,"reason":"concurrent double-spend state invariant"}"#
                    },
                    "finish_reason": "stop"
                }]
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            break;
        }
    });

    let dcfg = DecideConfig {
        laya_endpoint: format!("http://127.0.0.1:{port}"),
        ..Default::default()
    };
    let live_eng = DecideEngine::new(dcfg, LlmEgressPolicy::LocalOnly);
    let dec = live_eng
        .route_turn(&RouteRequest {
            prompt: "Ensure two concurrent transfers never double-spend the same balance.".into(),
            current_gear: Some(Gear::G1Local),
            ..Default::default()
        })
        .await;
    assert_eq!(dec.tier, DifficultyTier::Hard);
    assert_ne!(
        format!("{:?}", dec.backend),
        "LocalCalibrated",
        "expected live model backend when OpenAI-compatible local server responds, got {:?}",
        dec.backend
    );

    srv.abort();
}
