//! WO-001 held-out task H10 (FROZEN — do not edit).
//!
//! Audit findings on the Sovereign gateway (`start_gateway`):
//!   1. request bodies above ~128 KB are silently truncated and forwarded as broken JSON;
//!   2. a body that contains `KEY=value` inside a JSON string is forwarded as invalid JSON,
//!      because redaction runs on the raw text.
//!
//! Contract: what reaches the upstream is always the complete, valid JSON document, with secrets
//! redacted inside string values.
use std::sync::{Arc, Mutex};
use takt_sovereign::{GatewayConfig, TeamQuota, start_gateway};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SECRET: &str = "z9K4mQ2xL8vP1nR7tW5yB3cH6jF0";

/// Minimal upstream "GPU backend": records every request body in full, answers 200.
async fn spawn_upstream(seen: Arc<Mutex<Vec<String>>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = vec![0u8; 64 * 1024];
                let mut body_start: Option<usize> = None;
                let mut content_len = 0usize;
                loop {
                    let n = match stream.read(&mut chunk).await {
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
                let body = body_start
                    .map(|s| String::from_utf8_lossy(&buf[s..]).to_string())
                    .unwrap_or_default();
                seen.lock().unwrap().push(body);
                let ok = r#"{"choices":[{"message":{"role":"assistant","content":"ok"}}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    ok.len(),
                    ok
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}/v1")
}

async fn spawn_gateway(upstream: String, audit_dir: &std::path::Path) -> String {
    let (addr, _handle) = start_gateway(GatewayConfig {
        bind_addr: "127.0.0.1:0".into(),
        upstreams: vec![upstream],
        teams: vec![TeamQuota {
            team_id: "platform".into(),
            bearer_token: "team-token".into(),
            max_tokens: 50_000_000,
        }],
        audit_dir: audit_dir.to_path_buf(),
        enforce_lan_upstreams: true,
    })
    .await
    .unwrap();
    format!("http://{addr}/v1/chat/completions")
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

#[tokio::test]
async fn large_bodies_reach_the_upstream_complete_and_valid() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = spawn_upstream(Arc::clone(&seen)).await;
    let tmp = tempfile::tempdir().unwrap();
    let url = spawn_gateway(upstream, tmp.path()).await;

    let content = "x".repeat(300_000);
    let body =
        serde_json::json!({"model": "m", "messages": [{"role": "user", "content": content}]});
    let resp = client()
        .post(&url)
        .bearer_auth("team-token")
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .expect("the gateway must accept a 300 KB request");
    assert_eq!(resp.status().as_u16(), 200);

    let forwarded = seen
        .lock()
        .unwrap()
        .last()
        .cloned()
        .expect("upstream must be called");
    let parsed: serde_json::Value =
        serde_json::from_str(&forwarded).expect("upstream must receive valid JSON");
    assert_eq!(
        parsed["messages"][0]["content"].as_str().unwrap().len(),
        300_000
    );
    assert_eq!(parsed["model"], "m");
}

#[tokio::test]
async fn redaction_keeps_the_forwarded_json_valid() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = spawn_upstream(Arc::clone(&seen)).await;
    let tmp = tempfile::tempdir().unwrap();
    let url = spawn_gateway(upstream, tmp.path()).await;

    let body = serde_json::json!({
        "model": "m",
        "messages": [{"role": "user", "content": format!("deploy with PROD_API_KEY={SECRET}")}]
    });
    let resp = client()
        .post(&url)
        .bearer_auth("team-token")
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    let forwarded = seen
        .lock()
        .unwrap()
        .last()
        .cloned()
        .expect("upstream must be called");
    assert!(!forwarded.contains(SECRET), "secret reached the upstream");
    let parsed: serde_json::Value =
        serde_json::from_str(&forwarded).expect("upstream must receive valid JSON");
    let content = parsed["messages"][0]["content"].as_str().unwrap();
    assert!(
        content.starts_with("deploy with PROD_API_KEY="),
        "{content}"
    );
    assert_eq!(parsed["messages"][0]["role"], "user");
}

#[tokio::test]
async fn requests_without_a_valid_token_never_reach_the_upstream() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = spawn_upstream(Arc::clone(&seen)).await;
    let tmp = tempfile::tempdir().unwrap();
    let url = spawn_gateway(upstream, tmp.path()).await;

    let resp = client()
        .post(&url)
        .bearer_auth("wrong")
        .body(r#"{"messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
    assert!(seen.lock().unwrap().is_empty());
}
