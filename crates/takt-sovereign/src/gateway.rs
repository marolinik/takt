use anyhow::{Result, bail};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use takt_sec::{AuditLedger, SecretAirlock, SovereignGuard};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONCURRENT_CONNS: usize = 128;

pub(crate) enum HttpReadError {
    BadRequest(&'static str),
    PayloadTooLarge(&'static str),
    Timeout,
    Io(std::io::Error),
}

fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamQuota {
    pub team_id: String,
    pub bearer_token: String,
    pub max_tokens: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayConfig {
    pub bind_addr: String,
    pub upstreams: Vec<String>,
    pub teams: Vec<TeamQuota>,
    pub audit_dir: PathBuf,
    pub enforce_lan_upstreams: bool,
}

struct GatewayInner {
    cfg: GatewayConfig,
    rr_counter: AtomicUsize,
    team_usage: Mutex<HashMap<String, usize>>,
    audit: Mutex<AuditLedger>,
    client: Client,
}

/// Starts the pure-Rust TAKT Sovereign Team Gearbox Gateway:
/// - Round-robin load balancing across on-prem GPU backends (vLLM / SGLang / Ollama)
/// - Hard LAN-only upstream enforcement (`SovereignGuard`)
/// - Per-team RBAC Bearer tokens & token quotas (401 / 429)
/// - Centralized DLP Secret Airlock redacting secrets before any prompt hits GPUs
/// - Append-only BLAKE3 cryptographic audit ledger
pub async fn start_gateway(
    cfg: GatewayConfig,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    if cfg.upstreams.is_empty() {
        bail!("Team Gearbox Gateway requires at least one upstream GPU endpoint");
    }
    for u in &cfg.upstreams {
        SovereignGuard::check_endpoint(u, cfg.enforce_lan_upstreams)?;
    }

    let audit = AuditLedger::open(&cfg.audit_dir)?;
    let listener = TcpListener::bind(&cfg.bind_addr).await?;
    let local_addr = listener.local_addr()?;

    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(90))
        .build()?;

    let state = Arc::new(GatewayInner {
        cfg,
        rr_counter: AtomicUsize::new(0),
        team_usage: Mutex::new(HashMap::new()),
        audit: Mutex::new(audit),
        client,
    });

    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_gateway_conn(stream, st).await;
            });
        }
    });

    Ok((local_addr, handle))
}

async fn handle_gateway_conn(mut stream: TcpStream, state: Arc<GatewayInner>) -> Result<()> {
    let (method, path, headers, body) = match read_http_request(&mut stream).await {
        Ok(Some(v)) => v,
        Ok(None) => return Ok(()),
        Err(HttpReadError::BadRequest(msg)) => {
            let j = serde_json::json!({"error": msg}).to_string();
            let _ = write_http_json(&mut stream, 400, "Bad Request", &j).await;
            return Ok(());
        }
        Err(HttpReadError::PayloadTooLarge(msg)) => {
            let j = serde_json::json!({"error": msg}).to_string();
            let _ = write_http_json(&mut stream, 413, "Payload Too Large", &j).await;
            return Ok(());
        }
        Err(HttpReadError::Timeout) => {
            let _ = write_http_json(
                &mut stream,
                408,
                "Request Timeout",
                r#"{"error":"request_read_timeout"}"#,
            )
            .await;
            return Ok(());
        }
        Err(HttpReadError::Io(e)) => return Err(e.into()),
    };

    if method == "GET" && path == "/health" {
        let json = serde_json::json!({
            "status": "ok",
            "service": "takt-sovereign-gateway",
            "upstreams": state.cfg.upstreams.len(),
            "teams": state.cfg.teams.len()
        })
        .to_string();
        write_http_json(&mut stream, 200, "OK", &json).await?;
        return Ok(());
    }

    if method != "POST" || !path.starts_with("/v1/chat/completions") {
        write_http_json(&mut stream, 404, "Not Found", r#"{"error":"not_found"}"#).await?;
        return Ok(());
    }

    // 1. RBAC Bearer Token Check
    let auth_header = headers
        .get("authorization")
        .map(String::as_str)
        .unwrap_or("");
    let presented = auth_header.strip_prefix("Bearer ").unwrap_or("").trim();
    let Some(team) = state
        .cfg
        .teams
        .iter()
        .find(|t| ct_eq(&t.bearer_token, presented))
    else {
        if let Ok(mut a) = state.audit.lock() {
            let _ = a.record("GATEWAY_AUTH_DENIED", "invalid_bearer_token");
        }
        write_http_json(
            &mut stream,
            401,
            "Unauthorized",
            r#"{"error":"unauthorized"}"#,
        )
        .await?;
        return Ok(());
    };

    // 2. Team Quota Check
    let est_tokens = (body.len() / 4).max(1);
    let quota_exceeded = {
        let mut usage = state.team_usage.lock().unwrap();
        let current = *usage.get(&team.team_id).unwrap_or(&0);
        if current + est_tokens > team.max_tokens {
            true
        } else {
            *usage.entry(team.team_id.clone()).or_insert(0) += est_tokens;
            false
        }
    };
    if quota_exceeded {
        if let Ok(mut a) = state.audit.lock() {
            let _ = a.record("GATEWAY_QUOTA_EXCEEDED", &format!("team={}", team.team_id));
        }
        write_http_json(
            &mut stream,
            429,
            "Too Many Requests",
            r#"{"error":"team_quota_exceeded"}"#,
        )
        .await?;
        return Ok(());
    }

    // 3. Centralized DLP Secret Airlock Redaction (JSON-aware, preserves ordinary code)
    let (clean_body, redaction_count) =
        if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&body) {
            let n = redact_json_value(&mut val);
            (
                serde_json::to_string(&val).unwrap_or_else(|_| body.clone()),
                n,
            )
        } else {
            let rep = SecretAirlock::redact(&body);
            (rep.sanitized, rep.count)
        };

    // 4. Round-Robin On-Prem GPU Backend Routing
    let idx = state.rr_counter.fetch_add(1, Ordering::Relaxed) % state.cfg.upstreams.len();
    let upstream = &state.cfg.upstreams[idx];
    let target_url = format!("{}/chat/completions", upstream.trim_end_matches('/'));

    if let Ok(mut a) = state.audit.lock() {
        let _ = a.record(
            "GATEWAY_FORWARD",
            &format!(
                "team={} upstream={} est_tok={} dlp_redacted={}",
                team.team_id, upstream, est_tokens, redaction_count
            ),
        );
    }

    let resp = state
        .client
        .post(&target_url)
        .header("content-type", "application/json")
        .body(clean_body)
        .send()
        .await;

    match resp {
        Ok(up) => {
            let status = up.status().as_u16();
            let reason = up.status().canonical_reason().unwrap_or("OK");
            let resp_body = up.text().await.unwrap_or_default();
            write_http_json(&mut stream, status, reason, &resp_body).await?;
        }
        Err(e) => {
            let err_json =
                serde_json::json!({"error": format!("upstream_failed: {}", e)}).to_string();
            write_http_json(&mut stream, 502, "Bad Gateway", &err_json).await?;
        }
    }

    Ok(())
}

pub(crate) async fn read_http_request(
    stream: &mut TcpStream,
) -> std::result::Result<Option<(String, String, HashMap<String, String>, String)>, HttpReadError> {
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    let mut hdr_end_opt: Option<usize> = None;
    let mut content_len = 0usize;

    let read_res = tokio::time::timeout(READ_TIMEOUT, async {
        loop {
            let n = stream.read(&mut chunk).await.map_err(HttpReadError::Io)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);

            if hdr_end_opt.is_none() {
                if let Some(pos) = find_header_end(&buf) {
                    if pos > MAX_HEADER_BYTES {
                        return Err(HttpReadError::BadRequest("request headers too large"));
                    }
                    hdr_end_opt = Some(pos);
                    let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                    let mut seen_cl: Option<usize> = None;
                    for line in hdr_str.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            let raw_v = v.trim();
                            if raw_v.is_empty() || !raw_v.bytes().all(|b| b.is_ascii_digit()) {
                                return Err(HttpReadError::BadRequest(
                                    "invalid Content-Length header",
                                ));
                            }
                            let parsed = raw_v.parse::<usize>().map_err(|_| {
                                HttpReadError::PayloadTooLarge("Content-Length exceeds limit")
                            })?;
                            if parsed > MAX_BODY_BYTES {
                                return Err(HttpReadError::PayloadTooLarge(
                                    "Content-Length exceeds maximum allowed body size",
                                ));
                            }
                            if let Some(prev) = seen_cl
                                && prev != parsed
                            {
                                return Err(HttpReadError::BadRequest(
                                    "conflicting Content-Length headers",
                                ));
                            }
                            seen_cl = Some(parsed);
                            content_len = parsed;
                        }
                    }
                } else if buf.len() > MAX_HEADER_BYTES {
                    return Err(HttpReadError::BadRequest("request headers too large"));
                }
            }

            if buf.len() > MAX_HEADER_BYTES + 4 + MAX_BODY_BYTES {
                return Err(HttpReadError::PayloadTooLarge(
                    "request body exceeds maximum allowed size",
                ));
            }

            if let Some(pos) = hdr_end_opt {
                let needed = pos
                    .checked_add(4)
                    .and_then(|s| s.checked_add(content_len))
                    .ok_or(HttpReadError::PayloadTooLarge("Content-Length overflow"))?;
                if buf.len() >= needed {
                    break;
                }
            }
        }
        Ok(())
    })
    .await;

    match read_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(HttpReadError::Timeout),
    }

    if buf.is_empty() {
        return Ok(None);
    }
    let Some(hdr_end) = hdr_end_opt else {
        return Ok(None);
    };

    let hdr_text = String::from_utf8_lossy(&buf[..hdr_end]);
    let mut lines = hdr_text.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let body_start = hdr_end + 4;
    let body_end = body_start
        .checked_add(content_len)
        .ok_or(HttpReadError::PayloadTooLarge("Content-Length overflow"))?
        .min(buf.len());
    let body = String::from_utf8_lossy(&buf[body_start..body_end]).to_string();

    Ok(Some((method, path, headers, body)))
}

fn redact_json_value(val: &mut serde_json::Value) -> usize {
    match val {
        serde_json::Value::String(s) => {
            let rep = SecretAirlock::redact(s);
            if rep.count > 0 {
                *s = rep.sanitized;
            }
            rep.count
        }
        serde_json::Value::Array(arr) => arr.iter_mut().map(redact_json_value).sum(),
        serde_json::Value::Object(map) => map.values_mut().map(redact_json_value).sum(),
        _ => 0,
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub(crate) async fn write_http_json(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
) -> Result<()> {
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        reason,
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn gateway_enforces_rbac_dlp_airlock_round_robin_and_quotas() {
        // Spawn a mock LAN GPU backend verifying DLP redaction
        let gpu_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gpu_addr = gpu_listener.local_addr().unwrap();
        let saw_secret = Arc::new(AtomicUsize::new(0));
        let saw_secret_c = Arc::clone(&saw_secret);

        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = gpu_listener.accept().await else {
                    break;
                };
                let sc = Arc::clone(&saw_secret_c);
                tokio::spawn(async move {
                    if let Ok(Some((_, _, _, body))) = read_http_request(&mut s).await {
                        if body.contains("sk-proj-secret12345678901234567890") {
                            sc.fetch_add(1, Ordering::SeqCst);
                        }
                        let ok = r#"{"choices":[{"message":{"content":"ok"}}]}"#;
                        let _ = write_http_json(&mut s, 200, "OK", ok).await;
                    }
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let cfg = GatewayConfig {
            bind_addr: "127.0.0.1:0".into(),
            upstreams: vec![format!("http://{}/v1", gpu_addr)],
            teams: vec![TeamQuota {
                team_id: "platform".into(),
                bearer_token: "team-secret-tok".into(),
                max_tokens: 40,
            }],
            audit_dir: tmp.path().to_path_buf(),
            enforce_lan_upstreams: true,
        };

        let (gw_addr, handle) = start_gateway(cfg).await.unwrap();
        let client = Client::builder().no_proxy().build().unwrap();
        let url = format!("http://{}/v1/chat/completions", gw_addr);

        // 1. Wrong bearer token -> 401
        let r_unauth = client
            .post(&url)
            .bearer_auth("wrong")
            .body(r#"{"messages":[{"role":"user","content":"hi"}]}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r_unauth.status().as_u16(), 401);

        // 2. Valid bearer with accidental secret -> 200 AND DLP redacted before GPU!
        let r_ok = client
            .post(&url)
            .bearer_auth("team-secret-tok")
            .body(r#"{"messages":[{"role":"user","content":"key=sk-proj-secret12345678901234567890"}]}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status().as_u16(), 200);
        assert_eq!(
            saw_secret.load(Ordering::SeqCst),
            0,
            "Gateway DLP failed to redact secret!"
        );

        // 3. Exceeding team quota -> 429
        let r_quota = client
            .post(&url)
            .bearer_auth("team-secret-tok")
            .body(r#"{"messages":[{"role":"user","content":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r_quota.status().as_u16(), 429);

        // 4. Audit chain recorded every gateway action cleanly
        let ver = AuditLedger::verify_chain(tmp.path()).unwrap();
        assert!(ver.valid);
        assert!(ver.entries_checked >= 3);

        handle.abort();
    }
}
