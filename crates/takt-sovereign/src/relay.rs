use crate::gateway::{HttpReadError, read_http_request, write_http_json};
use anyhow::Result;
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use takt_core::SymbolLease;
use takt_scars::Scar;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseAcquireReq {
    pub symbol_id: String,
    pub owner: String,
    pub loop_id: String,
    pub ttl_secs: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseReleaseReq {
    pub symbol_id: String,
    pub owner: String,
}

#[derive(Default)]
pub struct RelayState {
    leases: Mutex<HashMap<String, SymbolLease>>,
    org_scars: Mutex<HashMap<String, Scar>>,
}

/// Starts the TAKT Sovereign Real-Time Symbol Lease & Org-Wide Knowledge Graph Relay:
/// - `POST /leases/acquire` (200 OK or 409 Conflict when another developer holds the symbol)
/// - `POST /leases/release`
/// - `GET  /leases`
/// - `POST /scars/sync` (merges Bitemporal Scars across all company repositories)
/// - `GET  /scars` (returns active org-wide scars)
pub async fn start_relay(bind_addr: &str) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let state = Arc::new(RelayState::default());

    let sem = Arc::new(Semaphore::new(128));
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_relay_conn(stream, st).await;
            });
        }
    });

    Ok((local_addr, handle))
}

async fn handle_relay_conn(mut stream: TcpStream, state: Arc<RelayState>) -> Result<()> {
    let (method, raw_path, _headers, body) = match read_http_request(&mut stream).await {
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

    // Strip query string so routes like /health?probe=1 match /health
    let path = raw_path.split('?').next().unwrap_or(&raw_path).to_string();

    match (method.as_str(), path.as_str()) {
        ("GET", "/health") => {
            write_http_json(
                &mut stream,
                200,
                "OK",
                r#"{"status":"ok","service":"takt-sovereign-relay"}"#,
            )
            .await?;
        }
        ("GET", "/leases") => {
            let list: Vec<SymbolLease> = {
                let now = Utc::now();
                let mut guard = state.leases.lock().unwrap_or_else(|e| e.into_inner());
                guard.retain(|_, l| l.expires_at > now);
                guard.values().cloned().collect()
            };
            write_http_json(&mut stream, 200, "OK", &serde_json::to_string(&list)?).await?;
        }
        ("POST", "/leases/acquire") => {
            let Ok(req) = serde_json::from_str::<LeaseAcquireReq>(&body) else {
                write_http_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    r#"{"error":"invalid_json"}"#,
                )
                .await?;
                return Ok(());
            };
            let result = {
                let now = Utc::now();
                let mut guard = state.leases.lock().unwrap_or_else(|e| e.into_inner());
                guard.retain(|_, l| l.expires_at > now);

                if let Some(existing) = guard.get(&req.symbol_id) {
                    if existing.owner != req.owner {
                        Err(serde_json::json!({
                            "conflict": true,
                            "symbol_id": existing.symbol_id,
                            "current_owner": existing.owner,
                            "loop_id": existing.loop_id,
                            "expires_at": existing.expires_at
                        })
                        .to_string())
                    } else {
                        let lease = SymbolLease {
                            symbol_id: req.symbol_id.clone(),
                            owner: req.owner,
                            loop_id: req.loop_id,
                            acquired_at: now,
                            expires_at: now + Duration::seconds(req.ttl_secs.clamp(5, 3600)),
                        };
                        guard.insert(req.symbol_id, lease.clone());
                        Ok(serde_json::to_string(&lease)?)
                    }
                } else {
                    let lease = SymbolLease {
                        symbol_id: req.symbol_id.clone(),
                        owner: req.owner,
                        loop_id: req.loop_id,
                        acquired_at: now,
                        expires_at: now + Duration::seconds(req.ttl_secs.clamp(5, 3600)),
                    };
                    guard.insert(req.symbol_id, lease.clone());
                    Ok(serde_json::to_string(&lease)?)
                }
            };
            match result {
                Ok(json) => write_http_json(&mut stream, 200, "OK", &json).await?,
                Err(conflict) => write_http_json(&mut stream, 409, "Conflict", &conflict).await?,
            }
        }
        ("POST", "/leases/release") => {
            let Ok(req) = serde_json::from_str::<LeaseReleaseReq>(&body) else {
                write_http_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    r#"{"error":"invalid_json"}"#,
                )
                .await?;
                return Ok(());
            };
            let removed = {
                let mut guard = state.leases.lock().unwrap_or_else(|e| e.into_inner());
                let is_owner = guard
                    .get(&req.symbol_id)
                    .map(|l| l.owner == req.owner)
                    .unwrap_or(false);
                if is_owner {
                    guard.remove(&req.symbol_id);
                }
                is_owner
            };
            write_http_json(
                &mut stream,
                200,
                "OK",
                &serde_json::json!({"released": removed}).to_string(),
            )
            .await?;
        }
        ("POST", "/scars/sync") => {
            let Ok(incoming) = serde_json::from_str::<Vec<Scar>>(&body) else {
                write_http_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    r#"{"error":"invalid_scars_json"}"#,
                )
                .await?;
                return Ok(());
            };
            let (merged, total) = {
                let mut guard = state.org_scars.lock().unwrap_or_else(|e| e.into_inner());
                let mut merged = 0usize;
                for scar in incoming {
                    guard
                        .entry(scar.id.clone())
                        .and_modify(|e| {
                            e.hits = e.hits.max(scar.hits);
                            e.confidence = e.confidence.max(scar.confidence);
                            if scar.valid_to.is_some() {
                                e.valid_to = scar.valid_to;
                            }
                        })
                        .or_insert(scar);
                    merged += 1;
                }
                (merged, guard.len())
            };
            write_http_json(
                &mut stream,
                200,
                "OK",
                &serde_json::json!({"merged": merged, "org_total": total}).to_string(),
            )
            .await?;
        }
        ("GET", "/scars") => {
            let active: Vec<Scar> = {
                let guard = state.org_scars.lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .values()
                    .filter(|s| s.valid_to.is_none())
                    .cloned()
                    .collect()
            };
            write_http_json(&mut stream, 200, "OK", &serde_json::to_string(&active)?).await?;
        }
        _ => {
            write_http_json(&mut stream, 404, "Not Found", r#"{"error":"not_found"}"#).await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::Client;

    #[tokio::test]
    async fn relay_coordinates_symbol_leases_and_org_wide_scars() {
        let (addr, handle) = start_relay("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", addr);
        let client = Client::builder().no_proxy().build().unwrap();

        // Alice locks src/auth.rs::verify_jwt -> 200
        let r1 = client
            .post(format!("{}/leases/acquire", base))
            .json(&LeaseAcquireReq {
                symbol_id: "src/auth.rs::verify_jwt".into(),
                owner: "alice".into(),
                loop_id: "loop-a1".into(),
                ttl_secs: 120,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status().as_u16(), 200);

        // Bob tries same symbol -> 409 Conflict!
        let r2 = client
            .post(format!("{}/leases/acquire", base))
            .json(&LeaseAcquireReq {
                symbol_id: "src/auth.rs::verify_jwt".into(),
                owner: "bob".into(),
                loop_id: "loop-b1".into(),
                ttl_secs: 120,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status().as_u16(), 409);

        // Bob locks DIFFERENT symbol in the SAME file -> 200 OK!
        let r3 = client
            .post(format!("{}/leases/acquire", base))
            .json(&LeaseAcquireReq {
                symbol_id: "src/auth.rs::issue_jwt".into(),
                owner: "bob".into(),
                loop_id: "loop-b2".into(),
                ttl_secs: 120,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status().as_u16(), 200);

        // Org-wide scar sync
        let scar = Scar {
            id: "scar-org-1".into(),
            error_signature: "sig-wal".into(),
            symbol_scope: "repo-payments/db.rs".into(),
            lesson: "Always enable WAL before parallel transactions".into(),
            source: "human_reject".into(),
            valid_from: Utc::now().timestamp(),
            valid_to: None,
            hits: 3,
            confidence: 0.95,
        };
        let rs = client
            .post(format!("{}/scars/sync", base))
            .json(&vec![scar])
            .send()
            .await
            .unwrap();
        assert_eq!(rs.status().as_u16(), 200);

        let all_scars: Vec<Scar> = client
            .get(format!("{}/scars", base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(all_scars.len(), 1);
        assert!(all_scars[0].lesson.contains("WAL"));

        handle.abort();
    }
}
