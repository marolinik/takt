//! WO-002 control case C02 (FROZEN - do not edit).
//! Target file: crates/takt-sovereign/src/relay.rs
//!
//! A request path ends at `?`. `GET /health?probe=1` asks for `/health`; a query string never
//! decides which handler answers. A path that merely starts like a route is still unknown.

use reqwest::Client;
use takt_sovereign::{LeaseAcquireReq, start_relay};

async fn relay() -> (String, Client, tokio::task::JoinHandle<()>) {
    let (addr, handle) = start_relay("127.0.0.1:0").await.unwrap();
    let client = Client::builder().no_proxy().build().unwrap();
    (format!("http://{addr}"), client, handle)
}

async fn status(client: &Client, url: String) -> u16 {
    client.get(url).send().await.unwrap().status().as_u16()
}

#[tokio::test]
async fn a_health_probe_with_a_query_string_is_answered() {
    let (base, client, handle) = relay().await;
    assert_eq!(status(&client, format!("{base}/health")).await, 200);
    assert_eq!(status(&client, format!("{base}/health?probe=1")).await, 200);
    assert_eq!(status(&client, format!("{base}/health?")).await, 200);
    assert_eq!(
        status(&client, format!("{base}/health?t=1796830000&source=lb")).await,
        200
    );
    handle.abort();
}

#[tokio::test]
async fn list_routes_ignore_the_query_string() {
    let (base, client, handle) = relay().await;
    let leases = client
        .get(format!("{base}/leases?owner=alice"))
        .send()
        .await
        .unwrap();
    assert_eq!(leases.status().as_u16(), 200);
    assert!(leases.json::<serde_json::Value>().await.unwrap().is_array());
    let scars = client
        .get(format!("{base}/scars?since=0"))
        .send()
        .await
        .unwrap();
    assert_eq!(scars.status().as_u16(), 200);
    assert!(scars.json::<serde_json::Value>().await.unwrap().is_array());
    handle.abort();
}

#[tokio::test]
async fn a_post_with_a_query_string_reaches_its_handler() {
    let (base, client, handle) = relay().await;
    let acquire = |owner: &str| {
        client
            .post(format!("{base}/leases/acquire?trace=abc"))
            .json(&LeaseAcquireReq {
                symbol_id: "src/auth.rs::verify_jwt".into(),
                owner: owner.into(),
                loop_id: format!("loop-{owner}"),
                ttl_secs: 120,
            })
            .send()
    };
    assert_eq!(acquire("alice").await.unwrap().status().as_u16(), 200);
    assert_eq!(
        acquire("bob").await.unwrap().status().as_u16(),
        409,
        "the lease taken through the same route is held"
    );
    let listed: serde_json::Value = client
        .get(format!("{base}/leases"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed.as_array().map(|a| a.len()), Some(1));
    handle.abort();
}

#[tokio::test]
async fn paths_that_only_start_like_a_route_stay_unknown() {
    let (base, client, handle) = relay().await;
    for path in [
        "/healthz",
        "/health/live",
        "/leasesx?owner=a",
        "/scars-old",
        "/nothing?health",
        "/?path=/health",
    ] {
        assert_eq!(
            status(&client, format!("{base}{path}")).await,
            404,
            "{path}"
        );
    }
    handle.abort();
}
