//! Multiplexed Server-Sent Events (`GET /api/events`) event bus for TAKT Studio v2.1.
//!
//! Replaces multi-stream `EventSource` polling (which leaks tokens in query strings and
//! exhausts Chrome's 6-connection HTTP/1.1 cap) with ONE authenticated `fetch()` +
//! `ReadableStream` SSE stream carrying chat tokens, job progress, `⚡ Break It` attacks,
//! and preview reload beats, with a ring buffer supporting `Last-Event-ID` replay.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

const RING_CAPACITY: usize = 256;
const BROADCAST_CAPACITY: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StudioSseEvent {
    pub id: u64,
    pub event: String,
    pub data: Value,
}

impl StudioSseEvent {
    pub fn to_sse_frame(&self) -> String {
        let payload = serde_json::to_string(&self.data).unwrap_or_else(|_| "{}".into());
        format!("id: {}\nevent: {}\ndata: {}\n\n", self.id, self.event, payload)
    }
}

pub struct EventBus {
    next_id: AtomicU64,
    ring: Mutex<VecDeque<StudioSseEvent>>,
    tx: broadcast::Sender<StudioSseEvent>,
}

impl EventBus {
    pub fn new() -> Arc<Self> {
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            ring: Mutex::new(VecDeque::with_capacity(RING_CAPACITY)),
            tx,
        })
    }

    pub fn publish(&self, event: impl Into<String>, data: Value) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let ev = StudioSseEvent {
            id,
            event: event.into(),
            data,
        };
        {
            let mut ring = self.ring.lock().unwrap();
            if ring.len() >= RING_CAPACITY {
                ring.pop_front();
            }
            ring.push_back(ev.clone());
        }
        let _ = self.tx.send(ev);
        id
    }

    pub fn subscribe(&self) -> broadcast::Receiver<StudioSseEvent> {
        self.tx.subscribe()
    }

    pub fn replay_since(&self, last_id: u64) -> Vec<StudioSseEvent> {
        let ring = self.ring.lock().unwrap();
        ring.iter()
            .filter(|e| e.id > last_id)
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn event_bus_replays_after_last_event_id_and_formats_sse() {
        let bus = EventBus::new();
        let id1 = bus.publish("chat_delta", json!({"delta": "Hel"}));
        let id2 = bus.publish("chat_delta", json!({"delta": "lo"}));
        assert!(id2 > id1);
        let missed = bus.replay_since(id1);
        assert_eq!(missed.len(), 1);
        assert_eq!(missed[0].id, id2);
        let frame = missed[0].to_sse_frame();
        assert!(frame.starts_with(&format!("id: {id2}\nevent: chat_delta\ndata: ")));
        assert!(frame.ends_with("\n\n"));
    }
}
