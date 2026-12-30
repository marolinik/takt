//! Persistence of every analyst request and answer (`takt-asked/1`, SPEC-6 §1.5).

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use takt_router::ChatMessage;

pub const ASKED_FORMAT_ID: &str = "takt-asked/1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AskedRecord {
    pub format: String,
    pub n: usize,
    pub role: String,
    pub criterion: Option<String>,
    pub refill: bool,
    pub attempt: usize,
    pub started_at: String,
    pub seconds: f64,
    pub messages: Vec<ChatMessage>,
    pub answer: String,
    pub finish_reason: String,
    pub prompt_tokens: usize,
    pub completion_tokens: usize,
    pub usable: bool,
    pub fault: Option<String>,
}

pub fn asked_filename(n: usize, role: &str, criterion: Option<&str>) -> String {
    match (role, criterion) {
        ("uat", Some(cid)) if !cid.is_empty() => format!("{n:03}-uat-{cid}.json"),
        _ => format!("{n:03}-{role}.json"),
    }
}

enum SlotState {
    InFlight,
    Ready(Box<AskedRecord>),
    Discarded,
}

struct PendingSlot {
    id: u64,
    state: SlotState,
}

struct AskedInner {
    next_slot_id: u64,
    next_n: usize,
    queue: VecDeque<PendingSlot>,
}

/// Thread-safe recorder that numbers kept analyst requests strictly in the order they were
/// started (`1, 2, 3, ...`), writing each file to `.takt/build/<id>/sealed/asked/`.
///
/// Discarded slots (e.g. a concurrent request that failed beside others and is retried alone)
/// consume no number and write no file, preserving gap-free start-order numbering.
pub struct AskedLog {
    dir: PathBuf,
    inner: Mutex<AskedInner>,
}

impl AskedLog {
    pub fn open(bdir: &Path) -> Arc<Self> {
        let dir = bdir.join("sealed").join("asked");
        let existing_max = scan_existing_max_n(&dir);
        Arc::new(Self {
            dir,
            inner: Mutex::new(AskedInner {
                next_slot_id: 1,
                next_n: existing_max,
                queue: VecDeque::new(),
            }),
        })
    }

    pub fn reserve(self: &Arc<Self>) -> AskedSlotGuard {
        let mut guard = self.inner.lock().unwrap();
        let id = guard.next_slot_id;
        guard.next_slot_id += 1;
        guard.queue.push_back(PendingSlot {
            id,
            state: SlotState::InFlight,
        });
        AskedSlotGuard {
            log: Arc::clone(self),
            slot_id: id,
            settled: false,
        }
    }

    pub fn total_written(&self) -> usize {
        self.inner.lock().unwrap().next_n
    }

    fn finish_slot(&self, slot_id: u64, record: AskedRecord) -> Result<()> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(slot) = guard.queue.iter_mut().find(|s| s.id == slot_id) {
            slot.state = SlotState::Ready(Box::new(record));
        }
        self.flush_locked(&mut guard)
    }

    fn discard_slot(&self, slot_id: u64) {
        let mut guard = self.inner.lock().unwrap();
        if let Some(slot) = guard.queue.iter_mut().find(|s| s.id == slot_id) {
            slot.state = SlotState::Discarded;
        }
        let _ = self.flush_locked(&mut guard);
    }

    fn flush_locked(&self, inner: &mut AskedInner) -> Result<()> {
        while let Some(front) = inner.queue.front() {
            match front.state {
                SlotState::InFlight => break,
                SlotState::Discarded => {
                    inner.queue.pop_front();
                }
                SlotState::Ready(_) => {
                    let Some(PendingSlot {
                        state: SlotState::Ready(mut rec),
                        ..
                    }) = inner.queue.pop_front()
                    else {
                        unreachable!()
                    };
                    inner.next_n += 1;
                    rec.n = inner.next_n;
                    std::fs::create_dir_all(&self.dir)?;
                    let fname = asked_filename(rec.n, &rec.role, rec.criterion.as_deref());
                    let path = self.dir.join(fname);
                    let json = serde_json::to_string_pretty(&*rec)?;
                    std::fs::write(&path, json)?;
                }
            }
        }
        Ok(())
    }
}

pub struct AskedSlotGuard {
    log: Arc<AskedLog>,
    slot_id: u64,
    settled: bool,
}

impl AskedSlotGuard {
    pub fn finish(mut self, record: AskedRecord) -> Result<()> {
        self.settled = true;
        self.log.finish_slot(self.slot_id, record)
    }

    pub fn discard(mut self) {
        self.settled = true;
        self.log.discard_slot(self.slot_id);
    }
}

impl Drop for AskedSlotGuard {
    fn drop(&mut self) {
        if !self.settled {
            self.settled = true;
            self.log.discard_slot(self.slot_id);
        }
    }
}

fn scan_existing_max_n(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut max_n = 0usize;
    let mut count = 0usize;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        count += 1;
        if let Ok(raw) = std::fs::read_to_string(&p)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && let Some(n) = val["n"].as_u64()
        {
            max_n = max_n.max(n as usize);
        }
    }
    max_n.max(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rec(role: &str, crit: Option<&str>) -> AskedRecord {
        AskedRecord {
            format: ASKED_FORMAT_ID.into(),
            n: 0,
            role: role.into(),
            criterion: crit.map(str::to_string),
            refill: false,
            attempt: 1,
            started_at: "2026-12-14T12:00:00.000Z".into(),
            seconds: 1.25,
            messages: vec![ChatMessage::system("s"), ChatMessage::user("u")],
            answer: "ok".into(),
            finish_reason: "stop".into(),
            prompt_tokens: 10,
            completion_tokens: 5,
            usable: true,
            fault: None,
        }
    }

    #[test]
    fn preserves_start_order_and_skips_discarded_without_gaps() {
        let tmp = tempfile::tempdir().unwrap();
        let log = AskedLog::open(tmp.path());

        let g1 = log.reserve();
        let g2 = log.reserve();
        let g3 = log.reserve();

        // g3 finishes before g1, g2 is discarded
        g3.finish(sample_rec("plan", None)).unwrap();
        assert_eq!(log.total_written(), 0);

        g2.discard();
        assert_eq!(log.total_written(), 0);

        g1.finish(sample_rec("uat", Some("AC-1"))).unwrap();
        assert_eq!(log.total_written(), 2);

        let dir = tmp.path().join("sealed").join("asked");
        let f1: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("001-uat-AC-1.json")).unwrap())
                .unwrap();
        let f2: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("002-plan.json")).unwrap())
                .unwrap();
        assert_eq!(f1["n"], 1);
        assert_eq!(f1["criterion"], "AC-1");
        assert!(f1["fault"].is_null());
        assert_eq!(f2["n"], 2);
        assert!(f2["criterion"].is_null());
    }
}
