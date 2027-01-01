use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts: String,
    pub event: String,
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditVerification {
    pub valid: bool,
    pub entries_checked: usize,
    pub first_corrupt_line: Option<usize>,
    pub head_hash: String,
}

/// Tamper-evident append-only BLAKE3 hash-chained ledger (`.takt/audit.jsonl`).
pub struct AuditLedger {
    path: PathBuf,
    meta_path: PathBuf,
    last_hash: String,
    entry_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuditMeta {
    expected_entries: usize,
    head_hash: String,
}

impl AuditLedger {
    pub fn open(repo_root: &Path) -> Result<Self> {
        let dir = repo_root.join(".takt");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("audit.jsonl");
        let meta_path = dir.join("audit.meta");

        let (last_hash, entry_count) = if path.exists() {
            let content = std::fs::read_to_string(&path)?;
            let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
            let count = lines.len();
            let last_hash = lines
                .last()
                .and_then(|l| serde_json::from_str::<AuditEntry>(l).ok())
                .map(|e| e.hash)
                .unwrap_or_else(|| "GENESIS".into());
            (last_hash, count)
        } else {
            ("GENESIS".into(), 0)
        };

        Ok(Self {
            path,
            meta_path,
            last_hash,
            entry_count,
        })
    }

    pub fn record(&mut self, event: &str, detail: &str) -> Result<String> {
        let ts = Utc::now().to_rfc3339();
        let hash = compute_entry_hash(&ts, event, detail, &self.last_hash);
        let entry = AuditEntry {
            ts,
            event: event.to_string(),
            detail: detail.to_string(),
            prev_hash: self.last_hash.clone(),
            hash: hash.clone(),
        };
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(f, "{}", serde_json::to_string(&entry)?)?;

        self.entry_count += 1;
        self.last_hash = hash.clone();

        // Update sidecar metadata
        let meta = AuditMeta {
            expected_entries: self.entry_count,
            head_hash: self.last_hash.clone(),
        };
        std::fs::write(&self.meta_path, serde_json::to_string(&meta)?)?;

        Ok(hash)
    }

    pub fn verify_chain(repo_root: &Path) -> Result<AuditVerification> {
        let path = repo_root.join(".takt").join("audit.jsonl");
        let meta_path = repo_root.join(".takt").join("audit.meta");

        // Check if ledger file exists
        if !path.exists() {
            // If meta file exists, it means entries were recorded but ledger was deleted
            if meta_path.exists() {
                return Ok(AuditVerification {
                    valid: false,
                    entries_checked: 0,
                    first_corrupt_line: Some(1),
                    head_hash: "GENESIS".into(),
                });
            }
            // No ledger and no meta - never recorded anything
            return Ok(AuditVerification {
                valid: true,
                entries_checked: 0,
                first_corrupt_line: None,
                head_hash: "GENESIS".into(),
            });
        }

        let raw = std::fs::read_to_string(&path)?;
        let mut expected_prev = "GENESIS".to_string();
        let mut count = 0usize;
        let mut last_entry_hash = String::new();

        for (idx, line) in raw.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            count += 1;
            let Ok(entry) = serde_json::from_str::<AuditEntry>(line) else {
                return Ok(AuditVerification {
                    valid: false,
                    entries_checked: count,
                    first_corrupt_line: Some(idx + 1),
                    head_hash: expected_prev,
                });
            };
            let recomputed =
                compute_entry_hash(&entry.ts, &entry.event, &entry.detail, &entry.prev_hash);
            if entry.prev_hash != expected_prev || entry.hash != recomputed {
                return Ok(AuditVerification {
                    valid: false,
                    entries_checked: count,
                    first_corrupt_line: Some(idx + 1),
                    head_hash: expected_prev,
                });
            }
            expected_prev = entry.hash.clone();
            last_entry_hash = entry.hash;
        }

        // Check against sidecar metadata if it exists
        if meta_path.exists() {
            let meta_content = std::fs::read_to_string(&meta_path)?;
            if let Ok(meta) = serde_json::from_str::<AuditMeta>(&meta_content) {
                // Verify entry count matches
                if count != meta.expected_entries {
                    return Ok(AuditVerification {
                        valid: false,
                        entries_checked: count,
                        first_corrupt_line: Some(count + 1),
                        head_hash: expected_prev,
                    });
                }
                // Verify head hash matches
                if !last_entry_hash.is_empty() && last_entry_hash != meta.head_hash {
                    return Ok(AuditVerification {
                        valid: false,
                        entries_checked: count,
                        first_corrupt_line: Some(count),
                        head_hash: expected_prev,
                    });
                }
            }
        }

        Ok(AuditVerification {
            valid: true,
            entries_checked: count,
            first_corrupt_line: None,
            head_hash: expected_prev,
        })
    }
}

fn compute_entry_hash(ts: &str, event: &str, detail: &str, prev_hash: &str) -> String {
    let payload = format!("{}|{}|{}|{}", ts, event, detail, prev_hash);
    blake3::hash(payload.as_bytes()).to_hex().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_chain_detects_tampering() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ledger = AuditLedger::open(tmp.path()).unwrap();
        ledger.record("LOOP_START", "goal=fast").unwrap();
        ledger.record("LOOP_CONVERGED", "ms=12").unwrap();

        let ok = AuditLedger::verify_chain(tmp.path()).unwrap();
        assert!(ok.valid);
        assert_eq!(ok.entries_checked, 2);

        // Tamper with line 1
        let path = tmp.path().join(".takt/audit.jsonl");
        let mutated = std::fs::read_to_string(&path)
            .unwrap()
            .replace("goal=fast", "goal=evil");
        std::fs::write(&path, mutated).unwrap();

        let bad = AuditLedger::verify_chain(tmp.path()).unwrap();
        assert!(!bad.valid);
        assert_eq!(bad.first_corrupt_line, Some(1));
    }
}
