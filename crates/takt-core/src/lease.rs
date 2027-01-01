use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Normalize a symbol id so that different path spellings of the same file
/// (e.g. `src\auth.rs`, `./src/auth.rs`, `src/auth.rs`) map to one canonical form.
fn normalize_symbol_id(symbol_id: &str) -> String {
    // Split on the last `::` to separate file path from symbol name.
    let (file_part, sym_part) = match symbol_id.rfind("::") {
        Some(pos) => (&symbol_id[..pos], &symbol_id[pos..]),
        None => return symbol_id.to_string(),
    };

    // Replace all `\` with `/` and strip leading `./`.
    let normalized_file = file_part.replace('\\', "/");
    let normalized_file = normalized_file
        .strip_prefix("./")
        .unwrap_or(&normalized_file);

    format!("{}{}", normalized_file, sym_part)
}

/// Team Sovereign Symbol-Level Lease:
/// Locks individual symbols/functions rather than whole files so multiple agents
/// or developers can work on the same service without merge collisions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolLease {
    pub symbol_id: String,
    pub owner: String,
    pub loop_id: String,
    pub acquired_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct LeaseConflict {
    pub symbol_id: String,
    pub current_owner: String,
    pub loop_id: String,
    pub expires_at: DateTime<Utc>,
}

pub struct SymbolLeaseTable {
    path: PathBuf,
}

impl SymbolLeaseTable {
    pub fn open(repo_root: &Path) -> Result<Self> {
        let dir = repo_root.join(".takt");
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            path: dir.join("leases.json"),
        })
    }

    pub fn list_active(&self) -> Result<Vec<SymbolLease>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(&self.path)?;
        let all: Vec<SymbolLease> = serde_json::from_str(&raw).unwrap_or_default();
        let now = Utc::now();
        Ok(all.into_iter().filter(|l| l.expires_at > now).collect())
    }

    pub fn acquire(
        &self,
        symbol_id: &str,
        owner: &str,
        loop_id: &str,
        ttl_secs: i64,
    ) -> Result<std::result::Result<SymbolLease, LeaseConflict>> {
        let canonical = normalize_symbol_id(symbol_id);
        let mut active = self.list_active()?;
        if let Some(existing) = active
            .iter()
            .find(|l| l.symbol_id == canonical && l.owner != owner)
        {
            return Ok(Err(LeaseConflict {
                symbol_id: existing.symbol_id.clone(),
                current_owner: existing.owner.clone(),
                loop_id: existing.loop_id.clone(),
                expires_at: existing.expires_at,
            }));
        }

        let now = Utc::now();
        let lease = SymbolLease {
            symbol_id: canonical.clone(),
            owner: owner.to_string(),
            loop_id: loop_id.to_string(),
            acquired_at: now,
            expires_at: now + Duration::seconds(ttl_secs),
        };
        active.retain(|l| l.symbol_id != canonical);
        active.push(lease.clone());
        std::fs::write(&self.path, serde_json::to_string_pretty(&active)?)?;
        Ok(Ok(lease))
    }

    pub fn release(&self, symbol_id: &str, owner: &str) -> Result<()> {
        let canonical = normalize_symbol_id(symbol_id);
        let mut active = self.list_active()?;
        active.retain(|l| !(l.symbol_id == canonical && l.owner == owner));
        std::fs::write(&self.path, serde_json::to_string_pretty(&active)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_lease_blocks_other_owner_and_allows_release() {
        let tmp = tempfile::tempdir().unwrap();
        let table = SymbolLeaseTable::open(tmp.path()).unwrap();
        assert!(
            table
                .acquire("src/auth.rs::verify_jwt", "alice", "loop-1", 60)
                .unwrap()
                .is_ok()
        );
        assert!(
            table
                .acquire("src/auth.rs::verify_jwt", "bob", "loop-2", 60)
                .unwrap()
                .is_err()
        );
        // Different symbol in same file succeeds!
        assert!(
            table
                .acquire("src/auth.rs::issue_jwt", "bob", "loop-2", 60)
                .unwrap()
                .is_ok()
        );
        table.release("src/auth.rs::verify_jwt", "alice").unwrap();
        assert!(
            table
                .acquire("src/auth.rs::verify_jwt", "bob", "loop-3", 60)
                .unwrap()
                .is_ok()
        );
    }
}
