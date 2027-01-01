use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Zero-Plugin Auto-Crystallized Playbook:
/// Stored in `.takt/playbooks/<domain>.toml`, shared via Git, and injected into capsules
/// ONLY when an active loop touches a matching path/extension (0 tokens otherwise).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Playbook {
    pub domain: String,
    pub path_patterns: Vec<String>,
    pub oracle_hint: String,
    pub rules: Vec<String>,
    #[serde(default = "default_one")]
    pub success_count: u32,
}

fn default_one() -> u32 {
    1
}

pub struct PlaybookStore {
    dir: PathBuf,
    drafts_path: PathBuf,
}

impl PlaybookStore {
    pub fn open(repo_root: &Path) -> Result<Self> {
        let dir = repo_root.join(".takt").join("playbooks");
        std::fs::create_dir_all(&dir)?;
        let drafts_path = repo_root.join(".takt").join("playbook_candidates.json");
        Ok(Self { dir, drafts_path })
    }

    pub fn load_all(&self) -> Result<Vec<Playbook>> {
        let mut out = Vec::new();
        if !self.dir.exists() {
            return Ok(out);
        }
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("toml")
                && let Ok(raw) = std::fs::read_to_string(&path)
                && let Ok(pb) = toml::from_str::<Playbook>(&raw)
            {
                out.push(pb);
            }
        }
        out.sort_by(|a, b| a.domain.cmp(&b.domain));
        Ok(out)
    }

    pub fn matching_for_path(&self, rel_path: &str) -> Result<Vec<Playbook>> {
        let norm = rel_path.replace('\\', "/");
        let all = self.load_all()?;
        Ok(all
            .into_iter()
            .filter(|pb| {
                pb.path_patterns.iter().any(|pat| {
                    if let Some(ext) = pat.strip_prefix('*') {
                        norm.ends_with(ext)
                    } else {
                        norm.contains(pat)
                    }
                })
            })
            .collect())
    }

    /// Tracks recurring successful patterns and auto-crystallizes them into
    /// `.takt/playbooks/<domain>.toml` once `success_count >= 2`.
    pub fn record_success(
        &self,
        domain: &str,
        pattern: &str,
        oracle_hint: &str,
        rule: &str,
    ) -> Result<Playbook> {
        let safe_domain: String = domain
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let file = self.dir.join(format!("{}.toml", safe_domain));

        let mut drafts: HashMap<String, Playbook> = if self.drafts_path.exists() {
            std::fs::read_to_string(&self.drafts_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        } else {
            HashMap::new()
        };

        let mut pb = if file.exists() {
            let raw = std::fs::read_to_string(&file)?;
            toml::from_str::<Playbook>(&raw)?
        } else if let Some(existing) = drafts.remove(&safe_domain) {
            existing
        } else {
            Playbook {
                domain: safe_domain.clone(),
                path_patterns: vec![pattern.to_string()],
                oracle_hint: oracle_hint.to_string(),
                rules: Vec::new(),
                success_count: 0,
            }
        };

        pb.success_count += 1;
        if !pb.path_patterns.iter().any(|p| p == pattern) {
            pb.path_patterns.push(pattern.to_string());
        }
        if !rule.is_empty() && !pb.rules.iter().any(|r| r == rule) {
            pb.rules.push(rule.to_string());
        }

        if pb.success_count >= 2 {
            std::fs::write(&file, toml::to_string_pretty(&pb)?)?;
        } else {
            drafts.insert(safe_domain, pb.clone());
        }
        std::fs::write(&self.drafts_path, serde_json::to_string_pretty(&drafts)?)?;
        Ok(pb)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_crystallizes_playbook_on_second_success() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PlaybookStore::open(tmp.path()).unwrap();

        let first = store
            .record_success("rust", "*.rs", "cargo test", "Keep zero warnings")
            .unwrap();
        assert_eq!(first.success_count, 1);
        assert!(store.matching_for_path("src/main.rs").unwrap().is_empty());

        let second = store
            .record_success(
                "rust",
                "*.rs",
                "cargo test",
                "Prefer borrowing over cloning",
            )
            .unwrap();
        assert_eq!(second.success_count, 2);

        let matched = store.matching_for_path("src/main.rs").unwrap();
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].oracle_hint, "cargo test");
        assert_eq!(matched[0].rules.len(), 2);
    }
}
