use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProjectKind {
    Rust,
    TypeScript,
    JavaScript,
    Python,
    Go,
    Polyglot,
    Empty,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvIntrospection {
    pub project_kind: ProjectKind,
    pub detected_manifests: Vec<String>,
    pub available_tools: Vec<String>,
    pub env_example_keys: Vec<String>,
    pub schema_files: Vec<String>,
    pub suggested_oracle: String,
    pub scan_ms: u128,
}

impl EnvIntrospection {
    /// Zero-Plugin Passive Environment Introspection:
    /// Discovers tools, project manifests, schemas, and `.env.example` key names (NEVER `.env` values)
    /// in milliseconds at 0 token cost.
    pub fn scan(repo_root: &Path) -> Self {
        let t0 = std::time::Instant::now();
        let mut manifests = Vec::new();
        let mut kinds = Vec::new();

        let checks = [
            ("Cargo.toml", ProjectKind::Rust),
            ("tsconfig.json", ProjectKind::TypeScript),
            ("package.json", ProjectKind::JavaScript),
            ("pyproject.toml", ProjectKind::Python),
            ("requirements.txt", ProjectKind::Python),
            ("go.mod", ProjectKind::Go),
        ];

        for (file, kind) in checks {
            if repo_root.join(file).exists() {
                manifests.push(file.to_string());
                if !kinds.contains(&kind) {
                    kinds.push(kind);
                }
            }
        }

        // Normalize TS+JS into TypeScript
        if kinds.contains(&ProjectKind::TypeScript) {
            kinds.retain(|k| *k != ProjectKind::JavaScript);
        }

        let project_kind = match kinds.len() {
            0 => ProjectKind::Empty,
            1 => kinds[0],
            _ => ProjectKind::Polyglot,
        };

        let tool_candidates = [
            "git", "cargo", "rustc", "rustfmt", "npm", "bun", "pnpm", "node", "python", "python3",
            "pytest", "uv", "go", "gh", "glab", "psql", "ollama",
        ];
        let mut available_tools = Vec::new();
        for tool in tool_candidates {
            if tool_exists(tool) {
                available_tools.push(tool.to_string());
            }
        }

        // Read ONLY key names from .env.example / .env.sample (never real .env files!)
        let mut env_example_keys = Vec::new();
        for fname in [".env.example", ".env.sample", ".env.template"] {
            let p = repo_root.join(fname);
            if let Ok(content) = std::fs::read_to_string(p) {
                for line in content.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    if let Some((k, _)) = trimmed.split_once('=') {
                        let key = k.trim();
                        // Strip the shell `export` keyword prefix (with optional whitespace)
                        let key = if let Some(rest) = key.strip_prefix("export") {
                            if rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t') {
                                rest.trim()
                            } else {
                                key
                            }
                        } else {
                            key
                        };
                        if !key.is_empty() && !env_example_keys.contains(&key.to_string()) {
                            env_example_keys.push(key.to_string());
                        }
                    }
                }
            }
        }

        let mut schema_files = Vec::new();
        for entry in walkdir::WalkDir::new(repo_root)
            .max_depth(3)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(repo_root)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");
            // Skip only the exact directories .git, target, node_modules (not paths that merely start with those names)
            let skip = [".git", "target", "node_modules"];
            if skip
                .iter()
                .any(|d| rel == *d || rel.starts_with(&format!("{}/", d)))
            {
                continue;
            }
            if rel.ends_with(".sql")
                || rel.ends_with(".graphql")
                || rel.ends_with(".proto")
                || rel.contains("openapi")
                || rel.ends_with("schema.prisma")
            {
                schema_files.push(rel);
            }
        }

        let suggested_oracle = match project_kind {
            ProjectKind::Rust => "cargo test".into(),
            ProjectKind::TypeScript | ProjectKind::JavaScript => {
                if available_tools.iter().any(|t| t == "bun")
                    && repo_root.join("bun.lockb").exists()
                {
                    "bun test".into()
                } else {
                    "npm test".into()
                }
            }
            ProjectKind::Python => "pytest".into(),
            ProjectKind::Go => "go test ./...".into(),
            ProjectKind::Polyglot => {
                if manifests.iter().any(|m| m == "Cargo.toml") {
                    "cargo test".into()
                } else {
                    "npm test".into()
                }
            }
            ProjectKind::Empty => "echo ok".into(),
        };

        Self {
            project_kind,
            detected_manifests: manifests,
            available_tools,
            env_example_keys,
            schema_files,
            suggested_oracle,
            scan_ms: t0.elapsed().as_millis(),
        }
    }

    pub fn summary_line(&self) -> String {
        format!(
            "{:?} | oracle: `{}` | tools: [{}] | schemas: {} ({}ms)",
            self.project_kind,
            self.suggested_oracle,
            self.available_tools.join(", "),
            self.schema_files.len(),
            self.scan_ms
        )
    }
}

/// Pure-Rust zero-subprocess PATH lookup (< 1ms across all 17 tools vs ~750ms spawning `where`/`which`).
fn tool_exists(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    #[cfg(windows)]
    let exts: Vec<String> = std::env::var("PATHEXT")
        .unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".into())
        .split(';')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();

    for dir in std::env::split_paths(&path_var) {
        let direct = dir.join(name);
        if direct.is_file() {
            return true;
        }
        #[cfg(windows)]
        {
            for ext in &exts {
                if dir.join(format!("{}{}", name, ext)).is_file() {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_rust_manifest_and_env_keys_safely() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
        std::fs::write(
            tmp.path().join(".env.example"),
            "# comment\nDATABASE_URL=postgres://localhost/db\nAPI_KEY=changeme\n",
        )
        .unwrap();
        // Real .env must NEVER be read
        std::fs::write(tmp.path().join(".env"), "TOP_SECRET_REAL=supersecret\n").unwrap();

        let info = EnvIntrospection::scan(tmp.path());
        assert_eq!(info.project_kind, ProjectKind::Rust);
        assert_eq!(info.suggested_oracle, "cargo test");
        assert!(info.env_example_keys.contains(&"DATABASE_URL".to_string()));
        assert!(
            !info
                .env_example_keys
                .contains(&"TOP_SECRET_REAL".to_string())
        );
    }
}
