use anyhow::{Result, bail};
use std::path::{Path, PathBuf};
use takt_core::PolicyConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityAction {
    GitPush,
    ForgePrCreate,
    DependencyAdd,
    PolicyModify,
    ExternalDomainAllow,
    WriteOutsideRepo,
    SandboxVerify,
}

impl CapabilityAction {
    pub fn policy_key(&self) -> &'static str {
        match self {
            Self::GitPush => "git_push",
            Self::ForgePrCreate => "forge_pr_create",
            Self::DependencyAdd => "dependency_add",
            Self::PolicyModify => "policy_modify",
            Self::ExternalDomainAllow => "external_domain_allow",
            Self::WriteOutsideRepo => "write_outside_repo",
            Self::SandboxVerify => "sandbox_verify",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    AllowAuto,
    RequireHumanApproval(String),
    Deny(String),
}

pub struct PolicyGate;

impl PolicyGate {
    pub fn evaluate(action: &CapabilityAction, policy: &PolicyConfig) -> GateDecision {
        if matches!(action, CapabilityAction::SandboxVerify) {
            return GateDecision::AllowAuto;
        }
        let key = action.policy_key();
        if policy.gates.require_human_approval.iter().any(|k| k == key) {
            return GateDecision::RequireHumanApproval(format!(
                "Boundary action `{}` requires explicit human approval per .takt/policy.toml",
                key
            ));
        }
        GateDecision::AllowAuto
    }

    /// Strict text-based path gate (WO-001 §6.2 & B01):
    /// Only plain relative paths that stay inside the repository root and do not point to
    /// control directories (`.git/`, `.takt/`) are auto-allowed.
    /// Rejects on EVERY OS:
    /// - empty, `.`, `./`, `.\`
    /// - rooted paths (`/x`, `\x`), UNC paths (`\\server\share`, `//server/share`)
    /// - Windows drive-prefixed & drive-relative paths (`C:\x`, `C:/x`, `C:x`)
    /// - parent traversal (`..`) escaping the repository root
    /// - control paths `.git/...`, `.takt/...` (case-insensitive)
    pub fn check_path_in_repo(repo_root: &Path, candidate: &Path) -> GateDecision {
        match Self::validate_and_collect_segments(repo_root, candidate) {
            Ok(_) => GateDecision::AllowAuto,
            Err(dec) => dec,
        }
    }

    /// Validates `candidate` against `check_path_in_repo` and returns the exact canonicalized
    /// target `PathBuf` constructed strictly from the validated path segments.
    /// Writers MUST use the returned `PathBuf` directly so the written path can never diverge
    /// from the path checked by the gate.
    pub fn resolve_safe_write_path(repo_root: &Path, candidate: &Path) -> Result<PathBuf> {
        match Self::validate_and_collect_segments(repo_root, candidate) {
            Ok(path) => Ok(path),
            Err(GateDecision::Deny(msg)) | Err(GateDecision::RequireHumanApproval(msg)) => {
                bail!("{}", msg)
            }
            Err(GateDecision::AllowAuto) => unreachable!(),
        }
    }

    fn validate_and_collect_segments(
        repo_root: &Path,
        candidate: &Path,
    ) -> std::result::Result<PathBuf, GateDecision> {
        let Some(raw) = candidate.to_str() else {
            return Err(GateDecision::Deny(
                "Non-UTF-8 candidate path blocked".into(),
            ));
        };
        if raw.is_empty() || raw.contains('\0') {
            return Err(GateDecision::Deny(format!(
                "Empty or invalid path blocked: {:?}",
                raw
            )));
        }
        // Never silently trim `raw` before checking: a leading/trailing space (e.g. `" d/config"`
        // from `"./ d/config"`) would check `"d/config"` while a naive writer opens `" d/config"`.
        if raw != raw.trim() {
            return Err(GateDecision::Deny(format!(
                "Leading or trailing whitespace blocked in path: {:?}",
                raw
            )));
        }

        // Reject rooted paths (`/`, `\`) and UNC (`//`, `\\`) on every OS.
        if raw.starts_with('/') || raw.starts_with('\\') {
            return Err(GateDecision::Deny(format!(
                "Rooted or UNC path blocked: {}",
                raw
            )));
        }

        // Reject Windows drive prefixes (`C:\...`, `C:/...`, and drive-relative `C:foo.rs`) on every OS.
        let bytes = raw.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err(GateDecision::Deny(format!(
                "Drive-prefixed or drive-relative path blocked: {}",
                raw
            )));
        }

        if candidate.is_absolute() {
            return Err(GateDecision::Deny(format!(
                "Absolute path blocked: {}",
                raw
            )));
        }

        // Normalize both `/` and `\` uniformly on every OS and walk segments without trimming.
        let mut stack: Vec<&str> = Vec::new();
        for seg in raw.split(['/', '\\']) {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg != seg.trim() {
                return Err(GateDecision::Deny(format!(
                    "Segment with leading or trailing whitespace blocked in path: {:?}",
                    raw
                )));
            }
            if seg == ".." {
                return Err(GateDecision::Deny(format!(
                    "Parent traversal `..` blocked in path: {}",
                    raw
                )));
            }
            // Reject stray drive colons inside segments on Windows/cross-platform
            if seg.contains(':') {
                return Err(GateDecision::Deny(format!(
                    "Illegal colon in path segment: {}",
                    raw
                )));
            }
            stack.push(seg);
        }

        // Reject `.`, `./`, or paths resolving back to repository root itself
        if stack.is_empty() {
            return Err(GateDecision::Deny(format!(
                "Path does not name a file target: {:?}",
                raw
            )));
        }

        // Control directories `.takt` and `.git` are never auto-allowed (case-insensitive).
        // Check every segment for .git variants (nested repos, DOS short names, trailing dots/spaces).
        for seg in &stack {
            let lower = seg.to_ascii_lowercase();
            let trimmed_lower = lower.trim_end_matches(['.', ' ']);
            if trimmed_lower == ".git" || lower == "git~1" {
                return Err(GateDecision::Deny(format!(
                    "Control path `{}` blocked",
                    raw
                )));
            }
        }

        // Check only the first segment for .takt variants.
        let first_lower = stack[0].to_ascii_lowercase();
        let first_trimmed = first_lower.trim_end_matches(['.', ' ']);
        if first_trimmed == ".takt" || first_lower == "takt~1" {
            return Err(GateDecision::RequireHumanApproval(format!(
                "Modifying control path `{}` is not auto-allowed",
                raw
            )));
        }

        // Filesystem symlink & canonical containment defense: block any symlink/junction
        // prefix inside the repository so a repo link cannot redirect writes to `.git/`,
        // `.takt/`, or outside `repo_root`.
        let mut cur = repo_root.to_path_buf();
        for seg in &stack {
            cur.push(seg);
            if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                let is_link = {
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::MetadataExt;
                        meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400) != 0
                    }
                    #[cfg(not(windows))]
                    {
                        meta.file_type().is_symlink()
                    }
                };
                if is_link {
                    return Err(GateDecision::Deny(format!(
                        "Symlink path component blocked in `{}`",
                        raw
                    )));
                }
            }
        }
        if let Ok(canon_root) = std::fs::canonicalize(repo_root) {
            let mut probe = cur.as_path();
            while !probe.exists() {
                let Some(parent) = probe.parent() else {
                    break;
                };
                if parent == probe {
                    break;
                }
                probe = parent;
            }
            if probe.exists()
                && let Ok(canon_anc) = std::fs::canonicalize(probe)
            {
                let Ok(rel_canon) = canon_anc.strip_prefix(&canon_root) else {
                    return Err(GateDecision::Deny(format!(
                        "Path `{}` resolves outside repository root",
                        raw
                    )));
                };
                for comp in rel_canon.components() {
                    let s = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
                    let st = s.trim_end_matches(['.', ' ']);
                    if st == ".git" || s == "git~1" || st == ".takt" || s == "takt~1" {
                        return Err(GateDecision::Deny(format!(
                            "Path `{}` resolves into protected control directory",
                            raw
                        )));
                    }
                }
            }
        }

        Ok(cur)
    }

    /// Resolves `.` and `..` segments, collapses doubled separators, and returns a clean
    /// forward-slash relative path. Returns `None` if the path escapes the repository root.
    fn normalize_segments(s: &str) -> Option<String> {
        let mut stack: Vec<&str> = Vec::new();
        for seg in s.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                stack.pop()?;
                continue;
            }
            stack.push(seg);
        }
        if stack.is_empty() {
            return None;
        }
        Some(stack.join("/"))
    }

    /// Normalizes a CLI `--file` path (which may be absolute inside `repo_root` or relative)
    /// into a clean forward-slash repository-relative path before the gate checks it.
    pub fn normalize_repo_rel(repo_root: &Path, raw: &str) -> Result<String> {
        let p = Path::new(raw);
        let rel = if p.is_absolute() {
            let canon_root = repo_root
                .canonicalize()
                .unwrap_or_else(|_| repo_root.to_path_buf());
            let stripped = if let Ok(canon_p) = p.canonicalize() {
                canon_p
                    .strip_prefix(&canon_root)
                    .map(|s| s.to_path_buf())
                    .ok()
            } else {
                p.strip_prefix(repo_root)
                    .or_else(|_| p.strip_prefix(&canon_root))
                    .map(|s| s.to_path_buf())
                    .ok()
            };
            match stripped {
                Some(s) => s,
                None => bail!(
                    "Path `{}` is outside repository {}",
                    raw,
                    repo_root.display()
                ),
            }
        } else {
            p.to_path_buf()
        };

        let s = rel.to_string_lossy().replace('\\', "/");
        let trimmed = match Self::normalize_segments(&s) {
            Some(t) => t,
            None => bail!(
                "Path `{}` is outside repository or does not name a file",
                raw
            ),
        };
        match Self::check_path_in_repo(repo_root, Path::new(&trimmed)) {
            GateDecision::AllowAuto => Ok(trimmed),
            GateDecision::Deny(msg) | GateDecision::RequireHumanApproval(msg) => bail!("{}", msg),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_gates_and_blocks_traversal() {
        let pol = PolicyConfig::default();
        assert_eq!(
            PolicyGate::evaluate(&CapabilityAction::SandboxVerify, &pol),
            GateDecision::AllowAuto
        );
        assert!(matches!(
            PolicyGate::evaluate(&CapabilityAction::GitPush, &pol),
            GateDecision::RequireHumanApproval(_)
        ));
        assert!(matches!(
            PolicyGate::check_path_in_repo(Path::new("D:/repo"), Path::new("../../etc/passwd")),
            GateDecision::Deny(_)
        ));
        assert!(matches!(
            PolicyGate::check_path_in_repo(Path::new("D:/repo"), Path::new(".takt/policy.toml")),
            GateDecision::RequireHumanApproval(_)
        ));
    }
}
