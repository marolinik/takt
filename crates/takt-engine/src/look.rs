use std::path::{Path, PathBuf};
use takt_core::PolicyConfig;
use takt_sec::{GateDecision, PolicyGate, SecretAirlock};
use walkdir::WalkDir;

pub const MAX_LOOKS_PER_ANSWER: usize = 4;
pub const MAX_READ_LINES: usize = 200;
pub const MAX_FIND_MATCHES: usize = 40;
pub const MAX_FIND_FILE_BYTES: u64 = 1_048_576; // 1 MB per SPEC-4 §2.2
const MAX_READ_FILE_BYTES: u64 = 4 * 1_048_576;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookRequest {
    Read {
        raw_path: String,
        range: Option<(usize, usize)>,
    },
    Find {
        text: String,
    },
    Invalid {
        raw_line: String,
    },
}

impl LookRequest {
    pub fn dedup_key(&self) -> String {
        match self {
            Self::Read { raw_path, range } => match range {
                Some((a, b)) => format!("read:{}:{}-{}", raw_path.trim(), a, b),
                None => format!("read:{}", raw_path.trim()),
            },
            Self::Find { text } => format!("find:{}", text),
            Self::Invalid { raw_line } => format!("invalid:{}", raw_line.trim()),
        }
    }

    pub fn display_short(&self) -> String {
        match self {
            Self::Read { raw_path, range } => match range {
                Some((a, b)) => format!("read {} {}-{}", raw_path, a, b),
                None => format!("read {}", raw_path),
            },
            Self::Find { text } => format!("find {}", text),
            Self::Invalid { raw_line } => format!("invalid ({})", raw_line.trim()),
        }
    }
}

/// Parses 1 to 4 `LOOK:` requests from a model answer (called only when the answer contains no
/// edit blocks, per SPEC-4 §2.1).
pub fn parse_look_requests(raw_response: &str) -> Vec<LookRequest> {
    let norm = raw_response.replace("\r\n", "\n");
    let mut out = Vec::new();
    for line in norm.lines() {
        let trimmed = line.trim().trim_matches('`').trim();
        let Some(rest) = trimmed.strip_prefix("LOOK:") else {
            continue;
        };
        let body = rest.trim();
        let parsed = if let Some(read_rest) = body.strip_prefix("read")
            && (read_rest.is_empty() || read_rest.starts_with(char::is_whitespace))
        {
            let arg = read_rest.trim();
            if arg.is_empty() {
                LookRequest::Invalid {
                    raw_line: trimmed.to_string(),
                }
            } else {
                let (raw_path, range) = parse_read_path_and_range(arg);
                if raw_path.is_empty() {
                    LookRequest::Invalid {
                        raw_line: trimmed.to_string(),
                    }
                } else {
                    LookRequest::Read { raw_path, range }
                }
            }
        } else if let Some(find_rest) = body.strip_prefix("find")
            && (find_rest.is_empty() || find_rest.starts_with(char::is_whitespace))
        {
            let text = unquote(find_rest.trim()).to_string();
            if text.is_empty() {
                LookRequest::Invalid {
                    raw_line: trimmed.to_string(),
                }
            } else {
                LookRequest::Find { text }
            }
        } else {
            LookRequest::Invalid {
                raw_line: trimmed.to_string(),
            }
        };
        out.push(parsed);
        if out.len() >= MAX_LOOKS_PER_ANSWER {
            break;
        }
    }
    out
}

fn parse_read_path_and_range(arg: &str) -> (String, Option<(usize, usize)>) {
    let trimmed = arg.trim();
    if let Some(split_pos) = trimmed.rfind(char::is_whitespace) {
        let maybe_range = trimmed[split_pos..].trim();
        let mut before = trimmed[..split_pos].trim();
        if !before.is_empty()
            && let Some((from, to)) = parse_line_range(maybe_range)
        {
            // SPEC-4 §2.1 (Change 2): also accept `lines 120-180` (case-insensitive).
            if let Some(prev_split) = before.rfind(char::is_whitespace)
                && before[prev_split..].trim().eq_ignore_ascii_case("lines")
            {
                let candidate_path = before[..prev_split].trim();
                if !candidate_path.is_empty() {
                    before = candidate_path;
                }
            }
            return (unquote(before).to_string(), Some((from, to)));
        }
    }
    (unquote(trimmed).to_string(), None)
}

/// Parses line ranges in all forms accepted by SPEC-4 §2.1 (Change 2):
/// `120-180`, `[120-180]`, `120:180`, `120..180` (and `120..=180`), `120,180`.
fn parse_line_range(token: &str) -> Option<(usize, usize)> {
    let inner = token
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(token.trim())
        .trim();
    for sep in ["..=", "..", "-", ":", ","] {
        if let Some((a, b)) = inner.split_once(sep) {
            let a = a.trim();
            let b = b.trim();
            if !a.is_empty()
                && !b.is_empty()
                && a.bytes().all(|c| c.is_ascii_digit())
                && b.bytes().all(|c| c.is_ascii_digit())
            {
                let from = a.parse::<usize>().ok()?;
                let to = b.parse::<usize>().ok()?;
                return Some((from, to));
            }
        }
    }
    None
}

fn unquote(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

pub fn format_look_summary(reqs: &[LookRequest]) -> String {
    reqs.iter()
        .map(LookRequest::display_short)
        .collect::<Vec<_>>()
        .join("; ")
}

/// Executes one read-only look request inside `repo_root`, enforcing repository containment
/// (including `..` and symlink resolution), secret airlock path blocks, and outbound redaction.
/// Returns `(rendered_block, secrets_redacted)`.
pub fn execute_look_request(
    repo_root: &Path,
    req: &LookRequest,
    policy: &PolicyConfig,
    example_path: &str,
    example_find: &str,
) -> (String, usize) {
    let raw_block = match req {
        LookRequest::Read { raw_path, range } => execute_read(repo_root, raw_path, *range, policy),
        LookRequest::Find { text } => execute_find(repo_root, text, policy),
        LookRequest::Invalid { raw_line } => {
            let ex_path = if example_path.trim().is_empty() {
                "src/lib.rs"
            } else {
                example_path.trim()
            };
            let ex_find = if example_find.trim().is_empty() {
                "lib"
            } else {
                example_find.trim()
            };
            format!(
                "### {raw_line}\ncould not understand this look; use one of: LOOK: read {ex_path} | LOOK: read {ex_path} 120-180 | LOOK: find {ex_find}\n"
            )
        }
    };
    if policy.airlock.redact_secrets {
        let rep = SecretAirlock::redact(&raw_block);
        (rep.sanitized, rep.count)
    } else {
        (raw_block, 0)
    }
}

fn execute_read(
    repo_root: &Path,
    raw_path: &str,
    range: Option<(usize, usize)>,
    policy: &PolicyConfig,
) -> String {
    let header = match range {
        Some((a, b)) => format!("### LOOK: read {} {}-{}", raw_path, a, b),
        None => format!("### LOOK: read {}", raw_path),
    };

    match PolicyGate::check_path_in_repo(repo_root, Path::new(raw_path)) {
        GateDecision::AllowAuto => {}
        GateDecision::Deny(msg) | GateDecision::RequireHumanApproval(msg) => {
            return format!("{header}\nrefused: {msg}\n");
        }
    }

    let norm_rel = raw_path
        .trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();
    let joined = repo_root.join(&norm_rel);

    let Ok(canon_root) = std::fs::canonicalize(repo_root) else {
        return format!("{header}\nrefused: could not resolve repository root\n");
    };

    if joined.symlink_metadata().is_err() {
        return format!("{header}\nfile not found: `{raw_path}`\n");
    }

    let Ok(canon_target) = std::fs::canonicalize(&joined) else {
        return format!("{header}\nrefused: target path cannot be resolved inside repository\n");
    };

    let Ok(canon_rel) = canon_target.strip_prefix(&canon_root) else {
        return format!("{header}\nrefused: path resolves outside repository\n");
    };

    // Re-check resolved path so symlinks pointing into `.git/`, `.takt/`, or secret files are blocked.
    match PolicyGate::check_path_in_repo(repo_root, canon_rel) {
        GateDecision::AllowAuto => {}
        GateDecision::Deny(msg) | GateDecision::RequireHumanApproval(msg) => {
            return format!("{header}\nrefused: {msg}\n");
        }
    }
    if SecretAirlock::is_blocked_path(canon_rel, policy) {
        return format!("{header}\nrefused: path is blocked by secret airlock\n");
    }

    if canon_target.is_dir() {
        return format!("{header}\nrefused: `{raw_path}` is a directory, not a file\n");
    }

    let Ok(meta) = std::fs::metadata(&canon_target) else {
        return format!("{header}\nfile not readable: `{raw_path}`\n");
    };
    if meta.len() > MAX_READ_FILE_BYTES {
        return format!(
            "{header}\nrefused: file exceeds {} byte read limit\n",
            MAX_READ_FILE_BYTES
        );
    }

    let Ok(bytes) = std::fs::read(&canon_target) else {
        return format!("{header}\nfile not readable: `{raw_path}`\n");
    };
    if bytes.iter().take(8192).any(|&b| b == 0) {
        return format!("{header}\nrefused: binary file\n");
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return format!("{header}\nrefused: non-UTF-8 file\n");
    };

    let lf = text.replace("\r\n", "\n");
    let lines: Vec<&str> = lf.lines().collect();
    let total = lines.len();
    if total == 0 {
        return format!("{header}\n(empty file)\n");
    }

    let (start, end) = match range {
        None => (1usize, total.min(MAX_READ_LINES)),
        Some((from, to)) => {
            let s = from.max(1);
            let e = to.max(s).min(s + MAX_READ_LINES - 1).min(total);
            (s, e)
        }
    };

    if start > total {
        return format!(
            "{header}\n(file has {total} line(s); requested start line {start} is past EOF)\n"
        );
    }

    let mut out = format!("{header}\n```\n");
    for (idx, line) in lines[start - 1..end].iter().enumerate() {
        out.push_str(&format!("{}: {}\n", start + idx, line));
    }
    if end < total {
        out.push_str(&format!(
            "... (file goes on: showed lines {}-{} of {})\n",
            start, end, total
        ));
    }
    out.push_str("```\n");
    out
}

fn execute_find(repo_root: &Path, needle: &str, policy: &PolicyConfig) -> String {
    let header = format!("### LOOK: find {}", needle);
    if needle.is_empty() {
        return format!("{header}\nrefused: empty search text\n");
    }

    let Ok(canon_root) = std::fs::canonicalize(repo_root) else {
        return format!("{header}\nrefused: could not resolve repository root\n");
    };

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for entry in WalkDir::new(repo_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_dir() {
                let name = e.file_name().to_str().unwrap_or("");
                return !matches!(name, "target" | ".git" | ".takt");
            }
            true
        })
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let Ok(rel_obj) = path.strip_prefix(repo_root) else {
            continue;
        };
        if !matches!(
            PolicyGate::check_path_in_repo(repo_root, rel_obj),
            GateDecision::AllowAuto
        ) {
            continue;
        }
        if SecretAirlock::is_blocked_path(rel_obj, policy) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.len() > MAX_FIND_FILE_BYTES {
            continue;
        }
        if let Ok(canon) = std::fs::canonicalize(path) {
            if !canon.starts_with(&canon_root) {
                continue;
            }
        } else {
            continue;
        }
        let rel = rel_obj.to_string_lossy().replace('\\', "/");
        files.push((rel, path.to_path_buf()));
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut matches: Vec<String> = Vec::new();
    let mut extra: usize = 0;

    for (rel, path) in files {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if bytes.iter().take(8192).any(|&b| b == 0) {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        for (idx, line) in text.lines().enumerate() {
            if line.contains(needle) {
                if matches.len() < MAX_FIND_MATCHES {
                    let clean_line = line.trim_end_matches('\r');
                    matches.push(format!("{}:{}: {}", rel, idx + 1, clean_line));
                } else {
                    extra += 1;
                }
            }
        }
    }

    if matches.is_empty() {
        return format!("{header}\n(no matches)\n");
    }

    let mut out = format!("{header}\n```\n");
    for m in &matches {
        out.push_str(m);
        out.push('\n');
    }
    if extra > 0 {
        out.push_str(&format!(
            "... ({} more match(es) not shown; limit is {})\n",
            extra, MAX_FIND_MATCHES
        ));
    }
    out.push_str("```\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_read_and_find_lines_up_to_four() {
        let raw = "LOOK: read docs/rules.txt\nLOOK: read src/big.rs 40-60\nLOOK: find NEEDLE-88\nLOOK: read a.rs\nLOOK: read b.rs\n";
        let reqs = parse_look_requests(raw);
        assert_eq!(reqs.len(), 4);
        assert_eq!(
            reqs[0],
            LookRequest::Read {
                raw_path: "docs/rules.txt".into(),
                range: None
            }
        );
        assert_eq!(
            reqs[1],
            LookRequest::Read {
                raw_path: "src/big.rs".into(),
                range: Some((40, 60))
            }
        );
        assert_eq!(
            reqs[2],
            LookRequest::Find {
                text: "NEEDLE-88".into()
            }
        );
    }

    #[test]
    fn read_enforces_200_line_cap_and_repo_bounds() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        let outside = tmp.path().join("outside.txt");
        std::fs::write(&outside, "SECRET-OUTSIDE").unwrap();

        let big: String = (1..=250).map(|i| format!("line {i}\n")).collect();
        std::fs::write(repo.join("src/big.rs"), big).unwrap();

        let pol = PolicyConfig::default();
        let (r1, _) = execute_look_request(
            &repo,
            &LookRequest::Read {
                raw_path: "src/big.rs".into(),
                range: None,
            },
            &pol,
            "src/big.rs",
            "line",
        );
        assert!(r1.contains("1: line 1"));
        assert!(r1.contains("200: line 200"));
        assert!(!r1.contains("201: line 201"));
        assert!(r1.contains("goes on"));

        let (r2, _) = execute_look_request(
            &repo,
            &LookRequest::Read {
                raw_path: "../outside.txt".into(),
                range: None,
            },
            &pol,
            "src/big.rs",
            "line",
        );
        assert!(r2.to_lowercase().contains("refused"));
        assert!(!r2.contains("SECRET-OUTSIDE"));
    }

    #[test]
    fn find_is_case_sensitive_ordered_and_skips_target_and_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        std::fs::create_dir_all(repo.join("src/deep")).unwrap();
        std::fs::create_dir_all(repo.join("target")).unwrap();
        std::fs::write(
            repo.join("src/deep/place.rs"),
            "a\nb\nconst X = \"NEEDLE-88\";\n",
        )
        .unwrap();
        std::fs::write(repo.join("src/lower.rs"), "needle-88\n").unwrap();
        std::fs::write(repo.join("target/out.txt"), "NEEDLE-88\n").unwrap();
        std::fs::write(repo.join(".env"), "KEY=NEEDLE-88\n").unwrap();

        let pol = PolicyConfig::default();
        let (res, _) = execute_look_request(
            repo,
            &LookRequest::Find {
                text: "NEEDLE-88".into(),
            },
            &pol,
            "src/deep/place.rs",
            "NEEDLE-88",
        );
        assert!(
            res.contains("src/deep/place.rs:3: const X = \"NEEDLE-88\";"),
            "{res}"
        );
        assert!(!res.contains("lower.rs"), "{res}");
        assert!(!res.contains("target/"), "{res}");
        assert!(!res.contains(".env"), "{res}");
    }

    #[test]
    fn parses_all_change2_line_range_forms_quoted_find_and_invalid_look() {
        let forms = [
            "LOOK: read src/big.rs 120-180",
            "LOOK: read src/big.rs [120-180]",
            "LOOK: read src/big.rs 120:180",
            "LOOK: read src/big.rs 120..180",
            "LOOK: read src/big.rs 120,180",
            "LOOK: read src/big.rs lines 120-180",
        ];
        for line in forms {
            let reqs = parse_look_requests(line);
            assert_eq!(
                reqs,
                vec![LookRequest::Read {
                    raw_path: "src/big.rs".into(),
                    range: Some((120, 180)),
                }],
                "failed for `{line}`"
            );
        }

        let quoted =
            parse_look_requests("LOOK: find \"RULE-MARKER-5512\"\nLOOK: find 'single_tok'");
        assert_eq!(
            quoted,
            vec![
                LookRequest::Find {
                    text: "RULE-MARKER-5512".into(),
                },
                LookRequest::Find {
                    text: "single_tok".into(),
                },
            ]
        );

        let invalid = parse_look_requests("LOOK: grep foo");
        assert_eq!(
            invalid,
            vec![LookRequest::Invalid {
                raw_line: "LOOK: grep foo".into(),
            }]
        );
        let tmp = tempfile::tempdir().unwrap();
        let (msg, _) = execute_look_request(
            tmp.path(),
            &invalid[0],
            &PolicyConfig::default(),
            "src/lib.rs",
            "price_adds_vat",
        );
        assert!(msg.contains("LOOK: read src/lib.rs"), "{msg}");
        assert!(msg.contains("LOOK: read src/lib.rs 120-180"), "{msg}");
        assert!(msg.contains("LOOK: find price_adds_vat"), "{msg}");
        assert!(!msg.contains("[FROM-TO]"), "{msg}");
    }
}
