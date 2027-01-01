use serde::{Deserialize, Serialize};
use similar::{ChangeTag, TextDiff};
use std::collections::HashMap;
use std::path::Path;
use takt_core::RefusalReason;
use takt_sec::{GateDecision, PolicyGate};

pub const STUB_MAX_LINES: usize = 40;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilePatch {
    pub rel_path: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditOp {
    SearchReplace { search: String, replace: String },
    WholeFile { content: String },
}

#[derive(Debug, Clone)]
pub struct ParsedEditPlan {
    pub plan_line: Option<String>,
    pub per_file: Vec<(String, Vec<EditOp>)>,
}

/// Parses a model response strictly per WO-001 §6.1:
/// - Optional `PLAN: <one sentence>` line
/// - `<<< FILE: path/relative/to/repo.rs >>>` headers (without header, targets `default_rel_path`)
/// - One or more `<<<<<<< SEARCH / ======= / >>>>>>> REPLACE` blocks
/// - Or one fenced code block (allowed ONLY for new files or <=40-line stubs; checked later!)
///
/// Returns `Err((RefusalReason::NoEdits, ...))` if no parsable edit block exists.
pub fn parse_edit_plan(
    default_rel_path: &str,
    raw_response: &str,
) -> std::result::Result<ParsedEditPlan, (RefusalReason, String)> {
    let norm = raw_response.replace("\r\n", "\n");
    if norm.trim().is_empty() {
        return Err((RefusalReason::EmptyResponse, "empty model response".into()));
    }

    let plan_line = norm
        .lines()
        .find_map(|l| l.trim().strip_prefix("PLAN:").map(|s| s.trim().to_string()));

    let mut sections: Vec<(String, &str)> = Vec::new();
    if norm.contains("<<< FILE:") {
        let mut cursor = norm.as_str();
        while let Some(idx) = cursor.find("<<< FILE:") {
            let after_hdr = &cursor[idx + "<<< FILE:".len()..];
            let Some(end_hdr) = after_hdr.find(">>>") else {
                break;
            };
            let raw_path = after_hdr[..end_hdr].trim().to_string();
            let body_start = &after_hdr[end_hdr + 3..];
            let next_idx = body_start.find("<<< FILE:");
            let body = match next_idx {
                Some(n) => &body_start[..n],
                None => body_start,
            };
            sections.push((raw_path, body));
            match next_idx {
                Some(n) => cursor = &body_start[n..],
                None => break,
            }
        }
    } else {
        sections.push((default_rel_path.replace('\\', "/"), norm.as_str()));
    }

    let mut per_file: Vec<(String, Vec<EditOp>)> = Vec::new();
    for (path, body) in sections {
        let mut ops = extract_search_replace_ops(body);
        if ops.is_empty()
            && let Some(fenced) = extract_fenced_code_strict(body)
        {
            ops.push(EditOp::WholeFile { content: fenced });
        }
        if !ops.is_empty() {
            per_file.push((path, ops));
        }
    }

    if per_file.is_empty() {
        return Err((
            RefusalReason::NoEdits,
            "response contained no SEARCH/REPLACE blocks or fenced code block".into(),
        ));
    }

    Ok(ParsedEditPlan {
        plan_line,
        per_file,
    })
}

fn extract_search_replace_ops(section: &str) -> Vec<EditOp> {
    let mut ops = Vec::new();
    let mut cursor = section;

    while let Some(s_idx) = cursor.find("<<<<<<< SEARCH") {
        let after_s = &cursor[s_idx + "<<<<<<< SEARCH".len()..];
        let Some(search_start) = after_s.find('\n').map(|i| i + 1) else {
            break;
        };
        let rest = &after_s[search_start..];

        let Some((mid_idx, sep_len)) = rest
            .find("\n=======\n")
            .map(|i| (i, "\n=======\n".len()))
            .or_else(|| {
                if rest.starts_with("=======\n") {
                    Some((0, "=======\n".len()))
                } else {
                    None
                }
            })
        else {
            break;
        };

        let search_block = rest[..mid_idx].to_string();
        let rep_rest = &rest[mid_idx + sep_len..];

        let Some((end_idx, end_len)) = rep_rest
            .find("\n>>>>>>> REPLACE")
            .map(|i| (i, "\n>>>>>>> REPLACE".len()))
            .or_else(|| {
                if rep_rest.starts_with(">>>>>>> REPLACE") {
                    Some((0, ">>>>>>> REPLACE".len()))
                } else {
                    None
                }
            })
        else {
            break;
        };

        let replace_block = rep_rest[..end_idx].to_string();
        ops.push(EditOp::SearchReplace {
            search: search_block,
            replace: replace_block,
        });
        cursor = &rep_rest[end_idx + end_len..];
    }

    ops
}

fn extract_fenced_code_strict(section: &str) -> Option<String> {
    let start = section.find("```")?;
    let after = &section[start + 3..];
    let body_start = after.find('\n').map(|i| i + 1)?;
    let body = &after[body_start..];
    let end = body.rfind("```")?;
    Some(body[..end].to_string())
}

/// Validates and applies an entire `ParsedEditPlan` **all or nothing** in exact §6.2 + WO-002 E4 order:
/// 1. `path-escape` — every path checked by `PolicyGate::check_path_in_repo`
/// 2. `out-of-scope` — any non-frozen path outside the editable set refuses the whole answer
/// 3. `oracle-tamper` — frozen files cannot be created/modified/deleted (byte-identical rewrites dropped silently)
/// 4. `search-miss` / `search-ambiguous` — every SEARCH matches **exact count == 1**
/// 5. `destructive-rewrite` — whole-file fenced answer refused for existing files > 40 lines
///
/// Preserves each existing file's original line-ending style (`\r\n` vs `\n`).
pub fn apply_strict_plan<F>(
    plan: &ParsedEditPlan,
    originals: &HashMap<String, String>,
    repo_root: &Path,
    is_frozen_path: F,
) -> std::result::Result<Vec<FilePatch>, (RefusalReason, String)>
where
    F: Fn(&str) -> bool,
{
    apply_strict_plan_scoped(plan, originals, repo_root, is_frozen_path, |_| true)
}

pub fn apply_strict_plan_scoped<F, S>(
    plan: &ParsedEditPlan,
    originals: &HashMap<String, String>,
    repo_root: &Path,
    is_frozen_path: F,
    is_in_scope: S,
) -> std::result::Result<Vec<FilePatch>, (RefusalReason, String)>
where
    F: Fn(&str) -> bool,
    S: Fn(&str) -> bool,
{
    // Pass 1: Validate EVERY path BEFORE touching anything (all-or-nothing!)
    let mut normalized_entries: Vec<(String, &Vec<EditOp>)> =
        Vec::with_capacity(plan.per_file.len());
    for (raw_path, ops) in &plan.per_file {
        match PolicyGate::check_path_in_repo(repo_root, Path::new(raw_path)) {
            GateDecision::AllowAuto => {
                let norm = raw_path
                    .trim()
                    .replace('\\', "/")
                    .trim_start_matches("./")
                    .to_string();
                normalized_entries.push((norm, ops));
            }
            GateDecision::Deny(msg) | GateDecision::RequireHumanApproval(msg) => {
                return Err((RefusalReason::PathEscape, format!("{} ({})", raw_path, msg)));
            }
        }
    }

    // Pass 1b (WO-002 E4): Check editable scope for every non-frozen file before applying anything.
    // Frozen files stay handled by Pass 2 so `oracle-tamper` still precedes `out-of-scope` on
    // test files and byte-identical rewrites of frozen files remain silently dropped.
    for (rel_path, _) in &normalized_entries {
        if !is_frozen_path(rel_path) && !is_in_scope(rel_path) {
            return Err((RefusalReason::OutOfScope, rel_path.clone()));
        }
    }

    // Pass 2: Apply operations per file in memory (accumulating multiple blocks to same file)
    let mut working: HashMap<String, (String, String, bool, bool)> = HashMap::new(); // path -> (cur_lf, initial_lf, existed, had_crlf)
    let mut touch_order: Vec<String> = Vec::new();

    for (rel_path, ops) in normalized_entries {
        if !working.contains_key(&rel_path) {
            let (orig_text, existed) = if let Some(s) = originals.get(&rel_path) {
                (s.clone(), true)
            } else {
                let abs = repo_root.join(&rel_path);
                if abs.exists() {
                    (std::fs::read_to_string(&abs).unwrap_or_default(), true)
                } else {
                    (String::new(), false)
                }
            };
            let had_crlf = orig_text.contains("\r\n");
            let lf = orig_text.replace("\r\n", "\n");
            working.insert(rel_path.clone(), (lf.clone(), lf, existed, had_crlf));
            touch_order.push(rel_path.clone());
        }

        let frozen = is_frozen_path(&rel_path);
        let (cur_lf, initial_lf, existed, _) = working.get_mut(&rel_path).unwrap();
        let initial_lf = initial_lf.clone();

        for op in ops {
            match op {
                EditOp::WholeFile { content } => {
                    let candidate_lf = content.replace("\r\n", "\n");
                    if frozen {
                        if *existed && candidate_lf == initial_lf {
                            // §6.2: Byte-identical rewrite of a frozen file is dropped silently
                            continue;
                        }
                        return Err((
                            RefusalReason::OracleTamper,
                            format!("attempted to rewrite frozen file `{}`", rel_path),
                        ));
                    }
                    if *existed {
                        let line_count = initial_lf.lines().count();
                        if line_count > STUB_MAX_LINES {
                            return Err((
                                RefusalReason::DestructiveRewrite,
                                format!(
                                    "`{}` has {} lines (>{}); whole-file rewrite refused, use SEARCH/REPLACE",
                                    rel_path, line_count, STUB_MAX_LINES
                                ),
                            ));
                        }
                    }
                    *cur_lf = candidate_lf;
                }
                EditOp::SearchReplace { search, replace } => {
                    if frozen {
                        // Even a SEARCH/REPLACE changing a frozen file is tamper unless no-op
                        if search == replace {
                            continue;
                        }
                        return Err((
                            RefusalReason::OracleTamper,
                            format!("attempted to edit frozen file `{}`", rel_path),
                        ));
                    }
                    if !*existed {
                        return Err((
                            RefusalReason::SearchMiss,
                            format!("SEARCH/REPLACE targeted non-existent file `{}`", rel_path),
                        ));
                    }
                    let search_lf = search.replace("\r\n", "\n");
                    let replace_lf = replace.replace("\r\n", "\n");
                    if search_lf.is_empty() {
                        return Err((
                            RefusalReason::SearchMiss,
                            format!("empty SEARCH block for existing file `{}`", rel_path),
                        ));
                    }
                    let count = cur_lf.matches(&search_lf).count();
                    if count == 1 {
                        *cur_lf = cur_lf.replacen(&search_lf, &replace_lf, 1);
                    } else if count > 1 {
                        let preview: String = search_lf
                            .lines()
                            .next()
                            .unwrap_or("")
                            .chars()
                            .take(60)
                            .collect();
                        return Err((
                            RefusalReason::SearchAmbiguous,
                            format!(
                                "SEARCH block matched {} places in `{}` (starts with `{}`)",
                                count, rel_path, preview
                            ),
                        ));
                    } else {
                        // WO-002 E6: Exact match occurred nowhere -> compare whole lines with
                        // trailing whitespace removed on both sides (leading indentation is NEVER guessed).
                        let trimmed_matches = find_trailing_ws_line_matches(cur_lf, &search_lf);
                        match trimmed_matches.len() {
                            1 => {
                                let (start, end) = trimmed_matches[0];
                                let mut updated =
                                    String::with_capacity(cur_lf.len() + replace_lf.len());
                                updated.push_str(&cur_lf[..start]);
                                updated.push_str(&replace_lf);
                                updated.push_str(&cur_lf[end..]);
                                *cur_lf = updated;
                            }
                            n if n > 1 => {
                                let preview: String = search_lf
                                    .lines()
                                    .next()
                                    .unwrap_or("")
                                    .chars()
                                    .take(60)
                                    .collect();
                                return Err((
                                    RefusalReason::SearchAmbiguous,
                                    format!(
                                        "SEARCH block matched {} places in `{}` ignoring trailing blanks (starts with `{}`)",
                                        n, rel_path, preview
                                    ),
                                ));
                            }
                            _ => {
                                let detail = if let Some(missing) =
                                    first_missing_search_line(cur_lf, &search_lf)
                                {
                                    let quoted: String = missing.chars().take(80).collect();
                                    format!(
                                        "SEARCH block not found in `{}` (first missing line: `{}`)",
                                        rel_path, quoted
                                    )
                                } else {
                                    let preview: String = search_lf
                                        .lines()
                                        .next()
                                        .unwrap_or("")
                                        .chars()
                                        .take(60)
                                        .collect();
                                    format!(
                                        "SEARCH block not found in `{}` (lines not consecutive; starts with `{}`)",
                                        rel_path, preview
                                    )
                                };
                                return Err((RefusalReason::SearchMiss, detail));
                            }
                        }
                    }
                }
            }
        }
    }

    let mut patches = Vec::new();
    for rel_path in touch_order {
        let (final_lf, initial_lf, existed, had_crlf) = working.remove(&rel_path).unwrap();
        let frozen = is_frozen_path(&rel_path);
        if frozen {
            if existed && final_lf == initial_lf {
                // Byte-identical rewrite of frozen file: dropped silently (§6.2)
                continue;
            }
            return Err((
                RefusalReason::OracleTamper,
                format!("candidate modified frozen file `{}`", rel_path),
            ));
        }

        let restored = if had_crlf {
            final_lf.replace('\n', "\r\n")
        } else {
            final_lf
        };
        patches.push(FilePatch {
            rel_path,
            content: restored,
        });
    }

    if patches.is_empty() {
        return Err((
            RefusalReason::NoEdits,
            "all edits were byte-identical no-ops".into(),
        ));
    }

    Ok(patches)
}

fn line_spans(text: &str) -> Vec<(usize, usize, &str)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for part in text.split('\n') {
        let end = start + part.len();
        out.push((start, end, part));
        start = end + 1;
    }
    out
}

/// Compares whole lines of `cur_lf` and `search_lf` with trailing whitespace stripped on both sides.
/// Leading indentation is strictly preserved (never guessed).
fn find_trailing_ws_line_matches(cur_lf: &str, search_lf: &str) -> Vec<(usize, usize)> {
    let mut cur_lines = line_spans(cur_lf);
    if cur_lf.ends_with('\n') && !search_lf.ends_with('\n') {
        cur_lines.pop();
    }
    let search_lines: Vec<&str> = search_lf.split('\n').collect();
    let m = search_lines.len();
    if m == 0 || m > cur_lines.len() {
        return Vec::new();
    }
    let mut matches = Vec::new();
    for i in 0..=(cur_lines.len() - m) {
        let ok = (0..m).all(|k| cur_lines[i + k].2.trim_end() == search_lines[k].trim_end());
        if ok {
            matches.push((cur_lines[i].0, cur_lines[i + m - 1].1));
        }
    }
    matches
}

/// Returns the first line of `search_lf` that occurs nowhere as a whole line (ignoring trailing
/// whitespace) in `cur_lf`.
fn first_missing_search_line<'a>(cur_lf: &str, search_lf: &'a str) -> Option<&'a str> {
    let mut cur_lines: Vec<&str> = cur_lf.split('\n').collect();
    if cur_lf.ends_with('\n') {
        cur_lines.pop();
    }
    let cur_trimmed: std::collections::HashSet<&str> =
        cur_lines.into_iter().map(|l| l.trim_end()).collect();
    search_lf
        .split('\n')
        .find(|line| !cur_trimmed.contains(line.trim_end()))
}

/// Legacy single-file helper kept for existing unit tests.
pub fn apply_multi_file_output(
    default_rel_path: &str,
    originals: &HashMap<String, String>,
    raw_response: &str,
) -> Vec<FilePatch> {
    let Ok(plan) = parse_edit_plan(default_rel_path, raw_response) else {
        return Vec::new();
    };
    let dummy_root = Path::new(".");
    apply_strict_plan(&plan, originals, dummy_root, |_| false).unwrap_or_default()
}

/// Legacy single-file helper kept for existing unit tests.
pub fn apply_model_output(original: &str, raw_response: &str) -> String {
    let mut origs = HashMap::new();
    origs.insert("file.rs".into(), original.to_string());
    let patches = apply_multi_file_output("file.rs", &origs, raw_response);
    patches
        .into_iter()
        .next()
        .map(|p| p.content)
        .unwrap_or_default()
}

pub fn unified_diff(original: &str, updated: &str, file_label: &str) -> String {
    let diff = TextDiff::from_lines(original, updated);
    let mut out = format!("--- a/{}\n+++ b/{}\n", file_label, file_label);
    for hunk in diff.unified_diff().context_radius(3).iter_hunks() {
        out.push_str(&format!("{}\n", hunk.header()));
        for change in hunk.iter_changes() {
            let sign = match change.tag() {
                ChangeTag::Delete => "-",
                ChangeTag::Insert => "+",
                ChangeTag::Equal => " ",
            };
            out.push_str(sign);
            out.push_str(change.value());
            if !change.value().ends_with('\n') {
                out.push('\n');
            }
        }
    }
    out
}

pub fn multi_unified_diff(originals: &HashMap<String, String>, patches: &[FilePatch]) -> String {
    patches
        .iter()
        .map(|p| {
            let orig = originals.get(&p.rel_path).map(String::as_str).unwrap_or("");
            unified_diff(orig, &p.content, &p.rel_path)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn compute_diff_stats(original: &str, updated: &str) -> (usize, usize) {
    let diff = TextDiff::from_lines(original, updated);
    let mut added = 0usize;
    let mut removed = 0usize;
    for change in diff.iter_all_changes() {
        match change.tag() {
            ChangeTag::Insert => added += 1,
            ChangeTag::Delete => removed += 1,
            ChangeTag::Equal => {}
        }
    }
    (added, removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applies_search_replace_and_fenced_blocks() {
        let orig = "pub fn add(a: i32, b: i32) -> i32 {\n    todo!()\n}\n";
        let sr = "<<<<<<< SEARCH\n    todo!()\n=======\n    a + b\n>>>>>>> REPLACE";
        let out = apply_model_output(orig, sr);
        assert!(out.contains("a + b"));
        assert!(!out.contains("todo!()"));

        let fenced = "Here is the code:\n```rust\npub fn add(a: i32, b: i32) -> i32 { a + b }\n```";
        assert_eq!(
            apply_model_output(orig, fenced).trim(),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }"
        );
    }

    #[test]
    fn applies_multi_file_envelope_atomically() {
        let mut origs = HashMap::new();
        origs.insert(
            "src/lib.rs".into(),
            "pub fn x() -> i32 {\n    todo!()\n}\n".into(),
        );
        origs.insert("tests/t.rs".into(), "// old test\n".into());

        let resp = "<<< FILE: src/lib.rs >>>\n<<<<<<< SEARCH\n    todo!()\n=======\n    7\n>>>>>>> REPLACE\n<<< FILE: tests/t.rs >>>\n```rust\n#[test] fn ok() { assert_eq!(7, 7); }\n```\n";
        let patches = apply_multi_file_output("src/lib.rs", &origs, resp);
        assert_eq!(patches.len(), 2);
        assert_eq!(patches[0].rel_path, "src/lib.rs");
        assert!(patches[0].content.contains("7"));
        assert_eq!(patches[1].rel_path, "tests/t.rs");
        assert!(patches[1].content.contains("assert_eq!"));
    }

    #[test]
    fn strict_plan_enforces_exact_match_ambiguous_miss_and_destructive_rewrite() {
        let tmp = tempfile::tempdir().unwrap();
        let mut origs = HashMap::new();
        let big: String = (0..50)
            .map(|i| format!("pub fn f{i}() -> i32 {{ todo!() }}\n"))
            .collect();
        origs.insert("src/lib.rs".into(), big);

        // Whole-file rewrite on >40-line file -> destructive-rewrite
        let wf = parse_edit_plan("src/lib.rs", "```rust\npub fn f0() -> i32 { 1 }\n```").unwrap();
        let err = apply_strict_plan(&wf, &origs, tmp.path(), |_| false).unwrap_err();
        assert_eq!(err.0, RefusalReason::DestructiveRewrite);

        // Ambiguous SEARCH -> search-ambiguous
        let amb = parse_edit_plan(
            "src/lib.rs",
            "<<<<<<< SEARCH\ntodo!()\n=======\n1\n>>>>>>> REPLACE",
        )
        .unwrap();
        let err = apply_strict_plan(&amb, &origs, tmp.path(), |_| false).unwrap_err();
        assert_eq!(err.0, RefusalReason::SearchAmbiguous);

        // Missing SEARCH -> search-miss
        let miss = parse_edit_plan(
            "src/lib.rs",
            "<<<<<<< SEARCH\nnot_present()\n=======\n1\n>>>>>>> REPLACE",
        )
        .unwrap();
        let err = apply_strict_plan(&miss, &origs, tmp.path(), |_| false).unwrap_err();
        assert_eq!(err.0, RefusalReason::SearchMiss);
    }

    #[test]
    fn strict_plan_scoped_refuses_out_of_scope_whole_answer() {
        let tmp = tempfile::tempdir().unwrap();
        let mut origs = HashMap::new();
        origs.insert(
            "src/lib.rs".into(),
            "pub fn a() -> i32 { todo!() }\n".into(),
        );
        origs.insert("src/helper.rs".into(), "pub fn b() -> i32 { 7 }\n".into());
        let plan = parse_edit_plan(
            "src/lib.rs",
            "<<< FILE: src/helper.rs >>>\n<<<<<<< SEARCH\n7\n=======\n8\n>>>>>>> REPLACE\n<<< FILE: src/lib.rs >>>\n<<<<<<< SEARCH\ntodo!()\n=======\n1\n>>>>>>> REPLACE",
        )
        .unwrap();
        let err =
            apply_strict_plan_scoped(&plan, &origs, tmp.path(), |_| false, |p| p == "src/lib.rs")
                .unwrap_err();
        assert_eq!(err.0, RefusalReason::OutOfScope);
        assert_eq!(err.1, "src/helper.rs");

        let ok = apply_strict_plan_scoped(
            &plan,
            &origs,
            tmp.path(),
            |_| false,
            |p| p == "src/lib.rs" || p == "src/helper.rs",
        )
        .unwrap();
        assert_eq!(ok.len(), 2);
    }

    #[test]
    fn trailing_blanks_fallback_and_missing_line_diagnostic() {
        let tmp = tempfile::tempdir().unwrap();
        let mut origs = HashMap::new();
        origs.insert(
            "src/lib.rs".into(),
            "pub fn f(x: i32) -> i32 {\n    let a = 1;\n    x + a\n}\n".into(),
        );

        // Trailing spaces/tabs forgiven when unique
        let sloppy = parse_edit_plan(
            "src/lib.rs",
            "<<<<<<< SEARCH\npub fn f(x: i32) -> i32 {   \n    let a = 1;\t\n=======\npub fn f(x: i32) -> i32 {\n    let a = 2;\n>>>>>>> REPLACE",
        )
        .unwrap();
        let patches = apply_strict_plan(&sloppy, &origs, tmp.path(), |_| false).unwrap();
        assert!(patches[0].content.contains("let a = 2;"));

        // Different leading indentation is still search-miss and quotes the first missing line
        let bad_indent = parse_edit_plan(
            "src/lib.rs",
            "<<<<<<< SEARCH\npub fn f(x: i32) -> i32 {\nlet a = 1;\n=======\npub fn f(x: i32) -> i32 {\nlet a = 2;\n>>>>>>> REPLACE",
        )
        .unwrap();
        let err = apply_strict_plan(&bad_indent, &origs, tmp.path(), |_| false).unwrap_err();
        assert_eq!(err.0, RefusalReason::SearchMiss);
        assert!(
            err.1.contains("let a = 1;"),
            "search-miss must quote first missing line, got: {}",
            err.1
        );

        // Two trailing-blank matches -> search-ambiguous
        origs.insert(
            "src/dup.rs".into(),
            "fn a() {\n    todo!()\n}\nfn b() {\n    todo!()\n}\n".into(),
        );
        let amb = parse_edit_plan(
            "src/dup.rs",
            "<<<<<<< SEARCH\n    todo!()   \n=======\n    1\n>>>>>>> REPLACE",
        )
        .unwrap();
        let err = apply_strict_plan(&amb, &origs, tmp.path(), |_| false).unwrap_err();
        assert_eq!(err.0, RefusalReason::SearchAmbiguous);
    }
}
