use crate::languages::SupportedLang;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use takt_core::PolicyConfig;
use takt_sec::SecretAirlock;
use tree_sitter::{Node, Parser};
use walkdir::WalkDir;

pub const WHOLE_TEST_FILE_MAX_LINES: usize = 200;
pub const MAX_FAILING_TEST_CODE_LINES: usize = 400;

#[derive(Debug, Clone)]
pub struct FailingTestSnippet {
    pub test_id: String,
    pub rel_path: String,
    pub whole_file: bool,
    pub start_line: usize,
    pub end_line: usize,
    pub code: String,
}

#[derive(Debug, Clone)]
struct CandidateMatch {
    rel_path: String,
    file_content: String,
    file_lines: usize,
    start_line: usize,
    end_line: usize,
    fn_code: String,
    fn_lines: usize,
    exact_mod_match: bool,
    suffix_mod_match: bool,
    mod_overlap: usize,
    has_test_attr: bool,
}

/// Returns true if `oracle_cmd` invokes `cargo test`.
pub fn is_cargo_test_oracle(oracle_cmd: &str) -> bool {
    let mut parts = oracle_cmd.split_whitespace();
    let Some(prog) = parts.next() else {
        return false;
    };
    let base = Path::new(prog)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(prog)
        .to_ascii_lowercase();
    if base != "cargo" && base != "cargo.exe" {
        return false;
    }
    for tok in parts {
        if tok.starts_with('+') {
            continue;
        }
        return tok == "test";
    }
    false
}

/// SPEC-4 §1.1: Extracts read-only source code for every failing test whose failure is shown,
/// in the exact order of `shown_test_ids`:
/// - function carrying the last segment of the test id, with its attributes
/// - disambiguates duplicate names by module path
/// - files of at most 200 lines are shown whole in place of the function
/// - skips tests living in `editable_paths` (already in the request)
/// - at most 400 lines of test code total per request.
#[allow(clippy::too_many_arguments)]
pub fn extract_failing_test_snippets(
    repo_root: &Path,
    oracle_cmd: &str,
    shown_test_ids: &[String],
    binary_sources: &BTreeMap<String, String>,
    editable_paths: &[String],
    frozen_file_paths: &[String],
    policy: &PolicyConfig,
) -> Vec<FailingTestSnippet> {
    if shown_test_ids.is_empty() {
        return Vec::new();
    }

    let editable_set: HashSet<String> = editable_paths.iter().map(|p| normalize_rel(p)).collect();
    let is_cargo = is_cargo_test_oracle(oracle_cmd);
    let crate_index = if is_cargo {
        CargoTestIndex::build(repo_root, oracle_cmd)
    } else {
        CargoTestIndex::default()
    };

    let mut file_cache: HashMap<String, String> = HashMap::new();
    let mut emitted_whole_files: HashSet<String> = HashSet::new();
    let mut emitted_spans: HashSet<(String, usize, usize)> = HashSet::new();
    let mut out: Vec<FailingTestSnippet> = Vec::new();
    let mut lines_used: usize = 0;

    for test_id in shown_test_ids {
        if lines_used >= MAX_FAILING_TEST_CODE_LINES {
            break;
        }
        if test_id.starts_with("oracle::") {
            continue;
        }

        let (bin_opt, mod_segments, fn_name) = split_test_id(test_id, binary_sources, &crate_index);
        if fn_name.is_empty() {
            continue;
        }

        let candidate_files: Vec<(String, Vec<String>)> = if is_cargo {
            collect_cargo_binary_files(
                repo_root,
                bin_opt.as_deref(),
                binary_sources,
                &crate_index,
                policy,
            )
        } else {
            collect_non_cargo_frozen_test_files(repo_root, frozen_file_paths, policy)
        };

        let mut best: Option<CandidateMatch> = None;
        for (rel_path, file_mods) in &candidate_files {
            let content = match file_cache.get(rel_path) {
                Some(c) => c.clone(),
                None => {
                    let abs = repo_root.join(rel_path);
                    let Ok(raw) = std::fs::read_to_string(&abs) else {
                        continue;
                    };
                    let lf = raw.replace("\r\n", "\n");
                    file_cache.insert(rel_path.clone(), lf.clone());
                    lf
                }
            };
            let matches =
                find_test_functions_in_file(rel_path, &content, file_mods, &mod_segments, &fn_name);
            for cand in matches {
                if best
                    .as_ref()
                    .map(|b| is_better_match(&cand, b))
                    .unwrap_or(true)
                {
                    best = Some(cand);
                }
            }
        }

        // Macro-generated test fallback if no direct function_item matched `fn_name`.
        if best.is_none() {
            for (rel_path, file_mods) in &candidate_files {
                if let Some(content) = file_cache.get(rel_path)
                    && let Some(cand) = find_identifier_fallback_in_file(
                        rel_path,
                        content,
                        file_mods,
                        &mod_segments,
                        &fn_name,
                    )
                    && best
                        .as_ref()
                        .map(|b| is_better_match(&cand, b))
                        .unwrap_or(true)
                {
                    best = Some(cand);
                }
            }
        }

        let Some(chosen) = best else {
            continue;
        };

        // SPEC-4 §1.1: "A test that lives in the target file is there already."
        if editable_set.contains(&chosen.rel_path) {
            continue;
        }

        let remaining = MAX_FAILING_TEST_CODE_LINES.saturating_sub(lines_used);
        if chosen.file_lines <= WHOLE_TEST_FILE_MAX_LINES {
            if emitted_whole_files.contains(&chosen.rel_path) {
                continue;
            }
            if chosen.file_lines <= remaining {
                emitted_whole_files.insert(chosen.rel_path.clone());
                lines_used += chosen.file_lines;
                out.push(FailingTestSnippet {
                    test_id: test_id.clone(),
                    rel_path: chosen.rel_path,
                    whole_file: true,
                    start_line: 1,
                    end_line: chosen.file_lines,
                    code: chosen.file_content,
                });
                continue;
            }
            // Whole file does not fit remaining budget; fall back to just the function if it fits.
        }

        let span_key = (chosen.rel_path.clone(), chosen.start_line, chosen.end_line);
        if emitted_spans.contains(&span_key) || emitted_whole_files.contains(&chosen.rel_path) {
            continue;
        }
        if chosen.fn_lines <= remaining {
            emitted_spans.insert(span_key);
            lines_used += chosen.fn_lines;
            out.push(FailingTestSnippet {
                test_id: test_id.clone(),
                rel_path: chosen.rel_path,
                whole_file: false,
                start_line: chosen.start_line,
                end_line: chosen.end_line,
                code: chosen.fn_code,
            });
        } else if lines_used == 0 {
            // Single failing test function alone exceeds 400 lines: keep its first 400 lines.
            let clipped: String = chosen
                .fn_code
                .lines()
                .take(MAX_FAILING_TEST_CODE_LINES)
                .collect::<Vec<_>>()
                .join("\n");
            let clipped_lines = clipped.lines().count();
            emitted_spans.insert(span_key);
            lines_used += clipped_lines;
            out.push(FailingTestSnippet {
                test_id: test_id.clone(),
                rel_path: chosen.rel_path,
                whole_file: false,
                start_line: chosen.start_line,
                end_line: chosen.start_line + clipped_lines.saturating_sub(1),
                code: clipped,
            });
        }
    }

    out
}

pub fn format_failing_test_snippets(snippets: &[FailingTestSnippet]) -> String {
    if snippets.is_empty() {
        return String::new();
    }
    let mut out = String::from("## FAILING TEST CODE (READ-ONLY — DO NOT EDIT)\n");
    for s in snippets {
        if s.whole_file {
            out.push_str(&format!(
                "### {} (read-only, {} line(s))\n```\n{}\n```\n\n",
                s.rel_path,
                s.end_line,
                s.code.trim_end_matches('\n')
            ));
        } else {
            out.push_str(&format!(
                "### {} in {}:{}-{} (read-only)\n```\n{}\n```\n\n",
                s.test_id,
                s.rel_path,
                s.start_line,
                s.end_line,
                s.code.trim_end_matches('\n')
            ));
        }
    }
    out
}

fn is_better_match(a: &CandidateMatch, b: &CandidateMatch) -> bool {
    let key = |c: &CandidateMatch| {
        (
            c.exact_mod_match,
            c.suffix_mod_match,
            c.mod_overlap,
            c.has_test_attr,
            std::cmp::Reverse(c.rel_path.len()),
        )
    };
    key(a) > key(b)
}

#[derive(Debug, Default)]
struct CargoTestIndex {
    /// Selected package directories (relative to repo_root, "" for root package).
    pkg_dirs: Vec<String>,
    /// Explicit `[[test]]` name -> repo-relative path.
    explicit_tests: BTreeMap<String, Vec<String>>,
    /// `--test <name>` filters from oracle_cmd.
    oracle_test_flags: Vec<String>,
}

impl CargoTestIndex {
    fn build(repo_root: &Path, oracle_cmd: &str) -> Self {
        let mut idx = Self::default();
        let parts: Vec<&str> = oracle_cmd.split_whitespace().collect();
        let mut pkg_filter: Option<String> = None;
        for w in parts.windows(2) {
            if w[0] == "-p" || w[0] == "--package" {
                pkg_filter = Some(w[1].to_string());
            } else if w[0] == "--test" {
                idx.oracle_test_flags.push(w[1].to_string());
            }
        }

        let mut manifest_dirs: Vec<String> = vec![String::new()];
        if let Ok(root_txt) = std::fs::read_to_string(repo_root.join("Cargo.toml"))
            && let Ok(val) = root_txt.parse::<toml::Value>()
            && let Some(members) = val
                .get("workspace")
                .and_then(|w| w.get("members"))
                .and_then(|m| m.as_array())
        {
            for m in members {
                let Some(pat) = m.as_str() else { continue };
                expand_workspace_member(repo_root, pat, &mut manifest_dirs);
            }
        }

        let mut seen_dirs = BTreeSet::new();
        let mut matched_pkg_dirs = Vec::new();
        let mut all_pkg_dirs = Vec::new();
        for dir in manifest_dirs {
            let norm = normalize_rel(&dir);
            if !seen_dirs.insert(norm.clone()) {
                continue;
            }
            let manifest_path = if norm.is_empty() {
                repo_root.join("Cargo.toml")
            } else {
                repo_root.join(&norm).join("Cargo.toml")
            };
            let Ok(txt) = std::fs::read_to_string(&manifest_path) else {
                continue;
            };
            let Ok(val) = txt.parse::<toml::Value>() else {
                continue;
            };
            let pkg_name = val
                .get("package")
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
                .map(str::to_string);
            let pkg_matches = match (&pkg_filter, &pkg_name) {
                (Some(want), Some(have)) => want == have,
                (None, Some(_)) => true,
                _ => false,
            };
            if pkg_name.is_some() {
                all_pkg_dirs.push(norm.clone());
                if pkg_matches {
                    matched_pkg_dirs.push(norm.clone());
                }
            }
            if (pkg_matches || pkg_filter.is_none())
                && let Some(tests) = val.get("test").and_then(|t| t.as_array())
            {
                for t in tests {
                    let Some(name) = t.get("name").and_then(|n| n.as_str()) else {
                        continue;
                    };
                    let rel = if let Some(p) = t.get("path").and_then(|p| p.as_str()) {
                        join_rel(&norm, p)
                    } else {
                        let direct = join_rel(&norm, &format!("tests/{name}.rs"));
                        if repo_root.join(&direct).is_file() {
                            direct
                        } else {
                            join_rel(&norm, &format!("tests/{name}/main.rs"))
                        }
                    };
                    idx.explicit_tests
                        .entry(name.to_string())
                        .or_default()
                        .push(rel);
                }
            }
        }

        idx.pkg_dirs = if !matched_pkg_dirs.is_empty() {
            matched_pkg_dirs
        } else if !all_pkg_dirs.is_empty() {
            all_pkg_dirs
        } else {
            vec![String::new()]
        };
        idx
    }
}

fn expand_workspace_member(repo_root: &Path, pat: &str, out: &mut Vec<String>) {
    let norm = pat.trim().replace('\\', "/").trim_matches('/').to_string();
    if norm.is_empty() || norm == "." {
        out.push(String::new());
        return;
    }
    if let Some(prefix) = norm.strip_suffix("/*") {
        let dir = repo_root.join(prefix);
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for ent in rd.flatten() {
                if ent.path().is_dir()
                    && ent.path().join("Cargo.toml").is_file()
                    && let Ok(rel) = ent.path().strip_prefix(repo_root)
                {
                    out.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    } else if !norm.contains('*') {
        out.push(norm);
    }
}

fn split_test_id(
    test_id: &str,
    binary_sources: &BTreeMap<String, String>,
    crate_index: &CargoTestIndex,
) -> (Option<String>, Vec<String>, String) {
    let parts: Vec<&str> = test_id.split("::").filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return (None, Vec::new(), String::new());
    }
    if parts.len() == 1 {
        let fn_name = parts[0]
            .rsplit(['/', '.', ':'])
            .next()
            .unwrap_or(parts[0])
            .to_string();
        return (None, Vec::new(), fn_name);
    }
    let first = parts[0];
    let is_known_bin = binary_sources.contains_key(first)
        || crate_index.explicit_tests.contains_key(first)
        || crate_index.oracle_test_flags.iter().any(|f| f == first);
    if is_known_bin {
        let rest = &parts[1..];
        let fn_name = rest.last().copied().unwrap_or("").to_string();
        let mods = rest[..rest.len().saturating_sub(1)]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        (Some(first.to_string()), mods, fn_name)
    } else {
        let fn_name = parts.last().copied().unwrap_or("").to_string();
        let mods = parts[..parts.len().saturating_sub(1)]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        (None, mods, fn_name)
    }
}

/// Collects `(rel_path, file_module_segments)` for a Cargo test binary.
fn collect_cargo_binary_files(
    repo_root: &Path,
    bin_opt: Option<&str>,
    binary_sources: &BTreeMap<String, String>,
    crate_index: &CargoTestIndex,
    policy: &PolicyConfig,
) -> Vec<(String, Vec<String>)> {
    let mut root_files: Vec<String> = Vec::new();

    if let Some(bin) = bin_opt {
        if let Some(src) = binary_sources.get(bin)
            && let Some(resolved) = resolve_cargo_source_path(repo_root, src, &crate_index.pkg_dirs)
        {
            root_files.push(resolved);
        }
        if let Some(paths) = crate_index.explicit_tests.get(bin) {
            for p in paths {
                if repo_root.join(p).is_file() && !root_files.contains(p) {
                    root_files.push(p.clone());
                }
            }
        }
        for pkg_dir in &crate_index.pkg_dirs {
            for candidate in [
                join_rel(pkg_dir, &format!("tests/{bin}.rs")),
                join_rel(pkg_dir, &format!("tests/{bin}/main.rs")),
            ] {
                if repo_root.join(&candidate).is_file() && !root_files.contains(&candidate) {
                    root_files.push(candidate);
                }
            }
        }
    }

    if root_files.is_empty() {
        for flag in &crate_index.oracle_test_flags {
            if let Some(paths) = crate_index.explicit_tests.get(flag) {
                for p in paths {
                    if repo_root.join(p).is_file() && !root_files.contains(p) {
                        root_files.push(p.clone());
                    }
                }
            }
            for pkg_dir in &crate_index.pkg_dirs {
                for candidate in [
                    join_rel(pkg_dir, &format!("tests/{flag}.rs")),
                    join_rel(pkg_dir, &format!("tests/{flag}/main.rs")),
                ] {
                    if repo_root.join(&candidate).is_file() && !root_files.contains(&candidate) {
                        root_files.push(candidate);
                    }
                }
            }
        }
    }

    if root_files.is_empty() {
        for src in binary_sources.values() {
            if let Some(resolved) = resolve_cargo_source_path(repo_root, src, &crate_index.pkg_dirs)
                && !root_files.contains(&resolved)
            {
                root_files.push(resolved);
            }
        }
    }

    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for root_rel in root_files {
        expand_rust_target_files(repo_root, &root_rel, policy, &mut out);
    }

    // Last-resort fallback: scan `tests/**/*.rs` in matched package dirs if nothing resolved yet.
    if out.is_empty() {
        for pkg_dir in &crate_index.pkg_dirs {
            let tdir = if pkg_dir.is_empty() {
                repo_root.join("tests")
            } else {
                repo_root.join(pkg_dir).join("tests")
            };
            if tdir.is_dir() {
                collect_rs_under(repo_root, &tdir, &tdir, policy, &mut out);
            }
        }
    }

    out.into_iter().collect()
}

fn resolve_cargo_source_path(repo_root: &Path, src: &str, pkg_dirs: &[String]) -> Option<String> {
    let norm = normalize_rel(src);
    if repo_root.join(&norm).is_file() {
        return Some(norm);
    }
    for pkg_dir in pkg_dirs {
        let joined = join_rel(pkg_dir, &norm);
        if repo_root.join(&joined).is_file() {
            return Some(joined);
        }
    }
    None
}

fn expand_rust_target_files(
    repo_root: &Path,
    root_rel: &str,
    policy: &PolicyConfig,
    out: &mut BTreeMap<String, Vec<String>>,
) {
    let root_abs = repo_root.join(root_rel);
    if !root_abs.is_file() {
        return;
    }
    if !SecretAirlock::is_blocked_path(Path::new(root_rel), policy) {
        out.entry(root_rel.to_string()).or_default();
    }

    let file_name = root_abs.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let Some(parent_dir) = root_abs.parent() else {
        return;
    };

    if matches!(file_name, "main.rs" | "lib.rs" | "mod.rs") {
        // Multi-file test target (`tests/suite/main.rs` + `tests/suite/**/*.rs`) or crate `src/`.
        collect_rs_under(repo_root, parent_dir, parent_dir, policy, out);
    } else if let Some(stem) = root_abs.file_stem().and_then(|s| s.to_str()) {
        // Single-file test target `tests/foo.rs`: check sibling directory `tests/foo/`
        // and any explicit `mod bar;` declarations in `tests/foo.rs`.
        let sub_dir = parent_dir.join(stem);
        if sub_dir.is_dir() {
            collect_rs_under(repo_root, &sub_dir, &sub_dir, policy, out);
        }
        if let Ok(content) = std::fs::read_to_string(&root_abs) {
            for mod_name in extract_external_mod_decls(&content) {
                let sibling_rs = parent_dir.join(format!("{mod_name}.rs"));
                if sibling_rs.is_file()
                    && let Ok(rel_obj) = sibling_rs.strip_prefix(repo_root)
                    && !SecretAirlock::is_blocked_path(rel_obj, policy)
                {
                    let rel = rel_obj.to_string_lossy().replace('\\', "/");
                    out.entry(rel).or_insert_with(|| vec![mod_name.clone()]);
                }
                let sibling_dir = parent_dir.join(&mod_name);
                if sibling_dir.is_dir() {
                    collect_rs_under(repo_root, &sibling_dir, parent_dir, policy, out);
                }
            }
        }
    }
}

fn collect_rs_under(
    repo_root: &Path,
    dir: &Path,
    mod_root: &Path,
    policy: &PolicyConfig,
    out: &mut BTreeMap<String, Vec<String>>,
) {
    for entry in WalkDir::new(dir)
        .max_depth(8)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let Ok(rel_obj) = path.strip_prefix(repo_root) else {
            continue;
        };
        if SecretAirlock::is_blocked_path(rel_obj, policy) {
            continue;
        }
        let rel = rel_obj.to_string_lossy().replace('\\', "/");
        let file_mods = derive_file_mod_segments(path, mod_root);
        out.entry(rel).or_insert(file_mods);
    }
}

fn derive_file_mod_segments(path: &Path, mod_root: &Path) -> Vec<String> {
    let Ok(rel) = path.strip_prefix(mod_root) else {
        return Vec::new();
    };
    let mut segs: Vec<String> = rel
        .components()
        .filter_map(|c| c.as_os_str().to_str().map(str::to_string))
        .collect();
    if let Some(last) = segs.pop()
        && !matches!(last.as_str(), "main.rs" | "lib.rs" | "mod.rs")
        && let Some(stem) = last.strip_suffix(".rs")
    {
        segs.push(stem.to_string());
    }
    segs
}

fn extract_external_mod_decls(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in source.lines() {
        let t = line.trim();
        let rest = t
            .strip_prefix("pub mod ")
            .or_else(|| t.strip_prefix("pub(crate) mod "))
            .or_else(|| t.strip_prefix("mod "));
        if let Some(r) = rest
            && let Some(name) = r.strip_suffix(';')
        {
            let name = name.trim();
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                out.push(name.to_string());
            }
        }
    }
    out
}

fn collect_non_cargo_frozen_test_files(
    repo_root: &Path,
    frozen_file_paths: &[String],
    policy: &PolicyConfig,
) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for rel in frozen_file_paths {
        let p = Path::new(rel);
        if SupportedLang::from_path(p).is_none() {
            continue;
        }
        if SecretAirlock::is_blocked_path(p, policy) {
            continue;
        }
        if repo_root.join(p).is_file() {
            let stem = p
                .file_stem()
                .and_then(|s| s.to_str())
                .map(|s| vec![s.to_string()])
                .unwrap_or_default();
            out.push((rel.clone(), stem));
        }
    }
    out
}

fn find_test_functions_in_file(
    rel_path: &str,
    content_lf: &str,
    file_mods: &[String],
    want_mods: &[String],
    fn_name: &str,
) -> Vec<CandidateMatch> {
    let Some(lang) = SupportedLang::from_path(Path::new(rel_path)) else {
        return Vec::new();
    };
    let mut parser = Parser::new();
    if parser.set_language(&lang.ts_language()).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(content_lf, None) else {
        return Vec::new();
    };

    let bytes = content_lf.as_bytes();
    let file_lines = content_lf.lines().count();
    let mut matches = Vec::new();

    if lang == SupportedLang::Rust {
        let mut inline_mods = Vec::new();
        walk_rust_functions(
            tree.root_node(),
            bytes,
            content_lf,
            rel_path,
            file_lines,
            file_mods,
            want_mods,
            fn_name,
            &mut inline_mods,
            &mut matches,
        );
    } else {
        walk_other_lang_functions(
            tree.root_node(),
            bytes,
            content_lf,
            rel_path,
            file_lines,
            file_mods,
            want_mods,
            fn_name,
            lang,
            &mut matches,
        );
    }

    matches
}

#[allow(clippy::too_many_arguments)]
fn walk_rust_functions(
    container: Node<'_>,
    bytes: &[u8],
    content_lf: &str,
    rel_path: &str,
    file_lines: usize,
    file_mods: &[String],
    want_mods: &[String],
    fn_name: &str,
    inline_mods: &mut Vec<String>,
    out: &mut Vec<CandidateMatch>,
) {
    let mut cursor = container.walk();
    let children: Vec<Node<'_>> = container.children(&mut cursor).collect();

    for (idx, &node) in children.iter().enumerate() {
        match node.kind() {
            "function_item" => {
                let name = node
                    .child_by_field_name("name")
                    .and_then(|n| n.utf8_text(bytes).ok());
                if name == Some(fn_name) {
                    let (start_byte, has_test_attr) =
                        collect_preceding_rust_attrs(&children, idx, bytes, node.start_byte());
                    let end_byte = node.end_byte();
                    let (start_line, end_line, fn_code) =
                        slice_full_lines(content_lf, start_byte, end_byte);
                    let fn_lines = fn_code.lines().count();
                    let mut full_mods = file_mods.to_vec();
                    full_mods.extend(inline_mods.iter().cloned());
                    let (exact, suffix, overlap) = score_mod_path(&full_mods, want_mods);
                    out.push(CandidateMatch {
                        rel_path: rel_path.to_string(),
                        file_content: content_lf.to_string(),
                        file_lines,
                        start_line,
                        end_line,
                        fn_code,
                        fn_lines,
                        exact_mod_match: exact,
                        suffix_mod_match: suffix,
                        mod_overlap: overlap,
                        has_test_attr,
                    });
                }
            }
            "mod_item" => {
                let mod_name = node
                    .child_by_field_name("name")
                    .and_then(|n| n.utf8_text(bytes).ok())
                    .map(str::to_string);
                if let Some(body) = node.child_by_field_name("body")
                    && let Some(mn) = mod_name
                {
                    inline_mods.push(mn);
                    walk_rust_functions(
                        body,
                        bytes,
                        content_lf,
                        rel_path,
                        file_lines,
                        file_mods,
                        want_mods,
                        fn_name,
                        inline_mods,
                        out,
                    );
                    inline_mods.pop();
                }
            }
            "declaration_list" | "block" | "impl_item" | "trait_item" => {
                walk_rust_functions(
                    node,
                    bytes,
                    content_lf,
                    rel_path,
                    file_lines,
                    file_mods,
                    want_mods,
                    fn_name,
                    inline_mods,
                    out,
                );
            }
            _ => {}
        }
    }
}

fn collect_preceding_rust_attrs(
    siblings: &[Node<'_>],
    fn_idx: usize,
    bytes: &[u8],
    default_start: usize,
) -> (usize, bool) {
    let mut start = default_start;
    let mut has_test_attr = false;
    let mut j = fn_idx;
    while j > 0 {
        j -= 1;
        let prev = siblings[j];
        if prev.kind() == "attribute_item" {
            start = prev.start_byte();
            let txt = prev.utf8_text(bytes).unwrap_or("");
            let compact: String = txt.chars().filter(|c| !c.is_whitespace()).collect();
            if compact == "#[test]"
                || compact.ends_with("::test]")
                || compact.contains("::test(")
                || compact.starts_with("#[test_case")
                || compact.starts_with("#[rstest")
            {
                has_test_attr = true;
            }
        } else if matches!(prev.kind(), "line_comment" | "block_comment") {
            // Comments may sit between attributes and the function item.
            continue;
        } else {
            break;
        }
    }
    (start, has_test_attr)
}

#[allow(clippy::too_many_arguments)]
fn walk_other_lang_functions(
    container: Node<'_>,
    bytes: &[u8],
    content_lf: &str,
    rel_path: &str,
    file_lines: usize,
    file_mods: &[String],
    want_mods: &[String],
    fn_name: &str,
    lang: SupportedLang,
    out: &mut Vec<CandidateMatch>,
) {
    let kind = container.kind();
    let is_fn = match lang {
        SupportedLang::Python => kind == "function_definition",
        SupportedLang::TypeScript | SupportedLang::Tsx | SupportedLang::JavaScript => {
            matches!(kind, "function_declaration" | "method_definition")
        }
        SupportedLang::Go => matches!(kind, "function_declaration" | "method_declaration"),
        SupportedLang::Rust => kind == "function_item",
    };

    if is_fn {
        let name = container
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(bytes).ok());
        if name == Some(fn_name) {
            let target_node = if let Some(parent) = container.parent() {
                if parent.kind() == "decorated_definition" {
                    parent
                } else {
                    container
                }
            } else {
                container
            };
            let (start_line, end_line, fn_code) =
                slice_full_lines(content_lf, target_node.start_byte(), target_node.end_byte());
            let fn_lines = fn_code.lines().count();
            let (exact, suffix, overlap) = score_mod_path(file_mods, want_mods);
            out.push(CandidateMatch {
                rel_path: rel_path.to_string(),
                file_content: content_lf.to_string(),
                file_lines,
                start_line,
                end_line,
                fn_code,
                fn_lines,
                exact_mod_match: exact,
                suffix_mod_match: suffix,
                mod_overlap: overlap,
                has_test_attr: true,
            });
            return;
        }
    }

    let mut cursor = container.walk();
    for child in container.children(&mut cursor) {
        walk_other_lang_functions(
            child, bytes, content_lf, rel_path, file_lines, file_mods, want_mods, fn_name, lang,
            out,
        );
    }
}

fn find_identifier_fallback_in_file(
    rel_path: &str,
    content_lf: &str,
    file_mods: &[String],
    want_mods: &[String],
    fn_name: &str,
) -> Option<CandidateMatch> {
    let lines: Vec<&str> = content_lf.lines().collect();
    let hit_idx = lines
        .iter()
        .position(|line| contains_whole_identifier(line, fn_name))?;
    let start_idx = hit_idx.saturating_sub(5);
    let end_idx = (hit_idx + 40).min(lines.len());
    let fn_code = lines[start_idx..end_idx].join("\n");
    let fn_lines = fn_code.lines().count();
    let (exact, suffix, overlap) = score_mod_path(file_mods, want_mods);
    Some(CandidateMatch {
        rel_path: rel_path.to_string(),
        file_content: content_lf.to_string(),
        file_lines: lines.len(),
        start_line: start_idx + 1,
        end_line: end_idx,
        fn_code,
        fn_lines,
        exact_mod_match: exact,
        suffix_mod_match: suffix,
        mod_overlap: overlap,
        has_test_attr: false,
    })
}

fn contains_whole_identifier(line: &str, ident: &str) -> bool {
    let bytes = line.as_bytes();
    let id_bytes = ident.as_bytes();
    if id_bytes.is_empty() || bytes.len() < id_bytes.len() {
        return false;
    }
    let is_id_char = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = 0;
    while let Some(pos) = line[start..].find(ident) {
        let abs = start + pos;
        let before_ok = abs == 0 || !is_id_char(bytes[abs - 1]);
        let after_pos = abs + id_bytes.len();
        let after_ok = after_pos >= bytes.len() || !is_id_char(bytes[after_pos]);
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn score_mod_path(full_mods: &[String], want_mods: &[String]) -> (bool, bool, usize) {
    if want_mods.is_empty() {
        return (full_mods.is_empty(), true, 0);
    }
    let exact = full_mods == want_mods;
    let suffix = full_mods.ends_with(want_mods) || want_mods.ends_with(full_mods);
    let overlap = want_mods.iter().filter(|m| full_mods.contains(m)).count();
    (exact, suffix, overlap)
}

fn slice_full_lines(
    content_lf: &str,
    start_byte: usize,
    end_byte: usize,
) -> (usize, usize, String) {
    let sb = start_byte.min(content_lf.len());
    let eb = end_byte.min(content_lf.len()).max(sb);
    let line_start = content_lf[..sb].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let line_end = content_lf[eb..]
        .find('\n')
        .map(|i| eb + i)
        .unwrap_or(content_lf.len());
    let start_line = content_lf[..line_start]
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        + 1;
    let slice = &content_lf[line_start..line_end];
    let end_line = start_line + slice.lines().count().saturating_sub(1);
    (start_line, end_line, slice.to_string())
}

fn normalize_rel(s: &str) -> String {
    s.trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_matches('/')
        .to_string()
}

fn join_rel(dir: &str, path: &str) -> String {
    let p = normalize_rel(path);
    if dir.is_empty() {
        p
    } else {
        format!("{}/{}", normalize_rel(dir), p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_module_test_and_skips_passing_sibling_file() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("tests/suite")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[test]]\nname = \"suite\"\npath = \"tests/suite/main.rs\"\n",
        )
        .unwrap();
        std::fs::write(root.join("tests/suite/main.rs"), "mod parse;\nmod other;\n").unwrap();
        std::fs::write(
            root.join("tests/suite/other.rs"),
            "#[test]\nfn keeps() { assert_eq!(1, 1); }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("tests/suite/parse.rs"),
            "#[test]\nfn price_adds_vat() {\n    assert_eq!(100, 120);\n}\n",
        )
        .unwrap();

        let mut bin_sources = BTreeMap::new();
        bin_sources.insert("suite".into(), "tests/suite/main.rs".into());
        let snippets = extract_failing_test_snippets(
            root,
            "cargo test --test suite",
            &["suite::parse::price_adds_vat".into()],
            &bin_sources,
            &["src/lib.rs".into()],
            &[],
            &PolicyConfig::default(),
        );
        assert_eq!(snippets.len(), 1);
        assert_eq!(snippets[0].rel_path, "tests/suite/parse.rs");
        assert!(snippets[0].whole_file);
        assert!(snippets[0].code.contains("fn price_adds_vat"));
    }

    #[test]
    fn extracts_only_function_from_large_file_and_disambiguates_duplicate_names() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("tests/suite")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[test]]\nname = \"suite\"\npath = \"tests/suite/main.rs\"\n",
        )
        .unwrap();
        std::fs::write(root.join("tests/suite/main.rs"), "mod alpha;\nmod beta;\n").unwrap();

        let mut filler = String::new();
        for i in 1..=220 {
            filler.push_str(&format!("// padding line {i}\n"));
        }
        std::fs::write(
            root.join("tests/suite/alpha.rs"),
            format!("{filler}#[test]\nfn same_name() {{\n    assert_eq!(1, 2); // ALPHA\n}}\n"),
        )
        .unwrap();
        std::fs::write(
            root.join("tests/suite/beta.rs"),
            format!("{filler}#[test]\n#[ignore = \"no\"]\nfn same_name() {{\n    assert_eq!(3, 4); // BETA\n}}\n"),
        )
        .unwrap();

        let mut bin_sources = BTreeMap::new();
        bin_sources.insert("suite".into(), "tests/suite/main.rs".into());
        let snippets = extract_failing_test_snippets(
            root,
            "cargo test --test suite",
            &["suite::beta::same_name".into()],
            &bin_sources,
            &["src/lib.rs".into()],
            &[],
            &PolicyConfig::default(),
        );
        assert_eq!(snippets.len(), 1);
        assert_eq!(snippets[0].rel_path, "tests/suite/beta.rs");
        assert!(!snippets[0].whole_file);
        assert!(snippets[0].code.contains("#[test]"));
        assert!(snippets[0].code.contains("BETA"));
        assert!(!snippets[0].code.contains("padding line 1"));
    }
}
