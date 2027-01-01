use crate::ego_graph::RepoGraph;
use crate::languages::SupportedLang;
use anyhow::{Result, bail};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use takt_core::{Playbook, PolicyConfig};
use takt_scars::Scar;
use takt_sec::SecretAirlock;

pub const STUB_MAX_LINES: usize = 40;

/// Generic Appendix A system prompt (WO-001 §6.7 & Appendix A — zero case-specific content).
pub const REPAIR_SYSTEM_PROMPT: &str = "\
You are a code-repair engine. You change source code so that failing tests pass.

Rules:
- The tests are frozen. Never edit a test file or a test module.
- Edit only the files listed under EDITABLE SCOPE. Edits to any other path are refused.
- Reply with one line starting with \"PLAN: \" (a single sentence), then one or more edit blocks. No other prose.
- Edit block format. The SEARCH text must be copied character for character from the current file and must match exactly one place in it:

<<< FILE: path/relative/to/repo.rs >>>
<<<<<<< SEARCH
exact existing lines
=======
replacement lines
>>>>>>> REPLACE

- Several SEARCH/REPLACE blocks may follow one FILE header. Keep every SEARCH as small as possible while still unique.
- Never rewrite an existing file in full.
- To create a file that does not exist yet, write its FILE header followed by one fenced code block with the complete content.
- Only a file marked as a stub may be answered with one fenced code block containing its complete new content.";

/// SPEC-4 §2.6 (Change 2): Short instructions for looking before editing, shown strictly by
/// example from the run itself (no placeholders, no brackets; omitted when `--max-looks 0`).
pub fn format_look_system_addendum(example_path: &str, example_find: &str) -> String {
    let path = if example_path.trim().is_empty() {
        "src/lib.rs"
    } else {
        example_path.trim()
    };
    let find = if example_find.trim().is_empty() {
        Path::new(path)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("lib")
    } else {
        example_find.trim()
    };
    format!(
        "Looking before editing (optional):\n\
- If the fix is clear from what is shown, reply directly with PLAN and edit blocks.\n\
- If you need to see another file or search the repository first, reply instead with 1 to 4 lines (no edit blocks), for example:\n\
  LOOK: read {path}\n\
  LOOK: read {path} 120-180\n\
  LOOK: find {find}\n\
- The first reads up to 200 numbered lines from the start, the second reads lines 120 to 180, and the third returns up to 40 case-sensitive matches.\n\
- Looking does not use a tick, within your look budget. If your reply includes an edit block, any LOOK lines are ignored."
    )
}

#[derive(Debug, Clone)]
pub struct CapsuleRequest<'a> {
    pub repo_root: &'a Path,
    pub target_rel_path: &'a str,
    pub contract_goal: &'a str,
    pub prior_delta: Option<&'a str>,
    pub compressed_oracle: Option<&'a str>,
    pub scars: &'a [Scar],
    pub playbooks: &'a [Playbook],
    pub web_facts: &'a [String],
    pub max_tokens: usize,
    pub policy: &'a PolicyConfig,
}

#[derive(Debug, Clone)]
pub struct ContextCapsule {
    pub rendered: String,
    pub approx_tokens: usize,
    pub raw_repo_tokens_estimate: usize,
    pub tokens_saved_estimate: usize,
    pub redacted_secrets: usize,
    pub neighbor_files_included: usize,
}

#[derive(Debug, Clone)]
pub struct PrimedConversation {
    pub system_prompt: String,
    /// Constant turn-1 user message (pinned contexts + optional frozen tests + supporting files + "Reply READY.").
    pub primer_user: String,
    /// Variable turn-2 user message (editable files + failing test code + current failures + look results + run log + goal).
    pub tick_user: String,
    pub approx_tokens: usize,
    pub primer_tokens: usize,
    pub redacted_secrets: usize,
    /// True if the un-shortened request exceeded `prompt_budget_tokens` (triggers SPEC-4 §1.2 failure halving).
    pub exceeded_budget: bool,
}

pub struct PrimedConversationInput<'a> {
    pub pinned_contexts: &'a [(String, String)],
    pub frozen_tests: &'a [(String, String)],
    pub supporting_files: &'a [(String, String)],
    pub editable_files: &'a [(String, String)],
    pub editable_scopes: &'a [String],
    pub failing_test_code: &'a str,
    pub failure_text: &'a str,
    pub look_results: &'a [String],
    pub run_log: &'a [String],
    pub scars: &'a [Scar],
    pub goal: &'a str,
    pub allow_looks: bool,
    pub look_example_path: &'a str,
    pub look_example_find: &'a str,
    pub prompt_budget_tokens: usize,
    pub policy: &'a PolicyConfig,
}

/// Fast zero-overhead code token estimator (~3.7 chars per token for source code).
pub fn estimate_tokens(s: &str) -> usize {
    ((s.len() as f32) / 3.7).ceil() as usize
}

/// Builds the cache-friendly primed 2-turn conversation per WO-001 §6.7:
/// - Turn 1 (`system`, `primer_user`, `assistant: READY`): 100% constant for the run (no timestamps,
///   counters, or run IDs) so prompt caches restore at the exact end of the primer!
/// - Turn 2 (`tick_user`): COMPLETE editable file(s) (NEVER truncated!), current failure text,
///   compact 1-line-per-tick run log, and the `--goal` line.
///
/// Budget shrinking order: supporting files first -> oldest run log lines -> pinned context last.
/// If the editable file(s) alone do not fit in `prompt_budget_tokens`, returns an explicit error.
#[allow(clippy::too_many_arguments)]
pub fn build_primed_conversation(
    pinned_contexts: &[(String, String)],
    frozen_tests: &[(String, String)],
    supporting_files: &[(String, String)],
    editable_files: &[(String, String)],
    editable_scopes: &[String],
    failure_text: &str,
    run_log: &[String],
    scars: &[Scar],
    goal: &str,
    prompt_budget_tokens: usize,
    policy: &PolicyConfig,
) -> Result<PrimedConversation> {
    build_primed_conversation_full(&PrimedConversationInput {
        pinned_contexts,
        frozen_tests,
        supporting_files,
        editable_files,
        editable_scopes,
        failing_test_code: "",
        failure_text,
        look_results: &[],
        run_log,
        scars,
        goal,
        allow_looks: false,
        look_example_path: "",
        look_example_find: "",
        prompt_budget_tokens,
        policy,
    })
}

pub fn build_primed_conversation_full(
    input: &PrimedConversationInput<'_>,
) -> Result<PrimedConversation> {
    let budget = input.prompt_budget_tokens.max(4096);
    let system_prompt = if input.allow_looks {
        let ex_path = if !input.look_example_path.is_empty() {
            input.look_example_path
        } else {
            input
                .editable_files
                .first()
                .map(|(p, _)| p.as_str())
                .unwrap_or("src/lib.rs")
        };
        format!(
            "{}\n\n{}",
            REPAIR_SYSTEM_PROMPT,
            format_look_system_addendum(ex_path, input.look_example_find)
        )
    } else {
        REPAIR_SYSTEM_PROMPT.to_string()
    };

    // 1. Editable files MUST NEVER be truncated (§6.7 & Law 4)!
    let mut editable_section = String::new();
    for (rel, content) in input.editable_files {
        let lines = content.lines().count();
        let stub_note = if lines <= STUB_MAX_LINES {
            format!(
                " [STUB: {} lines — reply with <<< FILE: {} >>> followed by a fenced ``` code block or SEARCH/REPLACE blocks]",
                lines, rel
            )
        } else {
            format!(" [{} lines — use SEARCH/REPLACE blocks only]", lines)
        };
        editable_section.push_str(&format!(
            "## CURRENT FILE: {}{}\n```\n{}\n```\n\n",
            rel,
            stub_note,
            content.trim_end_matches('\n')
        ));
    }

    let editable_tokens =
        estimate_tokens(&editable_section) + estimate_tokens(&system_prompt) + 256;
    if editable_tokens > budget {
        bail!(
            "Editable file(s) exceed model prompt budget ({} estimated tokens > {} token budget); cannot truncate editable code",
            editable_tokens,
            budget
        );
    }

    // Measure ideal total cost so caller can halve failure texts FIRST (SPEC-4 §1.2) when tight.
    let failing_test_tokens = estimate_tokens(input.failing_test_code);
    let failure_tokens_raw = estimate_tokens(input.failure_text);
    let goal_tokens = estimate_tokens(input.goal) + 64;
    let looks_tokens_all: usize = input
        .look_results
        .iter()
        .map(|s| estimate_tokens(s) + 8)
        .sum();
    let pinned_tokens_all: usize = input
        .pinned_contexts
        .iter()
        .map(|(l, t)| estimate_tokens(l) + estimate_tokens(t) + 16)
        .sum();
    let frozen_tokens_all: usize = input
        .frozen_tests
        .iter()
        .map(|(r, c)| estimate_tokens(r) + estimate_tokens(c) + 16)
        .sum();
    let log_tokens_all: usize = input.run_log.iter().map(|l| estimate_tokens(l) + 4).sum();
    let scars_tokens_all: usize = input
        .scars
        .iter()
        .take(4)
        .map(|s| estimate_tokens(&s.symbol_scope) + estimate_tokens(&s.lesson) + 8)
        .sum();
    let support_tokens_all: usize = input
        .supporting_files
        .iter()
        .map(|(r, c)| estimate_tokens(r) + estimate_tokens(c) + 16)
        .sum();

    let ideal_total = editable_tokens
        + failing_test_tokens
        + failure_tokens_raw
        + goal_tokens
        + looks_tokens_all
        + pinned_tokens_all
        + frozen_tokens_all
        + log_tokens_all
        + scars_tokens_all
        + support_tokens_all;
    let exceeded_budget = ideal_total > budget;

    let mut remaining = budget
        .saturating_sub(editable_tokens)
        .saturating_sub(goal_tokens);

    // Reserve space for failing test code (already capped to <= 400 lines per SPEC-4 §1.1)
    let failing_test_block = if input.failing_test_code.is_empty() {
        String::new()
    } else if failing_test_tokens <= remaining {
        remaining = remaining.saturating_sub(failing_test_tokens);
        input.failing_test_code.to_string()
    } else if remaining > 200 {
        let t = truncate_text_tokens(input.failing_test_code, remaining);
        remaining = 0;
        t
    } else {
        String::new()
    };

    // Reserve space for failure text (no artificial 4500-token cap; only bounded by remaining window)
    let bounded_failure = if failure_tokens_raw <= remaining {
        remaining = remaining.saturating_sub(failure_tokens_raw);
        input.failure_text.to_string()
    } else {
        let cap = remaining.max(400);
        let t = truncate_text_tokens(input.failure_text, cap);
        remaining = remaining.saturating_sub(estimate_tokens(&t));
        t
    };

    // Keep look results (newest first if budget is tight, preserving chronological display order)
    let mut kept_looks: Vec<&String> = Vec::new();
    for entry in input.look_results.iter().rev() {
        let c = estimate_tokens(entry) + 8;
        if c <= remaining || kept_looks.is_empty() {
            kept_looks.push(entry);
            remaining = remaining.saturating_sub(c);
        } else {
            break;
        }
    }
    kept_looks.reverse();

    // 2. Pinned contexts (--context) get highest priority in Turn 1 (shrink last!)
    let mut primer_buf = String::new();
    let mut pinned_blocks = Vec::new();
    for (label, text) in input.pinned_contexts {
        let block = format!("## PINNED CONTEXT: {}\n{}\n\n", label, text);
        let cost = estimate_tokens(&block);
        if cost <= remaining {
            pinned_blocks.push(block);
            remaining = remaining.saturating_sub(cost);
        } else if remaining > 200 {
            let trimmed = truncate_text_tokens(&block, remaining);
            pinned_blocks.push(trimmed);
            remaining = 0;
        }
    }

    // 3. Optional static frozen test files in Turn 1 (used only when no dynamic failing test snippets exist)
    let mut test_blocks = Vec::new();
    for (rel, code) in input.frozen_tests {
        let block = format!(
            "## FROZEN TEST FILE (READ-ONLY): {}\n```\n{}\n```\n\n",
            rel,
            code.trim_end_matches('\n')
        );
        let cost = estimate_tokens(&block);
        if cost <= remaining {
            test_blocks.push(block);
            remaining = remaining.saturating_sub(cost);
        }
    }

    // 4. Recent run log lines (drop oldest first when tight)
    let log_cap = remaining.min(1800);
    let mut kept_log: Vec<&String> = Vec::new();
    let mut log_tok = 0usize;
    for entry in input.run_log.iter().rev() {
        let c = estimate_tokens(entry) + 4;
        if log_tok + c > log_cap {
            break;
        }
        kept_log.push(entry);
        log_tok += c;
    }
    kept_log.reverse();
    remaining = remaining.saturating_sub(log_tok);

    // 5. Supporting files (Gear 2 widened definitions — shrink first!)
    let mut support_blocks = Vec::new();
    for (rel, code) in input.supporting_files {
        let block = format!(
            "## SUPPORTING CONTEXT FILE (READ-ONLY REFERENCE): {}\n```\n{}\n```\n\n",
            rel,
            code.trim_end_matches('\n')
        );
        let cost = estimate_tokens(&block);
        if cost <= remaining {
            support_blocks.push(block);
            remaining = remaining.saturating_sub(cost);
        }
    }

    for b in pinned_blocks {
        primer_buf.push_str(&b);
    }
    for b in test_blocks {
        primer_buf.push_str(&b);
    }
    for b in support_blocks {
        primer_buf.push_str(&b);
    }
    if primer_buf.is_empty() {
        primer_buf.push_str("Static reference context loaded.\n\n");
    }
    primer_buf.push_str("Acknowledge that you have read the reference context above. Reply READY.");

    // Build Turn 2 variable tick message
    let mut tick_buf = String::new();
    let mut allowed_labels: Vec<String> = input
        .editable_files
        .iter()
        .map(|(rel, _)| rel.clone())
        .collect();
    for pat in input.editable_scopes {
        let norm = pat
            .trim()
            .replace('\\', "/")
            .trim_start_matches("./")
            .to_string();
        if !norm.is_empty() && !allowed_labels.contains(&norm) {
            allowed_labels.push(norm);
        }
    }
    tick_buf.push_str("## EDITABLE SCOPE\nYou may edit ONLY: ");
    tick_buf.push_str(&allowed_labels.join(", "));
    tick_buf.push_str(". Any edit to another path will be refused.\n\n");
    tick_buf.push_str(&editable_section);

    if !failing_test_block.is_empty() {
        tick_buf.push_str(&failing_test_block);
        if !failing_test_block.ends_with("\n\n") {
            tick_buf.push('\n');
        }
    }

    tick_buf.push_str("## CURRENT ORACLE FAILURE\n```\n");
    tick_buf.push_str(bounded_failure.trim_end());
    tick_buf.push_str("\n```\n\n");

    if !kept_looks.is_empty() {
        tick_buf.push_str("## LOOK RESULTS (READ-ONLY)\n");
        for item in kept_looks {
            tick_buf.push_str(item.trim_end());
            tick_buf.push_str("\n\n");
        }
    }

    if !kept_log.is_empty() {
        tick_buf.push_str("## PRIOR TICKS LOG\n");
        for l in kept_log {
            tick_buf.push_str("- ");
            tick_buf.push_str(l);
            tick_buf.push('\n');
        }
        tick_buf.push('\n');
    }

    if !input.scars.is_empty() {
        tick_buf.push_str("## BITEMPORAL SCARS (PRIOR FAILED APPROACHES — DO NOT REPEAT)\n");
        for s in input.scars.iter().take(4) {
            tick_buf.push_str(&format!("- {}: {}\n", s.symbol_scope, s.lesson));
        }
        tick_buf.push('\n');
    }

    tick_buf.push_str("## TASK\n");
    tick_buf.push_str(input.goal);
    tick_buf.push('\n');

    // Pass both turns through Egress Secret Airlock
    let (primer_clean, r1) = if input.policy.airlock.redact_secrets {
        let rep = SecretAirlock::redact(&primer_buf);
        (rep.sanitized, rep.count)
    } else {
        (primer_buf, 0)
    };
    let (tick_clean, r2) = if input.policy.airlock.redact_secrets {
        let rep = SecretAirlock::redact(&tick_buf);
        (rep.sanitized, rep.count)
    } else {
        (tick_buf, 0)
    };

    let primer_tokens = estimate_tokens(&system_prompt) + estimate_tokens(&primer_clean);
    let approx_tokens = primer_tokens + estimate_tokens(&tick_clean);

    Ok(PrimedConversation {
        system_prompt,
        primer_user: primer_clean,
        tick_user: tick_clean,
        approx_tokens,
        primer_tokens,
        redacted_secrets: r1 + r2,
        exceeded_budget,
    })
}

/// Discovers frozen source test files relevant to the goal oracle command (only source files,
/// NEVER JSON/data files unless explicitly pinned via `--context`, per WO-001 §6.7).
pub fn collect_goal_test_files(
    repo_root: &Path,
    oracle_cmd: &str,
    target_rel_path: &str,
    policy: &PolicyConfig,
) -> Vec<(String, String)> {
    let mut found: BTreeMap<String, String> = BTreeMap::new();

    // Parse optional `--test <stem>` and `-p <crate>` from oracle command
    let parts: Vec<&str> = oracle_cmd.split_whitespace().collect();
    let mut test_filter: Option<&str> = None;
    let mut pkg_filter: Option<&str> = None;
    for w in parts.windows(2) {
        if w[0] == "--test" {
            test_filter = Some(w[1]);
        } else if w[0] == "-p" || w[0] == "--package" {
            pkg_filter = Some(w[1]);
        }
    }

    // Determine candidate test directories
    let mut search_roots = Vec::new();
    if let Some(pkg) = pkg_filter {
        let crate_dir = repo_root.join("crates").join(pkg).join("tests");
        if crate_dir.is_dir() {
            search_roots.push(crate_dir);
        }
        let alt_dir = repo_root.join(pkg).join("tests");
        if alt_dir.is_dir() {
            search_roots.push(alt_dir);
        }
    }
    if let Some(parent_crate) = target_rel_path
        .split('/')
        .take(2)
        .collect::<Vec<_>>()
        .get(0..2)
        && parent_crate[0] == "crates"
    {
        let d = repo_root.join("crates").join(parent_crate[1]).join("tests");
        if d.is_dir() {
            search_roots.push(d);
        }
    }
    if let Some((top, _)) = target_rel_path.split_once('/') {
        let d = repo_root.join(top).join("tests");
        if d.is_dir() {
            search_roots.push(d);
        }
    }
    let root_tests = repo_root.join("tests");
    if root_tests.is_dir() && pkg_filter.is_none() {
        search_roots.push(root_tests);
    }

    for dir in search_roots {
        for entry in walkdir::WalkDir::new(&dir)
            .max_depth(3)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            // Strictly source files only — never data/JSON fixtures (§6.7)
            if SupportedLang::from_path(p).is_none() {
                continue;
            }
            let Ok(rel_obj) = p.strip_prefix(repo_root) else {
                continue;
            };
            if SecretAirlock::is_blocked_path(rel_obj, policy) {
                continue;
            }
            if let Some(tf) = test_filter {
                let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                if stem != tf {
                    continue;
                }
            }
            let rel = rel_obj.to_string_lossy().replace('\\', "/");
            if let Ok(content) = std::fs::read_to_string(p)
                && content.len() <= 64 * 1024
            {
                found.insert(rel, content);
            }
        }
    }

    found.into_iter().take(4).collect()
}

/// Gear 2 supporting-file discovery (§6.11):
/// Finds source files elsewhere in the workspace that define identifiers referenced by the
/// editable file(s) and the failing tests/errors (using `RepoGraph`'s AST symbol index).
/// 100% generic — no case-specific names.
pub fn find_supporting_files(
    repo_root: &Path,
    graph: &RepoGraph,
    editable_files: &[(String, String)],
    frozen_tests: &[(String, String)],
    failure_text: &str,
    policy: &PolicyConfig,
    max_files: usize,
) -> Vec<(String, String)> {
    let editable_set: HashSet<String> = editable_files.iter().map(|(p, _)| p.clone()).collect();
    let test_set: HashSet<String> = frozen_tests.iter().map(|(p, _)| p.clone()).collect();

    let mut combined_refs = String::new();
    for (_, c) in editable_files {
        combined_refs.push_str(c);
        combined_refs.push('\n');
    }
    for (_, c) in frozen_tests {
        combined_refs.push_str(c);
        combined_refs.push('\n');
    }
    combined_refs.push_str(failure_text);

    let ref_tokens: HashSet<&str> = combined_refs
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| w.len() >= 4)
        .collect();

    let ws_prefixes = workspace_member_prefixes(repo_root);

    let mut scored: Vec<(String, usize)> = Vec::new();
    for (rel, node) in &graph.files {
        if editable_set.contains(rel) || test_set.contains(rel) {
            continue;
        }
        if rel.starts_with("tests/") || rel.contains("/tests/") {
            continue;
        }
        if !is_in_workspace_sources(rel, &ws_prefixes) {
            continue;
        }
        let mut score = 0usize;
        for sym in &node.symbols {
            if sym.name.len() >= 4 && ref_tokens.contains(sym.name.as_str()) {
                score += 12;
            }
            // Also check identifiers in the signature itself (types / trait bounds)
            for w in sym
                .signature
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|w| w.len() >= 5)
            {
                if ref_tokens.contains(w) {
                    score += 3;
                }
            }
        }
        if score >= 12 {
            scored.push((rel.clone(), score));
        }
    }

    scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut out = Vec::new();
    for (rel, _) in scored.into_iter().take(max_files) {
        let p = repo_root.join(&rel);
        if SecretAirlock::is_blocked_path(Path::new(&rel), policy) {
            continue;
        }
        if let Ok(content) = std::fs::read_to_string(&p)
            && content.len() <= 48 * 1024
        {
            out.push((rel, content));
        }
    }
    out
}

/// Extracts active Cargo workspace member directory prefixes from root `Cargo.toml` (generic).
fn workspace_member_prefixes(repo_root: &Path) -> Vec<String> {
    let manifest = repo_root.join("Cargo.toml");
    let Ok(txt) = std::fs::read_to_string(&manifest) else {
        return Vec::new();
    };
    let Ok(val) = txt.parse::<toml::Value>() else {
        return Vec::new();
    };
    let mut prefixes = Vec::new();
    if val.get("package").is_some() {
        prefixes.push("src/".to_string());
    }
    if let Some(members) = val
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(|m| m.as_array())
    {
        for m in members {
            let Some(pat) = m.as_str() else {
                continue;
            };
            let norm = pat.trim().replace('\\', "/");
            if let Some(base) = norm.strip_suffix("/*") {
                prefixes.push(format!("{}/", base.trim_end_matches('/')));
            } else if norm == "." {
                prefixes.push("src/".to_string());
            } else {
                prefixes.push(format!("{}/", norm.trim_end_matches('/')));
            }
        }
    }
    prefixes
}

fn is_in_workspace_sources(rel: &str, ws_prefixes: &[String]) -> bool {
    if !(rel.starts_with("src/") || rel.contains("/src/")) {
        return false;
    }
    if ws_prefixes.is_empty() {
        return true;
    }
    ws_prefixes.iter().any(|p| rel.starts_with(p))
}

/// Legacy single-prompt capsule builder (kept for `takt bench` & existing unit tests;
/// NEVER truncates the target file!).
pub fn build_surgical_capsule(
    graph: &RepoGraph,
    req: &CapsuleRequest<'_>,
) -> Result<ContextCapsule> {
    let mut out = String::with_capacity(req.max_tokens * 4);
    let max_tokens = req.max_tokens.max(1200);

    out.push_str("## 1. CONTRACT\n");
    out.push_str(req.contract_goal);
    out.push('\n');
    if let Some(delta) = req.prior_delta {
        out.push_str("Prior attempt summary: ");
        out.push_str(&truncate_text_tokens(delta, 200));
        out.push('\n');
    }
    out.push('\n');

    let target_rel_path = Path::new(req.target_rel_path);
    let target_abs = req.repo_root.join(target_rel_path);
    let target_code = if SecretAirlock::is_blocked_path(target_rel_path, req.policy) {
        String::from("// [BLOCKED BY TAKT AIRLOCK POLICY]")
    } else if target_abs.exists() {
        std::fs::read_to_string(&target_abs).unwrap_or_default()
    } else {
        String::new()
    };

    // Never truncate the editable target file (§6.7 & Law 4)!
    out.push_str(&format!("## 2. TARGET FILE ({})\n", req.target_rel_path));
    if !target_code.is_empty() {
        out.push_str("```\n");
        out.push_str(&target_code);
        if !target_code.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("```\n\n");
    } else {
        out.push_str("(New file to be created)\n\n");
    }

    let mut tail = String::new();
    if let Some(err) = req.compressed_oracle {
        let bounded_err = truncate_text_tokens(err, (max_tokens * 22) / 100);
        tail.push_str("## 3. COMPRESSED ORACLE FAILURE\n```\n");
        tail.push_str(&bounded_err);
        if !bounded_err.ends_with('\n') {
            tail.push('\n');
        }
        tail.push_str("```\n\n");
    }
    if !req.scars.is_empty() {
        tail.push_str("## 4. BITEMPORAL SCARS (DO NOT REPEAT)\n");
        for s in req.scars.iter().take(5) {
            tail.push_str(&format!(
                "- [{}x | {}] {}\n",
                s.hits, s.symbol_scope, s.lesson
            ));
        }
        tail.push('\n');
    }
    if !req.playbooks.is_empty() {
        tail.push_str("## 5. CRYSTALLIZED PLAYBOOKS\n");
        for pb in req.playbooks.iter().take(2) {
            tail.push_str(&format!(
                "- domain={} oracle=`{}`",
                pb.domain, pb.oracle_hint
            ));
            if !pb.rules.is_empty() {
                tail.push_str(&format!(" rules=[{}]", pb.rules.join("; ")));
            }
            tail.push('\n');
        }
        tail.push('\n');
    }
    if !req.web_facts.is_empty() {
        tail.push_str("## 6. QUARANTINED WEB FACT CAPSULES\n");
        for fact in req.web_facts.iter().take(3) {
            tail.push_str(&format!("- {}\n", truncate_text_tokens(fact, 120)));
        }
        tail.push('\n');
    }

    let tail_tokens = estimate_tokens(&tail);
    let skeleton_budget = max_tokens
        .saturating_sub(estimate_tokens(&out))
        .saturating_sub(tail_tokens)
        .saturating_sub(40);

    let mut neighbor_files_included = 0usize;
    if skeleton_budget > 60 {
        let neighbors = graph.ego_neighbors(req.target_rel_path, &target_code);
        let mut skel_buf = String::new();
        for (node, _score) in neighbors {
            let mut block = format!("// {} ({})\n", node.rel_path, node.language);
            for sym in node.symbols.iter().take(20) {
                block.push_str(&sym.signature);
                block.push('\n');
            }
            if estimate_tokens(&skel_buf) + estimate_tokens(&block) > skeleton_budget {
                break;
            }
            skel_buf.push_str(&block);
            neighbor_files_included += 1;
        }
        if !skel_buf.is_empty() {
            out.push_str("## 2B. SEMANTIC EGO-GRAPH SKELETON (SIGNATURES ONLY)\n```\n");
            out.push_str(&skel_buf);
            out.push_str("```\n\n");
        }
    }

    out.push_str(&tail);

    let (final_text, redacted_secrets) = if req.policy.airlock.redact_secrets {
        let rep = SecretAirlock::redact(&out);
        (rep.sanitized, rep.count)
    } else {
        (out, 0)
    };

    let approx_tokens = estimate_tokens(&final_text);
    let raw_repo_tokens_estimate = ((graph.total_raw_bytes as f32) / 3.7).ceil() as usize;
    let tokens_saved_estimate = raw_repo_tokens_estimate.saturating_sub(approx_tokens);

    Ok(ContextCapsule {
        rendered: final_text,
        approx_tokens,
        raw_repo_tokens_estimate,
        tokens_saved_estimate,
        redacted_secrets,
        neighbor_files_included,
    })
}

fn truncate_text_tokens(text: &str, max_tokens: usize) -> String {
    let max_chars = ((max_tokens as f32) * 3.7) as usize;
    if text.len() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(24)).collect();
    out.push_str("\n... [truncated]");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_token_budget_and_redacts_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("lib.rs"),
            "pub fn helper(x: i32) -> i32 {\n    let unused_heavy_body = 999;\n    x + 1\n}\n",
        )
        .unwrap();
        std::fs::write(
            src.join("main.rs"),
            "const BAD: &str = \"sk-proj-1234567890abcdefghijklmnop\";\npub fn run() -> i32 { helper(1) }\n",
        )
        .unwrap();

        let pol = PolicyConfig::default();
        let graph = RepoGraph::build(tmp.path(), &pol).unwrap();
        let cap = build_surgical_capsule(
            &graph,
            &CapsuleRequest {
                repo_root: tmp.path(),
                target_rel_path: "src/main.rs",
                contract_goal: "Return 42 from run()",
                prior_delta: None,
                compressed_oracle: Some("assertion failed: left 2 != right 42"),
                scars: &[],
                playbooks: &[],
                web_facts: &[],
                max_tokens: 4500,
                policy: &pol,
            },
        )
        .unwrap();

        assert!(cap.approx_tokens <= 4500);
        assert_eq!(cap.redacted_secrets, 1);
        assert!(!cap.rendered.contains("sk-proj-12345"));
        assert!(cap.rendered.contains("pub fn helper(x: i32) -> i32"));
        assert!(!cap.rendered.contains("unused_heavy_body"));
    }

    #[test]
    fn primed_conversation_keeps_editable_file_complete_and_constant_prefix() {
        let pol = PolicyConfig::default();
        let big: String = (1..=220)
            .map(|i| format!("pub fn rule_{i:03}(x: i64) -> i64 {{ x + {i} }}\n"))
            .collect();
        let conv = build_primed_conversation(
            &[("docs/spec.txt".into(), "NORMATIVE SPEC".into())],
            &[("tests/t.rs".into(), "#[test] fn t() {}".into())],
            &[],
            &[("src/lib.rs".into(), big)],
            &[],
            "test t FAILED",
            &[],
            &[],
            "Fix rule_001",
            100_000,
            &pol,
        )
        .unwrap();
        assert!(conv.primer_user.contains("NORMATIVE SPEC"));
        assert!(conv.primer_user.ends_with("Reply READY."));
        assert!(conv.tick_user.contains("EDITABLE SCOPE"));
        assert!(conv.tick_user.contains("src/lib.rs"));
        assert!(conv.tick_user.contains("pub fn rule_001("));
        assert!(conv.tick_user.contains("pub fn rule_220("));
    }
}
