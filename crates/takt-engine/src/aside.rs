use anyhow::Result;
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Instant;
use takt_core::{MetricTarget, PolicyConfig};
use takt_oracle::{BinaryRunInfo, ParsedOracleVerdict, run_parsed_oracle};
use takt_sandbox::run_oracle_in_dir;

/// Outcome of inspecting a baseline `cargo test` oracle that ended abnormally (SPEC-4 §3).
#[derive(Debug)]
pub enum SetAsideOutcome {
    /// Nothing was set aside (either baseline ended normally, no crasher could be isolated,
    /// or nothing else failed when the crasher(s) were left out — SPEC-4 §3.3).
    KeepOriginal,
    /// One or more tests ended the test process before any change AND other tests fail without
    /// them (SPEC-4 §3.2), verified by binary-by-binary `--list` comparison (SPEC-4 §3.5).
    Applied {
        set_aside_ids: Vec<String>,
        effective_oracle_cmd: String,
        effective_guard_cmd: Option<String>,
        rerun_verdict: Box<ParsedOracleVerdict>,
    },
}

/// True iff the oracle command starts with `cargo test` (SPEC-4 §3).
pub fn is_cargo_test_oracle(cmd: &str) -> bool {
    let tokens = split_shell_tokens(cmd);
    tokens.len() >= 2 && tokens[0] == "cargo" && tokens[1] == "test"
}

/// Inspects an abnormally ended baseline `cargo test` oracle, isolates every test that ends
/// the test process on its own, verifies binary-by-binary via `-- --list` that neither the
/// oracle nor the guard drops or adds any other test (SPEC-4 §3.5), and decides per SPEC-4 §3
/// whether to set them aside.
#[allow(clippy::too_many_arguments)]
pub async fn detect_and_apply_set_aside(
    workdir: &Path,
    cargo_target_dir: &Path,
    oracle_cmd: &str,
    guard_cmd: Option<&str>,
    baseline: &ParsedOracleVerdict,
    metric_target: Option<&MetricTarget>,
    policy: &PolicyConfig,
    deadline: Option<Instant>,
) -> Result<SetAsideOutcome> {
    if !is_cargo_test_oracle(oracle_cmd)
        || baseline.cannot_start.is_some()
        || !baseline.built
        || baseline.timed_out
        || baseline.abnormal_binaries.is_empty()
    {
        return Ok(SetAsideOutcome::KeepOriginal);
    }

    let mut set_aside_ids: BTreeSet<String> = BTreeSet::new();
    // Exact `(bin_name, normalized_source_path, raw_test_name)` triples named for set-aside.
    let mut set_aside_entries: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut skipped_raw_names: Vec<String> = Vec::new();
    let mut current_cmd = oracle_cmd.to_string();
    let mut current_verdict = baseline.clone();

    // Up to 3 rounds in case a multi-binary `cargo test` stops on the first crashing binary
    // and reveals another crashing binary once the first is skipped.
    for _round in 0..3 {
        if deadline.map(|dl| Instant::now() >= dl).unwrap_or(false) {
            break;
        }
        let abnormal_bins: Vec<BinaryRunInfo> = current_verdict
            .binaries
            .iter()
            .filter(|b| !b.saw_test_result)
            .cloned()
            .collect();
        if abnormal_bins.is_empty() {
            break;
        }

        let mut newly_found = false;
        for bin in &abnormal_bins {
            let crashers = find_crashing_tests_in_binary(
                workdir,
                cargo_target_dir,
                &current_cmd,
                bin,
                policy,
                deadline,
            )
            .await?;

            let norm_src = bin.source_path.replace('\\', "/");
            for raw_name in crashers {
                let qualified = if bin.bin_name.is_empty() {
                    raw_name.clone()
                } else {
                    format!("{}::{}", bin.bin_name, raw_name)
                };
                if set_aside_ids.insert(qualified) {
                    newly_found = true;
                }
                set_aside_entries.insert((
                    bin.bin_name.clone(),
                    norm_src.clone(),
                    raw_name.clone(),
                ));
                if !skipped_raw_names.contains(&raw_name) {
                    skipped_raw_names.push(raw_name);
                    newly_found = true;
                }
            }
        }

        if !newly_found || skipped_raw_names.is_empty() {
            break;
        }

        current_cmd = append_cargo_skips(oracle_cmd, &skipped_raw_names);

        // SPEC-4 §3.5: Verify before running that the rewritten oracle selects exactly the same
        // tests per binary minus the named set-aside entries (no extra test dropped or added).
        if !verify_command_selection_exact(
            workdir,
            cargo_target_dir,
            oracle_cmd,
            &current_cmd,
            &set_aside_entries,
            policy,
        )
        .await?
        {
            return Ok(SetAsideOutcome::KeepOriginal);
        }

        current_verdict = run_parsed_oracle(
            workdir,
            cargo_target_dir,
            &current_cmd,
            metric_target,
            policy,
        )
        .await?;

        if current_verdict.abnormal_binaries.is_empty()
            || !current_verdict.built
            || current_verdict.timed_out
        {
            break;
        }
    }

    if set_aside_ids.is_empty() {
        return Ok(SetAsideOutcome::KeepOriginal);
    }

    // SPEC-4 §3.3: If nothing else fails when the crashing tests are left out, set aside NOTHING
    // (the dying process itself is the task, handled by §1.3).
    if current_verdict.is_green() {
        return Ok(SetAsideOutcome::KeepOriginal);
    }

    // Only apply if leaving the crashers out actually produced a runnable non-green verdict
    // (not a broken command or syntax error in our generated flags).
    if !current_verdict.built && baseline.built {
        return Ok(SetAsideOutcome::KeepOriginal);
    }

    // SPEC-4 §3.5 (Change 1 & Change 2):
    // If a guard is configured, check binary-by-binary whether leaving the named tests out of the
    // guard changes nothing else. If that cannot be verified (e.g. `harness = false` binaries that
    // emit no libtest list, or a colliding test name in another binary), run the guard as it is
    // and judge it against its own baseline; the oracle is still run without the named tests.
    let effective_guard_cmd = if let Some(gcmd) = guard_cmd {
        if is_cargo_test_oracle(gcmd) {
            let rewritten_guard = append_cargo_skips(gcmd, &skipped_raw_names);
            if verify_command_selection_exact(
                workdir,
                cargo_target_dir,
                gcmd,
                &rewritten_guard,
                &set_aside_entries,
                policy,
            )
            .await?
            {
                Some(rewritten_guard)
            } else {
                Some(gcmd.to_string())
            }
        } else {
            Some(gcmd.to_string())
        }
    } else {
        None
    };

    Ok(SetAsideOutcome::Applied {
        set_aside_ids: set_aside_ids.into_iter().collect(),
        effective_oracle_cmd: current_cmd,
        effective_guard_cmd,
        rerun_verdict: Box::new(current_verdict),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BinaryKey {
    TestBin {
        bin_name: String,
        source_path: String,
    },
    DocTests(String),
}

/// SPEC-4 §3.5: Lists the tests selected by `orig_cmd` and `rewritten_cmd` via `-- --list`
/// and returns true iff every binary matches in order and every binary's selected test set
/// equals its original set minus only the named `expected_removed` entries for that binary.
async fn verify_command_selection_exact(
    workdir: &Path,
    cargo_target_dir: &Path,
    orig_cmd: &str,
    rewritten_cmd: &str,
    expected_removed: &BTreeSet<(String, String, String)>,
    policy: &PolicyConfig,
) -> Result<bool> {
    let Some(before) =
        list_command_tests_by_binary(workdir, cargo_target_dir, orig_cmd, policy).await?
    else {
        return Ok(false);
    };
    let Some(after) =
        list_command_tests_by_binary(workdir, cargo_target_dir, rewritten_cmd, policy).await?
    else {
        return Ok(false);
    };

    if before.len() != after.len() {
        return Ok(false);
    }

    for ((b_key, b_tests), (a_key, a_tests)) in before.iter().zip(after.iter()) {
        if b_key != a_key {
            return Ok(false);
        }
        let mut expected = b_tests.clone();
        if let BinaryKey::TestBin {
            bin_name,
            source_path,
        } = b_key
        {
            expected.retain(|raw_name| {
                !expected_removed.contains(&(
                    bin_name.clone(),
                    source_path.clone(),
                    raw_name.clone(),
                ))
            });
        }
        if a_tests != &expected {
            return Ok(false);
        }
    }

    Ok(true)
}

async fn list_command_tests_by_binary(
    workdir: &Path,
    cargo_target_dir: &Path,
    cmd: &str,
    policy: &PolicyConfig,
) -> Result<Option<Vec<(BinaryKey, BTreeSet<String>)>>> {
    let (seg, trailing) = split_first_shell_segment(cmd);
    if !trailing.is_empty() {
        return Ok(None);
    }
    let tokens = split_shell_tokens(seg);
    let has_sep = tokens.iter().any(|t| t == "--");
    let list_cmd = if has_sep {
        format!("{} --list", seg.trim_end())
    } else {
        format!("{} -- --list", seg.trim_end())
    };

    let run = run_oracle_in_dir(workdir, cargo_target_dir, &list_cmd, policy).await?;
    if run.cannot_start.is_some() || run.timed_out || run.exit_code != Some(0) {
        return Ok(None);
    }

    let headers = parse_list_headers(&run.stderr);
    let Some(sections) = parse_list_sections(&run.stdout) else {
        return Ok(None);
    };
    if headers.is_empty() || headers.len() != sections.len() {
        return Ok(None);
    }

    Ok(Some(headers.into_iter().zip(sections).collect()))
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for nc in chars.by_ref() {
                if nc.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

fn parse_list_headers(stderr: &str) -> Vec<BinaryKey> {
    let clean = strip_ansi(stderr);
    let mut out = Vec::new();
    for line in clean.lines() {
        let trimmed = line.trim();
        if let Some(crate_name) = trimmed.strip_prefix("Doc-tests ") {
            let name = crate_name.trim();
            if !name.is_empty() {
                out.push(BinaryKey::DocTests(name.to_string()));
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Running ") {
            let rest = rest.strip_prefix("unittests ").unwrap_or(rest);
            if let Some(open_pos) = rest.rfind(" (")
                && let Some(inside) = rest[open_pos + 2..].strip_suffix(')')
                && (inside.contains("deps/")
                    || inside.contains("deps\\")
                    || inside.contains("/out/")
                    || inside.contains("\\out\\"))
            {
                let src_path = rest[..open_pos].trim().replace('\\', "/");
                let base = inside.rsplit(['/', '\\']).next().unwrap_or("");
                let no_exe = base.strip_suffix(".exe").unwrap_or(base);
                let bin_name = strip_cargo_hash_suffix(no_exe);
                if !bin_name.is_empty() {
                    out.push(BinaryKey::TestBin {
                        bin_name: bin_name.to_string(),
                        source_path: src_path,
                    });
                }
            }
        }
    }
    out
}

fn strip_cargo_hash_suffix(name: &str) -> &str {
    if let Some((prefix, suffix)) = name.rsplit_once('-')
        && suffix.len() >= 8
        && suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return prefix;
    }
    name
}

fn parse_list_sections(stdout: &str) -> Option<Vec<BTreeSet<String>>> {
    let clean = strip_ansi(stdout);
    let mut sections: Vec<BTreeSet<String>> = Vec::new();
    let mut cur: BTreeSet<String> = BTreeSet::new();

    for line in clean.lines() {
        let trimmed = line.trim();
        if is_list_summary_line(trimmed) {
            sections.push(std::mem::take(&mut cur));
            continue;
        }
        if let Some(name) = trimmed.strip_suffix(": test") {
            let name = name.trim();
            if !name.is_empty() {
                cur.insert(name.to_string());
            }
        }
    }

    if !cur.is_empty() {
        return None;
    }
    Some(sections)
}

fn is_list_summary_line(trimmed: &str) -> bool {
    let Some((left, right)) = trimmed.split_once(", ") else {
        return false;
    };
    let is_counted = |part: &str, singular: &str, plural: &str| -> bool {
        let Some((num, unit)) = part.split_once(' ') else {
            return false;
        };
        !num.is_empty()
            && num.bytes().all(|b| b.is_ascii_digit())
            && (unit == singular || unit == plural)
    };
    is_counted(left, "test", "tests") && is_counted(right, "benchmark", "benchmarks")
}

/// Lists tests of `bin` and probes unreported tests to isolate those that end the test process.
async fn find_crashing_tests_in_binary(
    workdir: &Path,
    cargo_target_dir: &Path,
    oracle_cmd: &str,
    bin: &BinaryRunInfo,
    policy: &PolicyConfig,
    deadline: Option<Instant>,
) -> Result<Vec<String>> {
    let parsed = parse_cargo_test_cmd(oracle_cmd);
    let target_prefix = build_binary_cargo_prefix(workdir, &parsed, bin);

    // 1. List tests in this binary (respecting any positional filter / skip already in oracle_cmd).
    let mut list_cmd = target_prefix.clone();
    list_cmd.push_str(" --");
    for arg in &parsed.libtest_args {
        if arg != "--list" {
            list_cmd.push(' ');
            list_cmd.push_str(&shell_quote(arg));
        }
    }
    for filt in &parsed.cargo_positional_filters {
        list_cmd.push(' ');
        list_cmd.push_str(&shell_quote(filt));
    }
    list_cmd.push_str(" --list");

    let list_run = run_oracle_in_dir(workdir, cargo_target_dir, &list_cmd, policy).await?;
    let listed = parse_libtest_list(&list_run.stdout);
    if listed.is_empty() {
        return Ok(Vec::new());
    }

    // 2. Keep only tests that did not report in the aborted run.
    let unreported: Vec<String> = listed
        .into_iter()
        .filter(|name| !bin.reported_tests.contains(name))
        .collect();
    if unreported.is_empty() {
        return Ok(Vec::new());
    }

    let mut probe_policy = policy.clone();
    probe_policy.sandbox.timeout_secs = policy.sandbox.timeout_secs.clamp(10, 60);

    let mut crashers = Vec::new();
    let mut worklist: Vec<Vec<String>> = if unreported.len() <= 12 {
        unreported.into_iter().rev().map(|t| vec![t]).collect()
    } else {
        // Chunk into <=64 tests and <=3000 chars per batch so command lines stay well inside OS limits.
        let mut chunks: Vec<Vec<String>> = Vec::new();
        let mut cur: Vec<String> = Vec::new();
        let mut cur_chars = 0usize;
        for name in unreported {
            let add_len = name.len() + 3;
            if !cur.is_empty() && (cur.len() >= 64 || cur_chars + add_len > 3000) {
                chunks.push(std::mem::take(&mut cur));
                cur_chars = 0;
            }
            cur_chars += add_len;
            cur.push(name);
        }
        if !cur.is_empty() {
            chunks.push(cur);
        }
        chunks.reverse();
        chunks
    };

    // Bounded iterative divide-and-conquer when many tests were unreported, always verifying
    // every candidate alone (`len == 1`) with `--exact <name>`.
    let mut probes = 0usize;
    const MAX_PROBES: usize = 256;

    while let Some(batch) = worklist.pop() {
        if batch.is_empty() || probes >= MAX_PROBES {
            continue;
        }
        if deadline.map(|dl| Instant::now() >= dl).unwrap_or(false) {
            break;
        }
        probes += 1;

        let mut probe_cmd = target_prefix.clone();
        probe_cmd.push_str(" -- --exact");
        for name in &batch {
            probe_cmd.push(' ');
            probe_cmd.push_str(&shell_quote(name));
        }

        let verdict =
            run_parsed_oracle(workdir, cargo_target_dir, &probe_cmd, None, &probe_policy).await?;

        if !verdict_ended_abnormally(&verdict) {
            continue;
        }

        if batch.len() == 1 {
            crashers.push(batch[0].clone());
            continue;
        }

        // Drop any test in this batch that managed to report cleanly before the crash.
        let reported_in_batch: BTreeSet<String> = verdict
            .binaries
            .iter()
            .flat_map(|b| b.reported_tests.iter().cloned())
            .collect();
        let remaining: Vec<String> = batch
            .into_iter()
            .filter(|name| !reported_in_batch.contains(name))
            .collect();

        if remaining.is_empty() {
            continue;
        }
        if remaining.len() <= 4 {
            for t in remaining.into_iter().rev() {
                worklist.push(vec![t]);
            }
        } else {
            let mid = remaining.len() / 2;
            let right = remaining[mid..].to_vec();
            let left = remaining[..mid].to_vec();
            worklist.push(right);
            worklist.push(left);
        }
    }

    crashers.sort();
    crashers.dedup();
    Ok(crashers)
}

fn verdict_ended_abnormally(v: &ParsedOracleVerdict) -> bool {
    if !v.built || v.timed_out || v.cannot_start.is_some() {
        return false;
    }
    if !v.abnormal_binaries.is_empty() {
        return true;
    }
    v.exit_code != Some(0) && v.failed_tests.is_empty() && !v.raw_output.contains("test result:")
}

/// Parses `cargo test ... -- --list` stdout lines ending in `: test`.
pub fn parse_libtest_list(stdout: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(name) = trimmed.strip_suffix(": test") {
            let name = name.trim();
            if !name.is_empty() {
                out.push(name.to_string());
            }
        }
    }
    out
}

/// Appends `--skip <name>` (and `--exact` when the command has no positional substring filter)
/// to a `cargo test` command. Preserves any trailing shell chain (`&& ...`) verbatim.
pub fn append_cargo_skips(cmd: &str, raw_names: &[String]) -> String {
    if raw_names.is_empty() || !is_cargo_test_oracle(cmd) {
        return cmd.to_string();
    }

    let (cargo_part, trailing) = split_first_shell_segment(cmd);
    let parsed = parse_cargo_test_cmd(cargo_part);

    let has_positional_filter = !parsed.cargo_positional_filters.is_empty()
        || has_libtest_positional_filter(&parsed.libtest_args);
    let already_has_exact = parsed.libtest_args.iter().any(|a| a == "--exact");

    let mut out = cargo_part.trim_end().to_string();
    if !parsed.has_separator {
        out.push_str(" --");
    }
    if !has_positional_filter && !already_has_exact {
        out.push_str(" --exact");
    }
    for name in raw_names {
        out.push_str(" --skip ");
        out.push_str(&shell_quote(name));
    }
    if !trailing.is_empty() {
        out.push(' ');
        out.push_str(trailing);
    }
    out
}

struct ParsedCargoTest {
    /// Cargo flags to preserve when building a targeted probe (package, features, profile, etc.),
    /// excluding target selectors (`--lib`, `--bin`, `--test`, `--tests`, `--bins`, `--all-targets`, `--doc`, `--no-fail-fast`).
    preserved_cargo_flags: Vec<String>,
    /// Package flag already present (`-p` / `--package`).
    has_package_flag: bool,
    /// Positional test filters placed BEFORE `--` (e.g. `cargo test my_filter`).
    cargo_positional_filters: Vec<String>,
    /// Whether `--` appeared in the command.
    has_separator: bool,
    /// Arguments after `--` (passed to libtest).
    libtest_args: Vec<String>,
}

fn parse_cargo_test_cmd(cmd: &str) -> ParsedCargoTest {
    let (seg, _) = split_first_shell_segment(cmd);
    let tokens = split_shell_tokens(seg);

    let mut preserved_cargo_flags = Vec::new();
    let mut has_package_flag = false;
    let mut cargo_positional_filters = Vec::new();
    let mut has_separator = false;
    let mut libtest_args = Vec::new();

    // Flags after `cargo test` that take one following value token.
    const FLAGS_WITH_VALUE: &[&str] = &[
        "-p",
        "--package",
        "-F",
        "--features",
        "--manifest-path",
        "--profile",
        "--target",
        "--target-dir",
        "-j",
        "--jobs",
        "--color",
        "--message-format",
        "--config",
        "-Z",
    ];
    const TARGET_FLAGS_WITH_VALUE: &[&str] =
        &["--test", "--bin", "--example", "--bench", "--exclude"];
    const TARGET_BOOL_FLAGS: &[&str] = &[
        "--lib",
        "--bins",
        "--tests",
        "--examples",
        "--benches",
        "--all-targets",
        "--doc",
        "--workspace",
        "--all",
        "--no-fail-fast",
        "--no-run",
    ];

    let mut i = 2usize; // skip `cargo test`
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--" {
            has_separator = true;
            libtest_args.extend(tokens[i + 1..].iter().cloned());
            break;
        }

        if TARGET_BOOL_FLAGS.contains(&tok.as_str()) {
            i += 1;
            continue;
        }
        if TARGET_FLAGS_WITH_VALUE.contains(&tok.as_str()) {
            i += 2;
            continue;
        }
        if TARGET_FLAGS_WITH_VALUE
            .iter()
            .any(|f| tok.starts_with(&format!("{f}=")))
        {
            i += 1;
            continue;
        }

        if FLAGS_WITH_VALUE.contains(&tok.as_str()) {
            if tok == "-p" || tok == "--package" {
                has_package_flag = true;
            }
            preserved_cargo_flags.push(tok.clone());
            if i + 1 < tokens.len() {
                preserved_cargo_flags.push(tokens[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if FLAGS_WITH_VALUE
            .iter()
            .any(|f| tok.starts_with(&format!("{f}=")))
        {
            if tok.starts_with("--package=") || tok.starts_with("-p=") {
                has_package_flag = true;
            }
            preserved_cargo_flags.push(tok.clone());
            i += 1;
            continue;
        }

        if tok.starts_with('-') {
            preserved_cargo_flags.push(tok.clone());
            i += 1;
            continue;
        }

        cargo_positional_filters.push(tok.clone());
        i += 1;
    }

    ParsedCargoTest {
        preserved_cargo_flags,
        has_package_flag,
        cargo_positional_filters,
        has_separator,
        libtest_args,
    }
}

fn has_libtest_positional_filter(args: &[String]) -> bool {
    const LIBTEST_VAL_FLAGS: &[&str] = &[
        "--skip",
        "--format",
        "--color",
        "--test-threads",
        "--logfile",
        "--report-time",
        "--ensure-time",
        "--shuffle-seed",
    ];
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if LIBTEST_VAL_FLAGS.contains(&a) {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return true;
    }
    false
}

/// Constructs `cargo test <preserved flags> [-p <pkg>] (--lib | --bin <name> | --test <name>)`.
fn build_binary_cargo_prefix(
    workdir: &Path,
    parsed: &ParsedCargoTest,
    bin: &BinaryRunInfo,
) -> String {
    let mut parts: Vec<String> = vec!["cargo".into(), "test".into()];
    for f in &parsed.preserved_cargo_flags {
        parts.push(shell_quote(f));
    }

    if !parsed.has_package_flag
        && let Some(pkg) = infer_package_for_source(workdir, &bin.source_path)
    {
        parts.push("-p".into());
        parts.push(shell_quote(&pkg));
    }

    let src = bin.source_path.replace('\\', "/");
    if bin.is_unittest {
        if src == "src/lib.rs" || src.ends_with("/src/lib.rs") || src.ends_with("/lib.rs") {
            parts.push("--lib".into());
        } else {
            let name = infer_target_name_from_source(workdir, &src, &bin.bin_name, true);
            parts.push("--bin".into());
            parts.push(shell_quote(&name));
        }
    } else {
        let name = infer_target_name_from_source(workdir, &src, &bin.bin_name, false);
        parts.push("--test".into());
        parts.push(shell_quote(&name));
    }

    parts.join(" ")
}

/// Resolves the exact Cargo target name (preserving hyphens even though `deps/<bin>` uses `_`).
fn infer_target_name_from_source(
    workdir: &Path,
    source_path: &str,
    fallback_bin_name: &str,
    is_bin: bool,
) -> String {
    let norm = source_path.replace('\\', "/");
    // 1. Check nearest Cargo.toml `[[test]]` / `[[bin]]` entry matching this path.
    if let Some((manifest_dir, manifest_text)) = find_nearest_cargo_toml(workdir, &norm) {
        let header = if is_bin { "[[bin]]" } else { "[[test]]" };
        let rel_to_pkg = Path::new(&norm)
            .strip_prefix(&manifest_dir)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| norm.clone());
        for (iname, ip) in parse_cargo_array_tables(&manifest_text, header) {
            if ip == rel_to_pkg || norm.ends_with(&format!("/{ip}")) || norm == ip {
                return iname;
            }
        }
    }

    // 2. Standard Cargo file layout: `tests/<name>.rs` or `tests/<name>/main.rs` or `src/bin/<name>.rs`.
    let p = Path::new(&norm);
    if !is_bin {
        if p.file_name().and_then(|f| f.to_str()) == Some("main.rs")
            && let Some(dir_name) = p
                .parent()
                .and_then(|d| d.file_name())
                .and_then(|f| f.to_str())
        {
            return dir_name.to_string();
        }
        if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
            return stem.to_string();
        }
    } else if let Some(stem) = p.file_stem().and_then(|s| s.to_str())
        && stem != "main"
    {
        return stem.to_string();
    }

    fallback_bin_name.to_string()
}

/// If `source_path` lives inside a workspace member subdirectory, returns its `[package].name`.
fn infer_package_for_source(workdir: &Path, source_path: &str) -> Option<String> {
    let (manifest_dir, manifest_text) = find_nearest_cargo_toml(workdir, source_path)?;
    if manifest_dir.as_os_str().is_empty() {
        return None;
    }
    parse_cargo_package_name(&manifest_text)
}

fn parse_cargo_package_name(manifest_text: &str) -> Option<String> {
    let mut in_pkg = false;
    for raw in manifest_text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            in_pkg = line == "[package]";
            continue;
        }
        if in_pkg
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == "name"
        {
            let s = v.trim().trim_matches('"').trim_matches('\'');
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn parse_cargo_array_tables(manifest_text: &str, header: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut in_block = false;
    let mut cur_name: Option<String> = None;
    let mut cur_path: Option<String> = None;

    let flush =
        |n: &mut Option<String>, p: &mut Option<String>, out: &mut Vec<(String, String)>| {
            if let (Some(name), Some(path)) = (n.take(), p.take()) {
                let norm = path.replace('\\', "/").trim_start_matches("./").to_string();
                out.push((name, norm));
            } else {
                *n = None;
                *p = None;
            }
        };

    for raw in manifest_text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if in_block {
                flush(&mut cur_name, &mut cur_path, &mut out);
            }
            in_block = line == header;
            continue;
        }
        if in_block && let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            if key == "name" {
                cur_name = Some(val);
            } else if key == "path" {
                cur_path = Some(val);
            }
        }
    }
    if in_block {
        flush(&mut cur_name, &mut cur_path, &mut out);
    }
    out
}

fn find_nearest_cargo_toml(
    workdir: &Path,
    source_path: &str,
) -> Option<(std::path::PathBuf, String)> {
    let norm = source_path.replace('\\', "/");
    let mut cur = Path::new(&norm).parent();
    while let Some(dir) = cur {
        let candidate = if dir.as_os_str().is_empty() {
            workdir.join("Cargo.toml")
        } else {
            workdir.join(dir).join("Cargo.toml")
        };
        if candidate.is_file()
            && let Ok(text) = std::fs::read_to_string(&candidate)
        {
            return Some((dir.to_path_buf(), text));
        }
        if dir.as_os_str().is_empty() {
            break;
        }
        cur = dir.parent();
    }
    None
}

fn split_first_shell_segment(cmd: &str) -> (&str, &str) {
    let bytes = cmd.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            if b == b';' || b == b'|' {
                return (cmd[..i].trim_end(), cmd[i..].trim_start());
            }
            if b == b'&' && i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                return (cmd[..i].trim_end(), cmd[i..].trim_start());
            }
        }
        i += 1;
    }
    (cmd.trim_end(), "")
}

fn split_shell_tokens(cmd: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;

    for ch in cmd.chars() {
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if ch.is_whitespace() && !in_single && !in_double {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':'))
    {
        s.to_string()
    } else {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_skips_with_exact_only_when_no_positional_filter() {
        assert_eq!(
            append_cargo_skips("cargo test --test goal", &["z_kills".into()]),
            "cargo test --test goal -- --exact --skip z_kills"
        );
        assert_eq!(
            append_cargo_skips("cargo test --test goal -- --nocapture", &["z_kills".into()]),
            "cargo test --test goal -- --nocapture --exact --skip z_kills"
        );
        // Positional substring filter present -> do NOT add --exact!
        assert_eq!(
            append_cargo_skips("cargo test --test suite parse", &["z_kills".into()]),
            "cargo test --test suite parse -- --skip z_kills"
        );
        assert_eq!(
            append_cargo_skips("cargo test --test suite -- parse", &["z_kills".into()]),
            "cargo test --test suite -- parse --skip z_kills"
        );
        // Non-cargo oracle untouched
        assert_eq!(
            append_cargo_skips("pytest -q", &["z_kills".into()]),
            "pytest -q"
        );
    }

    #[test]
    fn parses_libtest_list_output() {
        let sample = "\
a_goal: test
b_keeps: test
mod_x::z_kills_the_process: test
bench_one: benchmark

3 tests, 1 benchmark
";
        assert_eq!(
            parse_libtest_list(sample),
            vec!["a_goal", "b_keeps", "mod_x::z_kills_the_process"]
        );
    }

    #[test]
    fn detects_cargo_test_prefix() {
        assert!(is_cargo_test_oracle("cargo test"));
        assert!(is_cargo_test_oracle(
            "cargo test --test goal -- --nocapture"
        ));
        assert!(!is_cargo_test_oracle("cargo check"));
        assert!(!is_cargo_test_oracle("pytest -q"));
    }

    #[tokio::test]
    async fn exact_skip_leaves_prefix_sibling_and_doctests_running() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("pkg");
        let target = tmp.path().join("target");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::create_dir_all(repo.join("tests")).unwrap();
        std::fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"aside_exact_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            repo.join("src/lib.rs"),
            "/// ```\n/// assert_eq!(aside_exact_demo::add(1, 2), 3);\n/// ```\npub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        )
        .unwrap();
        std::fs::write(
            repo.join("tests/goal.rs"),
            "#[test]\nfn z_kills() { std::process::abort(); }\n\n#[test]\nfn z_kills_sibling() { assert_eq!(aside_exact_demo::add(2, 3), 5); }\n\n#[test]\nfn a_fails() { assert_eq!(aside_exact_demo::add(1, 1), 99); }\n",
        )
        .unwrap();

        let pol = PolicyConfig::default();
        let cmd = "cargo test";
        let base = run_parsed_oracle(&repo, &target, cmd, None, &pol)
            .await
            .unwrap();
        assert!(!base.abnormal_binaries.is_empty(), "baseline should abort");

        let outcome =
            detect_and_apply_set_aside(&repo, &target, cmd, None, &base, None, &pol, None)
                .await
                .unwrap();
        match outcome {
            SetAsideOutcome::Applied {
                set_aside_ids,
                rerun_verdict,
                ..
            } => {
                assert_eq!(set_aside_ids, vec!["goal::z_kills"]);
                assert!(
                    rerun_verdict.passed_tests.contains("goal::z_kills_sibling"),
                    "sibling with same prefix must still run: {:?}",
                    rerun_verdict.passed_tests
                );
                assert!(
                    rerun_verdict.failed_tests.contains("goal::a_fails"),
                    "failing test must be visible: {:?}",
                    rerun_verdict.failed_tests
                );
            }
            SetAsideOutcome::KeepOriginal => panic!("expected z_kills to be set aside"),
        }
    }

    /// Change 1 neighbour 1: a command with its own `--skip PART` must not have skipped tests
    /// added back when `--exact` is appended; when the listed selection changes, nothing is set aside.
    #[tokio::test]
    async fn command_with_own_skip_sets_nothing_aside_when_exact_changes_selection() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("pkg");
        let target = tmp.path().join("target");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::create_dir_all(repo.join("tests")).unwrap();
        std::fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"aside_own_skip\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(repo.join("src/lib.rs"), "pub fn val() -> i32 { 1 }\n").unwrap();
        std::fs::write(
            repo.join("tests/goal.rs"),
            "#[test]\nfn a_fails() { assert_eq!(aside_own_skip::val(), 2); }\n\n#[test]\nfn z_kills() { std::process::abort(); }\n\n#[test]\nfn slow_one() { panic!(\"user skipped slow tests\"); }\n",
        )
        .unwrap();

        let pol = PolicyConfig::default();
        let cmd = "cargo test --test goal -- --skip slow";
        let base = run_parsed_oracle(&repo, &target, cmd, None, &pol)
            .await
            .unwrap();
        assert!(!base.abnormal_binaries.is_empty(), "baseline should abort");

        let outcome =
            detect_and_apply_set_aside(&repo, &target, cmd, None, &base, None, &pol, None)
                .await
                .unwrap();
        assert!(
            matches!(outcome, SetAsideOutcome::KeepOriginal),
            "adding --exact would turn `--skip slow` exact and re-add `slow_one`; must set nothing aside"
        );
    }

    /// Change 1 neighbour 2 + Change 2 (§3.5): a guard over two test binaries that hold a test of
    /// the same name must NOT silently drop the test in the other binary — the guard is kept as it
    /// is, while the oracle is still relieved of the crashing test.
    #[tokio::test]
    async fn guard_over_two_binaries_with_same_test_name_keeps_guard_unchanged() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("pkg");
        let target = tmp.path().join("target");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::create_dir_all(repo.join("tests")).unwrap();
        std::fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"aside_two_bins\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(repo.join("src/lib.rs"), "pub fn val() -> i32 { 1 }\n").unwrap();
        std::fs::write(
            repo.join("tests/goal.rs"),
            "#[test]\nfn a_fails() { assert_eq!(aside_two_bins::val(), 2); }\n\n#[test]\nfn z_kills() { std::process::abort(); }\n",
        )
        .unwrap();
        std::fs::write(
            repo.join("tests/other.rs"),
            "#[test]\nfn b_ok() { assert_eq!(aside_two_bins::val(), 1); }\n\n#[test]\nfn z_kills() { assert_eq!(aside_two_bins::val(), 1); }\n",
        )
        .unwrap();

        let pol = PolicyConfig::default();
        let oracle_cmd = "cargo test --test goal";
        let guard_cmd = "cargo test";
        let base = run_parsed_oracle(&repo, &target, oracle_cmd, None, &pol)
            .await
            .unwrap();
        assert!(!base.abnormal_binaries.is_empty(), "baseline should abort");

        let outcome = detect_and_apply_set_aside(
            &repo,
            &target,
            oracle_cmd,
            Some(guard_cmd),
            &base,
            None,
            &pol,
            None,
        )
        .await
        .unwrap();
        match outcome {
            SetAsideOutcome::Applied {
                set_aside_ids,
                effective_guard_cmd,
                ..
            } => {
                assert_eq!(set_aside_ids, vec!["goal::z_kills"]);
                assert_eq!(
                    effective_guard_cmd.as_deref(),
                    Some(guard_cmd),
                    "guard must stay unchanged so `other::z_kills` is not left out"
                );
            }
            SetAsideOutcome::KeepOriginal => {
                panic!("oracle should still be relieved while guard stays as it is")
            }
        }
    }
}
