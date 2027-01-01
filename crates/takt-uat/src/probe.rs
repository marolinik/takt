//! Hostile-input crash/hang probe (`takt uat probe`, SPEC-5 §1).
//!
//! Calls a program with variations derived from `takt-uat/1` acceptance cases:
//! every argument replaced one at a time by each of 16 hostile values, each
//! hostile value appended as one more argument, and (when a step has standard
//! input) each of 6 hostile inputs in its place. Nothing is expected except an
//! orderly end (no panic, no kill/signal/crash exit code, ends within 5 s).

use crate::{SetFilter, UatCase, UatDoc, UatStep, format_cli_arg, join_rel, norm, read_capped};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::Path;
use std::process::Stdio;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub const PROBE_FORMAT_ID: &str = "takt-probe/1";
pub const PROBE_CALL_TIMEOUT_SECS: u64 = 5;
pub const PROBE_BUDGET_SECS: u64 = 60;
pub const PROBE_ENOUGH_DIED: usize = 50;
const PROBE_STDERR_CAP: usize = 256 * 1024;
const PROBE_SAID_MAX_CHARS: usize = 300;

/// Sixteen hostile argument values in the exact order of SPEC-5 §1.2 and `tools/probe.py`.
pub fn hostile_args() -> Vec<String> {
    vec![
        String::new(),
        " ".to_string(),
        "+1".to_string(),
        "-".to_string(),
        "--".to_string(),
        "0".to_string(),
        "-0".to_string(),
        "007".to_string(),
        "99999999999999999999".to_string(),
        "-9223372036854775808".to_string(),
        "9223372036854775807".to_string(),
        "1e3".to_string(),
        "1.5".to_string(),
        "a\nb".to_string(),
        "\u{00E9}".to_string(),
        "x".repeat(5000),
    ]
}

/// Six hostile standard inputs in the exact order and bytes of SPEC-5 §1.2 and `tools/probe.py`.
pub fn hostile_inputs() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("empty", Vec::new()),
        ("line-break", b"\n".to_vec()),
        ("blanks", b" \t \n".to_vec()),
        ("not-text", b"\xff\xfe\x00bad\n".to_vec()),
        ("long-line", vec![b'a'; 200_000]),
        (
            "other-letters",
            "\u{00E9} \u{00FC} \u{00A0} \u{3000} z\n"
                .as_bytes()
                .to_vec(),
        ),
    ]
}

#[derive(Debug, Clone)]
pub struct PlannedProbeCall {
    pub from: String,
    pub step: usize,
    pub pre: Vec<UatStep>,
    pub files: BTreeMap<String, String>,
    pub args: Vec<String>,
    /// `None` means the step's own stdin (`own`); `Some(name)` names one of `hostile_inputs()`.
    pub stdin: Option<String>,
    pub own: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeDiedCall {
    pub from: String,
    pub step: usize,
    pub args: Vec<String>,
    pub stdin: Option<String>,
    pub how: String,
    pub said: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeReport {
    pub format: String,
    pub planned: usize,
    pub ran: usize,
    pub died: usize,
    pub calls: Vec<ProbeDiedCall>,
}

/// Plans all deduplicated hostile probe calls for `doc` filtered by `which` (SPEC-5 §1.1).
pub fn plan_probe_calls(doc: &UatDoc, which: SetFilter) -> Vec<PlannedProbeCall> {
    let h_args = hostile_args();
    let h_inputs = hostile_inputs();
    let mut calls = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for case in &doc.cases {
        let keep = match which {
            SetFilter::Visible => !case.sealed,
            SetFilter::Sealed => case.sealed,
            SetFilter::All => true,
        };
        if !keep {
            continue;
        }
        plan_case_calls(case, &h_args, &h_inputs, &mut seen, &mut calls);
    }

    calls
}

fn plan_case_calls(
    case: &UatCase,
    h_args: &[String],
    h_inputs: &[(&'static str, Vec<u8>)],
    seen: &mut HashSet<String>,
    calls: &mut Vec<PlannedProbeCall>,
) {
    for (idx, step) in case.steps.iter().enumerate() {
        let step_num = idx + 1;
        let pre = &case.steps[..idx];
        let args = &step.args;
        let own = &step.stdin;

        let mut wanted: Vec<(Vec<String>, Option<&'static str>)> =
            Vec::with_capacity((args.len() + 1) * h_args.len() + h_inputs.len());

        // 1. Replace every argument one at a time by each of the 16 hostile values.
        for i in 0..args.len() {
            for h in h_args {
                let mut mutated = args.clone();
                mutated[i] = h.clone();
                wanted.push((mutated, None));
            }
        }
        // 2. Append each of the 16 hostile values as one more argument.
        for h in h_args {
            let mut appended = args.clone();
            appended.push(h.clone());
            wanted.push((appended, None));
        }
        // 3. If the step has standard input, try each of the 6 hostile inputs in its place.
        if !own.is_empty() {
            for (name, _) in h_inputs {
                wanted.push((args.clone(), Some(*name)));
            }
        }

        for (a, stdin_name) in wanted {
            let stdin_key = match stdin_name {
                None => own.clone(),
                Some(name) => format!("\0{name}"),
            };
            let key =
                serde_json::to_string(&(&case.files, pre, &a, &stdin_key)).unwrap_or_default();
            if !seen.insert(key) {
                continue;
            }
            calls.push(PlannedProbeCall {
                from: case.id.clone(),
                step: step_num,
                pre: pre.to_vec(),
                files: case.files.clone(),
                args: a,
                stdin: stdin_name.map(str::to_string),
                own: own.clone(),
            });
        }
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in text.chars().take(max_chars) {
        out.push(ch);
    }
    out
}

fn is_system_killed(status: &std::process::ExitStatus) -> bool {
    #[cfg(windows)]
    {
        match status.code() {
            None => true,
            Some(c) => (c as u32) >= 0xC000_0000,
        }
    }
    #[cfg(not(windows))]
    {
        match status.code() {
            None => true,
            Some(c) => c < 0,
        }
    }
}

fn format_killed_code(status: &std::process::ExitStatus) -> String {
    #[cfg(windows)]
    {
        match status.code() {
            Some(c) => format!("ended by the system ({})", c as u32),
            None => "ended by the system".to_string(),
        }
    }
    #[cfg(not(windows))]
    {
        match status.code() {
            Some(c) => format!("ended by the system ({c})"),
            None => "ended by the system".to_string(),
        }
    }
}

fn wait_with_timeout(
    child: &mut std::process::Child,
    timeout: Duration,
) -> std::result::Result<Option<std::process::ExitStatus>, ()> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn WaitForSingleObject(h_handle: *mut std::ffi::c_void, dw_milliseconds: u32) -> u32;
        }
        const WAIT_OBJECT_0: u32 = 0x0000_0000;
        const WAIT_TIMEOUT: u32 = 0x0000_0102;

        let ms = timeout.as_millis().min(u32::MAX as u128 - 1) as u32;
        let rc = unsafe { WaitForSingleObject(child.as_raw_handle(), ms) };
        match rc {
            WAIT_OBJECT_0 => child.wait().map(Some).map_err(|_| ()),
            WAIT_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                Ok(None)
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                Err(())
            }
        }
    }
    #[cfg(not(windows))]
    {
        let deadline = Instant::now() + timeout;
        let mut sleeps = 0u32;
        loop {
            match child.try_wait() {
                Ok(Some(st)) => return Ok(Some(st)),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        takt_sandbox::kill_std_child_tree(child);
                        return Ok(None);
                    }
                    let ms = if sleeps < 25 { 1 } else { 10 };
                    sleeps = sleeps.saturating_add(1);
                    std::thread::sleep(Duration::from_millis(ms));
                }
                Err(_) => {
                    takt_sandbox::kill_std_child_tree(child);
                    return Err(());
                }
            }
        }
    }
}

fn run_step_discard(
    program: &Path,
    cwd: &Path,
    clean_env: &[(std::ffi::OsString, std::ffi::OsString)],
    args: &[String],
    stdin_bytes: &[u8],
    timeout_s: u64,
) {
    let Ok(mut cmd) =
        takt_sandbox::build_sandboxed_program_command(program, args, cwd, None, &[], false)
    else {
        return;
    };
    cmd.env_clear()
        .envs(clean_env.iter().map(|(k, v)| (k, v)))
        .env("NO_COLOR", "1")
        .env("RUST_BACKTRACE", "0")
        .stdin(if stdin_bytes.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let Ok(mut child) = cmd.spawn() else {
        return;
    };
    let stdin_handle = if !stdin_bytes.is_empty() {
        let data = stdin_bytes.to_vec();
        child.stdin.take().map(|mut pipe| {
            std::thread::spawn(move || {
                let _ = pipe.write_all(&data);
                let _ = pipe.flush();
            })
        })
    } else {
        None
    };

    let _ = wait_with_timeout(&mut child, Duration::from_secs(timeout_s.max(1)));
    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
}

fn run_one_call(
    program: &Path,
    call: &PlannedProbeCall,
    clean_env: &[(std::ffi::OsString, std::ffi::OsString)],
    hostile_input_map: &BTreeMap<&'static str, Vec<u8>>,
) -> Option<(String, String)> {
    let Ok(tmp) = tempfile::Builder::new().prefix("probe-").tempdir() else {
        return Some((
            "killed".into(),
            "could not create temporary directory".into(),
        ));
    };
    let cwd = tmp.path();

    for (rel, text) in &call.files {
        let full = join_rel(cwd, rel);
        if let Some(parent) = full.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&full, text.as_bytes());
    }

    for pre_step in &call.pre {
        run_step_discard(
            program,
            cwd,
            clean_env,
            &pre_step.args,
            pre_step.stdin.as_bytes(),
            pre_step.timeout_s,
        );
    }

    let stdin_bytes: &[u8] = match call.stdin.as_deref() {
        None => call.own.as_bytes(),
        Some(name) => hostile_input_map
            .get(name)
            .map(Vec::as_slice)
            .unwrap_or(&[]),
    };

    let mut cmd = match takt_sandbox::build_sandboxed_program_command(
        program,
        &call.args,
        cwd,
        None,
        &[],
        false,
    ) {
        Ok(c) => c,
        Err(e) => return Some(("killed".into(), e.to_string())),
    };
    cmd.env_clear()
        .envs(clean_env.iter().map(|(k, v)| (k, v)))
        .env("NO_COLOR", "1")
        .env("RUST_BACKTRACE", "0")
        .stdin(if stdin_bytes.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return Some((
                "killed".into(),
                truncate_chars(&format!("could not be started: {e}"), PROBE_SAID_MAX_CHARS),
            ));
        }
    };

    let stdin_handle = if !stdin_bytes.is_empty() {
        let data = stdin_bytes.to_vec();
        child.stdin.take().map(|mut pipe| {
            std::thread::spawn(move || {
                let _ = pipe.write_all(&data);
                let _ = pipe.flush();
            })
        })
    } else {
        None
    };

    let stderr_pipe = child.stderr.take().unwrap();
    let err_handle = std::thread::spawn(move || read_capped(stderr_pipe, PROBE_STDERR_CAP));

    let wait_res = wait_with_timeout(&mut child, Duration::from_secs(PROBE_CALL_TIMEOUT_SECS));
    let (timed_out, status) = match wait_res {
        Ok(Some(st)) => (false, Some(st)),
        Ok(None) => (true, None),
        Err(()) => (false, None),
    };

    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
    let (err_bytes, _) = err_handle.join().unwrap_or_default();

    if timed_out {
        return Some((
            "timeout".into(),
            format!("no end within {PROBE_CALL_TIMEOUT_SECS} s"),
        ));
    }

    let Some(exit_status) = status else {
        return Some(("killed".into(), "ended by the system".into()));
    };

    let err_text = norm(&String::from_utf8_lossy(&err_bytes));
    let lines: Vec<&str> = err_text
        .split('\n')
        .filter(|l| !l.trim().is_empty())
        .collect();

    if exit_status.code() == Some(101)
        && err_text.contains("panicked at")
        && let Some(at) = lines.iter().position(|l| l.contains("panicked at"))
    {
        let joined = lines[at..lines.len().min(at + 2)]
            .iter()
            .map(|l| l.trim())
            .collect::<Vec<_>>()
            .join(" ");
        return Some((
            "panic".into(),
            truncate_chars(&joined, PROBE_SAID_MAX_CHARS),
        ));
    }

    if is_system_killed(&exit_status) {
        let said = lines
            .first()
            .map(|l| l.trim().to_string())
            .unwrap_or_else(|| format_killed_code(&exit_status));
        return Some(("killed".into(), truncate_chars(&said, PROBE_SAID_MAX_CHARS)));
    }

    None
}

/// Runs the hostile-value probe against `program` with bounded concurrency,
/// a 60-second total budget, and a 50-death early stop (SPEC-5 §1.4).
pub fn run_probe(doc: &UatDoc, program: &Path, which: SetFilter) -> ProbeReport {
    run_probe_with_workers(doc, program, which, None)
}

pub fn run_probe_with_workers(
    doc: &UatDoc,
    program: &Path,
    which: SetFilter,
    workers_override: Option<usize>,
) -> ProbeReport {
    let calls = plan_probe_calls(doc, which);
    let planned = calls.len();
    if planned == 0 {
        return ProbeReport {
            format: PROBE_FORMAT_ID.into(),
            planned: 0,
            ran: 0,
            died: 0,
            calls: Vec::new(),
        };
    }

    let abs_prog = if program.is_absolute() {
        program.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|d| d.join(program))
            .unwrap_or_else(|_| program.to_path_buf())
    };

    let clean_env: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| {
            let up = k.to_string_lossy().to_ascii_uppercase();
            !up.starts_with("TAKT_") && !up.starts_with("G3_")
        })
        .collect();

    let hostile_input_map: BTreeMap<&'static str, Vec<u8>> = hostile_inputs().into_iter().collect();

    let default_workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(2, 8);
    let workers = workers_override
        .unwrap_or(default_workers)
        .clamp(1, 16)
        .min(planned);

    let start = Instant::now();
    let budget = Duration::from_secs(PROBE_BUDGET_SECS);
    let next_idx = AtomicUsize::new(0);
    let ran_count = AtomicUsize::new(0);
    let died_count = AtomicUsize::new(0);
    let collected: Mutex<Vec<(usize, ProbeDiedCall)>> = Mutex::new(Vec::new());

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    if start.elapsed() >= budget
                        || died_count.load(Ordering::Relaxed) >= PROBE_ENOUGH_DIED
                    {
                        break;
                    }
                    let k = next_idx.fetch_add(1, Ordering::Relaxed);
                    if k >= calls.len() {
                        break;
                    }
                    let call = &calls[k];
                    let res = run_one_call(&abs_prog, call, &clean_env, &hostile_input_map);
                    ran_count.fetch_add(1, Ordering::Relaxed);
                    if let Some((how, said)) = res {
                        died_count.fetch_add(1, Ordering::Relaxed);
                        let row = ProbeDiedCall {
                            from: call.from.clone(),
                            step: call.step,
                            args: call.args.clone(),
                            stdin: call.stdin.clone(),
                            how,
                            said,
                        };
                        collected.lock().unwrap().push((k, row));
                    }
                }
            });
        }
    });

    let mut items = collected.into_inner().unwrap();
    items.sort_by_key(|(k, _)| *k);
    let died_calls: Vec<ProbeDiedCall> = items.into_iter().map(|(_, row)| row).collect();
    let died = died_calls.len();
    let ran = ran_count.load(Ordering::Relaxed);

    ProbeReport {
        format: PROBE_FORMAT_ID.into(),
        planned,
        ran,
        died,
        calls: died_calls,
    }
}

pub fn format_probe_json(report: &ProbeReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".into())
}

fn cut_json_args(args: &[String], max_chars: usize) -> String {
    let text = serde_json::to_string(args).unwrap_or_else(|_| "[]".into());
    if text.chars().count() <= max_chars {
        text
    } else {
        let prefix: String = text.chars().take(max_chars).collect();
        format!("{prefix}...")
    }
}

/// Formats up to `limit` dying calls for human output and repair prompts (SPEC-5 §1.5).
pub fn format_probe_calls_detail(
    calls: &[ProbeDiedCall],
    total_died: usize,
    limit: usize,
) -> String {
    let mut out = String::new();
    for row in calls.iter().take(limit) {
        out.push_str(&format!("---- dies: {} step {} ----\n", row.from, row.step));
        let stdin_suffix = match row.stdin.as_deref() {
            Some(name) => format!("  standard input: {name}"),
            None => String::new(),
        };
        out.push_str(&format!(
            "call failed: args {}{}\n",
            cut_json_args(&row.args, 200),
            stdin_suffix
        ));
        out.push_str(&format!("{} (failed): {}\n", row.how, row.said));
    }
    if total_died > limit {
        out.push_str(&format!("... and {} more\n", total_died - limit));
    }
    out
}

/// Formats the human-readable output of `takt uat probe` (SPEC-5 §1.5).
pub fn format_probe_human(report: &ProbeReport, limit: usize) -> String {
    let mut out = format!("probe: {} calls, {} died\n", report.ran, report.died);
    if !report.calls.is_empty() {
        out.push_str(&format_probe_calls_detail(
            &report.calls,
            report.died,
            limit,
        ));
    }
    out
}

/// Formats a single `dies:` command line in the same style as `try:` lines,
/// naming any hostile stdin in brackets (SPEC-5 §2).
pub fn format_dies_command(program: &str, call: &ProbeDiedCall) -> String {
    let mut line = if call.args.is_empty() {
        format!("dies: {program}")
    } else {
        let formatted: Vec<String> = call
            .args
            .iter()
            .map(|a| {
                let len = a.chars().count();
                if len > 200 {
                    let prefix: String = a.chars().take(40).collect();
                    format_cli_arg(&format!("{prefix}...({len} chars)"))
                } else {
                    format_cli_arg(a)
                }
            })
            .collect();
        format!("dies: {program} {}", formatted.join(" "))
    };
    if let Some(ref name) = call.stdin {
        line.push_str(&format!(" [{name}]"));
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_and_validate;

    #[test]
    fn hostile_lists_have_exact_counts_and_bytes() {
        let args = hostile_args();
        assert_eq!(args.len(), 16);
        assert_eq!(args[0], "");
        assert_eq!(args[1], " ");
        assert_eq!(args[8], "99999999999999999999");
        assert_eq!(args[9], "-9223372036854775808");
        assert_eq!(args[10], "9223372036854775807");
        assert_eq!(args[13], "a\nb");
        assert_eq!(args[14], "\u{00E9}");
        assert_eq!(args[15].len(), 5000);

        let inputs = hostile_inputs();
        assert_eq!(inputs.len(), 6);
        assert_eq!(inputs[3], ("not-text", b"\xff\xfe\x00bad\n".to_vec()));
        assert_eq!(inputs[4].1.len(), 200_000);
        assert_eq!(
            inputs[5],
            (
                "other-letters",
                b"\xc3\xa9 \xc3\xbc \xc2\xa0 \xe3\x80\x80 z\n".to_vec()
            )
        );
    }

    #[test]
    fn plan_deduplicates_across_cases_and_filters_set() {
        let raw = r#"{"format":"takt-uat/1","program":"twice","criteria":[
            {"id":"AC-1","text":"a"},{"id":"AC-2","text":"b"}
        ],"cases":[
            {"id":"AC-1.v1","criterion":"AC-1","sealed":false,"steps":[{"args":["21"],"expect":{"exit":0}}]},
            {"id":"AC-2.v1","criterion":"AC-2","sealed":false,"steps":[{"args":["abc"],"expect":{"exit":2}}]},
            {"id":"AC-2.s1","criterion":"AC-2","sealed":true,"steps":[{"args":["x","5"],"expect":{"exit":2}}]}
        ]}"#;
        let doc = parse_and_validate(raw, true).unwrap();
        let vis = plan_probe_calls(&doc, SetFilter::Visible);
        assert_eq!(vis.len(), 48);
        let all = plan_probe_calls(&doc, SetFilter::All);
        assert_eq!(all.len(), 96);
    }

    #[test]
    fn format_dies_command_matches_try_style_and_stdin_brackets() {
        let c1 = ProbeDiedCall {
            from: "AC-1.v1".into(),
            step: 1,
            args: vec!["99999999999999999999".into()],
            stdin: None,
            how: "panic".into(),
            said: "panicked at src/main.rs:1:1".into(),
        };
        assert_eq!(
            format_dies_command("twice", &c1),
            "dies: twice 99999999999999999999"
        );
        let c2 = ProbeDiedCall {
            from: "AC-1.v1".into(),
            step: 1,
            args: vec![],
            stdin: Some("not-text".into()),
            how: "panic".into(),
            said: "panicked at src/main.rs:1:1".into(),
        };
        assert_eq!(format_dies_command("upper", &c2), "dies: upper [not-text]");
    }
}
