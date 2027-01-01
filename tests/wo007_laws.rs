//! WO-007 laws (FROZEN - do not edit): what the loop learned from PROOF-003, checked black-box
//! against the real `takt` binary with a scripted OpenAI-compatible model.
//!
//! Install as `tests/wo007_laws.rs` in the root package. `tests/wo001_laws.rs`,
//! `tests/wo002_laws.rs` and `tests/wo006_laws.rs` stay frozen and green next to this file.
//!
//! What is new in the contract of `takt loop` (work-orders/WO-007/SPEC-4.md is the full text):
//!
//!   SEE    the model is shown the code of the failing test and the whole text of its failure;
//!          a candidate that leads to a state already tried prints `REJECTED repeat`.
//!   LOOK   an answer made of lines `LOOK: read PATH [FROM-TO]` and `LOOK: find TEXT` is answered
//!          with what was asked for and is not a tick; `--max-looks N` bounds it; when the budget
//!          is used up a further look prints `REJECTED no-looks-left`.
//!   ASIDE  a test of a `cargo test` oracle that ends the test process before any change is set
//!          aside, named on a line with the words `set aside`, and left out of the oracle.
//!          No other test is left out with it (Change 1).
//!
//! Change 2, from the measurement of `wo007-c1` on S1-DEV (five laws at the end): a look is
//! understood in the forms the model writes, and shown by example; going back to where the draft
//! started is not a repeat; a guard that cannot be listed does not stop setting aside; green is
//! said after the oracle was green twice.
//!
//! Cache primers: a request with `max_tokens` <= 16 is treated as a prompt-cache primer. The mock
//! answers it with `READY` and does not consume a scripted reply for it.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------------------------
// Scripted model
// ---------------------------------------------------------------------------------------------

#[allow(dead_code)]
struct Mock {
    endpoint: String,
    /// Completion requests that consumed a scripted reply.
    calls: Arc<AtomicUsize>,
    /// Cache-primer requests (`max_tokens` <= 16), answered with `READY`.
    primers: Arc<AtomicUsize>,
    /// One entry per completion request, in arrival order: (is_primer, all message contents joined).
    prompts: Arc<Mutex<Vec<(bool, String)>>>,
}

/// Starts an OpenAI-compatible server. The n-th chat completion that is not a cache primer gets
/// `replies[n]`; the last reply repeats forever. `GET …/models` is answered so engines may
/// introspect the endpoint.
fn mock_model(replies: &[&str]) -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let primers = Arc::new(AtomicUsize::new(0));
    let prompts = Arc::new(Mutex::new(Vec::new()));
    let replies: Vec<String> = replies.iter().map(|s| s.to_string()).collect();
    let (calls_t, primers_t, prompts_t) = (
        Arc::clone(&calls),
        Arc::clone(&primers),
        Arc::clone(&prompts),
    );

    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let (replies, calls, primers, prompts) = (
                replies.clone(),
                Arc::clone(&calls_t),
                Arc::clone(&primers_t),
                Arc::clone(&prompts_t),
            );
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 16 * 1024];
                let mut body_start: Option<usize> = None;
                let mut content_len = 0usize;
                loop {
                    let n = match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    if body_start.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        body_start = Some(pos + 4);
                        let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
                        content_len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                    }
                    if let Some(start) = body_start
                        && buf.len() >= start + content_len
                    {
                        break;
                    }
                }
                let head =
                    String::from_utf8_lossy(&buf[..body_start.unwrap_or(buf.len())]).to_string();
                let request_line = head.lines().next().unwrap_or("").to_string();
                let body = body_start
                    .map(|s| String::from_utf8_lossy(&buf[s..]).to_string())
                    .unwrap_or_default();

                let (status, payload) = if request_line.starts_with("POST")
                    && request_line.contains("/chat/completions")
                {
                    let request: serde_json::Value =
                        serde_json::from_str(&body).unwrap_or_default();
                    let prompt = request["messages"]
                        .as_array()
                        .map(|msgs| {
                            msgs.iter()
                                .filter_map(|m| m["content"].as_str().map(str::to_string))
                                .collect::<Vec<_>>()
                                .join("\n\n")
                        })
                        .unwrap_or_default();
                    let is_primer = request["max_tokens"]
                        .as_u64()
                        .map(|n| n <= 16)
                        .unwrap_or(false);
                    prompts.lock().unwrap().push((is_primer, prompt));
                    let reply = if is_primer {
                        primers.fetch_add(1, Ordering::SeqCst);
                        "READY".to_string()
                    } else {
                        let n = calls.fetch_add(1, Ordering::SeqCst);
                        if replies.is_empty() {
                            String::new()
                        } else {
                            replies[n.min(replies.len() - 1)].clone()
                        }
                    };
                    let payload = serde_json::json!({
                        "id": "mock", "object": "chat.completion", "model": "mock-model",
                        "choices": [{"index": 0, "finish_reason": "stop",
                                     "message": {"role": "assistant", "content": reply}}],
                        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
                    });
                    ("200 OK", payload.to_string())
                } else if request_line.starts_with("GET") && request_line.contains("/models") {
                    let payload = serde_json::json!({
                        "object": "list",
                        "data": [{"id": "mock-model", "object": "model", "context_length": 131072}]
                    });
                    ("200 OK", payload.to_string())
                } else {
                    (
                        "404 Not Found",
                        r#"{"error":{"message":"not found"}}"#.to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            });
        }
    });

    Mock {
        endpoint,
        calls,
        primers,
        prompts,
    }
}

// ---------------------------------------------------------------------------------------------
// Throw-away repositories
// ---------------------------------------------------------------------------------------------

struct Repo {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
}

struct Run {
    code: i32,
    out: String,
}

impl Repo {
    fn new(package: &str) -> Repo {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        let home = tmp.path().join("takt-home");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        let repo = Repo {
            _tmp: tmp,
            root,
            home,
        };
        repo.file(
            "Cargo.toml",
            &format!("[package]\nname = \"{package}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
        );
        repo
    }

    fn file(&self, rel: &str, content: &str) -> &Repo {
        let path = self.root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
        self
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.root.join(rel)).unwrap()
    }

    /// Runs `takt` in the repository against the scripted model.
    fn takt(
        &self,
        mock: &Mock,
        oracle_timeout_secs: u64,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> Run {
        // Legacy config files, so the pre-WO-001 binary can run the same scenarios.
        self.file(
            ".takt/takt.toml",
            &format!(
                "[general]\nsovereign = true\nmax_parallel_races = 1\n\n[gearbox.gear1_local]\nprovider = \"open_ai_compat\"\nendpoint = \"{}\"\nmodel = \"mock-model\"\n\n[web]\nenabled = false\n\n[git]\nshadow_refs = false\nauto_mine_scars = false\n",
                mock.endpoint
            ),
        );
        self.file(
            ".takt/policy.toml",
            &format!("[sandbox]\ntimeout_secs = {oracle_timeout_secs}\n"),
        );

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_takt"));
        cmd.current_dir(&self.root)
            .args(args)
            .env("TAKT_ENDPOINT", &mock.endpoint)
            .env("TAKT_MODEL", "mock-model")
            .env("TAKT_ORACLE_TIMEOUT_SECS", oracle_timeout_secs.to_string())
            .env("TAKT_HOME", &self.home)
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn takt");
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let t_out = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = stdout.read_to_string(&mut s);
            s
        });
        let t_err = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = stderr.read_to_string(&mut s);
            s
        });
        let deadline = Instant::now() + Duration::from_secs(300);
        let code = loop {
            match child.try_wait().unwrap() {
                Some(status) => break status.code().unwrap_or(-1),
                None if Instant::now() > deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break -999;
                }
                None => std::thread::sleep(Duration::from_millis(50)),
            }
        };
        let out = format!(
            "{}\n{}",
            t_out.join().unwrap_or_default(),
            t_err.join().unwrap_or_default()
        );
        assert_ne!(code, -999, "takt did not finish within 300 s:\n{out}");
        Run { code, out }
    }
}

fn tail(s: &str) -> String {
    let lines: Vec<&str> = s.lines().collect();
    lines[lines.len().saturating_sub(40)..].join("\n")
}

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

impl Mock {
    /// Prompts of the completion requests that consumed a scripted reply, in order.
    fn tick_prompts(&self) -> Vec<String> {
        self.prompts
            .lock()
            .unwrap()
            .iter()
            .filter(|(primer, _)| !*primer)
            .map(|(_, p)| p.clone())
            .collect()
    }
}

fn last_not_converged(out: &str) -> String {
    out.lines()
        .rev()
        .find(|l| l.contains("NOT CONVERGED"))
        .unwrap_or("")
        .to_string()
}

const PRICE_SRC: &str = "pub fn price(net: i64) -> i64 {
    todo!()
}
";

const PRICE_FIX: &str =
    "<<<<<<< SEARCH\n    todo!()\n=======\n    net * 120 / 100\n>>>>>>> REPLACE";

const PRICE_TEST: &str = "#[test]
fn price_adds_vat() {
    let net = 100; // TEST-BODY-MARKER-7391
    assert_eq!(wo007_shop::price(net), 120);
}
";

fn shop_repo() -> Repo {
    let repo = Repo::new("wo007_shop");
    repo.file("src/lib.rs", PRICE_SRC)
        .file("tests/goal.rs", PRICE_TEST);
    repo
}

const LOOP_ARGS: [&str; 10] = [
    "loop",
    "--file",
    "src/lib.rs",
    "--goal",
    "Make the failing tests pass",
    "--oracle",
    "cargo test --test goal",
    "--apply",
    "--max-ticks",
    "6",
];

// ---------------------------------------------------------------------------------------------
// SEE 1 - the model is shown the test it has to satisfy
// ---------------------------------------------------------------------------------------------

#[test]
fn s1_the_code_of_the_failing_test_is_in_the_first_request() {
    let repo = shop_repo();
    let mock = mock_model(&[PRICE_FIX]);
    let run = repo.takt(&mock, 180, &LOOP_ARGS, &[]);
    assert_eq!(run.code, 0, "{}", tail(&run.out));
    let prompts = mock.tick_prompts();
    assert!(
        prompts[0].contains("TEST-BODY-MARKER-7391") && prompts[0].contains("fn price_adds_vat"),
        "the first request must carry the code of the failing test, not only what it printed"
    );
}

/// The layout of PROOF-003 case S04: the test lives in a module file of a test binary.
#[test]
fn s1_a_test_in_a_module_file_of_the_test_binary_is_found() {
    let repo = Repo::new("wo007_modules");
    repo.file(
        "Cargo.toml",
        "[package]\nname = \"wo007_modules\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[test]]\nname = \"suite\"\npath = \"tests/suite/main.rs\"\n",
    )
    .file("src/lib.rs", PRICE_SRC)
    .file("tests/suite/main.rs", "mod parse;\nmod other;\n")
    .file(
        "tests/suite/other.rs",
        "#[test]\nfn keeps() {\n    let untouched = 1; // OTHER-TEST-MARKER-2203\n    assert_eq!(untouched, 1);\n}\n",
    )
    .file(
        "tests/suite/parse.rs",
        "#[test]\nfn price_adds_vat() {\n    let net = 100; // MODULE-TEST-MARKER-6158\n    assert_eq!(wo007_modules::price(net), 120);\n}\n",
    );
    let mock = mock_model(&[PRICE_FIX]);
    let run = repo.takt(
        &mock,
        180,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Make the failing tests pass",
            "--oracle",
            "cargo test --test suite",
            "--apply",
            "--max-ticks",
            "6",
        ],
        &[],
    );
    assert_eq!(run.code, 0, "{}", tail(&run.out));
    let prompts = mock.tick_prompts();
    assert!(
        prompts[0].contains("MODULE-TEST-MARKER-6158"),
        "the failing test `parse::price_adds_vat` must be shown"
    );
    assert!(
        !prompts[0].contains("OTHER-TEST-MARKER-2203"),
        "a test that passes is not the model's business"
    );
}

// ---------------------------------------------------------------------------------------------
// SEE 2 - the text of a failure is shown whole
// ---------------------------------------------------------------------------------------------

fn report_repo(lines: usize) -> Repo {
    let repo = Repo::new("wo007_report");
    repo.file("src/lib.rs", "pub fn ok() -> bool {\n    false\n}\n").file(
        "tests/goal.rs",
        &format!(
            "#[test]\nfn long_report() {{\n    let mut report = String::new();\n    for i in 1..={lines} {{\n        report.push_str(&format!(\"report line {{i:03}} of many\\n\"));\n    }}\n    assert!(wo007_report::ok(), \"{{report}}\");\n}}\n"
        ),
    );
    repo
}

const REPORT_FIX: &str = "<<<<<<< SEARCH\n    false\n=======\n    true\n>>>>>>> REPLACE";

/// PROOF-003 case S11: a compared text was cut after twelve lines, before the line that differed.
#[test]
fn s2_a_failure_of_sixty_lines_is_shown_whole() {
    let repo = report_repo(60);
    let mock = mock_model(&[REPORT_FIX]);
    let run = repo.takt(&mock, 180, &LOOP_ARGS, &[]);
    assert_eq!(run.code, 0, "{}", tail(&run.out));
    let first = &mock.tick_prompts()[0];
    for line in [
        "report line 001 of many",
        "report line 013 of many",
        "report line 045 of many",
        "report line 060 of many",
    ] {
        assert!(
            first.contains(line),
            "the failure text was cut: `{line}` is missing"
        );
    }
}

#[test]
fn s2_a_very_long_failure_keeps_its_start_and_its_end() {
    let repo = report_repo(400);
    let mock = mock_model(&[REPORT_FIX]);
    let run = repo.takt(&mock, 180, &LOOP_ARGS, &[]);
    assert_eq!(run.code, 0, "{}", tail(&run.out));
    let first = &mock.tick_prompts()[0];
    assert!(
        first.contains("report line 001 of many") && first.contains("report line 050 of many"),
        "the start is kept"
    );
    assert!(
        first.contains("report line 400 of many") && first.contains("report line 300 of many"),
        "the end is kept"
    );
    assert!(
        !first.contains("report line 200 of many"),
        "400 lines are not shown whole"
    );
    assert!(
        first.contains("left out"),
        "the request says that lines were left out"
    );
}

// ---------------------------------------------------------------------------------------------
// SEE 3 - a state that was tried is not tried again
// ---------------------------------------------------------------------------------------------

const DOUBLE_SRC: &str = "pub fn double(x: i32) -> i32 {
    todo!()
}

#[cfg(test)]
mod tests {
    #[test]
    fn doubles() {
        assert_eq!(super::double(21), 42);
    }
}
";

fn edit(from: &str, to: &str) -> String {
    format!("<<<<<<< SEARCH\n    {from}\n=======\n    {to}\n>>>>>>> REPLACE")
}

/// PROOF-003: in one run the same plan came back in 12 of 40 ticks, and each time the tests ran.
#[test]
fn s3_a_candidate_that_leads_back_to_a_tried_state_is_refused() {
    let repo = Repo::new("wo007_double");
    repo.file("src/lib.rs", DOUBLE_SRC);
    // tick 1: x + 1 (red, kept). tick 2: x + 2 (red, kept). Answer 3 leads back to the state of
    // tick 1. Answer 4 turns the draft of tick 2 into the fix.
    let (a, b, c, d) = (
        edit("todo!()", "x + 1"),
        edit("x + 1", "x + 2"),
        edit("x + 2", "x + 1"),
        edit("x + 2", "x * 2"),
    );
    let mock = mock_model(&[&a, &b, &c, &d]);
    let run = repo.takt(
        &mock,
        180,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement double",
            "--apply",
            "--max-ticks",
            "8",
        ],
        &[],
    );
    assert!(run.out.contains("REJECTED repeat"), "{}", tail(&run.out));
    assert_eq!(
        run.code,
        0,
        "a refused candidate leaves the draft as it is, so answer 4 applies\n{}",
        tail(&run.out)
    );
    assert_eq!(mock.calls.load(Ordering::SeqCst), 4);
    assert!(repo.read("src/lib.rs").contains("x * 2"));
    let prompts = mock.tick_prompts();
    assert!(
        prompts[3].to_lowercase().contains("tried"),
        "the next request says that the candidate had been tried"
    );
}

// ---------------------------------------------------------------------------------------------
// LOOK - the model may ask before it edits
// ---------------------------------------------------------------------------------------------

fn look_repo() -> Repo {
    let repo = shop_repo();
    let mut big = String::new();
    for i in 1..=100 {
        big.push_str(&format!("// big line {i:04}\n"));
    }
    repo.file(
        "docs/rules.txt",
        "RULE-MARKER-5512: the price includes 20% VAT\n",
    )
    .file("src/big.rs", &big)
    .file(
        "src/deep/place.rs",
        "// not part of the crate\n\nconst NEEDLE: &str = \"NEEDLE-88\";\n",
    );
    repo
}

#[test]
fn k1_a_look_is_answered_and_is_not_a_tick() {
    let repo = look_repo();
    let mock = mock_model(&[
        "LOOK: read docs/rules.txt\nLOOK: read src/big.rs 40-60",
        PRICE_FIX,
    ]);
    let run = repo.takt(&mock, 180, &LOOP_ARGS, &[]);
    assert_eq!(run.code, 0, "{}", tail(&run.out));
    assert_eq!(mock.calls.load(Ordering::SeqCst), 2);
    assert!(
        run.out.contains("CONVERGED in 1 tick"),
        "a look is not a tick\n{}",
        tail(&run.out)
    );
    let prompts = mock.tick_prompts();
    assert!(
        !prompts[0].contains("RULE-MARKER-5512"),
        "the fixture is wrong: the file is shown without being asked for"
    );
    assert!(
        prompts[1].contains("RULE-MARKER-5512"),
        "the file that was asked for is in the next request"
    );
    assert!(
        prompts[1].contains("big line 0040") && prompts[1].contains("big line 0060"),
        "the lines asked for are shown"
    );
    assert!(
        !prompts[1].contains("big line 0039") && !prompts[1].contains("big line 0061"),
        "and only those"
    );
}

#[test]
fn k2_a_search_names_file_and_line() {
    let repo = look_repo();
    let mock = mock_model(&["LOOK: find NEEDLE-88", PRICE_FIX]);
    let run = repo.takt(&mock, 180, &LOOP_ARGS, &[]);
    assert_eq!(run.code, 0, "{}", tail(&run.out));
    let prompts = mock.tick_prompts();
    assert!(
        prompts[1].contains("src/deep/place.rs:3"),
        "a match is given as path:line, with forward slashes"
    );
}

#[test]
fn k3_looking_has_a_budget() {
    let repo = look_repo();
    let before = repo.read("src/lib.rs");
    let mock = mock_model(&["LOOK: read docs/rules.txt"]);
    let mut args: Vec<&str> = LOOP_ARGS.to_vec();
    args.extend(["--max-looks", "2"]);
    let run = repo.takt(&mock, 180, &args, &[]);
    assert_eq!(run.code, 2, "{}", tail(&run.out));
    assert!(
        run.out.contains("REJECTED no-looks-left"),
        "{}",
        tail(&run.out)
    );
    let calls = mock.calls.load(Ordering::SeqCst);
    assert!(
        (3..=12).contains(&calls),
        "two looks, then a handful of refusals, then the end; saw {calls} model calls"
    );
    let last = last_not_converged(&run.out);
    assert!(
        last.to_lowercase().contains("stuck"),
        "the final line must say why the run stopped: {last:?}"
    );
    assert_eq!(repo.read("src/lib.rs"), before);
}

#[test]
fn k4_a_look_never_leaves_the_repository() {
    let repo = look_repo();
    let outside = repo.root.parent().unwrap().join("outside.txt");
    std::fs::write(&outside, "OUTSIDE-MARKER-9034\n").unwrap();
    let ask = format!(
        "LOOK: read ../outside.txt\nLOOK: read {}",
        outside.display()
    );
    let mock = mock_model(&[&ask, PRICE_FIX]);
    let run = repo.takt(&mock, 180, &LOOP_ARGS, &[]);
    assert_eq!(run.code, 0, "{}", tail(&run.out));
    let prompts = mock.tick_prompts();
    for (i, p) in prompts.iter().enumerate() {
        assert!(
            !p.contains("OUTSIDE-MARKER-9034"),
            "request {} carries a file from outside the repository",
            i + 1
        );
    }
    assert!(
        prompts[1].to_lowercase().contains("refused"),
        "the model is told that the look was refused"
    );
}

// ---------------------------------------------------------------------------------------------
// ASIDE - a test that ends the test process is not the model's task
// ---------------------------------------------------------------------------------------------

/// PROOF-003 case S05: another test of the same binary overflowed its stack and ended the process.
/// The loop never saw the failure of its own test and could not have reached green with any fix.
fn kill_repo() -> Repo {
    let repo = Repo::new("wo007_kill");
    repo.file("src/lib.rs", "pub fn double(x: i32) -> i32 {\n    x + 1\n}\n\npub fn one() -> i32 {\n    1\n}\n").file(
        "tests/goal.rs",
        "#[test]\nfn a_goal() {\n    assert_eq!(wo007_kill::double(21), 42, \"GOAL-DETAIL-4417\");\n}\n\n#[test]\nfn b_keeps() {\n    assert_eq!(wo007_kill::one(), 1);\n}\n\n#[test]\nfn z_kills_the_process() {\n    std::thread::sleep(std::time::Duration::from_millis(1500));\n    std::process::abort();\n}\n",
    );
    repo
}

#[test]
fn q1_a_test_that_ends_the_process_is_set_aside_and_named() {
    let repo = kill_repo();
    let fix = edit("x + 1", "x * 2");
    let mock = mock_model(&[&fix]);
    let run = repo.takt(&mock, 180, &LOOP_ARGS, &[]);
    assert_eq!(run.code, 0, "{}", tail(&run.out));
    assert!(run.out.contains("CONVERGED"), "{}", tail(&run.out));
    assert!(
        run.out
            .lines()
            .any(|l| l.contains("set aside") && l.contains("z_kills_the_process")),
        "the test that was left out is named:\n{}",
        tail(&run.out)
    );
    assert!(
        mock.tick_prompts()[0].contains("GOAL-DETAIL-4417"),
        "the model is shown the failure of its own test"
    );
    assert!(repo.read("src/lib.rs").contains("x * 2"));
}

#[test]
fn q2_setting_a_test_aside_does_not_make_a_wrong_fix_green() {
    let repo = kill_repo();
    let before = repo.read("src/lib.rs");
    let (a, b) = (edit("x + 1", "x + 3"), edit("x + 3", "x + 4"));
    let mock = mock_model(&[&a, &b, "PLAN: nothing more to try"]);
    let mut args: Vec<&str> = LOOP_ARGS.to_vec();
    args[9] = "3";
    let run = repo.takt(&mock, 180, &args, &[]);
    assert_eq!(run.code, 2, "{}", tail(&run.out));
    assert!(!run.out.contains("CONVERGED in"), "{}", tail(&run.out));
    assert_eq!(repo.read("src/lib.rs"), before);
}

/// When the ending of the process is all that is red, it is the task and nothing is set aside.
#[test]
fn q3_a_process_that_only_dies_is_the_task_itself() {
    let repo = Repo::new("wo007_abort");
    repo.file(
        "src/lib.rs",
        "pub fn check() -> i32 {\n    use std::io::Write;\n    let _ = std::io::stderr().write_all(b\"ABOUT-TO-ABORT-6620\\n\");\n    std::process::abort();\n}\n",
    )
    .file("tests/goal.rs", "#[test]\nfn only_test() {\n    assert_eq!(wo007_abort::check(), 7);\n}\n");
    let fix = "<<<<<<< SEARCH\n    std::process::abort();\n=======\n    7\n>>>>>>> REPLACE";
    let mock = mock_model(&[fix]);
    let run = repo.takt(&mock, 180, &LOOP_ARGS, &[]);
    assert_eq!(run.code, 0, "{}", tail(&run.out));
    assert!(!run.out.contains("set aside"), "{}", tail(&run.out));
    assert!(
        mock.tick_prompts()[0].contains("ABOUT-TO-ABORT-6620"),
        "the model is shown what the process wrote before it died"
    );
}

/// Change 1, from the review of `wo007-built`: with a filter in the oracle command the test was
/// left out by a part of its name, a second test went with it unnamed, and the run ended green
/// while that test was still red.
#[test]
fn q4_setting_aside_leaves_out_no_other_test() {
    let repo = Repo::new("wo007_sub");
    repo.file("src/lib.rs", "pub fn double(x: i32) -> i32 {\n    x + 1\n}\n\npub fn one() -> i32 {\n    1\n}\n").file(
        "tests/goal.rs",
        "#[test]\nfn a_goal() {\n    assert_eq!(wo007_sub::double(21), 42);\n}\n\n#[test]\nfn z_kills() {\n    std::thread::sleep(std::time::Duration::from_millis(1500));\n    std::process::abort();\n}\n\n#[test]\nfn z_kills_not_at_all() {\n    assert_eq!(wo007_sub::one(), 2);\n}\n",
    );
    let fix = edit("x + 1", "x * 2");
    let mock = mock_model(&[&fix, "PLAN: nothing more to try"]);
    let mut args: Vec<&str> = LOOP_ARGS.to_vec();
    args[6] = "cargo test --test goal -- a_goal z_kills";
    args[9] = "2";
    let run = repo.takt(&mock, 180, &args, &[]);
    assert_eq!(
        run.code,
        2,
        "`z_kills_not_at_all` never ended the process and is still red:\n{}",
        tail(&run.out)
    );
    assert!(!run.out.contains("CONVERGED in"), "{}", tail(&run.out));
}

// ---------------------------------------------------------------------------------------------
// Change 2 - from the 90 runs of `wo007-c1` on S1-DEV
// ---------------------------------------------------------------------------------------------

/// S1-DEV: 189 of 207 `read` requests gave lines as `[130-160]`, as the system text showed them,
/// and were answered `file not found`; 11 searches put their text in quotes and found nothing.
#[test]
fn k5_a_look_is_understood_as_the_model_writes_it() {
    let repo = look_repo();
    let mock = mock_model(&[
        "LOOK: read src/big.rs [40-60]\nLOOK: find \"RULE-MARKER-5512\"",
        PRICE_FIX,
    ]);
    let run = repo.takt(&mock, 180, &LOOP_ARGS, &[]);
    assert_eq!(run.code, 0, "{}", tail(&run.out));
    let prompts = mock.tick_prompts();
    assert!(
        prompts[1].contains("big line 0040") && prompts[1].contains("big line 0060"),
        "lines given in brackets are shown"
    );
    assert!(
        !prompts[1].contains("big line 0039") && !prompts[1].contains("big line 0061"),
        "and only those"
    );
    assert!(
        prompts[1].contains("docs/rules.txt:1"),
        "a text in quotes is searched for without them"
    );
}

/// The system text showed the form with placeholders and brackets, and the model copied it.
#[test]
fn k6_the_request_shows_looks_by_example() {
    let repo = look_repo();
    let mock = mock_model(&[PRICE_FIX]);
    let run = repo.takt(&mock, 180, &LOOP_ARGS, &[]);
    assert_eq!(run.code, 0, "{}", tail(&run.out));
    let first = &mock.tick_prompts()[0];
    assert!(
        first.contains("LOOK: read src/lib.rs") && first.contains("LOOK: find "),
        "the request shows how to look, with the file in scope as the example"
    );
    for no in ["[FROM-TO]", "PATH [", "LOOK: find TEXT", "LOOK: read PATH"] {
        assert!(
            !first.contains(no),
            "the request must not show `{no}`: the model copies it"
        );
    }
}

/// S1-DEV: in three runs a draft no longer compiled, the model took its change back eight times,
/// each time it was refused as a repeat of the start, and the run ended there.
#[test]
fn s5_going_back_to_where_the_draft_started_is_not_a_repeat() {
    let repo = Repo::new("wo007_back");
    repo.file(
        "src/lib.rs",
        "pub fn double(x: i32) -> i32 {\n    x + 1\n}\n",
    )
    .file(
        "tests/goal.rs",
        "#[test]\nfn a_goal() {\n    assert_eq!(wo007_back::double(21), 42);\n}\n",
    );
    // Answer 1 no longer compiles (a name that does not exist). Answer 2 takes it back. Answer 3 is
    // the fix, written against the text as it was at the start.
    let (breaks, back, fix) = (
        edit("x + 1", "x + missing_name"),
        edit("x + missing_name", "x + 1"),
        edit("x + 1", "x * 2"),
    );
    let mock = mock_model(&[&breaks, &back, &fix]);
    let run = repo.takt(&mock, 180, &LOOP_ARGS, &[]);
    assert!(
        !run.out.contains("REJECTED repeat"),
        "taking a change back is not a repeat:\n{}",
        tail(&run.out)
    );
    assert_eq!(run.code, 0, "{}", tail(&run.out));
    assert_eq!(mock.calls.load(Ordering::SeqCst), 3);
    assert!(repo.read("src/lib.rs").contains("x * 2"));
}

/// S1-DEV, case S05: the guard held three test binaries that are no libtest binaries and cannot be
/// listed. Change 1 then set nothing aside, and the case stayed lost in all three runs.
#[test]
fn q5_a_guard_that_cannot_be_listed_does_not_stop_setting_aside() {
    let repo = kill_repo();
    repo.file(
        "Cargo.toml",
        "[package]\nname = \"wo007_kill\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[test]]\nname = \"custom\"\nharness = false\n",
    )
    .file("tests/custom.rs", "fn main() {\n    println!(\"custom harness: 1 check, ok\");\n}\n");
    let fix = edit("x + 1", "x * 2");
    let mock = mock_model(&[&fix]);
    let mut args: Vec<&str> = LOOP_ARGS.to_vec();
    args.extend(["--guard", "cargo test --tests"]);
    let run = repo.takt(&mock, 180, &args, &[]);
    assert_eq!(run.code, 0, "{}", tail(&run.out));
    assert!(run.out.contains("CONVERGED"), "{}", tail(&run.out));
    assert!(
        run.out
            .lines()
            .any(|l| l.contains("set aside") && l.contains("z_kills_the_process")),
        "the test is set aside in the oracle, and named:\n{}",
        tail(&run.out)
    );
    assert!(repo.read("src/lib.rs").contains("x * 2"));
}

/// PROOF-003 and S1-DEV, case S27: a change passed its test in the loop and failed the same test
/// for the judge, because the result hung on the order of a hash map. Two runs of ninety, twice.
#[test]
fn g1_green_is_said_after_the_oracle_was_green_twice() {
    let mark = std::env::temp_dir().join(format!(
        "wo007-g1-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&mark);
    let repo = Repo::new("wo007_twice");
    // With the fix the test passes when it is run for the first time, and fails from then on.
    repo.file("src/lib.rs", "pub fn double(x: i32) -> i32 {\n    x + 1\n}\n").file(
        "tests/goal.rs",
        &format!(
            "#[test]\nfn a_goal() {{\n    assert_eq!(wo007_twice::double(21), 42);\n    let mark = std::path::Path::new({:?});\n    assert!(!mark.exists(), \"SECOND-RUN-7731\");\n    std::fs::write(mark, \"x\").unwrap();\n}}\n",
            mark.to_string_lossy()
        ),
    );
    let fix = edit("x + 1", "x * 2");
    let mock = mock_model(&[&fix, "PLAN: nothing more to try"]);
    let mut args: Vec<&str> = LOOP_ARGS.to_vec();
    args[9] = "3";
    let run = repo.takt(&mock, 180, &args, &[]);
    let _ = std::fs::remove_file(&mark);
    assert_eq!(
        run.code,
        2,
        "green once and red once is not green:\n{}",
        tail(&run.out)
    );
    assert!(!run.out.contains("CONVERGED in"), "{}", tail(&run.out));
}
