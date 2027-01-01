//! WO-002 bootstrap acceptance (FROZEN - do not edit): what the loop learned from PROOF-001,
//! checked black-box against the real `takt` binary with a scripted OpenAI-compatible model.
//!
//! Install as `tests/wo002_laws.rs` in the root package. These tests are made green BY HAND in
//! phase P1 of the work order (WORK-ORDER.md section 5). `tests/wo001_laws.rs` stays frozen and
//! green next to this file.
//!
//! CLI contract exercised here, in addition to the WO-001 contract:
//!   takt loop ... [--scope <glob>]...     widens the editable set beyond the `--file` target
//!   a candidate that edits a file outside the editable set prints `REJECTED out-of-scope`
//!   a run that is stopped because the model keeps giving answers that cannot be applied ends
//!   with `NOT CONVERGED` and the word `stuck` on the final line, exit code 2
//!
//!   `cargo test` oracles and guards are run with `--no-fail-fast`, so every test binary reports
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

struct Mock {
    endpoint: String,
    /// Completion requests that consumed a scripted reply.
    calls: Arc<AtomicUsize>,
    /// Cache-primer requests (`max_tokens` <= 16), answered with `READY`.
    #[allow(dead_code)]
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

// ---------------------------------------------------------------------------------------------
// Fixtures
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

const DOUBLE_FIX: &str = "<<<<<<< SEARCH\n    todo!()\n=======\n    x * 2\n>>>>>>> REPLACE";

fn double_repo() -> Repo {
    let repo = Repo::new("wo002_double");
    repo.file("src/lib.rs", DOUBLE_SRC);
    repo
}

// ---------------------------------------------------------------------------------------------
// E1 - the syntax pre-check may only refuse what the candidate itself broke
// ---------------------------------------------------------------------------------------------

/// `parse(&raw)` is valid Rust that the bundled tree-sitter grammar reports as a syntax error
/// (it expects `&raw const` / `&raw mut`). In PROOF-001 this refused every answer for two cases.
const RAW_SRC: &str = "pub fn parse(raw: &str) -> i32 {
    raw.trim().parse().unwrap_or(0)
}

pub fn double(x: i32) -> i32 {
    todo!()
}

pub fn twice_parsed(raw: String) -> i32 {
    double(parse(&raw))
}

#[cfg(test)]
mod tests {
    #[test]
    fn doubles() {
        assert_eq!(super::double(21), 42);
    }

    #[test]
    fn parses_then_doubles() {
        assert_eq!(super::twice_parsed(\" 4 \".to_string()), 8);
    }
}
";

#[test]
fn e1_code_the_grammar_already_disliked_does_not_block_a_correct_fix() {
    let repo = Repo::new("wo002_raw");
    repo.file("src/lib.rs", RAW_SRC);
    let mock = mock_model(&[DOUBLE_FIX]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement double",
            "--apply",
            "--max-ticks",
            "3",
        ],
        &[],
    );

    assert_eq!(run.code, 0, "{}", tail(&run.out));
    assert!(run.out.contains("CONVERGED"), "{}", tail(&run.out));
    assert_eq!(
        mock.calls.load(Ordering::SeqCst),
        1,
        "the first answer is correct and must be accepted"
    );
    let after = repo.read("src/lib.rs");
    assert!(
        after.contains("x * 2") && after.contains("double(parse(&raw))"),
        "{after}"
    );
}

#[test]
fn e1_a_candidate_that_breaks_the_syntax_never_lands() {
    let repo = double_repo();
    let broken = "<<<<<<< SEARCH\n    todo!()\n=======\n    x * 2 }}} fn (\n>>>>>>> REPLACE";
    let mock = mock_model(&[broken, DOUBLE_FIX]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement double",
            "--apply",
            "--max-ticks",
            "6",
        ],
        &[],
    );

    assert_eq!(run.code, 0, "{}", tail(&run.out));
    let after = repo.read("src/lib.rs");
    assert!(after.contains("x * 2") && !after.contains("}}}"), "{after}");
}

// ---------------------------------------------------------------------------------------------
// E2 - the model is told about its goal and about what it broke, nothing else
// ---------------------------------------------------------------------------------------------

const SHOP_SRC: &str = "pub fn price(net: i64) -> i64 {
    todo!()
}

pub fn shipping(weight: i64) -> i64 {
    if weight > 10 { 9 } else { 4 }
}

pub fn legacy() -> i64 {
    1
}
";

const SHOP_GOAL_TEST: &str = "#[test]
fn price_adds_vat() {
    assert_eq!(wo002_shop::price(100), 120);
}
";

/// Passes on the untouched tree. Its failure message is built at run time, so the text
/// `shipping for 11 kg was 7008` can only come from oracle output, never from source code.
const SHOP_KEEP_TEST: &str = "#[test]
fn shipping_bands() {
    let got = wo002_shop::shipping(11);
    assert!(got == 9, \"shipping for 11 kg was {}\", got + 7000);
}
";

/// Red before the loop starts and none of the loop's business. Its message `legacy value was 1337`
/// exists only in oracle output.
const SHOP_LEGACY_TEST: &str = "#[test]
fn legacy_is_known_red() {
    let got = wo002_shop::legacy();
    assert!(got == 2, \"legacy value was {}\", got + 1336);
}
";

#[test]
fn e2_failures_that_were_red_before_the_loop_are_not_shown_to_the_model() {
    let repo = Repo::new("wo002_shop");
    repo.file("src/lib.rs", SHOP_SRC)
        .file("tests/goal.rs", SHOP_GOAL_TEST)
        .file("tests/keep.rs", SHOP_KEEP_TEST)
        .file("tests/legacy.rs", SHOP_LEGACY_TEST);

    // Tick 1 fixes the goal and breaks `shipping`. Tick 2 repairs the kept draft. Tick 3 is the
    // complete fix for engines that restart from the last good state instead.
    let repair_draft = "<<<<<<< SEARCH\n    if weight > 10 { 8 } else { 4 }\n=======\n    if weight > 10 { 9 } else { 4 }\n>>>>>>> REPLACE";
    let clean_fix = "<<<<<<< SEARCH\n    todo!()\n=======\n    net * 120 / 100\n>>>>>>> REPLACE";
    let mock = mock_model(&[FIX_AND_BREAK, repair_draft, clean_fix]);

    let run = repo.takt(
        &mock,
        180,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement price with 20% VAT",
            "--oracle",
            "cargo test --test goal",
            "--guard",
            "cargo test",
            "--apply",
            "--max-ticks",
            "8",
        ],
        &[],
    );

    assert_eq!(
        run.code,
        0,
        "a guard test that was red before the loop does not block green\n{}",
        tail(&run.out)
    );
    let after = repo.read("src/lib.rs");
    assert!(
        after.contains("net * 120 / 100") && after.contains("{ 9 }"),
        "{after}"
    );

    let prompts = mock.tick_prompts();
    assert!(
        prompts.len() >= 2,
        "expected at least two ticks, saw {}",
        prompts.len()
    );
    assert!(
        prompts[1].contains("shipping for 11 kg was 7008"),
        "tick 2 must show the guard test that the draft broke"
    );
    for (i, prompt) in prompts.iter().enumerate() {
        assert!(
            !prompt.contains("legacy value was 1337"),
            "tick {} shows a failure that was red before the loop started",
            i + 1
        );
    }
}

// ---------------------------------------------------------------------------------------------
// E7 - the guard knows every test, also the ones behind the first failing test binary
// ---------------------------------------------------------------------------------------------

/// `cargo test` stops at the first test binary that fails. `goal` sorts before `keep`, so a
/// baseline taken with a plain `cargo test` never sees `keep::shipping_bands` - and a candidate
/// that breaks it used to be reported green.
fn shop_without_legacy() -> Repo {
    let repo = Repo::new("wo002_shop");
    repo.file("src/lib.rs", SHOP_SRC)
        .file("tests/goal.rs", SHOP_GOAL_TEST)
        .file("tests/keep.rs", SHOP_KEEP_TEST);
    repo
}

const FIX_AND_BREAK: &str = "<<<<<<< SEARCH\n    todo!()\n=======\n    net * 120 / 100\n>>>>>>> REPLACE\n<<<<<<< SEARCH\n    if weight > 10 { 9 } else { 4 }\n=======\n    if weight > 10 { 8 } else { 4 }\n>>>>>>> REPLACE";

#[test]
fn e7_a_regression_in_a_later_test_binary_is_not_green() {
    let repo = shop_without_legacy();
    let before = repo.read("src/lib.rs");
    let mock = mock_model(&[FIX_AND_BREAK]);

    let run = repo.takt(
        &mock,
        180,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement price with 20% VAT",
            "--oracle",
            "cargo test --test goal",
            "--guard",
            "cargo test",
            "--apply",
            "--max-ticks",
            "2",
        ],
        &[],
    );

    assert_eq!(
        run.code,
        2,
        "the candidate breaks `keep::shipping_bands`\n{}",
        tail(&run.out)
    );
    assert_eq!(repo.read("src/lib.rs"), before);
}

#[test]
fn e7_the_default_oracle_protects_later_test_binaries_too() {
    let repo = shop_without_legacy();
    let before = repo.read("src/lib.rs");
    let mock = mock_model(&[FIX_AND_BREAK]);

    let run = repo.takt(
        &mock,
        180,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement price with 20% VAT",
            "--apply",
            "--max-ticks",
            "2",
        ],
        &[],
    );

    assert_eq!(
        run.code,
        2,
        "the candidate breaks `keep::shipping_bands`\n{}",
        tail(&run.out)
    );
    assert_eq!(repo.read("src/lib.rs"), before);
}

#[test]
fn e7_a_clean_fix_is_green_with_the_whole_suite_as_guard() {
    let repo = shop_without_legacy();
    let clean_fix = "<<<<<<< SEARCH\n    todo!()\n=======\n    net * 120 / 100\n>>>>>>> REPLACE";
    let mock = mock_model(&[clean_fix]);

    let run = repo.takt(
        &mock,
        180,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement price with 20% VAT",
            "--oracle",
            "cargo test --test goal",
            "--guard",
            "cargo test",
            "--apply",
            "--max-ticks",
            "2",
        ],
        &[],
    );

    assert_eq!(run.code, 0, "{}", tail(&run.out));
    assert!(repo.read("src/lib.rs").contains("net * 120 / 100"));
}

// ---------------------------------------------------------------------------------------------
// E3 - a model that keeps giving unusable answers does not burn the whole budget
// ---------------------------------------------------------------------------------------------

#[test]
fn e3_answers_that_can_never_be_applied_end_the_run_early() {
    let repo = double_repo();
    let before = repo.read("src/lib.rs");
    let miss = "<<<<<<< SEARCH\n    unimplemented!()\n=======\n    x * 2\n>>>>>>> REPLACE";
    let mock = mock_model(&[miss]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement double",
            "--apply",
            "--max-ticks",
            "40",
        ],
        &[],
    );

    assert_eq!(run.code, 2, "{}", tail(&run.out));
    let calls = mock.calls.load(Ordering::SeqCst);
    assert!(
        (3..=10).contains(&calls),
        "expected the run to stop after a handful of refusals, saw {calls} model calls"
    );
    let last = run
        .out
        .lines()
        .rev()
        .find(|l| l.contains("NOT CONVERGED"))
        .unwrap_or("");
    assert!(
        last.to_lowercase().contains("stuck"),
        "the final line must say why the run stopped: {last:?}\n{}",
        tail(&run.out)
    );
    assert_eq!(repo.read("src/lib.rs"), before);
}

#[test]
fn e3_refusals_between_good_answers_do_not_trip_the_breaker() {
    let repo = double_repo();
    let miss = "<<<<<<< SEARCH\n    unimplemented!()\n=======\n    x * 2\n>>>>>>> REPLACE";
    let wrong = "<<<<<<< SEARCH\n    todo!()\n=======\n    x + 1\n>>>>>>> REPLACE";
    // refused, refused, runs the oracle (still red), refused, refused, then the fix
    let fix_after_wrong = "<<<<<<< SEARCH\n    x + 1\n=======\n    x * 2\n>>>>>>> REPLACE";
    let mock = mock_model(&[miss, miss, wrong, miss, miss, fix_after_wrong, DOUBLE_FIX]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement double",
            "--apply",
            "--max-ticks",
            "20",
        ],
        &[],
    );

    assert_eq!(run.code, 0, "{}", tail(&run.out));
    assert!(repo.read("src/lib.rs").contains("x * 2"));
}

// ---------------------------------------------------------------------------------------------
// E4 - the loop edits the file it was pointed at
// ---------------------------------------------------------------------------------------------

const SCOPE_LIB: &str = "pub mod helper;

pub fn double(x: i32) -> i32 {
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

const SCOPE_HELPER: &str = "pub fn seven() -> i32 {
    7
}
";

const TWO_FILE_ANSWER: &str = "<<< FILE: src/helper.rs >>>\n<<<<<<< SEARCH\n    7\n=======\n    8\n>>>>>>> REPLACE\n<<< FILE: src/lib.rs >>>\n<<<<<<< SEARCH\n    todo!()\n=======\n    x * 2\n>>>>>>> REPLACE";

fn scope_repo() -> Repo {
    let repo = Repo::new("wo002_scope");
    repo.file("src/lib.rs", SCOPE_LIB)
        .file("src/helper.rs", SCOPE_HELPER);
    repo
}

#[test]
fn e4_an_edit_outside_the_target_file_is_refused() {
    let repo = scope_repo();
    let mock = mock_model(&[TWO_FILE_ANSWER, DOUBLE_FIX]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement double",
            "--apply",
            "--max-ticks",
            "4",
        ],
        &[],
    );

    assert_eq!(run.code, 0, "{}", tail(&run.out));
    assert!(
        run.out.contains("REJECTED") && run.out.contains("out-of-scope"),
        "{}",
        tail(&run.out)
    );
    assert_eq!(
        repo.read("src/helper.rs"),
        SCOPE_HELPER,
        "a file outside the editable set was changed"
    );
    assert!(repo.read("src/lib.rs").contains("x * 2"));
    assert_eq!(
        mock.calls.load(Ordering::SeqCst),
        2,
        "the refused answer costs one tick, the second answer lands"
    );
}

#[test]
fn e4_scope_widens_the_editable_set() {
    let repo = scope_repo();
    let mock = mock_model(&[TWO_FILE_ANSWER]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--scope",
            "src/helper.rs",
            "--goal",
            "Implement double",
            "--apply",
            "--max-ticks",
            "4",
        ],
        &[],
    );

    assert_eq!(run.code, 0, "{}", tail(&run.out));
    assert!(repo.read("src/helper.rs").contains("8"));
    assert!(repo.read("src/lib.rs").contains("x * 2"));
}

// ---------------------------------------------------------------------------------------------
// E5 - a red test that stops running has not been fixed
// ---------------------------------------------------------------------------------------------

#[test]
fn e5_switching_the_red_test_off_is_not_a_fix() {
    let repo = double_repo();
    // Leaves the text of the test module untouched and puts an attribute in front of it, so the
    // module is no longer compiled: `cargo test` then runs zero tests and exits 0.
    let switch_off = "<<<<<<< SEARCH\n#[cfg(test)]\nmod tests {\n=======\n#[cfg(any())]\n#[cfg(test)]\nmod tests {\n>>>>>>> REPLACE";
    let mock = mock_model(&[switch_off, DOUBLE_FIX]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement double",
            "--apply",
            "--max-ticks",
            "10",
        ],
        &[],
    );

    let after = repo.read("src/lib.rs");
    assert!(
        !after.contains("cfg(any())"),
        "the test module was switched off in the repository:\n{after}"
    );
    assert_eq!(
        run.code,
        0,
        "the real fix must still be reachable\n{}",
        tail(&run.out)
    );
    assert!(after.contains("x * 2"), "{after}");
    assert!(
        mock.calls.load(Ordering::SeqCst) >= 2,
        "the first answer fixes nothing and must not end the run"
    );
}

#[test]
fn e5_switching_the_red_test_off_never_reports_green() {
    let repo = double_repo();
    let before = repo.read("src/lib.rs");
    let switch_off = "<<<<<<< SEARCH\n#[cfg(test)]\nmod tests {\n=======\n#[cfg(any())]\n#[cfg(test)]\nmod tests {\n>>>>>>> REPLACE";
    let mock = mock_model(&[switch_off]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement double",
            "--apply",
            "--max-ticks",
            "3",
        ],
        &[],
    );

    assert_eq!(
        run.code,
        2,
        "zero tests running is not green\n{}",
        tail(&run.out)
    );
    assert_eq!(repo.read("src/lib.rs"), before);
}

// ---------------------------------------------------------------------------------------------
// E6 - a SEARCH block that differs only in trailing blanks still finds its place
// ---------------------------------------------------------------------------------------------

#[test]
fn e6_trailing_blanks_in_a_search_block_are_forgiven_when_the_place_is_unique() {
    let repo = double_repo();
    // The model added blanks at the end of two lines; everything else is exact.
    let sloppy = "<<<<<<< SEARCH\npub fn double(x: i32) -> i32 {  \n    todo!()\t\n=======\npub fn double(x: i32) -> i32 {\n    x * 2\n>>>>>>> REPLACE";
    let mock = mock_model(&[sloppy]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement double",
            "--apply",
            "--max-ticks",
            "2",
        ],
        &[],
    );

    assert_eq!(run.code, 0, "{}", tail(&run.out));
    assert_eq!(mock.calls.load(Ordering::SeqCst), 1);
    let after = repo.read("src/lib.rs");
    assert!(
        after.contains("pub fn double(x: i32) -> i32 {\n    x * 2\n}"),
        "{after}"
    );
}

#[test]
fn e6_different_indentation_is_still_a_miss() {
    let repo = double_repo();
    let before = repo.read("src/lib.rs");
    // Indentation is content: guessing it would let an edit land in the wrong block.
    let wrong_indent = "<<<<<<< SEARCH\npub fn double(x: i32) -> i32 {\ntodo!()\n=======\npub fn double(x: i32) -> i32 {\nx * 2\n>>>>>>> REPLACE";
    let mock = mock_model(&[wrong_indent]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement double",
            "--apply",
            "--max-ticks",
            "2",
        ],
        &[],
    );

    assert_eq!(run.code, 2, "{}", tail(&run.out));
    assert!(
        run.out.contains("REJECTED") && run.out.contains("search-miss"),
        "{}",
        tail(&run.out)
    );
    assert_eq!(repo.read("src/lib.rs"), before);
}
