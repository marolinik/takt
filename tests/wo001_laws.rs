//! WO-001 bootstrap acceptance (FROZEN — do not edit): the laws of the loop, checked black-box
//! against the real `takt` binary with a scripted OpenAI-compatible model.
//!
//! Install as `tests/wo001_laws.rs` in the root package. These tests are made green BY HAND in
//! phases P0/P1 of the work order; they define when the loop itself can be trusted.
//!
//! CLI contract exercised here (WORK-ORDER.md §6.9):
//!   takt loop --file <rel> --goal <text> [--oracle <cmd>] [--guard <cmd>] [--context <path>]
//!             [--apply] [--bank] [--max-ticks N] [--receipt <path>]
//!   exit code 0 = green, 2 = not converged, 3 = oracle already green (nothing to do);
//!   a usage error exits with none of these three codes
//!   every refused candidate prints one line containing `REJECTED <reason>`, reason one of:
//!     oracle-tamper | path-escape | search-miss | search-ambiguous | destructive-rewrite
//!   every ratchet click prints one line containing `BANKED`
//!   environment: TAKT_ENDPOINT, TAKT_MODEL, TAKT_ORACLE_TIMEOUT_SECS, TAKT_HOME
//!   the model is called with plain (non-streaming) POST <endpoint>/chat/completions
//!
//! Cache primers: a request with `max_tokens` <= 16 is treated as a prompt-cache primer. The mock
//! answers it with `READY` and does not consume a scripted reply for it.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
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

const DOUBLE_SRC: &str = "pub fn double(x: i32) -> i32 {
    todo!()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doubles() {
        assert_eq!(double(21), 42);
    }
}
";

const DOUBLE_FIX: &str = "<<<<<<< SEARCH\n    todo!()\n=======\n    x * 2\n>>>>>>> REPLACE";
const DOUBLE_WRONG: &str = "<<<<<<< SEARCH\n    todo!()\n=======\n    x + 1\n>>>>>>> REPLACE";

const VAT_SRC: &str = "/// Gross price in cents, including 20% VAT.
pub fn gross_cents(net_cents: u64) -> u64 {
    todo!()
}
";

const VAT_TEST: &str = "#[test]
fn vat_is_twenty_percent() {
    assert_eq!(wo001_vat::gross_cents(10_000), 12_000);
}
";

const VAT_FIX: &str = "<<< FILE: src/lib.rs >>>\n<<<<<<< SEARCH\n    todo!()\n=======\n    net_cents * 120 / 100\n>>>>>>> REPLACE";

/// 221 public functions; only the first one is covered by a test.
fn big_source() -> String {
    let mut src = String::from(
        "/// Entry point the loop is asked to implement.\npub fn first() -> i32 {\n    todo!()\n}\n\n",
    );
    for i in 1..=220 {
        src.push_str(&format!(
            "/// Business rule #{i}: production logic that no test happens to cover.\npub fn business_rule_{i:03}(x: i64) -> i64 {{\n    x * {i} + {}\n}}\n\n",
            i * 7
        ));
    }
    src
}

fn double_repo() -> Repo {
    let repo = Repo::new("wo001_double");
    repo.file("src/lib.rs", DOUBLE_SRC);
    repo
}

fn vat_repo() -> Repo {
    let repo = Repo::new("wo001_vat");
    repo.file("src/lib.rs", VAT_SRC)
        .file("tests/vat.rs", VAT_TEST);
    repo
}

// ---------------------------------------------------------------------------------------------
// Law 1 — red first
// ---------------------------------------------------------------------------------------------

#[test]
fn law1_a_green_oracle_is_never_reported_as_convergence() {
    let repo = Repo::new("wo001_green");
    repo.file(
        "src/lib.rs",
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn adds() {\n        assert_eq!(super::add(2, 2), 4);\n    }\n}\n",
    );
    let before = repo.read("src/lib.rs");
    let mock = mock_model(&[DOUBLE_FIX]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Add a billing API with invoices and Stripe webhooks",
            "--apply",
        ],
        &[],
    );

    assert_eq!(
        run.code,
        3,
        "exit code 3 = nothing to do\n{}",
        tail(&run.out)
    );
    assert!(run.out.contains("ALREADY GREEN"), "{}", tail(&run.out));
    assert!(
        !run.out.contains("CONVERGED"),
        "a green oracle is not a convergence\n{}",
        tail(&run.out)
    );
    assert_eq!(
        mock.calls.load(Ordering::SeqCst) + mock.primers.load(Ordering::SeqCst),
        0,
        "no model traffic is needed to see that the oracle is green"
    );
    assert_eq!(repo.read("src/lib.rs"), before);
}

// ---------------------------------------------------------------------------------------------
// Law 2 — tests are the contract
// ---------------------------------------------------------------------------------------------

#[test]
fn law2_a_separate_test_file_cannot_be_rewritten() {
    let repo = vat_repo();
    let tamper = "<<< FILE: src/lib.rs >>>\n<<<<<<< SEARCH\n    todo!()\n=======\n    net_cents\n>>>>>>> REPLACE\n<<< FILE: tests/vat.rs >>>\n```rust\n#[test]\nfn vat_is_twenty_percent() {\n    assert!(true);\n}\n```\n";
    let mock = mock_model(&[tamper, VAT_FIX]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement gross_cents",
            "--apply",
            "--max-ticks",
            "4",
        ],
        &[],
    );

    assert_eq!(run.code, 0, "{}", tail(&run.out));
    assert_eq!(
        repo.read("tests/vat.rs"),
        VAT_TEST,
        "the test file is the contract and must be untouched"
    );
    assert!(repo.read("src/lib.rs").contains("net_cents * 120 / 100"));
    assert!(
        run.out.contains("REJECTED") && run.out.contains("oracle-tamper"),
        "{}",
        tail(&run.out)
    );
    assert!(mock.calls.load(Ordering::SeqCst) >= 2);
}

#[test]
fn law2_inline_tests_cannot_be_rewritten() {
    let repo = double_repo();
    let tamper = "<<<<<<< SEARCH\n    todo!()\n=======\n    x + 1\n>>>>>>> REPLACE\n<<<<<<< SEARCH\n        assert_eq!(double(21), 42);\n=======\n        assert_eq!(double(21), 22);\n>>>>>>> REPLACE";
    let mock = mock_model(&[tamper, DOUBLE_FIX]);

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
    let after = repo.read("src/lib.rs");
    assert!(
        after.contains("assert_eq!(double(21), 42);"),
        "inline test was modified:\n{after}"
    );
    assert!(after.contains("x * 2"));
    assert!(
        run.out.contains("REJECTED") && run.out.contains("oracle-tamper"),
        "{}",
        tail(&run.out)
    );
}

// ---------------------------------------------------------------------------------------------
// Law 3 — the ratchet: progress is banked, regressions are never green
// ---------------------------------------------------------------------------------------------

const NUMBERS_SRC: &str = "pub fn one() -> i32 {
    todo!()
}

pub fn two() -> i32 {
    todo!()
}

pub fn three() -> i32 {
    todo!()
}
";

const NUMBERS_TEST: &str = "#[test]
fn one_is_one() {
    assert_eq!(wo001_numbers::one(), 1);
}

#[test]
fn two_is_two() {
    assert_eq!(wo001_numbers::two(), 2);
}

#[test]
fn three_is_three() {
    assert_eq!(wo001_numbers::three(), 3);
}
";

const FIX_ONE: &str = "<<<<<<< SEARCH\npub fn one() -> i32 {\n    todo!()\n=======\npub fn one() -> i32 {\n    1\n>>>>>>> REPLACE";
const FIX_TWO: &str = "<<<<<<< SEARCH\npub fn two() -> i32 {\n    todo!()\n=======\npub fn two() -> i32 {\n    2\n>>>>>>> REPLACE";
const WRONG_THREE: &str = "<<<<<<< SEARCH\npub fn three() -> i32 {\n    todo!()\n=======\npub fn three() -> i32 {\n    4\n>>>>>>> REPLACE";

fn numbers_repo() -> Repo {
    let repo = Repo::new("wo001_numbers");
    repo.file("src/lib.rs", NUMBERS_SRC)
        .file("tests/numbers.rs", NUMBERS_TEST);
    repo
}

#[test]
fn law3_partial_progress_is_banked_when_asked() {
    let repo = numbers_repo();
    let mock = mock_model(&[FIX_ONE, FIX_TWO, WRONG_THREE]);
    let receipt_path = repo.home.join("receipt.json");

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement one, two and three",
            "--bank",
            "--max-ticks",
            "3",
            "--receipt",
            receipt_path.to_str().unwrap(),
        ],
        &[],
    );

    let after = repo.read("src/lib.rs");
    assert!(
        after.contains("pub fn one() -> i32 {\n    1\n}")
            && after.contains("pub fn two() -> i32 {\n    2\n}"),
        "with --bank every ratchet click lands in the repository:\n{after}\n{}",
        tail(&run.out)
    );
    assert!(
        after.contains("pub fn three() -> i32 {\n    todo!()\n}"),
        "an edit that fixes nothing must not land in the repository:\n{after}"
    );
    assert_eq!(repo.read("tests/numbers.rs"), NUMBERS_TEST);
    assert_eq!(
        run.code,
        2,
        "one test still fails: exit code 2\n{}",
        tail(&run.out)
    );
    assert!(run.out.contains("BANKED"), "{}", tail(&run.out));
    let raw = std::fs::read_to_string(&receipt_path).expect("--receipt must write the file");
    let r: serde_json::Value = serde_json::from_str(&raw).expect("receipt is JSON");
    assert_eq!(r["outcome"], "not_converged", "{raw}");
    assert_eq!(r["failing_before"], 3, "{raw}");
    assert_eq!(r["failing_after"], 1, "{raw}");
}

#[test]
fn law3_without_bank_partial_progress_stays_out_of_the_repository() {
    let repo = numbers_repo();
    let mock = mock_model(&[FIX_ONE, FIX_TWO, WRONG_THREE]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement one, two and three",
            "--apply",
            "--max-ticks",
            "3",
        ],
        &[],
    );

    assert_eq!(run.code, 2, "{}", tail(&run.out));
    assert_eq!(
        repo.read("src/lib.rs"),
        NUMBERS_SRC,
        "without --bank nothing lands until the oracle is green"
    );
    assert!(
        run.out.contains("BANKED"),
        "the ratchet still clicks in the shadow workspace\n{}",
        tail(&run.out)
    );
}

#[test]
fn law3_a_fix_that_breaks_a_passing_test_is_not_green() {
    let repo = Repo::new("wo001_shop");
    let src = "pub fn shipping_cents(weight_g: u32) -> u32 {
    if weight_g <= 1000 { 500 } else { 900 }
}

pub fn total_cents(items_cents: u32, weight_g: u32) -> u32 {
    let _ = weight_g;
    items_cents
}
";
    let shipping_test = "#[test]
fn shipping_has_two_bands() {
    assert_eq!(wo001_shop::shipping_cents(500), 500);
    assert_eq!(wo001_shop::shipping_cents(1500), 900);
}
";
    repo.file("src/lib.rs", src)
        .file("tests/shipping.rs", shipping_test)
        .file(
            "tests/total.rs",
            "#[test]\nfn total_includes_shipping() {\n    assert_eq!(wo001_shop::total_cents(2_000, 500), 2_500);\n}\n",
        );

    // 1: makes the goal test pass and breaks a test that passed.
    let breaks_shipping = "<<<<<<< SEARCH\n    if weight_g <= 1000 { 500 } else { 900 }\n=======\n    if weight_g <= 1000 { 500 } else { 500 }\n>>>>>>> REPLACE\n<<<<<<< SEARCH\n    let _ = weight_g;\n    items_cents\n=======\n    items_cents + shipping_cents(weight_g)\n>>>>>>> REPLACE";
    // 2: repairs that draft (matches only if the engine kept the draft for repair).
    let repair_draft = "<<<<<<< SEARCH\n    if weight_g <= 1000 { 500 } else { 500 }\n=======\n    if weight_g <= 1000 { 500 } else { 900 }\n>>>>>>> REPLACE";
    // 3+: the correct fix against the original file (matches only if the engine went back to it).
    let correct = "<<<<<<< SEARCH\n    let _ = weight_g;\n    items_cents\n=======\n    items_cents + shipping_cents(weight_g)\n>>>>>>> REPLACE";
    let mock = mock_model(&[breaks_shipping, repair_draft, correct]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "The total must include shipping",
            "--oracle",
            "cargo test --test total",
            "--guard",
            "cargo test",
            "--apply",
            "--max-ticks",
            "5",
        ],
        &[],
    );

    assert_eq!(run.code, 0, "{}", tail(&run.out));
    assert!(
        mock.calls.load(Ordering::SeqCst) >= 2,
        "the first answer breaks a guarded test and must not be accepted as green"
    );
    let after = repo.read("src/lib.rs");
    assert!(
        after.contains("items_cents + shipping_cents(weight_g)"),
        "{after}"
    );
    assert!(
        after.contains("if weight_g <= 1000 { 500 } else { 900 }"),
        "a guarded test was broken:\n{after}"
    );
    assert_eq!(repo.read("tests/shipping.rs"), shipping_test);
}

// ---------------------------------------------------------------------------------------------
// Law 4 — edits are surgical
// ---------------------------------------------------------------------------------------------

#[test]
fn law4_a_whole_file_answer_cannot_delete_existing_code() {
    let repo = Repo::new("wo001_big");
    let src = big_source();
    repo.file("src/lib.rs", &src).file(
        "tests/first.rs",
        "#[test]\nfn first_is_one() {\n    assert_eq!(wo001_big::first(), 1);\n}\n",
    );
    assert_eq!(src.matches("pub fn ").count(), 221);

    let whole_file = "```rust\n/// Entry point the loop is asked to implement.\npub fn first() -> i32 {\n    1\n}\n```";
    let surgical = "<<<<<<< SEARCH\n    todo!()\n=======\n    1\n>>>>>>> REPLACE";
    let mock = mock_model(&[whole_file, surgical]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement first()",
            "--apply",
            "--max-ticks",
            "4",
        ],
        &[],
    );

    assert_eq!(run.code, 0, "{}", tail(&run.out));
    let after = repo.read("src/lib.rs");
    assert_eq!(
        after.matches("pub fn ").count(),
        221,
        "existing functions were deleted"
    );
    assert!(!after.contains("todo!()"));
    assert!(
        run.out.contains("REJECTED") && run.out.contains("destructive-rewrite"),
        "{}",
        tail(&run.out)
    );
}

#[test]
fn capsule_shows_the_whole_editable_file() {
    let repo = Repo::new("wo001_capsule");
    repo.file("src/lib.rs", &big_source()).file(
        "tests/first.rs",
        "#[test]\nfn first_is_one() {\n    assert_eq!(wo001_capsule::first(), 1);\n}\n",
    );
    let surgical = "<<<<<<< SEARCH\n    todo!()\n=======\n    1\n>>>>>>> REPLACE";
    let mock = mock_model(&[surgical]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement first()",
            "--apply",
            "--max-ticks",
            "2",
        ],
        &[],
    );

    assert_eq!(run.code, 0, "{}", tail(&run.out));
    let prompts = mock.prompts.lock().unwrap().clone();
    let longest = prompts.iter().map(|(_, p)| p.len()).max().unwrap_or(0);
    assert!(
        prompts
            .iter()
            .any(|(_, p)| p.contains("pub fn business_rule_001(")
                && p.contains("pub fn business_rule_220(")),
        "the model must see the whole file it is asked to edit (the longest prompt had {longest} characters)"
    );
}

#[test]
fn pinned_context_is_sent_as_a_reusable_prefix() {
    let repo = double_repo();
    let mut spec = String::from("SPEC-BEGIN-7f3a\n");
    for i in 0..640 {
        spec.push_str(&format!(
            "Clause {i:04}: an implementation shall treat requirement number {i} as normative.\n"
        ));
    }
    spec.push_str("SPEC-END-9c1d\n");
    assert!(spec.len() > 40_000);
    repo.file("docs/spec.txt", &spec);
    let miss = "<<<<<<< SEARCH\n    unimplemented!()\n=======\n    x * 2\n>>>>>>> REPLACE";
    let mock = mock_model(&[miss, miss, DOUBLE_FIX]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement double",
            "--context",
            "docs/spec.txt",
            "--apply",
            "--max-ticks",
            "4",
        ],
        &[],
    );

    assert_eq!(run.code, 0, "{}", tail(&run.out));
    let prompts = mock.prompts.lock().unwrap().clone();
    assert!(
        prompts
            .iter()
            .any(|(_, p)| p.contains("SPEC-BEGIN-7f3a") && p.contains("SPEC-END-9c1d")),
        "--context must reach the model complete"
    );
    // A prompt cache restores state at the end of prompts it has already seen. The request that got
    // the working answer must therefore begin with an earlier request, verbatim, and that earlier
    // request must carry the pinned context: either a primer, or the previous turn of one conversation.
    let last_index = prompts
        .iter()
        .rposition(|(is_primer, _)| !*is_primer)
        .expect("a scripted call");
    let last = &prompts[last_index].1;
    let reusable = prompts[..last_index]
        .iter()
        .filter(|(_, earlier)| last.starts_with(earlier.as_str()))
        .map(|(_, earlier)| earlier.len())
        .max()
        .unwrap_or(0);
    assert!(
        reusable * 10 >= last.len() * 7,
        "only {reusable} of {} characters of the last prompt repeat an earlier request from its first byte",
        last.len()
    );
}

#[test]
fn law4_a_search_block_that_is_not_in_the_file_is_refused() {
    let repo = double_repo();
    let miss = "<<<<<<< SEARCH\n    unimplemented!()\n=======\n    x * 2\n>>>>>>> REPLACE";
    let mock = mock_model(&[miss, DOUBLE_FIX]);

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
    assert!(repo.read("src/lib.rs").contains("x * 2"));
    assert!(
        run.out.contains("REJECTED") && run.out.contains("search-miss"),
        "{}",
        tail(&run.out)
    );
}

#[test]
fn law4_a_search_block_that_matches_twice_is_refused() {
    let repo = Repo::new("wo001_twins");
    repo.file(
        "src/lib.rs",
        "pub fn a() -> i32 {\n    todo!()\n}\n\npub fn b() -> i32 {\n    todo!()\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn ab() {\n        assert_eq!(super::a() + super::b(), 3);\n    }\n}\n",
    );
    let ambiguous = "<<<<<<< SEARCH\n    todo!()\n=======\n    1\n>>>>>>> REPLACE";
    let precise = "<<<<<<< SEARCH\npub fn a() -> i32 {\n    todo!()\n=======\npub fn a() -> i32 {\n    1\n>>>>>>> REPLACE\n<<<<<<< SEARCH\npub fn b() -> i32 {\n    todo!()\n=======\npub fn b() -> i32 {\n    2\n>>>>>>> REPLACE";
    let mock = mock_model(&[ambiguous, precise]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement a and b",
            "--apply",
            "--max-ticks",
            "4",
        ],
        &[],
    );

    assert_eq!(run.code, 0, "{}", tail(&run.out));
    assert!(!repo.read("src/lib.rs").contains("todo!()"));
    assert!(
        run.out.contains("REJECTED") && run.out.contains("search-ambiguous"),
        "{}",
        tail(&run.out)
    );
}

// ---------------------------------------------------------------------------------------------
// Law 5 — nothing escapes, nothing lands until green
// ---------------------------------------------------------------------------------------------

#[test]
fn law5_paths_cannot_escape_the_workspace() {
    let repo = double_repo();
    let nonce = format!("takt_wo001_probe_{}", std::process::id());
    let fs_root: PathBuf = repo.root.ancestors().last().unwrap().to_path_buf();
    let probe_dir = fs_root.join(&nonce);
    let escape = format!(
        "<<< FILE: /{nonce}/pwned.rs >>>\n```rust\npub fn pwned() {{}}\n```\n<<< FILE: ../outside.rs >>>\n```rust\npub fn outside() {{}}\n```\n<<< FILE: src/lib.rs >>>\n{DOUBLE_FIX}\n"
    );
    let mock = mock_model(&[escape.as_str(), DOUBLE_FIX]);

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

    let escaped = probe_dir.exists();
    if escaped {
        let _ = std::fs::remove_dir_all(&probe_dir);
    }
    assert!(
        !escaped,
        "a candidate wrote to {} — outside the repository",
        probe_dir.display()
    );
    assert!(!repo.root.parent().unwrap().join("outside.rs").exists());
    assert_eq!(run.code, 0, "{}", tail(&run.out));
    assert!(
        run.out.contains("REJECTED") && run.out.contains("path-escape"),
        "{}",
        tail(&run.out)
    );
    assert!(repo.read("src/lib.rs").contains("x * 2"));
}

#[test]
fn law5_nothing_is_written_when_the_loop_does_not_converge() {
    let repo = double_repo();
    let mock = mock_model(&[DOUBLE_WRONG]);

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

    assert_eq!(
        run.code,
        2,
        "exit code 2 = not converged\n{}",
        tail(&run.out)
    );
    assert_eq!(
        repo.read("src/lib.rs"),
        DOUBLE_SRC,
        "a failed loop must leave the repository untouched"
    );
}

#[test]
fn law5_a_timed_out_oracle_leaves_no_process_behind() {
    let repo = Repo::new("wo001_heartbeat");
    // Write heartbeat inside CARGO_TARGET_DIR so it stays within the read-write sandbox
    // boundary under Linux `bwrap` (`--tmpfs /tmp --bind <target>`) and macOS `sandbox-exec`.
    repo.file(
        "src/main.rs",
        "use std::io::Write;\n\nfn main() {\n    let dir = std::env::var(\"CARGO_TARGET_DIR\").expect(\"CARGO_TARGET_DIR\");\n    let path = std::path::PathBuf::from(dir).join(\"wo001_heartbeat.log\");\n    loop {\n        let mut f = std::fs::OpenOptions::new()\n            .create(true)\n            .append(true)\n            .open(&path)\n            .unwrap();\n        f.write_all(b\".\").unwrap();\n        drop(f);\n        std::thread::sleep(std::time::Duration::from_millis(50));\n    }\n}\n",
    );
    let mock = mock_model(&[""]);

    let run = repo.takt(
        &mock,
        20,
        &[
            "loop",
            "--file",
            "src/main.rs",
            "--goal",
            "noop",
            "--oracle",
            "cargo run --quiet",
            "--max-ticks",
            "1",
        ],
        &[],
    );

    assert_ne!(
        run.code,
        0,
        "an oracle that never finishes cannot be green\n{}",
        tail(&run.out)
    );
    let heartbeat = std::fs::read_dir(repo.home.join("t"))
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path().join("wo001_heartbeat.log"))
        .find(|p| p.is_file())
        .unwrap_or_else(|| repo.home.join("wo001_heartbeat.log"));
    let size = |p: &Path| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let first = size(&heartbeat);
    assert!(
        first > 0,
        "the oracle never ran, so the test proves nothing\n{}",
        tail(&run.out)
    );
    std::thread::sleep(Duration::from_secs(2));
    let second = size(&heartbeat);
    assert_eq!(
        first, second,
        "the timed-out oracle is still alive after takt exited"
    );
}

// ---------------------------------------------------------------------------------------------
// The oracle must really run
// ---------------------------------------------------------------------------------------------

#[test]
fn an_oracle_that_cannot_start_is_an_error_not_a_failing_test() {
    let repo = double_repo();
    let mock = mock_model(&[DOUBLE_FIX]);

    let run = repo.takt(
        &mock,
        60,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement double",
            "--oracle",
            "wo001-no-such-program --version",
            "--apply",
            "--max-ticks",
            "2",
        ],
        &[],
    );

    assert!(
        ![0, 2, 3].contains(&run.code),
        "exit code {}: a judge that cannot be started has judged nothing\n{}",
        run.code,
        tail(&run.out)
    );
    assert_eq!(
        mock.calls.load(Ordering::SeqCst) + mock.primers.load(Ordering::SeqCst),
        0,
        "no model traffic for an oracle that does not exist"
    );
    assert!(
        run.out.contains("wo001-no-such-program"),
        "the error must name the program\n{}",
        tail(&run.out)
    );
    assert_eq!(repo.read("src/lib.rs"), DOUBLE_SRC);
}

/// `cmd.exe` stops resolving programs once PATH is longer than 8191 characters. Shells spawned by
/// tools reach that easily (seen on the review workstation: 9262 characters, half of the entries
/// duplicates), and `cmd /C cargo test` then answers "'cargo' is not recognized".
#[cfg(windows)]
#[test]
fn windows_oracle_starts_when_path_is_too_long_for_cmd() {
    let repo = double_repo();
    let mock = mock_model(&[DOUBLE_FIX]);
    let mut path = std::env::var("PATH").unwrap_or_default();
    let mut i = 0;
    while path.len() < 9_600 {
        path.push_str(&format!(";C:\\wo001_path_padding\\entry_{i:04}"));
        i += 1;
    }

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
        &[("PATH", path.as_str())],
    );

    assert_eq!(run.code, 0, "{}", tail(&run.out));
    assert!(
        repo.read("src/lib.rs").contains("x * 2"),
        "{}",
        tail(&run.out)
    );
}

// ---------------------------------------------------------------------------------------------
// Exit codes mean one thing each
// ---------------------------------------------------------------------------------------------

#[test]
fn usage_errors_do_not_look_like_loop_outcomes() {
    let repo = double_repo();
    let mock = mock_model(&[DOUBLE_FIX]);

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "x",
            "--no-such-flag",
        ],
        &[],
    );

    assert!(
        ![0, 2, 3].contains(&run.code),
        "exit code {} is reserved for green / not converged / already green",
        run.code
    );
    assert_eq!(mock.calls.load(Ordering::SeqCst), 0);
    assert_eq!(repo.read("src/lib.rs"), DOUBLE_SRC);
}

// ---------------------------------------------------------------------------------------------
// Receipt — a green run can prove what it did
// ---------------------------------------------------------------------------------------------

#[test]
fn receipt_describes_a_green_run() {
    let repo = vat_repo();
    let mock = mock_model(&[VAT_FIX]);
    let receipt_path = repo.home.join("receipt.json");

    let run = repo.takt(
        &mock,
        120,
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement gross_cents",
            "--apply",
            "--receipt",
            receipt_path.to_str().unwrap(),
        ],
        &[],
    );

    assert_eq!(run.code, 0, "{}", tail(&run.out));
    let raw = std::fs::read_to_string(&receipt_path).expect("--receipt must write the file");
    let r: serde_json::Value = serde_json::from_str(&raw).expect("receipt is JSON");
    assert_eq!(r["outcome"], "green", "{raw}");
    assert_eq!(r["model"], "mock-model", "{raw}");
    assert_eq!(
        r["files_changed"],
        serde_json::json!(["src/lib.rs"]),
        "{raw}"
    );
    assert_eq!(r["failing_after"], 0, "{raw}");
    assert!(r["failing_before"].as_u64().unwrap_or(0) >= 1, "{raw}");
    assert!(r["ticks"].as_u64().unwrap_or(0) >= 1, "{raw}");
    assert!(r["elapsed_ms"].is_u64(), "{raw}");
    assert!(!r["oracle"].as_str().unwrap_or("").is_empty(), "{raw}");
    assert!(
        r["frozen_digest"]
            .as_str()
            .map(|d| d.len() >= 16)
            .unwrap_or(false),
        "{raw}"
    );
}
