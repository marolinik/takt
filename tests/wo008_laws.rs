//! WO-008 laws (FROZEN - do not edit). Install as `tests/wo008_laws.rs` in the root package.
//! The law files of the earlier orders stay as they are and stay green.
//!
//! The change (work-orders/WO-008/SPEC-5.md is the full text): a program that dies is not accepted.
//!
//!   PROBE  `takt uat probe` makes calls from the visible cases of an acceptance-test file: every
//!          argument of every step replaced, one at a time, by each of sixteen hostile values; each
//!          value added as one more argument; and, where a step has standard input, each of six
//!          hostile inputs in its place. Nothing is expected of a call except that the program ends
//!          by itself: no panic, not ended by the system, an end within 5 seconds.
//!   BUILD  `takt build` probes the program before the verdict. Calls that die are shown to the
//!          builder for repair. A program that still dies is not accepted, whatever its tests say.
//!
//! As in the laws of WO-006: requests of `takt build` outside the inner loop start their system
//! message with `TAKT-BUILD-ROLE: <role>`; a `uat` request names its criterion on a line
//! `CRITERION: <id>`; the role `check` answers with one fenced block holding the whole src/main.rs;
//! requests of the inner loop carry no role line; the scaffold is `fn main() {\n    todo!()\n}\n`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------------------------
// Running things
// ---------------------------------------------------------------------------------------------

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Out {
    fn all(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }

    fn last_line(&self) -> String {
        self.stdout
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim()
            .to_string()
    }
}

fn run(cmd: &mut Command, secs: u64) -> Out {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn");
    let mut so = child.stdout.take().unwrap();
    let mut se = child.stderr.take().unwrap();
    let t_out = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = so.read_to_string(&mut s);
        s
    });
    let t_err = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = se.read_to_string(&mut s);
        s
    });
    let deadline = Instant::now() + Duration::from_secs(secs);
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
    let out = Out {
        code,
        stdout: t_out.join().unwrap_or_default(),
        stderr: t_err.join().unwrap_or_default(),
    };
    assert_ne!(
        code,
        -999,
        "did not finish within {secs} s:\n{}",
        tail(&out.all())
    );
    out
}

fn tail(s: &str) -> String {
    let lines: Vec<&str> = s.lines().collect();
    lines[lines.len().saturating_sub(40)..].join("\n")
}

fn takt() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_takt"));
    cmd.env("NO_COLOR", "1");
    cmd
}

/// Compiles a small program for the laws of the probe.
fn compiled(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.rs"));
    std::fs::write(&src, source).unwrap();
    let exe = dir.join(if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    });
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let built = run(
        Command::new(rustc).arg("-O").arg("-o").arg(&exe).arg(&src),
        300,
    );
    assert_eq!(
        built.code,
        0,
        "the program `{name}` did not compile:\n{}",
        built.all()
    );
    exe
}

fn json(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("not JSON ({e}):\n{}", tail(text)))
}

/// The argument lists of the calls a probe result lists, sorted.
fn died_args(result: &serde_json::Value) -> Vec<String> {
    let mut v: Vec<String> = result["calls"]
        .as_array()
        .expect("calls is a list")
        .iter()
        .map(|c| c["args"].to_string())
        .collect();
    v.sort();
    v
}

// ---------------------------------------------------------------------------------------------
// The programs
// ---------------------------------------------------------------------------------------------

/// Two of the sixteen hostile values are whole numbers too large for 32 bits.
const TOO_LONG: &str = "99999999999999999999";
const LAST_I64: &str = "9223372036854775807";

/// The body of `twice`. Where an argument is written in digits it is read with `unwrap()`: a number
/// too large for 32 bits is a panic.
const TWICE_DIES_BODY: &str = "    let args: Vec<String> = std::env::args().skip(1).collect();\n    let nums: Vec<u32> = args.iter().filter(|a| !a.is_empty() && a.bytes().all(|b| b.is_ascii_digit())).map(|a| a.parse().unwrap()).collect();\n    if args.len() != 1 || nums.len() != 1 || nums[0] > 1000 {\n        eprintln!(\"twice: bad number\");\n        std::process::exit(2);\n    }\n    println!(\"{}\", nums[0] * 2);";

const READ_DIES: &str = "a.parse().unwrap()";
const READ_SAFE: &str = "a.parse().unwrap_or(u32::MAX)";

fn twice_dies_body() -> String {
    TWICE_DIES_BODY.to_string()
}

fn twice_safe_body() -> String {
    assert!(TWICE_DIES_BODY.contains(READ_DIES));
    TWICE_DIES_BODY.replace(READ_DIES, READ_SAFE)
}

fn program(body: &str) -> String {
    format!("fn main() {{\n{body}\n}}\n")
}

/// Counts to its argument. For the last 64-bit number that does not end.
const COUNT_HANGS: &str = "fn main() {\n    let args: Vec<String> = std::env::args().skip(1).collect();\n    let n: u64 = match args.as_slice() {\n        [a] => a.parse().unwrap_or_else(|_| {\n            eprintln!(\"count: bad number\");\n            std::process::exit(2)\n        }),\n        _ => {\n            eprintln!(\"count: bad number\");\n            std::process::exit(2)\n        }\n    };\n    let mut i: u64 = 0;\n    while i < n {\n        i = std::hint::black_box(i + 1);\n    }\n    println!(\"{i}\");\n}\n";

/// Writes its input in upper case. Input that is not text is a panic.
const UPPER_DIES: &str = "use std::io::Read;\nfn main() {\n    let mut text = String::new();\n    std::io::stdin().read_to_string(&mut text).unwrap();\n    print!(\"{}\", text.to_uppercase());\n}\n";

const TWICE_UAT: &str = r#"{"format": "takt-uat/1", "program": "twice", "criteria": [
  {"id": "AC-1", "text": "twice N prints two times N."},
  {"id": "AC-2", "text": "Anything else is a bad number."}], "cases": [
  {"id": "AC-1.v1", "criterion": "AC-1", "sealed": false, "steps": [{"args": ["21"], "expect": {"exit": 0, "stdout": {"equals": "42\n"}}}]},
  {"id": "AC-2.v1", "criterion": "AC-2", "sealed": false, "steps": [{"args": ["abc"], "expect": {"exit": 2, "stderr": {"contains": ["bad number"]}}}]},
  {"id": "AC-2.s1", "criterion": "AC-2", "sealed": true, "steps": [{"args": ["SEALEDMARKa", "5"], "expect": {"exit": 2, "stderr": {"contains": ["bad number"]}}}]}]}"#;

const COUNT_UAT: &str = r#"{"format": "takt-uat/1", "program": "count", "criteria": [{"id": "AC-1", "text": "count N counts to N and prints it."}], "cases": [
  {"id": "AC-1.v1", "criterion": "AC-1", "sealed": false, "steps": [{"args": ["5"], "expect": {"exit": 0, "stdout": {"equals": "5\n"}}}]}]}"#;

const UPPER_UAT: &str = r#"{"format": "takt-uat/1", "program": "upper", "criteria": [{"id": "AC-1", "text": "upper writes its input in upper case."}], "cases": [
  {"id": "AC-1.v1", "criterion": "AC-1", "sealed": false, "steps": [{"args": [], "stdin": "hello\n", "expect": {"exit": 0, "stdout": {"equals": "HELLO\n"}}}]}]}"#;

/// The six calls made from the two visible cases of TWICE_UAT on which the dying `twice` dies.
fn six_calls() -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for k in [TOO_LONG, LAST_I64] {
        v.push(serde_json::json!([k]).to_string());
        v.push(serde_json::json!(["21", k]).to_string());
        v.push(serde_json::json!(["abc", k]).to_string());
    }
    v.sort();
    v
}

// ---------------------------------------------------------------------------------------------
// PROBE: the command
// ---------------------------------------------------------------------------------------------

#[test]
fn p1_the_probe_reports_the_calls_that_die_and_only_those() {
    let tmp = tempfile::tempdir().unwrap();
    let dies = compiled(tmp.path(), "twice_dies", &program(&twice_dies_body()));
    let safe = compiled(tmp.path(), "twice_safe", &program(&twice_safe_body()));
    let uat = tmp.path().join("twice.json");
    std::fs::write(&uat, TWICE_UAT).unwrap();

    // Two visible cases with one argument each: 16 values in its place (the same calls for both
    // cases, counted once) and 16 values after it for each case. 16 + 16 + 16 = 48 calls.
    let out = run(
        takt()
            .args(["uat", "probe", "--uat"])
            .arg(&uat)
            .arg("--program")
            .arg(&dies)
            .arg("--json"),
        120,
    );
    assert_eq!(
        out.code,
        1,
        "a call died, so the exit code is 1:\n{}",
        tail(&out.all())
    );
    let got = json(&out.stdout);
    assert_eq!(got["format"], "takt-probe/1");
    assert_eq!(got["planned"], 48, "{}", tail(&out.stdout));
    assert_eq!(got["ran"], 48);
    assert_eq!(got["died"], 6);
    assert_eq!(
        died_args(&got),
        six_calls(),
        "exactly the calls with a number too large for 32 bits"
    );
    for call in got["calls"].as_array().unwrap() {
        assert_eq!(call["how"], "panic", "{call}");
        assert!(
            call["said"].as_str().unwrap_or("").contains("panicked at"),
            "what the program said goes with the call: {call}"
        );
        assert!(
            call["from"] == "AC-1.v1" || call["from"] == "AC-2.v1",
            "calls are made from visible cases: {call}"
        );
        assert_eq!(call["step"], 1);
        assert!(
            call["stdin"].is_null(),
            "the step's own standard input: {call}"
        );
    }
    assert!(
        !out.stdout.contains("SEALEDMARK"),
        "nothing of a sealed case is in the result"
    );

    let text = run(
        takt()
            .args(["uat", "probe", "--uat"])
            .arg(&uat)
            .arg("--program")
            .arg(&dies),
        120,
    );
    assert_eq!(text.code, 1);
    assert_eq!(
        text.stdout.lines().next().unwrap_or("").trim(),
        "probe: 48 calls, 6 died",
        "{}",
        tail(&text.all())
    );
    assert!(
        text.stdout.contains(TOO_LONG),
        "the calls that died are shown:\n{}",
        tail(&text.stdout)
    );

    // With all cases: the sealed case has two arguments, 16 + 16 + 16 calls more, six of them die.
    let all = run(
        takt()
            .args(["uat", "probe", "--uat"])
            .arg(&uat)
            .arg("--program")
            .arg(&dies)
            .args(["--set", "all", "--json"]),
        120,
    );
    assert_eq!(all.code, 1);
    let got = json(&all.stdout);
    assert_eq!(got["planned"], 96);
    assert_eq!(got["died"], 12);

    let fine = run(
        takt()
            .args(["uat", "probe", "--uat"])
            .arg(&uat)
            .arg("--program")
            .arg(&safe)
            .arg("--json"),
        120,
    );
    assert_eq!(fine.code, 0, "no call died:\n{}", tail(&fine.all()));
    let got = json(&fine.stdout);
    assert_eq!(
        (
            got["planned"].clone(),
            got["ran"].clone(),
            got["died"].clone()
        ),
        (48.into(), 48.into(), 0.into())
    );
    assert_eq!(got["calls"].as_array().map(|c| c.len()), Some(0));

    let none = run(
        takt()
            .args(["uat", "probe", "--uat"])
            .arg(tmp.path().join("missing.json"))
            .arg("--program")
            .arg(&safe),
        60,
    );
    assert_eq!(none.code, 2, "a file that cannot be read is a wrong call");
}

#[test]
fn p2_a_call_that_does_not_end_has_died() {
    let tmp = tempfile::tempdir().unwrap();
    let exe = compiled(tmp.path(), "count", COUNT_HANGS);
    let uat = tmp.path().join("count.json");
    std::fs::write(&uat, COUNT_UAT).unwrap();

    let started = Instant::now();
    let out = run(
        takt()
            .args(["uat", "probe", "--uat"])
            .arg(&uat)
            .arg("--program")
            .arg(&exe)
            .arg("--json"),
        90,
    );
    assert_eq!(out.code, 1, "{}", tail(&out.all()));
    let got = json(&out.stdout);
    assert_eq!(got["planned"], 32);
    assert_eq!(got["died"], 1, "{}", tail(&out.stdout));
    assert_eq!(got["calls"][0]["how"], "timeout");
    assert_eq!(got["calls"][0]["args"], serde_json::json!([LAST_I64]));
    assert!(
        started.elapsed() >= Duration::from_secs(4),
        "a call has 5 seconds to end"
    );
    assert!(
        started.elapsed() < Duration::from_secs(60),
        "and not more: {:?}",
        started.elapsed()
    );
}

#[test]
fn p3_hostile_standard_input_is_part_of_the_probe() {
    let tmp = tempfile::tempdir().unwrap();
    let exe = compiled(tmp.path(), "upper", UPPER_DIES);
    let uat = tmp.path().join("upper.json");
    std::fs::write(&uat, UPPER_UAT).unwrap();

    // No argument to replace: 16 values as one more argument, and 6 inputs in place of the step's own.
    let out = run(
        takt()
            .args(["uat", "probe", "--uat"])
            .arg(&uat)
            .arg("--program")
            .arg(&exe)
            .arg("--json"),
        120,
    );
    assert_eq!(out.code, 1, "{}", tail(&out.all()));
    let got = json(&out.stdout);
    assert_eq!(got["planned"], 22);
    assert_eq!(got["died"], 1, "{}", tail(&out.stdout));
    let call = &got["calls"][0];
    assert_eq!(
        call["stdin"], "not-text",
        "the input that is not valid text, by its name: {call}"
    );
    assert_eq!(call["args"], serde_json::json!([]));
    assert_eq!(call["how"], "panic");
}

// ---------------------------------------------------------------------------------------------
// Scripted model, answering by role
// ---------------------------------------------------------------------------------------------

struct Model {
    endpoint: String,
    /// (role, text of all messages) of every chat completion, in arrival order.
    log: Arc<Mutex<Vec<(String, String)>>>,
}

impl Model {
    fn asked(&self, role: &str) -> usize {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|(r, _)| r == role)
            .count()
    }

    fn builder_requests(&self) -> Vec<String> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|(r, _)| r == "builder")
            .map(|(_, t)| t.clone())
            .collect()
    }
}

/// What the scripted model answers as builder: `first` to every request of the inner loop, except
/// that a request which shows a call with the number TOO_LONG gets `shown` when there is one.
#[derive(Clone)]
struct Script {
    first: String,
    shown: Option<String>,
}

fn model(script: Script) -> Model {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let log = Arc::new(Mutex::new(Vec::new()));
    let log_t = Arc::clone(&log);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let (log, script) = (Arc::clone(&log_t), script.clone());
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 16 * 1024];
                let (mut body_start, mut content_len) = (None, 0usize);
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
                let line = head.lines().next().unwrap_or("").to_string();
                let body = body_start
                    .map(|s| String::from_utf8_lossy(&buf[s..]).to_string())
                    .unwrap_or_default();
                let (status, payload) = if line.starts_with("POST")
                    && line.contains("/chat/completions")
                {
                    let request: serde_json::Value =
                        serde_json::from_str(&body).unwrap_or_default();
                    let texts: Vec<String> = request["messages"]
                        .as_array()
                        .map(|m| {
                            m.iter()
                                .filter_map(|x| x["content"].as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let all = texts.join("\n\n");
                    let first = texts
                        .first()
                        .and_then(|t| t.lines().next())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let primer = request["max_tokens"]
                        .as_u64()
                        .map(|n| n <= 16)
                        .unwrap_or(false);
                    let role = match first.strip_prefix("TAKT-BUILD-ROLE:") {
                        Some(r) => r.trim().to_string(),
                        None if primer => "primer".to_string(),
                        None => "builder".to_string(),
                    };
                    let criterion = all
                        .lines()
                        .find_map(|l| l.trim().strip_prefix("CRITERION:"))
                        .map(|c| c.trim().to_string())
                        .unwrap_or_default();
                    let reply = match role.as_str() {
                        "primer" => "READY".to_string(),
                        "questions" => QUESTIONS.to_string(),
                        "criteria" => CRITERIA.to_string(),
                        "uat" if criterion == "AC-1" => UAT_AC1.to_string(),
                        "uat" if criterion == "AC-2" => UAT_AC2.to_string(),
                        "plan" => PLAN.to_string(),
                        "check" => CHECK.to_string(),
                        "builder" => match &script.shown {
                            Some(shown) if all.contains(TOO_LONG) => shown.clone(),
                            _ => script.first.clone(),
                        },
                        _ => String::new(),
                    };
                    log.lock().unwrap().push((role, all));
                    let payload = serde_json::json!({
                        "id": "mock", "object": "chat.completion", "model": "mock-model",
                        "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": reply}}],
                        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
                    });
                    ("200 OK", payload.to_string())
                } else if line.starts_with("GET") && line.contains("/models") {
                    ("200 OK", serde_json::json!({"object": "list", "data": [{"id": "mock-model", "object": "model", "context_length": 131072}]}).to_string())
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
    Model { endpoint, log }
}

const SPEC: &str = "# twice\n\nA command-line program that doubles a whole number.\n\n- `twice N` prints two times N and a line break. N is written in digits and is at most 1000.\n- Anything else: `twice: bad number` on standard error, nothing on standard output, exit code 2.\n";

const QUESTIONS: &str =
    r#"{"questions": [{"id": "Q1", "text": "Is zero allowed?", "default": "Yes"}]}"#;

const CRITERIA: &str = r#"{"program": "twice", "criteria": [
  {"id": "AC-1", "text": "twice N prints two times N and ends with exit code 0."},
  {"id": "AC-2", "text": "Anything else: twice: bad number on standard error, exit code 2."}]}"#;

const UAT_AC1: &str = r#"{"cases": [
  {"id": "AC-1.v1", "criterion": "AC-1", "sealed": false, "steps": [{"args": ["21"], "expect": {"exit": 0, "stdout": {"equals": "42\n"}}}]},
  {"id": "AC-1.s1", "criterion": "AC-1", "sealed": true, "steps": [{"args": ["0"], "expect": {"exit": 0, "stdout": {"equals": "0\n"}}}]},
  {"id": "AC-1.s2", "criterion": "AC-1", "sealed": true, "steps": [{"args": ["1000"], "expect": {"exit": 0, "stdout": {"equals": "2000\n"}}}]}]}"#;

const UAT_AC2: &str = r#"{"cases": [
  {"id": "AC-2.v1", "criterion": "AC-2", "sealed": false, "steps": [{"args": ["abc"], "expect": {"exit": 2, "stderr": {"contains": ["twice: bad number"]}}}]},
  {"id": "AC-2.s1", "criterion": "AC-2", "sealed": true, "steps": [{"args": ["SEALEDMARKa", "5"], "expect": {"exit": 2, "stderr": {"contains": ["bad number"]}}}]},
  {"id": "AC-2.s2", "criterion": "AC-2", "sealed": true, "steps": [{"args": ["1001"], "expect": {"exit": 2, "stdout": {"equals": ""}}}]}]}"#;

const PLAN: &str = r#"{"steps": [
  {"id": "S1", "criteria": ["AC-1"], "goal": "Print two times the number."},
  {"id": "S2", "criteria": ["AC-2"], "goal": "Refuse anything else with twice: bad number and exit code 2."}]}"#;

/// A check program that does what the specification says and never dies.
const CHECK: &str = "```rust\n// CHECKMARK the plain version, only to check the tests\nfn main() {\n    let a: Vec<String> = std::env::args().skip(1).collect();\n    let n = if a.len() == 1 && !a[0].is_empty() && a[0].len() <= 4 && a[0].bytes().all(|b| b.is_ascii_digit()) { a[0].parse::<u32>().ok().filter(|n| *n <= 1000) } else { None };\n    match n {\n        Some(n) => println!(\"{}\", n * 2),\n        None => {\n            eprintln!(\"twice: bad number\");\n            std::process::exit(2);\n        }\n    }\n}\n```";

/// Turns the scaffold into the whole program.
fn whole(body: &str) -> String {
    format!("<<<<<<< SEARCH\n    todo!()\n=======\n{body}\n>>>>>>> REPLACE")
}

/// Changes the one line that reads a number, so that a number too large is a bad number.
fn repair() -> String {
    let line = TWICE_DIES_BODY
        .lines()
        .find(|l| l.contains(READ_DIES))
        .unwrap();
    format!(
        "<<<<<<< SEARCH\n{line}\n=======\n{}\n>>>>>>> REPLACE",
        line.replace(READ_DIES, READ_SAFE)
    )
}

fn settings(endpoint: &str) -> String {
    format!(
        "[general]\nsovereign = true\nmax_parallel_races = 1\n\n[gearbox.gear1_local]\nprovider = \"open_ai_compat\"\nendpoint = \"{endpoint}\"\nmodel = \"mock-model\"\n\n[web]\nenabled = false\n\n[git]\nshadow_refs = false\nauto_mine_scars = false\n"
    )
}

struct Site {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
}

impl Site {
    /// An empty folder with a specification, and a configuration that points at the scripted model.
    fn new(model: &Model) -> Site {
        let tmp = tempfile::tempdir().unwrap();
        let (root, home) = (tmp.path().join("twice"), tmp.path().join("takt-home"));
        std::fs::create_dir_all(root.join(".takt")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(root.join("spec.md"), SPEC).unwrap();
        std::fs::write(root.join(".takt/takt.toml"), settings(&model.endpoint)).unwrap();
        std::fs::write(
            root.join(".takt/policy.toml"),
            "[sandbox]\ntimeout_secs = 120\n",
        )
        .unwrap();
        Site {
            _tmp: tmp,
            root,
            home,
        }
    }

    fn build(&self, model: &Model) -> Out {
        run(
            takt()
                .current_dir(&self.root)
                .args(["build", "spec.md", "--auto"])
                .env("TAKT_ENDPOINT", &model.endpoint)
                .env("TAKT_MODEL", "mock-model")
                .env("TAKT_HOME", &self.home),
            900,
        )
    }

    fn record(&self) -> serde_json::Value {
        let id = std::fs::read_to_string(self.root.join(".takt/build/latest"))
            .expect(".takt/build/latest names the last build");
        let dir = self.root.join(".takt/build").join(id.trim());
        json(&std::fs::read_to_string(dir.join("build.json")).expect("build.json"))
    }

    fn built_program(&self) -> PathBuf {
        self.root
            .join("target/release")
            .join(if cfg!(windows) { "twice.exe" } else { "twice" })
    }
}

/// Nothing of a sealed case and nothing of the check program reaches the builder, with or without a probe.
fn nothing_sealed_reached_the_model(model: &Model) {
    for (role, text) in model.log.lock().unwrap().iter() {
        assert!(
            !text.contains("SEALEDMARK"),
            "a request of role `{role}` carries text of a sealed case"
        );
        if role == "builder" || role == "plan" {
            assert!(
                !text.contains("CHECKMARK"),
                "a request of role `{role}` carries text of the check program"
            );
        }
    }
}

fn all_criteria_passed(rec: &serde_json::Value) -> bool {
    let c = rec["criteria"].as_array().expect("criteria");
    c.len() == 2 && c.iter().all(|c| c["status"] == "passed")
}

// ---------------------------------------------------------------------------------------------
// BUILD: a program that dies is not accepted
// ---------------------------------------------------------------------------------------------

#[test]
fn d1_a_program_that_dies_is_not_accepted_though_it_passes_every_test() {
    // The builder writes the dying program and has nothing else to offer.
    let model = model(Script {
        first: whole(&twice_dies_body()),
        shown: None,
    });
    let site = Site::new(&model);
    let out = site.build(&model);
    assert_eq!(out.code, 2, "{}", tail(&out.all()));
    assert_eq!(
        out.last_line(),
        "NOT ACCEPTED 2/2 criteria, the program dies",
        "{}",
        tail(&out.stdout)
    );
    assert!(
        !out.stdout
            .lines()
            .any(|l| l.trim_start().starts_with("ACCEPTED")),
        "nothing may read as accepted"
    );
    assert!(
        out.stdout
            .lines()
            .any(|l| l.trim_start().starts_with("dies: twice ")
                && (l.contains(TOO_LONG) || l.contains(LAST_I64))),
        "a `dies:` line gives a call to try:\n{}",
        tail(&out.stdout)
    );
    nothing_sealed_reached_the_model(&model);

    let rec = site.record();
    assert_eq!(rec["verdict"]["accepted"], false);
    assert!(
        all_criteria_passed(&rec),
        "every case passes: the tests do not see the fault"
    );
    assert_eq!(rec["verdict"]["sealed"]["failed"], 0);
    assert!(
        rec["stop_reason"].as_str().unwrap_or("").contains("dies"),
        "the record says why: {}",
        rec["stop_reason"]
    );
    let probe = &rec["probe"];
    assert_eq!(
        probe["planned"], 48,
        "calls are made from the two visible cases only: {probe}"
    );
    assert_eq!(probe["ran"], 48);
    assert_eq!(probe["died_at_first"], 6);
    assert_eq!(probe["died"], 6);
    assert_eq!(died_args(probe), six_calls());
    assert!(
        probe["calls"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["how"] == "panic" && (c["from"] == "AC-1.v1" || c["from"] == "AC-2.v1"))
    );
    assert!(
        probe["repairs"].as_u64().unwrap_or(0) >= 1,
        "the builder was asked to repair before the build was refused"
    );
    assert!(
        model
            .builder_requests()
            .iter()
            .any(|t| t.contains(TOO_LONG) && t.contains("panicked at")),
        "the builder is shown a call that died and what the program said"
    );
}

#[test]
fn d2_the_builder_is_shown_the_calls_and_a_repaired_program_is_accepted() {
    // The builder writes the dying program; shown a call that died, it changes the one line.
    let model = model(Script {
        first: whole(&twice_dies_body()),
        shown: Some(repair()),
    });
    let site = Site::new(&model);
    let out = site.build(&model);
    assert_eq!(out.code, 0, "{}", tail(&out.all()));
    assert_eq!(out.last_line(), "ACCEPTED 2/2 criteria");
    assert!(
        !out.stdout
            .lines()
            .any(|l| l.trim_start().starts_with("dies:")),
        "nothing dies at the end:\n{}",
        tail(&out.stdout)
    );
    nothing_sealed_reached_the_model(&model);

    let rec = site.record();
    assert_eq!(rec["verdict"]["accepted"], true);
    assert!(all_criteria_passed(&rec));
    assert_eq!(
        rec["verdict"]["sealed"]["passed"], 4,
        "the verdict is taken again after the repair"
    );
    assert_eq!(rec["verdict"]["sealed"]["failed"], 0);
    let probe = &rec["probe"];
    assert_eq!(probe["died_at_first"], 6, "{probe}");
    assert_eq!(probe["died"], 0);
    assert_eq!(probe["ran"], 48);
    assert_eq!(probe["repairs"], 1);
    assert_eq!(probe["calls"].as_array().map(|c| c.len()), Some(0));

    assert!(
        std::fs::read_to_string(site.root.join("src/main.rs"))
            .unwrap()
            .contains(READ_SAFE)
    );
    let again = run(Command::new(site.built_program()).arg(TOO_LONG), 60);
    assert_eq!(
        again.code,
        2,
        "the accepted program ends by itself on that call:\n{}",
        tail(&again.all())
    );
    assert!(again.stderr.contains("twice: bad number"));
}

#[test]
fn d3_a_program_that_does_not_die_is_accepted_as_before() {
    let model = model(Script {
        first: whole(&twice_safe_body()),
        shown: None,
    });
    let site = Site::new(&model);
    let out = site.build(&model);
    assert_eq!(out.code, 0, "{}", tail(&out.all()));
    assert_eq!(out.last_line(), "ACCEPTED 2/2 criteria");
    assert!(
        !out.stdout
            .lines()
            .any(|l| l.trim_start().starts_with("dies:"))
    );
    nothing_sealed_reached_the_model(&model);

    let rec = site.record();
    assert_eq!(rec["verdict"]["accepted"], true);
    let probe = &rec["probe"];
    assert_eq!(
        (
            probe["planned"].clone(),
            probe["ran"].clone(),
            probe["died"].clone()
        ),
        (48.into(), 48.into(), 0.into()),
        "{probe}"
    );
    assert_eq!(probe["died_at_first"], 0);
    assert_eq!(probe["repairs"], 0);
    assert_eq!(rec["repairs"].as_array().map(|r| r.len()), Some(0));
    assert!(model.asked("builder") >= 1);
    assert!(
        !model
            .builder_requests()
            .iter()
            .any(|t| t.contains(TOO_LONG)),
        "the probe costs no request when nothing dies"
    );
}
