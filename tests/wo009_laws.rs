//! WO-009 laws (FROZEN - do not edit). Install as `tests/wo009_laws.rs` in the root package.
//! The law files of the earlier orders stay as they are and stay green.
//!
//! The change (work-orders/WO-009/SPEC-6.md is the full text), for the requests `takt build` makes
//! outside the inner loop, here called the requests of the analyst:
//!
//!   ASK AGAIN     When an answer cannot be used, the same request is made again with the answer and
//!                 its fault after it: the model sees what it wrote and what was wrong with it. Too
//!                 few cases of a kind is no fault. A criterion whose cases cannot be read at all
//!                 goes on without cases, and the build does not stop for it. Every request is kept
//!                 with its answer.
//!   SIDE BY SIDE  Once the criteria stand, the cases of every criterion, the check program and the
//!                 plan are asked for at the same time, at most `side_by_side` requests under way
//!                 (4 unless set). The files of a build do not depend on which answer came first. A
//!                 model server that refuses requests side by side is asked one at a time.
//!
//! As in the laws of WO-006 and WO-008: requests of the analyst start their system message with
//! `TAKT-BUILD-ROLE: <role>`; a `uat` request names its criterion on a line `CRITERION: <id>`; the
//! role `check` answers with one fenced block holding the whole src/main.rs; requests of the inner
//! loop carry no role line; the scaffold is `fn main() {\n    todo!()\n}\n`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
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

fn json(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("not JSON ({e}):\n{}", tail(text)))
}

// ---------------------------------------------------------------------------------------------
// Scripted model, answering by role
// ---------------------------------------------------------------------------------------------

/// One request the scripted model answered.
#[derive(Clone)]
struct Asked {
    role: String,
    criterion: String,
    /// (who, content) of every message of the request, in order
    messages: Vec<(String, String)>,
    /// no other request of the analyst was under way when this one arrived
    alone: bool,
}

impl Asked {
    fn text(&self) -> String {
        self.messages
            .iter()
            .map(|(_, c)| c.as_str())
            .collect::<Vec<_>>()
            .join("\n\n")
    }

    /// A correction carries an earlier answer of the model; a first request and a refill carry none.
    fn is_a_correction(&self) -> bool {
        self.messages.iter().any(|(who, _)| who == "assistant")
    }
}

fn of_the_analyst(role: &str) -> bool {
    matches!(role, "questions" | "criteria" | "uat" | "check" | "plan")
}

struct Model {
    endpoint: String,
    /// every chat completion that was answered, in the order of arrival
    log: Arc<Mutex<Vec<Asked>>>,
    /// the largest number of requests of the analyst under way at one moment
    most: Arc<AtomicUsize>,
    /// requests of the analyst the server refused because another one was under way
    refused: Arc<AtomicUsize>,
}

impl Model {
    fn asked(&self, role: &str) -> usize {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|a| a.role == role)
            .count()
    }

    /// The requests of one role (and, for `uat`, one criterion), in the order of arrival.
    fn requests(&self, role: &str, criterion: &str) -> Vec<Asked> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|a| a.role == role && a.criterion == criterion)
            .cloned()
            .collect()
    }

    fn analyst(&self) -> Vec<Asked> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|a| of_the_analyst(&a.role))
            .cloned()
            .collect()
    }

    fn most(&self) -> usize {
        self.most.load(Ordering::SeqCst)
    }

    fn refused(&self) -> usize {
        self.refused.load(Ordering::SeqCst)
    }
}

/// What the scripted model answers, and how.
#[derive(Clone)]
struct Script {
    /// Answers by key, given in order; the last one is given again and again. The keys are
    /// `questions`, `criteria`, `uat AC-1`, `uat AC-2`, `check`, `plan` and `builder`.
    answers: HashMap<String, Vec<String>>,
    /// Milliseconds an answer of the analyst is held back, by key; `*` stands for every other key.
    hold: HashMap<String, u64>,
    /// The server refuses, with status 503, a request of the analyst that arrives while another
    /// one is under way.
    one_at_a_time: bool,
}

impl Script {
    /// Every role answers rightly and at once; the builder writes the whole right program.
    fn right() -> Script {
        let mut answers = HashMap::new();
        for (key, text) in [
            ("questions", QUESTIONS),
            ("criteria", CRITERIA),
            ("uat AC-1", UAT_AC1),
            ("uat AC-2", UAT_AC2),
            ("plan", PLAN),
            ("check", CHECK),
        ] {
            answers.insert(key.to_string(), vec![text.to_string()]);
        }
        answers.insert("builder".to_string(), vec![whole_program()]);
        Script {
            answers,
            hold: HashMap::new(),
            one_at_a_time: false,
        }
    }

    fn answer(mut self, key: &str, texts: &[&str]) -> Script {
        assert!(self.answers.contains_key(key), "no such key: {key}");
        self.answers.insert(
            key.to_string(),
            texts.iter().map(|t| t.to_string()).collect(),
        );
        self
    }

    fn hold(mut self, key: &str, ms: u64) -> Script {
        self.hold.insert(key.to_string(), ms);
        self
    }

    fn one_at_a_time(mut self) -> Script {
        self.one_at_a_time = true;
        self
    }
}

fn model(script: Script) -> Model {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let log = Arc::new(Mutex::new(Vec::new()));
    let (most, refused) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let under_way = Arc::new(AtomicUsize::new(0));
    let given: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let (log_t, most_t, refused_t) = (Arc::clone(&log), Arc::clone(&most), Arc::clone(&refused));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let (log, most, refused) = (
                Arc::clone(&log_t),
                Arc::clone(&most_t),
                Arc::clone(&refused_t),
            );
            let (under_way, given, script) =
                (Arc::clone(&under_way), Arc::clone(&given), script.clone());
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
                    let messages: Vec<(String, String)> = request["messages"]
                        .as_array()
                        .map(|m| {
                            m.iter()
                                .map(|x| {
                                    (
                                        x["role"].as_str().unwrap_or("").to_string(),
                                        x["content"].as_str().unwrap_or("").to_string(),
                                    )
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let first = messages
                        .first()
                        .and_then(|(_, t)| t.lines().next())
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
                    let criterion = messages
                        .iter()
                        .filter(|(who, _)| who == "user")
                        .flat_map(|(_, t)| t.lines())
                        .find_map(|l| l.trim().strip_prefix("CRITERION:"))
                        .map(|c| c.trim().to_string())
                        .unwrap_or_default();
                    let analyst = of_the_analyst(&role);
                    let before = if analyst {
                        under_way.fetch_add(1, Ordering::SeqCst)
                    } else {
                        0
                    };
                    if analyst && script.one_at_a_time && before > 0 {
                        under_way.fetch_sub(1, Ordering::SeqCst);
                        refused.fetch_add(1, Ordering::SeqCst);
                        (
                            "503 Service Unavailable",
                            r#"{"error":{"message":"busy: one request at a time"}}"#.to_string(),
                        )
                    } else {
                        if analyst {
                            most.fetch_max(before + 1, Ordering::SeqCst);
                        }
                        let key = if role == "uat" {
                            format!("uat {criterion}")
                        } else {
                            role.clone()
                        };
                        let reply = if role == "primer" {
                            "READY".to_string()
                        } else {
                            let mut given = given.lock().unwrap();
                            let i = given.entry(key.clone()).or_insert(0);
                            let list = script.answers.get(&key).cloned().unwrap_or_default();
                            let text = list
                                .get((*i).min(list.len().saturating_sub(1)))
                                .cloned()
                                .unwrap_or_default();
                            *i += 1;
                            text
                        };
                        log.lock().unwrap().push(Asked {
                            role,
                            criterion,
                            messages,
                            alone: before == 0,
                        });
                        if analyst {
                            let ms = script
                                .hold
                                .get(&key)
                                .or_else(|| script.hold.get("*"))
                                .copied()
                                .unwrap_or(0);
                            std::thread::sleep(Duration::from_millis(ms));
                            under_way.fetch_sub(1, Ordering::SeqCst);
                        }
                        let payload = serde_json::json!({
                            "id": "mock", "object": "chat.completion", "model": "mock-model",
                            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": reply}}],
                            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
                        });
                        ("200 OK", payload.to_string())
                    }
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
    Model {
        endpoint,
        log,
        most,
        refused,
    }
}

// ---------------------------------------------------------------------------------------------
// The specification and the right answers
// ---------------------------------------------------------------------------------------------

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

/// A check program that does what the specification says.
const CHECK: &str = "```rust\n// CHECKMARK the plain version, only to check the tests\nfn main() {\n    let a: Vec<String> = std::env::args().skip(1).collect();\n    let n = if a.len() == 1 && !a[0].is_empty() && a[0].len() <= 4 && a[0].bytes().all(|b| b.is_ascii_digit()) { a[0].parse::<u32>().ok().filter(|n| *n <= 1000) } else { None };\n    match n {\n        Some(n) => println!(\"{}\", n * 2),\n        None => {\n            eprintln!(\"twice: bad number\");\n            std::process::exit(2);\n        }\n    }\n}\n```";

/// The body of the right `twice`.
const TWICE_BODY: &str = "    let args: Vec<String> = std::env::args().skip(1).collect();\n    let nums: Vec<u32> = args.iter().filter(|a| !a.is_empty() && a.bytes().all(|b| b.is_ascii_digit())).map(|a| a.parse().unwrap_or(u32::MAX)).collect();\n    if args.len() != 1 || nums.len() != 1 || nums[0] > 1000 {\n        eprintln!(\"twice: bad number\");\n        std::process::exit(2);\n    }\n    println!(\"{}\", nums[0] * 2);";

/// Turns the scaffold into the whole right program.
fn whole_program() -> String {
    format!("<<<<<<< SEARCH\n    todo!()\n=======\n{TWICE_BODY}\n>>>>>>> REPLACE")
}

// ---------------------------------------------------------------------------------------------
// Answers that are not right
// ---------------------------------------------------------------------------------------------

/// UAT_AC2 with the comma between its first and its second case left out: not JSON.
fn uat_ac2_without_a_comma() -> String {
    let (with, without) = (
        "}}}]},\n  {\"id\": \"AC-2.s1\"",
        "}}}]}\n  {\"id\": \"AC-2.s1\"",
    );
    assert!(UAT_AC2.contains(with));
    let broken = UAT_AC2.replacen(with, without, 1);
    assert!(serde_json::from_str::<serde_json::Value>(&broken).is_err());
    broken
}

/// A check program that does not compile: it uses a name that is nowhere declared.
const CHECK_BROKEN: &str = "```rust\n// CHECKBROKEN a first try\nfn main() {\n    let a: Vec<String> = std::env::args().skip(1).collect();\n    println!(\"{}\", undefined_name_zz + a.len());\n}\n```";

/// Cases for AC-2 that are all visible.
const UAT_AC2_ONLY_VISIBLE: &str = r#"{"cases": [
  {"id": "AC-2.v1", "criterion": "AC-2", "sealed": false, "steps": [{"args": ["abc"], "expect": {"exit": 2, "stderr": {"contains": ["twice: bad number"]}}}]},
  {"id": "AC-2.v2", "criterion": "AC-2", "sealed": false, "steps": [{"args": [], "expect": {"exit": 2, "stderr": {"contains": ["twice: bad number"]}}}]}]}"#;

/// Cases for AC-2 that are all sealed.
const UAT_AC2_ONLY_SEALED: &str = r#"{"cases": [
  {"id": "AC-2.s1", "criterion": "AC-2", "sealed": true, "steps": [{"args": ["SEALEDMARKa", "5"], "expect": {"exit": 2, "stderr": {"contains": ["bad number"]}}}]},
  {"id": "AC-2.s2", "criterion": "AC-2", "sealed": true, "steps": [{"args": ["1001"], "expect": {"exit": 2, "stdout": {"equals": ""}}}]},
  {"id": "AC-2.s3", "criterion": "AC-2", "sealed": true, "steps": [{"args": ["-1"], "expect": {"exit": 2, "stderr": {"contains": ["bad number"]}}}]}]}"#;

/// UAT_AC1 with one more visible case whose expected output is wrong.
const UAT_AC1_ONE_WRONG: &str = r#"{"cases": [
  {"id": "AC-1.v1", "criterion": "AC-1", "sealed": false, "steps": [{"args": ["21"], "expect": {"exit": 0, "stdout": {"equals": "42\n"}}}]},
  {"id": "AC-1.v2", "criterion": "AC-1", "sealed": false, "steps": [{"args": ["4"], "expect": {"exit": 0, "stdout": {"equals": "9\n"}}}]},
  {"id": "AC-1.s1", "criterion": "AC-1", "sealed": true, "steps": [{"args": ["0"], "expect": {"exit": 0, "stdout": {"equals": "0\n"}}}]},
  {"id": "AC-1.s2", "criterion": "AC-1", "sealed": true, "steps": [{"args": ["1000"], "expect": {"exit": 0, "stdout": {"equals": "2000\n"}}}]}]}"#;

/// AC-2 with one visible case, one right sealed case, and one sealed case whose expectation is wrong.
const UAT_AC2_ONE_WRONG: &str = r#"{"cases": [
  {"id": "AC-2.v1", "criterion": "AC-2", "sealed": false, "steps": [{"args": ["abc"], "expect": {"exit": 2, "stderr": {"contains": ["twice: bad number"]}}}]},
  {"id": "AC-2.s1", "criterion": "AC-2", "sealed": true, "steps": [{"args": ["SEALEDMARKa", "5"], "expect": {"exit": 2, "stderr": {"contains": ["bad number"]}}}]},
  {"id": "AC-2.s2", "criterion": "AC-2", "sealed": true, "steps": [{"args": ["7", "8"], "expect": {"exit": 0, "stdout": {"equals": "56\n"}}}]}]}"#;

/// Two more sealed cases for AC-2, both right.
const UAT_AC2_MORE: &str = r#"{"cases": [
  {"id": "AC-2.s1", "criterion": "AC-2", "sealed": true, "steps": [{"args": ["1001"], "expect": {"exit": 2, "stdout": {"equals": ""}}}]},
  {"id": "AC-2.s2", "criterion": "AC-2", "sealed": true, "steps": [{"args": ["-1"], "expect": {"exit": 2, "stderr": {"contains": ["bad number"]}}}]}]}"#;

// ---------------------------------------------------------------------------------------------
// A place to build in
// ---------------------------------------------------------------------------------------------

fn settings(endpoint: &str) -> String {
    format!(
        "[general]\nsovereign = true\nmax_parallel_races = 1\n\n[gearbox.gear1_local]\nprovider = \"open_ai_compat\"\nendpoint = \"{endpoint}\"\nmodel = \"mock-model\"\n\n[web]\nenabled = false\n\n[git]\nshadow_refs = false\nauto_mine_scars = false\n"
    )
}

const ONE: &str = "\n[build]\nside_by_side = 1\n";
const TWO: &str = "\n[build]\nside_by_side = 2\n";

struct Site {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
}

impl Site {
    /// An empty folder with a specification, and a configuration that points at the scripted model.
    fn new(model: &Model, more_config: &str) -> Site {
        let tmp = tempfile::tempdir().unwrap();
        let (root, home) = (tmp.path().join("twice"), tmp.path().join("takt-home"));
        std::fs::create_dir_all(root.join(".takt")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(root.join("spec.md"), SPEC).unwrap();
        std::fs::write(
            root.join(".takt/takt.toml"),
            format!("{}{more_config}", settings(&model.endpoint)),
        )
        .unwrap();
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

    /// The folder of the last build and its record.
    fn record(&self) -> (PathBuf, serde_json::Value) {
        let id = std::fs::read_to_string(self.root.join(".takt/build/latest"))
            .expect(".takt/build/latest names the last build");
        let dir = self.root.join(".takt/build").join(id.trim());
        let rec = json(&std::fs::read_to_string(dir.join("build.json")).expect("build.json"));
        (dir, rec)
    }

    /// What the build kept of the requests of the analyst, in the order of their numbers.
    fn kept(&self) -> Vec<serde_json::Value> {
        let (dir, _) = self.record();
        let folder = dir.join("sealed").join("asked");
        let mut all: Vec<serde_json::Value> = std::fs::read_dir(&folder)
            .unwrap_or_else(|e| {
                panic!(
                    "the requests of the analyst are kept in {}: {e}",
                    folder.display()
                )
            })
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false))
            .map(|p| json(&std::fs::read_to_string(&p).unwrap()))
            .collect();
        all.sort_by_key(|k| k["n"].as_u64().unwrap_or(0));
        all
    }
}

/// How many ids the record lists under `uat.confirmation.<key>`.
fn listed(rec: &serde_json::Value, key: &str) -> usize {
    rec["uat"]["confirmation"][key]
        .as_array()
        .unwrap_or_else(|| panic!("uat.confirmation.{key} is a list of case ids"))
        .len()
}

fn status(rec: &serde_json::Value, id: &str) -> String {
    rec["criteria"]
        .as_array()
        .expect("criteria")
        .iter()
        .find(|c| c["id"] == id)
        .map(|c| c["status"].as_str().unwrap_or("").to_string())
        .unwrap_or_default()
}

/// Law L8 as SPEC-6 states it: text of a case and text of a check program go nowhere but back to
/// the role that wrote them, and only as its own answer in a correction.
fn nothing_went_where_it_must_not(model: &Model) {
    for a in model.log.lock().unwrap().iter() {
        let (role, text) = (a.role.as_str(), a.text());
        let (case, check) = (
            text.contains("SEALEDMARK"),
            text.contains("CHECKMARK") || text.contains("CHECKBROKEN"),
        );
        match role {
            "uat" => {
                assert!(
                    !check,
                    "a request of role `uat` carries text of the check program"
                );
                assert!(
                    !case || a.is_a_correction(),
                    "a first request or a refill of role `uat` carries text of a case"
                );
            }
            "check" => {
                assert!(!case, "a request of role `check` carries text of a case");
                assert!(
                    !check || a.is_a_correction(),
                    "a first request of role `check` carries text of a check program"
                );
            }
            _ => {
                assert!(!case, "a request of role `{role}` carries text of a case");
                assert!(
                    !check,
                    "a request of role `{role}` carries text of the check program"
                );
            }
        }
    }
}

/// The second of two requests is the first one with the answer and its fault after it.
/// Returns the fault as the model was told it.
fn is_the_first_with_answer_and_fault(first: &Asked, second: &Asked, answer: &str) -> String {
    let n = first.messages.len();
    assert_eq!(
        second.messages.len(),
        n + 2,
        "the request is made again with two messages after it: the answer, and its fault"
    );
    assert!(
        second.messages[..n] == first.messages[..],
        "what was asked the first time stands as it was"
    );
    let (who, shown) = &second.messages[n];
    assert_eq!(
        who, "assistant",
        "the answer is shown back as the model's own"
    );
    assert_eq!(
        shown.trim(),
        answer.trim(),
        "the answer is shown back as it was given"
    );
    let (who, fault) = &second.messages[n + 1];
    assert_eq!(who, "user");
    fault.clone()
}

// ---------------------------------------------------------------------------------------------
// ASK AGAIN
// ---------------------------------------------------------------------------------------------

#[test]
fn a1_an_answer_that_cannot_be_read_is_shown_back_with_its_fault() {
    let broken = uat_ac2_without_a_comma();
    let model = model(Script::right().answer("uat AC-2", &[&broken, UAT_AC2]));
    let site = Site::new(&model, "");
    let out = site.build(&model);
    assert_eq!(out.code, 0, "{}", tail(&out.all()));
    assert_eq!(out.last_line(), "ACCEPTED 2/2 criteria");

    let ac2 = model.requests("uat", "AC-2");
    assert_eq!(ac2.len(), 2, "asked once more, and then no more");
    assert_eq!(model.asked("uat"), 3);
    let fault = is_the_first_with_answer_and_fault(&ac2[0], &ac2[1], &broken);
    assert!(
        fault.contains("bad number\"]}}}]}") && fault.contains("\"AC-2.s1\""),
        "the fault shows the text of the answer around the place where reading stopped, as it stands there:\n{fault}"
    );
    nothing_went_where_it_must_not(&model);

    // Every request of the analyst is kept with its answer: questions, criteria, uat three times,
    // check, plan.
    let (_, rec) = site.record();
    let kept = site.kept();
    assert_eq!(kept.len(), 7, "one file for each request of the analyst");
    assert_eq!(model.analyst().len(), 7);
    assert_eq!(rec["model_requests"]["analyst"], 7);
    for (i, k) in kept.iter().enumerate() {
        assert_eq!(k["format"], "takt-asked/1");
        assert_eq!(
            k["n"],
            i + 1,
            "numbered from 1 in the order the requests were started"
        );
        assert!(
            k["started_at"].is_string() && k["seconds"].is_number(),
            "{k}"
        );
        assert!(
            k["messages"]
                .as_array()
                .map(|m| m.len() >= 2)
                .unwrap_or(false),
            "the request as it was sent"
        );
        assert!(k["answer"].is_string());
    }
    let of_ac2 = |attempt: u64| {
        kept.iter()
            .find(|k| k["role"] == "uat" && k["criterion"] == "AC-2" && k["attempt"] == attempt)
            .unwrap_or_else(|| panic!("no file for request {attempt} of AC-2"))
    };
    let (bad, good) = (of_ac2(1), of_ac2(2));
    assert_eq!(bad["usable"], false);
    assert_eq!(
        bad["answer"].as_str().map(str::trim),
        Some(broken.trim()),
        "the answer that could not be used is kept as it was given"
    );
    assert!(
        bad["fault"]
            .as_str()
            .map(|f| !f.trim().is_empty())
            .unwrap_or(false),
        "with its fault: {}",
        bad["fault"]
    );
    assert_eq!(good["usable"], true);
    assert!(good["fault"].is_null());
    assert_eq!(
        good["messages"].as_array().map(|m| m.len()),
        Some(ac2[1].messages.len())
    );
    assert!(
        kept.iter()
            .filter(|k| k["role"] != "uat")
            .all(|k| k["criterion"].is_null() && k["attempt"] == 1 && k["usable"] == true)
    );
}

#[test]
fn a2_a_check_program_that_does_not_compile_is_shown_back_with_what_the_compiler_said() {
    let model = model(Script::right().answer("check", &[CHECK_BROKEN, CHECK]));
    let site = Site::new(&model, "");
    let out = site.build(&model);
    assert_eq!(out.code, 0, "{}", tail(&out.all()));
    assert_eq!(out.last_line(), "ACCEPTED 2/2 criteria");

    let asked = model.requests("check", "");
    assert_eq!(asked.len(), 2, "asked once more, and then no more");
    let fault = is_the_first_with_answer_and_fault(&asked[0], &asked[1], CHECK_BROKEN);
    assert!(
        fault.contains("cannot find value") && fault.contains("undefined_name_zz"),
        "the fault is what the compiler said:\n{fault}"
    );
    nothing_went_where_it_must_not(&model);

    let (_, rec) = site.record();
    assert_eq!(rec["uat"]["confirmation"]["check_program"], "built");
    assert_eq!(
        listed(&rec, "confirmed"),
        6,
        "the second check program confirms every case"
    );
    let kept = site.kept();
    let of_check = |attempt: u64| {
        kept.iter()
            .find(|k| k["role"] == "check" && k["attempt"] == attempt)
            .unwrap_or_else(|| panic!("no file for request {attempt} of the check program"))
    };
    assert_eq!(of_check(1)["usable"], false);
    assert!(
        of_check(1)["fault"]
            .as_str()
            .unwrap_or("")
            .contains("cannot find value"),
        "{}",
        of_check(1)["fault"]
    );
    assert_eq!(of_check(2)["usable"], true);
}

#[test]
fn a3_a_criterion_whose_cases_cannot_be_read_does_not_stop_the_build() {
    // For AC-2 the model never answers with JSON.
    let model = model(Script::right().answer(
        "uat AC-2",
        &[
            "FIRSTMARK I would rather describe the cases in words.",
            "SECONDMARK Here they are, in words again.",
            "THIRDMARK No.",
        ],
    ));
    let site = Site::new(&model, "");
    let out = site.build(&model);
    assert_eq!(out.code, 2, "{}", tail(&out.all()));
    assert_eq!(
        out.last_line(),
        "NOT ACCEPTED 1/2 criteria",
        "the build goes on to a verdict:\n{}",
        tail(&out.stdout)
    );
    assert!(
        !out.stdout.contains("Stopped:"),
        "the build is not stopped:\n{}",
        tail(&out.stdout)
    );
    assert!(
        out.stdout
            .lines()
            .any(|l| l.contains("AC-2") && l.contains("could not be read")),
        "the person is told which criterion goes on without cases:\n{}",
        tail(&out.stdout)
    );
    assert!(
        out.all().contains("tests not confirmed") && out.all().contains("AC-2"),
        "the reason and the criterion are named at the end:\n{}",
        tail(&out.all())
    );

    let ac2 = model.requests("uat", "AC-2");
    assert_eq!(
        ac2.len(),
        6,
        "three requests; then, as for any criterion short of cases, it is asked for once more: three requests again"
    );
    assert_eq!(model.asked("uat"), 7);

    // The third request holds both earlier answers, each with its fault after it.
    let (first, third) = (&ac2[0], &ac2[2]);
    let n = first.messages.len();
    assert_eq!(third.messages.len(), n + 4);
    assert!(third.messages[..n] == first.messages[..]);
    let who: Vec<&str> = third.messages[n..]
        .iter()
        .map(|(w, _)| w.as_str())
        .collect();
    assert_eq!(who, ["assistant", "user", "assistant", "user"]);
    assert!(
        third.messages[n].1.contains("FIRSTMARK") && third.messages[n + 2].1.contains("SECONDMARK")
    );

    // Asking once more is a new request: nothing of the answers that could not be read is in it.
    let fourth = &ac2[3];
    assert!(!fourth.is_a_correction());
    assert!(
        !fourth.text().contains("FIRSTMARK")
            && !fourth.text().contains("SECONDMARK")
            && !fourth.text().contains("THIRDMARK")
    );
    nothing_went_where_it_must_not(&model);

    let (_, rec) = site.record();
    assert_eq!(rec["phase"], "not_accepted");
    assert!(
        rec["stop_reason"].as_str().unwrap_or("").contains("AC-2"),
        "{}",
        rec["stop_reason"]
    );
    assert_eq!(
        rec["uat"]["confirmation"]["asked_again"],
        serde_json::json!(["AC-2"])
    );
    assert_eq!(
        (status(&rec, "AC-1").as_str(), status(&rec, "AC-2").as_str()),
        ("passed", "failed")
    );
    assert_eq!(rec["uat"]["visible_cases"], 1);
    assert_eq!(rec["uat"]["sealed_cases"], 2);
    assert!(
        model.asked("builder") >= 1,
        "the program is built all the same"
    );
    assert!(
        std::fs::read_to_string(site.root.join("src/main.rs"))
            .unwrap()
            .contains("nums[0] * 2")
    );
    assert_eq!(
        rec["steps"][1]["result"], "skipped",
        "the step of AC-2 had no test to build against"
    );
}

#[test]
fn a4_too_few_cases_of_a_kind_is_no_fault() {
    // The first answer for AC-2 holds two visible cases and no sealed one.
    let model =
        model(Script::right().answer("uat AC-2", &[UAT_AC2_ONLY_VISIBLE, UAT_AC2_ONLY_SEALED]));
    let site = Site::new(&model, "");
    let out = site.build(&model);
    assert_eq!(out.code, 0, "{}", tail(&out.all()));
    assert_eq!(out.last_line(), "ACCEPTED 2/2 criteria");

    let ac2 = model.requests("uat", "AC-2");
    assert_eq!(
        ac2.len(),
        2,
        "the answer is used as it is; what is missing is asked for once, as for any criterion short of cases"
    );
    assert!(
        !ac2[1].is_a_correction(),
        "that is a new request: nothing was wrong with the answer"
    );
    assert_eq!(model.asked("uat"), 3);
    nothing_went_where_it_must_not(&model);

    let (_, rec) = site.record();
    assert_eq!(
        rec["uat"]["confirmation"]["asked_again"],
        serde_json::json!(["AC-2"])
    );
    assert_eq!(listed(&rec, "confirmed"), 8);
    assert_eq!(rec["uat"]["visible_cases"], 3);
    assert_eq!(rec["uat"]["sealed_cases"], 5);
    assert_eq!(rec["verdict"]["sealed"]["passed"], 5);
    let kept = site.kept();
    let first = kept
        .iter()
        .find(|k| k["role"] == "uat" && k["criterion"] == "AC-2")
        .expect("the first request for AC-2");
    assert_eq!(first["usable"], true);
}

// ---------------------------------------------------------------------------------------------
// SIDE BY SIDE
// ---------------------------------------------------------------------------------------------

#[test]
fn s1_cases_check_program_and_plan_are_asked_for_at_the_same_time() {
    // The model takes a second for every answer. Four things need only the criteria: the cases of
    // AC-1, the cases of AC-2, the check program, the plan.
    for (config, limit) in [("", 4usize), (TWO, 2), (ONE, 1)] {
        let model = model(Script::right().hold("*", 1000));
        let site = Site::new(&model, config);
        let out = site.build(&model);
        assert_eq!(out.code, 0, "{}", tail(&out.all()));
        assert_eq!(out.last_line(), "ACCEPTED 2/2 criteria");
        assert_eq!(
            model.most(),
            limit,
            "requests of the analyst under way at one moment, with the setting `{}`",
            config.trim()
        );

        let log = model.analyst();
        assert_eq!(log.len(), 6);
        assert_eq!(
            (log[0].role.as_str(), log[1].role.as_str()),
            ("questions", "criteria"),
            "these two come first, one after the other"
        );
        assert!(log[0].alone && log[1].alone);
        let mut rest: Vec<String> = log[2..]
            .iter()
            .map(|a| format!("{} {}", a.role, a.criterion).trim().to_string())
            .collect();
        rest.sort();
        assert_eq!(rest, ["check", "plan", "uat AC-1", "uat AC-2"]);
        if limit == 1 {
            assert!(
                log.iter().all(|a| a.alone),
                "with 1 the requests go one at a time, as before"
            );
        }
        nothing_went_where_it_must_not(&model);
    }
}

#[test]
fn s2_side_by_side_changes_the_time_and_nothing_else() {
    // One case of AC-1 is wrong, one of AC-2 is wrong, AC-2 is asked for once more. The answers
    // come back in another order than they were asked for: AC-1 last.
    let build = |config: &str| {
        let model = model(
            Script::right()
                .answer("uat AC-1", &[UAT_AC1_ONE_WRONG])
                .answer("uat AC-2", &[UAT_AC2_ONE_WRONG, UAT_AC2_MORE])
                .hold("uat AC-1", 1500)
                .hold("uat AC-2", 200)
                .hold("check", 800)
                .hold("plan", 100),
        );
        let site = Site::new(&model, config);
        let out = site.build(&model);
        assert_eq!(out.code, 0, "{}", tail(&out.all()));
        (model, site, out)
    };
    let (model_1, site_1, out_1) = build(ONE);
    let (model_4, site_4, out_4) = build("");
    assert_eq!(model_1.most(), 1);
    assert!(
        model_4.most() >= 3,
        "side by side unless set otherwise: {}",
        model_4.most()
    );
    assert_eq!(out_4.last_line(), "ACCEPTED 2/2 criteria");
    assert_eq!(out_1.last_line(), out_4.last_line());

    let ((dir_1, rec_1), (dir_4, rec_4)) = (site_1.record(), site_4.record());
    assert_eq!(listed(&rec_4, "confirmed"), 7);
    assert_eq!(listed(&rec_4, "disputed"), 2);
    assert_eq!(listed(&rec_4, "set_aside"), 2);
    assert_eq!(
        rec_4["uat"]["confirmation"]["asked_again"],
        serde_json::json!(["AC-2"])
    );
    for file in [
        "uat.visible.json",
        "sealed/uat.sealed.json",
        "sealed/uat.disputed.json",
        "uat.set_aside.json",
    ] {
        let read = |dir: &PathBuf| {
            std::fs::read_to_string(dir.join(file)).unwrap_or_else(|e| panic!("{file}: {e}"))
        };
        assert_eq!(
            read(&dir_1),
            read(&dir_4),
            "{file} is the same whichever answer came first"
        );
    }
    for key in [
        "name",
        "questions",
        "answers",
        "criteria",
        "plan",
        "verdict",
    ] {
        assert_eq!(rec_1[key], rec_4[key], "`{key}` of the record");
    }
    assert_eq!(rec_1["uat"]["sealed_hash"], rec_4["uat"]["sealed_hash"]);
    assert_eq!(rec_1["uat"]["confirmation"], rec_4["uat"]["confirmation"]);
    assert_eq!(
        rec_1["model_requests"]["analyst"],
        rec_4["model_requests"]["analyst"]
    );
    assert_eq!(site_1.kept().len(), site_4.kept().len());
    nothing_went_where_it_must_not(&model_4);
}

#[test]
fn s3_a_model_server_that_takes_one_request_at_a_time_still_builds() {
    // The server refuses a request that arrives while another one is under way.
    let model = model(Script::right().hold("*", 600).one_at_a_time());
    let site = Site::new(&model, "");
    let out = site.build(&model);
    assert_eq!(
        out.code,
        0,
        "the build must not end because the server will not take requests side by side:\n{}",
        tail(&out.all())
    );
    assert_eq!(out.last_line(), "ACCEPTED 2/2 criteria");
    assert!(
        model.refused() >= 1,
        "the build asked side by side, and the server refused"
    );
    assert!(
        out.stdout.lines().any(|l| l.contains("one at a time")),
        "the person is told:\n{}",
        tail(&out.stdout)
    );
    let (_, rec) = site.record();
    assert_eq!(rec["verdict"]["accepted"], true);
    assert_eq!(listed(&rec, "confirmed"), 6);
}
