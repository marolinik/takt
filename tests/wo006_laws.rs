//! WO-006 laws (FROZEN - do not edit). They replace `tests/wo005_laws.rs`: its tests are carried
//! over, three are changed (c1, c2, c3), one is new (c5), and the record changes its form.
//!
//! Install as `tests/wo006_laws.rs` in the root package and delete `tests/wo005_laws.rs`.
//! `tests/wo001_laws.rs` and `tests/wo002_laws.rs` stay green.
//!
//! The change (work-orders/WO-006/SPEC-3.md is the full text): three voices. A case the check
//! program passes is confirmed. A case it fails is disputed: nobody judges it then, and the builder
//! never sees it. When the program is built it is the third voice: a disputed case the program
//! passes is upheld and binds; one where the program gives what the check program gave is set
//! aside; where all three differ the case is undecided and set aside too. There is no referee.
//! `uat.confirmation` in the record holds lists of case ids, not numbers.
//!
//! Change 1 (work-orders/WO-006/CHANGE-1.md): at the verdict a criterion needs two binding cases
//! that the builder has not seen, confirmed sealed or upheld. It needs no visible case. Test c6.
//!
//! As before: requests of `takt build` outside the inner loop start their system message with
//! `TAKT-BUILD-ROLE: <role>`; a `uat` request names its criterion on a line `CRITERION: <id>`;
//! the role `check` answers with one fenced block holding the whole src/main.rs; requests of the
//! inner loop carry no role line; the scaffold is `fn main() {\n    todo!()\n}\n`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CASES: &str = include_str!("../work-orders/WO-004/uat/conformance/cases.json");
const EXPECTED: &str = include_str!("../work-orders/WO-004/uat/conformance/expected.json");
const UATFIX: &str = include_str!("../work-orders/WO-004/uat/conformance/uatfix/src/main.rs");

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

/// Compiles the stand-in program of the conformance cases.
fn fixture(dir: &Path) -> PathBuf {
    let src = dir.join("uatfix.rs");
    std::fs::write(&src, UATFIX).unwrap();
    let exe = dir.join(if cfg!(windows) {
        "uatfix.exe"
    } else {
        "uatfix"
    });
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let built = run(
        Command::new(rustc).arg("-O").arg("-o").arg(&exe).arg(&src),
        300,
    );
    assert_eq!(
        built.code,
        0,
        "the stand-in program did not compile:\n{}",
        built.all()
    );
    exe
}

// ---------------------------------------------------------------------------------------------
// The runner of acceptance tests
// ---------------------------------------------------------------------------------------------

#[test]
fn u1_the_runner_gives_the_reference_verdict_for_every_conformance_case() {
    let tmp = tempfile::tempdir().unwrap();
    let exe = fixture(tmp.path());
    let cases = tmp.path().join("cases.json");
    std::fs::write(&cases, CASES).unwrap();

    let out = run(
        takt()
            .args(["uat", "run", "--uat"])
            .arg(&cases)
            .arg("--program")
            .arg(&exe)
            .arg("--json")
            .env("TAKT_SECRET", "1"),
        300,
    );
    assert_eq!(
        out.code,
        1,
        "some conformance cases fail by design, so the exit code is 1:\n{}",
        tail(&out.all())
    );
    let got: serde_json::Value =
        serde_json::from_str(&out.stdout).expect("--json prints one JSON document on stdout");
    assert_eq!(got["format"], "takt-uat-result/1");
    let want: serde_json::Value = serde_json::from_str(EXPECTED).unwrap();
    let rows = got["cases"].as_array().expect("cases");
    assert_eq!(
        rows.len(),
        want.as_object().unwrap().len(),
        "one row for every case"
    );
    let mut wrong = Vec::new();
    for row in rows {
        let id = row["id"].as_str().unwrap_or("?");
        let w = &want[id];
        if row["passed"] != w["passed"]
            || row["failed_step"] != w["failed_step"]
            || row["reason"] != w["reason"]
        {
            wrong.push(format!(
                "{id}: want {w}, got passed={} failed_step={} reason={}",
                row["passed"], row["failed_step"], row["reason"]
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "differs from the reference runner:\n{}",
        wrong.join("\n")
    );
    assert_eq!(got["summary"]["passed"], 24);
    assert_eq!(got["summary"]["failed"], 16);
}

#[test]
fn u2_selection_and_quiet_output() {
    let tmp = tempfile::tempdir().unwrap();
    let exe = fixture(tmp.path());
    let cases = tmp.path().join("cases.json");
    std::fs::write(&cases, CASES).unwrap();

    let quiet = run(
        takt()
            .args(["uat", "run", "--uat"])
            .arg(&cases)
            .arg("--program")
            .arg(&exe)
            .args(["--set", "sealed", "--quiet"]),
        300,
    );
    assert_eq!(quiet.code, 1);
    let lines: Vec<&str> = quiet
        .stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(
        lines,
        [
            "AC-1: 1/2",
            "AC-2: 1/1",
            "AC-3: 1/1",
            "AC-4: 0/1",
            "AC-5: 0/1",
            "AC-6: 1/1"
        ],
        "quiet output is one count per criterion and nothing else"
    );

    let one = run(
        takt()
            .args(["uat", "run", "--uat"])
            .arg(&cases)
            .arg("--program")
            .arg(&exe)
            .args(["--only", "AC-4", "--set", "visible", "--json"]),
        300,
    );
    assert_eq!(
        one.code,
        0,
        "the two visible cases of AC-4 pass:\n{}",
        tail(&one.all())
    );
    let got: serde_json::Value = serde_json::from_str(&one.stdout).unwrap();
    assert_eq!(got["cases"].as_array().unwrap().len(), 2);

    let none = run(
        takt()
            .args(["uat", "run", "--uat"])
            .arg(&cases)
            .arg("--program")
            .arg(&exe)
            .args(["--only", "AC-99"]),
        60,
    );
    assert_eq!(none.code, 2, "no case selected is a wrong call, not a pass");
}

#[test]
fn u3_check_refuses_what_the_format_does_not_allow() {
    let tmp = tempfile::tempdir().unwrap();
    let good = tmp.path().join("good.json");
    std::fs::write(&good, CASES).unwrap();
    assert_eq!(
        run(takt().args(["uat", "check", "--lenient"]).arg(&good), 60).code,
        0
    );
    assert_eq!(
        run(takt().args(["uat", "check"]).arg(&good), 60).code,
        2,
        "AC-5 and AC-6 have one sealed case; a build needs two"
    );

    let doc: serde_json::Value = serde_json::from_str(CASES).unwrap();
    type JsonMutation = (&'static str, Box<dyn Fn(&mut serde_json::Value)>);
    let broken: Vec<JsonMutation> = vec![
        (
            "an unknown matcher",
            Box::new(|d| {
                d["cases"][0]["steps"][0]["expect"]["stdout"] =
                    serde_json::json!({"startswith": "x"})
            }),
        ),
        (
            "no exit code",
            Box::new(|d| {
                d["cases"][0]["steps"][0]["expect"]
                    .as_object_mut()
                    .unwrap()
                    .remove("exit");
            }),
        ),
        (
            "a path that leaves the folder",
            Box::new(|d| d["cases"][0]["files"] = serde_json::json!({"../x.txt": "x"})),
        ),
        (
            "two cases with one id",
            Box::new(|d| d["cases"][1]["id"] = d["cases"][0]["id"].clone()),
        ),
        (
            "a look-ahead in a pattern",
            Box::new(|d| {
                d["cases"][0]["steps"][0]["expect"]["stdout"] =
                    serde_json::json!({"matches": "a(?=b)"})
            }),
        ),
        (
            "another format",
            Box::new(|d| d["format"] = serde_json::json!("takt-uat/2")),
        ),
    ];
    for (what, change) in broken {
        let mut d = doc.clone();
        change(&mut d);
        let file = tmp.path().join("broken.json");
        std::fs::write(&file, d.to_string()).unwrap();
        assert_eq!(
            run(takt().args(["uat", "check", "--lenient"]).arg(&file), 60).code,
            2,
            "check must refuse {what}"
        );
        assert_eq!(
            run(
                takt()
                    .args(["uat", "run", "--uat"])
                    .arg(&file)
                    .args(["--program", "nothing"]),
                60
            )
            .code,
            2,
            "run must refuse {what}"
        );
    }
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
}

/// What the scripted model answers.
#[derive(Clone)]
struct Script {
    /// to every request of the inner loop
    builder: String,
    /// to the role `check`
    check: String,
    /// to the role `uat` for AC-1
    uat_ac1: String,
}

impl Script {
    fn new(builder: &str) -> Script {
        Script {
            builder: builder.to_string(),
            check: RIGHT_CHECK.to_string(),
            uat_ac1: UAT_AC1.to_string(),
        }
    }
}

fn model(builder: &str) -> Model {
    model_with(Script::new(builder))
}

fn model_with(script: Script) -> Model {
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
                        "uat" if criterion == "AC-1" => script.uat_ac1.clone(),
                        "uat" if criterion == "AC-2" => UAT_AC2.to_string(),
                        "plan" => PLAN.to_string(),
                        "check" => script.check.clone(),
                        "builder" => script.builder.clone(),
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

const SPEC: &str = "# greet\n\nA command-line program that greets one person.\n\n- `greet NAME` prints `Hello, NAME!` and a line break.\n- Called with no name, or with more than one, it prints a usage line to standard error and ends with exit code 2.\n";

const QUESTIONS: &str = r#"{"questions": [{"id": "Q1", "text": "In which language is the greeting?", "default": "English"}]}"#;

const CRITERIA: &str = r#"{"program": "greet", "criteria": [
  {"id": "AC-1", "text": "greet NAME prints the line Hello, NAME! and ends with exit code 0."},
  {"id": "AC-2", "text": "With no name or with more than one, greet prints a usage line to standard error and ends with exit code 2."}]}"#;

const UAT_AC1: &str = r#"{"cases": [
  {"id": "AC-1.v1", "criterion": "AC-1", "sealed": false, "steps": [{"args": ["Ana"], "expect": {"exit": 0, "stdout": {"equals": "Hello, Ana!\n"}}}]},
  {"id": "AC-1.s1", "criterion": "AC-1", "sealed": true, "steps": [{"args": ["SEALEDMARKzoran"], "expect": {"exit": 0, "stdout": {"equals": "Hello, SEALEDMARKzoran!\n"}}}]},
  {"id": "AC-1.s2", "criterion": "AC-1", "sealed": true, "steps": [{"args": ["SEALEDMARKmila"], "expect": {"exit": 0, "stdout": {"equals": "Hello, SEALEDMARKmila!\n"}}}]}]}"#;

const UAT_AC2: &str = r#"{"cases": [
  {"id": "AC-2.v1", "criterion": "AC-2", "sealed": false, "steps": [{"args": [], "expect": {"exit": 2, "stderr": {"contains": ["usage"]}}}]},
  {"id": "AC-2.s1", "criterion": "AC-2", "sealed": true, "steps": [{"args": ["SEALEDMARKa", "b"], "expect": {"exit": 2, "stderr": {"contains": ["usage"]}}}]},
  {"id": "AC-2.s2", "criterion": "AC-2", "sealed": true, "steps": [{"args": [], "expect": {"exit": 2, "stdout": {"equals": ""}}}]}]}"#;

/// As UAT_AC1, with one more visible case whose expected output is wrong.
const UAT_AC1_ONE_WRONG: &str = r#"{"cases": [
  {"id": "AC-1.v1", "criterion": "AC-1", "sealed": false, "steps": [{"args": ["Ana"], "expect": {"exit": 0, "stdout": {"equals": "Hello, Ana!\n"}}}]},
  {"id": "AC-1.v2", "criterion": "AC-1", "sealed": false, "steps": [{"args": ["Bob"], "expect": {"exit": 0, "stdout": {"equals": "Hello, Bobby!\n"}}}]},
  {"id": "AC-1.s1", "criterion": "AC-1", "sealed": true, "steps": [{"args": ["SEALEDMARKzoran"], "expect": {"exit": 0, "stdout": {"equals": "Hello, SEALEDMARKzoran!\n"}}}]},
  {"id": "AC-1.s2", "criterion": "AC-1", "sealed": true, "steps": [{"args": ["SEALEDMARKmila"], "expect": {"exit": 0, "stdout": {"equals": "Hello, SEALEDMARKmila!\n"}}}]}]}"#;

/// A check program that does what the specification says.
const RIGHT_CHECK: &str = "```rust\n// CHECKMARK the plain version, only to check the tests\nfn main() {\n    let a: Vec<String> = std::env::args().skip(1).collect();\n    if a.len() == 1 {\n        println!(\"Hello, {}!\", a[0]);\n    } else {\n        eprintln!(\"usage: greet NAME\");\n        std::process::exit(2);\n    }\n}\n```";

/// A check program with a mistake: for names that end in `eve` it greets with another word.
const CHECK_WRONG_ON_EVE: &str = "```rust\n// CHECKMARK the plain version, only to check the tests\nfn main() {\n    let a: Vec<String> = std::env::args().skip(1).collect();\n    if a.len() == 1 && a[0].ends_with(\"eve\") {\n        println!(\"Hi, {}!\", a[0]);\n    } else if a.len() == 1 {\n        println!(\"Hello, {}!\", a[0]);\n    } else {\n        eprintln!(\"usage: greet NAME\");\n        std::process::exit(2);\n    }\n}\n```";

/// One more sealed case for AC-1, with the right expectation.
const EVE_RIGHT: &str = r#"{"id": "AC-1.s3", "criterion": "AC-1", "sealed": true, "steps": [{"args": ["SEALEDMARKeve"], "expect": {"exit": 0, "stdout": {"equals": "Hello, SEALEDMARKeve!\n"}}}]}"#;

/// The same case with an expectation that neither a right program nor the check program meets.
const EVE_WRONG: &str = r#"{"id": "AC-1.s3", "criterion": "AC-1", "sealed": true, "steps": [{"args": ["SEALEDMARKeve"], "expect": {"exit": 0, "stdout": {"equals": "Hey, SEALEDMARKeve!\n"}}}]}"#;

/// AC-1 with one visible case, one right sealed case, and one sealed case whose expectation is wrong.
const UAT_AC1_THIN: &str = r#"{"cases": [
  {"id": "AC-1.v1", "criterion": "AC-1", "sealed": false, "steps": [{"args": ["Ana"], "expect": {"exit": 0, "stdout": {"equals": "Hello, Ana!\n"}}}]},
  {"id": "AC-1.s1", "criterion": "AC-1", "sealed": true, "steps": [{"args": ["SEALEDMARKzoran"], "expect": {"exit": 0, "stdout": {"equals": "Hello, SEALEDMARKzoran!\n"}}}]},
  {"id": "AC-1.s2", "criterion": "AC-1", "sealed": true, "steps": [{"args": ["SEALEDMARKmila"], "expect": {"exit": 0, "stdout": {"equals": "Hello, SEALEDMARKmilan!\n"}}}]}]}"#;

/// AC-1 where both visible cases use names on which CHECK_WRONG_ON_EVE is wrong.
const UAT_AC1_VISIBLE_ON_EVE: &str = r#"{"cases": [
  {"id": "AC-1.v1", "criterion": "AC-1", "sealed": false, "steps": [{"args": ["Maeve"], "expect": {"exit": 0, "stdout": {"equals": "Hello, Maeve!\n"}}}]},
  {"id": "AC-1.v2", "criterion": "AC-1", "sealed": false, "steps": [{"args": ["Steve"], "expect": {"exit": 0, "stdout": {"equals": "Hello, Steve!\n"}}}]},
  {"id": "AC-1.s1", "criterion": "AC-1", "sealed": true, "steps": [{"args": ["SEALEDMARKzoran"], "expect": {"exit": 0, "stdout": {"equals": "Hello, SEALEDMARKzoran!\n"}}}]},
  {"id": "AC-1.s2", "criterion": "AC-1", "sealed": true, "steps": [{"args": ["SEALEDMARKmila"], "expect": {"exit": 0, "stdout": {"equals": "Hello, SEALEDMARKmila!\n"}}}]}]}"#;

/// UAT_AC1 with one more case.
fn uat_ac1_with(extra: &str) -> String {
    let base = UAT_AC1.trim_end();
    format!(
        "{},\n  {}]}}",
        base.strip_suffix("]}").expect("UAT_AC1 ends with ]}"),
        extra
    )
}

const PLAN: &str = r#"{"steps": [
  {"id": "S1", "criteria": ["AC-1"], "goal": "Print the greeting for one name."},
  {"id": "S2", "criteria": ["AC-2"], "goal": "Refuse any other number of names with a usage line and exit code 2."}]}"#;

/// Turns the scaffold into the whole right program.
const RIGHT: &str = "<<<<<<< SEARCH\n    todo!()\n=======\n    let args: Vec<String> = std::env::args().skip(1).collect();\n    if args.len() != 1 {\n        eprintln!(\"usage: greet NAME\");\n        std::process::exit(2);\n    }\n    println!(\"Hello, {}!\", args[0]);\n>>>>>>> REPLACE";

/// Right for the one name the visible case uses, wrong for every other name.
const WRONG: &str = "<<<<<<< SEARCH\n    todo!()\n=======\n    let args: Vec<String> = std::env::args().skip(1).collect();\n    if args.len() != 1 {\n        eprintln!(\"usage: greet NAME\");\n        std::process::exit(2);\n    }\n    println!(\"Hello, Ana!\");\n>>>>>>> REPLACE";

/// The settings the earlier law files use, pointed at the scripted model.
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
    fn new(model: &Model, more_config: &str) -> Site {
        let tmp = tempfile::tempdir().unwrap();
        let (root, home) = (tmp.path().join("greet"), tmp.path().join("takt-home"));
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

    fn record(&self) -> (PathBuf, serde_json::Value) {
        let id = std::fs::read_to_string(self.root.join(".takt/build/latest"))
            .expect(".takt/build/latest names the last build");
        let dir = self.root.join(".takt/build").join(id.trim());
        let text = std::fs::read_to_string(dir.join("build.json")).expect("build.json");
        (
            dir,
            serde_json::from_str(&text).expect("build.json is JSON"),
        )
    }
}

/// L8: no request carries text of a sealed or disputed case. L10: nothing of the check program
/// reaches the builder. And there is no referee any more.
fn no_sealed_case_reached_the_model(model: &Model) {
    assert_eq!(
        model.asked("referee"),
        0,
        "there is no referee: three voices decide"
    );
    for (role, text) in model.log.lock().unwrap().iter() {
        {
            assert!(
                !text.contains("SEALEDMARK"),
                "a request of role `{role}` carries text of a sealed case"
            );
        }
        if role == "builder" || role == "plan" {
            assert!(
                !text.contains("CHECKMARK"),
                "a request of role `{role}` carries text of the check program"
            );
        }
    }
}

/// How many ids the record lists under `uat.confirmation.<key>`.
fn listed(rec: &serde_json::Value, key: &str) -> usize {
    rec["uat"]["confirmation"][key]
        .as_array()
        .unwrap_or_else(|| panic!("uat.confirmation.{key} is a list of case ids"))
        .len()
}

fn exe(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

// ---------------------------------------------------------------------------------------------
// The build
// ---------------------------------------------------------------------------------------------

#[test]
fn b1_a_right_program_is_accepted_and_the_record_says_how() {
    let model = model(RIGHT);
    let site = Site::new(&model, "");
    let out = site.build(&model);
    assert_eq!(out.code, 0, "{}", tail(&out.all()));
    assert_eq!(out.last_line(), "ACCEPTED 2/2 criteria");
    for role in ["questions", "criteria", "uat", "plan", "builder"] {
        assert!(
            model.asked(role) >= 1,
            "the model was never asked as `{role}`"
        );
    }
    no_sealed_case_reached_the_model(&model);

    assert!(
        std::fs::read_to_string(site.root.join("Cargo.toml"))
            .unwrap()
            .contains("name = \"greet\"")
    );
    assert!(
        std::fs::read_to_string(site.root.join("src/main.rs"))
            .unwrap()
            .contains("Hello, {}!")
    );

    let (dir, rec) = site.record();
    assert_eq!(rec["verdict"]["accepted"], true);
    assert_eq!(rec["approved_by"], "auto");
    assert_eq!(rec["answers"][0]["id"], "Q1");
    assert_eq!(
        rec["answers"][0]["answer"], "English",
        "--auto takes the default answer"
    );
    let criteria = rec["criteria"].as_array().expect("criteria");
    assert_eq!(criteria.len(), 2);
    assert!(criteria.iter().all(|c| c["status"] == "passed"));
    assert_eq!(rec["uat"]["visible_cases"], 2);
    assert_eq!(rec["uat"]["sealed_cases"], 4);
    assert!(
        rec["uat"]["sealed_hash"]
            .as_str()
            .map(|h| h.len() >= 32)
            .unwrap_or(false),
        "the sealed cases are hashed"
    );
    assert!(rec["uat"]["sealed_at"].is_string() && rec["steps"][0]["started_at"].is_string());
    assert!(
        rec["uat"]["sealed_at"].as_str() <= rec["steps"][0]["started_at"].as_str(),
        "sealed before the first step starts"
    );
    assert_eq!(rec["verdict"]["sealed"]["passed"], 4);
    assert_eq!(rec["verdict"]["sealed"]["failed"], 0);
    assert_eq!(model.asked("check"), 1, "one check program is asked for");
    assert_eq!(rec["uat"]["confirmation"]["check_program"], "built");
    assert_eq!(listed(&rec, "confirmed"), 6);
    for key in ["disputed", "upheld", "set_aside", "undecided"] {
        assert_eq!(
            listed(&rec, key),
            0,
            "nothing is {key} when the check program agrees with every case"
        );
    }
    assert!(
        site.root
            .join("target/release")
            .join(exe("greet"))
            .is_file(),
        "the accepted program lies at target/release/greet"
    );
    assert!(
        out.stdout
            .lines()
            .any(|l| l.trim_start().starts_with("try: greet Ana")),
        "a `try:` line from a visible case:\n{}",
        tail(&out.stdout)
    );

    let visible: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("uat.visible.json")).unwrap())
            .unwrap();
    let sealed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("sealed/uat.sealed.json")).unwrap())
            .unwrap();
    assert_eq!(visible["format"], "takt-uat/1");
    assert!(
        visible["cases"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["sealed"] == false)
    );
    assert!(
        sealed["cases"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["sealed"] == true)
    );
    assert_eq!(sealed["cases"].as_array().unwrap().len(), 4);
}

#[test]
fn b2_a_program_that_fails_a_sealed_case_is_not_accepted() {
    let model = model(WRONG);
    let site = Site::new(&model, "");
    let out = site.build(&model);
    assert_eq!(out.code, 2, "{}", tail(&out.all()));
    assert_eq!(out.last_line(), "NOT ACCEPTED 1/2 criteria");
    assert!(
        !out.stdout
            .lines()
            .any(|l| l.trim_start().starts_with("ACCEPTED")),
        "nothing may read as accepted"
    );
    no_sealed_case_reached_the_model(&model);

    let (_, rec) = site.record();
    assert_eq!(rec["verdict"]["accepted"], false);
    let status = |id: &str| {
        rec["criteria"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .map(|c| c["status"].clone())
    };
    assert_eq!(status("AC-1"), Some(serde_json::json!("failed")));
    assert_eq!(status("AC-2"), Some(serde_json::json!("passed")));
    assert_eq!(
        rec["verdict"]["visible"]["failed"], 0,
        "every visible case passes; only sealed ones tell"
    );
    assert_eq!(rec["verdict"]["sealed"]["failed"], 2);
}

#[test]
fn b3_an_endpoint_outside_is_refused_while_sovereign() {
    let model = model(RIGHT);
    let site = Site::new(
        &model,
        "\n[gearbox.gear3_frontier]\nprovider = \"open_ai_compat\"\nendpoint = \"https://api.example.invalid/v1\"\nmodel = \"big\"\n\n[build]\nanalyst = \"gear3_frontier\"\n",
    );
    let out = site.build(&model);
    assert_eq!(out.code, 3, "{}", tail(&out.all()));
    assert!(
        out.all().to_lowercase().contains("sovereign"),
        "the refusal names its reason:\n{}",
        tail(&out.all())
    );
    assert!(
        model.log.lock().unwrap().is_empty(),
        "nothing is sent before the refusal"
    );
    assert!(
        !site.root.join("Cargo.toml").exists(),
        "nothing is built before the refusal"
    );
}

// ---------------------------------------------------------------------------------------------
// The engine: what a run leaves behind must not answer for the next one
// ---------------------------------------------------------------------------------------------

#[test]
fn e1_a_second_run_starts_from_the_repository_not_from_the_last_candidate() {
    let model = model("<<<<<<< SEARCH\n    1\n=======\n    2\n>>>>>>> REPLACE");
    let tmp = tempfile::tempdir().unwrap();
    let (root, home) = (tmp.path().join("stale"), tmp.path().join("takt-home"));
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();
    std::fs::create_dir_all(root.join(".takt")).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"stale\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
    )
    .unwrap();
    std::fs::write(root.join("src/lib.rs"), "pub fn v() -> u32 {\n    1\n}\n").unwrap();
    std::fs::write(
        root.join("tests/wants_three.rs"),
        "#[test]\nfn wants_three() {\n    assert_eq!(stale::v(), 3);\n}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/wants_two.rs"),
        "#[test]\nfn wants_two() {\n    assert_eq!(stale::v(), 2);\n}\n",
    )
    .unwrap();
    std::fs::write(root.join(".takt/takt.toml"), settings(&model.endpoint)).unwrap();
    std::fs::write(
        root.join(".takt/policy.toml"),
        "[sandbox]\ntimeout_secs = 120\n",
    )
    .unwrap();
    let looped = |oracle: &str| {
        run(
            takt()
                .current_dir(&root)
                .args([
                    "loop",
                    "--file",
                    "src/lib.rs",
                    "--goal",
                    "Make the failing test pass.",
                    "--oracle",
                    oracle,
                    "--apply",
                    "--max-ticks",
                    "1",
                    "--plain",
                ])
                .env("TAKT_ENDPOINT", &model.endpoint)
                .env("TAKT_MODEL", "mock-model")
                .env("TAKT_HOME", &home),
            600,
        )
    };

    // The model answers 2 where 3 is wanted: no way to converge, and the repository stays as it was.
    let first = looped("cargo test --test wants_three");
    assert_eq!(first.code, 2, "{}", tail(&first.all()));
    assert!(
        std::fs::read_to_string(root.join("src/lib.rs"))
            .unwrap()
            .contains("    1\n")
    );

    // The repository still returns 1, so a test that wants 2 is red. The run has to see that,
    // take the model's answer, and land it.
    let second = looped("cargo test --test wants_two");
    assert!(
        !second.all().contains("ALREADY GREEN"),
        "the second run judged what the first one left in the shadow copy:\n{}",
        tail(&second.all())
    );
    assert_eq!(second.code, 0, "{}", tail(&second.all()));
    assert!(
        std::fs::read_to_string(root.join("src/lib.rs"))
            .unwrap()
            .contains("    2\n")
    );
}

// ---------------------------------------------------------------------------------------------
// Tests are confirmed before they bind
// ---------------------------------------------------------------------------------------------

#[test]
fn c1_a_wrong_case_is_set_aside_when_program_and_check_program_agree() {
    let model = model_with(Script {
        uat_ac1: UAT_AC1_ONE_WRONG.to_string(),
        ..Script::new(RIGHT)
    });
    let site = Site::new(&model, "");
    let out = site.build(&model);
    assert_eq!(
        out.code,
        0,
        "a right program must not fail on a wrong test:\n{}",
        tail(&out.all())
    );
    assert_eq!(out.last_line(), "ACCEPTED 2/2 criteria");
    no_sealed_case_reached_the_model(&model);
    for (role, text) in model.log.lock().unwrap().iter() {
        assert!(
            !text.contains("Bobby"),
            "a disputed case was shown to the model (role `{role}`)"
        );
    }

    let (dir, rec) = site.record();
    assert_eq!(listed(&rec, "confirmed"), 6);
    assert_eq!(
        listed(&rec, "disputed"),
        1,
        "the check program fails the one wrong case"
    );
    assert_eq!(
        listed(&rec, "set_aside"),
        1,
        "the program gives what the check program gave: two voices against the case"
    );
    assert_eq!(listed(&rec, "upheld"), 0);
    assert_eq!(listed(&rec, "undecided"), 0);
    assert_eq!(rec["uat"]["visible_cases"], 2);
    assert_eq!(rec["uat"]["sealed_cases"], 4);
    let aside = std::fs::read_to_string(dir.join("uat.set_aside.json"))
        .expect("uat.set_aside.json keeps what did not bind");
    assert!(aside.contains("Bobby"));
    assert!(
        !std::fs::read_to_string(dir.join("uat.visible.json"))
            .unwrap()
            .contains("Bobby")
    );
}

#[test]
fn c2_a_case_is_upheld_when_the_program_passes_it_against_the_check_program() {
    let model = model_with(Script {
        uat_ac1: uat_ac1_with(EVE_RIGHT),
        check: CHECK_WRONG_ON_EVE.to_string(),
        ..Script::new(RIGHT)
    });
    let site = Site::new(&model, "");
    let out = site.build(&model);
    assert_eq!(out.code, 0, "{}", tail(&out.all()));
    assert_eq!(out.last_line(), "ACCEPTED 2/2 criteria");
    no_sealed_case_reached_the_model(&model);
    let (_, rec) = site.record();
    assert_eq!(listed(&rec, "confirmed"), 6);
    assert_eq!(
        listed(&rec, "disputed"),
        1,
        "the check program is wrong on one name"
    );
    assert_eq!(
        listed(&rec, "upheld"),
        1,
        "the program passes the case: two voices for it"
    );
    assert_eq!(listed(&rec, "set_aside"), 0);
    assert_eq!(
        rec["uat"]["sealed_cases"], 5,
        "an upheld case binds, as a sealed one"
    );
    assert_eq!(rec["verdict"]["sealed"]["passed"], 5);
    assert_eq!(rec["verdict"]["sealed"]["failed"], 0);
}

#[test]
fn c3_where_all_three_differ_the_case_is_undecided_and_does_not_bind() {
    let model = model_with(Script {
        uat_ac1: uat_ac1_with(EVE_WRONG),
        check: CHECK_WRONG_ON_EVE.to_string(),
        ..Script::new(RIGHT)
    });
    let site = Site::new(&model, "");
    let out = site.build(&model);
    assert_eq!(out.code, 0, "{}", tail(&out.all()));
    assert_eq!(out.last_line(), "ACCEPTED 2/2 criteria");
    assert!(
        out.stdout.contains("undecided"),
        "the person is told that a case stayed undecided:\n{}",
        tail(&out.stdout)
    );
    no_sealed_case_reached_the_model(&model);
    let (dir, rec) = site.record();
    assert_eq!(listed(&rec, "disputed"), 1);
    assert_eq!(
        listed(&rec, "undecided"),
        1,
        "the case says Hey, the check program Hi, the program Hello"
    );
    assert_eq!(listed(&rec, "upheld"), 0);
    assert_eq!(listed(&rec, "set_aside"), 0);
    assert_eq!(rec["uat"]["sealed_cases"], 4);
    assert!(
        std::fs::read_to_string(dir.join("uat.set_aside.json"))
            .unwrap()
            .contains("Hey, "),
        "the undecided case is kept for the person"
    );
}

#[test]
fn c4_without_a_check_program_nothing_is_built() {
    let model = model_with(Script {
        check: String::new(),
        ..Script::new(RIGHT)
    });
    let site = Site::new(&model, "");
    let out = site.build(&model);
    assert_eq!(out.code, 2, "{}", tail(&out.all()));
    assert_eq!(out.last_line(), "NOT ACCEPTED 0/2 criteria");
    assert!(
        out.all().contains("tests not confirmed") && out.all().contains("no check program"),
        "{}",
        tail(&out.all())
    );
    assert_eq!(model.asked("check"), 3, "asked three times, then no more");
    assert_eq!(model.asked("builder"), 0);
    let (_, rec) = site.record();
    assert_eq!(rec["uat"]["confirmation"]["check_program"], "none");
}

#[test]
fn c5_a_criterion_with_too_few_binding_sealed_cases_is_not_accepted() {
    let model = model_with(Script {
        uat_ac1: UAT_AC1_THIN.to_string(),
        ..Script::new(RIGHT)
    });
    let site = Site::new(&model, "");
    let out = site.build(&model);
    assert_eq!(out.code, 2, "{}", tail(&out.all()));
    assert_eq!(out.last_line(), "NOT ACCEPTED 1/2 criteria");
    assert!(
        out.all().contains("tests not confirmed") && out.all().contains("AC-1"),
        "the reason and the criterion are named:\n{}",
        tail(&out.all())
    );
    assert_eq!(
        model.asked("uat"),
        3,
        "AC-1 and AC-2, then AC-1 once more because only one sealed case was confirmed"
    );
    assert!(
        model.asked("builder") >= 1,
        "the program is built all the same; the dispute is settled by it"
    );
    no_sealed_case_reached_the_model(&model);
    let (_, rec) = site.record();
    assert_eq!(
        listed(&rec, "confirmed"),
        5,
        "the second answer repeats the first; a case that is already there is not taken twice"
    );
    assert_eq!(listed(&rec, "set_aside"), 1);
    let status = |id: &str| {
        rec["criteria"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .map(|c| c["status"].clone())
    };
    assert_eq!(
        status("AC-1"),
        Some(serde_json::json!("failed")),
        "one binding sealed case is not enough"
    );
    assert_eq!(status("AC-2"), Some(serde_json::json!("passed")));
}

#[test]
fn c6_a_criterion_whose_visible_cases_were_all_disputed_is_accepted_when_the_program_upholds_them()
{
    let model = model_with(Script {
        uat_ac1: UAT_AC1_VISIBLE_ON_EVE.to_string(),
        check: CHECK_WRONG_ON_EVE.to_string(),
        ..Script::new(RIGHT)
    });
    let site = Site::new(&model, "");
    let out = site.build(&model);
    assert_eq!(
        out.code,
        0,
        "the program passes every case it never saw; that is enough:\n{}",
        tail(&out.all())
    );
    assert_eq!(out.last_line(), "ACCEPTED 2/2 criteria");
    assert!(
        !out.all().contains("tests not confirmed"),
        "{}",
        tail(&out.all())
    );
    no_sealed_case_reached_the_model(&model);
    for (role, text) in model.log.lock().unwrap().iter() {
        if role == "builder" || role == "plan" {
            assert!(
                !text.contains("Maeve") && !text.contains("Steve"),
                "a disputed case was shown to the model (role `{role}`)"
            );
        }
    }
    let (_, rec) = site.record();
    assert_eq!(listed(&rec, "confirmed"), 5);
    assert_eq!(
        listed(&rec, "disputed"),
        2,
        "the check program is wrong on both visible cases of AC-1"
    );
    assert_eq!(listed(&rec, "upheld"), 2);
    assert_eq!(listed(&rec, "set_aside"), 0);
    assert_eq!(
        rec["uat"]["visible_cases"], 1,
        "only the visible case of AC-2 was confirmed"
    );
    assert_eq!(
        rec["uat"]["sealed_cases"], 6,
        "four confirmed sealed cases and two upheld ones"
    );
    assert_eq!(
        rec["steps"][0]["result"], "skipped",
        "the step of AC-1 had no test to build against"
    );
    let status = |id: &str| {
        rec["criteria"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .map(|c| c["status"].clone())
    };
    assert_eq!(
        status("AC-1"),
        Some(serde_json::json!("passed")),
        "four binding cases the builder never saw"
    );
    assert_eq!(status("AC-2"), Some(serde_json::json!("passed")));
}

#[test]
fn h1_cases_can_be_read_as_sentences() {
    let tmp = tempfile::tempdir().unwrap();
    let criteria: serde_json::Value = serde_json::from_str(CRITERIA).unwrap();
    let mut cases = serde_json::from_str::<serde_json::Value>(UAT_AC1).unwrap()["cases"]
        .as_array()
        .unwrap()
        .clone();
    cases.extend(
        serde_json::from_str::<serde_json::Value>(UAT_AC2).unwrap()["cases"]
            .as_array()
            .unwrap()
            .clone(),
    );
    let doc = serde_json::json!({"format": "takt-uat/1", "program": "greet", "criteria": criteria["criteria"], "cases": cases});
    let file = tmp.path().join("uat.json");
    std::fs::write(&file, doc.to_string()).unwrap();
    let out = run(takt().args(["uat", "show"]).arg(&file), 60);
    assert_eq!(out.code, 0, "{}", tail(&out.all()));
    for part in ["AC-1.v1", "greet Ana", "Hello, Ana!", "AC-2.v1", "usage"] {
        assert!(
            out.stdout.contains(part),
            "`{part}` is missing:\n{}",
            out.stdout
        );
    }
    for raw in ["{", "\"equals\"", "\"steps\""] {
        assert!(
            !out.stdout.contains(raw),
            "sentences, not JSON ({raw}):\n{}",
            out.stdout
        );
    }
}

// ---------------------------------------------------------------------------------------------
// The admin page
// ---------------------------------------------------------------------------------------------

struct Admin {
    child: std::process::Child,
    _stdout: BufReader<std::process::ChildStdout>, // kept open: the page may print more
    first_line: String,
    port: u16,
    token: String,
}

impl Drop for Admin {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn admin(workspace: &Path, home: &Path) -> Admin {
    let mut child = takt()
        .current_dir(workspace)
        .args(["admin", "--port", "0", "--no-open"])
        .env("TAKT_HOME", home)
        .env_remove("TAKT_ENDPOINT")
        .env_remove("TAKT_MODEL")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn takt admin");
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut first_line = String::new();
    let _ = stdout.read_line(&mut first_line);
    let parsed = first_line
        .trim()
        .strip_prefix("ADMIN http://127.0.0.1:")
        .and_then(|rest| {
            let (port, token) = rest.split_once("/?token=")?;
            Some((port.parse::<u16>().ok()?, token.to_string()))
        });
    let (port, token) = parsed.unwrap_or((0, String::new()));
    Admin {
        child,
        _stdout: stdout,
        first_line,
        port,
        token,
    }
}

/// One request, one answer: (status, body).
fn http(
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect to the admin page");
    let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
    let mut req =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    if let Some(t) = token {
        req.push_str(&format!("X-Takt-Token: {t}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(body.unwrap_or(""));
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let mut rest = &raw[split..];
    let body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        let mut out = Vec::new();
        while let Some(eol) = rest.windows(2).position(|w| w == b"\r\n") {
            let size = usize::from_str_radix(
                String::from_utf8_lossy(&rest[..eol])
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim(),
                16,
            )
            .unwrap_or(0);
            let from = eol + 2;
            if size == 0 || rest.len() < from + size {
                break;
            }
            out.extend_from_slice(&rest[from..from + size]);
            rest = &rest[(from + size + 2).min(rest.len())..];
        }
        out
    } else {
        rest.to_vec()
    };
    (status, String::from_utf8_lossy(&body).to_string())
}

fn json(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap_or_else(|_| panic!("not JSON: {text}"))
}

#[test]
fn a1_the_admin_page_answers_on_this_machine_and_only_with_its_token() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("takt-home");
    std::fs::create_dir_all(&home).unwrap();
    let page = admin(tmp.path(), &home);
    assert!(
        page.port > 0 && page.token.len() >= 16,
        "the first line must be `ADMIN http://127.0.0.1:<port>/?token=<token>` with a token of 16 characters or more, got {:?}",
        page.first_line
    );

    let (ok, body) = http(
        page.port,
        "GET",
        &format!("/api/health?token={}", page.token),
        None,
        None,
    );
    assert_eq!(ok, 200);
    assert_eq!(
        json(&body)["ok"],
        true,
        "health answers {{\"ok\": true, ...}}: {body}"
    );
    assert_eq!(
        http(page.port, "GET", "/api/health", Some(&page.token), None).0,
        200,
        "the token is taken from the header too"
    );
    assert_eq!(
        http(page.port, "GET", "/api/health", None, None).0,
        401,
        "no token, no answer"
    );
    assert_eq!(
        http(page.port, "GET", "/api/health?token=wrong", None, None).0,
        401,
        "a wrong token, no answer"
    );

    let (status, html) = http(
        page.port,
        "GET",
        &format!("/?token={}", page.token),
        None,
        None,
    );
    assert_eq!(status, 200);
    assert!(
        html.to_lowercase().contains("<html"),
        "the page itself is served at /"
    );
    let low = html.to_lowercase();
    for outside in ["http://", "https://"] {
        let loaded = low.match_indices(outside).any(|(i, _)| {
            let before = &low[i.saturating_sub(12)..i];
            before.contains("src=") || before.contains("url(") || before.contains("import ")
        });
        assert!(
            !loaded,
            "the page loads nothing from the network ({outside})"
        );
        let linked = low
            .match_indices("<link")
            .any(|(i, _)| low[i..].split('>').next().unwrap_or("").contains(outside));
        assert!(
            !linked,
            "the page links no style or script from the network ({outside})"
        );
    }
}

#[test]
fn a2_a_build_can_be_led_from_the_page_alone() {
    let model = model(RIGHT);
    let tmp = tempfile::tempdir().unwrap();
    let (workspace, home) = (tmp.path().join("workspace"), tmp.path().join("takt-home"));
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    // No settings in the workspace: the ones in the takt home folder apply.
    std::fs::write(home.join("takt.toml"), settings(&model.endpoint)).unwrap();
    let page = admin(&workspace, &home);
    assert!(
        page.port > 0,
        "takt admin did not start: {:?}",
        page.first_line
    );
    let (port, token) = (page.port, page.token.as_str());
    let get = |path: &str| http(port, "GET", path, Some(token), None);
    let post = |path: &str, body: serde_json::Value| {
        http(port, "POST", path, Some(token), Some(&body.to_string()))
    };

    let start = serde_json::json!({"name": "greet", "spec": SPEC, "auto": false});
    assert_eq!(
        http(port, "POST", "/api/builds", None, Some(&start.to_string())).0,
        401,
        "nothing starts without the token"
    );
    assert!(!workspace.join("greet").exists());
    let (status, body) = post("/api/builds", start);
    assert_eq!(status, 201, "{body}");
    let id = json(&body)["id"].as_str().expect("id").to_string();
    assert!(
        !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'),
        "an id is made of letters, digits and `-`: {id:?}"
    );

    let wait =
        |what: &str, secs: u64, done: &dyn Fn(&serde_json::Value) -> bool| -> serde_json::Value {
            let deadline = Instant::now() + Duration::from_secs(secs);
            loop {
                let (status, body) = get(&format!("/api/builds/{id}"));
                assert_eq!(status, 200, "{body}");
                let record = json(&body);
                if done(&record) {
                    return record;
                }
                assert!(
                    Instant::now() < deadline,
                    "waited {secs} s for {what}; the record says phase={} waiting_for={}",
                    record["phase"],
                    record["waiting_for"]
                );
                std::thread::sleep(Duration::from_millis(300));
            }
        };

    let asked = wait("the questions", 120, &|r| r["waiting_for"] == "answers");
    assert_eq!(asked["questions"][0]["id"], "Q1");
    assert_eq!(asked["questions"][0]["default"], "English");
    assert_eq!(
        get(&format!("/api/builds/{id}/sealed")).0,
        409,
        "sealed cases are not shown before the verdict"
    );
    assert_eq!(
        post(
            &format!("/api/builds/{id}/criteria"),
            serde_json::json!({"accept": true})
        )
        .0,
        409,
        "there is nothing to accept yet"
    );
    assert_eq!(
        post(
            &format!("/api/builds/{id}/answers"),
            serde_json::json!({"answers": {"Q1": "Serbian"}})
        )
        .0,
        200
    );

    let shown = wait("the criteria", 120, &|r| r["waiting_for"] == "criteria");
    assert_eq!(shown["criteria"].as_array().map(|c| c.len()), Some(2));
    assert_eq!(shown["answers"][0]["answer"], "Serbian");
    assert_eq!(
        model.asked("uat"),
        0,
        "no acceptance test is written before the person agrees to the criteria"
    );
    assert_eq!(
        post(
            &format!("/api/builds/{id}/criteria"),
            serde_json::json!({"accept": true})
        )
        .0,
        200
    );

    let end = wait("the verdict", 900, &|r| {
        ["accepted", "not_accepted", "stopped"]
            .iter()
            .any(|p| r["phase"] == *p)
    });
    assert_eq!(end["phase"], "accepted", "{end}");
    assert_eq!(end["approved_by"], "person");
    assert_eq!(end["verdict"]["accepted"], true);
    assert_eq!(end["verdict"]["sealed"]["passed"], 4);
    assert!(
        std::fs::read_to_string(workspace.join("greet/src/main.rs"))
            .unwrap()
            .contains("Hello, {}!")
    );
    assert!(
        workspace.join("greet/.takt/build/latest").exists(),
        "the record lies where the command line would put it"
    );
    no_sealed_case_reached_the_model(&model);

    let (status, body) = get(&format!("/api/builds/{id}/sealed"));
    assert_eq!(status, 200);
    assert!(
        body.contains("SEALEDMARKzoran"),
        "after the verdict the sealed cases can be read"
    );
    let (status, body) = get("/api/builds");
    assert_eq!(status, 200);
    assert!(
        json(&body)["builds"]
            .as_array()
            .map(|b| b
                .iter()
                .any(|x| x["id"] == id.as_str() && x["name"] == "greet"))
            .unwrap_or(false),
        "{body}"
    );
    assert_eq!(
        post(
            "/api/builds",
            serde_json::json!({"name": "greet", "spec": SPEC, "auto": true})
        )
        .0,
        409,
        "a folder that is not empty is not built over"
    );
}

#[test]
fn a3_a_waiting_build_survives_a_restart_of_the_page() {
    let model = model(RIGHT);
    let tmp = tempfile::tempdir().unwrap();
    let (workspace, home) = (tmp.path().join("workspace"), tmp.path().join("takt-home"));
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join("takt.toml"), settings(&model.endpoint)).unwrap();

    let first = admin(&workspace, &home);
    assert!(
        first.port > 0,
        "takt admin did not start: {:?}",
        first.first_line
    );
    let start = serde_json::json!({"name": "greet", "spec": SPEC, "auto": false});
    let (status, body) = http(
        first.port,
        "POST",
        "/api/builds",
        Some(&first.token),
        Some(&start.to_string()),
    );
    assert_eq!(status, 201, "{body}");
    let id = json(&body)["id"].as_str().expect("id").to_string();
    let wait = |port: u16,
                token: &str,
                what: &str,
                secs: u64,
                done: &dyn Fn(&serde_json::Value) -> bool|
     -> serde_json::Value {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            let (status, body) = http(port, "GET", &format!("/api/builds/{id}"), Some(token), None);
            assert_eq!(status, 200, "{body}");
            let record = json(&body);
            if done(&record) {
                return record;
            }
            assert!(
                Instant::now() < deadline,
                "waited {secs} s for {what}; phase={} waiting_for={}",
                record["phase"],
                record["waiting_for"]
            );
            std::thread::sleep(Duration::from_millis(300));
        }
    };
    wait(first.port, &first.token, "the questions", 120, &|r| {
        r["waiting_for"] == "answers"
    });
    drop(first); // the page goes away while the build waits for the person

    let second = admin(&workspace, &home);
    assert!(
        second.port > 0,
        "takt admin did not start again: {:?}",
        second.first_line
    );
    let (port, token) = (second.port, second.token.as_str());
    let again = wait(
        port,
        token,
        "the same question after the restart",
        60,
        &|r| r["waiting_for"] == "answers",
    );
    assert_eq!(again["questions"][0]["id"], "Q1");
    assert_eq!(
        http(
            port,
            "POST",
            &format!("/api/builds/{id}/answers"),
            Some(token),
            Some(&serde_json::json!({"answers": {"Q1": "Serbian"}}).to_string())
        )
        .0,
        200
    );
    wait(port, token, "the criteria", 120, &|r| {
        r["waiting_for"] == "criteria"
    });
    assert_eq!(
        http(
            port,
            "POST",
            &format!("/api/builds/{id}/criteria"),
            Some(token),
            Some(&serde_json::json!({"accept": true}).to_string())
        )
        .0,
        200
    );
    let end = wait(port, token, "the verdict", 900, &|r| {
        ["accepted", "not_accepted", "stopped"]
            .iter()
            .any(|p| r["phase"] == *p)
    });
    assert_eq!(end["phase"], "accepted", "{end}");
    assert_eq!(end["answers"][0]["answer"], "Serbian");
    assert_eq!(end["approved_by"], "person");
}
