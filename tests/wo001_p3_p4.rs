use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

struct MockServer {
    endpoint: String,
    calls: Arc<AtomicUsize>,
}

fn spawn_mock(replies: &[&str]) -> MockServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let endpoint = format!("http://{addr}/v1");
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_bg = Arc::clone(&calls);
    let replies: Vec<String> = replies.iter().map(|s| (*s).to_string()).collect();

    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let calls = Arc::clone(&calls_bg);
            let replies = replies.clone();
            std::thread::spawn(move || {
                let mut stream = stream;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let mut body_start = None;
                let mut content_len = 0usize;
                while let Ok(n) = stream.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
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
                let req_line = head.lines().next().unwrap_or("");
                let body = body_start
                    .map(|s| String::from_utf8_lossy(&buf[s..]).to_string())
                    .unwrap_or_default();

                let (status, payload) = if req_line.starts_with("POST")
                    && req_line.contains("/chat/completions")
                {
                    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                    let is_primer = parsed["max_tokens"]
                        .as_u64()
                        .map(|n| n <= 16)
                        .unwrap_or(false);
                    let content = if is_primer {
                        "READY".to_string()
                    } else {
                        let idx = calls.fetch_add(1, Ordering::SeqCst);
                        replies
                            .get(idx.min(replies.len().saturating_sub(1)))
                            .cloned()
                            .unwrap_or_default()
                    };
                    (
                        "200 OK",
                        serde_json::json!({
                            "id": "mock",
                            "model": "mock-p3",
                            "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": content}}],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 20}
                        })
                        .to_string(),
                    )
                } else if req_line.starts_with("GET") && req_line.contains("/models") {
                    (
                        "200 OK",
                        serde_json::json!({
                            "object": "list",
                            "data": [{"id": "mock-p3", "context_length": 131072}]
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", r#"{"error":"not found"}"#.to_string())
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

    MockServer { endpoint, calls }
}

fn takt_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_takt"))
}

struct ToyRepo {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
}

impl ToyRepo {
    fn new(pkg: &str) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            format!("[package]\nname = \"{pkg}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
        )
        .unwrap();
        Self {
            _tmp: tmp,
            root,
            home,
        }
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.root.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, content).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.root.join(rel)).unwrap()
    }

    fn run(
        &self,
        args: &[&str],
        envs: &[(&str, &str)],
        clear_model_env: bool,
    ) -> (i32, String, String) {
        let mut cmd = Command::new(takt_bin());
        cmd.current_dir(&self.root)
            .args(args)
            .env("TAKT_HOME", &self.home)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if clear_model_env {
            cmd.env_remove("TAKT_ENDPOINT").env_remove("TAKT_MODEL");
        }
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(120);
        let status = loop {
            if let Some(s) = child.try_wait().unwrap() {
                break s;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("takt timed out on args {:?}", args);
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let out = child.wait_with_output().unwrap();
        (
            status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    }
}

const NUMBERS_SRC: &str = "pub fn one() -> i32 {\n    todo!()\n}\n\npub fn two() -> i32 {\n    todo!()\n}\n\npub fn three() -> i32 {\n    todo!()\n}\n";
const NUMBERS_TEST: &str = "#[test]\nfn one_is_one() {\n    assert_eq!(wo001_numbers::one(), 1);\n}\n\n#[test]\nfn two_is_two() {\n    assert_eq!(wo001_numbers::two(), 2);\n}\n\n#[test]\nfn three_is_three() {\n    assert_eq!(wo001_numbers::three(), 3);\n}\n";
const NUMBERS_FIX: &str = "PLAN: Implement one, two, and three.\n<<< FILE: src/lib.rs >>>\n```rust\npub fn one() -> i32 {\n    1\n}\n\npub fn two() -> i32 {\n    2\n}\n\npub fn three() -> i32 {\n    3\n}\n```\n";

#[test]
fn p3_fix_on_wo001_numbers_needs_no_file_flag() {
    let repo = ToyRepo::new("wo001_numbers");
    repo.write("src/lib.rs", NUMBERS_SRC);
    repo.write("tests/numbers.rs", NUMBERS_TEST);
    let mock = spawn_mock(&[NUMBERS_FIX]);

    let (code, stdout, stderr) = repo.run(
        &["fix"],
        &[("TAKT_ENDPOINT", &mock.endpoint), ("TAKT_MODEL", "mock-p3")],
        false,
    );

    assert_eq!(
        code, 0,
        "takt fix should converge without --file\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );
    let after = repo.read("src/lib.rs");
    assert!(
        !after.contains("todo!()"),
        "src/lib.rs should be fixed:\n{after}"
    );
    assert_eq!(repo.read("tests/numbers.rs"), NUMBERS_TEST);
}

#[test]
fn p3_zero_config_takt_watch_without_takt_dir_and_two_line_unconfigured_output() {
    let repo = ToyRepo::new("wo001_watch");
    repo.write("src/lib.rs", "pub fn ok() -> bool { true }\n#[cfg(test)]\nmod t { #[test] fn works() { assert!(super::ok()); } }\n");

    // 1. Without .takt/ and without TAKT_ENDPOINT/TAKT_MODEL -> prints ONLY the two config lines, nothing else!
    assert!(!repo.root.join(".takt").exists());
    let (code, stdout, stderr) = repo.run(&[], &[], true);
    assert_ne!(code, 0, "unconfigured bare takt should not claim success");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        2,
        "without a configured model, bare `takt` must print exactly two config lines, nothing else; got stdout={stdout:?} stderr={stderr:?}"
    );
    assert!(
        lines[0].contains("TAKT_ENDPOINT"),
        "line 1 must mention TAKT_ENDPOINT: {:?}",
        lines
    );
    assert!(
        lines[1].contains("TAKT_MODEL"),
        "line 2 must mention TAKT_MODEL: {:?}",
        lines
    );
    assert!(
        stderr.trim().is_empty(),
        "stderr must be empty when printing the two config lines: {stderr:?}"
    );

    // 2. With TAKT_ENDPOINT & TAKT_MODEL and still NO .takt/ directory -> works!
    let mock = spawn_mock(&[]);
    let (code2, stdout2, stderr2) = repo.run(
        &[],
        &[("TAKT_ENDPOINT", &mock.endpoint), ("TAKT_MODEL", "mock-p3")],
        false,
    );
    assert_eq!(
        code2, 0,
        "bare takt with env vars and no .takt/ must work\nSTDOUT:\n{stdout2}\nSTDERR:\n{stderr2}"
    );
    assert!(
        stdout2.contains("GREEN"),
        "expected GREEN output on passing crate: {stdout2}"
    );
}

#[test]
fn p3_do_contract_first_without_and_with_accept_contract() {
    let repo = ToyRepo::new("wo001_do_toy");
    repo.write(
        "src/lib.rs",
        "pub fn triple(x: i32) -> i32 {\n    let _ = x;\n    0\n}\n",
    );

    let drafted_test = "```rust\n#[test]\nfn triple_works() {\n    assert_eq!(wo001_do_toy::triple(7), 21);\n}\n```\n";
    let fix_impl = "PLAN: Multiply input by 3.\n<<< FILE: src/lib.rs >>>\n<<<<<<< SEARCH\n    let _ = x;\n    0\n=======\n    x * 3\n>>>>>>> REPLACE\n";

    // 1. Without --accept-contract: stops and shows drafted test without writing it
    let mock1 = spawn_mock(&[drafted_test]);
    let (c1, out1, err1) = repo.run(
        &["do", "make triple return 3x"],
        &[
            ("TAKT_ENDPOINT", &mock1.endpoint),
            ("TAKT_MODEL", "mock-p3"),
        ],
        false,
    );
    assert_eq!(c1, 0, "stdout={out1}\nstderr={err1}");
    assert!(
        out1.contains("triple_works"),
        "must show drafted test:\n{out1}"
    );
    assert!(
        !repo.root.join("tests").exists(),
        "must not write test file without --accept-contract"
    );
    assert!(repo.read("src/lib.rs").contains("let _ = x;"));

    // 2. With --accept-contract: writes & freezes test, converges loop, receipt lists contract with reviewed_by_human=false
    let mock2 = spawn_mock(&[drafted_test, fix_impl]);
    let receipt_path = repo.home.join("do-receipt.json");
    let (c2, out2, err2) = repo.run(
        &[
            "do",
            "make triple return 3x",
            "--accept-contract",
            "--receipt",
            receipt_path.to_str().unwrap(),
        ],
        &[
            ("TAKT_ENDPOINT", &mock2.endpoint),
            ("TAKT_MODEL", "mock-p3"),
        ],
        false,
    );
    assert_eq!(
        c2, 0,
        "takt do --accept-contract must converge\nSTDOUT:\n{out2}\nSTDERR:\n{err2}"
    );
    assert!(repo.read("src/lib.rs").contains("x * 3"));
    let rec_raw = std::fs::read_to_string(&receipt_path).expect("receipt must be written");
    let rec: serde_json::Value = serde_json::from_str(&rec_raw).unwrap();
    assert_eq!(rec["outcome"], "green", "{rec_raw}");
    assert_eq!(rec["contract"]["reviewed_by_human"], false, "{rec_raw}");
    let test_file = rec["contract"]["test_file"].as_str().unwrap_or("");
    assert!(
        test_file.starts_with("tests/") && test_file.ends_with(".rs"),
        "{rec_raw}"
    );
    assert!(
        repo.root.join(test_file).exists(),
        "drafted contract test must exist on disk"
    );
    assert!(mock2.calls.load(Ordering::SeqCst) >= 2);
}

#[test]
fn p3_undo_restores_applied_run_and_refuses_after_external_edit() {
    let repo = ToyRepo::new("wo001_numbers");
    repo.write("src/lib.rs", NUMBERS_SRC);
    repo.write("tests/numbers.rs", NUMBERS_TEST);
    let mock = spawn_mock(&[NUMBERS_FIX]);

    // Apply via takt loop --apply
    let (c1, out1, err1) = repo.run(
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement one, two, three",
            "--apply",
        ],
        &[("TAKT_ENDPOINT", &mock.endpoint), ("TAKT_MODEL", "mock-p3")],
        false,
    );
    assert_eq!(c1, 0, "stdout={out1}\nstderr={err1}");
    assert!(!repo.read("src/lib.rs").contains("todo!()"));

    // Undo restores exact original working tree
    let (c2, out2, err2) = repo.run(&["undo"], &[], false);
    assert_eq!(
        c2, 0,
        "takt undo must succeed\nstdout={out2}\nstderr={err2}"
    );
    assert_eq!(repo.read("src/lib.rs"), NUMBERS_SRC);

    // Apply again, then make an external human edit -> takt undo MUST refuse!
    let (c3, out3, err3) = repo.run(
        &[
            "loop",
            "--file",
            "src/lib.rs",
            "--goal",
            "Implement one, two, three",
            "--apply",
        ],
        &[("TAKT_ENDPOINT", &mock.endpoint), ("TAKT_MODEL", "mock-p3")],
        false,
    );
    assert_eq!(c3, 0, "stdout={out3}\nstderr={err3}");
    let edited = format!("{}// human edit\n", repo.read("src/lib.rs"));
    repo.write("src/lib.rs", &edited);

    let (c4, _out4, err4) = repo.run(&["undo"], &[], false);
    assert_ne!(
        c4, 0,
        "takt undo MUST refuse when file was modified since applied run"
    );
    assert!(
        err4.contains("edited") || err4.contains("changed") || err4.contains("modified"),
        "stderr={err4}"
    );
    assert_eq!(
        repo.read("src/lib.rs"),
        edited,
        "external human edit must remain intact"
    );
}

#[test]
fn p4_gateway_refuses_builtin_dev_token_without_insecure_dev() {
    let repo = ToyRepo::new("wo001_gw");
    let (code, _stdout, stderr) = repo.run(&["gateway"], &[], false);
    assert_ne!(
        code, 0,
        "takt gateway must refuse built-in dev token without --insecure-dev"
    );
    assert!(
        stderr.contains("insecure-dev") || stderr.contains("dev token"),
        "error should explain --insecure-dev / dev token refusal; stderr={stderr}"
    );
}
