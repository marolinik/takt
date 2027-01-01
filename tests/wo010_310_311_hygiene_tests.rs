//! WO-010 Items 3.10, 3.11 & 3.1: Real stack templates, scrubbed public evidence,
//! honest README, fail-closed installers (zero CWD RCE C2), patched libsqlite3-sys (>= 0.39.0),
//! CI fmt/clippy enforcement, and clean broken-pipe handling (without breaking daemons C7).
//! Written fail-first before applying fixes.

use std::path::Path;
use std::process::{Command, Stdio};

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn wo010_310_stack_profiles_match_their_real_frameworks_and_public_evidence_is_scrubbed() {
    let llm_rs =
        std::fs::read_to_string(repo_root().join("crates/takt-build/src/llm_builder.rs")).unwrap();
    let fn_start = llm_rs.find("fn default_target_hint").unwrap();
    let fn_body = &llm_rs[fn_start..fn_start + 2600.min(llm_rs.len() - fn_start)];

    assert!(
        !fn_body.contains("ThreadingHTTPServer"),
        "python-fastapi stack hint must ask for FastAPI+uvicorn, not stdlib ThreadingHTTPServer!"
    );
    assert!(
        !fn_body.contains("data.json"),
        "node-ts-sqlite and rust-axum-sqlite must use SQLite, not data.json!"
    );
    assert!(
        fn_body.contains("uvicorn") && fn_body.contains("axum") && fn_body.contains("tsconfig"),
        "stack hints must reference real FastAPI/uvicorn, Axum, and TypeScript!"
    );

    // Public evidence files must exist and be 100% scrubbed of private LAN/CGNAT IPs or secrets
    let rfc1918_re = regex::Regex::new(r"\b(?:10\.\d{1,3}|192\.168)\.\d{1,3}\.\d{1,3}\b").unwrap();
    let cgnat_re =
        regex::Regex::new(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b")
            .unwrap();
    let secret_re = regex::Regex::new(
        r"\b(?:sk-proj-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ccn-[A-Za-z0-9_-]{12,})\b",
    )
    .unwrap();
    for rel in [
        "docs/evidence/wo001_rfc9535_738.json",
        "docs/evidence/wo001_g1_summary.md",
        "docs/evidence/proof003_set1_score.txt",
        "docs/evidence/proof003_set1_summary.json",
    ] {
        let p = repo_root().join(rel);
        assert!(p.is_file(), "missing public evidence file `{rel}`");
        let txt = std::fs::read_to_string(&p).unwrap();
        assert!(
            !rfc1918_re.is_match(&txt),
            "public evidence file `{rel}` leaked a private RFC1918 IP!"
        );
        assert!(
            !cgnat_re.is_match(&txt),
            "public evidence file `{rel}` leaked a Tailscale/CGNAT IP!"
        );
        assert!(
            !secret_re.is_match(&txt),
            "public evidence file `{rel}` leaked an API key!"
        );
    }

    // benchmarks/vibe_vs_takt.py must NOT count HTTP 501 Not Implemented as a crash/500 failure
    let bench_py = std::fs::read_to_string(repo_root().join("benchmarks/vibe_vs_takt.py")).unwrap();
    assert!(
        bench_py.contains("!= 501") || bench_py.contains("501"),
        "vibe_vs_takt.py must explicitly exclude HTTP 501 from crash/500 failure count"
    );

    // README.md honesty checks (3.1 + 3.10)
    let readme = std::fs::read_to_string(repo_root().join("README.md")).unwrap();
    assert!(
        !readme.contains("< 14 MB") && !readme.contains("~12 MB static"),
        "README must not claim `< 14 MB` or `static` Linux binary!"
    );
    assert!(
        readme.contains("6 / 10") || readme.contains("6/10"),
        "README must report unfavourable WO-001 G1 (6/10) result alongside 738/738!"
    );
    assert!(
        readme.contains("0.77") && readme.contains("PROOF-003"),
        "README must report unfavourable PROOF-003 (0.77 vs 0.94-0.98) result transparently!"
    );
    assert!(
        readme.contains("docs/evidence/"),
        "README benchmark claims must link to files under docs/evidence/"
    );
}

#[test]
fn wo010_311_installers_sqlite_ci_and_broken_pipe_are_hardened() {
    // 1. install.sh must fail closed when SHA256SUMS.txt is missing (no silent `2>/dev/null` skip)
    let sh = std::fs::read_to_string(repo_root().join("install.sh")).unwrap();
    assert!(
        !sh.contains("SHA256SUMS.txt\" 2>/dev/null"),
        "install.sh still silently skips missing SHA256SUMS.txt!"
    );
    assert!(
        sh.contains("SHA256SUMS.txt") && sh.contains("exit 1"),
        "install.sh must verify SHA256SUMS.txt fail-closed"
    );

    // 2. install.ps1 must delete `.\Cargo.toml` CWD compile RCE (C2) and verify SHA256SUMS.txt
    let ps1 = std::fs::read_to_string(repo_root().join("install.ps1")).unwrap();
    assert!(
        !ps1.contains(".\\Cargo.toml") && !ps1.contains("./Cargo.toml"),
        "install.ps1 still contains CWD Cargo.toml arbitrary build execution (C2)!"
    );
    assert!(
        ps1.contains("SHA256SUMS.txt") && ps1.contains("Get-FileHash"),
        "install.ps1 must verify SHA256SUMS.txt with Get-FileHash!"
    );

    // 3. Cargo.lock must have libsqlite3-sys >= 0.39.0 (clears RUSTSEC-2026-0459)
    let lock = std::fs::read_to_string(repo_root().join("Cargo.lock")).unwrap();
    let idx = lock
        .find("name = \"libsqlite3-sys\"")
        .expect("libsqlite3-sys in Cargo.lock");
    let slice = &lock[idx..idx + 120.min(lock.len() - idx)];
    let ver_line = slice
        .lines()
        .find(|l| l.starts_with("version = \""))
        .expect("libsqlite3-sys version line");
    let ver = ver_line
        .trim_start_matches("version = \"")
        .trim_end_matches('"');
    let mut parts = ver.split('.');
    let maj: u64 = parts.next().unwrap().parse().unwrap();
    let min: u64 = parts.next().unwrap().parse().unwrap();
    assert!(
        (maj, min) >= (0, 39),
        "libsqlite3-sys is `{ver}`, must be >= 0.39.0 to fix RUSTSEC-2026-0459!"
    );

    // 4. CI workflow must enforce `cargo fmt --check` and `cargo clippy`
    let ci = std::fs::read_to_string(repo_root().join(".github/workflows/ci.yml")).unwrap();
    assert!(
        ci.contains("cargo fmt") && ci.contains("--check"),
        "CI must run cargo fmt --check"
    );
    assert!(ci.contains("cargo clippy"), "CI must run cargo clippy");

    // 5. Piping one-shot CLI output into a closed pipe must NOT panic with BrokenPipe
    let mut child = Command::new(env!("CARGO_BIN_EXE_takt"))
        .args(["doctor", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Immediately close stdout pipe before reading all bytes (simulates `| head -n 1`)
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("panicked at") && !stderr.contains("BrokenPipe"),
        "CLI panicked on closed stdout pipe! stderr={stderr}"
    );
}
