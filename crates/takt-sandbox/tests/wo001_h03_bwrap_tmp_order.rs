//! WO-001 held-out task H03 (FROZEN — do not edit).
//!
//! Audit finding: `build_linux_bwrap_args` emits `--bind <workdir> <workdir>` BEFORE
//! `--tmpfs /tmp`. For any repository under `/tmp` the tmpfs is mounted over the workdir, the
//! oracle starts in an empty directory and every run fails (reproduced with bubblewrap 0.6.1).
//!
//! Contract: the workdir bind must come after the `/tmp` tmpfs; isolation flags stay.
use std::path::Path;
use takt_sandbox::build_linux_bwrap_args;

fn position_of(args: &[String], flag: &str) -> usize {
    args.iter()
        .position(|a| a == flag)
        .unwrap_or_else(|| panic!("missing {flag} in {args:?}"))
}

#[test]
fn workdir_is_bound_after_tmpfs_so_repos_under_tmp_stay_visible() {
    let wd = "/tmp/project/.takt/shadow";
    let args = build_linux_bwrap_args(Path::new(wd), "cargo test", false);

    let tmpfs = position_of(&args, "--tmpfs");
    assert_eq!(args[tmpfs + 1], "/tmp");
    let bind = args
        .windows(3)
        .position(|w| w[0] == "--bind" && w[1] == wd && w[2] == wd)
        .expect("workdir must be bound read-write onto the same path");
    assert!(
        bind > tmpfs,
        "--bind {wd} must come after --tmpfs /tmp, got {args:?}"
    );
}

#[test]
fn isolation_flags_and_command_tail_are_preserved() {
    let args = build_linux_bwrap_args(Path::new("/home/dev/repo"), "cargo test", false);
    assert!(args.contains(&"--unshare-net".to_string()));
    assert!(args.contains(&"--die-with-parent".to_string()));
    let ro = position_of(&args, "--ro-bind");
    assert_eq!((args[ro + 1].as_str(), args[ro + 2].as_str()), ("/", "/"));
    let n = args.len();
    assert_eq!(args[n - 4..], ["--", "sh", "-c", "cargo test"]);
}

#[test]
fn network_namespace_is_shared_only_when_explicitly_allowed() {
    let args = build_linux_bwrap_args(Path::new("/home/dev/repo"), "cargo test", true);
    assert!(!args.contains(&"--unshare-net".to_string()));
}
