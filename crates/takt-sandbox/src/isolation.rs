use std::path::Path;

fn escape_seatbelt_path(p: &Path) -> String {
    let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    canon
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

/// Builds a macOS Seatbelt (`sandbox-exec -p <profile>`) kernel profile confining file writes
/// strictly to the sandbox `workdir`, optional `extra_write_dir` (e.g. `CARGO_TARGET_DIR`), and
/// temp directory, while denying non-localhost outbound network when `allow_network == false`.
pub fn build_macos_seatbelt_profile_with_target(
    workdir: &Path,
    extra_write_dir: Option<&Path>,
    allow_network: bool,
) -> String {
    let wd = escape_seatbelt_path(workdir);
    let tmp = escape_seatbelt_path(&std::env::temp_dir());
    let mut write_rules = format!(
        "(subpath \"{wd}\") (subpath \"/tmp\") (subpath \"/private/tmp\") (subpath \"{tmp}\") (literal \"/dev/null\") (literal \"/dev/dtracehelper\")"
    );
    if let Some(extra) = extra_write_dir {
        let ex = escape_seatbelt_path(extra);
        write_rules.push_str(&format!(" (subpath \"{ex}\")"));
    }
    if let Ok(ch) = std::env::var("CARGO_HOME")
        && !ch.trim().is_empty()
    {
        let lock_file = Path::new(ch.trim()).join(".package-cache");
        let lf = escape_seatbelt_path(&lock_file);
        write_rules.push_str(&format!(" (literal \"{lf}\")"));
    }
    let net_rule = if allow_network {
        "(allow network*)"
    } else {
        "(deny network-outbound)\n(allow network-outbound (local ip \"localhost:*\"))"
    };
    format!(
        "(version 1)\n\
         (deny default)\n\
         (allow process*)\n\
         (allow signal (target self))\n\
         (allow sysctl-read)\n\
         (allow mach-lookup)\n\
         (allow ipc-posix-shm*)\n\
         (allow file-read*)\n\
         (allow file-ioctl)\n\
         (allow file-write* {write_rules})\n\
         {net_rule}\n"
    )
}

/// Builds a macOS Seatbelt (`sandbox-exec -p <profile>`) kernel profile confining file writes
/// strictly to the sandbox `workdir` & temp directory, and denying outbound network when
/// `allow_network == false`.
pub fn build_macos_seatbelt_profile(workdir: &Path, allow_network: bool) -> String {
    build_macos_seatbelt_profile_with_target(workdir, None, allow_network)
}

/// Builds Linux `bwrap` (bubblewrap) isolation arguments for zero-network sandboxed execution
/// when `bwrap` is installed and usable on the host, binding both `workdir` and optional
/// `extra_write_dir` (e.g. `CARGO_TARGET_DIR`) read-write.
pub fn build_linux_bwrap_args_with_target(
    workdir: &Path,
    extra_write_dir: Option<&Path>,
    cmd_str: &str,
    allow_network: bool,
) -> Vec<String> {
    let canon_wd = std::fs::canonicalize(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    let wd = canon_wd.to_string_lossy().to_string();
    let mut args = vec![
        "--die-with-parent".into(),
        "--ro-bind".into(),
        "/".into(),
        "/".into(),
        "--tmpfs".into(),
        "/tmp".into(),
        "--bind".into(),
        wd.clone(),
        wd.clone(),
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
    ];
    if let Some(extra) = extra_write_dir {
        let _ = std::fs::create_dir_all(extra);
        let canon_ex = std::fs::canonicalize(extra).unwrap_or_else(|_| extra.to_path_buf());
        let ex = canon_ex.to_string_lossy().to_string();
        if ex != wd {
            args.extend(["--bind".into(), ex.clone(), ex]);
        }
    }
    if let Ok(ch) = std::env::var("CARGO_HOME")
        && !ch.trim().is_empty()
    {
        let lock_file = Path::new(ch.trim()).join(".package-cache");
        if lock_file.is_file() {
            let lf = lock_file.to_string_lossy().to_string();
            args.extend(["--bind".into(), lf.clone(), lf]);
        }
    }
    args.extend(["--chdir".into(), wd]);
    if !allow_network {
        args.push("--unshare-net".into());
    }
    args.extend(["--".into(), "sh".into(), "-c".into(), cmd_str.into()]);
    args
}

/// Builds Linux `bwrap` (bubblewrap) isolation arguments for zero-network sandboxed execution
/// when `bwrap` is installed on the host.
pub fn build_linux_bwrap_args(workdir: &Path, cmd_str: &str, allow_network: bool) -> Vec<String> {
    build_linux_bwrap_args_with_target(workdir, None, cmd_str, allow_network)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_strict_seatbelt_and_bwrap_profiles() {
        let sb = build_macos_seatbelt_profile(Path::new("/tmp/takt-sb"), false);
        assert!(sb.contains("(deny network-outbound)"));
        assert!(sb.contains("/tmp/takt-sb"));

        let bwrap = build_linux_bwrap_args(Path::new("/tmp/takt-sb"), "cargo test", false);
        assert!(bwrap.contains(&"--unshare-net".to_string()));
        assert!(bwrap.contains(&"--die-with-parent".to_string()));
    }
}
