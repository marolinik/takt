use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

fn escape_seatbelt_path(p: &Path) -> String {
    let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    canon
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

/// Returns `true` if `path` is a symlink (or Windows reparse point / NTFS junction).
pub fn is_symlink_or_reparse(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Explicit container/CI opt-out for hosts where Linux `bwrap` or macOS `sandbox-exec` cannot run.
/// Off by default so Unix sandboxing fails closed instead of silently running unsandboxed.
pub fn allow_unsandboxed_override() -> bool {
    std::env::var("TAKT_ALLOW_UNSANDBOXED").ok().as_deref() == Some("1")
}

/// Returns an isolated per-repository Cargo target directory under TAKT's own home directory
/// (`<TAKT_HOME>/t/<repo-hash>`) rather than `<repo>/target` so untrusted repository symlinks
/// (such as `target -> $HOME`) can never become writable sandbox mounts.
pub fn safe_cargo_target_dir(repo_root: &Path) -> PathBuf {
    let canon = std::fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let key = blake3::hash(canon.to_string_lossy().as_bytes()).to_hex()[..16].to_string();
    crate::takt_home_dir().join("t").join(key)
}

/// Validates that `extra` is safe to bind read-write inside an OS sandbox (`bwrap`/`sandbox-exec`):
/// - Rejects any symlink/reparse point on `extra` itself.
/// - If `extra` is syntactically under `workdir` (or `canon_wd`), walks every relative component
///   checking `is_symlink_or_reparse` and ensures canonical resolution stays inside `canon_wd`
///   (defeating `target -> $HOME` or `target -> ~/.ssh` repository symlink attacks).
/// - Rejects mounting filesystem root `/` or the user's `$HOME` directory itself read-write.
pub fn validate_safe_extra_write_dir(workdir: &Path, extra: &Path) -> Result<PathBuf> {
    let canon_wd = std::fs::canonicalize(workdir).unwrap_or_else(|_| workdir.to_path_buf());

    if is_symlink_or_reparse(extra) {
        bail!(
            "Refusing symlinked sandbox extra_write_dir `{}`",
            extra.display()
        );
    }

    // If `extra` is syntactically under `workdir` (or `canon_wd`), verify zero symlink components
    // along the relative path before creating or canonicalizing anything.
    let under_wd = extra
        .strip_prefix(workdir)
        .or_else(|_| extra.strip_prefix(&canon_wd))
        .ok()
        .map(Path::to_path_buf);

    if let Some(ref rel) = under_wd {
        let mut cur = workdir.to_path_buf();
        for comp in rel.components() {
            match comp {
                std::path::Component::ParentDir => {
                    bail!(
                        "Refusing parent traversal in sandbox extra_write_dir `{}`",
                        extra.display()
                    );
                }
                std::path::Component::CurDir => continue,
                std::path::Component::Normal(seg) => {
                    cur.push(seg);
                    if is_symlink_or_reparse(&cur) {
                        bail!(
                            "Refusing symlink component `{}` inside sandbox extra_write_dir `{}`",
                            cur.display(),
                            extra.display()
                        );
                    }
                }
                _ => {}
            }
        }
    }

    if !extra.exists() {
        let _ = std::fs::create_dir_all(extra);
    }
    if is_symlink_or_reparse(extra) {
        bail!(
            "Refusing symlinked sandbox extra_write_dir `{}`",
            extra.display()
        );
    }

    let canon_ex = std::fs::canonicalize(extra).unwrap_or_else(|_| extra.to_path_buf());

    if under_wd.is_some() && !canon_ex.starts_with(&canon_wd) {
        bail!(
            "Sandbox extra_write_dir `{}` resolves to `{}` outside workdir `{}`",
            extra.display(),
            canon_ex.display(),
            canon_wd.display()
        );
    }

    // Never allow binding `/` or `$HOME` / `$USERPROFILE` directly as a writable target dir.
    if canon_ex.parent().is_none() {
        bail!(
            "Refusing filesystem root `{}` as sandbox extra_write_dir",
            canon_ex.display()
        );
    }
    for env_key in ["HOME", "USERPROFILE"] {
        if let Ok(home_raw) = std::env::var(env_key)
            && !home_raw.trim().is_empty()
        {
            let home_p = PathBuf::from(home_raw.trim());
            let canon_home = std::fs::canonicalize(&home_p).unwrap_or(home_p);
            if canon_ex == canon_home {
                bail!(
                    "Refusing user home directory `{}` as sandbox extra_write_dir",
                    canon_ex.display()
                );
            }
        }
    }

    Ok(canon_ex)
}

fn cargo_package_cache_lock_path() -> Option<PathBuf> {
    if let Ok(ch) = std::env::var("CARGO_HOME")
        && !ch.trim().is_empty()
    {
        return Some(Path::new(ch.trim()).join(".package-cache"));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        let candidate = Path::new(home.trim()).join(".cargo").join(".package-cache");
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

/// Fallible builder for macOS Seatbelt (`sandbox-exec -p <profile>`) that validates
/// `extra_write_dir` against symlink escape (`target -> $HOME`) before emitting write rules.
pub fn try_build_macos_seatbelt_profile_with_target(
    workdir: &Path,
    extra_write_dir: Option<&Path>,
    allow_network: bool,
) -> Result<String> {
    let wd = escape_seatbelt_path(workdir);
    let tmp = escape_seatbelt_path(&std::env::temp_dir());
    let mut write_rules = format!(
        "(subpath \"{wd}\") (subpath \"/tmp\") (subpath \"/private/tmp\") (subpath \"{tmp}\") (literal \"/dev/null\") (literal \"/dev/dtracehelper\")"
    );
    if let Some(extra) = extra_write_dir {
        let safe_ex = validate_safe_extra_write_dir(workdir, extra)?;
        let ex = escape_seatbelt_path(&safe_ex);
        write_rules.push_str(&format!(" (subpath \"{ex}\")"));
    }
    if let Some(lock_file) = cargo_package_cache_lock_path()
        && !is_symlink_or_reparse(&lock_file)
    {
        let lf = escape_seatbelt_path(&lock_file);
        write_rules.push_str(&format!(" (literal \"{lf}\")"));
    }
    let net_rule = if allow_network {
        "(allow network*)"
    } else {
        "(deny network-outbound)\n(allow network-outbound (local ip \"localhost:*\"))"
    };
    Ok(format!(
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
    ))
}

/// Builds a macOS Seatbelt (`sandbox-exec -p <profile>`) kernel profile confining file writes
/// strictly to the sandbox `workdir`, validated optional `extra_write_dir`, and temp directory,
/// while denying non-localhost outbound network when `allow_network == false`.
pub fn build_macos_seatbelt_profile_with_target(
    workdir: &Path,
    extra_write_dir: Option<&Path>,
    allow_network: bool,
) -> String {
    try_build_macos_seatbelt_profile_with_target(workdir, extra_write_dir, allow_network)
        .unwrap_or_else(|_| {
            // Never bind an unsafe/symlinked extra_write_dir even on infallible callers.
            try_build_macos_seatbelt_profile_with_target(workdir, None, allow_network)
                .expect("base seatbelt profile")
        })
}

/// Builds a macOS Seatbelt (`sandbox-exec -p <profile>`) kernel profile confining file writes
/// strictly to the sandbox `workdir` & temp directory, and denying outbound network when
/// `allow_network == false`.
pub fn build_macos_seatbelt_profile(workdir: &Path, allow_network: bool) -> String {
    build_macos_seatbelt_profile_with_target(workdir, None, allow_network)
}

/// Fallible builder for Linux `bwrap` isolation arguments that validates `extra_write_dir`
/// against symlink escapes (`target -> $HOME`) before emitting any `--bind` mount.
pub fn try_build_linux_bwrap_args_with_target(
    workdir: &Path,
    extra_write_dir: Option<&Path>,
    cmd_str: &str,
    allow_network: bool,
) -> Result<Vec<String>> {
    let canon_wd = std::fs::canonicalize(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    let wd = canon_wd.to_string_lossy().to_string();
    let mut args = vec![
        "--die-with-parent".into(),
        "--unshare-pid".into(),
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
        let canon_ex = validate_safe_extra_write_dir(workdir, extra)?;
        let ex = canon_ex.to_string_lossy().to_string();
        if ex != wd {
            args.extend(["--bind".into(), ex.clone(), ex]);
        }
    }
    if let Some(lock_file) = cargo_package_cache_lock_path()
        && lock_file.is_file()
        && !is_symlink_or_reparse(&lock_file)
    {
        let lf = lock_file.to_string_lossy().to_string();
        args.extend(["--bind".into(), lf.clone(), lf]);
    }
    args.extend(["--chdir".into(), wd]);
    if !allow_network {
        args.push("--unshare-net".into());
    }
    args.extend(["--".into(), "sh".into(), "-c".into(), cmd_str.into()]);
    Ok(args)
}

/// Builds Linux `bwrap` (bubblewrap) isolation arguments for zero-network sandboxed execution
/// when `bwrap` is installed and usable on the host, binding both `workdir` and validated
/// optional `extra_write_dir` read-write.
pub fn build_linux_bwrap_args_with_target(
    workdir: &Path,
    extra_write_dir: Option<&Path>,
    cmd_str: &str,
    allow_network: bool,
) -> Vec<String> {
    try_build_linux_bwrap_args_with_target(workdir, extra_write_dir, cmd_str, allow_network)
        .unwrap_or_else(|_| {
            // Never bind an unsafe/symlinked extra_write_dir even on infallible callers.
            try_build_linux_bwrap_args_with_target(workdir, None, cmd_str, allow_network)
                .expect("base bwrap args")
        })
}

/// Builds Linux `bwrap` (bubblewrap) isolation arguments for zero-network sandboxed execution
/// when `bwrap` is installed on the host.
pub fn build_linux_bwrap_args(workdir: &Path, cmd_str: &str, allow_network: bool) -> Vec<String> {
    build_linux_bwrap_args_with_target(workdir, None, cmd_str, allow_network)
}

/// Builds an OS-sandboxed `std::process::Command` for running an untrusted compiled program or
/// `cargo build` (used by `takt-uat/1` CLI runs, `--cargo` builds, and hostile CLI probes).
///
/// Fails closed on Linux and macOS when OS kernel sandboxing (`bwrap` / `sandbox-exec`) is
/// unavailable unless `TAKT_ALLOW_UNSANDBOXED=1` is explicitly set.
pub fn build_sandboxed_program_command(
    program: &Path,
    args: &[String],
    cwd: &Path,
    extra_write_dir: Option<&Path>,
    mask_dirs: &[PathBuf],
    allow_network: bool,
) -> Result<std::process::Command> {
    #[cfg(target_os = "linux")]
    {
        if !crate::has_os_read_isolation() {
            if allow_unsandboxed_override() {
                let mut c = std::process::Command::new(program);
                c.args(args);
                c.current_dir(cwd);
                return Ok(c);
            }
            bail!(
                "Linux OS sandbox (`bwrap`) is unavailable or blocked by AppArmor/userns; refusing to run untrusted program `{}` unsandboxed. Install/enable `bwrap` or set `TAKT_ALLOW_UNSANDBOXED=1` to explicitly opt out.",
                program.display()
            );
        }

        let canon_cwd = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
        // Preserve symlink basename so multicall binaries (e.g. `cargo -> rustup`) see argv[0]="cargo".
        let resolved_prog = if program.components().count() == 1 && !program.is_absolute() {
            crate::resolve_program_on_path(&program.to_string_lossy(), cwd)
                .unwrap_or_else(|| program.to_path_buf())
        } else {
            program.to_path_buf()
        };
        let canon_prog =
            std::fs::canonicalize(&resolved_prog).unwrap_or_else(|_| resolved_prog.clone());

        let mut c = std::process::Command::new("bwrap");
        c.args([
            "--die-with-parent",
            "--unshare-pid",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
        ]);

        // Mask protected TAKT directories (only if they do not overlap the active cwd or binary).
        let mut to_mask: Vec<PathBuf> = mask_dirs.to_vec();
        if let Ok(home) = std::env::var("HOME") {
            for sub in [".takt", ".cache/takt"] {
                let p = PathBuf::from(&home).join(sub);
                if p.exists() {
                    to_mask.push(p);
                }
            }
        }
        if let Ok(th) = std::env::var("TAKT_HOME")
            && !th.trim().is_empty()
            && Path::new(&th).exists()
        {
            to_mask.push(PathBuf::from(th));
        }
        let mut masked_paths: Vec<PathBuf> = Vec::new();
        for m in to_mask {
            let cm = std::fs::canonicalize(&m).unwrap_or(m);
            if !canon_cwd.starts_with(&cm)
                && !canon_prog.starts_with(&cm)
                && !resolved_prog.starts_with(&cm)
            {
                c.args(["--tmpfs", &cm.to_string_lossy()]);
                masked_paths.push(cm);
            }
        }

        // Bind the executable read-only after masking if it lives under `/tmp` (hidden by `--tmpfs /tmp`)
        // or under a masked directory (e.g. compiled binaries inside `/tmp/probe-*` or `<TAKT_HOME>/t/...`).
        let needs_prog_bind = resolved_prog.starts_with("/tmp")
            || canon_prog.starts_with("/tmp")
            || masked_paths
                .iter()
                .any(|m| resolved_prog.starts_with(m) || canon_prog.starts_with(m));
        if needs_prog_bind && canon_prog.is_file() {
            let ps = canon_prog.to_string_lossy().to_string();
            c.args(["--ro-bind", &ps, &ps]);
            if resolved_prog != canon_prog && resolved_prog.is_file() {
                let rs = resolved_prog.to_string_lossy().to_string();
                c.args(["--ro-bind", &rs, &rs]);
            }
        }

        // Bind `cwd` read-write (and validated `extra_write_dir` if provided).
        let cwd_s = canon_cwd.to_string_lossy().to_string();
        c.args(["--bind", &cwd_s, &cwd_s]);
        if let Some(ex) = extra_write_dir {
            let canon_ex = validate_safe_extra_write_dir(cwd, ex)?;
            let ex_s = canon_ex.to_string_lossy().to_string();
            if ex_s != cwd_s && !canon_ex.starts_with(&canon_cwd) {
                c.args(["--bind", &ex_s, &ex_s]);
            }
            if let Some(lock_file) = cargo_package_cache_lock_path()
                && lock_file.is_file()
                && !is_symlink_or_reparse(&lock_file)
            {
                let lf = lock_file.to_string_lossy().to_string();
                c.args(["--bind", &lf, &lf]);
            }
        }

        c.args(["--chdir", &cwd_s]);
        if !allow_network {
            c.arg("--unshare-net");
        }
        c.arg("--");
        c.arg(&resolved_prog);
        c.args(args);
        c.current_dir(&canon_cwd);
        Ok(c)
    }

    #[cfg(target_os = "macos")]
    {
        if !crate::has_os_read_isolation() {
            if allow_unsandboxed_override() {
                let mut c = std::process::Command::new(program);
                c.args(args);
                c.current_dir(cwd);
                return Ok(c);
            }
            bail!(
                "macOS OS sandbox (`sandbox-exec`) is unavailable; refusing to run untrusted program `{}` unsandboxed. Set `TAKT_ALLOW_UNSANDBOXED=1` to explicitly opt out.",
                program.display()
            );
        }

        let canon_cwd = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
        // Preserve symlink basename so multicall binaries (e.g. `cargo -> rustup`) see argv[0]="cargo".
        let resolved_prog = if program.components().count() == 1 && !program.is_absolute() {
            crate::resolve_program_on_path(&program.to_string_lossy(), cwd)
                .unwrap_or_else(|| program.to_path_buf())
        } else {
            program.to_path_buf()
        };
        let canon_prog =
            std::fs::canonicalize(&resolved_prog).unwrap_or_else(|_| resolved_prog.clone());

        let wd_esc = escape_seatbelt_path(&canon_cwd);
        let mut write_rules = format!(
            "(subpath \"{wd_esc}\") (literal \"/dev/null\") (literal \"/dev/dtracehelper\")"
        );
        let mut extra_read_allows = String::new();
        let prog_esc = escape_seatbelt_path(&canon_prog);
        extra_read_allows.push_str(&format!("(allow file-read* (literal \"{prog_esc}\"))\n"));
        if let Some(ex) = extra_write_dir {
            let safe_ex = validate_safe_extra_write_dir(cwd, ex)?;
            let ex_esc = escape_seatbelt_path(&safe_ex);
            write_rules.push_str(&format!(" (subpath \"{ex_esc}\")"));
            extra_read_allows.push_str(&format!("(allow file-read* (subpath \"{ex_esc}\"))\n"));
            let tmp_esc = escape_seatbelt_path(&std::env::temp_dir());
            write_rules.push_str(&format!(
                " (subpath \"/tmp\") (subpath \"/private/tmp\") (subpath \"{tmp_esc}\")"
            ));
            if let Some(lock_file) = cargo_package_cache_lock_path()
                && !is_symlink_or_reparse(&lock_file)
            {
                let lf = escape_seatbelt_path(&lock_file);
                write_rules.push_str(&format!(" (literal \"{lf}\")"));
            }
        }

        let mut deny_reads = String::new();
        let mut to_mask: Vec<PathBuf> = mask_dirs.to_vec();
        if let Ok(home) = std::env::var("HOME") {
            for sub in [".takt", ".cache/takt"] {
                let p = PathBuf::from(&home).join(sub);
                if p.exists() {
                    to_mask.push(p);
                }
            }
        }
        if let Ok(th) = std::env::var("TAKT_HOME")
            && !th.trim().is_empty()
            && Path::new(&th).exists()
        {
            to_mask.push(PathBuf::from(th));
        }
        for m in to_mask {
            let cm = std::fs::canonicalize(&m).unwrap_or(m);
            if !canon_cwd.starts_with(&cm) && !canon_prog.starts_with(&cm) {
                let esc = escape_seatbelt_path(&cm);
                deny_reads.push_str(&format!("(deny file-read* (subpath \"{esc}\"))\n"));
            }
        }

        let net_rule = if allow_network {
            "(allow network*)"
        } else {
            "(deny network-outbound)"
        };
        let profile = format!(
            "(version 1)\n\
             (deny default)\n\
             (allow process*)\n\
             (allow signal (target self))\n\
             (allow sysctl-read)\n\
             (allow mach-lookup)\n\
             (allow ipc-posix-shm*)\n\
             (allow file-read*)\n\
             {deny_reads}\
             {extra_read_allows}\
             (allow file-ioctl)\n\
             (allow file-write* {write_rules})\n\
             {net_rule}\n"
        );
        let mut c = std::process::Command::new("sandbox-exec");
        c.args(["-p", &profile]);
        c.arg(&resolved_prog);
        c.args(args);
        c.current_dir(&canon_cwd);
        Ok(c)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (extra_write_dir, mask_dirs, allow_network);
        let mut c = std::process::Command::new(program);
        c.args(args);
        c.current_dir(cwd);
        Ok(c)
    }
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
