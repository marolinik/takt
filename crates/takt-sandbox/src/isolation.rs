use std::path::Path;

/// Builds a macOS Seatbelt (`sandbox-exec -p <profile>`) kernel profile confining file writes
/// strictly to the sandbox `workdir` & temp directory, and denying outbound network when
/// `allow_network == false`.
pub fn build_macos_seatbelt_profile(workdir: &Path, allow_network: bool) -> String {
    let wd = workdir.to_string_lossy().replace('"', "\\\"");
    let net_rule = if allow_network {
        "(allow network*)"
    } else {
        "(deny network-outbound)\n(allow network-outbound (local ip \"localhost:*\"))"
    };
    format!(
        "(version 1)\n\
         (deny default)\n\
         (allow process*)\n\
         (allow file-read*)\n\
         (allow file-write* (subpath \"{}\") (subpath \"/tmp\") (subpath \"/private/tmp\"))\n\
         {}\n",
        wd, net_rule
    )
}

/// Builds Linux `bwrap` (bubblewrap) isolation arguments for zero-network sandboxed execution
/// when `bwrap` is installed on the host.
pub fn build_linux_bwrap_args(workdir: &Path, cmd_str: &str, allow_network: bool) -> Vec<String> {
    let wd = workdir.to_string_lossy().to_string();
    let mut args = vec![
        "--die-with-parent".into(),
        "--ro-bind".into(),
        "/".into(),
        "/".into(),
        "--tmpfs".into(),
        "/tmp".into(),
        "--bind".into(),
        wd.clone(),
        wd,
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
    ];
    if !allow_network {
        args.push("--unshare-net".into());
    }
    args.extend(["--".into(), "sh".into(), "-c".into(), cmd_str.into()]);
    args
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
