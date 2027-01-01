# Code Signing, Notarization & Optional Desktop CUA (`takt-cua`)

TAKT's optional external desktop Computer Use plugin (`crates/takt-cua`, compiled via `--features cua`) interacts with native OS Accessibility Trees (`Windows UIA/Win32`, `macOS AXUIElement`, `Linux AT-SPI2`).

## Why Code Signing Is a Release Prerequisite for Desktop CUA

1. **Windows Authenticode (`WINDOWS_SIGN_PFX_B64` + `WINDOWS_SIGN_PFX_PASSWORD`):**
   Unsigned binaries that query Win32 UIAutomation trees can trigger Microsoft Defender (`Wacatac`) heuristic false positives and SmartScreen blocks. Configuring the repository secrets in `.github/workflows/release.yml` automatically signs `takt.exe` with SHA-256 + RFC 3161 DigiCert timestamping before packaging.
2. **macOS Apple Developer ID & Notarization (`APPLE_DEVELOPER_ID`):**
   Unsigned ad-hoc macOS builds lose their `TCC` Accessibility grant on every upgrade. Signing with a Developer ID Application certificate (`--options runtime --timestamp`) and notarizing preserves Accessibility grants cleanly across releases.
3. **Linux X11 / Wayland & AT-SPI2:**
   On Linux X11 with AT-SPI2 active, `takt-cua` performs element-targeted actuation via `xdotool` strictly after accessibility-tree observation and policy/Ed25519 approval checks. On Wayland compositors without RemoteDesktop portal grants or headless sessions without AT-SPI2, `takt-cua` degrades cleanly with actionable remediation and never performs blind coordinate clicking.

## Building & Verifying with Optional CUA Enabled

```bash
cargo build --release --features cua
takt cua doctor --json
takt cua eval --json
```
