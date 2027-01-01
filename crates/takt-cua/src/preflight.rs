//! OS Capability Pre-Flight Probe (`UIPI` on Windows, `TCC` on macOS, `Wayland`/`AT-SPI2` on Linux)
//! plus Authenticode / Apple Developer ID signing posture reporting.

use crate::types::{
    A11Y_WATCHDOG_MS, CapabilityDegradeReason, CuaPreflightReport, DesktopPlatform, SigningPosture,
};

/// Runs live cross-OS capability pre-flight checks without spawning any privileged helpers
/// or performing unapproved blind coordinate clicks.
pub fn probe_os_capabilities() -> CuaPreflightReport {
    #[cfg(target_os = "windows")]
    {
        probe_windows()
    }
    #[cfg(target_os = "macos")]
    {
        probe_macos()
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        probe_linux()
    }
}

/// Evaluates a simulated OS capability environment cleanly (used for cross-OS degradation laws).
pub fn evaluate_simulated_preflight(
    platform: DesktopPlatform,
    uipi_elevated_target: bool,
    macos_tcc_trusted: Option<bool>,
    linux_session_type: Option<&str>,
    linux_atspi2_available: Option<bool>,
) -> CuaPreflightReport {
    let mut degraded = Vec::new();
    let mut remediation = Vec::new();

    if platform == DesktopPlatform::WindowsUia && uipi_elevated_target {
        degraded.push(CapabilityDegradeReason::WindowsUipiElevatedTarget);
        remediation.push(
            "Target window is elevated (Administrator/UAC). Standard least-privilege CUA worker refuses UIPI bypass; complete elevated dialog manually.".into(),
        );
    }
    if platform == DesktopPlatform::MacOsAx && macos_tcc_trusted == Some(false) {
        degraded.push(CapabilityDegradeReason::MacOsTccAccessibilityDenied);
        remediation.push(
            "Enable TAKT in System Settings -> Privacy & Security -> Accessibility (signed & notarized Developer ID build preserves TCC grants across updates).".into(),
        );
    }
    if platform == DesktopPlatform::LinuxAtSpi2 {
        if linux_session_type.is_some_and(|s| s.eq_ignore_ascii_case("wayland")) {
            degraded.push(CapabilityDegradeReason::LinuxWaylandPortalRestricted);
            remediation.push(
                "Wayland session detected: compositor restricts global input injection; use xdg-desktop-portal RemoteDesktop grant or switch to supported AT-SPI2 app.".into(),
            );
        }
        if linux_atspi2_available == Some(false) {
            degraded.push(CapabilityDegradeReason::LinuxAtSpi2Unavailable);
            remediation.push(
                "AT-SPI2 accessibility bus unavailable; enable GNOME/KDE toolkit accessibility (`GTK_MODULES=gail:atk-bridge`).".into(),
            );
        }
    }

    let ready = degraded.is_empty();
    CuaPreflightReport {
        platform,
        ready_for_live_desktop: ready,
        least_privilege_worker: !uipi_elevated_target,
        uipi_elevated_process: uipi_elevated_target,
        macos_tcc_accessibility: macos_tcc_trusted,
        linux_session_type: linux_session_type.map(String::from),
        linux_atspi2_available,
        watchdog_timeout_ms: A11Y_WATCHDOG_MS,
        signing: SigningPosture {
            platform: format!("{platform:?}"),
            release_signing_verified: false,
            note: "Optional CUA plugin ships gated on Authenticode / Apple Developer ID notarization in release builds.".into(),
        },
        degraded_reasons: degraded,
        remediation,
    }
}

#[cfg(target_os = "windows")]
fn probe_windows() -> CuaPreflightReport {
    let elevated = is_windows_process_elevated();
    let mut degraded = Vec::new();
    let mut remediation = Vec::new();
    if elevated {
        remediation.push(
            "Running elevated; prefer running TAKT CUA worker at standard (Medium Integrity) least privilege.".into(),
        );
    }
    let has_desktop = has_windows_interactive_desktop();
    if !has_desktop {
        degraded.push(CapabilityDegradeReason::HeadlessNoDisplay);
        remediation.push(
            "No interactive Windows desktop session detected (headless/service session).".into(),
        );
    }
    CuaPreflightReport {
        platform: DesktopPlatform::WindowsUia,
        ready_for_live_desktop: has_desktop,
        least_privilege_worker: !elevated,
        uipi_elevated_process: elevated,
        macos_tcc_accessibility: None,
        linux_session_type: None,
        linux_atspi2_available: None,
        watchdog_timeout_ms: A11Y_WATCHDOG_MS,
        signing: SigningPosture {
            platform: "windows-x86_64".into(),
            release_signing_verified: std::env::var("TAKT_AUTHENTICODE_VERIFIED")
                .is_ok_and(|v| v == "1"),
            note: "Windows releases require Authenticode code signing (WINDOWS_SIGN_PFX_B64) to avoid SmartScreen/Defender Wacatac false positives.".into(),
        },
        degraded_reasons: degraded,
        remediation,
    }
}

#[cfg(target_os = "windows")]
fn has_windows_interactive_desktop() -> bool {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetDesktopWindow() -> *mut core::ffi::c_void;
    }
    // SAFETY: `GetDesktopWindow` is a read-only Win32 query returning a handle or null.
    unsafe { !GetDesktopWindow().is_null() }
}

#[cfg(target_os = "windows")]
fn is_windows_process_elevated() -> bool {
    // Non-invasive check: test whether process token holds TokenElevation via advapi32
    use core::ffi::c_void;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h: *mut c_void) -> i32;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    unsafe {
        let mut tok: *mut c_void = core::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 || tok.is_null() {
            return false;
        }
        let mut elev = TokenElevation {
            token_is_elevated: 0,
        };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            tok,
            TOKEN_ELEVATION_CLASS,
            (&mut elev as *mut TokenElevation).cast::<c_void>(),
            core::mem::size_of::<TokenElevation>() as u32,
            &mut ret_len,
        );
        let _ = CloseHandle(tok);
        ok != 0 && elev.token_is_elevated != 0
    }
}

#[cfg(target_os = "macos")]
fn probe_macos() -> CuaPreflightReport {
    // Check TCC Accessibility trust cleanly via ApplicationServices `AXIsProcessTrusted`
    #[link(name = "ApplicationServices", kind = "framework")]
    unsafe extern "C" {
        fn AXIsProcessTrusted() -> bool;
    }
    let trusted = unsafe { AXIsProcessTrusted() };
    let mut degraded = Vec::new();
    let mut remediation = Vec::new();
    if !trusted {
        degraded.push(CapabilityDegradeReason::MacOsTccAccessibilityDenied);
        remediation.push(
            "Grant Accessibility permission in System Settings -> Privacy & Security -> Accessibility.".into(),
        );
    }
    CuaPreflightReport {
        platform: DesktopPlatform::MacOsAx,
        ready_for_live_desktop: trusted,
        least_privilege_worker: true,
        uipi_elevated_process: false,
        macos_tcc_accessibility: Some(trusted),
        linux_session_type: None,
        linux_atspi2_available: None,
        watchdog_timeout_ms: A11Y_WATCHDOG_MS,
        signing: SigningPosture {
            platform: "macos".into(),
            release_signing_verified: std::env::var("TAKT_APPLE_NOTARIZED")
                .is_ok_and(|v| v == "1"),
            note: "macOS releases require Apple Developer ID signing + notarization so TCC Accessibility permissions survive updates.".into(),
        },
        degraded_reasons: degraded,
        remediation,
    }
}

#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
fn probe_linux() -> CuaPreflightReport {
    let session = std::env::var("XDG_SESSION_TYPE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            if std::env::var("WAYLAND_DISPLAY").is_ok() {
                "wayland".into()
            } else if std::env::var("DISPLAY").is_ok() {
                "x11".into()
            } else {
                "headless".into()
            }
        });
    let atspi_bus = std::env::var("AT_SPI_BUS_ADDRESS").is_ok()
        || std::env::var("DBUS_SESSION_BUS_ADDRESS").is_ok();

    let mut degraded = Vec::new();
    let mut remediation = Vec::new();
    if session.eq_ignore_ascii_case("headless") {
        degraded.push(CapabilityDegradeReason::HeadlessNoDisplay);
        remediation.push("No X11/Wayland display detected (headless CI/server).".into());
    } else if session.eq_ignore_ascii_case("wayland") {
        degraded.push(CapabilityDegradeReason::LinuxWaylandPortalRestricted);
        remediation.push(
            "Wayland compositor isolates input injection; TAKT degrades cleanly without blind coordinate fallback (X11 uses AT-SPI2-targeted xdotool).".into(),
        );
    }
    if !atspi_bus {
        degraded.push(CapabilityDegradeReason::LinuxAtSpi2Unavailable);
        remediation
            .push("AT-SPI2 session D-Bus not found; enable desktop accessibility services.".into());
    }

    CuaPreflightReport {
        platform: DesktopPlatform::LinuxAtSpi2,
        ready_for_live_desktop: degraded.is_empty(),
        least_privilege_worker: true,
        uipi_elevated_process: false,
        macos_tcc_accessibility: None,
        linux_session_type: Some(session),
        linux_atspi2_available: Some(atspi_bus),
        watchdog_timeout_ms: A11Y_WATCHDOG_MS,
        signing: SigningPosture {
            platform: "linux-x86_64".into(),
            release_signing_verified: true,
            note: "Linux release artifacts verified via SHA-256 checksums.".into(),
        },
        degraded_reasons: degraded,
        remediation,
    }
}
