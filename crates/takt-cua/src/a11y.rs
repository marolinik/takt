//! Native OS Accessibility Tree Observer with Hard `500 ms` Dedicated OS Thread Watchdog.
//!
//! Follows the `terminator-rs` (MIT) background accessibility architecture:
//! - Prefers semantic accessibility trees (`Windows UIA/Win32`, `macOS AXUIElement`, `Linux AT-SPI2`)
//!   over pixels — `< 15 ms` observation without stealing the user's cursor!
//! - Runs every OS accessibility query on a **dedicated OS thread** guarded by a hard `500 ms`
//!   watchdog (`recv_timeout(Duration::from_millis(500))`) so a hung COM/UIA/AX/AT-SPI2 target
//!   NEVER blocks Tokio or freezes TAKT Studio!

use crate::types::{A11Y_WATCHDOG_MS, A11yElement, A11yObservation, DesktopPlatform, UiBounds};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Runs an accessibility observation closure on a dedicated OS thread with a hard `timeout_ms`
/// watchdog (default: `A11Y_WATCHDOG_MS = 500 ms`).
pub fn observe_with_watchdog<F>(timeout_ms: u64, probe_fn: F) -> A11yObservation
where
    F: FnOnce() -> A11yObservation + Send + 'static,
{
    let t0 = Instant::now();
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("takt-cua-a11y-watchdog".into())
        .spawn(move || {
            let obs = probe_fn();
            let _ = tx.send(obs);
        });

    match rx.recv_timeout(Duration::from_millis(timeout_ms.clamp(20, 2000))) {
        Ok(mut obs) => {
            obs.elapsed_us = t0.elapsed().as_micros();
            obs
        }
        Err(_) => A11yObservation {
            observation_id: make_obs_id("timeout"),
            platform: current_platform(),
            focused_app: String::new(),
            focused_window_title: String::new(),
            elevated_target: false,
            elements: Vec::new(),
            visual_fallbacks: Vec::new(),
            elapsed_us: t0.elapsed().as_micros(),
            timed_out: true,
        },
    }
}

/// Captures a live accessibility snapshot of the current desktop's top-level & focused child UI
/// elements inside the hard `500 ms` dedicated OS thread watchdog (zero cursor stealing!).
pub fn observe_live_desktop(max_elements: usize) -> A11yObservation {
    let cap = max_elements.clamp(1, 128);
    observe_with_watchdog(A11Y_WATCHDOG_MS, move || capture_platform_a11y(cap))
}

fn current_platform() -> DesktopPlatform {
    #[cfg(target_os = "windows")]
    {
        DesktopPlatform::WindowsUia
    }
    #[cfg(target_os = "macos")]
    {
        DesktopPlatform::MacOsAx
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        DesktopPlatform::LinuxAtSpi2
    }
}

pub fn make_obs_id(salt: &str) -> String {
    let raw = format!(
        "{}-{:?}-{}",
        salt,
        Instant::now(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let h = blake3::hash(raw.as_bytes()).to_hex();
    format!("obs-{}", &h[..10])
}

#[cfg(target_os = "windows")]
fn capture_platform_a11y(max_elements: usize) -> A11yObservation {
    use core::ffi::c_void;

    #[repr(C)]
    #[derive(Default)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    type EnumWindowsProc = unsafe extern "system" fn(*mut c_void, isize) -> i32;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetForegroundWindow() -> *mut c_void;
        fn EnumWindows(lp_enum_func: EnumWindowsProc, l_param: isize) -> i32;
        fn EnumChildWindows(
            hwnd_parent: *mut c_void,
            lp_enum_func: EnumWindowsProc,
            l_param: isize,
        ) -> i32;
        fn IsWindowVisible(hwnd: *mut c_void) -> i32;
        fn IsWindowEnabled(hwnd: *mut c_void) -> i32;
        fn GetWindowTextW(hwnd: *mut c_void, lp_string: *mut u16, n_max_count: i32) -> i32;
        fn GetClassNameW(hwnd: *mut c_void, lp_class_name: *mut u16, n_max_count: i32) -> i32;
        fn GetWindowRect(hwnd: *mut c_void, lp_rect: *mut Rect) -> i32;
    }

    unsafe fn read_title(hwnd: *mut c_void) -> String {
        let mut buf = [0u16; 256];
        let n = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        if n <= 0 {
            String::new()
        } else {
            String::from_utf16_lossy(&buf[..n as usize])
                .trim()
                .to_string()
        }
    }

    unsafe fn read_class(hwnd: *mut c_void) -> String {
        let mut buf = [0u16; 128];
        let n = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        if n <= 0 {
            "window".into()
        } else {
            String::from_utf16_lossy(&buf[..n as usize])
                .trim()
                .to_string()
        }
    }

    unsafe fn map_win32_role(class_name: &str) -> (&'static str, bool) {
        let low = class_name.to_ascii_lowercase();
        if low.contains("button") {
            ("button", true)
        } else if low.contains("edit") || low.contains("richedit") {
            ("textbox", true)
        } else if low.contains("combobox") || low.contains("listbox") {
            ("combobox", true)
        } else if low.contains("tab") {
            ("tab", true)
        } else if low.contains("menu") {
            ("menuitem", true)
        } else if low.contains("static") {
            ("text", false)
        } else {
            ("window", true)
        }
    }

    struct Collector {
        elements: Vec<A11yElement>,
        max_elements: usize,
        parent_app: String,
    }

    unsafe extern "system" fn collect_child(hwnd: *mut c_void, lparam: isize) -> i32 {
        let col = unsafe { &mut *(lparam as *mut Collector) };
        if col.elements.len() >= col.max_elements {
            return 0;
        }
        if unsafe { IsWindowVisible(hwnd) } == 0 {
            return 1;
        }
        let title = unsafe { read_title(hwnd) };
        if title.is_empty() {
            return 1;
        }
        let cls = unsafe { read_class(hwnd) };
        let (role, interactive) = unsafe { map_win32_role(&cls) };
        let mut rect = Rect::default();
        let _ = unsafe { GetWindowRect(hwnd, &mut rect) };
        let idx = col.elements.len() + 1;
        let is_pwd = title.to_ascii_lowercase().contains("password");
        col.elements.push(A11yElement {
            ref_id: format!("uia-{idx:03}"),
            window_id: format!("0x{:x}", hwnd as usize),
            app_name: col.parent_app.clone(),
            role: role.into(),
            label: title,
            value_redacted: is_pwd,
            interactive,
            enabled: unsafe { IsWindowEnabled(hwnd) } != 0,
            is_password_field: is_pwd,
            elevated_window: false,
            bounds: UiBounds {
                x: rect.left,
                y: rect.top,
                width: (rect.right - rect.left).max(0),
                height: (rect.bottom - rect.top).max(0),
            },
        });
        1
    }

    unsafe extern "system" fn collect_top(hwnd: *mut c_void, lparam: isize) -> i32 {
        let col = unsafe { &mut *(lparam as *mut Collector) };
        if col.elements.len() >= col.max_elements {
            return 0;
        }
        if unsafe { IsWindowVisible(hwnd) } == 0 {
            return 1;
        }
        let title = unsafe { read_title(hwnd) };
        if title.is_empty() {
            return 1;
        }
        let mut rect = Rect::default();
        let _ = unsafe { GetWindowRect(hwnd, &mut rect) };
        if rect.right - rect.left <= 0 || rect.bottom - rect.top <= 0 {
            return 1;
        }
        let idx = col.elements.len() + 1;
        col.elements.push(A11yElement {
            ref_id: format!("win-{idx:03}"),
            window_id: format!("0x{:x}", hwnd as usize),
            app_name: title.clone(),
            role: "window".into(),
            label: title,
            value_redacted: false,
            interactive: true,
            enabled: unsafe { IsWindowEnabled(hwnd) } != 0,
            is_password_field: false,
            elevated_window: false,
            bounds: UiBounds {
                x: rect.left,
                y: rect.top,
                width: (rect.right - rect.left).max(0),
                height: (rect.bottom - rect.top).max(0),
            },
        });
        1
    }

    let t0 = Instant::now();
    let fg = unsafe { GetForegroundWindow() };
    let focused_title = if fg.is_null() {
        String::new()
    } else {
        unsafe { read_title(fg) }
    };
    let elevated_target = if fg.is_null() {
        false
    } else {
        unsafe { is_hwnd_elevated(fg) }
    };
    let mut collector = Collector {
        elements: Vec::with_capacity(max_elements.min(32)),
        max_elements,
        parent_app: if focused_title.is_empty() {
            "desktop".into()
        } else {
            focused_title.clone()
        },
    };
    if !fg.is_null() {
        unsafe {
            let _ = EnumChildWindows(
                fg,
                collect_child,
                (&mut collector as *mut Collector) as isize,
            );
        }
    }
    if collector.elements.len() < max_elements {
        unsafe {
            let _ = EnumWindows(collect_top, (&mut collector as *mut Collector) as isize);
        }
    }

    A11yObservation {
        observation_id: make_obs_id("win-uia"),
        platform: DesktopPlatform::WindowsUia,
        focused_app: collector.parent_app,
        focused_window_title: focused_title,
        elevated_target,
        elements: collector.elements,
        visual_fallbacks: Vec::new(),
        elapsed_us: t0.elapsed().as_micros(),
        timed_out: false,
    }
}

#[cfg(target_os = "windows")]
unsafe fn is_hwnd_elevated(hwnd: *mut core::ffi::c_void) -> bool {
    use core::ffi::c_void;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetWindowThreadProcessId(hwnd: *mut c_void, lpdw_process_id: *mut u32) -> u32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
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
            token_info_class: u32,
            token_info: *mut c_void,
            token_info_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    let mut pid: u32 = 0;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    if pid == 0 {
        return false;
    }
    let proc_h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if proc_h.is_null() {
        return true;
    }
    let mut tok_h: *mut c_void = core::ptr::null_mut();
    let ok_tok = unsafe { OpenProcessToken(proc_h, TOKEN_QUERY, &mut tok_h) };
    let elevated = if ok_tok != 0 && !tok_h.is_null() {
        let mut elev = TokenElevation {
            token_is_elevated: 0,
        };
        let mut ret_len: u32 = 0;
        let ok_info = unsafe {
            GetTokenInformation(
                tok_h,
                TOKEN_ELEVATION_CLASS,
                (&mut elev as *mut TokenElevation) as *mut c_void,
                std::mem::size_of::<TokenElevation>() as u32,
                &mut ret_len,
            )
        };
        unsafe { CloseHandle(tok_h) };
        ok_info != 0 && elev.token_is_elevated != 0
    } else {
        false
    };
    unsafe { CloseHandle(proc_h) };
    elevated
}

#[cfg(target_os = "macos")]
fn capture_platform_a11y(max_elements: usize) -> A11yObservation {
    use std::process::Command;
    let t0 = Instant::now();
    // Never spawn `osascript` to launch `System Events` on headless CI runners or when
    // macOS TCC Accessibility permission is not granted.
    let in_ci = std::env::var("CI").is_ok() || std::env::var("GITHUB_ACTIONS").is_ok();
    if in_ci || !crate::preflight::probe_os_capabilities().ready_for_live_desktop {
        return A11yObservation {
            observation_id: make_obs_id("macos-ax"),
            platform: DesktopPlatform::MacOsAx,
            focused_app: String::new(),
            focused_window_title: String::new(),
            elevated_target: false,
            elements: Vec::new(),
            visual_fallbacks: Vec::new(),
            elapsed_us: t0.elapsed().as_micros(),
            timed_out: false,
        };
    }
    let script = format!(
        r#"tell application "System Events"
            set fp to first application process whose frontmost is true
            set appName to name of fp
            set winTitle to ""
            try
                set winTitle to name of window 1 of fp
            end try
            set outLines to {{appName & "|||" & winTitle}}
            try
                set elems to UI elements of window 1 of fp
                set cnt to 0
                repeat with el in elems
                    if cnt >= {max_elements} then exit repeat
                    try
                        set r to role of el
                        set nm to name of el
                        if nm is not missing value and nm is not "" then
                            set end of outLines to (r & "|||" & nm)
                            set cnt to cnt + 1
                        end if
                    end try
                end repeat
            end try
            set AppleScript's text item delimiters to linefeed
            return outLines as text
        end tell"#
    );
    let mut focused_app = String::new();
    let mut focused_window_title = String::new();
    let mut elements = Vec::new();
    if let Ok(out) = Command::new("osascript").args(["-e", &script]).output()
        && out.status.success()
    {
        let txt = String::from_utf8_lossy(&out.stdout);
        for (i, line) in txt.lines().enumerate() {
            if i == 0 {
                if let Some((a, w)) = line.split_once("|||") {
                    focused_app = a.trim().to_string();
                    focused_window_title = w.trim().to_string();
                }
            } else if let Some((role, label)) = line.split_once("|||")
                && !label.trim().is_empty()
            {
                let low_lbl = label.to_ascii_lowercase();
                let is_pwd = low_lbl.contains("password");
                elements.push(A11yElement {
                    ref_id: format!("ax-{i:03}"),
                    window_id: "ax-win-1".into(),
                    app_name: focused_app.clone(),
                    role: role.trim().trim_start_matches("AX").to_ascii_lowercase(),
                    label: label.trim().to_string(),
                    value_redacted: is_pwd,
                    interactive: true,
                    enabled: true,
                    is_password_field: is_pwd,
                    elevated_window: false,
                    bounds: UiBounds::default(),
                });
            }
        }
    }
    A11yObservation {
        observation_id: make_obs_id("macos-ax"),
        platform: DesktopPlatform::MacOsAx,
        focused_app,
        focused_window_title,
        elevated_target: false,
        elements,
        visual_fallbacks: Vec::new(),
        elapsed_us: t0.elapsed().as_micros(),
        timed_out: false,
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn capture_platform_a11y(max_elements: usize) -> A11yObservation {
    use std::process::Command;
    let t0 = Instant::now();
    let mut focused_app = String::new();
    let mut focused_window_title = String::new();
    let mut elements = Vec::new();

    let has_display = !std::env::var("DISPLAY").unwrap_or_default().is_empty()
        || !std::env::var("WAYLAND_DISPLAY")
            .unwrap_or_default()
            .is_empty();
    if has_display {
        let py_probe = format!(
            r#"import json, sys
try:
    import gi
    gi.require_version('Atspi', '2.0')
    from gi.repository import Atspi
except Exception:
    sys.exit(1)
desk = Atspi.get_desktop(0)
out = {{"app": "", "win": "", "elements": []}}
for i in range(desk.get_child_count()):
    app = desk.get_child_at_index(i)
    if not app: continue
    for j in range(app.get_child_count()):
        win = app.get_child_at_index(j)
        if not win: continue
        st = win.get_state_set()
        if st and st.contains(Atspi.StateType.ACTIVE):
            out["app"] = app.get_name() or ""
            out["win"] = win.get_name() or ""
            q = [win]
            while q and len(out["elements"]) < {max_elements}:
                node = q.pop(0)
                role = node.get_role_name() or "unknown"
                name = (node.get_name() or "").strip()
                if name and role in ("push button", "button", "text", "password text", "page tab", "menu item", "check box", "combo box", "toggle button"):
                    ext = node.get_extents(Atspi.CoordType.SCREEN) if hasattr(node, "get_extents") else None
                    out["elements"].append({{
                        "role": role,
                        "label": name,
                        "x": int(ext.x) if ext else 0,
                        "y": int(ext.y) if ext else 0,
                        "w": int(ext.width) if ext else 0,
                        "h": int(ext.height) if ext else 0,
                    }})
                for k in range(min(node.get_child_count(), 32)):
                    ch = node.get_child_at_index(k)
                    if ch: q.append(ch)
            break
    if out["app"]: break
print(json.dumps(out))"#
        );
        if let Ok(out) = Command::new("python3").args(["-c", &py_probe]).output()
            && out.status.success()
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
        {
            focused_app = val["app"].as_str().unwrap_or_default().to_string();
            focused_window_title = val["win"].as_str().unwrap_or_default().to_string();
            if let Some(arr) = val["elements"].as_array() {
                for (i, item) in arr.iter().enumerate() {
                    let role = item["role"].as_str().unwrap_or("button").to_string();
                    let label = item["label"].as_str().unwrap_or_default().to_string();
                    let is_pwd = role.contains("password")
                        || label.to_ascii_lowercase().contains("password");
                    elements.push(A11yElement {
                        ref_id: format!("atspi-{:03}", i + 1),
                        window_id: "atspi-active".into(),
                        app_name: focused_app.clone(),
                        role,
                        label,
                        value_redacted: is_pwd,
                        interactive: true,
                        enabled: true,
                        is_password_field: is_pwd,
                        elevated_window: false,
                        bounds: UiBounds {
                            x: item["x"].as_i64().unwrap_or(0) as i32,
                            y: item["y"].as_i64().unwrap_or(0) as i32,
                            width: item["w"].as_i64().unwrap_or(0) as i32,
                            height: item["h"].as_i64().unwrap_or(0) as i32,
                        },
                    });
                }
            }
        }
    }

    A11yObservation {
        observation_id: make_obs_id("linux-atspi2"),
        platform: DesktopPlatform::LinuxAtSpi2,
        focused_app,
        focused_window_title,
        elevated_target: false,
        elements,
        visual_fallbacks: Vec::new(),
        elapsed_us: t0.elapsed().as_micros(),
        timed_out: false,
    }
}
