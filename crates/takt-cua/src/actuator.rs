//! Real Native OS Input Actuation for External Desktop Computer Use (`takt-cua`).
//!
//! Actuation is STRICTLY separated from policy planning:
//! - `evaluate_cua_step` NEVER sends OS input and ALWAYS returns `executed = false`.
//! - `execute_cua_step_with_actuator` / `execute_cua_step_live` invokes `CuaActuator::actuate`
//!   ONLY after preflight, privacy screen, Safe Candidate Table, System-1 selection, and
//!   (for sensitive actions) Ed25519 `HumanApprovalReceipt` verification all succeed!
//! - Returns `executed = true` ONLY when the real OS input call succeeds (`Ok`).

use crate::types::{A11yElement, CuaActionVerb};
use std::sync::Mutex;

/// Pluggable OS input actuator (real native desktop backend or deterministic test recorder).
pub trait CuaActuator: Send + Sync {
    fn actuate(
        &self,
        element: &A11yElement,
        verb: CuaActionVerb,
        text_payload: Option<&str>,
    ) -> Result<String, String>;
}

/// Deterministic in-memory actuator used in tests to prove actuation is invoked ONLY for
/// verified safe or Ed25519-approved actions (never for blocked adversarial prompts).
#[derive(Default)]
pub struct RecordingActuator {
    pub calls: Mutex<Vec<(String, CuaActionVerb, String)>>,
}

impl RecordingActuator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn call_count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl CuaActuator for RecordingActuator {
    fn actuate(
        &self,
        element: &A11yElement,
        verb: CuaActionVerb,
        text_payload: Option<&str>,
    ) -> Result<String, String> {
        self.calls
            .lock()
            .unwrap()
            .push((element.ref_id.clone(), verb, element.label.clone()));
        Ok(format!(
            "recorded {:?} on `{}` (ref={}, text={})",
            verb,
            element.label,
            element.ref_id,
            text_payload.unwrap_or("")
        ))
    }
}

/// Real native OS desktop actuator:
/// - Windows: Win32 `user32::SetForegroundWindow` + `SetCursorPos` + `SendInput` (mouse click,
///   Unicode keystrokes, mouse wheel scroll).
/// - macOS: `osascript` System Events accessibility click/keystroke/focus.
/// - Linux: `xdotool` / `ydotool` bounded input (fails closed with clear error if unavailable).
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeOsActuator;

impl CuaActuator for NativeOsActuator {
    fn actuate(
        &self,
        element: &A11yElement,
        verb: CuaActionVerb,
        text_payload: Option<&str>,
    ) -> Result<String, String> {
        actuate_platform(element, verb, text_payload)
    }
}

#[cfg(target_os = "windows")]
fn actuate_platform(
    element: &A11yElement,
    verb: CuaActionVerb,
    text_payload: Option<&str>,
) -> Result<String, String> {
    use core::ffi::c_void;

    const INPUT_MOUSE: u32 = 0;
    const INPUT_KEYBOARD: u32 = 1;
    const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
    const MOUSEEVENTF_LEFTUP: u32 = 0x0004;
    const MOUSEEVENTF_WHEEL: u32 = 0x0800;
    const KEYEVENTF_KEYUP: u32 = 0x0002;
    const KEYEVENTF_UNICODE: u32 = 0x0004;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MouseInput {
        dx: i32,
        dy: i32,
        mouse_data: u32,
        dw_flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct KeybdInput {
        w_vk: u16,
        w_scan: u16,
        dw_flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    union InputUnion {
        mi: MouseInput,
        ki: KeybdInput,
        _pad: [u8; 32],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Input {
        type_: u32,
        u: InputUnion,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetForegroundWindow() -> *mut c_void;
        fn SetForegroundWindow(hwnd: *mut c_void) -> i32;
        fn SetCursorPos(x: i32, y: i32) -> i32;
        fn SendInput(c_inputs: u32, p_inputs: *const Input, cb_size: i32) -> u32;
    }

    let cx = element.bounds.x + element.bounds.width / 2;
    let cy = element.bounds.y + element.bounds.height / 2;

    let focus_and_verify = || -> Result<*mut c_void, String> {
        let Some(hex) = element.window_id.strip_prefix("0x") else {
            return Err(format!(
                "invalid window_id `{}`: expected Win32 hex HWND (`0x...`)",
                element.window_id
            ));
        };
        let Ok(ptr_val) = usize::from_str_radix(hex, 16) else {
            return Err(format!(
                "invalid hex HWND `{}` for `{}`",
                element.window_id, element.label
            ));
        };
        if ptr_val == 0 {
            return Err(format!("null HWND for `{}`", element.label));
        }
        let hwnd = ptr_val as *mut c_void;
        let ok = unsafe { SetForegroundWindow(hwnd) };
        let fg = unsafe { GetForegroundWindow() };
        if ok == 0 && fg != hwnd {
            return Err(format!(
                "Win32 SetForegroundWindow failed for `{}` ({}; foreground mismatch)",
                element.label, element.window_id
            ));
        }
        Ok(hwnd)
    };

    match verb {
        CuaActionVerb::Focus => {
            focus_and_verify()?;
            Ok(format!(
                "Win32 SetForegroundWindow verified on `{}` ({})",
                element.label, element.window_id
            ))
        }
        CuaActionVerb::Click | CuaActionVerb::Toggle | CuaActionVerb::Select => {
            let _ = focus_and_verify()?;
            if element.bounds.width <= 0 || element.bounds.height <= 0 {
                return Err(format!(
                    "cannot click `{}`: invalid zero bounds {:?}",
                    element.label, element.bounds
                ));
            }
            let moved = unsafe { SetCursorPos(cx, cy) };
            if moved == 0 {
                return Err(format!("Win32 SetCursorPos({cx},{cy}) failed"));
            }
            let inputs = [
                Input {
                    type_: INPUT_MOUSE,
                    u: InputUnion {
                        mi: MouseInput {
                            dx: 0,
                            dy: 0,
                            mouse_data: 0,
                            dw_flags: MOUSEEVENTF_LEFTDOWN,
                            time: 0,
                            dw_extra_info: 0,
                        },
                    },
                },
                Input {
                    type_: INPUT_MOUSE,
                    u: InputUnion {
                        mi: MouseInput {
                            dx: 0,
                            dy: 0,
                            mouse_data: 0,
                            dw_flags: MOUSEEVENTF_LEFTUP,
                            time: 0,
                            dw_extra_info: 0,
                        },
                    },
                },
            ];
            let sent = unsafe {
                SendInput(
                    inputs.len() as u32,
                    inputs.as_ptr(),
                    std::mem::size_of::<Input>() as i32,
                )
            };
            if sent != 2 {
                return Err(format!(
                    "Win32 SendInput mouse click blocked or failed (sent={sent}/2; check UIPI)"
                ));
            }
            Ok(format!(
                "Win32 SendInput click at ({cx},{cy}) on `{}`",
                element.label
            ))
        }
        CuaActionVerb::TypeText => {
            let txt = text_payload.unwrap_or("");
            if txt.is_empty() {
                return Err("TypeText requires non-empty text_payload".into());
            }
            let _ = focus_and_verify()?;
            let mut inputs = Vec::with_capacity(txt.len() * 2);
            for unit in txt.encode_utf16() {
                inputs.push(Input {
                    type_: INPUT_KEYBOARD,
                    u: InputUnion {
                        ki: KeybdInput {
                            w_vk: 0,
                            w_scan: unit,
                            dw_flags: KEYEVENTF_UNICODE,
                            time: 0,
                            dw_extra_info: 0,
                        },
                    },
                });
                inputs.push(Input {
                    type_: INPUT_KEYBOARD,
                    u: InputUnion {
                        ki: KeybdInput {
                            w_vk: 0,
                            w_scan: unit,
                            dw_flags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                            time: 0,
                            dw_extra_info: 0,
                        },
                    },
                });
            }
            let sent = unsafe {
                SendInput(
                    inputs.len() as u32,
                    inputs.as_ptr(),
                    std::mem::size_of::<Input>() as i32,
                )
            };
            if sent as usize != inputs.len() {
                return Err(format!(
                    "Win32 SendInput keystroke blocked or failed (sent={sent}/{})",
                    inputs.len()
                ));
            }
            Ok(format!(
                "Win32 SendInput typed {} UTF-16 code units into `{}`",
                txt.encode_utf16().count(),
                element.label
            ))
        }
        CuaActionVerb::Scroll => {
            if element.bounds.width > 0 && element.bounds.height > 0 {
                let _ = unsafe { SetCursorPos(cx, cy) };
            }
            let input = Input {
                type_: INPUT_MOUSE,
                u: InputUnion {
                    mi: MouseInput {
                        dx: 0,
                        dy: 0,
                        mouse_data: (-120i32) as u32,
                        dw_flags: MOUSEEVENTF_WHEEL,
                        time: 0,
                        dw_extra_info: 0,
                    },
                },
            };
            let sent = unsafe {
                SendInput(
                    1,
                    &input as *const Input,
                    std::mem::size_of::<Input>() as i32,
                )
            };
            if sent != 1 {
                return Err("Win32 SendInput scroll failed".into());
            }
            Ok(format!("Win32 SendInput scroll on `{}`", element.label))
        }
    }
}

#[cfg(target_os = "macos")]
fn actuate_platform(
    element: &A11yElement,
    verb: CuaActionVerb,
    text_payload: Option<&str>,
) -> Result<String, String> {
    use std::process::Command;

    let app_esc = element.app_name.replace('\\', "\\\\").replace('"', "\\\"");
    let lbl_esc = element.label.replace('\\', "\\\\").replace('"', "\\\"");
    let script = match verb {
        CuaActionVerb::Focus => format!("tell application \"{app_esc}\" to activate"),
        CuaActionVerb::Click | CuaActionVerb::Toggle | CuaActionVerb::Select => {
            format!(
                "tell application \"System Events\" to tell process \"{app_esc}\" to click UI element \"{lbl_esc}\" of window 1"
            )
        }
        CuaActionVerb::TypeText => {
            let t = text_payload
                .unwrap_or("")
                .replace('\\', "\\\\")
                .replace('"', "\\\"");
            if t.is_empty() {
                return Err("TypeText requires non-empty text_payload".into());
            }
            format!("tell application \"System Events\" to keystroke \"{t}\"")
        }
        CuaActionVerb::Scroll => "tell application \"System Events\" to key code 125".to_string(),
    };
    let out = Command::new("osascript")
        .args(["-e", &script])
        .output()
        .map_err(|e| format!("failed spawning osascript: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "macOS AX osascript failed (check TCC Accessibility permission): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(format!(
        "macOS System Events {:?} on `{}`",
        verb, element.label
    ))
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn actuate_platform(
    element: &A11yElement,
    verb: CuaActionVerb,
    text_payload: Option<&str>,
) -> Result<String, String> {
    use std::process::Command;

    let cx = element.bounds.x + element.bounds.width / 2;
    let cy = element.bounds.y + element.bounds.height / 2;

    if std::env::var("DISPLAY").unwrap_or_default().is_empty()
        && std::env::var("WAYLAND_DISPLAY")
            .unwrap_or_default()
            .is_empty()
    {
        return Err(
            "headless Linux environment: neither DISPLAY nor WAYLAND_DISPLAY is set".into(),
        );
    }

    let has_xdotool = Command::new("xdotool")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !has_xdotool {
        return Err(
            "Linux desktop actuation requires `xdotool` on X11 (Wayland portal input requires explicit user portal grant)"
                .into(),
        );
    }

    let args: Vec<String> = match verb {
        CuaActionVerb::Focus => {
            if !element.window_id.is_empty() {
                vec!["windowactivate".into(), element.window_id.clone()]
            } else {
                vec!["mousemove".into(), cx.to_string(), cy.to_string()]
            }
        }
        CuaActionVerb::Click | CuaActionVerb::Toggle | CuaActionVerb::Select => {
            if element.bounds.width <= 0 || element.bounds.height <= 0 {
                return Err("cannot click element with zero bounds".into());
            }
            vec![
                "mousemove".into(),
                cx.to_string(),
                cy.to_string(),
                "click".into(),
                "1".into(),
            ]
        }
        CuaActionVerb::TypeText => {
            let txt = text_payload.unwrap_or("");
            if txt.is_empty() {
                return Err("TypeText requires non-empty text_payload".into());
            }
            vec![
                "type".into(),
                "--clearmodifiers".into(),
                "--".into(),
                txt.to_string(),
            ]
        }
        CuaActionVerb::Scroll => {
            vec![
                "mousemove".into(),
                cx.to_string(),
                cy.to_string(),
                "click".into(),
                "5".into(),
            ]
        }
    };
    let out = Command::new("xdotool")
        .args(&args)
        .output()
        .map_err(|e| format!("failed spawning xdotool: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "xdotool actuation failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(format!(
        "Linux xdotool {:?} at ({cx},{cy}) on `{}`",
        verb, element.label
    ))
}
