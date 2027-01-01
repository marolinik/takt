//! Operating-system credential store abstraction for model API keys (SPEC §6).
//!
//! Keys are stored only in the OS credential store (Windows Credential Manager,
//! macOS Keychain, or Linux Freedesktop Secret Service via `secret-tool`), never
//! written to project or takt files, never logged, and never returned to callers
//! outside outbound HTTP authentication headers.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyStoreError {
    Unavailable(String),
    Io(String),
}

impl fmt::Display for KeyStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(m) => write!(f, "credential store unavailable: {m}"),
            Self::Io(m) => write!(f, "credential store error: {m}"),
        }
    }
}

impl std::error::Error for KeyStoreError {}

pub trait KeyStore: Send + Sync {
    fn is_available(&self) -> bool;
    fn backend_name(&self) -> &'static str;
    fn set_key(&self, gear: &str, secret: &str) -> Result<(), KeyStoreError>;
    fn get_key(&self, gear: &str) -> Result<Option<String>, KeyStoreError>;
    fn delete_key(&self, gear: &str) -> Result<(), KeyStoreError>;
}

/// In-memory stand-in key store for deterministic tests.
#[derive(Default)]
pub struct MemoryKeyStore {
    available: bool,
    entries: Mutex<HashMap<String, String>>,
}

impl MemoryKeyStore {
    pub fn new() -> Self {
        Self {
            available: true,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn unavailable() -> Self {
        Self {
            available: false,
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl KeyStore for MemoryKeyStore {
    fn is_available(&self) -> bool {
        self.available
    }

    fn backend_name(&self) -> &'static str {
        "memory-standin"
    }

    fn set_key(&self, gear: &str, secret: &str) -> Result<(), KeyStoreError> {
        if !self.available {
            return Err(KeyStoreError::Unavailable(
                "disabled in stand-in store".into(),
            ));
        }
        self.entries
            .lock()
            .unwrap()
            .insert(gear.to_string(), secret.to_string());
        Ok(())
    }

    fn get_key(&self, gear: &str) -> Result<Option<String>, KeyStoreError> {
        if !self.available {
            return Err(KeyStoreError::Unavailable(
                "disabled in stand-in store".into(),
            ));
        }
        Ok(self.entries.lock().unwrap().get(gear).cloned())
    }

    fn delete_key(&self, gear: &str) -> Result<(), KeyStoreError> {
        if !self.available {
            return Err(KeyStoreError::Unavailable(
                "disabled in stand-in store".into(),
            ));
        }
        self.entries.lock().unwrap().remove(gear);
        Ok(())
    }
}

/// Process-local override used only by integration tests that install a stand-in `KeyStore`.
static OVERRIDE_STORE: RwLock<Option<Arc<dyn KeyStore>>> = RwLock::new(None);

pub fn install_key_store_override(store: Option<Arc<dyn KeyStore>>) {
    if let Ok(mut guard) = OVERRIDE_STORE.write() {
        *guard = store;
    }
}

/// Returns the active key store: test override if installed, otherwise the OS credential store.
pub fn default_key_store() -> Arc<dyn KeyStore> {
    if let Ok(guard) = OVERRIDE_STORE.read()
        && let Some(ref store) = *guard
    {
        return Arc::clone(store);
    }
    Arc::new(OsKeyStore)
}

/// Native OS credential store implementation (one backend per platform via `cfg`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsKeyStore;

#[cfg(windows)]
fn target_name(gear: &str) -> String {
    format!("takt:{gear}")
}

#[cfg(windows)]
mod platform {
    use super::{KeyStoreError, target_name};
    use std::ffi::c_void;

    const CRED_TYPE_GENERIC: u32 = 1;
    const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;
    const ERROR_NOT_FOUND: u32 = 1168;

    #[repr(C)]
    #[allow(clippy::upper_case_acronyms)]
    struct FILETIME {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    #[allow(clippy::upper_case_acronyms)]
    struct CREDENTIALW {
        flags: u32,
        type_: u32,
        target_name: *mut u16,
        comment: *mut u16,
        last_written: FILETIME,
        credential_blob_size: u32,
        credential_blob: *mut u8,
        persist: u32,
        attribute_count: u32,
        attributes: *mut c_void,
        target_alias: *mut u16,
        user_name: *mut u16,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn CredWriteW(credential: *const CREDENTIALW, flags: u32) -> i32;
        fn CredReadW(
            target_name: *const u16,
            type_: u32,
            flags: u32,
            credential: *mut *mut CREDENTIALW,
        ) -> i32;
        fn CredDeleteW(target_name: *const u16, type_: u32, flags: u32) -> i32;
        fn CredFree(buffer: *const c_void);
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLastError() -> u32;
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn is_available() -> bool {
        true
    }

    pub fn backend_name() -> &'static str {
        "windows-credential-manager"
    }

    pub fn set_key(gear: &str, secret: &str) -> Result<(), KeyStoreError> {
        let mut target = to_wide_nul(&target_name(gear));
        let mut user = to_wide_nul("takt");
        // Store UTF-16LE bytes (matches native Windows Credential Manager & `cmdkey.exe`).
        let mut blob: Vec<u8> = secret
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let cred = CREDENTIALW {
            flags: 0,
            type_: CRED_TYPE_GENERIC,
            target_name: target.as_mut_ptr(),
            comment: std::ptr::null_mut(),
            last_written: FILETIME {
                dw_low_date_time: 0,
                dw_high_date_time: 0,
            },
            credential_blob_size: blob.len() as u32,
            credential_blob: blob.as_mut_ptr(),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            attribute_count: 0,
            attributes: std::ptr::null_mut(),
            target_alias: std::ptr::null_mut(),
            user_name: user.as_mut_ptr(),
        };
        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(KeyStoreError::Io(format!(
                "CredWriteW failed (error {err})"
            )));
        }
        Ok(())
    }

    pub fn get_key(gear: &str) -> Result<Option<String>, KeyStoreError> {
        let target = to_wide_nul(&target_name(gear));
        let mut ptr: *mut CREDENTIALW = std::ptr::null_mut();
        let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut ptr) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NOT_FOUND {
                return Ok(None);
            }
            return Err(KeyStoreError::Io(format!("CredReadW failed (error {err})")));
        }
        if ptr.is_null() {
            return Ok(None);
        }
        let secret = unsafe {
            let cred = &*ptr;
            let len = cred.credential_blob_size as usize;
            let result = if len == 0 || cred.credential_blob.is_null() {
                None
            } else {
                let bytes = std::slice::from_raw_parts(cred.credential_blob, len);
                decode_win_blob(bytes)
            };
            CredFree(ptr as *const c_void);
            result
        };
        Ok(secret)
    }

    fn decode_win_blob(bytes: &[u8]) -> Option<String> {
        if bytes.len().is_multiple_of(2) {
            let u16s: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            if let Ok(s) = String::from_utf16(&u16s) {
                let cleaned = s.trim_end_matches('\0');
                if !cleaned.is_empty() {
                    return Some(cleaned.to_string());
                }
            }
        }
        let utf8 = String::from_utf8_lossy(bytes)
            .trim_end_matches('\0')
            .to_string();
        if utf8.is_empty() { None } else { Some(utf8) }
    }

    pub fn delete_key(gear: &str) -> Result<(), KeyStoreError> {
        let target = to_wide_nul(&target_name(gear));
        let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NOT_FOUND {
                return Ok(());
            }
            return Err(KeyStoreError::Io(format!(
                "CredDeleteW failed (error {err})"
            )));
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::KeyStoreError;
    use std::io::Write;
    use std::path::Path;
    use std::process::{Command, Stdio};

    const SERVICE: &str = "takt";

    pub fn is_available() -> bool {
        Path::new("/usr/bin/security").is_file()
    }

    pub fn backend_name() -> &'static str {
        "macos-keychain"
    }

    pub fn set_key(gear: &str, secret: &str) -> Result<(), KeyStoreError> {
        if !is_available() {
            return Err(KeyStoreError::Unavailable(
                "/usr/bin/security not found".into(),
            ));
        }
        // Pass command via stdin (`security -i`) so the secret never appears in argv.
        let mut child = Command::new("/usr/bin/security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| KeyStoreError::Unavailable(e.to_string()))?;
        let escaped = secret.replace('\\', "\\\\").replace('"', "\\\"");
        if let Some(mut stdin) = child.stdin.take() {
            let line = format!(
                "add-generic-password -U -s \"{SERVICE}\" -a \"{gear}\" -w \"{escaped}\"\n"
            );
            stdin
                .write_all(line.as_bytes())
                .map_err(|e| KeyStoreError::Io(e.to_string()))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| KeyStoreError::Io(e.to_string()))?;
        if !out.status.success() {
            return Err(KeyStoreError::Io(format!(
                "security exited with {:?}",
                out.status.code()
            )));
        }
        Ok(())
    }

    pub fn get_key(gear: &str) -> Result<Option<String>, KeyStoreError> {
        if !is_available() {
            return Err(KeyStoreError::Unavailable(
                "/usr/bin/security not found".into(),
            ));
        }
        let out = Command::new("/usr/bin/security")
            .args(["find-generic-password", "-s", SERVICE, "-a", gear, "-w"])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| KeyStoreError::Unavailable(e.to_string()))?;
        if out.status.code() == Some(44) {
            return Ok(None);
        }
        if !out.status.success() {
            return Err(KeyStoreError::Io(format!(
                "security lookup failed ({:?})",
                out.status.code()
            )));
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok(if s.is_empty() { None } else { Some(s) })
    }

    pub fn delete_key(gear: &str) -> Result<(), KeyStoreError> {
        if !is_available() {
            return Err(KeyStoreError::Unavailable(
                "/usr/bin/security not found".into(),
            ));
        }
        let out = Command::new("/usr/bin/security")
            .args(["delete-generic-password", "-s", SERVICE, "-a", gear])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| KeyStoreError::Unavailable(e.to_string()))?;
        if out.status.success() || out.status.code() == Some(44) {
            Ok(())
        } else {
            Err(KeyStoreError::Io(format!(
                "security delete failed ({:?})",
                out.status.code()
            )))
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod platform {
    use super::KeyStoreError;
    use std::io::Write;
    use std::process::{Command, Stdio};

    pub fn is_available() -> bool {
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
            return false;
        }
        Command::new("secret-tool")
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    }

    pub fn backend_name() -> &'static str {
        "freedesktop-secret-service"
    }

    pub fn set_key(gear: &str, secret: &str) -> Result<(), KeyStoreError> {
        if !is_available() {
            return Err(KeyStoreError::Unavailable(
                "secret-tool or D-Bus session keyring not available; use api_key_env".into(),
            ));
        }
        let label = format!("takt {gear}");
        let mut child = Command::new("secret-tool")
            .args(["store", "--label", &label, "service", "takt", "gear", gear])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| KeyStoreError::Unavailable(e.to_string()))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(secret.as_bytes())
                .map_err(|e| KeyStoreError::Io(e.to_string()))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| KeyStoreError::Io(e.to_string()))?;
        if !out.status.success() {
            return Err(KeyStoreError::Io("secret-tool store failed".into()));
        }
        Ok(())
    }

    pub fn get_key(gear: &str) -> Result<Option<String>, KeyStoreError> {
        if !is_available() {
            return Err(KeyStoreError::Unavailable(
                "secret-tool or D-Bus session keyring not available; use api_key_env".into(),
            ));
        }
        let out = Command::new("secret-tool")
            .args(["lookup", "service", "takt", "gear", gear])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| KeyStoreError::Unavailable(e.to_string()))?;
        if out.status.code() == Some(1) {
            return Ok(None);
        }
        if !out.status.success() {
            return Err(KeyStoreError::Io("secret-tool lookup failed".into()));
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok(if s.is_empty() { None } else { Some(s) })
    }

    pub fn delete_key(gear: &str) -> Result<(), KeyStoreError> {
        if !is_available() {
            return Err(KeyStoreError::Unavailable(
                "secret-tool or D-Bus session keyring not available; use api_key_env".into(),
            ));
        }
        let out = Command::new("secret-tool")
            .args(["clear", "service", "takt", "gear", gear])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| KeyStoreError::Unavailable(e.to_string()))?;
        if out.status.success() || out.status.code() == Some(1) {
            Ok(())
        } else {
            Err(KeyStoreError::Io("secret-tool clear failed".into()))
        }
    }
}

#[cfg(not(any(windows, unix)))]
mod platform {
    use super::KeyStoreError;

    pub fn is_available() -> bool {
        false
    }

    pub fn backend_name() -> &'static str {
        "none"
    }

    pub fn set_key(_gear: &str, _secret: &str) -> Result<(), KeyStoreError> {
        Err(KeyStoreError::Unavailable(
            "no OS credential store on this platform; use api_key_env".into(),
        ))
    }

    pub fn get_key(_gear: &str) -> Result<Option<String>, KeyStoreError> {
        Err(KeyStoreError::Unavailable(
            "no OS credential store on this platform; use api_key_env".into(),
        ))
    }

    pub fn delete_key(_gear: &str) -> Result<(), KeyStoreError> {
        Err(KeyStoreError::Unavailable(
            "no OS credential store on this platform; use api_key_env".into(),
        ))
    }
}

impl KeyStore for OsKeyStore {
    fn is_available(&self) -> bool {
        platform::is_available()
    }

    fn backend_name(&self) -> &'static str {
        platform::backend_name()
    }

    fn set_key(&self, gear: &str, secret: &str) -> Result<(), KeyStoreError> {
        platform::set_key(gear, secret)
    }

    fn get_key(&self, gear: &str) -> Result<Option<String>, KeyStoreError> {
        platform::get_key(gear)
    }

    fn delete_key(&self, gear: &str) -> Result<(), KeyStoreError> {
        platform::delete_key(gear)
    }
}

/// Checks whether a gear currently has an API key available (either in the OS store or via `api_key_env`).
/// Returns `Some("store")` or `Some("env")` or `None`, never the secret itself.
pub fn key_source(
    gear: &str,
    api_key_env: Option<&str>,
    store: &dyn KeyStore,
) -> Option<&'static str> {
    if let Ok(Some(k)) = store.get_key(gear)
        && !k.is_empty()
    {
        return Some("store");
    }
    if let Some(env_name) = api_key_env
        && let Ok(v) = std::env::var(env_name)
        && !v.is_empty()
    {
        return Some("env");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_key_store_roundtrip_and_unavailable() {
        let store = MemoryKeyStore::new();
        assert!(store.is_available());
        assert_eq!(store.get_key("gear2_fast").unwrap(), None);
        store.set_key("gear2_fast", "secret-val").unwrap();
        assert_eq!(
            store.get_key("gear2_fast").unwrap().as_deref(),
            Some("secret-val")
        );
        assert_eq!(key_source("gear2_fast", None, &store), Some("store"));
        store.delete_key("gear2_fast").unwrap();
        assert_eq!(store.get_key("gear2_fast").unwrap(), None);

        let off = MemoryKeyStore::unavailable();
        assert!(!off.is_available());
        assert!(off.set_key("gear2_fast", "x").is_err());
    }
}
