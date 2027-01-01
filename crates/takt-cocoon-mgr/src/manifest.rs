//! Pinned official Apache-2.0 `kvark-cocoon` release manifest with exact SHA-256 digests
//! verified fail-closed before archive extraction.
//!
//! Note on Sparkle 2.2 GGUF support:
//! - Published `v0.9.0` cannot load Sparkle 2.2 GGUF (`feat/sparkle22-gguf-090` is prepared for
//!   `v0.9.1`). Until the owner publishes `v0.9.1` and updates `PINNED_ASSETS` with the signed
//!   release SHA-256s, TAKT can point directly at a local `cocoon-serve` binary via
//!   `TAKT_COCOON_BIN` (tagged `binary_source: "unverified_local_override"`).

use crate::sha256::sha256_file;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const COCOON_VERSION: &str = "0.9.0";
pub const COCOON_SPARKLE22_MIN_VERSION: &str = "0.9.1";
pub const COCOON_RELEASE_BASE_URL: &str =
    "https://github.com/Egzakta-AILab/kvark-cocoon/releases/download/v0.9.0";

pub const SPARKLE22_DEFAULT_MODEL_ID: &str = "Kvark-Sparkle-2.2-35B-A3B-UD-Q4_K_XL";
pub const SPARKLE22_DEFAULT_URI: &str = "hf://Egzakta/Kvark-Sparkle-2.2-35B-A3B-GGUF:UD-Q4_K_XL";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedReleaseAsset {
    pub version: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub filename: &'static str,
    pub sha256: &'static str,
    pub binary_name: &'static str,
}

impl PinnedReleaseAsset {
    pub fn download_url(&self) -> String {
        format!("{COCOON_RELEASE_BASE_URL}/{}", self.filename)
    }
}

/// Exact pinned release assets from `Egzakta-AILab/kvark-cocoon` `v0.9.0` `SHA256SUMS.txt`.
pub const PINNED_ASSETS: &[PinnedReleaseAsset] = &[
    PinnedReleaseAsset {
        version: COCOON_VERSION,
        os: "windows",
        arch: "x86_64",
        filename: "kvark-cocoon-windows-x86_64.zip",
        sha256: "4386c7a65ee72b0cbe9ceee75d35d9b4d921a4689ef7bf93ed2ffce2ed2f15df",
        binary_name: "cocoon-serve.exe",
    },
    PinnedReleaseAsset {
        version: COCOON_VERSION,
        os: "linux",
        arch: "x86_64",
        filename: "kvark-cocoon-linux-x86_64.tar.gz",
        sha256: "b535098be6a5782413db3aa4bd14ba85924bd04331befbe06ea5fd64a740d553",
        binary_name: "cocoon-serve",
    },
    PinnedReleaseAsset {
        version: COCOON_VERSION,
        os: "linux",
        arch: "aarch64",
        filename: "kvark-cocoon-linux-aarch64.tar.gz",
        sha256: "510e1fcd28e125a824dc58448d45b08dd218cd65b2549ead4ffadd5120e787e7",
        binary_name: "cocoon-serve",
    },
    PinnedReleaseAsset {
        version: COCOON_VERSION,
        os: "macos",
        arch: "aarch64",
        filename: "kvark-cocoon-macos-arm64-clis.tar.gz",
        sha256: "6e3b47d8952c6ea7922a274819678f72a6875b09e98fbdcc056de35452ed081a",
        binary_name: "cocoon-serve",
    },
];

pub fn asset_for_platform(os: &str, arch: &str) -> Option<&'static PinnedReleaseAsset> {
    PINNED_ASSETS.iter().find(|a| a.os == os && a.arch == arch)
}

pub fn current_platform_asset() -> Option<&'static PinnedReleaseAsset> {
    asset_for_platform(std::env::consts::OS, std::env::consts::ARCH)
}

/// Returns true if a semantic version string (`major.minor.patch`) is `>= 0.9.1`,
/// which is the first Cocoon version with native Sparkle 2.2 GGUF serving support.
pub fn version_supports_sparkle22(ver: &str) -> bool {
    let trimmed = ver.trim().trim_start_matches('v');
    let mut parts = trimmed.split(['.', '-']);
    let maj = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let min = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let pat = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    (maj, min, pat) >= (0, 9, 1)
}

/// Verifies `archive_path` against the pinned expected SHA-256 hex digest fail-closed.
/// Deletes the file immediately on mismatch so tampered archives are never extracted!
pub fn verify_archive_sha256(archive_path: &Path, expected_sha256: &str) -> Result<String> {
    let actual = sha256_file(archive_path).with_context(|| {
        format!(
            "failed reading archive for SHA-256 verification: {}",
            archive_path.display()
        )
    })?;
    if !actual.eq_ignore_ascii_case(expected_sha256.trim()) {
        let _ = std::fs::remove_file(archive_path);
        bail!(
            "SHA-256 verification FAILED for {} (expected {}, got {}) — deleted unverified archive",
            archive_path.display(),
            expected_sha256,
            actual
        );
    }
    Ok(actual)
}
