//! `takt-cocoon-mgr` — Sovereign Hardware Advisor + Verified Apache-2.0 Kvark Cocoon Sidecar.

pub mod advisor;
pub mod manifest;
pub mod sha256;
pub mod sidecar;

pub use advisor::{
    FitTier, GpuInfo, HardwareAdvice, HardwareProfile, ModelRecommendation, RuntimeEngine,
    recommend_models,
};
pub use manifest::{
    COCOON_RELEASE_BASE_URL, COCOON_SPARKLE22_MIN_VERSION, COCOON_VERSION, PINNED_ASSETS,
    PinnedReleaseAsset, SPARKLE22_DEFAULT_MODEL_ID, SPARKLE22_DEFAULT_URI, asset_for_platform,
    current_platform_asset, verify_archive_sha256, version_supports_sparkle22,
};
pub use sha256::{Sha256, sha256_bytes, sha256_file};
pub use sidecar::{
    CocoonBinarySource, CocoonInstallResult, CocoonStartOptions, CocoonSupervisor,
    DEFAULT_COCOON_MAX_SEQ, DEFAULT_COCOON_START_TIMEOUT_SECS, download_and_verify_cocoon,
    installed_cocoon_binary, installed_cocoon_binary_with_source, takt_engines_dir,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advisor_matches_gpu_tiers_and_fallbacks_accurately() {
        // 1. RTX 4090 (24 GB VRAM) -> Kvark Cocoon + Sparkle 2.2 UD-Q4_K_XL
        let rtx4090 = HardwareProfile {
            os: "linux".into(),
            arch: "x86_64".into(),
            cpu_cores: 16,
            ram_total_mb: 65536,
            ram_available_mb: 48000,
            gpus: vec![GpuInfo {
                name: "NVIDIA GeForce RTX 4090".into(),
                vram_total_mb: 24576,
                vram_free_mb: 24000,
            }],
        };
        let adv4090 = recommend_models(&rtx4090);
        assert!(adv4090.cocoon_supported);
        assert_eq!(adv4090.recommended_runtime, RuntimeEngine::KvarkCocoon);
        assert_eq!(adv4090.top_model_id, "kvark-sparkle-2.2-35b-a3b-ud-q4_k_xl");

        // 2. RTX 5070 Laptop 8 GB (64 GB RAM) -> Kvark Cocoon 3-tier + Sparkle 2.2 UD-Q4_K_XL + Laya CPU-only
        let laptop = HardwareProfile {
            os: "windows".into(),
            arch: "x86_64".into(),
            cpu_cores: 16,
            ram_total_mb: 65536,
            ram_available_mb: 40000,
            gpus: vec![GpuInfo {
                name: "NVIDIA GeForce RTX 5070 Laptop GPU".into(),
                vram_total_mb: 8192,
                vram_free_mb: 7500,
            }],
        };
        let adv_lap = recommend_models(&laptop);
        assert!(adv_lap.cocoon_supported);
        assert_eq!(adv_lap.recommended_runtime, RuntimeEngine::KvarkCocoon);
        assert_eq!(adv_lap.top_model_id, "kvark-sparkle-2.2-35b-a3b-ud-q4_k_xl");
        assert!(
            adv_lap
                .models
                .iter()
                .any(|m| m.id == "laya-system1-int8" && m.fit == FitTier::Optimal)
        );

        // 3. H200 / RTX PRO 6000 96 GB -> Kvark-Sparkle-2.2 Q8_0
        let h200 = HardwareProfile {
            os: "linux".into(),
            arch: "x86_64".into(),
            cpu_cores: 64,
            ram_total_mb: 262144,
            ram_available_mb: 200000,
            gpus: vec![GpuInfo {
                name: "NVIDIA H200".into(),
                vram_total_mb: 143771,
                vram_free_mb: 140000,
            }],
        };
        let adv_h200 = recommend_models(&h200);
        assert_eq!(adv_h200.top_model_id, "kvark-sparkle-2.2-35b-a3b-q8_0");

        // 4. Apple Silicon 32 GB Unified -> Ollama Metal fallback (not Cocoon Sparkle 2.2)
        let mac = HardwareProfile {
            os: "macos".into(),
            arch: "aarch64".into(),
            cpu_cores: 12,
            ram_total_mb: 32768,
            ram_available_mb: 24000,
            gpus: vec![],
        };
        let adv_mac = recommend_models(&mac);
        assert!(!adv_mac.cocoon_supported);
        assert_eq!(adv_mac.recommended_runtime, RuntimeEngine::Ollama);
    }

    #[test]
    fn pinned_manifest_verify_rejects_tampered_archive_and_deletes_it() {
        let win = asset_for_platform("windows", "x86_64").unwrap();
        assert_eq!(win.sha256.len(), 64);
        assert_eq!(PINNED_ASSETS.len(), 4);

        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("fake-cocoon.zip");
        std::fs::write(&file, b"tampered payload bytes").unwrap();

        let err = verify_archive_sha256(&file, win.sha256).unwrap_err();
        assert!(err.to_string().contains("SHA-256 verification FAILED"));
        assert!(
            !file.exists(),
            "tampered archive must be deleted fail-closed!"
        );

        // Valid digest succeeds
        std::fs::write(&file, b"abc").unwrap();
        let ok_sha = verify_archive_sha256(
            &file,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        .unwrap();
        assert_eq!(
            ok_sha,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
