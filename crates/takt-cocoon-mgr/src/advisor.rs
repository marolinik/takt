//! Sovereign Hardware Advisor — maps local VRAM, RAM, OS, and GPU family from `takt doctor`
//! to exact quantized model fits, measured speeds (never fabricated estimates), and recommended
//! local runtime (`kvark-cocoon` with Sparkle 2.2 for NVIDIA 8GB+ GPUs, automatic `ollama`/
//! `llama.cpp` fallback on <7.5 GB GPUs, Apple Silicon Metal, and CPU-only machines).

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuInfo {
    pub name: String,
    pub vram_total_mb: u64,
    pub vram_free_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareProfile {
    pub os: String,
    pub arch: String,
    pub cpu_cores: usize,
    pub ram_total_mb: u64,
    pub ram_available_mb: u64,
    #[serde(default)]
    pub gpus: Vec<GpuInfo>,
}

impl HardwareProfile {
    pub fn from_doctor_json(v: &Value) -> Self {
        let gpus = v
            .get("gpus")
            .and_then(|g| g.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| {
                        Some(GpuInfo {
                            name: item.get("name")?.as_str()?.to_string(),
                            vram_total_mb: item.get("vram_total_mb")?.as_u64()?,
                            vram_free_mb: item
                                .get("vram_free_mb")
                                .and_then(|x| x.as_u64())
                                .unwrap_or(0),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            os: v
                .get("os")
                .and_then(|s| s.as_str())
                .unwrap_or(std::env::consts::OS)
                .to_string(),
            arch: v
                .get("arch")
                .and_then(|s| s.as_str())
                .unwrap_or(std::env::consts::ARCH)
                .to_string(),
            cpu_cores: v.get("cpu_cores").and_then(|n| n.as_u64()).unwrap_or(4) as usize,
            ram_total_mb: v
                .get("ram_total_mb")
                .and_then(|n| n.as_u64())
                .unwrap_or(8192),
            ram_available_mb: v
                .get("ram_available_mb")
                .and_then(|n| n.as_u64())
                .unwrap_or(4096),
            gpus,
        }
    }

    pub fn total_vram_gb(&self) -> f64 {
        let mb: u64 = self.gpus.iter().map(|g| g.vram_total_mb).sum();
        (mb as f64) / 1024.0
    }

    pub fn max_single_gpu_vram_gb(&self) -> f64 {
        let mb = self.gpus.iter().map(|g| g.vram_total_mb).max().unwrap_or(0);
        (mb as f64) / 1024.0
    }

    pub fn ram_total_gb(&self) -> f64 {
        (self.ram_total_mb as f64) / 1024.0
    }

    pub fn is_apple_silicon(&self) -> bool {
        self.os == "macos" && self.arch == "aarch64"
    }

    pub fn has_nvidia(&self) -> bool {
        self.gpus.iter().any(|g| {
            let low = g.name.to_ascii_lowercase();
            low.contains("nvidia")
                || low.contains("rtx")
                || low.contains("h100")
                || low.contains("h200")
                || low.contains("a100")
                || low.contains("l40")
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeEngine {
    KvarkCocoon,
    Ollama,
    LlamaCpp,
    CpuQuantized,
}

impl RuntimeEngine {
    pub fn label(self) -> &'static str {
        match self {
            Self::KvarkCocoon => "Kvark Cocoon (Attested Deterministic GPU)",
            Self::Ollama => "Ollama (GGUF / Metal / CUDA)",
            Self::LlamaCpp => "llama.cpp Server (GGUF)",
            Self::CpuQuantized => "CPU Quantized (INT8/Q4, 0 VRAM)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FitTier {
    Optimal,
    Fits,
    Tight,
    Insufficient,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelRecommendation {
    pub id: String,
    pub display_name: String,
    pub hf_uri: String,
    pub ollama_tag: Option<String>,
    pub quantization: String,
    pub min_vram_gb: f64,
    pub min_ram_gb: f64,
    pub est_tok_s: String,
    pub runtime: RuntimeEngine,
    pub fit: FitTier,
    pub headroom_gb: f64,
    pub cocoon_pull_supported: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareAdvice {
    pub profile: HardwareProfile,
    pub recommended_runtime: RuntimeEngine,
    pub cocoon_supported: bool,
    pub top_model_id: String,
    pub summary: String,
    pub models: Vec<ModelRecommendation>,
}

struct CatalogEntry {
    id: &'static str,
    display_name: &'static str,
    hf_uri: &'static str,
    ollama_tag: Option<&'static str>,
    quantization: &'static str,
    min_vram_gb: f64,
    /// Optional exclusive upper bound for VRAM-tier selection on NVIDIA (matches Cocoon doctor).
    max_preferred_vram_gb: Option<f64>,
    min_unified_ram_gb: f64,
    cpu_only: bool,
    cocoon_supported: bool,
    /// Strictly Cocoon NVIDIA only (e.g. GGUF tiers handled by Cocoon doctor); do not hijack Apple/CPU.
    nvidia_cocoon_only: bool,
    /// Only measured speeds with source attribution, or `"unmeasured"`.
    measured_tok_s_gpu: &'static str,
    measured_tok_s_fallback: &'static str,
    note: &'static str,
}

const CATALOG: &[CatalogEntry] = &[
    // --- Sparkle 2.2 GGUF tiers (exact match to Cocoon doctor.rs) ---
    CatalogEntry {
        id: "kvark-sparkle-2.2-35b-a3b-q8_0",
        display_name: "Kvark-Sparkle-2.2 35B-A3B (GGUF Q8_0)",
        hf_uri: "hf://Egzakta/Kvark-Sparkle-2.2-35B-A3B-GGUF:Q8_0",
        ollama_tag: None,
        quantization: "Q8_0",
        min_vram_gb: 76.0,
        max_preferred_vram_gb: None,
        min_unified_ram_gb: 96.0,
        cpu_only: false,
        cocoon_supported: true,
        nvidia_cocoon_only: true,
        measured_tok_s_gpu: "unmeasured",
        measured_tok_s_fallback: "unmeasured",
        note: "Single-file native GGUF Q8_0 (35.6 GiB all-VRAM + 0-VRAM PLE) for 76+ GB NVIDIA GPUs (RTX PRO 6000 96GB / H100 / H200)",
    },
    CatalogEntry {
        id: "kvark-sparkle-2.2-35b-a3b-ud-q6_k_xl",
        display_name: "Kvark-Sparkle-2.2 35B-A3B (GGUF UD-Q6_K_XL)",
        hf_uri: "hf://Egzakta/Kvark-Sparkle-2.2-35B-A3B-GGUF:UD-Q6_K_XL",
        ollama_tag: None,
        quantization: "UD-Q6_K_XL",
        min_vram_gb: 44.0,
        max_preferred_vram_gb: Some(76.0),
        min_unified_ram_gb: 64.0,
        cpu_only: false,
        cocoon_supported: true,
        nvidia_cocoon_only: true,
        measured_tok_s_gpu: "unmeasured",
        measured_tok_s_fallback: "unmeasured",
        note: "Single-file native GGUF UD-Q6_K_XL (28.4 GiB all-VRAM + 0-VRAM PLE) for 48 GB NVIDIA GPUs (RTX 6000 Ada)",
    },
    CatalogEntry {
        id: "kvark-sparkle-2.2-35b-a3b-ud-q4_k_xl",
        display_name: "Kvark-Sparkle-2.2 35B-A3B (GGUF UD-Q4_K_XL)",
        hf_uri: "hf://Egzakta/Kvark-Sparkle-2.2-35B-A3B-GGUF:UD-Q4_K_XL",
        ollama_tag: None,
        quantization: "UD-Q4_K_XL",
        min_vram_gb: 7.5,
        max_preferred_vram_gb: Some(44.0),
        min_unified_ram_gb: 32.0,
        cpu_only: false,
        cocoon_supported: true,
        nvidia_cocoon_only: true,
        measured_tok_s_gpu: "40.4-51.6 tok/s (measured 1u spec-off: RTX 4090 PCIe x1, Cocoon 0.9.1-rc)",
        measured_tok_s_fallback: "unmeasured",
        note: "Single-file native GGUF UD-Q4_K_XL (all-VRAM on 32 GB RTX 5090; 3-tier VRAM+RAM+NVMe with 0-VRAM PLE on 8-24 GB GPUs)",
    },
    // --- Other verified Cocoon & fallback coding models ---
    CatalogEntry {
        id: "kvark-sparkle-2.1-35b-fp8",
        display_name: "Kvark-Sparkle-2.1 35B-A3B (FP8)",
        hf_uri: "hf://Egzakta/Kvark-Sparkle-2.1-35B-A3B-FP8",
        ollama_tag: None,
        quantization: "FP8",
        min_vram_gb: 80.0,
        max_preferred_vram_gb: None,
        min_unified_ram_gb: 96.0,
        cpu_only: false,
        cocoon_supported: true,
        nvidia_cocoon_only: true,
        measured_tok_s_gpu: "unmeasured (single-user); 5,048-5,880 tok/s multi-user H200 (Cocoon 0.9.0)",
        measured_tok_s_fallback: "unmeasured",
        note: "Zero-drift batched FP8 coding & reasoning MoE for RTX PRO 6000 96GB / H100 / H200",
    },
    CatalogEntry {
        id: "kvark-sparkle-1.1-27b-fp8",
        display_name: "Kvark-Sparkle-1.1 27B (FP8)",
        hf_uri: "hf://Egzakta/Kvark-Sparkle-1.1-27B-FP8",
        ollama_tag: None,
        quantization: "FP8",
        min_vram_gb: 42.0,
        max_preferred_vram_gb: None,
        min_unified_ram_gb: 64.0,
        cpu_only: false,
        cocoon_supported: true,
        nvidia_cocoon_only: true,
        measured_tok_s_gpu: "unmeasured",
        measured_tok_s_fallback: "unmeasured",
        note: "Deterministic FP8 dense coder for RTX 6000 Ada 48GB / 96GB GPUs",
    },
    CatalogEntry {
        id: "qwen4-35b-a3b-nvfp4",
        display_name: "Qwen4-35B-A3B (NVFP4)",
        hf_uri: "hf://RadixArk/Qwen4-35B-A3B-NVFP4",
        ollama_tag: Some("qwen3:30b-a3b"),
        quantization: "NVFP4",
        min_vram_gb: 21.0,
        max_preferred_vram_gb: None,
        min_unified_ram_gb: 32.0,
        cpu_only: false,
        cocoon_supported: true,
        nvidia_cocoon_only: false,
        measured_tok_s_gpu: "204.9-234.4 tok/s (measured 1u spec-off: RTX 3090/4090/6000 Ada, Cocoon 0.9.0)",
        measured_tok_s_fallback: "unmeasured",
        note: "Verified Kvark Cocoon v0.9.0 NVFP4 MoE coder for RTX 3090 / 4090 / 5090 (24GB+)",
    },
    CatalogEntry {
        id: "qwen3.8-27b-nvfp4",
        display_name: "Qwen3.8-27B (NVFP4)",
        hf_uri: "hf://nvidia/Qwen3.8-27B-NVFP4",
        ollama_tag: Some("qwen2.5-coder:32b"),
        quantization: "NVFP4",
        min_vram_gb: 20.0,
        max_preferred_vram_gb: None,
        min_unified_ram_gb: 32.0,
        cpu_only: false,
        cocoon_supported: true,
        nvidia_cocoon_only: false,
        measured_tok_s_gpu: "53.1 tok/s (measured 1u spec-off: RTX 4090, Cocoon 0.9.0)",
        measured_tok_s_fallback: "unmeasured",
        note: "Dense 27B coding specialist verified on Kvark Cocoon v0.9.0 (24GB VRAM)",
    },
    CatalogEntry {
        id: "gemma-4-31b-it-q4",
        display_name: "Gemma-4-31B-IT (Q4_K_M)",
        hf_uri: "hf://google/gemma-4-31b-it",
        ollama_tag: Some("gemma4:31b"),
        quantization: "Q4_K_M",
        min_vram_gb: 20.0,
        max_preferred_vram_gb: None,
        min_unified_ram_gb: 32.0,
        cpu_only: false,
        cocoon_supported: false,
        nvidia_cocoon_only: false,
        measured_tok_s_gpu: "unmeasured",
        measured_tok_s_fallback: "unmeasured",
        note: "Multimodal & UI code model for 24GB VRAM or 32GB+ Apple Silicon via Ollama",
    },
    CatalogEntry {
        id: "deepseek-v4.1-flash-q4",
        display_name: "DeepSeek-V4.1-Flash (Q4_K_M)",
        hf_uri: "hf://deepseek-ai/DeepSeek-V4.1-Flash",
        ollama_tag: Some("deepseek-r1:14b"),
        quantization: "Q4_K_M",
        min_vram_gb: 12.0,
        max_preferred_vram_gb: None,
        min_unified_ram_gb: 24.0,
        cpu_only: false,
        cocoon_supported: false,
        nvidia_cocoon_only: false,
        measured_tok_s_gpu: "unmeasured",
        measured_tok_s_fallback: "unmeasured",
        note: "Reasoning & refactoring coder for 16GB GPUs or 24GB+ Apple Silicon via Ollama",
    },
    CatalogEntry {
        id: "qwen2.5-coder-7b-q4",
        display_name: "Qwen2.5-Coder-7B (Q4_K_M)",
        hf_uri: "hf://Qwen/Qwen2.5-Coder-7B-Instruct-GGUF",
        ollama_tag: Some("qwen2.5-coder:7b"),
        quantization: "Q4_K_M",
        min_vram_gb: 5.5,
        max_preferred_vram_gb: None,
        min_unified_ram_gb: 12.0,
        cpu_only: false,
        cocoon_supported: false,
        nvidia_cocoon_only: false,
        measured_tok_s_gpu: "unmeasured",
        measured_tok_s_fallback: "unmeasured",
        note: "Lightweight local fallback coder for 6-8 GB GPUs, 16 GB Apple Silicon, or CPU+RAM",
    },
    CatalogEntry {
        id: "laya-system1-int8",
        display_name: "Laya System-1 Router (CPU INT8)",
        hf_uri: "hf://convaiinnovations/laya",
        ollama_tag: None,
        quantization: "INT8-CPU",
        min_vram_gb: 0.0,
        max_preferred_vram_gb: None,
        min_unified_ram_gb: 2.0,
        cpu_only: true,
        cocoon_supported: false,
        nvidia_cocoon_only: false,
        measured_tok_s_gpu: "unmeasured",
        measured_tok_s_fallback: "unmeasured",
        note: "CPU-resident System-1 routing model (0 GPU VRAM contention with Cocoon)",
    },
];

/// Evaluates local hardware and produces ranked sovereign model & runtime recommendations.
///
/// Sparkle 2.2 GGUF is the first choice on every NVIDIA card with `>= 7.5 GB` VRAM, in the exact
/// variant Cocoon's doctor selects for that memory tier:
/// - `7.5 .. < 44 GB`: `UD-Q4_K_XL` (8–32 GB cards)
/// - `44 .. < 76 GB`:  `UD-Q6_K_XL` (48 GB cards)
/// - `>= 76 GB`:       `Q8_0` (96 GB / H100 / H200 cards)
///
/// Machines where Sparkle 2.2 on Cocoon does not fit (non-NVIDIA, `< 7.5 GB` VRAM, Apple Silicon,
/// CPU-only) retain a working Ollama / llama.cpp model.
pub fn recommend_models(profile: &HardwareProfile) -> HardwareAdvice {
    let total_vram = profile.total_vram_gb();
    let max_gpu = profile.max_single_gpu_vram_gb();
    let total_ram = profile.ram_total_gb();
    let has_nv = profile.has_nvidia();
    let apple = profile.is_apple_silicon();

    // Cocoon supports Linux/Windows NVIDIA GPUs from 8 GB (`>= 7.5 GiB` usable) via 3-tier VRAM+RAM+NVMe.
    let cocoon_supported =
        has_nv && (profile.os == "linux" || profile.os == "windows") && max_gpu >= 7.5;
    let recommended_runtime = if cocoon_supported {
        RuntimeEngine::KvarkCocoon
    } else if (has_nv && total_vram >= 5.5) || (apple && total_ram >= 12.0) {
        RuntimeEngine::Ollama
    } else {
        RuntimeEngine::LlamaCpp
    };

    let mut recs = Vec::with_capacity(CATALOG.len());
    for entry in CATALOG {
        let (fit, headroom, runtime, est, reason) = if entry.cpu_only {
            let head = (total_ram - entry.min_unified_ram_gb).max(0.0);
            let tier = if total_ram >= 8.0 {
                FitTier::Optimal
            } else if total_ram >= 4.0 {
                FitTier::Fits
            } else {
                FitTier::Tight
            };
            (
                tier,
                head,
                RuntimeEngine::CpuQuantized,
                entry.measured_tok_s_fallback.to_string(),
                entry.note.to_string(),
            )
        } else if entry.nvidia_cocoon_only {
            if cocoon_supported && max_gpu >= entry.min_vram_gb {
                let head = max_gpu - entry.min_vram_gb;
                let in_preferred_band = entry.max_preferred_vram_gb.is_none_or(|hi| max_gpu < hi);
                let tier = if in_preferred_band {
                    if max_gpu >= 22.0 || total_ram >= 28.0 {
                        FitTier::Optimal
                    } else {
                        FitTier::Fits
                    }
                } else {
                    FitTier::Fits
                };
                let ram_caveat = if max_gpu < 22.0 && total_ram < 28.0 {
                    " (32+ GiB host RAM recommended to avoid NVMe paging)"
                } else {
                    ""
                };
                let reason = format!(
                    "Fits {:.1} GB NVIDIA VRAM via Kvark Cocoon attested mode{ram_caveat} — {}",
                    max_gpu, entry.note
                );
                (
                    tier,
                    head,
                    RuntimeEngine::KvarkCocoon,
                    entry.measured_tok_s_gpu.to_string(),
                    reason,
                )
            } else {
                let need = if has_nv {
                    format!(
                        "Requires >= {:.1} GB NVIDIA VRAM for Cocoon (detected {:.1} GB)",
                        entry.min_vram_gb, max_gpu
                    )
                } else {
                    format!(
                        "Requires NVIDIA GPU (>= {:.1} GB VRAM) on Linux/Windows for Kvark Cocoon",
                        entry.min_vram_gb
                    )
                };
                (
                    FitTier::Insufficient,
                    (max_gpu - entry.min_vram_gb).min(0.0),
                    RuntimeEngine::KvarkCocoon,
                    "unmeasured".to_string(),
                    need,
                )
            }
        } else if has_nv && total_vram >= entry.min_vram_gb {
            let head = total_vram - entry.min_vram_gb;
            let use_cocoon = cocoon_supported && entry.cocoon_supported;
            let rt = if use_cocoon {
                RuntimeEngine::KvarkCocoon
            } else {
                RuntimeEngine::Ollama
            };
            let tier = if head >= 2.0 {
                FitTier::Optimal
            } else {
                FitTier::Tight
            };
            let reason = if use_cocoon {
                format!(
                    "Fits {:.1} GB NVIDIA VRAM (+{:.1} GB headroom) via Kvark Cocoon attested mode — {}",
                    total_vram, head, entry.note
                )
            } else {
                format!(
                    "Fits {:.1} GB NVIDIA VRAM (+{:.1} GB headroom) via Ollama/GGUF — {}",
                    total_vram, head, entry.note
                )
            };
            (tier, head, rt, entry.measured_tok_s_gpu.to_string(), reason)
        } else if apple && total_ram >= entry.min_unified_ram_gb {
            let head = total_ram - entry.min_unified_ram_gb;
            let tier = if head >= 6.0 {
                FitTier::Optimal
            } else {
                FitTier::Fits
            };
            (
                tier,
                head,
                RuntimeEngine::Ollama,
                entry.measured_tok_s_fallback.to_string(),
                format!(
                    "Fits {:.0} GB Apple Unified Memory via Metal — {}",
                    total_ram, entry.note
                ),
            )
        } else if total_ram >= entry.min_unified_ram_gb + 8.0 && entry.min_vram_gb <= 12.0 {
            let head = total_ram - entry.min_unified_ram_gb;
            (
                FitTier::Tight,
                head,
                RuntimeEngine::LlamaCpp,
                "unmeasured".to_string(),
                format!(
                    "Runs via CPU/RAM offload ({:.0} GB RAM) — slower than GPU",
                    total_ram
                ),
            )
        } else {
            let need = if has_nv {
                format!(
                    "Requires {:.0} GB VRAM (detected {:.1} GB)",
                    entry.min_vram_gb, max_gpu
                )
            } else {
                format!(
                    "Requires {:.0} GB VRAM or {:.0} GB Unified RAM",
                    entry.min_vram_gb, entry.min_unified_ram_gb
                )
            };
            let rt = if entry.cocoon_supported {
                RuntimeEngine::KvarkCocoon
            } else {
                RuntimeEngine::Ollama
            };
            (
                FitTier::Insufficient,
                (total_vram - entry.min_vram_gb).min(0.0),
                rt,
                "unmeasured".to_string(),
                need,
            )
        };

        recs.push(ModelRecommendation {
            id: entry.id.to_string(),
            display_name: entry.display_name.to_string(),
            hf_uri: entry.hf_uri.to_string(),
            ollama_tag: entry.ollama_tag.map(str::to_string),
            quantization: entry.quantization.to_string(),
            min_vram_gb: entry.min_vram_gb,
            min_ram_gb: entry.min_unified_ram_gb,
            est_tok_s: est,
            runtime,
            fit,
            headroom_gb: (headroom * 10.0).round() / 10.0,
            cocoon_pull_supported: entry.cocoon_supported && cocoon_supported,
            reason,
        });
    }

    // Sort display order so Optimal -> Fits -> Tight -> Insufficient appear first, preserving
    // catalog priority (Sparkle 2.2 first on qualifying NVIDIA GPUs).
    recs.sort_by_key(|r| match r.fit {
        FitTier::Optimal => 0u8,
        FitTier::Fits => 1u8,
        FitTier::Tight => 2u8,
        FitTier::Insufficient => 3u8,
    });

    // Pick highest-priority coding model that fits cleanly (non-CPU-only preferred).
    let top_model_id = recs
        .iter()
        .find(|r| r.id != "laya-system1-int8" && matches!(r.fit, FitTier::Optimal | FitTier::Fits))
        .or_else(|| {
            recs.iter()
                .find(|r| r.id != "laya-system1-int8" && r.fit == FitTier::Tight)
        })
        .map(|r| r.id.clone())
        .unwrap_or_else(|| "qwen2.5-coder-7b-q4".to_string());

    let gpu_desc = if let Some(g) = profile.gpus.first() {
        format!("{} ({:.1} GB VRAM)", g.name, total_vram)
    } else if apple {
        format!("Apple Silicon ({:.0} GB Unified RAM)", total_ram)
    } else {
        format!(
            "CPU-only ({} cores, {:.0} GB RAM)",
            profile.cpu_cores, total_ram
        )
    };
    let summary = format!(
        "{gpu_desc} -> Recommended runtime: {} · Top local coder: {top_model_id}",
        recommended_runtime.label()
    );

    HardwareAdvice {
        profile: profile.clone(),
        recommended_runtime,
        cocoon_supported,
        top_model_id,
        summary,
        models: recs,
    }
}
