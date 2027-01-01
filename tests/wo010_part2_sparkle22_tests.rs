//! WO-010 Part 2: Sparkle 2.2 inside TAKT — advisor variants & measured speeds,
//! default model & discovery preference, sidecar `--max-seq` + `COCOON_API_KEY` env +
//! real `/v1/models` ID + `binary_source`, authenticated context discovery, and `takt cocoon start/stop`.
//! Written fail-first before applying Part 2 fixes.

use std::process::Command;
use std::sync::Arc;
use takt_cocoon_mgr::{
    CocoonSupervisor, GpuInfo, HardwareProfile, RuntimeEngine, recommend_models,
};
use takt_core::{Gear, TaktConfig};
use takt_router::GearboxRouter;
use takt_router::discover::pick_best_coding_model;
use takt_sec::{KeyStore, MemoryKeyStore};

fn takt_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_takt"))
}

#[test]
fn wo010_part2_advisor_picks_sparkle22_variants_by_vram_and_honest_speeds() {
    let mk_nv = |name: &str, vram_gb: u64, ram_gb: u64| HardwareProfile {
        os: "linux".into(),
        arch: "x86_64".into(),
        cpu_cores: 16,
        ram_total_mb: ram_gb * 1024,
        ram_available_mb: (ram_gb * 3 / 4) * 1024,
        gpus: vec![GpuInfo {
            name: name.into(),
            vram_total_mb: vram_gb * 1024,
            vram_free_mb: vram_gb * 1000,
        }],
    };

    // 8 GB, 24 GB, 32 GB NVIDIA -> Sparkle 2.2 UD-Q4_K_XL via Cocoon
    for (gpu, vram) in [
        ("NVIDIA GeForce RTX 5070 Laptop GPU", 8),
        ("NVIDIA GeForce RTX 4090", 24),
        ("NVIDIA GeForce RTX 5090", 32),
    ] {
        let adv = recommend_models(&mk_nv(gpu, vram, 32));
        assert!(adv.cocoon_supported, "{gpu} ({vram}GB) must support Cocoon");
        assert_eq!(adv.recommended_runtime, RuntimeEngine::KvarkCocoon);
        assert_eq!(
            adv.top_model_id, "kvark-sparkle-2.2-35b-a3b-ud-q4_k_xl",
            "{gpu} ({vram}GB) must pick Sparkle 2.2 UD-Q4_K_XL first, got {}",
            adv.top_model_id
        );
        let top = adv
            .models
            .iter()
            .find(|m| m.id == adv.top_model_id)
            .unwrap();
        assert_eq!(
            top.hf_uri,
            "hf://Egzakta/Kvark-Sparkle-2.2-35B-A3B-GGUF:UD-Q4_K_XL"
        );
    }

    // 48 GB NVIDIA -> Sparkle 2.2 UD-Q6_K_XL
    let adv48 = recommend_models(&mk_nv("NVIDIA RTX 6000 Ada Generation", 48, 64));
    assert_eq!(adv48.top_model_id, "kvark-sparkle-2.2-35b-a3b-ud-q6_k_xl");
    let top48 = adv48
        .models
        .iter()
        .find(|m| m.id == adv48.top_model_id)
        .unwrap();
    assert_eq!(
        top48.hf_uri,
        "hf://Egzakta/Kvark-Sparkle-2.2-35B-A3B-GGUF:UD-Q6_K_XL"
    );

    // 96 GB / 141 GB NVIDIA (>= 76 GB) -> Sparkle 2.2 Q8_0
    for (gpu, vram) in [
        ("NVIDIA RTX PRO 6000 Blackwell Workstation", 96),
        ("NVIDIA H200", 141),
    ] {
        let adv = recommend_models(&mk_nv(gpu, vram, 256));
        assert_eq!(
            adv.top_model_id, "kvark-sparkle-2.2-35b-a3b-q8_0",
            "{gpu} ({vram}GB) must pick Sparkle 2.2 Q8_0 first, got {}",
            adv.top_model_id
        );
        let top = adv
            .models
            .iter()
            .find(|m| m.id == adv.top_model_id)
            .unwrap();
        assert_eq!(
            top.hf_uri,
            "hf://Egzakta/Kvark-Sparkle-2.2-35B-A3B-GGUF:Q8_0"
        );
    }

    // Apple Silicon 32 GB & CPU-only: Sparkle 2.2 Cocoon does NOT fit; keep working fallback!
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
    assert!(!adv_mac.top_model_id.contains("sparkle-2.2"));

    // Speed honesty: no fabricated unsourced ranges like "85-130 tok/s", "110-165 tok/s", "75-115 tok/s"
    let adv24 = recommend_models(&mk_nv("NVIDIA GeForce RTX 4090", 24, 32));
    for m in &adv24.models {
        for bad in [
            "85-130 tok/s",
            "110-165 tok/s",
            "75-115 tok/s",
            "55-90 tok/s",
            "65-110 tok/s",
        ] {
            assert!(
                !m.est_tok_s.contains(bad),
                "model `{}` still contains fabricated unsourced speed `{}`",
                m.id,
                m.est_tok_s
            );
        }
    }
    let q4 = adv24
        .models
        .iter()
        .find(|m| m.id == "qwen4-35b-a3b-nvfp4")
        .unwrap();
    assert!(
        q4.est_tok_s.contains("231") || q4.est_tok_s.contains("204"),
        "Qwen4 NVFP4 should cite measured Cocoon speeds, got `{}`",
        q4.est_tok_s
    );
}

#[test]
fn wo010_part2_default_config_and_discovery_prefer_sparkle22() {
    let cfg = TaktConfig::default();
    assert!(
        cfg.gearbox.gear1_local.model.contains("Sparkle-2.2"),
        "default gear1_local model must be Sparkle 2.2, got `{}`",
        cfg.gearbox.gear1_local.model
    );
    assert!(
        cfg.gearbox.gear1_local.context_length.unwrap_or(0) >= 32_768,
        "default gear1_local context_length must be >= 32768, got {:?}",
        cfg.gearbox.gear1_local.context_length
    );

    let models = vec![
        "qwen2.5-coder:32b".to_string(),
        "qwen3:30b-a3b".to_string(),
        "Kvark-Sparkle-2.2-35B-A3B-UD-Q4_K_XL".to_string(),
    ];
    assert_eq!(
        pick_best_coding_model(&models),
        "Kvark-Sparkle-2.2-35B-A3B-UD-Q4_K_XL"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wo010_part2_sidecar_max_seq_env_auth_real_model_id_and_cli_start_stop() {
    // 1. CLI must expose `takt cocoon start` and `takt cocoon stop`
    let st_start = takt_bin()
        .args(["cocoon", "start", "--help"])
        .output()
        .unwrap();
    assert!(
        st_start.status.success(),
        "`takt cocoon start --help` failed: {}",
        String::from_utf8_lossy(&st_start.stderr)
    );
    let st_stop = takt_bin()
        .args(["cocoon", "stop", "--help"])
        .output()
        .unwrap();
    assert!(
        st_stop.status.success(),
        "`takt cocoon stop --help` failed: {}",
        String::from_utf8_lossy(&st_stop.stderr)
    );

    // 2. Mock local cocoon-serve binary via TAKT_COCOON_BIN verifying:
    //    - `--max-seq` >= 32768 is passed
    //    - `--api-key` is NOT passed on argv (comes via COCOON_API_KEY env var)
    //    - `/v1/models` enforces Bearer auth and returns real model ID (not `hf://...`)
    //    - `binary_source == "unverified_local_override"` (not forged pinned release hash)
    //    - `GearboxRouter::discover_context_window` sends Bearer auth and discovers 65536
    let tmp = tempfile::tempdir().unwrap();
    let py_srv = tmp.path().join("mock_cocoon.py");
    std::fs::write(
        &py_srv,
        r#"import http.server, json, os, sys
argv = sys.argv[1:]
assert "--api-key" not in argv, f"secret leaked in argv: {argv}"
key = os.environ.get("COCOON_API_KEY", "")
assert key, "missing COCOON_API_KEY env var"
assert "--max-seq" in argv, f"missing --max-seq in argv: {argv}"
max_seq = int(argv[argv.index("--max-seq") + 1])
assert max_seq >= 32768, f"max_seq too small: {max_seq}"
port = int(argv[argv.index("--port") + 1])
sys.stderr.write("Downloading Sparkle-2.2 100%\nModel ready\n")
sys.stderr.flush()

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/health":
            b = json.dumps({"status": "ok", "max_seq": max_seq, "numeric_profile_sha256": "abc123"}).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(b)
        elif self.path == "/v1/models":
            if self.headers.get("Authorization") != f"Bearer {key}":
                self.send_response(401); self.end_headers(); self.wfile.write(b'{"error":"unauthorized"}'); return
            b = json.dumps({"object": "list", "data": [{"id": "Kvark-Sparkle-2.2-35B-A3B-UD-Q4_K_XL", "context_length": max_seq}]}).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(b)
        else:
            self.send_response(404); self.end_headers()

http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
"#,
    )
    .unwrap();

    // Find working python3
    let py_exe = if cfg!(windows) {
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let cand = std::path::PathBuf::from(local).join("Programs/Python/Python311/python.exe");
        if cand.is_file() {
            cand.to_string_lossy().to_string()
        } else {
            "python".into()
        }
    } else {
        "python3".into()
    };

    let wrapper = if cfg!(windows) {
        let p = tmp.path().join("mock-cocoon.cmd");
        std::fs::write(
            &p,
            format!("@echo off\r\n\"{py_exe}\" \"{}\" %*\r\n", py_srv.display()),
        )
        .unwrap();
        p
    } else {
        let p = tmp.path().join("mock-cocoon.sh");
        std::fs::write(
            &p,
            format!(
                "#!/bin/sh\nexec \"{py_exe}\" \"{}\" \"$@\"\n",
                py_srv.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&p, perms).unwrap();
        }
        p
    };

    // SAFETY: test runs serially for this env override
    unsafe {
        std::env::set_var("TAKT_COCOON_BIN", &wrapper);
        std::env::set_var("TAKT_HOME", tmp.path());
    }
    let sup = CocoonSupervisor::new();
    let res = sup.start_model(
        "hf://Egzakta/Kvark-Sparkle-2.2-35B-A3B-GGUF:UD-Q4_K_XL",
        None,
    );
    unsafe {
        std::env::remove_var("TAKT_COCOON_BIN");
    }
    let (endpoint, api_key, payload) = res.expect("mock cocoon start_model must succeed");
    assert_eq!(
        payload["model"].as_str(),
        Some("Kvark-Sparkle-2.2-35B-A3B-UD-Q4_K_XL"),
        "saved model name must be real /v1/models ID, NOT hf:// URI! payload={payload}"
    );
    assert!(
        payload["context_length"].as_u64().unwrap_or(0) >= 32_768,
        "context_length must be reported >= 32768, payload={payload}"
    );
    assert_eq!(
        payload["binary_source"].as_str(),
        Some("unverified_local_override"),
        "TAKT_COCOON_BIN override must be tagged unverified_local_override (C8), payload={payload}"
    );

    // 3. Authenticated context window discovery via GearboxRouter
    let mut cfg = TaktConfig::default();
    cfg.gearbox.gear1_local.endpoint = endpoint;
    cfg.gearbox.gear1_local.model = "Kvark-Sparkle-2.2-35B-A3B-UD-Q4_K_XL".into();
    cfg.gearbox.gear1_local.context_length = None;
    let ks = Arc::new(MemoryKeyStore::new());
    ks.set_key("gear1_local", &api_key).unwrap();
    let router = GearboxRouter::new(cfg).with_key_store(ks);
    let ctx = router.discover_context_window(Gear::G1Local).await;
    assert!(
        ctx >= 32_768,
        "authenticated discover_context_window failed, got {ctx}"
    );

    let _ = sup.stop();
}
