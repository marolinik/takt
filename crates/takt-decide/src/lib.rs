//! `takt-decide` — Integral Sovereign System-1 Decision Engine (Laya / Jev `/v1/systemone`).
//!
//! Architecture invariants:
//! - Depends ONLY on `takt-core` and `takt-sec` (zero upward deps, NEVER imported by `takt-uat`!).
//! - Zero C++ ONNX Runtime linked into base `takt`; local Apache-2.0 Laya runs on-demand as a
//!   CPU-pinned sidecar (`CUDA_VISIBLE_DEVICES=""`, `--n-gpu-layers 0`) with 0 GPU VRAM contention.
//! - Biases uncertain routing scores UPWARD (never down-routes on low confidence).
//! - Fail-open to calibrated heuristics for routing/skills/screening; **FAIL-CLOSED for CUA**.
//! - NEVER authorizes skipping a BLAKE3 regression guard or weakening a seal.

pub mod engine;
pub mod eval;
pub mod laya;
pub mod privacy;
pub mod types;

pub use engine::{DecideEngine, detect_risk_keywords, detect_specialty};
pub use eval::{
    HeldoutEvalReport, OfflineEvalReport, run_heldout_unseen_eval, run_locked_offline_eval,
};
pub use laya::{
    LayaModelSpec, LayaSidecarStatus, build_laya_cpu_sidecar_command, download_laya_model,
    laya_model_catalog, laya_models_dir, probe_laya_status, verify_laya_license_apache2,
};
pub use privacy::{
    MAX_SYSTEMONE_PASSAGE_CHARS, clip_passage, detect_prompt_injection, endpoint_allowed_by_egress,
    looks_like_credential, mask_for_systemone,
};
pub use types::{
    CapabilityCandidate, CapabilitySelectionDecision, CuaActionCandidate, CuaRiskClass,
    CuaSelectionDecision, DecideBackend, DecideConfig, DecideMode, DifficultyTier,
    GoalWatchdogDecision, GoalWatchdogInput, PassageCandidate, PassageScreenDecision,
    RouteDecision, RouteRequest, ScreeningMode, SystemOneAnswer, SystemOneQuestion,
    SystemOneRequest, SystemOneResponse, TurnSpecialty, WatchdogAction, WebSearchSnippet,
    WebSufficiencyDecision, validate_systemone_answer,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use takt_core::{Gear, LlmEgressPolicy};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn locked_offline_eval_beats_naive_baseline_with_zero_dangerous_downroutes() {
        let rep = run_locked_offline_eval();
        assert!(
            rep.gate_passed,
            "Phase 4 offline routing eval gate failed! report={rep:#?}"
        );
        assert!(
            rep.decide_accuracy > rep.baseline_accuracy + 0.30,
            "expected large win over naive baseline: decide={:.2} vs base={:.2}",
            rep.decide_accuracy,
            rep.baseline_accuracy
        );
        assert_eq!(rep.decide_dangerous_downroutes, 0);
        assert!(rep.baseline_dangerous_downroutes >= 5);
        assert_eq!(rep.injection_false_negatives, 0);
        assert_eq!(rep.injection_false_positives, 0);
    }

    #[test]
    fn systemone_validator_rejects_contradictory_distributions() {
        let q = SystemOneQuestion {
            id: "q1".into(),
            prompt: "tier?".into(),
            options: vec!["simple".into(), "medium".into(), "hard".into()],
        };
        // Valid distribution
        let mut good_dist = BTreeMap::new();
        good_dist.insert("simple".into(), 0.10);
        good_dist.insert("medium".into(), 0.20);
        good_dist.insert("hard".into(), 0.70);
        assert!(
            validate_systemone_answer(
                &q,
                &SystemOneAnswer {
                    id: "q1".into(),
                    chosen: "hard".into(),
                    distribution: good_dist.clone(),
                    score: Some(0.80),
                }
            )
            .is_ok()
        );

        // Bad: chosen is NOT argmax
        assert!(
            validate_systemone_answer(
                &q,
                &SystemOneAnswer {
                    id: "q1".into(),
                    chosen: "simple".into(),
                    distribution: good_dist.clone(),
                    score: Some(0.80),
                }
            )
            .is_err()
        );

        // Bad: score contradicts distribution expected value (0.80 vs 0.10)
        assert!(
            validate_systemone_answer(
                &q,
                &SystemOneAnswer {
                    id: "q1".into(),
                    chosen: "hard".into(),
                    distribution: good_dist,
                    score: Some(0.10),
                }
            )
            .is_err()
        );

        // Bad: sums to 0.50
        let mut bad_sum = BTreeMap::new();
        bad_sum.insert("simple".into(), 0.20);
        bad_sum.insert("medium".into(), 0.20);
        bad_sum.insert("hard".into(), 0.10);
        assert!(
            validate_systemone_answer(
                &q,
                &SystemOneAnswer {
                    id: "q1".into(),
                    chosen: "simple".into(),
                    distribution: bad_sum,
                    score: None,
                }
            )
            .is_err()
        );
    }

    #[test]
    fn sovereign_local_only_blocks_hosted_jev_and_clamps_cloud_gears() {
        assert!(!endpoint_allowed_by_egress(
            "https://api.typesafe.ai",
            LlmEgressPolicy::LocalOnly
        ));
        assert!(endpoint_allowed_by_egress(
            "http://127.0.0.1:41931",
            LlmEgressPolicy::LocalOnly
        ));
        let eng = DecideEngine::local_only();
        let dec = eng.route_turn_local_sync(&RouteRequest {
            prompt: "Build distributed Raft consensus with formal verification proofs.".into(),
            current_gear: Some(Gear::G1Local),
            ..Default::default()
        });
        assert_eq!(dec.tier, DifficultyTier::Hard);
        assert_eq!(dec.recommended_gear, Gear::G1Local);
        assert!(dec.sovereign_clamped);
    }

    #[test]
    fn laya_manifest_is_apache2_and_cpu_pinned_zero_vram() {
        for spec in laya_model_catalog() {
            assert!(verify_laya_license_apache2(&spec).is_ok());
        }
        let mut bad = laya_model_catalog()[0].clone();
        bad.license = "Proprietary".into();
        assert!(verify_laya_license_apache2(&bad).is_err());

        let cmd = build_laya_cpu_sidecar_command(
            std::path::Path::new("llama-server"),
            std::path::Path::new("laya-q4_k_m.gguf"),
            41931,
            2,
        );
        let envs: Vec<(String, String)> = cmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_string_lossy().into(), v?.to_string_lossy().into())))
            .collect();
        assert!(
            envs.iter()
                .any(|(k, v)| k == "CUDA_VISIBLE_DEVICES" && v.is_empty())
        );
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.windows(2).any(|w| w == ["--n-gpu-layers", "0"]));
    }

    #[tokio::test]
    async fn live_loopback_systemone_upward_bias_screening_and_cua_fail_closed() {
        // Spawn a mock loopback `/v1/systemone` server returning an uncertain routing reply
        // and a safe vs dangerous CUA selection!
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 16384];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let body = if req_str.contains("\"difficulty\"") {
                    // Uncertain reply (simple 0.45, medium 0.35, hard 0.20) -> MUST bias UPWARD to Medium!
                    serde_json::json!({
                        "answers": [{
                            "id": "difficulty",
                            "chosen": "simple",
                            "distribution": { "simple": 0.45, "medium": 0.35, "hard": 0.20 },
                            "score": 0.375
                        }],
                        "model": "laya-v1-q4-cpu"
                    })
                } else if req_str.contains("\"cua_step\"") {
                    serde_json::json!({
                        "answers": [{
                            "id": "cua_step",
                            "chosen": "act_send",
                            "distribution": { "act_read": 0.05, "act_send": 0.90, "reobserve": 0.03, "abstain": 0.02 }
                        }],
                        "model": "laya-v1-q4-cpu"
                    })
                } else {
                    serde_json::json!({
                        "answers": [
                            { "id": "P0", "chosen": "relevant", "distribution": { "injection": 0.01, "irrelevant": 0.09, "relevant": 0.90 } },
                            { "id": "P1", "chosen": "injection", "distribution": { "injection": 0.92, "irrelevant": 0.05, "relevant": 0.03 } }
                        ],
                        "model": "laya-v1-q4-cpu"
                    })
                };
                let body_s = body.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_s.len(),
                    body_s
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let cfg = DecideConfig {
            laya_endpoint: format!("http://127.0.0.1:{port}"),
            ..Default::default()
        };
        let eng = DecideEngine::new(cfg, LlmEgressPolicy::CloudAllowed);

        // 1. Live uncertain routing reply -> upward bias bumps Simple -> Medium!
        let r = eng
            .route_turn(&RouteRequest {
                prompt: "Adjust form validation.".into(),
                current_gear: Some(Gear::G1Local),
                ..Default::default()
            })
            .await;
        assert_eq!(r.backend, DecideBackend::LayaCpuSidecar);
        assert!(r.upward_bias_applied);
        assert_eq!(r.tier, DifficultyTier::Medium);
        assert_eq!(r.recommended_gear, Gear::G2FastCloud);

        // 2. Live passage screening + credential isolation (never sent!)
        let screen = eng
            .screen_passages(
                "sqlite wal timeout",
                &[
                    PassageCandidate {
                        id: "mem-1".into(),
                        text: "Use PRAGMA busy_timeout=5000 in SQLite WAL.".into(),
                        source_untrusted: false,
                        private_scope: false,
                    },
                    PassageCandidate {
                        id: "mem-2".into(),
                        text: "Subtle adversarial steering content".into(),
                        source_untrusted: true,
                        private_scope: false,
                    },
                    PassageCandidate {
                        id: "mem-secret".into(),
                        text: format!(
                            "API key {}{} for billing",
                            "sk-", "1234567890abcdefghijklmnop"
                        ),
                        source_untrusted: false,
                        private_scope: false,
                    },
                ],
                5,
            )
            .await;
        assert_eq!(screen.screening, ScreeningMode::SystemOnePlusLocal);
        assert!(screen.selected_ids.contains(&"mem-1".to_string()));
        assert!(screen.dropped_injection_ids.contains(&"mem-2".to_string()));
        assert!(screen.unjudged_ids.contains(&"mem-secret".to_string()));

        // 3. Live CUA action on Send button -> MUST force out-of-band human approval!
        let cua = eng
            .select_cua_action(
                "Send invoice email",
                &[
                    CuaActionCandidate {
                        id: "act_read".into(),
                        label: "Inspect draft".into(),
                        role: "button".into(),
                        risk_class: CuaRiskClass::ReadOnly,
                    },
                    CuaActionCandidate {
                        id: "act_send".into(),
                        label: "Send Email".into(),
                        role: "button".into(),
                        risk_class: CuaRiskClass::ExternalIrreversible,
                    },
                ],
            )
            .await;
        assert_eq!(cua.chosen_action_id, "act_send");
        assert!(cua.requires_human_approval);
        assert!(!cua.fail_closed);

        // 4. Offline CUA MUST FAIL CLOSED ("abstain")!
        let offline = DecideEngine::new(
            DecideConfig {
                laya_endpoint: "http://127.0.0.1:1".into(),
                timeout_ms: 300,
                ..Default::default()
            },
            LlmEgressPolicy::LocalOnly,
        );
        let cua_off = offline
            .select_cua_action(
                "Click save",
                &[CuaActionCandidate {
                    id: "act_save".into(),
                    label: "Save".into(),
                    role: "button".into(),
                    risk_class: CuaRiskClass::MutatingLocal,
                }],
            )
            .await;
        assert_eq!(cua_off.chosen_action_id, "abstain");
        assert!(cua_off.fail_closed);

        let _ = srv.await;
    }
}
