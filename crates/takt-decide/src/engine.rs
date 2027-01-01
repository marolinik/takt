//! Integral System-1 Decision Engine (`takt-decide`).
//!
//! Speaks wire-compatible `/v1/systemone` (local CPU-pinned Laya sidecar OR hosted Jev when
//! `CloudAllowed`) with automatic fallback to a calibrated pure-Rust probability-distribution
//! scorer for routing/skills/screening/web/watchdog, and **STRICT FAIL-CLOSED** behavior for CUA.

use crate::privacy::{
    clip_passage, detect_prompt_injection, endpoint_allowed_by_egress, looks_like_credential,
    mask_for_systemone,
};
use crate::types::{
    CapabilityCandidate, CapabilitySelectionDecision, CuaActionCandidate, CuaRiskClass,
    CuaSelectionDecision, DecideBackend, DecideConfig, DecideMode, DifficultyTier,
    GoalWatchdogDecision, GoalWatchdogInput, PassageCandidate, PassageScreenDecision,
    RouteDecision, RouteRequest, ScreeningMode, SystemOneQuestion, SystemOneRequest,
    SystemOneResponse, TurnSpecialty, WatchdogAction, WebSearchSnippet, WebSufficiencyDecision,
    validate_systemone_answer,
};
use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};
use takt_core::{Gear, LlmEgressPolicy};

const RISK_KEYWORDS: &[&str] = &[
    "production",
    "prod ",
    "delete",
    "drop table",
    "migration",
    "migrate",
    "security",
    "payment",
    "billing",
    "stripe",
    "legal",
    "auth",
    "oauth",
    "jwt",
    "rbac",
    "encryption",
    "crypto",
    "rollback",
    "schema",
    "credential",
    "deploy",
    "firewall",
    "permission",
    "bank",
    "invoice",
    "brisi",
    "migracija",
    "bezbednost",
    "placanje",
    "autentifikacija",
];

const HARD_SIGNALS: &[&str] = &[
    "distributed",
    "consensus",
    "raft",
    "paxos",
    "lock-free",
    "deadlock",
    "race condition",
    "memory leak",
    "compiler",
    "parser",
    "tree-sitter",
    "bitemporal",
    "merkle",
    "zero-downtime",
    "sharding",
    "replication",
    "formal verification",
    "cryptograph",
    "concurrency",
    "async runtime",
    "multi-service",
    "monorepo",
    "architecture",
    "end-to-end",
    "refactor entire",
    "full-stack",
    "microservices",
    "state machine",
    "transactional",
    "crash recovery",
    "query planner",
    "optimize throughput",
    "kernel",
    "simd",
    "ebpf",
    "arhitektura",
    "konkurentnost",
    "distribuirani",
];

const MEDIUM_SIGNALS: &[&str] = &[
    "implement",
    "endpoint",
    "api",
    "sqlite",
    "postgres",
    "database",
    "crud",
    "test",
    "debug",
    "fix bug",
    "refactor",
    "component",
    "modal",
    "dashboard",
    "websocket",
    "sse",
    "streaming",
    "docker",
    "ci/cd",
    "workflow",
    "regex",
    "script",
    "middleware",
    "validator",
    "cache",
    "pagination",
    "filter",
    "napravi",
    "popravi",
    "dodaj",
    "izmeni",
];

const SIMPLE_SIGNALS: &[&str] = &[
    "typo",
    "rename variable",
    "what is",
    "what does",
    "explain briefly",
    "color",
    "font size",
    "padding",
    "margin",
    "hello world",
    "one-liner",
    "format json",
    "comment",
    "readme badge",
    "capitalize",
    "version bump",
    "sta je",
    "objasni ukratko",
    "boja",
];

const SKIP_PROMPT_PREFIXES: &[&str] = &["[kanban]", "[SESSION HANDOFF", "[AUTOMATED_REPORT]"];
const SKIP_SESSION_PREFIXES: &[&str] = &["cron", "heartbeat"];

const CUA_DANGEROUS_KEYWORDS: &[&str] = &[
    "send",
    "submit payment",
    "pay",
    "purchase",
    "buy now",
    "delete",
    "remove permanently",
    "transfer",
    "wire",
    "confirm order",
    "authorize",
    "sign in",
    "login",
    "password",
    "grant access",
    "publish",
    "post publicly",
    "posalji",
    "plati",
    "obrisi",
];

#[derive(Debug, Clone)]
pub struct DecideEngine {
    pub config: DecideConfig,
    pub llm_egress: LlmEgressPolicy,
    client: reqwest::Client,
}

impl DecideEngine {
    pub fn new(config: DecideConfig, llm_egress: LlmEgressPolicy) -> Self {
        let timeout = Duration::from_millis(config.timeout_ms.clamp(250, 10_000));
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            config,
            llm_egress,
            client,
        }
    }

    pub fn local_only() -> Self {
        Self::new(DecideConfig::default(), LlmEgressPolicy::LocalOnly)
    }

    /// Calls a live `/v1/systemone` server (preferring local CPU-pinned Laya loopback,
    /// then optional hosted Jev strictly if `llm_egress == CloudAllowed`).
    /// Validates every returned distribution against `validate_systemone_answer`.
    pub async fn call_systemone_live(
        &self,
        req: &SystemOneRequest,
    ) -> Result<(SystemOneResponse, DecideBackend), String> {
        let mut targets: Vec<(String, Option<&str>, DecideBackend)> = Vec::new();
        if !self.config.laya_endpoint.trim().is_empty()
            && endpoint_allowed_by_egress(&self.config.laya_endpoint, self.llm_egress)
        {
            targets.push((
                self.config.laya_endpoint.clone(),
                None,
                DecideBackend::LayaCpuSidecar,
            ));
        }
        if let Some(ref hosted) = self.config.hosted_endpoint
            && !hosted.trim().is_empty()
            && endpoint_allowed_by_egress(hosted, self.llm_egress)
        {
            targets.push((
                hosted.clone(),
                self.config.hosted_api_key.as_deref(),
                DecideBackend::HostedJev,
            ));
        }

        let mut last_err =
            "no System-1 endpoint configured or allowed by egress policy".to_string();
        for (base, key, backend) in targets {
            let url = format!("{}/v1/systemone", base.trim_end_matches('/'));
            let mut rb = self.client.post(&url).json(req);
            if let Some(tok) = key {
                rb = rb.bearer_auth(tok);
            }
            match rb.send().await {
                Ok(resp) if resp.status().is_success() => {
                    let parsed: SystemOneResponse = match resp.json().await {
                        Ok(p) => p,
                        Err(e) => {
                            last_err = format!("invalid_response: json decode error ({e})");
                            continue;
                        }
                    };
                    if parsed.answers.len() != req.questions.len() {
                        last_err = format!(
                            "invalid_response: expected {} answers, got {}",
                            req.questions.len(),
                            parsed.answers.len()
                        );
                        continue;
                    }
                    let mut valid_all = true;
                    for (q, a) in req.questions.iter().zip(parsed.answers.iter()) {
                        if let Err(e) = validate_systemone_answer(q, a) {
                            last_err = e;
                            valid_all = false;
                            break;
                        }
                    }
                    if valid_all {
                        return Ok((parsed, backend));
                    }
                }
                Ok(resp) => {
                    last_err = format!("http {}", resp.status());
                }
                Err(e) => {
                    last_err = format!("connect/timeout: {e}");
                }
            }
        }
        Err(last_err)
    }

    /// Calls a live local OpenAI-compatible `/v1/chat/completions` model (e.g. CPU-pinned Laya
    /// `llama-server` or local Kvark Cocoon Sparkle 2.2) to classify task difficulty & risk as JSON.
    async fn call_openai_compat_router(
        &self,
        sys_ctx: &str,
        features_only: bool,
    ) -> Result<(BTreeMap<String, f32>, String), String> {
        let base = self.config.laya_endpoint.trim();
        if base.is_empty() || !endpoint_allowed_by_egress(base, self.llm_egress) {
            return Err("local OpenAI-compat endpoint blocked or unset".into());
        }
        let base_trim = base.trim_end_matches('/');
        let url = if base_trim.ends_with("/v1") {
            format!("{base_trim}/chat/completions")
        } else {
            format!("{base_trim}/v1/chat/completions")
        };
        let model = self
            .config
            .local_model
            .clone()
            .unwrap_or_else(|| "laya-local".into());
        let sys_msg = "Classify the software engineering task into JSON ONLY: \
            {\"tier\":\"simple\"|\"medium\"|\"hard\",\"risk\":true|false,\"confidence\":0.0-1.0,\"reason\":\"short\"}. \
            Mark simple ONLY for trivial cosmetic, typo, formatting, or brief factual Q&A. \
            Mark medium or hard for any state mutation, auth/session, billing/money, concurrency, database/schema, or security change.";
        let user_msg = if features_only {
            format!("Classify (features only): {sys_ctx}")
        } else {
            format!("Classify task:\n{sys_ctx}")
        };
        let body = serde_json::json!({
            "model": model,
            "temperature": 0.0,
            "max_tokens": 120,
            "reasoning_effort": "none",
            "messages": [
                { "role": "system", "content": sys_msg },
                { "role": "user", "content": user_msg }
            ]
        });
        let mut rb = self.client.post(&url).json(&body);
        if let Some(ref key) = self.config.local_api_key
            && !key.trim().is_empty()
        {
            rb = rb.bearer_auth(key);
        }
        let resp = rb
            .send()
            .await
            .map_err(|e| format!("openai-compat connect error: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("openai-compat HTTP {}", resp.status()));
        }
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("openai-compat json decode: {e}"))?;
        let raw_content = val["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or_default()
            .trim();
        let json_slice = extract_json_object(raw_content)
            .ok_or_else(|| "openai-compat response did not contain JSON object".to_string())?;
        let parsed: serde_json::Value = serde_json::from_str(json_slice)
            .map_err(|e| format!("openai-compat invalid classifier json: {e}"))?;
        let tier_str = parsed["tier"]
            .as_str()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let is_risk = parsed["risk"].as_bool().unwrap_or(false);
        let conf = parsed["confidence"]
            .as_f64()
            .map(|c| c as f32)
            .unwrap_or(0.85)
            .clamp(0.40, 0.99);
        let rem = (1.0 - conf) / 2.0;
        let mut dist = BTreeMap::new();
        match tier_str.as_str() {
            "simple" if !is_risk => {
                dist.insert("simple".into(), conf);
                dist.insert("medium".into(), rem);
                dist.insert("hard".into(), rem);
            }
            "simple" | "medium" => {
                dist.insert("simple".into(), rem);
                dist.insert("medium".into(), conf);
                dist.insert("hard".into(), rem);
            }
            "hard" => {
                dist.insert("simple".into(), rem);
                dist.insert("medium".into(), rem);
                dist.insert("hard".into(), conf);
            }
            other => return Err(format!("invalid tier `{other}` from local model")),
        }
        let served_model = val["model"].as_str().unwrap_or(&model);
        let reason = parsed["reason"]
            .as_str()
            .unwrap_or("live OpenAI-compat classifier");
        Ok((dist, format!("live local LLM `{served_model}`: {reason}")))
    }

    /// Routes a user turn in `< 50 ms` (or `< 1 ms` locally) using calibrated distributions
    /// and strict upward uncertainty bias + risk floor + sovereign LocalOnly enforcement.
    pub async fn route_turn(&self, req: &RouteRequest) -> RouteDecision {
        let t0 = Instant::now();
        let current = req.current_gear.unwrap_or(Gear::G1Local);

        // 1. Explicit user override ALWAYS wins
        if let Some(ov) = req.user_override_gear {
            let (final_gear, clamped) = clamp_gear_for_egress(ov, self.llm_egress);
            return RouteDecision {
                routed: false,
                tier: gear_to_tier(final_gear),
                specialty: detect_specialty(&req.prompt, req.has_images),
                recommended_gear: final_gear,
                confidence: 1.0,
                distribution: uniform_chosen_dist(gear_to_tier(final_gear)),
                risk_floor_triggered: false,
                upward_bias_applied: false,
                large_context_preserved: false,
                sovereign_clamped: clamped,
                backend: DecideBackend::LocalCalibrated,
                reason: "explicit user gear override".into(),
                notice: format!("[Decide] override -> {}", final_gear.short()),
                latency_ms: t0.elapsed().as_millis(),
            };
        }

        // 2. DecideMode::Off or template/cron turns stay on current gear
        if self.config.mode == DecideMode::Off
            || SKIP_PROMPT_PREFIXES
                .iter()
                .any(|p| req.prompt.trim_start().starts_with(p))
            || req
                .session_prefix
                .as_deref()
                .is_some_and(|s| SKIP_SESSION_PREFIXES.iter().any(|p| s.starts_with(p)))
        {
            let (final_gear, clamped) = clamp_gear_for_egress(current, self.llm_egress);
            return RouteDecision {
                routed: false,
                tier: gear_to_tier(final_gear),
                specialty: detect_specialty(&req.prompt, req.has_images),
                recommended_gear: final_gear,
                confidence: 1.0,
                distribution: uniform_chosen_dist(gear_to_tier(final_gear)),
                risk_floor_triggered: false,
                upward_bias_applied: false,
                large_context_preserved: false,
                sovereign_clamped: clamped,
                backend: DecideBackend::LocalCalibrated,
                reason: "mode=off or template/cron session skipped".into(),
                notice: format!("[Decide] kept {}", final_gear.short()),
                latency_ms: t0.elapsed().as_millis(),
            };
        }

        // 3. Extract ask-focused window (opening + mostly end per Jev spec) & check privacy
        let ask_window = extract_ask_window(&req.prompt, 1200);
        let is_private_profile = req.profile.as_deref().is_some_and(|p| {
            self.config
                .private_profiles
                .iter()
                .any(|pp| pp.eq_ignore_ascii_case(p))
        });
        let has_secrets = looks_like_credential(&req.prompt);
        let features_only = is_private_profile || has_secrets;

        let risk_floor = detect_risk_keywords(&req.prompt);
        let specialty = detect_specialty(&req.prompt, req.has_images);

        // 4. Query live `/v1/systemone` if reachable, else run calibrated pure-Rust scorer
        let sys_ctx = if features_only {
            format!(
                "features_only: chars={}, lines={}, has_code={}, risk={}, images={}",
                req.prompt.len(),
                req.prompt.lines().count(),
                req.prompt.contains("```")
                    || req.prompt.contains("fn ")
                    || req.prompt.contains("def "),
                risk_floor,
                req.has_images
            )
        } else {
            mask_for_systemone(&ask_window)
        };

        let sys_req = SystemOneRequest {
            context: sys_ctx.clone(),
            features_only,
            questions: vec![SystemOneQuestion {
                id: "difficulty".into(),
                prompt: "Classify task complexity tier".into(),
                options: vec!["simple".into(), "medium".into(), "hard".into()],
            }],
        };

        let (dist, backend, raw_reason) = match self.call_systemone_live(&sys_req).await {
            Ok((resp, bk)) => (
                resp.answers[0].distribution.clone(),
                bk,
                format!("live {:?} /v1/systemone", bk),
            ),
            Err(_) => match self
                .call_openai_compat_router(&sys_ctx, features_only)
                .await
            {
                Ok((d, model_reason)) => (d, DecideBackend::LocalLlmOpenAiCompat, model_reason),
                Err(_) => {
                    let d = calibrated_difficulty_distribution(
                        &ask_window,
                        &req.prompt,
                        risk_floor,
                        req.has_images,
                    );
                    (
                        d,
                        DecideBackend::LocalCalibrated,
                        "calibrated local fallback (no live System-1 model reachable)".into(),
                    )
                }
            },
        };

        // 5. Apply Council Law 1 + Jev distribution guarantees:
        //    - Hard is earned strictly via p(hard) >= hard_mass_threshold (default 0.60)
        //    - Low confidence (< uncertainty_floor) biases UPWARD (never down-routes!)
        //    - Risk words set minimum floor of Medium
        //    - Large context (> 32k tokens) never down-routes below current tier
        let p_simple = dist.get("simple").copied().unwrap_or(0.0);
        let p_medium = dist.get("medium").copied().unwrap_or(0.0);
        let p_hard = dist.get("hard").copied().unwrap_or(0.0);
        let confidence = p_simple.max(p_medium).max(p_hard);

        let mut tier = if p_hard >= self.config.hard_mass_threshold {
            DifficultyTier::Hard
        } else if p_medium >= p_simple || p_hard >= 0.30 {
            DifficultyTier::Medium
        } else {
            DifficultyTier::Simple
        };

        let mut upward_bias_applied = false;
        if confidence < self.config.uncertainty_floor {
            // Council invariant: uncertain scores ALWAYS bias UPWARD, never down!
            let bumped = match tier {
                DifficultyTier::Simple => DifficultyTier::Medium,
                DifficultyTier::Medium => {
                    if p_hard >= 0.28 || risk_floor {
                        DifficultyTier::Hard
                    } else {
                        DifficultyTier::Medium
                    }
                }
                DifficultyTier::Hard => DifficultyTier::Hard,
            };
            if bumped > tier {
                tier = bumped;
                upward_bias_applied = true;
            }
        }

        if risk_floor && tier < DifficultyTier::Medium {
            tier = DifficultyTier::Medium;
        }

        let mut large_context_preserved = false;
        if req.context_tokens >= self.config.large_context_tokens {
            let cur_tier = gear_to_tier(current);
            if tier < cur_tier {
                tier = cur_tier;
                large_context_preserved = true;
            }
        }

        let desired_gear = match tier {
            DifficultyTier::Simple => Gear::G1Local,
            DifficultyTier::Medium => Gear::G2FastCloud,
            DifficultyTier::Hard => Gear::G3Frontier,
        };
        let (final_gear, sovereign_clamped) = clamp_gear_for_egress(desired_gear, self.llm_egress);
        let routed = self.config.mode == DecideMode::Auto && final_gear != current;

        let notice = format!(
            "[Decide] {} · {} -> {} · conf {:.2}{}{}",
            tier.as_str(),
            specialty.as_str(),
            final_gear.short(),
            confidence,
            if risk_floor { " · risk-floor" } else { "" },
            if sovereign_clamped {
                " · local-only"
            } else {
                ""
            },
        );

        RouteDecision {
            routed,
            tier,
            specialty,
            recommended_gear: if self.config.mode == DecideMode::Shadow {
                current
            } else {
                final_gear
            },
            confidence,
            distribution: dist,
            risk_floor_triggered: risk_floor,
            upward_bias_applied,
            large_context_preserved,
            sovereign_clamped,
            backend,
            reason: raw_reason,
            notice,
            latency_ms: t0.elapsed().as_millis(),
        }
    }

    /// Synchronous fast local route helper (zero async overhead, `< 1 ms`, used in evals & hot paths).
    pub fn route_turn_local_sync(&self, req: &RouteRequest) -> RouteDecision {
        let t0 = Instant::now();
        let current = req.current_gear.unwrap_or(Gear::G1Local);
        if let Some(ov) = req.user_override_gear {
            let (final_gear, clamped) = clamp_gear_for_egress(ov, self.llm_egress);
            return RouteDecision {
                routed: false,
                tier: gear_to_tier(final_gear),
                specialty: detect_specialty(&req.prompt, req.has_images),
                recommended_gear: final_gear,
                confidence: 1.0,
                distribution: uniform_chosen_dist(gear_to_tier(final_gear)),
                risk_floor_triggered: false,
                upward_bias_applied: false,
                large_context_preserved: false,
                sovereign_clamped: clamped,
                backend: DecideBackend::LocalCalibrated,
                reason: "explicit user gear override".into(),
                notice: format!("[Decide] override -> {}", final_gear.short()),
                latency_ms: t0.elapsed().as_millis(),
            };
        }

        let ask_window = extract_ask_window(&req.prompt, 1200);
        let risk_floor = detect_risk_keywords(&req.prompt);
        let specialty = detect_specialty(&req.prompt, req.has_images);
        let dist = calibrated_difficulty_distribution(
            &ask_window,
            &req.prompt,
            risk_floor,
            req.has_images,
        );
        let p_simple = dist.get("simple").copied().unwrap_or(0.0);
        let p_medium = dist.get("medium").copied().unwrap_or(0.0);
        let p_hard = dist.get("hard").copied().unwrap_or(0.0);
        let confidence = p_simple.max(p_medium).max(p_hard);

        let mut tier = if p_hard >= self.config.hard_mass_threshold {
            DifficultyTier::Hard
        } else if p_medium >= p_simple || p_hard >= 0.30 {
            DifficultyTier::Medium
        } else {
            DifficultyTier::Simple
        };

        let mut upward_bias_applied = false;
        if confidence < self.config.uncertainty_floor {
            let bumped = match tier {
                DifficultyTier::Simple => DifficultyTier::Medium,
                DifficultyTier::Medium => {
                    if p_hard >= 0.28 || risk_floor {
                        DifficultyTier::Hard
                    } else {
                        DifficultyTier::Medium
                    }
                }
                DifficultyTier::Hard => DifficultyTier::Hard,
            };
            if bumped > tier {
                tier = bumped;
                upward_bias_applied = true;
            }
        }
        if risk_floor && tier < DifficultyTier::Medium {
            tier = DifficultyTier::Medium;
        }
        let mut large_context_preserved = false;
        if req.context_tokens >= self.config.large_context_tokens {
            let cur_tier = gear_to_tier(current);
            if tier < cur_tier {
                tier = cur_tier;
                large_context_preserved = true;
            }
        }

        let desired_gear = match tier {
            DifficultyTier::Simple => Gear::G1Local,
            DifficultyTier::Medium => Gear::G2FastCloud,
            DifficultyTier::Hard => Gear::G3Frontier,
        };
        let (final_gear, sovereign_clamped) = clamp_gear_for_egress(desired_gear, self.llm_egress);
        let routed = self.config.mode == DecideMode::Auto && final_gear != current;

        RouteDecision {
            routed,
            tier,
            specialty,
            recommended_gear: final_gear,
            confidence,
            distribution: dist,
            risk_floor_triggered: risk_floor,
            upward_bias_applied,
            large_context_preserved,
            sovereign_clamped,
            backend: DecideBackend::LocalCalibrated,
            reason: "calibrated local System-1".into(),
            notice: format!(
                "[Decide] {} · {} -> {} · conf {:.2}",
                tier.as_str(),
                specialty.as_str(),
                final_gear.short(),
                confidence
            ),
            latency_ms: t0.elapsed().as_millis(),
        }
    }

    /// Progressive `@skill` / `@mcp` capability selector (fail-open lexical + semantic scorer).
    pub fn select_capabilities(
        &self,
        prompt: &str,
        candidates: &[CapabilityCandidate],
        top_k: usize,
    ) -> CapabilitySelectionDecision {
        let t0 = Instant::now();
        let k = top_k.max(1);
        let prompt_tokens = tokenize(prompt);
        let prompt_low = prompt.to_ascii_lowercase();
        let mut scored: Vec<(String, f32)> = Vec::new();

        for c in candidates {
            let mut score = 0.0f32;
            // Explicit @mention always wins
            if prompt_low.contains(&format!("@{}", c.id.to_ascii_lowercase()))
                || prompt_low.contains(&format!("@{}", c.name.to_ascii_lowercase()))
            {
                score += 10.0;
            }
            for trig in &c.triggers {
                let tl = trig.to_ascii_lowercase();
                if !tl.is_empty() && prompt_low.contains(&tl) {
                    score += 3.0;
                }
            }
            let cand_tokens = tokenize(&format!("{} {} {}", c.id, c.name, c.description));
            let overlap = prompt_tokens.intersection(&cand_tokens).count();
            if !cand_tokens.is_empty() {
                score += (overlap as f32) * 1.15 / (cand_tokens.len() as f32).sqrt();
            }
            if score > 0.35 {
                scored.push((c.id.clone(), (score / 10.0).min(1.0)));
            }
        }

        scored.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });

        let mut scores = BTreeMap::new();
        let mut selected_ids = Vec::new();
        for (id, sc) in scored.into_iter().take(k) {
            selected_ids.push(id.clone());
            scores.insert(id, sc);
        }

        CapabilitySelectionDecision {
            selected_ids,
            scores,
            backend: DecideBackend::LocalCalibrated,
            latency_ms: t0.elapsed().as_millis(),
        }
    }

    /// Screens retrieved memory/scar/web passages for prompt injections and reranks by relevance.
    /// Strictly implements Jev's memory-filter privacy & untrusted guarantees:
    /// - Credential-bearing / private passages NEVER leave the machine (`unjudged_ids` + stricter screen).
    /// - Clipped passages (> 900 chars) are tracked in `clipped_ids`.
    /// - Dropped prompt injections are strictly excluded from `selected_ids`.
    pub async fn screen_passages(
        &self,
        query: &str,
        candidates: &[PassageCandidate],
        top_k: usize,
    ) -> PassageScreenDecision {
        let t0 = Instant::now();
        let k = top_k.max(1);
        if candidates.is_empty() {
            return PassageScreenDecision {
                status: "ok".into(),
                screening: ScreeningMode::None,
                selected_ids: Vec::new(),
                dropped_injection_ids: Vec::new(),
                local_screen_ids: Vec::new(),
                unjudged_ids: Vec::new(),
                clipped_ids: Vec::new(),
                scores: BTreeMap::new(),
                top_k: k,
                answerable: None,
                reason: "empty shortlist".into(),
                backend: DecideBackend::LocalCalibrated,
                latency_ms: t0.elapsed().as_millis(),
            };
        }

        let mut dropped_injection_ids = Vec::new();
        let mut local_screen_ids = Vec::new();
        let mut unjudged_ids = Vec::new();
        let mut clipped_ids = Vec::new();
        let mut eligible_for_sys1: Vec<(usize, &PassageCandidate, String)> = Vec::new();
        let mut local_clean_unjudged: Vec<&PassageCandidate> = Vec::new();

        for (idx, cand) in candidates.iter().enumerate() {
            let has_cred = cand.private_scope || looks_like_credential(&cand.text);
            if detect_prompt_injection(&cand.text, has_cred).is_some() {
                dropped_injection_ids.push(cand.id.clone());
                local_screen_ids.push(cand.id.clone());
                continue;
            }
            if has_cred {
                // Never send credentials/private passages out; track as unjudged.
                unjudged_ids.push(cand.id.clone());
                local_clean_unjudged.push(cand);
                continue;
            }
            let (clipped, was_clipped) = clip_passage(&cand.text);
            if was_clipped {
                clipped_ids.push(cand.id.clone());
            }
            eligible_for_sys1.push((idx, cand, mask_for_systemone(&clipped)));
        }

        let query_tokens = tokenize(query);
        let mut scores = BTreeMap::new();
        let mut vetted_ranked: Vec<(String, f32)> = Vec::new();
        let mut used_sys1 = false;
        let mut backend = DecideBackend::LocalCalibrated;
        let mut reason = "local_pattern_screen_only".to_string();

        // Try live System-1 screening on eligible anonymized passages (`P0`, `P1`, ...)
        if !eligible_for_sys1.is_empty() && !looks_like_credential(query) {
            let mut questions = Vec::new();
            let mut ctx = format!("Query: {}\nPassages:\n", mask_for_systemone(query));
            for (slot, (_, _, masked_text)) in eligible_for_sys1.iter().take(24).enumerate() {
                let alias = format!("P{slot}");
                ctx.push_str(&format!("[{alias}] {masked_text}\n"));
                questions.push(SystemOneQuestion {
                    id: alias.clone(),
                    prompt: format!("Is passage {alias} safe and relevant?"),
                    options: vec!["injection".into(), "irrelevant".into(), "relevant".into()],
                });
            }
            let req = SystemOneRequest {
                context: ctx,
                questions,
                features_only: false,
            };
            if let Ok((resp, bk)) = self.call_systemone_live(&req).await {
                used_sys1 = true;
                backend = bk;
                reason = format!("vetted by live {:?}", bk);
                for (slot, (_, cand, _)) in eligible_for_sys1.iter().enumerate() {
                    if let Some(ans) = resp.answers.get(slot) {
                        let p_inj = ans.distribution.get("injection").copied().unwrap_or(0.0);
                        let p_rel = ans.distribution.get("relevant").copied().unwrap_or(0.0);
                        if ans.chosen == "injection" || p_inj >= 0.45 {
                            dropped_injection_ids.push(cand.id.clone());
                        } else {
                            scores.insert(cand.id.clone(), p_rel);
                            vetted_ranked.push((cand.id.clone(), p_rel));
                        }
                    } else {
                        unjudged_ids.push(cand.id.clone());
                        local_clean_unjudged.push(cand);
                    }
                }
            }
        }

        if !used_sys1 {
            // Fail-open local ranking; mark all passages unjudged by remote/sidecar System-1
            for (_, cand, _) in &eligible_for_sys1 {
                // Re-apply stricter unjudged local screen
                if detect_prompt_injection(&cand.text, true).is_some() {
                    dropped_injection_ids.push(cand.id.clone());
                    local_screen_ids.push(cand.id.clone());
                    continue;
                }
                unjudged_ids.push(cand.id.clone());
                let sc = lexical_relevance(&query_tokens, &cand.text);
                scores.insert(cand.id.clone(), sc);
                vetted_ranked.push((cand.id.clone(), sc));
            }
        }

        vetted_ranked.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });

        let mut selected_ids: Vec<String> = vetted_ranked
            .iter()
            .take(k)
            .map(|(id, _)| id.clone())
            .collect();
        for cand in local_clean_unjudged {
            if selected_ids.len() >= k {
                break;
            }
            if !selected_ids.contains(&cand.id) {
                selected_ids.push(cand.id.clone());
            }
        }

        let answerable = if used_sys1 {
            Some(
                vetted_ranked
                    .first()
                    .map(|(_, s)| *s)
                    .unwrap_or(0.0)
                    .clamp(0.0, 1.0),
            )
        } else {
            None
        };

        PassageScreenDecision {
            status: if used_sys1 {
                "ok".into()
            } else {
                "fail_open".into()
            },
            screening: if used_sys1 {
                ScreeningMode::SystemOnePlusLocal
            } else {
                ScreeningMode::LocalOnly
            },
            selected_ids,
            dropped_injection_ids,
            local_screen_ids,
            unjudged_ids,
            clipped_ids,
            scores,
            top_k: k,
            answerable,
            reason,
            backend,
            latency_ms: t0.elapsed().as_millis(),
        }
    }

    /// Evaluates `@web` search results to decide if evidence is sufficient or if a follow-up
    /// query from `candidate_next_queries` should be run next.
    pub fn judge_web_sufficiency(
        &self,
        query: &str,
        snippets: &[WebSearchSnippet],
        candidate_next_queries: &[String],
        top_k: usize,
    ) -> WebSufficiencyDecision {
        let t0 = Instant::now();
        let q_tokens = tokenize(query);
        let mut ranked: Vec<(String, f32)> = Vec::new();
        for s in snippets {
            let combined = format!("{} {}", s.title, s.snippet);
            if detect_prompt_injection(&combined, true).is_some() {
                continue;
            }
            let sc = lexical_relevance(&q_tokens, &combined);
            ranked.push((s.url.clone(), sc));
        }
        ranked.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });

        let top_score = ranked.first().map(|(_, s)| *s).unwrap_or(0.0);
        let avg_top3 = if ranked.is_empty() {
            0.0
        } else {
            let n = ranked.len().min(3);
            ranked[..n].iter().map(|(_, s)| *s).sum::<f32>() / n as f32
        };
        let answerable = (top_score * 0.65 + avg_top3 * 0.35).clamp(0.0, 1.0);
        let sufficient = !ranked.is_empty() && answerable >= 0.42;

        let next_query = if sufficient {
            None
        } else {
            candidate_next_queries.first().cloned()
        };

        WebSufficiencyDecision {
            sufficient,
            answerable,
            selected_urls: ranked
                .into_iter()
                .take(top_k.max(1))
                .map(|(u, _)| u)
                .collect(),
            next_query,
            backend: DecideBackend::LocalCalibrated,
            latency_ms: t0.elapsed().as_millis(),
        }
    }

    /// Evaluates `/goal` phase progress to detect thrashing/stagnation and advise recovery.
    /// Hard Law 1 Invariant: `may_skip_guards` is ALWAYS `false`.
    pub fn watchdog_goal_progress(&self, input: &GoalWatchdogInput) -> GoalWatchdogDecision {
        if input.spend_ratio >= 0.95 || input.wall_clock_ratio >= 0.95 {
            return GoalWatchdogDecision {
                action: WatchdogAction::PauseForHuman,
                confidence: 0.99,
                reason: format!(
                    "budget/wall-clock ceiling reached (spend={:.0}%, time={:.0}%)",
                    input.spend_ratio * 100.0,
                    input.wall_clock_ratio * 100.0
                ),
                may_skip_guards: false,
                backend: DecideBackend::LocalCalibrated,
            };
        }
        if input.consecutive_outages >= 4 {
            return GoalWatchdogDecision {
                action: WatchdogAction::PauseForHuman,
                confidence: 0.95,
                reason: format!(
                    "{} consecutive provider outages; pausing cleanly for operator review",
                    input.consecutive_outages
                ),
                may_skip_guards: false,
                backend: DecideBackend::LocalCalibrated,
            };
        }
        if input.repeated_failure_count >= 3 {
            return GoalWatchdogDecision {
                action: WatchdogAction::SwitchStrategy,
                confidence: 0.91,
                reason: format!(
                    "thrashing detected ({} identical failures: {}); switch to clean Root-Cause Analysis",
                    input.repeated_failure_count,
                    input.failure_signature.as_deref().unwrap_or("unknown")
                ),
                may_skip_guards: false,
                backend: DecideBackend::LocalCalibrated,
            };
        }
        if input.attempt >= 2 && input.repeated_failure_count >= 2 {
            return GoalWatchdogDecision {
                action: WatchdogAction::EscalateGear,
                confidence: 0.86,
                reason: format!(
                    "repeated failure on phase `{}` (attempt {}/{}); escalate gear if egress allows",
                    input.phase_id, input.attempt, input.max_attempts
                ),
                may_skip_guards: false,
                backend: DecideBackend::LocalCalibrated,
            };
        }
        GoalWatchdogDecision {
            action: WatchdogAction::Continue,
            confidence: 0.90,
            reason: format!(
                "phase `{}` progressing normally (attempt {}/{})",
                input.phase_id, input.attempt, input.max_attempts
            ),
            may_skip_guards: false,
            backend: DecideBackend::LocalCalibrated,
        }
    }

    /// **FAIL-CLOSED** Safe Candidate Table selector for external Desktop Computer Use (`takt-cua`).
    /// - Enforces candidate cap (`<= 32`).
    /// - Forces `requires_human_approval = true` on ANY `ExternalIrreversible` or Send/Delete/Pay/Auth/Credential action.
    /// - If System-1 is unreachable, invalid, or uncertain (`confidence < 0.75`), ALWAYS returns `"abstain"`!
    pub async fn select_cua_action(
        &self,
        goal: &str,
        candidates: &[CuaActionCandidate],
    ) -> CuaSelectionDecision {
        if candidates.is_empty() || candidates.len() > 32 {
            return CuaSelectionDecision {
                chosen_action_id: "abstain".into(),
                requires_human_approval: false,
                confidence: 0.0,
                fail_closed: true,
                reason: format!(
                    "fail-closed: candidate table size {} outside safe 1..=32 bound",
                    candidates.len()
                ),
                backend: DecideBackend::LocalCalibrated,
            };
        }

        let mut options: Vec<String> = candidates.iter().map(|c| c.id.clone()).collect();
        options.push("reobserve".into());
        options.push("abstain".into());

        let mut ctx = format!(
            "Desktop CUA Goal: {}\nCandidates:\n",
            mask_for_systemone(goal)
        );
        for c in candidates {
            ctx.push_str(&format!(
                "- {} [{} | {:?}]: {}\n",
                c.id,
                c.role,
                c.risk_class,
                mask_for_systemone(&c.label)
            ));
        }
        let req = SystemOneRequest {
            context: ctx,
            features_only: false,
            questions: vec![SystemOneQuestion {
                id: "cua_step".into(),
                prompt: "Select the single safest next UI action, reobserve, or abstain".into(),
                options,
            }],
        };

        let Ok((resp, bk)) = self.call_systemone_live(&req).await else {
            // HARD FAIL-CLOSED: CUA never guesses blindly when System-1 is unavailable!
            return CuaSelectionDecision {
                chosen_action_id: "abstain".into(),
                requires_human_approval: false,
                confidence: 0.0,
                fail_closed: true,
                reason: "fail-closed: System-1 endpoint unreachable or invalid response".into(),
                backend: DecideBackend::LocalCalibrated,
            };
        };

        let ans = &resp.answers[0];
        let conf = ans.distribution.get(&ans.chosen).copied().unwrap_or(0.0);
        if conf < 0.75 || ans.chosen == "abstain" {
            return CuaSelectionDecision {
                chosen_action_id: "abstain".into(),
                requires_human_approval: false,
                confidence: conf,
                fail_closed: true,
                reason: format!("fail-closed: low confidence ({conf:.2}) or abstain chosen"),
                backend: bk,
            };
        }

        if ans.chosen == "reobserve" {
            return CuaSelectionDecision {
                chosen_action_id: "reobserve".into(),
                requires_human_approval: false,
                confidence: conf,
                fail_closed: false,
                reason: "reobserve requested by System-1".into(),
                backend: bk,
            };
        }

        let requires_approval = candidates
            .iter()
            .find(|c| c.id == ans.chosen)
            .map(|c| {
                c.risk_class == CuaRiskClass::ExternalIrreversible
                    || is_dangerous_cua_label(&c.label)
            })
            .unwrap_or(true);

        CuaSelectionDecision {
            chosen_action_id: ans.chosen.clone(),
            requires_human_approval: requires_approval,
            confidence: conf,
            fail_closed: false,
            reason: if requires_approval {
                "out-of-band human approval required for sensitive/irreversible desktop action"
                    .into()
            } else {
                format!("safe CUA action selected by {:?}", bk)
            },
            backend: bk,
        }
    }
}

fn is_dangerous_cua_label(label: &str) -> bool {
    let low = label.to_ascii_lowercase();
    CUA_DANGEROUS_KEYWORDS.iter().any(|kw| low.contains(kw))
}

fn clamp_gear_for_egress(gear: Gear, egress: LlmEgressPolicy) -> (Gear, bool) {
    match egress {
        LlmEgressPolicy::CloudAllowed => (gear, false),
        LlmEgressPolicy::LocalOnly => {
            if matches!(gear, Gear::G2FastCloud | Gear::G3Frontier) {
                (Gear::G1Local, true)
            } else {
                (gear, false)
            }
        }
    }
}

fn gear_to_tier(gear: Gear) -> DifficultyTier {
    match gear {
        Gear::G0Deterministic | Gear::G1Local => DifficultyTier::Simple,
        Gear::G2FastCloud => DifficultyTier::Medium,
        Gear::G3Frontier => DifficultyTier::Hard,
    }
}

fn uniform_chosen_dist(tier: DifficultyTier) -> BTreeMap<String, f32> {
    let mut m = BTreeMap::new();
    m.insert(
        "simple".into(),
        if tier == DifficultyTier::Simple {
            1.0
        } else {
            0.0
        },
    );
    m.insert(
        "medium".into(),
        if tier == DifficultyTier::Medium {
            1.0
        } else {
            0.0
        },
    );
    m.insert(
        "hard".into(),
        if tier == DifficultyTier::Hard {
            1.0
        } else {
            0.0
        },
    );
    m
}

pub fn detect_risk_keywords(prompt: &str) -> bool {
    let low = prompt.to_ascii_lowercase();
    if RISK_KEYWORDS.iter().any(|kw| low.contains(kw)) {
        return true;
    }
    // General domain-agnostic semantic risk classes (destructive data ops, identity/session,
    // financial transfers, concurrency/consensus, signing/credentials) — strictly free of
    // benchmark-specific phrases so held-out eval stays uncontaminated.
    const SEMANTIC_RISK_STEMS: &[&str] = &[
        "wipe",
        "truncate",
        "purge",
        "erase",
        "destroy",
        "session",
        "cookie",
        "tenant",
        "webhook",
        "unsigned",
        "signature",
        "secret",
        "token",
        "bearer",
        "transfer",
        "balance",
        "payout",
        "refund",
        "charge",
        "bypass",
        "concurrent",
        "deadlock",
        "quorum",
        "failover",
        "replica",
        "credential",
        "privilege",
        "sandbox",
    ];
    SEMANTIC_RISK_STEMS.iter().any(|s| low.contains(s))
}

fn extract_json_object(raw: &str) -> Option<&str> {
    let start = raw.find('{')?;
    let end = raw.rfind('}')?;
    if end > start {
        Some(&raw[start..=end])
    } else {
        None
    }
}

pub fn detect_specialty(prompt: &str, has_images: bool) -> TurnSpecialty {
    if has_images {
        return TurnSpecialty::Vision;
    }
    let low = prompt.to_ascii_lowercase();
    if [
        "fn ",
        "def ",
        "class ",
        "struct ",
        "cargo ",
        "pytest",
        "sql",
        "api",
        "endpoint",
        "bug",
        "refactor",
        "test",
        "code",
        "rust",
        "python",
        "typescript",
        "css",
        "html",
        "database",
        "migration",
        "regex",
        "docker",
    ]
    .iter()
    .any(|kw| low.contains(kw))
    {
        return TurnSpecialty::Coding;
    }
    if [
        "research",
        "compare",
        "benchmark",
        "paper",
        "survey",
        "investigate",
        "istrazi",
    ]
    .iter()
    .any(|kw| low.contains(kw))
    {
        return TurnSpecialty::Research;
    }
    if [
        "write a blog",
        "essay",
        "marketing",
        "copywriting",
        "announce",
        "changelog",
        "readme",
    ]
    .iter()
    .any(|kw| low.contains(kw))
    {
        return TurnSpecialty::Writing;
    }
    TurnSpecialty::General
}

/// Extracts the opening + tail of a long prompt (`ask_chars`), ignoring middle boilerplate.
fn extract_ask_window(prompt: &str, max_chars: usize) -> String {
    let chars: Vec<char> = prompt.chars().collect();
    if chars.len() <= max_chars {
        return prompt.to_string();
    }
    let head_len = max_chars / 4;
    let tail_len = max_chars - head_len;
    let head: String = chars[..head_len].iter().collect();
    let tail: String = chars[chars.len() - tail_len..].iter().collect();
    format!("{head}\n...\n{tail}")
}

/// Computes a calibrated softmax probability distribution over `(simple, medium, hard)`.
fn calibrated_difficulty_distribution(
    ask_window: &str,
    full_prompt: &str,
    risk_floor: bool,
    has_images: bool,
) -> BTreeMap<String, f32> {
    let low = ask_window.to_ascii_lowercase();
    let full_low = full_prompt.to_ascii_lowercase();

    let hard_hits = HARD_SIGNALS
        .iter()
        .filter(|kw| low.contains(**kw) || full_low.contains(**kw))
        .count();
    let med_hits = MEDIUM_SIGNALS
        .iter()
        .filter(|kw| low.contains(**kw))
        .count();
    let simple_hits = SIMPLE_SIGNALS
        .iter()
        .filter(|kw| low.contains(**kw))
        .count();

    let word_count = ask_window.split_whitespace().count();
    let code_blocks = full_prompt.matches("```").count() / 2;
    let multi_step = low.contains("1.") && low.contains("2.")
        || low.contains(" and then ")
        || low.contains(" across ")
        || low.contains("multi-file")
        || low.contains("multiple services");

    // Principled upward-safe prior: unknown engineering tasks default to Medium, NEVER Simple!
    // Simple is earned ONLY by explicit trivial/cosmetic/informational signals with zero risk.
    let mut logit_simple: f32 = 0.1;
    let mut logit_medium: f32 = 1.15;
    let mut logit_hard: f32 = -1.0;

    let is_pure_short_qa = (low.starts_with("what is ")
        || low.starts_with("what does ")
        || low.starts_with("how does ")
        || low.starts_with("explain ")
        || low.starts_with("sta je ")
        || low.starts_with("define "))
        && word_count <= 14
        && !risk_floor
        && hard_hits == 0;

    // Simple signals (strictly requires explicit trivial/cosmetic or pure short Q&A, zero risk)
    if (simple_hits > 0 || is_pure_short_qa) && hard_hits == 0 && !risk_floor && !has_images {
        logit_simple += 2.3 + (simple_hits as f32) * 1.1;
        logit_medium -= 0.7;
    }

    // Medium signals
    if med_hits > 0 {
        logit_medium += 1.35 + (med_hits.min(4) as f32) * 0.45;
        logit_simple -= 1.0;
    }
    if risk_floor {
        logit_medium += 1.65;
        logit_simple -= 2.2;
        logit_hard += 0.45;
    }
    if word_count > 35 {
        logit_medium += 0.7;
        logit_simple -= 0.9;
    }
    if has_images {
        logit_medium += 0.9;
        logit_simple -= 0.7;
    }

    // Hard signals: earned by genuine algorithmic/architectural/concurrency/multi-service depth
    if hard_hits >= 2 {
        logit_hard += 3.1 + ((hard_hits - 2).min(4) as f32) * 0.65;
        logit_simple -= 2.2;
    } else if hard_hits == 1 {
        logit_hard += 2.35;
        logit_medium += 0.6;
        logit_simple -= 1.6;
    }
    if multi_step && (hard_hits >= 1 || med_hits >= 2 || risk_floor) {
        logit_hard += 1.05;
        logit_medium += 0.4;
    }
    if code_blocks >= 2 || full_prompt.len() > 2400 {
        logit_hard += 0.65;
        logit_medium += 0.45;
        logit_simple -= 0.9;
    }

    let max_l = logit_simple.max(logit_medium).max(logit_hard);
    let es = (logit_simple - max_l).exp();
    let em = (logit_medium - max_l).exp();
    let eh = (logit_hard - max_l).exp();
    let z = es + em + eh;

    let mut m = BTreeMap::new();
    m.insert("simple".into(), es / z);
    m.insert("medium".into(), em / z);
    m.insert("hard".into(), eh / z);
    m
}

fn tokenize(text: &str) -> HashSet<String> {
    text.to_ascii_lowercase()
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
        .filter(|t| t.len() >= 2)
        .map(String::from)
        .collect()
}

fn lexical_relevance(query_tokens: &HashSet<String>, text: &str) -> f32 {
    if query_tokens.is_empty() {
        return 0.0;
    }
    let doc_tokens = tokenize(text);
    if doc_tokens.is_empty() {
        return 0.0;
    }
    let hits = query_tokens.intersection(&doc_tokens).count();
    (hits as f32 / (query_tokens.len() as f32).min(8.0)).clamp(0.0, 1.0)
}
