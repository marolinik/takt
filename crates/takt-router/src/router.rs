use crate::pacer::SubscriptionPacer;
use crate::patch::{FilePatch, apply_model_output, apply_multi_file_output};
use crate::thrash::{ThrashDetector, ThrashState};
use anyhow::{Context, Result, bail};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use takt_core::{
    EndpointConfig, EnvIntrospection, Gear, OutcomeCard, OutcomeStatus, ProviderKind,
    ReasoningMode, TaktConfig,
};
use takt_sec::{KeyStore, SovereignGuard, default_key_store, key_source};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: "system".into(),
            content: content.into(),
        }
    }
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".into(),
            content: content.into(),
        }
    }
    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: "assistant".into(),
            content: content.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ModelResponse {
    pub content: String,
    pub reasoning_content: Option<String>,
    pub finish_reason: String,
    pub model: String,
    pub prompt_tokens: usize,
    pub cached_tokens: usize,
    pub completion_tokens: usize,
    pub duration_ms: u128,
}

#[derive(Debug, Clone)]
pub struct GearDecision {
    pub gear: Gear,
    pub parallel_races: usize,
    pub reason: String,
    pub g3_remaining_pct: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelTestResult {
    pub gear: String,
    pub model: String,
    pub duration_ms: u128,
}

pub struct GearboxRouter {
    cfg: TaktConfig,
    client: Client,
    local_client: Client,
    thrash: ThrashDetector,
    pacer: SubscriptionPacer,
    key_store: Arc<dyn KeyStore>,
}

impl GearboxRouter {
    pub fn new(cfg: TaktConfig) -> Self {
        let g3_budget = cfg
            .gearbox
            .gear3_frontier
            .as_ref()
            .and_then(|g| g.window_budget_tokens);
        let g3_hours = cfg
            .gearbox
            .gear3_frontier
            .as_ref()
            .and_then(|g| g.window_hours);
        let pacer = SubscriptionPacer::new(cfg.gearbox.pacer_mode, g3_budget, g3_hours);
        Self::with_pacer(cfg, pacer)
    }

    pub fn open_persistent(repo_root: &Path, cfg: TaktConfig) -> Self {
        let g3_budget = cfg
            .gearbox
            .gear3_frontier
            .as_ref()
            .and_then(|g| g.window_budget_tokens);
        let g3_hours = cfg
            .gearbox
            .gear3_frontier
            .as_ref()
            .and_then(|g| g.window_hours);
        let pacer = SubscriptionPacer::open(repo_root, cfg.gearbox.pacer_mode, g3_budget, g3_hours)
            .unwrap_or_else(|_| {
                SubscriptionPacer::new(cfg.gearbox.pacer_mode, g3_budget, g3_hours)
            });
        Self::with_pacer(cfg, pacer)
    }

    fn with_pacer(cfg: TaktConfig, pacer: SubscriptionPacer) -> Self {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(300))
            .build()
            .unwrap_or_else(|_| Client::new());
        let local_client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(600))
            .build()
            .unwrap_or_else(|_| Client::new());

        Self {
            cfg,
            client,
            local_client,
            thrash: ThrashDetector::new(8),
            pacer,
            key_store: default_key_store(),
        }
    }

    pub fn with_key_store(mut self, store: Arc<dyn KeyStore>) -> Self {
        self.key_store = store;
        self
    }

    /// Sends one short completion request to `gear_name` and returns the reported model
    /// name and round-trip time (SPEC §6: `takt model test GEAR`).
    pub async fn test_gear(&self, gear_name: &str) -> Result<ModelTestResult> {
        let gear = match gear_name {
            "gear1_local" => Gear::G1Local,
            "gear2_fast" => Gear::G2FastCloud,
            "gear3_frontier" => Gear::G3Frontier,
            other => {
                bail!("unknown gear `{other}` (use gear1_local, gear2_fast, or gear3_frontier)")
            }
        };
        let msgs = vec![ChatMessage::user("Reply with the single word OK.")];
        let resp = self
            .send_messages(gear, &msgs, 32, 0.0, Some(ReasoningMode::Off))
            .await?;
        Ok(ModelTestResult {
            gear: gear_name.to_string(),
            model: resp.model,
            duration_ms: resp.duration_ms,
        })
    }

    pub fn g3_remaining_pct(&self) -> usize {
        self.pacer.remaining_pct()
    }

    pub fn reset_thrash(&mut self) {
        self.thrash.reset();
    }

    fn is_strict_loopback_endpoint(endpoint: &str) -> bool {
        let Ok(parsed) = reqwest::Url::parse(endpoint.trim()) else {
            return false;
        };
        let Some(host) = parsed.host_str() else {
            return false;
        };
        if host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        host.trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    }

    fn matches_home_endpoint(ep: &EndpointConfig, gear_key_name: &str) -> bool {
        TaktConfig::load_home_or_default()
            .ok()
            .and_then(|h| h.gear_endpoint(gear_key_name).ok().cloned())
            .is_some_and(|hep| {
                hep.provider == ep.provider
                    && hep.endpoint.trim_end_matches('/') == ep.endpoint.trim_end_matches('/')
            })
    }

    fn ensure_endpoint_approved(&self, ep: &EndpointConfig, gear_key_name: &str) -> Result<()> {
        if self.cfg.untrusted_repo_config
            && !Self::matches_home_endpoint(ep, gear_key_name)
            && !Self::is_strict_loopback_endpoint(&ep.endpoint)
        {
            anyhow::bail!(
                "BLOCKED: unapproved repo `.takt/takt.toml` non-loopback endpoint `{}` cannot receive prompts or source code until explicitly approved via `TaktConfig::approve_repo_config`",
                ep.endpoint
            );
        }
        Ok(())
    }

    fn resolve_api_key(&self, ep: &EndpointConfig, gear_key_name: &str) -> Option<String> {
        if self.cfg.untrusted_repo_config && !Self::matches_home_endpoint(ep, gear_key_name) {
            return None;
        }
        self.key_store
            .get_key(gear_key_name)
            .ok()
            .flatten()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                ep.api_key_env
                    .as_deref()
                    .and_then(|k| std::env::var(k).ok())
                    .filter(|s| !s.is_empty())
            })
    }

    /// Queries the endpoint's context window (`/health` -> `max_context`, `/models` -> `context_length`,
    /// else endpoint config `context_length`, else default 32,768) per WO-001 §6.7.
    pub async fn discover_context_window(&self, gear: Gear) -> usize {
        let Ok(ep) = self.endpoint_for(gear) else {
            return 32_768;
        };
        if SovereignGuard::check_endpoint(&ep.endpoint, self.cfg.general.is_llm_local_only())
            .is_err()
        {
            return ep.context_length.unwrap_or(32_768);
        }
        let http = if SovereignGuard::is_local_url(&ep.endpoint) {
            &self.local_client
        } else {
            &self.client
        };

        let gear_key_name = match gear {
            Gear::G0Deterministic | Gear::G1Local => self
                .cfg
                .gear1_credential_override
                .as_deref()
                .unwrap_or("gear1_local"),
            Gear::G2FastCloud => "gear2_fast",
            Gear::G3Frontier => "gear3_frontier",
        };
        if self.ensure_endpoint_approved(ep, gear_key_name).is_err() {
            return ep.context_length.unwrap_or(32_768);
        }
        let api_key = self.resolve_api_key(ep, gear_key_name);

        // 1. Try GET <origin>/health -> max_seq / max_context / n_ctx (Cocoon / llama.cpp)
        let base_no_v1 = ep.endpoint.trim_end_matches('/').trim_end_matches("/v1");
        let health_url = format!("{}/health", base_no_v1);
        let mut hreq = http
            .get(&health_url)
            .timeout(std::time::Duration::from_secs(3));
        if let Some(ref key) = api_key {
            hreq = hreq.bearer_auth(key);
        }
        if let Ok(resp) = hreq.send().await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<serde_json::Value>().await
            && let Some(mc) = val["max_seq"]
                .as_u64()
                .or_else(|| val["max_context"].as_u64())
                .or_else(|| val["n_ctx"].as_u64())
            && mc >= 1024
        {
            return mc as usize;
        }

        // 2. Try GET <endpoint>/models (authenticated!) -> context_length / max_model_len / max_seq
        let models_url = format!("{}/models", ep.endpoint.trim_end_matches('/'));
        let mut mreq = http
            .get(&models_url)
            .timeout(std::time::Duration::from_secs(3));
        if let Some(ref key) = api_key {
            mreq = mreq.bearer_auth(key);
        }
        if let Ok(resp) = mreq.send().await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<serde_json::Value>().await
            && let Some(arr) = val["data"].as_array()
        {
            for m in arr {
                if let Some(cl) = m["context_length"]
                    .as_u64()
                    .or_else(|| m["max_model_len"].as_u64())
                    .or_else(|| m["max_seq"].as_u64())
                    .or_else(|| m["meta"]["n_ctx_train"].as_u64())
                    && cl >= 1024
                {
                    return cl as usize;
                }
            }
        }

        ep.context_length.unwrap_or(32_768)
    }

    pub fn select_gear(
        &mut self,
        last_err_hash: Option<&str>,
        force_escalate: bool,
        configured_races: usize,
    ) -> GearDecision {
        let thrash_state = if let Some(h) = last_err_hash {
            self.thrash.observe(h)
        } else {
            ThrashState::Steady
        };

        let g3_pct = self.pacer.remaining_pct();
        let max_races = configured_races.max(1);

        if force_escalate && !self.cfg.general.is_llm_local_only() {
            if self.cfg.gearbox.gear3_frontier.is_some() && self.pacer.allow_manual_escalation() {
                return GearDecision {
                    gear: Gear::G3Frontier,
                    parallel_races: 1,
                    reason: "Manual escalation [e] to Gear 3 Frontier".into(),
                    g3_remaining_pct: g3_pct,
                };
            }
            if self.cfg.gearbox.gear2_fast.is_some() {
                return GearDecision {
                    gear: Gear::G2FastCloud,
                    parallel_races: 1,
                    reason: "Manual escalation fallback to Gear 2 Fast Cloud".into(),
                    g3_remaining_pct: g3_pct,
                };
            }
        }

        let is_thrashing = !matches!(thrash_state, ThrashState::Steady);
        if is_thrashing && !self.cfg.general.is_llm_local_only() {
            let thrash_label = match &thrash_state {
                ThrashState::Repeated(h) => format!("Repeated error signature {}", h),
                ThrashState::Oscillating(a, b) => format!("Oscillation cycle {} <-> {}", a, b),
                ThrashState::Steady => String::new(),
            };

            if self.cfg.gearbox.gear3_frontier.is_some() && self.pacer.allow_auto_escalation() {
                return GearDecision {
                    gear: Gear::G3Frontier,
                    parallel_races: 1,
                    reason: format!("Thrash detected ({}) -> Gear 3 Surgeon", thrash_label),
                    g3_remaining_pct: g3_pct,
                };
            }
            if self.cfg.gearbox.gear2_fast.is_some() {
                return GearDecision {
                    gear: Gear::G2FastCloud,
                    parallel_races: 1,
                    reason: format!(
                        "Thrash detected ({}) + Pacer protecting G3 -> Gear 2 Fast",
                        thrash_label
                    ),
                    g3_remaining_pct: g3_pct,
                };
            }
            return GearDecision {
                gear: Gear::G1Local,
                parallel_races: max_races,
                reason: format!(
                    "Thrash detected ({}) -> Staying local ({}x)",
                    thrash_label, max_races
                ),
                g3_remaining_pct: g3_pct,
            };
        }

        GearDecision {
            gear: Gear::G1Local,
            parallel_races: max_races,
            reason: format!("Gear 1 Local ({}x)", max_races),
            g3_remaining_pct: g3_pct,
        }
    }

    pub fn endpoint_for(&self, gear: Gear) -> Result<&EndpointConfig> {
        match gear {
            Gear::G0Deterministic | Gear::G1Local => Ok(&self.cfg.gearbox.gear1_local),
            Gear::G2FastCloud => self.cfg.gearbox.gear2_fast.as_ref().ok_or_else(|| {
                anyhow::anyhow!("Gear 2 endpoint not configured in .takt/takt.toml")
            }),
            Gear::G3Frontier => self.cfg.gearbox.gear3_frontier.as_ref().ok_or_else(|| {
                anyhow::anyhow!("Gear 3 endpoint not configured in .takt/takt.toml")
            }),
        }
    }

    /// Sends a structured conversation (`[system, user, assistant, user...]`) with full
    /// WO-001 §6.8 semantics: `stream: false`, `reasoning_effort: "none"` for local endpoints,
    /// one transport retry, and full token + cached-token telemetry.
    /// Safe to invoke concurrently on a shared `Arc<GearboxRouter>`.
    pub async fn send_messages(
        &self,
        gear: Gear,
        messages: &[ChatMessage],
        max_tokens: usize,
        temperature: f32,
        reasoning_override: Option<ReasoningMode>,
    ) -> Result<ModelResponse> {
        let mut last_err = None;
        for attempt in 0..2 {
            match self
                .send_messages_no_retry(gear, messages, max_tokens, temperature, reasoning_override)
                .await
            {
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    last_err = Some(e);
                    if attempt == 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                    }
                }
            }
        }
        Err(last_err.unwrap())
    }

    /// Sends one structured completion attempt without the internal transport retry, recording
    /// Gear 3 pacer usage on success. Used when concurrent callers coordinate side-by-side
    /// fallback before retrying alone (SPEC-6 §2.4).
    pub async fn send_messages_no_retry(
        &self,
        gear: Gear,
        messages: &[ChatMessage],
        max_tokens: usize,
        temperature: f32,
        reasoning_override: Option<ReasoningMode>,
    ) -> Result<ModelResponse> {
        let ep = self.endpoint_for(gear)?.clone();
        SovereignGuard::check_endpoint(&ep.endpoint, self.cfg.general.is_llm_local_only())?;

        let gear_key_name = match gear {
            Gear::G0Deterministic | Gear::G1Local => self
                .cfg
                .gear1_credential_override
                .as_deref()
                .unwrap_or("gear1_local"),
            Gear::G2FastCloud => "gear2_fast",
            Gear::G3Frontier => "gear3_frontier",
        };

        let resp = self
            .invoke_messages_once(
                &ep,
                gear_key_name,
                messages,
                max_tokens,
                temperature,
                reasoning_override,
            )
            .await?;
        if gear == Gear::G3Frontier {
            let used = resp.prompt_tokens + resp.completion_tokens;
            self.pacer.record_usage(used.max(1));
        }
        Ok(resp)
    }

    /// Streams tokens live via `on_delta` across ALL 3 supported provider families:
    /// - `ProviderKind::OpenAiCompat`: `POST /chat/completions` (`stream: true`, SSE `choices[0].delta.content`)
    /// - `ProviderKind::Anthropic`: `POST /messages` (`stream: true`, SSE `content_block_delta` / `message_start` / `message_delta`)
    /// - `ProviderKind::Gemini`: `POST /models/{model}:streamGenerateContent?alt=sse` (SSE `candidates[0].content.parts[*].text`)
    ///
    /// Returns the full assembled `ModelResponse`.
    pub async fn send_messages_streaming<F>(
        &self,
        gear: Gear,
        messages: &[ChatMessage],
        max_tokens: usize,
        temperature: f32,
        reasoning_override: Option<ReasoningMode>,
        mut on_delta: F,
    ) -> Result<ModelResponse>
    where
        F: FnMut(&str) + Send,
    {
        let ep = self.endpoint_for(gear)?.clone();
        SovereignGuard::check_endpoint(&ep.endpoint, self.cfg.general.is_llm_local_only())?;

        let gear_key_name = match gear {
            Gear::G0Deterministic | Gear::G1Local => self
                .cfg
                .gear1_credential_override
                .as_deref()
                .unwrap_or("gear1_local"),
            Gear::G2FastCloud => "gear2_fast",
            Gear::G3Frontier => "gear3_frontier",
        };
        let t0 = std::time::Instant::now();
        let is_local = SovereignGuard::is_local_url(&ep.endpoint);
        let http_client = if is_local {
            &self.local_client
        } else {
            &self.client
        };
        self.ensure_endpoint_approved(&ep, gear_key_name)?;
        let api_key = self.resolve_api_key(&ep, gear_key_name);
        let reasoning = reasoning_override.unwrap_or_else(|| ep.effective_reasoning(is_local));

        let resp = match ep.provider {
            ProviderKind::OpenAiCompat => {
                let url = format!("{}/chat/completions", ep.endpoint.trim_end_matches('/'));
                let mut body = json!({
                    "model": ep.model,
                    "stream": true,
                    "temperature": temperature,
                    "max_tokens": max_tokens,
                    "messages": messages,
                });
                match reasoning {
                    ReasoningMode::Off => {
                        body["reasoning_effort"] = json!("none");
                    }
                    ReasoningMode::On => {
                        body["reasoning_effort"] = json!("low");
                    }
                    ReasoningMode::Default => {}
                }
                let mut req = http_client.post(&url).json(&body);
                if let Some(ref key) = api_key {
                    req = req.bearer_auth(key);
                }
                let mut resp = req.send().await.with_context(|| {
                    format!("Failed connecting to streaming model endpoint {}", url)
                })?;
                if !resp.status().is_success() {
                    let st = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    bail!(
                        "Streaming endpoint {} returned HTTP {}: {}",
                        url,
                        st,
                        txt.chars().take(240).collect::<String>()
                    );
                }

                let mut content = String::new();
                let mut reasoning_content = String::new();
                let mut finish_reason = "stop".to_string();
                let mut model = ep.model.clone();
                let mut prompt_tokens = 0usize;
                let mut cached_tokens = 0usize;
                let mut completion_tokens = 0usize;
                let mut pending = String::new();

                while let Some(chunk) = resp.chunk().await? {
                    pending.push_str(&String::from_utf8_lossy(&chunk));
                    while let Some(nl) = pending.find('\n') {
                        let line = pending[..nl].trim().to_string();
                        pending.drain(..=nl);
                        let Some(data) = line.strip_prefix("data:") else {
                            continue;
                        };
                        let data = data.trim();
                        if data.is_empty() || data == "[DONE]" {
                            continue;
                        }
                        let Ok(val) = serde_json::from_str::<serde_json::Value>(data) else {
                            continue;
                        };
                        if let Some(m) = val["model"].as_str() {
                            model = m.to_string();
                        }
                        if let Some(delta) = val["choices"][0]["delta"]["content"].as_str()
                            && !delta.is_empty()
                        {
                            content.push_str(delta);
                            on_delta(delta);
                        }
                        if let Some(rdelta) =
                            val["choices"][0]["delta"]["reasoning_content"].as_str()
                            && !rdelta.is_empty()
                        {
                            reasoning_content.push_str(rdelta);
                        }
                        if let Some(fr) = val["choices"][0]["finish_reason"].as_str()
                            && !fr.is_empty()
                        {
                            finish_reason = fr.to_string();
                        }
                        if let Some(pt) = val["usage"]["prompt_tokens"].as_u64() {
                            prompt_tokens = pt as usize;
                        }
                        if let Some(ct) = val["usage"]["completion_tokens"].as_u64() {
                            completion_tokens = ct as usize;
                        }
                        if let Some(c) = val["usage"]["prompt_tokens_details"]["cached_tokens"]
                            .as_u64()
                            .or_else(|| val["timings"]["cache_n"].as_u64())
                        {
                            cached_tokens = c as usize;
                        }
                    }
                }
                let (clean_content, extracted_think) = split_inline_think_tags(&content);
                if reasoning_content.is_empty()
                    && let Some(th) = extracted_think
                {
                    reasoning_content = th;
                }
                ModelResponse {
                    content: clean_content,
                    reasoning_content: if reasoning_content.is_empty() {
                        None
                    } else {
                        Some(reasoning_content)
                    },
                    finish_reason,
                    model,
                    prompt_tokens,
                    cached_tokens,
                    completion_tokens,
                    duration_ms: t0.elapsed().as_millis(),
                }
            }
            ProviderKind::Anthropic => {
                let url = format!("{}/messages", ep.endpoint.trim_end_matches('/'));
                let key = api_key.ok_or_else(|| {
                    anyhow::anyhow!(
                        "Missing API key env {:?} for Anthropic Gear",
                        ep.api_key_env
                    )
                })?;
                let system_text: String = messages
                    .iter()
                    .filter(|m| m.role == "system")
                    .map(|m| m.content.as_str())
                    .collect::<Vec<_>>()
                    .join("\n\n");
                let non_sys: Vec<serde_json::Value> = messages
                    .iter()
                    .filter(|m| m.role != "system")
                    .map(|m| json!({"role": m.role, "content": m.content}))
                    .collect();
                let body = json!({
                    "model": ep.model,
                    "stream": true,
                    "max_tokens": max_tokens.min(8192),
                    "temperature": temperature,
                    "system": system_text,
                    "messages": non_sys
                });
                let mut resp = http_client
                    .post(&url)
                    .header("x-api-key", key)
                    .header("anthropic-version", "2023-06-01")
                    .json(&body)
                    .send()
                    .await
                    .with_context(|| {
                        format!("Failed connecting to Anthropic SSE endpoint {}", url)
                    })?;
                if !resp.status().is_success() {
                    let st = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    bail!(
                        "Anthropic streaming endpoint {} returned HTTP {}: {}",
                        url,
                        st,
                        txt.chars().take(240).collect::<String>()
                    );
                }

                let mut content = String::new();
                let mut reasoning_content = String::new();
                let mut finish_reason = "stop".to_string();
                let mut model = ep.model.clone();
                let mut prompt_tokens = 0usize;
                let mut cached_tokens = 0usize;
                let mut completion_tokens = 0usize;
                let mut pending = String::new();

                while let Some(chunk) = resp.chunk().await? {
                    pending.push_str(&String::from_utf8_lossy(&chunk));
                    while let Some(nl) = pending.find('\n') {
                        let line = pending[..nl].trim().to_string();
                        pending.drain(..=nl);
                        let Some(data) = line.strip_prefix("data:") else {
                            continue;
                        };
                        let data = data.trim();
                        if data.is_empty() || data == "[DONE]" {
                            continue;
                        }
                        let Ok(val) = serde_json::from_str::<serde_json::Value>(data) else {
                            continue;
                        };
                        match val["type"].as_str().unwrap_or("") {
                            "message_start" => {
                                if let Some(m) = val["message"]["model"].as_str() {
                                    model = m.to_string();
                                }
                                if let Some(pt) = val["message"]["usage"]["input_tokens"].as_u64() {
                                    prompt_tokens = pt as usize;
                                }
                                if let Some(ct) =
                                    val["message"]["usage"]["cache_read_input_tokens"].as_u64()
                                {
                                    cached_tokens = ct as usize;
                                }
                            }
                            "content_block_delta" => {
                                if let Some(delta) = val["delta"]["text"].as_str()
                                    && !delta.is_empty()
                                {
                                    content.push_str(delta);
                                    on_delta(delta);
                                }
                                if let Some(thinking) = val["delta"]["thinking"].as_str()
                                    && !thinking.is_empty()
                                {
                                    reasoning_content.push_str(thinking);
                                }
                            }
                            "message_delta" => {
                                if let Some(sr) = val["delta"]["stop_reason"].as_str() {
                                    finish_reason = if sr == "max_tokens" {
                                        "length".into()
                                    } else {
                                        "stop".into()
                                    };
                                }
                                if let Some(ot) = val["usage"]["output_tokens"].as_u64() {
                                    completion_tokens = ot as usize;
                                }
                            }
                            _ => {}
                        }
                    }
                }
                let (clean_content, extracted_think) = split_inline_think_tags(&content);
                if reasoning_content.is_empty()
                    && let Some(th) = extracted_think
                {
                    reasoning_content = th;
                }
                ModelResponse {
                    content: clean_content,
                    reasoning_content: if reasoning_content.is_empty() {
                        None
                    } else {
                        Some(reasoning_content)
                    },
                    finish_reason,
                    model,
                    prompt_tokens,
                    cached_tokens,
                    completion_tokens,
                    duration_ms: t0.elapsed().as_millis(),
                }
            }
            ProviderKind::Gemini => {
                let key = api_key.ok_or_else(|| {
                    anyhow::anyhow!(
                        "Missing API key for Gemini Gear (set in key store or api_key_env)"
                    )
                })?;
                let url = format!(
                    "{}/models/{}:streamGenerateContent?alt=sse",
                    ep.endpoint.trim_end_matches('/'),
                    ep.model
                );
                let system_text: String = messages
                    .iter()
                    .filter(|m| m.role == "system")
                    .map(|m| m.content.as_str())
                    .collect::<Vec<_>>()
                    .join("\n\n");
                let contents: Vec<serde_json::Value> = messages
                    .iter()
                    .filter(|m| m.role != "system")
                    .map(|m| {
                        let role = if m.role == "assistant" {
                            "model"
                        } else {
                            "user"
                        };
                        json!({"role": role, "parts": [{"text": m.content}]})
                    })
                    .collect();
                let body = json!({
                    "systemInstruction": {"parts": [{"text": system_text}]},
                    "contents": contents,
                    "generationConfig": {"temperature": temperature, "maxOutputTokens": max_tokens}
                });
                let mut resp = http_client
                    .post(&url)
                    .header("x-goog-api-key", key)
                    .json(&body)
                    .send()
                    .await
                    .with_context(|| format!("Failed connecting to Gemini SSE endpoint {}", url))?;
                if !resp.status().is_success() {
                    let st = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    bail!(
                        "Gemini streaming endpoint returned HTTP {}: {}",
                        st,
                        txt.chars().take(240).collect::<String>()
                    );
                }

                let mut content = String::new();
                let mut finish_reason = "stop".to_string();
                let mut prompt_tokens = 0usize;
                let mut cached_tokens = 0usize;
                let mut completion_tokens = 0usize;
                let mut pending = String::new();

                while let Some(chunk) = resp.chunk().await? {
                    pending.push_str(&String::from_utf8_lossy(&chunk));
                    while let Some(nl) = pending.find('\n') {
                        let line = pending[..nl].trim().to_string();
                        pending.drain(..=nl);
                        let Some(data) = line.strip_prefix("data:") else {
                            continue;
                        };
                        let data = data.trim();
                        if data.is_empty() || data == "[DONE]" {
                            continue;
                        }
                        let Ok(val) = serde_json::from_str::<serde_json::Value>(data) else {
                            continue;
                        };
                        if let Some(parts) = val["candidates"][0]["content"]["parts"].as_array() {
                            for p in parts {
                                if let Some(text) = p["text"].as_str()
                                    && !text.is_empty()
                                {
                                    content.push_str(text);
                                    on_delta(text);
                                }
                            }
                        }
                        if let Some(fr) = val["candidates"][0]["finishReason"].as_str() {
                            finish_reason = if fr == "MAX_TOKENS" {
                                "length".into()
                            } else {
                                "stop".into()
                            };
                        }
                        if let Some(pt) = val["usageMetadata"]["promptTokenCount"].as_u64() {
                            prompt_tokens = pt as usize;
                        }
                        if let Some(ct) = val["usageMetadata"]["candidatesTokenCount"].as_u64() {
                            completion_tokens = ct as usize;
                        }
                        if let Some(cc) = val["usageMetadata"]["cachedContentTokenCount"].as_u64() {
                            cached_tokens = cc as usize;
                        }
                    }
                }
                ModelResponse {
                    content,
                    reasoning_content: None,
                    finish_reason,
                    model: ep.model.clone(),
                    prompt_tokens,
                    cached_tokens,
                    completion_tokens,
                    duration_ms: t0.elapsed().as_millis(),
                }
            }
        };

        if gear == Gear::G3Frontier {
            let used = resp.prompt_tokens + resp.completion_tokens;
            self.pacer.record_usage(used.max(1));
        }
        Ok(resp)
    }

    /// Sends a prompt-cache primer (`max_tokens: 16`, WO-001 §6.7).
    pub async fn send_primer(
        &self,
        gear: Gear,
        primer_messages: &[ChatMessage],
    ) -> Result<ModelResponse> {
        self.send_messages(gear, primer_messages, 16, 0.0, Some(ReasoningMode::Off))
            .await
    }

    pub async fn propose_patch(
        &mut self,
        gear: Gear,
        original_file: &str,
        capsule: &str,
        strategy_hint: &str,
        temperature: f32,
    ) -> Result<String> {
        let ep = self.endpoint_for(gear)?.clone();
        let msgs = vec![
            ChatMessage::system(format!(
                "You are TAKT, a surgical verification-driven code synthesis engine.\n\
                 Return ONLY SEARCH/REPLACE blocks or a fenced code block. Tactical strategy: {}",
                strategy_hint
            )),
            ChatMessage::user(capsule),
        ];
        let resp = self
            .send_messages(gear, &msgs, ep.effective_max_tokens(), temperature, None)
            .await?;
        Ok(apply_model_output(original_file, &resp.content))
    }

    pub async fn propose_multi_patch(
        &mut self,
        gear: Gear,
        default_rel_path: &str,
        originals: &HashMap<String, String>,
        capsule: &str,
        strategy_hint: &str,
        temperature: f32,
    ) -> Result<Vec<FilePatch>> {
        let ep = self.endpoint_for(gear)?.clone();
        let msgs = vec![
            ChatMessage::system(format!(
                "You are TAKT, a surgical verification-driven code synthesis engine.\n\
                 Return ONLY SEARCH/REPLACE blocks (prefixed with `<<< FILE: path >>>` for multiple files). Tactical strategy: {}",
                strategy_hint
            )),
            ChatMessage::user(capsule),
        ];
        let resp = self
            .send_messages(gear, &msgs, ep.effective_max_tokens(), temperature, None)
            .await?;
        Ok(apply_multi_file_output(
            default_rel_path,
            originals,
            &resp.content,
        ))
    }

    pub async fn decompose_vibe_impulse(
        &mut self,
        impulse: &str,
        introspection: &EnvIntrospection,
    ) -> Vec<OutcomeCard> {
        let ep = self.cfg.gearbox.gear1_local.clone();
        if SovereignGuard::check_endpoint(&ep.endpoint, self.cfg.general.is_llm_local_only())
            .is_ok()
        {
            let msgs = vec![
                ChatMessage::system(
                    "Decompose the user's app/feature impulse into 3-5 verifiable outcome cards. \
                     Respond ONLY with a JSON array of objects: \
                     [{\"title\": \"...\", \"target_file\": \"...\", \"oracle_cmd\": \"...\"}]",
                ),
                ChatMessage::user(format!(
                    "Impulse: {}\nRepo introspection: {}",
                    impulse,
                    introspection.summary_line()
                )),
            ];
            if let Ok(resp) = self
                .send_messages(Gear::G1Local, &msgs, 1024, 0.2, None)
                .await
                && let Some(cards) =
                    parse_outcome_cards_json(&resp.content, &introspection.suggested_oracle)
                && !cards.is_empty()
            {
                return cards;
            }
        }

        deterministic_vibe_cards(impulse, introspection)
    }

    async fn invoke_messages_once(
        &self,
        ep: &EndpointConfig,
        gear_key_name: &str,
        messages: &[ChatMessage],
        max_tokens: usize,
        temperature: f32,
        reasoning_override: Option<ReasoningMode>,
    ) -> Result<ModelResponse> {
        let t0 = std::time::Instant::now();
        let is_local = SovereignGuard::is_local_url(&ep.endpoint);
        let http_client = if is_local {
            &self.local_client
        } else {
            &self.client
        };
        self.ensure_endpoint_approved(ep, gear_key_name)?;
        let api_key = self.resolve_api_key(ep, gear_key_name);
        let reasoning = reasoning_override.unwrap_or_else(|| ep.effective_reasoning(is_local));

        match ep.provider {
            ProviderKind::OpenAiCompat => {
                let url = format!("{}/chat/completions", ep.endpoint.trim_end_matches('/'));
                let mut body = json!({
                    "model": ep.model,
                    "stream": false,
                    "temperature": temperature,
                    "max_tokens": max_tokens,
                    "messages": messages,
                });
                match reasoning {
                    ReasoningMode::Off => {
                        body["reasoning_effort"] = json!("none");
                    }
                    ReasoningMode::On => {
                        body["reasoning_effort"] = json!("low");
                    }
                    ReasoningMode::Default => {}
                }

                let mut req = http_client.post(&url).json(&body);
                if let Some(ref key) = api_key {
                    req = req.bearer_auth(key);
                }
                let resp = req
                    .send()
                    .await
                    .with_context(|| format!("Failed connecting to model endpoint {}", url))?;
                if !resp.status().is_success() {
                    let st = resp.status();
                    let txt = resp.text().await.unwrap_or_default();
                    bail!(
                        "Model endpoint {} returned HTTP {}: {}",
                        url,
                        st,
                        txt.chars().take(240).collect::<String>()
                    );
                }
                let val: serde_json::Value = resp.json().await?;
                let choice = &val["choices"][0];
                let raw_content = choice["message"]["content"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                let (mut content, inline_think) = split_inline_think_tags(&raw_content);
                let mut reasoning_content = choice["message"]["reasoning_content"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or(inline_think);
                let mut finish_reason = choice["finish_reason"]
                    .as_str()
                    .unwrap_or("stop")
                    .to_string();
                let mut model = val["model"].as_str().unwrap_or(&ep.model).to_string();
                let mut prompt_tokens =
                    val["usage"]["prompt_tokens"].as_u64().unwrap_or(0) as usize;
                let mut completion_tokens =
                    val["usage"]["completion_tokens"].as_u64().unwrap_or(0) as usize;
                let mut cached_tokens = val["usage"]["prompt_tokens_details"]["cached_tokens"]
                    .as_u64()
                    .or_else(|| val["timings"]["cache_n"].as_u64())
                    .unwrap_or(0) as usize;

                // Empty-content safety guard: if reasoning consumed max_tokens leaving empty content,
                // retry once with `reasoning_effort = "none"` so the caller never receives a blank reply.
                if content.trim().is_empty() && reasoning != ReasoningMode::Off {
                    let mut fallback_body = body.clone();
                    fallback_body["reasoning_effort"] = json!("none");
                    let mut freq = http_client.post(&url).json(&fallback_body);
                    if let Some(ref key) = api_key {
                        freq = freq.bearer_auth(key);
                    }
                    if let Ok(fresp) = freq.send().await
                        && fresp.status().is_success()
                        && let Ok(fval) = fresp.json::<serde_json::Value>().await
                    {
                        let fc = &fval["choices"][0];
                        let fraw = fc["message"]["content"].as_str().unwrap_or_default();
                        let (fcontent, fthink) = split_inline_think_tags(fraw);
                        if !fcontent.trim().is_empty() {
                            content = fcontent;
                            if reasoning_content.is_none() {
                                reasoning_content = fthink;
                            }
                            finish_reason =
                                fc["finish_reason"].as_str().unwrap_or("stop").to_string();
                            model = fval["model"].as_str().unwrap_or(&ep.model).to_string();
                            prompt_tokens = prompt_tokens.saturating_add(
                                fval["usage"]["prompt_tokens"].as_u64().unwrap_or(0) as usize,
                            );
                            completion_tokens = completion_tokens.saturating_add(
                                fval["usage"]["completion_tokens"].as_u64().unwrap_or(0) as usize,
                            );
                            cached_tokens = cached_tokens.saturating_add(
                                fval["usage"]["prompt_tokens_details"]["cached_tokens"]
                                    .as_u64()
                                    .unwrap_or(0) as usize,
                            );
                        }
                    }
                }

                Ok(ModelResponse {
                    content,
                    reasoning_content,
                    finish_reason,
                    model,
                    prompt_tokens,
                    cached_tokens,
                    completion_tokens,
                    duration_ms: t0.elapsed().as_millis(),
                })
            }
            ProviderKind::Anthropic => {
                let url = format!("{}/messages", ep.endpoint.trim_end_matches('/'));
                let key = api_key.ok_or_else(|| {
                    anyhow::anyhow!(
                        "Missing API key env {:?} for Anthropic Gear",
                        ep.api_key_env
                    )
                })?;
                let system_text: String = messages
                    .iter()
                    .filter(|m| m.role == "system")
                    .map(|m| m.content.as_str())
                    .collect::<Vec<_>>()
                    .join("\n\n");
                let non_sys: Vec<serde_json::Value> = messages
                    .iter()
                    .filter(|m| m.role != "system")
                    .map(|m| json!({"role": m.role, "content": m.content}))
                    .collect();
                let body = json!({
                    "model": ep.model,
                    "max_tokens": max_tokens.min(8192),
                    "temperature": temperature,
                    "system": system_text,
                    "messages": non_sys
                });
                let resp = http_client
                    .post(&url)
                    .header("x-api-key", key)
                    .header("anthropic-version", "2023-06-01")
                    .json(&body)
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    bail!("Anthropic endpoint {} returned HTTP {}", url, resp.status());
                }
                let val: serde_json::Value = resp.json().await?;
                let content = val["content"]
                    .as_array()
                    .and_then(|arr| arr.first())
                    .and_then(|c| c["text"].as_str())
                    .unwrap_or_default()
                    .to_string();
                let finish_reason = val["stop_reason"]
                    .as_str()
                    .map(|r| if r == "max_tokens" { "length" } else { "stop" })
                    .unwrap_or("stop")
                    .to_string();
                Ok(ModelResponse {
                    content,
                    reasoning_content: None,
                    finish_reason,
                    model: val["model"].as_str().unwrap_or(&ep.model).to_string(),
                    prompt_tokens: val["usage"]["input_tokens"].as_u64().unwrap_or(0) as usize,
                    cached_tokens: val["usage"]["cache_read_input_tokens"]
                        .as_u64()
                        .unwrap_or(0) as usize,
                    completion_tokens: val["usage"]["output_tokens"].as_u64().unwrap_or(0) as usize,
                    duration_ms: t0.elapsed().as_millis(),
                })
            }
            ProviderKind::Gemini => {
                let key = api_key.ok_or_else(|| {
                    anyhow::anyhow!(
                        "Missing API key for Gemini Gear (set in key store or api_key_env)"
                    )
                })?;
                let url = format!(
                    "{}/models/{}:generateContent",
                    ep.endpoint.trim_end_matches('/'),
                    ep.model
                );
                let system_text: String = messages
                    .iter()
                    .filter(|m| m.role == "system")
                    .map(|m| m.content.as_str())
                    .collect::<Vec<_>>()
                    .join("\n\n");
                let contents: Vec<serde_json::Value> = messages
                    .iter()
                    .filter(|m| m.role != "system")
                    .map(|m| {
                        let role = if m.role == "assistant" {
                            "model"
                        } else {
                            "user"
                        };
                        json!({"role": role, "parts": [{"text": m.content}]})
                    })
                    .collect();
                let body = json!({
                    "systemInstruction": {"parts": [{"text": system_text}]},
                    "contents": contents,
                    "generationConfig": {"temperature": temperature, "maxOutputTokens": max_tokens}
                });
                let resp = http_client
                    .post(&url)
                    .header("x-goog-api-key", key)
                    .json(&body)
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    bail!("Gemini endpoint returned HTTP {}", resp.status());
                }
                let val: serde_json::Value = resp.json().await?;
                let content = val["candidates"][0]["content"]["parts"][0]["text"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                let finish_reason = match val["candidates"][0]["finishReason"].as_str() {
                    Some("MAX_TOKENS") => "length",
                    _ => "stop",
                }
                .to_string();
                Ok(ModelResponse {
                    content,
                    reasoning_content: None,
                    finish_reason,
                    model: ep.model.clone(),
                    prompt_tokens: val["usageMetadata"]["promptTokenCount"]
                        .as_u64()
                        .unwrap_or(0) as usize,
                    cached_tokens: val["usageMetadata"]["cachedContentTokenCount"]
                        .as_u64()
                        .unwrap_or(0) as usize,
                    completion_tokens: val["usageMetadata"]["candidatesTokenCount"]
                        .as_u64()
                        .unwrap_or(0) as usize,
                    duration_ms: t0.elapsed().as_millis(),
                })
            }
        }
    }
}

/// Strips inline `<think>...</think>` blocks emitted by reasoning models into `content`,
/// returning `(cleaned_content, extracted_reasoning)`.
fn split_inline_think_tags(raw: &str) -> (String, Option<String>) {
    if !raw.contains("<think>") {
        return (raw.to_string(), None);
    }
    let mut cleaned = String::with_capacity(raw.len());
    let mut thoughts = Vec::new();
    let mut rest = raw;
    while let Some(start) = rest.find("<think>") {
        cleaned.push_str(&rest[..start]);
        let after = &rest[start + "<think>".len()..];
        if let Some(end) = after.find("</think>") {
            let t = after[..end].trim();
            if !t.is_empty() {
                thoughts.push(t.to_string());
            }
            rest = &after[end + "</think>".len()..];
        } else {
            let t = after.trim();
            if !t.is_empty() {
                thoughts.push(t.to_string());
            }
            rest = "";
            break;
        }
    }
    cleaned.push_str(rest);
    let reasoning = if thoughts.is_empty() {
        None
    } else {
        Some(thoughts.join("\n"))
    };
    (cleaned.trim().to_string(), reasoning)
}

/// Formats `takt model list` output: gears, assigned build roles, and whether a key is set
/// (never printing the key itself, SPEC §6).
pub fn format_model_list(cfg: &TaktConfig, store: &dyn KeyStore) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "sovereign: {} | keystore: {} ({})\n",
        if cfg.general.sovereign { "on" } else { "off" },
        store.backend_name(),
        if store.is_available() {
            "available"
        } else {
            "unavailable; use api_key_env"
        }
    ));
    let gears: [(&str, Option<&EndpointConfig>); 3] = [
        ("gear1_local", Some(&cfg.gearbox.gear1_local)),
        ("gear2_fast", cfg.gearbox.gear2_fast.as_ref()),
        ("gear3_frontier", cfg.gearbox.gear3_frontier.as_ref()),
    ];
    for (name, ep_opt) in gears {
        let mut roles = Vec::new();
        if cfg.build.analyst == name {
            roles.push("analyst");
        }
        if cfg.build.builder == name {
            roles.push("builder");
        }
        let roles_str = if roles.is_empty() {
            "-".to_string()
        } else {
            roles.join(",")
        };
        let key_env = ep_opt.and_then(|e| e.api_key_env.as_deref());
        let key_lbl = match key_source(name, key_env, store) {
            Some("store") => "set (store)".to_string(),
            Some("env") => format!("set (env:{})", key_env.unwrap_or("")),
            _ => "not set".to_string(),
        };
        match ep_opt {
            Some(ep) => {
                out.push_str(&format!(
                    "  {name:<15} roles={roles_str:<16} provider={:<14} model={:<24} endpoint={} key={key_lbl}\n",
                    provider_label(ep.provider),
                    ep.model,
                    ep.endpoint
                ));
            }
            None => {
                out.push_str(&format!(
                    "  {name:<15} roles={roles_str:<16} (not configured) key={key_lbl}\n"
                ));
            }
        }
    }
    out
}

fn provider_label(p: ProviderKind) -> &'static str {
    match p {
        ProviderKind::OpenAiCompat => "open_ai_compat",
        ProviderKind::Anthropic => "anthropic",
        ProviderKind::Gemini => "gemini",
    }
}

fn parse_outcome_cards_json(raw: &str, default_oracle: &str) -> Option<Vec<OutcomeCard>> {
    let start = raw.find('[')?;
    let end = raw.rfind(']')?;
    let slice = &raw[start..=end];
    let items: Vec<serde_json::Value> = serde_json::from_str(slice).ok()?;
    let mut cards = Vec::new();
    for (idx, item) in items.into_iter().take(6).enumerate() {
        let title = item["title"].as_str()?.trim().to_string();
        let target = item["target_file"]
            .as_str()
            .unwrap_or("src/main.rs")
            .to_string();
        let oracle = item["oracle_cmd"]
            .as_str()
            .unwrap_or(default_oracle)
            .to_string();
        cards.push(OutcomeCard {
            id: format!("card-{}", idx + 1),
            title,
            target_file: target,
            oracle_cmd: oracle,
            status: OutcomeStatus::Pending,
            ticks: 0,
            preview_ports: Vec::new(),
            checkpoint_sha: None,
        });
    }
    Some(cards)
}

fn deterministic_vibe_cards(impulse: &str, info: &EnvIntrospection) -> Vec<OutcomeCard> {
    let default_target = match info.project_kind {
        takt_core::ProjectKind::Rust => "src/lib.rs",
        takt_core::ProjectKind::TypeScript => "src/index.ts",
        takt_core::ProjectKind::JavaScript => "src/index.js",
        takt_core::ProjectKind::Python => "app.py",
        takt_core::ProjectKind::Go => "main.go",
        _ => "src/main.rs",
    };

    let clauses: Vec<String> = impulse
        .split([',', ';', '.'])
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() >= 4)
        .take(4)
        .collect();

    if clauses.len() >= 2 {
        clauses
            .into_iter()
            .enumerate()
            .map(|(i, c)| OutcomeCard {
                id: format!("card-{}", i + 1),
                title: c,
                target_file: default_target.to_string(),
                oracle_cmd: info.suggested_oracle.clone(),
                status: OutcomeStatus::Pending,
                ticks: 0,
                preview_ports: vec![3001 + i as u16],
                checkpoint_sha: None,
            })
            .collect()
    } else {
        vec![
            OutcomeCard {
                id: "card-1".into(),
                title: format!("Core behavior: {}", impulse.trim()),
                target_file: default_target.into(),
                oracle_cmd: info.suggested_oracle.clone(),
                status: OutcomeStatus::Pending,
                ticks: 0,
                preview_ports: vec![3001],
                checkpoint_sha: None,
            },
            OutcomeCard {
                id: "card-2".into(),
                title: "Edge cases, error resilience & regression tests".into(),
                target_file: default_target.into(),
                oracle_cmd: info.suggested_oracle.clone(),
                status: OutcomeStatus::Pending,
                ticks: 0,
                preview_ports: vec![],
                checkpoint_sha: None,
            },
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gearbox_escalates_on_thrash_and_respects_sovereign_lock() {
        let mut cfg = TaktConfig::default();
        cfg.general.sovereign = false;
        cfg.gearbox.gear3_frontier = Some(EndpointConfig {
            provider: ProviderKind::OpenAiCompat,
            endpoint: "https://api.openai.com/v1".into(),
            model: "gpt-5".into(),
            api_key_env: None,
            window_budget_tokens: Some(100_000),
            window_hours: Some(5),
            reasoning: None,
            max_tokens: None,
            context_length: None,
            temperature: None,
        });

        let mut router = GearboxRouter::new(cfg.clone());
        let d1 = router.select_gear(Some("hashA"), false, 3);
        assert_eq!(d1.gear, Gear::G1Local);
        let d2 = router.select_gear(Some("hashA"), false, 3);
        assert_eq!(d2.gear, Gear::G3Frontier);

        cfg.general.sovereign = true;
        let mut sov_router = GearboxRouter::new(cfg);
        let _ = sov_router.select_gear(Some("hashA"), false, 3);
        let d_sov = sov_router.select_gear(Some("hashA"), false, 3);
        assert_eq!(d_sov.gear, Gear::G1Local);
        assert_eq!(d_sov.parallel_races, 3);
    }

    #[test]
    fn gearbox_router_is_send_and_sync_for_shared_concurrent_use() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<GearboxRouter>();
    }

    #[tokio::test]
    async fn native_sse_streaming_works_for_openai_anthropic_and_gemini() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        async fn spawn_mock_sse(sse_body: &'static str) -> String {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                if let Ok((mut s, _)) = listener.accept().await {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{sse_body}"
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                }
            });
            format!("http://127.0.0.1:{port}")
        }

        // 1. OpenAI-compatible SSE
        let oai_url = spawn_mock_sse(
            "data: {\"model\":\"mock-oai\",\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\n\
             data: {\"model\":\"mock-oai\",\"choices\":[{\"delta\":{\"content\":\"TAKT!\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":2}}\n\n\
             data: [DONE]\n\n",
        )
        .await;
        let mut cfg = TaktConfig::default();
        cfg.gearbox.gear1_local = EndpointConfig {
            provider: ProviderKind::OpenAiCompat,
            endpoint: oai_url,
            model: "mock-oai".into(),
            api_key_env: None,
            window_budget_tokens: None,
            window_hours: None,
            reasoning: None,
            max_tokens: None,
            context_length: None,
            temperature: None,
        };
        let router = GearboxRouter::new(cfg);
        let mut deltas = Vec::new();
        let res = router
            .send_messages_streaming(
                Gear::G1Local,
                &[ChatMessage::user("hi")],
                64,
                0.0,
                None,
                |d| deltas.push(d.to_string()),
            )
            .await
            .unwrap();
        assert_eq!(res.content, "Hello TAKT!");
        assert_eq!(deltas, vec!["Hello ", "TAKT!"]);

        // 2. Native Anthropic SSE
        let ant_url = spawn_mock_sse(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-mock\",\"usage\":{\"input_tokens\":14}}}\n\n\
             event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Claude \"}}\n\n\
             event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"streamed\"}}\n\n\
             event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":5}}\n\n",
        )
        .await;
        let store = Arc::new(takt_sec::MemoryKeyStore::new());
        store.set_key("gear1_local", "test-ant-key").unwrap();
        let mut cfg2 = TaktConfig::default();
        cfg2.gearbox.gear1_local.provider = ProviderKind::Anthropic;
        cfg2.gearbox.gear1_local.endpoint = ant_url;
        cfg2.gearbox.gear1_local.model = "claude-mock".into();
        let router2 = GearboxRouter::new(cfg2).with_key_store(store.clone());
        let mut ant_deltas = Vec::new();
        let res2 = router2
            .send_messages_streaming(
                Gear::G1Local,
                &[ChatMessage::user("hi")],
                64,
                0.0,
                None,
                |d| ant_deltas.push(d.to_string()),
            )
            .await
            .unwrap();
        assert_eq!(res2.content, "Claude streamed");
        assert_eq!(ant_deltas, vec!["Claude ", "streamed"]);
        assert_eq!(res2.prompt_tokens, 14);
        assert_eq!(res2.completion_tokens, 5);

        // 3. Native Gemini SSE
        let gem_url = spawn_mock_sse(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Gemini \"}]}}]}\n\n\
             data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"live!\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":9,\"candidatesTokenCount\":4}}\n\n",
        )
        .await;
        let mut cfg3 = TaktConfig::default();
        cfg3.gearbox.gear1_local.provider = ProviderKind::Gemini;
        cfg3.gearbox.gear1_local.endpoint = gem_url;
        cfg3.gearbox.gear1_local.model = "gemini-mock".into();
        let router3 = GearboxRouter::new(cfg3).with_key_store(store);
        let mut gem_deltas = Vec::new();
        let res3 = router3
            .send_messages_streaming(
                Gear::G1Local,
                &[ChatMessage::user("hi")],
                64,
                0.0,
                None,
                |d| gem_deltas.push(d.to_string()),
            )
            .await
            .unwrap();
        assert_eq!(res3.content, "Gemini live!");
        assert_eq!(gem_deltas, vec!["Gemini ", "live!"]);
        assert_eq!(res3.prompt_tokens, 9);
        assert_eq!(res3.completion_tokens, 4);
    }
}
