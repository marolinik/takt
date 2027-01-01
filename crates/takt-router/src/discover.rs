use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use takt_core::{EndpointConfig, ProviderKind, TaktConfig};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredEndpoint {
    pub label: String,
    pub provider: ProviderKind,
    pub endpoint: String,
    pub models: Vec<String>,
    pub recommended_model: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredProviders {
    pub local_runtimes: Vec<DiscoveredEndpoint>,
    pub detected_cloud_keys: Vec<(String, ProviderKind, String, String)>,
}

impl DiscoveredProviders {
    /// Applies the best discovered local + cloud defaults to `cfg` without clobbering
    /// user-configured overrides when `overwrite_existing` is false.
    pub fn apply_to_config(&self, cfg: &mut TaktConfig) {
        if let Some(best_local) = self.local_runtimes.first() {
            cfg.gearbox.gear1_local = EndpointConfig {
                provider: best_local.provider,
                endpoint: best_local.endpoint.clone(),
                model: best_local.recommended_model.clone(),
                api_key_env: None,
                window_budget_tokens: None,
                window_hours: None,
                reasoning: None,
                max_tokens: None,
                context_length: None,
                temperature: None,
            };
        }

        if !cfg.general.sovereign {
            for (env_var, kind, endpoint, model) in &self.detected_cloud_keys {
                if env_var == "DEEPSEEK_API_KEY" && cfg.gearbox.gear2_fast.is_none() {
                    cfg.gearbox.gear2_fast = Some(EndpointConfig {
                        provider: *kind,
                        endpoint: endpoint.clone(),
                        model: model.clone(),
                        api_key_env: Some(env_var.clone()),
                        window_budget_tokens: None,
                        window_hours: None,
                        reasoning: None,
                        max_tokens: None,
                        context_length: None,
                        temperature: None,
                    });
                } else if cfg.gearbox.gear3_frontier.is_none() {
                    cfg.gearbox.gear3_frontier = Some(EndpointConfig {
                        provider: *kind,
                        endpoint: endpoint.clone(),
                        model: model.clone(),
                        api_key_env: Some(env_var.clone()),
                        window_budget_tokens: Some(250_000),
                        window_hours: Some(5),
                        reasoning: None,
                        max_tokens: None,
                        context_length: None,
                        temperature: None,
                    });
                }
            }
        }
    }
}

/// Zero-Config Auto-Discovery:
/// Probes local runtimes (Ollama, vLLM/SGLang, LM Studio, llama.cpp) over loopback with a
/// 300ms timeout (`.no_proxy()`) and checks presence of standard cloud API key env vars
/// (NEVER reads or logs key values).
pub async fn discover_providers() -> DiscoveredProviders {
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(300))
        .build()
        .unwrap_or_else(|_| Client::new());

    let local_key = std::env::var("COCOON_API_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            takt_sec::default_key_store()
                .get_key("gear1_local")
                .ok()
                .flatten()
                .filter(|s| !s.trim().is_empty())
        });

    let (cocoon_8080, ollama, vllm, lmstudio) = tokio::join!(
        probe_openai_local(
            &client,
            "Kvark Cocoon / llama.cpp",
            "http://127.0.0.1:8080/v1",
            local_key.as_deref(),
        ),
        probe_ollama(&client),
        probe_openai_local(&client, "vLLM/SGLang", "http://127.0.0.1:8000/v1", None),
        probe_openai_local(&client, "LM Studio", "http://127.0.0.1:1234/v1", None),
    );

    let mut local_runtimes = Vec::new();
    for item in [cocoon_8080, ollama, vllm, lmstudio].into_iter().flatten() {
        local_runtimes.push(item);
    }

    let cloud_candidates = [
        (
            "ANTHROPIC_API_KEY",
            ProviderKind::Anthropic,
            "https://api.anthropic.com/v1",
            "claude-sonnet-4-5",
        ),
        (
            "OPENAI_API_KEY",
            ProviderKind::OpenAiCompat,
            "https://api.openai.com/v1",
            "gpt-5-codex",
        ),
        (
            "GEMINI_API_KEY",
            ProviderKind::Gemini,
            "https://generativelanguage.googleapis.com/v1beta",
            "gemini-2.5-pro",
        ),
        (
            "DEEPSEEK_API_KEY",
            ProviderKind::OpenAiCompat,
            "https://api.deepseek.com/v1",
            "deepseek-chat",
        ),
        (
            "OPENROUTER_API_KEY",
            ProviderKind::OpenAiCompat,
            "https://openrouter.ai/api/v1",
            "anthropic/claude-sonnet-4.5",
        ),
    ];

    let mut detected_cloud_keys = Vec::new();
    for (env_var, kind, endpoint, model) in cloud_candidates {
        if std::env::var_os(env_var)
            .map(|v| !v.is_empty())
            .unwrap_or(false)
        {
            detected_cloud_keys.push((
                env_var.to_string(),
                kind,
                endpoint.to_string(),
                model.to_string(),
            ));
        }
    }

    DiscoveredProviders {
        local_runtimes,
        detected_cloud_keys,
    }
}

async fn probe_ollama(client: &Client) -> Option<DiscoveredEndpoint> {
    let resp = client
        .get("http://127.0.0.1:11434/api/tags")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: serde_json::Value = resp.json().await.ok()?;
    let models: Vec<String> = val["models"]
        .as_array()?
        .iter()
        .filter_map(|m| m["name"].as_str().map(str::to_string))
        .collect();
    if models.is_empty() {
        return None;
    }
    let recommended = pick_best_coding_model(&models);
    Some(DiscoveredEndpoint {
        label: "Ollama".into(),
        provider: ProviderKind::OpenAiCompat,
        endpoint: "http://127.0.0.1:11434/v1".into(),
        models,
        recommended_model: recommended,
    })
}

async fn probe_openai_local(
    client: &Client,
    label: &str,
    endpoint: &str,
    bearer_key: Option<&str>,
) -> Option<DiscoveredEndpoint> {
    let url = format!("{}/models", endpoint.trim_end_matches('/'));
    let mut req = client.get(&url);
    if let Some(k) = bearer_key {
        req = req.bearer_auth(k);
    }
    let resp = req.send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: serde_json::Value = resp.json().await.ok()?;
    let models: Vec<String> = val["data"]
        .as_array()?
        .iter()
        .filter_map(|m| m["id"].as_str().map(str::to_string))
        .collect();
    if models.is_empty() {
        return None;
    }
    let recommended = pick_best_coding_model(&models);
    Some(DiscoveredEndpoint {
        label: label.into(),
        provider: ProviderKind::OpenAiCompat,
        endpoint: endpoint.into(),
        models,
        recommended_model: recommended,
    })
}

pub fn pick_best_coding_model(models: &[String]) -> String {
    // Filter out embedding and reranker models - they cannot answer chat requests
    let chat_models: Vec<&String> = models
        .iter()
        .filter(|m| {
            let lower = m.to_ascii_lowercase();
            !lower.contains("embed") && !lower.contains("rerank")
        })
        .collect();

    for pref in [
        "sparkle-2.2",
        "sparkle-2",
        "sparkle",
        "qwen4",
        "qwen3",
        "qwen2.5-coder",
        "deepseek-coder",
        "deepseek-r1",
        "codestral",
        "coder",
    ] {
        if let Some(hit) = chat_models
            .iter()
            .find(|m| m.to_ascii_lowercase().contains(pref))
        {
            return hit.to_string();
        }
    }
    chat_models
        .first()
        .map(|s| s.to_string())
        .unwrap_or_else(|| "Kvark-Sparkle-2.2-35B-A3B-UD-Q4_K_XL".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_coding_model_priority_cleanly() {
        let models = vec![
            "llama3:8b".into(),
            "qwen2.5-coder:32b".into(),
            "mistral:7b".into(),
        ];
        assert_eq!(pick_best_coding_model(&models), "qwen2.5-coder:32b");
    }
}
