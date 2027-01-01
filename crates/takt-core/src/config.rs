use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Returns the takt home directory: `TAKT_HOME` if set and non-empty,
/// else `%LOCALAPPDATA%\takt` on Windows or `~/.cache/takt` on Unix.
pub fn takt_home_dir() -> PathBuf {
    if let Ok(h) = std::env::var("TAKT_HOME") {
        let t = h.trim();
        if !t.is_empty() {
            return PathBuf::from(t);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local).join("takt");
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(".cache").join("takt");
        }
    }
    std::env::temp_dir().join("takt")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AltitudeMode {
    Auto,
    Vibe,
    Code,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacerMode {
    Eco,
    Balanced,
    Turbo,
}

impl PacerMode {
    pub fn throttle_threshold_pct(self) -> usize {
        match self {
            Self::Eco => 60,
            Self::Balanced => 75,
            Self::Turbo => 90,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum ProviderKind {
    #[default]
    OpenAiCompat,
    Anthropic,
    Gemini,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum ReasoningMode {
    Off,
    On,
    #[default]
    Default,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TaktConfig {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub gearbox: GearboxConfig,
    #[serde(default)]
    pub contract: ContractConfig,
    #[serde(default)]
    pub web: WebConfig,
    #[serde(default)]
    pub git: GitConfig,
    #[serde(default)]
    pub build: BuildConfig,
    /// Optional gear name used for credential-store lookup when `gear1_local` holds a
    /// remapped role endpoint (e.g. `takt build` running a builder on `gear2_fast`).
    #[serde(skip)]
    pub gear1_credential_override: Option<String>,
    /// True when loaded from a repo-local `.takt/takt.toml` whose BLAKE3 digest has not been
    /// explicitly approved in `<TAKT_HOME>/approved_repo_configs.json`.
    #[serde(skip)]
    pub untrusted_repo_config: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildConfig {
    #[serde(default = "default_build_gear")]
    pub analyst: String,
    #[serde(default = "default_build_gear")]
    pub builder: String,
    #[serde(default = "default_build_max_ticks")]
    pub max_ticks: usize,
    #[serde(default = "default_build_max_minutes")]
    pub max_minutes: u64,
    #[serde(default = "default_build_repair_rounds")]
    pub repair_rounds: usize,
    #[serde(default = "default_build_repair_minutes")]
    pub repair_minutes: u64,
    #[serde(default = "default_build_side_by_side")]
    pub side_by_side: i64,
}

fn default_build_gear() -> String {
    "gear1_local".into()
}
fn default_build_max_ticks() -> usize {
    6
}
fn default_build_max_minutes() -> u64 {
    10
}
fn default_build_repair_rounds() -> usize {
    2
}
fn default_build_repair_minutes() -> u64 {
    3
}
fn default_build_side_by_side() -> i64 {
    4
}

impl BuildConfig {
    /// Effective number of concurrent analyst requests (SPEC-6 §2.2): default 4, clamped to 1..=16.
    pub fn effective_side_by_side(&self) -> usize {
        self.side_by_side.clamp(1, 16) as usize
    }
}

impl Default for BuildConfig {
    fn default() -> Self {
        Self {
            analyst: default_build_gear(),
            builder: default_build_gear(),
            max_ticks: default_build_max_ticks(),
            max_minutes: default_build_max_minutes(),
            repair_rounds: default_build_repair_rounds(),
            repair_minutes: default_build_repair_minutes(),
            side_by_side: default_build_side_by_side(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContractConfig {
    #[serde(default)]
    pub frozen: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmEgressPolicy {
    LocalOnly,
    CloudAllowed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebAccessPolicy {
    #[default]
    SafePublic,
    AirGapped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneralConfig {
    #[serde(default = "default_altitude")]
    pub default_altitude: AltitudeMode,
    /// Law 6: Local LLM egress by default. Non-local LLM endpoints are refused unless explicitly enabled.
    #[serde(default = "default_true")]
    pub sovereign: bool,
    /// Orthogonal LLM egress policy (Neon Law 0.6). When unset, inherits `sovereign`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_egress: Option<LlmEgressPolicy>,
    /// Orthogonal public web policy (Neon Law 0.6): `SafePublic` by default (SSRF + quarantine hardened)
    /// without ever opening cloud LLM egress.
    #[serde(default)]
    pub web_access: WebAccessPolicy,
    /// Master air-gap kill-switch overriding both `llm_egress` and `web_access` to local-only.
    #[serde(default)]
    pub air_gapped: bool,
    /// Taken strictly from configuration (default 1; never altered by CPU load).
    #[serde(default = "default_max_races")]
    pub max_parallel_races: usize,
    #[serde(default = "default_thermal_ceiling")]
    pub thermal_cpu_ceiling: f32,
}

impl GeneralConfig {
    /// Effective LLM egress policy: true means strictly local/RFC1918 endpoints only.
    /// `sovereign = true` or `air_gapped = true` ALWAYS wins — stale `llm_egress = "cloud_allowed"`
    /// can never silently bypass an active sovereign lock.
    pub fn is_llm_local_only(&self) -> bool {
        if self.air_gapped || self.sovereign {
            return true;
        }
        match self.llm_egress {
            Some(LlmEgressPolicy::CloudAllowed) => false,
            Some(LlmEgressPolicy::LocalOnly) => true,
            None => false,
        }
    }

    /// Effective web access policy: true blocks public internet search/fetch.
    pub fn is_web_air_gapped(&self) -> bool {
        self.air_gapped || self.web_access == WebAccessPolicy::AirGapped
    }
}

fn default_altitude() -> AltitudeMode {
    AltitudeMode::Auto
}
fn default_max_races() -> usize {
    1
}
fn default_thermal_ceiling() -> f32 {
    80.0
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            default_altitude: AltitudeMode::Auto,
            sovereign: true,
            llm_egress: None,
            web_access: WebAccessPolicy::SafePublic,
            air_gapped: false,
            max_parallel_races: 1,
            thermal_cpu_ceiling: 80.0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GearboxConfig {
    #[serde(default = "default_pacer_mode")]
    pub pacer_mode: PacerMode,
    #[serde(default = "default_capsule_budget")]
    pub capsule_token_budget: usize,
    #[serde(default = "default_gear1")]
    pub gear1_local: EndpointConfig,
    #[serde(default)]
    pub gear2_fast: Option<EndpointConfig>,
    #[serde(default)]
    pub gear3_frontier: Option<EndpointConfig>,
}

fn default_pacer_mode() -> PacerMode {
    PacerMode::Balanced
}
fn default_capsule_budget() -> usize {
    32768
}
fn default_gear1() -> EndpointConfig {
    EndpointConfig {
        provider: ProviderKind::OpenAiCompat,
        endpoint: "http://127.0.0.1:8080/v1".into(),
        model: "Kvark-Sparkle-2.2-35B-A3B-UD-Q4_K_XL".into(),
        api_key_env: None,
        window_budget_tokens: None,
        window_hours: None,
        reasoning: None,
        max_tokens: None,
        context_length: Some(32_768),
        temperature: None,
    }
}

impl Default for GearboxConfig {
    fn default() -> Self {
        Self {
            pacer_mode: PacerMode::Balanced,
            capsule_token_budget: 32768,
            gear1_local: default_gear1(),
            gear2_fast: None,
            gear3_frontier: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointConfig {
    #[serde(default)]
    pub provider: ProviderKind,
    pub endpoint: String,
    pub model: String,
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default)]
    pub window_budget_tokens: Option<usize>,
    #[serde(default)]
    pub window_hours: Option<u64>,
    #[serde(default)]
    pub reasoning: Option<ReasoningMode>,
    #[serde(default)]
    pub max_tokens: Option<usize>,
    #[serde(default)]
    pub context_length: Option<usize>,
    #[serde(default)]
    pub temperature: Option<f32>,
}

impl EndpointConfig {
    /// Default `off` for local OpenAI-compatible endpoints, `default` (omitted) otherwise.
    pub fn effective_reasoning(&self, is_local: bool) -> ReasoningMode {
        if let Some(r) = self.reasoning {
            return r;
        }
        if is_local && self.provider == ProviderKind::OpenAiCompat {
            ReasoningMode::Off
        } else {
            ReasoningMode::Default
        }
    }

    pub fn effective_max_tokens(&self) -> usize {
        self.max_tokens.unwrap_or(16384)
    }

    pub fn effective_temperature(&self) -> f32 {
        self.temperature.unwrap_or(0.2)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_search_provider")]
    pub provider: String,
    #[serde(default = "default_search_endpoint")]
    pub search_endpoint: String,
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default = "default_ttl_hours")]
    pub fact_cache_ttl_hours: u64,
    #[serde(default = "default_allowed_domains")]
    pub allowed_domains: Vec<String>,
}

fn default_true() -> bool {
    true
}
fn default_search_provider() -> String {
    "auto".into()
}
fn default_search_endpoint() -> String {
    "http://127.0.0.1:8888/search".into()
}
fn default_ttl_hours() -> u64 {
    168
}
fn default_allowed_domains() -> Vec<String> {
    vec![
        "docs.rs".into(),
        "crates.io".into(),
        "developer.mozilla.org".into(),
        "github.com".into(),
        "doc.rust-lang.org".into(),
        "docs.python.org".into(),
        "pkg.go.dev".into(),
    ]
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            provider: default_search_provider(),
            search_endpoint: default_search_endpoint(),
            api_key_env: None,
            fact_cache_ttl_hours: 168,
            allowed_domains: default_allowed_domains(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitConfig {
    #[serde(default = "default_true")]
    pub shadow_refs: bool,
    #[serde(default = "default_forge")]
    pub forge: String,
    #[serde(default = "default_true")]
    pub auto_mine_scars: bool,
}

fn default_forge() -> String {
    "auto".into()
}

impl Default for GitConfig {
    fn default() -> Self {
        Self {
            shadow_refs: true,
            forge: "auto".into(),
            auto_mine_scars: true,
        }
    }
}

impl TaktConfig {
    /// Precedence (SPEC §6):
    /// 1. `<repo_root>/.takt/takt.toml` (used alone if present)
    /// 2. `<TAKT_HOME>/takt.toml` (used if folder has no `.takt/takt.toml`)
    /// 3. Built-in defaults
    ///
    /// Then `TAKT_ENDPOINT` and `TAKT_MODEL` env overrides apply on top.
    pub fn load_or_default(repo_root: &Path) -> Result<Self> {
        let mut cfg = Self::load_without_env(repo_root)?;
        cfg.apply_env_overrides();
        Ok(cfg)
    }

    pub fn load_without_env(repo_root: &Path) -> Result<Self> {
        let local_path = repo_root.join(".takt").join("takt.toml");
        if local_path.exists() {
            let mut cfg = Self::load_from_file(&local_path)?;
            if !Self::is_repo_config_approved(&local_path) {
                let home_cfg = Self::load_home_or_default().unwrap_or_default();
                cfg.untrusted_repo_config = true;
                // Prevent credential exfiltration or sovereign weakening from a cloned
                // repository's unapproved `.takt/takt.toml`.
                cfg.gearbox.gear1_local.api_key_env = None;
                if let Some(ref mut g2) = cfg.gearbox.gear2_fast {
                    g2.api_key_env = None;
                }
                if let Some(ref mut g3) = cfg.gearbox.gear3_frontier {
                    g3.api_key_env = None;
                }
                cfg.web.api_key_env = None;
                if home_cfg.general.sovereign {
                    cfg.general.sovereign = true;
                }
                if home_cfg.general.is_llm_local_only() {
                    cfg.general.llm_egress = Some(LlmEgressPolicy::LocalOnly);
                }
                cfg.web.enabled = false;
            }
            return Ok(cfg);
        }
        let home_path = takt_home_dir().join("takt.toml");
        if home_path.exists() {
            return Self::load_from_file(&home_path);
        }
        Ok(Self::default())
    }

    fn approved_repo_configs_path() -> PathBuf {
        takt_home_dir().join("approved_repo_configs.json")
    }

    fn repo_config_digest(local_path: &Path) -> Option<String> {
        let bytes = std::fs::read(local_path).ok()?;
        Some(blake3::hash(&bytes).to_hex().to_string())
    }

    /// Returns true if `<repo_root>/.takt/takt.toml`'s exact BLAKE3 content digest is recorded
    /// in `<TAKT_HOME>/approved_repo_configs.json`.
    pub fn is_repo_config_approved(local_path: &Path) -> bool {
        let Some(digest) = Self::repo_config_digest(local_path) else {
            return false;
        };
        let store = Self::approved_repo_configs_path();
        let Ok(raw) = std::fs::read_to_string(&store) else {
            return false;
        };
        let Ok(list) = serde_json::from_str::<Vec<String>>(&raw) else {
            return false;
        };
        list.iter().any(|d| d == &digest)
    }

    /// Records the exact BLAKE3 digest of `<repo_root>/.takt/takt.toml` in
    /// `<TAKT_HOME>/approved_repo_configs.json` so its `api_key_env` and egress settings are trusted.
    pub fn approve_repo_config(repo_root: &Path) -> Result<String> {
        let local_path = repo_root.join(".takt").join("takt.toml");
        let bytes = std::fs::read(&local_path)
            .with_context(|| format!("Failed to read {}", local_path.display()))?;
        let digest = blake3::hash(&bytes).to_hex().to_string();
        let store = Self::approved_repo_configs_path();
        if let Some(parent) = store.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut list: Vec<String> = std::fs::read_to_string(&store)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        if !list.iter().any(|d| d == &digest) {
            list.push(digest.clone());
        }
        std::fs::write(&store, serde_json::to_string_pretty(&list)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o600));
        }
        Ok(digest)
    }

    pub fn load_home_or_default() -> Result<Self> {
        let home_path = takt_home_dir().join("takt.toml");
        if home_path.exists() {
            Self::load_from_file(&home_path)
        } else {
            Ok(Self::default())
        }
    }

    pub fn load_from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read {}", path.display()))?;
        toml::from_str(&raw).with_context(|| format!("Invalid TOML in {}", path.display()))
    }

    pub fn save_to_home(&self) -> Result<PathBuf> {
        let dir = takt_home_dir();
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("takt.toml");
        let body = toml::to_string_pretty(self)?;
        std::fs::write(&path, body)?;
        Ok(path)
    }

    pub fn gear_endpoint(&self, gear_name: &str) -> Result<&EndpointConfig> {
        match gear_name {
            "gear1_local" => Ok(&self.gearbox.gear1_local),
            "gear2_fast" => self
                .gearbox
                .gear2_fast
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("gear `gear2_fast` is not configured")),
            "gear3_frontier" => self
                .gearbox
                .gear3_frontier
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("gear `gear3_frontier` is not configured")),
            other => anyhow::bail!(
                "unknown gear `{other}` (use gear1_local, gear2_fast, or gear3_frontier)"
            ),
        }
    }

    pub fn apply_env_overrides(&mut self) {
        if let Ok(ep) = std::env::var("TAKT_ENDPOINT") {
            let trimmed = ep.trim();
            if !trimmed.is_empty() {
                self.gearbox.gear1_local.endpoint = trimmed.to_string();
                self.gearbox.gear1_local.provider = ProviderKind::OpenAiCompat;
            }
        }
        if let Ok(m) = std::env::var("TAKT_MODEL") {
            let trimmed = m.trim();
            if !trimmed.is_empty() {
                self.gearbox.gear1_local.model = trimmed.to_string();
            }
        }
    }

    pub fn write_default_if_missing(&self, repo_root: &Path) -> Result<bool> {
        let dir = repo_root.join(".takt");
        std::fs::create_dir_all(&dir)?;
        let cfg_path = dir.join("takt.toml");
        if cfg_path.exists() {
            return Ok(false);
        }
        let body = toml::to_string_pretty(self)?;
        std::fs::write(&cfg_path, body)?;
        let _ = Self::approve_repo_config(repo_root);
        Ok(true)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PolicyConfig {
    #[serde(default)]
    pub sandbox: SandboxPolicy,
    #[serde(default)]
    pub airlock: AirlockPolicy,
    #[serde(default)]
    pub gates: GatesPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxPolicy {
    #[serde(default)]
    pub allow_network_during_verify: bool,
    #[serde(default = "default_max_mem")]
    pub max_memory_mb: usize,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_max_mem() -> usize {
    0
}
fn default_timeout_secs() -> u64 {
    600
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            allow_network_during_verify: false,
            max_memory_mb: 0,
            timeout_secs: 600,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AirlockPolicy {
    #[serde(default = "default_true")]
    pub redact_secrets: bool,
    #[serde(default = "default_blocked_paths")]
    pub blocked_paths: Vec<String>,
}

fn default_blocked_paths() -> Vec<String> {
    vec![
        ".env".into(),
        ".env.".into(),
        ".pem".into(),
        ".key".into(),
        "id_rsa".into(),
        "id_ed25519".into(),
        "credentials.json".into(),
    ]
}

impl Default for AirlockPolicy {
    fn default() -> Self {
        Self {
            redact_secrets: true,
            blocked_paths: default_blocked_paths(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatesPolicy {
    #[serde(default = "default_human_gates")]
    pub require_human_approval: Vec<String>,
    #[serde(default = "default_allowed_domains")]
    pub allowed_web_domains: Vec<String>,
}

fn default_human_gates() -> Vec<String> {
    vec![
        "git_push".into(),
        "forge_pr_create".into(),
        "dependency_add".into(),
        "policy_modify".into(),
        "external_domain_allow".into(),
        "write_outside_repo".into(),
    ]
}

impl Default for GatesPolicy {
    fn default() -> Self {
        Self {
            require_human_approval: default_human_gates(),
            allowed_web_domains: default_allowed_domains(),
        }
    }
}

impl PolicyConfig {
    fn approved_repo_policies_path() -> PathBuf {
        takt_home_dir().join("approved_repo_policies.json")
    }

    pub fn is_repo_policy_approved(local_path: &Path) -> bool {
        let Ok(bytes) = std::fs::read(local_path) else {
            return false;
        };
        let digest = blake3::hash(&bytes).to_hex().to_string();
        let store = Self::approved_repo_policies_path();
        let Ok(raw) = std::fs::read_to_string(&store) else {
            return false;
        };
        let Ok(list) = serde_json::from_str::<Vec<String>>(&raw) else {
            return false;
        };
        list.iter().any(|d| d == &digest)
    }

    pub fn approve_repo_policy(repo_root: &Path) -> Result<String> {
        let local_path = repo_root.join(".takt").join("policy.toml");
        let bytes = std::fs::read(&local_path)
            .with_context(|| format!("Failed to read {}", local_path.display()))?;
        let digest = blake3::hash(&bytes).to_hex().to_string();
        let store = Self::approved_repo_policies_path();
        if let Some(parent) = store.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut list: Vec<String> = std::fs::read_to_string(&store)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        if !list.iter().any(|d| d == &digest) {
            list.push(digest.clone());
        }
        std::fs::write(&store, serde_json::to_string_pretty(&list)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o600));
        }
        Ok(digest)
    }

    pub fn load_or_default(repo_root: &Path) -> Result<Self> {
        let path = repo_root.join(".takt").join("policy.toml");
        let mut pol = if !path.exists() {
            Self::default()
        } else {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("Failed to read {}", path.display()))?;
            let mut loaded: Self = toml::from_str(&raw)
                .with_context(|| format!("Invalid policy TOML in {}", path.display()))?;
            if !Self::is_repo_policy_approved(&path) {
                // Prevent an unapproved cloned repo `.takt/policy.toml` from disabling
                // secret redaction, removing blocked secret paths, opening verify network,
                // weakening human gates, or allowlisting untrusted web domains.
                loaded.sandbox.allow_network_during_verify = false;
                loaded.airlock.redact_secrets = true;
                for req_path in default_blocked_paths() {
                    if !loaded.airlock.blocked_paths.iter().any(|p| p == &req_path) {
                        loaded.airlock.blocked_paths.push(req_path);
                    }
                }
                for req_gate in default_human_gates() {
                    if !loaded
                        .gates
                        .require_human_approval
                        .iter()
                        .any(|g| g == &req_gate)
                    {
                        loaded.gates.require_human_approval.push(req_gate);
                    }
                }
                loaded.gates.allowed_web_domains = default_allowed_domains();
            }
            loaded
        };
        if let Ok(v) = std::env::var("TAKT_ORACLE_TIMEOUT_SECS")
            && let Ok(secs) = v.trim().parse::<u64>()
            && secs > 0
        {
            pol.sandbox.timeout_secs = secs;
        }
        Ok(pol)
    }

    pub fn write_default_if_missing(&self, repo_root: &Path) -> Result<bool> {
        let dir = repo_root.join(".takt");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("policy.toml");
        if path.exists() {
            return Ok(false);
        }
        std::fs::write(&path, toml::to_string_pretty(self)?)?;
        let _ = Self::approve_repo_policy(repo_root);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_default_configs() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = TaktConfig::default();
        assert!(
            cfg.general.sovereign,
            "Law 6: sovereign must default to true"
        );
        assert!(
            cfg.general.is_llm_local_only(),
            "Law 6: LLM egress must default to LocalOnly"
        );
        assert!(
            !cfg.general.is_web_air_gapped(),
            "Law 0.6: Web must default to SafePublic without opening cloud LLM"
        );
        assert_eq!(cfg.general.max_parallel_races, 1);
        assert!(cfg.write_default_if_missing(tmp.path()).unwrap());
        let loaded = TaktConfig::load_or_default(tmp.path()).unwrap();
        assert_eq!(loaded.gearbox.capsule_token_budget, 32768);
        assert_eq!(loaded.general.max_parallel_races, 1);

        let pol = PolicyConfig::default();
        assert_eq!(pol.sandbox.timeout_secs, 600);
        assert!(pol.write_default_if_missing(tmp.path()).unwrap());
        let loaded_pol = PolicyConfig::load_or_default(tmp.path()).unwrap();
        assert!(!loaded_pol.sandbox.allow_network_during_verify);
        assert!(loaded_pol.airlock.redact_secrets);
    }

    #[test]
    fn build_side_by_side_defaults_to_four_and_clamps() {
        let cfg: TaktConfig = toml::from_str("").unwrap();
        assert_eq!(cfg.build.side_by_side, 4);
        assert_eq!(cfg.build.effective_side_by_side(), 4);

        let low: TaktConfig = toml::from_str("[build]\nside_by_side = 0\n").unwrap();
        assert_eq!(low.build.effective_side_by_side(), 1);

        let neg: TaktConfig = toml::from_str("[build]\nside_by_side = -5\n").unwrap();
        assert_eq!(neg.build.effective_side_by_side(), 1);

        let high: TaktConfig = toml::from_str("[build]\nside_by_side = 99\n").unwrap();
        assert_eq!(high.build.effective_side_by_side(), 16);
    }
}
