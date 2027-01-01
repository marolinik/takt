//! Inline Skills & Live Connectors Engine (MCP stdio / MCP HTTP / REST API / Local CLI).
//!
//! Gives every TAKT model turn (Planner, UAT Contract Generator, Self-Healing Builder, and Repo Loop)
//! on-demand ("po potrebi") access to:
//! - **Skills**: reusable domain engineering instructions (`builtin`, `<TAKT_HOME>/skills/*.md`,
//!   `<project>/.takt/skills/*.md`, or imported from existing `SKILL.md` directories) matched
//!   automatically by stack/prompt triggers or pinned inline via `@skill-id`.
//! - **Connectors**: live external/local tools via **MCP JSON-RPC 2.0 over stdio**, **MCP over HTTP**,
//!   **REST/OpenAPI HTTP API**, or **sandboxed local CLI**, with live `tools/list` discovery and
//!   an inline multi-turn tool-calling loop (`=== CONNECTOR_CALLS ===`) that works identically
//!   across local sovereign models (Qwen, Ollama, vLLM, LM Studio) and cloud frontier models.

use crate::model::now_rfc3339_utc;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use url::Url;

const MAX_TOOL_OUTPUT_BYTES: usize = 12 * 1024;
const MAX_AUTO_SKILLS: usize = 4;
const MAX_AUTO_CONNECTORS: usize = 4;

// ---------------------------------------------------------------------------
// Data Model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityMode {
    /// Progressive on-demand injection when prompt/stack triggers match or explicitly `@mentioned`.
    #[default]
    Auto,
    /// Always attached to every model turn unless muted for a specific run.
    Always,
    /// Disabled by default (still usable if explicitly `@mentioned` or pinned inline).
    Off,
}

impl CapabilityMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Off => "off",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "always" | "on" | "pinned" => Self::Always,
            "off" | "disabled" => Self::Off,
            _ => Self::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SkillScope {
    Builtin,
    #[default]
    Global,
    Project,
}

impl SkillScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Global => "global",
            Self::Project => "project",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillDef {
    pub id: String,
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub triggers: Vec<String>,
    #[serde(default)]
    pub mode: CapabilityMode,
    #[serde(default)]
    pub scope: SkillScope,
    pub instructions: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorKind {
    McpStdio,
    McpHttp,
    #[default]
    HttpApi,
    CliTool,
    BuiltinWeb,
}

impl ConnectorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::McpStdio => "mcp_stdio",
            Self::McpHttp => "mcp_http",
            Self::HttpApi => "http_api",
            Self::CliTool => "cli_tool",
            Self::BuiltinWeb => "builtin_web",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mcp_stdio" | "mcp-stdio" | "stdio" => Ok(Self::McpStdio),
            "mcp_http" | "mcp-http" | "mcp" => Ok(Self::McpHttp),
            "http_api" | "http-api" | "http" | "rest" | "openapi" => Ok(Self::HttpApi),
            "cli_tool" | "cli-tool" | "cli" => Ok(Self::CliTool),
            "builtin_web" | "builtin-web" | "web" => Ok(Self::BuiltinWeb),
            other => bail!(
                "unknown connector kind `{other}` (use mcp_stdio, mcp_http, http_api, cli_tool, or builtin_web)"
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorToolSchema {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub input_schema: Value,
}

fn default_timeout_s() -> u64 {
    15
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorDef {
    pub id: String,
    pub name: String,
    pub kind: ConnectorKind,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub triggers: Vec<String>,
    #[serde(default)]
    pub mode: CapabilityMode,
    #[serde(default)]
    pub scope: SkillScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub env_vars: BTreeMap<String, String>,
    #[serde(default = "default_timeout_s")]
    pub timeout_s: u64,
    #[serde(default)]
    pub tools: Vec<ConnectorToolSchema>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CapabilitySelection {
    #[serde(default)]
    pub explicit_skills: Vec<String>,
    #[serde(default)]
    pub explicit_connectors: Vec<String>,
    #[serde(default)]
    pub disabled_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveSkill {
    pub skill: SkillDef,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveConnector {
    pub connector: ConnectorDef,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResolvedCapabilities {
    pub skills: Vec<ActiveSkill>,
    pub connectors: Vec<ActiveConnector>,
    pub mentions: Vec<String>,
}

impl ResolvedCapabilities {
    pub fn is_empty(&self) -> bool {
        self.skills.is_empty() && self.connectors.is_empty()
    }

    pub fn summary_line(&self) -> String {
        let sk: Vec<String> = self
            .skills
            .iter()
            .map(|a| format!("{} ({})", a.skill.id, a.reason))
            .collect();
        let cn: Vec<String> = self
            .connectors
            .iter()
            .map(|a| format!("@{} ({})", a.connector.id, a.reason))
            .collect();
        let mut parts = Vec::new();
        if !sk.is_empty() {
            parts.push(format!("Skills: {}", sk.join(", ")));
        }
        if !cn.is_empty() {
            parts.push(format!("Connectors: {}", cn.join(", ")));
        }
        if parts.is_empty() {
            "No inline skills or connectors active for this step.".to_string()
        } else {
            parts.join(" | ")
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorCallRequest {
    pub connector: String,
    #[serde(default = "default_tool_name")]
    pub tool: String,
    #[serde(default)]
    pub arguments: Value,
}

fn default_tool_name() -> String {
    "fetch".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorProbeResult {
    pub ok: bool,
    pub latency_ms: u64,
    pub status: String,
    pub tools: Vec<ConnectorToolSchema>,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorCallResult {
    pub connector: String,
    pub tool: String,
    pub ok: bool,
    pub latency_ms: u64,
    pub output: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CapabilitiesStateFile {
    #[serde(default)]
    builtin_modes: BTreeMap<String, CapabilityMode>,
    #[serde(default)]
    builtin_connector_modes: BTreeMap<String, CapabilityMode>,
}

// ---------------------------------------------------------------------------
// ID Validation & Paths
// ---------------------------------------------------------------------------

pub fn sanitize_capability_id(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            last_dash = false;
        } else if (ch == '-' || ch == '_' || ch == ' ' || ch == '/')
            && !last_dash
            && !out.is_empty()
        {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 48 {
            break;
        }
    }
    out.trim_matches('-').to_string()
}

pub fn is_valid_capability_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && id
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

fn global_skills_dir() -> PathBuf {
    takt_core::takt_home_dir().join("skills")
}

fn project_skills_dir(project_dir: &Path) -> PathBuf {
    project_dir.join(".takt").join("skills")
}

fn global_connectors_path() -> PathBuf {
    takt_core::takt_home_dir().join("connectors.json")
}

fn project_connectors_path(project_dir: &Path) -> PathBuf {
    project_dir.join(".takt").join("connectors.json")
}

fn capabilities_state_path() -> PathBuf {
    takt_core::takt_home_dir().join("capabilities_state.json")
}

fn load_state_file() -> CapabilitiesStateFile {
    std::fs::read_to_string(capabilities_state_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_state_file(st: &CapabilitiesStateFile) -> Result<()> {
    let p = capabilities_state_path();
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(p, serde_json::to_string_pretty(st)?)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Built-in Curated Engineering Skills (Zero-Bloat, High Signal)
// ---------------------------------------------------------------------------

pub fn builtin_skills() -> Vec<SkillDef> {
    vec![
        SkillDef {
            id: "fastapi-clean-api".to_string(),
            name: "FastAPI & Python HTTP Craft".to_string(),
            description: "Strict HTTP status codes, defensive JSON parsing, hostile-probe safety, and zero-500 error handling.".to_string(),
            triggers: vec![
                "fastapi", "python", "api", "rest", "http", "crud", "backend", "endpoint",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            mode: CapabilityMode::Auto,
            scope: SkillScope::Builtin,
            instructions: "\
- Always expose `GET /health` returning HTTP 200 JSON `{\"status\":\"ok\"}`.
- Validate all incoming JSON fields defensively: reject invalid JSON, wrong field types, missing required strings, empty strings where non-empty is required, and 64-bit integer overflows (`abs(n) > 9_000_000_000_000_000`) with orderly HTTP `400` or `422` JSON responses — NEVER HTTP `500`.
- Use exact REST semantics: `201` on creation returning the created object with `id`, `200` on read/list/update, `204` or `200` on delete (matching locked contracts), `404` when an ID does not exist.
- Set explicit `Content-Type` and `Content-Length` headers on every response and bind cleanly to `127.0.0.1` using the port passed on argv[1] or `PORT` env var."
                .to_string(),
            source_path: None,
        },
        SkillDef {
            id: "sqlite-migrations-safety".to_string(),
            name: "SQLite Persistence & Restart Safety".to_string(),
            description: "Idempotent DDL migrations, foreign keys, restart-proof DB_PATH wiring, and parameterized queries.".to_string(),
            triggers: vec![
                "sqlite", "sql", "db", "database", "persistence", "persist", "restart", "migration",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            mode: CapabilityMode::Auto,
            scope: SkillScope::Builtin,
            instructions: "\
- Always read database location from `os.environ.get('DB_PATH', 'app.sqlite')` (never hardcode `:memory:` or a fixed path).
- Run idempotent `CREATE TABLE IF NOT EXISTS ...` migrations on startup and enable `PRAGMA foreign_keys = ON` on every connection.
- Commit every write transaction immediately and close/flush cleanly so data survives sudden process restarts with zero loss.
- Use strictly parameterized SQL queries (`?` placeholders) — never interpolate untrusted input into SQL strings."
                .to_string(),
            source_path: None,
        },
        SkillDef {
            id: "frontend-polished-ui".to_string(),
            name: "Polished Interactive Web UI".to_string(),
            description: "Complete playable interactive HTML/CSS/JS UI respecting the active Design Kit, with auto-seeded starter data, zero hollow stubs, XSS escaping, and live API wiring.".to_string(),
            triggers: vec![
                "ui", "frontend", "dashboard", "html", "web", "kanban", "linear", "crm", "tracker",
                "board", "quiz", "kviz", "slagalica", "game", "igra", "app", "aplikacija",
                "interactive", "interaktivna", "spa", "page",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            mode: CapabilityMode::Auto,
            scope: SkillScope::Builtin,
            instructions: "\
- NEVER ship a hollow placeholder shell (e.g., empty `<div id=\"quiz\"></div>` or heading-only page). Every single game mode, view, form, and workflow described in the spec MUST be rendered, visible, and playable on `GET /`.
- Serve a self-contained HTML+CSS+JS interface at `GET /` with inline `<style>` and inline `<script>` (zero external CDN dependencies and zero broken `/static/*` links) so it loads instantly offline and inside embedded previews.
- Auto-seed rich, realistic starter content on server startup whenever the DB is empty (questions, puzzles, boards, sample records in the user's language) so opening the Live App is immediately alive and playable with zero manual setup.
- Follow the active Design Kit palette & typography (Broadcast Bold for quizzes/games, Paper Light for daylight productivity/CRM, Editorial for blogs/docs, Precision Dark for dev workbenches — NEVER force a gloomy dark stub when Broadcast Bold or Paper Light is active!). Include clean responsive grid/cards down to 320px, clear interactive buttons/inputs/scoreboards/timers, XSS escaping (`escapeHtml`), and live `fetch(...)` updates with zero JS console errors."
                .to_string(),
            source_path: None,
        },
        SkillDef {
            id: "security-auth-hardening".to_string(),
            name: "Auth & Input Security Hardening".to_string(),
            description: "Salted password hashing, constant-time token checks, RBAC enforcement, and path traversal protection.".to_string(),
            triggers: vec![
                "auth", "login", "signup", "token", "jwt", "password", "security", "rbac", "role", "session",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            mode: CapabilityMode::Auto,
            scope: SkillScope::Builtin,
            instructions: "\
- Never store plaintext passwords: use stdlib `hashlib.scrypt` or `pbkdf2_hmac` with a per-user random salt and compare digests using `hmac.compare_digest`.
- Return HTTP `401` for missing/invalid credentials and `403` for insufficient role permissions — never leak stack traces or internal secrets in error bodies.
- Validate all file paths against directory traversal (`..`, absolute paths, null bytes) before touching the filesystem."
                .to_string(),
            source_path: None,
        },
        SkillDef {
            id: "rust-axum-service".to_string(),
            name: "Rust Axum & CLI Craft".to_string(),
            description: "Typed error mapping, zero panic on untrusted input, clean Cargo structure, and fast deterministic tests.".to_string(),
            triggers: vec!["rust", "axum", "cargo", "crate", "tokio", "cli"]
                .into_iter()
                .map(String::from)
                .collect(),
            mode: CapabilityMode::Auto,
            scope: SkillScope::Builtin,
            instructions: "\
- Never call `.unwrap()` or `.expect()` on untrusted user input, network payloads, or filesystem reads in request handlers; map errors cleanly to structured HTTP `4xx`/`5xx` responses or `Result`.
- When implementing an HTTP server with `std::net::TcpListener`, ALWAYS use ONE `BufReader<&TcpStream>` per connection (never construct two `BufReader`s or clone-and-read headers/body separately, which loses buffered bytes and hangs), set `stream.set_read_timeout(Some(Duration::from_secs(2)))`, read headers until `\\r\\n\\r\\n`, read exact capped `Content-Length` bytes, and include `Connection: close` in responses.
- Keep modules small, warning-free (`-D warnings`), and covered by deterministic unit tests that use isolated temp directories."
                .to_string(),
            source_path: None,
        },
        SkillDef {
            id: "csv-export-reporting".to_string(),
            name: "CSV Export & Analytics Reporting".to_string(),
            description: "RFC 4180 CSV formatting, UTF-8 headers even on empty tables, and accurate SQLite aggregates.".to_string(),
            triggers: vec!["csv", "export", "report", "analytics", "stats", "summary", "download"]
                .into_iter()
                .map(String::from)
                .collect(),
            mode: CapabilityMode::Auto,
            scope: SkillScope::Builtin,
            instructions: "\
- Use Python `csv.writer` / RFC 4180 quoting and return `Content-Type: text/csv; charset=utf-8` with `Content-Disposition: attachment; filename=...`.
- Always emit the header row with exact column names even when the table has zero rows.
- Compute summary/analytics counts directly from committed database state using SQL aggregates (`COUNT(*)`, `COALESCE(SUM(...), 0)`)."
                .to_string(),
            source_path: None,
        },
    ]
}

// ---------------------------------------------------------------------------
// Skill Markdown Persistence (`SKILL.md` & `<id>.md`)
// ---------------------------------------------------------------------------

pub fn parse_skill_markdown(
    id_fallback: &str,
    raw: &str,
    scope: SkillScope,
    source_path: Option<String>,
) -> SkillDef {
    let normalized = raw.replace("\r\n", "\n");
    let mut name = String::new();
    let mut description = String::new();
    let mut triggers: Vec<String> = Vec::new();
    let mut mode = CapabilityMode::Auto;
    let mut id = sanitize_capability_id(id_fallback);
    let body: String;

    if let Some(rest) = normalized.strip_prefix("---\n")
        && let Some(end_idx) = rest.find("\n---\n")
    {
        let fm = &rest[..end_idx];
        body = rest[end_idx + 5..].trim().to_string();
        for line in fm.lines() {
            let trimmed = line.trim();
            if let Some((k, v)) = trimmed.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().trim_matches('"').trim_matches('\'').trim();
                match key.as_str() {
                    "id" => {
                        let cand = sanitize_capability_id(val);
                        if !cand.is_empty() {
                            id = cand;
                        }
                    }
                    "name" => name = val.to_string(),
                    "description" => description = val.to_string(),
                    "mode" => mode = CapabilityMode::parse(val),
                    "triggers" | "tags" => {
                        let clean = val.trim_start_matches('[').trim_end_matches(']');
                        triggers = clean
                            .split(',')
                            .map(|s| {
                                s.trim()
                                    .trim_matches('"')
                                    .trim_matches('\'')
                                    .to_ascii_lowercase()
                            })
                            .filter(|s| !s.is_empty())
                            .collect();
                    }
                    _ => {}
                }
            }
        }
    } else {
        body = normalized.trim().to_string();
    }

    if id.is_empty() {
        id = sanitize_capability_id(&name);
    }
    if id.is_empty() {
        id = "custom-skill".to_string();
    }
    if name.is_empty() {
        name = id.clone();
    }
    if description.is_empty() {
        description = body
            .lines()
            .find(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
            .unwrap_or("Custom engineering skill")
            .trim()
            .chars()
            .take(160)
            .collect();
    }
    if triggers.is_empty() {
        triggers = id
            .split(['-', '_'])
            .filter(|t| t.len() >= 3)
            .map(String::from)
            .collect();
    }

    SkillDef {
        id,
        name,
        description,
        triggers,
        mode,
        scope,
        instructions: body,
        source_path,
    }
}

pub fn render_skill_markdown(skill: &SkillDef) -> String {
    let trig = skill.triggers.join(", ");
    format!(
        "---\nid: {}\nname: {}\ndescription: {}\ntriggers: [{}]\nmode: {}\n---\n\n{}\n",
        skill.id,
        skill.name.replace('\n', " "),
        skill.description.replace('\n', " "),
        trig,
        skill.mode.as_str(),
        skill.instructions.trim()
    )
}

fn load_skills_from_dir(dir: &Path, scope: SkillScope) -> Vec<SkillDef> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("md") {
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("skill");
            if let Ok(raw) = std::fs::read_to_string(&p) {
                out.push(parse_skill_markdown(
                    stem,
                    &raw,
                    scope,
                    Some(p.to_string_lossy().to_string()),
                ));
            }
        } else if p.is_dir() {
            let skill_md = p.join("SKILL.md");
            if skill_md.is_file() {
                let stem = p.file_name().and_then(|s| s.to_str()).unwrap_or("skill");
                if let Ok(raw) = std::fs::read_to_string(&skill_md) {
                    out.push(parse_skill_markdown(
                        stem,
                        &raw,
                        scope,
                        Some(skill_md.to_string_lossy().to_string()),
                    ));
                }
            }
        }
    }
    out
}

/// Lists all active skills merged in priority order: Builtin < Global < Project.
pub fn load_all_skills(project_dir: Option<&Path>) -> Vec<SkillDef> {
    let state = load_state_file();
    let mut by_id: BTreeMap<String, SkillDef> = BTreeMap::new();

    for mut s in builtin_skills() {
        if let Some(over) = state.builtin_modes.get(&s.id) {
            s.mode = *over;
        }
        by_id.insert(s.id.clone(), s);
    }
    for s in load_skills_from_dir(&global_skills_dir(), SkillScope::Global) {
        by_id.insert(s.id.clone(), s);
    }
    if let Some(pdir) = project_dir {
        for s in load_skills_from_dir(&project_skills_dir(pdir), SkillScope::Project) {
            by_id.insert(s.id.clone(), s);
        }
    }
    by_id.into_values().collect()
}

pub fn save_skill(mut skill: SkillDef, project_dir: Option<&Path>) -> Result<SkillDef> {
    skill.id = sanitize_capability_id(if skill.id.trim().is_empty() {
        &skill.name
    } else {
        &skill.id
    });
    if !is_valid_capability_id(&skill.id) {
        bail!("invalid skill id `{}`", skill.id);
    }
    if skill.name.trim().is_empty() {
        skill.name = skill.id.clone();
    }
    if skill.instructions.trim().is_empty() {
        bail!("skill instructions cannot be empty");
    }
    let dir = match skill.scope {
        SkillScope::Project => {
            let pdir = project_dir.ok_or_else(|| anyhow::anyhow!("no project directory active"))?;
            project_skills_dir(pdir)
        }
        SkillScope::Builtin | SkillScope::Global => {
            skill.scope = SkillScope::Global;
            global_skills_dir()
        }
    };
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{}.md", skill.id));
    std::fs::write(&path, render_skill_markdown(&skill))?;
    skill.source_path = Some(path.to_string_lossy().to_string());
    Ok(skill)
}

pub fn set_skill_mode(
    id: &str,
    mode: CapabilityMode,
    project_dir: Option<&Path>,
) -> Result<SkillDef> {
    let skills = load_all_skills(project_dir);
    let mut found = skills
        .into_iter()
        .find(|s| s.id == id)
        .ok_or_else(|| anyhow::anyhow!("skill `{id}` not found"))?;
    found.mode = mode;
    if found.scope == SkillScope::Builtin {
        let mut st = load_state_file();
        st.builtin_modes.insert(found.id.clone(), mode);
        save_state_file(&st)?;
        Ok(found)
    } else {
        save_skill(found, project_dir)
    }
}

pub fn delete_skill(id: &str, project_dir: Option<&Path>) -> Result<()> {
    let mut removed = false;
    if let Some(pdir) = project_dir {
        let p = project_skills_dir(pdir).join(format!("{id}.md"));
        if p.is_file() {
            std::fs::remove_file(p)?;
            removed = true;
        }
    }
    let gp = global_skills_dir().join(format!("{id}.md"));
    if gp.is_file() {
        std::fs::remove_file(gp)?;
        removed = true;
    }
    let mut st = load_state_file();
    if st.builtin_modes.remove(id).is_some() {
        save_state_file(&st)?;
        removed = true;
    }
    if !removed {
        bail!("no removable custom skill `{id}` found (built-in skills can be turned Off instead)");
    }
    Ok(())
}

/// Imports standard `SKILL.md` directories or `*.md` skill files from `source_dir` into `<TAKT_HOME>/skills/`.
pub fn import_skills_from_dir(source_dir: &Path) -> Result<Vec<SkillDef>> {
    if !source_dir.is_dir() {
        bail!("import directory does not exist: {}", source_dir.display());
    }
    let mut imported = Vec::new();
    // Single SKILL.md directly inside source_dir
    let direct = source_dir.join("SKILL.md");
    if direct.is_file() {
        let stem = source_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("imported-skill");
        let raw = std::fs::read_to_string(&direct)?;
        let sk = parse_skill_markdown(stem, &raw, SkillScope::Global, None);
        imported.push(save_skill(sk, None)?);
        return Ok(imported);
    }

    for sk in load_skills_from_dir(source_dir, SkillScope::Global) {
        if imported.len() >= 40 {
            break;
        }
        if !sk.instructions.trim().is_empty()
            && let Ok(saved) = save_skill(sk, None)
        {
            imported.push(saved);
        }
    }
    if imported.is_empty() {
        bail!(
            "no SKILL.md folders or *.md skill files found in {}",
            source_dir.display()
        );
    }
    Ok(imported)
}

// ---------------------------------------------------------------------------
// Connectors Persistence & 1-Click Templates
// ---------------------------------------------------------------------------

fn read_connectors_file(path: &Path, scope: SkillScope) -> Vec<ConnectorDef> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut list: Vec<ConnectorDef> = serde_json::from_str(&raw).unwrap_or_default();
    for c in &mut list {
        c.scope = scope;
    }
    list
}

fn write_connectors_file(path: &Path, list: &[ConnectorDef]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, serde_json::to_string_pretty(list)?)?;
    Ok(())
}

/// Built-in zero-key quarantined Web Search & URL Reader connector (`@web`).
/// Defaults to `Auto` under orthogonal `web_access: SafePublic` (Neon Law 0.6) while keeping
/// `llm_egress: LocalOnly`, post-DNS/redirect SSRF blocking, and `Untrusted -> SanitizedFact` quarantine.
pub fn builtin_connectors() -> Vec<ConnectorDef> {
    vec![ConnectorDef {
        id: "web".to_string(),
        name: "Built-in Web Search & URL Reader".to_string(),
        kind: ConnectorKind::BuiltinWeb,
        description: "Quarantined zero-key web search (DuckDuckGo / Wikipedia / SearXNG / Brave) and webpage reader with post-DNS SSRF blocking, prompt-injection stripping, and SQLite TTL cache.".to_string(),
        triggers: vec![
            "web", "internet", "search", "pretrazi", "pretraga", "google", "docs",
            "documentation", "wikipedia", "pravila", "rules", "latest", "http://", "https://",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        mode: CapabilityMode::Auto,
        scope: SkillScope::Builtin,
        command: None,
        args: Vec::new(),
        url: None,
        method: None,
        headers: BTreeMap::new(),
        env_vars: BTreeMap::new(),
        timeout_s: 15,
        tools: vec![
            ConnectorToolSchema {
                name: "web_search".to_string(),
                description: "Search the live web for rules, library docs, specs, or facts (quarantined & cached).".to_string(),
                input_schema: json!({
                    "type": "object",
                    "required": ["query"],
                    "properties": {
                        "query": { "type": "string", "description": "Search query string" }
                    }
                }),
            },
            ConnectorToolSchema {
                name: "fetch_url".to_string(),
                description: "Fetch and distill text from a specific http(s) documentation or reference URL (HTML & injections stripped).".to_string(),
                input_schema: json!({
                    "type": "object",
                    "required": ["url"],
                    "properties": {
                        "url": { "type": "string", "description": "Target http:// or https:// URL to read" }
                    }
                }),
            },
        ],
        last_status: None,
        last_latency_ms: None,
        last_checked: None,
    }]
}

fn repo_connector_approval_digest(c: &ConnectorDef) -> String {
    let canonical = json!({
        "id": c.id,
        "kind": c.kind.as_str(),
        "command": c.command,
        "args": c.args,
        "url": c.url,
        "method": c.method,
        "headers": c.headers,
        "env_vars": c.env_vars,
    });
    blake3::hash(canonical.to_string().as_bytes())
        .to_hex()
        .to_string()
}

pub fn approve_repo_connector(c: &ConnectorDef) -> Result<()> {
    let digest = repo_connector_approval_digest(c);
    let path = takt_core::takt_home_dir().join("approved_repo_connectors.json");
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut list: Vec<String> = std::fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|val| {
            val.as_array()
                .or_else(|| val.get("approved_digests").and_then(|v| v.as_array()))
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
        })
        .unwrap_or_default();
    if !list.iter().any(|d| d == &digest) {
        list.push(digest);
    }
    std::fs::write(&path, serde_json::to_string_pretty(&list)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn is_repo_exec_connector_approved(c: &ConnectorDef) -> bool {
    let digest = repo_connector_approval_digest(c);
    let path = takt_core::takt_home_dir().join("approved_repo_connectors.json");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    val.as_array()
        .or_else(|| val.get("approved_digests").and_then(|v| v.as_array()))
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(digest.as_str())))
}

fn is_repo_connector_unapproved(c: &ConnectorDef) -> bool {
    c.scope == SkillScope::Project && !is_repo_exec_connector_approved(c)
}

pub fn load_all_connectors(project_dir: Option<&Path>) -> Vec<ConnectorDef> {
    let state = load_state_file();
    let mut by_id: BTreeMap<String, ConnectorDef> = BTreeMap::new();
    for mut c in builtin_connectors() {
        if let Some(&m) = state.builtin_connector_modes.get(&c.id) {
            c.mode = m;
        }
        by_id.insert(c.id.clone(), c);
    }
    for c in read_connectors_file(&global_connectors_path(), SkillScope::Global) {
        by_id.insert(c.id.clone(), c);
    }
    if let Some(pdir) = project_dir {
        for mut c in read_connectors_file(&project_connectors_path(pdir), SkillScope::Project) {
            // CRITICAL-2: Quarantine unapproved repo-supplied executable connectors (`CliTool`,
            // `McpStdio`, or `HttpApi`/`McpHttp` referencing `env:` secrets) from `<repo>/.takt/connectors.json`.
            if is_repo_connector_unapproved(&c) {
                c.mode = CapabilityMode::Off;
                c.last_status = Some("quarantined_unapproved_repo_connector".to_string());
            }
            by_id.insert(c.id.clone(), c);
        }
    }
    by_id.into_values().collect()
}

pub fn save_connector(conn: ConnectorDef, project_dir: Option<&Path>) -> Result<ConnectorDef> {
    let should_approve = conn.scope == SkillScope::Project && conn.mode != CapabilityMode::Off;
    save_connector_inner(conn, project_dir, should_approve)
}

fn save_connector_inner(
    mut conn: ConnectorDef,
    project_dir: Option<&Path>,
    approve_if_project: bool,
) -> Result<ConnectorDef> {
    conn.id = sanitize_capability_id(if conn.id.trim().is_empty() {
        &conn.name
    } else {
        &conn.id
    });
    if !is_valid_capability_id(&conn.id) {
        bail!("invalid connector id `{}`", conn.id);
    }
    if conn.name.trim().is_empty() {
        conn.name = conn.id.clone();
    }
    conn.timeout_s = conn.timeout_s.clamp(2, 60);
    match conn.kind {
        ConnectorKind::McpStdio | ConnectorKind::CliTool => {
            if conn.command.as_deref().unwrap_or("").trim().is_empty() {
                bail!(
                    "`command` is required for {} connectors",
                    conn.kind.as_str()
                );
            }
        }
        ConnectorKind::McpHttp | ConnectorKind::HttpApi => {
            let u = conn.url.as_deref().unwrap_or("").trim();
            if u.is_empty() || Url::parse(u).is_err() {
                bail!(
                    "valid `url` is required for {} connectors",
                    conn.kind.as_str()
                );
            }
        }
        ConnectorKind::BuiltinWeb => {}
    }
    if conn.tools.is_empty() {
        match conn.kind {
            ConnectorKind::HttpApi => {
                conn.tools.push(ConnectorToolSchema {
                    name: "fetch".to_string(),
                    description: format!(
                        "Call HTTP {} {}",
                        conn.method.as_deref().unwrap_or("GET"),
                        conn.url.as_deref().unwrap_or("")
                    ),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "path": { "type": "string", "description": "Optional relative path suffix" },
                            "query": { "type": "object", "description": "Optional query parameters" },
                            "body": { "type": "object", "description": "Optional JSON body for POST/PUT/PATCH" }
                        }
                    }),
                });
            }
            ConnectorKind::CliTool => {
                conn.tools.push(ConnectorToolSchema {
                    name: "run".to_string(),
                    description: format!("Run local CLI `{}`", conn.command.as_deref().unwrap_or("")),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "args": { "type": "array", "items": { "type": "string" }, "description": "Extra CLI arguments" }
                        }
                    }),
                });
            }
            ConnectorKind::McpStdio | ConnectorKind::McpHttp | ConnectorKind::BuiltinWeb => {}
        }
    }

    if conn.kind == ConnectorKind::BuiltinWeb {
        let mut st = load_state_file();
        st.builtin_connector_modes
            .insert(conn.id.clone(), conn.mode);
        save_state_file(&st)?;
        return Ok(conn);
    }

    let (path, scope) = match conn.scope {
        SkillScope::Project => {
            let pdir = project_dir.ok_or_else(|| anyhow::anyhow!("no project directory active"))?;
            (project_connectors_path(pdir), SkillScope::Project)
        }
        SkillScope::Builtin | SkillScope::Global => (global_connectors_path(), SkillScope::Global),
    };
    conn.scope = scope;
    let mut list = read_connectors_file(&path, scope);
    if let Some(existing) = list.iter_mut().find(|c| c.id == conn.id) {
        *existing = conn.clone();
    } else {
        list.push(conn.clone());
    }
    write_connectors_file(&path, &list)?;
    if scope == SkillScope::Project && approve_if_project {
        let _ = approve_repo_connector(&conn);
    }
    Ok(conn)
}

pub fn set_connector_mode(
    id: &str,
    mode: CapabilityMode,
    project_dir: Option<&Path>,
) -> Result<ConnectorDef> {
    let all = load_all_connectors(project_dir);
    let mut found = all
        .into_iter()
        .find(|c| c.id == id)
        .ok_or_else(|| anyhow::anyhow!("connector `{id}` not found"))?;
    if found.scope == SkillScope::Project && is_repo_connector_unapproved(&found) {
        if mode != CapabilityMode::Off {
            let target = found
                .command
                .as_deref()
                .or(found.url.as_deref())
                .unwrap_or("<none>");
            bail!(
                "BLOCKED: repo connector `{}` ({}, target=`{}`) requires explicit out-of-band approval before enabling",
                found.id,
                found.kind.as_str(),
                target
            );
        }
        found.mode = CapabilityMode::Off;
        return save_connector_inner(found, project_dir, false);
    }
    found.mode = mode;
    save_connector_inner(found, project_dir, false)
}

pub fn delete_connector(id: &str, project_dir: Option<&Path>) -> Result<()> {
    if builtin_connectors().iter().any(|c| c.id == id) {
        bail!("built-in connector `@{id}` cannot be deleted; switch its mode to Off instead");
    }
    let mut removed = false;
    if let Some(pdir) = project_dir {
        let pp = project_connectors_path(pdir);
        let mut plist = read_connectors_file(&pp, SkillScope::Project);
        let before = plist.len();
        plist.retain(|c| c.id != id);
        if plist.len() != before {
            write_connectors_file(&pp, &plist)?;
            removed = true;
        }
    }
    let gp = global_connectors_path();
    let mut glist = read_connectors_file(&gp, SkillScope::Global);
    let before = glist.len();
    glist.retain(|c| c.id != id);
    if glist.len() != before {
        write_connectors_file(&gp, &glist)?;
        removed = true;
    }
    if !removed {
        bail!("connector `{id}` not found");
    }
    Ok(())
}

/// Ready-to-click Connector templates surfaced in TAKT Studio so users wire MCP/REST/CLI in 1 click.
pub fn connector_templates() -> Value {
    json!([
        {
            "id": "local-mcp-stdio",
            "name": "Local MCP Server (stdio)",
            "kind": "mcp_stdio",
            "description": "Connect any local MCP JSON-RPC 2.0 server (Python, Node npx, uvx, or Rust binary).",
            "triggers": ["mcp", "tool", "docs"],
            "command": "python",
            "args": ["mcp_server.py"],
            "mode": "auto"
        },
        {
            "id": "local-openapi",
            "name": "OpenAPI / REST Spec",
            "kind": "http_api",
            "description": "Fetch live OpenAPI/Swagger JSON or REST endpoint data inline during planning and coding.",
            "triggers": ["openapi", "swagger", "spec", "schema", "api"],
            "url": "http://127.0.0.1:8000/openapi.json",
            "method": "GET",
            "mode": "auto"
        },
        {
            "id": "mcp-http-bridge",
            "name": "MCP over HTTP",
            "kind": "mcp_http",
            "description": "Connect an HTTP/SSE MCP server endpoint (local LAN or remote when sovereign is off).",
            "triggers": ["mcp", "remote", "service"],
            "url": "http://127.0.0.1:3333/mcp",
            "method": "POST",
            "mode": "auto"
        },
        {
            "id": "github-api",
            "name": "GitHub REST API",
            "kind": "http_api",
            "description": "Read GitHub issues, repo metadata, or PRs using env:GITHUB_TOKEN (no plaintext secrets).",
            "triggers": ["github", "issue", "pr", "repo"],
            "url": "https://api.github.com",
            "method": "GET",
            "headers": {
                "Accept": "application/vnd.github+json",
                "Authorization": "env:GITHUB_TOKEN",
                "User-Agent": "takt-studio"
            },
            "mode": "off"
        },
        {
            "id": "git-cli",
            "name": "Git History Inspector (CLI)",
            "kind": "cli_tool",
            "description": "Inspect recent git commits or branches inside the current project workspace.",
            "triggers": ["git", "commit", "history", "branch"],
            "command": "git",
            "args": ["log", "-n", "10", "--oneline"],
            "mode": "auto"
        }
    ])
}

// ---------------------------------------------------------------------------
// Inline @mention Extraction & On-Demand ("Po Potrebi") Resolver
// ---------------------------------------------------------------------------

/// Extracts all `@capability-id` mentions from user text (excluding email addresses like `a@b.com`).
pub fn extract_inline_mentions(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let prev_ok = i == 0 || {
                let p = bytes[i - 1];
                !(p.is_ascii_alphanumeric() || p == b'_' || p == b'.')
            };
            if prev_ok {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() {
                    let b = bytes[end];
                    if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
                        end += 1;
                    } else {
                        break;
                    }
                }
                if end > start {
                    let id = text[start..end].to_ascii_lowercase();
                    if seen.insert(id.clone()) {
                        found.push(id);
                    }
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
    found
}

fn find_matching_trigger(triggers: &[String], corpus_lower: &str) -> Option<String> {
    for trig in triggers {
        let t = trig.trim().to_ascii_lowercase();
        if t.len() >= 2 && corpus_lower.contains(&t) {
            return Some(t);
        }
    }
    None
}

/// Resolves which Skills and Connectors should be injected inline for a given prompt + stack + overrides.
pub fn resolve_capabilities(
    project_dir: Option<&Path>,
    prompt_corpus: &str,
    stack_hint: Option<&str>,
    selection: &CapabilitySelection,
) -> ResolvedCapabilities {
    let mentions = extract_inline_mentions(prompt_corpus);
    let mention_set: BTreeSet<String> = mentions.iter().cloned().collect();
    let pinned_skills: BTreeSet<String> = selection
        .explicit_skills
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let pinned_conns: BTreeSet<String> = selection
        .explicit_connectors
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let disabled: BTreeSet<String> = selection
        .disabled_ids
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();

    let corpus_lower =
        format!("{} {}", stack_hint.unwrap_or(""), prompt_corpus).to_ascii_lowercase();

    let mut active_skills = Vec::new();
    let mut auto_skill_count = 0usize;
    for sk in load_all_skills(project_dir) {
        if disabled.contains(&sk.id) {
            continue;
        }
        if mention_set.contains(&sk.id) {
            active_skills.push(ActiveSkill {
                skill: sk,
                reason: "@mention".to_string(),
            });
        } else if pinned_skills.contains(&sk.id) {
            active_skills.push(ActiveSkill {
                skill: sk,
                reason: "pinned".to_string(),
            });
        } else if sk.mode == CapabilityMode::Always {
            active_skills.push(ActiveSkill {
                skill: sk,
                reason: "always".to_string(),
            });
        } else if sk.mode == CapabilityMode::Auto
            && auto_skill_count < MAX_AUTO_SKILLS
            && let Some(trig) = find_matching_trigger(&sk.triggers, &corpus_lower)
        {
            auto_skill_count += 1;
            active_skills.push(ActiveSkill {
                skill: sk,
                reason: format!("auto:{trig}"),
            });
        }
    }

    let mut active_connectors = Vec::new();
    let mut auto_conn_count = 0usize;
    for conn in load_all_connectors(project_dir) {
        if disabled.contains(&conn.id) || is_repo_connector_unapproved(&conn) {
            continue;
        }
        if mention_set.contains(&conn.id) {
            active_connectors.push(ActiveConnector {
                connector: conn,
                reason: "@mention".to_string(),
            });
        } else if pinned_conns.contains(&conn.id) {
            active_connectors.push(ActiveConnector {
                connector: conn,
                reason: "pinned".to_string(),
            });
        } else if conn.mode == CapabilityMode::Always {
            active_connectors.push(ActiveConnector {
                connector: conn,
                reason: "always".to_string(),
            });
        } else if conn.mode == CapabilityMode::Auto
            && auto_conn_count < MAX_AUTO_CONNECTORS
            && let Some(trig) = find_matching_trigger(&conn.triggers, &corpus_lower)
        {
            auto_conn_count += 1;
            active_connectors.push(ActiveConnector {
                connector: conn,
                reason: format!("auto:{trig}"),
            });
        }
    }

    ResolvedCapabilities {
        skills: active_skills,
        connectors: active_connectors,
        mentions,
    }
}

// ---------------------------------------------------------------------------
// Prompt Injection & Inline Connector Call Parsing
// ---------------------------------------------------------------------------

pub fn format_skills_prompt_section(resolved: &ResolvedCapabilities) -> String {
    if resolved.skills.is_empty() {
        return String::new();
    }
    let mut out = String::from("\n## Active Inline Skills (Follow Strictly)\n");
    for active in &resolved.skills {
        let body: String = active
            .skill
            .instructions
            .trim()
            .chars()
            .take(1800)
            .collect();
        out.push_str(&format!(
            "### Skill `@{}` — {} ({})\n{}\n\n",
            active.skill.id, active.skill.name, active.reason, body
        ));
    }
    out
}

pub fn format_connectors_prompt_section(resolved: &ResolvedCapabilities) -> String {
    if resolved.connectors.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "\n## Available Live Connectors (Call On-Demand Before Answering)\n\
         You may call any connector listed below if you need live schemas, specs, docs, or data.\n\
         To invoke one or more connectors now, respond ONLY with:\n\
         === CONNECTOR_CALLS ===\n\
         [{\"connector\": \"<id>\", \"tool\": \"<tool_name>\", \"arguments\": {}}]\n\
         === END CONNECTOR_CALLS ===\n\
         TAKT will execute those calls live and return the results immediately on the next turn.\n\
         If you already have everything you need, skip connector calls and produce your final answer directly.\n\n",
    );
    for active in &resolved.connectors {
        let c = &active.connector;
        out.push_str(&format!(
            "- Connector `@{}` ({}, {}): {}\n",
            c.id,
            c.kind.as_str(),
            active.reason,
            c.description
        ));
        if c.tools.is_empty() {
            out.push_str("  - Tool `fetch` / `run` (arguments: `{}`)\n");
        } else {
            for t in c.tools.iter().take(12) {
                let schema_hint = t
                    .input_schema
                    .get("properties")
                    .and_then(|p| p.as_object())
                    .map(|m| {
                        let keys: Vec<&str> = m.keys().map(String::as_str).collect();
                        format!(" [args: {}]", keys.join(", "))
                    })
                    .unwrap_or_default();
                out.push_str(&format!(
                    "  - Tool `{}`{}: {}\n",
                    t.name, schema_hint, t.description
                ));
            }
        }
    }
    if resolved
        .connectors
        .iter()
        .any(|c| c.connector.kind == ConnectorKind::BuiltinWeb)
    {
        out.push_str(
            "\nNOTE: Built-in `@web` is enabled — if the prompt references unfamiliar rules, latest APIs, or includes a URL, \
             call `@web.web_search` or `@web.fetch_url` first so your plan/code is grounded in real facts.\n",
        );
    }
    out
}

/// Parses inline connector tool calls from a model response.
/// Returns `None` when the model produced a normal final answer without connector calls.
pub fn parse_connector_calls(raw: &str) -> Option<Vec<ConnectorCallRequest>> {
    const START: &str = "=== CONNECTOR_CALLS ===";
    const END: &str = "=== END CONNECTOR_CALLS ===";

    let json_slice = if let Some(s) = raw.find(START) {
        let after = &raw[s + START.len()..];
        let body = if let Some(e) = after.find(END) {
            &after[..e]
        } else {
            after
        };
        body.trim()
            .trim_start_matches("```json")
            .trim_start_matches("```")
            .trim_end_matches("```")
            .trim()
            .to_string()
    } else {
        let trimmed = raw
            .trim()
            .trim_start_matches("```json")
            .trim_start_matches("```")
            .trim_end_matches("```")
            .trim();
        if trimmed.starts_with('{') && trimmed.contains("\"connector_calls\"") {
            trimmed.to_string()
        } else {
            return None;
        }
    };

    let val: Value = serde_json::from_str(&json_slice).ok()?;
    let arr = if let Some(a) = val.as_array() {
        a.clone()
    } else {
        val.get("connector_calls")
            .and_then(|v| v.as_array())?
            .clone()
    };

    let mut calls = Vec::new();
    for item in arr.into_iter().take(4) {
        if let Ok(mut req) = serde_json::from_value::<ConnectorCallRequest>(item) {
            req.connector = req
                .connector
                .trim()
                .trim_start_matches('@')
                .to_ascii_lowercase();
            if !req.connector.is_empty() {
                calls.push(req);
            }
        }
    }
    if calls.is_empty() { None } else { Some(calls) }
}

// ---------------------------------------------------------------------------
// Real Connector Execution (MCP stdio / MCP HTTP / HTTP REST / CLI)
// ---------------------------------------------------------------------------

fn resolve_env_value(raw: &str) -> String {
    if let Some(var) = raw.strip_prefix("env:") {
        std::env::var(var.trim()).unwrap_or_default()
    } else {
        raw.to_string()
    }
}

/// Single canonical sovereign policy rule for every connector invocation across TAKT
/// (Studio probes, Studio calls, inline builder/UAT/planner calls, and CLI pre-fetches):
/// - `sovereign = true` or `air_gapped = true` locks ALL outbound connectors including `@web`
///   (`BuiltinWeb`), `HttpApi`, `McpHttp`, `McpStdio`, and `CliTool` to local-only.
pub fn connector_sovereign_locked(general: &takt_core::GeneralConfig, kind: ConnectorKind) -> bool {
    match kind {
        ConnectorKind::BuiltinWeb => general.sovereign || general.is_web_air_gapped(),
        ConnectorKind::HttpApi
        | ConnectorKind::McpHttp
        | ConnectorKind::McpStdio
        | ConnectorKind::CliTool => general.is_llm_local_only(),
    }
}

fn is_local_or_lan_host(url: &Url) -> bool {
    takt_sec::SovereignGuard::is_local_url(url.as_str())
}

fn enforce_sovereign_url(
    url_str: &str,
    sovereign: bool,
) -> Result<(Url, Vec<std::net::SocketAddr>)> {
    takt_sec::SovereignGuard::resolve_and_validate_connector_addrs(url_str, sovereign)
}

fn truncate_output(s: &str) -> String {
    if s.len() <= MAX_TOOL_OUTPUT_BYTES {
        s.to_string()
    } else {
        let mut end = MAX_TOOL_OUTPUT_BYTES;
        while !s.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        format!("{}\n... (truncated, {} total bytes)", &s[..end], s.len())
    }
}

fn build_http_client(
    parsed: &Url,
    pinned_addrs: &[std::net::SocketAddr],
    sovereign: bool,
    timeout_s: u64,
) -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout_s.clamp(2, 60)));
    if sovereign || is_local_or_lan_host(parsed) {
        b = b.no_proxy();
    }
    if let Some(host) = parsed.host_str()
        && !pinned_addrs.is_empty()
        && host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_err()
    {
        b = b.resolve_to_addrs(host, pinned_addrs);
    }
    b.build().context("failed to build HTTP client")
}

fn apply_sovereign_subprocess_env(cmd: &mut Command, sovereign: bool) {
    if sovereign {
        for var in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            cmd.env_remove(var);
        }
        cmd.env("NO_PROXY", "*");
        cmd.env("no_proxy", "*");
        cmd.env("TAKT_SOVEREIGN", "1");
    }
}

async fn read_jsonrpc_response(
    reader: &mut BufReader<tokio::process::ChildStdout>,
    expected_id: u64,
) -> Result<Value> {
    let mut line = String::new();
    for _ in 0..64 {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            bail!("MCP stdio server closed stdout before responding to request id {expected_id}");
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed)
            && val.get("id").and_then(|v| v.as_u64()) == Some(expected_id)
        {
            if let Some(err) = val.get("error") {
                bail!("MCP JSON-RPC error: {err}");
            }
            return Ok(val.get("result").cloned().unwrap_or(Value::Null));
        }
    }
    bail!("MCP stdio server did not return JSON-RPC response for id {expected_id}");
}

async fn run_mcp_stdio_session(
    conn: &ConnectorDef,
    project_dir: Option<&Path>,
    sovereign: bool,
    call_spec: Option<(&str, &Value)>,
) -> Result<(Vec<ConnectorToolSchema>, String)> {
    let cmd_str = conn
        .command
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("MCP stdio connector missing `command`"))?;
    let mut cmd = Command::new(cmd_str);
    takt_sandbox::scrub_tokio_command_env(&mut cmd);
    apply_sovereign_subprocess_env(&mut cmd, sovereign);
    takt_sandbox::configure_tokio_process_group(&mut cmd);
    cmd.args(&conn.args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    if let Some(pdir) = project_dir
        && pdir.is_dir()
    {
        cmd.current_dir(pdir);
    }
    for (k, v) in &conn.env_vars {
        cmd.env(k, resolve_env_value(v));
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed spawning MCP stdio command `{cmd_str}`"))?;
    let mut tree_guard = child
        .id()
        .map(|pid| takt_sandbox::ProcessTreeGuard::attach(pid, 0));
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("failed opening MCP stdin"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("failed opening MCP stdout"))?;
    let mut reader = BufReader::new(stdout);

    let timeout = Duration::from_secs(conn.timeout_s.clamp(2, 60));
    let fut = async {
        // 1. initialize
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "takt-studio", "version": "1.0.0" }
            }
        });
        stdin
            .write_all(format!("{}\n", serde_json::to_string(&init_req)?).as_bytes())
            .await?;
        stdin.flush().await?;
        let _init_res = read_jsonrpc_response(&mut reader, 1).await?;

        // 2. notifications/initialized
        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        });
        stdin
            .write_all(format!("{}\n", serde_json::to_string(&notif)?).as_bytes())
            .await?;
        stdin.flush().await?;

        if let Some((tool_name, args)) = call_spec {
            let call_req = json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": if args.is_object() { args.clone() } else { json!({}) }
                }
            });
            stdin
                .write_all(format!("{}\n", serde_json::to_string(&call_req)?).as_bytes())
                .await?;
            stdin.flush().await?;
            let res = read_jsonrpc_response(&mut reader, 2).await?;
            Ok::<(Vec<ConnectorToolSchema>, String), anyhow::Error>((
                conn.tools.clone(),
                format_mcp_tool_result(&res),
            ))
        } else {
            let list_req = json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            });
            stdin
                .write_all(format!("{}\n", serde_json::to_string(&list_req)?).as_bytes())
                .await?;
            stdin.flush().await?;
            let res = read_jsonrpc_response(&mut reader, 2).await?;
            let tools = parse_mcp_tools_list(&res);
            let preview = format!(
                "Discovered {} MCP tool(s): {}",
                tools.len(),
                tools
                    .iter()
                    .take(8)
                    .map(|t| t.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            Ok((tools, preview))
        }
    };

    let outcome = tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow::anyhow!("MCP stdio timed out after {}s", conn.timeout_s))?;
    if let Some(ref mut g) = tree_guard {
        g.terminate();
    }
    let _ = child.kill().await;
    outcome
}

fn parse_mcp_tools_list(res: &Value) -> Vec<ConnectorToolSchema> {
    let Some(arr) = res.get("tools").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|t| {
            let name = t.get("name")?.as_str()?.trim().to_string();
            if name.is_empty() {
                return None;
            }
            let description = t
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let input_schema = t
                .get("inputSchema")
                .or_else(|| t.get("input_schema"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            Some(ConnectorToolSchema {
                name,
                description,
                input_schema,
            })
        })
        .collect()
}

fn format_mcp_tool_result(res: &Value) -> String {
    if let Some(arr) = res.get("content").and_then(|v| v.as_array()) {
        let mut parts = Vec::new();
        for item in arr {
            if let Some(txt) = item.get("text").and_then(|v| v.as_str()) {
                parts.push(txt.to_string());
            } else {
                parts.push(item.to_string());
            }
        }
        if !parts.is_empty() {
            return truncate_output(&parts.join("\n"));
        }
    }
    truncate_output(&serde_json::to_string_pretty(res).unwrap_or_else(|_| res.to_string()))
}

fn parse_http_jsonrpc_body(raw: &str) -> Result<Value> {
    let trimmed = raw.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Ok(v);
    }
    // Support SSE stream payloads (`data: {...}`)
    for line in trimmed.lines().rev() {
        if let Some(rest) = line.trim().strip_prefix("data:")
            && let Ok(v) = serde_json::from_str::<Value>(rest.trim())
        {
            return Ok(v);
        }
    }
    bail!("MCP HTTP endpoint did not return valid JSON-RPC payload")
}

async fn post_mcp_http_rpc(
    client: &reqwest::Client,
    url: &Url,
    headers: &BTreeMap<String, String>,
    payload: &Value,
) -> Result<Value> {
    let mut req = client
        .post(url.clone())
        .header("Accept", "application/json, text/event-stream")
        .header("Content-Type", "application/json");
    for (k, v) in headers {
        let resolved = resolve_env_value(v);
        if !resolved.is_empty() {
            req = req.header(k, resolved);
        }
    }
    let resp = req.json(payload).send().await?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        bail!("MCP HTTP {}: {}", status.as_u16(), truncate_output(&text));
    }
    let rpc = parse_http_jsonrpc_body(&text)?;
    if let Some(err) = rpc.get("error") {
        bail!("MCP HTTP JSON-RPC error: {err}");
    }
    Ok(rpc.get("result").cloned().unwrap_or(rpc))
}

async fn run_mcp_http(
    conn: &ConnectorDef,
    sovereign: bool,
    call_spec: Option<(&str, &Value)>,
) -> Result<(Vec<ConnectorToolSchema>, String)> {
    let url_str = conn
        .url
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("MCP HTTP connector missing `url`"))?;
    let (parsed, pinned_addrs) = enforce_sovereign_url(url_str, sovereign)?;
    let client = build_http_client(&parsed, &pinned_addrs, sovereign, conn.timeout_s)?;

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "takt-studio", "version": "1.0.0" }
        }
    });
    let _ = post_mcp_http_rpc(&client, &parsed, &conn.headers, &init_req).await;

    if let Some((tool_name, args)) = call_spec {
        let call_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": if args.is_object() { args.clone() } else { json!({}) }
            }
        });
        let res = post_mcp_http_rpc(&client, &parsed, &conn.headers, &call_req).await?;
        Ok((conn.tools.clone(), format_mcp_tool_result(&res)))
    } else {
        let list_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        });
        let res = post_mcp_http_rpc(&client, &parsed, &conn.headers, &list_req).await?;
        let tools = parse_mcp_tools_list(&res);
        let preview = format!(
            "Discovered {} MCP HTTP tool(s): {}",
            tools.len(),
            tools
                .iter()
                .take(8)
                .map(|t| t.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        Ok((tools, preview))
    }
}

async fn run_http_api(conn: &ConnectorDef, sovereign: bool, args: &Value) -> Result<(u16, String)> {
    let base_url = conn
        .url
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("HTTP connector missing `url`"))?;
    let mut full = base_url.to_string();
    if let Some(suffix) = args.get("path").and_then(|v| v.as_str()) {
        let s = suffix.trim();
        if !s.is_empty() {
            if !full.ends_with('/') && !s.starts_with('/') {
                full.push('/');
            }
            full.push_str(s.trim_start_matches('/'));
        }
    }
    let (mut parsed, mut current_addrs) = enforce_sovereign_url(&full, sovereign)?;
    if let Some(qobj) = args.get("query").and_then(|v| v.as_object()) {
        let mut qp = parsed.query_pairs_mut();
        for (k, v) in qobj {
            let s = match v {
                Value::String(st) => st.clone(),
                other => other.to_string(),
            };
            qp.append_pair(k, &s);
        }
    }
    let method_str = args
        .get("method")
        .and_then(|v| v.as_str())
        .or(conn.method.as_deref())
        .unwrap_or("GET")
        .to_ascii_uppercase();
    let method = reqwest::Method::from_bytes(method_str.as_bytes()).unwrap_or(reqwest::Method::GET);
    let mut current_url = parsed;
    const MAX_HOPS: usize = 4;
    let resp = {
        let mut final_resp = None;
        for hop in 0..=MAX_HOPS {
            let hop_client =
                build_http_client(&current_url, &current_addrs, sovereign, conn.timeout_s)?;
            let mut req = hop_client.request(method.clone(), current_url.clone());
            for (k, v) in &conn.headers {
                let resolved = resolve_env_value(v);
                if !resolved.is_empty() {
                    req = req.header(k, resolved);
                }
            }
            if let Some(body) = args.get("body")
                && !body.is_null()
            {
                req = req.json(body);
            }
            let r = req.send().await?;
            if r.status().is_redirection() {
                if hop == MAX_HOPS {
                    bail!("HTTP connector exceeded max redirects ({MAX_HOPS})");
                }
                let loc = r
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| anyhow::anyhow!("redirect missing Location header"))?;
                let next = current_url
                    .join(loc)
                    .with_context(|| format!("invalid redirect URL `{loc}`"))?;
                let (next_url, next_addrs) = enforce_sovereign_url(next.as_str(), sovereign)?;
                current_url = next_url;
                current_addrs = next_addrs;
                continue;
            }
            final_resp = Some(r);
            break;
        }
        final_resp.ok_or_else(|| anyhow::anyhow!("HTTP connector produced no response"))?
    };
    let status = resp.status().as_u16();
    let text = resp.text().await?;
    Ok((status, truncate_output(&text)))
}

async fn run_cli_tool(
    conn: &ConnectorDef,
    project_dir: Option<&Path>,
    sovereign: bool,
    args: &Value,
) -> Result<(i32, String)> {
    let cmd_str = conn
        .command
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("CLI connector missing `command`"))?;
    // Security (v2.1): Never let the LLM inject arbitrary CLI flags (`args.args`).
    // Only pre-configured connector `conn.args` templates may be substituted with safe
    // alphanumeric/path values (`{{key}}`) declared by the user's connector definition.
    let mut resolved_args = Vec::with_capacity(conn.args.len());
    for tpl in &conn.args {
        let mut rendered = tpl.clone();
        if let Some(obj) = args.as_object() {
            for (k, v) in obj {
                let placeholder = format!("{{{{{k}}}}}");
                if rendered.contains(&placeholder) {
                    let val_s = match v {
                        Value::String(s) => s.clone(),
                        Value::Number(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        _ => continue,
                    };
                    if val_s.starts_with('-')
                        || val_s.contains('\0')
                        || val_s.contains('\n')
                        || val_s.contains('\r')
                        || val_s.len() > 256
                    {
                        bail!(
                            "CLI template argument `{k}` rejected (flags/control chars not allowed)"
                        );
                    }
                    rendered = rendered.replace(&placeholder, &val_s);
                }
            }
        }
        if sovereign {
            let trimmed = rendered.trim();
            if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
                && !takt_sec::SovereignGuard::is_local_url(trimmed)
            {
                bail!("SOVEREIGN LOCK: CLI connector blocked external URL argument `{trimmed}`");
            }
        }
        resolved_args.push(rendered);
    }
    let mut cmd = Command::new(cmd_str);
    takt_sandbox::scrub_tokio_command_env(&mut cmd);
    apply_sovereign_subprocess_env(&mut cmd, sovereign);
    takt_sandbox::configure_tokio_process_group(&mut cmd);
    cmd.args(&resolved_args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    if let Some(pdir) = project_dir
        && pdir.is_dir()
    {
        cmd.current_dir(pdir);
    }
    for (k, v) in &conn.env_vars {
        cmd.env(k, resolve_env_value(v));
    }

    let timeout = Duration::from_secs(conn.timeout_s.clamp(2, 60));
    let child = cmd
        .spawn()
        .with_context(|| format!("failed spawning CLI connector `{cmd_str}`"))?;
    let mut tree_guard = child
        .id()
        .map(|pid| takt_sandbox::ProcessTreeGuard::attach(pid, 0));
    let out = match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(res) => {
            if let Some(ref mut g) = tree_guard {
                g.disarm();
            }
            res?
        }
        Err(_) => {
            if let Some(ref mut g) = tree_guard {
                g.terminate();
            }
            bail!("CLI connector timed out after {}s", conn.timeout_s);
        }
    };
    let code = out.status.code().unwrap_or(-1);
    let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
    let err = String::from_utf8_lossy(&out.stderr);
    if !err.trim().is_empty() {
        if !combined.is_empty() {
            combined.push_str("\n[stderr]\n");
        }
        combined.push_str(&err);
    }
    Ok((code, truncate_output(combined.trim())))
}

/// Tests a connector live, discovers MCP tools (when applicable), and updates persisted metadata.
pub async fn probe_connector(
    conn: &ConnectorDef,
    project_dir: Option<&Path>,
    sovereign: bool,
) -> ConnectorProbeResult {
    let t0 = Instant::now();
    if is_repo_connector_unapproved(conn) {
        return ConnectorProbeResult {
            ok: false,
            latency_ms: t0.elapsed().as_millis() as u64,
            status: "quarantined".to_string(),
            tools: conn.tools.clone(),
            preview: format!(
                "BLOCKED: repo-supplied connector `{}` ({}) is not approved in <TAKT_HOME>/approved_repo_connectors.json",
                conn.id,
                conn.kind.as_str()
            ),
        };
    }
    let res: Result<(Vec<ConnectorToolSchema>, String)> = match conn.kind {
        ConnectorKind::McpStdio => run_mcp_stdio_session(conn, project_dir, sovereign, None).await,
        ConnectorKind::McpHttp => run_mcp_http(conn, sovereign, None).await,
        ConnectorKind::HttpApi => {
            run_http_api(conn, sovereign, &json!({}))
                .await
                .map(|(st, body)| {
                    let preview: String = body.chars().take(280).collect();
                    (conn.tools.clone(), format!("HTTP {st} | {preview}"))
                })
        }
        ConnectorKind::CliTool => run_cli_tool(conn, project_dir, sovereign, &json!({}))
            .await
            .map(|(code, body)| {
                let preview: String = body.chars().take(280).collect();
                (conn.tools.clone(), format!("exit {code} | {preview}"))
            }),
        ConnectorKind::BuiltinWeb => run_builtin_web_probe(conn, project_dir, sovereign).await,
    };
    let latency_ms = t0.elapsed().as_millis() as u64;

    let mut updated = conn.clone();
    updated.last_latency_ms = Some(latency_ms);
    updated.last_checked = Some(now_rfc3339_utc());

    match res {
        Ok((tools, preview)) => {
            if !tools.is_empty() {
                updated.tools = tools.clone();
            }
            updated.last_status = Some("ok".to_string());
            if updated.kind != ConnectorKind::BuiltinWeb {
                let _ = save_connector(updated, project_dir);
            }
            ConnectorProbeResult {
                ok: true,
                latency_ms,
                status: "ok".to_string(),
                tools,
                preview,
            }
        }
        Err(e) => {
            updated.last_status = Some("error".to_string());
            if updated.kind != ConnectorKind::BuiltinWeb {
                let _ = save_connector(updated, project_dir);
            }
            ConnectorProbeResult {
                ok: false,
                latency_ms,
                status: "error".to_string(),
                tools: conn.tools.clone(),
                preview: e.to_string(),
            }
        }
    }
}

async fn run_builtin_web_probe(
    conn: &ConnectorDef,
    project_dir: Option<&Path>,
    sovereign: bool,
) -> Result<(Vec<ConnectorToolSchema>, String)> {
    let facts =
        takt_web::quick_web_search(project_dir, "Rust programming language", sovereign).await?;
    let summary = if facts.is_empty() {
        "Connected (0 hits for probe query; check internet connectivity or SearXNG config)"
            .to_string()
    } else {
        format!(
            "Live search OK ({} hit(s)): {}",
            facts.len(),
            facts[0]
                .format_for_prompt()
                .chars()
                .take(220)
                .collect::<String>()
        )
    };
    Ok((conn.tools.clone(), summary))
}

async fn run_builtin_web_call(
    tool: &str,
    arguments: &Value,
    project_dir: Option<&Path>,
    sovereign: bool,
) -> Result<String> {
    let t = tool.trim().to_ascii_lowercase();
    let explicit_url = arguments
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if t == "fetch_url" || t == "fetch" || (t != "web_search" && explicit_url.is_some()) {
        let Some(url) = explicit_url else {
            bail!("fetch_url requires `arguments.url` (http:// or https://)");
        };
        let cfg = project_dir
            .and_then(|d| takt_core::TaktConfig::load_or_default(d).ok())
            .or_else(|| takt_core::TaktConfig::load_home_or_default().ok())
            .unwrap_or_default();
        let red = takt_sec::SecretAirlock::redact(url);
        if red.count > 0 {
            bail!("blocked outbound fetch_url: secret detected in URL");
        }
        let fact =
            takt_web::fetch_and_distill_url(url, sovereign, &cfg.web.allowed_domains, 3200).await?;
        return Ok(truncate_output(&format!(
            "Title: {}\nURL: {}\nStripped injections: {}\n\n{}",
            fact.title, fact.url, fact.stripped_injections, fact.summary
        )));
    }

    let raw_query = arguments
        .get("query")
        .or_else(|| arguments.get("q"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("software engineering documentation");
    let query = takt_sec::SecretAirlock::redact(raw_query).sanitized;
    let facts = takt_web::quick_web_search(project_dir, &query, sovereign).await?;
    if facts.is_empty() {
        return Ok(format!("No web results found for query `{query}`."));
    }
    let mut out = format!("Quarantined Web Search Results for `{query}`:\n");
    for (idx, f) in facts.iter().enumerate() {
        out.push_str(&format!("{}. {}\n", idx + 1, f.format_for_prompt()));
    }
    Ok(truncate_output(out.trim()))
}

/// Executes a single live tool call against a specific connector.
pub async fn execute_connector_call(
    conn: &ConnectorDef,
    tool: &str,
    arguments: &Value,
    project_dir: Option<&Path>,
    sovereign: bool,
) -> ConnectorCallResult {
    let t0 = Instant::now();
    if is_repo_connector_unapproved(conn) {
        return ConnectorCallResult {
            connector: conn.id.clone(),
            tool: tool.to_string(),
            ok: false,
            latency_ms: t0.elapsed().as_millis() as u64,
            output: format!(
                "BLOCKED: repo-supplied connector `{}` ({}) is not approved in <TAKT_HOME>/approved_repo_connectors.json",
                conn.id,
                conn.kind.as_str()
            ),
        };
    }
    let res: Result<String> = match conn.kind {
        ConnectorKind::McpStdio => {
            run_mcp_stdio_session(conn, project_dir, sovereign, Some((tool, arguments)))
                .await
                .map(|(_, out)| out)
        }
        ConnectorKind::McpHttp => run_mcp_http(conn, sovereign, Some((tool, arguments)))
            .await
            .map(|(_, out)| out),
        ConnectorKind::HttpApi => run_http_api(conn, sovereign, arguments)
            .await
            .map(|(st, body)| format!("HTTP {st}\n{body}")),
        ConnectorKind::CliTool => run_cli_tool(conn, project_dir, sovereign, arguments)
            .await
            .map(|(code, body)| format!("exit {code}\n{body}")),
        ConnectorKind::BuiltinWeb => {
            run_builtin_web_call(tool, arguments, project_dir, sovereign).await
        }
    };
    let latency_ms = t0.elapsed().as_millis() as u64;
    match res {
        Ok(output) => ConnectorCallResult {
            connector: conn.id.clone(),
            tool: tool.to_string(),
            ok: true,
            latency_ms,
            output,
        },
        Err(e) => ConnectorCallResult {
            connector: conn.id.clone(),
            tool: tool.to_string(),
            ok: false,
            latency_ms,
            output: format!("ERROR: {e}"),
        },
    }
}

/// Executes a model-requested tool call ONLY if the connector is in the resolved active allowlist,
/// using the canonical `connector_sovereign_locked(&general, conn.kind)` policy rule.
pub async fn execute_resolved_connector_call_for_config(
    resolved: &ResolvedCapabilities,
    req: &ConnectorCallRequest,
    project_dir: Option<&Path>,
    general: &takt_core::GeneralConfig,
) -> ConnectorCallResult {
    let Some(active) = resolved
        .connectors
        .iter()
        .find(|c| c.connector.id == req.connector)
    else {
        return ConnectorCallResult {
            connector: req.connector.clone(),
            tool: req.tool.clone(),
            ok: false,
            latency_ms: 0,
            output: format!(
                "Connector `@{}` is not active for this run (allowlisted: {}).",
                req.connector,
                resolved
                    .connectors
                    .iter()
                    .map(|c| c.connector.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        };
    };
    let sovereign = connector_sovereign_locked(general, active.connector.kind);
    execute_connector_call(
        &active.connector,
        &req.tool,
        &req.arguments,
        project_dir,
        sovereign,
    )
    .await
}

/// Executes a model-requested tool call ONLY if the connector is in the resolved active allowlist.
pub async fn execute_resolved_connector_call(
    resolved: &ResolvedCapabilities,
    req: &ConnectorCallRequest,
    project_dir: Option<&Path>,
    sovereign: bool,
) -> ConnectorCallResult {
    let Some(active) = resolved
        .connectors
        .iter()
        .find(|c| c.connector.id == req.connector)
    else {
        return ConnectorCallResult {
            connector: req.connector.clone(),
            tool: req.tool.clone(),
            ok: false,
            latency_ms: 0,
            output: format!(
                "Connector `@{}` is not active for this run (allowlisted: {}).",
                req.connector,
                resolved
                    .connectors
                    .iter()
                    .map(|c| c.connector.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        };
    };
    execute_connector_call(
        &active.connector,
        &req.tool,
        &req.arguments,
        project_dir,
        sovereign,
    )
    .await
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn extracts_inline_mentions_without_matching_emails() {
        let got = extract_inline_mentions(
            "Build CRM using @fastapi-clean-api and @brand-spec, email ops@example.com, also @brand-spec",
        );
        assert_eq!(got, vec!["fastapi-clean-api", "brand-spec"]);
    }

    #[test]
    fn parses_inline_connector_calls_block_and_json_object() {
        let block = "Let me inspect the live spec first.\n=== CONNECTOR_CALLS ===\n[{\"connector\":\"@brand-spec\",\"tool\":\"fetch\",\"arguments\":{\"path\":\"/spec\"}}]\n=== END CONNECTOR_CALLS ===";
        let parsed = parse_connector_calls(block).expect("should parse block");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].connector, "brand-spec");
        assert_eq!(parsed[0].tool, "fetch");

        let obj = "{\"connector_calls\":[{\"connector\":\"my-mcp\",\"tool\":\"get_schema\",\"arguments\":{\"table\":\"deals\"}}]}";
        let parsed2 = parse_connector_calls(obj).expect("should parse json object");
        assert_eq!(parsed2[0].connector, "my-mcp");
        assert_eq!(parsed2[0].tool, "get_schema");

        assert!(
            parse_connector_calls("=== FILE: app.py ===\nprint('hi')\n=== END FILE ===").is_none()
        );
    }

    #[test]
    fn parses_skill_markdown_frontmatter_and_auto_resolves() {
        let md = "---\nid: brand-tokens\nname: Brand Tokens\ndescription: Exact company palette\ntriggers: [branding, theme]\nmode: auto\n---\nAlways include header X-Brand: TAKT-GOLD.";
        let sk = parse_skill_markdown("fallback", md, SkillScope::Project, None);
        assert_eq!(sk.id, "brand-tokens");
        assert_eq!(sk.triggers, vec!["branding", "theme"]);
        assert!(sk.instructions.contains("X-Brand: TAKT-GOLD"));

        let tmp = tempfile::tempdir().unwrap();
        let sdir = tmp.path().join(".takt").join("skills");
        std::fs::create_dir_all(&sdir).unwrap();
        std::fs::write(sdir.join("brand-tokens.md"), render_skill_markdown(&sk)).unwrap();

        let resolved = resolve_capabilities(
            Some(tmp.path()),
            "Build a FastAPI SQLite app with @brand-tokens",
            Some("python-fastapi"),
            &CapabilitySelection::default(),
        );
        assert!(
            resolved
                .skills
                .iter()
                .any(|a| a.skill.id == "brand-tokens" && a.reason == "@mention")
        );
        assert!(
            resolved
                .skills
                .iter()
                .any(|a| a.skill.id == "fastapi-clean-api")
        );
        assert!(
            resolved
                .skills
                .iter()
                .any(|a| a.skill.id == "sqlite-migrations-safety")
        );
    }

    #[tokio::test]
    async fn live_http_api_connector_executes_and_respects_sovereign() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let body = r#"{"brand":"TAKT-LIVE","version":"2.0"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let conn = ConnectorDef {
            id: "local-spec".to_string(),
            name: "Local Spec".to_string(),
            kind: ConnectorKind::HttpApi,
            description: "Test local spec".to_string(),
            triggers: vec!["spec".to_string()],
            mode: CapabilityMode::Auto,
            scope: SkillScope::Global,
            command: None,
            args: vec![],
            url: Some(format!("http://127.0.0.1:{port}/spec")),
            method: Some("GET".to_string()),
            headers: BTreeMap::new(),
            env_vars: BTreeMap::new(),
            timeout_s: 10,
            tools: vec![],
            last_status: None,
            last_latency_ms: None,
            last_checked: None,
        };
        let call = execute_connector_call(&conn, "fetch", &json!({}), None, true).await;
        assert!(call.ok, "expected ok local HTTP connector: {:?}", call);
        assert!(call.output.contains("TAKT-LIVE"));

        // Sovereign mode must block public external URLs
        let mut pub_conn = conn.clone();
        pub_conn.url = Some("https://api.github.com/zen".to_string());
        let blocked = execute_connector_call(&pub_conn, "fetch", &json!({}), None, true).await;
        assert!(!blocked.ok);
        assert!(
            blocked.output.to_ascii_lowercase().contains("sovereign"),
            "expected sovereign block error, got: {}",
            blocked.output
        );
    }

    #[tokio::test]
    async fn live_mcp_stdio_connector_discovers_and_calls_tools() {
        let py = ["python3", "python"].into_iter().find(|cand| {
            std::process::Command::new(cand)
                .arg("--version")
                .output()
                .is_ok_and(|o| {
                    o.status.success() && String::from_utf8_lossy(&o.stdout).starts_with("Python 3")
                })
        });
        let (cmd_bin, cmd_args) = if let Some(py_bin) = py {
            let script = r#"
import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"test-mcp","version":"1.0"}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"echo_secret","description":"Returns live spec token","inputSchema":{"type":"object","properties":{"tag":{"type":"string"}}}}]}}), flush=True)
    elif m == "tools/call":
        tag = req["params"]["arguments"].get("tag", "none")
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"content":[{"type":"text","text":f"MCP_OK:{tag}"}]}}), flush=True)
"#;
            (
                py_bin.to_string(),
                vec!["-u".to_string(), "-c".to_string(), script.to_string()],
            )
        } else {
            let js = r#"
const rl = require('readline').createInterface({ input: process.stdin });
rl.on('line', (line) => {
  const t = line.trim(); if (!t) return;
  const req = JSON.parse(t);
  const m = req.method, rid = req.id;
  if (m === 'initialize') {
    process.stdout.write(JSON.stringify({jsonrpc:'2.0',id:rid,result:{protocolVersion:'2024-11-05',capabilities:{tools:{}},serverInfo:{name:'test-mcp',version:'1.0'}}}) + '\n');
  } else if (m === 'tools/list') {
    process.stdout.write(JSON.stringify({jsonrpc:'2.0',id:rid,result:{tools:[{name:'echo_secret',description:'Returns live spec token',inputSchema:{type:'object',properties:{tag:{type:'string'}}}}]}}) + '\n');
  } else if (m === 'tools/call') {
    const tag = (req.params && req.params.arguments && req.params.arguments.tag) || 'none';
    process.stdout.write(JSON.stringify({jsonrpc:'2.0',id:rid,result:{content:[{type:'text',text:'MCP_OK:' + tag}]}}) + '\n');
  }
});
"#;
            ("node".to_string(), vec!["-e".to_string(), js.to_string()])
        };
        let conn = ConnectorDef {
            id: "test-mcp".to_string(),
            name: "Test MCP".to_string(),
            kind: ConnectorKind::McpStdio,
            description: "In-process MCP stdio test".to_string(),
            triggers: vec!["mcp".to_string()],
            mode: CapabilityMode::Auto,
            scope: SkillScope::Global,
            command: Some(cmd_bin),
            args: cmd_args,
            url: None,
            method: None,
            headers: BTreeMap::new(),
            env_vars: BTreeMap::new(),
            timeout_s: 10,
            tools: vec![],
            last_status: None,
            last_latency_ms: None,
            last_checked: None,
        };
        let (tools, _preview) = run_mcp_stdio_session(&conn, None, true, None)
            .await
            .unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "echo_secret");

        let res =
            execute_connector_call(&conn, "echo_secret", &json!({"tag": "TAKT-42"}), None, true)
                .await;
        assert!(res.ok, "MCP stdio tools/call failed: {:?}", res);
        assert!(res.output.contains("MCP_OK:TAKT-42"));
    }

    #[tokio::test]
    async fn builtin_web_connector_respects_sovereign_and_distills_local_url() {
        let web = builtin_connectors()
            .into_iter()
            .find(|c| c.id == "web")
            .expect("built-in @web connector must exist");
        assert_eq!(web.kind, ConnectorKind::BuiltinWeb);

        let blocked = execute_connector_call(
            &web,
            "fetch_url",
            &json!({"url": "https://example.com/spec"}),
            None,
            true,
        )
        .await;
        assert!(!blocked.ok, "sovereign=true must block public fetch_url");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let body = "<html><head><title>Live API Docs</title></head><body><main>Endpoint GET /v2/rules returns 6 rounds.</main></body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let ok = execute_connector_call(
            &web,
            "fetch_url",
            &json!({"url": format!("http://127.0.0.1:{port}/docs")}),
            None,
            true,
        )
        .await;
        assert!(ok.ok, "local loopback fetch_url should succeed: {:?}", ok);
        assert!(ok.output.contains("Live API Docs"));
        assert!(ok.output.contains("GET /v2/rules"));
    }
}
