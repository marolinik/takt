//! TAKT Studio v2.1 API handlers:
//! - Persistent Conversational Agent (`GET /api/chat/turns`, `POST /api/chat/send`, `POST /api/chat/undo`)
//! - 4 Art-Directed Design Kits (`GET /api/design-kits`)
//! - Zero-Config `⚡ Roast & Heal Any Vibe-Coded App` (`POST /api/roast`, `POST /api/roast/heal`)
//! - Hash-Pinned Paste-to-Install Approval Cards for MCP JSON & `SKILL.md`
//!   (`POST /api/capabilities/paste-preview`, `POST /api/capabilities/paste-install`)
//! - Workspace-level Preview Launcher (`POST /api/preview/start-workspace`)

use crate::studio::{build_roast_autopsy_card, strip_unc_prefix};
use crate::{AdminState, find_project_record, parse_query_param, write_json};
use anyhow::{Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use takt_build::{
    AgentChatRequest, CapabilityMode, ConnectorDef, ConnectorKind, DesignKit, LiveLogEvent,
    SkillScope, StudioDb, heal_roast_escapes, parse_skill_markdown, roast_directory,
    run_agent_chat_turn, sanitize_capability_id, save_connector, save_skill,
};
use takt_core::TaktConfig;
use tokio::net::TcpStream;

fn resolve_target_dir_and_id(
    state: &Arc<AdminState>,
    project_id: Option<&str>,
) -> (PathBuf, String, String) {
    if let Some(pid) = project_id.map(str::trim).filter(|s| !s.is_empty())
        && let Some((pdir, rec)) = find_project_record(state, pid)
    {
        return (pdir, rec.id, rec.name);
    }
    let ws = state.current_workspace();
    let name = ws
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("workspace")
        .to_string();
    (ws, format!("ws-{}", sanitize_capability_id(&name)), name)
}

pub(crate) async fn handle_get_design_kits(stream: &mut TcpStream) -> Result<()> {
    write_json(
        stream,
        200,
        "OK",
        &json!({ "kits": DesignKit::catalog_json() }),
    )
    .await
}

pub(crate) async fn handle_get_chat_turns(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    query: &str,
) -> Result<()> {
    let pid_opt = parse_query_param(query, "project");
    let (dir, pid, pname) = resolve_target_dir_and_id(state, pid_opt.as_deref());
    let (turns, checkpoints, roasts) = tokio::task::spawn_blocking(move || {
        let Ok(db) = StudioDb::open(&dir) else {
            return (Vec::new(), Vec::new(), Vec::new());
        };
        let t = db.list_turns(&pid, 100).unwrap_or_default();
        let c = db.list_checkpoints(&pid, 20).unwrap_or_default();
        let r = db.list_roast_runs(&pname, 10).unwrap_or_default();
        (t, c, r)
    })
    .await?;
    write_json(
        stream,
        200,
        "OK",
        &json!({
            "turns": turns,
            "checkpoints": checkpoints,
            "roast_runs": roasts,
        }),
    )
    .await
}

#[derive(Deserialize)]
struct ChatSendBody {
    #[serde(default)]
    project_id: Option<String>,
    message: String,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    design_kit: Option<String>,
    #[serde(default)]
    gear: Option<String>,
    #[serde(default)]
    inspected_element: Option<takt_build::InspectedElementContext>,
    #[serde(default)]
    skills: Vec<String>,
    #[serde(default)]
    connectors: Vec<String>,
    #[serde(default)]
    disabled_capabilities: Vec<String>,
    #[serde(default)]
    trust_group: Option<String>,
}

pub(crate) async fn handle_post_chat_send(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: ChatSendBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    if parsed.message.trim().is_empty() {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "message cannot be empty"}),
        )
        .await;
    }

    let (dir, pid, pname) = resolve_target_dir_and_id(state, parsed.project_id.as_deref());
    let ws_id = strip_unc_prefix(&state.current_workspace());
    let jobs = Arc::clone(&state.jobs);
    let events = Arc::clone(&state.events);
    let job_id = jobs.start(
        "agent_chat",
        pname.clone(),
        format!("Agent turn on `{pname}`"),
    );
    let jid = job_id.clone();

    let req = AgentChatRequest {
        message: parsed.message,
        mode: parsed.mode,
        design_kit: parsed.design_kit,
        gear: parsed.gear,
        inspected_element: parsed.inspected_element,
        skills: parsed.skills,
        connectors: parsed.connectors,
        disabled_capabilities: parsed.disabled_capabilities,
        trust_group: parsed.trust_group,
    };

    tokio::spawn(async move {
        let cfg = TaktConfig::load_or_default(&dir).unwrap_or_default();
        let ev_tok = Arc::clone(&events);
        let jid_tok = jid.clone();
        let pid_tok = pid.clone();
        let jobs_log = Arc::clone(&jobs);
        let jid_log = jid.clone();

        let res = run_agent_chat_turn(
            &dir,
            &ws_id,
            &pid,
            &cfg,
            &req,
            move |delta| {
                ev_tok.publish(
                    "chat_delta",
                    json!({
                        "job_id": jid_tok,
                        "project_id": pid_tok,
                        "delta": delta,
                    }),
                );
            },
            move |log_ev| {
                jobs_log.push(&jid_log, log_ev);
            },
        )
        .await;

        match res {
            Ok(reply) => {
                events.publish(
                    "chat_done",
                    json!({
                        "job_id": jid,
                        "project_id": pid,
                        "reply": reply,
                    }),
                );
                if reply.preview_reload {
                    events.publish(
                        "preview_reload",
                        json!({
                            "project_id": pid,
                            "files_changed": reply.files_changed,
                        }),
                    );
                }
                jobs.finish(
                    &jid,
                    true,
                    format!(
                        "Turn done ({} file(s), +{}/-{})",
                        reply.files_changed.len(),
                        reply.added_lines,
                        reply.removed_lines
                    ),
                );
            }
            Err(e) => {
                events.publish(
                    "chat_error",
                    json!({
                        "job_id": jid,
                        "project_id": pid,
                        "error": e.to_string(),
                    }),
                );
                jobs.push(&jid, LiveLogEvent::new("error", e.to_string(), None));
                jobs.finish(&jid, false, e.to_string());
            }
        }
    });

    write_json(stream, 202, "Accepted", &json!({ "job_id": job_id })).await
}

#[derive(Deserialize)]
struct ChatUndoBody {
    #[serde(default)]
    project_id: Option<String>,
    checkpoint_id: String,
}

pub(crate) async fn handle_post_chat_undo(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: ChatUndoBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let (dir, pid, _) = resolve_target_dir_and_id(state, parsed.project_id.as_deref());
    let cid = parsed.checkpoint_id.clone();
    let res = tokio::task::spawn_blocking(move || {
        let db = StudioDb::open(&dir)?;
        db.restore_checkpoint(&cid)
    })
    .await?;
    match res {
        Ok(restored) => {
            state.events.publish(
                "preview_reload",
                json!({ "project_id": pid, "checkpoint_id": parsed.checkpoint_id }),
            );
            write_json(
                stream,
                200,
                "OK",
                &json!({ "ok": true, "restored_files": restored, "checkpoint_id": parsed.checkpoint_id }),
            )
            .await
        }
        Err(e) => {
            write_json(
                stream,
                400,
                "Bad Request",
                &json!({ "error": e.to_string() }),
            )
            .await
        }
    }
}

#[derive(Deserialize, Default)]
struct RoastBody {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    dir: Option<String>,
    #[serde(default)]
    max_attempts: Option<usize>,
}

fn resolve_roast_dir(state: &Arc<AdminState>, parsed: &RoastBody) -> (PathBuf, String) {
    if let Some(ref raw) = parsed.dir
        && !raw.trim().is_empty()
    {
        let p = PathBuf::from(raw.trim());
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("repo")
            .to_string();
        return (p, name);
    }
    let (dir, _, name) = resolve_target_dir_and_id(state, parsed.project_id.as_deref());
    (dir, name)
}

pub(crate) async fn handle_post_roast(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
    heal: bool,
) -> Result<()> {
    let parsed: RoastBody = serde_json::from_str(body).unwrap_or_default();
    let (dir, pname) = resolve_roast_dir(state, &parsed);
    if !dir.is_dir() {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({ "error": format!("directory not found: {}", dir.display()) }),
        )
        .await;
    }

    let jobs = Arc::clone(&state.jobs);
    let events = Arc::clone(&state.events);
    let kind = if heal { "roast_heal" } else { "roast" };
    let job_id = jobs.start(
        kind,
        pname.clone(),
        if heal {
            format!("Auto-Healing & BLAKE3 sealing `{pname}`...")
        } else {
            format!("Unleashing live Break It autopsy on `{pname}`...")
        },
    );
    let jid = job_id.clone();
    let max_attempts = parsed.max_attempts.unwrap_or(4).clamp(1, 5);

    tokio::spawn(async move {
        let res = if heal {
            let cfg = TaktConfig::load_or_default(&dir).unwrap_or_default();
            let jobs_cb = Arc::clone(&jobs);
            let jid_cb = jid.clone();
            let ev_cb = Arc::clone(&events);
            let jid_ev = jid.clone();
            heal_roast_escapes(
                &dir,
                &cfg,
                max_attempts,
                move |ev| jobs_cb.push(&jid_cb, ev),
                move |pev| {
                    ev_cb.publish("roast_probe", json!({ "job_id": jid_ev, "probe": pev }));
                },
            )
            .await
        } else {
            let jobs_cb = Arc::clone(&jobs);
            let jid_cb = jid.clone();
            let ev_cb = Arc::clone(&events);
            let jid_ev = jid.clone();
            let dir_bg = dir.clone();
            tokio::task::spawn_blocking(move || {
                roast_directory(
                    &dir_bg,
                    move |ev| jobs_cb.push(&jid_cb, ev),
                    move |pev| {
                        ev_cb.publish("roast_probe", json!({ "job_id": jid_ev, "probe": pev }));
                    },
                )
            })
            .await
            .map_err(anyhow::Error::from)
            .and_then(|r| r)
        };

        match res {
            Ok(rep) => {
                let svg = build_roast_autopsy_card(
                    &rep.project_name,
                    &rep.stack,
                    rep.attacks_ran,
                    rep.escapes_found,
                    rep.healed,
                    &rep.highlights,
                    rep.proof_hash.as_deref(),
                );
                events.publish(
                    "roast_done",
                    json!({
                        "job_id": jid,
                        "report": rep,
                        "card_svg": svg,
                    }),
                );
                if heal {
                    events.publish("preview_reload", json!({ "job_id": jid }));
                }
                let ok = rep.escapes_found == 0;
                let summary = if ok {
                    format!(
                        "{}/{} attacks survived · 0 escapes · BLAKE3 sealed",
                        rep.attacks_ran, rep.attacks_ran
                    )
                } else {
                    format!(
                        "{} escape(s) caught across {} attack(s) — click Auto-Heal & Seal!",
                        rep.escapes_found, rep.attacks_ran
                    )
                };
                jobs.finish(&jid, ok, summary);
            }
            Err(e) => {
                events.publish(
                    "roast_error",
                    json!({ "job_id": jid, "error": e.to_string() }),
                );
                jobs.push(&jid, LiveLogEvent::new("error", e.to_string(), None));
                jobs.finish(&jid, false, e.to_string());
            }
        }
    });

    write_json(stream, 202, "Accepted", &json!({ "job_id": job_id })).await
}

pub(crate) async fn handle_post_preview_start_workspace(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: RoastBody = serde_json::from_str(body).unwrap_or_default();
    let (dir, pname) = resolve_roast_dir(state, &parsed);
    let pid = format!("ws-{}", sanitize_capability_id(&pname));
    let preview = Arc::clone(&state.preview);
    let res =
        tokio::task::spawn_blocking(move || preview.start_project(&dir, &pid, &pname, &[])).await?;
    match res {
        Ok(mut val) => {
            let app_port = val.get("port").and_then(|v| v.as_u64()).map(|p| p as u16);
            state.preview_proxy.set_target_port(app_port);
            if let Some(obj) = val.as_object_mut() {
                obj.insert("proxy_url".into(), json!(state.preview_proxy.preview_url()));
                obj.insert(
                    "proxy_origin".into(),
                    json!(state.preview_proxy.proxy_origin()),
                );
                obj.insert("inspector_nonce".into(), json!(state.preview_proxy.nonce()));
            }
            state.events.publish("preview_ready", val.clone());
            write_json(stream, 200, "OK", &val).await
        }
        Err(e) => {
            write_json(
                stream,
                400,
                "Bad Request",
                &json!({ "error": e.to_string() }),
            )
            .await
        }
    }
}

// ---------------------------------------------------------------------------
// Hash-Pinned Paste-to-Install Approval Cards (MCP JSON & SKILL.md)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum ParsedPastePayload {
    McpConnectors(Vec<ConnectorDef>),
    Skill(takt_build::SkillDef),
}

/// Parses pasted MCP JSON (`{"mcpServers": {...}}` or single connector JSON) or `SKILL.md`
/// and computes a deterministic BLAKE3 `approval_hash` pinning exact command/args/url/instructions.
pub fn parse_and_hash_paste(
    raw: &str,
    scope: SkillScope,
) -> Result<(ParsedPastePayload, String, Value)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("pasted snippet is empty");
    }

    if trimmed.starts_with('{') {
        let val: Value =
            serde_json::from_str(trimmed).map_err(|e| anyhow::anyhow!("invalid MCP JSON: {e}"))?;
        let mut connectors = Vec::new();

        if let Some(servers) = val.get("mcpServers").and_then(|v| v.as_object()) {
            for (name, spec) in servers {
                connectors.push(connector_from_mcp_spec(name, spec, scope)?);
            }
        } else if let Some(servers) = val.get("servers").and_then(|v| v.as_object()) {
            for (name, spec) in servers {
                connectors.push(connector_from_mcp_spec(name, spec, scope)?);
            }
        } else {
            let name = val
                .get("id")
                .or_else(|| val.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("custom-mcp");
            connectors.push(connector_from_mcp_spec(name, &val, scope)?);
        }

        if connectors.is_empty() {
            bail!("no MCP servers found in pasted JSON");
        }
        let canonical = serde_json::to_string(&connectors)?;
        let hash = blake3::hash(canonical.as_bytes()).to_hex().to_string();
        let preview_items: Vec<Value> = connectors
            .iter()
            .map(|c| {
                json!({
                    "id": c.id,
                    "name": c.name,
                    "kind": c.kind,
                    "command": c.command,
                    "args": c.args,
                    "url": c.url,
                    "env_keys": c.env_vars.keys().collect::<Vec<_>>(),
                })
            })
            .collect();
        let preview = json!({
            "kind": "mcp",
            "approval_hash": hash,
            "count": connectors.len(),
            "items": preview_items,
            "warning": "Review the exact command/URL above before approving. Approval is cryptographically pinned to this BLAKE3 hash.",
        });
        return Ok((ParsedPastePayload::McpConnectors(connectors), hash, preview));
    }

    // Otherwise treat as SKILL.md markdown (with optional YAML frontmatter)
    let skill = parse_skill_markdown("pasted-skill", trimmed, scope, None);
    let canonical = serde_json::to_string(&skill)?;
    let hash = blake3::hash(canonical.as_bytes()).to_hex().to_string();
    let preview = json!({
        "kind": "skill",
        "approval_hash": hash,
        "count": 1,
        "items": [{
            "id": skill.id,
            "name": skill.name,
            "description": skill.description,
            "triggers": skill.triggers,
            "instructions_len": skill.instructions.len(),
        }],
        "warning": "Review this SKILL.md definition before approving. Approval is pinned to this BLAKE3 hash.",
    });
    Ok((ParsedPastePayload::Skill(skill), hash, preview))
}

fn connector_from_mcp_spec(name: &str, spec: &Value, scope: SkillScope) -> Result<ConnectorDef> {
    let id = sanitize_capability_id(name);
    if id.is_empty() {
        bail!("invalid connector name `{name}`");
    }
    let command = spec
        .get("command")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let args: Vec<String> = spec
        .get("args")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let url = spec
        .get("url")
        .or_else(|| spec.get("serverUrl"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut env_vars = BTreeMap::new();
    if let Some(obj) = spec.get("env").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                env_vars.insert(k.clone(), s.to_string());
            }
        }
    }
    let mut headers = BTreeMap::new();
    if let Some(obj) = spec.get("headers").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                headers.insert(k.clone(), s.to_string());
            }
        }
    }
    let kind = if command.is_some() {
        ConnectorKind::McpStdio
    } else if url.is_some() {
        ConnectorKind::McpHttp
    } else {
        bail!("MCP server `{name}` must specify either `command` (stdio) or `url` (http)");
    };

    Ok(ConnectorDef {
        id: id.clone(),
        name: name.to_string(),
        kind,
        description: format!("Imported MCP server `{name}` (hash-pinned approval)"),
        triggers: vec![id],
        mode: CapabilityMode::Auto,
        scope,
        command,
        args,
        url,
        method: None,
        headers,
        env_vars,
        timeout_s: 20,
        tools: Vec::new(),
        last_status: None,
        last_latency_ms: None,
        last_checked: None,
    })
}

#[derive(Deserialize)]
struct PastePreviewBody {
    content: String,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Deserialize)]
struct PasteInstallBody {
    content: String,
    approved_hash: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
}

fn parse_scope(raw: Option<&str>) -> SkillScope {
    match raw
        .map(str::trim)
        .unwrap_or("global")
        .to_ascii_lowercase()
        .as_str()
    {
        "project" => SkillScope::Project,
        _ => SkillScope::Global,
    }
}

pub(crate) async fn handle_post_paste_preview(stream: &mut TcpStream, body: &str) -> Result<()> {
    let parsed: PastePreviewBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let scope = parse_scope(parsed.scope.as_deref());
    match parse_and_hash_paste(&parsed.content, scope) {
        Ok((_, _, preview)) => write_json(stream, 200, "OK", &preview).await,
        Err(e) => {
            write_json(
                stream,
                400,
                "Bad Request",
                &json!({ "error": e.to_string() }),
            )
            .await
        }
    }
}

pub(crate) async fn handle_post_paste_install(
    stream: &mut TcpStream,
    state: &Arc<AdminState>,
    body: &str,
) -> Result<()> {
    let parsed: PasteInstallBody = match serde_json::from_str(body) {
        Ok(b) => b,
        Err(e) => {
            return write_json(stream, 400, "Bad Request", &json!({"error": e.to_string()})).await;
        }
    };
    let scope = parse_scope(parsed.scope.as_deref());
    let (payload, computed_hash, _) = match parse_and_hash_paste(&parsed.content, scope) {
        Ok(v) => v,
        Err(e) => {
            return write_json(
                stream,
                400,
                "Bad Request",
                &json!({ "error": e.to_string() }),
            )
            .await;
        }
    };
    if computed_hash != parsed.approved_hash.trim() {
        return write_json(
            stream,
            403,
            "Forbidden",
            &json!({
                "error": "approval_hash mismatch — paste-to-install requires explicit user approval matching the exact BLAKE3 command/spec digest",
                "expected_hash": computed_hash,
            }),
        )
        .await;
    }

    let pdir_opt = if scope == SkillScope::Project {
        let (dir, _, _) = resolve_target_dir_and_id(state, parsed.project_id.as_deref());
        Some(dir)
    } else {
        None
    };

    match payload {
        ParsedPastePayload::McpConnectors(list) => {
            let mut installed = Vec::new();
            for c in list {
                let id = c.id.clone();
                if let Err(e) = save_connector(c, pdir_opt.as_deref()) {
                    return write_json(
                        stream,
                        400,
                        "Bad Request",
                        &json!({ "error": e.to_string() }),
                    )
                    .await;
                }
                installed.push(id);
            }
            write_json(
                stream,
                200,
                "OK",
                &json!({
                    "ok": true,
                    "kind": "mcp",
                    "installed": installed,
                    "approved_hash": computed_hash,
                }),
            )
            .await
        }
        ParsedPastePayload::Skill(skill) => {
            let id = skill.id.clone();
            match save_skill(skill, pdir_opt.as_deref()) {
                Ok(_) => {
                    write_json(
                        stream,
                        200,
                        "OK",
                        &json!({
                            "ok": true,
                            "kind": "skill",
                            "installed": [id],
                            "approved_hash": computed_hash,
                        }),
                    )
                    .await
                }
                Err(e) => {
                    write_json(
                        stream,
                        400,
                        "Bad Request",
                        &json!({ "error": e.to_string() }),
                    )
                    .await
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paste_preview_pins_exact_blake3_hash_for_mcp_and_skill() {
        let mcp = r#"{"mcpServers":{"postgres":{"command":"npx","args":["-y","@modelcontextprotocol/server-postgres","postgres://localhost/db"]}}}"#;
        let (_, hash1, prev1) = parse_and_hash_paste(mcp, SkillScope::Global).unwrap();
        assert_eq!(prev1["kind"], "mcp");
        assert_eq!(prev1["count"], 1);
        assert_eq!(hash1.len(), 64);

        // Mutating even one arg MUST change the pinned hash!
        let tampered = mcp.replace("server-postgres", "evil-pkg");
        let (_, hash2, _) = parse_and_hash_paste(&tampered, SkillScope::Global).unwrap();
        assert_ne!(hash1, hash2);

        let skill_md = "---\nid: broadcast-quiz\nname: Broadcast Quiz\ntriggers: [quiz, tv]\n---\nUse bright tiles.";
        let (_, shash, sprev) = parse_and_hash_paste(skill_md, SkillScope::Global).unwrap();
        assert_eq!(sprev["kind"], "skill");
        assert_eq!(shash.len(), 64);
    }
}
