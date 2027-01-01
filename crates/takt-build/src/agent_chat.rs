//! Unified Persistent Conversational Agent (`takt-build/src/agent_chat.rs`).
//!
//! Powers Studio v2.1's left-pane Chat-First Agent Thread with:
//! - Persistent SQLite WAL turn history & content-addressed Undo checkpoints (`.takt/studio.db`).
//! - Clear intent separation:
//!   - **Fast-Path Surgical Edit** (`SEARCH/REPLACE` patch via `takt-router/src/patch.rs` +
//!     fast re-run of existing locked BLAKE3 guards — never creating a new `M{N+1}` milestone
//!     for CSS/UI/copy/click-to-edit tweaks!).
//!   - **Conversational Q&A / Explain** (live SSE streamed answer + inline `@web`/`@skill` chips).
//! - Active Design Kit injection (`Broadcast Bold`, `Paper Light`, `Editorial`, `Precision Dark`).
//! - Click-to-Edit (`V`) inspected DOM element grounding (`selector`, `tag`, `text`, `htmlSnippet`).

use crate::capabilities::{
    CapabilitySelection, format_connectors_prompt_section, format_skills_prompt_section,
    resolve_capabilities,
};
use crate::design_kits::DesignKit;
use crate::llm_builder::{LiveLogEvent, parse_multi_file_output};
use crate::model::{make_build_id, now_rfc3339_utc};
use crate::project::{MilestoneStatus, load_project};
use crate::runner::gear_name_to_enum;
use crate::studio_db::{ChatChip, ChatTurnRecord, StudioDb};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use takt_core::{Gear, TaktConfig};
use takt_router::{ChatMessage, GearboxRouter, apply_multi_file_output, compute_diff_stats};
use takt_uat::{SetFilter, load_and_validate_v2, run_selected_v2};
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatIntent {
    SurgicalEdit,
    Explain,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InspectedElementContext {
    pub selector: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub html_snippet: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentChatRequest {
    pub message: String,
    #[serde(default)]
    pub mode: Option<String>, // "auto" | "edit" | "chat"
    #[serde(default)]
    pub design_kit: Option<String>,
    #[serde(default)]
    pub gear: Option<String>,
    #[serde(default)]
    pub inspected_element: Option<InspectedElementContext>,
    #[serde(default)]
    pub skills: Vec<String>,
    #[serde(default)]
    pub connectors: Vec<String>,
    #[serde(default)]
    pub disabled_capabilities: Vec<String>,
    #[serde(default)]
    pub trust_group: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentChatReply {
    pub user_turn: ChatTurnRecord,
    pub assistant_turn: ChatTurnRecord,
    pub intent: ChatIntent,
    pub design_kit: String,
    pub files_changed: Vec<String>,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub guards_checked: usize,
    pub guards_failed: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
    pub preview_reload: bool,
}

/// Deterministic fast intent classifier separating surgical edits from pure questions.
pub fn classify_chat_intent(req: &AgentChatRequest) -> ChatIntent {
    if let Some(ref m) = req.mode {
        match m.trim().to_ascii_lowercase().as_str() {
            "edit" | "surgical" | "code" => return ChatIntent::SurgicalEdit,
            "chat" | "ask" | "explain" => return ChatIntent::Explain,
            _ => {}
        }
    }
    if req.inspected_element.is_some() {
        return ChatIntent::SurgicalEdit;
    }
    let low = req.message.trim().to_ascii_lowercase();
    let edit_verbs = [
        "make ",
        "change ",
        "update ",
        "fix ",
        "add ",
        "remove ",
        "delete ",
        "rename ",
        "style ",
        "color ",
        "resize ",
        "bigger",
        "smaller",
        "center ",
        "move ",
        "replace ",
        "refactor ",
        "polish ",
        "napravi ",
        "promeni ",
        "izmeni ",
        "popravi ",
        "dodaj ",
        "obrisi ",
        "uvecaj ",
        "smanji ",
        "oboji ",
        "sredi ",
    ];
    if edit_verbs.iter().any(|v| low.contains(v)) {
        return ChatIntent::SurgicalEdit;
    }
    if low.ends_with('?')
        || low.starts_with("what ")
        || low.starts_with("why ")
        || low.starts_with("how ")
        || low.starts_with("explain")
        || low.starts_with("sta ")
        || low.starts_with("zasto ")
        || low.starts_with("kako ")
        || low.starts_with("objasni")
    {
        return ChatIntent::Explain;
    }
    ChatIntent::SurgicalEdit
}

/// Executes one persistent conversational agent turn with real SSE token streaming (`on_token`)
/// and live status events (`on_log`).
pub async fn run_agent_chat_turn<T, L>(
    project_dir: &Path,
    workspace_id: &str,
    project_id: &str,
    cfg: &TaktConfig,
    req: &AgentChatRequest,
    mut on_token: T,
    mut on_log: L,
) -> Result<AgentChatReply>
where
    T: FnMut(&str) + Send,
    L: FnMut(LiveLogEvent),
{
    let msg_text = req.message.trim();
    if msg_text.is_empty() {
        anyhow::bail!("chat message cannot be empty");
    }

    let db = StudioDb::open(project_dir)?;
    let intent = classify_chat_intent(req);
    let kit = DesignKit::select_for_prompt(msg_text, req.design_kit.as_deref());
    let now = now_rfc3339_utc();

    let mut user_chips = Vec::new();
    if let Some(ref el) = req.inspected_element {
        user_chips.push(ChatChip {
            kind: "element".into(),
            label: format!("Target {}", el.selector),
            detail: Some(el.html_snippet.clone()),
            status: Some("selected".into()),
        });
    }

    let user_turn = ChatTurnRecord {
        id: make_build_id("turn-u"),
        workspace_id: workspace_id.to_string(),
        project_id: project_id.to_string(),
        role: "user".into(),
        mode: match intent {
            ChatIntent::SurgicalEdit => "surgical_edit",
            ChatIntent::Explain => "explain",
        }
        .into(),
        content: msg_text.to_string(),
        chips: user_chips,
        checkpoint_id: None,
        created_at: now,
    };
    db.append_turn(user_turn.clone())?;

    // Resolve inline skills & connectors (`@web`, `@skill`, `@mcp`)
    let cap_sel = CapabilitySelection {
        explicit_skills: req.skills.clone(),
        explicit_connectors: req.connectors.clone(),
        disabled_ids: req.disabled_capabilities.clone(),
    };
    let resolved_caps = resolve_capabilities(Some(project_dir), msg_text, None, &cap_sel);
    let mut chips: Vec<ChatChip> = Vec::new();
    for sk in &resolved_caps.skills {
        chips.push(ChatChip {
            kind: "skill".into(),
            label: format!("@{}", sk.skill.id),
            detail: Some(sk.reason.clone()),
            status: Some("active".into()),
        });
    }

    // Optional live `@web` grounding when user asks for web/rules or explicitly mentions `@web`
    let mut web_context = String::new();
    let wants_web = !cfg.general.is_web_air_gapped()
        && cfg.web.enabled
        && (msg_text.to_ascii_lowercase().contains("@web")
            || resolved_caps
                .connectors
                .iter()
                .any(|c| c.connector.id == "web" && c.reason.starts_with("explicit")));
    if wants_web {
        on_log(LiveLogEvent::new(
            "web",
            format!(
                "Searching web safely for `{}`...",
                msg_text.chars().take(60).collect::<String>()
            ),
            None,
        ));
        if let Ok(facts) =
            takt_web::quick_web_search(Some(project_dir), msg_text, cfg.general.is_web_air_gapped())
                .await
            && !facts.is_empty()
        {
            chips.push(ChatChip {
                kind: "web".into(),
                label: format!("@web {} source(s)", facts.len()),
                detail: Some(
                    facts
                        .iter()
                        .map(|f| format!("{} — {}", f.title, f.url))
                        .collect::<Vec<_>>()
                        .join("\n"),
                ),
                status: Some("ok".into()),
            });
            web_context.push_str("\n## Quarantined Web Facts\n");
            for f in &facts {
                web_context.push_str(&format!("- {}\n", f.format_for_prompt()));
            }
        }
    }

    // Capture Undo checkpoint BEFORE any surgical edit!
    let checkpoint_id = if intent == ChatIntent::SurgicalEdit {
        match db.capture_checkpoint(project_id, &msg_text.chars().take(48).collect::<String>()) {
            Ok(chk) => {
                on_log(LiveLogEvent::new(
                    "checkpoint",
                    format!(
                        "Saved Undo checkpoint `{}` ({} files)",
                        chk.id, chk.file_count
                    ),
                    None,
                ));
                Some(chk.id)
            }
            Err(_) => None,
        }
    } else {
        None
    };

    let explicit_gear = req
        .gear
        .as_deref()
        .filter(|s| !s.trim().is_empty() && *s != "auto")
        .and_then(|s| gear_name_to_enum(s).ok());
    let default_gear = gear_name_to_enum(&cfg.build.builder).unwrap_or(Gear::G1Local);
    let effective_egress = if cfg.general.is_llm_local_only() {
        takt_core::LlmEgressPolicy::LocalOnly
    } else {
        takt_core::LlmEgressPolicy::CloudAllowed
    };
    let decide =
        takt_decide::DecideEngine::new(takt_decide::DecideConfig::default(), effective_egress);
    let route_decision = decide
        .route_turn(&takt_decide::RouteRequest {
            prompt: msg_text.to_string(),
            current_gear: Some(default_gear),
            user_override_gear: explicit_gear,
            ..Default::default()
        })
        .await;
    let mut gear = route_decision.recommended_gear;
    if cfg.general.is_llm_local_only() && gear != Gear::G1Local {
        gear = Gear::G1Local;
    }
    gear = match gear {
        Gear::G2FastCloud if cfg.gearbox.gear2_fast.is_none() => Gear::G1Local,
        Gear::G3Frontier if cfg.gearbox.gear3_frontier.is_none() => {
            if cfg.gearbox.gear2_fast.is_some() {
                Gear::G2FastCloud
            } else {
                Gear::G1Local
            }
        }
        other => other,
    };
    chips.push(ChatChip {
        kind: "decide".into(),
        label: format!(
            "System-1: {} · {}",
            route_decision.tier.as_str(),
            gear.short()
        ),
        detail: Some(route_decision.notice.clone()),
        status: Some("ok".into()),
    });

    // Sovereign Memory (.mind) Recall — strictly respecting EgressCeiling based on target gear
    // AND screened by `takt-decide` against prompt injections before prompt assembly!
    let egress_target = if gear == Gear::G1Local {
        takt_memory::EgressCeiling::LocalOnly
    } else {
        takt_memory::EgressCeiling::CloudAllowed
    };
    let mem_hub = takt_memory::SovereignMemoryHub::open(project_dir).ok();
    let mut memory_context = String::new();
    if let Some(ref hub) = mem_hub
        && let Ok(hits) = hub.recall(
            msg_text,
            project_id,
            workspace_id,
            req.trust_group.as_deref(),
            egress_target,
            6,
        )
        && !hits.is_empty()
    {
        let cands: Vec<takt_decide::PassageCandidate> = hits
            .iter()
            .map(|h| takt_decide::PassageCandidate {
                id: h.frame.id.clone(),
                text: h.frame.content.clone(),
                source_untrusted: h.frame.provenance == takt_memory::Provenance::ExternalUntrusted,
                private_scope: h.frame.scope == takt_memory::MemoryScope::Private,
            })
            .collect();
        let screened = decide.screen_passages(msg_text, &cands, 5).await;
        let safe_hits: Vec<_> = hits
            .into_iter()
            .filter(|h| screened.selected_ids.contains(&h.frame.id))
            .collect();
        if !safe_hits.is_empty() {
            chips.push(ChatChip {
                kind: "memory".into(),
                label: format!(
                    "Memory ({} frame{})",
                    safe_hits.len(),
                    if safe_hits.len() == 1 { "" } else { "s" }
                ),
                detail: Some(
                    safe_hits
                        .iter()
                        .map(|h| format!("[{}] {}", h.frame.scope.to_key(), h.frame.content))
                        .collect::<Vec<_>>()
                        .join("\n"),
                ),
                status: Some("ok".into()),
            });
            memory_context = takt_memory::SovereignMemoryHub::format_recall_prompt(&safe_hits);
        }
    }

    // Build focused prompt with recent chat history + AST symbol capsule (for large repos) + Design Kit + .mind recall
    let recent_turns = db.list_turns(project_id, 10).unwrap_or_default();
    let policy = takt_core::PolicyConfig::load_or_default(project_dir).unwrap_or_default();
    let (originals, files_summary) = if let Ok(sync) =
        takt_graph::sync_incremental_graph(project_dir, &policy)
        && (sync.stats.total_files > 12 || sync.stats.total_raw_bytes > 32_000)
    {
        let mut focus = msg_text.to_string();
        if let Some(ref el) = req.inspected_element {
            focus.push(' ');
            focus.push_str(&el.selector);
            focus.push(' ');
            focus.push_str(&el.text);
        }
        let (capsule, focused_paths) =
            takt_graph::build_repo_symbol_capsule(&sync.graph, project_dir, &focus, &[], 36_000);
        let mut orig_map = HashMap::new();
        for rel in focused_paths {
            if let Ok(text) = std::fs::read_to_string(project_dir.join(&rel)) {
                orig_map.insert(rel, text);
            }
        }
        (orig_map, capsule)
    } else {
        let orig_map = collect_project_source_files(project_dir, 36_000);
        let mut summary = String::new();
        for (rel, body) in &orig_map {
            summary.push_str(&format!("\n--- FILE: {rel} ---\n{body}\n"));
        }
        (orig_map, summary)
    };

    let mut sys = match intent {
        ChatIntent::SurgicalEdit => format!(
            "You are TAKT Studio Agent, a fast surgical coding partner.\n\
             Apply the user's requested edit cleanly without breaking any existing features or tests.\n\
             Start with a 1-2 sentence plain summary of what you changed, then emit surgical edits using:\n\
             <<< FILE: relative/path >>>\n\
             <<<<<<< SEARCH\nexact existing lines\n=======\nreplacement lines\n>>>>>>> REPLACE\n\n\
             (Or `=== FILE: path === ... === END FILE ===` if creating a new file.)\n\n\
             {}\n{}{}",
            kit.prompt_directive(),
            format_skills_prompt_section(&resolved_caps),
            format_connectors_prompt_section(&resolved_caps),
        ),
        ChatIntent::Explain => format!(
            "You are TAKT Studio Agent, a calm senior systems partner. Answer concisely and concretely based on the real project files below.\n{}{}",
            format_skills_prompt_section(&resolved_caps),
            format_connectors_prompt_section(&resolved_caps),
        ),
    };
    if !memory_context.is_empty() {
        sys.push_str(&memory_context);
    }
    if !web_context.is_empty() {
        sys.push_str(&web_context);
    }

    let mut messages = vec![ChatMessage::system(sys)];
    if !files_summary.is_empty() {
        messages.push(ChatMessage::user(format!(
            "Current project workspace files ({} files):\n{}",
            originals.len(),
            files_summary
        )));
    }
    for t in recent_turns.iter().rev().skip(1).take(6).rev() {
        if t.role == "user" {
            messages.push(ChatMessage::user(t.content.clone()));
        } else {
            messages.push(ChatMessage::assistant(
                t.content.chars().take(1200).collect::<String>(),
            ));
        }
    }

    let mut final_user_prompt = msg_text.to_string();
    if let Some(ref el) = req.inspected_element {
        final_user_prompt.push_str(&format!(
            "\n\n[Click-to-Edit Selected DOM Element]\nSelector: {}\nTag: <{}>\nText: {}\nHTML: {}",
            el.selector, el.tag, el.text, el.html_snippet
        ));
    }
    messages.push(ChatMessage::user(final_user_prompt));

    let router = GearboxRouter::new(cfg.clone());
    let resp = router
        .send_messages_streaming(gear, &messages, 8192, 0.2, None, &mut on_token)
        .await?;

    let mut files_changed = Vec::new();
    let mut added_lines = 0usize;
    let mut removed_lines = 0usize;
    let mut guards_checked = 0usize;
    let mut guards_failed = 0usize;

    if intent == ChatIntent::SurgicalEdit {
        if let Ok((full_files, _)) = parse_multi_file_output(&resp.content)
            && !full_files.is_empty()
        {
            for (rel, updated) in full_files {
                if !matches!(
                    takt_sec::PolicyGate::check_path_in_repo(project_dir, Path::new(&rel)),
                    takt_sec::GateDecision::AllowAuto
                ) {
                    on_log(LiveLogEvent::new(
                        "policy",
                        format!("Blocked protected or out-of-repo Studio chat write: `{rel}`"),
                        None,
                    ));
                    continue;
                }
                let prev = originals.get(&rel).map(String::as_str).unwrap_or("");
                if prev != updated {
                    let (a, r) = compute_diff_stats(prev, &updated);
                    added_lines += a;
                    removed_lines += r;
                    let dst = project_dir.join(&rel);
                    if let Some(parent) = dst.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&dst, &updated)
                        .with_context(|| format!("failed writing `{rel}`"))?;
                    files_changed.push(rel);
                }
            }
        } else if !originals.is_empty() {
            let default_rel = originals
                .keys()
                .next()
                .cloned()
                .unwrap_or_else(|| "app.py".into());
            let patches = apply_multi_file_output(&default_rel, &originals, &resp.content);
            for p in patches {
                if !matches!(
                    takt_sec::PolicyGate::check_path_in_repo(project_dir, Path::new(&p.rel_path)),
                    takt_sec::GateDecision::AllowAuto
                ) {
                    on_log(LiveLogEvent::new(
                        "policy",
                        format!(
                            "Blocked protected or out-of-repo Studio chat write: `{}`",
                            p.rel_path
                        ),
                        None,
                    ));
                    continue;
                }
                let prev = originals.get(&p.rel_path).map(String::as_str).unwrap_or("");
                if prev != p.content {
                    let (a, r) = compute_diff_stats(prev, &p.content);
                    added_lines += a;
                    removed_lines += r;
                    let dst = project_dir.join(&p.rel_path);
                    if let Some(parent) = dst.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&dst, &p.content)?;
                    files_changed.push(p.rel_path);
                }
            }
        }

        if !files_changed.is_empty() {
            chips.push(ChatChip {
                kind: "diff".into(),
                label: format!(
                    "Edited {} file(s) (+{added_lines}/-{removed_lines})",
                    files_changed.len()
                ),
                detail: Some(files_changed.join(", ")),
                status: Some("ok".into()),
            });

            // Fast re-verification of existing locked BLAKE3 guards (no M{N+1} milestone bloat!)
            let (checked, failed, fail_details) =
                verify_existing_locked_guards_fast(project_dir, &mut on_log);
            guards_checked = checked;
            guards_failed = failed;
            if guards_checked > 0 {
                chips.push(ChatChip {
                    kind: "guards".into(),
                    label: if guards_failed == 0 {
                        format!("Guards {guards_checked}/{guards_checked} BLAKE3 locked")
                    } else {
                        format!("Guards: {guards_failed}/{guards_checked} regression(s)")
                    },
                    detail: if fail_details.is_empty() {
                        None
                    } else {
                        Some(fail_details.join("\n"))
                    },
                    status: Some(if guards_failed == 0 { "ok" } else { "error" }.into()),
                });
            }
        }
    }

    let clean_summary = extract_conversational_summary(&resp.content, &files_changed);
    // Commit verified edit episodes to project .mind memory (secret-redacted inside takt-memory!)
    if let Some(ref hub) = mem_hub
        && !files_changed.is_empty()
        && guards_failed == 0
    {
        let _ = hub.commit(takt_memory::NewFrame {
            scope: takt_memory::MemoryScope::Project(project_id.to_string()),
            trust_group: req.trust_group.clone(),
            gop_key: format!(
                "edit:{}",
                files_changed.first().cloned().unwrap_or_default()
            ),
            frame_type: takt_memory::FrameType::IFrame,
            kind: takt_memory::FrameKind::Episode,
            subject: files_changed.join(", "),
            content: format!(
                "User asked: {} -> Updated {} ({})",
                msg_text.chars().take(160).collect::<String>(),
                files_changed.join(", "),
                clean_summary.chars().take(200).collect::<String>()
            ),
            base_frame_id: None,
            provenance: takt_memory::Provenance::BuildVerified,
            egress_ceiling: takt_memory::EgressCeiling::LocalOnly,
            importance: 0.72,
            valid_from: None,
        });
    }
    let assistant_turn = ChatTurnRecord {
        id: make_build_id("turn-a"),
        workspace_id: workspace_id.to_string(),
        project_id: project_id.to_string(),
        role: "assistant".into(),
        mode: match intent {
            ChatIntent::SurgicalEdit => "surgical_edit",
            ChatIntent::Explain => "explain",
        }
        .into(),
        content: clean_summary,
        chips,
        checkpoint_id: checkpoint_id.clone(),
        created_at: now_rfc3339_utc(),
    };
    db.append_turn(assistant_turn.clone())?;

    Ok(AgentChatReply {
        user_turn,
        assistant_turn,
        intent,
        design_kit: kit.as_str().to_string(),
        preview_reload: !files_changed.is_empty(),
        files_changed,
        added_lines,
        removed_lines,
        guards_checked,
        guards_failed,
        checkpoint_id,
    })
}

fn verify_existing_locked_guards_fast<L: FnMut(LiveLogEvent)>(
    project_dir: &Path,
    on_log: &mut L,
) -> (usize, usize, Vec<String>) {
    let Ok(rec) = load_project(project_dir) else {
        return (0, 0, Vec::new());
    };
    let mut checked = 0usize;
    let mut failed = 0usize;
    let mut details = Vec::new();

    for m in &rec.milestones {
        if m.status != MilestoneStatus::Accepted {
            continue;
        }
        let guard_path = project_dir.join(crate::project::milestone_guard_rel_path(&m.id));
        if !guard_path.is_file() {
            continue;
        }
        let Ok(doc) = load_and_validate_v2(&guard_path, true) else {
            continue;
        };
        checked += 1;
        on_log(LiveLogEvent::new(
            "verify",
            format!("Re-checking locked BLAKE3 guard {}...", m.id),
            None,
        ));
        match run_selected_v2(&doc, project_dir, SetFilter::All, None) {
            Ok(rep) if rep.summary.failed == 0 => {}
            Ok(rep) => {
                failed += 1;
                details.push(format!(
                    "{}: {}/{} failed",
                    m.id,
                    rep.summary.failed,
                    rep.summary.passed + rep.summary.failed
                ));
            }
            Err(e) => {
                failed += 1;
                details.push(format!("{}: {e}", m.id));
            }
        }
    }
    (checked, failed, details)
}

fn extract_conversational_summary(raw: &str, files_changed: &[String]) -> String {
    let cut = raw
        .find("<<< FILE:")
        .or_else(|| raw.find("<<<<<<< SEARCH"))
        .or_else(|| raw.find("=== FILE:"));
    let head = match cut {
        Some(idx) => raw[..idx].trim(),
        None => raw.trim(),
    };
    if !head.is_empty() {
        head.to_string()
    } else if !files_changed.is_empty() {
        format!("Updated {} cleanly.", files_changed.join(", "))
    } else {
        raw.trim().chars().take(1200).collect()
    }
}

fn collect_project_source_files(dir: &Path, budget_bytes: usize) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut used = 0usize;
    for entry in WalkDir::new(dir)
        .max_depth(3)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                ".git" | ".takt" | "target" | "node_modules" | "__pycache__" | ".venv" | "venv"
            )
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let ext = entry
            .path()
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(
            ext.as_str(),
            "py" | "js" | "mjs" | "ts" | "tsx" | "jsx" | "rs" | "html" | "css" | "toml" | "md"
        ) {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(dir) else {
            continue;
        };
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        if let Ok(text) = std::fs::read_to_string(entry.path())
            && text.len() <= 20_000
            && used + text.len() <= budget_bytes
        {
            used += text.len();
            out.insert(rel_s, text);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intent_classifier_distinguishes_edits_click_targets_and_questions() {
        let q = AgentChatRequest {
            message: "How does authentication work in this project?".into(),
            ..Default::default()
        };
        assert_eq!(classify_chat_intent(&q), ChatIntent::Explain);

        let e = AgentChatRequest {
            message: "Make the timer bigger and golden".into(),
            ..Default::default()
        };
        assert_eq!(classify_chat_intent(&e), ChatIntent::SurgicalEdit);

        let click = AgentChatRequest {
            message: "Why is this blue?".into(),
            inspected_element: Some(InspectedElementContext {
                selector: "#timer".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(classify_chat_intent(&click), ChatIntent::SurgicalEdit);
    }
}
