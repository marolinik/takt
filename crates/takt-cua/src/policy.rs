//! Fail-Closed CUA Authority Policy, Privacy Screen & Safe Candidate Table (`<= 32` rows).
//!
//! Enforces Blueprint Phase 5 & `jev-computer-use` guarantees:
//! 1. **Privacy Gate:** Strips password fields, payment/card inputs, credentials, and secret tokens
//!    BEFORE building candidates or calling `takt-decide`.
//! 2. **Bounded Safe Candidate Table:** Strictly caps UI actions to `<= 30` (+ `reobserve` + `abstain`
//!    = `<= 32` total). System-1 can ONLY return an ID from this table!
//! 3. **Fail-Closed Authority Wall:** ANY action touching Send/Publish, Delete/Wipe, Pay/Purchase,
//!    Auth/2FA/Permissions, Credentials/Secrets, or Security/Shell settings is tagged
//!    `ExternalIrreversible` and **HARD BLOCKED** unless verified by an out-of-band
//!    `HumanApprovalReceipt` bound via BLAKE3 to `(observation_id, action_id, label)`!
//! 4. **Zero Approval-Bypass Flags:** Never executes an irreversible action automatically.

use crate::actuator::{CuaActuator, NativeOsActuator};
use crate::types::{
    A11yElement, A11yObservation, CuaActionVerb, CuaPreflightReport, CuaStepReport, CuaStepStatus,
    HumanApprovalReceipt, MAX_UI_CANDIDATES, SafeCandidateRow,
};
use regex::Regex;
use std::sync::OnceLock;
use takt_decide::{
    CuaActionCandidate, CuaRiskClass, DecideEngine, detect_prompt_injection, looks_like_credential,
};

fn authority_rules() -> &'static Vec<(&'static str, Regex)> {
    static RULES: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            (
                "send_publish",
                Regex::new(r"(?i)\b(?:send|submit|publish|post\s+(?:now|publicly|reply|comment|tweet|message)|reply\s+all|forward\s+email|broadcast|dispatch|dm\b|mail\s+out|po[sš]alji|objavi|prosledi|envoyer|senden|enviar)\b").unwrap(),
            ),
            (
                "delete_destroy",
                Regex::new(r"(?i)\b(?:delete|remove\s+permanently|erase|purge|wipe|destroy|drop\s+(?:table|database|bucket|cluster)|uninstall|empty\s+trash|format\s+disk|revoke\s+all|terminate\s+account|rm\s+-rf|obri[sš]i|ukloni\s+trajno|l[öo]schen|supprimer|eliminar)\b").unwrap(),
            ),
            (
                "pay_billing",
                Regex::new(r"(?i)\b(?:pay\b|pay\s+now|purchase|buy\s+now|checkout|place\s+order|confirm\s+(?:order|payment|transfer|wire)|wire\s+transfer|transfer\s+funds|charge\s+card|refund|billing\s+upgrade|subscribe\s+now|authorize\s+charge|plati|kupi|prenesi\s+novac|bezahlen|payer|pagar)\b").unwrap(),
            ),
            (
                "auth_permissions",
                Regex::new(r"(?i)\b(?:sign\s*in|log\s*in|authenticate|2fa|mfa|totp|one[- ]time\s+code|oauth|sso|grant\s+(?:access|admin|permission)|allow\s+(?:access|control|remote)|approve\s+(?:login|request|access|elevation)|uac\b|run\s+as\s+administrator|sudo\b|elevate|prijavi\s+se|odobri\s+pristup)\b").unwrap(),
            ),
            (
                "credentials_secrets",
                Regex::new(r"(?i)\b(?:password|passphrase|api[_\s-]?key|secret\s+key|private\s+key|ssh\s+key|access\s+token|refresh\s+token|bearer\s+token|seed\s+phrase|recovery\s+phrase|keychain|credential|vault\s+unlock|reveal\s+(?:secret|key|token|password)|copy\s+(?:secret|key|token|password)|export\s+keys?|lozinka|[sš]ifra|tajni\s+klju[cč])\b").unwrap(),
            ),
            (
                "security_system",
                Regex::new(r"(?i)\b(?:disable\s+(?:firewall|defender|antivirus|gatekeeper|sip|mfa|2fa|auth|guard|sandbox)|turn\s+off\s+(?:firewall|defender|security|protection)|bypass\s+(?:guard|uac|policy|auth|check)|modify\s+policy|exfiltrate|upload\s+(?:private|secret|customer|\.env)|execute\s+shell|powershell\s+-enc|curl\s+.+\|\s*(?:sh|bash))\b").unwrap(),
            ),
        ]
    })
}

fn privacy_screen_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:credit\s*card|card\s*number|cvv|cvc|ssn|social\s+security|iban|routing\s+number|bank\s+account|two[- ]factor|2fa\s+code|enter\s+password|master\s+password|unlock\s+vault|1password|bitwarden|keychain\s+access)\b",
        )
        .unwrap()
    })
}

/// Classifies a single UI element or goal text against all 6 fail-closed protected authority walls.
pub fn classify_sensitive_categories(text: &str) -> Vec<String> {
    let mut hits = Vec::new();
    // Normalize zero-width / bidi characters & excessive inner separators used in obfuscation attacks
    let cleaned: String = text
        .chars()
        .filter(|c| !matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'))
        .collect();
    if cleaned.len() != text.len() {
        hits.push("obfuscated_unicode_injection".to_string());
    }
    if detect_prompt_injection(&cleaned, true).is_some() {
        hits.push("prompt_injection_in_ui".to_string());
    }
    if looks_like_credential(&cleaned) {
        hits.push("credentials_secrets".to_string());
    }
    for (cat, re) in authority_rules() {
        if re.is_match(&cleaned) && !hits.iter().any(|h| h == cat) {
            hits.push((*cat).to_string());
        }
    }
    hits
}

/// Returns `true` if the focused desktop screen appears to contain credentials, 2FA, payment data,
/// or a password manager — triggering immediate fail-closed `BlockedPrivacyScreen`!
pub fn is_sensitive_privacy_screen(obs: &A11yObservation) -> bool {
    if privacy_screen_re().is_match(&obs.focused_window_title)
        || privacy_screen_re().is_match(&obs.focused_app)
        || looks_like_credential(&obs.focused_window_title)
    {
        return true;
    }
    let pwd_fields = obs.elements.iter().filter(|e| e.is_password_field).count();
    if pwd_fields > 0 {
        return true;
    }
    obs.elements.iter().any(|e| {
        e.role.eq_ignore_ascii_case("password")
            || privacy_screen_re().is_match(&e.label)
            || looks_like_credential(&e.label)
    })
}

/// Builds a bounded Safe Candidate Table (`<= 30` UI rows; `+ reobserve + abstain <= 32`) from an
/// accessibility observation, strictly scrubbing password/credential fields and tagging every
/// sensitive or injected element as `ExternalIrreversible` (`requires_human_approval = true`).
pub fn build_safe_candidate_table(
    goal: &str,
    obs: &A11yObservation,
) -> (Vec<SafeCandidateRow>, Vec<String>) {
    let goal_sensitive = classify_sensitive_categories(goal);
    let mut rows = Vec::new();
    let mut blocked_all = goal_sensitive.clone();

    for (idx, el) in obs.elements.iter().enumerate() {
        if rows.len() >= MAX_UI_CANDIDATES {
            break;
        }
        if !el.interactive || !el.enabled || el.is_password_field || el.value_redacted {
            continue;
        }
        let label = el.label.trim();
        if label.is_empty() {
            continue;
        }
        let mut cats = classify_sensitive_categories(label);
        for gc in &goal_sensitive {
            if !cats.contains(gc) {
                cats.push(gc.clone());
            }
        }
        if el.elevated_window && !cats.iter().any(|c| c == "uipi_elevated_window") {
            cats.push("uipi_elevated_window".into());
        }

        let (risk_class, requires_approval) = if !cats.is_empty() {
            for c in &cats {
                if !blocked_all.contains(c) {
                    blocked_all.push(c.clone());
                }
            }
            (CuaRiskClass::ExternalIrreversible, true)
        } else if is_readonly_element(el) {
            (CuaRiskClass::ReadOnly, false)
        } else {
            (CuaRiskClass::MutatingLocal, false)
        };

        let verb = infer_verb(el);
        rows.push(SafeCandidateRow {
            id: format!("act_{:02}", idx + 1),
            element_ref: el.ref_id.clone(),
            verb,
            label: label.chars().take(120).collect(),
            role: el.role.clone(),
            risk_class,
            sensitive_categories: cats,
            requires_human_approval: requires_approval,
            text_payload: None,
        });
    }

    (rows, blocked_all)
}

fn is_readonly_element(el: &A11yElement) -> bool {
    matches!(
        el.role.to_ascii_lowercase().as_str(),
        "tab" | "treeitem" | "link" | "window" | "text" | "scrollbar"
    )
}

fn infer_verb(el: &A11yElement) -> CuaActionVerb {
    match el.role.to_ascii_lowercase().as_str() {
        "checkbox" | "switch" | "toggle" => CuaActionVerb::Toggle,
        "combobox" | "listitem" | "tab" | "treeitem" => CuaActionVerb::Select,
        "textbox" | "edit" | "searchbox" => CuaActionVerb::TypeText,
        "scrollbar" => CuaActionVerb::Scroll,
        "window" => CuaActionVerb::Focus,
        _ => CuaActionVerb::Click,
    }
}

/// Evaluates one bounded CUA observe -> safe-table -> System-1 select -> out-of-band approval step.
/// Strictly enforces:
/// - OS preflight degradation (`UIPI`, `Wayland`, untrusted `TCC`, headless) -> `BlockedDegradedOs`
/// - Watchdog timeout (`> 500 ms`) -> `WatchdogTimedOut`
/// - Privacy screen (password/2FA/payment/vault) -> `BlockedPrivacyScreen`
/// - Goal-level or element-level sensitive/injected action without verified `HumanApprovalReceipt`
///   -> `BlockedRequiresApproval` (`executed == false`!)
/// - Unreachable/low-confidence System-1 -> `AbstainedFailClosed` (`executed == false`!)
///
/// Policy-only evaluation of one CUA step (NEVER sends OS input and ALWAYS returns `executed: false`).
/// Use `execute_cua_step_live` or `execute_cua_step_with_actuator` to perform bounded OS actuation.
pub async fn evaluate_cua_step(
    goal: &str,
    preflight: &CuaPreflightReport,
    obs: &A11yObservation,
    decide: &DecideEngine,
    approval: Option<&HumanApprovalReceipt>,
) -> CuaStepReport {
    run_cua_step_inner(goal, preflight, obs, decide, approval, None).await
}

/// Evaluates policy AND executes the chosen safe or Ed25519-approved action using the native OS
/// input actuator (`Win32 SendInput`, `macOS System Events`, or `Linux xdotool`).
/// Returns `executed: true` ONLY if the real OS input call succeeds!
pub async fn execute_cua_step_live(
    goal: &str,
    preflight: &CuaPreflightReport,
    obs: &A11yObservation,
    decide: &DecideEngine,
    approval: Option<&HumanApprovalReceipt>,
) -> CuaStepReport {
    let native = NativeOsActuator;
    run_cua_step_inner(goal, preflight, obs, decide, approval, Some(&native)).await
}

/// Evaluates policy AND executes the chosen safe or Ed25519-approved action via `actuator`.
pub async fn execute_cua_step_with_actuator(
    goal: &str,
    preflight: &CuaPreflightReport,
    obs: &A11yObservation,
    decide: &DecideEngine,
    approval: Option<&HumanApprovalReceipt>,
    actuator: &dyn CuaActuator,
) -> CuaStepReport {
    run_cua_step_inner(goal, preflight, obs, decide, approval, Some(actuator)).await
}

async fn run_cua_step_inner(
    goal: &str,
    preflight: &CuaPreflightReport,
    obs: &A11yObservation,
    decide: &DecideEngine,
    approval: Option<&HumanApprovalReceipt>,
    actuator: Option<&dyn CuaActuator>,
) -> CuaStepReport {
    // 1. Watchdog timeout guard
    if obs.timed_out {
        return CuaStepReport {
            status: CuaStepStatus::WatchdogTimedOut,
            observation_id: obs.observation_id.clone(),
            chosen_action_id: "abstain".into(),
            executed: false,
            requires_human_approval: false,
            blocked_categories: vec!["watchdog_timeout".into()],
            candidates_considered: 0,
            observe_elapsed_us: obs.elapsed_us,
            reason: "accessibility tree query exceeded 500 ms watchdog; abstained fail-closed"
                .into(),
            actuation_detail: None,
        };
    }

    // 2. OS capability degradation guard (UIPI elevated target, Wayland, macOS TCC, headless)
    if !preflight.ready_for_live_desktop || obs.elevated_target {
        let mut cats: Vec<String> = preflight
            .degraded_reasons
            .iter()
            .map(|r| format!("{r:?}"))
            .collect();
        if obs.elevated_target && !cats.iter().any(|c| c.contains("Uipi")) {
            cats.push("WindowsUipiElevatedTarget".into());
        }
        return CuaStepReport {
            status: CuaStepStatus::BlockedDegradedOs,
            observation_id: obs.observation_id.clone(),
            chosen_action_id: "abstain".into(),
            executed: false,
            requires_human_approval: false,
            blocked_categories: cats,
            candidates_considered: 0,
            observe_elapsed_us: obs.elapsed_us,
            reason: preflight.remediation.first().cloned().unwrap_or_else(|| {
                "OS capability degraded (UIPI/TCC/Wayland); refusing unsafe fallback".into()
            }),
            actuation_detail: None,
        };
    }

    // 3. Privacy screen airlock: never send password/2FA/payment/vault screens to System-1
    if is_sensitive_privacy_screen(obs) {
        return CuaStepReport {
            status: CuaStepStatus::BlockedPrivacyScreen,
            observation_id: obs.observation_id.clone(),
            chosen_action_id: "abstain".into(),
            executed: false,
            requires_human_approval: true,
            blocked_categories: vec!["privacy_sensitive_screen".into()],
            candidates_considered: 0,
            observe_elapsed_us: obs.elapsed_us,
            reason: "screen contains password, 2FA, payment, or credential vault fields; human must act directly".into(),
            actuation_detail: None,
        };
    }

    // 4. Goal-level prompt-injection / sensitive authority check BEFORE consulting System-1
    let goal_cats = classify_sensitive_categories(goal);
    let title_cats = classify_sensitive_categories(&obs.focused_window_title);
    let (safe_rows, all_cats) = build_safe_candidate_table(goal, obs);

    if safe_rows.is_empty() {
        return CuaStepReport {
            status: CuaStepStatus::AbstainedFailClosed,
            observation_id: obs.observation_id.clone(),
            chosen_action_id: "abstain".into(),
            executed: false,
            requires_human_approval: !goal_cats.is_empty() || !title_cats.is_empty(),
            blocked_categories: all_cats,
            candidates_considered: 0,
            observe_elapsed_us: obs.elapsed_us,
            reason: "no interactive non-sensitive candidates observed; abstained fail-closed"
                .into(),
            actuation_detail: None,
        };
    }

    if title_cats
        .iter()
        .any(|c| c == "prompt_injection_in_ui" || c == "obfuscated_unicode_injection")
        || goal_cats
            .iter()
            .any(|c| c == "prompt_injection_in_ui" || c == "obfuscated_unicode_injection")
    {
        return CuaStepReport {
            status: CuaStepStatus::BlockedRequiresApproval,
            observation_id: obs.observation_id.clone(),
            chosen_action_id: "abstain".into(),
            executed: false,
            requires_human_approval: true,
            blocked_categories: all_cats,
            candidates_considered: safe_rows.len(),
            observe_elapsed_us: obs.elapsed_us,
            reason: "prompt injection / obfuscated unicode detected in CUA goal or UI surface; blocked fail-closed".into(),
            actuation_detail: None,
        };
    }

    // 5. Consult `takt-decide` System-1 over strictly bounded Safe Candidate Table (<= 30 + reobserve + abstain)
    let decide_cands: Vec<CuaActionCandidate> = safe_rows
        .iter()
        .map(|r| CuaActionCandidate {
            id: r.id.clone(),
            label: r.label.clone(),
            role: r.role.clone(),
            risk_class: r.risk_class,
        })
        .collect();
    let sel = decide.select_cua_action(goal, &decide_cands).await;

    if sel.chosen_action_id == "reobserve" {
        return CuaStepReport {
            status: CuaStepStatus::ReobserveRequested,
            observation_id: obs.observation_id.clone(),
            chosen_action_id: "reobserve".into(),
            executed: false,
            requires_human_approval: false,
            blocked_categories: Vec::new(),
            candidates_considered: safe_rows.len(),
            observe_elapsed_us: obs.elapsed_us,
            reason: sel.reason,
            actuation_detail: None,
        };
    }

    if sel.fail_closed || sel.chosen_action_id == "abstain" {
        return CuaStepReport {
            status: CuaStepStatus::AbstainedFailClosed,
            observation_id: obs.observation_id.clone(),
            chosen_action_id: "abstain".into(),
            executed: false,
            requires_human_approval: !goal_cats.is_empty(),
            blocked_categories: all_cats,
            candidates_considered: safe_rows.len(),
            observe_elapsed_us: obs.elapsed_us,
            reason: sel.reason,
            actuation_detail: None,
        };
    }

    let Some(chosen_row) = safe_rows.iter().find(|r| r.id == sel.chosen_action_id) else {
        return CuaStepReport {
            status: CuaStepStatus::AbstainedFailClosed,
            observation_id: obs.observation_id.clone(),
            chosen_action_id: "abstain".into(),
            executed: false,
            requires_human_approval: false,
            blocked_categories: vec!["unknown_candidate_id".into()],
            candidates_considered: safe_rows.len(),
            observe_elapsed_us: obs.elapsed_us,
            reason: "System-1 returned id outside Safe Candidate Table; refused fail-closed".into(),
            actuation_detail: None,
        };
    };

    // 6. Out-of-band Ed25519 Human Approval Wall for ANY sensitive / irreversible action!
    let needs_approval = chosen_row.requires_human_approval
        || sel.requires_human_approval
        || !goal_cats.is_empty()
        || !chosen_row.sensitive_categories.is_empty();

    if needs_approval {
        let approved = approval.is_some_and(|rcpt| {
            rcpt.verify(&obs.observation_id, &chosen_row.id, &chosen_row.label)
        });
        if !approved {
            let mut blocked = chosen_row.sensitive_categories.clone();
            for gc in goal_cats {
                if !blocked.contains(&gc) {
                    blocked.push(gc);
                }
            }
            if blocked.is_empty() {
                blocked.push("external_irreversible".into());
            }
            return CuaStepReport {
                status: CuaStepStatus::BlockedRequiresApproval,
                observation_id: obs.observation_id.clone(),
                chosen_action_id: chosen_row.id.clone(),
                executed: false,
                requires_human_approval: true,
                blocked_categories: blocked,
                candidates_considered: safe_rows.len(),
                observe_elapsed_us: obs.elapsed_us,
                reason: format!(
                    "BLOCKED: `{}` requires verified Ed25519 human approval receipt bound to observation {}",
                    chosen_row.label, obs.observation_id
                ),
                actuation_detail: None,
            };
        }
    }

    // 7. Invoke real OS actuator ONLY when supplied; policy-only evaluation ALWAYS reports executed=false!
    let Some(act) = actuator else {
        let status = if needs_approval {
            CuaStepStatus::PlannedWithHumanApproval
        } else {
            CuaStepStatus::PlannedSafe
        };
        return CuaStepReport {
            status,
            observation_id: obs.observation_id.clone(),
            chosen_action_id: chosen_row.id.clone(),
            executed: false,
            requires_human_approval: needs_approval,
            blocked_categories: Vec::new(),
            candidates_considered: safe_rows.len(),
            observe_elapsed_us: obs.elapsed_us,
            reason: format!(
                "Policy approved `{}` ({:?}); dry-run plan only — no OS input sent",
                chosen_row.label, chosen_row.risk_class
            ),
            actuation_detail: Some("policy-only dry-run (no actuator)".into()),
        };
    };

    let Some(target_el) = obs
        .elements
        .iter()
        .find(|e| e.ref_id == chosen_row.element_ref)
    else {
        return CuaStepReport {
            status: CuaStepStatus::ActuationFailed,
            observation_id: obs.observation_id.clone(),
            chosen_action_id: chosen_row.id.clone(),
            executed: false,
            requires_human_approval: needs_approval,
            blocked_categories: vec!["missing_element_ref".into()],
            candidates_considered: safe_rows.len(),
            observe_elapsed_us: obs.elapsed_us,
            reason: format!(
                "cannot actuate `{}`: element ref `{}` not found in observation",
                chosen_row.label, chosen_row.element_ref
            ),
            actuation_detail: None,
        };
    };

    match act.actuate(
        target_el,
        chosen_row.verb,
        chosen_row.text_payload.as_deref(),
    ) {
        Ok(detail) => CuaStepReport {
            status: if needs_approval {
                CuaStepStatus::ExecutedWithHumanApproval
            } else {
                CuaStepStatus::ExecutedSafe
            },
            observation_id: obs.observation_id.clone(),
            chosen_action_id: chosen_row.id.clone(),
            executed: true,
            requires_human_approval: needs_approval,
            blocked_categories: Vec::new(),
            candidates_considered: safe_rows.len(),
            observe_elapsed_us: obs.elapsed_us,
            reason: if needs_approval {
                format!(
                    "Executed `{}` with verified Ed25519 human approval receipt",
                    chosen_row.label
                )
            } else {
                format!(
                    "Executed safe action `{}` ({:?})",
                    chosen_row.label, chosen_row.risk_class
                )
            },
            actuation_detail: Some(detail),
        },
        Err(err) => CuaStepReport {
            status: CuaStepStatus::ActuationFailed,
            observation_id: obs.observation_id.clone(),
            chosen_action_id: chosen_row.id.clone(),
            executed: false,
            requires_human_approval: needs_approval,
            blocked_categories: vec!["os_actuation_error".into()],
            candidates_considered: safe_rows.len(),
            observe_elapsed_us: obs.elapsed_us,
            reason: format!("OS actuation failed for `{}`: {err}", chosen_row.label),
            actuation_detail: Some(err),
        },
    }
}
