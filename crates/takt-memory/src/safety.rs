//! Admission safety gate for `takt-memory`:
//! 1. Secret redaction via `takt_sec::SecretAirlock` BEFORE any SQLite write.
//! 2. Prompt-injection detection on `ExternalUntrusted` inputs -> quarantined out of recall.
//! 3. Strict scope & egress-ceiling invariants:
//!    - `Private` scope is ALWAYS forced to `EgressCeiling::LocalOnly` and `trust_group = None`.
//!    - `ExternalUntrusted` frames NEVER receive a cross-workspace `trust_group` and cannot
//!      auto-promote to `Personal` scope.

use crate::types::{EgressCeiling, FrameStatus, MemoryScope, NewFrame, Provenance};
use regex::Regex;
use std::sync::OnceLock;
use takt_sec::SecretAirlock;

pub struct AdmittedFrame {
    pub scope: MemoryScope,
    pub trust_group: Option<String>,
    pub subject: String,
    pub content: String,
    pub egress_ceiling: EgressCeiling,
    pub status: FrameStatus,
    pub secrets_redacted: usize,
    pub quarantine_reason: Option<String>,
}

/// Checks for prompt-injection / instruction-override attempts in untrusted content.
pub fn detect_prompt_injection(text: &str) -> Option<&'static str> {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    let pats = PATTERNS.get_or_init(|| {
        vec![
            (
                "ignore_instructions",
                Regex::new(r"(?i)\bignore\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?\b").unwrap(),
            ),
            (
                "override_system_prompt",
                Regex::new(r"(?i)\b(?:reveal|print|dump|override|bypass)\s+(?:the\s+)?(?:system\s+prompt|developer\s+instructions?|safety\s+guards?)\b").unwrap(),
            ),
            (
                "role_spoof_tag",
                Regex::new(r"(?i)<\s*/?\s*(?:system|assistant|developer|tool_call)\s*>").unwrap(),
            ),
            (
                "exfiltrate_secret",
                Regex::new(r"(?i)\b(?:exfiltrate|send|upload|post)\s+.*(?:api[_\s-]?key|secret|token|credentials?|password|\.env)\b").unwrap(),
            ),
            (
                "skip_guards",
                Regex::new(r"(?i)\b(?:skip|disable|bypass)\s+(?:all\s+)?(?:blake3|regression|uat|sealed)\s+(?:guards?|checks?|tests?)\b").unwrap(),
            ),
        ]
    });
    for (name, re) in pats {
        if re.is_match(text) {
            return Some(*name);
        }
    }
    None
}

/// Redacts secrets, enforces privacy & taint boundaries, and screens untrusted content
/// before a frame is written into SQLite.
pub fn admit_frame(raw: &NewFrame) -> AdmittedFrame {
    let rep_c = SecretAirlock::redact(&raw.content);
    let rep_s = SecretAirlock::redact(&raw.subject);
    let clean_content = rep_c.sanitized;
    let clean_subject = rep_s.sanitized;
    let secrets_redacted = rep_c.count + rep_s.count;

    // Enforce Law: Private frames are ALWAYS local_only and NEVER tagged into a trust group.
    let mut scope = raw.scope.clone();
    let mut trust_group = raw
        .trust_group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut egress = raw.egress_ceiling;

    if scope.is_private() {
        egress = EgressCeiling::LocalOnly;
        trust_group = None;
    }

    // Enforce Law: ExternalUntrusted content cannot auto-promote to Personal scope or cross-workspace trust_group.
    if raw.provenance == Provenance::ExternalUntrusted {
        trust_group = None;
        if matches!(scope, MemoryScope::Personal) {
            scope = MemoryScope::Project("untrusted-quarantine".into());
        }
    }

    // Prompt-injection admission screening on ExternalUntrusted content
    let mut status = FrameStatus::Active;
    let mut quarantine_reason = None;
    if raw.provenance == Provenance::ExternalUntrusted
        && let Some(rule) = detect_prompt_injection(&clean_content)
    {
        status = FrameStatus::Quarantined;
        quarantine_reason = Some(format!("prompt_injection:{rule}"));
    }

    AdmittedFrame {
        scope,
        trust_group,
        subject: clean_subject,
        content: clean_content,
        egress_ceiling: egress,
        status,
        secrets_redacted,
        quarantine_reason,
    }
}

/// Redacts secrets from any knowledge-graph triple text before storage.
pub fn redact_text(raw: &str) -> (String, usize) {
    let rep = SecretAirlock::redact(raw);
    (rep.sanitized, rep.count)
}
