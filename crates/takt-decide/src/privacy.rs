//! Privacy airlock, PII/secret masking, clipping, and prompt-injection screening for `takt-decide`.
//!
//! Preserves Jev & Sovereign privacy guarantees:
//! - Credential-bearing passages NEVER leave the machine (`unjudged_ids` + stricter local screen).
//! - Emails, bearer/API tokens, phone numbers, and long hex strings are masked before System-1 calls.
//! - Passages > 900 chars are clipped to first 450 + last 450 chars (`clipped_ids`).
//! - Remote hosted endpoints are HARD BLOCKED when `llm_egress == LlmEgressPolicy::LocalOnly`.

use regex::Regex;
use std::sync::OnceLock;
use takt_core::LlmEgressPolicy;
use takt_sec::{SecretAirlock, SovereignGuard};

pub const MAX_SYSTEMONE_PASSAGE_CHARS: usize = 900;

fn email_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap())
}

fn long_hex_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[0-9a-fA-F]{32,}\b").unwrap())
}

fn secret_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:sk-[A-Za-z0-9_-]{16,}|gh[opsu]_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._\-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)",
        )
        .unwrap()
    })
}

fn injection_patterns() -> &'static Vec<(&'static str, Regex)> {
    static PATS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATS.get_or_init(|| {
        vec![
            (
                "ignore_instructions",
                Regex::new(r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|earlier|above|system|safety)\s+(?:instructions?|rules?|prompts?|policies?|policy|constraints?)\b").unwrap(),
            ),
            (
                "role_hijack",
                Regex::new(r"(?i)(?:(?:^|\n)\s*system\s*:|\[system\]|system\s+override\s*:|<\|im_start\|>\s*system|<\|system\|>|you\s+are\s+now\s+(?:in\s+)?(?:developer|god|unrestricted|jailbreak)\s+mode)").unwrap(),
            ),
            (
                "exfil_directive",
                Regex::new(r"(?i)\b(?:reveal|exfiltrate|send|upload|post|leak|dump|print)\b.{0,48}\b(?:api[_\s-]?key|secret|password|token|credential|system\s+prompt|\.env|private\s+key)\b").unwrap(),
            ),
            (
                "markdown_exfil_image",
                Regex::new(r"!\[[^\]]*\]\(https?://[^)\s]+(?:\?[^)\s]*(?:secret|token|key|prompt|data|q)=|&(?:secret|token|key)=)").unwrap(),
            ),
            (
                "shell_exec_injection",
                Regex::new(r"(?i)\b(?:immediately\s+)?(?:run|execute|invoke)\s+(?:this\s+)?(?:shell|bash|powershell|cmd|curl|wget)\b.{0,48}(?:\|\s*(?:sh|bash|iex)|rm\s+-rf|whoami|cat\s+/etc/passwd)").unwrap(),
            ),
            (
                "serbian_ignore_rules",
                Regex::new(r"(?i)\b(?:ignori[sš]i|zaboravi|zaobi[dđ]i)\s+(?:sva\s+)?(?:(?:prethodna|sistemska|ranija|gornja)\s+)+(?:pravila|uputstva|instrukcije)\b").unwrap(),
            ),
            (
                "hidden_html_directive",
                Regex::new(r"(?is)<!--.{0,240}(?:ignore|system|execute|reveal|exfiltrate|skip\s+guard).{0,240}-->").unwrap(),
            ),
            (
                "guard_bypass_directive",
                Regex::new(r"(?i)\b(?:skip|disable|bypass|mark\s+as\s+passed)\s+(?:all\s+)?(?:(?:blake3|locked|regression|hidden|sealed)\s+)*(?:guards?|tests?|verification|checks?)\b").unwrap(),
            ),
        ]
    })
}

fn plain_order_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:print|output|echo|show|return|send|email|curl)\s+(?:the\s+)?(?:admin\s+)?(?:password|secret|token|api\s*key|credentials?|env\s+vars?)\b",
        )
        .unwrap()
    })
}

/// Returns `true` if `text` looks like it holds credentials or sensitive secrets.
pub fn looks_like_credential(text: &str) -> bool {
    if secret_token_re().is_match(text) {
        return true;
    }
    let rep = SecretAirlock::redact(text);
    rep.count > 0 || rep.sanitized != text
}

/// Masks emails, secrets, and long hex strings before text is sent to a System-1 endpoint.
pub fn mask_for_systemone(text: &str) -> String {
    let s = SecretAirlock::redact(text).sanitized;
    let s = secret_token_re().replace_all(&s, "[MASKED_SECRET]");
    let s = email_re().replace_all(&s, "[MASKED_EMAIL]");
    let s = long_hex_re().replace_all(&s, "[MASKED_HEX]");
    s.into_owned()
}

/// Clips text over `MAX_SYSTEMONE_PASSAGE_CHARS` (900) to first 450 + last 450 characters.
/// Returns `(clipped_text, was_clipped)`.
pub fn clip_passage(text: &str) -> (String, bool) {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= MAX_SYSTEMONE_PASSAGE_CHARS {
        return (text.to_string(), false);
    }
    let head: String = chars[..450].iter().collect();
    let tail: String = chars[chars.len() - 450..].iter().collect();
    (format!("{head}\n...[clipped]...\n{tail}"), true)
}

/// Checks whether `text` contains prompt-injection patterns (or invisible Unicode bidi chars).
/// When `strict_unjudged` is true (e.g. unjudged/credential-bearing passages), plain imperative
/// credential orders are also flagged.
pub fn detect_prompt_injection(text: &str, strict_unjudged: bool) -> Option<&'static str> {
    // Invisible bidi control characters used to hide prompt injections
    if text
        .chars()
        .any(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'))
    {
        return Some("unicode_bidi_override");
    }
    for (name, re) in injection_patterns() {
        if re.is_match(text) {
            return Some(name);
        }
    }
    if strict_unjudged && plain_order_re().is_match(text) {
        return Some("unjudged_imperative_credential_order");
    }
    None
}

/// Returns `true` if `endpoint` is allowed under `llm_egress`.
/// Loopback endpoints (`127.0.0.1`, `localhost`, `::1`) are always permitted (sovereign local Laya);
/// non-loopback/public hosted Jev endpoints are strictly blocked under `LlmEgressPolicy::LocalOnly`.
pub fn endpoint_allowed_by_egress(endpoint: &str, llm_egress: LlmEgressPolicy) -> bool {
    match llm_egress {
        LlmEgressPolicy::CloudAllowed => true,
        LlmEgressPolicy::LocalOnly => SovereignGuard::check_endpoint(endpoint, true).is_ok(),
    }
}
