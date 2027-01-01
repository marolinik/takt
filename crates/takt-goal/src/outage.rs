//! Provider Outage Parking, `Retry-After` Parsing & Sovereign-Safe Gear Fallback.

use crate::types::OutageDecision;
use chrono::{DateTime, Duration, Utc};
use takt_core::{Gear, LlmEgressPolicy};

const MAX_PARK_SECS: u64 = 900; // 15-minute ceiling per outage cycle

/// Parses an HTTP `Retry-After` header value — either non-negative delta seconds (`"45"`)
/// or an RFC 2822 HTTP-date (`"Wed, 21 Oct 2026 07:28:00 GMT"`).
pub fn parse_retry_after_secs(header_val: &str, now_utc: DateTime<Utc>) -> Option<u64> {
    let trimmed = header_val.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(secs);
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(trimmed) {
        let delta = dt
            .with_timezone(&Utc)
            .signed_duration_since(now_utc)
            .num_seconds();
        return Some(delta.max(1) as u64);
    }
    None
}

/// Computes an outage parking window with `Retry-After` honor or bounded exponential backoff,
/// plus an optional fallback gear strictly respecting `llm_egress` (Law 6).
pub fn compute_outage_park(
    consecutive_outages: u32,
    http_status: Option<u16>,
    retry_after_header: Option<&str>,
    current_gear: Gear,
    llm_egress: LlmEgressPolicy,
) -> OutageDecision {
    let now = Utc::now();
    let exp_backoff = 5u64
        .saturating_mul(1u64 << consecutive_outages.min(7))
        .min(MAX_PARK_SECS);
    let parsed_retry = retry_after_header.and_then(|h| parse_retry_after_secs(h, now));
    let wait_secs = parsed_retry.unwrap_or(exp_backoff).clamp(1, MAX_PARK_SECS);
    let parked_until = now + Duration::seconds(wait_secs as i64);

    // Sovereign fallback rule:
    // - Under LocalOnly, NEVER fail over to cloud gears G2/G3!
    // - Under CloudAllowed, step down/across gears when a specific provider returns 429/503.
    let fallback_gear = match llm_egress {
        LlmEgressPolicy::LocalOnly => Some(Gear::G1Local),
        LlmEgressPolicy::CloudAllowed => match current_gear {
            Gear::G3Frontier => Some(Gear::G2FastCloud),
            Gear::G2FastCloud => Some(Gear::G1Local),
            Gear::G0Deterministic | Gear::G1Local => Some(Gear::G2FastCloud),
        },
    };

    let reason = match (http_status, parsed_retry) {
        (Some(code), Some(ra)) => format!(
            "HTTP {code} provider outage (honoring Retry-After: {ra}s; parked for {wait_secs}s)"
        ),
        (Some(code), None) => format!(
            "HTTP {code} provider outage (exponential backoff #{consecutive_outages}: {wait_secs}s)"
        ),
        (None, Some(ra)) => format!("provider transport outage (Retry-After: {ra}s)"),
        (None, None) => format!(
            "provider transport outage (exponential backoff #{consecutive_outages}: {wait_secs}s)"
        ),
    };

    OutageDecision {
        wait_secs,
        parked_until_utc: parked_until.to_rfc3339(),
        fallback_gear,
        reason,
    }
}
