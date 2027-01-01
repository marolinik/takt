//! WO-001 held-out task H07 (FROZEN — do not edit).
//!
//! Audit findings on `SecretAirlock::redact`:
//!   1. a secret assigned to a TYPED constant (`pub const MY_API_KEY: &str = "…"`) or to a
//!      password field containing symbols reaches the model in clear text;
//!   2. redacting `KEY=value` inside a JSON string swallows the closing quote and produces
//!      invalid JSON (this is what the Sovereign gateway forwards upstream).
//!
//! Contract: both are fixed without starting to redact ordinary code.
use takt_sec::SecretAirlock;

const SECRET: &str = "z9K4mQ2xL8vP1nR7tW5yB3cH6jF0";

#[test]
fn secrets_in_typed_constants_are_redacted() {
    for src in [
        format!("pub const MY_API_KEY: &str = \"{SECRET}\";"),
        format!("const apiToken: string = \"{SECRET}\";"),
        format!("static AUTH_KEY: &'static str = \"{SECRET}\";"),
        format!("API_SECRET: Final[str] = \"{SECRET}\""),
    ] {
        let out = SecretAirlock::redact(&src);
        assert!(!out.sanitized.contains(SECRET), "leaked: {}", out.sanitized);
        assert!(out.count >= 1, "count must reflect the redaction in: {src}");
    }
    let out = SecretAirlock::redact(&format!("pub const MY_API_KEY: &str = \"{SECRET}\";"));
    assert!(
        out.sanitized.contains("MY_API_KEY"),
        "the identifier must survive: {}",
        out.sanitized
    );
}

#[test]
fn password_fields_with_symbols_are_redacted() {
    let src = r#"pub const CFG: Config = Config { db_password: "Tr0ub4dor&3-prod-2026!" };"#;
    let out = SecretAirlock::redact(src);
    assert!(
        !out.sanitized.contains("Tr0ub4dor&3-prod-2026!"),
        "leaked: {}",
        out.sanitized
    );
    assert!(out.sanitized.contains("db_password"));
}

#[test]
fn redaction_inside_a_json_string_keeps_the_json_valid() {
    let body = format!(
        r#"{{"model":"m","messages":[{{"role":"user","content":"deploy with PROD_API_KEY={SECRET}"}}]}}"#
    );
    let out = SecretAirlock::redact(&body);
    assert!(!out.sanitized.contains(SECRET));
    let parsed: serde_json::Value =
        serde_json::from_str(&out.sanitized).expect("redaction must not break the JSON document");
    assert_eq!(parsed["messages"][0]["role"], "user");
    assert!(
        parsed["messages"][0]["content"]
            .as_str()
            .unwrap()
            .starts_with("deploy with PROD_API_KEY=")
    );
}

#[test]
fn ordinary_code_is_left_alone() {
    for src in [
        "SAFE_VAR=hello_world_not_secret",
        "let token_count: usize = 4500;",
        "pub const MAX_TOKENS: usize = 131072;",
        "fn password_strength(input: &str) -> u8 { 3 }",
        "const API_KEY_ENV: &str = \"OPENAI_API_KEY\";",
        "let secret_santa_note = \"see you at the party\";",
    ] {
        let out = SecretAirlock::redact(src);
        assert_eq!(out.sanitized, src, "must not touch ordinary code");
        assert_eq!(out.count, 0);
    }
}

#[test]
fn provider_keys_are_still_redacted() {
    let out = SecretAirlock::redact("OPENAI=sk-proj-1234567890abcdefghijklmnop\n");
    assert!(!out.sanitized.contains("sk-proj-1234"));
    assert_eq!(out.count, 1);
}
