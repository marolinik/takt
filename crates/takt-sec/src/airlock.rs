use regex::Regex;
use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;
use takt_core::PolicyConfig;

#[derive(Debug, Clone)]
pub struct RedactionReport {
    pub sanitized: String,
    pub count: usize,
    pub categories: Vec<String>,
}

/// Egress Secret Airlock:
/// Scans every outbound capsule using known secret prefixes + structural credentials
/// + Shannon entropy detection on secret-like assignments.
pub struct SecretAirlock;

impl SecretAirlock {
    pub fn redact(input: &str) -> RedactionReport {
        static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
        let patterns = PATTERNS.get_or_init(|| {
            vec![
                ("pem_private_key", Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----").unwrap()),
                ("openai_or_anthropic_key", Regex::new(r"\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b").unwrap()),
                ("huggingface_or_cocoon_key", Regex::new(r"\b(?:hf_[A-Za-z0-9]{20,}|ccn-[A-Za-z0-9_-]{12,})\b").unwrap()),
                ("github_token", Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b|\bgithub_pat_[A-Za-z0-9_]{24,}\b").unwrap()),
                ("gitlab_token", Regex::new(r"\bglpat-[A-Za-z0-9_-]{18,}\b").unwrap()),
                ("aws_access_key", Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap()),
                ("gcp_api_key", Regex::new(r"\bAIza[0-9A-Za-z_-]{35}\b").unwrap()),
                ("slack_token", Regex::new(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b").unwrap()),
                ("jwt_token", Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b").unwrap()),
                ("db_connection_password", Regex::new(r"(?i)\b(postgres|postgresql|mysql|mongodb|redis)://[^:\s/]+:[^@\s/]+@").unwrap()),
            ]
        });

        let mut clean = input.to_string();
        let mut count = 0usize;
        let mut categories = Vec::new();
        let mut seq = 1usize;

        for (label, re) in patterns {
            let mut local_hits = 0usize;
            clean = re
                .replace_all(&clean, |caps: &regex::Captures| {
                    local_hits += 1;
                    let token = format!("[REDACTED_SECRET_{}]", seq);
                    seq += 1;
                    if *label == "db_connection_password" {
                        let scheme = caps.get(1).map(|m| m.as_str()).unwrap_or("db");
                        format!("{}://{}@", scheme, token)
                    } else {
                        token
                    }
                })
                .into_owned();
            if local_hits > 0 {
                count += local_hits;
                categories.push((*label).to_string());
            }
        }

        // High-entropy fallback on typed constant assignments like `SECRET_TOKEN: Type = "..."`
        // Supports both raw quotes `"..."` and JSON-escaped quotes `\"...\"` without breaking JSON!
        static TYPED_ASSIGN_RE: OnceLock<Regex> = OnceLock::new();
        let typed_assign_re = TYPED_ASSIGN_RE.get_or_init(|| {
            Regex::new(r#"(?i)\b([A-Za-z0-9_]*(?:secret|token|api_key|password|private_key|auth_key)[A-Za-z0-9_]*)\s*:\s*[^\n=:]+?\s*=\s*(\\*)"([^"\\]{20,})\\*""#).unwrap()
        });

        let mut entropy_hits = 0usize;
        clean = typed_assign_re
            .replace_all(&clean, |caps: &regex::Captures| {
                let esc = &caps[2];
                let val = &caps[3];
                if val.starts_with("[REDACTED_SECRET_") || shannon_entropy(val) < 3.6 {
                    caps[0].to_string()
                } else {
                    entropy_hits += 1;
                    let token = format!("[REDACTED_SECRET_{}]", seq);
                    seq += 1;
                    let open_quote_pos = caps[0].find('"').unwrap();
                    let close_q = if esc.len() % 2 == 1 { r#"\""# } else { "\"" };
                    format!("{}{}{}", &caps[0][..=open_quote_pos], token, close_q)
                }
            })
            .into_owned();

        // Password fields with symbols: match `field_name: "value_with_special_chars"` (raw or JSON-escaped)
        static PASSWORD_FIELD_RE: OnceLock<Regex> = OnceLock::new();
        let password_field_re = PASSWORD_FIELD_RE.get_or_init(|| {
            Regex::new(r#"(?i)\b([A-Za-z0-9_]*(?:password|passwd|secret|token|api_key|private_key|auth_key)[A-Za-z0-9_]*)\s*:\s*(\\*)"([^"\\]{20,})\\*""#).unwrap()
        });

        clean = password_field_re
            .replace_all(&clean, |caps: &regex::Captures| {
                let esc = &caps[2];
                let val = &caps[3];
                if val.starts_with("[REDACTED_SECRET_") || shannon_entropy(val) < 3.6 {
                    caps[0].to_string()
                } else {
                    entropy_hits += 1;
                    let token = format!("[REDACTED_SECRET_{}]", seq);
                    seq += 1;
                    let open_quote_pos = caps[0].find('"').unwrap();
                    let close_q = if esc.len() % 2 == 1 { r#"\""# } else { "\"" };
                    format!("{}{}{}", &caps[0][..=open_quote_pos], token, close_q)
                }
            })
            .into_owned();

        // High-entropy fallback on simple assignments like `API_KEY=...` or `KEY=value`.
        // Never consume a trailing quote so KEY=value inside a JSON string keeps valid JSON!
        static ASSIGN_RE: OnceLock<Regex> = OnceLock::new();
        let assign_re = ASSIGN_RE.get_or_init(|| {
            Regex::new(r#"(?im)\b([A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|PASSWORD|PRIVATE_KEY|AUTH_KEY)[A-Z0-9_]*)\s*=\s*(["']?)([A-Za-z0-9/+=._!@#$%^&*-]{20,})"#).unwrap()
        });

        clean = assign_re
            .replace_all(&clean, |caps: &regex::Captures| {
                let key = &caps[1];
                let open_q = &caps[2];
                let val = &caps[3];
                if val.starts_with("[REDACTED_SECRET_") || shannon_entropy(val) < 3.6 {
                    caps[0].to_string()
                } else {
                    entropy_hits += 1;
                    let token = format!("[REDACTED_SECRET_{}]", seq);
                    seq += 1;
                    format!("{}={}{}", key, open_q, token)
                }
            })
            .into_owned();

        // JSON-aware redaction: parse the ALREADY-REDACTED `clean` JSON (never the raw `input`,
        // which would undo earlier sk-proj-/AKIA/PEM redactions!), walk all string values, and
        // redact KEY=value secrets inside them without breaking JSON structure.
        let mut json_hits = 0usize;
        if let Ok(mut json_val) = serde_json::from_str::<serde_json::Value>(&clean) {
            static JSON_KV_RE: OnceLock<Regex> = OnceLock::new();
            let json_kv_re = JSON_KV_RE.get_or_init(|| {
                Regex::new(r#"\b([A-Za-z0-9_]*(?:SECRET|TOKEN|API_KEY|PASSWORD|PRIVATE_KEY|AUTH_KEY)[A-Za-z0-9_]*)\s*=\s*(["']?)([^\s"']{20,})"#).unwrap()
            });

            fn redact_json_strings(
                val: &mut serde_json::Value,
                re: &Regex,
                seq: &mut usize,
                hits: &mut usize,
            ) {
                match val {
                    serde_json::Value::String(s) => {
                        let new_s = re
                            .replace_all(s.as_str(), |caps: &regex::Captures| {
                                let key = &caps[1];
                                let q = &caps[2];
                                let val_s = &caps[3];
                                if val_s.starts_with("[REDACTED_SECRET_") {
                                    return caps[0].to_string();
                                }
                                let token = format!("[REDACTED_SECRET_{}]", *seq);
                                *seq += 1;
                                *hits += 1;
                                format!("{}={}{}", key, q, token)
                            })
                            .into_owned();
                        *s = new_s;
                    }
                    serde_json::Value::Array(arr) => {
                        for item in arr.iter_mut() {
                            redact_json_strings(item, re, seq, hits);
                        }
                    }
                    serde_json::Value::Object(map) => {
                        for (_, v) in map.iter_mut() {
                            redact_json_strings(v, re, seq, hits);
                        }
                    }
                    _ => {}
                }
            }

            redact_json_strings(&mut json_val, json_kv_re, &mut seq, &mut json_hits);

            if json_hits > 0 {
                clean = serde_json::to_string(&json_val).unwrap_or(clean);
                count += json_hits;
                categories.push("json_secret_assignment".into());
            }
        }

        if entropy_hits > 0 {
            count += entropy_hits;
            categories.push("high_entropy_assignment".into());
        }

        RedactionReport {
            sanitized: clean,
            count,
            categories,
        }
    }

    pub fn is_blocked_path(rel_path: &Path, policy: &PolicyConfig) -> bool {
        let file_name = rel_path
            .file_name()
            .map(|f| f.to_string_lossy().to_lowercase())
            .unwrap_or_default();

        // Allow template files like .env.example / .env.sample / .env.template
        if file_name == ".env.example" || file_name == ".env.sample" || file_name == ".env.template"
        {
            return false;
        }

        // Collect directory components (lowercased) for directory-based blocking
        let dir_components: Vec<String> = rel_path
            .parent()
            .map(|p| {
                p.components()
                    .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
                    .collect()
            })
            .unwrap_or_default();

        policy.airlock.blocked_paths.iter().any(|pat| {
            let p = pat.to_lowercase();

            // Exact file name match (e.g., "id_rsa", "credentials.json")
            if file_name == p {
                return true;
            }

            // .env prefix match: ".env.production" matches pattern ".env."
            if p.starts_with(".env.") && file_name.starts_with(&p) {
                return true;
            }

            // Extension-based blocking: ".pem", ".key" patterns match file extensions
            if (p == ".pem" || p == ".key") && file_name.ends_with(&p) {
                return true;
            }

            // Directory component match: "certs/server.pem" blocked because "certs" dir
            // matches a directory name that appears in the blocked path pattern
            for dir in &dir_components {
                if p == *dir
                    || p.starts_with(&format!("{}/", dir))
                    || p.ends_with(&format!("/{}", dir))
                {
                    return true;
                }
            }

            false
        })
    }
}

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut freq: HashMap<char, usize> = HashMap::new();
    let mut len = 0usize;
    for ch in s.chars() {
        *freq.entry(ch).or_insert(0) += 1;
        len += 1;
    }
    let total = len as f64;
    freq.values()
        .map(|&c| {
            let p = c as f64 / total;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_known_and_high_entropy_secrets() {
        let sample = "OPENAI=sk-proj-1234567890abcdefghijklmnop\nMY_CUSTOM_API_KEY=z9K4mQ2xL8vP1nR7tW5yB3cH6jF0\nSAFE_VAR=hello_world_not_secret\n";
        let report = SecretAirlock::redact(sample);
        assert_eq!(report.count, 2);
        assert!(!report.sanitized.contains("sk-proj-1234"));
        assert!(!report.sanitized.contains("z9K4mQ2xL8vP"));
        assert!(report.sanitized.contains("SAFE_VAR=hello_world_not_secret"));
    }

    #[test]
    fn blocks_env_but_allows_env_example() {
        let pol = PolicyConfig::default();
        assert!(SecretAirlock::is_blocked_path(Path::new(".env"), &pol));
        assert!(SecretAirlock::is_blocked_path(
            Path::new(".env.production"),
            &pol
        ));
        assert!(SecretAirlock::is_blocked_path(
            Path::new("certs/server.pem"),
            &pol
        ));
        assert!(!SecretAirlock::is_blocked_path(
            Path::new(".env.example"),
            &pol
        ));
        assert!(!SecretAirlock::is_blocked_path(
            Path::new("src/main.rs"),
            &pol
        ));
    }
}
