use std::path::Path;
use tokio::process::Command;

/// Gear 0 Deterministic Pre-Fixer (0 LLM tokens, < 25ms):
/// Applies deterministic language formatters (`rustfmt`, `gofmt`) inside a sandbox before
/// escalating to an LLM so formatting-only Oracle failures cost zero tokens.
pub async fn try_deterministic_format(workdir: &Path, rel_path: &str) -> Option<String> {
    let abs = workdir.join(rel_path);
    if !abs.exists() {
        return None;
    }
    let ext = abs
        .extension()
        .and_then(|e| e.to_str())?
        .to_ascii_lowercase();
    let before = tokio::fs::read_to_string(&abs).await.ok()?;

    let ok = match ext.as_str() {
        "rs" => Command::new("rustfmt")
            .arg("--edition")
            .arg("2021")
            .arg(&abs)
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false),
        "go" => Command::new("gofmt")
            .arg("-w")
            .arg(&abs)
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false),
        _ => false,
    };

    if !ok {
        return None;
    }
    let after = tokio::fs::read_to_string(&abs).await.ok()?;
    if after != before { Some(after) } else { None }
}
