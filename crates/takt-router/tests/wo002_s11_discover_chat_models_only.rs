//! WO-002 held-out case S11 (FROZEN - do not edit).
//! Target file: crates/takt-router/src/discover.rs
//!
//! Local runtimes list every model they hold, including embedding and reranking models. Those
//! cannot answer a chat request, so `pick_best_coding_model` (which must be public) never
//! recommends one while a chat model is available - not by preference, not as the fallback.

use takt_router::discover::pick_best_coding_model;

fn pick(models: &[&str]) -> String {
    let owned: Vec<String> = models.iter().map(|m| m.to_string()).collect();
    pick_best_coding_model(&owned)
}

#[test]
fn an_embedding_model_from_a_preferred_family_is_not_recommended() {
    assert_eq!(
        pick(&["qwen3-embedding:4b", "qwen2.5-coder:7b"]),
        "qwen2.5-coder:7b"
    );
    assert_eq!(
        pick(&["Qwen3-Embedding-0.6B", "codestral:22b"]),
        "codestral:22b"
    );
}

#[test]
fn a_reranker_from_a_preferred_family_is_not_recommended() {
    assert_eq!(
        pick(&["qwen3-reranker:4b", "deepseek-coder:6.7b"]),
        "deepseek-coder:6.7b"
    );
    assert_eq!(pick(&["bge-reranker-v2-m3", "mistral:7b"]), "mistral:7b");
}

#[test]
fn the_fallback_skips_embedding_models_too() {
    assert_eq!(
        pick(&["nomic-embed-text:latest", "llama3.1:8b"]),
        "llama3.1:8b"
    );
    assert_eq!(
        pick(&["mxbai-embed-large", "text-embedding-3-small", "phi4:14b"]),
        "phi4:14b"
    );
}

#[test]
fn the_order_of_preference_among_chat_models_is_unchanged() {
    assert_eq!(
        pick(&["llama3:8b", "qwen2.5-coder:32b", "mistral:7b"]),
        "qwen2.5-coder:32b"
    );
    assert_eq!(pick(&["codestral:22b", "qwen3:14b"]), "qwen3:14b");
    assert_eq!(pick(&["mistral:7b", "llama3:8b"]), "mistral:7b");
    assert_eq!(pick(&["starcoder2:3b", "llama3:8b"]), "starcoder2:3b");
}
