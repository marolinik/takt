//! Deterministic compact pure-Rust vector embeddings (`64`-dim L2-normalized feature-hashing
//! over lowercased words, word bigrams, and character 3-grams) with embedder fingerprinting.
//!
//! Zero C++ ONNX Runtime, zero external model weights required for immediate sub-millisecond
//! semantic similarity, and strictly version-fingerprinted inside `.mind` metadata so mismatched
//! embedding spaces are rejected fail-closed unless explicitly rebuilt.

pub const EMBED_DIM: usize = 64;
pub const DEFAULT_EMBEDDER_FINGERPRINT: &str = "takt-hash-trigram-v1:dim64:l2";

/// Computes a deterministic L2-normalized `EMBED_DIM`-dimensional vector from `text`.
pub fn embed_text(text: &str) -> [f32; EMBED_DIM] {
    let mut vec = [0.0f32; EMBED_DIM];
    let lower = text.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
        .filter(|s| s.len() >= 2)
        .collect();

    // 1. Word unigrams (weight 2.0)
    for tok in &tokens {
        add_hashed_feature(&mut vec, "w:", tok, 2.0);
        // Character 3-grams inside longer words for morphological/typo overlap (weight 0.6)
        let bytes = tok.as_bytes();
        if bytes.len() >= 3 {
            for win in bytes.windows(3).take(16) {
                if let Ok(s) = std::str::from_utf8(win) {
                    add_hashed_feature(&mut vec, "c:", s, 0.6);
                }
            }
        }
    }

    // 2. Word bigrams (weight 1.4)
    for pair in tokens.windows(2) {
        let mut bi = String::with_capacity(pair[0].len() + pair[1].len() + 1);
        bi.push_str(pair[0]);
        bi.push('_');
        bi.push_str(pair[1]);
        add_hashed_feature(&mut vec, "b:", &bi, 1.4);
    }

    // L2 normalize
    let norm_sq: f32 = vec.iter().map(|v| v * v).sum();
    if norm_sq > 1e-12 {
        let inv = norm_sq.sqrt().recip();
        for v in &mut vec {
            *v *= inv;
        }
    }
    vec
}

#[inline]
fn add_hashed_feature(vec: &mut [f32; EMBED_DIM], prefix: &str, feat: &str, weight: f32) {
    let mut hasher = blake3::Hasher::new();
    hasher.update(prefix.as_bytes());
    hasher.update(feat.as_bytes());
    let digest = hasher.finalize();
    let b = digest.as_bytes();
    let idx1 = (b[0] as usize) % EMBED_DIM;
    let sign1 = if (b[1] & 1) == 0 { 1.0 } else { -1.0 };
    vec[idx1] += sign1 * weight;

    let idx2 = (b[2] as usize) % EMBED_DIM;
    let sign2 = if (b[3] & 1) == 0 { 1.0 } else { -1.0 };
    vec[idx2] += sign2 * (weight * 0.5);
}

pub fn encode_vec_blob(v: &[f32; EMBED_DIM]) -> Vec<u8> {
    let mut out = Vec::with_capacity(EMBED_DIM * 4);
    for &f in v {
        out.extend_from_slice(&f.to_le_bytes());
    }
    out
}

#[inline]
pub fn dot_blob(query: &[f32; EMBED_DIM], blob: &[u8]) -> f32 {
    if blob.len() != EMBED_DIM * 4 {
        return 0.0;
    }
    let mut acc = 0.0f32;
    for (i, chunk) in blob.chunks_exact(4).enumerate() {
        let f = f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        acc += query[i] * f;
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn similar_texts_score_higher_than_unrelated_texts() {
        let q = embed_text("sqlite wal busy timeout database locking");
        let a = encode_vec_blob(&embed_text(
            "SQLite WAL mode with busy_timeout avoids database lock errors",
        ));
        let b = encode_vec_blob(&embed_text(
            "rainbow pastel typography css gradients animation",
        ));
        let sa = dot_blob(&q, &a);
        let sb = dot_blob(&q, &b);
        assert!(
            sa > sb + 0.15,
            "expected semantic match {sa} >> unrelated {sb}"
        );
    }
}
