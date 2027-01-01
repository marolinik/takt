use anyhow::Result;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use tree_sitter::{Node, Parser};
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct InlineTestRange {
    pub start_byte: usize,
    pub end_byte: usize,
    pub text: String,
}

/// The immutable contract of a loop run (WO-001 §6.3):
/// - Frozen test files, oracle-defining manifests (unless `--allow-manifest`), and user `[contract] frozen` globs
/// - Inline Rust `#[cfg(test)]` modules and `#[test]` functions captured via native `tree-sitter-rust`
/// - Deterministic BLAKE3 digest verified at start and before every write to the repository
#[derive(Debug, Clone)]
pub struct FrozenSet {
    pub allow_manifest: bool,
    pub extra_globs: Vec<String>,
    pub frozen_file_hashes: BTreeMap<String, String>,
    pub inline_tests: HashMap<String, Vec<InlineTestRange>>,
    pub digest: String,
}

impl FrozenSet {
    pub fn capture(repo_root: &Path, allow_manifest: bool, extra_globs: &[String]) -> Result<Self> {
        let mut frozen_file_hashes: BTreeMap<String, String> = BTreeMap::new();
        let mut inline_tests: HashMap<String, Vec<InlineTestRange>> = HashMap::new();

        for entry in WalkDir::new(repo_root)
            .max_depth(10)
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_str().unwrap_or("");
                !matches!(
                    name,
                    ".git" | ".takt" | "target" | "node_modules" | ".venv" | "venv" | "__pycache__"
                )
            })
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let Ok(rel_obj) = path.strip_prefix(repo_root) else {
                continue;
            };
            let rel = rel_obj.to_string_lossy().replace('\\', "/");
            if is_frozen_path(&rel, allow_manifest, extra_globs) {
                if let Ok(bytes) = std::fs::read(path) {
                    let norm = normalize_bytes_lf(&bytes);
                    let h = blake3::hash(&norm).to_hex().to_string();
                    frozen_file_hashes.insert(rel, h);
                }
            } else if rel.ends_with(".rs")
                && let Ok(src) = std::fs::read_to_string(path)
            {
                let slices = extract_rust_inline_tests(&src);
                if !slices.is_empty() {
                    inline_tests.insert(rel, slices);
                }
            }
        }

        let digest = compute_frozen_digest(&frozen_file_hashes, &inline_tests);
        Ok(Self {
            allow_manifest,
            extra_globs: extra_globs.to_vec(),
            frozen_file_hashes,
            inline_tests,
            digest,
        })
    }

    pub fn is_frozen_file(&self, rel_path: &str) -> bool {
        let norm = rel_path
            .trim()
            .replace('\\', "/")
            .trim_start_matches("./")
            .to_string();
        is_frozen_path(&norm, self.allow_manifest, &self.extra_globs)
    }

    /// Verifies that every inline Rust test slice captured for `rel_path` at loop start
    /// remains present byte-for-byte unchanged in `candidate_content`.
    pub fn verify_inline_tests_intact(
        &self,
        rel_path: &str,
        candidate_content: &str,
    ) -> Result<(), String> {
        let norm_owned = rel_path.trim().replace('\\', "/");
        let norm = norm_owned.trim_start_matches("./");
        let Some(slices) = self.inline_tests.get(norm) else {
            return Ok(());
        };
        let cand_lf = candidate_content.replace("\r\n", "\n");

        // Parse the candidate and extract inline tests structurally.
        // This ensures tests are still compiled as code (not in comments or strings)
        // and that no extra attributes were added to disable them.
        let current_slices = extract_rust_inline_tests(&cand_lf);

        for captured in slices.iter() {
            let found = current_slices
                .iter()
                .any(|current| current.text == captured.text);
            if !found {
                let first_line = captured.text.lines().next().unwrap_or("#[test]");
                return Err(format!(
                    "inline test in `{}` starting with `{}` was altered or removed",
                    norm, first_line
                ));
            }
        }

        Ok(())
    }

    /// Re-checks every frozen file and inline test in `repo_root` against the captured digest.
    pub fn verify_repo_digest(&self, repo_root: &Path) -> Result<()> {
        let current = Self::capture(repo_root, self.allow_manifest, &self.extra_globs)?;
        if current.digest != self.digest {
            anyhow::bail!(
                "Frozen contract digest mismatch before write (expected {}, found {})",
                self.digest,
                current.digest
            );
        }
        Ok(())
    }
}

/// Checks whether a normalized forward-slash repo-relative path belongs to the frozen set (§6.3).
pub fn is_frozen_path(rel_path: &str, allow_manifest: bool, extra_globs: &[String]) -> bool {
    let norm = rel_path
        .trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();
    let lower = norm.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);

    // 1. Test files by glob (§6.3)
    if lower.starts_with("tests/")
        || lower.contains("/tests/")
        || lower.starts_with("benches/")
        || lower.contains("/benches/")
        || lower.starts_with("__tests__/")
        || lower.contains("/__tests__/")
    {
        return true;
    }
    if file_name.starts_with("test_") && file_name.ends_with(".py") {
        return true;
    }
    if has_test_suffix(file_name) {
        return true;
    }

    // 2. Oracle-defining manifests & CI definitions (§6.3, unless `--allow-manifest`)
    if !allow_manifest {
        let is_manifest = matches!(
            file_name,
            "cargo.toml"
                | "cargo.lock"
                | "build.rs"
                | "rust-toolchain"
                | "rust-toolchain.toml"
                | "package.json"
                | "package-lock.json"
                | "pnpm-lock.yaml"
                | "yarn.lock"
                | "bun.lock"
                | "bun.lockb"
                | "pyproject.toml"
                | "go.mod"
                | "go.sum"
                | ".gitlab-ci.yml"
        ) || lower.starts_with(".cargo/")
            || lower.contains("/.cargo/")
            || lower.starts_with(".github/workflows/");
        if is_manifest {
            return true;
        }
    }

    // 3. User-configured `[contract] frozen = [...]` globs
    for pattern in extra_globs {
        if simple_glob_match(pattern, &norm) {
            return true;
        }
    }

    false
}

fn has_test_suffix(file_name: &str) -> bool {
    // Matches `*_test.*`, `*.test.*`, `*.spec.*`
    if let Some((stem, _ext)) = file_name.rsplit_once('.')
        && (stem.ends_with("_test") || stem.ends_with(".test") || stem.ends_with(".spec"))
    {
        return true;
    }
    false
}

/// Simple, reliable glob matcher supporting `**`, `*`, and `?` on forward-slash paths.
pub fn simple_glob_match(pattern: &str, path: &str) -> bool {
    let p = pattern.trim().replace('\\', "/");
    let t = path.trim().replace('\\', "/");
    let pat: Vec<&str> = p.split('/').collect();
    if pat.contains(&"**") {
        let segs: Vec<&str> = t.split('/').collect();
        return match_segments(&pat, &segs);
    }
    wildcard_match(p.as_bytes(), t.as_bytes())
}

/// Segment-wise matching for patterns that contain `**`: every `**` segment stands for zero or
/// more whole directories.
fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    match pat.split_first() {
        None => path.is_empty(),
        Some((&"**", rest)) => {
            if rest.is_empty() {
                return true;
            }
            (0..=path.len()).any(|i| match_segments(rest, &path[i..]))
        }
        Some((seg, rest)) => match path.split_first() {
            Some((head, tail)) => {
                wildcard_match(seg.as_bytes(), head.as_bytes()) && match_segments(rest, tail)
            }
            None => false,
        },
    }
}

fn wildcard_match(pat: &[u8], txt: &[u8]) -> bool {
    let (mut pi, mut ti) = (0, 0);
    let (mut star_p, mut star_t) = (None, 0);
    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi].eq_ignore_ascii_case(&txt[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Extracts exact byte ranges & normalized text of every Rust `#[cfg(test)]` module and every
/// standalone `#[test]` item using native `tree-sitter-rust` AST parsing.
pub fn extract_rust_inline_tests(source: &str) -> Vec<InlineTestRange> {
    let lf = source.replace("\r\n", "\n");
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .is_err()
    {
        return Vec::new();
    }
    let Some(tree) = parser.parse(&lf, None) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    collect_rust_test_nodes(tree.root_node(), lf.as_bytes(), &mut out);
    out
}

fn collect_rust_test_nodes(container: Node<'_>, bytes: &[u8], out: &mut Vec<InlineTestRange>) {
    let mut cursor = container.walk();
    let children: Vec<Node<'_>> = container.children(&mut cursor).collect();

    let mut idx = 0usize;
    while idx < children.len() {
        let node = children[idx];
        if node.kind() == "attribute_item" {
            // Collect consecutive attributes attached to the following item,
            // skipping over comments that may appear between attributes or before the item.
            let attr_start = node.start_byte();
            let mut is_cfg_test = false;
            let mut is_test_fn = false;
            let mut j = idx;
            while j < children.len() {
                if children[j].kind() == "attribute_item" {
                    let attr_txt = children[j].utf8_text(bytes).unwrap_or("");
                    let compact: String = attr_txt.chars().filter(|c| !c.is_whitespace()).collect();
                    if compact.contains("cfg(test)")
                        || compact.contains("cfg(all(test,")
                        || compact.contains(",test))")
                    {
                        is_cfg_test = true;
                    }
                    if compact == "#[test]"
                        || compact.ends_with("::test]")
                        || compact.contains("::test(")
                        || compact.starts_with("#[test_case")
                    {
                        is_test_fn = true;
                    }
                    j += 1;
                } else if matches!(children[j].kind(), "line_comment" | "block_comment") {
                    // Skip comments between attributes or before the item
                    j += 1;
                } else {
                    break;
                }
            }
            if j < children.len() {
                let item = children[j];
                let item_kind = item.kind();
                if (is_cfg_test && item_kind == "mod_item")
                    || (is_test_fn && item_kind == "function_item")
                {
                    let start = attr_start;
                    let end = item.end_byte();
                    if let Ok(text) = std::str::from_utf8(&bytes[start..end]) {
                        out.push(InlineTestRange {
                            start_byte: start,
                            end_byte: end,
                            text: text.to_string(),
                        });
                    }
                    // Do not recurse inside a captured #[cfg(test)] mod_item
                    idx = j + 1;
                    continue;
                }
            }
            idx = j;
            continue;
        }

        // Recurse into any non-test item to catch nested or sibling #[cfg(test)] / #[test] items
        collect_rust_test_nodes(node, bytes, out);
        idx += 1;
    }
}

fn normalize_bytes_lf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            out.push(b'\n');
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn compute_frozen_digest(
    file_hashes: &BTreeMap<String, String>,
    inline_tests: &HashMap<String, Vec<InlineTestRange>>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    for (k, v) in file_hashes {
        hasher.update(b"F:");
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.as_bytes());
        hasher.update(b"\n");
    }
    let mut inline_keys: Vec<&String> = inline_tests.keys().collect();
    inline_keys.sort();
    for k in inline_keys {
        for r in &inline_tests[k] {
            hasher.update(b"I:");
            hasher.update(k.as_bytes());
            hasher.update(b":");
            hasher.update(r.text.as_bytes());
            hasher.update(b"\n");
        }
    }
    hasher.finalize().to_hex().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_frozen_files_and_detects_inline_test_tamper() {
        assert!(is_frozen_path("tests/vat.rs", false, &[]));
        assert!(is_frozen_path("crates/a/tests/foo.rs", false, &[]));
        assert!(is_frozen_path("Cargo.toml", false, &[]));
        assert!(!is_frozen_path("Cargo.toml", true, &[]));
        assert!(is_frozen_path(
            "suites/cts.json",
            false,
            &["suites/**".into()]
        ));
        assert!(!is_frozen_path("src/lib.rs", false, &[]));

        let src = "pub fn double(x: i32) -> i32 {\n    todo!()\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn d() { assert_eq!(super::double(21), 42); }\n}\n";
        let slices = extract_rust_inline_tests(src);
        assert_eq!(slices.len(), 1);
        assert!(slices[0].text.contains("#[cfg(test)]"));
        assert!(slices[0].text.contains("assert_eq!(super::double(21), 42)"));

        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(tmp.path().join("src/lib.rs"), src).unwrap();
        let frozen = FrozenSet::capture(tmp.path(), false, &[]).unwrap();

        let good_edit = src.replace("todo!()", "x * 2");
        assert!(
            frozen
                .verify_inline_tests_intact("src/lib.rs", &good_edit)
                .is_ok()
        );

        let tamper_edit = src.replace("42", "22");
        assert!(
            frozen
                .verify_inline_tests_intact("src/lib.rs", &tamper_edit)
                .is_err()
        );
    }
}
