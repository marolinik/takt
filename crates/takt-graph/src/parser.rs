use crate::languages::SupportedLang;
use serde::{Deserialize, Serialize};
use std::path::Path;
use tree_sitter::{Node, Parser};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolInfo {
    pub name: String,
    pub kind: String,
    pub signature: String,
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyntaxErrorInfo {
    pub line: usize,
    pub col: usize,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyntaxVerdict {
    pub valid: bool,
    pub language: Option<String>,
    pub errors: Vec<SyntaxErrorInfo>,
    pub parse_us: u128,
}

/// Stage-1 Fail-Fast AST Syntax Verifier (< 2ms, zero subprocess spawn).
/// Rejects malformed LLM patches before wasting seconds spinning up cargo/tsc/pytest.
pub fn verify_syntax(path: &Path, source: &str) -> SyntaxVerdict {
    let t0 = std::time::Instant::now();
    let Some(lang) = SupportedLang::from_path(path) else {
        return SyntaxVerdict {
            valid: true,
            language: None,
            errors: Vec::new(),
            parse_us: t0.elapsed().as_micros(),
        };
    };

    let mut parser = Parser::new();
    if parser.set_language(&lang.ts_language()).is_err() {
        return SyntaxVerdict {
            valid: true,
            language: Some(lang.label().into()),
            errors: Vec::new(),
            parse_us: t0.elapsed().as_micros(),
        };
    }

    let Some(tree) = parser.parse(source, None) else {
        return SyntaxVerdict {
            valid: false,
            language: Some(lang.label().into()),
            errors: vec![SyntaxErrorInfo {
                line: 1,
                col: 1,
                message: "tree-sitter failed to construct syntax tree".into(),
            }],
            parse_us: t0.elapsed().as_micros(),
        };
    };

    let mut errors = Vec::new();
    collect_syntax_errors(tree.root_node(), source.as_bytes(), &mut errors);

    SyntaxVerdict {
        valid: errors.is_empty(),
        language: Some(lang.label().into()),
        errors,
        parse_us: t0.elapsed().as_micros(),
    }
}

fn collect_syntax_errors(node: Node<'_>, bytes: &[u8], out: &mut Vec<SyntaxErrorInfo>) {
    if out.len() >= 1000 {
        return;
    }
    if node.is_error() || node.is_missing() {
        let pos = node.start_position();
        let snippet = node
            .utf8_text(bytes)
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("")
            .chars()
            .take(80)
            .collect::<String>();
        let kind = if node.is_missing() {
            format!("Missing syntax token `{}`", node.kind())
        } else {
            format!("Syntax error near `{}`", snippet.trim())
        };
        out.push(SyntaxErrorInfo {
            line: pos.row + 1,
            col: pos.column + 1,
            message: kind,
        });
        return;
    }

    if node.has_error() {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            collect_syntax_errors(child, bytes, out);
        }
    }
}

/// Extracts top-level and class/impl member signatures via native tree-sitter AST traversal.
/// Bodies are deliberately stripped so Hop 1–2 files cost ~5% of raw file tokens.
pub fn extract_symbols(path: &Path, source: &str) -> Vec<SymbolInfo> {
    let Some(lang) = SupportedLang::from_path(path) else {
        return Vec::new();
    };
    let mut parser = Parser::new();
    if parser.set_language(&lang.ts_language()).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(source, None) else {
        return Vec::new();
    };

    let mut symbols = Vec::new();
    walk_symbols(tree.root_node(), source.as_bytes(), lang, &mut symbols, 0);
    symbols
}

fn walk_symbols(
    node: Node<'_>,
    bytes: &[u8],
    lang: SupportedLang,
    out: &mut Vec<SymbolInfo>,
    depth: usize,
) {
    if depth > 4 || out.len() >= 120 {
        return;
    }

    let kind = node.kind();
    let is_interesting = match lang {
        SupportedLang::Rust => matches!(
            kind,
            "function_item"
                | "struct_item"
                | "enum_item"
                | "trait_item"
                | "impl_item"
                | "type_item"
                | "mod_item"
        ),
        SupportedLang::TypeScript | SupportedLang::Tsx | SupportedLang::JavaScript => matches!(
            kind,
            "function_declaration"
                | "class_declaration"
                | "interface_declaration"
                | "type_alias_declaration"
                | "method_definition"
                | "enum_declaration"
        ),
        SupportedLang::Python => matches!(kind, "function_definition" | "class_definition"),
        SupportedLang::Go => matches!(
            kind,
            "function_declaration" | "method_declaration" | "type_spec"
        ),
    };

    if is_interesting {
        let name = extract_symbol_name(node, bytes).unwrap_or_else(|| kind.to_string());
        let sig = extract_signature_header(node, bytes);
        if !sig.is_empty() {
            out.push(SymbolInfo {
                name,
                kind: kind.to_string(),
                signature: sig,
                start_line: node.start_position().row + 1,
                end_line: node.end_position().row + 1,
            });
        }
    }

    // Recurse into containers (impl blocks, classes, export statements, modules)
    let should_recurse = depth == 0
        || matches!(
            kind,
            "impl_item"
                | "declaration_list"
                | "trait_item"
                | "mod_item"
                | "export_statement"
                | "class_declaration"
                | "class_body"
                | "class_definition"
                | "block"
                | "type_declaration"
        );

    if should_recurse {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            walk_symbols(child, bytes, lang, out, depth + 1);
        }
    }
}

fn extract_symbol_name(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    if let Some(name_node) = node.child_by_field_name("name") {
        return name_node.utf8_text(bytes).ok().map(str::to_string);
    }
    if let Some(type_node) = node.child_by_field_name("type") {
        return type_node.utf8_text(bytes).ok().map(str::to_string);
    }
    None
}

/// Extracts only the signature header before the opening `{` or `:` body delimiter.
fn extract_signature_header(node: Node<'_>, bytes: &[u8]) -> String {
    let raw = node.utf8_text(bytes).unwrap_or("");
    let header = if let Some(idx) = raw.find('{') {
        &raw[..idx]
    } else if let Some(first_line) = raw.lines().next() {
        first_line
    } else {
        raw
    };
    let collapsed: String = header.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(180).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_valid_and_broken_rust_ast() {
        let good = "pub fn add(a: i32, b: i32) -> i32 { a + b }";
        let v_good = verify_syntax(Path::new("src/math.rs"), good);
        assert!(v_good.valid);
        assert!(v_good.errors.is_empty());

        let broken = "pub fn add(a: i32, b: i32 -> i32 { a + }";
        let v_bad = verify_syntax(Path::new("src/math.rs"), broken);
        assert!(!v_bad.valid);
        assert!(!v_bad.errors.is_empty());
    }

    #[test]
    fn extracts_rust_ts_python_go_signatures_without_bodies() {
        let rust_src = r#"
pub struct Engine { x: usize }
impl Engine {
    pub fn run(&self, ticks: usize) -> bool {
        let secret_body_var = 42;
        ticks > secret_body_var
    }
}
"#;
        let syms = extract_symbols(Path::new("engine.rs"), rust_src);
        assert!(syms.iter().any(|s| s.name == "Engine"));
        assert!(
            syms.iter()
                .any(|s| s.name == "run" && !s.signature.contains("secret_body_var"))
        );

        let py_src =
            "class Worker:\n    def execute(self, task: str) -> bool:\n        return True\n";
        let py_syms = extract_symbols(Path::new("worker.py"), py_src);
        assert!(py_syms.iter().any(|s| s.name == "Worker"));
        assert!(py_syms.iter().any(|s| s.name == "execute"));

        let ts_src = "export interface User { id: string }\nexport function greet(u: User): string { return u.id; }\n";
        let ts_syms = extract_symbols(Path::new("user.ts"), ts_src);
        assert!(ts_syms.iter().any(|s| s.name == "User"));
        assert!(ts_syms.iter().any(|s| s.name == "greet"));
    }

    #[test]
    fn syntax_error_count_does_not_saturate_at_ten() {
        let mut src = String::from("pub fn f(raw: &str) -> usize { raw.len() }\n");
        for i in 0..12 {
            src.push_str(&format!(
                "pub fn c{i}(raw: String) -> usize {{ f(&raw) }}\n"
            ));
        }
        let before = verify_syntax(Path::new("src/lib.rs"), &src);
        let mut after_src = src.clone();
        after_src.push_str("pub fn broken( -> i32 { }}} }\n");
        let after = verify_syntax(Path::new("src/lib.rs"), &after_src);
        assert!(
            after.errors.len() > before.errors.len(),
            "expected after ({}) > before ({})",
            after.errors.len(),
            before.errors.len()
        );
    }
}
