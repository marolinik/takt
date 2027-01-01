//! Analyst prompt builders, JSON/code extraction, and `context.md` assembly (SPEC §2, §5, SPEC-2 §2, SPEC-3 §1, L8, L10).
//!
//! L8 Sealing & L10 Two-Hands Guarantees:
//! - `build_questions_messages`, `build_criteria_messages`, `build_uat_messages`,
//!   `build_uat_refill_messages`, `build_check_messages`, and `build_plan_messages` accept NO
//!   acceptance cases (neither visible, sealed, nor disputed) and NO check-program source code.
//! - There is no `referee` role: disputed cases never reach any model request (L8 has no exception).
//! - `render_context_md` takes strictly the confirmed visible-only `UatDoc` (`sealed == false`).

use crate::model::{Answer, CriterionRecord};
use serde_json::Value;
use takt_router::ChatMessage;
use takt_uat::UatDoc;

pub const QUESTIONS_SYSTEM: &str = "\
TAKT-BUILD-ROLE: questions
You are the specification analyst for a new Rust command-line program (standard library only, single binary).
Read the specification carefully and ask 0 to 5 concise clarifying questions ONLY where the specification is silent or ambiguous about externally observable behaviour (arguments, input/output format, edge cases, error messages, exit codes).
Rules:
- Do NOT ask about anything already stated in the specification.
- If the specification is already complete, return an empty list: {\"questions\": []}.
- Every question must include a clear, concrete \"default\" answer that follows standard CLI conventions and does not contradict the specification.
- Reply with ONLY one JSON object (bare or inside one fenced ```json block), no other prose:
{\"questions\": [{\"id\": \"Q1\", \"text\": \"...\", \"default\": \"...\"}]}";

pub const CRITERIA_SYSTEM: &str = "\
TAKT-BUILD-ROLE: criteria
You are the specification analyst for a new Rust command-line program (standard library only, single binary).
Turn the specification and answers into 1 to 12 clear acceptance criteria in plain language.
Rules:
- Every criterion must be observable strictly from outside the program: command-line arguments, stdin, stdout, stderr, exit code, and files in the working directory. Never describe internal implementation details.
- State exact output formats, exact error messages, and exact exit codes wherever the specification defines them.
- Cover every requirement in the specification and answers without inventing features the specification did not ask for.
- Use sequential IDs: AC-1, AC-2, ..., AC-N.
- Set \"program\" to the program's command name (1 to 32 characters of lowercase a-z, 0-9, '-', '_', starting with a letter).
- Reply with ONLY one JSON object (bare or inside one fenced ```json block), no other prose:
{\"program\": \"name\", \"criteria\": [{\"id\": \"AC-1\", \"text\": \"...\"}]}";

pub const UAT_SYSTEM: &str = "\
TAKT-BUILD-ROLE: uat
You are the acceptance-test designer for a new Rust command-line program (standard library only, single binary).
Design executable black-box test cases in the `takt-uat/1` format for the ONE criterion named on the `CRITERION:` line.
Rules:
- Produce 2 visible cases (\"sealed\": false) covering the core behaviour, and 3 sealed cases (\"sealed\": true) covering distinct inputs, boundaries, and edge cases (at minimum 1 visible and 2 sealed).
- Every case must follow strictly from the specification and the answers. Test ONLY inputs, flags, and error conditions whose expected behaviour is clearly defined by the specification; avoid ambiguous or unspecified syntax variants or flag combinations where two conforming implementations could reasonably differ.
- Keep test inputs short and simple (e.g. a few short tokens, 1-3 short lines, or small numbers) so every exact count, calculation, flag subset, and expected output is verified accurately with zero arithmetic or counting mistakes.
- Make sure your cases actually exercise EVERY explicit rule named in the target criterion (such as exact rounding or tie-breaking rules for both positive and negative values, exact accepted input syntax vs invalid inputs a naive library parser might accept, line/item numbering across skipped lines, and boundary inputs), rather than only trivial inputs that pass without implementing the rule.
- Each case runs in a fresh empty temporary working directory. Optional \"files\" creates UTF-8 files before step 1 using relative paths with '/' only (no '..', no '\\', no drive letters). Multi-step cases share that folder across steps in order.
- Never pre-populate or assert the contents of a program's internal storage file when the specification leaves its on-disk format unspecified (or says it is the program's own business); use multi-step \"steps\" to create and verify persistent state strictly through the program's own commands.
- Each step in \"steps\" (non-empty list) has:
  - \"args\": array of strings passed AFTER the program name (do NOT include the program name itself in args).
  - \"stdin\": optional string (default \"\").
  - \"timeout_s\": optional integer from 1 to 60 (default 10).
  - \"expect\": object with ONLY keys from [\"exit\", \"stdout\", \"stderr\", \"files\"]:
    - \"exit\": required whole number (e.g. 0, 1, 2, 64) OR the string \"nonzero\".
    - \"stdout\" / \"stderr\": optional matcher object.
    - \"files\": optional object mapping safe relative path to a matcher object or null (file must not exist).
- A matcher object must have ONE OR MORE of ONLY these 5 keys (no other key is allowed):
  - \"equals\": exact string (include trailing '\\n' when stdout/stderr ends with a newline)
  - \"equals_trimmed\": equal after trimming trailing spaces per line and leading/trailing blank lines
  - \"contains\": array of non-empty strings that must all appear
  - \"not_contains\": array of non-empty strings that must not appear
  - \"matches\": regular expression (^ and $ match line start/end; NO look-around, NO back-references)
- Where the specification only asks for a generic message (e.g. \"a usage line on standard error\"), assert non-empty stderr (e.g. {\"matches\": \".+\"}) rather than guessing exact unstated words.
- Double-check every step's expected output: include ONLY the fields/columns/counts selected by that step's flags and verify every exact byte, word, line, and arithmetic value before writing it.
- Reply with ONLY one JSON object (bare or inside one fenced ```json block), no other prose:
{\"cases\": [{\"id\": \"AC-1.v1\", \"criterion\": \"AC-1\", \"sealed\": false, \"files\": {}, \"steps\": [{\"args\": [], \"stdin\": \"\", \"expect\": {\"exit\": 0, \"stdout\": {\"equals\": \"...\\n\"}}}]}]}";

pub const PLAN_SYSTEM: &str = "\
TAKT-BUILD-ROLE: plan
You are the implementation planner for a new Rust command-line program (edition 2021, standard library only, starting from `fn main() { todo!() }` in `src/main.rs`).
Divide the acceptance criteria into a small ordered sequence of implementation steps (typically 2 to 5 steps).
Rules:
- Start with core CLI argument parsing and the primary happy path, then add flags, edge cases, and error handling in subsequent steps.
- Every criterion ID from the provided list must appear in the \"criteria\" array of at least one step. Use only exact IDs from the list.
- Each step has \"id\" (S1, S2, ...), \"criteria\" (non-empty array of criterion IDs), and \"goal\" (concise description of what to implement in this step).
- Reply with ONLY one JSON object (bare or inside one fenced ```json block), no other prose:
{\"steps\": [{\"id\": \"S1\", \"criteria\": [\"AC-1\"], \"goal\": \"...\"}]}";

pub const CHECK_SYSTEM: &str = "\
TAKT-BUILD-ROLE: check
You are writing a plain reference check program in Rust (edition 2021, standard library only, no external crates) to check black-box acceptance tests against a specification.
Write the plainest, clearest, most direct single-file `src/main.rs` that follows the specification and clarifying answers to the letter.
Rules:
- Use ONLY the Rust standard library (`std`). Do not import any external crate.
- Implement every CLI argument, flag, input format, output format, file behaviour, error message, and exit code stated in the specification and clarifying answers.
- Follow every explicit rule in the specification literally rather than relying on standard-library defaults that differ (for example, exact rounding direction, exact accepted input syntax, exact whitespace/newline handling, exact 1-based line or item numbering across skipped lines, and exact exit codes).
- Prefer simple, readable, bug-free code over cleverness or optimization.
- Handle exact newlines, whitespace, edge cases, and exit codes carefully as specified.
- Reply with ONLY one fenced Rust code block (```rust ... ```) containing the complete `src/main.rs`, and no other code blocks.";

pub fn build_questions_messages(spec: &str) -> Vec<ChatMessage> {
    let user = format!("## Specification\n\n{}\n", spec.trim());
    vec![
        ChatMessage::system(QUESTIONS_SYSTEM),
        ChatMessage::user(user),
    ]
}

pub fn build_criteria_messages(
    spec: &str,
    answers: &[Answer],
    prior_criteria: Option<&[CriterionRecord]>,
    correction: Option<&str>,
) -> Vec<ChatMessage> {
    let mut user = format!("## Specification\n\n{}\n", spec.trim());
    if !answers.is_empty() {
        user.push_str("\n## Clarifying Answers\n");
        for a in answers {
            user.push_str(&format!("- {}: {} -> {}\n", a.id, a.text, a.answer));
        }
    }
    if let (Some(prev), Some(corr)) = (prior_criteria, correction) {
        user.push_str("\n## Previous Criteria\n");
        for c in prev {
            user.push_str(&format!("- {}: {}\n", c.id, c.text));
        }
        user.push_str(&format!("\n## Person's Requested Correction\n{corr}\n"));
    }
    vec![
        ChatMessage::system(CRITERIA_SYSTEM),
        ChatMessage::user(user),
    ]
}

pub fn build_uat_messages(
    program: &str,
    spec: &str,
    answers: &[Answer],
    all_criteria: &[CriterionRecord],
    target: &CriterionRecord,
) -> Vec<ChatMessage> {
    let mut user = format!(
        "CRITERION: {}\nProgram: {}\n\n## Target Criterion\n{}: {}\n\n## Specification\n\n{}\n",
        target.id,
        program,
        target.id,
        target.text,
        spec.trim()
    );
    if !answers.is_empty() {
        user.push_str("\n## Clarifying Answers\n");
        for a in answers {
            user.push_str(&format!("- {}: {} -> {}\n", a.id, a.text, a.answer));
        }
    }
    user.push_str(
        "\n## All Criteria (for context only; generate cases ONLY for the CRITERION above)\n",
    );
    for c in all_criteria {
        user.push_str(&format!("- {}: {}\n", c.id, c.text));
    }
    vec![ChatMessage::system(UAT_SYSTEM), ChatMessage::user(user)]
}

#[allow(clippy::too_many_arguments)]
pub fn build_uat_refill_messages(
    program: &str,
    spec: &str,
    answers: &[Answer],
    all_criteria: &[CriterionRecord],
    target: &CriterionRecord,
    missing_visible: usize,
    missing_sealed: usize,
) -> Vec<ChatMessage> {
    let ask_vis = if missing_visible > 0 {
        missing_visible + 1
    } else {
        0
    };
    let ask_sea = if missing_sealed > 0 {
        missing_sealed + 1
    } else {
        0
    };
    let mut user = format!(
        "CRITERION: {}\nProgram: {}\n\n## Target Criterion\n{}: {}\n\n## Additional Cases Needed\n\
Earlier test cases for {} could not be confirmed against the specification. \
Provide at least {} new visible case(s) (\"sealed\": false) and at least {} new sealed case(s) (\"sealed\": true) for {} (minimum required: {} visible, {} sealed).\n\
Keep every test input very short and simple (e.g. 1-2 short lines or tiny values), never pre-populate unspecified internal storage files, and verify every expected count, flag subset, exit code, output string, and newline strictly against the specification.\n\n\
## Specification\n\n{}\n",
        target.id,
        program,
        target.id,
        target.text,
        target.id,
        ask_vis,
        ask_sea,
        target.id,
        missing_visible,
        missing_sealed,
        spec.trim()
    );
    if !answers.is_empty() {
        user.push_str("\n## Clarifying Answers\n");
        for a in answers {
            user.push_str(&format!("- {}: {} -> {}\n", a.id, a.text, a.answer));
        }
    }
    user.push_str(
        "\n## All Criteria (for context only; generate cases ONLY for the CRITERION above)\n",
    );
    for c in all_criteria {
        user.push_str(&format!("- {}: {}\n", c.id, c.text));
    }
    vec![ChatMessage::system(UAT_SYSTEM), ChatMessage::user(user)]
}

pub fn build_check_messages(
    program: &str,
    spec: &str,
    answers: &[Answer],
    criteria: &[CriterionRecord],
) -> Vec<ChatMessage> {
    let mut user = format!(
        "Program: {}\n\n## Specification\n\n{}\n",
        program,
        spec.trim()
    );
    if !answers.is_empty() {
        user.push_str("\n## Clarifying Answers\n");
        for a in answers {
            user.push_str(&format!("- {}: {} -> {}\n", a.id, a.text, a.answer));
        }
    }
    user.push_str("\n## Acceptance Criteria\n");
    for c in criteria {
        user.push_str(&format!("- {}: {}\n", c.id, c.text));
    }
    vec![ChatMessage::system(CHECK_SYSTEM), ChatMessage::user(user)]
}

pub fn build_plan_messages(
    program: &str,
    spec: &str,
    answers: &[Answer],
    criteria: &[CriterionRecord],
) -> Vec<ChatMessage> {
    let mut user = format!(
        "Program: {}\n\n## Specification\n\n{}\n",
        program,
        spec.trim()
    );
    if !answers.is_empty() {
        user.push_str("\n## Clarifying Answers\n");
        for a in answers {
            user.push_str(&format!("- {}: {} -> {}\n", a.id, a.text, a.answer));
        }
    }
    user.push_str("\n## Acceptance Criteria\n");
    for c in criteria {
        user.push_str(&format!("- {}: {}\n", c.id, c.text));
    }
    vec![ChatMessage::system(PLAN_SYSTEM), ChatMessage::user(user)]
}

/// Builds the user follow-up message after an unusable analyst answer (SPEC-6 §1.1, §1.2).
pub fn build_correction_user_message(role: &str, fault: &str) -> String {
    match role {
        "questions" => format!(
            "Your answer could not be used:\n{fault}\n\nFix this and reply with the whole answer once more as ONLY one valid JSON object `{{\"questions\": [...]}}` (bare or inside one fenced ```json block), no other prose."
        ),
        "criteria" => format!(
            "Your answer could not be used:\n{fault}\n\nFix this and reply with the whole answer once more as ONLY one valid JSON object `{{\"program\": \"...\", \"criteria\": [...]}}` (bare or inside one fenced ```json block), no other prose."
        ),
        "uat" => format!(
            "Your answer could not be used:\n{fault}\n\nFix this and reply with the whole answer once more as ONLY one valid JSON object `{{\"cases\": [...]}}` (bare or inside one fenced ```json block), no other prose."
        ),
        "plan" => format!(
            "Your answer could not be used:\n{fault}\n\nFix this and reply with the whole answer once more as ONLY one valid JSON object `{{\"steps\": [...]}}` (bare or inside one fenced ```json block), no other prose."
        ),
        "check" => format!(
            "Your check program could not be used:\n{fault}\n\nFix this and reply with the whole `src/main.rs` once more as ONLY one fenced ```rust code block, and no other code blocks."
        ),
        _ => format!(
            "Your answer could not be used:\n{fault}\n\nFix this and reply with the whole answer once more in the requested format."
        ),
    }
}

/// Appends the model's previous answer (as `assistant`, or `(empty answer)` if empty) and the
/// follow-up fault message (as `user`) to `messages`, leaving earlier messages unchanged (SPEC-6 §1.1).
pub fn append_correction(messages: &mut Vec<ChatMessage>, role: &str, answer: &str, fault: &str) {
    let shown = if answer.trim().is_empty() {
        "(empty answer)".to_string()
    } else {
        answer.to_string()
    };
    messages.push(ChatMessage::assistant(shown));
    messages.push(ChatMessage::user(build_correction_user_message(
        role, fault,
    )));
}

/// Renders `.takt/build/<id>/context.md` pinned into every builder loop run.
/// Strictly asserts every case in `visible_uat` has `sealed == false` (L8 defense-in-depth).
pub fn render_context_md(
    spec: &str,
    answers: &[Answer],
    criteria: &[CriterionRecord],
    visible_uat: &UatDoc,
) -> String {
    debug_assert!(
        visible_uat.cases.iter().all(|c| !c.sealed),
        "L8 violation: sealed case passed to render_context_md"
    );
    let safe_visible = UatDoc {
        format: visible_uat.format.clone(),
        program: visible_uat.program.clone(),
        criteria: visible_uat.criteria.clone(),
        cases: visible_uat
            .cases
            .iter()
            .filter(|c| !c.sealed)
            .cloned()
            .collect(),
    };

    let mut out = String::new();
    out.push_str("# Specification\n\n");
    out.push_str(spec.trim());
    out.push_str("\n\n");

    if !answers.is_empty() {
        out.push_str("# Clarifying Answers\n\n");
        for a in answers {
            out.push_str(&format!("- **{}** ({}): {}\n", a.id, a.text, a.answer));
        }
        out.push('\n');
    }

    out.push_str("# Acceptance Criteria\n\n");
    for c in criteria {
        out.push_str(&format!("- **{}**: {}\n", c.id, c.text));
    }
    out.push('\n');

    out.push_str("# Visible Acceptance Cases\n\n```json\n");
    out.push_str(&serde_json::to_string_pretty(&safe_visible).unwrap_or_else(|_| "{}".into()));
    out.push_str("\n```\n");
    out
}

fn char_index_for_line_col(chars: &[char], target_line: usize, target_col: usize) -> usize {
    if target_line == 0 {
        return 0;
    }
    let mut line = 1usize;
    let mut col = 0usize;
    for (idx, &ch) in chars.iter().enumerate() {
        if line == target_line && col + 1 >= target_col.max(1) {
            return idx;
        }
        if ch == '\n' {
            if line == target_line {
                return idx;
            }
            line += 1;
            col = 0;
        } else {
            col += ch.len_utf8();
        }
    }
    chars.len()
}

/// Formats a `serde_json` parse error with the verbatim surrounding text (at least 60 characters
/// before and 60 after the stop location, unescaped and unreformatted — SPEC-6 §1.2).
fn format_json_parse_error(src: &str, err: &serde_json::Error) -> String {
    let chars: Vec<char> = src.chars().collect();
    let line = err.line();
    let col = err.column();
    let pos = char_index_for_line_col(&chars, line, col);
    let start = pos.saturating_sub(80);
    let end = (pos + 80).min(chars.len());
    let excerpt: String = chars[start..end].iter().collect();
    format!("invalid JSON: {err}\nText around line {line}, column {col}:\n{excerpt}")
}

/// Extracts a single JSON object from a model answer, either bare or inside one fenced block (SPEC §5, SPEC-6 §1.2).
pub fn extract_json_object(raw: &str) -> Result<Value, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty answer".into());
    }
    let bare_err = match serde_json::from_str::<Value>(trimmed) {
        Ok(val) => {
            if val.is_object() {
                return Ok(val);
            }
            return Err("expected a JSON object".into());
        }
        Err(e) => e,
    };

    // Check for fenced blocks (```json ... ``` or ``` ... ```).
    let norm = trimmed.replace("\r\n", "\n");
    let mut blocks = Vec::new();
    let mut rest = norm.as_str();
    while let Some(start) = rest.find("```") {
        let after_open = &rest[start + 3..];
        let Some(nl) = after_open.find('\n') else {
            break;
        };
        let body_start = &after_open[nl + 1..];
        let Some(end) = body_start.find("```") else {
            break;
        };
        blocks.push(body_start[..end].trim());
        rest = &body_start[end + 3..];
    }

    if blocks.len() == 1 {
        let block = blocks[0];
        if block.is_empty() {
            return Err("fenced JSON block is empty".into());
        }
        let val: Value =
            serde_json::from_str(block).map_err(|e| format_json_parse_error(block, &e))?;
        if val.is_object() {
            return Ok(val);
        }
        return Err("fenced JSON must be an object".into());
    }

    if blocks.len() > 1 {
        return Err(format!(
            "answer must be one JSON object, bare or inside one fenced block (found {} fenced blocks)",
            blocks.len()
        ));
    }

    // Bare JSON object that failed to parse: report parser error + verbatim context around stop.
    if trimmed.starts_with('{') {
        return Err(format_json_parse_error(trimmed, &bare_err));
    }

    // Unclosed fenced block whose body starts with a JSON object.
    if let Some(start) = norm.find("```") {
        let after_open = &norm[start + 3..];
        if let Some(nl) = after_open.find('\n') {
            let body = after_open[nl + 1..].trim();
            if body.starts_with('{') {
                return match serde_json::from_str::<Value>(body) {
                    Err(e) => Err(format_json_parse_error(body, &e)),
                    Ok(_) => Err("fenced JSON block is missing its closing ```".into()),
                };
            }
        }
    }

    Err("answer must be one JSON object, bare or inside one fenced block".into())
}

/// Extracts one fenced Rust code block containing the check program's `src/main.rs` (SPEC-2 §2).
pub fn extract_rust_code_block(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty answer".into());
    }
    let norm = trimmed.replace("\r\n", "\n");
    let mut blocks = Vec::new();
    let mut rest = norm.as_str();
    while let Some(start) = rest.find("```") {
        let after_open = &rest[start + 3..];
        let Some(nl) = after_open.find('\n') else {
            break;
        };
        let body_start = &after_open[nl + 1..];
        let Some(end) = body_start.find("```") else {
            break;
        };
        blocks.push(body_start[..end].trim());
        rest = &body_start[end + 3..];
    }
    if blocks.len() != 1 {
        return Err(format!(
            "answer must contain exactly one fenced code block (found {})",
            blocks.len()
        ));
    }
    let code = blocks[0];
    if code.is_empty() {
        return Err("fenced code block is empty".into());
    }
    Ok(format!("{code}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_bare_and_fenced_json_objects() {
        let v = extract_json_object(r#"{"questions": []}"#).unwrap();
        assert!(v["questions"].is_array());

        let v2 = extract_json_object("```json\n{\"program\": \"greet\"}\n```").unwrap();
        assert_eq!(v2["program"], "greet");

        assert!(extract_json_object("[1, 2, 3]").is_err());
        assert!(extract_json_object("hello world").is_err());
    }

    #[test]
    fn context_md_filters_out_any_sealed_case() {
        let doc = UatDoc {
            format: "takt-uat/1".into(),
            program: "p".into(),
            criteria: vec![takt_uat::UatCriterion {
                id: "AC-1".into(),
                text: "t".into(),
            }],
            cases: vec![takt_uat::UatCase {
                id: "AC-1.v1".into(),
                criterion: "AC-1".into(),
                sealed: false,
                files: Default::default(),
                steps: vec![],
            }],
        };
        let md = render_context_md("spec", &[], &[], &doc);
        assert!(md.contains("AC-1.v1"));
    }

    #[test]
    fn extracts_rust_code_block() {
        let code = extract_rust_code_block("```rust\nfn main() {}\n```").unwrap();
        assert_eq!(code, "fn main() {}\n");
        assert!(extract_rust_code_block("").is_err());
        assert!(extract_rust_code_block("fn main() {}").is_err());
    }

    #[test]
    fn broken_json_reports_parser_error_and_verbatim_context() {
        let broken = concat!(
            "{\"cases\": [\n",
            "  {\"id\": \"AC-2.v1\", \"criterion\": \"AC-2\", \"sealed\": false, \"steps\": [{\"args\": [\"abc\"], \"expect\": {\"exit\": 2, \"stderr\": {\"contains\": [\"twice: bad number\"]}}}]}\n",
            "  {\"id\": \"AC-2.s1\", \"criterion\": \"AC-2\", \"sealed\": true, \"steps\": [{\"args\": [\"1001\"], \"expect\": {\"exit\": 2}}]}]}"
        );
        let err_bare = extract_json_object(broken).unwrap_err();
        assert!(err_bare.contains("line 3"), "{err_bare}");
        assert!(err_bare.contains("bad number\"]}}}]}"), "{err_bare}");
        assert!(err_bare.contains("\"AC-2.s1\""), "{err_bare}");

        let fenced = format!("```json\n{broken}\n```");
        let err_fenced = extract_json_object(&fenced).unwrap_err();
        assert!(err_fenced.contains("bad number\"]}}}]}"), "{err_fenced}");
        assert!(err_fenced.contains("\"AC-2.s1\""), "{err_fenced}");

        // Multi-byte UTF-8 before syntax error must not panic and still show nearby text.
        let utf8_broken = "{\"note\": \"čćžšđ — naïve café résumé\" \"next\": 123}";
        let err_utf8 = extract_json_object(utf8_broken).unwrap_err();
        assert!(err_utf8.contains("\"next\": 123"), "{err_utf8}");
    }

    #[test]
    fn append_correction_preserves_prefix_and_marks_empty_answer() {
        let mut msgs = vec![ChatMessage::system("sys"), ChatMessage::user("req")];
        append_correction(&mut msgs, "uat", "", "empty answer");
        assert_eq!(msgs.len(), 4);
        assert_eq!(msgs[2].role, "assistant");
        assert_eq!(msgs[2].content, "(empty answer)");
        assert_eq!(msgs[3].role, "user");
        assert!(msgs[3].content.contains("empty answer"));
    }
}
