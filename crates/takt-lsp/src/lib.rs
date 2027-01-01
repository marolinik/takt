use anyhow::Result;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use takt_core::PolicyConfig;
use takt_graph::RepoGraph;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};

/// Zero-bloat Editor-Agnostic LSP Bridge (`takt lsp`):
/// Speaks JSON-RPC 2.0 `Content-Length` Language Server Protocol over stdio so VS Code, Zed,
/// Neovim, and Cursor get live tree-sitter `// @loop:` / `todo!()` diagnostics and 1-click
/// TAKT Code Actions without heavyweight editor plugins.
pub async fn run_stdio_lsp(repo_root: PathBuf, policy: PolicyConfig) -> Result<()> {
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_lsp_streams(repo_root, policy, stdin, stdout).await
}

pub async fn serve_lsp_streams<R, W>(
    repo_root: PathBuf,
    policy: PolicyConfig,
    mut reader: R,
    mut writer: W,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    while let Some(msg) = read_lsp_message(&mut reader).await? {
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let id = msg.get("id").cloned();

        match method {
            "initialize" => {
                if let Some(req_id) = id {
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "capabilities": {
                                "textDocumentSync": 1,
                                "codeActionProvider": true
                            },
                            "serverInfo": {
                                "name": "takt-lsp",
                                "version": env!("CARGO_PKG_VERSION")
                            }
                        }
                    });
                    write_lsp_message(&mut writer, &resp).await?;
                }
            }
            "initialized" => {}
            "textDocument/didOpen" | "textDocument/didSave" => {
                if let Some(uri) = msg["params"]["textDocument"]["uri"].as_str() {
                    let notif = build_diagnostics_notification(&repo_root, &policy, uri);
                    write_lsp_message(&mut writer, &notif).await?;
                }
            }
            "textDocument/codeAction" => {
                if let Some(req_id) = id {
                    let uri = msg["params"]["textDocument"]["uri"].as_str().unwrap_or("");
                    let rel = uri_to_rel_path(&repo_root, uri).unwrap_or_else(|| uri.to_string());
                    let actions = json!([
                        {
                            "title": format!("TAKT: Run verification loop on {}", rel),
                            "kind": "quickfix",
                            "command": {
                                "title": "Run TAKT Loop",
                                "command": "takt.runLoop",
                                "arguments": [rel]
                            }
                        },
                        {
                            "title": format!("TAKT: Fork 3x parallel race on {}", rel),
                            "kind": "refactor",
                            "command": {
                                "title": "Fork 3x TAKT Race",
                                "command": "takt.forkRace",
                                "arguments": [rel]
                            }
                        },
                        {
                            "title": format!("TAKT: Escalate {} to Gear 3 Frontier", rel),
                            "kind": "quickfix",
                            "command": {
                                "title": "Escalate TAKT Loop",
                                "command": "takt.escalateG3",
                                "arguments": [rel]
                            }
                        }
                    ]);
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": actions
                    });
                    write_lsp_message(&mut writer, &resp).await?;
                }
            }
            "shutdown" => {
                if let Some(req_id) = id {
                    let resp = json!({"jsonrpc": "2.0", "id": req_id, "result": Value::Null});
                    write_lsp_message(&mut writer, &resp).await?;
                }
            }
            "exit" => break,
            _ => {
                if let Some(req_id) = id {
                    let resp = json!({"jsonrpc": "2.0", "id": req_id, "result": Value::Null});
                    write_lsp_message(&mut writer, &resp).await?;
                }
            }
        }
    }
    Ok(())
}

fn build_diagnostics_notification(repo_root: &Path, policy: &PolicyConfig, uri: &str) -> Value {
    let rel = uri_to_rel_path(repo_root, uri);
    let triggers = RepoGraph::scan_triggers(repo_root, policy).unwrap_or_default();
    let diagnostics: Vec<Value> = triggers
        .into_iter()
        .filter(|t| rel.as_deref().map(|r| r == t.rel_path).unwrap_or(false))
        .map(|t| {
            let line0 = t.line.saturating_sub(1);
            json!({
                "range": {
                    "start": {"line": line0, "character": 0},
                    "end": {"line": line0, "character": 80}
                },
                "severity": 3,
                "source": "takt",
                "message": format!("TAKT Loop Trigger ({:?}): {}", t.kind, t.goal)
            })
        })
        .collect();

    json!({
        "jsonrpc": "2.0",
        "method": "textDocument/publishDiagnostics",
        "params": {
            "uri": uri,
            "diagnostics": diagnostics
        }
    })
}

fn uri_to_rel_path(repo_root: &Path, uri: &str) -> Option<String> {
    let parsed = url::Url::parse(uri).ok()?;
    let path = parsed.to_file_path().ok()?;
    let rel = path.strip_prefix(repo_root).ok()?;
    Some(rel.to_string_lossy().replace('\\', "/"))
}

pub async fn read_lsp_message<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<Option<Value>> {
    let mut content_length: Option<usize> = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some(val) = trimmed.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = val.trim().parse::<usize>().ok();
        }
    }
    let Some(len) = content_length else {
        return Ok(None);
    };
    const MAX_LSP_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
    if len > MAX_LSP_MESSAGE_BYTES {
        anyhow::bail!(
            "LSP Content-Length {} exceeds maximum allowed {} bytes",
            len,
            MAX_LSP_MESSAGE_BYTES
        );
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    Ok(Some(serde_json::from_slice(&body)?))
}

pub async fn write_lsp_message<W: AsyncWrite + Unpin>(writer: &mut W, msg: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(msg)?;
    let header = format!("Content-Length: {}\r\n\r\n", bytes.len());
    writer.write_all(header.as_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn frame(v: &Value) -> Vec<u8> {
        let b = serde_json::to_vec(v).unwrap();
        let mut out = format!("Content-Length: {}\r\n\r\n", b.len()).into_bytes();
        out.extend_from_slice(&b);
        out
    }

    #[tokio::test]
    async fn lsp_bridge_handles_initialize_diagnostics_and_code_actions() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let file_path = src_dir.join("fast.rs");
        std::fs::write(
            &file_path,
            "// @loop: p99 under 1ms\npub fn run() -> i32 { todo!() }\n",
        )
        .unwrap();
        let uri = url::Url::from_file_path(&file_path).unwrap().to_string();

        let mut input = Vec::new();
        input.extend(frame(
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        ));
        input.extend(frame(&json!({
            "jsonrpc":"2.0",
            "method":"textDocument/didSave",
            "params":{"textDocument":{"uri": uri}}
        })));
        input.extend(frame(&json!({
            "jsonrpc":"2.0",
            "id":2,
            "method":"textDocument/codeAction",
            "params":{"textDocument":{"uri": uri}}
        })));
        input.extend(frame(&json!({"jsonrpc":"2.0","method":"exit"})));

        let mut output = Vec::new();
        serve_lsp_streams(
            tmp.path().to_path_buf(),
            PolicyConfig::default(),
            Cursor::new(input),
            &mut output,
        )
        .await
        .unwrap();

        let out_str = String::from_utf8(output).unwrap();
        assert!(out_str.contains("takt-lsp"));
        assert!(out_str.contains("textDocument/publishDiagnostics"));
        assert!(out_str.contains("p99 under 1ms"));
        assert!(out_str.contains("TAKT: Run verification loop"));
    }
}
