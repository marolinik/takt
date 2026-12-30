use crate::fsm::{EngineContext, apply_winning_code, run_loop};
use anyhow::Result;
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use takt_core::{EnvIntrospection, LoopContract};
use takt_graph::RepoGraph;
use tokio::sync::mpsc;

/// Zero-Prompt File Watcher Daemon:
/// Watches workspace file saves, automatically detects `// @loop: <invariant>` and `todo!()`
/// markers via native tree-sitter, and runs verification loops until convergence.
pub async fn watch_for_triggers(ctx: EngineContext, auto_apply: bool) -> Result<()> {
    let introspection = EnvIntrospection::scan(&ctx.repo_root);
    println!(
        "[TAKT WATCH] Listening on {} | {}",
        ctx.repo_root.display(),
        introspection.summary_line()
    );
    println!("[TAKT WATCH] Save any file containing `// @loop: ...` or `todo!()` to trigger a loop. Ctrl+C to stop.");

    let (tx, mut rx) = mpsc::channel::<PathBuf>(64);
    let root_for_cb = ctx.repo_root.clone();

    let mut watcher = RecommendedWatcher::new(
        move |res: notify::Result<Event>| {
            if let Ok(event) = res {
                if matches!(event.kind, EventKind::Modify(_) | EventKind::Create(_)) {
                    for p in event.paths {
                        let rel = p.strip_prefix(&root_for_cb).unwrap_or(&p);
                        let rel_str = rel.to_string_lossy().replace('\\', "/");
                        if rel_str.starts_with(".git")
                            || rel_str.starts_with(".takt")
                            || rel_str.starts_with("target")
                            || rel_str.starts_with("node_modules")
                        {
                            continue;
                        }
                        let _ = tx.blocking_send(p);
                    }
                }
            }
        },
        Config::default(),
    )?;

    watcher.watch(&ctx.repo_root, RecursiveMode::Recursive)?;

    let mut last_triggered: HashMap<PathBuf, Instant> = HashMap::new();

    while let Some(changed_path) = rx.recv().await {
        // 500ms debounce so editor atomic writes don't double-fire
        if let Some(prev) = last_triggered.get(&changed_path) {
            if prev.elapsed() < Duration::from_millis(500) {
                continue;
            }
        }
        last_triggered.insert(changed_path.clone(), Instant::now());

        let Ok(rel) = changed_path.strip_prefix(&ctx.repo_root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");

        let triggers = RepoGraph::scan_triggers(&ctx.repo_root, &ctx.policy)?;
        let matching: Vec<_> = triggers
            .into_iter()
            .filter(|t| t.rel_path == rel_str)
            .collect();

        if matching.is_empty() {
            continue;
        }

        let combined_goal = matching
            .iter()
            .map(|t| format!("(L{}) {}", t.line, t.goal))
            .collect::<Vec<_>>()
            .join("; ");

        println!(
            "[TAKT WATCH] Triggered on {} -> {}",
            rel_str, combined_goal
        );

        let contract = LoopContract::new(
            format!("watch-{}", chrono::Utc::now().timestamp()),
            rel_str.clone(),
            combined_goal,
            introspection.suggested_oracle.clone(),
        );

        match run_loop(&ctx, contract).await {
            Ok(res) if res.converged => {
                println!(
                    "[TAKT WATCH] CONVERGED on {} in {} tick(s) via {} | {}",
                    rel_str,
                    res.ticks,
                    res.winning_gear.short(),
                    res.last_oracle_output
                );
                if auto_apply {
                    if let Some(code) = res.winning_code {
                        apply_winning_code(&ctx.repo_root, &rel_str, &code).await?;
                        // Record timestamp after self-write to avoid immediate re-trigger
                        last_triggered.insert(changed_path, Instant::now());
                        println!("[TAKT WATCH] Applied verified diff to {}", rel_str);
                    }
                }
            }
            Ok(res) => {
                println!(
                    "[TAKT WATCH] Did not converge on {}: {}",
                    rel_str,
                    res.last_oracle_output.lines().next().unwrap_or("")
                );
            }
            Err(e) => {
                println!("[TAKT WATCH] Loop error on {}: {}", rel_str, e);
            }
        }
    }

    Ok(())
}
