//! Zero-Config `⚡ Roast & Heal Any Vibe-Coded App` Engine (TAKT Studio v2.1).
//!
//! Point at ANY existing web app directory (Lovable, Bolt, v0, Cursor, Claude Code, custom
//! Python/Node/Rust) — zero `project.json` or `.uat.json` required:
//! 1. Auto-detects runnable server command + HTTP routes from source files.
//! 2. Boots the app in an isolated temp workdir under `SupervisedProcess`.
//! 3. Streams live HTTP hostile attacks (malformed JSON, null bytes, XSS, i64 overflow, 5xx, crashes)
//!    via `takt_uat::run_http_probe_with_events`.
//! 4. Runs headless Chrome CDP Anti-Hollow-UI + JS console/pageerror + 320px mobile overflow audit.
//! 5. Produces a Crimson/Emerald `RoastReport`, and with 1 click (`heal_roast_escapes`) runs a
//!    bounded surgical repair loop backed by a `StudioDb` Undo checkpoint until 0 escapes remain,
//!    computing a deterministic BLAKE3 receipt digest.

use crate::llm_builder::{LiveLogEvent, parse_multi_file_output};
use crate::model::{make_build_id, now_rfc3339_utc};
use crate::project::load_project;
use crate::runner::gear_name_to_enum;
use crate::studio_db::{RoastRunRecord, StudioDb};
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Instant;
use takt_core::{Gear, TaktConfig};
use takt_router::{ChatMessage, GearboxRouter, apply_multi_file_output};
use takt_uat::{
    HttpRequestV2, ProbeStreamEvent, SetFilter, TargetV2, UatCaseV2, UatDocV2, UatStepV2,
    UiSmokeAuditReport, load_and_validate_v2, run_http_probe_with_events,
    run_ui_smoke_audit_if_html,
};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredRoastTarget {
    pub project_name: String,
    pub stack: String,
    pub start_cmd: Vec<String>,
    pub health_path: String,
    pub ui_path: Option<String>,
    pub discovered_routes: Vec<(String, String)>, // (METHOD, path)
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoastEscape {
    pub category: String, // "http_5xx" | "server_crash" | "timeout" | "ui_hollow" | "js_error" | "mobile_overflow"
    pub target: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoastReport {
    pub id: String,
    pub project_name: String,
    pub stack: String,
    pub dir: String,
    pub discovered_routes: Vec<(String, String)>,
    pub attacks_planned: usize,
    pub attacks_ran: usize,
    pub escapes_found: usize,
    pub escapes: Vec<RoastEscape>,
    pub highlights: Vec<String>,
    pub browser_verdict: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mobile_overflow_px: Option<i64>,
    pub healed: bool,
    pub heal_attempts: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_hash: Option<String>,
    pub duration_ms: u128,
}

/// Auto-discovers start command, health endpoint, and HTTP routes from any repo directory
/// without requiring any TAKT config or `.uat.json`.
pub fn discover_roast_target(dir: &Path) -> Result<DiscoveredRoastTarget> {
    if !dir.is_dir() {
        bail!("roast target `{}` is not a directory", dir.display());
    }
    let project_name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("app")
        .to_string();

    // 1. If this is already a TAKT project with a UAT contract, reuse its exact start_cmd + routes!
    let mut start_cmd: Option<Vec<String>> = None;
    let mut health_path = "/".to_string();
    let mut env = BTreeMap::new();
    let mut stack = "custom".to_string();
    let mut discovered_routes: Vec<(String, String)> = Vec::new();
    let mut seen_routes: BTreeSet<(String, String)> = BTreeSet::new();

    if let Ok(rec) = load_project(dir) {
        stack = rec.stack.as_str().to_string();
        for m in rec.milestones.iter().rev() {
            if let Some(ref rel) = m.uat_file
                && let Ok(doc) = load_and_validate_v2(&dir.join(rel), true)
                && doc.target.kind == "http"
                && !doc.target.start_cmd.is_empty()
            {
                if start_cmd.is_none() {
                    start_cmd = Some(doc.target.start_cmd.clone());
                    health_path = doc.target.health_path.clone();
                    env = doc.target.env.clone();
                }
                for case in &doc.cases {
                    for st in &case.steps {
                        if let Some(ref req) = st.http {
                            let pair = (req.method.to_ascii_uppercase(), req.path.clone());
                            if seen_routes.insert(pair.clone()) {
                                discovered_routes.push(pair);
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Zero-config auto-detection for ANY vibe-coded repo (Vite/Next/TanStack/Express/FastAPI/Flask/Rust)
    let py_bin = detect_working_python3(dir);
    let mut is_frontend_framework = false;
    let mut is_fastapi_app = false;
    if start_cmd.is_none()
        && let Some(pkg) = read_package_json(dir)
        && let Some((stk, cmd, extra_env, frontend)) = detect_node_framework(dir, &pkg)
    {
        stack = stk;
        start_cmd = Some(cmd);
        env.extend(extra_env);
        is_frontend_framework = frontend;
    }
    if start_cmd.is_none() {
        if let Some((stk, cmd, extra_env, fastapi)) = detect_python_framework(dir, &py_bin) {
            stack = stk;
            start_cmd = Some(cmd);
            env.extend(extra_env);
            is_fastapi_app = fastapi;
        } else if dir.join("server.mjs").is_file() {
            stack = "node-ts-sqlite".into();
            env.insert("PORT".into(), "${PORT}".into());
            start_cmd = Some(vec!["node".into(), "server.mjs".into(), "${PORT}".into()]);
        } else if dir.join("server.js").is_file() {
            stack = "node-ts-sqlite".into();
            env.insert("PORT".into(), "${PORT}".into());
            start_cmd = Some(vec!["node".into(), "server.js".into(), "${PORT}".into()]);
        } else if dir.join("index.js").is_file() {
            stack = "node-ts-sqlite".into();
            env.insert("PORT".into(), "${PORT}".into());
            start_cmd = Some(vec!["node".into(), "index.js".into(), "${PORT}".into()]);
        } else if dir.join("Cargo.toml").is_file() {
            stack = "rust-axum-sqlite".into();
            env.insert("PORT".into(), "${PORT}".into());
            start_cmd = Some(vec![
                "cargo".into(),
                "run".into(),
                "--quiet".into(),
                "--".into(),
                "${PORT}".into(),
            ]);
        } else {
            bail!(
                "could not auto-detect a runnable HTTP entrypoint in `{}` (expected package.json [Vite/Next/TanStack/Express], app.py/main.py/server.py [FastAPI/Flask/HTTP], server.js/index.js, or Cargo.toml)",
                dir.display()
            );
        }
    }

    // 3. Scan source files for routes (`@app.get/post/route`, Express, Next.js App/Pages API, TanStack, Axum)
    scan_routes_in_dir(dir, &mut discovered_routes, &mut seen_routes);
    scan_nextjs_and_tanstack_routes(dir, &mut discovered_routes, &mut seen_routes);

    // Determine whether this app genuinely serves HTML UI BEFORE adding fallback routes!
    let has_static_html = dir.join("index.html").is_file()
        || dir.join("static").join("index.html").is_file()
        || dir.join("public").join("index.html").is_file()
        || dir.join("templates").join("index.html").is_file();
    let source_serves_html = directory_serves_html_pages(dir);
    let has_explicit_root_get = discovered_routes
        .iter()
        .any(|(m, p)| m == "GET" && (p == "/" || p == "/index.html"));
    let has_ui =
        is_frontend_framework || has_static_html || (has_explicit_root_get && source_serves_html);

    if discovered_routes.iter().any(|(_, p)| p == "/health") {
        health_path = "/health".into();
    } else if discovered_routes.iter().any(|(_, p)| p == "/api/health") {
        health_path = "/api/health".into();
    } else if is_fastapi_app && !has_ui {
        health_path = "/openapi.json".into();
    } else if let Some((_, first_get)) = discovered_routes.iter().find(|(m, _)| m == "GET") {
        health_path = first_get.clone();
    }

    if has_ui && seen_routes.insert(("GET".into(), "/".into())) {
        discovered_routes.insert(0, ("GET".into(), "/".into()));
    } else if discovered_routes.is_empty() {
        discovered_routes.push(("GET".into(), health_path.clone()));
    }
    discovered_routes.truncate(14);

    Ok(DiscoveredRoastTarget {
        project_name,
        stack,
        start_cmd: start_cmd.unwrap(),
        health_path,
        ui_path: if has_ui { Some("/".into()) } else { None },
        discovered_routes,
        env,
    })
}

fn read_package_json(dir: &Path) -> Option<serde_json::Value> {
    let raw = std::fs::read_to_string(dir.join("package.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

fn pkg_has_dep(pkg: &serde_json::Value, name: &str) -> bool {
    pkg.get("dependencies").and_then(|d| d.get(name)).is_some()
        || pkg
            .get("devDependencies")
            .and_then(|d| d.get(name))
            .is_some()
}

fn local_node_bin(dir: &Path, bin: &str) -> Option<String> {
    let bin_dir = dir.join("node_modules").join(".bin");
    #[cfg(windows)]
    {
        for ext in [".cmd", ".exe", ""] {
            let p = bin_dir.join(format!("{bin}{ext}"));
            if p.is_file() {
                return Some(p.to_string_lossy().to_string());
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        let p = bin_dir.join(bin);
        if p.is_file() {
            Some(p.to_string_lossy().to_string())
        } else {
            None
        }
    }
}

type DetectedFramework = (String, Vec<String>, BTreeMap<String, String>, bool);

fn detect_node_framework(dir: &Path, pkg: &serde_json::Value) -> Option<DetectedFramework> {
    let mut env = BTreeMap::new();
    env.insert("PORT".into(), "${PORT}".into());
    env.insert("HOST".into(), "127.0.0.1".into());

    // 1. TanStack Start (used by Lovable and modern React SSR projects)
    if pkg_has_dep(pkg, "@tanstack/react-start")
        || pkg_has_dep(pkg, "@tanstack/start")
        || dir.join("app.config.ts").is_file()
        || dir.join("app.config.js").is_file()
    {
        env.insert("NITRO_PORT".into(), "${PORT}".into());
        env.insert("NITRO_HOST".into(), "127.0.0.1".into());
        let cmd = if dir.join(".output/server/index.mjs").is_file() {
            vec!["node".into(), ".output/server/index.mjs".into()]
        } else if let Some(vinxi) = local_node_bin(dir, "vinxi") {
            vec![vinxi, "dev".into(), "--port".into(), "${PORT}".into()]
        } else if let Some(vite) = local_node_bin(dir, "vite") {
            vec![
                vite,
                "dev".into(),
                "--host".into(),
                "127.0.0.1".into(),
                "--port".into(),
                "${PORT}".into(),
                "--strictPort".into(),
            ]
        } else {
            vec![
                "npm".into(),
                "run".into(),
                "dev".into(),
                "--".into(),
                "--host".into(),
                "127.0.0.1".into(),
                "--port".into(),
                "${PORT}".into(),
            ]
        };
        return Some(("tanstack-start".into(), cmd, env, true));
    }

    // 2. Next.js
    if pkg_has_dep(pkg, "next")
        || dir.join("next.config.js").is_file()
        || dir.join("next.config.mjs").is_file()
        || dir.join("next.config.ts").is_file()
    {
        let sub = if dir.join(".next").is_dir() {
            "start"
        } else {
            "dev"
        };
        let cmd = if let Some(next_bin) = local_node_bin(dir, "next") {
            vec![
                next_bin,
                sub.into(),
                "-H".into(),
                "127.0.0.1".into(),
                "-p".into(),
                "${PORT}".into(),
            ]
        } else {
            vec![
                "npm".into(),
                "run".into(),
                sub.into(),
                "--".into(),
                "-H".into(),
                "127.0.0.1".into(),
                "-p".into(),
                "${PORT}".into(),
            ]
        };
        let has_pages = dir.join("app").join("page.tsx").is_file()
            || dir.join("app").join("page.jsx").is_file()
            || dir.join("app").join("page.js").is_file()
            || dir.join("src").join("app").join("page.tsx").is_file()
            || dir.join("src").join("app").join("page.jsx").is_file()
            || dir.join("src").join("app").join("page.js").is_file()
            || dir.join("pages").join("index.tsx").is_file()
            || dir.join("pages").join("index.jsx").is_file()
            || dir.join("pages").join("index.js").is_file()
            || dir.join("src").join("pages").join("index.tsx").is_file()
            || dir.join("src").join("pages").join("index.jsx").is_file()
            || dir.join("src").join("pages").join("index.js").is_file();
        return Some(("nextjs".into(), cmd, env, has_pages));
    }

    // 3. Vite + React / Vue / Svelte SPA
    if pkg_has_dep(pkg, "vite")
        || dir.join("vite.config.ts").is_file()
        || dir.join("vite.config.js").is_file()
        || dir.join("vite.config.mjs").is_file()
    {
        let use_preview = dir.join("dist").join("index.html").is_file();
        let cmd = if let Some(vite_bin) = local_node_bin(dir, "vite") {
            if use_preview {
                vec![
                    vite_bin,
                    "preview".into(),
                    "--host".into(),
                    "127.0.0.1".into(),
                    "--port".into(),
                    "${PORT}".into(),
                    "--strictPort".into(),
                ]
            } else {
                vec![
                    vite_bin,
                    "--host".into(),
                    "127.0.0.1".into(),
                    "--port".into(),
                    "${PORT}".into(),
                    "--strictPort".into(),
                ]
            }
        } else if use_preview {
            vec![
                "npm".into(),
                "run".into(),
                "preview".into(),
                "--".into(),
                "--host".into(),
                "127.0.0.1".into(),
                "--port".into(),
                "${PORT}".into(),
            ]
        } else {
            vec![
                "npm".into(),
                "run".into(),
                "dev".into(),
                "--".into(),
                "--host".into(),
                "127.0.0.1".into(),
                "--port".into(),
                "${PORT}".into(),
            ]
        };
        return Some(("vite-react".into(), cmd, env, true));
    }

    // 4. Express / Node API server
    let main_entry = pkg
        .get("main")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && dir.join(s).is_file())
        .map(str::to_string)
        .or_else(|| {
            for cand in [
                "server.mjs",
                "server.js",
                "index.mjs",
                "index.js",
                "app.js",
                "dist/index.js",
                "src/index.js",
            ] {
                if dir.join(cand).is_file() {
                    return Some(cand.to_string());
                }
            }
            None
        });
    if let Some(entry) = main_entry {
        let stk = if pkg_has_dep(pkg, "express") {
            "node-express"
        } else {
            "node-ts-sqlite"
        };
        return Some((
            stk.into(),
            vec!["node".into(), entry, "${PORT}".into()],
            env,
            false,
        ));
    }

    None
}

fn detect_python_framework(dir: &Path, default_py: &str) -> Option<DetectedFramework> {
    // Prefer project virtualenv python if present
    let py_bin = {
        let venv_cands = [
            dir.join(".venv/Scripts/python.exe"),
            dir.join("venv/Scripts/python.exe"),
            dir.join(".venv/bin/python"),
            dir.join("venv/bin/python"),
        ];
        venv_cands
            .into_iter()
            .find(|p| p.is_file())
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| default_py.to_string())
    };

    let py_entry = ["app.py", "main.py", "server.py", "wsgi.py", "app/main.py"]
        .into_iter()
        .find(|rel| dir.join(rel).is_file())?;
    let src = std::fs::read_to_string(dir.join(py_entry)).unwrap_or_default();
    let module_name = py_entry.trim_end_matches(".py").replace(['/', '\\'], ".");

    let mut env = BTreeMap::new();
    env.insert("PORT".into(), "${PORT}".into());

    // FastAPI / Starlette without `uvicorn.run`
    let has_fastapi =
        src.contains("FastAPI") || src.contains("from fastapi") || src.contains("import fastapi");
    if has_fastapi {
        let has_uvicorn_run = src.contains("uvicorn.run(");
        if !has_uvicorn_run {
            let app_var = extract_python_app_var(&src, "FastAPI").unwrap_or_else(|| "app".into());
            return Some((
                "python-fastapi".into(),
                vec![
                    py_bin,
                    "-m".into(),
                    "uvicorn".into(),
                    format!("{module_name}:{app_var}"),
                    "--host".into(),
                    "127.0.0.1".into(),
                    "--port".into(),
                    "${PORT}".into(),
                ],
                env,
                true,
            ));
        }
        return Some((
            "python-fastapi".into(),
            vec![py_bin, py_entry.into(), "${PORT}".into()],
            env,
            true,
        ));
    }

    // Flask (handle default-port `app.run()` cleanly via `flask --app ... run --port ${PORT}`)
    let has_flask =
        src.contains("Flask(") || src.contains("from flask") || src.contains("import flask");
    if has_flask {
        let app_var = extract_python_app_var(&src, "Flask").unwrap_or_else(|| "app".into());
        env.insert("FLASK_RUN_PORT".into(), "${PORT}".into());
        env.insert("FLASK_APP".into(), format!("{module_name}:{app_var}"));
        return Some((
            "python-flask".into(),
            vec![
                py_bin,
                "-m".into(),
                "flask".into(),
                "--app".into(),
                format!("{module_name}:{app_var}"),
                "run".into(),
                "--host".into(),
                "127.0.0.1".into(),
                "--port".into(),
                "${PORT}".into(),
                "--no-reload".into(),
                "--no-debugger".into(),
            ],
            env,
            false,
        ));
    }

    // Standard Python HTTP server script
    Some((
        "python-fastapi".into(),
        vec![py_bin, py_entry.into(), "${PORT}".into()],
        env,
        false,
    ))
}

fn extract_python_app_var(src: &str, ctor: &str) -> Option<String> {
    for line in src.lines() {
        let trimmed = line.trim();
        if let Some((lhs, rhs)) = trimmed.split_once('=')
            && rhs.trim().starts_with(ctor)
        {
            let var = lhs.trim();
            if !var.is_empty() && var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Some(var.to_string());
            }
        }
    }
    None
}

fn directory_serves_html_pages(dir: &Path) -> bool {
    for entry in WalkDir::new(dir)
        .max_depth(3)
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                ".git"
                    | ".takt"
                    | "target"
                    | "node_modules"
                    | "__pycache__"
                    | ".venv"
                    | "venv"
                    | ".next"
                    | ".output"
            )
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let ext = entry
            .path()
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "html" || ext == "tsx" || ext == "jsx" {
            return true;
        }
        if matches!(ext.as_str(), "py" | "js" | "mjs" | "ts" | "rs")
            && let Ok(src) = std::fs::read_to_string(entry.path())
        {
            let low = src.to_ascii_lowercase();
            if low.contains("text/html")
                || low.contains("<!doctype html")
                || low.contains("<html")
                || low.contains("htmlresponse")
                || low.contains("render_template")
                || low.contains("templateresponse")
            {
                return true;
            }
        }
    }
    false
}

fn scan_nextjs_and_tanstack_routes(
    dir: &Path,
    routes: &mut Vec<(String, String)>,
    seen: &mut BTreeSet<(String, String)>,
) {
    // Next.js App Router API routes: app/**/route.{ts,js,mts,mjs} and src/app/**/route.*
    for root in [dir.join("app"), dir.join("src/app")] {
        if !root.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&root).max_depth(6).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy();
            if !matches!(
                fname.as_ref(),
                "route.ts" | "route.js" | "route.mts" | "route.mjs"
            ) {
                continue;
            }
            let Ok(rel_dir) = entry.path().parent().unwrap_or(&root).strip_prefix(&root) else {
                continue;
            };
            let rel_s = rel_dir.to_string_lossy().replace('\\', "/");
            let route_path = if rel_s.is_empty() {
                "/".to_string()
            } else {
                format!("/{}", sanitize_route_param(&rel_s))
            };
            let src = std::fs::read_to_string(entry.path()).unwrap_or_default();
            let mut found_method = false;
            for m in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
                if src.contains(&format!("function {m}")) || src.contains(&format!("const {m}")) {
                    found_method = true;
                    let pair = (m.to_string(), route_path.clone());
                    if seen.insert(pair.clone()) {
                        routes.push(pair);
                    }
                }
            }
            if !found_method {
                let pair = ("GET".to_string(), route_path);
                if seen.insert(pair.clone()) {
                    routes.push(pair);
                }
            }
        }
    }
}

/// Resolves a working Python 3 executable across macOS, Linux, and Windows (skipping
/// non-functional OS app-execution stubs or Python 2 shims, and probing standard
/// `%LOCALAPPDATA%\Programs\Python` installs on Windows if `PATH` omits Python).
fn detect_working_python3(dir: &Path) -> String {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    for cand in ["python3", "python", "py"] {
        if let Some(resolved) = takt_sandbox::resolve_program_on_path(cand, dir) {
            candidates.push(resolved);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let py_root = Path::new(&local).join("Programs").join("Python");
            if let Ok(rd) = std::fs::read_dir(py_root) {
                let mut dirs: Vec<std::path::PathBuf> = rd
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir())
                    .collect();
                dirs.sort();
                dirs.reverse();
                for d in dirs {
                    let exe = d.join("python.exe");
                    if exe.is_file() {
                        candidates.push(exe);
                    }
                }
            }
        }
    }

    for resolved in candidates {
        if let Ok(out) = std::process::Command::new(&resolved)
            .arg("--version")
            .output()
            && out.status.success()
        {
            let ver = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if ver.contains("Python 3") {
                return resolved.to_string_lossy().to_string();
            }
        }
    }
    "python3".to_string()
}

fn scan_routes_in_dir(
    dir: &Path,
    routes: &mut Vec<(String, String)>,
    seen: &mut BTreeSet<(String, String)>,
) {
    static PY_DECORATOR_RE: OnceLock<Regex> = OnceLock::new();
    static FLASK_ROUTE_RE: OnceLock<Regex> = OnceLock::new();
    static JS_EXPRESS_RE: OnceLock<Regex> = OnceLock::new();
    static PATH_EQ_RE: OnceLock<Regex> = OnceLock::new();
    static AXUM_ROUTE_RE: OnceLock<Regex> = OnceLock::new();
    static API_LITERAL_RE: OnceLock<Regex> = OnceLock::new();

    let py_re = PY_DECORATOR_RE.get_or_init(|| {
        Regex::new(r#"(?i)@(?:app|router)\.(get|post|put|patch|delete)\(\s*["'](/[^"'\s]*)["']"#)
            .unwrap()
    });
    let flask_re = FLASK_ROUTE_RE.get_or_init(|| {
        Regex::new(r#"(?i)@(?:app|bp|blueprint)\.route\(\s*["'](/[^"'\s]*)["'](?:\s*,\s*methods\s*=\s*[\[\(]([^\]\)]*)[\]\)])?"#).unwrap()
    });
    let js_re = JS_EXPRESS_RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:app|router)\.(get|post|put|patch|delete)\(\s*["'](/[^"'\s]*)["']"#)
            .unwrap()
    });
    let eq_re = PATH_EQ_RE.get_or_init(|| {
        Regex::new(r#"(?i)\b[a-z_][a-z0-9_.]*\s*==+\s*["'](/[^"'\s]*)["']"#).unwrap()
    });
    let axum_re =
        AXUM_ROUTE_RE.get_or_init(|| Regex::new(r#"\.route\(\s*["'](/[^"'\s]*)["']"#).unwrap());
    let api_lit_re =
        API_LITERAL_RE.get_or_init(|| Regex::new(r#"["'](/api/[a-zA-Z0-9_/\-{}:]+)["']"#).unwrap());

    for entry in WalkDir::new(dir)
        .max_depth(3)
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                ".git"
                    | ".takt"
                    | "target"
                    | "node_modules"
                    | "__pycache__"
                    | ".venv"
                    | "venv"
                    | ".next"
                    | ".output"
            )
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let ext = entry
            .path()
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(ext.as_str(), "py" | "js" | "mjs" | "ts" | "rs") {
            continue;
        }
        let Ok(src) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        let src = if src.len() > 256 * 1024 {
            &src[..256 * 1024]
        } else {
            &src
        };

        for cap in py_re.captures_iter(src) {
            let pair = (cap[1].to_ascii_uppercase(), sanitize_route_param(&cap[2]));
            if seen.insert(pair.clone()) {
                routes.push(pair);
            }
        }
        for cap in flask_re.captures_iter(src) {
            let path = sanitize_route_param(&cap[1]);
            let mut methods: Vec<String> = Vec::new();
            if let Some(m_raw) = cap.get(2) {
                for tok in m_raw.as_str().split(',') {
                    let m = tok
                        .trim()
                        .trim_matches(|c| c == '"' || c == '\'')
                        .to_ascii_uppercase();
                    if matches!(m.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
                        methods.push(m);
                    }
                }
            }
            if methods.is_empty() {
                methods.push("GET".to_string());
            }
            for m in methods {
                let pair = (m, path.clone());
                if seen.insert(pair.clone()) {
                    routes.push(pair);
                }
            }
        }
        for cap in js_re.captures_iter(src) {
            let pair = (cap[1].to_ascii_uppercase(), sanitize_route_param(&cap[2]));
            if seen.insert(pair.clone()) {
                routes.push(pair);
            }
        }
        for cap in eq_re.captures_iter(src) {
            let path = sanitize_route_param(&cap[1]);
            for method in ["GET", "POST"] {
                if method == "POST" && (path == "/" || path == "/health" || path.ends_with(".html"))
                {
                    continue;
                }
                let pair = (method.to_string(), path.clone());
                if seen.insert(pair.clone()) {
                    routes.push(pair);
                }
            }
        }
        for cap in axum_re.captures_iter(src) {
            let path = sanitize_route_param(&cap[1]);
            let pair = ("GET".to_string(), path.clone());
            if seen.insert(pair.clone()) {
                routes.push(pair);
            }
            if path.starts_with("/api/") {
                let p2 = ("POST".to_string(), path);
                if seen.insert(p2.clone()) {
                    routes.push(p2);
                }
            }
        }
        for cap in api_lit_re.captures_iter(src) {
            let path = sanitize_route_param(&cap[1]);
            for method in ["GET", "POST"] {
                let pair = (method.to_string(), path.clone());
                if seen.insert(pair.clone()) {
                    routes.push(pair);
                }
            }
        }
    }
}

fn sanitize_route_param(raw: &str) -> String {
    // Convert `{id}` or `:id` placeholders into concrete test probe segments
    raw.split('/')
        .map(|seg| {
            if (seg.starts_with('{') && seg.ends_with('}')) || seg.starts_with(':') {
                "1"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn synthesize_roast_uat(target: &DiscoveredRoastTarget) -> UatDocV2 {
    let mut steps = Vec::new();
    for (method, path) in &target.discovered_routes {
        let json_body = if matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
            Some(json!({ "title": "takt-roast-probe", "name": "probe", "value": 1 }))
        } else {
            None
        };
        steps.push(UatStepV2 {
            http: Some(HttpRequestV2 {
                method: method.clone(),
                path: path.clone(),
                headers: BTreeMap::new(),
                json: json_body,
                body: None,
            }),
            restart: false,
            cmd: None,
            browser: None,
            stdin: String::new(),
            timeout_s: 15,
            extract: BTreeMap::new(),
            expect: None,
        });
    }
    if steps.is_empty() {
        steps.push(UatStepV2 {
            http: Some(HttpRequestV2 {
                method: "GET".into(),
                path: "/".into(),
                headers: BTreeMap::new(),
                json: None,
                body: None,
            }),
            restart: false,
            cmd: None,
            browser: None,
            stdin: String::new(),
            timeout_s: 15,
            extract: BTreeMap::new(),
            expect: None,
        });
    }

    UatDocV2 {
        format: takt_uat::FORMAT_V2_ID.into(),
        project: target.project_name.clone(),
        target: TargetV2 {
            kind: "http".into(),
            start_cmd: target.start_cmd.clone(),
            health_path: target.health_path.clone(),
            ready_timeout_s: if target.stack.starts_with("rust")
                || target.stack == "nextjs"
                || target.stack == "tanstack-start"
            {
                60
            } else if target.stack == "vite-react" {
                45
            } else {
                25
            },
            env: target.env.clone(),
            base_url: None,
        },
        criteria: vec![takt_uat::UatCriterion {
            id: "R1".into(),
            text: "Survive hostile malformed inputs and render non-hollow interactive UI without 5xx or JS errors".into(),
        }],
        cases: vec![UatCaseV2 {
            id: "roast-discovered-routes".into(),
            criterion: "R1".into(),
            sealed: false,
            files: BTreeMap::new(),
            steps,
        }],
    }
}

/// Computes a deterministic BLAKE3 digest over all source files in `dir` + roast verification verdict.
pub fn compute_roast_proof_hash(dir: &Path, attacks_ran: usize, browser_verdict: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(
        format!("takt-roast-proof/v2.1|ran={attacks_ran}|ui={browser_verdict}\n").as_bytes(),
    );
    for entry in WalkDir::new(dir)
        .min_depth(1)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                ".git"
                    | ".takt"
                    | "target"
                    | "node_modules"
                    | "__pycache__"
                    | ".venv"
                    | "venv"
                    | ".next"
                    | ".output"
            )
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(dir) else {
            continue;
        };
        if let Ok(bytes) = std::fs::read(entry.path())
            && bytes.len() <= 512 * 1024
        {
            hasher.update(rel.to_string_lossy().replace('\\', "/").as_bytes());
            hasher.update(b"\0");
            hasher.update(&bytes);
            hasher.update(b"\n");
        }
    }
    hasher.finalize().to_hex().to_string()
}

/// Runs zero-config `⚡ Break It / Roast` on ANY existing directory, streaming live attack events.
pub fn roast_directory<F, P>(dir: &Path, mut on_log: F, mut on_probe: P) -> Result<RoastReport>
where
    F: FnMut(LiveLogEvent),
    P: FnMut(ProbeStreamEvent),
{
    let t0 = Instant::now();
    let target = discover_roast_target(dir)?;
    on_log(LiveLogEvent::new(
        "roast",
        format!(
            "Auto-detected `{}` ({}) — {} route(s) discovered; unleashing live Break It...",
            target.project_name,
            target.stack,
            target.discovered_routes.len()
        ),
        Some(
            target
                .discovered_routes
                .iter()
                .map(|(m, p)| format!("{m} {p}"))
                .collect::<Vec<_>>()
                .join(", "),
        ),
    ));

    let doc = synthesize_roast_uat(&target);
    let mut escapes: Vec<RoastEscape> = Vec::new();
    let mut highlights: Vec<String> = Vec::new();

    // 1. Live-streamed HTTP Hostile Probe
    let probe_rep = run_http_probe_with_events(&doc, dir, SetFilter::All, |ev| {
        if !ev.survived {
            on_log(LiveLogEvent::new(
                "attack_fail",
                format!(
                    "[{}/{}] CRACK: {} {} ({}) -> {}",
                    ev.index, ev.total, ev.method, ev.path, ev.label, ev.outcome
                ),
                if ev.detail.is_empty() {
                    None
                } else {
                    Some(ev.detail.clone())
                },
            ));
        }
        on_probe(ev);
    })
    .map_err(|e| anyhow::anyhow!("Break It HTTP probe failed to start target: {e}"))?;

    for died in &probe_rep.calls {
        let ep = died.args.join(" ");
        let label = died.stdin.as_deref().unwrap_or("hostile payload");
        let cat = if died.how.starts_with("xss") {
            "xss"
        } else if died.how == "path-traversal" {
            "path_traversal"
        } else if died.how.starts_with("sqli") {
            "sqli"
        } else if died.how == "unauth-admin" || died.how == "auth-bypass" {
            "unauth_admin"
        } else if died.how.starts_with("http-") {
            "http_5xx"
        } else if died.how == "timeout" {
            "timeout"
        } else {
            "server_crash"
        };
        escapes.push(RoastEscape {
            category: cat.into(),
            target: ep.clone(),
            detail: format!("{label} -> {} ({})", died.how, died.said),
        });
        highlights.push(format!("{ep} broke on {label} ({})", died.how));
    }

    // 2. Deterministic Headless Chrome CDP UI Audit (if app serves HTML)
    let mut browser_verdict = "NOT_APPLICABLE".to_string();
    let mut browser_warning = None;
    let mut mobile_overflow_px = None;
    if let Some(ref ui_path) = target.ui_path {
        match run_ui_smoke_audit_if_html(&doc, dir, ui_path) {
            Ok(ui_rep) => {
                apply_ui_roast_findings(&ui_rep, &mut escapes, &mut highlights);
                browser_verdict = ui_rep.verdict;
                browser_warning = ui_rep.browser_warning;
                mobile_overflow_px = ui_rep.mobile_overflow_px;
            }
            Err(e) => {
                browser_verdict = "FAILED".into();
                escapes.push(RoastEscape {
                    category: "ui_hollow".into(),
                    target: format!("GET {ui_path}"),
                    detail: e.clone(),
                });
                highlights.push(format!("GET {ui_path} UI audit failed: {e}"));
            }
        }
    }

    if highlights.is_empty() {
        highlights.push(format!(
            "{}/{} hostile HTTP probes survived with zero 5xx or crashes",
            probe_rep.ran, probe_rep.ran
        ));
        if browser_verdict == "PASSED" {
            highlights
                .push("Headless Chrome CDP: 0 JS console/page errors, live DOM verified".into());
        } else if browser_verdict == "DEGRADED_NO_BROWSER" {
            highlights
                .push("DEGRADED_NO_BROWSER: install Chrome/Edge for full live DOM audit".into());
        }
    }

    let escapes_found = escapes.len();
    let proof_hash = if escapes_found == 0 {
        let h = compute_roast_proof_hash(dir, probe_rep.ran, &browser_verdict);
        let _ = crate::proof::seal_project_proof(dir, &browser_verdict, Some((probe_rep.ran, 0)));
        Some(h)
    } else {
        None
    };

    let rep = RoastReport {
        id: make_build_id(&format!("roast-{}", target.project_name)),
        project_name: target.project_name.clone(),
        stack: target.stack.clone(),
        dir: dir.to_string_lossy().to_string(),
        discovered_routes: target.discovered_routes,
        attacks_planned: probe_rep.planned,
        attacks_ran: probe_rep.ran,
        escapes_found,
        escapes,
        highlights,
        browser_verdict,
        browser_warning,
        mobile_overflow_px,
        healed: false,
        heal_attempts: 0,
        proof_hash: proof_hash.clone(),
        duration_ms: t0.elapsed().as_millis(),
    };

    if let Ok(db) = StudioDb::open(dir) {
        let _ = db.save_roast_run(RoastRunRecord {
            id: rep.id.clone(),
            project_id: rep.project_name.clone(),
            status: if escapes_found == 0 {
                "clean"
            } else {
                "escapes_found"
            }
            .into(),
            escapes_found,
            attacks_ran: rep.attacks_ran,
            report_json: serde_json::to_value(&rep).unwrap_or_else(|_| json!({})),
            proof_hash,
            created_at: now_rfc3339_utc(),
        });
    }

    Ok(rep)
}

fn apply_ui_roast_findings(
    ui_rep: &UiSmokeAuditReport,
    escapes: &mut Vec<RoastEscape>,
    highlights: &mut Vec<String>,
) {
    for issue in &ui_rep.issues {
        let cat = if issue.contains("browser runtime") || issue.contains("pageerror") {
            "js_error"
        } else {
            "ui_hollow"
        };
        escapes.push(RoastEscape {
            category: cat.into(),
            target: format!("GET {}", ui_rep.path),
            detail: issue.clone(),
        });
        highlights.push(issue.chars().take(100).collect());
    }
    if let Some(ov) = ui_rep.mobile_overflow_px
        && ov > 24
    {
        let msg = format!("320px mobile viewport horizontal overflow: +{ov}px");
        escapes.push(RoastEscape {
            category: "mobile_overflow".into(),
            target: format!("GET {} (320px)", ui_rep.path),
            detail: msg.clone(),
        });
        highlights.push(msg);
    }
}

/// 1-Click `Auto-Heal & Seal BLAKE3 Proof`:
/// Captures a `StudioDb` Undo checkpoint, surgically heals every caught Roast escape using the
/// configured LLM, re-runs the full Roast battery, and seals a BLAKE3 proof receipt once 0 escapes remain.
pub async fn heal_roast_escapes<F, P>(
    dir: &Path,
    cfg: &TaktConfig,
    max_attempts: usize,
    mut on_log: F,
    mut on_probe: P,
) -> Result<RoastReport>
where
    F: FnMut(LiveLogEvent),
    P: FnMut(ProbeStreamEvent),
{
    let db = StudioDb::open(dir).ok();
    if let Some(ref db_ref) = db
        && let Ok(chk) = db_ref.capture_checkpoint(
            dir.file_name().and_then(|s| s.to_str()).unwrap_or("repo"),
            "before-roast-heal",
        )
    {
        on_log(LiveLogEvent::new(
            "checkpoint",
            format!(
                "Saved Undo checkpoint `{}` ({} files)",
                chk.id, chk.file_count
            ),
            None,
        ));
    }

    let mut report = roast_directory(dir, &mut on_log, &mut on_probe)?;
    if report.escapes_found == 0 {
        return Ok(report);
    }

    let mut active_gear = gear_name_to_enum(&cfg.build.builder).unwrap_or(Gear::G1Local);
    if cfg.general.is_llm_local_only() && active_gear != Gear::G1Local {
        active_gear = Gear::G1Local;
    }
    let router = GearboxRouter::new(cfg.clone());
    let tries = max_attempts.clamp(1, 5);

    for attempt in 1..=tries {
        on_log(LiveLogEvent::new(
            "heal",
            format!(
                "Auto-Heal attempt {attempt}/{tries}: fixing {} caught escape(s)...",
                report.escapes_found
            ),
            Some(report.highlights.join("\n")),
        ));

        let originals = collect_small_source_files(dir, 36_000);
        if originals.is_empty() {
            bail!("no editable source files found in `{}`", dir.display());
        }
        let mut files_block = String::new();
        for (rel, content) in &originals {
            files_block.push_str(&format!("\n--- FILE: {rel} ---\n{content}\n"));
        }
        let escapes_block: String = report
            .escapes
            .iter()
            .enumerate()
            .map(|(i, e)| format!("{}. [{}] {} — {}", i + 1, e.category, e.target, e.detail))
            .collect::<Vec<_>>()
            .join("\n");

        let prompt = format!(
            "Fix ALL caught runtime/hostile/UI escapes below without removing existing features.\n\n\
             ## Caught Escapes (MUST ALL BE FIXED)\n{escapes_block}\n\n\
             ## Current Source Files\n{files_block}\n\n\
             ## Rules\n\
             - Return surgical SEARCH/REPLACE blocks prefixed with `<<< FILE: path >>>` OR full files with `=== FILE: path === ... === END FILE ===`.\n\
             - Malformed JSON, wrong types, huge strings, null bytes, or missing fields MUST return HTTP 400/422 JSON — NEVER HTTP 500 or crash.\n\
             - Escape user text cleanly (prevent XSS) and keep UI responsive down to 320px with zero JS console errors."
        );

        let msgs = vec![
            ChatMessage::system(
                "You are TAKT Auto-Heal, a surgical reliability engineer. Fix every HTTP 5xx, crash, XSS, hollow UI, or JS error with minimal clean diffs.",
            ),
            ChatMessage::user(prompt),
        ];

        let resp = router
            .send_messages(active_gear, &msgs, 10240, 0.2, None)
            .await?;

        let mut applied_count = 0usize;
        if let Ok((full_files, _)) = parse_multi_file_output(&resp.content)
            && !full_files.is_empty()
        {
            for (rel, body) in full_files {
                if !matches!(
                    takt_sec::PolicyGate::check_path_in_repo(dir, Path::new(&rel)),
                    takt_sec::GateDecision::AllowAuto
                ) {
                    continue;
                }
                let dst = dir.join(&rel);
                if let Some(parent) = dst.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::write(&dst, body)
                    .with_context(|| format!("failed writing healed file `{rel}`"))?;
                applied_count += 1;
            }
        } else {
            let default_rel = originals
                .keys()
                .next()
                .cloned()
                .unwrap_or_else(|| "app.py".into());
            let patches = apply_multi_file_output(&default_rel, &originals, &resp.content);
            for p in patches {
                if !matches!(
                    takt_sec::PolicyGate::check_path_in_repo(dir, Path::new(&p.rel_path)),
                    takt_sec::GateDecision::AllowAuto
                ) {
                    continue;
                }
                let prev = originals.get(&p.rel_path).map(String::as_str).unwrap_or("");
                if prev != p.content {
                    let dst = dir.join(&p.rel_path);
                    if let Some(parent) = dst.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    std::fs::write(&dst, &p.content)?;
                    applied_count += 1;
                }
            }
        }

        if applied_count == 0 {
            on_log(LiveLogEvent::new(
                "heal",
                format!("Attempt {attempt}/{tries} produced no file edits; retrying..."),
                None,
            ));
            continue;
        }

        on_log(LiveLogEvent::new(
            "verify",
            format!("Applied {applied_count} healed file(s); re-running Break It verification..."),
            None,
        ));

        let mut next_rep = roast_directory(dir, &mut on_log, &mut on_probe)?;
        next_rep.heal_attempts = attempt;
        next_rep.healed = next_rep.escapes_found == 0;
        report = next_rep;
        if report.escapes_found == 0 {
            on_log(LiveLogEvent::new(
                "done",
                format!(
                    "HEALED & BLAKE3 SEALED in {attempt} attempt(s): {}/{} attacks survived, 0 escapes!",
                    report.attacks_ran, report.attacks_ran
                ),
                report.proof_hash.clone(),
            ));
            break;
        }
    }

    if let Some(ref db_ref) = db {
        let _ = db_ref.save_roast_run(RoastRunRecord {
            id: report.id.clone(),
            project_id: report.project_name.clone(),
            status: if report.escapes_found == 0 {
                "healed"
            } else {
                "escapes_found"
            }
            .into(),
            escapes_found: report.escapes_found,
            attacks_ran: report.attacks_ran,
            report_json: serde_json::to_value(&report).unwrap_or_else(|_| json!({})),
            proof_hash: report.proof_hash.clone(),
            created_at: now_rfc3339_utc(),
        });
    }

    Ok(report)
}

fn collect_small_source_files(
    dir: &Path,
    budget_bytes: usize,
) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let mut used = 0usize;
    for entry in WalkDir::new(dir)
        .max_depth(3)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                ".git"
                    | ".takt"
                    | "target"
                    | "node_modules"
                    | "__pycache__"
                    | ".venv"
                    | "venv"
                    | ".next"
                    | ".output"
            )
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let ext = entry
            .path()
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(
            ext.as_str(),
            "py" | "js" | "mjs" | "ts" | "tsx" | "jsx" | "rs" | "html" | "css" | "toml" | "json"
        ) {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(dir) else {
            continue;
        };
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        if rel_s.ends_with("lock.json") || rel_s == "Cargo.lock" {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(entry.path())
            && text.len() <= 20_000
            && used + text.len() <= budget_bytes
        {
            used += text.len();
            out.insert(rel_s, text);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roast_auto_discovers_routes_and_catches_real_500_on_vibe_coded_app() {
        let tmp = tempfile::tempdir().unwrap();
        // Deliberately fragile "vibe-coded" Node server that crashes with HTTP 500 on malformed JSON!
        let buggy_app = r#"import http from 'node:http';
const port = Number(process.argv[2] || process.env.PORT || 8000);
const items = [];
const server = http.createServer((req, res) => {
  const path = (req.url || '/').split('?')[0];
  if (req.method === 'GET' && path === '/health') {
    res.writeHead(200, {'Content-Type': 'application/json'});
    return res.end('{"ok":true}');
  }
  if (req.method === 'GET' && path === '/') {
    const html = '<!doctype html><html><body><h1>Demo</h1><button>A</button><button>B</button><input><p>Interactive vibe coded app demo text for roast check</p><script>console.log("ready")</script></body></html>' + ' '.repeat(350);
    res.writeHead(200, {'Content-Type': 'text/html'});
    return res.end(html);
  }
  if (req.method === 'GET' && path === '/api/items') {
    res.writeHead(200, {'Content-Type': 'application/json'});
    return res.end(JSON.stringify(items));
  }
  if (req.method === 'POST' && path === '/api/items') {
    let raw = '';
    req.on('data', c => raw += c);
    req.on('end', () => {
      try {
        const data = JSON.parse(raw); // BUG: returns 500 on malformed JSON / missing title!
        if (!data || typeof data.title !== 'string') throw new Error('bad title');
        items.push(data.title);
        res.writeHead(201, {'Content-Type': 'application/json'});
        res.end('{"ok":true}');
      } catch (e) {
        res.writeHead(500, {'Content-Type': 'text/plain'});
        res.end('Internal Error: ' + e.message);
      }
    });
    return;
  }
  res.writeHead(404); res.end();
});
server.listen(port, '127.0.0.1');
"#;
        std::fs::write(tmp.path().join("server.mjs"), buggy_app).unwrap();

        let target = discover_roast_target(tmp.path()).unwrap();
        assert_eq!(target.stack, "node-ts-sqlite");
        assert!(
            target
                .discovered_routes
                .iter()
                .any(|(m, p)| m == "POST" && p == "/api/items"),
            "should auto-discover POST /api/items, got: {:?}",
            target.discovered_routes
        );

        let mut probe_events = 0usize;
        let rep = roast_directory(tmp.path(), |_| {}, |_| probe_events += 1).unwrap();
        assert!(probe_events > 0, "should emit live ProbeStreamEvents");
        assert!(
            rep.escapes_found > 0,
            "Roast MUST catch the unhandled malformed-JSON 500 on POST /api/items! report: {rep:?}"
        );
        assert!(
            rep.proof_hash.is_none(),
            "unhealed repo must not get a clean proof hash"
        );
    }
}
