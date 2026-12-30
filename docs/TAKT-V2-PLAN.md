# TAKT v2 Engineering Plan — Complex Multi-File & Full-Stack Projects

## Foundation (`v2-base`)
Unified merge of `wo007-c2-done` (inner loop: *See*, *Look*, *WENT BACK*, *Set-aside*, *Green twice* — 83/90 clean on `S1-DEV2`) and `wo009-done` (outer loop: *Ask again*, *Side-by-side* analyst pool, *Three Voices*, *Hostile Probe* — 33/40 accepted & right, 0 `ACCEPTED AND WRONG`, 0 `stopped`).

## Completed Phases

1. **Phase 1 — `takt-uat/2` Multi-Target Contract Engine (`crates/takt-uat/src/v2.rs`, `tests/v2_uat2_laws.rs`)**
   - Multi-target acceptance format (`takt-uat/2`) alongside `takt-uat/1` (zero breaking changes).
   - `target.kind = "http"`: ephemeral loopback port `${PORT}`, managed service lifecycle (process-tree cleanup on drop), health-check polling, multi-step HTTP workflows, `extract` (`$.id`, `header:...`) + `{{var}}` interpolation, `restart: true` persistence verification, JSON equality/subset/path assertions.
   - `target.kind = "command"`: arbitrary multi-step oracle commands (`npm test`, `pytest`, `playwright`, `go test`, `cargo test`).
   - **Auth-Aware HTTP Hostile Probe**: harvests session tokens/IDs via seed pass, mutates HTTP requests behind auth gates (malformed JSON, invalid UTF-8 bytes, overflow ints, path traversal, SQL/XSS strings, missing/forged auth), and enforces zero crashes, zero hangs (>5 s), and zero HTTP `5xx`.

2. **Phase 2 — Milestone Orchestrator (`crates/takt-build/src/project.rs`, `tests/v2_project_laws.rs`)**
   - `takt project init | plan | add-milestone | attach-uat | verify | status | report`.
   - Decomposes complex specs into shared `ARCHITECTURE.md` + ordered vertical milestones (`M1..MN`).
   - **Cumulative Locked Regression Guards (Law L8-Multi)**: every accepted milestone seals its full visible + sealed `takt-uat/2` contract into `.takt/project/guards/Mk.uat.json` with a BLAKE3 digest; every subsequent milestone verifies guard cryptographic integrity + passes ALL prior locked guards with zero regressions before acceptance.

3. **Phase 3 — Multi-Language Oracle & Pluggable `BuilderBackend` (`crates/takt-oracle/src/polyglot.rs`, `crates/takt-build/src/backend.rs`, `tests/v2_builder_backend_laws.rs`)**
   - Multi-language oracle parsers for `pytest`, `vitest`/`jest`/`node --test`, `playwright`, `go test`, `tsc`, and `takt uat run`.
   - `BuilderBackend` trait + `ExternalCommandBackend` (`takt project run --builder-cmd ...`) running external coding agents inside an isolated staging copy with ZERO access to `.takt/project/guards/` or sealed cases, blocking any `.takt/` tamper attempts, and feeding back strictly safe regression/probe diagnostics.

4. **Phase 4 — Pure-Rust Native Headless Browser E2E Verifier (`crates/takt-uat/src/browser.rs`, `tests/v2_browser_laws.rs`)**
   - `target.kind = "browser"` driven directly over Chrome DevTools Protocol (CDP) via pure-std RFC 6455 loopback WebSocket — zero npm install, zero new Cargo dependencies.
   - Auto-discovers installed Chrome/Edge/Playwright Chromium, supports `goto`, `fill`, `select`, `click`, `press`, `reload`, `wait_for`, `eval`, combined with `restart: true` backend persistence checks and automatic zero-`console.error` / zero-`pageerror` / zero-HTTP-`5xx` auditing.

5. **Phase 5 — Plain-Language Unified UI (`crates/takt-admin/src/lib.rs`, `crates/takt-admin/src/page.html`, `tests/v2_admin_ui_laws.rs`)**
   - Added `/api/projects`, `/api/projects/:id`, `/api/projects/:id/plan`, `/api/projects/:id/milestones/:mid/verify`, `/api/projects/:id/report` while keeping 100% compatibility with all existing `/api/builds`, `/api/models`, `/api/limits` contracts.
   - Redesigned `page.html` into 3 jargon-free screens (*Home* → *Workshop / Milestone Board* → *Settings*) with zero external URLs and collapsible developer details, verified live in Headless Chrome with zero console/page/network errors.

6. **Phase 6 — Sealed Full-Stack Proof (`tests/v2_proof005_mini_linear.rs`)**
   - End-to-end 3-milestone Mini-Linear issue tracker (SQLite persistence + multi-team auth isolation + interactive Kanban UI verified in Headless Chrome + automatic cross-milestone regression catch & repair + zero hostile-probe crashes/5xx + 3/3 BLAKE3-sealed guards).
