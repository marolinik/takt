# RFC-002: Zero-Plugin Capability Synthesis, Quarantined Web Distillation, Git/Forge & Zero-Trust Security

- **Status:** Accepted / Implemented in v0.2
- **Security Posture:** Default-Deny Boundaries, Type-Level Taint Tracking, Verifiable BLAKE3 Audit Chain

## 1. Zero-Plugin Intelligence (JIT Capability Synthesis)

Instead of loading dozens of MCP servers or plugin manifests that consume 20k+ tokens before the first edit, TAKT introduces three lightweight primitives:

1. **Passive Environment Introspection (~15 ms, 0 tokens idle):** Automatically detects project build systems (`cargo`, `bun`, `npm`, `pytest`, `go`), CLI tools (`git`, `gh`, `glab`, `psql`), schema files, and `.env.example` key names (never values).
2. **Ephemeral Micro-Probes:** Isolated single-purpose checks run inside the CoW sandbox returning compact structured diagnostics.
3. **Auto-Crystallized Playbooks (`.takt/playbooks/*.toml`):** Proven domain workflows and Oracle commands crystallized into tiny Git-tracked TOML files injected into capsules only when matching files are touched.

## 2. Quarantined Web-to-Fact Distillation (`takt-web`)

Raw HTML or external docs never enter the main coding loop context:

1. **Pluggable Search Backends:** SearXNG (LAN/sovereign), Brave Search API, direct package registries (`crates.io`), and zero-key DuckDuckGo HTML fallback.
2. **Structural HTML Stripping:** Removes `<script>`, `<style>`, `<nav>`, HTML comments, invisible Unicode bidi/zero-width characters, and collapses whitespace in pure Rust.
3. **Quarantined Distillation & TTL Cache:** Content crosses the `Untrusted<String>` type boundary, gets stripped of prompt-injection directives, distilled into ≤ 400-token Fact Capsules, and cached in `.takt/facts.db` (SQLite with configurable TTL).

## 3. Native Git & Forge Connectors (`takt-git`)

- **Shadow Refs (`refs/takt/checkpoints/*`):** Zero-noise snapshots for instant `r` Time-Travel Rewind without dirtying `git log` or branches.
- **Git-Blame Scar Mining (`takt init`):** Scans recent `fix:`, `revert:`, and `hotfix` commits to pre-seed `.takt/scars.db` with repository history before the first loop runs.
- **Forge Connectors (GitHub / GitLab / Gitea):** Auto-detects forge from `git remote`, pulls issues directly into executable Loop Contracts (`takt pull #<num>`), and opens Verified PRs (`takt pr`) with attached Oracle Proof behind an explicit human Approval Gate.

## 4. Five Zero-Trust Security Walls (`takt-sec`)

1. **Type-Level Taint Tracking (`Untrusted<T>`):** External web content, issue descriptions, and untrusted logs are wrapped in `Untrusted<String>`. Downstream execution APIs accept only sanitized/distilled types, enforced at Rust compile time.
2. **Egress Secret Airlock:** Every outbound prompt/capsule passes through deterministic secret detection (known provider prefixes, JWTs, PEM blocks, connection credentials, plus Shannon entropy scanning on secret assignments) replacing matches with `[REDACTED_SECRET_N]`.
3. **Tri-OS Process & Sandbox Isolation:**
   - **Windows:** Native Win32 Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + hard memory limits) + secret-stripped environment + shared read-only artifact junctions.
   - **Linux:** `cp --reflink=auto` CoW clones + `unshare -n` / `bubblewrap` when available + secret-stripped env.
   - **macOS:** `cp -cR` APFS `clonefile` clones + Seatbelt / clean env.
4. **Capability Approval Gates:** Zero nagging inside isolated sandboxes; mandatory explicit human approval for boundary crossings (`git_push`, `forge_pr_create`, `dependency_add`, `policy_modify`, `external_domain_allow`).
5. **`--sovereign` Lock & BLAKE3 Audit Ledger:** Proper URL/IP host parsing ensures `--sovereign` permits strictly loopback/RFC1918 LAN endpoints (defeating prefix spoofing like `http://127.0.0.1.evil.com`). Every loop lifecycle event, airlock redaction, and approval decision is appended to a tamper-evident BLAKE3 hash chain (`.takt/audit.jsonl`) verifiable via `takt audit --verify`.

## 5. Open-Core vs. Team Sovereign Boundary

- **TAKT Core (Apache-2.0):** Full Dual-Altitude TUI, Loop FSM, tree-sitter capsule, local + BYO API/Sub Gearbox, Tri-OS CoW Sandbox, Bitemporal Scars + Git JSONL sync, Quarantined Web Search, Git Shadow Refs & Forge connectors, Security Airlock & BLAKE3 Audit.
- **TAKT Sovereign (Enterprise Extension Protocol):** Shared on-prem GPU Gearbox Gateway, org-wide knowledge graph sync, real-time P2P/relay Symbol Leases (protocol defined in `takt-core::lease`), centralized DLP/SSO policy distribution.
