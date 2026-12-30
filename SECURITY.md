# Security Policy & Zero-Trust Threat Model

TAKT executes code synthesis, verification commands, Git operations, and optional web documentation lookups directly on developer and enterprise machines. Security is enforced in the Rust type system and runtime boundaries rather than bolted on as prompts.

## Five Hard Security Walls (`takt-sec`)

1. **Type-Level Taint Tracking (`Untrusted<String>` → `SanitizedFact`):**
   External web pages, GitHub/GitLab issues, and CI failure logs enter TAKT wrapped in `Untrusted<String>`. Downstream prompt/execution code cannot accept untrusted text until invisible Unicode bidi characters, HTML comments, and imperative prompt-injection directives are stripped.
2. **Egress Secret Airlock:**
   Every outbound Surgical Context Capsule and Sovereign Gateway request passes through deterministic secret redaction (provider API keys, JWTs, PEM private keys, database passwords, and Shannon-entropy secret assignments) replacing matches with `[REDACTED_SECRET_N]`. Secret files (`.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa`) are excluded from AST indexing, capsules, and sandboxes.
3. **Tri-OS Process & Sandbox Isolation:**
   - **Windows:** Native Win32 Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + hard memory limits), stripped secret environment variables, per-race isolated `CARGO_TARGET_DIR`, and path-traversal rejection.
   - **Linux:** Bubblewrap (`bwrap --unshare-net --die-with-parent`) when available + stripped env + isolated workdir.
   - **macOS:** Seatbelt (`sandbox-exec`) denying outbound network and confining file writes strictly to the sandbox directory.
4. **Capability Approval Gates (`.takt/policy.toml`):**
   Zero nagging inside isolated sandboxes; mandatory explicit approval for boundary actions (`git_push`, `forge_pr_create`, `dependency_add`, `policy_modify`, `external_domain_allow`, `write_outside_repo`).
5. **`--sovereign` Hard Lock & BLAKE3 Audit Ledger:**
   Strict URL/IP parsing (`url::Url` + `IpAddr`) enforces loopback/RFC1918 LAN-only endpoints under `--sovereign`, defeating host-prefix spoofing (`http://127.0.0.1.evil.com`). Every loop lifecycle event, airlock redaction, and gateway decision is appended to a tamper-evident BLAKE3 hash chain (`.takt/audit.jsonl`), verifiable via `takt audit --verify`.

## Reporting a Vulnerability

Please report security vulnerabilities responsibly via GitHub Security Advisories at `https://github.com/marolinik/takt/security/advisories`. Do not open public issues for unpatched sandbox escapes or secret-airlock bypasses.
