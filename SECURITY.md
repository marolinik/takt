# Security Policy & Zero-Trust Threat Model

TAKT executes code synthesis, verification commands, Git operations, and optional web documentation lookups directly on developer and enterprise machines. Security is enforced in the Rust type system and runtime boundaries rather than bolted on as prompts.

## Five Hard Security Walls (`takt-sec`)

1. **Type-Level Taint Tracking (`Untrusted<String>` → `SanitizedFact`):**
   External web pages, GitHub/GitLab issues, and CI failure logs enter TAKT wrapped in `Untrusted<String>`. Downstream prompt/execution code cannot accept untrusted text until invisible Unicode bidi characters, HTML comments, and imperative prompt-injection directives are stripped.
2. **Egress Secret Airlock:**
   Every outbound Surgical Context Capsule and Sovereign Gateway request passes through deterministic secret redaction (provider API keys, JWTs, PEM private keys, database passwords, and Shannon-entropy secret assignments) replacing matches with `[REDACTED_SECRET_N]`. Secret files (`.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa`) are excluded from AST indexing, capsules, and sandboxes.
3. **Tri-OS Process & Sandbox Isolation:**
   - **Windows:** Native Win32 Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + hard memory limits), stripped secret environment variables, isolated temporary staging copies excluding `.takt/` and `.git/`, and case-insensitive + symlink-checked path containment (`PolicyGate::resolve_safe_write_path`). Because Windows lacks unprivileged kernel read-isolation, Windows proof receipts explicitly record `isolation_level: "staged_host_no_os_sandbox"` rather than claiming OS sandboxing.
   - **Linux (Fail-Closed by Default):**
     - *Verification test commands (`takt-sandbox`) & `takt-uat/1` (`--cargo` builds, CLI runs, and `takt uat probe`):* Bubblewrap (`bwrap --die-with-parent --unshare-net --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp`) binds read-write strictly `<workdir>` (or the per-case temp dir for `takt-uat/1` CLI steps), the validated non-symlink `<cargo_target_dir>` (isolated under `<TAKT_HOME>/t/<hash>` for `/goal` and `takt loop`, never following repo symlinks such as `target -> $HOME`), and `<CARGO_HOME>/.package-cache` (if present and non-symlinked). `/tmp` is an ephemeral per-invocation `tmpfs`. For `takt-uat/1` CLI runs, `~/.takt`, `~/.cache/takt`, and `<TAKT_HOME>` are additionally masked with empty `tmpfs` mounts.
     - *Staged UAT HTTP target servers (`takt-uat/2`):* Bubblewrap masks `<canon_repo>`, `~/.takt`, `~/.cache/takt`, and `<TAKT_HOME>` with empty `tmpfs` mounts, binds non-symlink dependency dirs read-only, binds only the isolated UAT staging `<workdir>` read-write, and keeps loopback networking so the UAT runner can probe the staged server.
     - *Fail-closed enforcement:* If `bwrap` is missing or blocked by AppArmor/userns, TAKT **refuses to run untrusted code unsandboxed** unless the operator explicitly sets `TAKT_ALLOW_UNSANDBOXED=1` (e.g. inside an outer container sandbox) or approves `allow_network_during_verify = true` in out-of-band approved policy. Proof receipts stamp `staged_os_isolated` only when `bwrap` (Linux) or `sandbox-exec` (macOS) passes its live host probe, and `staged_host_no_os_sandbox` otherwise.
   - **macOS (Fail-Closed by Default):**
     - *Verification test commands (`takt-sandbox`) & `takt-uat/1` (`--cargo` builds, CLI runs, and `takt uat probe`):* Seatbelt (`sandbox-exec`) uses `(deny default)` allowing `process*`, `signal (target self)`, `sysctl-read`, `mach-lookup`, `ipc-posix-shm*`, `file-read*` (with `~/.takt`, `~/.cache/takt`, `<TAKT_HOME>` read-denied on `takt-uat/1` CLI steps), `file-ioctl`, and file writes strictly under `<workdir>`, the validated non-symlink `<cargo_target_dir>`, `/tmp`, `/private/tmp`, `$TMPDIR`, `/dev/null`, `/dev/dtracehelper`, and `<CARGO_HOME>/.package-cache` (for Cargo builds); outbound network is denied (`(deny network-outbound)`, allowing `localhost:*` for `takt-sandbox`).
     - *Staged UAT HTTP target servers (`takt-uat/2`):* Seatbelt denies reads of canonical `<repo>/.takt`, `<repo>/.git`, `~/.takt`, `~/.cache/takt`, and `<TAKT_HOME>`, denies non-localhost outbound network, and allows staged server execution under `<stage_dir>` (writes outside those denied reads are not `(deny default)`-blocked in the HTTP server profile).
     - *Fail-closed enforcement:* Refuses to run untrusted verification or UAT targets unsandboxed if `sandbox-exec` fails its live probe unless `TAKT_ALLOW_UNSANDBOXED=1` is explicitly set. Both Linux `bwrap` and macOS `sandbox-exec` are probed and enforced live in GitHub Actions CI before running the workspace test suite.
4. **Capability Approval Gates (`.takt/policy.toml`):**
   Zero nagging inside isolated sandboxes; mandatory explicit approval for boundary actions (`git_push`, `forge_pr_create`, `dependency_add`, `policy_modify`, `external_domain_allow`, `write_outside_repo`).
5. **`--sovereign` Hard Lock & BLAKE3 Audit Ledger:**
   Strict URL/IP parsing (`url::Url` + `IpAddr`) enforces loopback/RFC1918 LAN-only endpoints under `--sovereign`, defeating host-prefix spoofing (`http://127.0.0.1.evil.com`). Every loop lifecycle event, airlock redaction, and gateway decision is appended to a tamper-evident BLAKE3 hash chain (`.takt/audit.jsonl`), verifiable via `takt audit --verify`.

## Reporting a Vulnerability

Please report security vulnerabilities responsibly via GitHub Security Advisories at `https://github.com/marolinik/takt/security/advisories`. Do not open public issues for unpatched sandbox escapes or secret-airlock bypasses.
