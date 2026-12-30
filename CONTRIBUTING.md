# Contributing to TAKT

TAKT is an Apache-2.0 pure-Rust workspace engineered for **sub-12 MB binary size**, **sub-25 MB runtime RAM**, **zero Electron/Node/Python/Docker dependencies**, and **closed-loop verified autonomy**.

## Development Setup

```bash
# Run the full 13-crate unit + E2E test suite
cargo test --workspace

# Build the stripped LTO single binary
cargo build --release

# Run live harness benchmarks & diagnostics
./target/release/takt doctor
./target/release/takt bench
```

## Architectural Principles

1. **Zero Bloat:** Every new crate dependency must justify its binary-size and compile-time impact. Prefer pure Rust (`rustls`, bundled `rusqlite`, native `tree-sitter`) over external runtime daemons.
2. **Every Claim Has a Real Test:** New engine, security, sandbox, or router behavior must include deterministic unit tests AND — for loop mechanics — an integration test in `tests/e2e_loop.rs`.
3. **Security Invariants Are Non-Negotiable:** External inputs must cross `Untrusted<String>`, outbound prompts must pass `SecretAirlock::redact`, and `--sovereign` checks must use `SovereignGuard::check_endpoint`.
4. **RFC First for Protocol Changes:** Major changes to the Loop FSM, Capsule format, or Sovereign team protocol belong in `docs/RFC-*.md`.
