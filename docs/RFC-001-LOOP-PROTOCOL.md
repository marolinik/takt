# RFC-001: TAKT Loop Protocol, Surgical Capsules, Cognitive Gearbox & Dual-Altitude Terminal

- **Status:** Accepted / Implemented in v0.2
- **License:** Apache-2.0 (Core) + Sovereign Team Extension Protocol
- **Targets:** Windows (x86_64/arm64), Linux (x86_64/arm64), macOS (arm64/x86_64)

## 1. Thesis: Cybernetic Control Loops Over Chatbots

First-generation AI coding tools (2024–2026) follow a human-in-the-loop chat paradigm: prompt → wait → read streaming prose → debug model drift → re-prompt. In that architecture, the human developer acts as CPU scheduler, garbage collector, and compiler relay.

TAKT replaces chat with a **closed-loop cybernetic reconciliation engine**:

- Humans declare **target states** (type signatures + `todo!()`, `// @loop:` invariants, failing tests, or 1-sentence Outcome Cards in VIBE altitude).
- A single pure-Rust static binary (`takt`) executes isolated, parallel, verified evolutionary loops until an objective **Oracle** proves convergence.

## 2. Universal 7-State Loop FSM

Every loop — from vibecoding a web component to optimizing a zero-allocation Rust hot path — executes the same deterministic finite-state machine:

```
SENSE -> CONTRACT -> CAPSULE -> RACE -> VERIFY -> SELECT
                        ^                            |
                        +---------- SCAR ------------+ (on failure)
```

1. **SENSE:** Captures a trigger — file save (`// @loop:` or `todo!()`), CLI contract, VIBE impulse card, failing test, or background janitor pass. Records an invisible Git Shadow Checkpoint (`refs/takt/checkpoints/<id>`).
2. **CONTRACT:** Locks the verifiable Oracle chain, blast radius, and max ticks.
3. **CAPSULE:** Builds a budget-capped **Surgical Context Capsule** (default ≤ 4,500 tokens) from the native `tree-sitter` semantic ego-graph, compressed Oracle delta, active Bitemporal Scars, Crystallized Playbooks, and quarantined Web Fact Capsules.
4. **RACE:** Cognitive Gearbox selects the execution gear (G0 Deterministic → G1 Local → G2 Fast Cloud → G3 Frontier/Subscription) and spawns 1–3 parallel speculative candidate races with diverse tactical strategies.
5. **VERIFY:** Runs the fail-fast Oracle pipeline inside OS-native Copy-on-Write sandboxes:
   - Stage 1: Native `tree-sitter` AST syntax validation (< 2 ms, zero subprocess spawn).
   - Stage 2: Compiler / test / benchmark command inside an isolated sandbox with secret-stripped environment and OS process/memory bounds.
   - Stage 3: Optional HTTP / DOM healthcheck probe for live web apps.
6. **SELECT:** Ranks passing candidates by **Fitness Score** (fastest Oracle latency, smallest diff delta, zero warnings) and surfaces or applies the winner.
7. **SCAR:** On failure, hashes the normalized root-cause error signature (BLAKE3), feeds the Thrash Detector, writes a surgical Failure Receipt to `.takt/scars.db` (SQLite WAL + FTS5 BM25), and iterates.

## 3. Surgical Context Capsule Budget (≤ 4,500 Tokens)

| Slot | Budget | Contents |
| :--- | :---: | :--- |
| 1. Contract & Delta | ~600 tok | Active goal / `// @loop` invariant + prior tick strategy summary |
| 2. Semantic Ego-Graph | ~2,200 tok | `tree-sitter` Hop-0 target file + Hop 1–2 public signatures & types only (never bodies) |
| 3. Compressed Oracle | ~1,000 tok | Root-cause compiler/test error spans with framework noise stripped |
| 4. Scars, Playbooks & Facts | ~700 tok | Top BM25-ranked Bitemporal Scars + domain Playbooks + distilled Web Facts |

## 4. Cognitive Gearbox & Subscription Pacer

- **Gear 0 (0 tokens, <10 ms):** Pure Rust deterministic pass (formatting, AST syntax check, deterministic quick fixes).
- **Gear 1 (Local LLM — Ollama, vLLM, SGLang, llama.cpp, LM Studio):** Unlimited $0 workhorse; runs 3x parallel speculative races.
- **Gear 2 (Fast Cloud API):** Escalation tier when local hardware is unavailable, on battery (Thermal Governor), or thrashing.
- **Gear 3 (Frontier API / Personal Subscription):** Surgeon tier invoked strictly on Thrash Detection (repeated identical error hash or `A -> B -> A` oscillation) or manual `e` keystroke, returning control to Gear 1 as soon as the knot is cut.
- **Subscription Pacer:** Sliding-window token bucket (`eco`, `balanced`, `turbo`) preventing sudden 5-hour rate-limit lockouts by automatically favoring parallel Gear 1 races above quota thresholds.

## 5. Dual-Altitude Terminal UX (`Tab` to Zoom)

One terminal binary (`takt-tui`), two operational altitudes backed by the identical engine and EventBus:

- **VIBE Altitude:** Outcome Cards, single-line impulse bar, live preview port selector (`1/2/3`), instant `r` Time-Travel undo, zero stack-trace noise.
- **CODE Altitude:** Ableton-style Loop Tracks, Fitness Sparkline Oscilloscope, Gearbox/Pacer gauges, Capsule token meter, Bitemporal Scar hits, Unified Diff pane, Hardware & Security status bar.
