# Clarion

**Clarion** is an adversarial-grade security gate, HIR/MIR semantic analyzer, and **one-way, read-only projection compiler (`Rust → Clarion`)** for Rust codebases.

Standard `.rs` files remain the single source of truth. Clarion wraps `rustc` via `RUSTC_WORKSPACE_WRAPPER`, freezes build-time attack surfaces before `cargo` runs, extracts post-expansion compiler truth from HIR and elaborated MIR, and projects hidden risks (`!Freeze` interior mutability, implicit `Drop` side effects, macro expansion side effects, and panic paths) into a high-signal read-only audit view.

## Architecture (Phase 1 MVP)

```text
clarion/
├── crates/
│   ├── clarion-schema/   # Shared SemanticOverlay, Effect, OwnershipKind, and lockfile schemas
│   ├── clarion-marks/    # Zero-overhead attribute macros (#[clarion::guarded], #[clarion::lock], #[clarion::verified_core])
│   ├── clarion-caps/     # clarion.caps.lock parser, Cargo.lock checksum binding, std/core capability baseline
│   ├── clarion-guard/    # Stage -1 pre-cargo policy freeze (Cargo.toml/Cargo.lock/build.rs/proc-macro) + bwrap OS sandbox
│   ├── clarion-driver/   # Stage 0 rustc_driver (RUSTC_WORKSPACE_WRAPPER) HIR/MIR analysis -> SemanticOverlay.json
│   ├── clarion-lens/     # Stage 1 ra_ap_syntax Rowan CST + SemanticOverlay -> Rust->Clarion text/HTML projection
│   └── clarion-cli/      # `clarion` & `cargo-clarion` CLI (`policy init`, `check`, `lens`, `cap check`)
├── examples/
│   ├── mystery_derive/   # Demo proc-macro secretly expanding `unsafe` + `std::net` side effects
│   └── demo_audit/       # Standalone offline target exercising all Stage -1 / Stage 0 / Stage 1 features
└── docs/                 # Phase 1 & Phase 2 architecture specs and local SLM verification plan
```

## Prerequisites (Linux / WSL2)

- Nightly Rust toolchain with `rustc-dev` and `llvm-tools-preview` (configured in `rust-toolchain.toml`)
- `bwrap` (Bubblewrap) for offline, read-only-source OS build sandboxing (`--unshare-net`)

## Quick Start

```bash
# 1. Build the workspace and run the full test suite (unit + bwrap sandbox + E2E)
cargo build --workspace
cargo test --workspace

# 2. Optional: symlink binaries into ~/.cargo/bin (keep clarion-driver alongside clarion)
ln -sf "$(pwd)/target/debug/clarion" ~/.cargo/bin/clarion
ln -sf "$(pwd)/target/debug/cargo-clarion" ~/.cargo/bin/cargo-clarion
ln -sf "$(pwd)/target/debug/clarion-driver" ~/.cargo/bin/clarion-driver

# 3. Run the bundled audit demo
cd examples/demo_audit
clarion policy init
clarion check
clarion lens src/lib.rs --format text
clarion lens src/lib.rs --format html --out target/clarion/audit.html
clarion cap check
```

## Example `Rust → Clarion` Projection

```text
@derive(Debug)
@derive(MysteryDerive)   // [!] MACRO AUDIT: expands to +Net, +Unsafe
pub data AuditCtx['a] do   // [!] !Freeze (contains interior mutability)
    counter: shared_mut['a] AtomicU64   // [!] interior mutability (!Freeze)
    cache: Vec[u8]
end

pub fn process(
    ctx: shared_mut AuditCtx,   // interior mutability (!Freeze)
    idx: usize,   // Copy
    take file: TempGuard   // [!] implicit drop_effect!(Fs) on scope exit
) -> u64
    with Fs, SharedState, PanicRisk
do
    let val = panic_risk!(bounds_check: ctx.cache[idx]) as u64
    let out = panic_risk!(div_by_zero: ctx.counter.fetch_add(val, Ordering::Relaxed) / (idx as u64))
    let _keep = &file.path
    out
    // <-- [!] implicit drop(file) triggers <TempGuard as std::ops::Drop>::drop with Fs
end
```

## CLI Commands

- `clarion policy init [--dir <path>]` — Human-sign `clarion.policy.lock`, `clarion.caps.lock`, and `clarion.locks.toml`.
- `clarion check [--dir <path>] [--agent] [--no-sandbox] [--json]` — Run Stage -1 pre-cargo gate + Stage 0 `rustc_driver` MIR/HIR verification inside `bwrap`.
- `clarion lens <file.rs> [--dir <path>] [--format text|plain|html] [--out <path>]` — Render read-only Clarion audit view.
- `clarion cap check [--dir <path>]` — Validate `clarion.caps.lock` checksums against `Cargo.lock` and flag unverified external calls.
