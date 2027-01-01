English | [简体中文](./README.zh-CN.md)

# cargo-wtcache

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![MSRV: 1.75](https://img.shields.io/badge/MSRV-1.75-orange.svg)](Cargo.toml)

> Zero-dependency, multi-session Rust worktree build cache coordinator for parallel AI coding agents and human developers.

- **Repository**: [https://github.com/wtforge/cargo-wtcache](https://github.com/wtforge/cargo-wtcache) *(v0.2.0 isolation hardening; public `v0.1.0` baseline)*
- **Origin**: Open-source multi-session Rust build cache coordinator extracted from **Yilong Studio** (by Elon Qian)
- **License**: `MIT OR Apache-2.0`
- **MSRV**: Rust `1.75+` (`edition = "2021"`, zero external crate dependencies)
- **Toolkit**: Part of the **`wtforge`** open-source engineering suite

## Why `cargo-wtcache`?

Running multiple AI coding sessions (such as Claude Code, Codex, or Cursor) or parallel `git worktree` checkouts against a large Rust monorepo breaks down with default Cargo settings:

1. **Shared `target/`**: Every session blocks behind `.cargo-lock`.
2. **Per-worktree `target/`**: `N` sessions write `N` copies of the same dependencies and exhaust SSD space.
3. **Feature fragmentation**: Different `-p crate --features ...` flags invalidate otherwise reusable dependency graphs.
4. **`incremental/` & giant PDB bloat**: Agent test loops thrash SSD write bandwidth with incremental metadata and full debug symbols.
5. **`N x P` CPU/RAM storms**: `N` concurrent `cargo test` processes each spawning `P` `rustc` workers starve memory and stall every session.

## Six Core Mechanisms

| # | Mechanism | Module | What It Prevents |
|---|---|---|---|
| 1 | `workspace-hack` unification audit | `src/profile_guard.rs` | Detects fragmented dependency features across workspace members and checks `cargo-hakari` adoption. |
| 2 | `[profile.agent-test]` slimming | `src/profile_guard.rs` | Enforces `inherits = "test"`, `incremental = false`, `debug = 0` or `"line-tables-only"`, plus optional `lld-link`/`rust-lld`. |
| 3 | Read-only hardlink CAS | `src/hardlink_cas.rs` | Stores immutable SHA-256 artifacts once behind the pluggable `CasBackend` trait (`get`/`put`/`has_batch`/`bloom_hint`/`etag_sync`) and materializes them into session targets via NTFS/POSIX hard links (copy fallback across volumes). |
| 4 | Short-TTL reaper | `src/ttl_reaper.rs` | Reclaims expired session `target/` directories and unreferenced CAS blobs while sparing PID-locked live sessions and recent writes. |
| 5 | Crate-level Singleflight | `src/singleflight.rs` | Coalesces concurrent builds of the same crate fingerprint via atomic lockfiles with bounded waiting and stale-leader takeover. |
| 6 | Dynamic `rustc` token pool | `src/token_pool.rs` | Caps global concurrent `rustc` invocations across all sessions using CPU + memory-aware RAII slot permits. |

## Architecture

```text
Session A (worktree 1) -+
Session B (worktree 2) -+-> token_pool (dynamic CPU/RAM permits)
Session N (worktree N) -+         |
                                  v
                         singleflight (atomic leader lock)
                         +--------+--------+
                         | hit / coalesced | miss (build once)
                         v                 v
                   hardlink_cas (read-only SHA-256 objects)
                         |                 |
                         +---- hard link --+  (1x disk bytes across N worktrees)
                                  v
                   ttl_reaper (reclaim expired sessions & orphan blobs)
```

## Quickstart

```bash
# Build from source (zero external dependencies)
cargo build --release

# 1. Audit a workspace for feature splits, agent-test profile, and fast linker
cargo-wtcache audit-profile --workspace /path/to/monorepo

# 2. Print or generate starter slim profile & linker snippets
cargo-wtcache init-profile --debug-mode none --linker lld

# 3. Store and materialize an artifact via read-only hard links
cargo-wtcache cas put --cas-dir "$CACHE_DIR" --key my-crate-fp --file path/to/libfoo.rlib --crate foo --profile agent-test
cargo-wtcache cas get --cas-dir "$CACHE_DIR" --key my-crate-fp --out target/agent-test/deps/libfoo.rlib
cargo-wtcache cas stat --cas-dir "$CACHE_DIR"

# 4. Run a command under cross-process Singleflight + dynamic rustc token pool
cargo-wtcache flight run --state-dir "$CACHE_DIR" --key my-crate-fp -- rustc --version

# 5. Reclaim expired sessions and unreferenced CAS blobs safely
cargo-wtcache reap --cas-dir "$CACHE_DIR" --sessions-dir "$SESSIONS_DIR" --dry-run

# 6. Scan a repository for non-portable paths, private IPv4 literals, or tokens
cargo-wtcache leak-check --root .
```

## v0.2.0 Isolation & Fail-Closed Guarantees

`cargo-wtcache wrap` enforces strict fail-closed isolation so concurrent worktrees never poison each other's artifacts:

1. **Streaming SHA-256 input fingerprinting (`FlightKey::from_rustc_args`)**: Parses every `--extern <name>=<path>` and `--extern=<name>=<path>` artifact (including `proc-macro` `.dll`/`.so`/`.dylib` and `.rlib`/`.rmeta`) plus entry `.rs` source files, hashing actual file contents and sorting all normalized digests into the key. Identical content across separate worktrees still shares one key under `--remap-path-prefix`.
2. **Fail-Closed safe bypass in `wrap`**: Skips CAS and Singleflight (while retaining `TokenPool` concurrency limits) and emits an explicit `WTCACHE_TELEMETRY` status whenever a build cannot be safely isolated:
   - `bypass_build_script`: `--crate-name build_script_build` or `build_script_*`
   - `bypass_out_dir`: non-empty `OUT_DIR` environment variable
   - `bypass_unhashable_input`: bare `--extern` without a path, missing/unreadable `--extern` or entry `.rs` file, or missing output spec
3. **Current scope boundary**: Transitive `mod`/`include!` file graphs are not walked yet; crates relying on build-script codegen via `OUT_DIR` fail closed by design.

## Comparison & Benchmark Overview

> Detailed methodology and measured vs analytical disclosures live in [BENCHMARKS.md](./BENCHMARKS.md).

| Layout / Strategy | `.cargo-lock` Contention | Disk Usage (`N` sessions, analytical) | Feature Drift Protection | Clean-Room / Offline Deps |
|---|---|---|---|---|
| Single shared `target/` | High (serialized queue) | `1x` | None | N/A |
| `N` isolated `target/` dirs | None | `Nx` | None | N/A |
| `cargo-wtcache` (6 mechanisms) | Eliminated per-crate via Singleflight | `1x` unique CAS + tiny per-session delta (hard links on same volume) | `workspace-hack` audit + sorted fingerprint key | Zero external deps (`std` only) |

## Frequently Asked Questions (FAQ)

**Q: Why not just point every AI session at the same `CARGO_TARGET_DIR`?**
A: Cargo acquires an exclusive `.cargo-lock` inside `target/`, so concurrent sessions block each other instead of compiling in parallel.

**Q: How does `cargo-wtcache` differ from `sccache`?**
A: `sccache` focuses on compiler-invocation caching and remote object storage. `cargo-wtcache` targets local multi-worktree concurrency hygiene: profile slimming (`agent-test`), `workspace-hack` drift checks, same-volume read-only NTFS/POSIX hard-link materialization, short-TTL session reaping, cross-process Singleflight deduplication, and global dynamic `rustc` token throttling. As of v0.2.0, `wrap` coordinates Singleflight + hard-link CAS using SHA-256 digests of `--extern` artifacts and entry `.rs` files, and fails closed (`bypass_build_script`, `bypass_out_dir`, `bypass_unhashable_input`) when inputs cannot be safely isolated.

**Q: Can one session accidentally corrupt another session's hard-linked artifact?**
A: CAS objects are marked read-only upon insertion and written atomically via temp file + rename. Readers link immutable objects rather than mutating them in place.

**Q: What happens if the CAS directory and session `target/` are on different drives or filesystems?**
A: Hard linking fails across volumes (`EXDEV` / `ERROR_NOT_SAME_DEVICE`). `cargo-wtcache` automatically falls back to an atomic file copy and reports `CopyFallback` so builds stay correct while surfacing that deduplication is inactive.

**Q: Does `cargo-wtcache` contain any hardcoded paths or private dependencies?**
A: No. It uses pure Rust `std`, resolves cache roots portably (`CARGO_WTCACHE_DIR` -> `XDG_CACHE_HOME` -> `LOCALAPPDATA` -> `HOME/.cache`), and ships a built-in `leak-check` command enforced in CI.

## `wtforge` Ecosystem

| Repository | Role |
|---|---|
| `wtforge/win-ops-native` | Zero-popup Windows native operations primitives |
| `wtforge/worktree-pool` | Sub-second warm Git worktree slot pool and PID-reuse-safe reaper |
| `wtforge/cargo-wtcache` | This crate — multi-session Rust worktree build cache coordinator and hardlink CAS |
| `wtforge/agent-swarm` | Single-machine SQLite coordinator, no-self-review gates, and local merge train |
| `wtforge/swarm-ui` | Embeddable 2D real-time swimlane UI shell |

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](./LICENSE-APACHE))
- MIT License ([LICENSE-MIT](./LICENSE-MIT))

at your option.
