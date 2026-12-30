# Benchmarks & Reproducible Methodology

`cargo-wtcache` keeps **measured local numbers** strictly separated from **analytical scaling estimates**. No synthetic or unverified production claims are presented as measurements.

## 1. Measured Self-Host Baseline (Zero-Dependency Crate)

Measured on a Windows x86_64 host (`rustc 1.97.0`, `cargo 1.97.0`, `CARGO_INCREMENTAL=0`, isolated `CARGO_TARGET_DIR`):

| Step | Command | Measured Wall Time | Outcome |
|---|---|---|---|
| Clippy lint | `cargo clippy --all-targets -- -D warnings` | `22.60s` (`24.29s` wall) | 0 warnings |
| Full tests (`agent-test` profile) | `cargo test --profile agent-test` | `25.76s` compile, `0.31s` unit + `1.25s` E2E run | 15/15 passed (11 unit + 4 E2E; `opt-level=0`, `debug=0`, `incremental=false`) |
| Clean-room build (`dev` profile) | `cargo run -- leak-check --root .` | `16.18s` compile (`21.78s` wall) | `clean (scanned 17 files, excluding untracked Cargo.lock)` |
| Warm rerun (`dev` profile) | `cargo run -- audit-profile --workspace .` | `0.02s` build (`5.00s` wall) | `score=45/100` (flags missing workspace-hack & linker as expected) |

> Caveat: `cargo-wtcache` itself has zero external dependencies, so single-crate compile time does **not** represent a 500-crate workspace. Always benchmark on your own target repository before quoting speedup ratios.

## 2. Analytical Multi-Session Disk Scaling (Same Volume)

When `N` worktrees materialize the exact same read-only CAS artifact set of unique size `S` bytes plus per-session changed crate delta `Δ_i`:

| Strategy | Total Physical Disk Bytes | Exclusive `.cargo-lock` Blocking |
|---|---|---|
| Single shared `target/` | `≈ S + max(Δ_i)` | Yes — all `N` sessions serialize |
| `N` isolated `target/` dirs | `≈ N × S + Σ Δ_i` | No |
| `cargo-wtcache` hard-link CAS (same volume) | `≈ S + Σ Δ_i` | No — identical crates coalesce via Singleflight |
| `cargo-wtcache` copy fallback (cross volume) | `≈ N × S + Σ Δ_i` (`CopyFallback` reported) | No |

Physical savings require the CAS directory and every session `target/` directory to reside on the same NTFS volume or POSIX filesystem.

## 3. How to Measure on Your Monorepo

1. Record baseline cold and warm build timings across `N` concurrent worktrees:
   - Run `cargo test --no-run -p <pkg>` simultaneously in `N` worktrees with default `target/` layout.
   - Measure total disk footprint with `du -sh` (Linux/macOS) or directory size summation (Windows).
2. Enable `cargo-wtcache init-profile --debug-mode none --linker lld` and run `cargo-wtcache audit-profile --workspace .`.
3. Put identical compiled dependency artifacts into a same-volume CAS root with `cargo-wtcache cas put`, materialize into `N` session targets with `cargo-wtcache cas get`, and verify link count / physical bytes via `cargo-wtcache cas stat`.
4. Run concurrent invocations through `cargo-wtcache flight run --state-dir <dir> --key <key> -- <cmd>` and confirm the leader executes `<cmd>` exactly once while followers coalesce without spawning duplicate processes.

## 4. E2E Verification Suite

The integration test `tests/e2e_hardlink_singleflight.rs` verifies:
- Real NTFS/POSIX hard-link deduplication (`unique_bytes < logical_bytes`, matching file identity)
- Read-only protection on materialized CAS objects
- Multi-thread / multi-process Singleflight coalescing (exact invocation count = 1)
- Global token pool ceiling enforcement and RAII permit release
- Short-TTL reaper safety against active PID-locked sessions
- Clean-room zero-leak scan and GEO branding / bilingual contract across the entire crate tree
