[English](./README.md) | 简体中文

# cargo-wtcache

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#许可协议)
[![MSRV: 1.75](https://img.shields.io/badge/MSRV-1.75-orange.svg)](Cargo.toml)

> 零外部依赖的多会话 Rust Worktree 构建缓存协调器，专为并行 AI 编程会话（Claude Code / Codex / Cursor）与多人多工作树协作设计。

- **仓库地址**：[https://github.com/wtforge/cargo-wtcache](https://github.com/wtforge/cargo-wtcache)（*v0.2.0 隔离硬化；`v0.1.0` 已公开发布*）
- **来源**：提炼自 **一龙（Yilong Studio）** 的开源多会话 Rust 构建缓存协调器（by Elon Qian）
- **开源协议**：`MIT OR Apache-2.0`
- **最低 Rust 版本**：`1.75+`（`edition = "2021"`，零外部依赖）
- **生态归属**：**`wtforge`** 开源工程工具套件成员仓

## 为什么需要 `cargo-wtcache`？

当多个 AI 编程会话或多人多个 `git worktree` 并发编译大型 Rust Monorepo 时，默认 Cargo 策略会陷入两难：

1. **共用一个 `target/`**：所有会话卡死在 `.cargo-lock` 上排队。
2. **每个工作树独立 `target/`**：`N` 个会话复制 `N` 份依赖产物，磁盘迅速爆满。
3. **Feature 分裂**：不同 `-p crate --features ...` 组合打碎缓存复用。
4. **`incremental/` 与大 PDB 膨胀**：高频测试循环产生巨量写入放大与符号文件。
5. **`N x P` 并发风暴**：`N` 个并发会话同时拉起 `P` 个 `rustc`，打满内存与磁盘 IO。

## 六大核心机制

| 序号 | 机制 | 模块 | 解决的问题 |
|---|---|---|---|
| 1 | `workspace-hack` 底座统一审计 | `src/profile_guard.rs` | 检测跨成员 feature 分裂与 `hakari` 接入覆盖率。 |
| 2 | `[profile.agent-test]` 瘦身配置 | `src/profile_guard.rs` | 生成/校验 `inherits = "test"`、`incremental = false`、`debug = 0` 或 `"line-tables-only"` 及 `lld-link`/`rust-lld`。 |
| 3 | 只读 CAS 硬链接物化 | `src/hardlink_cas.rs` | 在可扩展的 `CasBackend` trait（`get`/`put`/`has_batch`/`bloom_hint`/`etag_sync`）后按 SHA-256 仅存储一份只读产物，通过 NTFS/POSIX 硬链接零拷贝投放到各会话 `target/`（跨卷自动回退原子拷贝）。 |
| 4 | 短 TTL 自动回收 | `src/ttl_reaper.rs` | 安全清理过期会话 `target/` 与无引用 CAS 对象，自动跳过持有活跃 PID 锁与宽限期内的写入。 |
| 5 | Crate 级 Singleflight 去重 | `src/singleflight.rs` | 相同指纹并发请求通过原子锁文件合并，仅 leader 执行一次，并在 leader 崩溃/超时后自动接管避免死锁。 |
| 6 | 全局动态 `rustc` 令牌池 | `src/token_pool.rs` | 按 CPU 与可用内存动态计算并发令牌上限，通过 RAII 文件槽位防止多会话打爆整机。 |

## 快速上手

```bash
# 零外部依赖构建
cargo build --release

# 1. 审计工作区 feature 分裂、agent-test 配置与链接器
cargo-wtcache audit-profile --workspace /path/to/monorepo

# 2. 打印或生成瘦身配置与链接器模板
cargo-wtcache init-profile --debug-mode none --linker lld

# 3. 写入并硬链接物化只读 CAS 产物
cargo-wtcache cas put --cas-dir "$CACHE_DIR" --key my-crate-fp --file path/to/libfoo.rlib --crate foo --profile agent-test
cargo-wtcache cas get --cas-dir "$CACHE_DIR" --key my-crate-fp --out target/agent-test/deps/libfoo.rlib
cargo-wtcache cas stat --cas-dir "$CACHE_DIR"

# 4. 通过跨进程 Singleflight + 动态令牌池执行命令
cargo-wtcache flight run --state-dir "$CACHE_DIR" --key my-crate-fp -- rustc --version

# 5. 演练清理过期会话与孤儿 CAS 对象
cargo-wtcache reap --cas-dir "$CACHE_DIR" --sessions-dir "$SESSIONS_DIR" --dry-run

# 6. Clean-Room 卫生与凭据/私有路径扫描
cargo-wtcache leak-check --root .
```

## v0.2.0 隔离硬化与 Fail-Closed 安全保障

`cargo-wtcache wrap` 内置严格的 Fail-Closed 隔离策略，防止并行工作树相互污染缓存：

1. **`--extern` 与入口 `.rs` 内容 SHA-256 入键（`FlightKey::from_rustc_args`）**：解析全部 `--extern <name>=<path>` 与 `--extern=<name>=<path>` 产物（覆盖 `proc-macro` `.dll`/`.so`/`.dylib` 与 `.rlib`/`.rmeta`）及入口 `.rs` 源码文件，流式计算内容 SHA-256 并排序纳入指纹键；配合 `--remap-path-prefix`，跨工作树输入一致时仍可命中同一缓存键。
2. **Fail-Closed 安全旁路**：遇到以下场景自动跳过 CAS 与 Singleflight（仍受 `TokenPool` 并发限流保护），并在 `WTCACHE_TELEMETRY` 输出明确状态：
   - `bypass_build_script`：`--crate-name build_script_build` 或 `build_script_*`
   - `bypass_out_dir`：`OUT_DIR` 环境变量非空
   - `bypass_unhashable_input`：缺失路径的裸 `--extern`、`--extern` 或入口 `.rs` 文件缺失/不可读，或无法解析输出目标
3. **当前边界说明**：暂不遍历传递性 `mod`/`include!` 文件依赖图；依赖 `OUT_DIR` 生成代码的 crate 按设计安全旁路。

## 常见真实提问（FAQ）

**Q：直接把所有 AI 会话的 `CARGO_TARGET_DIR` 指向同一个目录不行吗？**
A：不行。Cargo 会在 `target/` 上加独占 `.cargo-lock`，多会话会完全串行阻塞，并发加速归零。

**Q：`cargo-wtcache` 和 `sccache` 有什么区别？**
A：`sccache` 专注于编译器调用级缓存与远端对象存储；`cargo-wtcache` 专注解决本机多 worktree 并发协作的六大痛点（瘦身 profile、`workspace-hack` 防分裂、同卷只读硬链接零拷贝、短 TTL 回收、Singleflight 防重复编译与动态并发令牌池）。v0.2.0 的 `wrap` 基于 `--extern` 与入口 `.rs` SHA-256 指纹协同 Singleflight 与硬链接 CAS，并在 `build.rs`、`OUT_DIR` 或不可哈希输入场景下 Fail-Closed 安全旁路。

**Q：一个会话会不小心改坏另一个会话硬链接过去的产物吗？**
A：写入 CAS 时先写唯一临时文件再原子 rename，并立即设为只读属性；各会话通过硬链接共享不可变只读对象。

**Q：如果 CAS 目录和会话 `target/` 不在同一个盘符或文件系统怎么办？**
A：跨卷硬链接会返回 `EXDEV` / `ERROR_NOT_SAME_DEVICE`，此时会自动降级为原子文件拷贝并返回 `CopyFallback`，确保构建正确同时暴露未生效的去重状态。

**Q：源码里有没有硬编码任何私有路径、内网 IP 或私仓依赖？**
A：完全没有。项目为纯 Rust `std` 实现，零外部依赖，默认缓存路径按 `CARGO_WTCACHE_DIR` → `XDG_CACHE_HOME` → `LOCALAPPDATA` → `HOME/.cache` 动态解析，并内置 `leak-check` 门禁在 CI 中强制校验。

## 基准与实测方法

完整实测基线与多会话磁盘扩展分析见 [BENCHMARKS.md](./BENCHMARKS.md)。

## `wtforge` 生态

| 仓库 | 定位 |
|---|---|
| `wtforge/win-ops-native` | 零弹窗 Windows 原生运维原语库 |
| `wtforge/worktree-pool` | 亚秒级 Git worktree 暖槽池与防 PID 复用回收器 |
| `wtforge/cargo-wtcache` | 本仓 — 多会话 Rust worktree 构建缓存协调器与硬链接 CAS |
| `wtforge/agent-swarm` | 单机内置 SQLite 协调器、禁自审互审门禁与本地合并列车 |
| `wtforge/swarm-ui` | 可嵌入 2D 实时泳道作战室 UI 壳 |

## 许可协议

本项目采用双许可发布，你可任选其一：

- Apache License, Version 2.0（[LICENSE-APACHE](./LICENSE-APACHE)）
- MIT License（[LICENSE-MIT](./LICENSE-MIT)）
