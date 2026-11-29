# AGENTS.md — AI / 贡献者开发约束

本文件是硬性规则，不是建议。架构背景见 [`DESIGN.md`](DESIGN.md)。

## 0. 工作方式

- 一次只做一个 Milestone（见 `DESIGN.md` §5），不要一次性生成整个项目。
- 声称"任务完成"或提交前，**必须运行 `just gate` 且全部通过**，并在汇报中附上结果。门禁失败时如实报告，不得绕过。
- 禁止通过修改 lint 配置、`#[allow(...)]`、删除测试或调高阈值来让门禁变绿。确需 `allow` 时必须是**局部**的，并在同一行或上一行写明理由。
- 新增依赖必须加到根 `Cargo.toml` 的 `[workspace.dependencies]`，并说明为什么需要它。

## 1. 架构约束

- **严格分层**（依赖只能自上而下：`cli → node → {transport, dataplane} → proto`）：
  - `proto` 禁止依赖 `tokio`、`quinn` 或任何 IO/网络库。
  - `transport` 禁止感知 `utun` 或 `dataplane`。
  - `dataplane` 禁止感知 QUIC 或 `transport`。
  - `cli` 只做参数解析、配置加载与组装，禁止包含业务逻辑。
- macOS `utun` 的 4 字节地址族头只能出现在 `dataplane` 的 utun 实现内部。
- 平台相关代码必须用 `#[cfg(target_os = "macos")]` 隔离，其他平台要能编译通过（可返回 `Unsupported` 错误）。

## 2. 代码约束

- **文件体积**：单个 `.rs` 文件非测试代码不得超过 **350 行**。超限必须拆分模块。测试优先放在单独的 `tests.rs` 子模块或 `tests/` 目录中。
- **函数体积**：单个函数不得超过 **60 行**（由 `clippy::too_many_lines` + `clippy.toml` 强制）。
- **零容忍 Panic**：生产代码（非 `#[cfg(test)]`）严禁 `.unwrap()`、`.expect()`、`panic!()`、`todo!()`、`unimplemented!()`、`unreachable!()`（除非有不变量注释）、数组越界索引（优先 `.get()`）。
- **错误处理**：库 crate 使用 `thiserror` 定义明确的错误枚举；`anyhow` 仅允许出现在 `cli`。
- **热路径**（数据面转发循环）：
  - 禁止 `format!()`、禁止无意义的 `.clone()`（`Bytes::clone` 是引用计数，可接受）。
  - 禁止在 `info!` 及以上级别打印逐包日志，逐包日志只允许 `trace!`。
  - 包缓冲使用 `bytes::{Bytes, BytesMut}`，避免逐包 `Vec` 分配。
- **并发与资源安全**：
  - 所有 `tokio::spawn` 必须绑定 `CancellationToken` 或放入 `JoinSet`，禁止孤儿任务。
  - `Mutex` / `RwLock` 严禁跨 `.await` 持有（`clippy::await_holding_lock` 已开启）。
  - 有界 channel 优先；如用无界 channel 必须注释说明为何不会无限增长。
- **unsafe**：workspace 级 `deny`。仅允许在 `dataplane` 的 FFI 边界局部 `#[allow(unsafe_code)]`，且每个 `unsafe` 块前必须有 `// SAFETY:` 注释（`clippy::undocumented_unsafe_blocks` 强制）。
- **日志**：禁止 `println!` / `eprintln!` / `dbg!`，统一用 `tracing`；仅 `cli` 中面向用户的输出（如 `keygen` 结果）可局部 allow。
- **密钥材料**：私钥、证书路径不得打印到 `info!` 以上日志；私钥内容永远不得打印。

## 3. 测试要求

- `proto` 的每个编解码函数必须有往返测试与畸形输入测试（截断、长度越界、未知类型）。
- 网络相关测试只绑定 `127.0.0.1:0`，禁止固定端口。
- 需要 `sudo` 的测试必须 `#[ignore]` 并在文档注释中说明运行方式，`cargo test --workspace` 必须无需 root 即可全绿。
- 测试中允许 `unwrap` / `expect`（`clippy.toml` 已配置）。

## 4. 静态检查配置

### 4.1 根 `Cargo.toml`

```toml
[workspace.lints.rust]
unsafe_code = "deny" # 仅允许在 dataplane/utun 的 FFI 边界局部 allow 并附 SAFETY 注释
missing_debug_implementations = "warn"
rust_2018_idioms = { level = "warn", priority = -1 }

[workspace.lints.clippy]
all = { level = "deny", priority = -1 }
pedantic = { level = "warn", priority = -1 }
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
todo = "deny"
unimplemented = "deny"
dbg_macro = "deny"
print_stdout = "deny"   # 强制走 tracing，仅 cli 局部 allow
print_stderr = "deny"
undocumented_unsafe_blocks = "deny"
```

每个子 crate 的 `Cargo.toml` 必须包含：

```toml
[lints]
workspace = true
```

### 4.2 `clippy.toml`

```toml
too-many-lines-threshold = 60
allow-unwrap-in-tests = true
allow-expect-in-tests = true
allow-panic-in-tests = true
allow-dbg-in-tests = true
```

## 5. 门禁

```makefile
gate:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    ./scripts/check_gates.sh
```

`scripts/check_gates.sh` 负责 clippy 覆盖不到的检查：

1. `crates/` 下每个 `.rs` 文件的非测试代码（第一个 `#[cfg(test)]` 之前的部分）不超过 350 行。
2. 子 crate 的依赖方向符合 §1（检查各 `Cargo.toml` 的 `[dependencies]`，例如 `proto` 中不得出现 `tokio`）。
3. 每个子 crate 的 `Cargo.toml` 都声明了 `[lints] workspace = true`。
