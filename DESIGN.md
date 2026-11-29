# veil 设计文档

> 定位：基于 QUIC 的点对点三层隧道（L3 overlay），首个目标平台为 macOS（`utun`）。
> 设计原则：**Workspace 分层 + Trait 抽象 + 自动化门禁（Gate）**。
> AI / 贡献者的编码约束见 [`AGENTS.md`](AGENTS.md)。

---

## 1. 架构总览与 Workspace 分层

项目采用 Cargo Workspace，拆分为 5 个职责单一的 Crate。**核心原则：IO、协议、状态机彻底解耦**，核心转发逻辑不需要 `sudo` 也能在单测中跑通。

```text
veil/
├── Cargo.toml                  # Workspace 定义 + 全局 [workspace.lints]
├── Cargo.lock                  # 提交入库（含二进制产物）
├── rust-toolchain.toml         # 锁定 Rust 版本
├── rustfmt.toml                # 统一格式化规则
├── clippy.toml                 # 函数行数阈值、测试中允许 unwrap 等
├── AGENTS.md                   # AI 开发约束与禁止事项
├── DESIGN.md                   # 本文档
├── justfile                    # 统一门禁入口 (just gate)
├── scripts/
│   └── check_gates.sh          # 文件行数等 clippy 覆盖不到的自定义门禁
└── crates/
    ├── proto/                  # 纯数据结构：握手帧、控制消息、错误码、配置 Schema（无 IO）
    ├── dataplane/              # PacketDevice Trait + macOS utun 实现 + IP 头解析 + 内存 Mock 设备
    ├── transport/              # QUIC (quinn + rustls) 服务端/客户端、mTLS、Datagram 收发、重连退避
    ├── node/                   # 核心引擎：桥接 dataplane 与 transport、路由表、心跳、优雅退出
    └── cli/                    # 二进制入口：server / client / keygen / probe 子命令
```

### 1.1 依赖方向（只允许自上而下）

```text
cli ──► node ──► transport ──► proto
          │                      ▲
          └────► dataplane ──────┘
```

- `proto`：不依赖 `tokio`、`quinn`、任何 IO 库。
- `dataplane` 与 `transport` 互不依赖。
- `node` 是唯一同时认识 `dataplane` 和 `transport` 的地方。
- `cli` 只做参数解析、配置加载、组装与日志初始化。

---

## 2. 核心技术选型与协议设计

### 2.1 依赖选型（生产级、纯 Rust 优先）

| 模块 | 推荐 Crate | 选型理由 |
| --- | --- | --- |
| **异步运行时** | `tokio` (`rt-multi-thread`, `net`, `signal`, `sync`, `time`) | 生态最成熟，配合 `tokio-util` 的 `CancellationToken` 做优雅退出 |
| **传输层** | `quinn` + `rustls` (`ring` / `aws-lc-rs`) | 原生支持 QUIC Datagram（避免 TCP-over-TCP 熔断）与连接迁移，无 OpenSSL 动态库依赖 |
| **证书生成** | `rcgen` | 纯 Rust 生成自签 CA 与终端证书，供 `keygen` 使用 |
| **虚拟网卡** | `tun-rs` 2.8 | 支持 macOS `utun` 异步读写，可配置 IP、子网掩码和 MTU |
| **缓冲区** | `bytes` (`Bytes`, `BytesMut`) | 零拷贝切片传递数据包，避免热路径频繁 `Vec` 分配 |
| **错误处理** | `thiserror`（库层） + `anyhow`（仅限 `cli` 层） | 强制库层显式定义错误枚举，禁止透传模糊错误 |
| **可观测性** | `tracing` + `tracing-subscriber` | 结构化日志，支持按模块/连接 ID 过滤 |
| **配置与 CLI** | `clap` (`derive`) + `serde` + `toml` | 强类型配置校验，启动即失败（Fail-Fast） |

所有依赖版本统一写在根 `Cargo.toml` 的 `[workspace.dependencies]`，子 crate 用 `xxx.workspace = true` 引用。

### 2.2 协议与数据面设计

采用 **Control Stream + Unreliable Datagram** 双通道模式，兼顾低延迟与流量形态接近普通 QUIC/HTTP3。

#### 2.2.1 安全鉴权（mTLS）

- 不使用明文 Token。使用自签 CA 签发服务端证书和客户端证书（`veil keygen` 一键生成）。
- 证书 `SAN`（优先）或 `CN` 绑定设备身份（如 `laptop-01`），TLS 握手阶段即完成双向认证。
- 服务端从对端证书中提取 `device_id`，**以证书身份为准**；握手消息中的 `device_id` 必须与证书一致，否则拒绝。
- 私钥文件权限要求 `0600`，启动时校验，不满足则拒绝启动。

#### 2.2.2 控制面（QUIC 双向流）

- 连接建立后，客户端开启一条双向流，发送 `HandshakeReq { version, device_id, requested_mtu }`。
- 服务端校验身份，返回 `HandshakeResp { assigned_ip, prefix_len, server_ip, effective_mtu, keepalive_secs }`，或错误码。
- 后续心跳（Ping/Pong）与配置下发同样走控制流。
- 控制消息使用长度前缀分帧（`u32` BE 长度 + 消息体），编解码定义在 `proto`，带版本号以便前向兼容；未知版本返回明确错误码而非断连。

#### 2.2.3 数据面（QUIC Datagram）

- 帧格式：`[1 byte FrameType (0x01 = IPPacket)][Raw IPv4/IPv6 Packet]`。未知 FrameType 直接丢弃并计数，不断连。
- **MTU 策略**：
  - `utun` MTU 默认 **`1280`**（IPv6 最小 MTU），为外层 QUIC/UDP/IP 封装留足余量，避免公网分片。
  - ⚠️ quinn 默认 `initial_mtu` 为 1200，此时可发送的最大 Datagram 小于 1280 + 1 字节帧头，会直接返回 `SendDatagramError::TooLarge`。必须在 `TransportConfig` 中显式设置 `initial_mtu`（建议 ~1400，外层 IPv4 1280+1+QUIC 开销 ≈ 1340 左右）并开启 PMTUD；同时握手阶段用 `Connection::max_datagram_size()` 计算 `effective_mtu` 下发，而非硬编码。
  - 超过 `max_datagram_size` 的包丢弃并计数（后续可选：回送 ICMP Packet Too Big / Fragmentation Needed）。
- **macOS `utun` 4 字节协议头**：macOS 内核读写 `utun` 时每个包带 4 字节地址族头（IPv4：`00 00 00 02`，IPv6：`00 00 00 1e`）。
  - 该头部只允许在 `dataplane` 的 utun 实现内部处理，**禁止**泄露到 `node` / `transport`。
  - **实现结论**：`tun-rs` 在 macOS 上默认（`packet_information = false`）自行剥离/补齐该头部，因此 veil 不再重复处理；唯一接触点是 `crates/dataplane/src/utun.rs`，由 `veil probe` 真机冒烟验证。

### 2.3 核心抽象

```rust
// crates/dataplane
// 原生 RPITIT，无 async-trait 依赖；node 以泛型静态分发。
pub trait PacketDevice: Send + Sync + 'static {
    /// 读一个纯 IP 包（已剥离平台头）。
    fn recv_packet(&self) -> impl Future<Output = Result<Bytes, DeviceError>> + Send;
    /// 写一个纯 IP 包（由实现补齐平台头）。
    fn send_packet(&self, packet: Bytes) -> impl Future<Output = Result<(), DeviceError>> + Send;
    fn mtu(&self) -> u16;
}
```

实现：

- `UtunDevice`（macOS，`#[cfg(target_os = "macos")]`）
- `ChannelDevice`（基于 `tokio::sync::mpsc` 的内存设备，测试与 CI 用）

`transport` 侧对等地暴露 `DatagramTunnel`（发送/接收 `Bytes` 帧），`node` 只依赖这两个抽象，从而可以在测试里任意组合。

### 2.4 任务模型与优雅退出

- 顶层持有一个 `CancellationToken`，每条连接派生子 token。
- 每条连接内部用 `JoinSet` 管理 `device→tunnel`、`tunnel→device`、`control` 三个任务；任一任务退出即取消同组其余任务。
- 收到 `SIGINT` / `SIGTERM`：取消根 token → 关闭 QUIC 连接（带 application close code）→ 清理路由 → 销毁 `utun`。清理逻辑放在 guard 的 `Drop` 中兜底，保证异常路径也执行。

---

## 3. 单机闭环验证方案（多平台见 §6.3）

### 3.1 Layer 1：全自动集成测试（无需 `sudo`，CI 可跑）

- 使用 `ChannelDevice` 作为两端网卡。
- 在 `cargo test` 中同时拉起 `Server` 和 `Client`（监听 `127.0.0.1:0`，证书由测试内 `rcgen` 临时生成）。
- 向 Client 的内存网卡注入构造好的 ICMP Echo Request（或 UDP 包），断言 Server 的内存网卡原样收到；再反向回传并断言。
- 额外覆盖：mTLS 拒绝未知 CA、`device_id` 与证书不一致被拒、超 MTU 包被丢弃计数、服务端重启后客户端自动重连。

### 3.2 Layer 2：真实 `utun` 冒烟测试（Mac mini 本地 `sudo`）

- `veil probe` 子命令：创建单个 `utun`（如 `10.10.0.1/24`），在用户态拦截发往 `10.10.0.2` 的 ICMP Echo Request，交换源/目的 IP、改 type 为 Echo Reply、重算 IP 与 ICMP 校验和后写回 `utun`。
- 另一个终端执行 `ping 10.10.0.2`，收到毫秒级回复即证明：`utun` 创建、地址/路由注入、4 字节头处理全部正确。
- 退出后 `ifconfig` / `netstat -rn` 中不应残留该 `utun` 与路由。

### 3.3 Layer 3（可选）：单机双端真实隧道

- 同一台机器跑 server + client，各建一个 `utun`（如 `10.10.0.1` 与 `10.10.0.2`），使用不同路由表/指定源地址 ping，用于验证 utun ↔ QUIC 全链路。由于同机路由会被内核短路，需要 `ping -S` 指定源地址并抓包确认确实经过隧道，仅作为辅助手段。

---

## 4. 开发约束与门禁

见 [`AGENTS.md`](AGENTS.md)。所有改动在声称完成前必须通过 `just gate`。

---

## 4.1 实现要点（与上文的偏差与补充）

- **地址分配**：服务端按 `[[peers]]` 静态表为每个 `device_id` 分配固定地址；身份以客户端证书 SAN 为准。
- **防伪造**：服务端只接受源地址等于该会话分配地址的 IPv4 包（`dropped_spoofed` 计数）；目前隧道内只路由 IPv4。
- **MTU 协商**：`effective_mtu = min(客户端请求, 服务端 tunnel.mtu, max_datagram_size − 1)`，低于 1280 则以 `MtuUnsupported` 拒绝。
- **会话替换**：同一设备重连时新会话替换旧会话（旧连接以 `Replaced` 关闭），不会出现路由残留。
- **心跳**：客户端每 `keepalive_secs` 发 Ping，连续 3 个周期无 Pong 判定断线；服务端 3 个周期收不到 Ping 即关闭会话。QUIC 层另有 5s keepalive 与 30s idle timeout。
- **重连**：指数退避 + ±25% 抖动，握手成功后复位；`IdentityMismatch` / `UnknownDevice` / `UnsupportedVersion` / `MtuUnsupported` 被视为致命错误，直接退出（由 launchd 决定是否重启）。分配不变时复用本地网卡。
- **控制流接收不可取消**：`ControlReceiver::recv` 不是 cancel-safe 的，因此始终在独立循环中运行，只随整个会话一起被丢弃。
- **单机 Layer 3**：server 与 client 同机运行会各自安装 `10.10.0.0/24` 路由（第二条报 `File exists`，属预期），本机流量会被内核短路，因此只用于验证握手/建网卡/清理，不用于验证转发；转发由 Layer 1 测试覆盖。

## 5. 分阶段里程碑（Milestone）

每个阶段一个 PR，均必须通过 `just gate`。

1. **M1：骨架与门禁初始化**
   Workspace、`Cargo.toml` lints、`clippy.toml`、`justfile`、`scripts/check_gates.sh`、`proto` 帧定义与编解码单测（含畸形输入）。
2. **M2：传输层与内存闭环**
   `veil keygen`（自签 mTLS 证书）、`transport`（QUIC 服务端/客户端 + Datagram 通道 + 控制流握手）、`ChannelDevice`，在 `cargo test` 中跑通 3.1 的端到端转发。
3. **M3：macOS `utun` 数据面接入**
   `dataplane` 的 `utun` 封装（IP/路由配置、4 字节头处理），`veil probe` 本地 Ping 冒烟（3.2）。
4. **M4：完整引擎与鲁棒性**
   `node` 层断线指数退避重连（带抖动与上限）、空闲心跳保活、优雅退出（自动清理路由与网卡）、`LaunchDaemon` plist 模板。
5. **M5：Windows（并顺带 Linux）**
   跨平台 `TunDevice`（Wintun）、Windows 私钥 ACL、Windows 服务宿主、三平台 CI（gate + 真实网卡 smoke）。见 §6。

---

## 6. 多平台设计

### 6.1 原则

核心逻辑（`proto` / `transport` 的协议与会话 / `node` 全部）**完全平台无关**；平台差异被压缩到三个「平台边界模块」，其余代码不得出现平台 `cfg`（`scripts/check_gates.sh` 强制）：

| 关注点 | 平台中立接口 | macOS | Windows | Linux |
| --- | --- | --- | --- | --- |
| 虚拟网卡 | `dataplane::TunDevice` / `TunConfig`（`tun/options.rs`） | `utun`（名称须为 `utunN`，`tun-rs` 处理 4 字节头） | Wintun（需 `wintun.dll`，可配 `interface.wintun_dll`） | `/dev/net/tun`，`IFF_NO_PI`，关闭 offload |
| 私钥保护 | `transport::secret_file::{write_secret, check_secret}` | 文件模式 `0600` | `icacls` 设置去继承 DACL（SYSTEM / Administrators / 当前用户），`icacls /save` 读回 SDDL 校验（不依赖 PowerShell）；全部用 SID，不受系统语言影响；无法校验时 fail-closed | 同 macOS |
| 进程宿主 | `cli::platform` + `run::run_role(role, config, CancellationToken)` | launchd（`deploy/*.plist`），SIGTERM | Windows 服务（`veil service install/uninstall`，SCM Stop/Shutdown → 取消令牌），控制台 Ctrl-C/Close | systemd（待补模板），SIGTERM |
| 权限提示 | `dataplane::PRIVILEGE_HINT` | `sudo` | 管理员 / 服务 | `sudo` / `CAP_NET_ADMIN` |

配置层面只有一个平台中立的 `[interface]` 段（`name`、`wintun_dll`），平台专属字段在其他平台上被忽略。

### 6.2 Windows 运行模型

- `veil service install --role server|client -c <config>`：先执行与 `veil check` 相同的校验（配置 + 证书 + 私钥 ACL），再注册 `LocalSystem` 自启动服务（失败 10s 后自动重启，最多 3 次/天），日志写入 `%ProgramData%\veil\veil-<role>.log`。
- 服务命令行为 `veil.exe --log-file … service run --role … --config … --name …`；`service run` 把主线程交给 SCM dispatcher，回调中启动与控制台**完全相同**的 `run_role`。
- 停止服务 → 取消令牌 → 关闭会话 → 销毁 Wintun 适配器（适配器生命周期与进程句柄绑定，进程被强杀也会被系统回收）。

### 6.3 验证

本地只能验证 macOS；Windows / Linux 以 CI 为准（`.github/workflows/ci.yml`）：

1. **gate**（三平台）：fmt、clippy、全部测试（含 QUIC 回环端到端与 Windows ACL 测试）、自定义门禁。
2. **smoke**（三平台，真实网卡，runner 自带 sudo / 管理员）：需 root 的单测；`probe` 真实 ping 往返；server + client 握手、心跳、优雅退出、无残留。Windows 额外覆盖服务安装 → 运行 → 卸载全流程，Wintun 包按固定版本 + SHA-256 拉取。
