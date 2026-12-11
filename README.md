# ShardVeil

[![CI](https://github.com/m9rco/shardveil/actions/workflows/ci.yml/badge.svg)](https://github.com/m9rco/shardveil/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/Docs-GitHub%20Pages-06b6d4?logo=vitepress)](https://m9rco.github.io/shardveil/)
![Rust](https://img.shields.io/badge/Rust-2024%20Edition-orange?logo=rust)
![macOS](https://img.shields.io/badge/macOS-Apple%20Silicon%20%7C%20Intel-333333?logo=apple)
![Linux](https://img.shields.io/badge/Linux-x86__64%20%7C%20ARM64-333333?logo=linux)
![Windows](https://img.shields.io/badge/Windows-x86__64%20%7C%20ARM64-333333?logo=windows)
![License](https://img.shields.io/badge/License-MIT-blue)

基于 Rust 实现的**零知识端到端（E2E）S3 隐蔽加密通信协议、自建 S3 协议中继服务端与点对点消息/文件/TCP 隧道工具**。

ShardVeil 延续 [tmux-link](https://github.com/m9rco/tmux-link) 与 [Redlander](https://github.com/m9rco/redlander) 的零知识中继理念，将传统长连接中继替换为**标准 S3 对象存储接口**：两端仅通过标准 AWS SigV4 HTTP 请求与任意 S3 桶交互（支持自建 `shardveil-s3`，亦原生兼容 AWS S3、Cloudflare R2、MinIO、阿里云 OSS、腾讯云 COS），每次通信向指定桶发出**固定数量的 `N - 1` 个等长伪装分片（默认 8 真 + 4 诱饵 = 12 分片）**，再以 **五魔术头原子指针 `.idex`** 通过 S3 条件写（CAS）原子提交，在**隐蔽性、抗截获安全性与传输性能**之间取得均衡。

```text
Peer A (shardveil)                    Zero-Knowledge S3 Relay (shardveil-s3 / AWS S3 / R2 / MinIO)      Peer B (shardveil)
┌──────────────────────────────────┐  ┌──────────────────────────────────────────────────────────────┐  ┌──────────────────────────────────┐
│ 1. U5SV1 双层 AEAD + Ed25519 签名  │  │ 完整 S3 REST + AWS SigV4 接口（零知识，不持有任何通信密钥）     │  │ 1. 读取 .idex（平滑兼容五魔术头）   │
│ 2. AONT 全有或全无变换 (BLAKE3)    │  │                                                              │  │ 2. 校验防回滚哈希链 + 派生调度密钥   │
│ 3. 混合组装字典 (Codebook) 伪装    │──┼─► 固定 N-1=12 个等长分片（8 真 + 4 诱饵，乱序限速并发上传）      ├─►│ 3. 乱序限速并发拉取（含诱饵掩护读） │
│ 4. 条带交错 + 8真4诱饵分片合成      │  │   ├── assets/chunks/a3f0/chunk-91c2...dat                    │  │ 4. 校验诱饵完整性 + 反解字典与条带   │
│ 5. 并发抖动限速 + .idex CAS 原子写 │  │   ├── telemetry/v2/batches/7e11/part-...bin   (×12 = N-1)    │  │ 5. AONT 逆变换（缺任一真片即全毁）   │
└──────────────────────────────────┘  │   └── <ns>/.idex  [U5SV1|IDEX1|IDX5A|SV5MP|U5S2C] (CAS 原子) │  │ 6. U5SV1 双层 AEAD 拆封 + 验签    │
                                      └──────────────────────────────────────────────────────────────┘  └──────────────────────────────────┘
```

## 核心特性

- **内层双层认证加密（`U5SV1`）**：
  - 每次发信生成全新临时 `X25519` 密钥（前向安全），叠加静态双向 `X25519` 与可选后量子混合 `PSK`，经 `HKDF-SHA256` 派生两套完全独立的密钥与 Nonce。
  - **Layer 1（内层 AEAD）**：`AES-256-GCM` 加密内层帧（隐藏发件人 `Ed25519` 公钥、内层签名、时间戳、透明 DEFLATE 压缩与随机填充）。
  - **Layer 2（外层 AEAD）**：`ChaCha20-Poly1305` 对 Layer 1 密文与 `U5SV1` 76 字节头再做一次独立认证加密；纵使单一算法族受损，双层加密仍守住机密性与完整性。
- **AONT 全有或全无变换（防中间人截获）**：
  - 基于 `BLAKE3` XOF + 全量密文摘要掩码 `T = K_pkg XOR BLAKE3(C)`，将整个 `U5SV1` 密文包转换为全有或全无包。
  - 中间人或恶意 S3 节点哪怕截获 8 个真分片中的 7 个（87.5%），甚至仅丢失或篡改任意 1 比特，都无法恢复包密钥 `K_pkg`，**无法解出 `U5SV1` 头部或任何明文/密文比特**。
- **混合组装字典（Codebook）+ 条带交错 + 8 真 4 诱饵（固定 `N - 1` 分片）**：
  - **默认内置字典**：开箱即用，内置拟真 S3 对象路径前缀/文件名/MIME 扩展词典、8 种容器伪装头与 16 张经严格双射校验的 256 字节 S-Box 置换页；同时支持 `shardveil codebook generate` 生成和加载自定义 JSON 字典。
  - **条带交错（Stripe Interleaving）**：每轮以密钥驱动 Fisher-Yates 置换将 64B 条带交错打散写入 8 个真分片，阻断连续字节特征。
  - **8 真 4 诱饵固定 `N - 1 = 12` 分片**：无论消息大小，每次提交固定向桶内写入 `N - 1 = 12` 个字节长度完全一致、容器结构与熵特征不可区分的分片对象（8 真 + 4 诱饵，连同 1 个 `.idex` 共 `N = 13` 对象）；默认开启**诱饵掩护读（Cover Read）**并校验诱饵完整性，既对抗 S3 访问日志侧信道，又可即时察觉主动篡改。
- **五魔术头原子指针 `.idex` 与平滑兼容**：
  - 全部 `N - 1` 分片落盘并经过提交静默抖动后，才通过 S3 条件写（`If-Match` / `If-None-Match`）原子更新 `.idex` 指针，天然无锁 CAS、无半成品可见。
  - 统一支持五种 5 字节魔术头并实现无痛跨版本平滑升级与防回滚哈希链（`prev_idex_hash`）：
    - `U5SV1`：标准 v1 原子指针
    - `IDEX1`：轻量旧版兼容格式
    - `IDX5A`：拟真遥测/分析索引伪装头（带 AAD 认证伪装前缀）
    - `SV5MP`：多指针滑动窗口环形索引（保留最近 8 个 epoch，高速隧道/流式不丢帧）
    - `U5S2C`：前向兼容可扩展 TLV 指针（老版本平滑跳过非关键未知 TLV，安全拒绝未知关键 TLV）
- **Reed-Solomon GF(2⁸) 可选纠删码冗余 + 多云多桶横向分片路由**：
  - 通过 `--rs-parity P` 为 8 个真分片生成 `P` 个等长 GF(2⁸) 校验片（如 `8 真 + 4 RS + 4 诱饵 = 16` 或固定 12 片 `6 真 + 2 RS + 4 诱饵`），兼顾超高丢包自愈与 AONT `< K` 零泄露下界。
  - 通过 `shardveil channel add-bucket` 挂载多家云厂商 S3 桶（AWS S3 / Cloudflare R2 / MinIO / 自建 `shardveil-s3`），默认 `keyed-spread` 角色均衡密钥路由 + `.idex` 跨云镜像，实现**单云沦陷零泄露、整云宕机无损自愈**。
- **可控并发延迟引擎（隐蔽 / 安全 / 性能三档预设）**：
  - 内置 `stealth`、`balanced`（默认）、`performance` 三档调度配置：通过有界并发信号量（2/4/6）、加密乱序派发、分片间抖动延迟、提交静默窗口与自适应退避轮询，消除突发并发指纹，同时保持可观吞吐。
- **完整落地 S3 协议接口（服务端 `shardveil-s3` + 客户端 `S3Client`）**：
  - 完整实现 AWS Signature Version 4（Authorization 头 + 预签名 Query URL + 时钟偏移与 Payload SHA-256 校验）、Path-Style 与 Virtual-Host-Style 路由。
  - 完整支持 Bucket CRUD、`PutObject`（含 `If-Match`/`If-None-Match` 原子 CAS）、`GetObject`（含 `Range` 字节范围与 `304 Not Modified`）、`HeadObject`、`CopyObject`、`DeleteObject`、`DeleteObjects` 批量 XML 删除、`ListObjectsV2` / `ListObjects` v1，以及完整的 **Multipart Upload** 生命周期（Initiate / UploadPart / ListParts / Complete / Abort）。
  - 支持持久化原子重命名文件引擎（`FsStore`）、纯内存零落盘无痕模式（`--ephemeral`）及过期分片自动 TTL 清理（`--ttl-secs`）。

## 快速开始

### 1. 多平台预编译安装（Windows / macOS / Linux，全平台 CI 自动构建）

每个平台发布包均同时包含 **`shardveil`**（端到端加密消息 / 文件 / TCP 隧道客户端）与 **`shardveil-s3`**（零知识 S3 协议中继服务端）两个二进制文件，由 GitHub Actions CI 自动构建并附带 `SHA256SUMS` 校验：

| 平台 | 目标架构 Target | 发布包文件名 |
| --- | --- | --- |
| **macOS (Apple Silicon)** | `aarch64-apple-darwin` | `shardveil-macos-aarch64.tar.gz` |
| **macOS (Intel)** | `x86_64-apple-darwin` | `shardveil-macos-x86_64.tar.gz` |
| **Linux (x86_64 glibc)** | `x86_64-unknown-linux-gnu` | `shardveil-linux-x86_64.tar.gz` |
| **Linux (x86_64 静态 musl)** | `x86_64-unknown-linux-musl` | `shardveil-linux-x86_64-musl.tar.gz` |
| **Linux (ARM64 glibc)** | `aarch64-unknown-linux-gnu` | `shardveil-linux-aarch64.tar.gz` |
| **Linux (ARM64 静态 musl)** | `aarch64-unknown-linux-musl` | `shardveil-linux-aarch64-musl.tar.gz` |
| **Windows (x86_64 MSVC)** | `x86_64-pc-windows-msvc` | `shardveil-windows-x86_64.zip` |
| **Windows (ARM64 MSVC)** | `aarch64-pc-windows-msvc` | `shardveil-windows-aarch64.zip` |

**macOS / Linux 一键安装（自动识别架构与 glibc/musl，含 SHA-256 校验，默认写入 bash/zsh/fish 补全）**：

```sh
curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh
# 仅安装客户端或仅安装 S3 服务端：--role agent / --role s3；强制静态包：--libc musl；跳过补全：--no-completions
```

**Windows（PowerShell，自动识别 x86_64 / ARM64，含 SHA-256 校验，默认写入 PowerShell 补全）**：

```powershell
irm https://github.com/m9rco/shardveil/releases/latest/download/install.ps1 | iex
# 离线或自定义参数：.\install.ps1 -Role both|agent|s3 [-NoCompletions]
```

**从源码构建**：

```sh
cargo build --release --bins
# 生成：
#   ./target/release/shardveil-s3(.exe)   (零知识 S3 协议中继服务端)
#   ./target/release/shardveil(.exe)      (端到端加密消息 / 文件 / TCP 隧道客户端与守护进程)
```

> 后台常驻服务支持全平台一键生成：`shardveil install-service ops`（macOS 自动生成 LaunchAgent `.plist`，Linux 生成 `systemd --user` 单元，Windows 生成 WinSW `.xml` 与 `schtasks` 命令）。

### 2. 启动自建零知识 S3 中继服务端（或直接使用现有 AWS S3 / R2 / MinIO）

```sh
./target/release/shardveil-s3 \
  --listen 127.0.0.1:9000 \
  --access-key AKIA_SHARDVEIL \
  --secret-key your-strong-s3-secret \
  --bucket telemetry-prod \
  --data-dir ./s3-data \
  --ttl-secs 86400
```

如需纯内存零痕迹运行，可替换为 `--ephemeral`；公网部署请参考 `deploy/nginx-shardveil-s3.conf` 与 `deploy/shardveil-s3.service` 挂载 TLS。

### 3. 双端初始化身份并完成配对（支持 `shardveil://` 链接）

**节点 A（Alice）**：

```sh
shardveil init
# 记录输出中的 Fingerprint (SHA256:...) 与 Public Line (shardveil-v1 ...)
```

**节点 B（Bob）**：

```sh
shardveil init
# 双方交换 Public Line 并核对 SHA256 指纹后添加频道：
shardveil channel add ops \
  --endpoint http://127.0.0.1:9000 \
  --bucket telemetry-prod \
  --access-key AKIA_SHARDVEIL \
  --secret-key your-strong-s3-secret \
  --namespace edge/v2 \
  --peer "shardveil-v1 <ALICE_PUBLIC_B64>" \
  --pin "SHA256:<ALICE_PIN>" \
  --psk "optional-post-quantum-psk" \
  --pacing balanced

# 也可以导出配对 URI 供对端一键导入：
shardveil channel uri ops
# 对端执行：shardveil channel add ops --uri "shardveil://channel?..." --access-key ... --secret-key ...
```

### 4. 发送与接收 E2E 加密消息、文件与查看 `.idex` 状态

```sh
# 节点 A 发送文本（自动执行 U5SV1 -> AONT -> 内置 Codebook -> 8真4诱饵 N-1=12分片 -> 并发抖动上传 -> .idex CAS）
shardveil send ops "hello covert s3 world"

# 指定不同五魔术头实现平滑迁移（IDEX1 / U5SV1 / IDX5A / SV5MP / U5S2C）
shardveil send ops "upgrading pointer header smoothly" --magic U5S2C --note "rollout-v2"

# 发送加密文件（内置 BLAKE3 完整性校验）
shardveil send ops --file ./secret-report.tar.gz

# 节点 B 接收或后台持续监听
shardveil recv ops --out-dir ./received
shardveil watch ops --out-dir ./received

# 查验远端 .idex 原子指针与 8+4 分片元数据
shardveil inspect ops
```

### 5. 端到端加密 TCP-over-S3 隐蔽隧道（仿 `tmux-link` / `redlander`）

无需开放任何入站端口，直接将任意 TCP 服务（如本机 SSH `127.0.0.1:22` 或内部 API）穿透 S3 桶转发：

```sh
# 远端/内网出口主机
shardveil tunnel-server ops --target 127.0.0.1:22 --pacing performance

# 本地入口主机
shardveil tunnel-client ops --listen 127.0.0.1:10022 --pacing performance

# 现在可通过全链路 U5SV1+AONT+S3 分片隧道连接 SSH：
ssh -p 10022 user@127.0.0.1
```

### 6. 自定义字典与性能基准测试

```sh
# 查看内置默认字典信息 / 导出 / 生成自定义双射字典
shardveil codebook info
shardveil codebook generate --name team-dict-2026 --out ./custom-codebook.json

# 运行 live 加密 + S3 分片往返延迟基准（对比 performance / balanced / stealth）
shardveil bench ops --size 4096 --rounds 5 --pacing balanced
```

## 文档站与协议规范

- **在线文档站（GitHub Pages / VitePress + Teek）**：https://m9rco.github.io/shardveil/
- 快速开始与一键安装：[docs/QUICKSTART.md](docs/QUICKSTART.md)
- 系统架构与威胁模型：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 字节级协议与 S3 接口规范：[docs/PROTOCOL.md](docs/PROTOCOL.md)
- Reed-Solomon 纠删码与多云横向分片路由：[docs/REED_SOLOMON_AND_MULTIBUCKET.md](docs/REED_SOLOMON_AND_MULTIBUCKET.md)
- `shardveil-s3` 零知识中继服务端手册：[docs/S3_SERVER.md](docs/S3_SERVER.md)
- CLI 命令参考与 Shell Completion：[docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md)

## 开发与测试

```sh
# 格式化、严格 Clippy 与全量单元/集成测试（含完整 S3 REST API 合规测试与协议安全测试）
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 真实多进程端到端集成测试（自建 shardveil-s3 + 双节点消息/文件/五魔术头切换/自定义字典/TCP 隧道/篡改拒收）
./scripts/test-e2e.sh
```

## 路线图

- [x] `U5SV1` 双层认证加密（`AES-256-GCM` + `ChaCha20-Poly1305` + `Ed25519` + 临时 `X25519` + 可选 `PSK`）
- [x] `AONT` 全有或全无变换（`BLAKE3` XOF）抗中间人截获与部分分片攻击
- [x] 混合组装字典（内置默认 16 页双射字典 + 自定义 JSON 字典）+ 条带交错 + 8 真 4 诱饵（固定 `N - 1 = 12` 分片）
- [x] 五魔术头原子指针 `.idex`（`U5SV1` / `IDEX1` / `IDX5A` / `SV5MP` / `U5S2C`）与平滑兼容、防回滚链及 S3 CAS 原子提交
- [x] 完整 S3 协议服务端 `shardveil-s3`（SigV4、预签名、Multipart、Range、BatchDelete、Conditional CAS、TTL 清理）
- [x] 可控并发延迟引擎（`stealth` / `balanced` / `performance`）与全双工 TCP-over-S3 隧道
- [x] 一键安装脚本 + 默认内置 Bash/Zsh/Fish/PowerShell 自动补全（`shardveil` 与 `shardveil-s3`）
- [x] Reed-Solomon GF(2⁸) 可选冗余模式（面向超高丢包与主动篡改自愈）
- [x] 多桶横向分片路由（将真实/RS/诱饵分片均衡分散至多家云厂商 S3 桶 + `.idex` 跨云镜像容灾）
- [x] VitePress + Teek 在线文档站（自动同步 `docs/` + GitHub Pages 自动发布）
- [ ] iOS / macOS 原生伴侣端集成

## License

MIT
