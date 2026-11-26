# zkswss 常用命令速查

> 均在仓库根目录 `E:\code\zkswss` 执行（除非标注子目录）。

## 项目结构

| 成员 | 类型 | 说明 |
|---|---|---|
| `zks-proto` | lib | 协议帧定义（Connect/Data/DnsQuery…） |
| `zks-client-cli` | bin `zks-core` | 本地代理内核（HTTP/SOCKS5 + WSS 隧道） |
| `zks-worker` | cdylib (wasm) | Cloudflare Worker 服务端，**只能用 wrangler/wasm 工具链构建**，不参与普通 `cargo build` |

## 编译

```bash
# 客户端 CLI（release，产物 target/release/zks-core.exe）
cargo build --release -p zks-client-cli

# 仅协议库
cargo build -p zks-proto

# 快速语法/类型检查（不产出二进制）
cargo check -p zks-client-cli

cd zks-clinet-gui --> 它采用vs2026可视化点鼠标而编译最简单
```

## 测试

```bash
# 全 workspace 测试（zks-worker 会编译但基本无测试）
cargo test --workspace

# 只测客户端 CLI 的库测试（最常用）
cargo test -p zks-client-cli --lib

# 只测协议库
cargo test -p zks-proto

# 跑单个测试（按名称过滤）
cargo test -p zks-client-cli --lib reader_survives_ping_and_processes_binary

# 显示测试中的 tracing 日志输出
cargo test -p zks-client-cli --lib <测试名> -- --nocapture
```

注意：`zks-worker/Cargo.toml` 里有自己的 `[profile.release]`，在 workspace 根构建时会被 cargo 忽略（会有 warning，无害）；只有 wrangler/wasm-pack 单独构建该包时才生效。

## Worker 部署（Cloudflare）

前置：安装 Node.js + wrangler，登录一次；rustup 安装 wasm 目标。

```bash
rustup target add wasm32-unknown-unknown
cd zks-worker

npx wrangler login        # 首次授权，浏览器登录 Cloudflare
npx wrangler dev          # 本地开发（wrangler.toml 的 [env.dev] 构建，--release 不开）
npx wrangler deploy       # 部署到 Cloudflare（内部执行 worker-build --release）
npx wrangler tail         # 看线上实时日志
```

### 只出产物不上传（dry-run）

```bash
cd zks-worker
npx wrangler deploy --dry-run --outdir=dist
```

产物在 `zks-worker/dist/`（`shim.js` 入口 + 内联 wasm，Total Upload 约 900 KiB / gzip 260 KiB），即真实部署上传的内容，可直接审查；`--dry-run` 不需要 `wrangler login`，适合 CI 编译验证。

> 注意：**不能在项目根目录用 `-c zks-worker/wrangler.toml` 代替 cd**——wrangler 会读取子目录配置，但 custom build（`worker-build`）仍在当前目录执行，会撞上根 workspace 的 Cargo.toml 报 `missing field "package"`。必须 cd 进 `zks-worker`。

### 手动只编译 wasm（不打包）

```bash
cd zks-worker
worker-build --release    # 产物 build/worker/shim.mjs + zks_worker_bg.wasm，验证 Rust 代码能否编译
```

配置在 `zks-worker/wrangler.toml`：

- `AUTH_TOKEN`：Worker 身份验证密钥，客户端用 `--auth-token` 传同一个值。
- `BACKUP_ADDRS`：等价 ProxyIP（CF 不允许直连的站点走它），会失效需定期换。
- Durable Object：`WorkerSession`（migration v1，SQLite）。

## 运行 zks-core（客户端）

```bash
# 最简：mixed 模式（http+socks5），默认 127.0.0.1:1080
zks-core.exe -w wss://worker.<用户名>.workers.dev/session --auth-token <AUTH_TOKEN>

# 详细日志 + 指定规则/DNS 配置
zks-core.exe -w wss://... -v --rules-file zks-client-binary/rules.yaml --dns-file zks-client-binary/dns.yaml

# 完整参数
zks-core.exe -h
```

## 代码风格检查

```bash
cargo fmt --all            # 格式化
cargo fmt --all -- --check # CI 式检查，不改文件
cargo clippy --workspace --all-targets   # lint
```