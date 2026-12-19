# StarBridge

StarBridge 是一个极简、免管理员权限、24 小时后台常驻的**异地 SSH 组网与 AI MCP 桥接工具**。

既支持在两页式桌面托盘客户端中一键「打开 SSH」唤起系统原生终端，更核心的是为本机 AI Agent（如 Antigravity / Claude / Cursor）提供本地 `starbridge-mcp` 服务，通过自然语言随时安全直连远端电脑执行命令。

## 核心架构与边界

- **只做修路人与管家，不居中转发业务流量**：
  - `starbridge-server`：极简自建账号（Argon2id）、短期单次 Headscale Pre-Auth Key 签发、双层设备命名与备注同步、离线僵尸节点清理网关。
  - 客户端（Tauri 2）：普通用户权限拉起并守护隔离的 `tailscaled`（`--tun=userspace-networking` + 本地动态回环 SOCKS5），无需安装虚拟网卡驱动，不与系统已安装的官方 Tailscale 服务冲突。
  - `starbridge-mcp`：一方面作为 MCP `stdio` 服务暴露 `list_devices` 与 `ssh_exec`；另一方面通过 `starbridge-mcp proxy %h %p` 充当系统 `ssh` 的 `ProxyCommand` 转接器与**双向「仅限直连」合规熔断器**（敏感设备开启仅限直连后，建连前预打洞 + 传输期每秒直连巡检，确保 0 字节 SSH 业务数据流经公网中转）。
- **完全复用系统原生 SSH**：
  真实数据流直接走 `系统原生 ssh ↔ starbridge-mcp proxy ↔ 本机 tailscaled (SOCKS5) ↔ WireGuard / DERP ↔ 远端系统 sshd (:22)`，直接复用用户本机 `~/.ssh` 密钥、SSH Agent 与 `known_hosts`。

更多架构细节见：
- [架构说明](docs/architecture.md)
- [极简 Tailscale + MCP 重构方案](docs/minimal-tailscale-refactoring-plan.md)

## 仓库目录

```text
protocol/     客户端与服务端共享的极简 HTTP DTO 定义
server/       starbridge-server（账号鉴权、设备属性存储与 Headscale 管理网关）
client/       桌面托盘客户端核心、用户态 tailscaled 守护引擎与 starbridge-mcp
client-ui/    内嵌两页式极简界面（中英双语自适应）
deploy/       Headscale 静态 ACL 模板（deploy/headscale/policy.hujson，按用户隔离且仅放行 tcp:22）
vendor/       锁定的官方 Tailscale 运行时清单与 SHA-256
tools/        运行时提取/签名校验脚本、三端打包脚本与自动化测试
```

## 快速开发与测试

### 1. 启动服务端

需配合本地或内网可访问的 Headscale（v0.23+）实例，加载 `deploy/headscale/policy.hujson` 静态策略后启动：

```bash
cargo run -p starbridge-server -- \
  --listen 127.0.0.1:17850 \
  --data-dir state/server \
  --headscale-api-url http://127.0.0.1:8080 \
  --headscale-control-url https://hs.your-domain.example.com \
  --headscale-api-key YOUR_HEADSCALE_API_KEY \
  --allow-registration
```

### 2. 准备客户端 Tailscale 运行时与启动客户端

Windows（自动从官方稳定版 MSI 静态提取二进制并校验 `Tailscale Inc.` Authenticode 数字签名）：

```powershell
python tools/fetch_runtime.py --manifest vendor/manifest.toml --output state/runtime
cargo run -p starbridge-client --bins
```

macOS Apple Silicon（需要 Go 工具链，从锁定的官方源码归档编译 `tailscaled` 与 `tailscale`）：

```bash
python3 tools/fetch_runtime.py --manifest vendor/manifest.darwin-arm64.toml --output state/runtime
cargo run -p starbridge-client
```

在客户端登录页填入自建控制面 URL（如 `https://your-server.example.com`）、用户名与密码即可入网。点击底部「复制 MCP 配置」即可获取供本地 AI 使用的 `mcpServers` JSON 配置。

### 3. 构建发布包与运行全量测试

发布矩阵收敛为 3 个标准归档包：
- `StarBridge-client-<version>-windows-x86_64.zip`（`tools/package_windows.py`）
- `StarBridge-client-<version>-darwin-arm64.zip`（`tools/package_macos.py`）
- `StarBridge-server-<version>-linux-arm64.tar.gz`（`tools/package_server.py`）

运行全量回归测试：

```bash
cargo test --workspace
node --test tools/test_client_i18n.cjs
python -m unittest discover -s tools -p "test_package*.py" -v
```
