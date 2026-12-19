# StarBridge 架构总览

StarBridge 采用「极简控制面网关 + 用户态隔离 `tailscaled` + 原生系统 SSH + 本地 MCP 服务」架构，彻底剥离私有数据转发层与旧版内置 OpenSSH 副本。

## 1. 控制面与数据面分离

1. **控制面（`starbridge-server` + Headscale）**：
   - `starbridge-server` 仅维护 Argon2id 账号、Bearer 会话、账号到 Headscale 用户的确定性 RFC 1123 映射（`u-<slug>-<hash8>`），以及同账号下的设备属性映射表（`DeviceProfile`）。
   - 客户端仅在首次入网或 `tailscaled` 处于 `NeedsLogin` 状态时调用 `POST /api/v1/tailscale/bootstrap` 申请 10 分钟单次有效的 Headscale Pre-Auth Key，日常重连直接复用本地 `tailscaled.state` 中的 NodeKey，**零心跳轮询**。
   - Headscale 加载静态 ACL `deploy/headscale/policy.hujson`（`src: ["autogroup:member"] -> dst: ["autogroup:self"], ip: ["tcp:22"]`），在网络层强制实现多租户隔离与仅限 SSH 22 端口通信。

2. **数据面（用户态 `tailscaled` + 系统原生 `ssh` / `sshd`）**：
   - 客户端以普通用户权限拉起 `tailscaled --tun=userspace-networking --socks5-server=127.0.0.1:<DYNAMIC_PORT>`，使用独立命名管道（Windows `\\.\pipe\starbridge-ts-<HASH8>`）或短路径 Unix Socket（macOS `/tmp/starbridge-<UID>-<HASH8>/tailscaled.sock`），不修改系统路由表，也不干扰机器上已安装的官方 Tailscale。
   - 运行时信息与设备业务名缓存原子写入用户数据目录（`<DataDir>/runtime.json` 与 `<DataDir>/device-profiles.json`，权限 `0600`），会话凭证采用 `chacha20poly1305` 对称加密存储（`<DataDir>/session.enc` + `<DataDir>/secret.key`，绝不落盘明文密码，亦不触发 macOS Keychain 弹窗）。

## 2. 双层设备命名模型

- **对内固定节点标识（`peer_name`）**：首次启动从系统主机名清洗出符合 RFC 1123 的纯小写标签（纯中文主机名自动回退 `{os}-{hex6}`），并随 Headscale 分配的 `DNSName` 首段同步固化。底层 `ssh` 与 `~/.ssh/known_hosts` 始终绑定该不可变标识，修改业务名称永不破坏 SSH 主机指纹。
- **对外唯一业务名称（`display_name`）与隐形备注（`note`）**：支持任意中英文重命名（服务端强校验同账号内唯一不重名）与 120 字以内单行备注；客户端界面与 MCP 默认视图隐藏 `100.64.x.y` 虚拟内网 IP。

## 3. `starbridge-mcp` 与双向「仅限直连」合规保护

`starbridge-mcp` 同时承担两项职责：

1. **`starbridge-mcp proxy <host> <port>`（SSH `ProxyCommand` 桥接与合规守门员）**：
   - 自动解析业务名称或 `peer_name` 到目标节点 `100.64.x.y` 并向本地 `tailscaled` SOCKS5 发起标准 RFC 1928 `CONNECT`；
   - **双向 `direct_only` 强制校验**：只要本机或目标机任一方开启「仅限直连」，当 `CurAddr` 为空时先执行 `tailscale ping --until-direct` 预打洞（仅发空白打洞信令），未建立点对点直连则直接拒绝建连（**0 字节业务数据上公网**）；会话存活期间每秒巡检 `CurAddr`，直连一旦跌落回中转立即主动切断本地流。

2. **MCP JSON-RPC 2.0 `stdio` 服务**：
   - `list_devices`：零延迟结合本地 `device-profiles.json` 与 `tailscale status --json`，返回本机与同账号所有设备的名称、备注、在线状态、直连/中转模式与默认 SSH 用户；
   - `ssh_exec`：通过 `tokio::process::Command` 调用系统原生 `ssh`（`BatchMode=yes` + `ProxyCommand`），内置 `kill_on_drop` 超时强杀、64 KB UTF-8 字符边界安全截断与公钥免密配置引导提示。

## 4. 桌面常驻与跨平台体验

- 默认紧凑工具窗 `LogicalSize(480, 600)`（最小 `400×480`，可自由缩放并在跨屏 DPI 切换时自动校验复位）；
- 支持 `tauri-plugin-autostart` 开机携带 `--minimized` 静默驻留托盘；macOS 进出托盘自动切换 `ActivationPolicy::Accessory` 与 `Regular`，无 Dock 残留图标；
- 后台每 15 秒温和探测本机 `127.0.0.1:22`，未开启系统 SSH 服务时给出单行非侵入提示。

## 5. 运维与 NAT 打洞兜底说明

- 服务端默认仅需对外暴露控制面与 Headscale 的 HTTPS/TCP 端口，Headscale 直接复用 Tailscale 官方公共 DERP/STUN 列表（`https://controlplane.tailscale.com/derpmap/default`）即可完成常规 P2P 打洞，无需额外开放 UDP 端口。
- **可选兜底**：如果将来在特定网络环境下（例如公司防火墙封禁标准 `3478/udp` 或跨境晚高峰丢包）频繁出现 P2P 打洞失败或「仅限直连」拦截，可在 Headscale 配置中开启内置 `derp.server` 并在云防火墙与服务器 `iptables` 额外开放一个高位 UDP STUN 端口作为自建报号节点，客户端与服务端代码无需任何修改。
