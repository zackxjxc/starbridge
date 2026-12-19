# StarBridge 未来演进与插件化升级路线图

本文档基于极简 `Tailscale 用户态引擎 + 原生 SSH + MCP` 底座落地后的现状，沉淀尚未纳入一期范围但具备明确实用价值的后续演进方向。

---

## 一、AI 宿主与分发形态演进（插件化与无 GUI 自举）

当前一期采用「**系统托盘桌面端（管登录与 `tailscaled` 常驻）+ 轻量 `starbridge-mcp`（读取本地共享运行时）**」组合。后续可沿以下两条路径演进，但**不建议并入通用工具集插件（如 `agy-powertools`）**：

### 1. 为什么应保持独立插件，而非并入 `agy-powertools`？
- **职责与体积隔离**：`agy-powertools` 等通用工具集定位为纯脚本、零重型二进制、无后台常驻进程的轻量会话辅助工具；而 StarBridge 携带约 40 MB 的跨平台 `tailscaled` / `tailscale` 运行时、长生命周期组网守护进程与账号加密会话状态。
- **解耦发版**：保持独立的 `starbridge` 插件包，可独立跟随 Tailscale 安全版本更新，避免拖累轻量工具集的拉取体积与升级节奏。

### 2. 演进形态 A：无 GUI 纯独立 MCP 自举模式（Headless Self-Contained MCP）
- **目标场景**：在不想打开任何桌面窗口的极客开发环境，或无图形界面的 Linux 开发机上，仅配置一个 `starbridge-mcp` 即可独立完成组网与远程调度。
- **登录与安全边界（严禁密码进大模型上下文）**：
  - **绝不设计让用户在 AI 聊天框里输入明文密码的 MCP 工具**（防止密码进入云端模型上下文或对话日志）；
  - 改为提供本地终端一次性交互命令 `starbridge-mcp login`（直接在终端隐藏回显输入服务器 URL、账号与密码，加密落盘至本地 `0600` 的 `session.enc`），或支持通过环境变量传入一次性受限 `Pre-Auth Key`；
  - 当 `starbridge-mcp` 被 AI 拉起时，先检查 `<DataDir>/runtime.json` 中是否已有存活的桌面端 `tailscaled`：若有则直接零开销复用；若无则由 `starbridge-mcp` 在后台自行拉起独立守护态 `tailscaled`。

### 3. 演进形态 B：Antigravity 原生插件包（MCP + Skill + MCP App 面板）
- **组成结构**：将 `starbridge-mcp`、一个配套的 `remote-ssh` 运维 Skill（指导 AI 先查设备备注画像、合理控制超时与跨机排障）以及一个基于 **MCP App** 的内嵌交互式侧边栏面板打包为标准 Antigravity 插件，实现免手改 JSON 配置的一键启用。
- **内嵌 UI 面板职责**：在 IDE / Agent 侧边栏内直接完成 3 框登录、查看在线设备、修改设备业务名/备注、切换「仅限直连」开关。
- **常驻生命周期互补**：纯编辑器插件子进程随编辑器关闭而退出；对于需要 **24 小时作为「被控端」待命**或**关闭编辑器后仍在系统终端单独使用 `ssh`** 的机器，继续保留系统级后台守护进程（或现有轻量托盘端），两者通过同一个 `<DataDir>` 状态目录无缝协同。

---

## 二、核心能力与多平台扩展路线

在保持「不在数据面居中转发、能砍的复杂度坚决不加」的前提下，保留以下 5 项高性价比能力升级：

### 1. MCP 原生远端文件传输工具（`upload_file` / `download_file`）
- **痛点**：目前 MCP 仅提供 `list_devices` 与 `ssh_exec`。当 AI 需要向远端电脑投递脚本/补丁，或从远端拉取日志/产物文件时，只能靠 `ssh_exec` 拼接文本或 `base64` 编码，不仅大文件极慢，还会严重消耗大模型上下文 Token。
- **方案**：直接复用系统自带 `scp`（同样挂载 `-o ProxyCommand="starbridge-mcp proxy %h %p"`，天然继承现有的双向「仅限直连」合规熔断保护），在 `starbridge-mcp` 中新增 `upload_file` 与 `download_file` 两个工具，文件内容直接在本地磁盘与远端磁盘间加密流式传输，0 Token 损耗。

### 2. 免自建服务器的「零服务器双模接入」
- **痛点**：当前登录固定对接自建 `starbridge-server` 3 框账号体系；若分享给没有自建服务器的朋友或临时应急，存在部署门槛。
- **方案**：在登录页「高级接入方式」中补充两种零账号后端负担的可选模式：
  1. **标准版官方 Tailscale 模式**：不传 `--login-server`，唤醒系统浏览器登录用户自己的免费官方 Tailscale 账号（利用官方免费设备额度即刻组网，继续享受无虚拟网卡 SOCKS5 + `starbridge-mcp` 能力）；
  2. **原生 Headscale Pre-Auth Key 直连模式**：无需额外部署 `starbridge-server`，直接填写 `Headscale URL + Pre-Auth Key` 即可入网（设备业务命名与 `direct_only` 属性退化为本机 `device-profiles.json` 本地持久化）。

### 3. Linux 无桌面常驻客户端（`starbridge-daemon` + `systemd --user`）
- **痛点**：开发者常见远端主力机包括 Linux GPU 训练/编译机、云服务器与家用 NAS，这些设备无桌面环境，无法运行 Tauri 托盘窗口。
- **方案**：将现有客户端核心编译为无 Tauri 依赖的 `linux-x86_64` / `linux-arm64` 命令行程序（`starbridge login` + `starbridge daemon`），配合普通用户权限的 `systemd --user` 开机自启（同样采用 `--tun=userspace-networking`，无需 `root` 权限与 `/dev/net/tun` 设备），使 Linux 主机与 NAS 也能作为一等公民出现在设备列表与 AI MCP 调度目标中。

### 4. 连接路径细分与按需实时延迟探测
- **现状**：底层已区分 `direct`（直连）与 `relay`（中转）。
- **升级**：在 UI 设备行与 `list_devices` 返回值中进一步区分「局域网/内网直连」与「跨公网 NAT 打洞直连」（结合 `CurAddr` 私网/公网网段判定），并提供轻量的按需 `tailscale ping` 毫秒级延迟测量展示，方便直观确认穿透质量。

### 5. Windows 主程序代码签名（消除首次下载 SmartScreen 提示）
- **现状**：内置的 `tailscaled.exe` 与 `tailscale.exe` 已采用 Tailscale Inc. 原厂微软商业数字签名，免除杀软对组网引擎的误报；但自编译的 `starbridge.exe` 与 `starbridge-mcp.exe` 从浏览器下载解压后仍带有 NTFS `Mark-of-the-Web (Zone.Identifier)` 标记，首次双击可能触发 Windows SmartScreen 未知发布者提示。
- **升级**：在 GitHub Actions 发布流水线中接入开源项目代码签名（如 SignPath.io 开源签名或自有 OV/EV 代码签名证书），实现全包所有 `.exe` 100% 正式数字签名。
