# StarBridge 未来演进与插件化升级路线图

本文档基于极简 `Tailscale 用户态引擎 + 原生 SSH + MCP` 底座落地后的现状，仅保留已明确暂缓、留待未来特定场景或对外公开发布阶段再评估的演进方向。

---

## 一、AI 宿主与无 GUI 节点管理形态演进

当前版本采用「**系统托盘桌面端（管登录、节点配置与 `tailscaled` 常驻）+ 轻量 `starbridge-mcp`（暴露 `list_devices` 与 `ssh_exec` 两个原子工具）**」组合。未来向纯插件化或无桌面环境演进时，遵循以下边界与两条互补路径：

### 1. 插件边界原则：保持独立 `starbridge` 插件，不并入 `agy-powertools`
- **职责与体积解耦**：`agy-powertools` 等通用工具集定位为纯脚本、零外部重型二进制、无常驻后台进程的轻量会话辅助集；而 StarBridge 包含约 40 MB 的跨平台 `tailscaled` / `tailscale` 运行时、长生命周期组网守护进程与加密登录会话。
- **独立分发优势**：封装为独立的 `starbridge` 插件包可独立跟随 Tailscale 安全版本演进，避免拖累轻量脚本工具集的安装体积与发版节奏。

### 2. 路径 A：Antigravity 原生插件包（`MCP + Skill + 侧边栏 MCP App 面板`）
- **一键开箱体验**：将 `starbridge-mcp`、配套远程运维 Skill 以及基于 **MCP App** 的内嵌可视化侧边栏面板打包为标准 Antigravity 插件，免去手动复制粘贴 MCP JSON 配置的步骤。
- **内嵌面板管理**：直接在 Agent 侧边栏内完成 3 框登录、查看在线设备、重命名设备业务名/备注以及切换「仅限直连」开关。
- **常驻守护协同**：由于编辑器插件子进程随宿主会话关闭而退出，对于需要 **24 小时作为「被控端」待命**或脱离编辑器单独使用系统终端 `ssh` 的机器，插件与后台常驻守护进程共享同一个 `<DataDir>` 状态目录（有守护进程则直接复用，无则按需自举拉起）。

### 3. 路径 B：纯无 GUI 自举模式 + 按需本地浏览器管理页
- **适用场景**：面向纯命令行开发环境或不想常驻桌面 WebView 窗口的用户，仅运行单个二进制即可完成组网与 MCP 接入。
- **免命令行记忆的节点管理与安全登录**：
  - **严禁密码经过大模型上下文**：绝不通过对话文本让用户向 AI 发送明文账号密码；
  - **复用内置本地 HTTP 管理页**：复用客户端现有的 `--headless` 本地回环 Web 服务能力——当检测到未登录或用户需要批量管理/重命名多台设备节点时，在本地 `127.0.0.1:<随机端口>` 按需拉起管理页并在系统浏览器打开，复用同一套两页式界面完成登录与节点管理，无需记忆繁琐的 CLI 子命令。

---

## 二、多平台与公开分发扩展路线

### 1. Linux 无桌面常驻节点（`starbridge --headless` + `systemd --user`）
- **目标场景**：将 Linux GPU 训练/编译机、云服务器与家用 NAS 纳入同一套账号组网，使其作为常驻「被控端」供 Windows / macOS 主控机上的 AI 随时调度。
- **落地方案**：在发布流水线中增加无 Tauri 桌面依赖的 `linux-x86_64` / `linux-arm64` 客户端命令行构建产物，配合普通用户权限的 `systemd --user` 实现开机自启（继续采用 `--tun=userspace-networking`，无需 `root` 权限与 `/dev/net/tun` 虚拟网卡）；Linux 节点仅需一次后台登录常驻，业务重命名、备注与「仅限直连」属性直接由用户在手头的桌面端界面统一可视化修改并全局同步。

### 2. 免自建服务器的「零服务器双模接入」
- **目标场景**：当前客户端专注服务自建 `starbridge-server + Headscale` 的 3 框登录；未来对外发布公开插件或分享给无自建服务器的用户时，可按需在高级选项中开放两种零账号后端负担的接入方式：
  1. **直连官方标准版 Tailscale**：不传 `--login-server`，唤起系统浏览器登录用户自己的免费官方 Tailscale 账号，零服务器部署门槛即可获得无虚拟网卡 SOCKS5 + `starbridge-mcp` 调度能力；
  2. **直填原生 Headscale `Pre-Auth Key`**：无需部署 `starbridge-server`，直接填写 `Headscale URL + Pre-Auth Key` 入网（设备业务命名与 `direct_only` 属性退化为本机本地持久化）。

### 3. Windows 主程序接入 SignPath Foundation 开源代码签名
- **现状说明**：包内的 `tailscaled.exe` 与 `tailscale.exe` 已直接提取自官方 MSI，具备 `Tailscale Inc.` 原厂微软商业数字签名，免除杀软对组网引擎的误报拦截；自编译的 `starbridge.exe` 与 `starbridge-mcp.exe` 从浏览器下载解压后带有 NTFS `Mark-of-the-Web` 标记，首次运行可能提示未知发布者。
- **升级时机与方案**：待项目积累正式公开 Release 版本及一定外部社区用户量、满足 SignPath Foundation 开源项目人工审核门槛后，接入 `signpath/github-action-submit-signing-request` 云端托管自动签名流水线——既可使全包 `.exe` 拥有微软信任的 `SignPath Foundation` 机构数字签名、彻底消除首次下载 SmartScreen 提示，又无需承担商业证书年费或暴露个人开发者实名隐私。
