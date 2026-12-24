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

---

## 三、待讨论改进项（提权与自启策略）

以下为暂缓、留待后续讨论拍板的待办事项：

### 1. Windows「管理员自启」逻辑与三态设计
- **交互方案**：考虑是否与现有「开机自启」合并，做成三态选择：**不自启 / 自启 / 管理员自启**（如通过任务计划程序 `Task Scheduler` 高权限触发，避免 UAC 弹窗卡住开机流程）。
- **UI 状态展示**：在界面上增加当前运行态标识，明确显示本机**当前是否以管理员权限启动/自启**。
- **协议影响**：如需让其他设备或 AI 感知远端节点是否处于提权状态，可能需要同步评估是否升级服务端协议与设备元数据字段。
- **Windows 权限模型三难取舍**（内置 SSHD 直接继承主进程 token，参见 `client/src/sshd.rs`）：
  1. **普通权限常驻**：最简单、无 token/映射盘/UIPI 差异坑，但远端无法无人值守自动提权（UAC 会拦截）；
  2. **管理员常驻（不降权）**：可无人值守提权，但所有 SSH/AI 命令均带管理员 token，存在用户上下文差异与误操作风险；
  3. **管理员常驻 + 按命令区分 `elevated`（默认降权）**：最完整但需维护 Windows `CreateProcessWithTokenW` 降权与 ConPTY 适配。
  - **初步倾向**：日常开发保持普通权限常驻，暂不急于实现复杂降权逻辑；若后续确有无人值守运维刚需，再将「管理员自启 + `elevated` 参数」一并立项评估。

### 2. macOS 是否增加 `root` / `sudo` 启动模式
- **待评估问题**：macOS 端暂不确定是否需要提供 `root` / `sudo` 启动选项（常规场景下用户态 `tailscaled` 无需提权即可运行）。
- **权限边界待设计**：若未来确需支持提权运行，需先厘清以下安全与体验问题：
  - 数据目录与 Unix Socket 的属主/权限归属（避免 `root` 启动后普通用户态 MCP 或桌面端无法读写）；
  - 提权方式与授权交互（如 `LaunchDaemon` vs 按需提权辅助工具 vs `sudo`）；
  - 提权后子进程（`tailscaled`、内置 SSHD 执行命令）的最小权限隔离策略。

### 3. 启动后最小化到托盘（开机自启时不显示 UI）
- **目标场景**：开机自启时后台静默就绪并常驻系统托盘，不自动弹出主窗口打扰用户。
- **待评估方案**：增加「启动后最小化」选项或自启启动参数（如 `--minimized` / `--hidden`），仅在用户手动双击打开或从托盘点击时显示主窗口（涉及 `client/src/desktop.rs` 启动参数与自启注册命令）。

---

## 四、Windows 11 虚拟机多代码页测试反馈待办（待讨论，暂不施工）

以下 4 项来源于 `didi_vm_win11` 多代码页（`CP1252` / `UTF-8 65001` / `CP936`）重启切换与远程自动化实测：

### 1. Windows 开机自启内置「任务计划程序 / 服务模式」（高优先级）
- **现状与定位**：当前 `client/src/desktop.rs` 使用 `tauri-plugin-autostart`（普通登录启动项 `Run` / `shell:startup`）。若用户右键勾选 exe「以管理员身份运行」（`RUNASADMIN`），Explorer 会静默跳过启动项；且 `AutoAdminLogon=0` 停在登录屏时不会触发自启。
- **待评估方案**：
  - 支持通过 Windows 任务计划程序注册自启（可选「使用最高权限运行」、「不管用户是否登录都要运行 / 仅登录后运行」、可选延迟启动如 `15~20s`）；
  - UI 检测并提示取消 exe 兼容性 `RUNASADMIN` 标记，避免冲突。
- **分类与风险**：属于**需权衡的交互与权限改动**（涉及 Task Scheduler 注册/注销、登录前运行时的 Session 0 / 无桌面托盘兼容、以及上述管理员 token 影响）。

### 2. `remote_ssh_exec` 在非 UTF-8 Windows 下正确处理子进程输出编码
- **现状与定位**：`client/src/sshd.rs`（`build_exec_command`）目前强制了 PowerShell UTF-8 控制台编码与 `PYTHONUTF8=1`，但在 `CP936`（GBK）默认代码页下运行原生 `.exe` 时，程序自身输出的 GBK 字节仍会在回传时被按 UTF-8 解码导致乱码。
- **待评估方案**：
  - 检查 Windows 端输出采集与 `client/src/mcp.rs` 解码链路，探索自动按控制台/系统代码页（或 UTF-8 校验失败后回退 `GBK`/`CP936`）转成 UTF-8，或新增可选 `encoding` 参数；
  - 需确保不破坏本身输出 UTF-8 的命令（如 `chcp 65001` 或显式 UTF-8 程序）。
- **分类与风险**：偏向**最小安全修复**（若采用「先严格按 UTF-8 解码、失败再按代码页/OEM 回退」，兼容性风险较低；若需引入编码库依赖则需评估体积）。

### 3. `remote_upload_file` 支持自动创建远端父目录
- **现状与定位**：`client/src/mcp.rs`（`build_scp_args` / 上传执行逻辑）直接调用系统 `scp`，当远端父目录不存在（如 `C:/cn_unicode_test/bin`）时直接报错 `stat remote: No such file or directory`，调用方需额外先执行一次 `remote_ssh_exec` 建目录。
- **待评估方案**：默认或在新增参数 `create_parents: true` 下自动创建远端缺失父目录（兼容 Windows 盘符路径、正/反斜杠与中文/Emoji 路径），或评估改用内置 `russh-sftp` 建目录后直传。
- **分类与风险**：属于**最小安全修复**（需注意路径规范化、防止误把远端文件路径当目录创建，以及跨 Windows/POSIX 路径分隔符兼容）。

### 4. 明确 `remote_upload_file` `recursive: true` 的目录落盘语义
- **现状与定位**：`client/src/mcp.rs` 中 `recursive: true` 直接映射为 `scp -r`，上传本地目录 `cn_vm_tests` 到 `C:/cn_unicode_test/bin` 时实际落在 `C:/cn_unicode_test/bin/cn_vm_tests/`，但 MCP schema/description 未写明，易造成误解。
- **待评估方案**：
  - **最小安全修复**：先在 `remote_upload_file` 的 MCP `description` 与相关文档中明示该 `scp -r` 落盘语义；
  - **可选权衡**：后续评估是否增加明确参数或子语义支持「将目录内容铺平复制到目标目录」。

---

## 五、待查 Bug 与可观测性改进项

### 1. macOS 节点 `didi_mac` 变回 `bogon`（待查根因 + 增强日志以便抓现场）
- **现象与时间线（2026-12-23 排查）**：
  - 原先已重命名为 `didi_mac` 的远端 Mac 节点突然变回 `bogon`，两端 `device-profiles.json` 中 `peer_id` 为 `zacks-macbook-pro`，`display_name` 均为 `"bogon"`，且 `updated_at` 均为 `2026-12-23 15:27:21`（`1798010841`）；
  - 该 Mac 的 `config.json` / `client_ed25519` 创建于 `Dec 20 05:16`，但 `identity.json` 修改时间变为 `Dec 23 15:26`（晚 3 天），说明期间触发过一次 `identity.json` 重新写入/初始化；
  - Mac 未设置系统 `HostName`（`scutil --get HostName` 为 `not set`，`LocalHostName` 为 `ZACKs-MacBook-Pro`，当前 `hostname` 为 `localhost`），`tailscaled.log` 在 `2026/12/21` 曾记录 `host="bogon"`，到 `2026-12-23 15:27:22` 才变为 `zacks-macbook-pro`；
  - 期间曾升级过一次 macOS（升级本身不会直接改写服务端已有 `display_name`，但可能导致未设 `HostName` 的机器在特定网络/DNS 环境下返回 `bogon`）。
- **重点怀疑根因（按概率排序）**：
  1. **`peer_name` 变更 + `raw_hostname()` 不可靠 + `load_or_init_identity` 静默重建叠加**：
     - 服务端 `account.device_profiles` 以 `peer_name` 为 key（`server/src/lib.rs`），只要客户端上报的 `peer_name` 在服务端不存在，bootstrap 会走 `else` 新建分支并用 `unique_initial_display_name(raw_hostname)` 初始化 `display_name`，不会继承旧名；
     - `client/src/identity.rs` 中 macOS 直接调用 `hostname`，未优先读取 `scutil --get LocalHostName` / `ComputerName`；
     - `load_or_init_identity` 若遇到 `identity.json` 缺失、损坏或校验失败，会静默重建并覆盖写回，缺少显式告警日志。
  2. **服务端状态丢失或被回滚**：若服务端 `account.device_profiles` 丢失该 `peer_name` 记录，下次 bootstrap 同样会用当时上报的 `raw_hostname` 重建档案。
- **待评估修复与日志增强方向**：
  - macOS 上 `raw_hostname()` 优先读取 `scutil --get LocalHostName`（或 `ComputerName`），并过滤 `bogon`、`localhost` 等占位名；
  - `load_or_init_identity` 在读取/解析已有 `identity.json` 失败或触发覆盖写入时记录清晰的 `WARN`/`ERROR` 日志（含原因与旧/新 `peer_name`）；
  - 服务端/客户端在 `device_profiles` 建档或重连时，若走了「新建档案」分支，打印一条结构化日志（记录 `peer_name`、`raw_hostname`、`initial_display_name` 及现有档案 key 列表摘要），便于下次复发一眼定位。
