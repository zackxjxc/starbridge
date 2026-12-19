# StarBridge 极简 Tailscale + MCP 架构重构实施方案

本文档为已对齐拍板的完整架构瘦身与重构实施蓝图，供执行会话直接按 **Phase 0 → Phase 6** 分阶段落地代码。

---

## 一、产品定位、架构红线与已拍板前提

1. **唯一核心目标**：
   做一个极简、24 小时后台常驻的**异地 SSH 工具**。既支持人类偶尔在客户端点击「打开 SSH」唤起终端，更核心的是让本机 AI（如 Antigravity）随时通过自然语言调用本地 MCP（`starbridge-mcp`）直连远端电脑执行命令。
2. **角色边界（修路人与管家）**：
   StarBridge 负责管自有账号、向 Headscale 申请一次性 Pre-Auth Key、在本地免管理员权限拉起并守护 `tailscaled`、提供系统终端与 MCP 入口；**绝不在数据链条内部居中转发业务流量**，真实数据流直接走 `系统原生 ssh ↔ 本机 tailscaled (SOCKS5) ↔ WireGuard / DERP ↔ 远端系统 sshd`。
3. **开源合规红线**：
   仓库代码、配置与文档中**严禁硬编码任何自有服务器真实域名或 IP**；客户端服务器 URL 输入框仅保留示例占位符（如 `https://your-server.example.com`），并在本地记住上次填写的地址。
4. **零历史兼容包袱**：
   - 旧账号系统、旧连接会话、旧设备状态与多档案（Profiles）**全部清空推翻，无需做旧版数据迁移兼容**；
   - 当前工作区未跟踪的历史临时文件与原型目录在 **Phase 0** 统一清理；
   - 客户端界面保留轻量中英双语切换（仅 2 个极简页面 + 托盘菜单，约 40 个短词条，用 ~80 行轻量字典实现）。

---

## 二、总体拓扑与代码去留全景

### 2.1 控制面与数据面拓扑

```mermaid
flowchart LR
    subgraph Local["本机 (Windows / macOS 普通用户权限)"]
        UI["StarBridge Tray App\n(2 页极简 UI + Watchdog)"]
        MCP["starbridge-mcp\n(MCP stdio + proxy 子命令)"]
        SSH["系统原生 ssh 客户端"]
        TSD["tailscaled\n(--tun=userspace-networking\n--socks5-server=127.0.0.1:PORT)"]
    end

    subgraph Cloud["自建控制面与中转"]
        SBS["starbridge-server\n(极简账号/发 Key/设备属性网关)"]
        HS["Headscale + 自建 DERP\n(ACL 仅放行 tcp:22)"]
    end

    subgraph Remote["远端电脑"]
        RTSD["远端 tailscaled"]
        SSHD["系统原生 sshd (:22)"]
    end

    UI -- "1. 登录/注册 + bootstrap + 设备属性同步" --> SBS
    SBS -- "2. 创建用户 & 签发 Pre-Auth Key / 删离线节点" --> HS
    UI -- "3. tailscale up --login-server --auth-key" --> TSD
    TSD <-->|"WireGuard 点对点直连 (或非敏感设备 DERP 中转)"| RTSD
    MCP -- "tailscale status --json / ping --until-direct" --> TSD
    MCP -- "调用系统 ssh" --> SSH
    UI -- "打开系统终端运行 ssh" --> SSH
    SSH -- "ProxyCommand (starbridge-mcp proxy %h %p)" --> TSD
    RTSD --> SSHD
```

### 2.2 仓库模块去留清单

| 模块 / 目录 | 重构动作 |
| :--- | :--- |
| `protocol/src/lib.rs` | **重写至 ~100 行**：删除 `FrpRoute`、`Session*`、`Enrollment*`、`Role`、`ConnectionPolicy` 等；仅保留 `Auth*`、`TailscaleBootstrap*`、`DeviceProfile*`、`HealthResponse`、`ErrorResponse` |
| `server/src/` | **删除** `diagnostics.rs`、`enrollment.rs`、`route_ready.rs` 及 `frps` 托管逻辑；**重写** `main.rs`、`lib.rs` 并新增 `headscale.rs`（总计 ~450 行） |
| `admin-ui/` | **整目录删除**（彻底移除 `/admin` 管理台） |
| `client/src/` | **删除** `lan.rs`（`libp2p`/mDNS）、`connections.rs`、`diagnostics.rs`、`history.rs`、`enrollment.rs`、`profiles.rs`、`profile.rs`、`startup.rs`、`bin/starbridge-ssh-session.rs`；**新增** `tailscale.rs` 与 `bin/starbridge-mcp.rs`；**重写/精简** `lib.rs`、`account.rs`、`identity.rs`、`desktop.rs`、`secure_store.rs`；保留 `data_directory.rs`（去掉旧版多目录迁移分支）与 `process.rs` |
| `client-ui/` | **彻底重写** `index.html`、`style.css`、`app.js`、`i18n.js`（仅保留未登录 3 框页 + 已登录设备列表页） |
| `vendor/` & `tools/` | **删除** `vendor/manifest.linux-arm64.toml`（服务端不再带 `frps`）；移除 `frp` 与私有打包 `openssh`；Windows 从官方 Tailscale MSI 静态提取原厂签名二进制，macOS 用 Go 编译锁定版本官方源码；发布矩阵精简为 2 个客户端包 + 1 个 Linux 服务端包 |

---

## 三、服务端（`server/`）对接 Headscale 与 API 规格

### 3.1 账号映射与「设备双层命名」防冲突规范

Headscale 要求 `user.name` 与节点 MagicDNS 标签符合 **RFC 1123 DNS Label**（仅限小写 `[a-z0-9-]`，首尾非 `-`，最长 63 字符，不支持大写、下划线与中文）：

1. **账号到 Headscale 用户的确定性映射**：
   - StarBridge `username` 校验规则：非空（建议 `2..=32` 字符，去除首尾空白）。
   - 首次创建对应 Headscale 用户时生成无碰撞名称：
     `hs_user_name = format!("u-{}-{}", ascii_slug(username, 16), &sha256_hex(username)[..8])`
   - 映射生成的 `hs_user_name` 与 Headscale 返回的数字 `hs_user_id: u64` 持久化在服务端 `Account` 记录中。

2. **设备「双层命名」模型（对外全局唯一业务名 + 对内隐藏固定连接名）**：
   - **绝不要求用户修改操作系统主机名**，且在客户端 UI 与 MCP 默认视图中**隐藏 `100.64.x.y` 内网 IP**（无虚拟网卡模式下直接连该 IP 不通，暴露易误导）。
   - **底层固定节点名（`peer_name`，对用户隐藏）**：
     - 客户端首次初始化本地身份时，从系统 `hostname` 清洗出纯小写 ASCII `[a-z0-9-]`（若系统名为纯中文或清洗后过短，回退生成 `{os}-{random_hex6}`，如 `win-9c4e12`、`mac-3a7f08`）并持久化在本地配置中，传给 `tailscale up --hostname <peer_name>`。
     - 若同账号多机重名，Headscale 会自动分配 `GivenName`（如 `macbook-pro-1`），客户端以 `tailscale status --json` 中 `Self.DNSName` 首段标签作为最终 `peer_name`。
     - 底层 `ssh` 命令与 `~/.ssh/known_hosts` 始终绑定该不可变 `peer_name`——**用户在 UI 中任意修改中文/英文业务名称，永不破坏 SSH 主机指纹**。
   - **全局唯一业务显示名（`display_name`，用户与 AI 看到的唯一设备名）+ 选填隐形备注（`note`）**：
     - **初始默认名**：设备首次 `bootstrap` 入网时上报操作系统原始计算机名（保留原始大小写或中文，如 `Zack的MacBook`、`DESKTOP-89AB`；若同账号已有同名设备则自动追加 `-2`）；
     - **业务重命名**：用户可在任意客户端直接将该设备改名为任意中英文名称（如 `侠客喵`、`公司内网机`），服务端校验同账号下 `display_name` 唯一不重名；
     - **选填隐形备注（`note`）**：单行短备注（`<= 120` 字符，默认空字符串），未填写时在 UI 列表完全隐形不占位，填写后展示在设备名下方并由 `starbridge-mcp` 的 `list_devices` 一并返回给 AI，充当给 AI 看的「设备用途/硬件说明书」。

### 3.2 Headscale v0.23 ~ v0.25+ 对接细节与 ACL 隔离

1. **数字 `user` ID 注意事项**：
   Headscale v0.23+ 的 `POST /api/v1/preauthkey` 接口要求请求体中的 `"user"` 字段为 **`uint64` JSON 数字**（传字符串会报 `400 Bad Request`）：
   - `GET {headscale_api_url}/api/v1/user?name={hs_user_name}` 查询用户（不存在则 `POST /api/v1/user` 创建），解析返回的 `user.id`（注意 Headscale Protobuf JSON 可能将 `uint64` 序列化为数字或数字字符串，反序列化需同时兼容 `u64` 与数字字符串，拿到后以 `u64` 数字传给 `/api/v1/preauthkey`）。
   - 签发单次短期 Pre-Auth Key：`{ "user": hs_user_id, "reusable": false, "ephemeral": false, "expiration": "<RFC3339 now + 10m>" }`。
   - 客户端完成首次 `tailscale up` 后凭本地 `tailscaled.state` 中的 NodeKey 自动重连，**仅在首次登录或 `BackendState == "NeedsLogin"` 时调用 `bootstrap`**。
2. **Headscale 静态 ACL（按用户隔离 + 强制仅允许 SSH `tcp:22`）**：
   仓库提供 `deploy/headscale/policy.hujson` 标准模板，无需服务端动态改写 ACL：
   ```json
   {
     "grants": [
       {
         "src": ["autogroup:member"],
         "dst": ["autogroup:self"],
         "ip": ["tcp:22"]
       }
     ]
   }
   ```

### 3.3 服务端启动参数与 HTTP 接口契约

**CLI 参数 / 环境变量**：
- `--listen` / `STARBRIDGE_LISTEN`（默认 `127.0.0.1:17850`）
- `--data-dir` / `STARBRIDGE_DATA_DIR`（默认 `state/server`）
- `--headscale-api-url` / `STARBRIDGE_HEADSCALE_API_URL`（服务端调用的内网 Headscale 管理 API 地址，如 `http://127.0.0.1:8080`）
- `--headscale-control-url` / `STARBRIDGE_HEADSCALE_CONTROL_URL`（下发给客户端 `tailscale up --login-server` 的公网控制面 URL）
- `--headscale-api-key` / `STARBRIDGE_HEADSCALE_API_KEY`（Headscale API Bearer Token）
- `--allow-registration` / `STARBRIDGE_ALLOW_REGISTRATION`（`bool`，默认 `false`）

**持久化状态（`<data-dir>/server-state.json`，原子写 `pending` + `rename`）**：
- `accounts`: `HashMap<String, AccountRecord>`
  - `password_hash`: `argon2`（Argon2id）密码哈希
  - `hs_user_name`: `Option<String>`
  - `hs_user_id`: `Option<u64>`
  - `device_profiles`: `HashMap<String, DeviceProfile>`（Key 为 `peer_name`，值为 `{ peer_name, display_name, note, direct_only, ssh_user, updated_at }`）
- `sessions`: `HashMap<String, TokenSession>`（Key 为 `sha256(access_token)`，值为 `{ username, expires_at }`，有效期默认 90 天）

**HTTP 路由表（共 7 个路由，无任何心跳轮询接口）**：

| 方法与路径 | 鉴权 | 请求体 | 响应体 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `GET /api/health` | 无 | - | `{ status: "ok", version, allow_registration }` | 健康检查及公开注册开关探测 |
| `POST /api/v1/auth/register` | 无 | `{ username, password }` | `{ access_token, username, expires_at }` | `allow_registration == false` 时返回 `403` |
| `POST /api/v1/auth/login` | 无 | `{ username, password }` | `{ access_token, username, expires_at }` | 校验 Argon2id 密码并签发 Bearer Token |
| `POST /api/v1/auth/logout` | Bearer | `{}` | `{ ok: true }` | 吊销当前 Bearer Token |
| `POST /api/v1/tailscale/bootstrap` | Bearer | `{ peer_name, raw_hostname, ssh_user, request_pre_auth_key: bool }` | `{ control_url, pre_auth_key: Option<String>, expires_at: Option<u64>, profiles }` | 确保 Headscale 用户存在、初始化本机默认 `DeviceProfile`；当 `request_pre_auth_key=true` 时申请并返回 10 分钟单次 Pre-Auth Key |
| `GET /api/v1/devices/profiles` | Bearer | - | `{ profiles: HashMap<String, DeviceProfile> }` | 拉取当前账号下的设备业务名、`note`、`direct_only`、`ssh_user` 映射表 |
| `PUT /api/v1/devices/profiles/{peer_name}` | Bearer | `{ display_name, note, direct_only, ssh_user }` | `{ profiles: HashMap<String, DeviceProfile> }` | 更新指定设备属性（校验同账号内 `display_name` 不与其他设备重名） |
| `DELETE /api/v1/devices/{peer_name}` | Bearer | - | `{ profiles: HashMap<String, DeviceProfile> }` | 清理重装系统或报废的离线僵尸设备：在 Headscale 查询当前 `hs_user_id` 名下匹配 `peer_name` 的节点并调用 `DELETE /api/v1/node/{id}`，同时移除对应 `DeviceProfile` |

---

## 四、客户端 `tailscaled` 守护与跨平台 `ProxyCommand` 规格

### 4.1 运行时二进制获取与数字签名防误报

彻底移除 `frp` 与旧版内置打包的私有 `openssh` 副本（主控端直接调用系统自带 `C:\Windows\System32\OpenSSH\ssh.exe` 或 `/usr/bin/ssh`，被控端直接启用系统原生 OpenSSH Server / macOS 远程登录）：

1. **Windows (`windows-x86_64`) —— 静态提取官方带微软数字签名原版二进制**：
   - `vendor/manifest.toml` 锁定官方 MSI 安装包：`https://pkgs.tailscale.com/stable/tailscale-setup-<VERSION>-amd64.msi` 及官方 SHA-256。
   - `tools/fetch_runtime.py` 在构建打包时下载并校验 SHA-256 后，**静态解包提取**（优先使用 `7z` 或 `msiexec /a <msi> /qn TARGETDIR=<temp_dir>` 解包到临时目录，绝不在构建机上执行系统安装），提取出 `tailscaled.exe`、`tailscale.exe` 及许可证文件。
   - 提取后在 Windows 上调用 PowerShell `Get-AuthenticodeSignature` 强制校验两文件的数字签名 `Status -eq 'Valid'` 且签发给 `Tailscale Inc.`，从根源消除 Microsoft Defender 误报拦截。
2. **macOS (`darwin-arm64`) —— Go 编译官方锁定源码标签**：
   - Tailscale 官方 macOS 安装包为闭源 NetworkExtension GUI 应用，不含独立 `tailscaled` 二进制；因此 `vendor/manifest.darwin-arm64.toml` 锁定 `https://github.com/tailscale/tailscale/archive/refs/tags/v<VERSION>.tar.gz` 及 SHA-256。
   - `tools/fetch_runtime.py` 解压后执行 `GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w"` 编译 `./cmd/tailscaled` 与 `./cmd/tailscale`，并在 `tools/package_macos.py` 中统一执行 `codesign` 签入 `StarBridge.app`。

### 4.2 非管理员用户态隔离运行与 Watchdog

1. **Windows 命名管道与进程隔离**：
   - 严禁使用默认管理员管道 `\\.\pipe\ProtectedPrefix\Administrators\Tailscale\tailscaled`（普通用户权限会报 `Access is denied`，且会撞车系统已安装的官方 Tailscale 服务）。
   - 启动参数：
     ```text
     tailscaled.exe
       --tun=userspace-networking
       --socks5-server=127.0.0.1:<DYNAMIC_PORT>
       --statedir=<DataDir>\tailscale
       --state=<DataDir>\tailscale\tailscaled.state
       --socket=\\.\pipe\starbridge-ts-<DATA_DIR_HASH8>
     ```
   - 附加 `CREATE_NO_WINDOW` (`0x08000000`) 隐藏黑框，并将子进程绑定到 `client/src/process.rs` 的 Windows `ProcessJob`，确保主程序崩溃时自动回收子进程。

2. **macOS Socket 长度与路径隔离**：
   - Unix Domain Socket 路径上限为 104 字节，因此将 socket 置于 `/tmp/starbridge-<UID>-<DATA_DIR_HASH8>/tailscaled.sock`（父目录权限强制 `0700`），状态文件存于 `~/Library/Application Support/StarBridge/tailscale/tailscaled.state`：
     ```text
     tailscaled
       --tun=userspace-networking
       --socks5-server=127.0.0.1:<DYNAMIC_PORT>
       --statedir=<DataDir>/tailscale
       --state=<DataDir>/tailscale/tailscaled.state
       --socket=/tmp/starbridge-<UID>-<DATA_DIR_HASH8>/tailscaled.sock
     ```

3. **运行时共享文件（`<DataDir>/runtime.json`，权限 `0600`）**：
   - 每次拉起 `tailscaled` 前先通过 `127.0.0.1:0` 选取空闲回环端口，就绪后原子写入 `<DataDir>/runtime.json`：
     `{ "socks5_addr": "127.0.0.1:54321", "socket_path": "...", "tailscale_bin": "...", "self_peer_name": "...", "pid": 12345, "updated_at": ... }`
   - 同时将账号同步下来的 `device_profiles` 缓存在 `<DataDir>/device-profiles.json`（权限 `0600`），供 `starbridge-mcp` 离线零延迟读取。

4. **Watchdog 守护循环（每 3~5 秒）与登出清理**：
   - 检查 `tailscaled` 子进程存活，意外退出则指数退避重启并更新 `runtime.json`；
   - 执行 `tailscale --socket <SOCKET> status --json` 解析 `BackendState`、`Self` 与 `Peer` Map，更新 UI 快照（若 `Self.DNSName` 首段与初始 `peer_name` 因重名被 Headscale 追加了 `-1` 后缀，自动同步修正本机 `self_peer_name`）；
   - 若已登录状态下 `BackendState == "NeedsLogin"`，自动调服务端 `/api/v1/tailscale/bootstrap`（`request_pre_auth_key: true`）并执行 `tailscale --socket <SOCKET> up --login-server=<control_url> --auth-key=<key> --hostname=<peer_name> --accept-routes=false`；
   - 退出登录时：执行 `tailscale --socket <SOCKET> logout`，终止 `tailscaled`，清理 `<DataDir>/tailscale`、`runtime.json`、`device-profiles.json` 与加密会话凭证文件。

### 4.3 `starbridge-mcp proxy %h %p` 与双向「仅限直连」合规熔断

纯净 Windows 系统自带 `ssh.exe` 但不自带 `nc.exe` / `connect.exe`，且用户态 SOCKS5 对 MagicDNS 短域名解析偶发失效。统一由 `starbridge-mcp` 提供 `proxy <host> <port>` 子命令充当本地 `ProxyCommand` 转接器与合规守门员：

1. 读取 `<DataDir>/runtime.json` 与 `<DataDir>/device-profiles.json`；
2. 执行 `tailscale --socket <SOCKET> status --json`，按 `<host>`（匹配 `peer_name` / `DNSName` 首段 / `display_name` / IP）查出目标节点对应的 `TailscaleIPs` IPv4 地址（`100.64.x.y`）及当前直连状态 `CurAddr`；
3. **双向「仅限直连」合规强制校验**：
   - 判定条件：`effective_direct_only = self_profile.direct_only || target_profile.direct_only`（一旦某台敏感内网电脑开启「仅限直连」，**别人连它**与**它主动连别人**双向均严禁业务数据走公网 DERP 中转）；
   - **建连前预打洞（0 业务数据上公网）**：当 `effective_direct_only == true` 且目标节点当前 `CurAddr.is_empty()` 时，**暂不建立 SOCKS5 连接**，先调用 `tailscale --socket <SOCKET> ping --until-direct --c=5 --timeout=1s <100.64.x.y>`（经过公网的仅为空白打洞信令）；若返回非 0 或复查 `CurAddr` 仍为空，向 `stderr` 输出明确合规拦截提示并以非 0 状态码退出，确保 **0 字节 SSH 数据流经公网中转**；
   - **传输中掉线熔断**：当 `effective_direct_only == true` 时，在双向转发期间每 1 秒复查一次目标节点的 `CurAddr`，一旦直连断开退回中转，立即主动关闭本地流。
4. 向 `127.0.0.1:<DYNAMIC_PORT>` 执行标准 RFC 1928 SOCKS5 无认证握手 + `CONNECT 100.64.x.y:<port>`，随后 `tokio::io::copy_bidirectional` 桥接 `stdin/stdout` 与 TCP 流。

**客户端点击「打开 SSH」唤起系统终端**：
- 执行命令：`ssh -o 'ProxyCommand="<starbridge-mcp绝对路径>" proxy %h %p' <ssh_user>@<peer_name>`
- Windows：优先使用 `wt.exe --title "SSH - <display_name>" cmd /k ...`（未安装 Windows Terminal 时回退 `powershell.exe -NoExit -Command ...` 或 `cmd.exe /k ...`）；
- macOS：使用 `/usr/bin/osascript` 调用 `Terminal.app` 执行 `do script` 并 `activate`。

---

## 五、`starbridge-mcp`（AI MCP Server）接口规格

- **运行形态**：`client/src/bin/starbridge-mcp.rs` 独立二进制（与主客户端共用底层辅助模块或轻量逻辑），无子命令启动时进入 **MCP JSON-RPC 2.0 `stdio` 模式**（支持 `--data-dir` 可选参数；一切日志严格写 `stderr`，确保 `stdout` 仅输出纯净 JSON-RPC 消息）。
- **SSH 执行方案**：使用 `tokio::process::Command` 调用系统原生 `ssh`（完全复用用户本机 `~/.ssh` 密钥、SSH Agent 与 `known_hosts`，零额外密码学库膨胀）。

### 5.1 工具 1：`list_devices`
- **描述**：列出当前账号组网下的本机与所有远端设备（含业务名称、备注、系统类型、在线状态、仅限直连属性与默认 SSH 用户名）。
- **输入 Schema**：`{ "type": "object", "properties": {}, "additionalProperties": false }`
- **输出 JSON 示例**：
  ```json
  {
    "self_device": {
      "name": "家里Mac",
      "note": "",
      "peer_id": "zack-mbp",
      "os": "macOS",
      "online": true,
      "direct_only": false
    },
    "peers": [
      {
        "name": "侠客喵",
        "note": "公司内网开发机 / 可访问内部测试服",
        "peer_id": "win-9c4e12",
        "os": "windows",
        "online": true,
        "connection_mode": "direct",
        "direct_only": true,
        "ssh_user": "zack"
      }
    ]
  }
  ```

### 5.2 工具 2：`ssh_exec`
- **描述**：通过 StarBridge 组网在指定远端设备上非交互执行 Shell 命令并返回退出码与标准输出/错误。
- **输入 Schema**：
  - `device` (`string`, **必填**)：目标设备的业务名称（如 `"侠客喵"`，不区分首尾空白）或底层 `peer_id`（如 `"win-9c4e12"`）。
  - `command` (`string`, **必填**)：要在远端执行的命令。
  - `ssh_user` (`string`, 可选)：覆盖该设备已保存的默认 `ssh_user`（均未配置时回退本机当前系统用户名）。
  - `port` (`integer`, 可选，默认 `22`)：远端 SSH 端口。
  - `timeout_secs` (`integer`, 可选，默认 `30`，范围 `1..=300`)：命令超时秒数。
- **执行与保护细节**：
  - 调用参数：
    `ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ProxyCommand="<self_exe> proxy %h %p" -p <port> <ssh_user>@<peer_id> -- <command>`
  - 超时控制：`kill_on_drop(true)` + `tokio::time::timeout`，超时立即终止子进程并返回 `timed_out: true`；
  - 输出截断：`stdout` 与 `stderr` 分别限制最大 `64 KB`，在合法 UTF-8 字符边界安全截断并返回 `truncated: true`；
  - 免密引导：当 `exit_code == 255` 且 `stderr` 含 `Permission denied` 时，附加 `hint` 提示用户先在客户端点击「打开 SSH」验证登录或为目标机配置 `~/.ssh/authorized_keys` 公钥。

---

## 六、桌面端三大已知 Bug 修复与极简两页式 UI

### 6.1 桌面端三大已知问题修复方案

1. **macOS 最小化/关闭进托盘后 Dock 图标残留（`client/src/desktop.rs`）**：
   - 关闭主窗口进托盘时：先执行 `window.hide()`，随后在 `#[cfg(target_os = "macos")]` 下调用 `let _ = handle.set_activation_policy(tauri::ActivationPolicy::Accessory);` 隐藏 Dock 图标；
   - 从菜单栏托盘恢复窗口（`restore_main`）或触发 `RunEvent::Reopen` 时：先调用 `let _ = handle.set_activation_policy(tauri::ActivationPolicy::Regular);`，再执行 `window.show()`、`window.unminimize()`、`window.set_focus()`。

2. **macOS Keychain 反复弹窗（`client/src/secure_store.rs`）**：
   - 彻底删除 `secure_store.rs` 中的 `Security.framework`（`SecKeychain*` FFI）及旧版钥匙串恢复交互流程；
   - 跨平台统一在应用数据目录（Unix 目录权限 `0700`）下采用 `0600` 文件权限 + `chacha20poly1305` 本地轻量对称加密（自动生成并保存 `<DataDir>/secret.key` 32 字节随机密钥，权限 `0600`，每次写入生成 12 字节随机 Nonce），仅加密存储 `{ server_url, username, access_token, expires_at }`，**绝不落盘密码原文**。

3. **多屏 / 跨屏 DPI 切换导致窗口尺寸错乱（`client/src/desktop.rs`）**：
   - 移除原有的 `.min_inner_size(900.0, 600.0)` + `.max_inner_size(900.0, 600.0)` + `.resizable(false)` 锁死配置；
   - 调整为紧凑工具窗默认逻辑尺寸 `LogicalSize::new(480.0, 600.0)`，`.min_inner_size(400.0, 480.0)`，`.resizable(true)`；
   - 监听 `WindowEvent::ScaleFactorChanged` 并在 `restore_main` 恢复窗口时用 `tauri::Size::Logical` 校验窗口尺寸（若异常越界则复位至标准 `LogicalSize`），前端 CSS 全程采用流式自适应布局。

### 6.2 常驻体验与两页式 UI 规格

- **开机自启与托盘常驻**：集成 `tauri-plugin-autostart = "2"`（自启参数传 `--minimized`，开机后直接后台拉起 `tailscaled` 静默驻留托盘；用户手动启动则显示主窗口；关闭窗口隐藏进托盘，托盘右键提供「打开主界面」与「退出」）。
- **页面 1（未登录页）**：
  - 3 个输入框：`服务器 URL`（仅 `placeholder="https://your-server.example.com"`，回填本地上次地址）+ `用户名` + `密码`（注册态可加确认密码或单框切换）；
  - 登录 / 注册模式切换（若 `/api/health` 返回 `allow_registration: false`，隐藏注册入口或给出明确提示）；
  - 右上角轻量中 / EN 语言切换。
- **页面 2（已登录页）**：
  - **顶部本机栏**：本机业务名（可点击编辑）+ 当前账号 + 组网状态徽章（`已组网` / `正在连接…` / `异常重连中`）+ 开机自启开关 +「退出登录」；
  - **本机 22 端口温和提醒**：后台每 15 秒用 `TcpStream::connect_timeout("127.0.0.1:22", 200ms)` 检测一次；若未监听，显示单行浅色提示条：`本机 SSH 服务 (22 端口) 未开启，其他设备暂无法连入本机`；
  - **设备列表**：在线设备置顶（绿点），离线设备靠后（灰点）。每行仅展示：
    - **唯一业务名称**（如 `侠客喵`）+ 系统标签（`Windows` / `macOS` / `Linux`）；若填了 `note`，在名称下方显示一行浅灰小字备注（未填则完全隐形）；
    - **「仅限直连」** 快捷开关 + 目标机 `SSH 用户名`；
    - **「打开 SSH」** 主按钮 + 轻量「编辑（✎）」入口（展开行内编辑：修改业务名称、选填备注、修改 SSH 用户名；若设备离线，额外提供「移除离线设备」按钮清理僵尸节点）；
  - **底部操作栏**：「复制 MCP 配置」按钮（一键复制包含当前 `starbridge-mcp` 绝对路径的标准 `mcpServers` JSON 配置）。

---

## 七、分阶段工程实施清单（Phase 0 → Phase 6）

每个阶段完成后均须通过 `cargo check` / `cargo test` 及代码守护检查（`jojo_guard.py check --repo .`），并独立提交中文 Git Commit。

### Phase 0：清理未跟踪文件与建立重构分支
- [x] 清理工作区未跟踪的历史临时文件与目录：`1.patch`、`deploy/nginx/`、`design/icon-redesigns/`、`docs/lan-mode-decision-checklist.md`、`docs/vm-mode-prototypes.md`、`ui-prototypes/`。
- [x] 从 `master` 切出重构分支 `refactor/minimal-tailscale`。

### Phase 1：砍除旧模块、精简依赖与重写 `protocol`
- [x] 删除旧目录与文件：
  - `admin-ui/`、`vendor/manifest.linux-arm64.toml`、`tools/popup-step-diagnostic/`、`tools/test-peer-connectivity.py`、`tools/test_windows_ssh_console.py`、`start-controller.bat`、`start-executor.bat`、`start-node.bat`、`deploy/windows/`；
  - `server/src/diagnostics.rs`、`server/src/enrollment.rs`、`server/src/route_ready.rs`；
  - `client/src/lan.rs`、`client/src/connections.rs`、`client/src/diagnostics.rs`、`client/src/history.rs`、`client/src/enrollment.rs`、`client/src/profiles.rs`、`client/src/profile.rs`、`client/src/startup.rs`、`client/src/bin/starbridge-ssh-session.rs`。
- [x] 清理根 `Cargo.toml`、`server/Cargo.toml`、`client/Cargo.toml`：移除 `libp2p`、`futures`、`webbrowser`、`machine-uid`（如无需）等冗余依赖；按需引入 `argon2`（服务端）、`chacha20poly1305` + `rand`（客户端加密存储）、`tauri-plugin-autostart`（客户端开机自启）。
- [x] 重写 `protocol/src/lib.rs`，定义精简 DTO 并补齐序列化单测；全仓检索确保无任何私有域名硬编码。

### Phase 2：实现极简 `starbridge-server` 与 Headscale 网关
- [x] 新增 `server/src/headscale.rs`：封装 Headscale 用户查询/创建（`u-<slug>-<hash8>` + 兼容解析 `uint64` `user.id`）、10 分钟单次 Pre-Auth Key 签发、按账号归属校验并删除离线节点。
- [x] 重写 `server/src/lib.rs` 与 `server/src/main.rs`：实现 Argon2id 账号注册/登录/登出、`tailscale/bootstrap`、`devices/profiles` 读写与离线设备删除、`server-state.json` 原子持久化。
- [x] 新增 `deploy/headscale/policy.hujson`（`autogroup:self` + `ip: ["tcp:22"]`）。
- [x] 编写基于本地 Mock Headscale Axum 服务的完整服务端集成测试（覆盖注册开关、中文用户名映射、Pre-Auth Key 申请、设备重命名唯一性校验、离线节点移除）。

### Phase 3：`tailscaled` 运行时获取脚本与客户端守护引擎
- [x] 改造 `vendor/manifest.toml`（锁定官方 Windows AMD64 `.msi` URL + SHA-256）、`vendor/manifest.darwin-arm64.toml`（锁定官方 GitHub Release 源码 `.tar.gz` + SHA-256）与 `tools/fetch_runtime.py`（Windows 静态解包 MSI 并校验 Tailscale Inc. 官方 Authenticode 数字签名；macOS 执行 Go 编译）。
- [x] 重写 `client/src/secure_store.rs`：移除 macOS Keychain FFI，实现跨平台 `0600` + `chacha20poly1305` 本地会话存储（仅存 `server_url`、`username`、`access_token`）及单元测试。
- [x] 新增 `client/src/tailscale.rs`：实现双平台隔离 `--socket` / `--state`、动态回环 SOCKS5 端口分配、`runtime.json` 原子更新、`tailscale status --json` 解析、Watchdog 自动拉起/重连及登出 `tailscale logout` 清理。

### Phase 4：实现 `starbridge-mcp`（`proxy` 桥接 + MCP `stdio` 服务）
- [x] 新增 `client/src/bin/starbridge-mcp.rs`（公共逻辑可复用 `starbridge_client` 库模块）：
  - `starbridge-mcp proxy <host> <port>`：读 `runtime.json` 与 `device-profiles.json`、解析节点 `100.64.x.y`、执行双向 `direct_only` 合规保护（建连前 `tailscale ping --until-direct` + 转发期 `CurAddr` 秒级熔断巡检）、标准 SOCKS5 `CONNECT` 与双向流复制；
  - 默认模式：标准 MCP JSON-RPC 2.0 `stdio` 服务端，实现 `initialize`、`notifications/initialized`、`tools/list`、`tools/call`（`list_devices` 与 `ssh_exec`，含 `kill_on_drop` 超时强杀与 64KB UTF-8 安全截断）。
- [x] 编写 SOCKS5 握手协议、UTF-8 截断、名称到 `peer_id` 映射及 MCP JSON-RPC 协议单测。

### Phase 5：桌面端三大 Bug 修复与两页式极简 UI 重写
- [x] 重写 `client/src/lib.rs`、`client/src/account.rs`、`client/src/main.rs` 与 `client/src/desktop.rs`：
  - 修复 macOS 托盘隐藏/恢复时的 `ActivationPolicy::Accessory` ↔ `Regular` 切换；
  - 修复多屏 DPI `LogicalSize(480, 600)`、`resizable(true)` 与 `ScaleFactorChanged` / `restore_main` 尺寸校正；
  - 集成 `tauri-plugin-autostart`（`--minimized` 静默驻留托盘）、跨平台「打开 SSH」终端拉起、本机 `127.0.0.1:22` 探测与「复制 MCP 配置」。
- [x] 重写 `client-ui/index.html`、`client-ui/style.css`、`client-ui/app.js`、`client-ui/i18n.js`：落地清爽的两页式界面（3 框登录/注册页 + 已登录设备列表页，支持行内改名、选填隐形备注、`仅限直连` 开关、离线设备移除及中英双语切换），并更新 `tools/test_client_ui.cjs` / `tools/test_client_i18n.cjs`。

### Phase 6：打包流水线精简与全链路验收
- [x] 更新 `tools/package_windows.py`、`tools/package_macos.py`、`tools/package_server.py`、`tools/release_metadata.py` 及 `tools/test_package_*.py`：
  - 客户端包包含主程序、`starbridge-mcp`、`tailscaled`、`tailscale` 及 Tailscale 许可证；
  - 服务端包精简为纯单二进制归档（移除 `frps`）；
  - `release_metadata.py` 与 `.github/workflows/release.yml` 收敛为 3 个发布产物：`client-windows-x86_64.zip`、`client-darwin-arm64.zip`、`server-linux-arm64.tar.gz`。
- [x] 更新 `README.md` 与 `docs/architecture.md`，运行 `cargo test --workspace` 与 `python -m unittest discover -s tools -p "test_package*.py" -v` 全绿通过。

### 后续加固：复杂网络环境与本地有界滚动日志
- [x] Windows 非管理员稳定运行加固：`tailscaled` 跨平台统一启用 `--port=0` 与 `--no-logs-no-support`，Windows 额外传入 `--windows-mode=dev` 与 `--syspolicy-file=` 并维护静默 `tailscale debug watch-ipn --peer-changes=false --peer-patches=false` 保活子进程；本地 SOCKS5 端口优先分配高位段 `18555..=18655`（全占时回退 `127.0.0.1:0`）。
- [x] 代理环境隔离与 TUN Fake-IP 温和提醒：`reqwest::Client` 启用 `.no_proxy()`，`tailscaled` / `tailscale` / `ssh` 子进程统一清除代理环境变量并设 `NO_PROXY=*`；后台轻量检测 `198.18.0.0/15` Fake-IP 劫持并在已登录页顶部展示中英双语温和提醒。
- [x] 有界滚动诊断日志（`<DataDir>/logs/`，`0700`）：`starbridge.log` 与 `tailscaled.log` 均按 2 MB 自动轮转为 `.prev.log`（`tailscaled` 以文件句柄零死锁落盘，失败时自动附带末尾错误摘要），并提供托盘「打开日志目录」与底部「查看日志」入口。
- [x] 真机集成冒烟测试通过：使用 `state/runtime/tailscaled.exe` 验证无管理员拉起、保活子进程、`NeedsLogin` 状态查询与日志写入。
