(function () {
  'use strict';

  const STORAGE_KEY = 'starbridge.language';
  const SUPPORTED = new Set(['system', 'zh-CN', 'en']);

  const english = {
    '跟随系统': 'System default',
    '最小化': 'Minimize',
    '关闭': 'Close',
    '关闭到托盘': 'Close to tray',
    '登录': 'Sign in',
    '注册账号': 'Create account',
    '连接自有控制面，免管理员后台常驻组网': 'Connect to your self-hosted control plane in userspace',
    '服务器 URL': 'Server URL',
    '用户名': 'Username',
    '密码': 'Password',
    '确认密码': 'Confirm password',
    '没有账号？': 'No account?',
    '去注册': 'Create one',
    '已有账号？': 'Already have an account?',
    '去登录': 'Sign in',
    '当前服务器未开放公开注册': 'Public registration is disabled on this server',
    '已组网': 'Connected',
    '正在连接…': 'Connecting…',
  '已连接(组网中...)': 'Connected (joining...)',
    '异常重连中': 'Reconnecting',
    '未连接': 'Offline',
    '编辑本机信息': 'Edit this computer',
    '开机自启': 'Launch at login',
    '退出登录': 'Sign out',
    '检测到代理软件 TUN (Fake-IP) 劫持了服务器域名，建议在代理软件中将控制面与 Headscale 域名设为直连 (DIRECT / fake-ip-filter)': 'Proxy TUN (Fake-IP) is intercepting your server domain; add your server & Headscale domains to DIRECT / fake-ip-filter for direct P2P',
    '暂无其他设备，在另一台电脑登录同一账号即可互连': 'No peer devices yet. Sign in with the same account on another computer.',
    '直连': 'Direct',
    '内网直连': 'LAN Direct',
    '公网直连': 'WAN Direct',
    '中转': 'Relay',
    '可内网直连': 'LAN Ready',
    '可公网直连': 'WAN Ready',
    '仅中转': 'Relay Only',
    '已连接 · 内网直连': 'Active · LAN',
    '已连接 · 公网直连': 'Active · WAN',
    '已连接 · 中转': 'Active · Relay',
    '连接中…': 'Connecting…',
    '暂不可达': 'Unreachable',
    '在线': 'Online',
    '在线 · 待命': 'Online · Standby',
    '离线': 'Offline',
    '当前登录账号': 'Signed-in account',
    '设置': 'Settings',
    '语言': 'Language',
    '服务器地址': 'Server URL',
    '复制服务器地址': 'Copy Server URL',
    '已复制服务器地址': 'Server URL copied',
    '测速刷新': 'Ping Refresh',
    '测速中…': 'Pinging…',
    '升级 v{0}': 'Update v{0}',
    '升级中…': 'Updating…',
    '升级包下载中': 'Downloading update',
  '更新包下载中': 'Downloading update',
    '下载中 {0}%': 'Downloading {0}%',
    '正在后台下载 v{0} 更新包': 'Downloading v{0} update in background',
    '新版本已在后台就绪，点击重启生效': 'Update ready in background; click to restart',
    '点击授权管理员权限并升级到新版本': 'Click to grant admin permission and install update',
    '等待空闲重启…': 'Waiting for idle…',
    '连接停止 5 秒后将自动重启升级，点击可取消': 'Will restart to update 5s after connections end; click to cancel',
    '当前有活跃连接': 'Active Connections',
    '正在连接设备：{0}': 'Connected to: {0}',
    '当前有 {0} 个入站 SSH 连接': '{0} active inbound SSH session(s)',
    '{0}。立即重启升级会中断当前会话，是否继续？': '{0}. Restarting now will interrupt active sessions. Continue?',
    '当前有活跃连接，立即重启升级会中断当前会话，是否继续？': 'Active connections detected. Restarting now will interrupt them. Continue?',
    '立即重启': 'Restart Now',
    '连接停止后自动重启': 'Restart When Idle',
    '已预约：连接停止后将自动重启升级': 'Scheduled: will restart to update when idle',
    '已取消自动重启升级': 'Canceled scheduled restart',
    '配置本机签名': 'Setup Local Sign',
    '创建一次本机信任证书，避免升级后反复弹出系统授权窗口': 'Create a local signing cert once to keep macOS permissions across updates',
    '尚未配置本机信任证书。创建一次后，后续版本升级将自动保留 macOS 系统授权，无需每次重复允许访问文件夹（首次信任需确认一次系统密码或触控 ID）。': 'No local signing certificate found. Creating one keeps macOS folder permissions across future updates without repeated prompts (requires one-time password or Touch ID).',
    '暂不配置': 'Not Now',
    '立即配置': 'Setup Now',
    '配置中…': 'Setting up…',
    '已启用本机签名，后续升级将自动保留系统授权': 'Local signing enabled; future updates will keep system permissions',
    '已完成路径与延迟探测': 'Path & latency updated',
    '仅限直连': 'Direct only',
    '打开 SSH': 'Open SSH',
    '复制 SSH 命令': 'Copy SSH Command',
    '已复制 SSH 命令': 'SSH command copied',
    '编辑': 'Edit',
    '业务名称': 'Device name',
    '选填备注（如用途/环境，供 AI 参考）': 'Optional note (shown to AI via MCP)',
    '移除离线设备': 'Remove offline device',
    '取消': 'Cancel',
    '保存': 'Save',
    '复制 MCP 配置': 'Copy MCP config',
    '查看日志': 'Logs',
    '已打开日志目录': 'Opened logs folder',
    '供本机 AI 直连远端 SSH': 'For local AI to run remote SSH via MCP',
    '已复制 MCP 配置': 'MCP config copied',
    '复制失败，请检查剪贴板权限': 'Copy failed; check clipboard permissions',
    '已唤起系统 SSH 终端': 'Opened system SSH terminal',
    '设备信息已更新': 'Device profile saved',
    '已移除离线设备': 'Offline device removed',
    '两次输入的密码不一致': 'Passwords do not match',
    '请输入服务器 URL、用户名和密码': 'Please enter server URL, username, and password',
  };

  const serverErrors = new Map([
    ['用户名或密码错误', 'Incorrect username or password'],
    ['账户不存在或密码不正确，请检查后登录或注册', 'Account not found or incorrect password'],
    ['当前服务器未开放公开注册', 'Public registration is disabled on this server'],
    ['该用户名已被注册', 'This username is already taken'],
    ['两次输入的密码不一致', 'Passwords do not match'],
    ['同账号下已存在同名设备，请使用其他名称', 'Another device on this account already uses that name'],
    ['该设备当前在线，仅允许移除离线设备', 'This device is currently online; only offline devices can be removed'],
    ['登录凭证已过期，请重新登录', 'Session expired; please sign in again'],
    ['请输入用户名（2~32 字符）和至少 6 位密码', 'Enter a username (2-32 chars) and a password of at least 6 characters'],
    ['服务器 URL 必须以 https:// 或 http:// 开头', 'Server URL must start with https:// or http://'],
    ['请输入服务器 URL（例如 https://your-server.example.com）', 'Please enter a server URL (e.g. https://your-server.example.com)'],
    ['请输入服务器 URL、用户名和密码', 'Please enter server URL, username, and password'],
    ['服务器 URL 不能包含空白字符', 'Server URL must not contain whitespace'],
    ['登录已失效，请重新登录', 'Session expired; please sign in again'],
    ['登录令牌已过期，请重新登录', 'Session token expired; please sign in again'],
    ['请先登录账号', 'Please sign in first'],
    ['已取消管理员授权，未执行升级', 'Administrator authorization was canceled; update was not applied'],
    ['已取消系统信任授权，未完成本机签名配置', 'System trust authorization was canceled; local signing was not configured'],
    ['当前没有待应用的更新版本', 'No prepared update is currently available'],
    ['升级正在执行中，请勿重复点击', 'An update is already in progress'],
    ['未找到指定的离线设备记录', 'Offline device record was not found'],
    ['用户名长度须在 2 到 32 个字符之间', 'Username must be between 2 and 32 characters'],
    ['密码长度须在 6 到 128 个字符之间', 'Password must be between 6 and 128 characters'],
    ['设备备注仅支持单行文本', 'Device note must be a single line'],
  ]);
  const reverseErrors = new Map([
    ...Object.entries(english).map(([zh, en]) => [en, zh]),
    ...[...serverErrors.entries()].map(([zh, en]) => [en, zh]),
  ]);

  function readSaved() {
    try {
      const v = localStorage.getItem(STORAGE_KEY);
      return SUPPORTED.has(v) ? v : 'system';
    } catch {
      return 'system';
    }
  }

  let pref = readSaved();

  function systemLocale() {
    const langs = (navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language || '']);
    const first = String(langs[0] || '').toLowerCase();
    return first.startsWith('zh') ? 'zh-CN' : 'en';
  }

  function locale() {
    return pref === 'system' ? systemLocale() : pref;
  }

  function syncLangAttr() {
    if (document && document.documentElement) {
      document.documentElement.lang = locale();
    }
  }

  function setPreference(next) {
    if (!SUPPORTED.has(next)) return false;
    pref = next;
    syncLangAttr();
    try {
      localStorage.setItem(STORAGE_KEY, next);
      return true;
    } catch {
      return false;
    }
  }

  function t(key, ...args) {
    const template = locale() === 'en' ? (Object.hasOwn(english, key) ? english[key] : key) : key;
    return template.replace(/\{(\d+)\}/g, (m, idx) => (idx < args.length ? String(args[idx]) : m));
  }

  function source(msg) {
    const s = String(msg || '');
    return reverseErrors.get(s) || s;
  }

  function message(msg) {
    const zh = source(msg);
    if (locale() !== 'en') return zh;
    if (serverErrors.has(zh)) return serverErrors.get(zh);
    if (Object.hasOwn(english, zh)) return english[zh];
    if (zh.startsWith('无法连接服务器:')) {
      return 'Cannot reach server:' + zh.slice('无法连接服务器:'.length);
    }
    if (zh.startsWith('启动新版客户端失败:')) {
      return 'Failed to launch updated client:' + zh.slice('启动新版客户端失败:'.length);
    }
    if (zh.startsWith('macOS 管理员授权升级失败:')) {
      return 'macOS administrator update failed:' + zh.slice('macOS 管理员授权升级失败:'.length);
    }
    return zh;
  }

  window.addEventListener('languagechange', syncLangAttr);
  window.addEventListener('storage', (ev) => {
    if (!ev || ev.key === null || ev.key === STORAGE_KEY) {
      pref = SUPPORTED.has(ev && ev.newValue) ? ev.newValue : readSaved();
      syncLangAttr();
    }
  });

  syncLangAttr();
  window.StarBridgeI18n = {
    locale,
    systemLocale,
    preference: () => pref,
    setPreference,
    t,
    message,
    source,
    english,
  };
})();
