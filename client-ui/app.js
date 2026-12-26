(function () {
  'use strict';

  const i18n = window.StarBridgeI18n;
  const t = (...args) => i18n.t(...args);
  const hasTauri = Boolean(window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke);
  const isFrameless = Boolean(window.__STARBRIDGE_FRAMELESS__);
  const isMacOverlay = Boolean(window.__STARBRIDGE_MACOS_OVERLAY__);
  const hasTray = Boolean(window.__STARBRIDGE_TRAY__);

  if (isFrameless) document.documentElement.classList.add('frameless');
  if (isMacOverlay) document.documentElement.classList.add('macos-overlay');

  const ui = {
    version: '',
    state: null,
    autostart: false,
    authMode: 'login',
    authDraft: { server_url: '', username: '', password: '', confirm_password: '' },
    authTouchedUrl: false,
    authTouchedUser: false,
    errorSource: '',
    dismissedBackendError: '',
    busy: false,
    pinging: false,
    updating: false,
    updateConfirm: null,
    localSignModalOpen: false,
    localSignBusy: false,
    localSignAutoShown: false,
    editingPeer: null,
    editDraft: { display_name: '', note: '', ssh_user: '', direct_only: false },
    menuOpen: false,
    settingsOpen: false,
  };

  let toastTimer = null;
  let lastSnapshotKey = '';
  let lastShellKey = '';
  let lastPeersKey = '';

  function snapshotShellKey(snap) {
    if (!snap || !snap.logged_in) {
      return JSON.stringify(snap);
    }
    const upd = snap.update;
    const updShell = upd
      ? {
          status: upd.status,
          version: upd.version,
          needs_elevation: upd.needs_elevation,
          scheduled_on_idle: Boolean(upd.scheduled_on_idle),
          error: upd.error || null,
        }
      : null;
    return JSON.stringify({
      logged_in: snap.logged_in,
      version: snap.version,
      server_url: snap.server_url,
      username: snap.username,
      last_error: snap.last_error,
      tun_fake_ip_detected: snap.tun_fake_ip_detected,
      macos_local_sign_needed: Boolean(snap.macos_local_sign_needed),
      self_device: snap.self_device,
      update: updShell,
    });
  }

  function patchDownloadButtonInPlace(upd) {
    const btn = document.getElementById('update-downloading-btn');
    if (!btn) return false;
    const hasPct = typeof upd.progress === 'number' && Number.isFinite(upd.progress);
    const pct = hasPct ? Math.max(0, Math.min(100, Math.round(upd.progress))) : 0;
    const tip = formatDownloadTooltip(upd);
    btn.style.setProperty('--dl-progress', `${pct}%`);
    const tipEl = document.getElementById('update-downloading-tooltip');
    if (tipEl) tipEl.textContent = tip;
    return true;
  }

  function patchMainPageInPlace(snap) {
    const listEl = document.getElementById('device-list');
    const badgeEl = document.getElementById('network-badge');
    if (!listEl || !badgeEl) return false;

    const nextPeersKey = JSON.stringify(snap.peers || []);
    if (nextPeersKey !== lastPeersKey) {
      listEl.innerHTML = renderPeersListHtml(snap);
      const pingBtn = document.getElementById('ping-peers-btn');
      if (pingBtn) {
        const hasOnlinePeers = (snap.peers || []).some((p) => p.online);
        pingBtn.disabled = !hasOnlinePeers || ui.pinging;
      }
    }

    const [badgeCls, badgeLabel] = networkBadge(snap.network_state);
    badgeEl.className = `badge ${badgeCls}`;
    badgeEl.textContent = badgeLabel;

    if (snap.update && snap.update.status === 'downloading') {
      if (!patchDownloadButtonInPlace(snap.update)) return false;
    }
    return true;
  }

  function isEditingInput() {
    const el = document.activeElement;
    if (!el || !(el instanceof HTMLElement)) return false;
    return el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT' || el.isContentEditable;
  }

  async function callBackend(command, payload) {
    if (hasTauri) {
      try {
        return await window.__TAURI__.core.invoke(command, payload || {});
      } catch (err) {
        // Tauri v2 invoke 报错时 reject 的是纯字符串，统一转为 Error 以避免 err.message 为 undefined。
        if (err instanceof Error) throw err;
        throw new Error(String(err ?? '未知错误'));
      }
    }
    const map = {
      client_version: ['GET', '/api/health'],
      client_state: ['GET', '/api/state'],
      client_probe_server: ['POST', '/api/probe', payload && payload.form],
      client_login: ['POST', '/api/login', payload && payload.form],
      client_register: ['POST', '/api/register', payload && payload.form],
      client_logout: ['POST', '/api/logout', {}],
      client_update_profile: ['POST', '/api/devices/profile', payload && payload.form],
      client_delete_device: ['POST', '/api/devices/delete', payload && payload.form],
      client_ping_peers: ['POST', '/api/devices/ping', {}],
      client_open_ssh: ['POST', '/api/ssh/open', payload && payload.form],
      client_ssh_command: ['POST', '/api/ssh/command', payload && payload.form],
      client_mcp_config: ['GET', '/api/mcp-config'],
      client_open_logs_dir: ['POST', '/api/logs/open', {}],
      client_apply_update: ['POST', '/api/update/apply', {}],
      client_schedule_update_on_idle: ['POST', '/api/update/schedule-idle', {}],
      client_cancel_scheduled_update: ['POST', '/api/update/cancel-idle', {}],
      client_setup_macos_local_sign: ['POST', '/api/macos/local-sign/setup', {}],
      client_dismiss_macos_local_sign_prompt: ['POST', '/api/macos/local-sign/dismiss', {}],
    };
    if (command === 'client_get_autostart') return false;
    if (command === 'client_set_autostart') return Boolean(payload && payload.enabled);
    if (command === 'client_set_desktop_locale' || command === 'client_window_action') return null;

    const spec = map[command];
    if (!spec) throw new Error('Unsupported command: ' + command);
    const [method, url, body] = spec;
    const resp = await fetch(url, {
      method,
      headers: body ? { 'Content-Type': 'application/json' } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
    return data;
  }

  async function writeClipboard(text) {
    if (hasTauri) {
      await window.__TAURI__.core.invoke('plugin:clipboard-manager|write_text', { text });
      return;
    }
    await navigator.clipboard.writeText(text);
  }

  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function showToast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.hidden = true; }, 2200);
  }

  function syncDesktopLocale() {
    callBackend('client_set_desktop_locale', { locale: i18n.locale() }).catch(() => {});
  }

  function osDisplay(raw, osVersion) {
    const ver = String(osVersion || '').trim();
    if (ver) return ver;
    const lower = String(raw || '').toLowerCase();
    if (lower.includes('win')) return 'Windows';
    if (lower.includes('mac') || lower.includes('darwin')) return 'macOS';
    if (lower.includes('linux')) return 'Linux';
    return 'Linux / Host';
  }

  function networkBadge(state) {
    if (state === 'connected') return ['badge-good', t('已组网')];
    if (state === 'reconnecting') return ['badge-bad', t('异常重连中')];
    if (state === 'connecting') return ['badge-warn', t('已连接(组网中...)')];
    return ['badge-warn', t('未连接')];
  }

  function peerModeBadge(peer) {
    if (!peer.online || peer.connection_mode === 'offline') {
      return null;
    }
    const fmt = (label) => (typeof peer.latency_ms === 'number' ? `${label} · ${peer.latency_ms} ms` : label);
    if (peer.active_session) {
      if (peer.connection_mode === 'lan_direct') {
        return ['tag tag-active', fmt(t('已连接 · 内网直连'))];
      }
      if (peer.connection_mode === 'wan_direct' || peer.connection_mode === 'direct') {
        return ['tag tag-active', fmt(t('已连接 · 公网直连'))];
      }
      return ['tag tag-active', fmt(t('已连接 · 中转'))];
    }
    if (peer.connection_mode === 'connecting') {
      return ['tag tag-connecting', t('连接中…')];
    }
    if (peer.connection_mode === 'lan_direct') {
      return ['tag tag-lan', fmt(t('可内网直连'))];
    }
    if (peer.connection_mode === 'wan_direct' || peer.connection_mode === 'direct') {
      return ['tag tag-wan', fmt(t('可公网直连'))];
    }
    if (peer.connection_mode === 'relay') {
      return ['tag tag-relay', fmt(t('仅中转'))];
    }
    if (peer.connection_mode === 'unreachable') {
      return ['tag tag-unreachable', t('暂不可达')];
    }
    return null;
  }

  function renderHeader() {
    const closeLabel = hasTray ? t('关闭到托盘') : t('关闭');
    const langLabel = i18n.locale() === 'en' ? 'EN / 中' : '中 / EN';
    const loggedIn = Boolean(ui.state && ui.state.logged_in);
    const username = (ui.state && ui.state.username) ? ui.state.username : '';
    const winControls = isFrameless
      ? `<div class="window-controls">
           <button type="button" class="window-button" data-action="window-minimize" title="${esc(t('最小化'))}" aria-label="${esc(t('最小化'))}">&#8211;</button>
           <button type="button" class="window-button window-close" data-action="window-close" title="${esc(closeLabel)}" aria-label="${esc(closeLabel)}">&#10005;</button>
         </div>`
      : '';
    const rightMeta = loggedIn
      ? (username ? `<span class="header-user" title="${esc(t('当前登录账号'))}">${esc(username)}</span>` : '')
      : `<button type="button" id="language-trigger" class="language-trigger" aria-haspopup="menu" aria-expanded="${ui.menuOpen ? 'true' : 'false'}">${esc(langLabel)}</button>`;
    return `<header class="app-header" data-drag-region="true">
      <span class="brand-mark" aria-hidden="true"></span>
      <span class="brand-title">StarBridge</span>
      <span class="app-version">${ui.version ? 'v' + esc(ui.version) : ''}</span>
      <div class="header-right">
        ${rightMeta}
        ${winControls}
      </div>
    </header>`;
  }

  function renderLanguageMenu() {
    const menu = document.getElementById('language-menu');
    if (!ui.menuOpen) {
      menu.hidden = true;
      return;
    }
    const pref = i18n.preference();
    const items = [
      ['system', t('跟随系统')],
      ['zh-CN', '简体中文'],
      ['en', 'English'],
    ];
    menu.innerHTML = items.map(([code, label]) =>
      `<button type="button" class="language-option" role="menuitemradio" data-language="${code}" aria-checked="${pref === code ? 'true' : 'false'}">
         <span>${esc(label)}</span>
         <span>${pref === code ? '&#10003;' : ''}</span>
       </button>`
    ).join('');
    menu.hidden = false;
  }

  function renderAuthPage() {
    const allowReg = ui.state ? ui.state.allow_registration : null;
    if (allowReg === false && ui.authMode === 'register') {
      ui.authMode = 'login';
    }
    const isReg = ui.authMode === 'register';
    const errText = ui.errorSource ? i18n.message(ui.errorSource) : '';

    return `<main class="auth-page">
      <form class="auth-card" data-form="auth" autocomplete="off" novalidate>
        <div class="auth-head">
          <h1>${esc(isReg ? t('注册账号') : t('登录'))}</h1>
          <p>${esc(t('连接自有控制面，免管理员后台常驻组网'))}</p>
        </div>
        ${errText ? `<div class="alert" role="alert">${esc(errText)}</div>` : ''}
        <div class="field">
          <label for="auth-server-url">${esc(t('服务器 URL'))}</label>
          <input id="auth-server-url" name="server_url" type="url" autocomplete="off" spellcheck="false" placeholder="https://your-server.example.com" value="${esc(ui.authDraft.server_url)}" required>
        </div>
        <div class="field">
          <label for="auth-username">${esc(t('用户名'))}</label>
          <input id="auth-username" name="username" type="text" autocomplete="off" spellcheck="false" value="${esc(ui.authDraft.username)}" required>
        </div>
        <div class="field">
          <label for="auth-password">${esc(t('密码'))}</label>
          <input id="auth-password" name="password" type="password" autocomplete="off" spellcheck="false" value="${esc(ui.authDraft.password)}" required>
        </div>
        ${isReg ? `<div class="field">
          <label for="auth-confirm">${esc(t('确认密码'))}</label>
          <input id="auth-confirm" name="confirm_password" type="password" autocomplete="off" spellcheck="false" value="${esc(ui.authDraft.confirm_password)}" required>
        </div>` : ''}
        <button type="submit" class="btn btn-primary" ${ui.busy ? 'disabled' : ''}>${esc(isReg ? t('注册账号') : t('登录'))}</button>
        <div class="auth-foot">
          ${allowReg === false
            ? `<span>${esc(t('当前服务器未开放公开注册'))}</span>`
            : `<span>${esc(isReg ? t('已有账号？') : t('没有账号？'))}</span>
               <button type="button" class="link-btn" data-action="auth-switch">${esc(isReg ? t('去登录') : t('去注册'))}</button>`}
        </div>
      </form>
    </main>`;
  }

  function renderInlineEditor(peerName, isOfflinePeer) {
    return `<form class="inline-editor" data-form="edit-profile" data-peer="${esc(peerName)}" autocomplete="off">
      <input class="inline-input" name="display_name" type="text" maxlength="64" autocomplete="off" spellcheck="false" placeholder="${esc(t('业务名称'))}" aria-label="${esc(t('业务名称'))}" value="${esc(ui.editDraft.display_name)}" required>
      <input class="inline-input" name="note" type="text" maxlength="120" autocomplete="off" spellcheck="false" placeholder="${esc(t('选填备注（如用途/环境，供 AI 参考）'))}" aria-label="${esc(t('选填备注（如用途/环境，供 AI 参考）'))}" value="${esc(ui.editDraft.note)}">
      <div class="editor-actions">
        ${isOfflinePeer
          ? `<button type="button" class="btn btn-sm btn-danger" data-action="delete-peer" data-peer="${esc(peerName)}">${esc(t('移除离线设备'))}</button>`
          : `<label class="toggle-label"><input type="checkbox" name="direct_only" ${ui.editDraft.direct_only ? 'checked' : ''}><span>${esc(t('仅限直连'))}</span></label>`}
        <div class="editor-right">
          <button type="button" class="btn btn-sm" data-action="cancel-edit">${esc(t('取消'))}</button>
          <button type="submit" class="btn btn-sm btn-primary" ${ui.busy ? 'disabled' : ''}>${esc(t('保存'))}</button>
        </div>
      </div>
    </form>`;
  }

  function formatSizeMB(bytes) {
    if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) return '';
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  function formatSpeed(bps) {
    if (typeof bps !== 'number' || !Number.isFinite(bps) || bps <= 0) return '';
    if (bps >= 1024 * 1024) return `${(bps / (1024 * 1024)).toFixed(1)} MB/s`;
    if (bps >= 1024) return `${Math.round(bps / 1024)} KB/s`;
    return `${Math.round(bps)} B/s`;
  }

  function formatDownloadTooltip(upd) {
    const parts = [t('正在后台下载 v{0} 更新包', upd.version)];
    if (typeof upd.progress === 'number' && Number.isFinite(upd.progress)) {
      parts.push(`${Math.max(0, Math.min(100, Math.round(upd.progress)))}%`);
    }
    if (typeof upd.downloaded_bytes === 'number' && typeof upd.total_bytes === 'number' && upd.total_bytes > 0) {
      parts.push(`${formatSizeMB(upd.downloaded_bytes)} / ${formatSizeMB(upd.total_bytes)}`);
    } else if (typeof upd.downloaded_bytes === 'number' && upd.downloaded_bytes > 0) {
      parts.push(formatSizeMB(upd.downloaded_bytes));
    }
    const speed = formatSpeed(upd.speed_bps);
    if (speed) parts.push(speed);
    return parts.join(' · ');
  }

  function renderPeersListHtml(s) {
    if (!s.peers || s.peers.length === 0) {
      return `<div class="empty-state">${esc(t('暂无其他设备，在另一台电脑登录同一账号即可互连'))}</div>`;
    }
    return s.peers.map((peer) => {
      const isEditing = ui.editingPeer === peer.peer_name;
      const modeBadge = peerModeBadge(peer);
      const presenceLabel = peer.online ? t('在线') : t('离线');
      const noteTrimmed = (peer.note || '').trim();
      const osLabel = osDisplay(peer.os, peer.os_version);
      const osTitle = peer.client_version ? `StarBridge v${peer.client_version}` : osLabel;
      const cardCls = [
        'peer-card',
        peer.online ? '' : 'offline',
        peer.online && peer.active_session ? 'active-session' : '',
      ].filter(Boolean).join(' ');
      return `<article class="${cardCls}" data-peer-card="${esc(peer.peer_name)}">
        <div class="peer-main">
          <div class="peer-info">
            <div class="peer-title-row">
              <span class="dot ${peer.online ? 'online' : ''}" title="${esc(presenceLabel)}" aria-label="${esc(presenceLabel)}"></span>
              <span class="peer-name">${esc(peer.display_name)}</span>
              <span class="tag" title="${esc(osTitle)}">${esc(osLabel)}</span>
              ${modeBadge ? `<span class="${modeBadge[0]}">${esc(modeBadge[1])}</span>` : ''}
            </div>
            ${noteTrimmed ? `<p class="peer-note">${esc(noteTrimmed)}</p>` : ''}
          </div>
        </div>
        <div class="peer-actions-bar">
          <div class="peer-meta">
            <label class="toggle-label">
              <input type="checkbox" data-action="toggle-direct" data-peer="${esc(peer.peer_name)}" ${peer.direct_only ? 'checked' : ''}>
              <span>${esc(t('仅限直连'))}</span>
            </label>
          </div>
          <div class="peer-buttons">
            <button type="button" class="btn btn-sm" data-action="edit-peer" data-peer="${esc(peer.peer_name)}" aria-label="${esc(t('编辑'))}">&#9998; ${esc(t('编辑'))}</button>
            <button type="button" class="btn btn-sm" data-action="copy-ssh" data-peer="${esc(peer.peer_name)}" aria-label="${esc(t('复制 SSH 命令'))}">${esc(t('复制 SSH 命令'))}</button>
            <button type="button" class="btn btn-sm btn-primary" data-action="open-ssh" data-peer="${esc(peer.peer_name)}" ${peer.online ? '' : 'disabled'}>${esc(t('打开 SSH'))}</button>
          </div>
        </div>
        ${isEditing ? renderInlineEditor(peer.peer_name, !peer.online) : ''}
      </article>`;
    }).join('');
  }

  function renderMainPage() {
    const s = ui.state;
    const selfDev = s.self_device;
    const [badgeCls, badgeLabel] = networkBadge(s.network_state);
    if (!s.last_error) ui.dismissedBackendError = '';
    const visibleBackendErr = (s.last_error && s.last_error !== ui.dismissedBackendError) ? s.last_error : '';
    const activeErr = ui.errorSource || visibleBackendErr;
    const errText = activeErr ? i18n.message(activeErr) : '';
    const editingSelf = ui.editingPeer === selfDev.peer_name;

    const hasOnlinePeers = s.peers.some((p) => p.online);
    const peersHtml = renderPeersListHtml(s);

    const curLocale = i18n.locale();
    const serverTip = s.server_url ? `${t('服务器地址')}: ${s.server_url}` : t('复制服务器地址');
    const settingsMenuHtml = ui.settingsOpen
      ? `<div class="gear-menu" id="settings-menu" role="menu">
          <label class="gear-item">
            <span>${esc(t('开机自启'))}</span>
            <input id="autostart-toggle" type="checkbox" data-action="toggle-autostart" ${ui.autostart ? 'checked' : ''}>
          </label>
          <div class="gear-item gear-item-static">
            <span>${esc(t('语言'))}</span>
            <span class="gear-lang-pills">
              <button type="button" class="lang-pill ${curLocale === 'zh-CN' ? 'active' : ''}" data-language="zh-CN">中</button>
              <button type="button" class="lang-pill ${curLocale === 'en' ? 'active' : ''}" data-language="en">EN</button>
            </span>
          </div>
          <div class="gear-sep"></div>
          <button type="button" class="gear-item" data-action="copy-server" title="${esc(serverTip)}">
            <span>${esc(t('复制服务器地址'))}</span>
            <span class="gear-item-sub">URL</span>
          </button>
          <button type="button" class="gear-item" data-action="open-logs">
            <span>${esc(t('查看日志'))}</span>
          </button>
          <div class="gear-sep"></div>
          <button type="button" class="gear-item danger" data-action="logout">
            <span>${esc(t('退出登录'))}</span>
          </button>
        </div>`
      : '';

    const upd = s.update;
    let updateBtnHtml = '';
    if (upd && upd.status === 'downloading') {
      const hasPct = typeof upd.progress === 'number' && Number.isFinite(upd.progress);
      const pct = hasPct ? Math.max(0, Math.min(100, Math.round(upd.progress))) : 0;
      const tip = formatDownloadTooltip(upd);
      updateBtnHtml = `<span class="btn-updating-wrap"><button type="button" id="update-downloading-btn" class="btn btn-sm btn-updating" disabled style="--dl-progress:${pct}%"><span class="btn-updating-label">${esc(t('更新包下载中'))}</span></button><span id="update-downloading-tooltip" class="dl-tooltip" role="tooltip">${esc(tip)}</span></span>`;
    } else if (upd && (upd.status === 'ready_to_restart' || upd.status === 'needs_elevation')) {
      if (upd.scheduled_on_idle) {
        updateBtnHtml = `<button type="button" class="btn btn-sm btn-update-scheduled" data-action="cancel-scheduled-update" title="${esc(t('连接停止 5 秒后将自动重启升级，点击可取消'))}">${esc(t('等待空闲重启…'))}</button>`;
      } else {
        const updateBtnTitle = upd.needs_elevation
          ? t('点击授权管理员权限并升级到新版本')
          : t('新版本已在后台就绪，点击重启生效');
        updateBtnHtml = `<button type="button" class="btn btn-sm btn-update" data-action="apply-update" ${ui.updating ? 'disabled' : ''} title="${esc(updateBtnTitle)}">${esc(ui.updating ? t('升级中…') : t('升级 v{0}', upd.version))}</button>`;
      }
    }

    let updateModalHtml = '';
    if (ui.updateConfirm) {
      const { activeNames, inboundCount } = ui.updateConfirm;
      const details = [];
      if (activeNames.length > 0) {
        details.push(t('正在连接设备：{0}', activeNames.join('、')));
      }
      if (inboundCount > 0) {
        details.push(t('当前有 {0} 个入站 SSH 连接', inboundCount));
      }
      const desc = details.length > 0
        ? t('{0}。立即重启升级会中断当前会话，是否继续？', details.join('；'))
        : t('当前有活跃连接，立即重启升级会中断当前会话，是否继续？');
      updateModalHtml = `<div class="modal-backdrop" data-action="close-update-modal">
        <div class="modal-card" role="dialog" aria-modal="true" aria-labelledby="update-modal-title">
          <h3 id="update-modal-title" class="modal-title">${esc(t('当前有活跃连接'))}</h3>
          <p class="modal-desc">${esc(desc)}</p>
          <div class="modal-actions">
            <button type="button" class="btn btn-sm" data-action="close-update-modal">${esc(t('取消'))}</button>
            <button type="button" class="btn btn-sm btn-danger" data-action="confirm-update-now" ${ui.updating ? 'disabled' : ''}>${esc(t('立即重启'))}</button>
            <button type="button" class="btn btn-sm btn-update" data-action="confirm-update-idle" ${ui.updating ? 'disabled' : ''}>${esc(t('连接停止后自动重启'))}</button>
          </div>
        </div>
      </div>`;
    }

    let localSignModalHtml = '';
    if (ui.localSignModalOpen) {
      localSignModalHtml = `<div class="modal-backdrop" data-action="close-local-sign-modal">
        <div class="modal-card" role="dialog" aria-modal="true" aria-labelledby="local-sign-modal-title">
          <h3 id="local-sign-modal-title" class="modal-title">${esc(t('配置本机签名'))}</h3>
          <p class="modal-desc">${esc(t('尚未配置本机信任证书。创建一次后，后续版本升级将自动保留 macOS 系统授权，无需每次重复允许访问文件夹（首次信任需确认一次系统密码或触控 ID）。'))}</p>
          <div class="modal-actions">
            <button type="button" class="btn btn-sm" data-action="close-local-sign-modal" ${ui.localSignBusy ? 'disabled' : ''}>${esc(t('暂不配置'))}</button>
            <button type="button" class="btn btn-sm btn-update" data-action="confirm-setup-local-sign" ${ui.localSignBusy ? 'disabled' : ''}>${esc(ui.localSignBusy ? t('配置中…') : t('立即配置'))}</button>
          </div>
        </div>
      </div>`;
    }

    return `<main class="main-page">
      <section class="self-bar">
        <div class="self-top">
          <div class="self-identity">
            <button type="button" class="self-name-btn" data-action="edit-self" title="${esc(t('编辑本机信息'))}">${esc(selfDev.display_name)} &#9998;</button>
          </div>
          <div class="self-actions">
            ${updateBtnHtml}
            <button type="button" id="ping-peers-btn" class="btn btn-sm" data-action="ping-peers" ${(!hasOnlinePeers || ui.pinging) ? 'disabled' : ''}>${esc(ui.pinging ? t('测速中…') : t('测速刷新'))}</button>
            <div class="gear-wrap">
              <button type="button" class="btn btn-sm btn-settings ${ui.settingsOpen ? 'open' : ''}" data-action="toggle-settings" aria-haspopup="menu" aria-expanded="${ui.settingsOpen ? 'true' : 'false'}"><span>&#9881;</span><span>${esc(t('设置'))}</span></button>
              ${settingsMenuHtml}
            </div>
          </div>
        </div>
        ${editingSelf ? renderInlineEditor(selfDev.peer_name, false) : ''}
      </section>
      ${s.tun_fake_ip_detected ? `<div id="fake-ip-notice" class="gentle-banner" role="status">${esc(t('检测到代理软件 TUN (Fake-IP) 劫持了服务器域名，建议在代理软件中将控制面与 Headscale 域名设为直连 (DIRECT / fake-ip-filter)'))}</div>` : ''}
      ${errText ? `<div class="alert" role="alert" style="margin:8px 14px 0"><span class="alert-text">${esc(errText)}</span><button type="button" class="alert-close" data-action="dismiss-error" title="${esc(t('关闭'))}" aria-label="${esc(t('关闭'))}">&times;</button></div>` : ''}
      <section id="device-list" class="device-list">${peersHtml}</section>
      <footer class="bottom-bar">
        <div class="bottom-left">
          <span id="network-badge" class="badge ${badgeCls}">${esc(badgeLabel)}</span>
          ${s.macos_local_sign_needed ? `<button type="button" class="btn-sign-hint" data-action="open-local-sign-modal" title="${esc(t('创建一次本机信任证书，避免升级后反复弹出系统授权窗口'))}">${esc(t('配置本机签名'))}</button>` : ''}
        </div>
        <div class="bottom-actions">
          <button type="button" class="btn btn-sm" data-action="copy-mcp">${esc(t('复制 MCP 配置'))}</button>
        </div>
      </footer>
      ${updateModalHtml}
      ${localSignModalHtml}
    </main>`;
  }

  function render() {
    const app = document.getElementById('app');
    app.setAttribute('aria-busy', ui.state ? 'false' : 'true');
    const active = document.activeElement;
    const focusId = active && active instanceof HTMLElement && active.id ? active.id : '';
    const selStart = active && active instanceof HTMLInputElement ? active.selectionStart : null;
    const selEnd = active && active instanceof HTMLInputElement ? active.selectionEnd : null;

    if (!ui.state) {
      app.innerHTML = `<div class="shell">${renderHeader()}</div>`;
      renderLanguageMenu();
      return;
    }
    const content = ui.state.logged_in ? renderMainPage() : renderAuthPage();
    app.innerHTML = `<div class="shell">${renderHeader()}${content}</div>`;
    renderLanguageMenu();

    if (focusId) {
      const nextEl = document.getElementById(focusId);
      if (nextEl && typeof nextEl.focus === 'function') {
        nextEl.focus({ preventScroll: true });
        if (nextEl instanceof HTMLInputElement && selStart !== null && selEnd !== null) {
          try {
            nextEl.setSelectionRange(selStart, selEnd);
          } catch {
            // Some input types (e.g. checkbox) do not support selection range.
          }
        }
      }
    }
  }

  function applySnapshot(snap) {
    ui.state = snap;
    lastSnapshotKey = JSON.stringify(snap);
    lastShellKey = snapshotShellKey(snap);
    lastPeersKey = JSON.stringify((snap && snap.peers) || []);
    if (snap.version && !ui.version) ui.version = snap.version;
    if (!snap.logged_in) {
      if (!ui.authTouchedUrl && snap.server_url) ui.authDraft.server_url = snap.server_url;
      if (!ui.authTouchedUser && snap.last_username) ui.authDraft.username = snap.last_username;
      ui.editingPeer = null;
    } else if (
      snap.macos_local_sign_needed
      && !snap.macos_local_sign_prompted
      && !ui.localSignAutoShown
      && !ui.localSignModalOpen
    ) {
      ui.localSignAutoShown = true;
      ui.localSignModalOpen = true;
    }
  }

  async function probeServerUrl(rawUrl) {
    const trimmed = String(rawUrl || '').trim();
    if (!trimmed.startsWith('http://') && !trimmed.startsWith('https://')) return;
    try {
      const health = await callBackend('client_probe_server', { form: { server_url: trimmed } });
      if (ui.state) {
        const nextAllow = Boolean(health.allow_registration);
        if (ui.state.allow_registration !== nextAllow) {
          ui.state.allow_registration = nextAllow;
          render();
        }
      }
    } catch {
      // Probe failure will surface explicitly when user submits auth form.
    }
  }

  function beginEdit(device) {
    if (ui.editingPeer === device.peer_name) {
      ui.editingPeer = null;
    } else {
      ui.editingPeer = device.peer_name;
      ui.editDraft = {
        display_name: device.display_name || '',
        note: device.note || '',
        ssh_user: device.ssh_user || '',
        direct_only: Boolean(device.direct_only),
      };
    }
    render();
  }

  document.addEventListener('input', (ev) => {
    const target = ev.target;
    if (!(target instanceof HTMLInputElement)) return;
    if (target.closest('[data-form="auth"]')) {
      if (target.name === 'server_url') { ui.authDraft.server_url = target.value; ui.authTouchedUrl = true; }
      if (target.name === 'username') { ui.authDraft.username = target.value; ui.authTouchedUser = true; }
      if (target.name === 'password') ui.authDraft.password = target.value;
      if (target.name === 'confirm_password') ui.authDraft.confirm_password = target.value;
    } else if (target.closest('[data-form="edit-profile"]')) {
      if (target.name === 'display_name') ui.editDraft.display_name = target.value;
      if (target.name === 'note') ui.editDraft.note = target.value;
      if (target.name === 'ssh_user') ui.editDraft.ssh_user = target.value;
      if (target.name === 'direct_only') ui.editDraft.direct_only = target.checked;
    }
  });

  document.addEventListener('focusout', (ev) => {
    const target = ev.target;
    if (target instanceof HTMLInputElement && target.id === 'auth-server-url') {
      probeServerUrl(target.value);
    }
  });

  document.addEventListener('change', async (ev) => {
    const target = ev.target;
    if (!(target instanceof HTMLInputElement)) return;
    const action = target.dataset.action;
    if (action === 'toggle-autostart') {
      try {
        ui.autostart = await callBackend('client_set_autostart', { enabled: target.checked });
      } catch (err) {
        ui.errorSource = i18n.source(err.message);
      }
      render();
    } else if (action === 'toggle-direct') {
      const peerName = target.dataset.peer;
      const peer = ui.state && ui.state.peers.find((p) => p.peer_name === peerName);
      if (!peer) return;
      try {
        const snap = await callBackend('client_update_profile', {
          form: {
            peer_name: peer.peer_name,
            display_name: peer.display_name,
            note: peer.note,
            direct_only: target.checked,
            ssh_user: peer.ssh_user,
          },
        });
        ui.errorSource = '';
        applySnapshot(snap);
        showToast(t('设备信息已更新'));
      } catch (err) {
        ui.errorSource = i18n.source(err.message);
      }
      render();
    }
  });

  document.addEventListener('mousedown', (ev) => {
    if (!isFrameless && !isMacOverlay) return;
    if (ev.button !== 0) return;
    const header = ev.target.closest('[data-drag-region]');
    if (!header || ev.target.closest('button, input, a')) return;
    callBackend('client_window_action', { action: 'drag' }).catch(() => {});
  });

  document.addEventListener('click', async (ev) => {
    const langBtn = ev.target.closest('[data-language]');
    if (langBtn) {
      i18n.setPreference(langBtn.dataset.language);
      ui.menuOpen = false;
      syncDesktopLocale();
      render();
      return;
    }
    if (ev.target.closest('#language-trigger')) {
      ui.menuOpen = !ui.menuOpen;
      render();
      return;
    }
    if (ui.menuOpen && !ev.target.closest('#language-menu')) {
      ui.menuOpen = false;
      render();
    }
    if (ui.settingsOpen && !ev.target.closest('.gear-wrap')) {
      ui.settingsOpen = false;
      render();
    }

    const actionEl = ev.target.closest('[data-action]');
    if (!actionEl) return;
    const action = actionEl.dataset.action;

    if (action === 'window-minimize') {
      callBackend('client_window_action', { action: 'minimize' }).catch(() => {});
    } else if (action === 'window-close') {
      callBackend('client_window_action', { action: 'close' }).catch(() => {});
    } else if (action === 'toggle-settings') {
      ui.settingsOpen = !ui.settingsOpen;
      render();
    } else if (action === 'copy-server') {
      ui.settingsOpen = false;
      render();
      try {
        const url = (ui.state && ui.state.server_url) ? ui.state.server_url : '';
        if (!url) throw new Error('empty server url');
        await writeClipboard(url);
        showToast(t('已复制服务器地址'));
      } catch {
        showToast(t('复制失败，请检查剪贴板权限'));
      }
    } else if (action === 'auth-switch') {
      ui.authMode = ui.authMode === 'login' ? 'register' : 'login';
      ui.errorSource = '';
      render();
    } else if (action === 'logout') {
      ui.settingsOpen = false;
      ui.busy = true;
      render();
      try {
        const snap = await callBackend('client_logout');
        ui.errorSource = '';
        ui.authDraft.password = '';
        ui.authDraft.confirm_password = '';
        applySnapshot(snap);
      } catch (err) {
        ui.errorSource = i18n.source(err.message);
      } finally {
        ui.busy = false;
        render();
      }
    } else if (action === 'edit-self' && ui.state) {
      beginEdit(ui.state.self_device);
    } else if (action === 'edit-peer' && ui.state) {
      const peer = ui.state.peers.find((p) => p.peer_name === actionEl.dataset.peer);
      if (peer) beginEdit(peer);
    } else if (action === 'cancel-edit') {
      ui.editingPeer = null;
      render();
    } else if (action === 'dismiss-error') {
      ui.errorSource = '';
      if (ui.state && ui.state.last_error) {
        ui.dismissedBackendError = ui.state.last_error;
      }
      render();
    } else if (action === 'apply-update') {
      if (ui.updating) return;
      let latestSnap = ui.state;
      try {
        latestSnap = await callBackend('client_state');
        applySnapshot(latestSnap);
      } catch {
        // Ignore transient state fetch error and fall back to cached snapshot
      }
      const activeNames = ((latestSnap && latestSnap.peers) || [])
        .filter((p) => p.online && p.active_session)
        .map((p) => p.display_name || p.peer_name);
      const inboundCount = Number((latestSnap && latestSnap.inbound_active_sessions) || 0);
      if (activeNames.length > 0 || inboundCount > 0) {
        ui.updateConfirm = { activeNames, inboundCount };
        render();
        return;
      }
      await performApplyUpdateNow();
    } else if (action === 'close-update-modal') {
      if (actionEl.classList.contains('modal-backdrop') && event.target !== actionEl) return;
      ui.updateConfirm = null;
      render();
    } else if (action === 'confirm-update-now') {
      ui.updateConfirm = null;
      await performApplyUpdateNow();
    } else if (action === 'confirm-update-idle') {
      ui.updateConfirm = null;
      ui.errorSource = '';
      try {
        const snap = await callBackend('client_schedule_update_on_idle');
        applySnapshot(snap);
        showToast(t('已预约：连接停止后将自动重启升级'));
      } catch (err) {
        ui.errorSource = i18n.source(err.message);
      }
      render();
    } else if (action === 'cancel-scheduled-update') {
      ui.errorSource = '';
      try {
        const snap = await callBackend('client_cancel_scheduled_update');
        applySnapshot(snap);
        showToast(t('已取消自动重启升级'));
      } catch (err) {
        ui.errorSource = i18n.source(err.message);
      }
      render();
    } else if (action === 'open-local-sign-modal') {
      ui.localSignModalOpen = true;
      render();
    } else if (action === 'close-local-sign-modal') {
      if (ui.localSignBusy) return;
      if (actionEl.classList.contains('modal-backdrop') && event.target !== actionEl) return;
      ui.localSignModalOpen = false;
      if (ui.state && !ui.state.macos_local_sign_prompted) {
        callBackend('client_dismiss_macos_local_sign_prompt')
          .then((snap) => applySnapshot(snap))
          .catch(() => {});
      }
      render();
    } else if (action === 'confirm-setup-local-sign') {
      if (ui.localSignBusy) return;
      ui.localSignBusy = true;
      ui.errorSource = '';
      render();
      try {
        const snap = await callBackend('client_setup_macos_local_sign');
        ui.localSignModalOpen = false;
        applySnapshot(snap);
        showToast(t('已启用本机签名，后续升级将自动保留系统授权'));
      } catch (err) {
        ui.localSignModalOpen = false;
        ui.errorSource = i18n.source(err.message);
      } finally {
        ui.localSignBusy = false;
        render();
      }
    } else if (action === 'delete-peer') {
      const peerName = actionEl.dataset.peer;
      let shouldRefreshAfterDelete = false;
      ui.busy = true;
      render();
      try {
        const snap = await callBackend('client_delete_device', { form: { peer_name: peerName } });
        ui.editingPeer = null;
        ui.errorSource = '';
        applySnapshot(snap);
        showToast(t('已移除离线设备'));
      } catch (err) {
        ui.errorSource = i18n.source(err.message);
        shouldRefreshAfterDelete = true;
      } finally {
        ui.busy = false;
        render();
      }
      if (shouldRefreshAfterDelete) {
        // 删除报错（如记录已不存在）时顺便拉取最新状态，避免旧节点继续滞留在列表里。
        refreshState();
      }
    } else if (action === 'ping-peers') {
      if (ui.pinging) return;
      ui.pinging = true;
      render();
      try {
        const snap = await callBackend('client_ping_peers');
        applySnapshot(snap);
        showToast(t('已完成路径与延迟探测'));
      } catch (err) {
        ui.errorSource = i18n.source(err.message);
      } finally {
        ui.pinging = false;
        render();
      }
    } else if (action === 'copy-ssh') {
      const peerName = actionEl.dataset.peer;
      try {
        const res = await callBackend('client_ssh_command', { form: { peer_name: peerName } });
        const cmd = typeof res === 'string' ? res : (res && res.command);
        if (!cmd) throw new Error('empty ssh command');
        await writeClipboard(cmd);
        showToast(t('已复制 SSH 命令'));
      } catch {
        showToast(t('复制失败，请检查剪贴板权限'));
      }
    } else if (action === 'open-ssh') {
      const peerName = actionEl.dataset.peer;
      try {
        await callBackend('client_open_ssh', { form: { peer_name: peerName } });
        ui.errorSource = '';
        showToast(t('已唤起系统 SSH 终端'));
      } catch (err) {
        ui.errorSource = i18n.source(err.message);
        render();
      }
    } else if (action === 'open-logs') {
      ui.settingsOpen = false;
      render();
      try {
        await callBackend('client_open_logs_dir');
        showToast(t('已打开日志目录'));
      } catch (err) {
        ui.errorSource = i18n.source(err.message);
        render();
      }
    } else if (action === 'copy-mcp') {
      try {
        const payload = await callBackend('client_mcp_config');
        await writeClipboard(payload.json);
        showToast(t('已复制 MCP 配置'));
      } catch {
        showToast(t('复制失败，请检查剪贴板权限'));
      }
    }
  });

  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && (ui.menuOpen || ui.settingsOpen)) {
      ui.menuOpen = false;
      ui.settingsOpen = false;
      render();
      return;
    }
    if ((ev.ctrlKey || ev.metaKey) && String(ev.key || '').toLowerCase() === 'a' && !isEditingInput()) {
      ev.preventDefault();
    }
  });

  document.addEventListener('contextmenu', (ev) => {
    const target = ev.target;
    if (!(target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement)) {
      ev.preventDefault();
    }
  });

  document.addEventListener('submit', async (ev) => {
    const authForm = ev.target.closest('[data-form="auth"]');
    if (authForm) {
      ev.preventDefault();
      const { server_url, username, password, confirm_password } = ui.authDraft;
      if (!server_url.trim() || !username.trim() || !password) {
        ui.errorSource = '请输入服务器 URL、用户名和密码';
        render();
        return;
      }
      if (ui.authMode === 'register' && password !== confirm_password) {
        ui.errorSource = '两次输入的密码不一致';
        render();
        return;
      }
      ui.busy = true;
      ui.errorSource = '';
      render();
      try {
        const cmd = ui.authMode === 'register' ? 'client_register' : 'client_login';
        const form = ui.authMode === 'register'
          ? { server_url: server_url.trim(), username: username.trim(), password, confirm_password }
          : { server_url: server_url.trim(), username: username.trim(), password };
        const snap = await callBackend(cmd, { form });
        ui.authDraft.password = '';
        ui.authDraft.confirm_password = '';
        applySnapshot(snap);
      } catch (err) {
        ui.errorSource = i18n.source(err.message);
      } finally {
        ui.busy = false;
        render();
      }
      return;
    }

    const editForm = ev.target.closest('[data-form="edit-profile"]');
    if (editForm) {
      ev.preventDefault();
      const peerName = editForm.dataset.peer;
      const existing = ui.state && (
        ui.state.self_device.peer_name === peerName
          ? ui.state.self_device
          : ui.state.peers.find((p) => p.peer_name === peerName)
      );
      const directOnly = existing && existing.online === false && peerName !== ui.state.self_device.peer_name
        ? existing.direct_only
        : Boolean(ui.editDraft.direct_only);
      ui.busy = true;
      render();
      try {
        const snap = await callBackend('client_update_profile', {
          form: {
            peer_name: peerName,
            display_name: ui.editDraft.display_name.trim(),
            note: ui.editDraft.note.trim(),
            direct_only: directOnly,
            ssh_user: ui.editDraft.ssh_user.trim(),
          },
        });
        ui.editingPeer = null;
        ui.errorSource = '';
        applySnapshot(snap);
        showToast(t('设备信息已更新'));
      } catch (err) {
        ui.errorSource = i18n.source(err.message);
      } finally {
        ui.busy = false;
        render();
      }
    }
  });

  async function performApplyUpdateNow() {
    if (ui.updating) return;
    ui.updating = true;
    ui.errorSource = '';
    render();
    try {
      await callBackend('client_apply_update');
    } catch (err) {
      ui.errorSource = i18n.source(err.message);
      ui.updating = false;
      render();
    }
  }

  async function refreshState() {
    if (ui.busy || ui.updating || ui.pinging || ui.editingPeer || ui.updateConfirm || ui.localSignModalOpen || ui.localSignBusy || ui.settingsOpen || ui.menuOpen || isEditingInput()) return;
    if (ui.state && !ui.state.logged_in) return;
    try {
      const snap = await callBackend('client_state');
      const nextKey = JSON.stringify(snap);
      if (nextKey === lastSnapshotKey) return;
      const nextShellKey = snapshotShellKey(snap);
      if (
        nextShellKey === lastShellKey
        && snap.logged_in
        && patchMainPageInPlace(snap)
      ) {
        applySnapshot(snap);
        return;
      }
      applySnapshot(snap);
      render();
    } catch {
      // Ignore transient refresh errors
    }
  }

  window.addEventListener('languagechange', () => { syncDesktopLocale(); render(); });
  window.addEventListener('storage', () => { syncDesktopLocale(); render(); });
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') refreshState();
  });

  (async function init() {
    syncDesktopLocale();
    try {
      const [ver, snap, auto] = await Promise.all([
        callBackend('client_version').catch(() => null),
        callBackend('client_state'),
        callBackend('client_get_autostart').catch(() => false),
      ]);
      if (ver && ver.version) ui.version = ver.version;
      ui.autostart = Boolean(auto);
      applySnapshot(snap);
      render();
      if (!snap.logged_in && snap.server_url) {
        probeServerUrl(snap.server_url);
      } else if (!hasTauri && snap.logged_in && snap.peers && snap.peers.some((p) => p.online) && document.visibilityState === 'visible') {
        callBackend('client_ping_peers').then((nextSnap) => {
          applySnapshot(nextSnap);
          render();
        }).catch(() => {});
      }
    } catch (err) {
      ui.errorSource = i18n.source(err.message);
      render();
    }
    let pollTicks = 0;
    setInterval(() => {
      if (document.visibilityState === 'hidden') return;
      pollTicks += 1;
      const isDownloading = Boolean(ui.state && ui.state.update && ui.state.update.status === 'downloading');
      const isJoining = Boolean(
        ui.state && ui.state.logged_in && ui.state.network_state !== 'connected'
      );
      if (isDownloading || isJoining || pollTicks % 3 === 0) {
        refreshState();
      }
    }, 1000);
  })();
})();
