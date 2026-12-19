'use strict';

// Set NODE_PATH to a directory containing Playwright, then run node tools/test_client_ui.cjs.
// Uses isolated in-memory IPC fixtures; never connects to any real server.
const assert = require('node:assert/strict');
const path = require('node:path');
const { chromium } = require('playwright');
const assets = path.join(__dirname, '../client-ui');

(async () => {
  const browser = await chromium.launch({
    headless: true,
    ...(process.platform === 'win32' ? { channel: 'msedge' } : {}),
  });
  try {
    const context = await browser.newContext({ viewport: { width: 480, height: 600 }, locale: 'en-US' });
    await context.addInitScript(() => {
      window.__STARBRIDGE_FRAMELESS__ = true;
      window.__STARBRIDGE_TRAY__ = true;
      window.__desktopLocales = [];
      window.__windowActions = [];
      window.__TAURI__ = {
        core: {
          invoke: async (command, args) => {
            if (command === 'client_set_desktop_locale') { window.__desktopLocales.push(args.locale); return; }
            if (command === 'plugin:clipboard-manager|write_text') { window.__copied = args.text; return; }
            if (command === 'client_window_action') { window.__windowActions.push(args.action); return; }
            const response = await fetch('/fixture/' + command, { method: 'POST', body: JSON.stringify(args || {}) });
            const value = await response.json();
            if (!response.ok) throw new Error(value.error);
            return value;
          },
        },
      };
    });

    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', (error) => errors.push(error.message));

    let authFailure = false;
    let autostart = false;
    const sshLaunches = [];
    const state = {
      version: '0.1.0',
      logged_in: false,
      server_url: '',
      allow_registration: true,
      username: null,
      last_username: '',
      network_state: 'offline',
      last_error: null,
      local_ssh_listening: false,
      self_device: {
        peer_name: 'mac-3a7f08',
        display_name: 'Home-Mac',
        note: '',
        direct_only: false,
        ssh_user: 'zack',
        os: 'macOS',
        online: true,
      },
      peers: [
        {
          peer_name: 'win-9c4e12',
          display_name: 'Office-PC',
          note: '',
          os: 'windows',
          online: true,
          connection_mode: 'direct',
          direct_only: false,
          ssh_user: 'zack',
        },
        {
          peer_name: 'linux-dead01',
          display_name: 'Old-VM',
          note: 'Legacy build box',
          os: 'linux',
          online: false,
          connection_mode: 'offline',
          direct_only: false,
          ssh_user: 'ubuntu',
        },
      ],
    };

    await context.route('http://starbridge.test/**', async (route) => {
      const url = new URL(route.request().url());
      if (url.pathname.startsWith('/fixture/')) {
        const command = url.pathname.slice('/fixture/'.length);
        const payload = route.request().postDataJSON() || {};
        let value = null;
        if (command === 'client_version') value = { status: 'ok', version: '0.1.0', allow_registration: true };
        else if (command === 'client_get_autostart') value = autostart;
        else if (command === 'client_set_autostart') { autostart = Boolean(payload.enabled); value = autostart; }
        else if (command === 'client_state') value = state;
        else if (command === 'client_probe_server') value = { status: 'ok', version: '0.1.0', allow_registration: state.allow_registration };
        else if (command === 'client_login' || command === 'client_register') {
          if (authFailure) return route.fulfill({ status: 401, json: { error: '用户名或密码错误' } });
          state.logged_in = true;
          state.server_url = payload.form.server_url;
          state.username = payload.form.username;
          state.last_username = payload.form.username;
          state.network_state = 'connected';
          value = state;
        } else if (command === 'client_update_profile') {
          const form = payload.form;
          const target = form.peer_name === state.self_device.peer_name
            ? state.self_device
            : state.peers.find((p) => p.peer_name === form.peer_name);
          Object.assign(target, {
            display_name: form.display_name,
            note: form.note,
            direct_only: Boolean(form.direct_only),
            ssh_user: form.ssh_user,
          });
          value = state;
        } else if (command === 'client_delete_device') {
          state.peers = state.peers.filter((p) => p.peer_name !== payload.form.peer_name);
          value = state;
        } else if (command === 'client_open_ssh') {
          sshLaunches.push(payload.form.peer_name);
          value = null;
        } else if (command === 'client_mcp_config') {
          value = {
            mcp_binary: '/opt/starbridge/bin/starbridge-mcp',
            json: JSON.stringify({ mcpServers: { starbridge: { command: '/opt/starbridge/bin/starbridge-mcp', args: [] } } }, null, 2),
          };
        } else if (command === 'client_logout') {
          state.logged_in = false;
          state.username = null;
          state.network_state = 'offline';
          value = state;
        } else {
          throw new Error('Unexpected command: ' + command);
        }
        return route.fulfill({ json: value });
      }
      const name = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
      if (!['index.html', 'app.js', 'i18n.js', 'style.css'].includes(name)) return route.fulfill({ status: 404, body: '' });
      return route.fulfill({
        path: path.join(assets, name),
        contentType: name.endsWith('.js') ? 'text/javascript' : name.endsWith('.css') ? 'text/css' : 'text/html',
      });
    });

    const choose = async (language) => {
      await page.locator('#language-trigger').click();
      await page.locator(`[data-language="${language}"]`).click();
    };

    const noChineseUI = async () => {
      const text = await page.locator('body').evaluate((body) => {
        const result = [];
        const walker = document.createTreeWalker(body, NodeFilter.SHOW_TEXT);
        while (walker.nextNode()) {
          const node = walker.currentNode;
          if (!node.parentElement.closest('#language-trigger, #language-menu, script, style') && node.parentElement.getClientRects().length) {
            result.push(node.textContent);
          }
        }
        return result.join('\n');
      });
      assert.doesNotMatch(text, /[\u3400-\u9fff]/u, text);
    };

    // Page 1: 3-box Login / Register + zero hardcoded server domain
    await page.goto('http://starbridge.test/');
    await page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor();
    assert.equal(await page.locator('#auth-server-url').inputValue(), '');
    assert.equal(await page.locator('#auth-server-url').getAttribute('placeholder'), 'https://your-server.example.com');
    await noChineseUI();

    await page.locator('#auth-server-url').fill('https://your-server.example.com');
    await page.locator('#auth-username').fill('zack');
    await page.locator('#auth-password').fill('password123');
    await choose('zh-CN');
    assert.equal(await page.locator('#auth-server-url').inputValue(), 'https://your-server.example.com');
    assert.equal(await page.locator('#auth-username').inputValue(), 'zack');

    authFailure = true;
    await page.locator('[data-form="auth"]').evaluate((f) => f.requestSubmit());
    await page.getByRole('alert').waitFor();
    assert.match(await page.getByRole('alert').textContent(), /用户名或密码错误/);
    await choose('en');
    assert.match(await page.getByRole('alert').textContent(), /Incorrect username or password/);
    await noChineseUI();

    // Sign in -> Page 2: Device list
    authFailure = false;
    await page.locator('[data-form="auth"]').evaluate((f) => f.requestSubmit());
    await page.locator('.device-list').waitFor();
    await noChineseUI();

    // Port 22 gentle reminder visible when local_ssh_listening == false
    assert.equal(await page.locator('#ssh-port-notice').isVisible(), true);

    // Empty note on Office-PC takes zero DOM element; non-empty note on Old-VM renders
    assert.equal(await page.locator('[data-peer-card="win-9c4e12"] .peer-note').count(), 0);
    assert.equal(await page.locator('[data-peer-card="linux-dead01"] .peer-note').textContent(), 'Legacy build box');

    // Inline edit: rename + add note
    await page.locator('[data-action="edit-peer"][data-peer="win-9c4e12"]').click();
    await page.locator('[data-form="edit-profile"] input[name="display_name"]').fill('侠客喵');
    await page.locator('[data-form="edit-profile"] input[name="note"]').fill('内网主力机');
    await page.locator('[data-form="edit-profile"]').evaluate((f) => f.requestSubmit());
    assert.equal(await page.locator('[data-peer-card="win-9c4e12"] .peer-name').textContent(), '侠客喵');
    assert.equal(await page.locator('[data-peer-card="win-9c4e12"] .peer-note').textContent(), '内网主力机');

    // Remove offline zombie device
    await page.locator('[data-action="edit-peer"][data-peer="linux-dead01"]').click();
    await page.locator('[data-action="delete-peer"][data-peer="linux-dead01"]').click();
    assert.equal(await page.locator('[data-peer-card="linux-dead01"]').count(), 0);

    // Open SSH & Copy MCP Config
    await page.locator('[data-action="open-ssh"][data-peer="win-9c4e12"]').click();
    assert.deepEqual(sshLaunches, ['win-9c4e12']);
    await page.locator('[data-action="copy-mcp"]').click();
    const copied = JSON.parse(await page.evaluate(() => window.__copied));
    assert.equal(copied.mcpServers.starbridge.command, '/opt/starbridge/bin/starbridge-mcp');

    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
})();
