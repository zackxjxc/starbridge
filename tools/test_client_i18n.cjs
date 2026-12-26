'use strict';

// Run with: node --test tools/test_client_i18n.cjs
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const script = fs.readFileSync(path.join(__dirname, '../client-ui/i18n.js'), 'utf8');

function load({ language = 'zh-CN', saved = null, blocked = false } = {}) {
  const listeners = new Map();
  const storage = new Map(saved === null ? [] : [['starbridge.language', saved]]);
  const window = {
    addEventListener(name, fn) { listeners.set(name, [...(listeners.get(name) || []), fn]); },
    dispatchEvent(event) { for (const fn of listeners.get(event.type) || []) fn(event); },
  };
  const context = {
    window,
    navigator: { language, languages: [language] },
    document: { documentElement: {} },
    Event: class { constructor(type) { this.type = type; } },
    localStorage: {
      getItem(key) { if (blocked) throw Error('blocked'); return storage.get(key) ?? null; },
      setItem(key, value) { if (blocked) throw Error('blocked'); storage.set(key, value); },
    },
  };
  vm.runInNewContext(script, context);
  return { i18n: window.StarBridgeI18n, context, storage, emit: (event) => window.dispatchEvent(event) };
}

test('system language resolves Chinese variants and otherwise uses English', () => {
  for (const language of ['zh-CN', 'zh-TW', 'zh-Hans', 'zh']) assert.equal(load({ language }).i18n.locale(), 'zh-CN');
  for (const language of ['en-US', 'en-GB', 'fr-FR', '']) assert.equal(load({ language }).i18n.locale(), 'en');
  assert.equal(load({ saved: 'invalid' }).i18n.preference(), 'system');
});

test('explicit language persists across restart and remains independent of system changes', () => {
  const { i18n, storage, context, emit } = load();
  assert.equal(i18n.setPreference('en'), true);
  assert.equal(storage.get('starbridge.language'), 'en');
  assert.equal(context.document.documentElement.lang, 'en');
  assert.equal(load({ saved: storage.get('starbridge.language') }).i18n.t('登录'), 'Sign in');
  context.navigator.languages = ['zh-TW'];
  emit({ type: 'languagechange' });
  assert.equal(i18n.locale(), 'en');
  i18n.setPreference('system');
  assert.equal(i18n.locale(), 'zh-CN');
  context.navigator.languages = ['en-US'];
  emit({ type: 'languagechange' });
  assert.equal(context.document.documentElement.lang, 'en');
  assert.equal(i18n.setPreference('unsupported'), false);
  assert.equal(i18n.preference(), 'system');
});

test('blocked storage does not prevent startup or changing the current language', () => {
  const { i18n } = load({ blocked: true });
  assert.equal(i18n.setPreference('en'), false);
  assert.equal(i18n.t('打开 SSH'), 'Open SSH');
});

test('all UI translation calls have English entries without CJK characters', () => {
  const { i18n } = load({ saved: 'en' });
  const source = fs.readFileSync(path.join(__dirname, '../client-ui/app.js'), 'utf8');
  const calls = [...source.matchAll(/\bt\(("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/g)];
  assert.ok(calls.length >= 25);
  for (const [, literal] of calls) {
    const key = vm.runInNewContext(literal);
    assert.ok(Object.hasOwn(i18n.english, key), `Missing English entry: ${key}`);
  }
  for (const [zh, en] of Object.entries(i18n.english)) {
    assert.ok(en.length > 0, zh);
    assert.doesNotMatch(en, /[\u3400-\u9fff]/u, `Untranslated English entry: ${zh}`);
  }
});

test('known server errors translate bidirectionally', () => {
  const { i18n } = load({ saved: 'en' });
  const original = '用户名或密码错误';
  const translated = i18n.message(original);
  assert.match(translated, /Incorrect username or password/);
  assert.equal(i18n.source(translated), original);
  i18n.setPreference('zh-CN');
  assert.equal(i18n.message(translated), original);
});

test('all errorSource literals and v0.3.5 update/auth errors translate to English without CJK', () => {
  const { i18n } = load({ saved: 'en' });
  const samples = [
    '请输入服务器 URL、用户名和密码',
    '已取消管理员授权，未执行升级',
    '登录已失效，请重新登录',
    '登录令牌已过期，请重新登录',
    '服务器 URL 不能包含空白字符',
    '未找到指定的离线设备记录',
  ];
  for (const msg of samples) {
    const out = i18n.message(msg);
    assert.doesNotMatch(out, /[\u3400-\u9fff]/u, `Untranslated error message in English mode: ${msg} -> ${out}`);
  }
});
