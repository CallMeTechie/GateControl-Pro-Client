'use strict';

// Pro IPC wiring on top of the hardened core handlers: every channel is
// registered exactly once, and the setup-code paths (settings field, setup
// assistant, setup QR, server:test) work with ApiClientPro.
//
// Needs @gatecontrol/client-core: node_modules (CI clones it to .core) or a
// sibling checkout ../gatecontrol-client-core (local development). The private
// config-hash package and jsQR are replaced by stubs.

const { describe, it, before, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const Module = require('node:module');
const path = require('node:path');
const fs = require('node:fs');
const { win, trusted } = require('./ipc-window');

const ROOT = path.join(__dirname, '..');
const CORE_PKG = '@gatecontrol/client-core';

function findCore() {
  try {
    return path.dirname(require.resolve(`${CORE_PKG}/package.json`, { paths: [ROOT] }));
  } catch { /* not installed */ }
  for (const dir of [path.join(ROOT, '.core'), path.join(ROOT, '..', 'gatecontrol-client-core')]) {
    if (fs.existsSync(path.join(dir, 'src', 'ipc', 'base-handlers.js'))) return dir;
  }
  return null;
}

const coreDir = findCore();
let coreUsable = !!coreDir;

if (coreDir) {
  const realResolve = Module._resolveFilename;
  Module._resolveFilename = function (request, ...rest) {
    if (request === '@callmetechie/gatecontrol-config-hash') return path.join(__dirname, 'fixtures', 'config-hash-stub.js');
    if (request === 'jsqr') return path.join(__dirname, 'fixtures', 'jsqr-stub.js');
    if (request === CORE_PKG || request.startsWith(`${CORE_PKG}/`)) {
      try {
        return realResolve.call(this, request, ...rest);
      } catch {
        return realResolve.call(this, path.join(coreDir, request.slice(CORE_PKG.length) || 'src/index.js'), ...rest);
      }
    }
    return realResolve.call(this, request, ...rest);
  };
  try {
    require.resolve('axios', { paths: [coreDir] });
  } catch {
    coreUsable = false; // core present but its dependencies are not installed
  }
}

const skip = coreUsable ? false : 'gatecontrol-client-core (with dependencies) not available';

// Load the real preload with a fake electron and call every exposed function
// once; returns the channels it invokes (core bridge + Pro additions).
function preloadInvokedChannels(name = 'preload.js') {
  const invoked = new Set();
  let api = null;
  const electron = {
    contextBridge: { exposeInMainWorld: (_key, value) => { api = value; } },
    ipcRenderer: {
      invoke: (ch) => { invoked.add(ch); return Promise.resolve(); },
      send() {}, on() {}, removeListener() {},
    },
  };
  const realLoad = Module._load;
  Module._load = function (request, ...rest) {
    if (request === 'electron') return electron;
    return realLoad.call(this, request, ...rest);
  };
  const file = path.join(ROOT, 'src', 'main', name);
  try {
    delete require.cache[file];
    require(file);
  } finally {
    Module._load = realLoad;
  }
  const walk = (obj) => {
    for (const v of Object.values(obj)) {
      if (typeof v === 'function') {
        const r = v(() => {});
        if (typeof r === 'function') r();
      } else if (v && typeof v === 'object') walk(v);
    }
  };
  walk(api);
  return [...invoked];
}

// Stand-in for core NotificationCenter (the IPC layer only forwards to it).
function fakeNotificationCenter(calls) {
  calls.notifyReset = 0;
  return {
    pushClient: { requestTest: async () => ({ ok: true, seq: 130 }) },
    on() {},
    list: () => ({ items: [], unread: 0, topics: [] }),
    refresh: async () => ({ ok: true }),
    markRead: async () => ({ ok: true, updated: 0, unread: 0 }),
    performAction: async () => ({ ok: true }),
    getPrefs: () => ({ enabled: true }),
    setPrefs: () => ({ ok: true, prefs: {} }),
    status: () => ({ state: 'disabled', reason: 'not_configured' }),
    unreadCount: () => 0,
    dndState: () => ({ active: false, until: null }),
    setDnd: () => ({ ok: true, active: false, until: null }),
    resetForNewServer: () => { calls.notifyReset++; },
  };
}

const CODE = 'AB12-CD34-EF56-7890';
const FINGERPRINT = 'a41f09c2' + '7e3b5d19c0aa48f2b6e1d3c5f7092a4b6c8d0e1f2a3b4c5d6e7f8091';
const VALID_CONFIG = '[Interface]\nPrivateKey = x\nAddress = 10.8.0.2/32\n[Peer]\nPublicKey = y\nEndpoint = gate.example.com:51820';

describe('Pro IPC on core handlers', { skip }, () => {
  let registerProIpc, ApiClient, ApiClientPro, axios;
  before(() => {
    ({ registerProIpc } = require('../src/main/ipc-pro'));
    ApiClient = require(`${CORE_PKG}/src/services/api-client`);
    ApiClientPro = require('../src/services/api-client-pro');
    axios = require(require.resolve('axios', { paths: [coreDir] }));
  });

  function setup(extra = {}) {
    const handlers = {};
    const ipcMain = {
      handle(ch, fn) {
        if (handlers[ch]) throw new Error(`Attempted to register a second handler for '${ch}'`);
        handlers[ch] = fn;
      },
      on() {},
    };
    const stored = { 'server.url': '', 'server.apiKey': '' };
    const written = [];
    const calls = { dialogs: 0, opened: [], shown: [], autostart: [], connect: 0, updater: [] };
    const updater = {
      configure: (u, k) => calls.updater.push({ u, k }),
      check: async () => ({ version: '2.0.0' }),
      getUpdateInfo: () => null,
    };
    const apiClient = new ApiClientPro('', '', { info() {}, warn() {}, error() {}, debug() {} }, null, { clientVersion: '1.21.0' });
    apiClient.register = async () => { calls.register = (calls.register || 0) + 1; return { peerId: 42 }; };
    const ctx = {
      app: { getVersion: () => '1.21.0', setLoginItemSettings() { throw new Error('Pro uses schtasks'); } },
      dialog: {
        showMessageBox: async () => { calls.dialogs++; return { response: extra.dialogResponse ?? 0 }; },
        showOpenDialog: async () => ({ canceled: true }),
      },
      getMainWindow: () => ({}),
      store: { set: (k, v) => { stored[k] = v; }, get: (k, d) => (k in stored ? stored[k] : d), store: stored },
      wgService: { writeConfig: async (file, content) => { written.push({ file, content }); } },
      apiClient,
      ApiClientClass: ApiClientPro,
      killSwitch: {},
      getUpdater: () => updater,
      log: {
        info() {}, warn() {}, error() {}, debug() {},
        transports: { file: { getFile: () => ({ path: 'C:\\ProgramData\\gc\\main.log' }) } },
      },
      shell: {
        openExternal: async (u) => { calls.opened.push(u); },
        showItemInFolder: (p) => { calls.shown.push(p); },
      },
      connectTunnel: async () => { calls.connect++; },
      disconnectTunnel: async () => {},
      toggleKillSwitch: async () => {},
      toggleRdpAllow: async () => {},
      installUpdate: async () => {},
      openPortal: async () => { calls.portalOpened = (calls.portalOpened || 0) + 1; return true; },
      getTunnelState: () => ({ connected: false }),
      wgConfigFile: 'C:\\gc\\gatecontrol0.conf',
      setLocale() {}, getLocale: () => 'de',
      checkSystemDns: async () => ({ connected: false }),
      setAutostart: async (on) => { calls.autostart.push(on); },
      rdpManager: { refreshServices: async () => [], getActiveSessions: () => [], startStatusPolling() {}, stopStatusPolling() {} },
      rdpWolClient: { wake: async () => true },
      getMachineFingerprint: extra.getMachineFingerprint || (() => FINGERPRINT),
      // main.js always passes the notification center (notify:* channels)
      notificationCenter: fakeNotificationCenter(calls),
      // … and the messenger (chat:* channels)
      messenger: { on() {}, status: () => ({ state: 'unavailable' }) },
      chatNotifier: { on() {} },
      // … and Schule (school:* channels; a core before Schule ignores it)
      school: { on() {}, status: () => ({ state: 'unavailable' }) },
      // … and Familie (familie:* channels; a core before Familie ignores it)
      familie: { on() {}, status: () => ({ state: 'unavailable' }) },
      // … and DNS-Schutz (dnsprotect:* channels; a core before DNS-Schutz ignores it)
      dnsProtect: { on() {}, snapshot: () => ({ state: 'unavailable' }) },
      // … and Schnellaktionen (quickactions:* channels; a core before them ignores it)
      quickActions: { list: async () => ({ ok: true, supported: false, actions: [] }), run: async () => ({ ok: false }), resetForNewServer() {} },
      // … and Drucken (print:* channels; a core before Drucken ignores it)
      print: { on() {}, status: () => ({ state: 'unavailable' }) },
      // … and GateDrop (gatedrop:* channels)
      gatedrop: { on() {}, status: () => ({ state: 'unavailable' }) },
      // … and Vault (vault:* channels)
      vault: { on() {}, touch() {}, status: () => ({ state: 'unavailable' }) },
      // … and Drive (drive:* channels; a core before Drive ignores it)
      drive: { on() {}, status: () => ({ state: 'unavailable' }) },
      // … and Medien (media:* channels; a core before Medien ignores it)
      media: { on() {}, status: () => ({ ok: true, supported: true, sources: [] }) },
      // … and "Auf TV/PC abspielen" (media:cast:* channels, with media; a core before it ignores it)
      mediaCast: { on() {}, status: () => ({ ok: true, session: null }), opened: () => ({ ok: true }), state: () => ({ ok: true }), closed: () => ({ ok: true }) },
      // … and "Ordner sichern" (drive:sync:* channels; a core before it ignores it)
      driveSync: { on() {}, status: () => ({ ok: true, folders: [] }) },
      // … and Mail (mail:* channels; a core before Mail ignores it)
      mail: { on() {}, status: () => ({ state: 'unavailable' }) },
      // … and Notizen & Aufgaben (notes:* channels; a core before it ignores it)
      notes: { on() {}, status: () => ({ state: 'unavailable' }) },
      // … and Kameras im Heimnetz (cameras:* channels; a core before it ignores it)
      cameras: { on() {}, status: () => ({ state: 'unavailable' }) },
      // … and Meine Orte (places:* channels; a core before it ignores it)
      places: { on() {}, status: () => ({ state: 'unknown', search: null, family: false, count: 0 }) },
    };
    const registered = registerProIpc(trusted(ipcMain), { ...ctx, alsoFrom: () => win });
    return { handlers, stored, written, calls, registered, apiClient };
  }

  let originalRedeem, originalGet, redeemed;
  beforeEach(() => {
    originalRedeem = ApiClient.redeemSetupCode;
    originalGet = axios.get;
    redeemed = [];
    ApiClient.redeemSetupCode = async (url, code, opts) => {
      redeemed.push({ url, code, opts });
      return { ok: true, token: 'gc_minted_token', peerId: 17, config: VALID_CONFIG };
    };
    delete globalThis.__qrPayload;
  });
  afterEach(() => {
    ApiClient.redeemSetupCode = originalRedeem;
    axios.get = originalGet;
  });

  it('registers core and Pro channels exactly once', () => {
    const { handlers, registered } = setup();
    assert.equal(new Set(registered).size, registered.length);
    for (const ch of [
      // from core
      'server:setup', 'server:test', 'config:set', 'config:import-file', 'config:import-qr',
      'shell:open-external', 'logs:get', 'logs:export', 'logs:show', 'tunnel:connect', 'tunnel:status',
      // Pro-specific / overrides
      'autostart:set', 'dns:leak-test', 'dns:check-system', 'peer:info', 'update:check',
      'panel:open', 'panel:close', 'rdp:list', 'rdp:connect', 'rdp:disconnect', 'rdp:detail',
      'rdp:wol', 'rdp:status', 'rdp:active-sessions', 'rdp:pin-toggle',
      'rdp:focus', 'rdp:local-get', 'rdp:local-set', 'rdp:open-in-get', 'rdp:open-in-set', 'locale:set', 'locale:get', 'app:device-id',
      // notification center (core, opt-in via ctx.notificationCenter)
      'notify:list', 'notify:read', 'notify:action', 'notify:prefs:get', 'notify:prefs:set',
      'notify:test', 'notify:status', 'notify:dnd',
      // chats (core, opt-in via ctx.messenger)
      'chat:status', 'chat:conversations', 'chat:messages', 'chat:send', 'chat:open', 'chat:media', 'chat:media:save', 'chat:media:open',
      // Schule (core with services/school.js, opt-in via ctx.school)
      ...(fs.existsSync(path.join(coreDir, 'src', 'ipc', 'school-handlers.js')) ? ['school:status', 'school:timetable', 'school:changes', 'school:messages', 'school:absences', 'school:avatar'] : []),
      // Familie (core with services/familie.js, opt-in via ctx.familie)
      ...(fs.existsSync(path.join(coreDir, 'src', 'ipc', 'familie-handlers.js')) ? ['familie:status', 'familie:internet', 'familie:internet:pause', 'familie:rules', 'familie:rules:actions', 'familie:presence', 'familie:wifi', 'familie:avatar'] : []),
      // DNS-Schutz (core with services/dns-protect.js, opt-in via ctx.dnsProtect)
      ...(fs.existsSync(path.join(coreDir, 'src', 'ipc', 'dns-protect-handlers.js')) ? ['dnsprotect:status', 'dnsprotect:check', 'dnsprotect:refresh', 'dnsprotect:pause', 'dnsprotect:resume', 'dnsprotect:watch'] : []),
      // Drucken (core with services/print.js, opt-in via ctx.print)
      ...(fs.existsSync(path.join(coreDir, 'src', 'ipc', 'print-handlers.js')) ? ['print:status', 'print:overview', 'print:job', 'print:cancel', 'print:pick', 'print:dropped', 'print:drive', 'print:submit', 'print:transfers', 'print:again'] : []),
      // Kameras im Heimnetz (core with services/cameras.js, opt-in via ctx.cameras)
      ...(fs.existsSync(path.join(coreDir, 'src', 'ipc', 'camera-handlers.js')) ? ['cameras:status', 'cameras:check', 'cameras:list', 'cameras:live', 'cameras:clips', 'cameras:still:save'] : []),
      // Meine Orte (core with services/places.js, opt-in via ctx.places)
      ...(fs.existsSync(path.join(coreDir, 'src', 'ipc', 'places-handlers.js')) ? ['places:status', 'places:list', 'places:get', 'places:create', 'places:update', 'places:delete', 'places:used', 'places:search', 'places:map:tile', 'places:map:reverse'] : []),
    ]) {
      assert.equal(typeof handlers[ch], 'function', ch);
    }
  });

  it('every channel the Pro preload invokes is handled', () => {
    const invoked = preloadInvokedChannels();
    assert.ok(invoked.includes('tunnel:connect') && invoked.includes('rdp:list') && invoked.includes('dns:check-system'));
    const { handlers } = setup();
    for (const ch of invoked) assert.equal(typeof handlers[ch], 'function', ch);
  });

  it('the Vault quick search preload only reaches handled vault:* channels (and opening a website, its own Hello)', { skip: coreDir && fs.existsSync(path.join(coreDir, 'src', 'ipc', 'vault-handlers.js')) ? false : 'core without Vault' }, () => {
    const invoked = preloadInvokedChannels('vault-quick-preload.js');
    assert.deepEqual(invoked.filter((ch) => !ch.startsWith('vault:')).sort(), ['shell:open-external', 'vault-quick:hello']);
    assert.ok(invoked.includes('vault:unlock') && invoked.includes('vault:copy') && invoked.includes('vault:entries'));
    const { handlers } = setup();
    for (const ch of invoked.filter((c) => c !== 'vault-quick:hello')) assert.equal(typeof handlers[ch], 'function', ch);
    // Windows Hello goes through the quick window's own main side (it steps back for the dialog)
    assert.match(fs.readFileSync(path.join(__dirname, '..', 'src', 'main', 'vault-quick.js'), 'utf8'), /ipcMain\.handle\('vault-quick:hello'/);
  });

  it('portal:open lets main open the portal (one-time login link from core)', async () => {
    const { handlers, calls } = setup();
    assert.equal(await handlers['portal:open']({}), true);
    assert.equal(calls.portalOpened, 1);
  });

  it('app:device-id returns only the 8-character lowercase-hex short form', async () => {
    assert.equal(FINGERPRINT.length, 64);
    const { handlers } = setup();
    const id = await handlers['app:device-id']();
    assert.equal(id, 'a41f09c2');
    assert.match(id, /^[0-9a-f]{8}$/);
    const upper = setup({ getMachineFingerprint: () => FINGERPRINT.toUpperCase() });
    assert.equal(await upper.handlers['app:device-id'](), 'a41f09c2');
  });

  it('app:device-id: the full fingerprint never reaches the renderer', async () => {
    // Preload passes the main-process answer through unchanged ...
    let api = null;
    const electron = {
      contextBridge: { exposeInMainWorld: (_key, value) => { api = value; } },
      ipcRenderer: {
        invoke: (ch, ...args) => Promise.resolve(handlers[ch] ? handlers[ch]({}, ...args) : undefined),
        send() {}, on() {}, removeListener() {},
      },
    };
    const { handlers } = setup();
    const realLoad = Module._load;
    Module._load = function (request, ...rest) {
      if (request === 'electron') return electron;
      return realLoad.call(this, request, ...rest);
    };
    const file = path.join(ROOT, 'src', 'main', 'preload.js');
    try {
      delete require.cache[file];
      require(file);
    } finally {
      Module._load = realLoad;
    }
    const seen = await api.getDeviceId();
    assert.equal(seen, 'a41f09c2');
    assert.ok(!JSON.stringify(seen).includes(FINGERPRINT.slice(8)));
    // ... and nothing in the preload/renderer reads the fingerprint itself.
    for (const f of ['src/main/preload.js', 'src/renderer/renderer.js']) {
      const src = fs.readFileSync(path.join(ROOT, f), 'utf8');
      assert.doesNotMatch(src, /getMachineFingerprint|machine-id|X-Machine-Fingerprint/, f);
    }
  });

  it('app:device-id returns null (no throw, no fingerprint in the log) when the fingerprint fails', async () => {
    const warned = [];
    const failing = setup({ getMachineFingerprint: () => { throw new Error('reg query failed'); } });
    assert.equal(await failing.handlers['app:device-id'](), null);
    const garbage = setup({ getMachineFingerprint: () => 'not-a-fingerprint' });
    assert.equal(await garbage.handlers['app:device-id'](), null);
    const { shortDeviceId } = require('../src/main/device-id');
    assert.equal(shortDeviceId(() => FINGERPRINT, { warn: (m) => warned.push(m) }), 'a41f09c2');
    assert.equal(shortDeviceId(() => { throw new Error('boom'); }, { warn: (m) => warned.push(m) }), null);
    assert.equal(warned.length, 1);
    assert.ok(!warned.join(' ').includes('a41f09c2'));
  });

  it('settings: a setup code in the key field enrolls via ApiClientPro and stores token + config', async () => {
    const { handlers, stored, written, calls, apiClient } = setup();
    const res = await handlers['server:setup']({}, { url: 'gate.example.com', apiKey: 'ab12cd34ef567890' });
    assert.deepEqual(res, { success: true, peerId: 17, enrolled: true });
    assert.equal(redeemed.length, 1);
    assert.equal(redeemed[0].url, 'https://gate.example.com');
    assert.equal(redeemed[0].code, CODE);
    assert.equal(redeemed[0].opts.clientVersion, '1.21.0');
    // what connectTunnel needs: server.url + server.apiKey (fetchConfig) or configPath
    assert.equal(stored['server.url'], 'https://gate.example.com');
    assert.equal(stored['server.apiKey'], 'gc_minted_token');
    assert.equal(stored['server.peerId'], '17');
    assert.equal(stored['tunnel.configPath'], 'C:\\gc\\gatecontrol0.conf');
    assert.deepEqual(written, [{ file: 'C:\\gc\\gatecontrol0.conf', content: VALID_CONFIG }]);
    assert.equal(apiClient.apiKey, 'gc_minted_token');
    assert.equal(apiClient.serverUrl, 'https://gate.example.com');
    assert.equal(apiClient.peerId, 17);
    assert.deepEqual(calls.updater, [{ u: 'https://gate.example.com', k: 'gc_minted_token' }]);
    assert.equal(calls.register || 0, 0, 'the code brought its peer');
    await handlers['tunnel:connect']({});
    assert.equal(calls.connect, 1);
  });

  it('setup assistant: https:// URL + code', async () => {
    const { handlers, stored } = setup();
    const res = await handlers['server:setup']({}, { url: 'https://gate.example.com/', apiKey: CODE });
    assert.equal(res.success, true);
    assert.equal(res.enrolled, true);
    assert.equal(stored['server.apiKey'], 'gc_minted_token');
  });

  it('a new server setup resets the notification center (inbox, resume position)', async () => {
    const { handlers, calls } = setup();
    const res = await handlers['server:setup']({}, { url: 'https://gate.example.com/', apiKey: CODE });
    assert.equal(res.success, true);
    assert.equal(calls.notifyReset, 1);
  });

  it('a server config failing validation is not written', async () => {
    ApiClient.redeemSetupCode = async () => ({ ok: true, token: 'gc_t', peerId: 1, config: 'garbage' });
    const { handlers, written, stored } = setup();
    const res = await handlers['server:setup']({}, { url: 'gate.example.com', apiKey: CODE });
    assert.equal(res.success, true);
    assert.deepEqual(written, []);
    assert.equal(stored['tunnel.configPath'], undefined);
  });

  it('setup QR: asks first, then enrolls; the scan loop is told to stop', async () => {
    globalThis.__qrPayload = `gatecontrol://enroll?url=${encodeURIComponent('https://gate.example.com')}&code=${CODE}`;
    const { handlers, stored, written, calls } = setup();
    const res = await handlers['config:import-qr']({}, { data: [0, 0, 0, 0], width: 1, height: 1 });
    assert.equal(calls.dialogs, 1);
    assert.equal(res.enrollment, true);
    assert.equal(res.success, true);
    assert.equal(stored['server.apiKey'], 'gc_minted_token');
    assert.equal(written.length, 1);
    assert.notEqual(written[0].content, globalThis.__qrPayload, 'the link is never written as WG config');
  });

  it('setup QR: cancelling the dialog redeems nothing', async () => {
    globalThis.__qrPayload = `gatecontrol://enroll?url=https://gate.example.com&code=${CODE}`;
    const { handlers, stored, written } = setup({ dialogResponse: 1 });
    const res = await handlers['config:import-qr']({}, { data: [], width: 1, height: 1 });
    assert.deepEqual(res, { success: false, cancelled: true, enrollment: true });
    assert.equal(redeemed.length, 0);
    assert.equal(stored['server.apiKey'], '');
    assert.deepEqual(written, []);
  });

  it('QR with an invalid WireGuard config is rejected', async () => {
    globalThis.__qrPayload = 'not a config';
    const { handlers, written } = setup();
    const res = await handlers['config:import-qr']({}, { data: [], width: 1, height: 1 });
    assert.equal(res.success, false);
    assert.deepEqual(written, []);
  });

  it('server:test with a code only pings (does not spend the code)', async () => {
    const urls = [];
    axios.get = async (url, opts) => {
      urls.push({ url, headers: opts && opts.headers });
      const err = new Error('401'); err.response = { status: 401 }; throw err;
    };
    const { handlers } = setup();
    const res = await handlers['server:test']({}, { url: 'gate.example.com', apiKey: CODE });
    assert.deepEqual(res, { success: true });
    assert.deepEqual(urls, [{ url: 'https://gate.example.com/api/v1/client/ping', headers: undefined }]);
    assert.equal(redeemed.length, 0);
  });

  it('API key setup over http is refused', async () => {
    const { handlers, stored } = setup();
    const res = await handlers['server:setup']({}, { url: 'http://gate.example.com', apiKey: 'gc_abc' });
    assert.equal(res.success, false);
    assert.equal(stored['server.apiKey'], '');
  });

  it('config:set only takes allowlisted keys', async () => {
    const { handlers, stored } = setup();
    await handlers['config:set']({}, 'server.url', 'https://evil.example');
    await handlers['config:set']({}, 'tunnel.configPath', 'C:\\evil.conf');
    await handlers['config:set']({}, 'tunnel.autoConnect', false);
    assert.equal(stored['server.url'], '');
    assert.equal(stored['tunnel.configPath'], undefined);
    assert.equal(stored['tunnel.autoConnect'], false);
  });

  it('shell:open-external only opens http(s); logs:show reveals the log file', async () => {
    const { handlers, calls } = setup();
    assert.equal(await handlers['shell:open-external']({}, 'file:///C:/Windows/System32/cmd.exe'), false);
    assert.equal(await handlers['shell:open-external']({}, 'https://nas.example.com'), true);
    assert.deepEqual(calls.opened, ['https://nas.example.com']);
    assert.equal(await handlers['logs:show']({}), true);
    assert.deepEqual(calls.shown, ['C:\\ProgramData\\gc\\main.log']);
  });

  it('Pro overrides: schtasks autostart and active update check', async () => {
    const { handlers, stored, calls } = setup();
    assert.equal(await handlers['autostart:set']({}, true), true);
    assert.deepEqual(calls.autostart, [true]);
    assert.equal(stored['app.startWithWindows'], true);
    assert.deepEqual(await handlers['update:check']({}), { version: '2.0.0' });
  });
});
