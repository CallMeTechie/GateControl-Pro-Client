'use strict';

/**
 * E2E hooks, loaded into the Electron main process by src/main/e2e-guard.js
 * (only for `electron .` with GC_E2E=1, never in a packaged build).
 *
 * Runs before main.js requires the core services and
 *   - moves userData/logs into GC_E2E_DIR (isolated per test),
 *   - trusts the mock server's self-signed certificate (GC_E2E_CA),
 *   - replaces WireGuard, kill switch, RDP allow, DNS policy and the RDP
 *     trust migration with in-memory stubs (no tunnel, no firewall, no
 *     registry changes, no admin rights needed),
 *   - loads the throwaway update public key from GC_E2E_UPDATE_PUBKEY
 *     instead of build/update-signing.pub,
 *   - keeps the real Updater (signature, hash and download checks run
 *     unchanged) but downloads into GC_E2E_DIR and exposes the instance,
 *   - points the map of "Standort senden" (core MapService) at the mock
 *     server (GC_E2E_MAP_URL) instead of OpenStreetMap,
 *   - keeps the real Windows Hello provider (availability is checked on the
 *     runner) but lets a test switch to a fake one (useFakeHello(), see
 *     hello-fake.js) for the UI flow; the same for the confirmation of the
 *     Drive vault lock (useFakeConsent()),
 *   - records the installer launch (the updater's spawn, and shell.openPath
 *     as its fallback) instead of starting the file, plus quit and service
 *     calls, in GC_E2E_DIR/events.jsonl and on globalThis.__gcE2E (reachable
 *     via electronApp.evaluate()). state.installerLaunch = 'fail' makes both
 *     refuse, so a test can check the error shown in the update card,
 *   - records shown notifications (state.toasts; clickToast(pattern) fires
 *     the 'click' Windows would deliver for a click on the toast).
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const tls = require('tls');
const Module = require('module');
const EventEmitter = require('events');

const APP_ROOT = path.join(__dirname, '..', '..', '..');

function stubModule(file, exports) {
  const m = new Module(file, module);
  m.filename = file;
  m.paths = Module._nodeModulePaths(path.dirname(file));
  m.exports = exports;
  m.loaded = true;
  require.cache[file] = m;
}

function sha256File(file) {
  try {
    const buf = fs.readFileSync(file);
    return { sha256: crypto.createHash('sha256').update(buf).digest('hex'), size: buf.length };
  } catch {
    return { sha256: null, size: null };
  }
}

function install({ app, env }) {
  // Defense in depth: e2e-guard already checks this before loading us.
  if (!app || app.isPackaged !== false) {
    throw new Error('E2E hooks must never run in a packaged app');
  }
  const dir = env.GC_E2E_DIR;
  if (!dir || !path.isAbsolute(dir)) throw new Error('GC_E2E_DIR (absolute path) is required in e2e mode');
  fs.mkdirSync(dir, { recursive: true });

  const eventsFile = path.join(dir, 'events.jsonl');
  const state = { dir, events: [], trayMenu: null, updater: null, installerLaunch: 'ok', ...JSON.parse(env.GC_E2E_STATE || '{}') };

  function record(type, data = {}) {
    const event = { type, t: Date.now(), ...data };
    state.events.push(event);
    try { fs.appendFileSync(eventsFile, JSON.stringify(event) + '\n'); } catch { /* best effort */ }
  }

  // ── Isolated profile ────────────────────────────────────
  app.setPath('userData', path.join(dir, 'userData'));
  app.setAppLogsPath(path.join(dir, 'logs'));

  // ── Mock server TLS trust (test CA only, added to the defaults) ──
  if (env.GC_E2E_CA) {
    const ca = fs.readFileSync(env.GC_E2E_CA, 'utf8');
    tls.setDefaultCACertificates([...tls.getCACertificates('default'), ca]);
  }

  // ── Service stubs ───────────────────────────────────────
  const coreFile = (p) => require.resolve(`@gatecontrol/client-core/${p}`, { paths: [APP_ROOT] });

  class FakeWireGuardService {
    constructor() { this.connected = false; state.wg = this; }
    async writeConfig(configPath, content) {
      await fs.promises.mkdir(path.dirname(configPath), { recursive: true });
      await fs.promises.writeFile(configPath, content, { mode: 0o600 });
      record('wg.writeConfig');
    }
    async readConfig(configPath) { return fs.promises.readFile(configPath, 'utf8'); }
    async connect() {
      record('wg.connect');
      // state.wgWaits: connecting takes until somebody disconnects, and ends as in the core then
      if (state.wgWaits) await new Promise((_resolve, reject) => { this.stop = () => reject(Object.assign(new Error('E2E: aborted'), { reason: 'aborted' })); });
      // Medien (the plugin's network rule: away only through the VPN): a test may let the tunnel come up
      // (globalThis.__gcE2E.tunnelWorks = true) — no adapter, just a handshake for the app's state.
      if (state.tunnelWorks === true) { this.connected = true; return; }
      throw new Error('E2E: WireGuard tunnel is stubbed');
    }
    async disconnect() {
      record('wg.disconnect');
      if (this.stop) this.stop();
      // state.wgSlowOff: ms it takes
      if (state.wgSlowOff) await new Promise((r) => setTimeout(r, state.wgSlowOff));
      this.connected = false;
    }
    async isConnected() { return this.connected; }
    async isInstalled() { return true; }
    async getVersion() { return 'e2e-stub'; }
    // state.noHandshake: the tunnel is there, the other end does not answer
    // state.answersTo: only with this in the configuration
    async getStats() { record('wg.stats'); return this.connected && (state.noHandshake || (state.answersTo && !fs.readFileSync(path.join(dir, 'userData', 'wireguard', 'gatecontrol0.conf'), 'utf8').includes(state.answersTo))) ? { connected: true, handshake: 0, handshakeTimestamp: 0, rxBytes: 0, txBytes: 0 } : this.connected ? { connected: true, handshake: Date.now(), handshakeTimestamp: Math.floor(Date.now() / 1000), rxBytes: 0, txBytes: 0 } : null; }
  }

  class FakeKillSwitch {
    // state.leftBlocked: the firewall still blocks, from before the PC was shut down
    constructor() { this.is(state.leftBlocked === true, { kept: true }); this.queue = Promise.resolve(); state.killSwitch = this; }
    // … and it writes down that it blocks, as the real one: a start after a crash goes by that
    is(on, { kept = false } = {}) {
      this.enabled = on;
      const file = path.join(dir, 'userData', 'killswitch-state.json');
      if (kept) return;
      fs.rmSync(file, { force: true });
      if (on) fs.writeFileSync(file, JSON.stringify({ blocking: true, updatedAt: new Date().toISOString() }), { flag: 'wx', mode: 0o600 });
    }
    // one order after the other, as the real one
    serial(fn) { const run = this.queue.then(fn); this.queue = run.catch(() => {}); return run; }
    enable() {
      return this.serial(async () => {
        record('killswitch.enable');
        // state.killSwitchSilent: no answer, for as long as it takes
        if (state.killSwitchSilent) await new Promise(() => {});
        // state.killSwitchSlow: ms it takes; state.killSwitchOpen: it is on and blocks nothing
        if (state.killSwitchSlow) await new Promise((r) => setTimeout(r, state.killSwitchSlow));
        // state.killSwitchRefused = 'open' | 'blocking': it cannot be turned on, and what is so then
        if (state.killSwitchRefused) { this.is(state.killSwitchRefused === 'blocking'); throw new Error('E2E: refused'); }
        this.is(!state.killSwitchOpen);
        // state.startThrows: an error from nowhere, before the window is there
        if (state.startThrows) setImmediate(() => { throw new Error('E2E: thrown while starting'); });
      });
    }
    disable() {
      return this.serial(async () => {
        record('killswitch.disable');
        if (state.killSwitchHangs) await new Promise(() => {}); // the firewall does not answer
        // state.killSwitchStuck = 'blocking' | 'open': it cannot be turned off completely, and what is so then
        if (state.killSwitchStuck) { this.is(state.killSwitchStuck === 'blocking'); throw new Error('E2E: stuck'); }
        this.is(false);
        this.otherBlocks = state.otherBlocks === true; // the other edition of GateControl blocks as well
      });
    }
    async recoverStaleState() { record('killswitch.recover'); const was = this.enabled; this.is(false); return was ? 'cleaned' : 'none'; }
    async isActive() { return this.enabled; }
  }

  class FakeRdpAllow {
    constructor() { this.enabled = false; }
    async enable() { record('rdpallow.enable'); this.enabled = true; }
    async disable() { record('rdpallow.disable'); this.enabled = false; }
    async isActive() { return this.enabled; }
    async reconcile() { record('rdpallow.reconcile'); this.enabled = false; return false; }
    async removeLegacyRule() { return false; }
  }

  class FakeDnsPolicy {
    static rulesFor() { return [{ namespace: '.gc.internal', nameServer: '10.8.0.1' }]; }
    async add() { record('dnspolicy.add'); return true; }
    async sync(rules) { record('dnspolicy.sync'); return (rules || []).map((r) => r.namespace); }
    async remove() { return true; }
    async removeAll() { return true; }
    coversName() { return false; }
  }

  stubModule(coreFile('src/system/wireguard-native'), FakeWireGuardService);
  stubModule(coreFile('src/system/killswitch'), FakeKillSwitch);
  // state.onlyOldAddress: the name of the VPN server cannot be resolved
  stubModule(coreFile('src/system/server-address'), class { get onlyOld() { return state.onlyOldAddress === true; } });
  stubModule(coreFile('src/system/rdp-allow'), FakeRdpAllow);
  stubModule(coreFile('src/system/dns-policy'), FakeDnsPolicy);

  // Pro: one-time registry/cert-store cleanup of old versions — skipped.
  const migrationFile = require.resolve(path.join(APP_ROOT, 'src', 'services', 'rdp', 'rdp-trust-migration'));
  stubModule(migrationFile, {
    ...require(migrationFile),
    runRdpTrustMigration: async () => { record('rdpTrustMigration.skipped'); return 'skipped'; },
  });

  // state.serverBehindBlock: the kill switch does not let the app through to the server (another address than the VPN's)
  const { prototype: api } = require(coreFile('src/services/api-client'));
  for (const name of ['fetchConfig', 'checkConfigUpdate']) {
    const real = api[name];
    api[name] = async function behindBlock(...args) {
      if (state.serverBehindBlock && state.killSwitch?.enabled && !state.wg?.connected) { record('api.blocked', { name }); throw new Error('E2E: connect EACCES'); }
      return real.apply(this, args);
    };
  }

  // ── state.serviceFails: the first of the services fails at the start ──
  const Policy = require(coreFile('src/services/client-policy'));
  const policyStart = (Policy.ClientPolicyService || Policy).prototype.start;
  (Policy.ClientPolicyService || Policy).prototype.start = function start(...args) { if (state.serviceFails) throw new Error('E2E: a service fails'); return policyStart.apply(this, args); };

  // ── The real monitor, its instance exposed: a test says that the connection was lost or the device disabled ──
  const monitorFile = coreFile('src/services/connection-monitor');
  const RealMonitor = require(monitorFile);
  stubModule(monitorFile, class E2EMonitor extends RealMonitor { constructor(opts) { if (state.servicesFail) throw new Error('E2E: the services fail'); super(opts); state.monitor = this; } });

  // ── Map tiles / addresses from the mock server, not OpenStreetMap ──
  const mapFile = coreFile('src/services/map-service');
  const RealMapService = require(mapFile);
  class E2EMapService extends RealMapService {
    constructor(opts = {}) {
      const base = env.GC_E2E_MAP_URL || 'https://127.0.0.1:9';
      super({ ...opts, tileUrl: `${base}/osm`, geocodeUrl: `${base}/nominatim`, geocodeGapMs: 0 });
    }
  }
  Object.assign(E2EMapService, RealMapService);
  stubModule(mapFile, E2EMapService);

  // ── Update key: throwaway test key instead of build/update-signing.pub ──
  const keyFile = coreFile('src/utils/update-public-key');
  const keyModule = require(keyFile);
  const testKey = env.GC_E2E_UPDATE_PUBKEY ? fs.readFileSync(env.GC_E2E_UPDATE_PUBKEY, 'utf8') : null;
  stubModule(keyFile, { ...keyModule, loadUpdatePublicKey: () => testKey });

  // ── Real updater, isolated download dir, instance exposed ──
  const updaterFile = coreFile('src/system/updater');
  const RealUpdater = require(updaterFile);
  // The updater starts the installer with child_process.spawn (detached,
  // --updated): recorded, and a child that keeps running (or refuses).
  const spawnInstaller = (file, args, opts) => {
    const child = new EventEmitter();
    child.pid = 99999;
    child.unref = () => {};
    const fail = state.installerLaunch === 'fail';
    record('installer.spawn', { path: file, args, detached: !!(opts && opts.detached), failed: fail, ...sha256File(file) });
    setImmediate(() => {
      if (fail) child.emit('error', Object.assign(new Error('spawn UNKNOWN'), { code: 'UNKNOWN' }));
      else child.emit('spawn');
    });
    return child;
  };
  class E2EUpdater extends RealUpdater {
    constructor(opts) {
      super({ ...opts, downloadDir: path.join(dir, 'updates'), spawn: spawnInstaller });
      state.updater = this;
    }
  }
  stubModule(updaterFile, E2EUpdater);

  // ── Windows Hello: the real provider (availability on this machine) until a test switches to the fake ──
  const helloFile = coreFile('src/services/windows-hello');
  const realHello = require(helloFile);
  const { createFakeHello, createFakeConsent } = require('./hello-fake');
  state.hello = { fake: null };
  state.useFakeHello = () => { state.hello.fake = createFakeHello(); return true; };
  // Drive 1.11 vault lock: Windows Hello as a confirmation (real detection until a test switches to the fake)
  state.consent = { fake: null };
  state.useFakeConsent = () => { state.consent.fake = createFakeConsent(); return true; };
  stubModule(helloFile, {
    ...realHello,
    createWindowsHello(opts) {
      const real = realHello.createWindowsHello(opts);
      const pick = () => (state.hello.fake ? state.hello.fake.provider : real);
      return {
        kind: 'e2e-switch',
        available: () => pick().available(),
        create: (...a) => pick().create(...a),
        sign: (...a) => pick().sign(...a),
        remove: (...a) => pick().remove(...a),
      };
    },
    createConsentVerifier(opts) {
      const real = typeof realHello.createConsentVerifier === 'function' ? realHello.createConsentVerifier(opts) : null;
      const pick = () => (state.consent.fake ? state.consent.fake.provider : real);
      return {
        kind: 'e2e-switch-consent',
        available: () => (pick() ? pick().available() : Promise.resolve({ available: false, reason: 'unsupported_os' })),
        verify: (...a) => (pick() ? pick().verify(...a) : Promise.resolve({ status: 'unavailable' })),
      };
    },
  });

  // state.startFails: after the kill switch, before the window. Last of all: this file loads others, which must find the
  // stand-ins above (the map would ask the real OpenStreetMap otherwise)
  const ipcModule = require(coreFile('src/ipc/base-handlers'));
  const realRegister = ipcModule.registerBaseHandlers;
  ipcModule.registerBaseHandlers = (...args) => { if (state.startFails) throw new Error('E2E: the start fails'); return realRegister(...args); };

  // ── Linux runs (xvfb, no keyring): safeStorage with its in-memory key, so the DPAPI-bound parts (Drive vault
  // device key, "Angemeldet bleiben") work there as on Windows; e2e only, never in a packaged app ──
  const { safeStorage } = require('electron');
  if (process.platform === 'linux' && safeStorage && typeof safeStorage.setUsePlainTextEncryption === 'function') safeStorage.setUsePlainTextEncryption(true);

  // ── Electron side effects → recorder ──
  const { shell, Tray } = require('electron');
  shell.openPath = async (target) => {
    record('shell.openPath', { path: target, ...sha256File(target) });
    return state.installerLaunch === 'fail' ? 'Failed to open path' : '';
  };
  shell.openExternal = async (url) => { record('shell.openExternal', { url }); };
  // "Im Ordner anzeigen": recorded (main.js keeps it in e2e runs instead of explorer.exe)
  shell.showItemInFolder = (target) => { record('shell.showItemInFolder', { path: target }); };
  // "In den Papierkorb" (Vault backup codes, Drive sync): recorded, the file removed as the recycle bin would
  shell.trashItem = async (target) => { record('shell.trashItem', { path: target }); fs.rmSync(target, { recursive: true, force: true }); };

  const setContextMenu = Tray.prototype.setContextMenu;
  Tray.prototype.setContextMenu = function e2eSetContextMenu(menu) {
    state.trayMenu = menu;
    return setContextMenu.call(this, menu);
  };

  // Native message boxes (e.g. the support bundle confirmation): answered
  // from a queue the test fills (state.dialogAnswers); without a queued
  // answer the real dialog is shown.
  const { dialog } = require('electron');
  const realShowMessageBox = dialog.showMessageBox.bind(dialog);
  state.dialogAnswers = [];
  state.dialogs = [];
  dialog.showErrorBox = (title, content) => { record('dialog.error', { title, content, blocking: state.killSwitch?.enabled === true }); };
  // state.askAnswer: the button for a question while the app ends; without one the safe one (cancelId)
  dialog.showMessageBoxSync = (...args) => {
    const o = args[args.length - 1];
    record('dialog.ask', { message: o.message, detail: o.detail, buttons: o.buttons, blocking: state.killSwitch?.enabled === true });
    return state.askAnswer ?? o.cancelId;
  };
  // the app would start itself again: only noted
  const { app: electronApp } = require('electron');
  electronApp.relaunch = (o) => { record('app.relaunch', { args: (o && o.args) || [] }); };
  dialog.showMessageBox = async (...args) => {
    if (!state.dialogAnswers.length) return realShowMessageBox(...args);
    const opts = args[args.length - 1] || {};
    state.dialogs.push({ message: opts.message, detail: opts.detail, buttons: opts.buttons, defaultId: opts.defaultId, cancelId: opts.cancelId });
    record('dialog.messageBox', { message: opts.message });
    return { response: state.dialogAnswers.shift(), checkboxChecked: false };
  };

  // Folder / file pickers ("Ordner sichern" → "Ordner wählen …"): answered
  // from a queue of paths the test fills (state.openDialogPaths); without a
  // queued path the real dialog is shown.
  const realShowOpenDialog = dialog.showOpenDialog.bind(dialog);
  state.openDialogPaths = [];
  dialog.showOpenDialog = async (...args) => {
    if (!state.openDialogPaths.length) return realShowOpenDialog(...args);
    const p = state.openDialogPaths.shift();
    record('dialog.open', { path: p });
    return { canceled: false, filePaths: [p] };
  };

  // "Speichern unter …" (Drive: a file, the ZIP of a selection): answered from a queue of paths the test fills
  // (state.saveDialogPaths), the options asked with kept in state.saveDialogs; without a queued path the real
  // dialog is shown.
  const realShowSaveDialog = dialog.showSaveDialog.bind(dialog);
  state.saveDialogPaths = [];
  state.saveDialogs = [];
  dialog.showSaveDialog = async (...args) => {
    if (!state.saveDialogPaths.length) return realShowSaveDialog(...args);
    const opts = args[args.length - 1] || {};
    state.saveDialogs.push({ defaultPath: opts.defaultPath || null, filters: opts.filters || null });
    const p = state.saveDialogPaths.shift();
    record('dialog.save', { path: p });
    return { canceled: false, filePath: p };
  };

  // "Bildschirm bleibt an": the blockers the app starts (media-awake.js) are counted; state.awake() → whether
  // one is held now (the real powerSaveBlocker still runs)
  const { powerSaveBlocker } = require('electron');
  const awakeIds = [];
  const realPsbStart = powerSaveBlocker.start.bind(powerSaveBlocker);
  powerSaveBlocker.start = (type) => { const id = realPsbStart(type); awakeIds.push(id); record('awake.start', { type }); return id; };
  state.awake = () => awakeIds.some((id) => powerSaveBlocker.isStarted(id));

  // Notifications: recorded (still shown); a test "clicks" one by emitting
  // the event Electron emits for a click on the toast.
  const { Notification } = require('electron');
  const realShow = Notification.prototype.show;
  // Linux runs (xvfb, no notification daemon): Electron says "not supported" and no toast is ever made — as on
  // Windows they are made and recorded (show() of Electron then does nothing)
  if (process.platform === 'linux' && typeof Notification.isSupported === 'function' && !Notification.isSupported()) Notification.isSupported = () => true;
  state.toasts = [];
  Notification.prototype.show = function e2eShow(...args) {
    const text = `${this.title || ''}\n${this.body || ''}\n${this.toastXml || ''}`;
    state.toasts.push({ n: this, text });
    record('toast.show', { text: text.slice(0, 500) });
    return realShow.apply(this, args);
  };
  state.clickToast = (pattern) => {
    const re = new RegExp(pattern);
    const hit = [...state.toasts].reverse().find((x) => re.test(x.text));
    if (!hit) return false;
    record('toast.click', { text: hit.text.slice(0, 200) });
    hit.n.emit('click', {});
    return true;
  };
  // Windows refuses a toast (Electron's 'failed', e.g. E_ACCESSDENIED when the app's notifications are off)
  state.failToast = (pattern, error = 'WinAPI: Show failed, ERROR (HRESULT: -2147024891)') => {
    const re = new RegExp(pattern);
    const hit = [...state.toasts].reverse().find((x) => re.test(x.text));
    if (!hit) return false;
    record('toast.failed', { text: hit.text.slice(0, 200) });
    hit.n.emit('failed', {}, error);
    return true;
  };
  // Drops the downloaded installer (as if it was never fetched / cleaned up).
  state.dropDownloadedUpdate = () => {
    const file = state.updater && state.updater.downloadPath;
    if (!file) return false;
    fs.rmSync(file, { force: true });
    return true;
  };

  app.on('before-quit', () => record('app.before-quit'));

  state.record = record;
  state.trayLabels = () => (state.trayMenu ? state.trayMenu.items.map((i) => i.label) : []);
  state.clickTrayItem = (pattern) => {
    const re = new RegExp(pattern);
    const item = state.trayMenu && state.trayMenu.items.find((i) => re.test(i.label));
    if (!item) return false;
    item.click();
    return true;
  };

  // Drive „Dateien bei Bedarf“: a fake gc-drive-sync in this process (a real
  // named pipe, no sync root, no registry, no Known Folder; drive-sync-fake.js).
  const { createDriveSyncFake } = require('./drive-sync-fake');
  const dsf = createDriveSyncFake({ dir: env.GC_E2E_DIR || app.getPath('userData') });
  state.driveSyncFake = dsf.fake;
  state.openedPaths = [];
  state.driveOnDemand = {
    exePath: path.join(APP_ROOT, 'drive-sync', 'gc-drive-sync-e2e.exe'),
    spawn: dsf.spawn,
    exists: () => true,
    platform: 'win32',
    pipePattern: process.platform === 'win32' ? /^\\\\\.\\pipe\\gatecontrol-drive-sync-[A-Za-z0-9-]{8,200}$/ : /\.sock$/,
    openPath: async (p) => { state.openedPaths.push(p); record('drive.openPath', { path: p }); return ''; },
  };

  // Remotedesktop im GateControl-Fenster: a fake gc-rdp-host (rdp-host-fake.js, no window, no RDP control) and a
  // recorded Windows-Remotedesktop way (no .rdp launch, no cmdkey). state.rdpHostFake steers it; the host counts as
  // present on Linux runs, too.
  const { createRdpHostFake } = require('./rdp-host-fake');
  const rhf = createRdpHostFake();
  state.rdpHostFake = rhf.fake;
  state.rdpHost = {
    hostExePath: path.join(APP_ROOT, 'rdp-host', 'gc-rdp-host-e2e.exe'),
    spawnHost: (file, args, opts) => { record('rdphost.spawn', { args }); return rhf.spawn(file, args, opts); },
    hostExists: () => state.rdpHostPresent !== false,
    platform: 'win32',
    mstsc: {
      ...rhf.mstsc,
      launch: (args, done) => { record('mstsc.launch', { args }); return rhf.mstsc.launch(args, done); },
    },
  };

  // gc-files-helper.exe (files of the PC with the rights of the person signed in): the core's stand-in in Node, saving
  // into GC_E2E_DIR/Downloads; state.filesHelper = 'not_safe' … lets it misbehave (core test/fixtures/user-files-fake.js)
  state.userFiles = () => {
    const { options } = require(coreFile('test/fixtures/user-files-fake.js'));
    const downloads = path.join(dir, 'Downloads');
    return { exe: process.execPath, spawn: (...a) => options(downloads, state.filesHelper || '').spawn(...a) };
  };

  // the connection to the server as the app has it (state.apiClient)
  const RealApiClient = require(coreFile('src/services/api-client'));
  const createClient = RealApiClient.prototype._createClient;
  RealApiClient.prototype._createClient = function (...a) { state.apiClient = this; return createClient.apply(this, a); };
  const RealDriveSync = require(coreFile('src/services/drive-sync'));
  const startSync = RealDriveSync.prototype.start;
  RealDriveSync.prototype.start = function (...a) { state.driveSync = this; return startSync.apply(this, a); };

  const RealMessenger = require(coreFile('src/services/messenger'));
  const startChats = RealMessenger.prototype.start;
  RealMessenger.prototype.start = function (...x) { state.messenger = this; return startChats.apply(this, x); };

  const RealRemoteHost = require(coreFile('src/services/remote-host'));
  const startHost = RealRemoteHost.prototype.start;
  RealRemoteHost.prototype.start = function (...x) { state.remoteHost = this; return startHost.apply(this, x); };
  const RealNotes = require(coreFile('src/services/notes'));
  const startNotes = RealNotes.prototype.start;
  RealNotes.prototype.start = function (...x) { state.notes = this; return startNotes.apply(this, x); };

  globalThis.__gcE2E = state;
  record('e2e.installed', { pid: process.pid });
  return state;
}

module.exports = { install };
