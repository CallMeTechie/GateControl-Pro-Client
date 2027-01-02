/**
 * GateControl Pro Client -- Electron Main Process
 */

// ── Crash Log (absolute first — writes to file, no dependencies) ──
const _fs = require('fs');
const _os = require('os');
const _path = require('path');
const _crashLog = _path.join(_os.homedir(), 'gatecontrol-pro-crash.log');

function writeCrashLog(label, err) {
  try {
    const msg = `[${new Date().toISOString()}] ${label}: ${err && err.stack ? err.stack : err}\n`;
    _fs.appendFileSync(_crashLog, msg);
  } catch {}
}

let startGuard = null; // start-guard.js, as soon as the app starts; up here because the handler below asks for it
let ending = false; // endAfterError is at it
let starting = false; // until the window is there startBroke deals with an error: it lifts the block, says it and ends the app
process.on('uncaughtException', (err) => {
  writeCrashLog('uncaughtException', err);
  if (starting || ending) return;
  if (startGuard?.isOver) { endAfterError(err instanceof Error ? err : new Error(String(err))); return; }
  try {
    const { dialog: d } = require('electron');
    d.showErrorBox('GateControl Pro Error', `${err.message}\n\n${err.stack}`);
  } catch {}
  process.exit(1);
});
process.on('unhandledRejection', (reason) => {
  writeCrashLog('unhandledRejection', reason);
});

writeCrashLog('STARTUP', 'Process starting...');

let app, BrowserWindow, Tray, Menu, ipcMain, nativeImage, dialog, Notification, screen, shell, clipboard, safeStorage, powerMonitor, globalShortcut, protocol, powerSaveBlocker;
let createSupportBundleSender, loadUpdatePublicKey, reconnectDelay, shouldOpenPortal, connectSteps, waitForHandshake, networkAddresses, personDir, openedDir, runAs, explorerShell, userPath, createPortalOpener, recoverKillSwitch, createConnectionFlow, createAutoConnect, inOrder, createTrayIcon, updateMenuItems, updateToast;
let e2e = null; // E2E test hooks (unpackaged dev runs only, see e2e-guard.js)
let setupRemoteHost; // ./remote-host.js (loaded with the other services)
let setupTerminal; // ./terminal.js — Fernzugriff stage 3, the SSH terminal window with tabs
let createMediaAwake; // ./media-awake.js — no sleep while a film or a video plays
let setupScreenBar; // ./screen-bar.js — Fernzugriff stage 7, the bar at the top while "Bildschirm teilen" runs
let Store, log, validateWgConfig, registerProIpc, TunnelControl, KillSwitchControl, remoteDesktopControl, ApiClientPro, UpdateControl, ConnectionMonitor, createSystem, dnsRules, RdpManager, runRdpTrustMigration, RdpWolClient;
let ClientPolicyService, clientPolicyUtil, applyPolicyToStore;
let steadyStore, patiently; // core utils/steady-store.js
let createUpdateInstaller, installErrorText;
let afterUpdate;
let beforeUpdate = null; // the installer has started the app after an update: what was before (core after-update)
let PushClient, NotificationCenter, PushControl, notifyMenuItems, notificationsSchema, setupNotifications;
let MessengerService, ChatNotifier, setupMessenger;
let SchoolService;
let FamilieService;
let DnsProtectService, dnsProtectUtil;
let PrintService;
let DriveService, DriveSync;
let MailService;
let NotesService;
let PlacesService;
let QuickActionsService;
let CamerasService;
let DriveStreamService;
let MediaService, MediaStore, MediaStreamService, MediaServerSources, MediaCastReceiver;
let VaultService, windowsHello, windowsOcr, setupVaultQuick;
let GateDropService, gatedropShell, setupGateDrop;
let accessOf;
let createDriveOnDemand, driveOnDemandExePath, parseDriveActionArgv, drivePathsOverlap;
let getMachineFingerprint, collectSupportBundle, shortDeviceId, withDeviceId;
let installWindowGuard, autostartTask, createAutostart;

try {
  writeCrashLog('IMPORT', 'Loading electron...');
  ({ app, BrowserWindow, Tray, Menu, ipcMain, nativeImage, dialog, Notification, screen, shell, clipboard, safeStorage, powerMonitor, globalShortcut, protocol, powerSaveBlocker } = require('electron'));
  // Chats "Standort senden": navigator.geolocation from the Windows location
  // service (Electron has no key for Google's network location).
  if (process.platform === 'win32') app.commandLine.appendSwitch('enable-features', 'WinrtGeolocationImplementation');

  // Before any core service is required; a packaged build never loads it.
  e2e = require('./e2e-guard').loadE2eHooks({ app });

  writeCrashLog('IMPORT', 'Loading electron-store...');
  // electron-store 9+ is ESM-only: require() gives the namespace, the class is its default.
  const electronStore = require('electron-store');
  Store = electronStore.default || electronStore;

  writeCrashLog('IMPORT', 'Loading electron-log...');
  log = require('electron-log');

  writeCrashLog('IMPORT', 'Loading core services...');
  TunnelControl = require('@gatecontrol/client-core/src/services/tunnel-control');
  ({ validateWgConfig } = require('@gatecontrol/client-core'));
  KillSwitchControl = require('@gatecontrol/client-core/src/services/killswitch-control');
  ({ remoteDesktopControl } = require('@gatecontrol/client-core/src/services/remote-desktop-control'));
  // Fernzugriff stage 2: the switch registers this PC with the plugin (./remote-host.js)
  ({ setupRemoteHost } = require('./remote-host'));
  ({ setupScreenBar } = require('./screen-bar'));
  ({ setupTerminal } = require('./terminal'));
  ({ accessOf } = require('./access'));
  // Medien: no sleep while a film plays (the player of the page says playing / paused / stopped)
  ({ createMediaAwake } = require('./media-awake'));

  writeCrashLog('IMPORT', 'Loading pro services...');
  ApiClientPro = require('../services/api-client-pro');
  UpdateControl = require('@gatecontrol/client-core/src/services/update-control');
  // Shared helpers from core: update key loader, pure tunnel/portal logic,
  // kill-switch startup recovery, tray icon (unit-tested in core).
  ({ loadUpdatePublicKey } = require('@gatecontrol/client-core/src/utils/update-public-key'));
  ({ reconnectDelay, shouldOpenPortal, connectSteps, waitForHandshake } = require('@gatecontrol/client-core/src/utils/tunnel-logic'));
  ({ networkAddresses } = require('@gatecontrol/client-core/src/utils/network-addresses'));
  ({ personDir, openedDir } = require('@gatecontrol/client-core/src/utils/admin-dir'));
  ({ runAs } = require('@gatecontrol/client-core/src/utils/session-user'));
  // files, folders and links through the desktop of the person
  ({ explorerShell } = require('@gatecontrol/client-core/src/utils/reveal'));
  // the folders of the person signed in, also when another Windows user runs the app (UAC with an admin account)
  ({ userPath } = require('@gatecontrol/client-core/src/utils/user-folders'));
  ({ createPortalOpener } = require('@gatecontrol/client-core/src/utils/portal'));
  ({ recoverKillSwitch } = require('@gatecontrol/client-core/src/lifecycle/killswitch-startup'));
  ({ createConnectionFlow, inOrder } = require('@gatecontrol/client-core/src/lifecycle/connection-flow'));
  ({ createAutoConnect } = require('@gatecontrol/client-core/src/lifecycle/auto-connect'));
  ({ createTrayIcon } = require('@gatecontrol/client-core/src/utils/tray-icon'));
  ({ updateMenuItems, updateToast } = require('@gatecontrol/client-core/src/utils/update-notice'));
  ({ createUpdateInstaller, installErrorText } = require('@gatecontrol/client-core/src/utils/update-install'));
  afterUpdate = require('@gatecontrol/client-core/src/utils/after-update');
  ConnectionMonitor = require('@gatecontrol/client-core/src/services/connection-monitor');
  ({ createSystem } = require('@gatecontrol/client-core/src/system'));
  dnsRules = require('@gatecontrol/client-core/src/utils/dns-rules');
  // Client policies from the server (kill switch / auto-connect / autostart /
  // split modes / settings + server lock), cached for offline use.
  ClientPolicyService = require('@gatecontrol/client-core/src/services/client-policy');
  clientPolicyUtil = require('@gatecontrol/client-core/src/utils/client-policy');
  ({ applyPolicyToStore } = require('@gatecontrol/client-core/src/ipc/base-handlers'));
  // Notification center: push stream from the own server, toasts, inbox,
  // tray entries (core docs/notification-center.md).
  ({ PushClient, NotificationCenter, PushControl, notifyMenuItems, notificationsSchema } = require('@gatecontrol/client-core'));
  ({ steadyStore, patiently } = require('@gatecontrol/client-core'));
  ({ setupNotifications } = require('./notifications'));
  // Chats (GateControl Messenger): data, live events, outbox, chat toasts
  // (core docs/messenger.md).
  ({ MessengerService, ChatNotifier } = require('@gatecontrol/client-core'));
  ({ setupMessenger } = require('./messenger'));
  // Schule (plugin gatecontrol-schule): WebUntis timetable (core services/school.js).
  ({ SchoolService } = require('@gatecontrol/client-core'));
  // Familie (plugin gatecontrol-familie): "Internet zu Hause", rules, own presence (core services/familie.js).
  ({ FamilieService } = require('@gatecontrol/client-core'));
  // DNS-Schutz (the DNS filter of the VPN devices, plugin gatecontrol-dns): the card on the start page and the
  // tray entries (core services/dns-protect.js); absent in an older core.
  ({ DnsProtectService, dnsProtectUtil } = require('@gatecontrol/client-core'));
  // Drucken (plugin gatecontrol-print): the printers at home (core services/print.js); absent in an older core.
  ({ PrintService } = require('@gatecontrol/client-core'));
  // Drive (plugin gatecontrol-drive): the files of the person, the family and
  // the team on the own storage (core services/drive.js); absent in an older core.
  ({ DriveService, DriveSync } = require('@gatecontrol/client-core'));
  // Drive 1.14: die Texterkennung von Windows für durchsuchbare PDFs aus Scans (fehlt in einem älteren Core)
  ({ windowsOcr } = require('@gatecontrol/client-core'));
  // Mail (plugin gatecontrol-mail): the person's mail accounts on the own
  // server (core services/mail.js); absent in an older core.
  ({ MailService } = require('@gatecontrol/client-core'));
  // Notizen & Aufgaben (plugin gatecontrol-notizen): tasks, notes, Tresor notebooks and the "zu tun" of the other
  // plugins (core services/notes.js); absent in an older core.
  ({ NotesService } = require('@gatecontrol/client-core'));
  // Meine Orte (GateControl 1.299, Mein Profil › Meine Orte): the person's own places, the source of the place choice
  // of Chats and Notizen (core services/places.js); absent in an older core. Windows watches no places.
  ({ PlacesService } = require('@gatecontrol/client-core'));
  // Schnellaktionen der Plugins (Licht, Rollläden, Heizung, Ketten …) für „Angeheftet“ auf der Startseite
  // (core services/quick-actions.js); absent in an older core.
  ({ QuickActionsService } = require('@gatecontrol/client-core'));
  // Kameras im Heimnetz (plugin gatecontrol-door 1.6 "Tür & Kamera"): live picture, stills and
  // clips (core services/cameras.js); absent in an older core.
  ({ CamerasService } = require('@gatecontrol/client-core'));
  // Drive 1.21: the large view streams pictures and videos over gcdrive: (core services/drive-stream.js); absent in
  // an older core (then "Dateien" opens them in the default program as before).
  ({ DriveStreamService } = require('@gatecontrol/client-core'));
  // Medien (Stufe 4f/4g): Jellyfin and the NAS shares of this PC, the gcmedia: stream of the player (core
  // services/media.js, docs/media.md); absent in an older core (then there is no "Medien" page).
  ({ MediaService, MediaStore, MediaStreamService, MediaServerSources, MediaCastReceiver } = require('@gatecontrol/client-core'));
  // Vault (plugin gatecontrol-vault): end-to-end encrypted password manager
  // (core docs/vault.md); quick search window on Strg+Alt+P.
  ({ VaultService, windowsHello } = require('@gatecontrol/client-core'));
  ({ setupVaultQuick } = require('./vault-quick'));
  // GateDrop (plugin gatecontrol-gatedrop): send / receive files, LAN listener,
  // "Senden an" in the Explorer (core services/gatedrop.js).
  ({ GateDropService, gatedropShell } = require('@gatecontrol/client-core'));
  ({ setupGateDrop } = require('./gatedrop'));
  // Drive „Dateien bei Bedarf“: gc-drive-sync.exe (drive-sync/), standardmäßig aus.
  ({ createDriveOnDemand, defaultExePath: driveOnDemandExePath, parseActionArgv: parseDriveActionArgv, overlaps: drivePathsOverlap } = require('./drive-ondemand'));
  RdpManager = require('../services/rdp/rdp-manager');
  ({ runRdpTrustMigration } = require('../services/rdp/rdp-trust-migration'));
  RdpWolClient = require('../services/rdp/rdp-wol');
  ({ registerProIpc } = require('./ipc-pro'));
  ({ createSupportBundleSender } = require('@gatecontrol/client-core/src/support/sender'));
  ({ collectSupportBundle } = require('@gatecontrol/client-core/src/support/collector'));
  ({ getMachineFingerprint } = require('@gatecontrol/client-core/src/utils/machine-id'));
  ({ shortDeviceId, withDeviceId } = require('./device-id'));
  ({ installWindowGuard } = require('@gatecontrol/client-core/src/utils/window-guard'));
  autostartTask = require('@gatecontrol/client-core/src/utils/autostart-task');
  ({ createAutostart } = require('./autostart'));

  writeCrashLog('IMPORT', 'All imports successful');

  writeCrashLog('IMPORT', 'Loading i18n...');
  var _i18nModule = require('@gatecontrol/client-core').i18n;
} catch (err) {
  writeCrashLog('IMPORT_FAILED', err);
  try {
    const { dialog: d } = require('electron');
    d.showErrorBox('GateControl Pro Import Error', `${err.message}\n\n${err.stack}`);
  } catch {}
  process.exit(1);
}

const path = _path;

const { t, setLocale, getLocale, registerTranslations, resolveLocale } = _i18nModule;

// Register Pro-specific translations
registerTranslations('de', require('../i18n/de.json'));
registerTranslations('en', require('../i18n/en.json'));

// Every service, IPC handler and window guard gets Electron's shell with
// files, folders and links through the desktop of the person (core
// utils/reveal.js); e2e runs keep the recorded calls of the test hooks.
shell = explorerShell(shell, {
  platform: e2e ? 'e2e' : process.platform,
  log: { warn: (...a) => log.warn(...a) },
  onError: (err) => notify(t(err.code === 'no_desktop' || err.code === 'timeout' ? 'ui.open.desktop' : 'ui.open.failed'), { title: t('ui.open.title'), collapseKey: 'open', force: true }),
  // a copy in the folder of openedDirOf() cannot be changed there; when Windows refuses the notification, the window shows it
  onOpened: (file) => { if (openedBase && openedBase !== app.getPath('temp') && path.resolve(file).startsWith(openedBase + path.sep)) notify(t('ui.open.copy'), { title: t('ui.open.copyTitle'), collapseKey: 'open', force: true }); },
});
// Opened copies: in the temp folder. When the app runs as another Windows user, in a folder only the person signed in can read;
// the uninstaller removes it (build/installer.nsh GC_OPENED_DIR).
let openedBase = null;
const openedDirOf = () => (openedBase = openedBase || openedDir('GateControl Pro Dateien', app.getPath('temp'), { log }));

// ── Logging ──────────────────────────────────────────────────
log.transports.file.level = 'info';
log.transports.file.maxSize = 1024 * 1024; // 1 MB
log.transports.console.level = 'debug';
writeCrashLog('STARTUP', 'Logging configured');

// ── Single Instance Lock ─────────────────────────────────────
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.exit(0);
}

// ── Fenster-Schutz ───────────────────────────────────────────
// Every window (main window, Vault quick search, …): only the app's own
// pages, http(s) links in the system browser, no new windows, no <webview>
// (core utils/window-guard). Links of the renderer go through
// shell:open-external and are not affected.
// Fernzugriff stage 7: the hidden capture window of "Bildschirm teilen" is the core's own page
function coreScreenShareRoot() {
  try { return path.dirname(require.resolve('@gatecontrol/client-core/src/screen-share/capture.html')); } catch { return null; }
}
installWindowGuard(app, {
  appRoots: [path.join(__dirname, '..', 'renderer'), coreScreenShareRoot()].filter(Boolean),
  getShell: () => shell,
  log,
});

// Mail: the reading frame loads its pictures (img/<token>, cid/…) through
// gcmail: — served by the core MailService with the client's sign-in (the
// scheme has to be known before the app is ready).
// Kameras: the page's <img> / <video> load the camera media (/camera-media/<token>/…
// of the own server) through gccam: — served by the core CamerasService with the
// client's connection, streamed (live.mp4, clips with Range). Drive 1.21: the
// large view loads pictures and videos (/api/v1/client/plugins/gatecontrol-drive/
// media/<id>, with Range) through gcdrive: — core DriveStreamService.
// Drive plugin 1.22: the viewer of vault files reads gcvault:// (the core decrypts
// the chunks of each request in memory, only the ciphertext lies on the disk).
// Electron takes the privileged schemes in one call only.
if (protocol && typeof protocol.registerSchemesAsPrivileged === 'function') {
  const schemes = [];
  if (MailService) schemes.push({ scheme: MailService.SCHEME, privileges: { ...MailService.SCHEME_PRIVILEGES } });
  if (CamerasService && CamerasService.SCHEME) schemes.push({ scheme: CamerasService.SCHEME, privileges: { ...CamerasService.SCHEME_PRIVILEGES } });
  if (DriveStreamService && DriveStreamService.SCHEME) schemes.push({ scheme: DriveStreamService.SCHEME, privileges: { ...DriveStreamService.SCHEME_PRIVILEGES } });
  // Drive plugin 1.22: the viewer of vault files — gcvault://v/<token>, decrypted in memory by the core (drive-vault-view.js)
  const VaultViews = DriveService && DriveService.VaultViews;
  if (VaultViews && VaultViews.SCHEME) schemes.push({ scheme: VaultViews.SCHEME, privileges: { ...VaultViews.SCHEME_PRIVILEGES } });
  // Medien: posters, video and the HLS playlists of Jellyfin and the NAS shares — gcmedia://, served by the core
  // (only a random token in the page, the access stays in this process; CORS-enabled for hls.js)
  if (MediaStreamService && MediaStreamService.SCHEME) schemes.push({ scheme: MediaStreamService.SCHEME, privileges: { ...MediaStreamService.SCHEME_PRIVILEGES } });
  if (schemes.length) protocol.registerSchemesAsPrivileged(schemes);
}

// ── Konfiguration ────────────────────────────────────────────
const crypto = require('crypto');
const fsSync = require('fs');
const { execFile: _execFile } = require('child_process');
const { systemExe, isInstalled } = require('@gatecontrol/client-core/src/utils/windows-paths');
const { noUserFiles } = require('./no-user-files');
const { switchKillSwitch, liftKillSwitch, OTHER } = require('./killswitch-setting');
const { createBlockExit, crashed, AFTER_CRASH } = require('./block-exit');
const { createStartGuard } = require('./start-guard');
const { rememberSize } = require('./window-size');
const { promisify: _promisify } = require('util');
const execFileAsync = _promisify(_execFile);
// what the tray shows for an RDP session (its name, the address only without one; same as the window)
const targetLabel = require('../renderer/target-label');

const keyStore = patiently(() => new Store({ name: 'gatecontrol-pro-keyfile', encryptionKey: 'gc-pro-bootstrap' }), { log });

if (!keyStore.get('machineKey')) {
  const newKey = crypto.randomBytes(32).toString('hex');
  try {
    const configPath = path.join(app.getPath('userData'), 'gatecontrol-pro-config.json');
    if (fsSync.existsSync(configPath)) {
      fsSync.unlinkSync(configPath);
      log.info('Old config file removed (one-time key migration)');
    }
  } catch {}
  keyStore.set('machineKey', newKey);
}

// Pro schema plus the notification center fragment from core
// (notifications.*; the inbox cache lives under notificationsInbox).
const proSchema = {
  server: {
    type: 'object',
    properties: {
      url:    { type: 'string', default: '' },
      apiKey: { type: 'string', default: '' },
      peerId: { type: 'string', default: '' },
      scopeUrl: { type: 'string' }, // the address before it became https (core ApiClient.onHttps)
    },
    default: {},
  },
  tunnel: {
    type: 'object',
    properties: {
      interfaceName: { type: 'string', default: 'gatecontrol0' },
      autoConnect:   { type: 'boolean', default: true },
      killSwitch:    { type: 'boolean', default: false },
      killSwitchPaused: { type: 'boolean' }, // somebody has unblocked the internet: it blocks again once the VPN stands
      rdpAllow:      { type: 'boolean', default: false },
      splitTunnel:   { type: 'boolean', default: false },
      splitRoutes:   { type: 'string', default: '' },
      configPath:    { type: 'string', default: '' },
      // { domain, server, domains?, primary? } from GET /client/config, null = internal DNS off
      internalDns:   { type: ['object', 'null'] },
    },
    default: {},
  },
  app: {
    type: 'object',
    properties: {
      startMinimized:  { type: 'boolean', default: true },
      startWithWindows: { type: 'boolean', default: true },
      theme:           { type: 'string', default: 'dark' },
      checkInterval:   { type: 'number', default: 30 },
      configPollInterval: { type: 'number', default: 300 },
    },
    default: {},
  },
  rdp: {
    type: 'object',
    properties: {
      panelPinned: { type: 'boolean', default: false },
      // „Remotedesktop öffnen in“: the GateControl window (gc-rdp-host.exe) or Windows-Remotedesktop (mstsc)
      openIn: { type: 'string', enum: ['window', 'mstsc'], default: 'window' },
      // „Auf diesem PC“ per host (route id → choice, src/renderer/rdp-local-state.js; only restricts the route)
      hosts: { type: 'object', default: {} },
    },
    default: {},
  },
  // Drive „Dateien bei Bedarf“ (./drive-ondemand.js): nur auf ausdrücklichen Wunsch.
  driveOnDemand: {
    type: 'object',
    properties: {
      enabled: { type: 'boolean', default: false },
    },
    default: {},
  },
  // Fernzugriff stage 7: the switch "Bildschirm teilen" (./remote-host.js)
  remote: {
    type: 'object',
    properties: {
      screenShare: { type: 'boolean', default: false },
      owner: { type: ['object', 'null'] }, // for whom the switches of this PC are on (core RemoteHost)
    },
    default: {},
  },
};

// a settings file somebody else holds for a moment (on Windows e.g. a virus scanner) is no error that ends the app
const store = steadyStore(patiently(() => new Store({
  name: 'gatecontrol-pro-config',
  encryptionKey: keyStore.get('machineKey'),
  schema: { ...proSchema, ...notificationsSchema },
}), { log }), { log });

// ── Globale Referenzen ───────────────────────────────────────
let mainWindow = null;
let tray = null;
let wgService = null;
let killSwitchSvc = null;
let blockExit = null; // the way out of a block when the app is gone (block-exit.js)
let crashBack = null; // the app ended while it blocked, this is the start after that: { failed }, until the VPN stands
let rdpAllowSvc = null;
let remoteHost = null; // Fernzugriff: this PC as a host (./remote-host.js)
let terminal = null; // Fernzugriff stage 3: the SSH terminal window (./terminal.js)
let apiClient = null;
let connectionMonitor = null;
let updater = null;
let system = null; // what needs administrator rights (core src/system)
let peerZones = null; // the zones of device names with a DNS rule now; null: no tunnel yet since the start, nothing to remove
let clientPolicy = null;
let rdpManager = null;
let rdpWolClient = null;
let supportBundle = null; // "Support-Paket senden" (core src/support/sender.js)
let notifications = null; // notification center (./notifications.js), one per app lifetime
let chats = null; // messenger (./messenger.js), one per app lifetime
let school = null; // Schule (core SchoolService), one per app lifetime
let familie = null; // Familie (core FamilieService), one per app lifetime
let dnsProtect = null; // DNS-Schutz (core DnsProtectService), one per app lifetime
let dnsProtectTray = '[]'; // what the tray entries of DNS-Schutz last showed
let print = null; // Drucken (core PrintService), one per app lifetime
let vault = null; // Vault (core VaultService), one per app lifetime
let vaultQuick = null; // Vault quick search window (./vault-quick.js)
let gatedrop = null; // GateDrop (./gatedrop.js), one per app lifetime
let drive = null; // Drive (core DriveService), one per app lifetime
let mail = null; // Mail (core MailService), one per app lifetime
let notes = null; // Notizen & Aufgaben (core NotesService), one per app lifetime
let places = null; // Meine Orte (core PlacesService), one per app lifetime
let quickActions = null; // the plugins' quick actions (core QuickActionsService), one per app lifetime
let cameras = null; // Kameras im Heimnetz (core CamerasService), one per app lifetime
let driveStream = null; // Drive 1.21: the large view's gcdrive: (core DriveStreamService)
let media = null; // Medien (core MediaService): Jellyfin and the NAS shares, one per app lifetime
let mediaSources = null; // Medien-Plugin (core MediaServerSources): the sources from the server, the plugin's tab
let mediaCast = null; // "Auf TV/PC abspielen" (core MediaCastReceiver): this PC plays what the phone sends, remote-controlled
let mediaNetKey = null; // the addresses of this PC's adapters last seen (another Wi-Fi → media.networkChanged())
let mediaNetTimer = null;
let mediaTunnelUp = null; // the tunnel state media last heard of
let mediaAwake = null; // Windows stays awake while a film or a video plays (./media-awake.js)
let driveSync = null; // "Ordner sichern" (core DriveSync), runs in this process (also with the window closed)
let driveSyncTray = '';
let driveOnDemandLocked = false; // letzter Status von gc-drive-sync: von Drive gestoppt?
let driveGuard = null; // Drive 1.6 'guard': { locked } des letzten guard-Ereignisses
let driveOnDemand = null; // Drive „Dateien bei Bedarf“ (./drive-ondemand.js, gc-drive-sync.exe) // what the tray entry of "Ordner sichern" last showed
let trayState = 'disconnected'; // last state drawn in the tray (refresh on unread / DND changes)
let pendingUpdate = null;
// Version for which the "Update erforderlich" notification was already shown
// in this session (shown again on every app start while still required).
let mandatoryNotifiedVersion = null;

// ── State ────────────────────────────────────────────────────
let tunnelState = {
  connected: false,
  interface: null,
  endpoint: null,
  handshake: null,
  rxBytes: 0,
  txBytes: 0,
  rxSpeed: 0,
  txSpeed: 0,
  uptime: 0,
  connectedSince: null,
};
let lastRxBytes = 0;
let lastTxBytes = 0;
let lastStatsTime = 0;
let autoConnect = null; // connecting without the person: at the start, „always on“, after a restart that failed (core auto-connect)
let connectsSoon = null; // { stops }: at the start, until the kill switch blocks and the first attempt begins
let onlyOldAddress = false; // the server did not answer last time, and its name could not be resolved
let configMissed = false; // the server could not be asked before connecting (the kill switch blocks already): asked afterwards
let flow = null; // connecting, reconnecting, disconnecting (core connection-flow): who disconnects ends what is under way
let steps = null; // how long the steps of the connect take (core connectSteps)
let rdpPanelOpen = false;

// ── Portal state ─────────────────────────────────────────────
let portalUrl = null;
let autoOpenPortal = false;
let portalOpenedSince = null;

// ── Constants ────────────────────────────────────────────────
// Sidebar layout (240px navigation + content). Remote Desktops is a regular
// page now, so the window no longer grows for a slide-out panel.
const DEFAULT_WIDTH = 1280;
const DEFAULT_HEIGHT = 800;
const MIN_WIDTH = 1000;
const MIN_HEIGHT = 640;

// ── Pfade ────────────────────────────────────────────────────
const RESOURCES_PATH = app.isPackaged
  ? path.join(process.resourcesPath, 'resources')
  : path.join(__dirname, '..', '..', 'resources');

const WG_CONFIG_DIR = path.join(app.getPath('userData'), 'wireguard');
const WG_CONFIG_FILE = path.join(WG_CONFIG_DIR, 'gatecontrol0.conf');
// What comes out of vaults for a moment (Drive, Notizen): only the app may change it, only the person signed in may read it.
// The uninstaller removes it (build/installer.nsh GC_VAULT_DIR).
const vaultDir = process.platform === 'win32' ? ({ make }) => personDir('GateControl Pro Tresor', { make }) : null;
// The connect asks the server for the config at most this long while a local one is there.
const CONFIG_FETCH_LOCAL_MS = 6000;

// ── Helpers ──────────────────────────────────────────────────
// Opens the portal (https only). Asks the server for a fresh one-time login
// link right before every open and falls back to the plain portal URL
// (core utils/portal.js). Used by auto-open, tray and the "Portal öffnen" button,
// push actions (open_portal: target) and "Ruhezeiten im Portal ändern": a
// portal tab ('/portal#benachrichtigungen') goes to the server as `next`.
function openPortalSafe(target) {
  let opts;
  if (typeof target === 'string') opts = { path: target };
  else if (target && typeof target.next === 'string') opts = { next: target.next };
  return createPortalOpener({ apiClient, getPortalUrl: () => portalUrl, log })
    .open(opts)
    .catch(() => false);
}

// Push `config_changed` / a different config_hash in hello.state (core
// PushControl): while the tunnel is up, ask config/check and reconnect with
// the new configuration (connectTunnel fetches, validates and writes it).
// Without tunnel nothing to do — the next connect fetches the config anyway.
// Also polled (scheduleConfigPoll) for apps without the push stream.
let configCheckRunning = false; // one check at a time (poll and push)
async function applyServerConfigChange() {
  if (!flow?.up || configCheckRunning) return;
  configCheckRunning = true;
  try {
    const config = await apiClient.checkConfigUpdate();
    // The zones for device names come with every answer, also without a new
    // config (the admin can change them, the config hash stays the same).
    if (apiClient.internalDns !== undefined) rememberInternalDns();
    if (!config) {
      if (peerZones && flow.up) await syncPeerDnsRules();
      return;
    }
    const validation = validateWgConfig(config);
    if (!validation.ok) {
      log.warn('Config update rejected: ' + validation.errors.join(', '));
      return;
    }
    // After a start without asking, the server does not know what is here and sends the same one again
    if (config === await wgService.readConfig(WG_CONFIG_FILE)) {
      if (peerZones && flow.up) await syncPeerDnsRules();
      return;
    }
    log.info('New configuration on the server — reconnecting');
    await wgService.writeConfig(WG_CONFIG_FILE, config);
    if (flow.up) await restartTunnel({ configIsNew: true }); // not when somebody disconnected meanwhile
  } finally {
    configCheckRunning = false;
  }
}

// config/check poll: every app.configPollInterval, every 30 min while the push
// stream delivers config_changed (core PushControl.relaxedInterval). Without
// the stream this is how a changed config or zone reaches the app.
let configPollTimer = null;
function scheduleConfigPoll() {
  if (configPollTimer) clearTimeout(configPollTimer);
  const normal = store.get('app.configPollInterval', 300) * 1000;
  const control = notifications?.pushControl;
  const ms = control ? control.relaxedInterval('config', normal) : normal;
  configPollTimer = setTimeout(() => {
    applyServerConfigChange()
      .catch((err) => log.debug('Config poll failed:', err.message))
      .finally(() => scheduleConfigPoll());
  }, ms);
  configPollTimer.unref?.();
}

// The app's own notifications go through the notification center: same toast
// code as push messages, respects "Nicht stören" and "Windows-Benachrichtigung
// anzeigen" unless `force` (messages the user must see).
function notify(body, { title = 'GateControl Pro', priority = 'normal', collapseKey = null, force = false, onClick = null, actions = null } = {}) {
  if (!body) return null;
  if (!notifications) {
    // Before the services exist (should not happen) fall back to a plain toast.
    try { new Notification({ title, body }).show(); } catch { /* not supported */ }
    return null;
  }
  return notifications.notify({ title, body, priority, collapseKey, force, onClick, actions });
}

// Tray: pause / resume the DNS protection. No window shows the result: the tray entry changes on success
// ('change' → updateTray), a refusal becomes a notification with the server's sentence.
function changeDnsProtect(run) {
  Promise.resolve().then(run).catch((err) => {
    log.warn(`DNS-Schutz: ${err.code || err.message}`);
    const refused = err.status >= 400 && err.status < 500 && /\s/.test(String(err.message));
    const error = refused ? err.message : t(err.code === 'network' || err.code === 'timeout' ? `dnsProtect.error.${err.code}` : 'dnsProtect.error.unavailable');
    notify(t('dnsProtect.toast.failed', { error }), { collapseKey: 'dns-protect', force: true });
  });
}

// ── Tray Icon (Sun/Star design, drawn by core) ──────────────
function getIcon(state) {
  return createTrayIcon(nativeImage, state);
}

function updateTray(connState) {
  trayState = connState;
  if (!tray) return;

  // Unread push notifications: dot on the tray icon.
  tray.setImage(createTrayIcon(nativeImage, connState, { badge: !!notifications?.badge() || !!chats?.badge() }));

  const statusText = connState === 'connected' ? t('status.connected')
    : connState === 'connecting' ? t('status.connecting')
    : t(killSwitchSvc?.enabled ? 'ui.tunnel.offBlocked' : 'status.disconnected');

  let tooltip = `GateControl Pro - ${statusText}`;
  if (tunnelState.connected && tunnelState.connectedSince) {
    const dur = Math.floor((Date.now() - new Date(tunnelState.connectedSince).getTime()) / 1000);
    const h = Math.floor(dur / 3600);
    const m = Math.floor((dur % 3600) / 60);
    tooltip += `\n${t('tray.connectedSince', { duration: `${h > 0 ? h + 'h ' : ''}${m}m` })}`;
  }

  // RDP active sessions count
  if (rdpManager) {
    const sessions = rdpManager.getActiveSessions();
    if (sessions.length > 0) {
      tooltip += `\n${t('rdp.sessions', { count: sessions.length })}`;
    }
  }

  const unreadLine = notifications?.tooltip(t);
  if (unreadLine) tooltip += `\n${unreadLine}`;
  const chatLine = chats?.tooltip(t);
  if (chatLine) tooltip += `\n${chatLine}`;

  tray.setToolTip(tooltip);

  // "Mitteilungen · n neu" and "Nicht stören für 1 Stunde" (core notifyMenuItems)
  const notifyItems = [
    ...(chats ? chats.menuItems(t, () => { showWindow(); mainWindow?.webContents.send('navigate', 'chats'); }) : []),
    ...(notifications ? notifications.menuItems(t) : []),
    ...(gatedrop ? gatedrop.menuItems(t) : []),
    // "Ordner sichern": pause / resume while folders are set up
    ...(driveSync && driveSyncTray ? [{
      label: t(driveSyncTray === 'resume' ? 'drive.sync.tray.resume' : 'drive.sync.tray.pause'),
      click: () => { try { driveSync.setPaused(null, driveSyncTray === 'pause'); } catch (err) { log.warn(`Drive sync pause failed: ${err.message}`); } },
    }] : []),
  ];

  // "DNS-Schutz: aktiv" with "DNS-Schutz unterbrechen" ▸ durations, or "… wieder einschalten" (core
  // dnsProtectMenuItems); nothing while the server reports no DNS protection
  const dnsItems = dnsProtect && dnsProtectUtil ? dnsProtectUtil.dnsProtectMenuItems({
    snapshot: dnsProtect.snapshot(),
    t,
    locale: getLocale(),
    pause: (how) => changeDnsProtect(() => dnsProtect.pause(how)),
    resume: () => changeDnsProtect(() => dnsProtect.resume()),
  }) : [];

  // Build context menu with RDP status
  const rdpSessions = rdpManager ? rdpManager.getActiveSessions() : [];

  // Ready update: a mandatory one goes to the top, an optional one stays below
  const updateItems = updateMenuItems({
    update: pendingUpdate,
    mandatory: !!updater?.isMandatory(),
    t,
    install: () => installUpdateFromTray(),
  });

  const contextMenu = Menu.buildFromTemplate([
    { label: `GateControl Pro - ${statusText}`, enabled: false, icon: getIcon(connState) },
    { type: 'separator' },
    ...updateItems.top,
    ...(notifyItems.length ? [...notifyItems, { type: 'separator' }] : []),
    {
      label: connState === 'connected' ? t('action.disconnect') : connState === 'connecting' ? t('action.cancel') : t('action.connect'),
      // Always-on policy: no manual disconnect (hint in the label)
      enabled: !(connState !== 'disconnected' && policyLocks().disconnect),
      click: () => connState === 'disconnected' ? connectTunnel() : disconnectTunnel({ byPerson: true }),
    },
    // it did not work and the kill switch goes on blocking: cancelling lifts that
    ...(connState === 'disconnected' && killSwitchSvc?.enabled && cancelLifts() ? [{ label: t('action.cancel'), click: () => disconnectTunnel({ byPerson: true }) }] : []),
    ...(dnsItems.length ? [{ type: 'separator' }, ...dnsItems] : []),
    { type: 'separator' },
    {
      label: policyLocks().killSwitch ? `${t('killswitch.label')} (${t('policy.lockedHint')})` : t('killswitch.label'),
      type: 'checkbox',
      checked: store.get('tunnel.killSwitch', false),
      enabled: !policyLocks().killSwitch,
      click: (item) => toggleKillSwitch(item.checked),
    },
    ...(rdpSessions.length > 0 ? [
      { type: 'separator' },
      { label: `RDP Sessions (${rdpSessions.length})`, enabled: false },
      ...rdpSessions.map(s => ({
        // the host's name as in Fernzugriff, its address only as the fallback without a name
        label: `  ${targetLabel.sessionLabel(s)} (${Math.floor(s.duration / 60)}m)`,
        enabled: false,
      })),
    ] : []),
    { type: 'separator' },
    { label: t('tray.openWindow'), click: () => showWindow() },
    ...updateItems.bottom,
    ...(portalUrl ? [
      { type: 'separator' },
      { label: t('portal.open'), click: () => openPortalSafe() },
    ] : []),
    { type: 'separator' },
    {
      label: t('tray.checkUpdate'),
      click: async () => {
        if (!updater) return;
        const release = await updater.check();
        if (release) {
          pendingUpdate = release;
          updateTray(connState);
          if (mainWindow) mainWindow.webContents.send('update:ready', release);
        } else {
          notify(updater.problem ? t(`update.installError.${updater.problem}`) : t('tray.noUpdateAvailable'), { collapseKey: 'update', force: true });
        }
      },
    },
    { type: 'separator' },
    { label: t('tray.quit'), click: () => quitApp() },
  ]);

  tray.setContextMenu(contextMenu);
}

function createTray() {
  tray = new Tray(getIcon('disconnected'));
  tray.setToolTip('GateControl Pro');
  updateTray('disconnected');
  tray.on('double-click', () => showWindow());
}

// ── Fenster ──────────────────────────────────────────────────
function createWindow() {
  const storedTheme = store.get('app.theme', 'dark');
  const lightBg = storedTheme === 'light'
    || (storedTheme === 'system' && !require('electron').nativeTheme.shouldUseDarkColors);
  mainWindow = new BrowserWindow({
    width: Math.max(MIN_WIDTH, store.get('app.windowWidth', DEFAULT_WIDTH)),
    minWidth: MIN_WIDTH,
    height: Math.max(MIN_HEIGHT, store.get('app.windowHeight', DEFAULT_HEIGHT)),
    minHeight: MIN_HEIGHT,
    resizable: true,
    frame: false,
    backgroundColor: lightBg ? '#F3F5F8' : '#0D1015',
    titleBarStyle: 'hidden',
    show: false,
    icon: app.isPackaged
      ? path.join(RESOURCES_PATH, 'icons', 'app-icon.png')
      : path.join(__dirname, '..', '..', 'build', 'icon.ico'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: false,
    },
  });

  mainWindow.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));

  mainWindow.once('ready-to-show', () => {
    if (beforeUpdate ? !beforeUpdate.hidden : !store.get('app.startMinimized', true)) {
      mainWindow.show();
    }
  });

  rememberSize(mainWindow, { store, log });

  mainWindow.on('close', (e) => {
    if (!app.isQuitting) {
      e.preventDefault();
      mainWindow.hide();
    }
  });

  mainWindow.on('closed', () => {
    mainWindow = null;
  });

  // Vault auto-lock "immediately" (0): the window goes to the tray / taskbar.
  // Drive 1.11: "Beim Verlassen sperren" locks the Drive vaults the same way.
  // Windows ends the session: before-quit does not come then
  mainWindow.on('session-end', () => { store.set('endedWithWindows', true); stopVaultCopies(); });
  mainWindow.on('hide', () => { vault?.windowHidden(); drive?.windowHidden?.(); notes?.windowHidden?.(); });
  mainWindow.on('minimize', () => { vault?.windowHidden(); drive?.windowHidden?.(); notes?.windowHidden?.(); });
}

/** The app's theme resolved to dark / light (Vault quick search window). */
function resolvedAppTheme() {
  const stored = store.get('app.theme', 'dark');
  if (stored === 'system') return require('electron').nativeTheme.shouldUseDarkColors ? 'dark' : 'light';
  return stored === 'light' ? 'light' : 'dark';
}

function showWindow() {
  if (mainWindow) {
    mainWindow.show();
    mainWindow.focus();
  }
}

function quitApp() {
  app.isQuitting = true;
  app.quit();
}

// ── Client-Richtlinie ────────────────────────────────────────
function policyLocks() {
  return clientPolicyUtil.locks(clientPolicy ? clientPolicy.getPolicy() : null);
}

/**
 * Apply the (cached or freshly fetched) client policy: force the store
 * values and act on what changed. Runs at start-up with the cached policy
 * (offline-safe) and on every policy change.
 */
async function applyClientPolicy({ startup = false } = {}) {
  if (!clientPolicy) return;
  const policy = clientPolicy.getPolicy();
  const changed = applyPolicyToStore(store, policy, log);
  if (Object.keys(changed).length) log.info(`Client policy applied: ${JSON.stringify(changed)}`);

  if (changed['tunnel.killSwitch'] === true && flow?.up && !killSwitchSvc.enabled) {
    try { await killSwitchSvc.enable(); } catch (err) { log.error('Kill-switch (policy) failed:', err.message); }
  }
  if (Object.prototype.hasOwnProperty.call(changed, 'tunnel.killSwitch')) blockExit?.wanted(changed['tunnel.killSwitch'] === true);
  if (Object.prototype.hasOwnProperty.call(changed, 'app.startWithWindows') && !e2e) {
    setAutostartTask(changed['app.startWithWindows']).catch((err) => log.warn('Autostart (policy) failed:', err.message));
  }
  if (!startup) {
    const hasServer = store.get('server.url', '') && store.get('server.apiKey', '');
    if (Object.prototype.hasOwnProperty.call(changed, 'tunnel.splitTunnel') && flow.up) { // not while somebody disconnects
      await restartTunnel();
    } else if (policy.autoConnect !== 'user' && hasServer && !tunnelState.connected && !flow.reconnecting) {
      autoConnect.run().catch(() => {});
    }
  }
  broadcastState(tunnelStatus());
  updateTray(trayState);
  mainWindow?.webContents.send('policy:changed', clientPolicy.getState());
}

// What waits although it is not certain that it belongs to the person of now (core question()): kind → the question
const unsentNow = new Map();
let unsentDialog = null; // { id, abort } of the one that is open

/** Said once; the overview says it for as long as it is open. */
function tellUnsent(kind, q) {
  const what = t(`ui.unsent.wait.${kind}${q.count === 1 ? 'One' : ''}`, { n: q.count });
  notify(t(kind === 'drive' ? 'ui.unsent.askDrive' : 'ui.unsent.ask', { what }), {
    title: t('ui.unsent.askTitle'), collapseKey: `unsent-ask-${kind}`, force: true, onClick: () => { showUnsent(); },
  });
}

function unsentChanged(kind, q) {
  if (q) unsentNow.set(kind, q); else unsentNow.delete(kind);
  // the access has changed while it was asked: that question is not the one any more
  if (unsentDialog && ![...unsentNow.values()].some((x) => x.id === unsentDialog.id)) unsentDialog.abort.abort();
  broadcastState(tunnelStatus());
}

/**
 * Asks what is open, one after the other. An answer counts only for the question that was shown (core); "Später" leaves it open.
 * Another access meanwhile: the question closes, and the next one is not opened under the mouse – the overview has it.
 */
async function showUnsent() {
  showWindow();
  if (unsentDialog) return;
  const answer = { notes: (id, yes) => notes.answerLeft(id, yes), drive: (id, yes) => drive.answerHeld(id, yes) };
  const later = new Set();
  try {
    for (;;) {
      const [kind, q] = [...unsentNow].find(([, x]) => !later.has(x.id)) || [];
      if (!q) break;
      unsentDialog = { id: q.id, abort: new AbortController() };
      const what = t(`ui.unsent.wait.${kind}${q.count === 1 ? 'One' : ''}`, { n: q.count });
      const { response } = await dialog.showMessageBox(mainWindow, {
        type: 'question', noLink: true, defaultId: 2, cancelId: 2, signal: unsentDialog.abort.signal,
        buttons: [t('ui.unsent.send'), t('ui.unsent.drop'), t('ui.unsent.later')],
        message: t('ui.unsent.question', { what }),
        detail: [t({ installation: 'ui.unsent.installation', number: 'ui.unsent.number', name: 'ui.unsent.names' }[q.why] || 'ui.unsent.unknown', { was: q.was, now: q.now }), t(kind === 'notes' ? 'ui.unsent.dropped' : 'ui.unsent.quit')].join('\n\n'),
      });
      if (unsentDialog.abort.signal.aborted || (response !== 2 && !(await answer[kind](q.id, response === 0)))) break;
      if (response === 2) later.add(q.id);
    }
  } catch (err) {
    log.warn(`What waited could not be settled: ${err.message}`);
    // without a connection nobody can say whose it is: the question stays open
    dialog.showMessageBox(mainWindow, { type: 'warning', noLink: true, buttons: [t('ui.unsent.ok')], message: t('ui.unsent.failed'), detail: t('ui.unsent.failedText') }).catch(() => {});
  } finally { unsentDialog = null; }
}

/** What was not sent when another server or token was set up: how many, never what. */
function notifyDropped(kind, count) {
  notify(t(`ui.unsent.${kind}${count === 1 ? 'One' : ''}`, { n: count }), { title: t('ui.unsent.title'), collapseKey: `unsent-${kind}`, force: true });
}

// „GateControl Drive im Explorer“ stands still, or its files of before lie beside it now: said once, the card says it as long as it lasts
const driveFolderTold = new Set();
function tellDriveFolder(st) {
  const errors = st && Array.isArray(st.errors) ? st.errors : [];
  if (st && st.state === 'idle') for (const c of ['other_account', 'server_reset']) driveFolderTold.delete(c);
  for (const e of errors) {
    const key = e && e.code === 'set_aside' ? `set_aside ${e.path}` : e && e.code;
    if (!e || !['other_account', 'server_reset', 'set_aside'].includes(e.code) || driveFolderTold.has(key)) continue;
    driveFolderTold.add(key);
    const aside = e.code === 'set_aside';
    notify(t(`drive.od.told.${e.code}`, { path: e.path || '' }), {
      title: t('drive.od.title'), force: true,
      onClick: aside ? () => { shell.openPath(e.path).catch(() => {}); } : () => { showWindow(); mainWindow?.webContents.send('navigate', 'drive'); },
    });
  }
}

/** What the window shows when something else changed: a connection being made is not „disconnected“. */
function tunnelStatus() {
  if (flow?.busy && !flow.up) return flow.reconnecting ? 'reconnecting' : 'connecting';
  if (!flow?.up && (autoConnect?.active || (connectsSoon && connectsSoon.stops === flow.stops))) return 'connecting'; // also in the pause between two attempts
  return tunnelState.connected ? 'connected' : 'disconnected';
}

// ── Tunnel Functions (stubs -- delegate to core services) ─────
function connectionState(status, error = null) {
  return {
    status,
    error,
    connected: tunnelState.connected,
    endpoint: store.get('server.url', '') || tunnelState.endpoint,
    handshake: tunnelState.handshake,
    rxBytes: tunnelState.rxBytes,
    txBytes: tunnelState.txBytes,
    rxSpeed: tunnelState.rxSpeed || 0,
    txSpeed: tunnelState.txSpeed || 0,
    connectedSince: tunnelState.connectedSince,
    killSwitch: store.get('tunnel.killSwitch', false),
    blocking: killSwitchSvc?.enabled === true, // the kill switch blocks now
    afterCrash: crashBack?.failed === true && !flow?.up, // it goes on blocking since a crash, and there is no VPN yet
    rdpAllow: store.get('tunnel.rdpAllow', false),
    waiting: [...unsentNow].map(([kind, q]) => ({ kind, count: q.count })), // for an answer (showUnsent)
    redirectedTo: apiClient?.redirectedTo || null, // the server sends the app to another address, and it does not follow
  };
}

function broadcastState(status, error = null) {
  mainWindow?.webContents.send('tunnel-state', connectionState(status, error));
  // Push stream follows the tunnel (path "via", mode vpn_only); only an
  // up/down change reconnects it, not the stats broadcasts.
  notifications?.tunnelChanged(tunnelState.connected);
  // Medien: the tunnel up or down — home or away is found again (only on a change, not on the stats broadcasts)
  if (media && mediaTunnelUp !== tunnelState.connected) {
    const first = mediaTunnelUp === null;
    mediaTunnelUp = tunnelState.connected;
    if (!first) { try { media.networkChanged(); } catch (err) { log.debug(`Medien network change: ${err.message}`); } }
  }
}

/**
 * Medien: another Wi-Fi or LAN cable (the addresses of the real adapters change) — home or away is found again.
 * Asked every 15 s while the app runs; the VPN adapter counts too (its address comes and goes with the tunnel).
 */
function mediaNetworkKey() {
  try {
    const all = _os.networkInterfaces() || {};
    return Object.keys(all).sort().map((n) => `${n}=${(all[n] || []).filter((a) => a && !a.internal && a.family === 'IPv4').map((a) => `${a.address}/${a.netmask}`).sort().join(',')}`).join(';');
  } catch { return null; }
}

function watchMediaNetwork() {
  if (!media || mediaNetTimer) return;
  mediaNetKey = mediaNetworkKey();
  mediaNetTimer = setInterval(() => {
    const key = mediaNetworkKey();
    if (key === null || key === mediaNetKey) return;
    mediaNetKey = key;
    try { media.networkChanged(); } catch (err) { log.debug(`Medien network change: ${err.message}`); }
  }, 15000);
  if (typeof mediaNetTimer.unref === 'function') mediaNetTimer.unref();
  // after sleep the PC may wake in another network
  powerMonitor?.on?.('resume', () => { mediaNetKey = mediaNetworkKey(); try { media.networkChanged(); } catch { /* ignore */ } });
}

/** Created with the services: the kill switch and the tunnel exist then. */
function createFlow() {
  return createConnectionFlow({
    log,
    tunnel: {
      connect: async () => {
        await wgService.connect();
        steps?.done('adapter');
      },
      disconnect: () => wgService.disconnect(),
    },
    killSwitch: {
      wanted: () => killSwitchApplies(),
      enabled: () => killSwitchSvc.enabled === true,
      enable: async () => {
        await killSwitchSvc.enable();
        steps?.done('killswitch');
        broadcastState(tunnelStatus()); // the window says already while connecting that it blocks
      },
    },
    // Verify handshake before declaring connected — a stale config can
    // create the adapter successfully but never complete a handshake.
    // Asked right away and every 250 ms (up to 10 s, 30 s when nobody waits for it), not after 2 s first.
    verify: async ({ auto, calm }) => {
      const ok = await waitForHandshake(() => wgService.getStats(), { timeoutMs: auto ? 30000 : 10000, intervalMs: calm ? 2000 : 250 });
      steps?.done('handshake', ok ? null : 'none');
      if (ok) store.delete('tunnel.killSwitchPaused'); // from now on it blocks again: the flow asks right after this
      onlyOldAddress = !ok && killSwitchSvc.enabled && await wgService.onlyOldAddress(); // asking for its name is blocked, too
      return ok;
    },
    addresses: () => networkAddresses(), // restoring: when a network is back, the tunnel is built anew at once
    reconnectDelay,
  });
}

const connecting = { prepare: prepareConnect, connected: tunnelConnected, failed: connectFailed };
const connectTunnel = () => { autoConnect.byHand(); return flow.connect(connecting); };

async function prepareConnect(run) {
  // Each step's duration goes into the log ("Connect steps: …"), so a slow
  // connect shows where the time went.
  steps = connectSteps();
  log.info('Establishing tunnel connection...');
  if (connectionMonitor) connectionMonitor.stop();
  configMissed = false;
  updateTray('connecting');
  broadcastState('connecting');

  const serverUrl = store.get('server.url');
  const apiKey = store.get('server.apiKey');

  if (serverUrl && apiKey) {
    let config = null;
    // With a local config a slow or blocked server must not hold the
    // connect for the client's full 15–25 s: CONFIG_FETCH_LOCAL_MS, then
    // the local one (a changed config still comes with the next config check).
    const haveLocal = fsSync.existsSync(WG_CONFIG_FILE);
    let source = 'server';
    try {
      config = await run.step(() => apiClient.fetchConfig(haveLocal ? { timeout: CONFIG_FETCH_LOCAL_MS } : {}));
    } catch (err) {
      run.check(); // disconnected: not a failed fetch
      configMissed = true;
      source = /timeout/i.test(err.message || '') || err.code === 'ECONNABORTED' ? 'timeout, local' : 'failed, local';
      log.warn('Config fetch failed, using local config:', err.message);
    }
    steps.done('config', config ? source : (source === 'server' ? 'none' : source));
    if (config) {
      // Fail-closed: a bad server answer must not clobber a good local
      // config (and must not become the tunnel config) — abort the connect.
      const validation = validateWgConfig(config);
      if (!validation.ok) {
        throw new Error('Invalid WireGuard config: ' + validation.errors.join(', '));
      }
      if (validation.warnings && validation.warnings.length > 0) {
        log.warn('Config warnings: ' + validation.warnings.join(', '));
      }
      await run.step(() => wgService.writeConfig(WG_CONFIG_FILE, config));
      store.set('tunnel.configPath', WG_CONFIG_FILE);
      rememberInternalDns();
      log.info('Configuration updated from server');
      steps.done('config-write');
    }
  }
  // a first setup, or another server that does not answer yet: nothing to connect with
  if (!fsSync.existsSync(WG_CONFIG_FILE)) throw Object.assign(new Error('No WireGuard configuration'), { code: 'no_config' });
}

function tunnelConnected() {
  tunnelState.connected = true;
  if (crashBack) {
    crashBack = null;
    notify(t('ui.crash.back'), { title: t('ui.crash.backTitle'), force: true });
  }
  tellFreed();
  tunnelState.connectedSince = new Date();

  updateTray('connected');
  broadcastState('connected');

  if (connectionMonitor) connectionMonitor.start();
  if (configMissed) applyServerConfigChange().catch((err) => log.debug('Config check after connecting:', err.message));

  notify(t('notify.connected'), { collapseKey: 'tunnel' });
  log.info('Tunnel connected successfully');
  log.info(steps.summary());
  // DNS-Schutz: with the tunnel up the server may be reachable (again) — ask now, not at the next interval
  dnsProtect?.refresh().catch(() => {});

  // ── Portal auto-open ─────────────────────────────────────
  // Not in the connect's path any more: GET permissions (up to 15 s on a
  // slow server, twice) ran before "connected" was done.
  const since = tunnelState.connectedSince ? tunnelState.connectedSince.getTime() : Date.now();
  async function refreshPortalUrl() {
    await apiClient.getPermissions();
    portalUrl = apiClient.portalUrl;
    autoOpenPortal = apiClient.autoOpenPortal;
    // ponytail: getPermissions() catches internally; on failure portalUrl retains prior value
    if (!portalUrl) log.warn('portal url fetch returned empty');
  }
  (async () => {
    const t0 = Date.now();
    await refreshPortalUrl();
    if (!portalUrl) { await new Promise(r => setTimeout(r, 1500)); await refreshPortalUrl(); }
    log.info(`Portal URL after connect: ${Date.now() - t0} ms`);
    if (!tunnelState.connected || !tunnelState.connectedSince || tunnelState.connectedSince.getTime() !== since) return;
    updateTray('connected'); // refresh so portal tray item appears
    if (mainWindow) mainWindow.webContents.send('portal-url', portalUrl);
    // Auto-open only on a user-initiated connect. The reconnect loop uses a
    // separate path that never runs this block, so a reconnect can't re-open.
    if (shouldOpenPortal({ portalUrl, autoOpenPortal, connectedSince: since, lastOpenedSince: portalOpenedSince })) {
      portalOpenedSince = since;
      openPortalSafe();
    }
  })().catch((err) => log.warn('Portal URL after connect failed:', err.message));

  // Report OS hostname for internal DNS resolution (best-effort).
  // Server rate-limits to 3/min/token; calling once on connect is
  // within budget and populates the admin UI automatically.
  // ApiClientPro extends ApiClient, so the static helper is inherited.
  try {
    const os = require('os');
    const sanitized = ApiClientPro.sanitizeHostnameForDns(os.hostname());
    if (sanitized && apiClient) {
      apiClient.reportHostname(sanitized).catch(() => { /* best-effort */ });
    }
  } catch (err) {
    log.debug('Hostname report skipped:', err.message);
  }

  // Install the NRPT rules so Windows routes *.<zone> peer-hostname queries
  // to the VPN-internal dnsmasq — one rule per zone the server answers. Without this, Windows fans the
  // query out to all configured resolvers and caches the NXDOMAIN
  // that a public resolver returns first — which was exactly why the
  // RDP cred-SSP target (desktop-xxx.gc.internal) previously failed
  // to resolve and mstsc fell back to the IP (SPN mismatch again).
  // force: also replaces rules a killed process left behind and the
  // legacy comment (pre-1.17 'GateControl' tag) — see client-core system/dns-policy.js.
  peerZones = peerZones || [];
  syncPeerDnsRules({ force: true }).catch((e) =>
    log.debug('NRPT install failed:', e && e.message));
}

/** The VPN server does not answer: why perhaps, and what helps. */
function noAnswerText() {
  if (!cancelLifts()) return t(onlyOldAddress ? 'ui.tunnel.oldAddressAdmin' : 'notify.noHandshake');
  return `${t(onlyOldAddress ? 'notify.oldAddress' : 'notify.noHandshake')} ${t('ui.tunnel.signInPage')}`;
}

function connectFailed(err, { aborted }) {
  // It failed before the tunnel was touched: the one before is still there and watched
  tunnelState.connected = flow.up;
  if (flow.up) connectionMonitor?.start();
  if (!aborted && !flow.up) noVpnAfterCrash();
  if (!aborted && !flow.up && autoConnect.quiet) {
    log.warn('Connecting without the person failed, it is tried again:', err.message);
    // the PC is open although it should be blocked: said at once, and once
    if (err.code === 'kill_switch' && !killSwitchSvc.enabled && autoConnect.tell()) notifyKillSwitch('ui.killswitch.onFailedOpen');
    return; // the window goes on saying „connecting“
  }
  updateTray(flow.up ? 'connected' : 'disconnected');
  if (aborted) {
    // somebody took the tunnel away: no error, no notification
    broadcastState('disconnected');
    return;
  }
  log.error('Tunnel connection failed:', err.message);
  if (steps) log.info(steps.summary('Connect steps (failed)'));
  const message = err.code === 'no_handshake' ? noAnswerText()
    : err.code === 'no_config' ? t('notify.noConfig')
      : err.code === 'kill_switch' ? t(killSwitchSvc.enabled ? 'ui.killswitch.onFailedBlocking' : 'ui.killswitch.onFailedOpen')
        : err.message;
  broadcastState('error', message);
  notify(message, { title: t('notify.connectionError'), collapseKey: 'tunnel' });
}

/** The connection was lost (connection monitor). */
function restoreTunnel() {
  return flow.reconnect({
    started: () => {
      log.warn('Connection lost, attempting reconnect...');
      tunnelState.connected = false;
      updateTray('connecting');
      broadcastState('reconnecting');
    },
    silent: askServer,
    connected: () => {
      tunnelState.connected = true;
      tunnelState.connectedSince = new Date();
      updateTray('connected');
      broadcastState('connected');
      // Restore the portal button/tray after a reconnect, but do NOT
      // auto-open (FORK B: only user-initiated connects open the browser).
      if (mainWindow) mainWindow.webContents.send('portal-url', portalUrl);
      connectionMonitor.start();
      notify(t('notify.reconnected'), { collapseKey: 'tunnel' });
      log.info('Reconnect successful');
    },
    failed: (err, { aborted }) => {
      updateTray('disconnected');
      if (aborted) { broadcastState('disconnected'); return; }
      broadcastState('error', t('notify.reconnectFailed'));
      notify(t('notify.reconnectFailed'), { collapseKey: 'tunnel', force: true });
      log.error('All reconnect attempts failed');
    },
  });
}

// Internal DNS as the server reported it with the config or the config check:
// { domain, server, domains, primary }, null (off), or unset for servers that
// do not say — kept for connects where the config cannot be fetched.
function rememberInternalDns() {
  if (apiClient && apiClient.internalDns !== undefined) store.set('tunnel.internalDns', apiClient.internalDns);
  else store.delete('tunnel.internalDns');
}

// Peer hostnames (<host>.<zone>) → the server's dnsmasq, with the zones and
// resolver of this server (client-core utils/dns-rules.js), not fixed values:
// one rule per zone, own rules for zones no longer listed are removed.
async function syncPeerDnsRules({ force = false } = {}) {
  const r = await system.names.update({ force });
  if (r.ok) peerZones = r.zones;
}

/** Wanted, and nobody has unblocked the internet since the VPN last stood */
const killSwitchApplies = () => store.get('tunnel.killSwitch', false) === true && store.get('tunnel.killSwitchPaused', false) !== true;

// ── After a crash ────────────────────────────────────────────
// The kill switch goes on blocking then, and the app comes back once by itself (block-exit.js). Without a VPN the window says
// why there is no internet and lets the person unblock it, also when the policy prescribes the kill switch: nobody may be left
// without a way out. It blocks again once the VPN stands, and the server is told.

function noVpnAfterCrash() {
  if (!crashBack || crashBack.failed) return;
  crashBack.failed = true;
  broadcastState(tunnelStatus());
  showWindow();
}

async function freeInternet() {
  // only what the window asks after a crash; the VPN may just have come back
  if (!crashBack?.failed || flow.up) { broadcastState(tunnelStatus()); return { ok: false, late: true }; }
  store.set('tunnel.killSwitchPaused', true);
  rememberFreed(Date.now());
  crashBack = null;
  await flow.disconnect(() => takeTunnelDown(), { byPerson: true }).catch((err) => log.error('Unblocking the internet:', err.message));
  broadcastState(tunnelStatus());
  return { ok: killSwitchSvc.enabled !== true, other: killSwitchSvc.why === OTHER }; // the other edition goes on blocking: said by taking the tunnel down
}

function rememberFreed(at) {
  log.warn('Kill switch: the internet was unblocked by hand');
  store.set('killSwitchFreed', [...(store.get('killSwitchFreed') || []), new Date(at).toISOString()].slice(-10));
}

/** The server hears of it as soon as the app reaches it; one that does not know this yet is asked again later. */
async function tellFreed() {
  const all = store.get('killSwitchFreed') || [];
  if (!all.length) return;
  try {
    await apiClient.client.post('/api/v1/client/killswitch/freed', { at: all });
    store.set('killSwitchFreed', (store.get('killSwitchFreed') || []).slice(all.length));
  } catch (err) { log.info(`Kill switch: the server was not told yet: ${err.response?.status || err.message}`); }
}

/** With the window of Windows, when the app itself cannot go on → unblock? */
function askToFree(err) {
  return dialog.showMessageBoxSync({
    type: 'error', noLink: true, title: 'GateControl Pro', message: t('ui.crash.title'),
    detail: [t('ui.crash.ended'), t('ui.crash.after'), t('ui.crash.menu'), err.message].join('\n\n'),
    buttons: [t('ui.crash.free'), t('ui.crash.keep')], defaultId: 1, cancelId: 1,
  }) === 0;
}

const killSwitchRequired = () => clientPolicy?.getPolicy().killSwitch === 'required';
/** Does cancelling lift the block while there is no VPN? Not when the policy prescribes the kill switch or the VPN. */
const cancelLifts = () => !killSwitchRequired() && !policyLocks().disconnect;
/** Without a VPN a prescribed block stays with every disconnect and restart; quitting and an update lift it themselves. */
const keepsBlock = () => !flow.up && killSwitchRequired();

/** byPerson: in the window or the tray, not by the app itself. */
function disconnectTunnel({ byPerson = false } = {}) {
  const keepBlock = keepsBlock();
  if (byPerson) crashBack = null;
  return flow.disconnect(() => takeTunnelDown({ keepBlock }), { byPerson }).catch((err) => { connectFailed(err, { aborted: false }); });
}
/** Disconnect and connect again, with more attempts if need be → connected with the first one? Somebody disconnects meanwhile: it stays so. */
async function restartTunnel({ configIsNew = false } = {}) {
  let keepBlock = keepsBlock();
  if (killSwitchSvc.enabled && killSwitchApplies()) {
    // The block stays closed: the new configuration is fetched while the way to the server is still there, then the new VPN
    // server is let through, and only then the tunnel changes.
    const stops = flow.stops;
    if (!configIsNew) await refreshConfig();
    try { await killSwitchSvc.enable(); } catch (err) { log.warn('Kill-switch before the restart:', err.message); }
    if (flow.stops !== stops) return false; // somebody disconnected meanwhile
    keepBlock = killSwitchSvc.enabled;
  }
  return autoConnect.restart(() => takeTunnelDown({ keepBlock }));
}

/** The configuration from the server to this PC, if it answers and it is valid. → is it another one? */
async function refreshConfig() {
  try {
    const { stops } = flow;
    const config = await apiClient.fetchConfig({ timeout: CONFIG_FETCH_LOCAL_MS });
    if (!config || !validateWgConfig(config).ok || flow.stops !== stops) return false;
    rememberInternalDns();
    if (config === await wgService.readConfig(WG_CONFIG_FILE)) return false;
    await wgService.writeConfig(WG_CONFIG_FILE, config);
    store.set('tunnel.configPath', WG_CONFIG_FILE);
    return true;
  } catch (err) { log.warn('Config fetch failed:', err.message); return false; }
}

/** Restoring, the VPN server did not answer: is the device blocked, or is there a new configuration? */
async function askServer() {
  const { stops } = flow;
  const [isNew] = await Promise.all([refreshConfig(), connectionMonitor.askPeer()]);
  if (isNew && flow.stops === stops) restartTunnel({ configIsNew: true }).catch((err) => log.warn('Restart with the new configuration:', err.message));
}

async function takeTunnelDown({ keepBlock = false } = {}) {
  log.info('Disconnecting tunnel...');
  const used = killSwitchSvc.enabled || store.get('tunnel.killSwitch', false);
  let ks = null;
  // No step keeps the next one from running. The kill switch is always lifted, also when it does not count as on: a connect
  // that was ended may have turned it on.
  const failed = await inOrder([
    ['monitor', () => connectionMonitor?.stop()],
    // NRPT rules first so a stale *.<domain> -> resolver pin
    // doesn't linger after the tunnel is torn down (would block DNS).
    ['names', async () => {
      if (!peerZones) return;
      await system.names.clear();
      peerZones = [];
    }],
    ['tunnel', () => wgService.disconnect()],
    ...(keepBlock ? [] : [['kill switch', async () => { ks = await liftKillSwitch({ killSwitch: killSwitchSvc, log }); }, 90000]]),
  ], { log });

  const stillUp = failed.includes('tunnel') && await wgService.isConnected().catch(() => false);
  tunnelState.connected = stillUp;
  if (!stillUp) tunnelState.connectedSince = null;
  tunnelState.rxBytes = 0;
  tunnelState.txBytes = 0;

  portalOpenedSince = null;
  portalUrl = null;
  if (mainWindow) mainWindow.webContents.send('portal-url', null);

  if (ks?.notice && (used || ks.blocking)) notifyKillSwitch(ks.notice);
  updateTray(stillUp ? 'connected' : 'disconnected');
  if (stillUp) {
    broadcastState('error', t('ui.tunnel.offFailed'));
    notify(t('ui.tunnel.offFailed'), { title: t('notify.connectionError'), collapseKey: 'tunnel', force: true });
    return;
  }
  broadcastState('disconnected');
  notify(t('notify.disconnected'), { collapseKey: 'tunnel' });
  log.info('Tunnel disconnected');
}

function notifyKillSwitch(key) {
  notify(`${t('killswitch.label')}: ${t(key)}`, { force: true });
}

/** The person turns it on or off (window, tray): src/main/killswitch-setting.js. */
async function toggleKillSwitch(enabled) {
  store.delete('tunnel.killSwitchPaused');
  const ks = await switchKillSwitch({ enabled: enabled === true, killSwitch: killSwitchSvc, store, log });
  blockExit?.wanted(ks.wanted || ks.blocking);
  if (ks.notice) notifyKillSwitch(ks.notice);
  // Without „start with Windows“ nobody is there after a shutdown to lift the block or to explain it
  else if (enabled === true && store.get('app.startWithWindows', true) !== true) notify(t('ui.killswitch.afterBoot'), { title: t('killswitch.label'), force: true });
  broadcastState(tunnelStatus());
  updateTray(trayState);
}

async function toggleRdpAllow(enabled) {
  if (remoteHost) {
    // registers the PC with "Fernzugriff" (3389 per session); without the plugin the old way
    await remoteHost.toggle(enabled);
  } else {
    store.set('tunnel.rdpAllow', enabled);
    if (enabled) await rdpAllowSvc.enable();
    else await rdpAllowSvc.disable();
  }
  broadcastState(tunnelStatus());
}

// Toast of a ready update. A click on it (or "Jetzt installieren") runs the
// same install as the tray entry; the notification center keeps the
// Notification referenced, so the click still arrives later.
function notifyUpdate(info) {
  const o = updateToast(info, { t, install: () => installUpdateFromToast(), productName: 'GateControl Pro' });
  notify(o.body, o);
}

// "Update erforderlich" notification, once per version and app session.
function notifyMandatoryUpdate(info) {
  if (!info?.version || mandatoryNotifiedVersion === info.version) return;
  mandatoryNotifiedVersion = info.version;
  notifyUpdate({ ...info, mandatory: true });
}

// Installs the update the updater has downloaded and verified. Relies on the
// updater's state, not on pendingUpdate: a manual "check for updates" stores
// the release info without an installer path, so "Neustart" in the toast and
// the tray entry used to do nothing.
// Core utils/update-install.js: the installer is re-hashed BEFORE the tunnel
// goes down (failure → the VPN stays), then the tunnel is disconnected and
// the kill switch lifted (the kill-switch preference stays and applies again
// on the next connect), then the installer starts and is watched for a
// moment; a failed start reconnects the tunnel and returns the reason
// ({ ok:false, code, message, vpnRestored }) for the update card. Only a
// running installer ends the app.
let runUpdateInstall = null;
async function installUpdate() {
  if (!runUpdateInstall) {
    runUpdateInstall = createUpdateInstaller({
      getUpdater: () => updater,
      log,
      // a connect under way ends before the installer, too
      isConnected: () => tunnelState.connected || flow.busy || autoConnect.active,
      disconnect: () => disconnectTunnel(),
      reconnect: async () => {
        await connectTunnel();
        if (!tunnelState.connected) throw new Error('Tunnel nicht verbunden');
      },
      liftFirewall: async () => {
        if (killSwitchSvc?.enabled) await killSwitchSvc.disable();
      },
      isBlocking: () => killSwitchSvc?.enabled === true,
      isOffByPerson: () => flow.offByPerson,
      onStarted: (was) => afterUpdate.remember(store, {
        ...was,
        hidden: !mainWindow || !mainWindow.isVisible() || mainWindow.isMinimized(),
      }),
      quit: () => quitApp(),
      // Not downloaded / verified yet: it is fetched first — say so.
      onStatus: (state, info) => {
        if (state !== 'downloading') return;
        notify(t('update.downloading', { version: info.version || '' }), { collapseKey: 'update', force: true });
      },
    });
  }
  return runUpdateInstall();
}

// Tray entry: no window shows the result, a failure becomes a notification.
function installUpdateFromTray({ ignoreBusy = false } = {}) {
  installUpdate().then((result) => {
    if (ignoreBusy && result?.code === 'busy') return;
    const text = installErrorText(result, t);
    if (!text) return;
    notify(text, { title: `GateControl Pro - ${t('update.installFailed')}`, collapseKey: 'update', force: true, onClick: () => showWindow() });
  }).catch((err) => log.error('Update-Installation fehlgeschlagen:', err.message));
}

// Update toast (click / button): same as the tray; a second click while it
// runs (e.g. still downloading) is no error.
function installUpdateFromToast() {
  log.info('Update-Toast angeklickt – starte Installation');
  installUpdateFromTray({ ignoreBusy: true });
}

// ── Services initialisieren ──────────────────────────────────
function initializeServices() {
  // What needs administrator rights, behind one interface (core src/system). The orders carry no names, addresses or files:
  // where the configuration, the DNS rules and the server for updates come from is said here, once.
  system = createSystem({
    log,
    edition: 'pro',
    exePath: process.execPath,
    resourcesPath: RESOURCES_PATH,
    // Nur signierte Updates: ohne echten Public Key bleibt der Updater aus.
    publicKey: loadUpdatePublicKey({ appRoot: path.join(__dirname, '..', '..') }),
    source: {
      config: () => wgService.readConfig(WG_CONFIG_FILE),
      split: async () => (store.get('tunnel.splitTunnel') ? store.get('tunnel.splitRoutes', '') : null),
      server: async () => ({ url: store.get('server.url', ''), key: store.get('server.apiKey', '') }),
      names: async () => {
        const wgConfig = await wgService.readConfig(WG_CONFIG_FILE);
        // The tunnel may have gone down while the config was read.
        return flow.up ? { internalDns: store.get('tunnel.internalDns'), wgConfig } : null;
      },
    },
  });
  wgService = new TunnelControl(system.tunnel, { log });
  killSwitchSvc = new KillSwitchControl(system.killSwitch);
  blockExit = createBlockExit({ log, lang: () => (getLocale() === 'en' ? 'en' : 'de'), ...(e2e ? { os: { platform: 'e2e' } } : {}) });
  for (const order of ['enable', 'disable', 'recoverStaleState', 'endTry']) {
    const go = killSwitchSvc[order].bind(killSwitchSvc);
    killSwitchSvc[order] = async (...args) => { try { return await go(...args); } finally { blockExit.blocks(killSwitchSvc.enabled === true); } };
  }
  const remoteDesktop = remoteDesktopControl(system.remoteDesktop);
  rdpAllowSvc = remoteDesktop.allow;

  const serverUrl = store.get('server.url', '');
  const apiKey = store.get('server.apiKey', '');
  const peerId = store.get('server.peerId', '');

  apiClient = new ApiClientPro(serverUrl, apiKey, log, peerId, {
    clientVersion: require('../../package.json').version,
    scopeUrl: store.get('server.scopeUrl', '') || null,
    clientType: 'pro',
  });

  // The server only became https: both addresses are kept together, for what is stored with the first one it is the same server.
  apiClient.onHttps = ({ url, before }) => { store.set('server', { ...store.get('server'), url, scopeUrl: before }); };
  apiClient.onRedirect = () => broadcastState(tunnelStatus());

  updater = new UpdateControl(system.update, { log });

  clientPolicy = new ClientPolicyService({
    apiClient, store, log,
    interval: store.get('app.configPollInterval', 300) * 1000,
  });
  // Heartbeat / permissions answers carry the server's policy version.
  apiClient.onPolicyVersion = (v) => { clientPolicy.noteVersion(v); };
  clientPolicy.onChange(() => { applyClientPolicy().catch((err) => log.warn('Client policy apply failed:', err.message)); });

  // Notification center: one push client + center for the app's lifetime
  // (apiClient.configure() changes URL/token in place, a server:setup resets
  // the center through the core IPC handlers).
  notifications = setupNotifications({
    app, store, log, apiClient,
    PushClient, NotificationCenter, notifyMenuItems,
    protocol: 'gatecontrol-pro',
    toastImagePath: path.join(RESOURCES_PATH, 'icons', 'app-icon.png'),
    showWindow: () => showWindow(),
    openPortal: (portalPath) => openPortalSafe(portalPath),
    isTunnelUp: () => tunnelState.connected,
    isKillSwitchActive: () => !!(killSwitchSvc?.enabled || store.get('tunnel.killSwitch', false)),
    getWgConfigPath: () => store.get('tunnel.configPath', '') || WG_CONFIG_FILE,
    // E2E runs must not register a URL handler on the test machine.
    registerProtocol: !e2e,
    onChange: () => updateTray(trayState),
  });

  // Chats: messenger on the same push stream, chat toasts with reply field.
  chats = setupMessenger({
    store, log, apiClient, notifications,
    MessengerService, ChatNotifier,
    protocol: 'gatecontrol-pro',
    toastImagePath: path.join(RESOURCES_PATH, 'icons', 'app-icon.png'),
    dataDir: app.getPath('userData'),
    tmpDir: app.getPath('temp'),
    showWindow: () => showWindow(),
    getMainWindow: () => mainWindow,
    onChange: () => updateTray(trayState),
  });
  // taken here, before any window asks (chat:status): said once; what was there before this listener too
  const chatsDropped = () => { const n = chats.messenger.takeDropped(); if (n) notifyDropped('chats', n); };
  chats.messenger.on('dropped', chatsDropped);
  chatsDropped();

  // Schule: shown while the server lists the plugin; its toasts open the page.
  school = SchoolService ? new SchoolService({
    apiClient, log,
    notificationCenter: notifications?.notificationCenter,
    pushClient: notifications?.pushClient,
  }) : null;

  // Familie: shown while the server lists the plugin and the person is a member of a
  // family; the toasts of "Internet zu Hause" open the page.
  familie = FamilieService ? new FamilieService({
    apiClient, log,
    notificationCenter: notifications?.notificationCenter,
    pushClient: notifications?.pushClient,
  }) : null;

  // DNS-Schutz: the card and the tray entries exist only while the server reports a DNS protection. The tray
  // follows what its entries show (not every answer: an open menu is left alone); a filter that fails is
  // announced here (the plugin tells only admins).
  dnsProtect = DnsProtectService ? new DnsProtectService({
    apiClient, log,
    pushClient: notifications?.pushClient,
    getLocale: () => getLocale(),
  }) : null;
  if (dnsProtect) {
    dnsProtect.on('change', (snapshot) => {
      const key = JSON.stringify(dnsProtectUtil.dnsProtectMenuItems({ snapshot, t, locale: getLocale(), pause() {}, resume() {} }));
      if (key === dnsProtectTray) return;
      dnsProtectTray = key;
      updateTray(trayState);
    });
    dnsProtect.on('outage', () => notify(t('dnsProtect.toast.outageBody'), {
      title: t('dnsProtect.toast.outageTitle'),
      collapseKey: 'dns-protect',
      onClick: () => { showWindow(); mainWindow?.webContents.send('navigate', 'status'); },
    }));
  }

  // Drive: shown while the server lists the plugin; opened files go to
  // %TEMP%\gatecontrol-drive, the folder last picked for "In Drive speichern"
  // is kept per server in the store.
  drive = DriveService ? new DriveService({
    apiClient, log, store, shell, dialog,
    getMainWindow: () => mainWindow,
    tempDir: () => path.join(openedDirOf(), 'gatecontrol-drive'),
    oldTempDirs: () => [path.join(app.getPath('temp'), 'gatecontrol-drive')],
    vaultDir,
    getLang: () => getLocale(),
    pushClient: notifications?.pushClient,
    // Drive 1.8 / 1.9: ein Klick auf eine Fristen- oder Tresor-Mitteilung öffnet die Drive-Seite
    notificationCenter: notifications?.notificationCenter,
    // Drive 1.9 Tresor-Ordner: der private Geräteschlüssel nur unter DPAPI (safeStorage), nie im Klartext
    protect: typeof DriveService.safeStorageProtect === 'function' ? DriveService.safeStorageProtect(safeStorage) : null,
    deviceName: () => _os.hostname().slice(0, 80) || 'PC',
    // Drive 1.11 Tresor-Sperre: Windows Hello (UserConsentVerifier über WinRT/koffi) vor dem Entsperren; sperrt bei
    // Sitzungssperre / Standby (powerMonitor), nach Inaktivität und beim Verlassen (windowHidden oben)
    consent: windowsHello && typeof windowsHello.createConsentVerifier === 'function' ? windowsHello.createConsentVerifier({ log }) : null,
    powerMonitor,
    // Drive 1.14 'scanDocs': gedruckter Text wird auf diesem PC zum durchsuchbaren PDF (Windows.Media.Ocr über
    // WinRT/koffi, ohne KI); ohne OCR-Sprache macht Drive das PDF
    ocr: windowsOcr && typeof windowsOcr.createWindowsOcr === 'function' ? windowsOcr.createWindowsOcr({ log }) : null,
    // Drive 1.6 'links': „Im Portal öffnen“ nur auf dem Host des Servers oder des Portals
    allowedHosts: () => [store.get('server.url', ''), portalUrl].map((u) => { try { return u ? new URL(u).hostname : null; } catch { return null; } }).filter(Boolean),
  }) : null;

  // Drucken: shown while the server offers the plugin to the apps. Files reach it only through the file dialog,
  // a drop on the window or Drive (checked in the core: type, size, virus scan); where the files of the last jobs
  // lie ("Erneut drucken") is kept in the store per server.
  print = PrintService ? new PrintService({
    apiClient, log, store, dialog, drive,
    getMainWindow: () => mainWindow,
    notificationCenter: notifications?.notificationCenter,
    pushClient: notifications?.pushClient,
  }) : null;

  // Mail: shown while the server lists the plugin and lets the person in;
  // attachments open from %TEMP%\gatecontrol-mail, the offline cache lives in
  // %APPDATA%\…\mail-cache (only under DPAPI), the Microsoft sign-in runs in
  // the default browser.
  mail = MailService ? new MailService({
    apiClient, log, shell, dialog,
    getMainWindow: () => mainWindow,
    tempDir: () => path.join(openedDirOf(), 'gatecontrol-mail'),
    cacheDir: () => path.join(app.getPath('userData'), 'mail-cache'),
    protect: DriveService && typeof DriveService.safeStorageProtect === 'function' ? DriveService.safeStorageProtect(safeStorage) : null,
    getLang: () => getLocale(),
    pushClient: notifications?.pushClient,
    // ein Klick auf eine Mail-Mitteilung öffnet die Mail auf der Mail-Seite
    notificationCenter: notifications?.notificationCenter,
  }) : null;

  // Notizen & Aufgaben: shown while the server lists the plugin (licensed) and lets the person in; attachments open
  // from %TEMP%\gatecontrol-notizen; the Tresor notebooks' device key only under DPAPI (safeStorage), their lock asks
  // Windows Hello and locks with the session, after 15 minutes without use and when the window is left.
  notes = NotesService ? new NotesService({
    apiClient, log, store, shell, dialog,
    getMainWindow: () => mainWindow,
    tempDir: () => path.join(openedDirOf(), 'gatecontrol-notizen'),
    oldTempDirs: () => [path.join(app.getPath('temp'), 'gatecontrol-notizen')],
    vaultDir,
    getLang: () => getLocale(),
    pushClient: notifications?.pushClient,
    // ein Klick auf eine Erinnerung öffnet die Aufgabe, eine Tresor-Anfrage den Tresor
    notificationCenter: notifications?.notificationCenter,
    protect: DriveService && typeof DriveService.safeStorageProtect === 'function' ? DriveService.safeStorageProtect(safeStorage) : null,
    deviceName: () => _os.hostname().slice(0, 80) || 'PC',
    consent: windowsHello && typeof windowsHello.createConsentVerifier === 'function' ? windowsHello.createConsentVerifier({ log }) : null,
    powerMonitor,
    // erkannter Text auf Bildern für die Suche (Windows.Media.Ocr, wenn eine OCR-Sprache da ist)
    ocr: windowsOcr && typeof windowsOcr.createWindowsOcr === 'function' ? windowsOcr.createWindowsOcr({ log }) : null,
  }) : null;
  notes?.on('dropped', ({ count }) => notifyDropped('notes', count));
  drive?.on('dropped', ({ count }) => notifyDropped('drive', count));
  for (const [kind, service] of [['notes', notes], ['drive', drive]]) {
    service?.on('question', (q) => unsentChanged(kind, q));
    service?.on('ask', (q) => tellUnsent(kind, q));
  }

  // once: what versions before left of opened attachments and nobody can assign (core notes-old-copies.js)
  notes?.on('oldCopies', ({ count, dir }) => {
    // they lie with the Windows user who runs the app: when that is somebody else, the person cannot open the folder
    const own = openedDirOf() !== app.getPath('temp') && dir.startsWith(openedDirOf() + path.sep);
    const other = !own && runAs().differs === true;
    if (other) notify(t('notes.oldCopiesOther', { n: count, dir }), { title: t('notes.oldCopiesTitle'), force: true });
    else notify(t('notes.oldCopies', { n: count }), { title: t('notes.oldCopiesTitle'), force: true, onClick: () => { shell.openPath(dir).catch(() => {}); } });
  });

  // Meine Orte: the profile's places (GateControl ≥ 1.299); the push event `places` and a reconnect load the pages again.
  places = PlacesService ? new PlacesService({ apiClient, log, pushClient: notifications?.pushClient, getLang: () => getLocale() }) : null;
  // Schnellaktionen: listed and run for the start page's pinned cards, in the app's language
  quickActions = QuickActionsService ? new QuickActionsService({ apiClient, log, getLocale: () => getLocale() }) : null;
  places?.start();

  // Kameras im Heimnetz: shown while the plugin has home cameras the person sees;
  // a camera toast shows its picture (from %TEMP%\gatecontrol-cameras) and opens the page.
  cameras = CamerasService ? new CamerasService({
    apiClient, log,
    notificationCenter: notifications?.notificationCenter,
    pushClient: notifications?.pushClient,
    tempDir: () => path.join(app.getPath('temp'), 'gatecontrol-cameras'),
  }) : null;

  // Drive 1.21: pictures and videos of the large view, streamed with Range (gcdrive:)
  driveStream = drive && DriveStreamService ? new DriveStreamService({ drive, log }) : null;

  // Medien (decision 26 a: Pro only): Jellyfin and the NAS shares of this PC. The sources with their access (Jellyfin
  // token, a share's password, a confirmed certificate) only under DPAPI (safeStorage) in this store, nothing of it to
  // the GateControl server or the page; this PC appears in Jellyfin as its Windows name.
  media = MediaService && MediaStore && DriveService && typeof DriveService.safeStorageProtect === 'function'
    ? new MediaService({
      store: new MediaStore({ store, protect: DriveService.safeStorageProtect(safeStorage) }),
      client: 'GateControl Pro',
      version: require('../../package.json').version,
      deviceName: () => _os.hostname().slice(0, 64) || 'PC',
      system,
      // Ordner (4h): "In anderer App öffnen" hands an SMB file's UNC path to Windows' app for its type
      openPath: (target) => shell.openPath(target),
      // the plugin's network rule: away a source goes only through the tunnel — opening or playing starts it
      tunnel: {
        up: () => !!tunnelState.connected,
        connect: async () => { if (!tunnelState.connected) await connectTunnel(); return !!tunnelState.connected; },
      },
      log,
    })
    : null;
  // Medien-Plugin (W2): the sources come from the server (plugin "Medien"), nothing is set up on this PC; the entry
  // "Medien" shows only with the plugin's tab. The silent signal media.revoke comes through the notification center.
  mediaSources = media && MediaServerSources ? new MediaServerSources({
    media, apiClient, log,
    pushClient: notifications?.pushClient,
    notificationCenter: notifications?.notificationCenter,
  }) : null;
  // "Auf TV/PC abspielen": the phone sends a title to this PC (plugin "Medien", cast contract v1) — the window comes to
  // the front, the player opens it at the place and the phone stays the remote. Only with an older core: none.
  mediaCast = media && MediaCastReceiver ? new MediaCastReceiver({
    media, apiClient, log,
    pushClient: notifications?.pushClient,
    notificationCenter: notifications?.notificationCenter,
  }) : null;
  mediaCast?.on('play', () => {
    if (!mainWindow || mainWindow.isDestroyed()) return;
    if (mainWindow.isMinimized()) mainWindow.restore();
    showWindow();
  });
  // "no sleep while playing": the Medien player (released a minute after a pause and when it closes) and the other
  // videos of the app (Drive, Tresor, camera clips — only while one really plays); one blocker, counted per video
  mediaAwake = powerSaveBlocker ? createMediaAwake({ powerSaveBlocker, log }) : null;

  // "Ordner sichern": folders of this PC backed up / synced with Drive. Runs
  // in the main process (tray), the state of each folder lives in
  // %APPDATA%\…\drive-sync (no tokens); deleted files go to the recycle bin.
  driveSync = drive && DriveSync ? new DriveSync({
    drive, store, log, shell, dialog,
    dir: path.join(app.getPath('userData'), 'drive-sync'),
    trashItem: (p) => shell.trashItem(p),
    getMainWindow: () => mainWindow,
    // „GateControl Drive“ (Dateien bei Bedarf) lässt sich nicht zusätzlich sichern
    blockedPaths: () => driveOnDemand?.blockedPaths() || [],
    // Drive 1.5: Version beim Anmelden des Geräts (PUT devices/<id>)
    appVersion: require('../../package.json').version,
    isVpnUp: () => tunnelState.connected,
    // the PC's stable short id (Settings → About), shown on the page (read once)
    getDeviceKey: (() => { let key; return () => (key === undefined ? (key = shortDeviceId(getMachineFingerprint, log)) : key); })(),
    // the folders of the person signed in, also when another Windows user runs the app (core utils/user-folders.js)
    knownFolders: () => ['desktop', 'documents', 'pictures', 'videos', 'music'].map((key) => {
      try { return { key, path: userPath(key) }; } catch { return null; }
    }).filter(Boolean),
    pushClient: notifications?.pushClient,
    ...(e2e ? { timing: { startMs: 1000, settleMs: 300, watchMs: 500 } } : {}),
  }) : null;
  // The tray entry (pause / resume) follows the folders and the pause.
  const driveSyncTrayKey = (st) => (st && st.folders && st.folders.length ? (st.paused ? 'resume' : 'pause') : '');
  if (driveSync) driveSyncTray = driveSyncTrayKey(driveSync.status());
  // A folder stands still since another access was set up: said once, the page says it for as long as it lasts
  driveSync?.on('stopped', ({ reason, name, person, area }) => notify(t(`drive.sync.stopped.${reason === 'other_person' && !person ? 'other_person_unknown' : reason}`, { name, person, area }), {
    title: t('drive.sync.stopped.title'), force: true, onClick: () => { showWindow(); mainWindow?.webContents.send('navigate', 'drive'); },
  }));
  driveSync?.on('change', (st) => {
    const key = driveSyncTrayKey(st);
    if (key !== driveSyncTray) { driveSyncTray = key; updateTray(trayState); }
  });

  // Drive „Dateien bei Bedarf“: Explorer-Ordner „GateControl Drive“ über
  // gc-drive-sync.exe (Cloud Files API), gestartet mit den Rechten des
  // angemeldeten Benutzers. Aus, bis es jemand einschaltet. E2E-Läufe nehmen
  // ein Fake-Programm (test/e2e/support/drive-sync-fake.js): keine Sync-Root
  // auf dem Testrechner.
  driveOnDemand = createDriveOnDemand({
    store, log,
    getServer: () => ({ url: store.get('server.url', ''), apiKey: store.get('server.apiKey', '') }),
    getHeaders: () => apiClient.buildHeaders(),
    exePath: driveOnDemandExePath({ isPackaged: app.isPackaged, resourcesPath: process.resourcesPath, appRoot: path.join(__dirname, '..', '..') }),
    appVersion: require('../../package.json').version,
    appExe: app.isPackaged ? process.execPath : null,
    getLang: () => getLocale(),
    openPath: (p) => shell.openPath(p),
    // Ein Windows-Ordner, den „Ordner sichern“ (W2) sichert, wird nicht zusätzlich verlegt.
    relocateBlocked: (p) => {
      const st = driveSync ? driveSync.status() : null;
      const folders = st && Array.isArray(st.folders) ? st.folders : [];
      return folders.some((f) => f && f.path && drivePathsOverlap(f.path, p)) ? 'w2_active' : null;
    },
    onAction: (a) => handleDriveAction(a).catch((err) => log.warn(`Drive action failed: ${err.message}`)),
    // Drive 1.6 'guard': ist das Gerät gestoppt? (gleich nach dem Start an gc-drive-sync)
    getGuard: () => driveGuard,
    onStatus: (st) => {
      const w = mainWindow;
      if (w && !w.isDestroyed()) w.webContents.send('drive-ondemand:status', st);
      // gc-drive-sync bekam selbst ein 423 device_locked: die Drive-Seite fragt nach (Banner)
      const locked = !!(st && st.locked);
      if (locked && !driveOnDemandLocked) drive?.guard({ fresh: true }).catch(() => {});
      driveOnDemandLocked = locked;
      tellDriveFolder(st);
    },
    ...(e2e && e2e.driveOnDemand ? e2e.driveOnDemand : {}),
  });
  driveOnDemand?.watchPush(notifications?.pushClient);
  // Drive 1.6 'guard': Drive hat dieses Gerät gestoppt / freigegeben → auch gc-drive-sync
  drive?.on('guard', (g) => {
    driveGuard = g && typeof g === 'object' ? { locked: g.locked === true } : null;
    driveOnDemand?.guard(g && g.locked === true, !!(g && g.decided === 'undo')).catch((err) => log.warn(`gc-drive-sync guard: ${err.code || err.message}`));
  });
  store.onDidChange('server', () => { driveOnDemand?.serverChanged().catch(() => {}); terminal?.serverChanged(); });

  // Vault: shown while the server lists the plugin. Keys and decrypted entries
  // stay in this process while unlocked; the offline copy is ciphertext only;
  // "Angemeldet bleiben" keeps the user key under DPAPI (safeStorage);
  // "Mit Windows Hello entsperren" wraps it under a Windows Hello signature
  // (core services/windows-hello.js, WinRT via koffi; core docs/vault.md).
  vault = VaultService ? new VaultService({
    apiClient,
    dir: path.join(app.getPath('userData'), 'vault'),
    protect: VaultService.safeStorageProtect(safeStorage),
    clipboard,
    notificationCenter: notifications?.notificationCenter,
    pushClient: notifications?.pushClient,
    powerMonitor,
    hello: windowsHello ? windowsHello.createWindowsHello({ log }) : null,
    helloName: 'GateControl Pro Vault',
    // backup codes (plugin 1.8.0): „Datei wählen …“ of the import, „Originaldatei löschen?“ → recycle bin
    dialog,
    getMainWindow: () => (mainWindow && !mainWindow.isDestroyed() ? mainWindow : null),
    trashItem: (p) => shell.trashItem(p),
    log,
  }) : null;
  vaultQuick = vault && setupVaultQuick ? setupVaultQuick({
    BrowserWindow, globalShortcut, screen, ipcMain, vault, log,
    preload: path.join(__dirname, 'vault-quick-preload.js'),
    html: path.join(__dirname, '..', 'renderer', 'vault-quick.html'),
    getTheme: () => resolvedAppTheme(),
    getLocale: () => getLocale(),
    isMainVisible: () => !!mainWindow && !mainWindow.isDestroyed() && mainWindow.isVisible() && !mainWindow.isMinimized(),
  }) : null;
  // E2E runs open the quick search without the global shortcut.
  if (e2e) Object.assign(e2e, { vaultQuick, notes });

  // GateDrop: shown while the server lists the plugin; receives into
  // Downloads\GateControl of the person signed in (or the folder chosen on
  // the page), listens on TCP 47731 in private networks.
  gatedrop = GateDropService && setupGateDrop ? setupGateDrop({
    app, store, log, apiClient, notifications,
    GateDropService, gatedropShell,
    // Windows Firewall check / repair of the inbound rule (not in e2e runs:
    // they must not touch the firewall of the test machine).
    firewall: e2e ? null : system.gatedrop,
    shell, clipboard, dialog, t,
    protocol: 'gatecontrol-pro',
    toastImagePath: path.join(RESOURCES_PATH, 'icons', 'app-icon.png'),
    showWindow: () => showWindow(),
    getMainWindow: () => mainWindow,
    // E2E runs must not touch the SendTo folder of the test machine.
    manageShortcut: !e2e,
    onChange: () => updateTray(trayState),
  }) : null;

  try {
    const core = require('@gatecontrol/client-core');
    // stage 7: "Bildschirm teilen" — the capture window, SendInput and the bar at the top (not in e2e runs)
    const { desktopCapturer, session } = require('electron');
    const screenBar = setupScreenBar && !e2e ? setupScreenBar({
      BrowserWindow, screen, ipcMain, t, log,
      preload: path.join(__dirname, 'screen-bar-preload.js'),
      html: path.join(__dirname, '..', 'renderer', 'screen-bar.html'),
    }) : null;
    remoteHost = setupRemoteHost && core.RemoteHost ? setupRemoteHost({
      core, apiClient, log, store, notificationCenter: notifications?.notificationCenter, remoteDesktop,
      getMainWindow: () => mainWindow, showWindow, appVersion: require('../../package.json').version,
      // set up anew, and it is not certain that it is the same person: the switches are off, said once
      onSwitchedOff: ({ rdp, screen: shared, answered }) => {
        broadcastState(tunnelStatus());
        const off = t(rdp && shared ? 'remoteHost.switchedOffBoth' : rdp ? 'remoteHost.switchedOffRdp' : 'remoteHost.switchedOffScreen');
        notify(answered === false ? `${t('remoteHost.switchedOffNoAnswer')} ${off}` : off, {
          title: t('remoteHost.switchedOffTitle'), force: true, onClick: () => { showWindow(); mainWindow?.webContents.send('navigate', 'settings'); },
        });
      },
      electron: e2e ? null : { BrowserWindow, desktopCapturer, screen, session, powerMonitor }, bar: screenBar,
    }) : null;
  } catch (err) {
    log.warn('Remote host not available:', err.message);
    remoteHost = null;
  }

  // stage 3: the SSH devices of „Fernzugriff“ in their own terminal window (core RemoteTerm, xterm.js in the app)
  try {
    const core = require('@gatecontrol/client-core');
    terminal = setupTerminal && core.RemoteTerm ? setupTerminal({
      core, apiClient, log, store, t, BrowserWindow, ipcMain, clipboard,
      preload: path.join(__dirname, 'terminal-preload.js'),
      html: path.join(__dirname, '..', 'renderer', 'terminal.html'),
      getMainWindow: () => mainWindow,
      showMain: () => { showWindow(); mainWindow?.webContents.send('navigate', 'rdp'); },
      getTheme: () => resolvedAppTheme(),
      // „Dateien“ (core RemoteFiles): this app runs as administrator, so the files of the PC are read and saved by
      // gc-files-helper.exe with the rights of the person signed in (core files-helper/); in e2e a stand-in
      dialog, session: require('electron').session,
      // (only the installed app starts it: the exe of the portable one could be changed by the person)
      userFiles: core.UserFiles && !e2e && app.isPackaged && !isInstalled() ? noUserFiles() : core.UserFiles && (e2e || process.platform === 'win32') ? new core.UserFiles({ log, ...(e2e ? e2e.userFiles() : {
        exe: app.isPackaged ? path.join(process.resourcesPath, 'files-helper', 'gc-files-helper.exe') : path.join(__dirname, '..', '..', 'native', 'files-helper', 'gc-files-helper.exe'),
      }) }) : null,
      startDir: () => require('@gatecontrol/client-core/src/utils/user-folders').dialogPath('documents'),
      fileTexts: () => (getLocale() === 'en' ? require('../i18n/remote-files.en.json') : require('../i18n/remote-files.de.json')),
      locale: () => (getLocale() === 'en' ? 'en' : 'de'),
    }) : null;
  } catch (err) {
    log.warn('SSH terminal not available:', err.message);
    terminal = null;
  }

  rdpManager = new RdpManager({
    apiClient,
    log,
    store,
    getTunnelState: () => tunnelState,
    getPeerInfo: () => apiClient.getPeerInfo(),
    // „Namen im VPN“: a name of the chosen zone only when Windows is pinned to the VPN resolver for it.
    hasDnsRuleFor: (name) => dnsRules.covers(name, peerZones || []),
    // Remotedesktop im GateControl-Fenster: gc-rdp-host.exe (resources\rdp-host, extraResources)
    hostExePath: app.isPackaged
      ? path.join(process.resourcesPath, 'rdp-host', 'gc-rdp-host.exe')
      : path.join(__dirname, '..', '..', 'rdp-host', 'bin', 'Release', 'net48', 'gc-rdp-host.exe'),
    getTheme: () => resolvedAppTheme(),
    t,
    // e2e runs: a fake host and a recorded mstsc instead of the real ones (test/e2e/support/rdp-host-fake.js)
    ...(e2e && e2e.rdpHost ? e2e.rdpHost : {}),
  });
  if (!e2e) rdpManager.removeLeftovers();
  store.onDidChange('app.theme', () => rdpManager?.setTheme(resolvedAppTheme()));
  require('electron').nativeTheme.on('updated', () => rdpManager?.setTheme(resolvedAppTheme()));

  rdpWolClient = new RdpWolClient({ apiClient, log });

  flow = createFlow();
  autoConnect = createAutoConnect({ flow, handlers: connecting, wanted: () => store.get('tunnel.autoConnect', true) === true, log });
  // „connect automatically“ turned off: attempts that are only made for it end
  store.onDidChange('tunnel.autoConnect', (on) => {
    const notYet = connectsSoon?.stops === flow.stops && on !== true && !flow.busy && !flow.up; // it still blocks, before the first one
    if (autoConnect.wantsNoMore() || notYet) disconnectTunnel();
  });
  connectionMonitor = new ConnectionMonitor({
    interval: store.get('app.checkInterval', 30) * 1000,
    apiClient,
    isConnecting: () => flow.busy, // „device disabled“ ends a connect under way, too
    onDisconnect: () => restoreTunnel(),
    onPeerDisabled: async (peerInfo) => {
      log.warn(`Peer disabled on server (id: ${peerInfo?.id}, name: ${peerInfo?.name}) — disconnecting`);
      await disconnectTunnel();
      notify(t('notify.peerDisabled'), { collapseKey: 'tunnel', force: true });
    },
    onStats: (stats) => {
      const now = Date.now();
      const rx = stats.rxBytes || 0;
      const tx = stats.txBytes || 0;

      if (lastStatsTime > 0 && now > lastStatsTime) {
        const dt = (now - lastStatsTime) / 1000;
        tunnelState.rxSpeed = Math.max(0, (rx - lastRxBytes) / dt);
        tunnelState.txSpeed = Math.max(0, (tx - lastTxBytes) / dt);
      }

      lastRxBytes = rx;
      lastTxBytes = tx;
      lastStatsTime = now;
      tunnelState.rxBytes = rx;
      tunnelState.txBytes = tx;
      tunnelState.handshake = stats.handshake || null;
      tunnelState.handshakeTimestamp = stats.handshakeTimestamp || null;
      broadcastState('connected');
    },
    // Admin asked for a support bundle → ask the user (core sender).
    onSupportBundleRequest: (request) => supportBundle?.onServerRequest(request),
    wgService,
    log,
  });

  // Control events of the push stream (core PushControl): policy changes,
  // support-bundle requests, peer disabled and config changes arrive by push;
  // the policy (30 min) and peer-info (15 min) polls stay as the fallback.
  notifications.attachControl({
    PushControl,
    clientPolicy,
    connectionMonitor,
    onConfigChanged: () => applyServerConfigChange(),
    onModeChange: () => { if (configPollTimer) scheduleConfigPoll(); },
  });

  // Forward RDP events to renderer
  rdpManager.on('session-start', (data) => {
    mainWindow?.webContents.send('rdp:session-start', data);
    updateTray(trayState);
  });

  rdpManager.on('session-end', (data) => {
    mainWindow?.webContents.send('rdp:session-end', data);
    rdpManager.refreshServices();
    updateTray(trayState);
  });

  rdpManager.on('session-error', (data) => {
    mainWindow?.webContents.send('rdp:session-error', data);
  });

  rdpManager.on('progress', (data) => {
    mainWindow?.webContents.send('rdp:progress', data);
  });

  // GateControl window: a notice (fell back to Windows-Remotedesktop), and the buttons of its error view —
  // "Erneut verbinden" / "Mit Windows-Remotedesktop öffnen" run the app's connect (password, maintenance …)
  rdpManager.on('notice', (data) => {
    mainWindow?.webContents.send('rdp:notice', data);
  });
  rdpManager.on('host-action', (data) => {
    mainWindow?.webContents.send('rdp:request-connect', { routeId: data.routeId, via: data.action === 'mstsc' ? 'mstsc' : 'window' });
  });
  rdpManager.on('window-state', (data) => {
    mainWindow?.webContents.send('rdp:window-state', data);
  });

  rdpManager.on('services-update', (services) => {
    mainWindow?.webContents.send('rdp:services-update', services);
  });

  rdpManager.on('session-timeout-warning', (data) => {
    mainWindow?.webContents.send('rdp:session-timeout-warning', data);
    notify(t('rdp.sessionTimeout', { routeId: data.routeId, minutes: Math.round(data.gracePeriod / 60) }), {
      collapseKey: `rdp-timeout:${data.routeId}`, force: true,
    });
  });

  // Initialize locale from config, fallback to system locale
  const savedLocale = store.get('app.locale');
  if (savedLocale) {
    setLocale(savedLocale);
  } else {
    setLocale(resolveLocale(app.getLocale()));
  }
}

// ── IPC Handlers ─────────────────────────────────────────────
// Autostart via Task Scheduler (requireAdministrator: login items would not
// start the app elevated). Task from a task XML: no 3-day limit, runs on
// battery, normal priority (src/main/autostart.js).
const autostartAvailable = () => e2e || !app.isPackaged || isInstalled();
const setAutostartTask = createAutostart({
  autostartTask,
  execFile: execFileAsync,
  getExePath: () => app.getPath('exe'),
  installed: autostartAvailable,
  log,
});

// Which DNS server does the system use right now?
async function checkSystemDns() {
  try {
    const connected = tunnelState.connected;
    const ksActive = killSwitchSvc?.enabled || false;

    let dnsServer = null;
    let resolveOk = false;
    try {
      const { stdout } = await execFileAsync(systemExe('nslookup'), ['cloudflare.com'], { timeout: 5000 });
      const match = stdout.match(/Address:\s*([\d.]+)/);
      if (match) dnsServer = match[1];
      resolveOk = stdout.includes('Name:') || stdout.includes('Addresses:');
    } catch {
      resolveOk = false;
    }

    return { connected, killSwitch: ksActive, dnsServer, resolveOk };
  } catch (err) {
    log.warn('DNS system check failed:', err.message);
    return { connected: false, killSwitch: false, dnsServer: null, resolveOk: false };
  }
}

// Common channels come from the hardened core handlers (config:set allowlist,
// validated config imports, setup codes incl. setup QR, https-only server
// setup, http(s)-only shell:open-external); Pro adds/overrides the rest.
function registerIpcHandlers() {
  // Another server or token (only after a setup that worked): remote desktops and what this PC shares belong to the access
  // before. Terminal and files: ./terminal.js. The same access set up once more: they stay.
  const accessNow = () => accessOf(store);
  let access = accessNow();
  const endSessionsOfBefore = () => {
    if (accessNow() === access) return;
    access = accessNow();
    try { rdpManager?.serverChanged(); } catch (err) { log.error(`The remote desktops of the access before: ${err.message}`); }
    Promise.resolve().then(() => remoteHost?.serverChanged()).catch((err) => log.error(`What this PC shared for the access before: ${err.message}`));
  };
  const ctx = {
    openedDir: openedDirOf,
    app,
    dialog,
    shell,
    getMainWindow: () => mainWindow,
    store,
    wgService,
    apiClient,
    ApiClientClass: ApiClientPro,
    killSwitch: killSwitchSvc,
    clientPolicy,
    getUpdater: () => updater,
    mayAsk: () => startBlocks,
    log,
    connectTunnel,
    disconnectTunnel,
    restartTunnel,
    freeInternet,
    showUnsent,
    // set up at a server (again): a tunnel that is up or being built belongs to the old one
    // somebody is connected to this PC: asked before another access ends it; also when the app was started in such a session
    remoteSession: () => remoteHost?.connected() === true || /^RDP-/i.test(process.env.SESSIONNAME || ''),
    onServerChanged: () => {
      endSessionsOfBefore();
      return flow.busy || flow.up || autoConnect.active ? restartTunnel() : undefined;
    },
    toggleKillSwitch,
    toggleRdpAllow: async (enabled) => {
      try {
        await toggleRdpAllow(enabled === true);
      } catch (err) {
        log.error('RDP Allow failed:', err.message);
      }
    },
    installUpdate: async () => installUpdate(),
    // portal:open, optionally { next: '/portal#<tab>' } (validated by core)
    openPortal: (opts) => openPortalSafe(opts),
    getTunnelState: () => tunnelState,
    connectionState: () => connectionState(tunnelStatus()),
    wgConfigFile: WG_CONFIG_FILE,
    setLocale,
    getLocale,
    onLocaleChanged: (locale) => {
      updateTray(trayState);
      mainWindow?.webContents.send('locale:changed', locale);
    },
    checkSystemDns,
    setAutostart: setAutostartTask,
    alsoFrom: (channel) => vaultQuick?.windowFor(channel) || null,
    autostartAvailable,
    rdpManager,
    rdpWolClient,
    setRdpPanelOpen: (open) => { rdpPanelOpen = open; },
    getMachineFingerprint,
    edition: 'pro',
    // notify:* channels + events, reset on server:setup (core, opt-in)
    notificationCenter: notifications?.notificationCenter,
    // chat:* channels + events, reset on server:setup (core, opt-in)
    messenger: chats?.messenger,
    chatNotifier: chats?.chatNotifier,
    // school:* channels + events, reset on server:setup (core, opt-in)
    school,
    // familie:* channels + events, reset on server:setup (core, opt-in)
    familie,
    // dnsprotect:* channels + event, reset on server:setup (core, opt-in)
    dnsProtect,
    // print:* channels + events, reset on server:setup (core, opt-in)
    print,
    // vault:* channels + events, reset on server:setup (core, opt-in)
    vault,
    // gatedrop:* channels + events, reset on server:setup (core, opt-in)
    gatedrop: gatedrop?.service,
    // drive:* channels + events, reset on server:setup (core, opt-in)
    drive,
    // drive:sync:* ("Ordner sichern"), reset on server:setup (core, opt-in with drive)
    driveSync,
    // drive:stream / drive:stream:end (Drive 1.21's large view), its addresses end on server:setup
    driveStream,
    // media:* channels + events (Medien: Jellyfin and the NAS shares), forgotten on server:setup (core, opt-in)
    media,
    // media:cast:* ("Auf TV/PC abspielen": this PC as the receiver of the phone), with media (core, opt-in)
    mediaCast,
    // mail:* channels + events, reset on server:setup (core, opt-in)
    mail,
    // notes:* channels + events, reset on server:setup (core, opt-in)
    notes,
    // places:* channels + events (Meine Orte), reset on server:setup (core, opt-in)
    places,
    // quickactions:* channels (Schnellaktionen der Plugins), reset on server:setup (core, opt-in)
    quickActions,
    // cameras:* channels + events, reset on server:setup (core, opt-in)
    cameras,
    gatedropExplorer: gatedrop?.explorer,
    // drive-ondemand:* (Pro, ./ipc-pro.js)
    driveOnDemand,
    // remote-host:* (Pro, ./ipc-pro.js — Fernzugriff, this PC as a host)
    remoteHost,
    // remote-term:* (Pro, ./ipc-pro.js — Fernzugriff, the SSH terminal)
    terminal,
    // media-player:awake (Pro, ./ipc-pro.js — Medien, no sleep while a film plays)
    mediaAwake,
    // Result of a bundle the admin requested (the button shows its own toast).
    onSupportResult: (res) => {
      if (!res || res.cancelled) return;
      notify(res.success ? t('support.success') : res.error, { force: true });
    },
  };
  // One sender for the Settings button and admin requests (connection monitor).
  // The bundle carries the short device ID (client.deviceId) for the admin.
  supportBundle = createSupportBundleSender(ctx, {
    collect: withDeviceId(collectSupportBundle, () => shortDeviceId(getMachineFingerprint, log)),
  });
  registerProIpc(ipcMain, { ...ctx, supportBundle });
}

// ── App Lifecycle ────────────────────────────────────────────
// The kill switch may block before there is a window: a start that fails then lifts that, says so and ends (start-guard.js).
let startBlocks = Promise.resolve(); // over when it blocks at the start, or after 5 seconds: then servers may be asked
let firewallSteps = 0; // … that are under way: quitting waits for them
let killSwitchRecovery = Promise.resolve(); // blocking at the start, or cleaning up what a crash left
const startBroke = (err) => { startGuard.fail(err instanceof Error ? err : new Error(String(err))); };
/** The window is there, or somebody ends the app: from now on it can be seen what is so. */
function startIsOver() {
  startGuard?.over();
  starting = !!startGuard && !startGuard.isOver; // it is just ending the app: that goes on
  if (!starting) process.off('uncaughtException', startBroke);
}

/** Before the app ends because of an error → 'free' | 'required' (the policy prescribes the block, it stays) */
async function liftBlock() {
  const policy = clientPolicy ? clientPolicy.getPolicy() : clientPolicyUtil.normalizePolicy(store.get('policy')?.policy);
  // when already the services fail, the block of a crash may still be there
  const ks = killSwitchSvc || new KillSwitchControl(createSystem({ log, edition: 'pro' }).killSwitch);
  await killSwitchRecovery; // it may just be beginning to block
  if (policy.killSwitch === 'required') return ks.enabled || await ks.isActive() ? 'required' : 'free';
  await ks.recoverStaleState({ keepActive: false });
  await ks.disable();
  return ks.why === OTHER ? 'other' : 'free';
}

/** Drive and Notizen end, and with them the opened copies of vault files go: also when the app ends without quitting. */
function stopVaultCopies() {
  for (const service of [drive, notes]) try { service?.stop(); } catch (err) { log.error('Ending a service failed:', err.message); }
}

/**
 * An error nobody caught, with the window there: it is said, and the app ends. While the kill switch blocks it goes on blocking:
 * the app comes back once, or it is asked.
 */
async function endAfterError(err) {
  ending = true;
  quitCleanupDone = true;
  app.isQuitting = true;
  log.error('The app ends because of an error:', err);
  let internet = 'unknown';
  const shut = killSwitchSvc?.enabled === true;
  const limit = new Promise((_resolve, reject) => { setTimeout(() => reject(new Error('no answer')), 15000); });
  stopVaultCopies();
  // the RDP sessions first: the server hears of their end while the tunnel stands
  await Promise.race([
    (async () => rdpManager?.cleanupAll())().catch((e) => log.error('The RDP sessions could not be ended:', e.message)),
    new Promise((r) => { setTimeout(r, 3000); }),
  ]);
  try {
    await Promise.race([flow.disconnect(() => wgService.disconnect()).catch(() => {}), new Promise((r) => { setTimeout(r, 8000); })]);
    if (!shut) internet = await Promise.race([liftBlock(), limit]);
    await Promise.race([releaseRdpOnQuit(), limit]);
  } catch (e) { log.error('The block could not be lifted:', e.message); }
  if (shut) { await endBlocked(err); return; }
  try {
    dialog.showErrorBox(t('ui.start.crashed'), `${err.message}\n\n${t(`ui.start.internet.${internet}`)}\n\n${t('ui.start.again')}`);
  } finally { app.exit(1); }
}

/** What watches over the app starts it again, or asks. Is it not there, the app does that itself. */
async function endBlocked(err) {
  try {
    if (!blockExit.watching) {
      const again = process.argv.includes(AFTER_CRASH) && process.uptime() < 600;
      if (!again && (e2e || isInstalled())) app.relaunch({ args: [...process.argv.slice(1).filter((a) => a !== AFTER_CRASH), AFTER_CRASH] });
      else if (askToFree(err)) await liftPaused();
    }
  } catch (e) { log.error('Ending while the internet is blocked:', e.message); } finally { app.exit(1); }
}

/** Unblocked at a question of the app that ends then */
async function liftPaused() {
  store.set('tunnel.killSwitchPaused', true);
  rememberFreed(Date.now());
  const ks = killSwitchSvc || new KillSwitchControl(createSystem({ log, edition: 'pro' }).killSwitch);
  await ks.recoverStaleState({ keepActive: false });
  await ks.disable();
  if (ks.why === OTHER) dialog.showErrorBox('GateControl Pro', t('ui.killswitch.otherBlocks')); // the other edition goes on blocking
}

app.on('ready', () => {
  startGuard = createStartGuard({
    store,
    log,
    free: liftBlock,
    ask: async (err) => {
      await Promise.race([killSwitchRecovery, new Promise((r) => { setTimeout(r, 15000); })]); // it may just be beginning to block
      if (!killSwitchSvc?.enabled && !blockedBefore()) return null;
      if (!askToFree(err)) return 'kept';
      await liftPaused();
      return 'free';
    },
    tell: ({ err, internet }) => dialog.showErrorBox(t('ui.start.failed'), `${err.message}\n\n${t(`ui.start.internet.${internet}`)}\n\n${t('ui.start.again')}`),
    end: () => { quitCleanupDone = true; app.exit(1); },
  });
  process.on('uncaughtException', startBroke);
  starting = true;
  beforeUpdate = afterUpdate.look(store, process.argv); // forgotten when the window is there
  try { startApp(); } catch (err) { startBroke(err); }
});

const blockedBefore = ({ withWindows = false, freedAt = null } = {}) => crashed({
  stateFile: path.join(app.getPath('userData'), 'killswitch-state.json'), wanted: killSwitchApplies(), withWindows, freedAt,
});
/** Does the app connect by itself after the start? After an update as before it, after a crash while it blocked; else as set, the policy comes first. */
const connectsAtStart = () => !!crashBack || afterUpdate.connectsAtStart(beforeUpdate, {
  autoConnect: store.get('tunnel.autoConnect', true),
  forced: clientPolicy.getPolicy().autoConnect !== 'user',
});

function startApp() {
  // Windows toasts (and their buttons) belong to the AppUserModelID of the
  // Start-menu shortcut, which electron-builder sets to build.appId.
  app.setAppUserModelId('com.gatecontrol.client-pro');
  // requireAdministrator: a UAC prompt answered with another account's
  // password runs the app as that Windows user (its %APPDATA%, %TEMP%;
  // Windows refuses the toasts). Files still go to the folders of the person
  // signed in (core utils/user-folders.js, resolved here once) — said in the log.
  try {
    const ra = require('@gatecontrol/client-core/src/utils/user-folders').userFolders();
    if (ra.differs) log.warn(`App runs as Windows user "${ra.processUser}", signed in is "${ra.sessionUser}" – files go to ${ra.downloads} (${ra.downloadsSource}), toasts may be refused`);
  } catch (err) { log.debug('Run-as check skipped:', err.message); }
  initializeServices();

  // Ältere Versionen haben mstsc global die Zertifikatswarnung abgewöhnt
  // (AuthenticationLevelOverride) und ein selbstsigniertes Code-Signing-
  // Zertifikat in CurrentUser\Root installiert. Beides wird einmalig
  // zurückgebaut (nur was GateControl selbst angelegt hat).
  runRdpTrustMigration({
    store,
    log,
    userDataDir: app.getPath('userData'),
  }).catch(err => log.warn('RDP trust migration failed:', err.message));

  // Reste eines Absturzes (Regeln + Block-Policy) entfernen, bevor
  // irgendetwas verbindet; connectTunnel aktiviert den Kill-Switch neu.
  // Verbindet die App gleich selbst und ist der Kill-Switch gewünscht, sperrt er schon jetzt, mit der vorhandenen
  // Konfiguration, und übernimmt die Reste dabei, ohne dazwischen zu öffnen.
  // Kam der letzte Start danach nicht bis zum Fenster, kommt diesmal erst das Fenster.
  // Auch ohne zu verbinden: Vor dem Update war vorgeschrieben gesperrt, und die Person hatte abgebrochen.
  const stayedBlocked = killSwitchRequired() && beforeUpdate?.blocking === true;
  const freedAt = blockExit.freedAt();
  if (freedAt && freedAt > (store.get('killSwitchFreedAt') || 0)) {
    const mine = blockedBefore(); // it was the block of this person, not one of somebody else on this PC
    store.set('killSwitchFreedAt', freedAt);
    if (mine) {
      store.set('tunnel.killSwitchPaused', true);
      rememberFreed(freedAt);
    }
  }
  const withWindows = store.get('endedWithWindows') === true;
  store.delete('endedWithWindows');
  if (!beforeUpdate && fsSync.existsSync(WG_CONFIG_FILE) && blockedBefore({ withWindows, freedAt })) {
    log.warn('The app ended while the kill switch blocked: it goes on blocking');
    crashBack = { failed: false };
    setTimeout(noVpnAfterCrash, 45000).unref?.();
  }
  const blocksNow = killSwitchApplies() && (connectsAtStart() || stayedBlocked) && fsSync.existsSync(WG_CONFIG_FILE);
  const windowFirst = blocksNow && !killSwitchRequired() && !startGuard.blocksNow(); // eine vorgeschriebene Sperre geht dafür nicht auf
  const firewall = (fn) => async () => { firewallSteps++; try { await fn(); } finally { firewallSteps--; } };
  killSwitchRecovery = (async () => {
    // it did not work: once more when connecting, then it is said
    // What a crash left blocked by the policy stays so.
    if (blocksNow && !windowFirst && (await startGuard.step('kill switch', firewall(() => killSwitchSvc.enable())) !== 'failed' || killSwitchRequired())) return;
    if (crashBack) return; // it blocks since the crash: nothing opens now, connecting sees to the rest
    await startGuard.step('kill switch, cleaning up', firewall(() => recoverKillSwitch({ killSwitch: killSwitchSvc, store, wgService, log })));
  })();

  // RDP-Freigabe mit der Einstellung abgleichen (verwaiste Regel nach
  // Absturz entfernen bzw. Regel wiederherstellen). Die alte gemeinsame
  // Regel GateControl_RDP_Allow_In_3389 entfernt der Core nur, wenn die
  // Community-Edition weder installiert ist noch laeuft.
  const rdpWanted = store.get('tunnel.rdpAllow', false);
  if (remoteHost) {
    // Fernzugriff: session rules cleaned up, the PC registered again; the old rule only without the plugin
    remoteHost.start().catch((err) => log.warn('Remote host start failed:', err.message));
  } else {
    rdpAllowSvc.reconcile({ wanted: rdpWanted })
      .then((active) => { if (rdpWanted && !active) store.set('tunnel.rdpAllow', false); })
      .catch(err => log.warn('RDP allow reconcile failed:', err.message));
  }
  // Last known client policy first (works offline); startServices() asks the server.
  applyClientPolicy({ startup: true }).catch((err) => log.warn('Client policy apply failed:', err.message));

  // Always-on policy: bring the tunnel back when it is down (e.g. after the
  // reconnect loop gave up). Checked once a minute.
  setInterval(() => {
    if (clientPolicy.getPolicy().autoConnect !== 'always_on') return;
    if (tunnelState.connected || flow.busy || autoConnect.active) return;
    if (!(store.get('server.url', '') && store.get('server.apiKey', ''))) return;
    log.info('Always-on policy: tunnel is down, reconnecting');
    autoConnect.run().catch(() => {});
  }, 60 * 1000).unref?.();

  registerIpcHandlers();
  createWindow();
  const windowLoaded = new Promise((resolve) => { mainWindow.webContents.once('did-finish-load', resolve); });
  powerMonitor?.on?.('resume', () => flow.wake());
  windowLoaded.then(() => {
    startIsOver();
    afterUpdate.forget(store);
    blockExit.wanted(store.get('tunnel.killSwitch', false) === true);
  });
  createTray();

  // Drive plugin 1.22: the vault viewer's bytes (gcvault:) — only tokens the page opened, revoked on close and lock
  if (drive && typeof drive.handleVaultProtocol === 'function' && protocol && typeof protocol.handle === 'function') {
    try { protocol.handle(DriveService.VaultViews.SCHEME, (req) => drive.handleVaultProtocol(req)); } catch (err) { log.warn(`Vault viewer protocol not registered: ${err.message}`); }
  }
  // Mail: pictures of the reading frame (gcmail:)
  if (mail && protocol && typeof protocol.handle === 'function') {
    try { protocol.handle(MailService.SCHEME, (req) => mail.handleProtocol(req)); } catch (err) { log.warn(`Mail protocol not registered: ${err.message}`); }
  }
  // Kameras: media of the page (gccam:)
  if (cameras && protocol && typeof protocol.handle === 'function') {
    try { protocol.handle(CamerasService.SCHEME, (req) => cameras.handleProtocol(req)); } catch (err) { log.warn(`Camera protocol not registered: ${err.message}`); }
  }
  // Drive 1.21: pictures and videos of the large view (gcdrive:), streamed from the own server with Range.
  if (driveStream && protocol && typeof protocol.handle === 'function') {
    try { protocol.handle(DriveStreamService.SCHEME, (req) => driveStream.handleProtocol(req)); } catch (err) { log.warn(`Drive protocol not registered: ${err.message}`); }
  }
  // Medien: posters, video and HLS of Jellyfin and the NAS shares (gcmedia:)
  if (media && MediaStreamService && protocol && typeof protocol.handle === 'function') {
    try { protocol.handle(MediaStreamService.SCHEME, (req) => media.stream.handleProtocol(req)); } catch (err) { log.warn(`Medien protocol not registered: ${err.message}`); }
  }
  // What talks to a server waits until the kill switch blocks, at most 5 seconds; the window does not.
  if (blocksNow && !windowFirst) {
    startBlocks = Promise.race([killSwitchRecovery, new Promise((r) => { setTimeout(r, 5000); })]);
    apiClient.client?.interceptors.request.use(async (config) => { await startBlocks; return config; }); // what the window asks for
    startBlocks.then(() => { if (!app.isQuitting) startServices(); }).catch(startBroke);
  } else startServices();

  // Autostart mit Windows synchronisieren (Task Scheduler; nicht im E2E-Test)
  if (!e2e && (store.get('app.startWithWindows', true) || !autostartAvailable())) {
    setAutostartTask(true).catch(err => log.warn('Autostart sync failed:', err.message));
  } else if (!e2e && clientPolicy.getPolicy().autostart === 'forbidden') {
    setAutostartTask(false).catch(() => { /* task did not exist */ });
  }

  // Auto-Connect (Server-URL reicht, configPath nicht zwingend nötig)
  const hasServer = store.get('server.url', '') && store.get('server.apiKey', '');
  const hasConfig = !!store.get('tunnel.configPath', '');
  if (connectsAtStart() && (hasServer || hasConfig)) {
    log.info(`Auto-Connect: server=${!!hasServer}, configPath=${hasConfig}`);
    const stops = flow.stops; // somebody disconnects meanwhile: not at all
    connectsSoon = { stops };
    updateTray('connecting');
    (async () => {
      await killSwitchRecovery;
      if (windowFirst) {
        showWindow();
        await startGuard.step('window', () => windowLoaded);
        notify(t('ui.start.blockedLater'), { title: t('killswitch.label'), force: true });
      }
      if (flow.stops !== stops || app.isQuitting || !connectsAtStart()) { connectsSoon = null; return; }
      const trying = autoConnect.run({ keep: !!beforeUpdate || !!crashBack });
      connectsSoon = null;
      await trying;
    })().catch((err) => { connectsSoon = null; log.error(`Auto-connect: ${err.message}`); });
  } else {
    log.info(`Auto-connect skipped: autoConnect=${store.get('tunnel.autoConnect', true)}, server=${!!hasServer}, configPath=${hasConfig}`);
  }
}

/** Push, chats, plugins, updates: everything that asks a server without being asked for it. */
function startServices() {
  // one that fails keeps neither the others nor the updates from starting
  const each = async (name, start) => { try { await start(); } catch (err) { log.error(`Start, ${name}: ${err && err.message}`); } };
  // the last known client policy applies already; now the server is asked
  each('clientPolicy', () => clientPolicy.start());
  // Push stream (no-op while switched off or without a server).
  each('notifications', () => notifications.start());
  // Always scheduled: without a tunnel (or a server) the check does nothing.
  each('scheduleConfigPoll', () => scheduleConfigPoll());
  // Started by a toast button while the app was not running: the URL is in
  // argv; its one-time token is unknown to this process, so the inbox opens.
  each('argv', () => { if (notifications.handleArgv(process.argv)) log.info('Started from a notification'); });
  // Chats: availability check, live events, chat toasts.
  each('chats', () => chats.start());
  // Schule: availability check, push → page.
  each('school', () => school?.start());
  // Familie: member of a family? push → page.
  each('familie', () => familie?.start());
  each('mediaSources', () => mediaSources?.start());
  each('mediaCast', () => mediaCast?.start());
  // DNS-Schutz: does the server report one? Its state for the card and the tray.
  each('dnsProtect', () => dnsProtect?.start());
  // Drucken: is the plugin there for the apps? print pushes → page.
  each('print', () => print?.start());
  // Drive: availability check (the page shows while the server lists the plugin).
  each('drive', () => drive?.start());
  // Mail: availability, live events.
  each('mail', () => mail?.start());
  each('notes', () => notes?.start());
  // Kameras: availability, camera pushes → page / toast picture.
  each('cameras', () => cameras?.start());
  // Medien: the network watched for home / away.
  each('watchMediaNetwork', () => watchMediaNetwork());
  // "Ordner sichern": watches the folders, a full run shortly after start and every 15 min.
  each('driveSync', () => driveSync?.start());
  // Drive „Dateien bei Bedarf“: startet gc-drive-sync.exe nur, wenn eingeschaltet.
  each('driveOnDemand', () => driveOnDemand?.start());
  each('argv', () => { if (handleDriveActionArgv(process.argv)) log.info('Started from the Explorer menu "GateControl Drive"'); });
  // Vault: availability, sync, auto-lock; Strg+Alt+P while the server offers it.
  each('vault', () => vault?.start());
  each('vaultQuick', () => vaultQuick?.start());
  // GateDrop: availability, presence, LAN listener; started by
  // "Senden an → GateDrop" → the send dialog opens once the window is ready.
  each('gatedrop', () => gatedrop?.start());
  each('argv', () => { if (gatedrop?.handleArgv(process.argv)) log.info('Started from "Senden an → GateDrop"'); });

  // Auto-Update (the updater exists from initializeServices on, so a setup
  // done later — e.g. with a setup code — configures it; checks without a
  // server are skipped by the updater itself)
  // Mandatory updates (server: below the minimum version) are never
  // installed automatically: the installer ends the app and the tunnel, so the
  // user starts it (banner, sidebar card, tray). The notice cannot be
  // dismissed and is shown again on every start while it is still required.
  if (updater) {
    updater.start((release) => {
      pendingUpdate = release;
      log.info(`Update ready: v${release.version}${release.mandatory ? ' (mandatory)' : ''}`);
      updateTray(trayState);
      if (mainWindow) {
        mainWindow.webContents.send('update:ready', release);
      }
      if (release.mandatory) {
        notifyMandatoryUpdate(release);
      } else {
        notifyUpdate(release);
      }
    }, {
      onPolicyChange: (policy) => {
        // there is an update, but it cannot be loaded: no silent end in the log
        if (policy.problem) notify(t(`update.installError.${policy.problem}`), { title: t('update.installFailed'), collapseKey: 'update', force: true });
        if (mainWindow) mainWindow.webContents.send('update:policy', policy);
        updateTray(trayState);
        if (policy.mandatory && pendingUpdate) {
          notifyMandatoryUpdate({ version: policy.version, minVersion: policy.minVersion });
        }
      },
    });
  }
}

// Explorer-Kontextmenü „GateControl Drive ›“ (gc-drive-sync → Ereignis action):
// „Im Portal öffnen“ öffnet bei Drive 1.6 ('links') die Seite der Datei / des
// Ordners im Portal (me.links.node, nur https auf dem Host von Server oder
// Portal, core DriveService.openInPortal), sonst wie bisher die Drive-Seite des
// Portals (angemeldet); „Link teilen …“ und „Ältere Versionen“ öffnen den
// Dialog der Drive-Seite.
async function handleDriveAction(a) {
  if (!a) return;
  if (a.action === 'portal') {
    let opened = false;
    if (a.node && drive && typeof drive.openInPortal === 'function') {
      const r = await drive.openInPortal(a.node).catch(() => null);
      opened = !!(r && r.ok);
    }
    if (!opened) await openPortalSafe({ next: '/portal#plg-gatecontrol-drive' });
    return;
  }
  let node = null;
  let code = null;
  if (!a.node) code = 'not_synced';
  else {
    try { node = drive && drive.api ? await drive.api.node(a.node) : null; } catch (err) { code = err.code || 'failed'; }
    if (!node && !code) code = 'failed';
  }
  showWindow();
  const send = () => mainWindow?.webContents.send('drive-ondemand:action', { action: a.action, node, code, path: a.path });
  if (mainWindow?.webContents.isLoading()) mainWindow.webContents.once('did-finish-load', send);
  else send();
}

/** `--drive-action` aus den Argumenten (Kontextmenü, als gc-drive-sync nicht lief). */
function handleDriveActionArgv(argv) {
  const a = parseDriveActionArgv ? parseDriveActionArgv(argv) : null;
  if (!a || !driveOnDemand) return false;
  driveOnDemand.action(a).catch((err) => log.warn(`Drive action from argv: ${err.code || ''} ${err.message}`));
  return true;
}

// A second start (shortcut, autostart, or a toast button: <protocol>://notify/…)
// only brings this instance to the front or performs the toast action.
app.on('second-instance', (_event, argv) => {
  // Explorer-Kontextmenü „GateControl Drive ›“, als gc-drive-sync nicht lief.
  if (handleDriveActionArgv(argv)) return;
  // "Senden an → GateDrop" (Explorer): open the send dialog with the files.
  if (gatedrop?.handleArgv(argv)) return;
  if (notifications?.handleArgv(argv)) return;
  showWindow();
});

// Firewall-Regeln beim Beenden entfernen. Electron wartet nicht auf async
// 'will-quit'-Handler — deshalb wird das Beenden einmal angehalten, bis
// Kill-Switch/RDP-Allow aufgeräumt sind (mit Zeitlimit). Die
// Kill-Switch-Einstellung bleibt erhalten; schlägt das Aufräumen fehl,
// erledigt es der nächste Start (Zustandsdatei im userData).
let quitCleanupDone = false;
async function releaseFirewallOnQuit() {
  // a connect under way ends first, it may be turning the kill switch on
  const wasConnecting = !!flow?.busy || !!autoConnect?.active;
  if (wasConnecting) {
    // a step that hangs leaves the kill switch its time: otherwise the PC stays blocked until the next start
    const off = flow.disconnect(() => wgService.disconnect()).catch((err) => log.error('Connecting could not be ended on quit:', err.message));
    await Promise.race([off, new Promise((r) => setTimeout(r, 8000))]);
  }
  if (killSwitchSvc?.enabled || wasConnecting || firewallSteps) { // after a block that is just being made
    try {
      await killSwitchSvc.disable();
    } catch (err) {
      log.error('Kill-switch could not be disabled on quit:', err.message);
    }
  }
}

/** Beside the kill switch: neither waits for the other (the quit has one limit for all). */
async function releaseRdpOnQuit() {
  if (rdpAllowSvc?.enabled) {
    try {
      await rdpAllowSvc.disable();
      store.set('tunnel.rdpAllow', false);
    } catch (err) {
      log.error('RDP allow could not be disabled on quit:', err.message);
    }
  }
}

app.on('before-quit', (e) => {
  app.isQuitting = true;
  startIsOver();
  if (quitCleanupDone) return;
  quitCleanupDone = true;

  // Close the push stream (flushes pending delivery confirmations).
  notifications?.stop();
  // Chats: save the cache, leave the open chat.
  chats?.stop();
  school?.stop();
  familie?.stop();
  mediaSources?.stop();
  mediaCast?.stop();
  dnsProtect?.stop();
  print?.stop();
  drive?.stop();
  // Mail: a waiting Microsoft sign-in ends, the offline cache is written.
  mail?.stop();
  notes?.stop();
  places?.stop();
  cameras?.stop();
  driveSync?.stop();
  // gc-drive-sync.exe beenden (endet sonst mit dem Prozess über --parent-pid).
  driveOnDemand?.stop().catch(() => {});
  // Fernzugriff: a running "Bildschirm teilen" ends (input stops, bye), the bar and the capture window go.
  // the rules of its sessions: closed before the app is gone
  let rulesClosed = null;
  try { if (remoteHost?.holdsRules()) rulesClosed = remoteHost.stop(); else remoteHost?.stop(); } catch (err) { log.warn('Remote host stop failed:', err.message); }
  // the SSH sessions say bye (their tmux keeps running on the devices), the terminal window goes
  try { terminal?.stop(); } catch (err) { log.warn('SSH terminal stop failed:', err.message); }
  // Vault: forget the keys, stop timers, release Strg+Alt+P.
  vaultQuick?.stop();
  vault?.lock('quit');
  vault?.stop();
  // GateDrop: LAN listener and timers.
  gatedrop?.stop();
  // Medien: the host routes to the NAS and the SMB connections of this session go.
  if (mediaNetTimer) { clearInterval(mediaNetTimer); mediaNetTimer = null; }
  media?.close().catch((err) => log.warn('Medien close failed:', err.message));
  mediaAwake?.stop();

  // Critical: cleanup all RDP sessions
  if (rdpManager) {
    rdpManager.cleanupAll();
  }

  if (!killSwitchSvc?.enabled && !rdpAllowSvc?.enabled && !flow?.busy && !autoConnect?.active && !firewallSteps && !rulesClosed) return;
  e.preventDefault();
  const timeout = new Promise((resolve) => setTimeout(resolve, 15000));
  Promise.race([Promise.all([releaseFirewallOnQuit(), releaseRdpOnQuit(), rulesClosed]), timeout]).finally(() => app.quit());
});
