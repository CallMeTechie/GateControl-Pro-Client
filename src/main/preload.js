/**
 * GateControl Pro -- Preload Script
 * Common bridge from core (createBridgeApi) plus the Pro RDP channels.
 */

const { contextBridge, ipcRenderer, webUtils } = require('electron');
const { i18n, createBridgeApi, createSubscriber, createMediaBridge } = require('@gatecontrol/client-core');
const { registerTranslations } = i18n;

// Register Pro-specific translations
registerTranslations('de', require('../i18n/de.json'));
registerTranslations('en', require('../i18n/en.json'));

const subscribe = createSubscriber(ipcRenderer);

// Channels shared with Community (tunnel, config, logs, update, locale, …).
// Pro announces downloaded updates on 'update:ready'.
// webUtils: paths of files dropped on the window (GateDrop send dialog).
const api = createBridgeApi(ipcRenderer, i18n, { updateReadyChannel: 'update:ready', webUtils });

// Short device ID (first 8 hex of the machine fingerprint) or null.
api.getDeviceId = () => ipcRenderer.invoke('app:device-id');

// Asks what waits after a new access (the hint on the overview)
api.showUnsent = () => ipcRenderer.invoke('unsent:show');
// after a crash the kill switch goes on blocking: the way out → { ok }
api.freeInternet = () => ipcRenderer.invoke('tunnel:free-internet');

// Pro: system DNS check (Settings → DNS)
api.dns.checkSystem = () => ipcRenderer.invoke('dns:check-system');

// ══════════════════════════════════════════════════════
//  PRO: Fernzugriff – this PC as a host (Settings › Sicherheit)
// ══════════════════════════════════════════════════════

api.remoteHost = {
  /** { enabled, status, code, codeExpiresAt, shareMode, allowOpen, request, sessions, builtInOpen, legacy } */
  status: () => ipcRenderer.invoke('remote-host:status'),
  /** "Ohne Code für Berechtigte": 'open' | 'code' */
  setShareMode: (mode) => ipcRenderer.invoke('remote-host:share', mode),
  /** answer of an incoming request: decision 'allow' | 'deny', mode 'view' | 'control' */
  decide: (requestId, decision, mode) => ipcRenderer.invoke('remote-host:decide', requestId, decision, mode),
  newCode: () => ipcRenderer.invoke('remote-host:new-code'),
  /** "In Windows einschalten" */
  enableRdp: () => ipcRenderer.invoke('remote-host:enable-rdp'),
  /** stage 7: "Bildschirm teilen" on / off, and during a session "Beenden" / "Nur ansehen" */
  setScreen: (on) => ipcRenderer.invoke('remote-host:screen', on === true),
  screenStop: () => ipcRenderer.invoke('remote-host:screen-stop'),
  screenViewOnly: () => ipcRenderer.invoke('remote-host:screen-view-only'),
  onState: (cb) => subscribe('remote-host:state', cb),
  onRequest: (cb) => subscribe('remote-host:request', cb),
};

// ══════════════════════════════════════════════════════
//  PRO: Fernzugriff – SSH terminal (page „Fernzugriff“, ./terminal.js)
// ══════════════════════════════════════════════════════

api.remoteTerm = {
  /** → { devices: [ssh devices], sshRight }; throws { code } (e.g. not_found without the plugin) */
  devices: () => ipcRenderer.invoke('remote-term:devices'),
  /** → { sessions, hidden, tmux, hostKey, kill, others } (with kill: ids and windowList, Fernzugriff 1.8) */
  tmux: (deviceId) => ipcRenderer.invoke('remote-term:tmux', deviceId),
  /** { session: '$n', window?: '@n' } → { killed, …the new list } | { error } (tmux_gone / tmux_changed: reload) */
  tmuxKill: (deviceId, o) => ipcRenderer.invoke('remote-term:tmux-kill', deviceId, o),
  /** ['$n', …] → { killed, skipped, …the new list } | { error } */
  tmuxKillDetached: (deviceId, ids) => ipcRenderer.invoke('remote-term:tmux-kill-detached', deviceId, ids),
  /** { deviceId, deviceName, tmux: { attach } | { create } | null, recording, record } → opens the terminal window */
  open: (o) => ipcRenderer.invoke('remote-term:open', o),
  /** { deviceId, deviceName } → a tab with the files of the device, without a terminal */
  files: (o) => ipcRenderer.invoke('remote-files:open', o),
  list: () => ipcRenderer.invoke('remote-term:list'),
  /** Brings the terminal window to the front (with id: that tab). */
  focus: (id) => ipcRenderer.invoke('remote-term:focus', id),
  onSessions: (cb) => subscribe('remote-term:sessions', cb),
};

// ══════════════════════════════════════════════════════
//  PRO: RDP Channels
// ══════════════════════════════════════════════════════

api.rdp = {
  /** Fetch all RDP services available to this token */
  list: () => ipcRenderer.invoke('rdp:list'),

  /** Connect to an RDP host. opts: { password?, forceMaintenanceBypass?, via?: 'window' | 'mstsc' } */
  connect: (routeId, opts) => ipcRenderer.invoke('rdp:connect', routeId, opts),

  /** Disconnect an active RDP session */
  disconnect: (routeId) => ipcRenderer.invoke('rdp:disconnect', routeId),

  /** Get detail info for a specific RDP route */
  detail: (routeId) => ipcRenderer.invoke('rdp:detail', routeId),

  /** Send Wake-on-LAN for a route */
  wol: (routeId) => ipcRenderer.invoke('rdp:wol', routeId),

  /** Get status (single or bulk if no routeId) */
  status: (routeId) => ipcRenderer.invoke('rdp:status', routeId),

  /** Get active sessions */
  activeSessions: () => ipcRenderer.invoke('rdp:active-sessions'),

  /** "Fenster anzeigen": the GateControl window of a running session to the front */
  focus: (routeId) => ipcRenderer.invoke('rdp:focus', routeId),

  /** „Auf diesem PC“ of a host: { local, hostAvailable } / change (only restricts the server's route) */
  localGet: (routeId) => ipcRenderer.invoke('rdp:local-get', routeId),
  localSet: (routeId, patch) => ipcRenderer.invoke('rdp:local-set', routeId, patch),

  /** „Remotedesktop öffnen in“: { openIn: 'window' | 'mstsc', hostAvailable } / set */
  openInGet: () => ipcRenderer.invoke('rdp:open-in-get'),
  openInSet: (mode) => ipcRenderer.invoke('rdp:open-in-set', mode),

  /** Toggle pin state */
  pinToggle: (pinned) => ipcRenderer.invoke('rdp:pin-toggle', pinned),

  /** Remote Desktops page opened (starts host status polling) */
  panelOpen: () => ipcRenderer.invoke('panel:open'),

  /** Remote Desktops page closed (stops host status polling) */
  panelClose: () => ipcRenderer.invoke('panel:close'),

  // ── Events from Main ────────────────────────────────
  onSessionStart: (cb) => subscribe('rdp:session-start', cb),
  onSessionEnd: (cb) => subscribe('rdp:session-end', cb),
  onSessionError: (cb) => subscribe('rdp:session-error', cb),
  onProgress: (cb) => subscribe('rdp:progress', cb),
  onServicesUpdate: (cb) => subscribe('rdp:services-update', cb),
  onSessionTimeoutWarning: (cb) => subscribe('rdp:session-timeout-warning', cb),
  /** { routeId, kind: 'host-failed' | 'remoteapp' | 'host-missing' } — opened with Windows-Remotedesktop instead */
  onNotice: (cb) => subscribe('rdp:notice', cb),
  /** { routeId, via } — a button of the window's error view asks for a connect */
  onRequestConnect: (cb) => subscribe('rdp:request-connect', cb),
  /** { routeId, state } — the window's connection state */
  onWindowState: (cb) => subscribe('rdp:window-state', cb),
};

// ══════════════════════════════════════════════════════
//  Drive „Dateien bei Bedarf“ (gc-drive-sync.exe, main/drive-ondemand.js)
//  Oberfläche: renderer/drive-ondemand-view.js. Standardmäßig aus.
// ══════════════════════════════════════════════════════

api.driveOnDemand = {
  /** { state, enabled, supported, running, pending, transferring, errors, lastSync, syncRoot, registered, massDelete, progress, busy, launch, elevated } */
  status: () => ipcRenderer.invoke('drive-ondemand:status'),
  /** Einschalten (registriert die Sync-Root, startet das Programm). */
  enable: () => ipcRenderer.invoke('drive-ondemand:enable'),
  /** Ausschalten = Sync-Root abmelden; Fehler `relocated` / `unsynced` (mit data) lassen alles an. */
  disable: (force) => ipcRenderer.invoke('drive-ondemand:disable', { force: force === true }),
  setEnabled: (on) => ipcRenderer.invoke('drive-ondemand:set-enabled', on === true),
  syncNow: () => ipcRenderer.invoke('drive-ondemand:sync-now'),
  pause: () => ipcRenderer.invoke('drive-ondemand:pause'),
  resume: () => ipcRenderer.invoke('drive-ondemand:resume'),
  /** Massenlöschung: 'apply' (Löschen übertragen) | 'restore' (Wiederherstellen); sum: die gezeigte Frage. */
  deletes: (decision, sum) => ipcRenderer.invoke('drive-ondemand:deletes', decision, sum),
  // lokale Prüfung (viele Dateien ungewöhnlich geändert): 'upload' | 'keep'
  suspect: (decision) => ipcRenderer.invoke('drive-ondemand:suspect', decision),
  /** { localBytes, totalBytes, files, localFiles, pinnedFiles } */
  usage: () => ipcRenderer.invoke('drive-ondemand:usage'),
  /** { folders: [{ key, path, inDrive, from }], syncRoot } */
  knownFolders: () => ipcRenderer.invoke('drive-ondemand:known-folders'),
  relocate: (folder, name) => ipcRenderer.invoke('drive-ondemand:relocate', folder, name),
  restore: (folder) => ipcRenderer.invoke('drive-ondemand:restore', folder),
  openRoot: () => ipcRenderer.invoke('drive-ondemand:open-root'),
  /** W3a-Name von disable(). */
  unregister: () => ipcRenderer.invoke('drive-ondemand:unregister'),
  onStatus: (cb) => subscribe('drive-ondemand:status', cb),
  /** Explorer-Kontextmenü: { action: 'share' | 'versions', node, path } (Portal öffnet main selbst). */
  onAction: (cb) => subscribe('drive-ondemand:action', cb),
};

// ══════════════════════════════════════════════════════
//  Medien (Jellyfin and the NAS shares, core services/media.js — Pro only)
//  Page: renderer/media-view.js; posters and video are gcmedia:// addresses.
// ══════════════════════════════════════════════════════

if (typeof createMediaBridge === 'function') api.media = createMediaBridge(ipcRenderer);

// The player says whether a film plays: 'playing' | 'paused' | 'stopped' (Windows may sleep a minute after a pause).
api.mediaAwake = (state) => ipcRenderer.invoke('media-player:awake', state);
// The other videos (Drive, Tresor, camera clips — renderer/video-awake.js): each its own key, no minute after a pause.
api.videoAwake = (key, state) => ipcRenderer.invoke('video:awake', key, state);

contextBridge.exposeInMainWorld('gatecontrol', api);
