'use strict';

const { execFile } = require('child_process');
const { systemExe } = require('@gatecontrol/client-core/src/utils/windows-paths');
const net = require('net');
const fs = require('fs');
const EventEmitter = require('events');

const RdpConfigBuilder = require('./rdp-config-builder');
const RdpCredentialHandler = require('./rdp-credential');
const { RdpSaved } = require('./rdp-saved');
const RdpMonitor = require('./rdp-monitor');
const { pickPeerFqdn } = require('./rdp-peer-name');
const RdpHostSession = require('./rdp-host-session');
const { buildConnect, targetOf, redact, hostTexts, describeDisconnect, endReasonOf } = require('./rdp-host-config');
const GCRdpLocal = require('../../renderer/rdp-local-state');

/** 'BUERO\\anna' and 'buero\\Anna' are the same person for Windows. */
const sameUser = (a, b) => String(a || '').trim().toLowerCase() === String(b || '').trim().toLowerCase();
/** Entries as text, to compare them later: under which address, kind, user and when they were written. */
const signs = (list) => list.map((c) => `${c.second ? '2nd|' : ''}${c.type}|${c.user}|${c.at || ''}`).sort();
const same = (a, b) => Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, i) => x === b[i]);
/** The address of a device of the list as Windows sees it; its name in the VPN is not in the list. */
const addressOf = (r) => { const { server, fallbackServer } = targetOf(r); return String(fallbackServer || server || '').toLowerCase(); };
const userOf = (name) => { const m = /^([^\\]+)\\(.+)$/.exec(name); return m ? { domain: m[1], username: m[2] } : { domain: null, username: name }; };

const ACCESS_CHANGED = 'Der Zugang wurde inzwischen gewechselt.';

/**
 * RDP Manager -- Orchestrates the full RDP connection lifecycle.
 *
 * Lifecycle:
 *   1. Pre-flight checks (VPN active, TCP reachability, maintenance, expiry)
 *   2. Credential retrieval (E2EE decryption or password prompt)
 *   3. Where it opens (GCRdpLocal.openMode): the GateControl window (standard) or Windows-Remotedesktop
 *   Window (gc-rdp-host.exe, one process per session):
 *     4w. start the host, credentials only over its stdin (no .rdp file, no cmdkey)
 *     5w. audit start, the host's 'disconnected' / exit ends the session and its audit
 *     If the host does not start (missing, no ready line): on to the mstsc way, with a notice.
 *   Windows-Remotedesktop (the previous way, also for RemoteApp routes):
 *     4. .rdp file generation
 *     5. cmdkey credential storage
 *     6. mstsc.exe launch
 *   Then: process monitoring + heartbeats, cleanup on exit (credentials, temp files, audit)
 *
 * Events:
 *   'session-start'   - { routeId, pid, via }
 *   'session-end'     - { routeId, pid, duration, exitCode, via }
 *   'session-error'   - { routeId, error }
 *   'progress'        - { routeId, step, status }   step 'mode': status 'window' | 'mstsc', reason
 *   'notice'          - { routeId, kind }           host-failed | remoteapp | host-missing
 *   'host-action'     - { routeId, action }         reconnect | mstsc (buttons of the window's error view)
 *   'services-update' - rdpServices[]
 */
class RdpManager extends EventEmitter {
  /**
   * @param {object} opts
   * @param {object} opts.apiClient - ApiClientPro instance
   * @param {object} opts.log - electron-log instance
   * @param {object} [opts.store] - electron-store instance for config
   * @param {function} opts.getTunnelState - Returns current tunnel state { connected }
   * @param {function} opts.getPeerInfo - Returns peer info { expiresAt }
   * @param {function} [opts.hasDnsRuleFor] - (name) => whether a DNS rule of this app covers the zone of the name
   * @param {string}   [opts.hostExePath] - gc-rdp-host.exe (resources\rdp-host in the package)
   * @param {function} [opts.spawnHost]   - child_process.spawn for the host (tests: a fake)
   * @param {function} [opts.hostExists]  - (path) => boolean
   * @param {string}   [opts.platform]    - process.platform (the window needs Windows)
   * @param {object}   [opts.mstsc]       - { launch(args, done), store(target, u, p, d), clear(target) } (tests)
   * @param {function} [opts.getTheme]    - () => 'dark' | 'light'
   * @param {function} [opts.t]           - i18n of the app (texts of the window)
   */
  constructor({ apiClient, log, store, getTunnelState, getPeerInfo, hasDnsRuleFor, hostExePath, spawnHost, hostExists, platform, mstsc, getTheme, t }) {
    super();
    this.api = apiClient;
    this.log = log;
    this.store = store;
    this.getTunnelState = getTunnelState;
    this.getPeerInfo = getPeerInfo;
    // (name) => boolean: an NRPT rule of this app covers the zone of `name`
    this.hasDnsRuleFor = typeof hasDnsRuleFor === 'function' ? hasDnsRuleFor : () => false;
    this.requireE2ee = store?.get('security.requireE2ee', false) || false;

    this.configBuilder = new RdpConfigBuilder(log);
    this.credentialHandler = new RdpCredentialHandler(log);
    this.monitor = new RdpMonitor({ apiClient, log });

    // Active sessions: Map<routeId, { pid, rdpFile, host, startTime, process, via, hostSession? }>
    this.activeSessions = new Map();

    // GateControl window: Map<routeId, RdpHostSession> — also after the session ended while the window
    // shows its error view ("Erneut verbinden" uses the same window)
    this.hostSessions = new Map();
    this.hostExePath = hostExePath || null;
    this.spawnHost = spawnHost || null;
    this.hostExists = typeof hostExists === 'function' ? hostExists : (p) => { try { return !!p && fs.existsSync(p); } catch { return false; } };
    this.platform = platform || process.platform;
    this.getTheme = typeof getTheme === 'function' ? getTheme : () => 'dark';
    this.t = typeof t === 'function' ? t : null;
    const saved = new RdpSaved({ log });
    this.mstsc = {
      launch: (args, done) => execFile(systemExe('mstsc'), args, { windowsHide: false }, done),
      find: (target) => saved.find(target),
      save: (target, user, password) => saved.save(target, user, password),
      remove: (target, o) => saved.remove(target, o),
      removeOwn: () => saved.removeOwn(),
      ...(mstsc || {}),
    };

    this.entries = new Map(); // name of our entry in Windows → sessions that use it
    this.closed = false;
    this.access = 0; // another server or token: what was begun for the one before goes no further

    // Cached RDP services list
    this.rdpServices = [];

    // Status polling
    this._statusPollInterval = null;
    this._statusPollMs = 30000; // 30 seconds

    // Forward monitor events
    this.monitor.on('session-timeout', (data) => {
      this.log.warn(`RDP session timeout for route ${data.routeId}`);
      this._handleSessionTimeout(data);
    });
  }

  // ══════════════════════════════════════════════════════════
  //  PUBLIC API
  // ══════════════════════════════════════════════════════════

  /**
   * Fetch and cache RDP services from server.
   * @returns {Array} List of RDP services
   */
  async refreshServices() {
    try {
      this.rdpServices = await this.api.getRdpServices();
      this.emit('services-update', this.rdpServices);
      return this.rdpServices;
    } catch (err) {
      this.log.warn('Failed to refresh RDP services:', err.message);
      return this.rdpServices;
    }
  }

  /**
   * Get cached RDP services.
   * @returns {Array}
   */
  getServices() {
    return this.rdpServices;
  }

  /**
   * Start periodic polling of RDP host status.
   * Fetches bulk status and merges into cached services.
   * Emits 'services-update' only when status changes.
   */
  startStatusPolling() {
    this.stopStatusPolling();
    this.log.info(`RDP status polling started (${this._statusPollMs / 1000}s interval)`);

    this._statusPollInterval = setInterval(async () => {
      try {
        const statuses = await this.api.getRdpBulkStatus();
        if (!statuses || typeof statuses !== 'object') return;

        let changed = false;
        for (const svc of this.rdpServices) {
          const newStatus = statuses[svc.id];
          if (!newStatus) continue;

          const wasOnline = svc.status?.online;
          const isOnline = newStatus.online;

          if (wasOnline !== isOnline) {
            svc.status = { ...svc.status, ...newStatus };
            changed = true;
            this.log.info(`RDP route ${svc.id} (${svc.name}): ${wasOnline ? 'online' : 'offline'} → ${isOnline ? 'online' : 'offline'}`);
          }
        }

        if (changed) {
          this.emit('services-update', this.rdpServices);
        }
      } catch (err) {
        this.log.debug('RDP status poll failed:', err.message);
      }
    }, this._statusPollMs);
  }

  /**
   * Stop periodic status polling.
   */
  stopStatusPolling() {
    if (this._statusPollInterval) {
      clearInterval(this._statusPollInterval);
      this._statusPollInterval = null;
      this.log.debug('RDP status polling stopped');
    }
  }

  /**
   * Connect to an RDP host. Full lifecycle orchestration.
   *
   * @param {number} routeId - RDP route ID
   * @param {object} [opts] - Optional overrides
   * @param {string} [opts.password] - Manual password (for user_only credential mode)
   * @param {'keep'|'replace'} [opts.saved] - use the password Windows keeps, or ours instead (theirs is deleted)
   * @param {string[]} [opts.seen] - savedCredential.seen of the question that was answered; changed since: asked again
   * @param {boolean} [opts.forceMaintenanceBypass] - Connect despite maintenance window
   * @returns {Promise<{ success: boolean, error?: string, needsPassword?: boolean, savedCredential?: { users: string[], ours: string,
   *   gateway: boolean, typed: boolean, seen: string[] },
   *   maintenanceWarning?: object }>} savedCredential: Windows keeps a password for this device already; the
   *   person decides (opts.saved)
   */
  async connect(routeId, opts = {}) {
    // Re-read E2EE enforcement setting (may have changed since construction)
    this.requireE2ee = this.store?.get('security.requireE2ee', false) || false;
    this.log.info(`RDP connect requested for route ${routeId} (requireE2ee=${this.requireE2ee}${opts.via ? `, via=${opts.via}` : ''})`);

    // A session in the GateControl window is running: bring its window to the front instead.
    const running = this.activeSessions.get(routeId);
    if (running && running.via === 'window' && opts.via !== 'mstsc') {
      running.hostSession.send({ type: 'focus' });
      return { success: true, via: 'window', focused: true };
    }

    const access = this.access;
    const gone = () => this.access !== access;
    const held = []; // our entries in Windows for this session
    const release = () => { for (const h of held.splice(0)) this._release(h); };
    try {
      // ── Step 1: Pre-Flight Checks ───────────────────────
      this._emitProgress(routeId, 'preflight', 'active');

      // 1a. Get connection details from server (with E2EE) FIRST.
      // The connect API call goes to the GateControl server and does not need
      // the WG tunnel. We fetch it before the VPN check because gateway-mode
      // routes reach the public server endpoint (connect_address) and need no
      // tunnel — and we need the server-resolved access_mode to decide.
      this.log.info(`Fetching connection data for route ${routeId}...`);
      const { publicKey: ecdhPublicKey } = this.credentialHandler.generateKeyPair();
      const connectData = await this.api.getRdpConnect(routeId, { ecdhPublicKey });
      if (gone()) return { success: false, error: ACCESS_CHANGED };
      this.log.info(`Connection data received: host=${connectData?.host}, port=${connectData?.port}, mode=${connectData?.credential_mode}, e2ee=${!!connectData?.credentials_e2ee}`);
      if (!connectData || !connectData.host) {
        // names only: the answer may hold a password
        this.log.error(`No address in the connection data (${Object.keys(connectData || {}).join(', ') || 'empty'})`);
        return { success: false, error: 'Keine Verbindungsdaten vom Server erhalten.' };
      }

      // peer_fqdn from here on is the name this PC can resolve: the one in the
      // chosen zone (peer_fqdn_primary) when there is a DNS rule for it, else
      // the one in the old zone. .rdp file and credential target use the same.
      const route = { ...connectData, peer_fqdn: pickPeerFqdn(connectData, this.hasDnsRuleFor) };
      const isGateway = route.access_mode === 'gateway';
      // host = the device in its own network: for waking it on the server's side, the log and the list of sessions. Never an
      // address this PC connects to.
      const host = route.host;
      // Where the .rdp file leads (the same function writes it): credTarget is the name Windows looks a password up under,
      // otherTarget the address mstsc falls back to when that name does not resolve, null when there is none. checkHost: the
      // address, for the check whether it can be reached.
      const { server: credTarget, fallbackServer: otherTarget, port: checkPort } = targetOf(route);
      const checkHost = otherTarget || credTarget;
      this.log.info(`RDP target: ${checkHost}:${checkPort}${credTarget !== checkHost ? ` (credSSP target: ${credTarget})` : ''}`);

      // 1b. VPN tunnel must be active — EXCEPT gateway routes, whose endpoint
      // is the public server:listen_port (reachable without the tunnel).
      if (!isGateway) {
        const tunnelState = this.getTunnelState();
        if (!tunnelState || !tunnelState.connected) {
          this._emitProgress(routeId, 'preflight', 'error');
          return { success: false, error: 'VPN-Tunnel ist nicht aktiv. Bitte zuerst verbinden.' };
        }
      }
      this._emitProgress(routeId, 'vpn-check', 'done');

      // 1c. Maintenance window check
      if (route.maintenance_enabled && route.maintenance_active && !opts.forceMaintenanceBypass) {
        this._emitProgress(routeId, 'maintenance', 'warning');
        return {
          success: false,
          maintenanceWarning: {
            schedule: route.maintenance_schedule,
            active: true,
          },
        };
      }

      // 1d. Peer expiry check (warn if < 3 days)
      try {
        const peerInfo = await this.getPeerInfo();
        if (peerInfo?.expiresAt) {
          const daysLeft = (new Date(peerInfo.expiresAt) - Date.now()) / (1000 * 60 * 60 * 24);
          if (daysLeft < 3 && daysLeft > 0) {
            this.log.warn(`Peer expires in ${Math.round(daysLeft)} days`);
            // Non-blocking warning -- proceed anyway
          } else if (daysLeft <= 0) {
            return { success: false, error: 'Peer ist abgelaufen. Bitte Konfiguration erneuern.' };
          }
        }
      } catch {}

      // 1e. TCP port check
      // Its address from outside does not answer, but it has a name in the VPN: mstsc tries that one first anyway
      const inside = otherTarget && checkHost !== host ? credTarget : null;
      let onlyInside = false;
      const reach = async (ms) => {
        if (await this._tcpCheck(checkHost, checkPort, ms)) return true;
        onlyInside = !!inside && await this._tcpCheck(inside, checkPort, ms);
        return onlyInside;
      };
      this.log.info(`TCP check: ${checkHost}:${checkPort}${inside ? `, ${inside}:${checkPort}` : ''}...`);
      const reachable = await reach(5000);
      this.log.info(`TCP check result: ${reachable ? 'reachable' : 'unreachable'}`);

      if (!reachable) {
        // Check if WoL is available
        if (route.wol_enabled && route.wol_mac_address) {
          this._emitProgress(routeId, 'wol', 'active');
          const wolResult = await this._performWol(routeId, () => reach(3000));
          if (!wolResult) {
            this._emitProgress(routeId, 'wol', 'error');
            return { success: false, error: `Host ${checkHost}:${checkPort} ist nicht erreichbar. Wake-on-LAN fehlgeschlagen.` };
          }
          this._emitProgress(routeId, 'wol', 'done');
        } else {
          this._emitProgress(routeId, 'tcp-check', 'error');
          return { success: false, error: `Host ${checkHost}:${checkPort} ist nicht erreichbar.` };
        }
      }
      this._emitProgress(routeId, 'tcp-check', 'done');

      // ── Step 2: Credentials ─────────────────────────────
      this._emitProgress(routeId, 'credentials', 'active');

      let username = null;
      let password = null;
      let domain = null;

      if (route.credential_mode === 'full') {
        if (route.credentials_e2ee) {
          // E2EE path: decrypt ECDH-encrypted credential blob
          try {
            const creds = this.credentialHandler.decryptCredentials(route.credentials_e2ee);
            username = creds.username;
            password = creds.password;
            domain = creds.domain || null;
            this.log.info('Credentials decrypted successfully (ECDH E2EE)');
            this._emitProgress(routeId, 'credentials', 'done');
          } catch (err) {
            this.log.error('E2EE credential decryption failed:', err.message);
            if (this.requireE2ee) {
              this._emitProgress(routeId, 'credentials', 'error');
              return { success: false, error: 'E2EE required but decryption failed.' };
            }
            this._emitProgress(routeId, 'credentials', 'fallback');
          }
        } else if (route.username && route.password) {
          // Plaintext fallback (server did not receive ecdhPublicKey or E2EE failed)
          if (this.requireE2ee) {
            this.log.error('E2EE enforcement: rejecting plaintext credentials');
            this._emitProgress(routeId, 'credentials', 'error');
            return { success: false, error: 'E2EE required but server sent plaintext credentials.' };
          }
          username = route.username;
          password = route.password;
          domain = route.domain || null;
          this.log.warn('Credentials received as plain-text (E2EE unavailable)');
          this._emitProgress(routeId, 'credentials', 'done');
        } else {
          this.log.warn('credential_mode is full but no credentials received from server');
          this._emitProgress(routeId, 'credentials', 'fallback');
        }
      } else if (route.credential_mode === 'user_only') {
        // user_only: username may arrive via E2EE or plaintext
        if (route.credentials_e2ee) {
          try {
            const creds = this.credentialHandler.decryptCredentials(route.credentials_e2ee);
            username = creds.username;
            domain = creds.domain || null;
          } catch (err) {
            this.log.warn('E2EE decryption failed for user_only:', err.message);
            if (this.requireE2ee) {
              this._emitProgress(routeId, 'credentials', 'error');
              return { success: false, error: 'E2EE required but decryption failed.' };
            }
            this.log.warn('Falling back to plaintext username');
            username = route.username;
            domain = route.domain;
          }
        } else {
          if (this.requireE2ee) {
            this.log.error('E2EE enforcement: rejecting plaintext username');
            this._emitProgress(routeId, 'credentials', 'error');
            return { success: false, error: 'E2EE required but server sent plaintext credentials.' };
          }
          username = route.username;
          domain = route.domain;
        }

        if (!opts.password) {
          // Need password from user
          this._emitProgress(routeId, 'credentials', 'needs-password');
          return {
            success: false,
            needsPassword: true,
            username: domain ? `${domain}\\${username}` : username,
          };
        }
        password = opts.password;
        this._emitProgress(routeId, 'credentials', 'done');
      } else {
        // credential_mode: 'none' -- mstsc will prompt
        this._emitProgress(routeId, 'credentials', 'skip');
      }

      // ── Step 3: GateControl window or Windows-Remotedesktop ──
      const local = this.getLocalSettings(routeId);
      const mode = GCRdpLocal.openMode({
        via: opts.via, local, global: this.getOpenIn(), route, hostAvailable: this.isHostAvailable(),
      });
      this.log.info(`RDP route ${routeId} opens in ${mode.mode} (${mode.reason})`);
      this.emit('progress', { routeId, step: 'mode', status: mode.mode, reason: mode.reason });
      if (mode.mode === 'mstsc' && (mode.reason === 'remoteapp' || mode.reason === 'host-missing')) {
        const wanted = GCRdpLocal.openMode({ via: opts.via, local, global: this.getOpenIn(), route: {}, hostAvailable: true });
        if (wanted.mode === 'window') this.emit('notice', { routeId, kind: mode.reason });
      }
      if (gone()) return { success: false, error: ACCESS_CHANGED };
      if (mode.mode === 'window') {
        const result = await this._connectWindow(routeId, route, { username, password, domain }, local, gone);
        if (!result.fallback || gone()) {
          password = null;
          return result;
        }
        this.log.warn(`gc-rdp-host did not start (${result.error}) — opening with Windows-Remotedesktop`);
        this.emit('notice', { routeId, kind: 'host-failed' });
        this.emit('progress', { routeId, step: 'mode', status: 'mstsc', reason: 'host-failed' });
      }

      // ── Password in Windows: one the person saved themselves is never replaced without asking ──
      const user = domain ? `${domain}\\${username}` : username;
      const typed = route.credential_mode === 'user_only';
      // Windows knows an entry by the address alone: with another port, or when a second device of the list has the same
      // address, it can be the password of another device
      const sameHost = (s) => String(s.id) !== String(routeId) && addressOf(s) === addressOf(route);
      const shared = !isGateway && (checkPort !== 3389 || (this.rdpServices || []).some(sameHost));
      let kept = null; // the entry of the person that is used
      let canSave = !!(username && password);
      let before = null; // what there was when it was decided
      // under both addresses of the file: mstsc takes what it finds under the one it ends up with
      const under = (target) => (target ? this.mstsc.find(target).filter((c) => !c.own) : []);
      const theirs = () => [...under(credTarget), ...under(otherTarget).map((c) => ({ ...c, second: true }))];
      const ask = (list) => {
        password = null;
        this._emitProgress(routeId, 'credentials', 'needs-choice');
        // users: all it is about; seen: comes back with the answer, so that it is for exactly these
        return { success: false, savedCredential: { users: [...new Set(list.map((c) => c.user))], ours: user, gateway: isGateway, shared, typed, seen: signs(list) } };
      };
      if (canSave) {
        try {
          const list = theirs();
          before = signs(list);
          const answered = ['keep', 'replace'].includes(opts.saved) && same(opts.seen, before);
          if (list.length) {
            // Without a question only when it can be no other password: not behind a gateway (its devices share one name in
            // Windows, only the port differs), not where others share the address and not when the person has just typed one.
            const best = (l) => l.find((c) => sameUser(c.user, user)) || l[0] || null;
            const [first, second] = [list.filter((c) => !c.second), list.filter((c) => c.second)];
            const mine = first.find((c) => sameUser(c.user, user)) || null;
            const sure = !isGateway && !shared && !typed && (mine || !first.length) && second.every((c) => sameUser(c.user, user));
            if (answered) kept = opts.saved === 'keep' ? best(first) || best(second) : null;
            else if (sure) kept = mine; // under the second address only: ours goes under the first, theirs stays
            else return ask(list);
          }
        } catch (err) {
          this.log.warn(`Remotedesktop: entries of Windows not readable (${err.message}) – Windows asks for the password`);
          canSave = false;
        }
        if (kept) canSave = false;
      }

      // ── Step 4: Generate .rdp file ──────────────────────
      this._emitProgress(routeId, 'rdp-file', 'active');
      this.log.info('Building .rdp file...');
      // The entry to be used is under the second address: the file leads straight there. When only the name in the VPN answers,
      // it stays as it is, and Windows asks for the password.
      const straight = kept && kept.second && !onlyInside ? { peer_fqdn: null } : {};
      const rdpFile = await this.configBuilder.build(kept ? { ...route, ...straight, ...userOf(kept.user) } : route);
      this.log.info(`RDP file created: ${rdpFile}`);
      this._emitProgress(routeId, 'rdp-file', 'done');

      // ── Step 4: our credentials, for this session ───────
      if (canSave) {
        this._emitProgress(routeId, 'cmdkey', 'active');
        try {
          // once more, right before: something may have been saved in the meantime
          const now = theirs();
          if (!same(signs(now), before) && now.length) {
            this.configBuilder.cleanup(rdpFile);
            return ask(now);
          }
          // first ours, then theirs goes: when ours cannot be saved, theirs is still there
          this.mstsc.save(credTarget, user, password);
          held.push(this._hold(credTarget));
          const replace = opts.saved === 'replace';
          if (now.some((c) => !c.second)) this.mstsc.remove(credTarget, { theirs: true });
          // When using FQDN, ALSO store under IP as a fallback — some
          // scenarios (e.g. first connect before DNS propagation) may
          // have mstsc fall back to the alternate address.
          if (otherTarget) {
            try {
              const there = now.some((c) => c.second);
              if (!there || replace) {
                this.mstsc.save(otherTarget, user, password);
                held.push(this._hold(otherTarget));
                if (there) this.mstsc.remove(otherTarget, { theirs: true });
              }
            } catch {}
          }
          this._emitProgress(routeId, 'cmdkey', 'done');
        } catch (err) {
          this.log.error('Credentials not saved:', err.message);
          // Continue anyway -- mstsc may still prompt
        }
      }

      // Clear password from memory
      password = null;

      // Server authentication is configured per connection in the .rdp
      // file ("authentication level", see RdpConfigBuilder). Never touch the
      // global AuthenticationLevelOverride — it affects every mstsc
      // connection of the user, not just GateControl's.

      // ── Step 5: Start mstsc.exe ─────────────────────────
      this._emitProgress(routeId, 'mstsc', 'active');

      if (gone()) {
        release();
        this.configBuilder.cleanup(rdpFile);
        return { success: false, error: ACCESS_CHANGED };
      }

      // Notify server: session start (audit)
      let sessionData;
      try {
        sessionData = await this.api.startRdpSession(routeId);
      } catch (err) {
        this.log.warn('Failed to register session start:', err.message);
      }

      // Launch mstsc.exe
      this.log.info(`Launching mstsc.exe with file: ${rdpFile}`);
      const mstscArgs = [rdpFile];
      if (route.admin_session) {
        mstscArgs.push('/admin');
      }

      // the app was closed, or has another access, in the meantime
      if (this.closed || gone()) {
        release();
        this.configBuilder.cleanup(rdpFile);
        return { success: false, error: this.closed ? 'app_exit' : ACCESS_CHANGED };
      }

      return await new Promise((resolve) => {
        const startTime = Date.now();

        const proc = this.mstsc.launch(mstscArgs, (err) => {
          // mstsc.exe has exited
          const duration = Math.floor((Date.now() - startTime) / 1000);
          const exitCode = err ? err.code : 0;

          this.log.info(`mstsc.exe exited for route ${routeId} (duration: ${duration}s, exit: ${exitCode})`);

          // ── Step 6: Cleanup ───────────────────────────
          release();
          if (gone()) this.configBuilder.cleanup(rdpFile); // ended by serverChanged()
          else this._cleanupSession(routeId, rdpFile, duration, exitCode);
        });

        if (!proc || !proc.pid) {
          this.log.error('Failed to start mstsc.exe');
          this.configBuilder.cleanup(rdpFile);
          release();
          resolve({ success: false, error: 'mstsc.exe konnte nicht gestartet werden.' });
          return;
        }

        // Track active session
        this.activeSessions.set(routeId, {
          pid: proc.pid,
          rdpFile,
          host,
          name: this._routeName(routeId, route),
          credTarget,
          startTime,
          process: proc,
          via: 'mstsc',
          sessionTimeout: route.session_timeout || null,
          serverSessionId: sessionData?.session?.id || null,
        });

        // Start monitoring
        this.monitor.startTracking(routeId, proc.pid, route.session_timeout);

        this._emitProgress(routeId, 'mstsc', 'done');
        this.emit('session-start', { routeId, pid: proc.pid, via: 'mstsc' });

        this.log.info(`mstsc.exe started for route ${routeId} (PID: ${proc.pid})`);
        resolve({ success: true, via: 'mstsc' });
      });

    } catch (err) {
      release();
      this.log.error(`RDP connect failed for route ${routeId}:`, err.message);
      this.emit('session-error', { routeId, error: err.message });
      return { success: false, error: err.message };
    }
  }

  /**
   * Disconnect an active RDP session.
   * @param {number} routeId
   */
  disconnect(routeId) {
    const session = this.activeSessions.get(routeId);
    if (!session) {
      this.log.debug(`No active session for route ${routeId}`);
      return;
    }

    this.log.info(`Disconnecting RDP session for route ${routeId} (PID: ${session.pid})`);

    if (session.via === 'window') {
      // the window disconnects (audit through its 'disconnected'), killed when it does not end in time
      session.hostSession.close();
      return;
    }

    try {
      // Kill mstsc.exe process
      process.kill(session.pid, 'SIGTERM');
    } catch (err) {
      this.log.debug(`Failed to kill PID ${session.pid}:`, err.message);
      // Process may have already exited
    }

    // Cleanup will happen in the execFile callback
  }

  /**
   * Get active session info for a route.
   * @param {number} routeId
   * @returns {object|null}
   */
  getActiveSession(routeId) {
    const session = this.activeSessions.get(routeId);
    if (!session) return null;

    return {
      routeId,
      pid: session.pid,
      host: session.host,
      name: session.name || this._routeName(routeId),
      via: session.via || 'mstsc',
      duration: Math.floor((Date.now() - session.startTime) / 1000),
    };
  }

  /**
   * The name of a route (the connect data, else the cached services list), null without one —
   * the tray and the session lists show it instead of the host.
   * @param {number} routeId
   * @param {object} [route]
   * @returns {string|null}
   */
  _routeName(routeId, route) {
    const own = typeof route?.name === 'string' ? route.name.trim() : '';
    if (own) return own;
    const svc = (this.rdpServices || []).find((r) => String(r.id) === String(routeId));
    const name = typeof svc?.name === 'string' ? svc.name.trim() : '';
    return name || null;
  }

  /**
   * Get all active sessions.
   * @returns {Array}
   */
  getActiveSessions() {
    const sessions = [];
    for (const [routeId, session] of this.activeSessions) {
      sessions.push({
        routeId,
        pid: session.pid,
        host: session.host,
        name: session.name || this._routeName(routeId),
        via: session.via || 'mstsc',
        duration: Math.floor((Date.now() - session.startTime) / 1000),
      });
    }
    return sessions;
  }

  /**
   * Check if a route has an active session.
   * @param {number} routeId
   * @returns {boolean}
   */
  isSessionActive(routeId) {
    return this.activeSessions.has(routeId);
  }

  // ══════════════════════════════════════════════════════════
  //  GATECONTROL WINDOW (gc-rdp-host.exe)
  // ══════════════════════════════════════════════════════════

  /** gc-rdp-host.exe is there and this is Windows. */
  isHostAvailable() {
    return this.platform === 'win32' && !!this.hostExePath && this.hostExists(this.hostExePath);
  }

  /** The app setting "Remotedesktop öffnen in": 'window' (standard) | 'mstsc'. */
  getOpenIn() {
    const v = this.store?.get('rdp.openIn', 'window');
    return v === 'mstsc' ? 'mstsc' : 'window';
  }

  setOpenIn(v) {
    const mode = v === 'mstsc' ? 'mstsc' : 'window';
    this.store?.set('rdp.openIn', mode);
    return mode;
  }

  /** The local choice of a host ("Auf diesem PC"), restricted by its route as far as it is known. */
  getLocalSettings(routeId) {
    const all = this.store?.get('rdp.hosts', {}) || {};
    const raw = all && typeof all === 'object' ? all[String(routeId)] : null;
    return GCRdpLocal.restrictLocal(this._routeOf(routeId), raw);
  }

  /**
   * Changes the local choice of a host. Only known keys; what the route does not permit is dropped
   * (a local setting can only restrict). null for a key = back to the server's value.
   */
  setLocalSettings(routeId, patch) {
    const key = String(routeId);
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(key)) return {};
    const all = { ...(this.store?.get('rdp.hosts', {}) || {}) };
    const merged = { ...(all[key] || {}) };
    for (const [k, v] of Object.entries(patch || {})) {
      if (v === null) delete merged[k]; else merged[k] = v;
    }
    const next = GCRdpLocal.restrictLocal(this._routeOf(routeId), merged);
    if (Object.keys(next).length) all[key] = next; else delete all[key];
    this.store?.set('rdp.hosts', all);
    return next;
  }

  _routeOf(routeId) {
    return this.rdpServices.find((s) => String(s.id) === String(routeId)) || {};
  }

  /** "Fenster anzeigen": the session window of a route to the front. */
  focusWindow(routeId) {
    const hs = this.hostSessions.get(routeId);
    return hs ? hs.send({ type: 'focus' }) : false;
  }

  /** The app's design changed: the bars of all windows follow. */
  setTheme(theme) {
    for (const hs of this.hostSessions.values()) hs.send({ type: 'theme', theme: theme === 'light' ? 'light' : 'dark' });
  }

  /**
   * Starts (or reuses, for "Erneut verbinden") the window of a route and connects it.
   * @returns {Promise<{success: boolean, via?: string, fallback?: boolean, error?: string}>}
   */
  async _connectWindow(routeId, route, creds, local, gone) {
    this._emitProgress(routeId, 'window', 'active');
    let hs = this.hostSessions.get(routeId);
    if (hs && hs.exited) { this.hostSessions.delete(routeId); hs = null; }
    if (!hs) {
      hs = new RdpHostSession({ exePath: this.hostExePath, spawn: this.spawnHost, log: this.log });
      try {
        const ready = await hs.start();
        this.log.info(`gc-rdp-host ready for route ${routeId} (pid ${ready.pid}, host ${ready.version}, mstscax ${ready.mstscax})`);
      } catch (err) {
        return gone() ? { success: false, error: ACCESS_CHANGED } : { success: false, fallback: true, error: err.code || err.message };
      }
      if (gone()) { hs.end(); return { success: false, error: ACCESS_CHANGED }; }
      this.hostSessions.set(routeId, hs);
      this._wireHost(routeId, hs);
    }

    // Notify server: session start (audit)
    let sessionData;
    try {
      sessionData = await this.api.startRdpSession(routeId);
    } catch (err) {
      this.log.warn('Failed to register session start:', err.message);
    }

    if (gone()) { creds.password = null; hs.end(); return { success: false, error: ACCESS_CHANGED }; }

    const msg = buildConnect(route, creds, local, { theme: this.getTheme(), texts: hostTexts(this.t) });
    creds.password = null;
    this.log.info(`gc-rdp-host connect: ${JSON.stringify(redact(msg))}`);
    const sent = hs.send(msg);
    msg.password = null;
    if (!sent) {
      this.api.endRdpSession(routeId, { sessionId: sessionData?.session?.id, endReason: 'error', duration: 0 }).catch(() => {});
      this._emitProgress(routeId, 'window', 'error');
      return { success: false, error: 'gc-rdp-host' };
    }

    this.activeSessions.set(routeId, {
      pid: hs.pid,
      host: route.host,
      name: this._routeName(routeId, route),
      startTime: Date.now(),
      via: 'window',
      hostSession: hs,
      sessionTimeout: route.session_timeout || null,
      serverSessionId: sessionData?.session?.id || null,
    });
    if (hs.pid) this.monitor.startTracking(routeId, hs.pid, route.session_timeout);
    this._emitProgress(routeId, 'window', 'done');
    this.emit('session-start', { routeId, pid: hs.pid, via: 'window' });
    return { success: true, via: 'window' };
  }

  _wireHost(routeId, hs) {
    hs.on('disconnected', (d) => {
      this.log.info(`gc-rdp-host route ${routeId}: disconnected (reason ${d.reason}, ext ${d.ext}${d.byUser ? ', by the user' : ''})`);
      this._endWindowSession(routeId, hs, d);
      if (!d.byUser) {
        const ex = describeDisconnect(d.reason, d.ext, d.text, this.t);
        hs.send({ type: 'explain', title: ex.title, text: ex.text });
      }
    });
    hs.on('state', (m) => this.emit('window-state', { routeId, state: m.state }));
    hs.on('action', (m) => {
      this.log.info(`gc-rdp-host route ${routeId}: ${m.action}`);
      if (m.action === 'mstsc') hs.close();
      this.emit('host-action', { routeId, action: m.action });
    });
    hs.on('setting', (m) => {
      // the bar's "Laufwerke": kept per host, never beyond what the server permits
      if (m.key === 'drives') this.setLocalSettings(routeId, { drives: m.value });
    });
    hs.on('warning', (m) => this.log.warn(`gc-rdp-host route ${routeId}: warning ${m.kind || ''} ${m.code}`));
    hs.on('error', (m) => this.log.warn(`gc-rdp-host route ${routeId}: error ${m.code} ${m.text || ''}`));
    hs.on('log', (m) => this.log[m.level === 'info' ? 'info' : 'warn'](`gc-rdp-host route ${routeId}: ${m.msg}`));
    hs.on('exit', ({ code }) => {
      this.log.info(`gc-rdp-host route ${routeId} exited (${code})`);
      this._endWindowSession(routeId, hs, { reason: 0, ext: 0, byUser: code === 0 });
      if (this.hostSessions.get(routeId) === hs) this.hostSessions.delete(routeId);
    });
  }

  /** The session of a window ended: monitor, audit, event (once). */
  _endWindowSession(routeId, hs, d) {
    const session = this.activeSessions.get(routeId);
    if (!session || session.hostSession !== hs) return;
    this.activeSessions.delete(routeId);
    this.monitor.stopTracking(routeId);
    const duration = Math.floor((Date.now() - session.startTime) / 1000);
    const endReason = endReasonOf(d);
    this.api.endRdpSession(routeId, { sessionId: session.serverSessionId, endReason, duration, exitCode: d.reason }).catch(() => {});
    this.emit('session-end', { routeId, duration, exitCode: d.reason, via: 'window', endReason });
  }

  /**
   * Our entry for a name is used by a session. Several can share one: devices behind a gateway, the same device opened
   * twice. It goes with the last of them; those of the person stay.
   */
  _hold(target) {
    const k = String(target).toLowerCase();
    this.entries.set(k, (this.entries.get(k) || 0) + 1);
    return target;
  }

  _release(target) {
    const k = String(target).toLowerCase();
    const n = this.entries.get(k);
    if (!n) return; // gone with cleanupAll()
    if (n > 1) { this.entries.set(k, n - 1); return; }
    this.entries.delete(k);
    try { this.mstsc.remove(target); } catch (err) { this.log.warn(`Credentials for ${target} not removed: ${err.message}`); }
  }

  /** Every entry of ours: at the start what an app that ended suddenly left behind, at the end whatever is left. */
  removeLeftovers() {
    if (this.platform !== 'win32') return;
    try {
      const n = this.mstsc.removeOwn();
      if (n) this.log.info(`Remotedesktop: ${n} own entries removed`);
    } catch (err) { this.log.warn(`Remotedesktop: own entries not removed: ${err.message}`); }
  }

  /**
   * Another server or token: every session and window belongs to the one before and ends. The server of now is told nothing
   * about them; the PC at the other end keeps what is open there, as with every disconnect.
   */
  serverChanged() {
    this.access++;
    const sessions = [...this.activeSessions];
    const windows = [...this.hostSessions.values()];
    this.activeSessions.clear(); // first: what ends now is not reported any more
    this.hostSessions.clear();
    this.rdpServices = [];
    for (const hs of windows) hs.end();
    for (const [routeId, session] of sessions) {
      this.monitor.stopTracking(routeId);
      if (session.via !== 'window') {
        try { process.kill(session.pid, 'SIGTERM'); } catch (err) { this.log.debug(`PID ${session.pid}: ${err.message}`); }
      }
      this.emit('session-end', { routeId, duration: Math.floor((Date.now() - session.startTime) / 1000), exitCode: 0, via: session.via });
    }
    if (sessions.length) this.log.info(`RDP: ${sessions.length} session(s) of the access before ended`);
  }

  /**
   * Cleanup everything on app exit / crash.
   * Called from main process before-quit handler.
   */
  cleanupAll() {
    this.log.info('RDP Manager: cleaning up all sessions...');
    this.closed = true;

    // Kill all active mstsc processes; the windows disconnect and exit when their stdin ends
    for (const [routeId, session] of this.activeSessions) {
      if (session.via === 'window') {
        session.hostSession.end();
        const duration = Math.floor((Date.now() - session.startTime) / 1000);
        this.api.endRdpSession(routeId, { sessionId: session.serverSessionId, endReason: 'app_exit', duration }).catch(() => {});
        continue;
      }
      try {
        process.kill(session.pid, 'SIGTERM');
      } catch {}

      // Cleanup temp files
      this.configBuilder.cleanup(session.rdpFile);

      // End session on server
      const duration = Math.floor((Date.now() - session.startTime) / 1000);
      this.api.endRdpSession(routeId, { duration, status: 'app_exit' }).catch(() => {});
    }

    for (const hs of this.hostSessions.values()) hs.end();
    this.hostSessions.clear();
    this.activeSessions.clear();
    this.monitor.stopAll();
    this.stopStatusPolling();

    // Cleanup any orphaned temp files
    this.configBuilder.cleanupAll();
    // our entries in Windows, also those of a session that is just starting
    this.entries.clear();
    this.removeLeftovers();
  }

  // ══════════════════════════════════════════════════════════
  //  PRIVATE METHODS
  // ══════════════════════════════════════════════════════════

  /**
   * Perform TCP port check to verify host is reachable.
   * @param {string} host
   * @param {number} port
   * @param {number} timeout - ms
   * @returns {Promise<boolean>}
   */
  _tcpCheck(host, port, timeout = 5000) {
    return new Promise((resolve) => {
      const socket = new net.Socket();

      socket.setTimeout(timeout);

      socket.on('connect', () => {
        socket.destroy();
        resolve(true);
      });

      socket.on('timeout', () => {
        socket.destroy();
        resolve(false);
      });

      socket.on('error', () => {
        socket.destroy();
        resolve(false);
      });

      socket.connect(port, host);
    });
  }

  /**
   * Send WoL and poll for host availability (max 60s).
   * @param {number} routeId
   * @param {string} host
   * @param {number} port
   * @returns {Promise<boolean>}
   */
  async _performWol(routeId, reach) {
    try {
      await this.api.sendWol(routeId);
      this.log.info(`WoL magic packet sent for route ${routeId}`);
    } catch (err) {
      this.log.error('WoL send failed:', err.message);
      return false;
    }

    // Poll for availability (max 60 seconds, check every 3 seconds)
    const maxAttempts = 20;
    for (let i = 0; i < maxAttempts; i++) {
      await this._sleep(3000);

      if (await reach()) {
        this.log.info(`Route ${routeId} is now reachable after WoL (attempt ${i + 1})`);
        return true;
      }

      this._emitProgress(routeId, 'wol', `polling-${i + 1}`);
    }

    return false;
  }

  /**
   * Cleanup after mstsc.exe exits.
   */
  _cleanupSession(routeId, rdpFile, duration, exitCode) {
    // Stop monitoring
    this.monitor.stopTracking(routeId);

    // Delete temp .rdp file
    this.configBuilder.cleanup(rdpFile);

    // Notify server: session end
    const session = this.activeSessions.get(routeId);
    const endReason = exitCode === 0 ? 'normal' : 'error';
    this.api.endRdpSession(routeId, {
      sessionId: session?.serverSessionId,
      endReason,
      duration,
      exitCode,
    }).catch(() => {});

    // Remove from active sessions
    this.activeSessions.delete(routeId);

    // Emit event
    this.emit('session-end', { routeId, duration, exitCode, via: 'mstsc' });

    this.log.info(`RDP session cleanup complete for route ${routeId}`);
  }

  /**
   * Handle session timeout from monitor.
   */
  async _handleSessionTimeout(data) {
    const session = this.activeSessions.get(data.routeId);
    if (!session) return;

    // Send notification to renderer
    this.emit('session-timeout-warning', {
      routeId: data.routeId,
      gracePeriod: 120, // 2 minutes
    });

    // Wait grace period (2 minutes)
    await this._sleep(120 * 1000);

    // Check if session is still active (user may have disconnected)
    if (this.activeSessions.has(data.routeId)) {
      this.log.warn(`Session timeout: killing mstsc for route ${data.routeId}`);
      this.disconnect(data.routeId);
    }
  }

  /**
   * Emit a progress event for the UI.
   */
  _emitProgress(routeId, step, status) {
    this.emit('progress', { routeId, step, status });
  }

  /**
   * Sleep helper.
   * @param {number} ms
   * @returns {Promise<void>}
   */
  _sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }
}

module.exports = RdpManager;
