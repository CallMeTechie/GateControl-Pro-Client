/**
 * GateControl Pro Client -- Renderer
 * UI logic and state for the sidebar layout: overview, remote desktops,
 * services, log, settings and the setup assistant.
 *
 * Note: innerHTML is used ONLY for static SVG icon literals (no user data).
 * All user-facing text uses textContent for XSS safety.
 */

const {
	tunnel, server, config, killSwitch, rdpAllow, autostart, logs, update,
	services, traffic, dns, shell, peer, permissions, onPortalUrl, portal, getVersion, getDeviceId,
	window: win, rdp, onNavigate, locale, policy: clientPolicy, notify: notifyApi, chat: chatApi, school: schoolApi, familie: familieApi, dnsProtect: dnsProtectApi, print: printApi, gatedrop: gatedropApi, vault: vaultApi, drive: driveApi,
	signin: signinApi, mail: mailApi, cameras: camerasApi, notes: notesApi,
} = window.gatecontrol;
// Fernzugriff stage 3: the SSH devices and their terminal window (main ./terminal.js)
const remoteTermApi = window.gatecontrol.remoteTerm || null;
// Meine Orte (GateControl 1.299, Mein Profil › Meine Orte): the profile's places (core PlacesService)
const placesApi = window.gatecontrol.places || null;
// Medien (Jellyfin and the NAS shares, core MediaService; absent in an older core): the page and the card on the start page
const mediaApi = window.gatecontrol.media || null;
// Schnellaktionen der Plugins (core QuickActionsService; absent in an older core): cards on the start page (home-view.js)
const quickActionsApi = window.gatecontrol.quickActions || null;
const RTS = window.GCRemoteTermState;
const { t } = window.gatecontrol.i18n;

// ── Helpers ─────────────────────────────────────────────
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

/** Create an element with optional class list and text content. */
function h(tag, cls, text) {
	const node = document.createElement(tag);
	if (cls) node.className = cls;
	if (text !== undefined && text !== null) node.textContent = text;
	return node;
}

function formatBytes(bytes) {
	if (!bytes || bytes <= 0) return '0 B';
	const units = ['B', 'KB', 'MB', 'GB', 'TB'];
	const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
	const val = (bytes / Math.pow(1024, i)).toFixed(i > 0 ? 1 : 0);
	return `${val} ${units[i]}`;
}

function formatSpeed(bytesPerSec) {
	if (!bytesPerSec || bytesPerSec < 1) return '0 B/s';
	if (bytesPerSec < 1024) return `${Math.round(bytesPerSec)} B/s`;
	if (bytesPerSec < 1048576) return `${(bytesPerSec / 1024).toFixed(1)} KB/s`;
	return `${(bytesPerSec / 1048576).toFixed(1)} MB/s`;
}

function formatDuration(totalSeconds) {
	const n = Math.max(0, Math.floor(totalSeconds));
	const hh = Math.floor(n / 3600);
	const mm = Math.floor(n / 60) % 60;
	const ss = n % 60;
	return [hh, mm, ss].map((x) => String(x).padStart(2, '0')).join(':');
}

function hostOf(url) {
	if (!url) return '';
	try { return new URL(url).host || url; } catch { return String(url).replace(/^https?:\/\//i, '').replace(/\/.*$/, ''); }
}

function parseTags(tags) {
	if (Array.isArray(tags)) return tags;
	if (!tags) return [];
	try { const p = JSON.parse(tags); return Array.isArray(p) ? p : []; } catch { return []; }
}

// Static SVG icon constants (safe string literals, no user data)
const SVG_ICONS = {
	terminal: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m6 9 3 3-3 3M12 15h5"/></svg>',
	monitor: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></svg>',
	play: '<svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M7 4v16l13-8z"/></svg>',
	wol: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/></svg>',
	folder: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>',
	external: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 3h6v6M10 14 21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>',
	trash: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14"/></svg>',
	close: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"/></svg>',
	caret: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>',
	lock: '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
	signinMs: '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="var(--muted)" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/><path d="m10 17 5-5-5-5M15 12H3"/></svg>',
	stepIcons: '<svg class="si-done" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>'
		+ '<svg class="si-active spin" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-9-9"/></svg>'
		+ '<svg class="si-error" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3.2" stroke-linecap="round" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"/></svg>',
};

/**
 * Sets innerHTML with a static SVG icon. Only use with SVG_ICONS constants above.
 * NEVER pass user data to this function.
 */
function setStaticIcon(element, iconKey) {
	// eslint-disable-next-line no-unsanitized/property -- static SVG constants only
	element.innerHTML = SVG_ICONS[iconKey]; // SAFE: static string literal from SVG_ICONS
}

/** Button with a static icon and a text label. */
function iconButton(cls, iconKey, label, iconFirst = true) {
	const btn = h('button', cls);
	btn.type = 'button';
	const icon = h('span');
	icon.style.display = 'contents';
	setStaticIcon(icon, iconKey); // SAFE: static SVG
	const text = h('span', null, label);
	if (iconFirst) { btn.appendChild(icon); btn.appendChild(text); } else { btn.appendChild(text); btn.appendChild(icon); }
	return btn;
}

// ── Toasts ──────────────────────────────────────────────
// `action` ({ label, run }): one text button before the close button („Rückgängig“); pressing it closes the toast.
function showToast(message, type = 'error', duration = 5000, action = null) {
	const host = $('#toasts');
	const toast = h('div', `toast toast-${type}`);
	toast.setAttribute('role', 'status');
	toast.appendChild(h('span', 'dot'));
	toast.appendChild(h('span', 'toast-text', message));
	let actBtn = null;
	if (action && typeof action.run === 'function' && action.label) {
		actBtn = h('button', 'btn btn-ghost toast-act', String(action.label));
		actBtn.type = 'button';
		toast.appendChild(actBtn);
	}
	const closeBtn = h('button', 'btn btn-ghost');
	closeBtn.type = 'button';
	closeBtn.setAttribute('aria-label', t('ui.close'));
	setStaticIcon(closeBtn, 'close'); // SAFE: static SVG
	toast.appendChild(closeBtn);

	const dismiss = () => {
		toast.classList.remove('show');
		setTimeout(() => toast.remove(), 300);
	};
	closeBtn.addEventListener('click', dismiss);
	if (actBtn) actBtn.addEventListener('click', () => { dismiss(); action.run(); });
	host.appendChild(toast);
	requestAnimationFrame(() => toast.classList.add('show'));
	setTimeout(dismiss, duration);
}

// ── Switches (button[role=switch]) ──────────────────────
function setSwitch(sw, on) {
	if (!sw) return;
	sw.classList.toggle('on', !!on);
	sw.setAttribute('aria-checked', on ? 'true' : 'false');
}

function isSwitchOn(sw) {
	return !!sw && sw.classList.contains('on');
}

function bindSwitch(sw, onChange) {
	if (!sw) return;
	sw.addEventListener('click', () => {
		const next = !isSwitchOn(sw);
		setSwitch(sw, next);
		onChange(next);
	});
}

/** Segmented control: marks the clicked button as selected and reports its data-<attr> value. */
const camel = (attr) => attr.replace(/-([a-z])/g, (_, c) => c.toUpperCase());

function bindSeg(seg, attr, onPick) {
	if (!seg) return;
	seg.addEventListener('click', (e) => {
		const btn = e.target.closest(`[data-${attr}]`);
		if (!btn || !seg.contains(btn)) return;
		const value = btn.dataset[camel(attr)];
		selectSeg(seg, attr, value);
		onPick(value);
	});
}

function selectSeg(seg, attr, value) {
	if (!seg) return;
	seg.querySelectorAll(`[data-${attr}]`).forEach((b) => {
		const on = b.dataset[camel(attr)] === value;
		b.classList.toggle('on', on);
		b.setAttribute(b.getAttribute('role') === 'tab' ? 'aria-selected' : 'aria-pressed', on ? 'true' : 'false');
	});
}

// ── i18n DOM update ─────────────────────────────────────
function updateDOM() {
	$$('[data-i18n]').forEach((node) => { node.textContent = t(node.dataset.i18n); });
	$$('[data-i18n-placeholder]').forEach((node) => { node.placeholder = t(node.dataset.i18nPlaceholder); });
	$$('[data-i18n-title]').forEach((node) => { node.title = t(node.dataset.i18nTitle); });
	$$('[data-i18n-aria-label]').forEach((node) => { node.setAttribute('aria-label', t(node.dataset.i18nAriaLabel)); });
	document.documentElement.lang = window.gatecontrol.i18n.getLocale();
}

/** Re-render everything that is built from translated strings at runtime. */
function refreshTexts() {
	updateDOM();
	updateUI();
	renderRdp();
	renderServices();
	renderTraffic();
	renderSplit();
	renderOpenIn();
	renderLogs();
	renderSetupProgress();
	renderUpdateCard();
	renderExpiry();
	renderRedirect();
	renderWaiting();
	renderAbout();
	applyPolicyUi();
	renderInbox();
	renderNotifySettings();
	chatView?.relabel();
	schoolView?.relabel();
	familieView?.relabel();
	placesView?.relabel();
	printView?.relabel();
	gatedropView?.relabel();
	vaultView?.relabel();
	driveView?.relabel();
	mailView?.relabel();
	notesView?.relabel();
	camerasView?.relabel();
	mediaView?.relabel();
	mediaPlayer?.relabel();
	homeView?.relabel();
	dnsView?.relabel();
	dnsPages?.relabel();
	notifyRoutesView?.render();
}

// ── State ───────────────────────────────────────────────
let state = { status: 'disconnected', connected: false };
let activePermissions = { services: true, traffic: true, dns: true };
let rdpServices = [];
let rdpSessions = [];
let rdpFilter = 'all';
let selectedRdpId = null;
let currentRdpRoute = null; // route being viewed/connected
// Remotedesktop im GateControl-Fenster: the app setting (rdp.openIn), whether gc-rdp-host is there, the local
// choice per host („Auf diesem PC“, src/renderer/rdp-local-state.js), the mode of the running connect
const GCRdpLocal = window.GCRdpLocal;
const GCTargetLabel = window.GCTargetLabel;
let rdpOpenIn = 'window';
let rdpHostAvailable = true;
const rdpLocal = new Map(); // route id → local choice
let rdpConnectMode = 'window';
let rdpMenuOpen = false;
let rdpConnectVia = null; // the way picked for this connect (kept for the password / maintenance follow-ups)
// stage 3: SSH devices of the plugin „Fernzugriff“ (selected as 'ssh:<id>'), their tmux lists, the running terminals
let sshDevices = [];
let sshRight = true;
const sshLocked = new Set();
const sshTmux = new Map(); // id → { loading } | { list } | { error }
const sshPick = new Map(); // id → chosen option key
const sshNewName = new Map();
const sshRecord = new Map();
let sshOpenError = null;
// Fernzugriff 1.8: ending tmux sessions and windows (only with kill: true from the plugin)
const sshExpanded = new Map(); // id → Set of opened session ids ($n)
let sshKillNote = null; // { id, cls, text } under the list after ending
let sshKill = null; // the open question: { d, dlg, ticked, busy }
let termSessions = [];
let currentPortalUrl = null; // pushed from main on connect/disconnect
let currentPage = 'status';
let chatView = null; // chat-view.js instance (CHATS section below)
let schoolView = null; // school-view.js instance (SCHULE section below)
let familieView = null; // familie-view.js instance (FAMILIE section below)
let placesView = null; // places-view.js instance (MEINE ORTE section below)
let printView = null; // print-view.js instance (DRUCKEN section below)
let gatedropView = null; // gatedrop-view.js instance (GATEDROP section below)
let vaultView = null; // vault-view.js instance (VAULT section below)
let driveView = null; // drive-view.js instance (DRIVE section below)
let mailView = null; // mail-view.js instance (MAIL section below)
let notesView = null; // notes-view.js instance (NOTIZEN & AUFGABEN section below)
let camerasView = null; // camera-view.js instance (KAMERAS section below)
let mediaView = null; // media-view.js instance (MEDIEN section below)
let mediaPlayer = null; // media-player.js instance: the player over the window (MEDIEN section below)
let mediaCastRemote = null; // media-cast-remote.js: the phone plays a title here and stays the remote (MEDIEN section below)
let dnsView = null; // dns-view.js instance: the card "DNS-Schutz" on the start page (DNS-SCHUTZ section below)
let dnsPages = null;
let homeView = null; // home-view.js instance: pinned favourites and events on the start page (MAIL section below)
let notifyRoutesView = null; // notify-routes.js in Settings › Benachrichtigungen
let appVersion = '';
let serverUrl = '';
let servicesList = [];
let trafficData = null;
let usagePeriod = 'last7d';
let pendingUpdate = null;
let updateCardHidden = false;
let updateInstalling = false;     // "installieren" clicked, waiting for the installer
let updateInstallError = null;    // why the installer did not start (shown in the card)
// Server policy (channel / minimum version / mandatory) from the core updater.
// Channel and minimum version are assigned by the server, read-only here.
let updatePolicy = null;
let expiryInfo = null;
let expiryHidden = false;
let logEntries = []; // logs.get({ format: 'entries' }), newest first
let logLevel = 'all';
let logPeriod = 'all';
let splitSaved = { enabled: false, routes: [] };
let splitDraft = { enabled: false, routes: [] };
let setupStep = 'choose';
let setupDone = null;
// Client policy from the server (core ClientPolicyService state):
// { fetched, managed, policy, locks, splitModes }. Unmanaged until loaded.
let policyState = { fetched: false, managed: false, policy: null, locks: {}, splitModes: ['off', 'include'] };

// ── DOM Elements ────────────────────────────────────────
const el = {
	connSwitch:      $('#conn-switch'),
	connLabel:       $('#conn-label'),
	connSub:         $('#conn-sub'),
	statusLabel:     $('#status-label'),
	heroSub:         $('#hero-sub'),
	heroErrorText:   $('#hero-error-text'),
	connectBtn:      $('#connect-btn'),
	disconnectBtn:   $('#disconnect-btn'),
	cancelBtn:       $('#cancel-btn'),
	portalBtn:       $('#portal-btn'),
	statHandshake:   $('#stat-handshake'),
	statSince:       $('#stat-since'),
	statRx:          $('#stat-rx'),
	statTx:          $('#stat-tx'),
	statRxSpeed:     $('#stat-rx-speed'),
	statTxSpeed:     $('#stat-tx-speed'),
	killswitchQuick: $('#killswitch-quick'),
	killswitchToggle: $('#killswitch-toggle'),
	rdpAllowToggle:  $('#rdp-allow-toggle'),
	serverUrl:       $('#server-url'),
	apiKey:          $('#api-key'),
	serverStatus:    $('#server-status'),
	optAutostart:    $('#opt-autostart'),
	optMinimized:    $('#opt-minimized'),
	optAutoconnect:  $('#opt-autoconnect'),
	optCheckInterval: $('#opt-check-interval'),
	optPollInterval: $('#opt-poll-interval'),
	splitRoutesSection: $('#split-routes-section'),
	logRows:         $('#log-rows'),
	logEmpty:        $('#log-empty'),
};

// ── Locale initialization ───────────────────────────────
let localeReady = false;

locale.get().then((loc) => {
	if (loc) locale.set(loc);
	const selectEl = $('#locale-select');
	if (selectEl) selectEl.value = loc || 'de';
	refreshTexts();
	localeReady = true;
}).catch(() => { localeReady = true; });

locale.onChange((loc) => {
	if (!localeReady) return; // skip initial set echo
	const selectEl = $('#locale-select');
	if (selectEl) selectEl.value = loc;
	refreshTexts();
});

$('#locale-select')?.addEventListener('change', (e) => {
	locale.set(e.target.value);
});

// ── Version ─────────────────────────────────────────────
getVersion().then((v) => {
	appVersion = v || '';
	$('#app-version').textContent = appVersion ? `v${appVersion}` : '';
	renderAbout();
});

// ── Device ID ───────────────────────────────────────────
// Short form only (first 8 hex of the machine fingerprint), as on the
// server's Users page ("Gerätebindung"). null = unavailable.
let deviceId;
Promise.resolve()
	.then(() => getDeviceId())
	.then((id) => { deviceId = typeof id === 'string' && /^[0-9a-f]{8}$/.test(id) ? id : null; })
	.catch(() => { deviceId = null; })
	.then(() => renderAbout());

function renderAbout() {
	const aboutEl = $('#about-version');
	if (aboutEl) aboutEl.textContent = appVersion ? t('ui.about.version', { version: appVersion }) : '';
	const idEl = $('#about-device-id');
	if (idEl && deviceId !== undefined) {
		idEl.textContent = t('ui.about.deviceId', { id: deviceId ? `${deviceId}…` : t('ui.about.deviceIdUnavailable') });
	}
}

// ══════════════════════════════════════════════════════════
//  THEME  (app.theme: 'dark' | 'light' | 'system')
// ══════════════════════════════════════════════════════════
let themeMode = 'dark';
const darkQuery = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

function resolvedTheme() {
	if (themeMode === 'system') return darkQuery && !darkQuery.matches ? 'light' : 'dark';
	return themeMode === 'light' ? 'light' : 'dark';
}

function applyTheme(mode) {
	themeMode = ['light', 'dark', 'system'].includes(mode) ? mode : 'dark';
	if (resolvedTheme() === 'light') {
		document.documentElement.setAttribute('data-theme', 'light');
	} else {
		document.documentElement.removeAttribute('data-theme');
	}
	selectSeg($('#theme-seg'), 'theme-mode', themeMode);
}

function setTheme(mode) {
	applyTheme(mode);
	config.set('app.theme', themeMode);
}

darkQuery?.addEventListener?.('change', () => { if (themeMode === 'system') applyTheme('system'); });

config.get('app.theme').then((theme) => applyTheme(theme || 'dark'));

$('#theme-toggle').addEventListener('click', () => setTheme(resolvedTheme() === 'light' ? 'dark' : 'light'));
bindSeg($('#theme-seg'), 'theme-mode', (mode) => setTheme(mode));

// ══════════════════════════════════════════════════════════
//  TITLEBAR
// ══════════════════════════════════════════════════════════
$('#btn-minimize').addEventListener('click', () => win.minimize());
$('#btn-close').addEventListener('click', () => win.close());

// ══════════════════════════════════════════════════════════
//  NAVIGATION
// ══════════════════════════════════════════════════════════
const PAGES = ['status', 'rdp', 'services', 'chats', 'schule', 'familie', 'gatedrop', 'mail', 'notizen', 'drive', 'drucken', 'vault', 'kameras', 'inbox', 'orte', 'medien', 'logs', 'settings', 'setup'];

function navigateTo(page, opts = {}) {
	if (page === 'overview') page = 'status';
	if (!PAGES.includes(page)) return;
	// Server change / re-setup locked by the client policy
	if (page === 'setup' && policyState.locks.server) {
		showToast(t('policy.serverLocked'), 'error');
		return;
	}
	const prev = currentPage;
	currentPage = page;

	$$('.nav[data-page]').forEach((b) => b.classList.toggle('on', b.dataset.page === page));
	$$('.nav[data-page]').forEach((b) => {
		if (b.dataset.page === page) b.setAttribute('aria-current', 'page');
		else b.removeAttribute('aria-current');
	});
	$$('.page').forEach((p) => p.classList.toggle('active', p.id === `page-${page}`));
	document.body.classList.toggle('setup-mode', page === 'setup');

	// Remote Desktops: status polling runs only while the page is visible
	if (page === 'rdp' && prev !== 'rdp') {
		rdp.panelOpen();
		loadRdpServices();
	} else if (prev === 'rdp' && page !== 'rdp') {
		rdp.panelClose();
	}

	if (page === 'logs') refreshLogs();
	if (page === 'inbox') renderInbox();
	// Chats: "active" / read marks only while the page is shown
	if (page === 'chats' && prev !== 'chats') chatView?.show();
	else if (prev === 'chats' && page !== 'chats') chatView?.hide();
	// Schule: loads when shown (the timetable of this / next week)
	if (page === 'schule' && prev !== 'schule') schoolView?.show();
	else if (prev === 'schule' && page !== 'schule') schoolView?.hide();
	// Familie: the cards load when shown and are asked again while it is open
	if (page === 'familie' && prev !== 'familie') familieView?.show();
	else if (prev === 'familie' && page !== 'familie') familieView?.hide();
	// Meine Orte: the list (and Familie's places) load when shown
	if (page === 'orte' && prev !== 'orte') placesView?.show();
	else if (prev === 'orte' && page !== 'orte') placesView?.hide();
	// Drucken: printers and jobs load when shown; open jobs are followed while the window is visible
	if (page === 'drucken' && prev !== 'drucken') printView?.show();
	else if (prev === 'drucken' && page !== 'drucken') printView?.hide();
	// GateDrop: the lists load when shown
	if (page === 'gatedrop' && prev !== 'gatedrop') gatedropView?.show();
	else if (prev === 'gatedrop' && page !== 'gatedrop') gatedropView?.hide();
	// Drive: the areas and the folder load when shown
	if (page === 'drive' && prev !== 'drive') driveView?.show();
	else if (prev === 'drive' && page !== 'drive') driveView?.hide();
	// Start: the pinned favourites and events again (Mail 1.4.0)
	if (page === 'status' && prev !== 'status') homeView?.show();
	// Start: the card "DNS-Schutz" is asked more often while it is on screen
	if (page === 'status' && prev !== 'status') { dnsView?.show(); dnsPages?.show(); }
	else if (prev === 'status' && page !== 'status') { dnsView?.hide(); dnsPages?.hide(); }
	// Mail: accounts, folders and the list load when shown
	if (page === 'mail' && prev !== 'mail') mailView?.show();
	else if (prev === 'mail' && page !== 'mail') mailView?.hide();
	// Notizen & Aufgaben: the menu and Mein Tag load when shown
	if (page === 'notizen' && prev !== 'notizen') notesView?.show();
	else if (prev === 'notizen' && page !== 'notizen') notesView?.hide();
	// Kameras: live picture / stills and clips only while the page is shown
	if (page === 'kameras' && prev !== 'kameras') camerasView?.show();
	else if (prev === 'kameras' && page !== 'kameras') camerasView?.hide();
	// Medien: the rows and the way to the NAS while the page is shown; Start: the card "Weiterschauen"
	// another page asked for (a toast, the tray): the player closes first
	if (page !== 'medien' && mediaPlayer?.open) mediaPlayer.close();
	if (page === 'medien' && prev !== 'medien') mediaView?.show();
	else if (prev === 'medien' && page !== 'medien') mediaView?.hide();
	if (page === 'status' && prev !== 'status') mediaView?.homeShow();
	// Vault: footer in the status bar, secrets leave the screen with the page
	if (page === 'vault' && prev !== 'vault') vaultView?.show();
	else if (prev === 'vault' && page !== 'vault') vaultView?.hide();
	if (page === 'settings' && opts.tab) showSettingsTab(opts.tab);
	if (page === 'setup' && prev !== 'setup') resetSetup();
	if (prev === 'setup' && page !== 'setup') {
		stopQRScan();
		cancelSignin();
	}
}

$$('.nav[data-page]').forEach((btn) => {
	btn.addEventListener('click', () => navigateTo(btn.dataset.page));
});

// Navigation from main process
onNavigate((page) => navigateTo(page));

$('#services-all-btn').addEventListener('click', () => navigateTo('services'));
$('#hero-log-btn').addEventListener('click', () => navigateTo('logs'));
$('#routing-btn').addEventListener('click', () => navigateTo('settings', { tab: 'split' }));

// ══════════════════════════════════════════════════════════
//  TUNNEL STATE
// ══════════════════════════════════════════════════════════
function connState() {
	const { status, connected } = state;
	if (connected || status === 'connected') return 'connected';
	if (status === 'connecting' || status === 'reconnecting') return 'connecting';
	if (status === 'error') return 'error';
	return 'disconnected';
}

function connectedSeconds() {
	if (!state.connectedSince) return 0;
	const since = new Date(state.connectedSince).getTime();
	return Number.isFinite(since) ? (Date.now() - since) / 1000 : 0;
}

tunnel.onState((newState) => {
	const was = connState();
	state = { ...state, ...newState };
	renderRedirect();
	renderWaiting();
	updateUI();
	// Kameras: live video only through the VPN — the server decides anew when it comes up / goes down
	const now = connState();
	if ((was === 'connected') !== (now === 'connected')) camerasView?.networkChanged();
});

// Initial status
tunnel.getStatus().then(async (s) => {
	if (s) {
		state = { ...state, ...s };
		renderRedirect();
		renderWaiting();
		updateUI();
		if (s.connected) {
			await loadPermissions();
			applyPermissions();
		}
	}
});

function updateUI() {
	const cs = connState();
	const { status, handshake, rxBytes, txBytes, rxSpeed, txSpeed } = state;
	const connected = cs === 'connected';
	// no server address or domain anywhere on the page: state, duration, kill switch, rate only
	// DNS-Schutz: the card notes that only a connected device is filtered
	if (document.body.dataset.conn !== cs) { document.body.dataset.conn = cs; dnsView?.connection(); }

	// Labels
	let label;
	if (cs === 'connected') label = t('status.connected');
	else if (cs === 'connecting') label = t(status === 'reconnecting' ? 'status.reconnecting' : 'status.connecting');
	else if (cs === 'error') label = t('ui.status.error');
	else label = t('status.disconnected');
	el.connLabel.textContent = label;
	$('#sb-conn-label').textContent = label;

	el.connSub.textContent = connected ? formatDuration(connectedSeconds()) : '';
	setSwitch(el.connSwitch, cs === 'connected' || cs === 'connecting');
	// Always-on policy: no manual disconnect
	const disconnectLocked = !!policyState.locks.disconnect && (cs === 'connected' || cs === 'connecting');
	el.connSwitch.disabled = disconnectLocked;
	el.connSwitch.title = disconnectLocked ? t('policy.disconnectLocked') : cs === 'connecting' ? t('action.cancel') : '';
	el.cancelBtn.disabled = disconnectLocked;
	el.cancelBtn.title = disconnectLocked ? t('policy.disconnectLocked') : '';
	const turnsOff = cs === 'connected' || cs === 'connecting';
	if (turnsOff !== switchTurnsOff) { switchTurnsOff = turnsOff; switchSince = performance.now(); }
	// no VPN and the kill switch goes on blocking: cancelling lifts that, unless the policy prescribes the one or the other
	const blocked = !turnsOff && !!state.blocking;
	const cancelLifts = policyState.policy?.killSwitch !== 'required' && !policyState.locks.disconnect;
	for (const b of $$('.hero-unblock')) b.hidden = !(blocked && cancelLifts);
	const blockedText = blocked ? t(cancelLifts ? 'ui.hero.blockedCancel' : 'ui.hero.blocked') : '';
	el.disconnectBtn.disabled = disconnectLocked;
	el.disconnectBtn.title = disconnectLocked ? t('policy.disconnectLocked') : '';

	// Hero
	const titles = {
		connected: t('ui.hero.protected'),
		connecting: label,
		error: t('ui.hero.failed'),
		disconnected: t('ui.hero.disconnected'),
	};
	el.statusLabel.textContent = titles[cs];
	el.heroSub.textContent = cs === 'connected' ? t('ui.hero.subProtected')
		: cs === 'connecting' ? t('ui.hero.subConnecting')
		: cs === 'error' ? blockedText
		: blockedText || t('ui.hero.subOff');
	el.heroErrorText.textContent = cs === 'error' ? (state.error || '') : '';

	// Stats
	el.statHandshake.textContent = handshake || '—';
	el.statSince.textContent = connected && state.connectedSince ? formatDuration(connectedSeconds()) : '—';
	el.statRx.textContent = formatBytes(rxBytes || 0);
	el.statTx.textContent = formatBytes(txBytes || 0);

	// Speed + Graph
	const showTraffic = connected && activePermissions.traffic;
	if (showTraffic) {
		el.statRxSpeed.textContent = formatSpeed(rxSpeed || 0);
		el.statTxSpeed.textContent = formatSpeed(txSpeed || 0);
		updateBandwidthGraph(rxSpeed || 0, txSpeed || 0);
	} else {
		el.statRxSpeed.textContent = '—';
		el.statTxSpeed.textContent = '—';
		if (!connected) { bwHistory.rx = []; bwHistory.tx = []; }
	}
	$('#bw-chart').hidden = !showTraffic;
	$('#bw-empty').hidden = showTraffic;
	$('#bandwidth-section').hidden = connected && !activePermissions.traffic;

	// Kill-Switch / RDP allow
	setSwitch(el.killswitchToggle, !!state.killSwitch);
	setSwitch(el.killswitchQuick, !!state.killSwitch);
	const ksChip = $('#ks-chip');
	const ksBlocks = !!state.killSwitch && state.blocking !== false;
	ksChip.classList.toggle('c-ok', ksBlocks);
	ksChip.classList.toggle('c-warn', !ksBlocks);
	setSwitch(el.rdpAllowToggle, !!state.rdpAllow);

	// Status bar
	// what the person wants, and where it differs, whether it blocks now
	$('#sb-ks').textContent = t(state.killSwitch ? (state.blocking === false ? 'ui.killswitch.idle' : 'ui.statusbar.ksOn') : (state.blocking ? 'ui.killswitch.still' : 'ui.statusbar.ksOff'));
	$('#sb-rate').textContent = showTraffic ? `↓ ${formatSpeed(rxSpeed || 0)}  ↑ ${formatSpeed(txSpeed || 0)}` : '';

	// Services depend on the tunnel
	$$('.svc-open').forEach((b) => { b.disabled = !connected; });
	$('#services-empty').hidden = !(connected && servicesList.length === 0);

	showCrash(state);
	togglePortalBtn();
}

// After a crash: no VPN, and the kill switch goes on blocking. Kept blocked, it does not ask again until the next start.
let crashAnswered = false;
function showCrash(state) {
	const dlg = $('#crash-dialog');
	const show = state.afterCrash === true && !!state.blocking && !crashAnswered;
	if (show === !dlg.hidden) return;
	$('#crash-required').hidden = policyState.policy?.killSwitch !== 'required';
	dlg.hidden = !show;
	if (show) $('#crash-keep').focus();
}
$('#crash-keep').addEventListener('click', () => { crashAnswered = true; $('#crash-dialog').hidden = true; });
$('#crash-free').addEventListener('click', async () => {
	const b = $('#crash-free');
	b.disabled = true;
	const r = await window.gatecontrol.freeInternet().catch(() => null);
	b.disabled = false;
	crashAnswered = true;
	$('#crash-dialog').hidden = true;
	if (!r?.late && !r?.other) showToast(t(r?.ok ? 'ui.crash.freed' : 'ui.crash.failed'), r?.ok ? 'success' : 'error', 8000);
});

// Tick the "connected since" counters once per second
setInterval(() => {
	if (connState() !== 'connected') return;
	const secs = connectedSeconds();
	el.statSince.textContent = state.connectedSince ? formatDuration(secs) : '—';
	el.connSub.textContent = formatDuration(secs);
}, 1000);

// ── Connect / Disconnect ────────────────────────────────
async function doConnect() {
	if (connState() === 'connecting') return;
	await tunnel.connect();
}

// What a button does changes under the pointer, between connecting and cancelling / disconnecting. The second click of a double
// click, and one that comes right after the change, still meant what was there before.
const SETTLE_MS = 700;
let switchTurnsOff = null;
let switchSince = 0;
/** detail: 0 from the keyboard, 2 and more in a double click */
const meant = (e) => e.detail === 0 || (e.detail === 1 && performance.now() - switchSince >= SETTLE_MS);

async function doDisconnect() {
	await tunnel.disconnect();
}

el.connectBtn.addEventListener('click', (e) => { if (meant(e)) doConnect(); });
$('#retry-btn').addEventListener('click', (e) => { if (meant(e)) doConnect(); });
$('#services-connect-btn').addEventListener('click', doConnect);
el.disconnectBtn.addEventListener('click', (e) => { if (meant(e)) doDisconnect(); });
el.cancelBtn.addEventListener('click', (e) => { if (meant(e)) doDisconnect(); });
for (const b of $$('.hero-unblock')) b.addEventListener('click', doDisconnect);
el.connSwitch.addEventListener('click', (e) => {
	if (!meant(e)) return;
	const cs = connState();
	if (cs === 'connected' || cs === 'connecting') doDisconnect(); else doConnect();
});
// a key held down counts once
for (const b of [el.connectBtn, $('#retry-btn'), el.disconnectBtn, el.cancelBtn, el.connSwitch]) b.addEventListener('keydown', (e) => { if (e.repeat) e.preventDefault(); });

// ── Portal Button ───────────────────────────────────────
function togglePortalBtn() {
	const show = !!(currentPortalUrl && state.connected);
	el.portalBtn?.toggleAttribute('hidden', !show);
}

onPortalUrl?.((url) => {
	currentPortalUrl = url;
	togglePortalBtn();
	renderNotifyQuiet();
});

el.portalBtn?.addEventListener('click', () => {
	// Main fetches a fresh one-time login link and falls back to the portal URL.
	if (currentPortalUrl) portal.open();
});

// ── Kill-Switch / RDP allow ─────────────────────────────
function setKillSwitch(enabled) {
	state.killSwitch = enabled;
	killSwitch.toggle(enabled);
	updateUI();
}
bindSwitch(el.killswitchQuick, setKillSwitch);
bindSwitch(el.killswitchToggle, setKillSwitch);

bindSwitch(el.rdpAllowToggle, (enabled) => {
	state.rdpAllow = enabled;
	rdpAllow.toggle(enabled);
	// stage 7: the panel (code, "Ohne Code") stays while "Bildschirm teilen" is on
	$('#rh-panel').hidden = !remoteHostApi || !(enabled || (rhState && rhState.screen && rhState.screen.enabled));
});

// ══════════════════════════════════════════════════════════
//  FERNZUGRIFF: THIS PC AS A HOST (plugin gatecontrol-remote 1.1)
//  The switch above registers the PC; code, "Ohne Code für Berechtigte"
//  and the question of an incoming request.
//  Stage 7 (plugin 1.5): the second switch "Bildschirm teilen" (also on
//  Windows Home), the running session with "Nur ansehen" / "Beenden"; the
//  bar at the top of the screen is a window of its own (main/screen-bar.js).
// ══════════════════════════════════════════════════════════
const remoteHostApi = window.gatecontrol.remoteHost || null;
let rhState = null;
let rhRequest = null;
let rhTimer = null;

function rhTime(iso) {
	const d = new Date(iso);
	return Number.isNaN(d.getTime()) ? '' : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

let ssLast = null; // the last session of "Bildschirm teilen" (its end shows a toast once)

function renderRemoteHost(s) {
	if (!s) return;
	rhState = s;
	const scr = s.screen || {};
	const shareOn = !!scr.enabled;
	// stage 7: Windows Home — the hint instead of Remote Desktop; "Bildschirm teilen" when the core has it
	const home = s.rdpAvailable === false;
	$('#rh-home-row').hidden = !(home && scr.supported);
	$('#rdp-allow-row').hidden = home && scr.supported && !s.enabled;
	$('#ss-row').hidden = !scr.supported;
	setSwitch($('#ss-toggle'), shareOn);
	$('#ss-desc').textContent = shareOn && scr.status === 'unavailable' ? t('screenShare.unavailable') : t('screenShare.desc');
	renderScreenSession(scr.session);
	const panel = $('#rh-panel');
	panel.hidden = !(s.enabled || shareOn || s.stillOpen);
	if (panel.hidden) return;
	if (!(s.enabled || shareOn)) { // off, but a rule of a session is still there: only that is said
		for (const id of ['#rh-status-row', '#rh-code-row', '#rh-open-row']) $(id).hidden = true;
		$('#rh-warn-row').hidden = false;
		setText($('#rh-warn'), t('remoteHost.stillOpen'));
		return;
	}
	$('#rh-status-row').hidden = false;
	let text;
	if (s.status === 'ready') text = t(!s.enabled ? 'screenShare.statusReady' : (s.shareMode === 'open' && s.allowOpen ? 'remoteHost.status.readyOpen' : 'remoteHost.status.ready'));
	else if (s.status === 'error') text = t('remoteHost.status.error', { code: s.error || '?' });
	else text = t('remoteHost.status.' + s.status);
	if (s.sessions > 0) text += ' ' + t('remoteHost.status.session', { count: s.sessions });
	$('#rh-status').textContent = text;
	$('#rh-enable-rdp').hidden = !(s.enabled && s.status === 'rdp_off');
	const registered = s.status === 'ready' || s.status === 'rdp_off';
	$('#rh-code-row').hidden = !registered;
	$('#rh-code').textContent = s.code || '–';
	$('#rh-code-hint').textContent = s.code ? t('remoteHost.codeHint', { time: rhTime(s.codeExpiresAt) }) : t('remoteHost.codeNone');
	$('#rh-open-row').hidden = !registered;
	setSwitch($('#rh-open-toggle'), s.shareMode === 'open' && s.allowOpen);
	$('#rh-open-toggle').disabled = !s.allowOpen;
	$('#rh-open-desc').textContent = s.allowOpen ? t('remoteHost.openDesc') + (shareOn ? ' ' + t('screenShare.openNote') : '') : t('remoteHost.openLocked');
	$('#rh-warn-row').hidden = !(s.stillOpen || (s.enabled && registered && s.builtInOpen === true));
	setText($('#rh-warn'), t(s.stillOpen ? 'remoteHost.stillOpen' : 'remoteHost.builtInOpen'));
}

/** Stage 7: the running session of "Bildschirm teilen" — who, how, since when; "Nur ansehen" and "Beenden". */
function renderScreenSession(sess) {
	const running = !!(sess && sess.state !== 'ended');
	$('#ss-session-row').hidden = !running;
	if (running) {
		const name = sess.viewer || t('remoteHost.requestSomebody');
		const control = sess.mode === 'control';
		$('#ss-session-title').textContent = sess.state === 'live' ? t('screenShare.connected', { name }) : (sess.state === 'waiting' ? t('screenShare.waiting', { name }) : t('screenShare.connecting'));
		const parts = [t(control ? 'screenShare.modeControl' : 'screenShare.modeView')];
		if (sess.since) parts.push(t('screenShare.since', { time: rhTime(new Date(sess.since).toISOString()) }));
		parts.push(t('screenShare.notRecorded'));
		if (sess.paused) parts.push(t('screenShare.barPaused'));
		$('#ss-session-desc').textContent = parts.join(' · ');
		$('#ss-view-only').hidden = !control;
	} else if (sess && ssLast && ssLast.state !== 'ended' && sess.requestId === ssLast.requestId) {
		// the end, once: a new code is on its way
		if (sess.reason === 'failed') showToast(t('screenShare.failed'), 'error');
		else showToast(t('screenShare.ended'), 'success');
	}
	ssLast = sess || null;
}

function closeRequestDialog() {
	clearInterval(rhTimer);
	rhTimer = null;
	rhRequest = null;
	$('#rh-request-dialog').hidden = true;
}

function showRequestDialog(r) {
	if (!r) { closeRequestDialog(); return; }
	rhRequest = r;
	const name = (r.from && r.from.name) || t('remoteHost.requestSomebody');
	// stage 7: a request for the screen — "… möchte deinen Bildschirm sehen (und steuern)"
	const screenKind = r.kind === 'screen';
	$('#rh-req-title').textContent = screenKind ? t(r.mode === 'view' ? 'screenShare.requestView' : 'screenShare.requestControl', { name }) : t('remoteHost.requestTitle', { name });
	const app = r.via === 'app' && !screenKind;
	$('#rh-req-desc').textContent = screenKind ? t('screenShare.requestDesc') : t(app ? 'remoteHost.requestControlApp' : (r.mode === 'view' ? 'remoteHost.requestView' : 'remoteHost.requestControl'));
	// "Nur ansehen" only in the browser (an app session cannot only watch); a view request needs no "steuern"
	$('#rh-req-view').hidden = app;
	$('#rh-req-allow').hidden = !app && r.mode === 'view';
	$('#rh-req-allow').textContent = t(app ? 'remoteHost.allow' : 'remoteHost.allowControl');
	const tick = () => {
		const left = Math.max(0, Math.round((Date.parse(r.expiresAt) - Date.now()) / 1000));
		$('#rh-req-timer').textContent = t('remoteHost.requestTimer', { seconds: left });
		if (left <= 0) closeRequestDialog();
	};
	clearInterval(rhTimer);
	rhTimer = setInterval(tick, 1000);
	tick();
	$('#rh-request-dialog').hidden = false;
	$('#rh-req-deny').focus();
}

async function answerRequest(decision, mode) {
	const r = rhRequest;
	if (!r) return;
	closeRequestDialog();
	try {
		renderRemoteHost(await remoteHostApi.decide(r.requestId, decision, mode));
	} catch (err) {
		showToast(t('remoteHost.decideFailed', { error: (err && err.message) || '' }), 'error');
	}
}

if (remoteHostApi) {
	remoteHostApi.onState(renderRemoteHost);
	remoteHostApi.onRequest(showRequestDialog);
	remoteHostApi.status().then((s) => { renderRemoteHost(s); if (s && s.request) showRequestDialog(s.request); }).catch(() => {});
	$('#rh-new-code').addEventListener('click', async () => { renderRemoteHost(await remoteHostApi.newCode()); });
	$('#rh-enable-rdp').addEventListener('click', async () => { renderRemoteHost(await remoteHostApi.enableRdp()); });
	bindSwitch($('#rh-open-toggle'), async (on) => {
		try { renderRemoteHost(await remoteHostApi.setShareMode(on ? 'open' : 'code')); } catch { renderRemoteHost(rhState); }
	});
	$('#rh-req-deny').addEventListener('click', () => answerRequest('deny'));
	$('#rh-req-view').addEventListener('click', () => answerRequest('allow', 'view'));
	$('#rh-req-allow').addEventListener('click', () => answerRequest('allow', rhRequest && rhRequest.mode === 'view' ? 'view' : 'control'));
	// stage 7: "Bildschirm teilen"
	bindSwitch($('#ss-toggle'), async (on) => {
		try { renderRemoteHost(await remoteHostApi.setScreen(on)); } catch (err) {
			showToast(t('screenShare.switchFailed', { error: (err && err.message) || '' }), 'error');
			renderRemoteHost(rhState);
		}
	});
	$('#ss-stop').addEventListener('click', async () => { renderRemoteHost(await remoteHostApi.screenStop()); });
	$('#ss-view-only').addEventListener('click', async () => { renderRemoteHost(await remoteHostApi.screenViewOnly()); });
}

// ══════════════════════════════════════════════════════════
//  BANDWIDTH GRAPH (SVG)
// ══════════════════════════════════════════════════════════
const BW_HISTORY_LEN = 60;
const bwHistory = { rx: [], tx: [] };

function updateBandwidthGraph(rxSpeed, txSpeed) {
	bwHistory.rx.push(rxSpeed);
	bwHistory.tx.push(txSpeed);
	if (bwHistory.rx.length > BW_HISTORY_LEN) bwHistory.rx.shift();
	if (bwHistory.tx.length > BW_HISTORY_LEN) bwHistory.tx.shift();

	const W = 600;
	const H = 150;
	const maxVal = Math.max(...bwHistory.rx, ...bwHistory.tx, 1024) * 1.15;
	const pts = (data) => data.map((v, i) => {
		const x = ((BW_HISTORY_LEN - data.length + i) / (BW_HISTORY_LEN - 1)) * W;
		const y = H - (v / maxVal) * (H - 10);
		return `${x.toFixed(1)},${y.toFixed(1)}`;
	}).join(' ');

	const rxPts = pts(bwHistory.rx);
	$('#bw-rx-line').setAttribute('points', rxPts);
	$('#bw-tx-line').setAttribute('points', pts(bwHistory.tx));
	if (bwHistory.rx.length > 1) {
		const firstX = rxPts.split(' ')[0].split(',')[0];
		$('#bw-rx-area').setAttribute('d', `M${firstX},${H} L${rxPts.split(' ').join(' L')} L${W},${H} Z`);
	} else {
		$('#bw-rx-area').setAttribute('d', '');
	}
	$('#bw-max').textContent = formatSpeed(maxVal);
}

// ══════════════════════════════════════════════════════════
//  PERMISSIONS, SERVICES, TRAFFIC, DNS
// ══════════════════════════════════════════════════════════
async function loadPermissions() {
	try {
		const perms = await permissions.get();
		if (perms) activePermissions = { ...perms, _loaded: true };
	} catch {}
}

function applyPermissions() {
	if (activePermissions.services) {
		loadServices();
	} else {
		servicesList = [];
		renderServices();
	}

	if (activePermissions.traffic) {
		loadTraffic();
	} else {
		trafficData = null;
		renderTraffic();
	}

	const dnsSection = $('.dns-section');
	if (dnsSection) dnsSection.style.display = activePermissions.dns === false ? 'none' : 'flex';
	updateUI();
}

// Reload permissions + services on connect
tunnel.onState(async (s) => {
	if (s.connected || s.status === 'connected') {
		if (!activePermissions._loaded) {
			await loadPermissions();
			applyPermissions();
		}
	} else {
		activePermissions._loaded = false;
	}
});

// ── Services ────────────────────────────────────────────
async function loadServices() {
	try {
		servicesList = (await services.list()) || [];
	} catch {
		servicesList = [];
	}
	renderServices();
}

function openService(svc) {
	if (svc?.url && state.connected) shell.openExternal(svc.url);
}

function renderServices() {
	const connected = connState() === 'connected';
	const quick = $('#services-list');
	const grid = $('#services-grid');
	quick.textContent = '';
	grid.textContent = '';

	$('#services-section').hidden = servicesList.length === 0;
	$('#services-empty').hidden = !(connected && servicesList.length === 0);

	servicesList.slice(0, 4).forEach((svc) => {
		const tile = h('button', 'row card svc-tile svc-open');
		tile.type = 'button';
		tile.disabled = !connected;
		// only the name (its address as the fallback without a name)
		const label = GCTargetLabel.serviceLabel(svc);
		tile.appendChild(h('span', 'svc-initial', GCTargetLabel.initial(label)));
		const meta = h('span', 'svc-meta');
		meta.appendChild(h('span', 'svc-name', label));
		tile.appendChild(meta);
		tile.addEventListener('click', () => openService(svc));
		quick.appendChild(tile);
	});

	servicesList.forEach((svc) => {
		const card = h('div', 'card svc-card');
		const top = h('div', 'svc-card-top');
		const label = GCTargetLabel.serviceLabel(svc);
		top.appendChild(h('span', 'svc-initial lg', GCTargetLabel.initial(label)));
		const meta = h('div', 'svc-meta');
		meta.appendChild(h('div', 'svc-name', label));
		top.appendChild(meta);
		card.appendChild(top);

		const bottom = h('div', 'svc-card-bottom');
		bottom.appendChild(h('span', 'chip', svc.protocol || 'HTTPS'));
		if (svc.hasAuth) bottom.appendChild(h('span', 'chip c-info', t('ui.services.auth')));
		bottom.appendChild(h('span', 'grow'));
		const openBtn = iconButton('btn btn-sec btn-sm svc-open', 'external', t('ui.services.open'), false);
		openBtn.disabled = !connected;
		openBtn.addEventListener('click', () => openService(svc));
		bottom.appendChild(openBtn);
		card.appendChild(bottom);
		grid.appendChild(card);
	});
}

// ── Traffic Usage ───────────────────────────────────────
async function loadTraffic() {
	try {
		trafficData = await traffic.stats();
	} catch {
		trafficData = null;
	}
	renderTraffic();
}

function renderTraffic() {
	const section = $('#traffic-usage');
	if (!trafficData) { section.hidden = true; return; }
	section.hidden = false;
	const p = trafficData[usagePeriod] || {};
	const rx = p.rx || 0;
	const tx = p.tx || 0;
	const total = rx + tx;
	$('#usage-total').textContent = formatBytes(total);
	$('#usage-rx').textContent = formatBytes(rx);
	$('#usage-tx').textContent = formatBytes(tx);
	const rxPct = total > 0 ? Math.round((rx / total) * 100) : 0;
	$('#usage-rx-bar').style.width = `${rxPct}%`;
	$('#usage-tx-bar').style.width = total > 0 ? `${100 - rxPct}%` : '0';
}

bindSeg($('#usage-seg'), 'usage', (period) => {
	usagePeriod = period;
	renderTraffic();
});

// ── DNS Leak Test ───────────────────────────────────────
const dnsBtn = $('#dns-test-btn');
const dnsResult = $('#dns-result');
const dnsResultText = $('#dns-result-text');

function setDnsResult(kind, text) {
	dnsResult.classList.remove('ok', 'warn', 'fail');
	if (kind) dnsResult.classList.add(kind);
	// Detach the idle i18n key once a real result is shown
	delete dnsResultText.dataset.i18n;
	dnsResultText.textContent = text;
}

dnsBtn.addEventListener('click', async () => {
	dnsBtn.disabled = true;
	dnsBtn.textContent = t('dns.testing');
	setDnsResult(null, t('dns.testing'));

	try {
		const [serverInfo, sysCheck] = await Promise.all([
			dns.leakTest(),
			dns.checkSystem(),
		]);

		const { connected, killSwitch: ksActive, dnsServer, resolveOk } = sysCheck || {};
		const vpnDns = serverInfo?.vpnDns || '';
		const expectedDns = vpnDns.split(',').map((s) => s.trim()).filter(Boolean);

		if (!connected) {
			setDnsResult('fail', t('dns.leakNotConnected'));
		} else if (!resolveOk) {
			setDnsResult('fail', t('dns.resolveFailed'));
		} else if (ksActive) {
			const info = dnsServer ? ` DNS: ${dnsServer}` : '';
			setDnsResult('ok', t('dns.noLeakKillSwitch') + info);
		} else if (dnsServer && expectedDns.includes(dnsServer)) {
			setDnsResult('ok', t('dns.noLeakDetail', { servers: dnsServer }));
		} else {
			const info = dnsServer ? ` ${t('dns.activeDns')}: ${dnsServer}` : '';
			setDnsResult('warn', t('dns.leakNoKillSwitch') + info);
		}
	} catch {
		setDnsResult('fail', t('dns.testFailed'));
	}

	dnsBtn.disabled = false;
	dnsBtn.textContent = t('ui.dns.run');
});

// ══════════════════════════════════════════════════════════
//  REMOTE DESKTOPS
// ══════════════════════════════════════════════════════════
async function loadRdpServices() {
	try {
		const list = await rdp.list();
		rdpServices = list || [];
	} catch {
		rdpServices = [];
	}
	await loadSshDevices();
	await loadRdpSessions();
	renderRdp();
}

async function loadSshDevices() {
	if (!remoteTermApi) return;
	const r = await remoteTermApi.devices().catch(() => null);
	// an older server or plugin without SSH in the app: no SSH devices (the page stays as before)
	sshDevices = r && Array.isArray(r.devices) ? r.devices : [];
	sshRight = !r || r.sshRight !== false;
	termSessions = await remoteTermApi.list().catch(() => []) || [];
}

async function loadRdpSessions() {
	try {
		const list = await rdp.activeSessions();
		const now = Date.now();
		rdpSessions = (list || []).map((s) => ({ ...s, startedAt: now - (s.duration || 0) * 1000 }));
	} catch {
		rdpSessions = [];
	}
	renderSessions();
}

function sessionFor(svc) {
	return rdpSessions.find((s) => String(s.routeId) === String(svc.id));
}

function rdpStatus(svc) {
	if (svc.status?.online) return { key: 'online', label: t('rdp.statusOnline'), chip: 'c-ok', dot: 'dot-online' };
	if (svc.maintenance_active) return { key: 'maint', label: t('rdp.statusMaintenance'), chip: 'c-warn', dot: 'dot-maint' };
	return { key: 'offline', label: t('rdp.statusOffline'), chip: '', dot: 'dot-offline' };
}

function filteredRdp() {
	const filterText = ($('#rdp-filter-input').value || '').toLowerCase();
	return rdpServices.filter((svc) => {
		if (filterText) {
			const searchable = [svc.name, svc.host, ...parseTags(svc.tags)].join(' ').toLowerCase();
			if (!searchable.includes(filterText)) return false;
		}
		if (rdpFilter === 'online' && !svc.status?.online) return false;
		if (rdpFilter === 'offline' && svc.status?.online) return false;
		return true;
	});
}

function filteredSsh() {
	const filterText = ($('#rdp-filter-input').value || '').toLowerCase();
	return sshDevices.filter((d) => {
		if (filterText && ![d.name, d.description || '', ...(d.tags || [])].join(' ').toLowerCase().includes(filterText)) return false;
		if (rdpFilter === 'online' && !d.online) return false;
		if (rdpFilter === 'offline' && d.online) return false;
		return true;
	});
}

const sshKey = (d) => 'ssh:' + d.id;
const selectedSsh = () => sshDevices.find((d) => sshKey(d) === String(selectedRdpId)) || null;

function updateRdpBadge() {
	const badge = $('#rdp-badge');
	const onlineCount = rdpServices.filter((s) => s.status?.online).length + sshDevices.filter((d) => d.online).length;
	badge.textContent = String(onlineCount);
	badge.setAttribute('aria-label', `${onlineCount} online`);
	badge.hidden = onlineCount === 0;
}

function renderRdp() {
	updateRdpBadge();
	const list = $('#rdp-list');
	list.textContent = '';
	const filtered = filteredRdp();
	const ssh = filteredSsh();
	const onlineCount = rdpServices.filter((s) => s.status?.online).length + sshDevices.filter((d) => d.online).length;
	$('#rdp-count').textContent = t('ui.rdp.summary', { total: rdpServices.length + sshDevices.length, online: onlineCount });

	// Empty states
	const noHosts = rdpServices.length === 0 && sshDevices.length === 0;
	$('#rdp-list-empty').hidden = filtered.length + ssh.length > 0;
	$('#rdp-list-empty-title').textContent = t(noHosts ? 'ui.rdp.noHosts' : 'ui.rdp.empty');
	$('#rdp-list-empty-hint').textContent = t(noHosts ? 'ui.rdp.noHostsHint' : 'ui.rdp.emptyHint');
	$('#rdp-reset-filter').hidden = noHosts;

	if (selectedRdpId !== null && !rdpServices.some((s) => String(s.id) === String(selectedRdpId)) && !selectedSsh()) selectedRdpId = null;
	if (selectedRdpId === null && filtered.length > 0) selectedRdpId = filtered[0].id;
	if (selectedRdpId === null && ssh.length > 0) selectedRdpId = sshKey(ssh[0]);

	filtered.forEach((svc) => list.appendChild(createRdpRow(svc)));
	ssh.forEach((d) => list.appendChild(createSshRow(d)));
	renderRdpDetail();
}

function createRdpRow(svc) {
	const st = rdpStatus(svc);
	const selected = String(svc.id) === String(selectedRdpId);
	const row = h('button', `row${selected ? ' sel' : ''}`);
	row.type = 'button';
	row.dataset.rdp = String(svc.id);
	if (selected) row.setAttribute('aria-current', 'true');
	row.addEventListener('click', () => {
		selectedRdpId = svc.id;
		renderRdp();
	});

	const icon = h('span', 'host-icon');
	setStaticIcon(icon, 'monitor'); // SAFE: static SVG
	icon.appendChild(h('span', `dot ${st.dot}`));
	row.appendChild(icon);

	const text = h('span', 'host-text');
	const nameLine = h('span', 'host-name-line');
	// only the name (the address as the fallback without a name)
	nameLine.appendChild(h('span', 'host-name', GCTargetLabel.rdpLabel(svc)));
	if (sessionFor(svc)) nameLine.appendChild(h('span', 'chip c-ok chip-sm', t('ui.rdp.sessionActive')));
	text.appendChild(nameLine);
	row.appendChild(text);

	row.appendChild(h('span', `chip ${st.chip}`, st.label));
	return row;
}

// ── Fernzugriff stage 3: SSH devices (design section 1: the terminal glyph, the marks SSH and tmux) ──

const sshSessionFor = (d) => termSessions.find((x) => x.deviceId === d.id && ['connecting', 'hostkey', 'ready', 'reconnecting'].includes(x.state));

function sshStatus(d) {
	if (d.maintenance) return { label: t('rdp.statusMaintenance'), chip: 'c-warn', dot: 'dot-maint' };
	if (d.online) return { label: t('rdp.statusOnline'), chip: 'c-ok', dot: 'dot-online' };
	return { label: t('rdp.statusOffline'), chip: '', dot: 'dot-offline' };
}

function createSshRow(d) {
	const st = sshStatus(d);
	const selected = sshKey(d) === String(selectedRdpId);
	const row = h('button', `row${selected ? ' sel' : ''}`);
	row.type = 'button';
	row.dataset.ssh = String(d.id);
	if (selected) row.setAttribute('aria-current', 'true');
	row.addEventListener('click', () => {
		selectedRdpId = sshKey(d);
		renderRdp();
	});
	const icon = h('span', 'host-icon');
	setStaticIcon(icon, 'terminal'); // SAFE: static SVG
	icon.appendChild(h('span', `dot ${st.dot}`));
	row.appendChild(icon);
	const text = h('span', 'host-text');
	const nameLine = h('span', 'host-name-line');
	nameLine.appendChild(h('span', 'host-name', d.name));
	if (sshLocked.has(d.id)) nameLine.appendChild(h('span', 'chip c-err chip-sm', t('remoteTerm.locked')));
	else if (!d.native) nameLine.appendChild(h('span', 'chip chip-sm', t('remoteTerm.browserOnly')));
	else if (sshSessionFor(d)) nameLine.appendChild(h('span', 'chip c-ok chip-sm', t('remoteTerm.sessionRunning')));
	else nameLine.appendChild(h('span', 'chip c-info chip-sm', t('remoteTerm.ssh')));
	text.appendChild(nameLine);
	text.appendChild(h('span', 'host-addr', d.description || (d.tags || []).join(' · ') || t('remoteTerm.ssh')));
	row.appendChild(text);
	row.appendChild(h('span', `chip ${st.chip}`, st.label));
	return row;
}

async function loadSshTmux(d) {
	if (!remoteTermApi || !d.tmux || sshLocked.has(d.id)) return;
	sshTmux.set(d.id, { loading: true });
	sshKillNote = null;
	renderRdpDetail();
	const r = await remoteTermApi.tmux(d.id).catch(() => ({ error: 'failed' }));
	if (r && r.error === 'host_key_mismatch') sshLocked.add(d.id);
	sshTmux.set(d.id, r && r.error ? { error: r.error } : { list: r });
	if (selectedSsh() && selectedSsh().id === d.id) renderRdp();
}

function sshNote(cls, title, text) {
	const note = h('div', `note ${cls}`);
	note.appendChild(h('strong', null, title));
	note.appendChild(document.createTextNode(' ' + text));
	return note;
}

function renderSshDetail(detail, d) {
	const st = sshStatus(d);
	const head = h('div', 'rdp-detail-head');
	const titleBlock = h('div', 'grow');
	titleBlock.style.minWidth = '0';
	const titleLine = h('div', 'rdp-detail-title');
	titleLine.appendChild(h('h2', 'disp rdp-detail-name', d.name));
	titleLine.appendChild(h('span', `chip ${st.chip}`, st.label));
	titleLine.appendChild(h('span', 'chip c-info', t('remoteTerm.ssh')));
	if (d.native && d.tmux) titleLine.appendChild(h('span', 'chip', t('remoteTerm.tmux')));
	if (sshLocked.has(d.id)) titleLine.appendChild(h('span', 'chip c-err', t('remoteTerm.locked')));
	titleBlock.appendChild(titleLine);
	if (d.description) {
		const desc = h('p', 'mono muted', d.description);
		desc.style.marginTop = '4px';
		titleBlock.appendChild(desc);
	}
	head.appendChild(titleBlock);
	detail.appendChild(head);

	if (!d.native) {
		detail.appendChild(h('div', 'note note-neutral', t('remoteTerm.browserHint')));
		const b = iconButton('btn btn-sec', 'external', t('remoteTerm.openBrowser'));
		b.style.alignSelf = 'flex-start';
		b.addEventListener('click', () => portal.open({ next: '/portal#plg-gatecontrol-remote' }));
		detail.appendChild(b);
		return;
	}
	if (!sshRight) { detail.appendChild(h('div', 'note note-neutral', t('remoteTerm.noRight'))); return; }
	if (d.tmux && !sshTmux.has(d.id) && !sshLocked.has(d.id)) { loadSshTmux(d); return; }

	const c = RTS.choices(d, sshTmux.get(d.id), sshLocked.has(d.id));
	if (c.kind === 'locked') {
		detail.appendChild(sshNote('note-err', t('remoteTerm.lockedTitle'), t('remoteTerm.lockedText', { name: d.name })));
		return;
	}
	if (c.notice === 'first') detail.appendChild(sshNote('note-info', t('remoteTerm.firstTitle'), t('remoteTerm.firstText')));
	if (c.notice === 'missing') detail.appendChild(sshNote('note-warn', t('remoteTerm.noTmuxTitle'), t('remoteTerm.noTmuxText')));
	if (c.notice === 'error') detail.appendChild(h('div', 'note note-neutral', t('remoteTerm.listError', { code: sshTmux.get(d.id).error })));

	const card = h('section', 'card');
	card.style.cssText = 'padding:16px;display:flex;flex-direction:column;gap:10px';
	const cardHead = h('div', 'rdp-detail-title');
	cardHead.appendChild(h('h3', 'h-sec grow', t('remoteTerm.sessionsTitle')));
	if (d.tmux) {
		const refresh = h('button', 'btn btn-ghost btn-xs', t('remoteTerm.refresh'));
		refresh.type = 'button';
		refresh.addEventListener('click', () => loadSshTmux(d));
		cardHead.appendChild(refresh);
	}
	card.appendChild(cardHead);
	if (c.kind === 'loading') {
		card.appendChild(h('p', 'muted', t('remoteTerm.loading')));
		detail.appendChild(card);
		return;
	}
	if (!sshPick.has(d.id) || !c.options.some((o) => o.key === sshPick.get(d.id))) sshPick.set(d.id, RTS.initialPick(c));
	const pick = sshPick.get(d.id);
	const k = RTS.killable((sshTmux.get(d.id) || {}).list);
	let othersShown = false;
	for (const o of c.options) {
		// the sessions that cannot be resumed (only with kill): after the resumable ones, to be ended
		if (k.kill && !othersShown && !o.key.startsWith('resume:')) {
			othersShown = true;
			for (const x of k.others) card.appendChild(sshSessionBox(d, x, null));
		}
		const btn = h('button', `opt${pick === o.key ? ' sel' : ''}`);
		btn.type = 'button';
		btn.dataset.opt = o.key;
		btn.setAttribute('aria-pressed', String(pick === o.key));
		btn.appendChild(h('span', 'radio'));
		const txt = h('span');
		const title = h('span', 'opt-title');
		let desc = '';
		if (o.key.startsWith('resume:')) {
			title.textContent = t('remoteTerm.resume', { name: o.name });
			if (o.attached > 0) title.appendChild(h('span', 'chip c-info chip-sm', t('remoteTerm.attached')));
			const m = RTS.minutesAgo(o.activity);
			desc = [t('remoteTerm.windows', { n: o.windows }), o.attached > 0 ? t('remoteTerm.attachedHint') : m == null ? '' : m === 0 ? t('remoteTerm.activeNow') : t('remoteTerm.activeAgo', { m })].filter(Boolean).join(' · ');
		} else if (o.key === 'default') {
			title.textContent = t('remoteTerm.defaultSession');
			desc = t('remoteTerm.defaultHint', { tmux: o.tmux });
		} else if (o.key === 'new') {
			title.textContent = t('remoteTerm.newSession');
			desc = t('remoteTerm.newHint');
		} else {
			title.textContent = t('remoteTerm.plain');
			desc = t('remoteTerm.plainHint');
		}
		txt.appendChild(title);
		txt.appendChild(h('span', 'opt-desc', desc));
		btn.appendChild(txt);
		btn.addEventListener('click', () => { sshPick.set(d.id, o.key); renderRdpDetail(); });
		const sess = k.kill && o.key.startsWith('resume:') ? k.sessions.find((x) => x.name === o.name) : null;
		card.appendChild(sess ? sshSessionBox(d, sess, btn) : btn);
		if (o.key === 'new' && pick === 'new') {
			if (!sshNewName.has(d.id)) sshNewName.set(d.id, o.suggestion);
			const inp = h('input', 'inp mono');
			inp.id = 'ssh-new-name';
			inp.maxLength = 32;
			inp.value = sshNewName.get(d.id);
			inp.setAttribute('aria-label', t('remoteTerm.newSession'));
			inp.classList.toggle('invalid', !RTS.validName(inp.value));
			inp.addEventListener('input', () => {
				sshNewName.set(d.id, inp.value);
				inp.classList.toggle('invalid', !RTS.validName(inp.value));
				const go = $('#ssh-connect');
				if (go) go.disabled = !RTS.validName(inp.value);
			});
			card.appendChild(inp);
		}
	}
	if (k.kill && !othersShown) for (const x of k.others) card.appendChild(sshSessionBox(d, x, null));
	if (k.showAll) {
		const all = h('button', 'btn btn-ghost btn-xs ssh-kill-all', t('remoteTerm.killAll', { n: k.detached.length }));
		all.type = 'button';
		all.id = 'ssh-kill-all';
		all.addEventListener('click', () => openSshKill(d, 'detached', null));
		card.appendChild(all);
	}
	if (c.hidden > 0 && !k.kill) card.appendChild(h('p', 'muted', t('remoteTerm.hidden', { n: c.hidden })));
	if (sshKillNote && sshKillNote.id === d.id) card.appendChild(h('div', `note ${sshKillNote.cls}`, sshKillNote.text));
	if (d.recording === 'optional') {
		const row = h('div', 'set-row');
		const lab = h('div', 'grow');
		lab.appendChild(h('div', 'set-row-title', t('remoteTerm.record')));
		lab.appendChild(h('div', 'set-row-desc', t('remoteTerm.recordHint')));
		row.appendChild(lab);
		const sw = h('button', 'sw');
		sw.type = 'button';
		sw.id = 'ssh-record';
		sw.setAttribute('role', 'switch');
		sw.setAttribute('aria-label', t('remoteTerm.record'));
		sw.appendChild(h('span'));
		setSwitch(sw, sshRecord.get(d.id) === true);
		bindSwitch(sw, (on) => sshRecord.set(d.id, on));
		row.appendChild(sw);
		card.appendChild(row);
	}
	detail.appendChild(card);

	if (sshOpenError && sshOpenError.id === d.id) detail.appendChild(h('div', 'note note-err', t(sshOpenError.files ? 'remoteTerm.filesError' : 'remoteTerm.openError', { code: sshOpenError.code })));
	const go = iconButton('btn btn-pri', 'play', t(RTS.buttonKey(c, pick)));
	go.id = 'ssh-connect';
	go.style.alignSelf = 'flex-start';
	go.disabled = pick === 'new' && !RTS.validName(sshNewName.get(d.id));
	go.addEventListener('click', async () => {
		const params = RTS.openParams(d, pick, sshNewName.get(d.id), sshRecord.get(d.id) === true);
		if (!params) return;
		go.disabled = true;
		sshOpenError = null;
		const r = await remoteTermApi.open(params).catch(() => ({ error: 'failed' }));
		if (r && r.error) {
			if (r.error === 'host_key_mismatch') sshLocked.add(d.id);
			sshOpenError = { id: d.id, code: r.error };
		}
		renderRdp();
	});
	if (!d.files) { detail.appendChild(go); return; }
	// the files alone, in a tab of the terminal window (only when GateControl, the plugin and the right offer them)
	const row = h('div');
	row.style.cssText = 'display:flex;flex-wrap:wrap;gap:10px';
	const files = iconButton('btn btn-sec', 'folder', t('remoteTerm.files'));
	files.id = 'ssh-files';
	files.addEventListener('click', async () => {
		sshOpenError = null;
		const r = await remoteTermApi.files({ deviceId: d.id, deviceName: d.name }).catch(() => ({ error: 'failed' }));
		if (!r || !r.error) return;
		sshOpenError = { id: d.id, code: r.error, files: true };
		renderRdp();
	});
	row.append(go, files);
	detail.appendChild(row);
}

// ── Fernzugriff 1.8: tmux sessions and windows to end (design section 8, T1–T4) ──

/** A session with „Beenden“ and its windows to open (T1); main is its choice, null for one that cannot be resumed. */
function sshSessionBox(d, x, main) {
	const box = h('div', 'ssh-sess');
	box.dataset.tmuxSession = x.id;
	const head = h('div', 'ssh-sess-head');
	if (!main) {
		main = h('div', 'opt ssh-sess-static');
		const txt = h('span');
		txt.appendChild(h('span', 'opt-title', x.name));
		const m = RTS.minutesAgo(x.activity);
		const desc = [t('remoteTerm.windows', { n: x.windows }), x.attached > 0 ? t('remoteTerm.attachedHint') : m == null ? '' : m === 0 ? t('remoteTerm.activeNow') : t('remoteTerm.activeAgo', { m }), t('remoteTerm.notResumable')];
		txt.appendChild(h('span', 'opt-desc', desc.filter(Boolean).join(' · ')));
		main.appendChild(txt);
	}
	head.appendChild(main);
	const acts = h('div', 'ssh-sess-acts');
	const kill = h('button', 'btn btn-danger btn-xs', t('remoteTerm.killEnd'));
	kill.type = 'button';
	kill.dataset.kill = 'session';
	kill.addEventListener('click', () => openSshKill(d, 'session', { session: x.id }));
	acts.appendChild(kill);
	const wins = Array.isArray(x.windowList) ? x.windowList : [];
	const open = !!(sshExpanded.get(d.id) && sshExpanded.get(d.id).has(x.id));
	if (wins.length) {
		const tog = h('button', 'btn btn-ghost btn-xs ssh-sess-toggle', open ? '▾' : '▸');
		tog.type = 'button';
		tog.dataset.toggle = x.id;
		tog.setAttribute('aria-expanded', String(open));
		tog.setAttribute('aria-label', t(open ? 'remoteTerm.hideWindows' : 'remoteTerm.showWindows'));
		tog.title = tog.getAttribute('aria-label');
		tog.addEventListener('click', () => {
			const set = sshExpanded.get(d.id) || new Set();
			if (set.has(x.id)) set.delete(x.id); else set.add(x.id);
			sshExpanded.set(d.id, set);
			renderRdpDetail();
		});
		acts.appendChild(tog);
	}
	head.appendChild(acts);
	box.appendChild(head);
	if (open && wins.length) {
		const ul = h('ul', 'ssh-wins');
		for (const w of wins) {
			const li = h('li', 'ssh-win');
			li.dataset.window = w.id;
			li.appendChild(h('span', 'mono ssh-win-idx', String(w.index)));
			li.appendChild(h('span', 'ssh-win-name', w.name));
			if (w.active) li.appendChild(h('span', 'chip c-ok chip-sm', t('remoteTerm.windowActive')));
			li.appendChild(h('span', 'mono muted ssh-win-cmd grow', w.command || ''));
			const close = h('button', 'btn btn-ghost btn-xs', t('remoteTerm.closeWindow'));
			close.type = 'button';
			close.dataset.kill = 'window';
			close.addEventListener('click', () => openSshKill(d, 'window', { session: x.id, window: w.id }));
			li.appendChild(close);
			ul.appendChild(li);
		}
		box.appendChild(ul);
	}
	return box;
}

/** The question before ending (T2 session, T3 window, T4 all detached ones), always asked. */
function openSshKill(d, kind, ref) {
	const dlg = RTS.killDialog(kind, (sshTmux.get(d.id) || {}).list, ref);
	if (!dlg) { loadSshTmux(d); return; }
	const tt = (pair) => t(pair[0], pair[1]);
	sshKill = { d, dlg, ticked: new Set(dlg.items ? dlg.items.map((x) => x.id) : []), busy: false };
	$('#ssh-kill-label').textContent = d.name;
	$('#ssh-kill-title').textContent = tt(dlg.title);
	$('#ssh-kill-sub').textContent = dlg.sub ? tt(dlg.sub) : '';
	$('#ssh-kill-sub').hidden = !dlg.sub;
	const body = $('#ssh-kill-body');
	body.textContent = '';
	for (const l of dlg.lines) body.appendChild(h('p', null, tt(l)));
	if (dlg.warn) {
		const warn = h('div', 'note note-err');
		warn.id = 'ssh-kill-warn';
		warn.appendChild(h('strong', null, tt(dlg.warn.title)));
		warn.appendChild(document.createTextNode(' ' + tt(dlg.warn.text)));
		body.appendChild(warn);
	}
	const ok = $('#ssh-kill-ok');
	const okText = () => {
		const pair = dlg.kind === 'detached' ? RTS.detachedOk(sshKill.ticked.size) : dlg.ok;
		ok.textContent = tt(pair);
		ok.disabled = sshKill.busy || (dlg.kind === 'detached' && sshKill.ticked.size === 0);
	};
	if (dlg.items) {
		const list = h('div', 'ssh-kill-list');
		for (const it of dlg.items) {
			const row = h('label', 'ssh-kill-item');
			const cb = h('input');
			cb.type = 'checkbox';
			cb.checked = true;
			cb.value = it.id;
			cb.addEventListener('change', () => {
				if (cb.checked) sshKill.ticked.add(it.id); else sshKill.ticked.delete(it.id);
				okText();
			});
			row.appendChild(cb);
			const txt = h('span', 'grow');
			txt.appendChild(h('span', 'opt-title', it.name));
			const m = RTS.minutesAgo(it.activity);
			txt.appendChild(h('span', 'opt-desc', [t('remoteTerm.windows', { n: it.windows }), it.cmds, m == null ? '' : m === 0 ? t('remoteTerm.activeNow') : t('remoteTerm.activeAgo', { m })].filter(Boolean).join(' · ')));
			row.appendChild(txt);
			list.appendChild(row);
		}
		body.appendChild(list);
	}
	okText();
	sshKill.okText = okText;
	$('#ssh-kill-dialog').hidden = false;
	$('#ssh-kill-cancel').focus();
}

function closeSshKill() {
	if (sshKill && sshKill.busy) return;
	sshKill = null;
	$('#ssh-kill-dialog').hidden = true;
}

async function runSshKill() {
	const k = sshKill;
	if (!k || k.busy || !remoteTermApi) return;
	const { d, dlg } = k;
	if (dlg.kind === 'detached' && !k.ticked.size) return;
	k.busy = true;
	k.okText();
	const r = await (dlg.kind === 'detached'
		? remoteTermApi.tmuxKillDetached(d.id, dlg.items.map((x) => x.id).filter((id) => k.ticked.has(id)))
		: remoteTermApi.tmuxKill(d.id, dlg.request)).catch(() => ({ error: 'failed' }));
	k.busy = false;
	closeSshKill();
	const out = RTS.killOutcome(r);
	sshKillNote = null;
	// gone or changed meanwhile: quietly the current list, nothing in red
	if (out.reload) { loadSshTmux(d); return; }
	if (out.error) {
		if (out.error === 'host_key_mismatch') sshLocked.add(d.id);
		sshKillNote = { id: d.id, cls: 'note-err', text: t('remoteTerm.killError', { code: out.error }) };
	} else {
		sshTmux.set(d.id, { list: out.list });
		if (out.skippedAttached) sshKillNote = { id: d.id, cls: 'note-neutral', text: t('remoteTerm.killSkipped', { n: out.skippedAttached }) };
	}
	if (selectedSsh() && selectedSsh().id === d.id) renderRdp();
}

if ($('#ssh-kill-dialog')) {
	$('#ssh-kill-cancel').addEventListener('click', closeSshKill);
	$('#ssh-kill-ok').addEventListener('click', runSshKill);
	$('#ssh-kill-dialog').addEventListener('mousedown', (e) => { if (e.target === $('#ssh-kill-dialog')) closeSshKill(); });
	document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('#ssh-kill-dialog').hidden) closeSshKill(); });
}

function infoCard(label, value, opts = {}) {
	const card = h('div', 'card info-card');
	card.appendChild(h('div', 'lbl', label));
	const val = h('div', `info-val${opts.mono ? ' mono' : ''}`, value);
	if (opts.color) val.style.color = opts.color;
	card.appendChild(val);
	return card;
}

let wolTimer = null;
const wolSentIds = new Set();

function renderRdpDetail() {
	const detail = $('#rdp-detail');
	detail.textContent = '';
	const dev = selectedSsh();
	if (dev) {
		$('#rdp-detail-empty').hidden = true;
		renderSshDetail(detail, dev);
		return;
	}
	const svc = rdpServices.find((s) => String(s.id) === String(selectedRdpId));
	$('#rdp-detail-empty').hidden = !!svc || (rdpServices.length === 0 && sshDevices.length === 0);
	rdpMenuOpen = false;
	if (!svc) return;
	if (!rdpLocal.has(String(svc.id))) loadRdpLocal(svc.id);

	const st = rdpStatus(svc);
	const online = !!svc.status?.online;

	// Header
	const head = h('div', 'rdp-detail-head');
	const titleBlock = h('div', 'grow');
	titleBlock.style.minWidth = '0';
	const titleLine = h('div', 'rdp-detail-title');
	// only the name, no "IP:Port" below it (the address as the fallback without a name)
	titleLine.appendChild(h('h2', 'disp rdp-detail-name', GCTargetLabel.rdpLabel(svc)));
	titleLine.appendChild(h('span', `chip ${st.chip}`, st.label));
	titleBlock.appendChild(titleLine);
	head.appendChild(titleBlock);

	if (!online && svc.wol_mac) {
		const sent = wolSentIds.has(svc.id);
		const wolBtn = iconButton('btn btn-sec', 'wol', sent ? t('rdp.wolSent') : t('ui.rdp.wake'));
		wolBtn.disabled = sent;
		wolBtn.title = svc.wol_mac;
		wolBtn.addEventListener('click', () => {
			rdp.wol(svc.id);
			wolSentIds.add(svc.id);
			renderRdpDetail();
			clearTimeout(wolTimer);
			wolTimer = setTimeout(() => { wolSentIds.delete(svc.id); renderRdpDetail(); }, 5000);
		});
		head.appendChild(wolBtn);
	}

	// a running session in the GateControl window: "Fenster anzeigen" brings it to the front
	const sess = sessionFor(svc);
	if (sess && sess.via === 'window') {
		const showBtn = h('button', 'btn btn-sec', t('rdpWindow.showWindow'));
		showBtn.type = 'button';
		showBtn.id = 'rdp-show-window';
		showBtn.addEventListener('click', () => rdp.focus(svc.id));
		head.appendChild(showBtn);
	}

	// "Verbinden" opens as set (GateControl window by default); the arrow offers both ways
	const split = h('span', 'rdp-split');
	const connectBtn = iconButton('btn btn-pri', 'play', t('rdp.connect'));
	connectBtn.id = 'rdp-connect';
	connectBtn.disabled = !online && !svc.maintenance_active;
	connectBtn.addEventListener('click', () => startRdpConnect(svc));
	const moreBtn = h('button', 'btn btn-pri rdp-split-more');
	moreBtn.type = 'button';
	moreBtn.id = 'rdp-connect-more';
	moreBtn.disabled = connectBtn.disabled;
	moreBtn.setAttribute('aria-label', t('rdpWindow.moreWays'));
	moreBtn.setAttribute('aria-haspopup', 'menu');
	moreBtn.setAttribute('aria-expanded', 'false');
	setStaticIcon(moreBtn, 'caret'); // SAFE: static SVG
	split.append(connectBtn, moreBtn);
	head.appendChild(split);
	detail.appendChild(head);
	const menu = rdpConnectMenu(svc, moreBtn);
	detail.appendChild(menu);
	moreBtn.addEventListener('click', (e) => { e.stopPropagation(); toggleRdpMenu(menu, moreBtn, !rdpMenuOpen); });

	// Hints
	if (!online && !svc.maintenance_active && !svc.wol_mac) {
		detail.appendChild(h('div', 'note note-neutral', t('ui.rdp.offlineHint')));
	}
	if (svc.maintenance_active) {
		const note = h('div', 'note note-warn');
		note.appendChild(h('strong', null, `${t('rdp.maintenance')}: ${t('rdp.maintenanceActive')}`));
		if (svc.maintenance_window) note.appendChild(document.createTextNode(` · ${svc.maintenance_window}`));
		detail.appendChild(note);
	}

	// Info grid
	const grid = h('div', 'info-grid');
	grid.appendChild(infoCard(t('rdp.access'), svc.access_type === 'external' ? t('rdp.accessExternal') : t('rdp.accessInternalOnly')));
	const credText = svc.credential_mode === 'full' ? t('rdp.credentialsFull')
		: svc.credential_mode === 'user_only' ? t('rdp.credentialsUserOnly') : t('rdp.credentialsNone');
	grid.appendChild(infoCard(t('rdp.credentials'), credText));
	grid.appendChild(infoCard(t('rdp.resolution'), svc.resolution || t('rdp.resolutionFullscreen')));
	grid.appendChild(infoCard('NLA', svc.nla ? t('rdp.nlaEnforced') : t('rdp.nlaOptional')));
	grid.appendChild(infoCard('Domain', svc.domain || '—', { mono: true }));
	if (svc.redirects) grid.appendChild(infoCard(t('rdp.redirects'), String(svc.redirects)));
	if (svc.timeout_minutes) grid.appendChild(infoCard(t('rdp.timeout'), t('rdp.timeoutMin', { minutes: svc.timeout_minutes })));
	if (svc.maintenance_window && !svc.maintenance_active) grid.appendChild(infoCard(t('rdp.maintenance'), svc.maintenance_window));
	if (!online && svc.wol_mac) grid.appendChild(infoCard('Wake-on-LAN', svc.wol_mac, { mono: true }));
	detail.appendChild(grid);

	// „Auf diesem PC“: the local choice of this host (only restricts what the server permits)
	detail.appendChild(rdpLocalCard(svc));

	// Tags
	const tags = parseTags(svc.tags);
	if (tags.length > 0) {
		const row = h('div', 'tags');
		tags.forEach((tg) => row.appendChild(h('span', 'chip', tg)));
		detail.appendChild(row);
	}

	// Notes
	if (svc.notes) {
		const card = h('div', 'card');
		card.style.cssText = 'padding:16px;display:flex;flex-direction:column;gap:6px';
		card.appendChild(h('div', 'lbl', t('rdp.notes')));
		const p = h('p', 'muted', svc.notes);
		p.style.whiteSpace = 'pre-wrap';
		card.appendChild(p);
		detail.appendChild(card);
	}
}

// ── Remotedesktop: "Verbinden" menu and „Auf diesem PC“ ──
/** The way "Verbinden" opens this host now (the click without the menu). */
function rdpDefaultMode(svc) {
	return GCRdpLocal.openMode({ local: rdpLocal.get(String(svc.id)), global: rdpOpenIn, route: svc, hostAvailable: rdpHostAvailable }).mode;
}

function rdpConnectMenu(svc, anchor) {
	const menu = h('div', 'rdp-menu');
	menu.id = 'rdp-connect-menu';
	menu.setAttribute('role', 'menu');
	menu.hidden = true;
	const def = rdpDefaultMode(svc);
	const remoteApp = GCRdpLocal.allowed(svc).remoteApp;
	const item = (via, icon, title, sub, disabled) => {
		const b = h('button', `rdp-menu-item${via === def ? ' hl' : ''}`);
		b.type = 'button';
		b.setAttribute('role', 'menuitem');
		b.dataset.via = via;
		b.disabled = !!disabled;
		const ic = h('span', 'rdp-menu-ic');
		setStaticIcon(ic, icon); // SAFE: static SVG
		const text = h('span', 'rdp-menu-text');
		text.append(h('b', null, title), h('small', null, sub));
		b.append(ic, text);
		b.addEventListener('click', () => { toggleRdpMenu(menu, anchor, false); startRdpConnect(svc, { via }); });
		return b;
	};
	const windowSub = !rdpHostAvailable ? t('rdpWindow.unavailable')
		: remoteApp ? t('rdpWindow.local.remoteApp')
			: `${t('rdpWindow.menuWindowSub')}${def === 'window' ? `, ${t('rdpWindow.menuStandard')}` : ''}`;
	menu.append(
		item('window', 'monitor', t('rdpWindow.menuWindow'), windowSub, !rdpHostAvailable || remoteApp),
		item('mstsc', 'external', t('rdpWindow.menuMstsc'), `${t('rdpWindow.menuMstscSub')}${def === 'mstsc' ? ` ${t('rdpWindow.menuStandard')}.` : ''}`, false),
	);
	menu.addEventListener('keydown', (e) => { if (e.key === 'Escape') { toggleRdpMenu(menu, anchor, false); anchor.focus(); } });
	return menu;
}

function toggleRdpMenu(menu, anchor, open) {
	rdpMenuOpen = !!open;
	menu.hidden = !open;
	anchor.setAttribute('aria-expanded', open ? 'true' : 'false');
	if (open) {
		const col = menu.offsetParent || menu.parentElement;
		const a = anchor.getBoundingClientRect();
		const c = col.getBoundingClientRect();
		menu.style.top = `${a.bottom - c.top + col.scrollTop + 6}px`;
		menu.style.right = `${Math.max(8, c.right - a.right)}px`;
		const first = menu.querySelector('button:not([disabled])');
		if (first) first.focus();
	}
}

document.addEventListener('click', (e) => {
	if (!rdpMenuOpen) return;
	const menu = $('#rdp-connect-menu');
	if (menu && !menu.contains(e.target)) toggleRdpMenu(menu, $('#rdp-connect-more'), false);
});

/** One row of the card: title, description (or the lock), control. */
function rdpSetRow(key, title, desc, control, lockedText) {
	const row = h('div', 'set-row');
	row.dataset.local = key;
	const text = h('div', 'grow');
	text.appendChild(h('div', 'set-row-title', title));
	const d = h('div', 'set-row-desc');
	if (lockedText) {
		const lock = h('span', 'rdp-lock');
		const ic = h('span');
		ic.style.display = 'contents';
		setStaticIcon(ic, 'lock'); // SAFE: static SVG
		lock.append(ic, h('span', null, lockedText));
		d.appendChild(lock);
	} else if (desc) {
		d.textContent = desc;
	}
	text.appendChild(d);
	row.append(text, control);
	return row;
}

function rdpSeg(key, options, value, disabledValues, onPick) {
	const seg = h('div', 'seg sm');
	seg.dataset.seg = key;
	for (const [v, label] of options) {
		const b = h('button', v === value ? 'on' : '', label);
		b.type = 'button';
		b.dataset.v = v;
		b.setAttribute('aria-pressed', v === value ? 'true' : 'false');
		if (disabledValues.includes(v)) { b.disabled = true; b.title = t('rdpWindow.local.locked'); }
		seg.appendChild(b);
	}
	bindSeg(seg, 'v', onPick);
	return seg;
}

function rdpSelect(key, options, value, disabledValues, onPick) {
	const sel = h('select', 'inp rdp-select');
	sel.dataset.select = key;
	for (const [v, label] of options) {
		const o = h('option', null, label);
		o.value = v;
		if (disabledValues.includes(v)) o.disabled = true;
		sel.appendChild(o);
	}
	sel.value = value;
	sel.addEventListener('change', () => onPick(sel.value));
	return sel;
}

function rdpLocalCard(svc) {
	const card = h('section', 'card rdp-local');
	card.id = 'rdp-local';
	const id = String(svc.id);
	const allow = GCRdpLocal.allowed(svc);
	const local = rdpLocal.get(id) || {};
	const eff = GCRdpLocal.effective(svc, local);
	const save = async (patch) => {
		const next = await rdp.localSet(svc.id, patch).catch(() => null);
		if (next) rdpLocal.set(id, next);
		renderRdpDetail();
	};

	const head = h('div', 'rdp-local-head');
	head.append(h('h3', 'h-sec grow', t('rdpWindow.local.title')), h('span', 'hint', t('rdpWindow.local.hint')));
	card.appendChild(head);

	const openVal = local.open || 'default';
	card.appendChild(rdpSetRow('open', t('rdpWindow.local.open'), allow.remoteApp ? t('rdpWindow.local.remoteApp') : t('rdpWindow.local.openDesc'),
		rdpSeg('open', [['default', t('rdpWindow.local.openDefault')], ['window', t('rdpWindow.local.openWindow')], ['mstsc', t('rdpWindow.local.openMstsc')]],
			openVal, rdpHostAvailable && !allow.remoteApp ? [] : ['window'], (v) => save({ open: v === 'default' ? null : v }))));

	card.appendChild(rdpSetRow('display', t('rdpWindow.local.display'), t('rdpWindow.local.displayDesc'),
		rdpSeg('display', [['window', t('rdpWindow.local.displayWindow')], ['fullscreen', t('rdpWindow.local.displayFull')], ['multimon', t('rdpWindow.local.displayAll')]],
			eff.display.mode, allow.multimon ? [] : ['multimon'], (v) => save({ display: v }))));

	const w = Number.isInteger(svc.resolution_width) && svc.resolution_width >= 200 ? svc.resolution_width : 1920;
	const hh = Number.isInteger(svc.resolution_height) && svc.resolution_height >= 200 ? svc.resolution_height : 1080;
	card.appendChild(rdpSetRow('resolution', t('rdpWindow.local.resolution'), t('rdpWindow.local.resolutionDesc'),
		rdpSelect('resolution', [['server', t('rdpWindow.local.resServer')], ['dynamic', t('rdpWindow.local.resDynamic')], ['fixed', t('rdpWindow.local.resFixed', { w, h: hh })]],
			local.resolution || 'server', [], (v) => save({ resolution: v === 'server' ? null : v }))));

	card.appendChild(rdpSetRow('keyboard', t('rdpWindow.local.keyboard'), t('rdpWindow.local.keyboardDesc'),
		rdpSeg('keyboard', [['fullscreen', t('rdpWindow.local.kbFull')], ['always', t('rdpWindow.local.kbAlways')], ['never', t('rdpWindow.local.kbNever')]],
			eff.keyboard, [], (v) => save({ keyboard: v === 'fullscreen' ? null : v }))));

	const sw = (key, on, enabled, label, onChange) => {
		const b = h('button', 'sw');
		b.type = 'button';
		b.setAttribute('role', 'switch');
		b.setAttribute('aria-label', label);
		b.dataset.switch = key;
		setSwitch(b, on);
		b.disabled = !enabled;
		bindSwitch(b, onChange);
		b.appendChild(h('span'));
		return b;
	};
	card.appendChild(rdpSetRow('clipboard', t('rdpWindow.local.clipboard'), t('rdpWindow.local.clipboardDesc'),
		sw('clipboard', eff.redirect.clipboard, allow.clipboard, t('rdpWindow.local.clipboard'), (on) => save({ clipboard: on ? null : false })),
		allow.clipboard ? null : t('rdpWindow.local.locked')));
	card.appendChild(rdpSetRow('drives', t('rdpWindow.local.drives'), t('rdpWindow.local.drivesDesc'),
		sw('drives', eff.redirect.drives, allow.drives, t('rdpWindow.local.drives'), (on) => save({ drives: on ? null : false })),
		allow.drives ? null : t('rdpWindow.local.locked')));

	const audioOpts = [['local', t('rdpWindow.local.audioLocal')], ['remote', t('rdpWindow.local.audioRemote')], ['off', t('rdpWindow.local.audioOff')]];
	card.appendChild(rdpSetRow('audio', t('rdpWindow.local.audio'), t('rdpWindow.local.audioDesc'),
		rdpSelect('audio', audioOpts, eff.redirect.audio, GCRdpLocal.AUDIO.filter((a) => !allow.audio.includes(a)), (v) => save({ audio: v === allow.audio[0] ? null : v }))));

	card.appendChild(h('p', 'hint rdp-local-foot', t('rdpWindow.local.windowOnly')));
	return card;
}

/** The local choice of the selected host (once per selection; changes come back from localSet). */
async function loadRdpLocal(routeId) {
	const id = String(routeId);
	if (rdpLocal.has(id)) return;
	try {
		const r = await rdp.localGet(routeId);
		rdpLocal.set(id, (r && r.local) || {});
		if (r && typeof r.hostAvailable === 'boolean') rdpHostAvailable = r.hostAvailable;
	} catch { rdpLocal.set(id, {}); }
	if (String(selectedRdpId) === id) renderRdpDetail();
}

function sessionName(s) {
	const svc = rdpServices.find((x) => String(x.id) === String(s.routeId));
	return GCTargetLabel.sessionLabel(s, svc);
}

function sessionMinutes(s) {
	return Math.max(0, Math.floor((Date.now() - s.startedAt) / 60000));
}

function renderSessions() {
	// Sidebar
	const side = $('#side-sessions');
	const sideList = $('#side-sessions-list');
	sideList.textContent = '';
	const sshLive = termSessions.filter((x) => ['connecting', 'hostkey', 'ready', 'reconnecting'].includes(x.state));
	side.hidden = rdpSessions.length === 0 && sshLive.length === 0;
	// stage 3: the SSH sessions of the terminal window — a click brings that tab to the front
	sshLive.forEach((x) => {
		const btn = h('button', 'nav side-session');
		btn.type = 'button';
		btn.dataset.term = x.id;
		btn.appendChild(h('span', x.recording ? 'dot dot-rec' : 'dot'));
		const text = h('span', 'side-session-text');
		text.appendChild(h('span', 'side-session-name', x.deviceName));
		text.appendChild(h('span', 'side-session-sub', x.tmux ? `SSH · tmux: ${x.tmux}` : 'SSH'));
		btn.appendChild(text);
		btn.addEventListener('click', () => remoteTermApi && remoteTermApi.focus(x.id));
		sideList.appendChild(btn);
	});
	rdpSessions.forEach((s) => {
		const btn = h('button', 'nav side-session');
		btn.type = 'button';
		btn.appendChild(h('span', 'dot'));
		const text = h('span', 'side-session-text');
		text.appendChild(h('span', 'side-session-name', sessionName(s)));
		const sub = t('ui.rdp.runningFor', { minutes: sessionMinutes(s) });
		text.appendChild(h('span', 'side-session-sub', s.via === 'window' ? `${sub} · ${t('rdpWindow.inWindow')}` : sub));
		btn.appendChild(text);
		btn.addEventListener('click', () => {
			selectedRdpId = s.routeId;
			navigateTo('rdp');
			renderRdp();
			// a session in the GateControl window: its window to the front as well
			if (s.via === 'window') rdp.focus(s.routeId);
		});
		sideList.appendChild(btn);
	});

	// RDP page card
	const card = $('#rdp-sessions-card');
	const list = $('#rdp-sessions-list');
	list.textContent = '';
	card.hidden = rdpSessions.length === 0;
	rdpSessions.forEach((s) => {
		const row = h('div', 'sess-row');
		row.appendChild(h('span', 'dot'));
		row.appendChild(h('span', null, sessionName(s))).style.fontWeight = '600';
		row.appendChild(h('span', 'muted grow', t('ui.rdp.runningFor', { minutes: sessionMinutes(s) })));
		if (s.via === 'window') {
			const showBtn = h('button', 'btn btn-ghost btn-xs', t('rdpWindow.showWindow'));
			showBtn.type = 'button';
			showBtn.addEventListener('click', () => rdp.focus(s.routeId));
			row.appendChild(showBtn);
		}
		const endBtn = h('button', 'btn btn-ghost btn-xs', t('ui.rdp.endSession'));
		endBtn.type = 'button';
		endBtn.dataset.del = 'rdp-sessions';
		endBtn.dataset.delId = String(s.routeId);
		endBtn.addEventListener('click', async () => {
			await rdp.disconnect(s.routeId);
			loadRdpSessions().then(renderRdp);
		});
		row.appendChild(endBtn);
		list.appendChild(row);
	});
}

if (remoteTermApi) {
	remoteTermApi.onSessions((list) => {
		termSessions = Array.isArray(list) ? list : [];
		renderSessions();
		if (currentPage === 'rdp') renderRdp();
	});
}

// Keep "running for" labels fresh
setInterval(() => { if (rdpSessions.length) renderSessions(); }, 30000);

// Filters
$('#rdp-filter-input').addEventListener('input', () => renderRdp());
bindSeg($('#rdp-filter-seg'), 'filter', (f) => {
	rdpFilter = f;
	renderRdp();
});
$('#rdp-reset-filter').addEventListener('click', () => {
	rdpFilter = 'all';
	$('#rdp-filter-input').value = '';
	selectSeg($('#rdp-filter-seg'), 'filter', 'all');
	renderRdp();
});

// ── RDP dialog ──────────────────────────────────────────
function showRdpView(view) {
	const dialog = $('#rdp-dialog');
	$$('.dlg-view').forEach((v) => v.classList.remove('active'));
	if (!view) {
		dialog.hidden = true;
		return;
	}
	const target = $(`#rdp-view-${view}`);
	if (target) target.classList.add('active');
	dialog.hidden = false;
}

function closeRdpDialog() { rdpSavedOpts = null; showRdpView(null); }

document.addEventListener('keydown', (e) => {
	if (e.key === 'Escape' && !$('#rdp-dialog').hidden) closeRdpDialog();
});

async function startRdpConnect(svc, opts = {}) {
	currentRdpRoute = svc;
	// the expected way (the main process confirms or changes it with progress step 'mode')
	rdpConnectMode = GCRdpLocal.openMode({ via: opts.via, local: rdpLocal.get(String(svc.id)), global: rdpOpenIn, route: svc, hostAvailable: rdpHostAvailable }).mode;
	rdpConnectVia = opts.via || null;

	// Show progress view BEFORE starting connect
	showConnectingProgress(svc);

	try {
		const result = await rdp.connect(svc.id, opts);

		if (result && result.needsPassword) {
			showPasswordPrompt(svc);
			return;
		}

		if (result && result.savedCredential) {
			showSavedPrompt(svc, result.savedCredential, opts);
			return;
		}

		if (result && result.maintenanceWarning) {
			showMaintenanceWarning(svc, result.maintenanceWindow);
			return;
		}

		// Connection started successfully — progress updates come via IPC events
		if (result && result.focused) {
			closeRdpDialog(); // its window was already open: brought to the front
			return;
		}
		if (result && result.success !== false) {
			$('#rdp-connecting-status').textContent = result.via === 'window' ? t('rdpWindow.progress.opened') : t('rdp.connectionActive');
		} else if (result && result.error) {
			setConnectingChip('error');
			$('#rdp-connecting-status').textContent = result.error;
		}
	} catch (err) {
		setConnectingChip('error');
		$('#rdp-connecting-status').textContent = err.message || t('rdp.connectionError');
	}
}

// ── Password Prompt ─────────────────────────────────────
function showPasswordPrompt(svc) {
	$('#rdp-password-title').textContent = GCTargetLabel.rdpLabel(svc);
	const username = svc.username || '';
	const domain = svc.domain || 'WORKGROUP';
	$('#rdp-password-user').textContent = t('rdp.user', { user: `${domain}\\${username}` });
	$('#rdp-password-input').value = '';
	showRdpView('password');
	$('#rdp-password-input').focus();
}

$('#rdp-password-cancel').addEventListener('click', closeRdpDialog);

$('#rdp-password-submit').addEventListener('click', () => {
	const password = $('#rdp-password-input').value;
	if (!password || !currentRdpRoute) return;
	startRdpConnect(currentRdpRoute, { password, ...(rdpConnectVia ? { via: rdpConnectVia } : {}) });
});

$('#rdp-password-input').addEventListener('keydown', (e) => {
	if (e.key === 'Enter') $('#rdp-password-submit').click();
});

// ── A password is saved in Windows already: which one? ───
let rdpSavedOpts = null;
function showSavedPrompt(svc, saved, opts) {
	rdpSavedOpts = { ...opts, seen: saved.seen };
	const users = (saved.users || []).map((u) => u || '–').join(', ');
	const ours = saved.typed ? t('rdp.savedTyped') : t('rdp.savedReplace');
	const where = saved.gateway ? 'Gateway' : saved.shared ? 'Shared' : '';
	$('#rdp-saved-title').textContent = GCTargetLabel.rdpLabel(svc);
	$('#rdp-saved-text').textContent = t(`rdp.saved${where || 'Text'}`, { user: users });
	$('#rdp-saved-note').textContent = t(`rdp.savedNote${where}`, { choice: ours, user: saved.ours || '–' });
	$('#rdp-saved-replace').textContent = ours;
	showRdpView('saved');
	$('#rdp-saved-keep').focus();
}
function answerSaved(saved) {
	const opts = rdpSavedOpts;
	rdpSavedOpts = null; // may hold the password typed a moment ago
	if (opts && currentRdpRoute) startRdpConnect(currentRdpRoute, { ...opts, saved });
}
$('#rdp-saved-keep').addEventListener('click', () => answerSaved('keep'));
$('#rdp-saved-replace').addEventListener('click', () => answerSaved('replace'));
$('#rdp-saved-cancel').addEventListener('click', closeRdpDialog);

// ── Maintenance Warning ─────────────────────────────────
function showMaintenanceWarning(svc, windowText) {
	$('#rdp-maintenance-title').textContent = GCTargetLabel.rdpLabel(svc);
	$('#rdp-maintenance-window').textContent = windowText
		? t('rdp.scheduledMaintenance', { window: windowText })
		: t('rdp.outsideMaintenanceConnect');
	showRdpView('maintenance');
}

$('#rdp-maintenance-cancel').addEventListener('click', closeRdpDialog);

$('#rdp-maintenance-force').addEventListener('click', () => {
	if (!currentRdpRoute) return;
	startRdpConnect(currentRdpRoute, { forceMaintenanceBypass: true, ...(rdpConnectVia ? { via: rdpConnectVia } : {}) });
});

// ── Connecting Progress ─────────────────────────────────
function getProgressSteps(mode = rdpConnectMode) {
	const first = [
		{ id: 'vpn-check',   label: t('rdpProgress.vpnCheck') },
		{ id: 'tcp-check',   label: t('rdpProgress.tcpCheck') },
		{ id: 'credentials', label: t('rdpProgress.credentials') },
	];
	if (mode === 'window') return [...first, { id: 'window', label: t('rdpWindow.progress.window') }];
	return [
		...first,
		{ id: 'rdp-file',    label: t('rdpProgress.rdpFile') },
		{ id: 'mstsc',       label: t('rdpProgress.mstsc') },
	];
}

/** The way of this connect became known (or changed: fallback): the steps after the credentials follow it. */
function setProgressMode(mode) {
	if (mode === rdpConnectMode) return;
	rdpConnectMode = mode;
	const stepsContainer = $('#rdp-progress-steps');
	const kept = new Map();
	stepsContainer.querySelectorAll('li.step').forEach((li) => kept.set(li.id, li.className));
	renderProgressSteps();
	stepsContainer.querySelectorAll('li.step').forEach((li) => { if (kept.has(li.id)) li.className = kept.get(li.id); });
}

function setConnectingChip(kind) {
	const chip = $('#rdp-connecting-chip');
	chip.classList.remove('c-warn', 'c-ok', 'c-err');
	if (kind === 'done') { chip.classList.add('c-ok'); chip.textContent = t('status.connected'); }
	else if (kind === 'error') { chip.classList.add('c-err'); chip.textContent = t('rdp.connectionError'); }
	else { chip.classList.add('c-warn'); chip.textContent = t('rdp.connecting'); }
}

function showConnectingProgress(svc) {
	$('#rdp-connecting-title').textContent = GCTargetLabel.rdpLabel(svc);
	$('#rdp-connecting-status').textContent = t('rdp.connectionEstablishing');
	setConnectingChip('running');

	renderProgressSteps();
	showRdpView('connecting');
}

function renderProgressSteps() {
	const stepsContainer = $('#rdp-progress-steps');
	stepsContainer.textContent = '';

	getProgressSteps().forEach((step) => {
		const stepEl = h('li', 'step');
		stepEl.id = `rdp-step-${step.id}`;
		const icon = h('span', 'step-icon');
		setStaticIcon(icon, 'stepIcons'); // SAFE: static SVG
		stepEl.appendChild(icon);
		stepEl.appendChild(h('span', null, step.label));
		stepsContainer.appendChild(stepEl);
	});
}

function updateProgressStep(stepId, status) {
	const stepEl = $(`#rdp-step-${stepId}`);
	if (!stepEl) return;
	stepEl.classList.remove('done', 'active', 'error');
	if (status === 'done') stepEl.classList.add('done');
	else if (status === 'active') stepEl.classList.add('active');
	else if (status === 'error') {
		stepEl.classList.add('error');
		setConnectingChip('error');
	}
}

$('#rdp-connecting-back').addEventListener('click', closeRdpDialog);

// ══════════════════════════════════════════════════════════
//  IPC EVENT BINDINGS (RDP)
// ══════════════════════════════════════════════════════════
rdp.onProgress((data) => {
	if (data.step === 'mode') {
		setProgressMode(data.status === 'window' ? 'window' : 'mstsc');
		return;
	}
	if (data.step && data.status) {
		// Treat 'skip', 'fallback' as done
		const normalizedStatus = ['skip', 'fallback'].includes(data.status) ? 'done' : data.status;
		updateProgressStep(data.step, normalizedStatus);

		const statusMessages = {
			'vpn-check': t('rdpProgress.vpnCheckActive'),
			'tcp-check': t('rdpProgress.tcpCheckActive'),
			'credentials': t('rdpProgress.credentialsActive'),
			'rdp-file': t('rdpProgress.rdpFileActive'),
			'mstsc': t('rdpProgress.mstscActive'),
			'cmdkey': t('rdpProgress.cmdkeyActive'),
			'window': t('rdpWindow.progress.windowActive'),
		};
		if (data.status === 'active' && statusMessages[data.step]) {
			$('#rdp-connecting-status').textContent = statusMessages[data.step];
		}
		if (data.status === 'done' && data.step === 'mstsc') {
			$('#rdp-connecting-status').textContent = t('rdp.connectionActive');
			setConnectingChip('done');
			$('#rdp-connecting-back').textContent = t('ui.rdp.done');
		}
		if (data.status === 'done' && data.step === 'window') {
			// the window shows the rest (connecting, signing in): this dialog closes
			$('#rdp-connecting-status').textContent = t('rdpWindow.progress.opened');
			setConnectingChip('done');
			$('#rdp-connecting-back').textContent = t('ui.rdp.done');
			setTimeout(() => { if ($('#rdp-view-connecting').classList.contains('active')) closeRdpDialog(); }, 900);
		}
	}
	if (data.message) {
		$('#rdp-connecting-status').textContent = data.message;
	}
});

rdp.onSessionStart(() => {
	loadRdpSessions().then(renderRdp);
});

rdp.onSessionEnd(() => {
	loadRdpSessions().then(renderRdp);
	// If the progress dialog is still open, close it
	if ($('#rdp-view-connecting').classList.contains('active')) closeRdpDialog();
});

rdp.onSessionError((data) => {
	if (data.step) updateProgressStep(data.step, 'error');
	setConnectingChip('error');
	const msg = data.message || data.error;
	if (msg) $('#rdp-connecting-status').textContent = msg;
});

// Opened with Windows-Remotedesktop instead of the window (host did not start, RemoteApp, not available here)
rdp.onNotice((data) => {
	const key = { 'host-failed': 'hostFailed', remoteapp: 'remoteapp', 'host-missing': 'hostMissing' }[data && data.kind];
	if (key) showToast(t(`rdpWindow.notice.${key}`), 'info', 7000);
});

// A button of the window's error view: "Erneut verbinden" / "Mit Windows-Remotedesktop öffnen"
rdp.onRequestConnect((data) => {
	const svc = rdpServices.find((x) => String(x.id) === String(data && data.routeId));
	if (!svc) return;
	startRdpConnect(svc, { via: data.via === 'mstsc' ? 'mstsc' : 'window' });
});

// Settings → Anwendung: „Remotedesktop öffnen in“
function renderOpenIn() {
	selectSeg($('#rdp-openin-seg'), 'open-in', rdpHostAvailable ? rdpOpenIn : 'mstsc');
	const winBtn = $('#rdp-openin-seg [data-open-in="window"]');
	if (winBtn) winBtn.disabled = !rdpHostAvailable;
	$('#rdp-openin-desc').textContent = rdpHostAvailable ? t('rdpWindow.settings.openInDesc') : t('rdpWindow.settings.openInUnavailable');
}
bindSeg($('#rdp-openin-seg'), 'open-in', async (mode) => {
	rdpOpenIn = await rdp.openInSet(mode).catch(() => rdpOpenIn);
	renderOpenIn();
	if (currentPage === 'rdp') renderRdpDetail();
});
rdp.openInGet().then((r) => {
	if (!r) return;
	rdpOpenIn = r.openIn === 'mstsc' ? 'mstsc' : 'window';
	rdpHostAvailable = r.hostAvailable !== false;
	renderOpenIn();
}).catch(() => {});

rdp.onServicesUpdate((data) => {
	rdpServices = data || [];
	renderRdp();
});

// Badge on start-up (without starting the status polling)
rdp.list().then((list) => { rdpServices = list || []; renderRdp(); }).catch(() => {});
loadRdpSessions();

// ══════════════════════════════════════════════════════════
//  SETTINGS
// ══════════════════════════════════════════════════════════
function showSettingsTab(tab) {
	$$('#settings-tabs [data-tab]').forEach((b) => {
		const on = b.dataset.tab === tab;
		b.classList.toggle('on', on);
		if (on) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
	});
	$$('.set-tab').forEach((p) => p.classList.toggle('active', p.id === `set-${tab}`));
}

$$('#settings-tabs [data-tab]').forEach((b) => b.addEventListener('click', () => showSettingsTab(b.dataset.tab)));

// Load settings
config.getAll().then((cfg) => {
	if (!cfg) return;
	serverUrl = cfg.server?.url || '';
	el.serverUrl.value = serverUrl;
	el.apiKey.value = cfg.server?.apiKey || '';
	setSwitch(el.optAutostart, autostartAvailable && (cfg.app?.startWithWindows ?? true));
	setSwitch(el.optMinimized, cfg.app?.startMinimized ?? true);
	applyTheme(cfg.app?.theme || 'dark');
	setSwitch(el.optAutoconnect, cfg.tunnel?.autoConnect ?? true);
	el.optCheckInterval.value = cfg.app?.checkInterval ?? 30;
	el.optPollInterval.value = cfg.app?.configPollInterval ?? 300;
	splitSaved = {
		enabled: cfg.tunnel?.splitTunnel ?? false,
		routes: parseRoutes(cfg.tunnel?.splitRoutes || ''),
	};
	splitDraft = { enabled: splitSaved.enabled, routes: [...splitSaved.routes] };
	renderSplit();
	updateUI();

	// First start: nothing configured yet → open the setup assistant
	if (!cfg.server?.url && !cfg.tunnel?.configPath) navigateTo('setup');
});

// API-Key toggle
$('#toggle-api-key').addEventListener('click', () => {
	const input = el.apiKey;
	input.type = input.type === 'password' ? 'text' : 'password';
});

function showStatus(target, message, type) {
	target.hidden = false;
	target.textContent = message;
	target.className = `field-status ${type}`;
	if (type === 'success') {
		setTimeout(() => { target.hidden = true; }, 5000);
	}
}

function showServerStatus(message, type) {
	showStatus(el.serverStatus, message, type);
}

// Server test
$('#btn-test-server').addEventListener('click', async () => {
	showServerStatus(t('server.testInProgress'), 'info');
	const url = el.serverUrl.value.trim();
	const key = el.apiKey.value.trim();
	if (!url || !key) {
		showServerStatus(t('server.urlAndKeyRequired'), 'error');
		return;
	}
	const result = await server.test({ url, apiKey: key });
	if (result.success) {
		showServerStatus(t('server.testSuccess'), 'success');
	} else {
		showServerStatus(t('server.testError', { error: result.error }), 'error');
	}
});

// Server save
$('#btn-save-server').addEventListener('click', async () => {
	const url = el.serverUrl.value.trim();
	const key = el.apiKey.value.trim();
	if (!url || !key) {
		showServerStatus(t('server.urlAndKeyRequired'), 'error');
		return;
	}
	showServerStatus(t('server.registering'), 'info');
	const result = await server.setup({ url, apiKey: key });
	if (result.success) {
		serverUrl = url;
		showServerStatus(t(result.enrolled ? 'server.enrolled' : 'server.registered', { peerId: result.peerId }), 'success');
		reloadServerFields();
	} else if (result.cancelled) {
		el.serverStatus.hidden = true;
	} else {
		showServerStatus(t('server.testError', { error: result.error }), 'error');
	}
});

/** A setup code is swapped for an API key by the core; show what was stored. */
function reloadServerFields() {
	config.getAll().then((cfg) => {
		if (!cfg) return;
		serverUrl = cfg.server?.url || serverUrl;
		el.serverUrl.value = serverUrl;
		el.apiKey.value = cfg.server?.apiKey || '';
		updateUI();
	}).catch(() => {});
}

$('#btn-open-setup').addEventListener('click', () => navigateTo('setup'));

// App settings
bindSwitch(el.optAutostart, (on) => {
	autostart.set(on);
	config.set('app.startWithWindows', on);
});

bindSwitch(el.optMinimized, (on) => {
	config.set('app.startMinimized', on);
});

bindSwitch(el.optAutoconnect, (on) => {
	config.set('tunnel.autoConnect', on);
});

el.optCheckInterval.addEventListener('change', (e) => {
	const val = Math.max(5, Math.min(300, parseInt(e.target.value, 10) || 30));
	e.target.value = val;
	config.set('app.checkInterval', val);
});

el.optPollInterval.addEventListener('change', (e) => {
	const val = Math.max(30, Math.min(3600, parseInt(e.target.value, 10) || 300));
	e.target.value = val;
	config.set('app.configPollInterval', val);
});

// ── Split-Tunneling ─────────────────────────────────────
function parseRoutes(text) {
	return String(text || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
}

function routeKind(value) {
	if (/^[\d.]+\/\d+$/.test(value) || /^[0-9a-f:]+\/\d+$/i.test(value)) return t('ui.split.kindSubnet');
	if (/^[\d.]+$/.test(value) || /^[0-9a-f:]+$/i.test(value)) return t('ui.split.kindIp');
	return t('ui.split.kindDomain');
}

function splitIsDirty() {
	return splitDraft.enabled !== splitSaved.enabled
		|| splitDraft.routes.join('\n') !== splitSaved.routes.join('\n');
}

function renderSplit() {
	const all = $('#split-mode-all');
	const only = $('#split-mode-split');
	all.classList.toggle('sel', !splitDraft.enabled);
	only.classList.toggle('sel', splitDraft.enabled);
	all.setAttribute('aria-pressed', String(!splitDraft.enabled));
	only.setAttribute('aria-pressed', String(splitDraft.enabled));
	el.splitRoutesSection.hidden = !splitDraft.enabled;

	const list = $('#split-route-list');
	list.textContent = '';
	splitDraft.routes.forEach((value, i) => {
		const item = h('div', 'route-item');
		item.appendChild(h('span', 'chip', routeKind(value)));
		item.appendChild(h('span', 'mono', value));
		const rm = h('button', 'btn btn-ghost');
		rm.type = 'button';
		rm.dataset.del = 'split-routes';
		rm.dataset.delId = String(i);
		rm.setAttribute('aria-label', t('ui.split.remove', { value }));
		rm.title = t('ui.split.remove', { value });
		setStaticIcon(rm, 'trash'); // SAFE: static SVG
		rm.addEventListener('click', () => {
			splitDraft.routes.splice(i, 1);
			renderSplit();
		});
		item.appendChild(rm);
		list.appendChild(item);
	});
	$('#split-route-count').textContent = t('ui.split.count', { count: splitDraft.routes.length });

	const dirty = splitIsDirty();
	$('#btn-save-split').disabled = !dirty;
	$('#split-dirty').hidden = !dirty;
	$('#split-add-btn').disabled = !$('#split-new-route').value.trim();

	applySplitPolicy();

	// Overview routing label reflects the saved (active) setting
	$('#routing-btn').textContent = splitSaved.enabled
		? t('ui.protection.splitCount', { count: splitSaved.routes.length })
		: t('ui.protection.fullTunnel');
}

$('#split-mode-all').addEventListener('click', () => { splitDraft.enabled = false; renderSplit(); });
$('#split-mode-split').addEventListener('click', () => { splitDraft.enabled = true; renderSplit(); });

function addRoute() {
	const input = $('#split-new-route');
	const values = parseRoutes(input.value.replace(/[,;\s]+/g, '\n'));
	values.forEach((v) => { if (!splitDraft.routes.includes(v)) splitDraft.routes.push(v); });
	input.value = '';
	renderSplit();
	input.focus();
}

$('#split-add-btn').addEventListener('click', addRoute);
$('#split-new-route').addEventListener('input', () => {
	$('#split-add-btn').disabled = !$('#split-new-route').value.trim();
});
$('#split-new-route').addEventListener('keydown', (e) => {
	if (e.key === 'Enter' && e.target.value.trim()) addRoute();
});

$('#btn-save-split').addEventListener('click', async () => {
	const modeChanged = splitDraft.enabled !== splitSaved.enabled;
	const routes = splitDraft.routes.join('\n');
	config.set('tunnel.splitTunnel', splitDraft.enabled);
	config.set('tunnel.splitRoutes', routes);
	splitSaved = { enabled: splitDraft.enabled, routes: [...splitDraft.routes] };
	renderSplit();

	if (splitDraft.enabled && !routes) {
		showSplitStatus(t('split.noRoutes'), 'warn');
		return;
	}
	const count = splitDraft.routes.length;
	if (state.connected) {
		if (!splitDraft.enabled) showSplitStatus(t('split.fullTunnelOnReconnect'), 'info');
		else showSplitStatus(modeChanged ? t('split.activateOnReconnect') : t('split.routesSaved', { count }), 'info');
		await tunnel.reconnect();
	} else if (splitDraft.enabled) {
		showSplitStatus(t('split.routesSavedPending', { count }), 'info');
	}
});

let splitStatusTimer = null;
function showSplitStatus(msg, type) {
	const statusEl = $('#split-status');
	if (!statusEl) return;
	statusEl.hidden = false;
	statusEl.textContent = msg;
	statusEl.className = `field-status ${type === 'warn' ? 'warn' : 'success'}`;
	clearTimeout(splitStatusTimer);
	splitStatusTimer = setTimeout(() => { statusEl.hidden = true; }, 5000);
}

// ══════════════════════════════════════════════════════════
//  SETUP ASSISTANT
// ══════════════════════════════════════════════════════════
const SETUP_ORDER = { choose: 1, code: 2, signin: 2, qr: 2, done: 3 };

function showSetupStep(step) {
	setupStep = step;
	$$('.setup-step').forEach((s) => s.classList.toggle('active', s.id === `setup-${step}`));
	renderSetupProgress();
}

function renderSetupProgress() {
	const n = SETUP_ORDER[setupStep] || 1;
	$$('#setup-dots span').forEach((dot, i) => dot.classList.toggle('on', i < n));
	$('#setup-step-label').textContent = t('ui.setup.step', { n, total: 3 });
	if (setupDone) $('#setup-done-desc').textContent = t(setupDone.key, setupDone.params);
}

function resetSetup() {
	setupDone = null;
	$('#setup-choose-status').hidden = true;
	$('#setup-status').hidden = true;
	cancelSignin();
	showSetupStep('choose');
}

function finishSetup(key, params) {
	setupDone = { key, params };
	reloadServerFields();
	showSetupStep('done');
}

$('#setup-cancel').addEventListener('click', () => navigateTo('status'));
$$('.setup-back').forEach((b) => b.addEventListener('click', () => showSetupStep('choose')));
$('#setup-later').addEventListener('click', () => navigateTo('status'));
$('#setup-connect').addEventListener('click', () => {
	navigateTo('status');
	doConnect();
});

$('#setup-opt-code').addEventListener('click', () => {
	const urlInput = $('#setup-url');
	if (!urlInput.value) urlInput.value = el.serverUrl.value || '';
	updateSetupSubmit();
	showSetupStep('code');
	lookupSignin();
	(urlInput.value ? $('#setup-key') : urlInput).focus();
});

function updateSetupSubmit() {
	$('#setup-submit').disabled = !$('#setup-url').value.trim() || $('#setup-key').value.trim().length < 4;
}
$('#setup-url').addEventListener('input', () => {
	updateSetupSubmit();
	lookupSignin();
});
$('#setup-key').addEventListener('input', updateSetupSubmit);
$('#setup-key').addEventListener('keydown', (e) => {
	if (e.key === 'Enter' && !$('#setup-submit').disabled) $('#setup-submit').click();
});

$('#setup-submit').addEventListener('click', async () => {
	const statusEl = $('#setup-status');
	const submit = $('#setup-submit');
	let url = $('#setup-url').value.trim();
	const key = $('#setup-key').value.trim();
	if (!url || !key) {
		showStatus(statusEl, t('server.urlAndKeyRequired'), 'error');
		return;
	}
	if (!/^https?:\/\//i.test(url)) url = `https://${url}`;
	submit.disabled = true;
	showStatus(statusEl, t('server.registering'), 'info');
	try {
		const result = await server.setup({ url, apiKey: key });
		if (result.success) {
			serverUrl = url;
			statusEl.hidden = true;
			$('#setup-key').value = '';
			finishSetup(result.enrolled ? 'server.enrolled' : 'server.registered', { peerId: result.peerId });
		} else if (!result.cancelled) {
			showStatus(statusEl, t('server.testError', { error: result.error }), 'error');
		} else {
			statusEl.hidden = true;
		}
	} catch (err) {
		showStatus(statusEl, t('server.testError', { error: err.message }), 'error');
	}
	updateSetupSubmit();
});

// ── Company sign-in ("Mit Firmenkonto anmelden", GateControl ≥ 1.201.0) ──
// After the server address: ask the server which sign-in methods it offers.
// Older servers (404) or no answer → the entry stays hidden. Password and
// Microsoft sign-in end with a setup code that the main process redeems
// through the normal setup-code path; the page never sees the code.
const SIGNIN_LOOKUP_DELAY_MS = 500;
let signinOffer = null; // { url, methods } of the server in #setup-url
let signinLookupId = 0;
let signinLookupTimer = null;
let signinBusy = null; // null | 'password' | 'browser'

function setupServerUrl() {
	const url = $('#setup-url').value.trim();
	if (!url) return '';
	return /^https?:\/\//i.test(url) ? url : `https://${url}`;
}

function lookupSignin() {
	clearTimeout(signinLookupTimer);
	const id = ++signinLookupId;
	signinOffer = null;
	$('#setup-signin-entry').hidden = true;
	const url = setupServerUrl();
	if (!url || !signinApi) return;
	signinLookupTimer = setTimeout(async () => {
		let methods = null;
		try { methods = await signinApi.methods(url); } catch { methods = null; }
		if (id !== signinLookupId) return; // the address changed meanwhile
		if (methods && methods.available) {
			signinOffer = { url, methods };
			$('#setup-signin-entry').hidden = false;
		}
	}, SIGNIN_LOOKUP_DELAY_MS);
}

function cancelSignin() {
	if (signinBusy === 'browser' && signinApi) signinApi.cancel().catch(() => {});
}

function renderSignin() {
	const { url, methods } = signinOffer;
	$('#setup-signin-host').textContent = hostOf(url);

	const ms = $('#setup-signin-ms');
	ms.textContent = '';
	methods.microsoft.forEach((m) => {
		const btn = h('button', 'opt');
		btn.type = 'button';
		btn.dataset.id = String(m.id);
		setStaticIcon(btn, 'signinMs');
		const grow = h('span', 'grow');
		const title = h('span', 'opt-title', t('ui.setup.signinMicrosoft'));
		title.dataset.i18n = 'ui.setup.signinMicrosoft';
		grow.appendChild(title);
		if (m.label) grow.appendChild(h('span', 'opt-desc', m.label));
		btn.appendChild(grow);
		btn.addEventListener('click', () => signinMicrosoft(m.id));
		ms.appendChild(btn);
	});
	ms.hidden = methods.microsoft.length === 0;

	const pw = methods.password.enabled;
	$('#setup-signin-sep').hidden = !(pw && methods.microsoft.length > 0);
	$('#setup-signin-user-field').hidden = !pw;
	$('#setup-signin-pass-field').hidden = !pw;
	$('#setup-signin-submit').hidden = !pw;
	const hint = $('#setup-signin-hint');
	hint.textContent = methods.password.hint || '';
	hint.hidden = !methods.password.hint;

	$('#setup-signin-pass').value = '';
	$('#setup-signin-totp').value = '';
	$('#setup-signin-totp-field').hidden = true;
	$('#setup-signin-status').hidden = true;
	setSigninBusy(null);
}

function updateSigninSubmit() {
	const totpOn = !$('#setup-signin-totp-field').hidden;
	const ok = $('#setup-signin-user').value.trim() && $('#setup-signin-pass').value
		&& (!totpOn || /^\d{6}$/.test($('#setup-signin-totp').value.replace(/\s/g, '')));
	$('#setup-signin-submit').disabled = !!signinBusy || !ok;
}

function setSigninBusy(mode) {
	signinBusy = mode;
	$$('#setup-signin-ms .opt').forEach((b) => { b.disabled = !!mode; });
	['#setup-signin-user', '#setup-signin-pass', '#setup-signin-totp'].forEach((sel) => { $(sel).disabled = !!mode; });
	$('#setup-signin-cancel').hidden = mode !== 'browser';
	$('#setup-signin-back').disabled = mode === 'password';
	updateSigninSubmit();
}

function signinDone(result) {
	const statusEl = $('#setup-signin-status');
	if (result.success) {
		serverUrl = signinOffer.url;
		statusEl.hidden = true;
		$('#setup-signin-pass').value = '';
		$('#setup-signin-totp').value = '';
		finishSetup('server.enrolled', { peerId: result.peerId });
		return;
	}
	if (result.cancelled) {
		statusEl.hidden = true;
		return;
	}
	if (result.totpRequired) {
		const field = $('#setup-signin-totp-field');
		const first = field.hidden;
		field.hidden = false;
		$('#setup-signin-totp').value = '';
		updateSigninSubmit();
		$('#setup-signin-totp').focus();
		showStatus(statusEl, result.error, first && result.code === 'totp_required' ? 'info' : 'error');
		return;
	}
	showStatus(statusEl, result.error || t('server.signin.failedCode', { error: 'unknown' }), 'error');
}

async function signinPassword() {
	if (signinBusy || !signinOffer || $('#setup-signin-submit').disabled) return;
	const totpOn = !$('#setup-signin-totp-field').hidden;
	showStatus($('#setup-signin-status'), t('ui.setup.signinRunning'), 'info');
	setSigninBusy('password');
	let result;
	try {
		result = await signinApi.password({
			url: signinOffer.url,
			username: $('#setup-signin-user').value.trim(),
			password: $('#setup-signin-pass').value,
			totp: totpOn ? $('#setup-signin-totp').value.replace(/\s/g, '') : undefined,
		});
	} catch (err) {
		result = { success: false, error: err.message };
	}
	setSigninBusy(null);
	signinDone(result);
}

async function signinMicrosoft(id) {
	if (signinBusy || !signinOffer) return;
	showStatus($('#setup-signin-status'), t('ui.setup.signinBrowser'), 'info');
	setSigninBusy('browser');
	let result;
	try {
		result = await signinApi.microsoft({ url: signinOffer.url, id });
	} catch (err) {
		result = { success: false, error: err.message };
	}
	setSigninBusy(null);
	signinDone(result);
}

$('#setup-opt-signin').addEventListener('click', () => {
	if (!signinOffer) return;
	renderSignin();
	showSetupStep('signin');
	const first = signinOffer.methods.password.enabled ? $('#setup-signin-user') : $('#setup-signin-ms .opt');
	if (first) first.focus();
});
$('#setup-signin-back').addEventListener('click', () => {
	cancelSignin();
	showSetupStep('code');
});
$('#setup-signin-cancel').addEventListener('click', cancelSignin);
$('#setup-signin-submit').addEventListener('click', signinPassword);
['#setup-signin-user', '#setup-signin-pass', '#setup-signin-totp'].forEach((sel) => {
	$(sel).addEventListener('input', updateSigninSubmit);
	$(sel).addEventListener('keydown', (e) => { if (e.key === 'Enter') signinPassword(); });
});

// Config import (.conf)
$('#btn-import-file').addEventListener('click', async () => {
	const result = await config.importFile();
	if (result.success) {
		finishSetup('server.configImported', { path: result.path });
	} else if (result.error) {
		showStatus($('#setup-choose-status'), t('server.importError', { error: result.error }), 'error');
	}
});

// QR-Code scanner
let qrStream = null;
let qrTimeout = null;

$('#btn-import-qr').addEventListener('click', async () => {
	const video = $('#qr-video');
	try {
		qrStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
		video.srcObject = qrStream;
		showSetupStep('qr');
		scanQR();
		clearTimeout(qrTimeout);
		qrTimeout = setTimeout(() => {
			if (qrStream) {
				stopQRScan();
				showSetupStep('choose');
				showStatus($('#setup-choose-status'), t('server.qrTimeout'), 'error');
			}
		}, 60000);
	} catch (err) {
		showStatus($('#setup-choose-status'), t('server.cameraError', { error: err.message }), 'error');
	}
});

$('#btn-qr-cancel').addEventListener('click', () => {
	stopQRScan();
	showSetupStep('choose');
});

function stopQRScan() {
	clearTimeout(qrTimeout);
	if (qrStream) {
		qrStream.getTracks().forEach((tr) => tr.stop());
		qrStream = null;
	}
	const video = $('#qr-video');
	if (video) video.srcObject = null;
}

async function scanQR() {
	const video = $('#qr-video');
	const canvas = $('#qr-canvas');
	const ctx = canvas.getContext('2d');

	const scan = async () => {
		if (!qrStream) return;
		if (video.readyState === video.HAVE_ENOUGH_DATA) {
			canvas.width = video.videoWidth;
			canvas.height = video.videoHeight;
			ctx.drawImage(video, 0, 0);
			const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
			const result = await config.importQR({
				data: Array.from(imageData.data),
				width: canvas.width,
				height: canvas.height,
			});
			// Setup QR ("App einrichten"): core asked the user and redeemed it —
			// stop scanning either way, or the next frame would ask again.
			if (result.enrollment) {
				stopQRScan();
				if (result.success) {
					finishSetup('server.enrolled', { peerId: result.peerId });
				} else {
					showSetupStep('choose');
					if (!result.cancelled) showStatus($('#setup-choose-status'), result.error, 'error');
				}
				return;
			}
			if (result.success) {
				stopQRScan();
				finishSetup('server.qrSuccess');
				return;
			}
		}
		requestAnimationFrame(scan);
	};
	scan();
}

// ══════════════════════════════════════════════════════════
//  LOGS
// ══════════════════════════════════════════════════════════
// Entries come parsed from the main process (core utils/log-parse.js);
// GCLogView (log-view.js) formats the time and filters.
const LOG_LEVELS = {
	error: { key: 'ui.logs.error', cls: 'c-err' },
	warn: { key: 'ui.logs.warn', cls: 'c-warn' },
	info: { key: 'ui.logs.info', cls: 'c-info' },
	debug: { key: 'ui.logs.debug', cls: '' },
};
const MAX_LOG_ROWS = 1500;

async function refreshLogs() {
	el.logRows.textContent = '';
	el.logEmpty.hidden = false;
	el.logEmpty.textContent = t('logs.loading');
	logEntries = GCLogView.toEntries(await logs.get({ period: logPeriod, format: 'entries' }));
	renderLogs();
	$('#log-output').scrollTop = 0; // newest on top
}

function renderLogs() {
	if (!el.logRows) return;
	const locale = window.gatecontrol.i18n.getLocale();
	const filtered = GCLogView.filterLogEntries(logEntries, { level: logLevel, query: $('#log-search').value || '', locale });

	el.logRows.textContent = '';
	const frag = document.createDocumentFragment();
	filtered.slice(0, MAX_LOG_ROWS).forEach((e) => {
		const row = h('div', `log-row${e.level ? ` lvl-${e.level}` : ''}`);
		row.setAttribute('role', 'row');
		const time = h('span', 'log-time', GCLogView.formatLogTime(e, locale));
		time.setAttribute('role', 'cell');
		const full = GCLogView.fullLogTime(e);
		if (full) time.title = full;
		row.appendChild(time);
		const lvl = h('span', 'log-level');
		lvl.setAttribute('role', 'cell');
		if (e.level) lvl.appendChild(h('span', `chip chip-sm ${LOG_LEVELS[e.level].cls}`, t(LOG_LEVELS[e.level].key)));
		row.appendChild(lvl);
		const msg = h('span', 'log-msg', e.msg);
		msg.setAttribute('role', 'cell');
		row.appendChild(msg);
		frag.appendChild(row);
	});
	el.logRows.appendChild(frag);

	$('#log-count').textContent = t('ui.logs.count', { count: filtered.length });
	el.logEmpty.hidden = filtered.length > 0;
	el.logEmpty.textContent = logEntries.length === 0 ? t('logs.empty') : t('ui.logs.noMatch');
}

$('#btn-refresh-logs').addEventListener('click', refreshLogs);
$('#log-search').addEventListener('input', renderLogs);
bindSeg($('#log-level-filter'), 'level', (lvl) => { logLevel = lvl; renderLogs(); });
bindSeg($('#log-period-filter'), 'period', (period) => { logPeriod = period; refreshLogs(); });

// Log export: a copy where the person picks (Downloads by default), then
// shown in the Explorer (core logs:save). It used to only "show" the log
// file in its folder — from the elevated app that often did nothing.
async function exportLogs() {
	if (typeof logs.save !== 'function') { await logs.show(); return; }
	let r;
	try { r = await logs.save(); } catch { r = { ok: false, code: 'failed' }; }
	if (r && r.ok) showToast(t('ui.logs.saved', { path: r.path }), 'success');
	else if (!(r && r.cancelled)) showToast(t('ui.logs.saveFailed', { code: (r && r.code) || 'failed' }), 'error');
}
$('#btn-export-logs').addEventListener('click', exportLogs);
$('#btn-export-logs-adv').addEventListener('click', exportLogs);

// ══════════════════════════════════════════════════════════
//  AUTO-UPDATE UI
// ══════════════════════════════════════════════════════════
function showUpdateBanner(info) {
	pendingUpdate = info;
	updateCardHidden = false;
	updateInstallError = null;
	renderUpdateCard();
}

function renderUpdateCard() {
	const state = window.GCUpdateState.updateCardState(pendingUpdate, updatePolicy, updateCardHidden);
	const card = $('#update-card');
	card.hidden = !state.visible;
	card.classList.toggle('mandatory', state.mandatory);
	$('#update-later').hidden = !state.dismissable;

	// Persistent banner on the overview (no dismiss button)
	const banner = $('#update-required-banner');
	banner.hidden = !state.mandatory;

	if (pendingUpdate) {
		const requiredDesc = state.minVersion
			? t('update.requiredDesc', { minVersion: state.minVersion, version: state.version })
			: t('update.requiredDescNoMin', { version: state.version });
		$('#update-title').textContent = state.mandatory ? t('update.required') : t('ui.update.ready', { version: state.version });
		$('#update-desc').textContent = state.mandatory
			? `${requiredDesc} ${t('update.requiredTunnelHint')} ${t('ui.update.confirm')}`
			: `${t('ui.update.readyDesc')} ${t('ui.update.confirm')}`;
		$('#update-status-title').textContent = state.mandatory ? t('update.required') : t('update.available', { version: state.version });
		$('#update-status-desc').textContent = state.mandatory ? requiredDesc : t('update.readyToInstall');
		$('#update-required-text').textContent = `${requiredDesc} ${t('update.requiredTunnelHint')} ${t('ui.update.confirm')}`;
		// "installieren" did not start the installer: say why (VPN stays / is back).
		const status = updateInstalling ? t('update.installStarting') : updateInstallError;
		if (status) {
			$('#update-desc').textContent = status;
			$('#update-required-text').textContent = status;
		}
		$('#update-desc').classList.toggle('update-error', !!updateInstallError && !updateInstalling);
		$('#update-required-text').classList.toggle('update-error', !!updateInstallError && !updateInstalling);
	}
	$('#update-install').disabled = updateInstalling;
	$('#update-required-install').disabled = updateInstalling;

	const channel = $('#update-channel');
	if (channel) {
		const ch = updatePolicy && updatePolicy.channel;
		channel.textContent = t(window.GCUpdateState.channelLabelKey(ch));
		channel.classList.toggle('c-warn', ch === 'beta');
	}
}

function applyUpdatePolicy(policy) {
	updatePolicy = policy || null;
	renderUpdateCard();
}

// Starts the installer (main: re-hash, then VPN down, then start). A failure
// comes back with the reason and stays in the card instead of nothing happening.
async function installUpdateNow() {
	if (updateInstalling) return;
	updateInstalling = true;
	updateInstallError = null;
	renderUpdateCard();
	let result;
	try {
		result = await update.install();
	} catch (err) {
		result = { ok: false, code: 'launch_failed', message: err && err.message };
	}
	const text = window.GCUpdateState.installErrorText(result, t);
	if (!text) return; // the installer runs, the app ends in a moment
	updateInstalling = false;
	updateInstallError = text;
	renderUpdateCard();
	showToast(text, 'error', 10000);
}

$('#update-install').addEventListener('click', () => installUpdateNow());
$('#update-required-install').addEventListener('click', () => installUpdateNow());
$('#update-later').addEventListener('click', () => { updateCardHidden = true; renderUpdateCard(); });

update.onReady((info) => showUpdateBanner(info));
update.onPolicy((policy) => applyUpdatePolicy(policy));
update.check().then((info) => { if (info) showUpdateBanner(info); }).catch(() => {});
update.policy().then((policy) => applyUpdatePolicy(policy)).catch(() => {});

// ── Manual Update Check Button (Settings → About) ───────
$('#nav-update')?.addEventListener('click', async () => {
	const btn = $('#nav-update');
	btn.disabled = true;
	btn.textContent = t('ui.about.checking');
	try {
		const info = await update.check();
		const policy = await update.policy().catch(() => null);
		if (policy) applyUpdatePolicy(policy);
		if (info) {
			showUpdateBanner(info);
		} else if (policy && policy.problem) {
			$('#update-status-desc').textContent = t(`update.installError.${policy.problem}`);
			showToast(t(`update.installError.${policy.problem}`), 'error');
		} else {
			$('#update-status-title').textContent = t('ui.about.upToDate');
			$('#update-status-desc').textContent = t('update.noUpdate');
			showToast(t('update.noUpdate'), 'success');
		}
	} catch {
		$('#update-status-desc').textContent = t('update.checkFailed');
		showToast(t('update.checkFailed'), 'error');
	} finally {
		btn.disabled = false;
		btn.textContent = t('update.checkBtn');
	}
});

// ── Support bundle (Settings → About) ───────────────────
// Main asks for confirmation (native dialog), collects the redacted bundle
// and uploads it; cancelled → no toast.
$('#support-send')?.addEventListener('click', async () => {
	const btn = $('#support-send');
	btn.disabled = true;
	btn.textContent = t('support.sending');
	try {
		const res = await window.gatecontrol.support.send();
		if (res?.success) showToast(t('support.success'), 'success');
		else if (!res?.cancelled) showToast(res?.error || t('support.failed', { error: '' }), 'error');
	} catch (err) {
		showToast(t('support.failed', { error: err?.message || '' }), 'error');
	} finally {
		btn.disabled = false;
		btn.textContent = t('support.button');
	}
});

// ── Peer Expiry Warning ─────────────────────────────────
peer.onExpiry((info) => {
	expiryInfo = info;
	expiryHidden = false;
	renderExpiry();
});

function renderExpiry() {
	const banner = $('#expiry-banner');
	if (!expiryInfo || expiryHidden) { banner.hidden = true; return; }
	let msg;
	let critical = false;
	if (expiryInfo.daysLeft <= 0) { msg = t('peer.expired'); critical = true; }
	else if (expiryInfo.daysLeft <= 1) { msg = t('peer.expiresToday'); critical = true; }
	else msg = t('peer.expiresInDays', { days: expiryInfo.daysLeft });
	banner.classList.toggle('banner-err', critical);
	banner.classList.toggle('banner-warn', !critical);
	$('#expiry-text').textContent = msg;
	banner.hidden = false;
}

function setText(node, text) { if (node.textContent !== text) node.textContent = text; }

/** state.redirectedTo: the address the server sends the app to (from outside: shown as text, never as a link). */
function renderRedirect() {
	// only what is new: screen readers read a status again whenever it is set
	const to = typeof state.redirectedTo === 'string' ? state.redirectedTo : '';
	$('#redirect-banner').hidden = !to;
	setText($('#redirect-text'), to ? t('ui.redirect.text', { address: to }) : '');
}
$('#redirect-settings').addEventListener('click', () => navigateTo('settings', { tab: 'conn' }));

/** state.waiting: [{ kind, count }] – what waits for an answer after a new access. Stays until it is given. */
function renderWaiting() {
	const open = Array.isArray(state.waiting) ? state.waiting : [];
	$('#waiting-banner').hidden = !open.length;
	setText($('#waiting-title'), open.map((w) => t(`ui.unsent.wait.${w.kind}${w.count === 1 ? 'One' : ''}`, { n: w.count })).join(' · '));
}
$('#waiting-show').addEventListener('click', () => window.gatecontrol.showUnsent());

$('#expiry-dismiss').addEventListener('click', () => { expiryHidden = true; renderExpiry(); });

// ══════════════════════════════════════════════════════════
//  CLIENT POLICY (vom Server, "Vom Administrator festgelegt")
// ══════════════════════════════════════════════════════════
/** Disable a control and show/remove the "set by your administrator" hint in its row. */
function setPolicyLock(control, locked, hintHost, hintKey = 'policy.lockedHint') {
	if (control) {
		control.disabled = !!locked;
		control.classList.toggle('policy-locked', !!locked);
	}
	if (!hintHost) return;
	let hint = hintHost.querySelector(':scope > .policy-hint');
	if (locked) {
		if (!hint) {
			hint = h('div', 'policy-hint');
			hintHost.appendChild(hint);
		}
		hint.textContent = t(hintKey);
	} else if (hint) {
		hint.remove();
	}
}

const rowOf = (node) => node?.closest('.set-row, .prot-row, .field')?.querySelector('.grow') || node?.closest('.field');

function applySplitPolicy() {
	const p = policyState.policy || {};
	const modes = policyState.splitModes || ['off', 'include'];
	const frozen = !!(p.lockSettings || p.splitTunnelLocked);
	const all = $('#split-mode-all');
	const only = $('#split-mode-split');
	if (!all || !only) return;
	setPolicyLock(all, frozen || !modes.includes('off'), null);
	setPolicyLock(only, frozen || !modes.includes('include'), null);
	const locked = frozen || modes.length < 2;
	const section = all.closest('.set-card');
	setPolicyLock(null, locked, section, p.splitTunnelLocked ? 'policy.splitModeLocked' : 'policy.lockedHint');
	const routesLocked = !!policyState.locks.splitRoutes;
	$('#split-new-route').disabled = routesLocked;
	if (routesLocked) $('#split-add-btn').disabled = true;
	$$('#split-route-list button').forEach((b) => { b.disabled = routesLocked; });
	if (frozen) $('#btn-save-split').disabled = true;
}

// The portable app has no autostart: the switch is off and says why.
let autostartAvailable = true;
autostart.state().then((r) => {
	if (!r || r.available !== false) return;
	autostartAvailable = false;
	setSwitch(el.optAutostart, false);
	applyPolicyUi();
}).catch(() => {});

function applyPolicyUi() {
	const l = policyState.locks || {};
	const p = policyState.policy || {};
	setPolicyLock(el.killswitchToggle, l.killSwitch, rowOf(el.killswitchToggle), p.killSwitch === 'required' ? 'policy.killSwitchRequired' : 'policy.lockedHint');
	setPolicyLock(el.killswitchQuick, l.killSwitch, null);
	if (el.killswitchQuick) el.killswitchQuick.title = l.killSwitch ? t('policy.lockedHint') : '';
	setPolicyLock(el.rdpAllowToggle, l.settings, rowOf(el.rdpAllowToggle));
	setPolicyLock(el.optAutostart, l.autostart || !autostartAvailable, rowOf(el.optAutostart), !autostartAvailable ? 'ui.app.autostartPortable' : p.autostart === 'forbidden' ? 'policy.autostartForbidden' : 'policy.lockedHint');
	setPolicyLock(el.optAutoconnect, l.autoConnect, rowOf(el.optAutoconnect));
	setPolicyLock(el.optMinimized, l.settings, rowOf(el.optMinimized));
	setPolicyLock(el.optCheckInterval, l.settings, rowOf(el.optCheckInterval));
	setPolicyLock(el.optPollInterval, l.settings, rowOf(el.optPollInterval));

	// Server change / re-setup
	const serverCard = el.serverUrl?.closest('section');
	const setupCard = $('#btn-open-setup')?.closest('section');
	if (serverCard) serverCard.hidden = !!l.server;
	if (setupCard) setupCard.hidden = !!l.server;
	const serverHint = $('#policy-server-hint');
	if (serverHint) {
		serverHint.hidden = !l.server;
		serverHint.textContent = t('policy.serverLocked');
	}
	// The "done" step of a setup that just finished stays readable.
	if (l.server && currentPage === 'setup' && setupStep !== 'done') navigateTo('status');

	const banner = $('#policy-banner');
	if (banner) {
		banner.hidden = !policyState.managed;
		banner.textContent = t('policy.managedBanner');
	}
	applySplitPolicy();
}

/** Policy changed in main: re-read the (possibly forced) settings and lock the UI. */
async function onPolicyState(st) {
	if (!st) return;
	policyState = st;
	try {
		const cfg = await config.getAll();
		if (cfg) {
			setSwitch(el.optAutostart, autostartAvailable && (cfg.app?.startWithWindows ?? true));
			setSwitch(el.optAutoconnect, cfg.tunnel?.autoConnect ?? true);
			state.killSwitch = cfg.tunnel?.killSwitch ?? state.killSwitch;
			const enabled = cfg.tunnel?.splitTunnel ?? false;
			if (enabled !== splitSaved.enabled) {
				splitSaved = { ...splitSaved, enabled };
				splitDraft = { ...splitDraft, enabled };
			}
		}
	} catch { /* keep the current view */ }
	updateUI();
	renderSplit();
	applyPolicyUi();
}

clientPolicy.onChange((st) => { onPolicyState(st); });
clientPolicy.get().then((st) => onPolicyState(st)).catch(() => {});

// ══════════════════════════════════════════════════════════
//  NOTIFICATIONS ("Mitteilungen" + Settings → Benachrichtigungen)
//  Data: window.gatecontrol.notify (core NotificationCenter in main).
//  View logic without DOM access: notify-state.js (window.GCNotifyState).
// ══════════════════════════════════════════════════════════
const NS = window.GCNotifyState;
const inbox = {
	items: [],
	topics: [],
	unread: 0,
	filter: { read: 'all', source: '' }, // see loadInboxFilter()
	selectedId: null,
	error: false,
	loaded: false,
	status: null,
	prefs: null,
	// „Auch per E-Mail“ of plugin topics (core notify:email, GateControl 1.225.0)
	email: null,
	emailSaving: null,
};

function notifyAvailable() {
	return !!(notifyApi && NS);
}

/** Nav badge + count line (unread from list() or status()). */
function renderInboxBadge() {
	const badge = $('#inbox-badge');
	if (!badge) return;
	const text = NS ? NS.badgeText(inbox.unread) : '';
	badge.textContent = text;
	badge.hidden = !text;
	if (text) badge.setAttribute('aria-label', t('ui.inbox.badge', { count: inbox.unread }));
	const countEl = $('#inbox-count');
	if (countEl) countEl.textContent = inbox.unread > 0 ? t('ui.inbox.unreadCount', { count: inbox.unread }) : '';
}

async function loadInbox({ refresh = false } = {}) {
	if (!notifyAvailable()) return;
	try {
		const res = await notifyApi.list({ filter: 'all', limit: 100, refresh });
		inbox.items = Array.isArray(res?.items) ? res.items : [];
		inbox.topics = Array.isArray(res?.topics) ? res.topics : inbox.topics;
		inbox.unread = Number(res?.unread) || 0;
		inbox.error = false;
	} catch {
		inbox.error = true;
	}
	inbox.loaded = true;
	renderInbox();
}

async function loadNotifyStatus() {
	if (!notifyAvailable()) return;
	try {
		const [status, prefs] = await Promise.all([notifyApi.status(), notifyApi.getPrefs()]);
		inbox.status = status || null;
		inbox.prefs = prefs || null;
		if (Array.isArray(prefs?.topics) && prefs.topics.length) inbox.topics = prefs.topics;
		if (status && Number.isFinite(status.unread)) inbox.unread = status.unread;
	} catch { /* keep the last known state */ }
	renderInboxBadge();
	renderNotifySettings();
	if (currentPage === 'inbox') renderInbox();
}

// Filter of the list (read state × source), kept for this app session.
const INBOX_FILTER_KEY = 'gc.inbox.filter';

function loadInboxFilter() {
	try { return NS.normalizeFilter(JSON.parse(window.sessionStorage.getItem(INBOX_FILTER_KEY) || 'null')); } catch { return NS.normalizeFilter(null); }
}

function setInboxFilter(next) {
	inbox.filter = NS.normalizeFilter({ ...inbox.filter, ...next });
	try { window.sessionStorage.setItem(INBOX_FILTER_KEY, JSON.stringify(inbox.filter)); } catch { /* not kept */ }
	renderInbox();
}

const inboxLocale = () => ({ locale: window.gatecontrol.i18n.getLocale() });

/** Source badge: the plugin's icon, else its initial (text only). */
function inboxBadge(badge, cls) {
	const box = h('span', cls);
	if (badge.paths) {
		const NSVG = 'http://www.w3.org/2000/svg';
		const svg = document.createElementNS(NSVG, 'svg');
		for (const [k, v] of [['viewBox', '0 0 24 24'], ['width', '17'], ['height', '17'], ['fill', 'none'], ['stroke', 'currentColor'], ['stroke-width', '1.8'], ['stroke-linecap', 'round'], ['stroke-linejoin', 'round'], ['aria-hidden', 'true']]) svg.setAttribute(k, v);
		for (const d of badge.paths) {
			const p = document.createElementNS(NSVG, 'path');
			p.setAttribute('d', d);
			svg.appendChild(p);
		}
		box.appendChild(svg);
	} else {
		box.appendChild(h('span', 'inbox-ini', badge.initial));
	}
	return box;
}

function renderInboxFilters() {
	const seg = $('#inbox-read-seg');
	if (seg) {
		for (const btn of seg.querySelectorAll('button')) {
			const on = btn.dataset.read === inbox.filter.read;
			btn.classList.toggle('on', on);
			btn.setAttribute('aria-selected', on ? 'true' : 'false');
		}
	}
	const sel = $('#inbox-source');
	if (!sel) return;
	sel.textContent = '';
	for (const opt of NS.sourceOptions(inbox.items, inbox.topics, inbox.filter.source, t)) {
		const o = h('option', null, NS.optionText(opt, t));
		o.value = opt.value;
		sel.appendChild(o);
	}
	sel.value = inbox.filter.source;
	sel.title = sel.selectedOptions[0] ? sel.selectedOptions[0].textContent.trim() : '';
}

function createInboxRow(entry, tabbable) {
	const v = NS.rowView(entry, inbox.topics, t);
	const selected = entry.id === inbox.selectedId;
	const row = h('button', `row inbox-row${selected ? ' sel' : ''}${v.unread ? ' unread' : ''}`);
	row.type = 'button';
	row.setAttribute('role', 'option');
	row.setAttribute('aria-selected', selected ? 'true' : 'false');
	row.tabIndex = tabbable ? 0 : -1;
	row.dataset.id = String(entry.id);
	row.setAttribute('aria-label', [v.unread ? t('ui.inbox.unreadMark') : '', v.priority ? v.priority.label : '', v.label, v.title, v.preview, v.time].filter(Boolean).join(', '));
	row.addEventListener('click', () => selectInboxEntry(entry.id));

	const tone = entry.priority === 'critical' ? ' crit' : entry.priority === 'high' ? ' high' : '';
	const icon = inboxBadge(v.badge, `inbox-ico${tone}`);
	if (v.labelTitle) icon.title = v.labelTitle;
	icon.appendChild(h('span', 'inbox-udot'));
	row.appendChild(icon);

	const text = h('span', 'inbox-row-text');
	const top = h('span', 'inbox-row-top');
	const src = h('span', 'inbox-row-src');
	if (v.priority) {
		src.appendChild(h('span', `prio-${entry.priority}`, v.priority.label));
		src.appendChild(document.createTextNode(' · '));
	}
	src.appendChild(document.createTextNode(v.label));
	top.appendChild(src);
	if (v.time) top.appendChild(h('span', 'inbox-row-time', v.time));
	text.appendChild(top);
	text.appendChild(h('span', 'inbox-row-title', v.title));
	if (v.preview) text.appendChild(h('span', 'inbox-row-body', v.preview));
	row.appendChild(text);
	return row;
}

function renderInbox() {
	if (!notifyAvailable()) return;
	renderInboxBadge();
	renderInboxFilters();

	const shown = NS.filterItems(inbox.items, inbox.filter);
	if (inbox.selectedId !== null && !inbox.items.some((e) => e.id === inbox.selectedId)) inbox.selectedId = null;

	const list = $('#inbox-list');
	const hadFocus = list.contains(document.activeElement);
	list.textContent = '';
	const focusId = shown.some((e) => e.id === inbox.selectedId) ? inbox.selectedId : shown[0]?.id;
	NS.groupByDay(shown, t, inboxLocale()).forEach((g, i) => {
		const group = h('div', 'inbox-day');
		group.setAttribute('role', 'group');
		const head = h('div', 'inbox-day-label', g.label);
		head.id = `inbox-day-${i}`;
		group.setAttribute('aria-labelledby', head.id);
		group.appendChild(head);
		g.items.forEach((entry) => group.appendChild(createInboxRow(entry, entry.id === focusId)));
		list.appendChild(group);
	});
	if (hadFocus) list.querySelector('.inbox-row[tabindex="0"]')?.focus();

	const empty = inbox.loaded ? NS.emptyState({
		status: inbox.status, prefs: inbox.prefs, total: inbox.items.length, shown: shown.length,
		filter: inbox.filter, error: inbox.error,
	}) : null;
	$('#inbox-empty').hidden = !empty;
	list.hidden = !!empty;
	if (empty) {
		$('#inbox-empty-title').textContent = t(`ui.inbox.${empty}.title`);
		const hint = empty === 'unsupported' ? t(`push.reason.${inbox.status?.reason || 'unsupported'}`) : t(`ui.inbox.${empty}.hint`);
		$('#inbox-empty-hint').textContent = hint;
		const action = $('#inbox-empty-action');
		action.hidden = !(empty === 'off' || empty === 'error' || empty === 'filtered');
		action.textContent = empty === 'filtered' ? t('ui.inbox.resetFilter') : t(`ui.inbox.${empty}.action`);
		action.dataset.kind = empty;
	}

	const hintKey = inbox.items.length ? NS.listHint(inbox.status) : null;
	const hintEl = $('#inbox-hint');
	hintEl.hidden = !hintKey;
	if (hintKey) hintEl.textContent = t(hintKey);

	$('#inbox-read-all').disabled = inbox.unread === 0;
	renderInboxDetail();
}

function renderInboxDetail() {
	const detail = $('#inbox-detail');
	detail.textContent = '';
	const entry = inbox.items.find((e) => e.id === inbox.selectedId);
	$('#inbox-detail-empty').hidden = !!entry || inbox.items.length === 0;
	if (!entry) return;

	// Quelle › Thema (+ priority when it matters)
	const crumb = NS.breadcrumb(entry, inbox.topics, t);
	const head = h('div', 'inbox-crumb');
	head.appendChild(inboxBadge(crumb.badge, 'inbox-ico sm'));
	const path = h('span', 'inbox-crumb-text');
	path.appendChild(h('b', null, crumb.source));
	if (crumb.topic) {
		path.appendChild(h('span', 'inbox-crumb-sep', '›'));
		path.appendChild(h('span', null, crumb.topic));
	}
	path.title = [crumb.source, crumb.topic].filter(Boolean).join(' › ');
	head.appendChild(path);
	const pill = NS.priorityPill(entry.priority, t);
	if (pill) head.appendChild(h('span', `chip ${pill.cls}`, pill.label));
	detail.appendChild(head);

	detail.appendChild(h('h2', 'disp inbox-detail-title', entry.title || '—'));
	const when = NS.receivedLine(entry, t, inboxLocale());
	if (when) detail.appendChild(h('p', 'inbox-when', when));
	if (entry.body) detail.appendChild(h('p', 'inbox-body', entry.body));

	const facts = NS.entryFacts(entry);
	if (facts.length) {
		const grid = h('div', 'info-grid');
		facts.forEach((f) => grid.appendChild(infoCard(f.label, f.value)));
		detail.appendChild(grid);
	}

	// Schule message: open the timetable on its child / day (or the message) here in the app.
	const schoolCtx = window.GCSchoolState && shownPages().includes('schule') ? window.GCSchoolState.entryContext(entry) : null;
	if (schoolCtx) {
		const row = h('div', 'inbox-actions');
		const btn = h('button', 'btn btn-pri', t('school.inboxOpen'));
		btn.type = 'button';
		btn.addEventListener('click', () => openSchool(schoolCtx));
		row.appendChild(btn);
		detail.appendChild(row);
	}
	// "Internet zu Hause" message (pause, extra time, "Pause vorbei"): the cards of Familie here in the app.
	const familieCtx = window.GCFamilieState && shownPages().includes('familie') ? window.GCFamilieState.entryContext(entry) : null;
	if (familieCtx) {
		const row = h('div', 'inbox-actions');
		const btn = h('button', 'btn btn-pri', t('familie.inboxOpen'));
		btn.type = 'button';
		btn.addEventListener('click', () => openFamilie(familieCtx));
		row.appendChild(btn);
		detail.appendChild(row);
	}
	// "Druck fertig" / "Druck fehlgeschlagen": the job on the page Drucken.
	const printCtx = window.GCPrintState && shownPages().includes('drucken') ? window.GCPrintState.entryContext(entry) : null;
	if (printCtx) {
		const row = h('div', 'inbox-actions');
		const btn = h('button', 'btn btn-pri', t('print.inboxOpen'));
		btn.type = 'button';
		btn.addEventListener('click', () => openPrint(printCtx));
		row.appendChild(btn);
		detail.appendChild(row);
	}
	// Camera push ("Personen an der Kamera"): that camera on the page Kameras (Ring stays in the inbox).
	const camCtx = window.GCCameraState && shownPages().includes('kameras') ? window.GCCameraState.entryContext(entry) : null;
	if (camCtx) {
		const row = h('div', 'inbox-actions');
		const btn = h('button', 'btn btn-pri', t('cameras.inboxOpen'));
		btn.type = 'button';
		btn.addEventListener('click', () => openCameras(camCtx));
		row.appendChild(btn);
		detail.appendChild(row);
	}
	// Vault message (a shared vault, emergency access): open the page there.
	const vaultCtx = window.GCVaultState && shownPages().includes('vault') ? window.GCVaultState.entryContext(entry) : null;
	if (vaultCtx) {
		const row = h('div', 'inbox-actions');
		const btn = h('button', 'btn btn-pri', t('vault.inboxOpen'));
		btn.type = 'button';
		btn.addEventListener('click', () => openVault(vaultCtx));
		row.appendChild(btn);
		detail.appendChild(row);
	}
	// Mail, Drive, Notizen & Aufgaben, GateDrop: main opens the entry like a click on its toast (the mail, the file, …);
	// nothing claims it (the page is not ready, an older entry) → the page itself.
	const openTarget = NS.inboxOpenTarget(entry, shownPages());
	if (openTarget) {
		const row = h('div', 'inbox-actions');
		const btn = h('button', 'btn btn-pri', t('ui.inbox.openIn', { page: t(openTarget.titleKey) }));
		btn.type = 'button';
		btn.addEventListener('click', async () => {
			btn.disabled = true;
			const res = await notifyApi.open({ route: openTarget.route, topic: entry.topic, data: entry.data || null }).catch(() => null);
			btn.disabled = false;
			if (!res || !res.ok) navigateTo(openTarget.page);
		});
		row.appendChild(btn);
		detail.appendChild(row);
	}
	const acts = NS.actionButtons(entry);
	if (acts.buttons.length) {
		const row = h('div', 'inbox-actions');
		acts.buttons.forEach((a) => {
			const btn = h('button', `btn ${a.cls}`, a.label);
			btn.type = 'button';
			btn.dataset.action = a.id;
			if (a.chosen) btn.setAttribute('aria-pressed', 'true');
			btn.addEventListener('click', async () => {
				btn.disabled = true;
				const res = await notifyApi.action(entry.id, a.id).catch((err) => ({ ok: false, error: err?.message }));
				btn.disabled = false;
				// The local action happened; a failed confirmation is retried by main.
				if (!res?.ok && res?.error && !['not_found', 'unknown_action'].includes(res.error)) {
					showToast(t('ui.inbox.readFailed'), 'info');
				} else if (!res?.ok) {
					showToast(t('ui.inbox.actionFailed', { error: res?.error || '?' }), 'error');
				}
				loadInbox();
			});
			row.appendChild(btn);
		});
		detail.appendChild(row);
		if (acts.answered) detail.appendChild(h('p', 'inbox-answered', t('ui.inbox.answered', { label: acts.answered })));
	}
}

/** Show one entry and mark it read (here and on the user's other devices). */
function selectInboxEntry(id) {
	inbox.selectedId = id;
	const entry = inbox.items.find((e) => e.id === id);
	renderInbox();
	if (entry && entry.state === 'delivered') {
		entry.state = 'read';
		inbox.unread = Math.max(0, inbox.unread - 1);
		renderInbox();
		notifyApi.read([id]).then((res) => {
			if (res && Number.isFinite(res.unread)) inbox.unread = res.unread;
			renderInboxBadge();
		}).catch(() => {});
	}
}

/** ↑ / ↓ / Pos1 / Ende in the list: the next entry is shown (and focused). */
function onInboxListKey(e) {
	if (e.altKey || e.ctrlKey || e.metaKey) return;
	const ids = NS.filterItems(inbox.items, inbox.filter).map((x) => x.id);
	const current = Number(document.activeElement?.closest?.('.inbox-row')?.dataset.id) || inbox.selectedId;
	const next = NS.stepSelection(ids, current, e.key);
	if (next === null) return;
	e.preventDefault();
	if (next !== inbox.selectedId) selectInboxEntry(next);
	const row = $(`#inbox-list .inbox-row[data-id="${next}"]`);
	if (row) { row.focus(); row.scrollIntoView({ block: 'nearest' }); }
}

/** Pages that exist right now (Chats / Schule / Familie / GateDrop / Drive / Drucken / Vault only while the server offers them). */
function shownPages() {
	return PAGES.filter((p) => (p === 'chats' ? !!chatView && !$('#nav-chats').hidden
		: p === 'schule' ? !!schoolView && !$('#nav-schule').hidden
			: p === 'familie' ? !!familieView && !$('#nav-familie').hidden
			: p === 'orte' ? !!placesView && !$('#nav-orte').hidden
			: p === 'gatedrop' ? !!gatedropView && !$('#nav-gatedrop').hidden
				: p === 'drive' ? !!driveView && !$('#nav-drive').hidden
					: p === 'drucken' ? !!printView && !$('#nav-drucken').hidden
					: p === 'mail' ? !!mailView && !$('#nav-mail').hidden
					: p === 'notizen' ? !!notesView && !$('#nav-notizen').hidden
					: p === 'kameras' ? !!camerasView && !$('#nav-kameras').hidden
					: p === 'medien' ? !!mediaView && !$('#nav-medien').hidden
					: p === 'vault' ? !!vaultView && !$('#nav-vault').hidden : true));
}

/** Vault on a push target (emergency access, a shared vault), e.g. from a toast click. */
function openVault(context) {
	if (!vaultView) return;
	navigateTo('vault');
	vaultView.open(context || null);
}

/** Drive on a push target (Drive 1.8 deadline: the file's details; 1.9 vault: the vault), e.g. from a toast click. */
function openDrive(context) {
	if (!driveView) return;
	navigateTo('drive');
	driveView.open(context || null);
}

/** Mail on a push target (a new mail: that mail; a failed send: the outbox), e.g. from a toast click. */
function openMail(context) {
	if (!mailView) return;
	navigateTo('mail');
	mailView.open(context || null);
}

/** Notizen & Aufgaben on a push target (a task, a list, a notebook, a Tresor) or { quick: true } (Strg+N). */
function openNotes(context) {
	if (!notesView) return;
	navigateTo('notizen');
	notesView.open(context || null);
}

/** GateDrop on a push target (Empfangen / Links, a send), e.g. from a toast click. */
function openGateDrop(context) {
	if (!gatedropView) return;
	gatedropView.open(context || null);
	navigateTo('gatedrop');
}

/** Kameras on a push target ({ cameraId, eventId } of "Personen an der Kamera"), e.g. from a toast click. */
function openCameras(context) {
	if (!camerasView) return;
	camerasView.open(context || null);
	navigateTo('kameras');
}

/** Schule on a push target (child, day or message), e.g. from a toast click. */
function openSchool(context) {
	if (!schoolView) return;
	schoolView.open(context || null);
	navigateTo('schule');
}

/** Meine Orte (from „Mein Profil“ of Chats, from Notizen): the page, optionally on a place ({ id } | { new: true }). */
function openPlaces(context) {
	if (!placesView) return;
	navigateTo('orte');
	if (context) placesView.open(context);
}
const placesShown = () => !!placesView && !$('#nav-orte').hidden;

/** Familie on a push target ("Internet zu Hause": the child's card), e.g. from a toast click. */
function openFamilie(context) {
	if (!familieView) return;
	familieView.open(context || null);
	navigateTo('familie');
}

/** Drucken on a push target ("Druck fertig" / "Druck fehlgeschlagen": the job), e.g. from a toast click. */
function openPrint(context) {
	if (!printView) return;
	printView.open(context || null);
	navigateTo('drucken');
}

function openInbox(id = null) {
	if (Number.isSafeInteger(id)) {
		inbox.selectedId = id;
		// the entry must be in the list: back to all when the filter hides it
		const entry = inbox.items.find((e) => e.id === id);
		if (!entry || !NS.filterItems([entry], inbox.filter).length) setInboxFilter({ read: 'all', source: '' });
	}
	navigateTo('inbox');
}

if (notifyAvailable()) {
	inbox.filter = loadInboxFilter();
	$('#inbox-read-all').addEventListener('click', async () => {
		inbox.items.forEach((e) => { if (e.state === 'delivered') e.state = 'read'; });
		inbox.unread = 0;
		renderInbox();
		const res = await notifyApi.read('all').catch(() => null);
		if (res && res.ok === false) showToast(t('ui.inbox.readFailed'), 'info');
		loadInbox();
	});

	for (const btn of document.querySelectorAll('#inbox-read-seg button')) btn.addEventListener('click', () => setInboxFilter({ read: btn.dataset.read }));
	$('#inbox-source').addEventListener('change', (e) => setInboxFilter({ source: e.currentTarget.value }));
	$('#inbox-list').addEventListener('keydown', onInboxListKey);

	// the list's width can be dragged (gc-split.js; 40 % of the page by default, kept on this PC)
	if (window.GCSplit) {
		const col = $('#page-inbox > .rdp-list-col');
		const split = window.GCSplit.create({ key: 'inbox.w.list', pane: col, other: $('#page-inbox > .rdp-detail-col'), t, label: () => t('layout.split.inbox') });
		col.after(split.el);
		$('#page-inbox').classList.add('has-split');
		split.attach();
	}

	$('#inbox-empty-action').addEventListener('click', (e) => {
		const kind = e.currentTarget.dataset.kind;
		if (kind === 'off') navigateTo('settings', { tab: 'notify' });
		else if (kind === 'filtered') setInboxFilter({ read: 'all', source: '' });
		else loadInbox({ refresh: true });
	});

	notifyApi.onNew((entry) => {
		// A toast click selects the entry through onNavigate; a new message
		// only refreshes the list.
		if (entry && entry.state === 'delivered' && !entry.updated) inbox.unread += 1;
		loadInbox();
	});
	notifyApi.onUpdate((upd) => {
		if (upd && Number.isFinite(upd.unread)) inbox.unread = upd.unread;
		loadInbox();
	});
	notifyApi.onStatus((status) => {
		inbox.status = status || null;
		if (status && Number.isFinite(status.unread)) inbox.unread = status.unread;
		renderInboxBadge();
		renderNotifySettings();
		if (currentPage === 'inbox') renderInbox();
	});
	// Windows refused the toast (E_ACCESSDENIED: the app's notifications are
	// off in Windows, or it runs as another Windows user): shown here instead.
	notifyApi.onFallback?.((n) => {
		if (!n || !n.title) return;
		showToast(n.body ? `${n.title} – ${n.body}` : n.title, 'info', 8000);
	});
	notifyApi.onNavigate((evt) => {
		const target = NS.navigateTarget(evt, shownPages());
		if (target.page === 'inbox') {
			openInbox(target.id);
			loadInbox();
		} else if (target.page === 'schule') {
			openSchool(target.context);
		} else if (target.page === 'familie') {
			openFamilie(target.context);
		} else if (target.page === 'drucken') {
			openPrint(target.context);
		} else if (target.page === 'gatedrop') {
			openGateDrop(target.context);
		} else if (target.page === 'vault') {
			openVault(target.context);
		} else if (target.page === 'drive') {
			openDrive(target.context);
		} else if (target.page === 'mail') {
			openMail(target.context);
		} else if (target.page === 'notizen') {
			openNotes(target.context);
		} else if (target.page === 'kameras') {
			openCameras(target.context);
		} else if (target.page === 'chats' && target.context && target.context.type === 'bridges') {
			// Messenger 1.17: the push of „Verknüpfte Dienste“ (the phone was not seen for days)
			navigateTo('chats');
			chatView?.openSettings('linked');
		} else {
			navigateTo(target.page);
		}
	});

	loadInbox();
	loadNotifyStatus();
} else {
	$('#nav-inbox')?.setAttribute('hidden', '');
	$('#settings-tabs [data-tab="notify"]')?.setAttribute('hidden', '');
}

// ── Settings → Benachrichtigungen ───────────────────────
const notifyEl = {
	enabled: $('#notify-enabled'),
	direct: $('#notify-direct'),
	toasts: $('#notify-toasts'),
	critical: $('#notify-critical'),
};

function renderNotifySettings() {
	if (!notifyAvailable()) return;
	const prefs = inbox.prefs || {};
	const on = prefs.enabled !== false;
	setSwitch(notifyEl.enabled, on);
	setSwitch(notifyEl.direct, prefs.direct !== false);
	setSwitch(notifyEl.toasts, prefs.toasts !== false);
	setSwitch(notifyEl.critical, prefs.criticalBypass !== false);
	[notifyEl.direct, notifyEl.toasts, notifyEl.critical].forEach((sw) => { if (sw) sw.disabled = !on; });

	// Topics on this PC
	const host = $('#notify-topics');
	host.textContent = '';
	const rows = NS.topicRows(inbox.topics, prefs.mutedTopics);
	rows.forEach((row) => {
		const line = h('div', 'set-row compact');
		const label = h('div', 'grow set-row-title', row.label);
		line.appendChild(label);
		// GateControl 1.225.0: „Auch per E-Mail an …“ under the topic (per person, as in the portal)
		const mail = NS.emailRow(inbox.email, row.id, inbox.emailSaving);
		if (mail) label.appendChild(notifyEmailBox(row, mail));
		const sw = h('button', 'sw');
		sw.type = 'button';
		sw.setAttribute('role', 'switch');
		sw.setAttribute('aria-label', row.label);
		sw.dataset.topic = row.id;
		sw.appendChild(h('span'));
		setSwitch(sw, row.on);
		sw.disabled = !on;
		sw.addEventListener('click', () => {
			const next = !isSwitchOn(sw);
			setSwitch(sw, next);
			saveNotifyPrefs({ mutedTopics: NS.toggleTopic((inbox.prefs || {}).mutedTopics, row.id, next) });
		});
		line.appendChild(sw);
		host.appendChild(line);
	});
	$('#notify-topics-empty').hidden = rows.length > 0;

	// Status card
	const view = NS.statusView(inbox.status);
	const stateEl = $('#notify-state');
	stateEl.className = `notify-state ${view.tone}`;
	$('#notify-state-label').textContent = t(view.stateKey);
	const reason = $('#notify-reason');
	reason.hidden = !view.reasonKey;
	if (view.reasonKey) reason.textContent = t(view.reasonKey);
	$('#notify-via').textContent = view.viaKey ? t(view.viaKey) : '—';
	$('#notify-since').textContent = view.since ? t('ui.notify.sinceValue', { time: view.since }) : '—';
	$('#notify-test').disabled = !on || inbox.status?.state !== 'connected';

	const dndBtn = $('#notify-dnd-btn');
	$('#notify-dnd-text').textContent = view.dnd ? t('push.dndUntil', { time: view.dnd }) : '';
	dndBtn.textContent = view.dnd ? t('push.tray.dndOff') : t('push.tray.dnd1h');
	dndBtn.dataset.active = view.dnd ? '1' : '';
	$('#notify-dnd').hidden = !on;

	// Windows refuses the app's notifications: why and where to switch them on
	const blocked = $('#notify-toast-blocked');
	if (blocked) blocked.hidden = !(inbox.status && inbox.status.toastsBlocked);

	// Kill-switch note
	const note = NS.killSwitchNote(inbox.status);
	const noteEl = $('#notify-ks-note');
	noteEl.hidden = !note;
	if (note) {
		noteEl.className = `note ${note.tone === 'warn' ? 'note-warn' : 'note-ok'}`;
		noteEl.textContent = t(note.key);
	}

	renderNotifyQuiet();
}

/** The box „Auch per E-Mail an <Adresse>“ of one topic; independent of the topic's switch. */
function notifyEmailBox(row, mail) {
	const box = h('label', 'notify-mail');
	const cb = h('input', 'notify-mail-cb');
	cb.type = 'checkbox';
	cb.checked = mail.checked;
	cb.disabled = mail.disabled;
	cb.dataset.mail = row.id;
	const text = t(mail.labelKey, mail.params);
	box.append(cb, h('span', null, mail.noteKey ? `${text} · ${t(mail.noteKey)}` : text));
	cb.addEventListener('change', () => saveNotifyEmail(row.id, cb.checked));
	return box;
}

/** Reads the e-mail channel from the server (settings tab opened). */
async function loadNotifyEmail() {
	if (typeof notifyApi.email !== 'function') return;
	const r = await notifyApi.email({ refresh: true }).catch(() => null);
	if (r && typeof r === 'object') inbox.email = r;
	renderNotifySettings();
}

async function saveNotifyEmail(id, enabled) {
	if (typeof notifyApi.setEmail !== 'function' || inbox.emailSaving) return;
	inbox.emailSaving = id;
	renderNotifySettings();
	const r = await notifyApi.setEmail(id, enabled).catch((err) => ({ ok: false, error: err?.message }));
	inbox.emailSaving = null;
	if (r && r.known !== undefined) inbox.email = r;
	if (!r || !r.ok) showToast(t('ui.notify.saveFailed', { error: (r && r.error) || '' }), 'error');
	renderNotifySettings();
}

function renderNotifyQuiet() {
	const btn = $('#notify-quiet-portal');
	if (!btn) return;
	const available = !!currentPortalUrl;
	btn.disabled = !available;
	$('#notify-quiet-hint').hidden = available;

	// The person's quiet hours as the server reports them (read-only).
	const view = NS.quietView(inbox.status);
	const valueEl = $('#notify-quiet-value');
	const detailEl = $('#notify-quiet-detail');
	valueEl.hidden = !view;
	valueEl.textContent = view ? t(view.key, view.params || undefined) : '';
	detailEl.hidden = !view || !view.detailKey;
	detailEl.textContent = view && view.detailKey ? t(view.detailKey) : '';
}

// Settings tab opened: ask the server for the current quiet hours (they may
// have changed in the portal since the stream connected), then repaint.
async function refreshNotifyQuiet() {
	if (typeof notifyApi.quiet !== 'function') return;
	await notifyApi.quiet({ refresh: true }).catch(() => null);
	loadNotifyStatus();
}

async function saveNotifyPrefs(patch) {
	const status = $('#notify-save-status');
	const res = await notifyApi.setPrefs(patch).catch((err) => ({ ok: false, error: err?.message }));
	if (res && res.ok) {
		inbox.prefs = res.prefs || { ...inbox.prefs, ...patch };
		status.hidden = true;
	} else {
		status.hidden = false;
		status.textContent = t('ui.notify.saveFailed', { error: res?.error || '?' });
	}
	renderNotifySettings();
	loadNotifyStatus();
}

if (notifyAvailable()) {
	bindSwitch(notifyEl.enabled, (v) => saveNotifyPrefs({ enabled: v }));
	bindSwitch(notifyEl.direct, (v) => saveNotifyPrefs({ direct: v }));
	bindSwitch(notifyEl.toasts, (v) => saveNotifyPrefs({ toasts: v }));
	bindSwitch(notifyEl.critical, (v) => saveNotifyPrefs({ criticalBypass: v }));

	$('#notify-toast-settings')?.addEventListener('click', () => { Promise.resolve(shell.openExternal('ms-settings:notifications')).catch(() => {}); });

	$('#notify-test').addEventListener('click', async () => {
		const status = $('#notify-test-status');
		const btn = $('#notify-test');
		btn.disabled = true;
		const res = await notifyApi.test().catch((err) => ({ ok: false, error: err?.message }));
		btn.disabled = false;
		status.hidden = false;
		status.className = `field-status ${res?.ok ? 'success' : 'error'}`;
		status.textContent = res?.ok ? t('push.test.sent') : t('push.test.failed', { error: res?.error || '?' });
		setTimeout(() => { status.hidden = true; }, 6000);
	});

	$('#notify-dnd-btn').addEventListener('click', async (e) => {
		const active = e.currentTarget.dataset.active === '1';
		await notifyApi.dnd(active ? null : { minutes: 60 }).catch(() => null);
		loadNotifyStatus();
	});

	// "Im Portal ändern": portal tab "Meine Benachrichtigungen", signed in
	// (one-time login link with next=/portal#benachrichtigungen).
	$('#notify-quiet-portal').addEventListener('click', () => {
		if (!currentPortalUrl) return;
		if (typeof notifyApi.openQuietHours === 'function') notifyApi.openQuietHours();
		else portal.open({ next: '/portal#benachrichtigungen' });
	});

	$('#settings-tabs [data-tab="notify"]')?.addEventListener('click', () => { loadNotifyStatus(); refreshNotifyQuiet(); loadNotifyEmail(); notifyRoutesView?.load(); });

	// "Wo Mitteilungen erscheinen" (core 1.191 push routes): GateControl, the
	// family chat or an own chat per kind — the same view as in the chat
	// settings (notify-routes.js). Hidden on servers / cores without it (and
	// until the server answered once, e.g. before the setup).
	if (window.GCNotifyRoutes && $('#notify-routes')) {
		let routesSeen = false;
		notifyRoutesView = window.GCNotifyRoutes.mount($('#notify-routes'), {
			api: notifyApi,
			t,
			skin: 'settings',
			toast: (msg) => {
				const status = $('#notify-save-status');
				status.hidden = false;
				status.textContent = msg;
				setTimeout(() => { status.hidden = true; }, 6000);
			},
			onState: (st) => {
				if (st === 'ready' || st === 'empty') routesSeen = true;
				$('#notify-routes-card').hidden = st === 'unsupported' || (st === 'error' && !routesSeen);
			},
			// the own chat a choice created / names (GateControl 1.192): into the chat list
			onChat: () => { chatView?.refreshList({ server: true }); },
		});
		notifyRoutesView.load();
	}
}

/**
 * A card link in a chat (Messenger 1.4 doorbell "Live-Bild", 1.6 notice
 * cards "Ganze Nachricht lesen"): a notice card's notification opens what a
 * click on it would (core notify.open → notify:navigate, e.g. Schule on the
 * message); otherwise this app's page for the route, else the plugin's
 * portal tab (one-time login link). → false: the portal is not reachable now.
 */
async function openCardRoute(route, target) {
	const notice = !!target && (!!target.topic || !!target.data);
	if (notice && notifyAvailable() && typeof notifyApi.open === 'function') {
		const r = await notifyApi.open(target).catch(() => null);
		if (r && r.ok) return true;
	}
	const own = NS.routeTarget(route, shownPages());
	if (own) {
		if (own.page === 'schule') openSchool(own.context);
		else if (own.page === 'gatedrop') openGateDrop(own.context);
		else if (own.page === 'vault') openVault(own.context);
		else if (own.page === 'mail') openMail(own.context);
		else if (own.page === 'notizen') openNotes(own.context);
		else navigateTo(own.page);
		return true;
	}
	const base = String(route || '').split('/')[0];
	return currentPortalUrl ? portal.open({ next: `/portal#${base}` }).catch(() => false) : false;
}

// ══════════════════════════════════════════════════════════
//  "IN DRIVE SPEICHERN" (Chats, GateDrop, Schule)
//  The folder picker of drive-view.js (writable areas / folders only, starts
//  in the folder picked last); the page's plugin then hands the file to
//  Drive on the server (core chat:to-drive, school:attachment:drive,
//  GateDrop to.drive). null without Drive in this build.
// ══════════════════════════════════════════════════════════
const driveSave = driveApi && window.GCDriveView
	? {
		pick: (opts) => window.GCDriveView.pickFolder({ api: driveApi, t, ...(opts || {}) }),
		save: (save, opts) => window.GCDriveView.saveToDrive({ api: driveApi, t, toast: (msg, type) => showToast(msg, type || 'info'), save, ...(opts || {}) }),
	}
	: null;

// ══════════════════════════════════════════════════════════
//  CHATS (GateControl Messenger)
//  Data: window.gatecontrol.chat (core MessengerService in main); the page
//  is built by chat-view.js (window.GCChatView) with chat-state.js. The nav
//  entry is shown only while the server offers the messenger.
// ══════════════════════════════════════════════════════════
function renderChatBadge(count) {
	const badge = $('#chats-badge');
	if (!badge) return;
	const n = Number(count) || 0;
	badge.hidden = n <= 0;
	badge.textContent = n > 99 ? '99+' : String(n);
	if (n > 0) badge.setAttribute('aria-label', t('chat.unreadBadge', { count: n }));
}

chatView = chatApi && window.GCChatView && $('#page-chats')
	? window.GCChatView.mount({
		root: $('#page-chats'),
		api: chatApi,
		notify: notifyAvailable() ? notifyApi : null,
		t,
		getLocale: () => window.gatecontrol.i18n.getLocale(),
		toast: (msg, type) => showToast(msg, type || 'info'),
		openInbox: (id) => openInbox(id),
		onStatus: (st) => {
			const show = !!st && st.state === 'available';
			$('#nav-chats').hidden = !show;
			if (!show) renderChatBadge(0);
			if (!show && currentPage === 'chats' && st && st.state === 'unavailable') navigateTo('status');
		},
		onUnread: (n) => renderChatBadge(n),
		// Messenger 1.23: the phone sent the linking step of Signal here — the chats page comes up
		showChats: () => navigateTo('chats'),
		// "Newer version of GateControl" banner (unknown chat features): the update check in Settings › About.
		checkUpdate: () => { navigateTo('settings'); showSettingsTab('about'); $('#nav-update')?.click(); },
		// A card's link: Messenger 1.6 notice cards open what a click on their notification
		// would; else the app's page or the plugin's page in the portal (doorbell "Live-Bild"
		// → plg-gatecontrol-door, one-time login link). → false without a portal (VPN not
		// connected): the chat page says so.
		openRoute: (route, target) => openCardRoute(route, target),
		// `next`: a portal tab — '/portal#profil' for „Mein Profil“ (user profile; older servers open the portal)
		openPortal: (next) => (currentPortalUrl ? portal.open(next ? { next } : undefined).catch(() => false) : Promise.resolve(false)),
		// Meine Orte: the own places for the place of an event (with Messenger 1.28 `profilePlaces`), „Mein Profil › Meine Orte“
		places: placesApi,
		openPlaces: () => openPlaces(),
		placesShown: () => placesShown(),
		openExternal: (url) => { shell.openExternal(url).catch(() => {}); },
		// "In Drive speichern" of a picture / voice message / file (Messenger 1.10 with Drive)
		driveSave,
	})
	: null;

// ══════════════════════════════════════════════════════════
//  SCHULE (plugin gatecontrol-schule, WebUntis timetable)
//  Data: window.gatecontrol.school (core SchoolService in main); the page
//  is built by school-view.js (window.GCSchoolView) with school-state.js.
//  The nav entry is shown only while the server lists the plugin.
// ══════════════════════════════════════════════════════════
schoolView = schoolApi && window.GCSchoolView && $('#page-schule')
	? window.GCSchoolView.mount({
		root: $('#page-schule'),
		api: schoolApi,
		t,
		toast: (msg, type) => showToast(msg, type || 'info'),
		// "In Drive speichern" of an attachment (Schule 1.7 with Drive)
		driveSave,
		getLocale: () => window.gatecontrol.i18n.getLocale(),
		onStatus: (st) => {
			const show = !!st && st.state === 'available';
			$('#nav-schule').hidden = !show;
			if (!show && currentPage === 'schule' && st && st.state === 'unavailable') navigateTo('status');
		},
	})
	: null;

// ══════════════════════════════════════════════════════════
//  FAMILIE (plugin gatecontrol-familie: "Internet zu Hause", rules, own presence)
//  Data: window.gatecontrol.familie (core FamilieService in main); the page
//  is built by familie-view.js (window.GCFamilieView) with familie-state.js.
//  The nav entry is shown only while the server lists the plugin and the
//  person is a member of a family.
// ══════════════════════════════════════════════════════════
familieView = familieApi && window.GCFamilieView && $('#page-familie')
	? window.GCFamilieView.mount({
		root: $('#page-familie'),
		api: familieApi,
		t,
		toast: (msg, type) => showToast(msg, type || 'info'),
		getLocale: () => window.gatecontrol.i18n.getLocale(),
		onStatus: (st) => {
			const show = !!st && st.state === 'available';
			$('#nav-familie').hidden = !show;
			if (!show && currentPage === 'familie' && st && st.state === 'unavailable') navigateTo('status');
		},
	})
	: null;

// ══════════════════════════════════════════════════════════
//  MEINE ORTE (Mein Profil › Meine Orte, GateControl 1.299)
//  Data: window.gatecontrol.places (core PlacesService in main); the page is
//  built by places-view.js (window.GCPlacesView) with places-state.js. The nav
//  entry is shown while the server knows the profile's places; Familie's
//  places come from the Messenger (chat.pickPlaces). The push event `places`
//  loads the page again — Windows watches no place.
// ══════════════════════════════════════════════════════════
placesView = placesApi && window.GCPlacesView && $('#page-orte')
	? window.GCPlacesView.mount({
		root: $('#page-orte'),
		api: placesApi,
		chat: chatApi || null,
		t,
		toast: (msg, type) => showToast(msg, type || 'info'),
		getLocale: () => window.gatecontrol.i18n.getLocale(),
		openExternal: (url) => { shell.openExternal(url).catch(() => {}); },
		onStatus: (st) => {
			const show = !!st && st.state === 'available';
			$('#nav-orte').hidden = !show;
			if (!show && currentPage === 'orte' && st && st.state === 'unsupported') navigateTo('status');
		},
	})
	: null;

// ══════════════════════════════════════════════════════════
//  DRUCKEN (plugin gatecontrol-print: the printers at home, with or without the VPN)
//  Data: window.gatecontrol.print (core PrintService in main — files only by
//  token); the page and the print dialog are built by print-view.js
//  (window.GCPrintView) with print-state.js. The nav entry is shown only
//  while the server offers the plugin to the apps; its number names the
//  open jobs. Drive offers "Drucken …" through printView (DRIVE section).
// ══════════════════════════════════════════════════════════
printView = printApi && window.GCPrintView && $('#page-drucken')
	? window.GCPrintView.mount({
		root: $('#page-drucken'),
		api: printApi,
		t,
		toast: (msg, type) => showToast(msg, type || 'info'),
		getLocale: () => window.gatecontrol.i18n.getLocale(),
		navEl: $('#nav-drucken'),
		// older jobs: the portal's tab "Drucken & Scannen"
		openPortal: () => portal.open({ next: '/portal#plg-gatecontrol-print' }),
		onStatus: (st) => {
			const show = !!st && st.state === 'available';
			$('#nav-drucken').hidden = !show;
			if (!show && currentPage === 'drucken' && st && st.state === 'unavailable') navigateTo('status');
		},
		onCount: (n) => {
			const badge = $('#print-badge');
			badge.hidden = !(n > 0);
			badge.textContent = n > 99 ? '99+' : String(n);
			badge.setAttribute('aria-label', n === 1 ? t('print.navCount.one') : t('print.navCount.other', { count: n }));
		},
	})
	: null;

// ══════════════════════════════════════════════════════════
//  GATEDROP (plugin gatecontrol-gatedrop: send / receive files, text, links)
//  Data: window.gatecontrol.gatedrop (core GateDropService in main); the page
//  and the send dialog are built by gatedrop-view.js (window.GCGateDropView)
//  with gatedrop-state.js. The nav entry is shown only while the server lists
//  the plugin; files dropped on the window open the send dialog.
// ══════════════════════════════════════════════════════════
gatedropView = gatedropApi && window.GCGateDropView && $('#page-gatedrop')
	? window.GCGateDropView.mount({
		root: $('#page-gatedrop'),
		api: gatedropApi,
		t,
		// "Mein Drive": the folder picker for a folder other than Meine Dateien › GateDrop
		driveSave,
		getLocale: () => window.gatecontrol.i18n.getLocale(),
		toast: (msg, type) => showToast(msg, type || 'info'),
		toastHost: $('#toasts'),
		runAs: window.gatecontrol.system ? () => window.gatecontrol.system.runAs() : null,
		onOpen: () => navigateTo('gatedrop'),
		onStatus: (st) => {
			const show = !!st && st.state === 'available';
			$('#nav-gatedrop').hidden = !show;
			if (!show && currentPage === 'gatedrop' && st && st.state === 'unavailable') navigateTo('status');
		},
	})
	: null;
if (gatedropView) {
	window.GCGateDropView.attachWindowDrop({
		view: gatedropView,
		api: gatedropApi,
		t,
		toast: (msg, type) => showToast(msg, type || 'info'),
		// The chat composer, the Drive page and the mail editor take files themselves.
		skip: (target) => !!(target.closest && target.closest('#page-chats, #page-drive, #page-mail')),
	});
}

// ══════════════════════════════════════════════════════════
//  VAULT (plugin gatecontrol-vault, end-to-end encrypted passwords)
//  Data: window.gatecontrol.vault (core VaultService in main); the page is
//  built by vault-view.js (window.GCVaultView) with vault-state.js. The nav
//  entry is shown only while the server lists the plugin; Strg+Alt+P opens
//  the quick search window (main/vault-quick.js).
// ══════════════════════════════════════════════════════════
vaultView = vaultApi && window.GCVaultView && $('#page-vault')
	? window.GCVaultView.mount({
		root: $('#page-vault'),
		api: vaultApi,
		t,
		getLocale: () => window.gatecontrol.i18n.getLocale(),
		toast: (msg, type) => showToast(msg, type || 'info'),
		openExternal: (url) => shell.openExternal(url),
		statusHost: $('#statusbar'),
		onStatus: (st) => {
			const show = !!st && st.state === 'available';
			$('#nav-vault').hidden = !show;
			if (!show && currentPage === 'vault' && st && st.state === 'unavailable') navigateTo('status');
		},
	})
	: null;

// ══════════════════════════════════════════════════════════
//  DRIVE (plugin gatecontrol-drive: the files of the person, the family
//  and the team on the own storage)
//  Data: window.gatecontrol.drive (core DriveService in main); the page is
//  built by drive-view.js (window.GCDriveView) with drive-state.js. The nav
//  entry is shown only while the server lists the plugin (like Vault).
// ══════════════════════════════════════════════════════════
driveView = driveApi && window.GCDriveView && $('#page-drive')
	? window.GCDriveView.mount({
		root: $('#page-drive'),
		api: driveApi,
		t,
		getLocale: () => window.gatecontrol.i18n.getLocale(),
		toast: (msg, type) => showToast(msg, type || 'info'),
		// Dateien bei Bedarf (gc-drive-sync): Karte oben in „Ordner sichern“
		onDemandApi: window.gatecontrol.driveOnDemand || null,
		// Drive-Einstellungen › Benachrichtigungen: die Drive-Themen der Mitteilungen (stumm auf diesem PC)
		notifyApi: window.gatecontrol.notify || null,
		// Drive 1.18: the overview's "Mail-Anhänge zum Ablegen" opens Mail › „Zum Ablegen“
		openMailFiling: () => openMail({ kind: 'filing' }),
		// Drucken: "Drucken …" in the menus, Strg+P and the viewers' button — only while printing is offered
		print: printView ? { on: () => printView.usable(), can: (n) => printView.canPrint(n), go: (ids) => printView.printDrive(ids) } : null,
		onStatus: (st) => {
			const show = !!st && st.state === 'available';
			$('#nav-drive').hidden = !show;
			if (!show && currentPage === 'drive' && st && st.state === 'unavailable') navigateTo('status');
		},
	})
	: null;

// ══════════════════════════════════════════════════════════
//  KAMERAS (home cameras of the plugin gatecontrol-door 1.6 "Tür & Kamera")
//  Data: window.gatecontrol.cameras (core CamerasService in main; pictures
//  and video through gccam://); the page is built by camera-view.js
//  (window.GCCameraView) with camera-state.js. The nav entry is shown only
//  while the server has the plugin with home cameras and the person sees at
//  least one. Ring and the locks stay in the portal.
// ══════════════════════════════════════════════════════════
camerasView = camerasApi && window.GCCameraView && $('#page-kameras')
	? window.GCCameraView.mount({
		root: $('#page-kameras'),
		api: camerasApi,
		t,
		getLocale: () => window.gatecontrol.i18n.getLocale(),
		toast: (msg, type) => showToast(msg, type || 'info'),
		// "Schlösser und Ring im Portal": the plugin's portal tab (one-time login link)
		openPortal: () => {
			if (!currentPortalUrl) { showToast(t('cameras.portalOff'), 'info'); return; }
			portal.open({ next: '/portal#plg-gatecontrol-door' }).catch(() => showToast(t('cameras.portalOff'), 'info'));
		},
		onStatus: (st) => {
			const show = !!st && st.state === 'available';
			$('#nav-kameras').hidden = !show;
			if (!show && currentPage === 'kameras' && st && st.state === 'unavailable') navigateTo('status');
		},
	})
	: null;

// ══════════════════════════════════════════════════════════
//  MEDIEN (films and series from the NAS: Jellyfin, SMB and WebDAV shares)
//  Data: window.gatecontrol.media (core MediaService in main; posters and
//  video through gcmedia://, the access stays in main); the page is built by
//  media-view.js (window.GCMediaView) with media-state.js and
//  media-sources-view.js (Quellen). Pro only; the entry shows while the
//  plugin "Medien" of the server gives its tab (core media-server-sources.js,
//  Medien-Plugin W2); the card "Weiterschauen" sits on the start page.
// ══════════════════════════════════════════════════════════
// The player (Stufe 4g): in the app's window over the sidebar, its own controls; Windows stays awake while it plays.
mediaPlayer = mediaApi && window.GCMediaPlayer
	? window.GCMediaPlayer.mount({
		api: mediaApi,
		t,
		getLocale: () => window.gatecontrol.i18n.getLocale(),
		toast: (msg, type) => showToast(msg, type || 'info'),
		awake: (state) => (window.gatecontrol.mediaAwake ? window.gatecontrol.mediaAwake(state) : null),
		quality: () => (mediaView ? mediaView.quality() : 'auto'),
		setQuality: (q) => (mediaView ? mediaView.setQuality(q) : null),
		// "Auf TV/PC abspielen": every change of the player, for the phone that sent the title
		onChange: (why) => mediaCastRemote?.onChange(why),
	})
	: null;
mediaView = mediaApi && window.GCMediaView && $('#page-medien')
	? window.GCMediaView.mount({
		root: $('#page-medien'),
		api: mediaApi,
		t,
		getLocale: () => window.gatecontrol.i18n.getLocale(),
		toast: (msg, type) => showToast(msg, type || 'info'),
		statusHost: $('#statusbar'),
		homeHost: $('#media-home'),
		openPage: () => navigateTo('medien'),
		player: mediaPlayer,
		// the network rule: away only through the VPN — "VPN einschalten" of the banner
		connectVpn: () => tunnel.connect(),
		onVisible: (show) => {
			$('#nav-medien').hidden = !show;
			if (!show && currentPage === 'medien') navigateTo('status');
		},
	})
	: null;

// "Auf TV/PC abspielen": the phone sends a title to this PC (core MediaCastReceiver) — Medien and the player open it at
// the place, the phone's keys come in, every change goes back to it. Only with a core that has it (media.cast).
mediaCastRemote = mediaPlayer && mediaApi && mediaApi.cast && window.GCMediaCastRemote
	? window.GCMediaCastRemote.mount({
		cast: mediaApi.cast,
		player: mediaPlayer,
		MS: window.GCMediaState,
		t,
		caps: () => (mediaPlayer.state && mediaPlayer.state.caps) || null,
		openPage: () => { if (currentPage !== 'medien') navigateTo('medien'); },
	})
	: null;

// ══════════════════════════════════════════════════════════
//  MAIL (plugin gatecontrol-mail: the person's mail accounts on the own
//  server, Phase 1)
//  Data: window.gatecontrol.mail (core MailService in main); the page is
//  built by mail-view.js (window.GCMailView) with mail-state.js. The nav
//  entry is shown only while the server lists the plugin and lets the
//  person in; its badge counts the unread mails of all inboxes.
// ══════════════════════════════════════════════════════════
function renderMailBadge(count) {
	const badge = $('#mail-badge');
	if (!badge) return;
	const n = Number(count) || 0;
	badge.hidden = n <= 0;
	badge.textContent = n > 99 ? '99+' : String(n);
	if (n > 0) badge.setAttribute('aria-label', t('mail.unreadCount', { count: n }));
}

mailView = mailApi && window.GCMailView && $('#page-mail')
	? window.GCMailView.mount({
		root: $('#page-mail'),
		api: mailApi,
		t,
		getLocale: () => window.gatecontrol.i18n.getLocale(),
		toast: (msg, type) => showToast(msg, type || 'info'),
		// "Aus Drive" anhängen und „In Drive speichern“ in einen anderen Ordner (Drives Ordnerwahl)
		driveApi: driveApi || null,
		driveView: driveApi ? window.GCDriveView || null : null,
		onUnread: (n) => renderMailBadge(n),
		onStatus: (st) => {
			const show = !!st && st.state === 'available';
			$('#nav-mail').hidden = !show;
			if (!show) renderMailBadge(0);
			if (!show && currentPage === 'mail' && st && st.state === 'unavailable') navigateTo('status');
		},
	})
	: null;
// Start page (Mail 1.4.0): favourites pinned as tiles (a click calls, the name opens the contact) and the events of
// today and tomorrow (home-view.js; hidden with servers before); the plugins' quick actions pinned as cards (also
// without Mail; quick-actions-view.js)
homeView = (mailView || quickActionsApi) && window.GCHomeView && $('#home-pins')
	? window.GCHomeView.mount({
		host: $('#home-pins'),
		api: mailView ? mailApi : null,
		quickActions: quickActionsApi,
		t,
		getLocale: () => window.gatecontrol.i18n.getLocale(),
		toast: (msg, type) => showToast(msg, type || 'info'),
		openMail: (context) => openMail(context),
	})
	: null;

// ══════════════════════════════════════════════════════════
//  DNS-SCHUTZ (the DNS filter of the VPN devices, plugin gatecontrol-dns)
//  Data: window.gatecontrol.dnsProtect (core DnsProtectService in main); the
//  card on the start page is built by dns-view.js (window.GCDnsView) with
//  dns-state.js. It is shown only while the server reports a DNS protection
//  (`vpnDns` of GET permissions); the tray entries come from main.
// ══════════════════════════════════════════════════════════
dnsView = dnsProtectApi && window.GCDnsView && $('#dns-protect') && $('#dns-protect-top')
	? window.GCDnsView.mount({
		host: $('#dns-protect'),
		topHost: $('#dns-protect-top'),
		api: dnsProtectApi,
		t,
		getLocale: () => window.gatecontrol.i18n.getLocale(),
		toast: (msg, type) => showToast(msg, type || 'info'),
		isConnected: () => document.body.dataset.conn === 'connected',
	})
	: null;
// "Eine Seite geht nicht?" under it (dns-pages-view.js)
dnsPages = dnsProtectApi && window.GCDnsPages && $('#dns-pages')
	? window.GCDnsPages.mount({ host: $('#dns-pages'), api: dnsProtectApi, t, state: window.GCDnsState, title: 'h-card', getLocale: () => window.gatecontrol.i18n.getLocale() })
	: null;
// the app may start on another page
if (currentPage !== 'status') { dnsView?.hide(); dnsPages?.hide(); }

// the unread count also while the page is not shown (a new mail, read elsewhere)
mailApi?.onChanged?.(() => {
	if (!mailView || $('#nav-mail').hidden || currentPage === 'mail') return;
	mailApi.me().then((r) => { if (r && r.ok && r.unread) renderMailBadge(r.unread.all); }).catch(() => {});
});
function refreshMailBadge(st) {
	if (st && st.state === 'available' && currentPage !== 'mail') mailApi.me().then((r) => { if (r && r.ok && r.unread) renderMailBadge(r.unread.all); }).catch(() => {});
}
mailApi?.onState?.(refreshMailBadge);
if (mailView) mailApi.status().then(refreshMailBadge).catch(() => {});

// ══════════════════════════════════════════════════════════
//  NOTIZEN & AUFGABEN (plugin gatecontrol-notizen: tasks, notes and the
//  "zu tun" of the other plugins)
//  Data: window.gatecontrol.notes (core NotesService in main); the page is
//  built by notes-view.js (window.GCNotesView) with notes-state.js and
//  notes-md.js. The nav entry is shown only while the server lists the
//  plugin (with its licence) and lets the person in; its badge counts
//  "Mein Tag". Strg+N anywhere in the app: the quick entry.
// ══════════════════════════════════════════════════════════
function renderNotesBadge(count) {
	const badge = $('#notes-badge');
	if (!badge) return;
	const n = Number(count) || 0;
	badge.hidden = n <= 0;
	badge.textContent = n > 99 ? '99+' : String(n);
}

notesView = notesApi && window.GCNotesView && $('#page-notizen')
	? window.GCNotesView.mount({
		root: $('#page-notizen'),
		api: notesApi,
		t,
		getLocale: () => window.gatecontrol.i18n.getLocale(),
		// „Alles abgehakt“ comes with „Rückgängig“ and stays a little longer
		toast: (msg, type, action) => showToast(msg, type || 'info', action ? 9000 : 5000, action || null),
		pages: () => shownPages(),
		// an item of another plugin: its page here (Mail's mail, Drive's deadline, Schule), else its portal tab
		openTarget: (target) => {
			if (!target) return;
			if (target.page === 'mail') openMail(target.context);
			else if (target.page === 'drive') openDrive(target.context);
			else if (target.page === 'schule') openSchool(target.context);
			else if (target.page) navigateTo(target.page);
			else if (target.portal) portal.open({ next: target.portal }).catch(() => showToast(t('notes.portalOff'), 'info'));
		},
		// links of a note: in the default browser (core shell:open-external checks them)
		openExternal: (url) => { shell.openExternal(url).catch(() => {}); },
		// plugin 1.8.0 (`profilePlaces`): the places are the profile's — reload on a change, „In „Meine Orte“ öffnen“
		places: placesApi,
		openPlaces: () => openPlaces(),
		placesShown: () => placesShown(),
		onCount: (n) => renderNotesBadge(n),
		onStatus: (st) => {
			const show = !!st && st.state === 'available';
			$('#nav-notizen').hidden = !show;
			if (!show) renderNotesBadge(0);
			if (!show && currentPage === 'notizen' && st && st.state === 'unavailable') navigateTo('status');
		},
	})
	: null;

// Strg+N: the quick entry of Notizen & Aufgaben from every page (inside the Mail page Mail keeps its own Strg+N for a
// new mail — it handles the key first; the setup and an open dialog are left alone)
document.addEventListener('keydown', (e) => {
	if (e.defaultPrevented || !(e.ctrlKey || e.metaKey) || e.shiftKey || e.altKey || (e.key !== 'n' && e.key !== 'N')) return;
	if (!notesView || $('#nav-notizen').hidden || currentPage === 'setup') return;
	if (document.querySelector('.scrim:not([hidden])')) return;
	e.preventDefault();
	openNotes({ quick: true });
});

// Explorer-Kontextmenü „GateControl Drive ›“ (Dateien bei Bedarf): „Link
// teilen …“ und „Ältere Versionen“ öffnen den Dialog der Drive-Seite.
window.gatecontrol.driveOnDemand?.onAction?.((a) => {
	if (!a || !driveView) return;
	navigateTo('drive');
	driveView.openAction(a.action, a.node, a.code);
});

// Initial paint (before the locale round-trip finishes)
updateDOM();
updateUI();
renderSplit();
renderSetupProgress();
