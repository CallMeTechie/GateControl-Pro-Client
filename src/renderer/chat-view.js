/**
 * GateControl -- Chats (renderer view of the GateControl Messenger)
 *
 * List | chat | info, like the portal tab of the plugin: the pinned
 * "GateControl" entry (the notification inbox), direct and group chats with
 * unread counts and "schreibt …"; the chat with text, pictures, files
 * (open / save as), voice messages (record + play), replies, reactions,
 * edit / delete, ticks, day separators and the unread line; new chat / group,
 * chat info (members, mute, disappearing, media), search (list: Strg+K, in a
 * chat: server search), "Meine Chat-Einstellungen"; drag & drop and paste of
 * files; offline outbox entries with "Erneut senden" / "Verwerfen";
 * "Standort senden" (map dialog: own position, a point on the map or an
 * address) and map previews of locations; the pinned inbox marks each entry
 * read once it has been in view; videos (a frame at ~1 s as preview, length,
 * played in an overlay) and file previews (Messenger 1.3.0); jumps to search
 * hits and quotes that are not loaded (`around`, Messenger 1.1.0) with a
 * window of its own until it meets the newest messages.
 * Messenger 1.4.0 (each part only when `GET me` features has its key): the
 * status strip and stories (chat-status.js), polls, events, live arrivals,
 * home actions and plugin cards (chat-rich.js), the settings page
 * (chat-settings.js), archive, pinned messages, chat lists as filters,
 * blocking, export, "Erinnere mich", suggestions to Familie, the bar of the
 * next event, last seen in direct chats.
 * Messenger 1.6 (GateControl's notifications in chats): "Mein Status" above
 * "Angeheftet", the chats the server pins to the list (`listPinned`, the
 * family group) under the GateControl entry, notice channels tagged
 * "Mitteilungen", notice cards (chat-rich.js) and "Wo Mitteilungen
 * erscheinen" in the chat settings (notify-routes.js).
 * Messenger 1.20 (Chats v2, Teil A): with `bridge_channels` the WhatsApp channels leave the list — the entry
 * „Kanäle“ (TV symbol, grey dot for new posts) above it opens their page; a channel is read only (bell, bar, „Nur
 * lesen“), a group where only admins write says so instead of the composer. Texts show their format (`marks`) and
 * clickable addresses in every chat (opened in the browser), a link preview sits on top of the bubble, a bridged file
 * that failed has „Erneut versuchen“, the messengers' logos replace „WA“. The own picture's menu has „Mein Profil“.
 * Messenger 1.21 (Chats v2, Teil B, `chat_people`): persons — one entry for the GateControl chat and the WhatsApp chat
 * of a human (the logos of its ways behind the name, found by every name), the shared history by time with the logo
 * of each message's way and the source chips (Alle · GateControl · WhatsApp); the composer is that of the way the
 * server picks („Nachricht über WhatsApp“, the line about WhatsApp's encryption) — never chosen here. The suggestion
 * card above the list and its dialog with the choice of the name, „Wege von …“ (Trennen, the name) and „Mit Person
 * zusammenführen …“ in the chat info. Built from elements and text nodes only.
 *
 * Map tiles and addresses come from the main process (chat.mapTile /
 * mapSearch / mapReverse → core MapService, OpenStreetMap) as bytes / data;
 * the page shows them as blob: URLs, it never loads anything from the
 * network itself.
 *
 * Data: window.gatecontrol.chat (core MessengerService over IPC); texts:
 * chat.* of the core locales; view logic without DOM: chat-state.js
 * (window.GCChatState). The same file is used by Pro and Community.
 *
 * Note: user data only ever goes into textContent / attributes; icons are
 * built from static path data with createElementNS (no innerHTML).
 */
(function (root) {
	'use strict';

	const CS = root.GCChatState;
	const NS = 'http://www.w3.org/2000/svg';
	const ICONS = {
		search: 'M11 4a7 7 0 1 0 0 14a7 7 0 1 0 0-14|M20 20l-3.5-3.5',
		pen: 'M4 20h4L19 9l-4-4L4 16v4z',
		gear: 'M12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6|M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z',
		attach: 'M21 11.5l-8.5 8.5a5 5 0 0 1-7-7l9-9a3.5 3.5 0 0 1 5 5l-9 9a2 2 0 0 1-3-3l8-8',
		mic: 'M9 6a3 3 0 0 1 6 0v5a3 3 0 0 1-6 0z|M5 11a7 7 0 0 0 14 0M12 18v3',
		send: 'M4 12l16-8-6 16-3-7z',
		back: 'M15 18l-6-6 6-6',
		info: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18|M12 11v5M12 8h.01',
		close: 'M6 6l12 12M18 6L6 18',
		reply: 'M9 14L4 9l5-5|M4 9h10a6 6 0 0 1 6 6v4',
		smile: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18|M8 14s1.5 2 4 2 4-2 4-2M9 9h.01M15 9h.01',
		trash: 'M4 7h16M10 11v6M14 11v6|M6 7l1 13h10l1-13M9 7V4h6v3',
		more: 'M12 5h.01M12 12h.01M12 19h.01',
		file: 'M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z|M14 3v5h5',
		pin: 'M12 21s-7-6.2-7-11a7 7 0 1 1 14 0c0 4.8-7 11-7 11z|M12 7.5a2.5 2.5 0 1 0 0 5a2.5 2.5 0 1 0 0-5',
		group: 'M9 4.5a3.5 3.5 0 1 0 0 7a3.5 3.5 0 1 0 0-7|M2.5 20a6.5 6.5 0 0 1 13 0M16 4.5a3.5 3.5 0 0 1 0 7M18 14a5.5 5.5 0 0 1 3.5 6',
		shield: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z',
		lock: 'M6 11h12v10H6z|M8 11V8a4 4 0 0 1 8 0v3',
		bell: 'M6 8a6 6 0 0 1 12 0c0 7 3 8 3 8H3s3-1 3-8|M10 20a2 2 0 0 0 4 0',
		bellOff: 'M6 8a6 6 0 0 1 9.3-5M18 8c0 7 3 8 3 8H8|M10 20a2 2 0 0 0 4 0M3 3l18 18',
		timer: 'M12 7v5l3 2|M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18',
		plus: 'M12 5v14M5 12h14',
		check: 'M4 12l5 5L20 6',
		checks: 'M2 13l4 4 8-9M10 16l1 1 9-10',
		clock: 'M12 7v5l3 2|M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18',
		alert: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18|M12 8v5M12 16h.01',
		play: 'M8 5v14l11-7z',
		pause: 'M7 5h4v14H7zM13 5h4v14h-4z',
		image: 'M4 5h16v14H4z|M4 16l5-5 4 4 3-3 4 4|M15 8.5h.01',
		down: 'M12 5v14M6 13l6 6 6-6',
		external: 'M15 3h6v6M10 14 21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6',
		copy: 'M9 9h11v11H9z|M5 15H4V4h11v1',
		link: 'M10 13a5 5 0 0 0 7.1.5l3-3a5 5 0 0 0-7.1-7.1l-1.7 1.7|M14 11a5 5 0 0 0-7.1-.5l-3 3a5 5 0 0 0 7.1 7.1l1.7-1.7',
		phone: 'M5 3h4l2 5-2.5 1.5a11 11 0 0 0 6 6L16 13l5 2v4a2 2 0 0 1-2 2A16 16 0 0 1 3 5a2 2 0 0 1 2-2',
		logout: 'M15 4h4v16h-4|M10 8l-4 4 4 4M6 12h10',
		plug: 'M9 2v5M15 2v5M6 7h12v4a6 6 0 0 1-12 0z|M12 17v5|M3 3l18 18',
		userx: 'M10 4a4 4 0 1 0 0 8a4 4 0 1 0 0-8|M3 21c0-4 3-6 7-6s7 2 7 6|M17 8l4 4M21 8l-4 4',
		retry: 'M21 12a9 9 0 1 1-3-6.7L21 8|M21 3v5h-5',
		minus: 'M5 12h14',
		target: 'M12 5a7 7 0 1 0 0 14a7 7 0 1 0 0-14|M12 10a2 2 0 1 0 0 4a2 2 0 1 0 0-4|M12 2v3M12 19v3M2 12h3M19 12h3',
		video: 'M3 6h12v12H3z|M15 10l6-3v10l-6-3z',
		// Messenger 1.4.0
		bolt: 'M13 2L4 14h7l-1 8 9-12h-7z',
		chart: 'M5 20V10M12 20V4M19 20v-7',
		calendar: 'M4 6h16v15H4z|M4 10h16M8 3v4M16 3v4',
		home: 'M3 11l9-8 9 8|M5 10v10h14V10',
		cloud: 'M7 18h10a4 4 0 0 0 .5-8A6 6 0 0 0 6 9.5 4.3 4.3 0 0 0 7 18z',
		archive: 'M3 5h18v4H3z|M5 9v11h14V9|M10 13h4',
		list: 'M9 6h11M9 12h11M9 18h11|M4 6h.01M4 12h.01M4 18h.01',
		user: 'M12 4a4 4 0 1 0 0 8a4 4 0 1 0 0-8|M4 21a8 8 0 0 1 16 0',
		chat: 'M4 5h16v11H8l-4 4z',
		disk: 'M12 3c4.4 0 8 1.3 8 3s-3.6 3-8 3-8-1.3-8-3 3.6-3 8-3|M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3',
		eye: 'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z|M12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6',
		chevron: 'M9 6l6 6-6 6',
		thumbtack: 'M9 4h6l-1 6 3 3H7l3-3z|M12 13v8',
		block: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18|M5.6 5.6l12.8 12.8',
		cart: 'M3 4h2l2.4 11h11L21 7H7|M9 20h.01M18 20h.01',
		// Messenger 1.18: „Aus deinem Adressbuch“
		book: 'M5 4h11a3 3 0 0 1 3 3v13H8a3 3 0 0 1-3-3z|M5 17a3 3 0 0 1 3-3h11',
		// Messenger 1.20: channels (the TV symbol)
		tv: 'M3 7h18v12H3z|M8 3l4 4 4-4',
	};
	const FILLED = new Set(['play', 'pause']);

	function icon(name, size = 16, stroke = '2') {
		const s = document.createElementNS(NS, 'svg');
		s.setAttribute('viewBox', '0 0 24 24');
		s.setAttribute('width', String(size));
		s.setAttribute('height', String(size));
		const filled = FILLED.has(name);
		s.setAttribute('fill', filled ? 'currentColor' : 'none');
		s.setAttribute('stroke', filled ? 'none' : 'currentColor');
		s.setAttribute('stroke-width', stroke);
		s.setAttribute('stroke-linecap', 'round');
		s.setAttribute('stroke-linejoin', 'round');
		s.setAttribute('aria-hidden', 'true');
		for (const d of String(ICONS[name] || ICONS.info).split('|')) {
			const p = document.createElementNS(NS, 'path');
			p.setAttribute('d', d);
			s.appendChild(p);
		}
		return s;
	}

	/**
	 * Messenger 1.20: the logo of a messenger at a picture, a row or a chip (instead of the letters „WA“) — a plain glyph
	 * from static path data (chat-state netGlyph), on the service's colour; an unknown network gets a speech bubble.
	 * `label`: „über WhatsApp“ for assistive tech (else hidden from it). cls: 'cv-net-mark' (corner of a picture) or another.
	 */
	function netLogo(network, { size = 10, label = null, cls = 'cv-net-mark' } = {}) {
		const g = CS.netGlyph(network);
		const s = document.createElementNS(NS, 'svg');
		s.setAttribute('viewBox', '0 0 24 24');
		s.setAttribute('width', String(size));
		s.setAttribute('height', String(size));
		s.setAttribute('aria-hidden', 'true');
		s.setAttribute('focusable', 'false');
		for (const d of g.paths) {
			const p = document.createElementNS(NS, 'path');
			p.setAttribute('d', d);
			p.setAttribute('fill', 'currentColor');
			p.setAttribute('fill-rule', 'evenodd');
			s.appendChild(p);
		}
		// Messenger 1.23: Signal's dashed ring
		if (g.ring) {
			const r = document.createElementNS(NS, 'circle');
			r.setAttribute('cx', '12');
			r.setAttribute('cy', '12');
			r.setAttribute('r', '9.6');
			r.setAttribute('fill', 'none');
			r.setAttribute('stroke', 'currentColor');
			r.setAttribute('stroke-width', '1.6');
			r.setAttribute('stroke-dasharray', '3.2 1.6');
			s.appendChild(r);
		}
		const box = document.createElement('span');
		box.className = `${cls} is-net-${g.known ? network : 'other'}`;
		box.setAttribute('data-net', g.known ? network : 'other');
		if (label) { box.setAttribute('role', 'img'); box.setAttribute('aria-label', label); box.title = label; } else box.setAttribute('aria-hidden', 'true');
		box.appendChild(s);
		return box;
	}

	/** el('div', { class, text, on: { click }, attrs… }, [children]) — text only via textContent. */
	function el(tag, attrs, kids) {
		const n = document.createElement(tag);
		for (const [k, v] of Object.entries(attrs || {})) {
			if (v === null || v === undefined || v === false) continue;
			if (k === 'text') n.textContent = String(v);
			else if (k === 'class') n.className = v;
			else if (k === 'on') for (const [ev, fn] of Object.entries(v)) n.addEventListener(ev, fn);
			else if (k === 'value') n.value = v;
			else if (k === 'checked') n.checked = !!v;
			else if (k === 'style') n.setAttribute('style', v);
			else n.setAttribute(k, v === true ? '' : String(v));
		}
		for (const c of kids || []) if (c !== null && c !== undefined && c !== false) n.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
		return n;
	}
	const clear = (n) => { while (n && n.firstChild) n.removeChild(n.firstChild); return n; };

	function iconBtn(name, label, onClick, cls = '', attrs = {}) {
		return el('button', { type: 'button', class: `cv-ib ${cls}`.trim(), 'aria-label': label, title: label, on: { click: onClick }, ...attrs }, [icon(name, 16)]);
	}

	/**
	 * @param {object} o
	 * @param {HTMLElement} o.root - the page section (empty)
	 * @param {object} o.api - window.gatecontrol.chat
	 * @param {object} [o.notify] - window.gatecontrol.notify (pinned "GateControl")
	 * @param {Function} o.t - i18n
	 * @param {() => string} o.getLocale
	 * @param {(msg: string, type?: string) => void} [o.toast]
	 * @param {(id: ?number) => void} [o.openInbox] - "In Mitteilungen öffnen"
	 * @param {(st: object) => void} [o.onStatus] - availability (nav entry)
	 * @param {(n: number) => void} [o.onUnread] - nav badge
	 * @param {() => void} [o.checkUpdate] - the app's update check (button of the "newer version" banner)
	 * @param {(route: string, target?: object) => Promise<boolean>} [o.openRoute] - open a card link: another plugin's app route
	 *   (plg-…, "Live-Bild"; Messenger 1.6 also plg-…/<screen>) — `target` { route, topic, data } of a notice card's notification
	 *   opens what a click on it would; else the app's page or the plugin's portal tab; false: not reachable now
	 * @param {() => Promise<boolean>} [o.openPortal] - open the portal (profile is managed there); false: no portal now
	 * @param {{ save: Function }} [o.driveSave] - "In Drive speichern" (renderer.js: drive-view.js folder picker)
	 */
	function mount(o) {
		const api = o.api;
		const t = o.t;
		let toastTimer = null;
		/** In-page notice when the app has no toast helper of its own. */
		const ownToast = (msg, type = 'info') => {
			let n = rootEl.querySelector('.cv-toast');
			if (!n) { n = el('div', { class: 'cv-toast', role: 'status' }); rootEl.appendChild(n); }
			n.textContent = String(msg || '');
			n.setAttribute('data-type', type);
			n.hidden = false;
			clearTimeout(toastTimer);
			toastTimer = setTimeout(() => { n.hidden = true; }, 5000);
		};
		const toast = typeof o.toast === 'function' ? o.toast : (msg, type) => ownToast(msg, type);
		const S = {
			status: null,
			convs: [],
			cur: null,              // conversation id, 'inbox' or null
			view: null,             // messages view of the current chat
			q: '',
			people: null,
			reply: null,
			edit: null,
			rec: null,
			infoOpen: false,
			unreadFrom: new Map(),
			inbox: { items: [], unread: 0 },
			media: new Map(),       // mediaId → Promise<objectURL|null>
			avatars: new Map(),     // url → Promise<objectURL|null>
			local: new Map(),       // clientId → objectURL (pending pictures, video / file previews)
			localVideo: new Map(),  // clientId → objectURL of a video just sent from here
			mediaFilter: 'image',   // chat info: 'image' | 'video' | 'file'
			shown: false,
			loadingOlder: false,
			menu: null,
			search: null,
			inboxFrom: null,        // first unread inbox entry when the inbox chat was opened
			// Messenger 1.4.0
			filter: 'all',          // chat list chip: 'all' | 'unread' | 'groups' | 'list:<id>'
			archived: false,        // the list shows the archived chats
			lists: [],              // own chat filters (GET lists)
			pinIdx: new Map(),      // conversation id → index of the pinned message shown in the bar
			newest: new Map(),      // conversation id → newest message id seen (sound for new ones)
			// Messenger 1.17
			fetching: new Set(),    // message ids whose file of the history is being asked for
			quietNext: false,       // the next redraw comes from older messages of the history: no sound
			quietRender: false,
			// Messenger 1.20: the channels (chat:channels), the entry's { count, unread }, the page „Kanäle“ in the list pane
			chans: [],
			chanSum: null,
			chanView: false,
			chanNet: null, // Messenger 1.24: the service chosen by the chips of the channels page (null: all)
			// Messenger 1.21 (chat_people): the open suggestions („… ist vielleicht …“), the source chip of the open person
			sugg: [],
			way: null,
			// Messenger 1.27: „Nur diese Nachricht über …“ — { id: entry, way } chosen in the composer for the next message
			once: null,
		};
		const ctx = () => ({ t, locale: o.getLocale(), me: S.status && S.status.me, people: S.people });
		const me = () => (S.status && S.status.me) || null;
		const f14 = () => CS.features14(me());
		const conv = (id) => S.convs.find((c) => c.id === id) || S.chans.find((c) => c.id === id) || null;
		// Messenger 1.21: the entry a conversation is shown as (a way of a person → the person)
		const entryOf = (id) => conv(id) || S.convs.find((c) => CS.isPerson(c) && c.person.ways.some((w) => w.conversationId === id)) || null;
		const curConv = () => (typeof S.cur === 'number' ? conv(S.cur) : null);
		/**
		 * Messenger 1.27, „Nur diese Nachricht über …“: the way chosen in the composer for the next message of `entry`
		 * → { way, entry } (the entry as if the server had picked that way), else null. Not while answering or editing
		 * (an answer goes its message's way); a way that cannot send any more drops the choice.
		 */
		const onceOf = (entry) => {
			if (!S.once || !entry || S.once.id !== entry.id || S.reply || S.edit) return null;
			const e = CS.onceEntry(entry, S.once.way);
			if (!e) { S.once = null; return null; }
			return { way: S.once.way, entry: e };
		};
		const withOnce = (req, once) => (once ? { ...req, way: once.way } : req);

		// ── Skeleton ─────────────────────────────────────────
		const refs = {};
		const rootEl = el('div', { class: 'cv', 'data-info': '0', 'data-pane': 'list' });
		o.root.appendChild(rootEl);

		refs.list = el('aside', { class: 'cv-list', 'aria-label': t('chat.title') });
		refs.count = el('span', { class: 'cv-count' });
		refs.q = el('input', { class: 'inp cv-q', type: 'search', placeholder: t('chat.searchChats'), 'aria-label': t('chat.searchChats'), spellcheck: 'false' });
		refs.banner = el('div', { class: 'cv-banner', role: 'status', hidden: true });
		refs.rows = el('div', { class: 'cv-rows scroll', role: 'list' });
		refs.listEmpty = el('div', { class: 'cv-empty', hidden: true });
		refs.h = el('h1', { class: 'cv-h', text: t('chat.title') });
		refs.prefsBtn = iconBtn('gear', t('chat.prefsOpen'), () => openSettings(), 'cv-ib-flat');
		// Messenger 1.4.0: the own avatar sets the status; chips filter the list
		// the own avatar: a menu with „Dein Status“ and „Mein Profil“ (the user profile in the portal)
		refs.meBtn = el('button', { type: 'button', class: 'cv-me', hidden: true, 'aria-label': t('chat.st.yours'), title: t('chat.st.yours'), 'aria-haspopup': 'menu', on: { click: () => meMenu() } });
		refs.chips = el('div', { class: 'cv-chips cv-filter', role: 'group', 'aria-label': t('chat.filter.label'), hidden: true });
		refs.newBtn = el('button', { type: 'button', class: 'cv-ib cv-ib-pri', 'aria-label': t('chat.newChat'), title: t('chat.newChat'), on: { click: () => newChatDialog() } }, [icon('pen', 16, '2.4')]);
		refs.list.append(
			el('div', { class: 'cv-list-head' }, [
				el('div', { class: 'cv-list-title' }, [refs.meBtn, refs.h, refs.count, el('span', { class: 'cv-grow' }), refs.prefsBtn, refs.newBtn]),
				el('label', { class: 'cv-search' }, [icon('search', 15), refs.q]),
				refs.chips,
				refs.banner,
			]),
			refs.rows,
			refs.listEmpty,
		);

		refs.chat = el('section', { class: 'cv-chat', 'aria-live': 'off' });
		refs.pickTitle = el('strong', { text: t('chat.pickTitle') });
		refs.pickText = el('span', { text: t('chat.pickText') });
		refs.pick = el('div', { class: 'cv-pick' }, [icon('pen', 34, '1.6'), refs.pickTitle, refs.pickText]);
		refs.head = el('header', { class: 'cv-head', hidden: true });
		refs.bars = el('div', { class: 'cv-bars', hidden: true });   // 1.4.0: next event, pinned messages
		refs.src = el('div', { class: 'cv-chips cv-src', role: 'group', 'aria-label': t('chat.person.src'), hidden: true }); // 1.21: source chips
		refs.searchBar = el('div', { class: 'cv-searchbar', hidden: true });
		refs.msgs = el('div', { class: 'cv-msgs scroll', role: 'log', 'aria-live': 'polite', tabindex: '-1' });
		refs.toLatest = el('button', { type: 'button', class: 'cv-tolatest', hidden: true, 'aria-label': t('chat.toLatest'), title: t('chat.toLatest'), on: { click: () => scrollBottom(true) } }, [icon('down', 18)]);
		refs.composer = el('div', { class: 'cv-composer', hidden: true });
		refs.drop = el('div', { class: 'cv-drop', hidden: true }, [icon('attach', 28, '1.8'), el('span', { text: t('chat.dropNow') })]);
		refs.file = el('input', { type: 'file', multiple: true, hidden: true, tabindex: '-1' });
		refs.avatarFile = el('input', { type: 'file', accept: 'image/png,image/jpeg,image/webp', hidden: true, tabindex: '-1' });
		refs.chat.append(refs.pick, refs.head, refs.src, refs.bars, refs.searchBar, refs.msgs, refs.toLatest, refs.composer, refs.drop, refs.file, refs.avatarFile);

		refs.info = el('aside', { class: 'cv-info scroll', hidden: true, 'aria-label': t('chat.info.title') });
		refs.state = el('div', { class: 'cv-state', hidden: true });
		refs.hint = el('div', { class: 'cv-hint', role: 'status', hidden: true });
		rootEl.append(refs.list, refs.chat, refs.info, refs.state, refs.hint);

		// ── Avatars and media ────────────────────────────────

		function blobUrl(res) {
			if (!res || !res.ok || !res.data) return null;
			try { return URL.createObjectURL(new Blob([res.data], { type: res.mime || 'application/octet-stream' })); } catch (_) { return null; }
		}
		function mediaUrl(mediaId) {
			if (!mediaId) return Promise.resolve(null);
			if (!S.media.has(mediaId)) S.media.set(mediaId, api.media(mediaId).then(blobUrl).catch(() => null));
			return S.media.get(mediaId);
		}
		function avatarUrl(url) {
			if (!url) return Promise.resolve(null);
			if (!S.avatars.has(url)) S.avatars.set(url, api.avatar(url).then(blobUrl).catch(() => null));
			return S.avatars.get(url);
		}
		/** a: CS.avatarOf / personAvatar result */
		function avatar(a, size) {
			const box = el('span', { class: `cv-av${a.kind === 'icon' ? ` cv-av-icon cv-av-${a.icon}` : ''}`, 'aria-hidden': 'true', style: `width:${size}px;height:${size}px;font-size:${Math.max(10, Math.round(size * 0.34))}px` });
			if (a.kind === 'icon') box.appendChild(icon(a.icon === 'system' ? 'shield' : a.icon === 'gone' ? 'lock' : 'group', Math.round(size * 0.46)));
			else { box.style.setProperty('--c', a.color); box.appendChild(el('span', { text: a.initials || '?' })); }
			const load = a.kind === 'person' && a.avatarUrl ? avatarUrl(a.avatarUrl) : (a.mediaId ? mediaUrl(a.mediaId) : null);
			if (load) {
				load.then((u) => {
					if (!u) return;
					const img = el('img', { class: 'cv-av-img', src: u, alt: '', draggable: 'false' });
					box.appendChild(img);
					box.classList.add('has-img');
				});
			}
			return box;
		}

		/** A chat's picture; a chat over a bridge (Messenger 1.14) carries the service's sign at its corner (1.20: its logo). */
		function convAvatar(c, size) {
			const a = avatar(CS.avatarOf(c), size);
			const b = CS.bridgeOf(c);
			if (!b) return a;
			// Messenger 1.20: the messenger's logo instead of „WA“
			return el('span', { class: 'cv-av-wrap' }, [a, netLogo(b.network, { size: size < 40 ? 9 : 11, label: t('chat.bc.via', { network: CS.bridgeLabel(c) }), cls: `cv-net-mark${size < 40 ? ' is-sm' : ''}` })]);
		}

		/** Messenger 1.21: the logos of a person's ways in a row (behind the name in the list, in the head). */
		function wayLogos(c, size = 10) {
			return el('span', { class: 'cv-ways' }, CS.personWays(c).map((w) => netLogo(w.way, { size, label: t('chat.person.via', { network: w.label }), cls: 'cv-way' })));
		}

		// Messenger 1.14: the explanation of a chat over a bridge was read (per service, this PC)
		const INTRO_KEY = 'gc.chat.bridgeIntro';
		const introSeen = (net) => { try { return JSON.parse(root.localStorage.getItem(INTRO_KEY) || '[]').includes(net); } catch (_) { return false; } };
		const markIntro = (net) => { try { const l = JSON.parse(root.localStorage.getItem(INTRO_KEY) || '[]'); if (!l.includes(net)) root.localStorage.setItem(INTRO_KEY, JSON.stringify(l.concat(net).slice(-20))); } catch (_) { /* storage unavailable */ } };

		/**
		 * The menu of the own avatar: „Dein Status“, „Mein Profil“ (portal, /portal#profil), „Meine Orte“ (this app,
		 * GateControl 1.299). Messenger 1.22
		 * (avatarInProfile): above them the own name with „Bild: <Stufe>“ — „Wer sieht dein Bild?“ of the profile —
		 * and „Mein Profil“ says that it opens the portal.
		 */
		function meMenu() {
			if (typeof o.openPortal !== 'function') { if (status) status.statusDialog(); return; }
			const m = me();
			const inProfile = !!(m && m.avatarInProfile === true);
			const level = inProfile && m.prefs && m.prefs.privacy ? m.prefs.privacy.avatarProfile : null;
			const head = inProfile ? meHead(m.user || {}, level || 'all') : null;
			const profileItem = inProfile
				? el('button', { type: 'button', role: 'menuitem', class: 'cv-menu-item', 'data-item': 'profile', on: { click: () => { closeMenu(); openProfile(); } } }, [
					icon('user', 15),
					el('span', { class: 'cv-menu-two' }, [el('span', { text: t('chat.profile.title') }), el('small', { text: t('chat.profile.opensPortal') })]),
					icon('external', 13),
				])
				: ['external', t('chat.profile.title'), () => openProfile(), { id: 'profile' }];
			// Meine Orte (GateControl 1.299): the page of this app, when the server knows the profile's places
			const placesItem = typeof o.openPlaces === 'function' && (typeof o.placesShown !== 'function' || o.placesShown())
				? ['pin', t('places.menu'), () => o.openPlaces(), { id: 'places' }]
				: null;
			popMenu(refs.meBtn, [
				head,
				status ? ['user', t('chat.st.yours'), () => status.statusDialog(), { id: 'status' }] : null,
				profileItem,
				placesItem,
			]);
		}
		/** The head of the own menu: avatar, name, „Bild: <Stufe>“. */
		function meHead(u, level) {
			const known = ['all', 'contacts', 'family', 'self'].includes(level) ? level : 'all';
			return el('div', { class: 'cv-menu-me', 'data-item': 'me' }, [
				avatar(CS.personAvatar({ name: u.name, initials: u.initials, colorHex: u.colorHex, avatarUrl: u.avatarUrl }), 30),
				el('span', { class: 'cv-menu-two' }, [
					el('b', { text: u.name || '' }),
					el('small', { 'data-item': 'picture', text: t('chat.profile.picture', { level: t(`chat.profile.level.${known}`) }) }),
				]),
			]);
		}
		/** „Mein Profil“: the portal on its profile page (older servers open the portal home). */
		function openProfile() {
			if (typeof o.openPortal !== 'function') return;
			Promise.resolve(o.openPortal('/portal#profil')).then((ok) => { if (ok === false) toast(t('chat.card.noPortal'), 'warning'); });
		}

		// ── Messenger 1.4.0: modules and their kit ───────────

		/** Picture of a plugin card (base64 from the server → bytes in main → blob: URL). */
		function cardImageUrl(messageId) {
			const key = `card:${messageId}`;
			if (!S.media.has(key)) S.media.set(key, (typeof api.cardImage === 'function' ? api.cardImage(messageId) : Promise.resolve(null)).then(blobUrl).catch(() => null));
			return S.media.get(key);
		}

		/** Picture of a notice card (Messenger 1.6 `imageUrl`, /notify-media/… loaded by main over the device token). */
		function noticeImageUrl(path) {
			if (!path) return Promise.resolve(null);
			const key = `notice:${path}`;
			if (!S.media.has(key)) S.media.set(key, (typeof api.noticeImage === 'function' ? api.noticeImage(path) : Promise.resolve(null)).then(blobUrl).catch(() => null));
			return S.media.get(key);
		}

		function clearMediaUrls() {
			for (const p of S.media.values()) p.then((u) => { if (u) setTimeout(() => URL.revokeObjectURL(u), 5000); });
			S.media.clear();
		}

		/**
		 * A small menu at `anchor`: items [icon, label, fn, { danger, disabled }]
		 * or { section: 'Titel' } or an element; → the menu (to add items later).
		 */
		function popMenu(anchor, items, { align = 'left' } = {}) {
			closeMenu();
			const menu = el('div', { class: 'cv-menu', role: 'menu' });
			const add = (it) => {
				if (!it) return;
				if (it instanceof Node) { menu.appendChild(it); return; }
				if (it.section) { menu.appendChild(el('div', { class: 'cv-menu-sec', text: it.section })); return; }
				const [ic, label, fn, opts = {}] = it;
				// Messenger 1.27: `mark` — a small logo at the end (GateControl's: this item goes over GateControl)
				menu.appendChild(el('button', { type: 'button', role: 'menuitem', class: `cv-menu-item${opts.danger ? ' is-danger' : ''}${opts.mark ? ' has-mark' : ''}`, disabled: opts.disabled ? true : null, 'data-item': opts.id || null, on: { click: () => { closeMenu(); fn(); } } }, [typeof ic === 'string' ? icon(ic, 15) : ic, el('span', { text: label }), opts.mark || null]));
			};
			items.forEach(add);
			const layer = el('div', { class: 'cv-menu-layer', on: { click: (e) => { if (e.target === layer) closeMenu(); }, contextmenu: (e) => { e.preventDefault(); closeMenu(); } } }, [menu]);
			rootEl.appendChild(layer);
			S.menu = layer;
			const place = () => {
				const r = anchor.getBoundingClientRect();
				const mr = menu.getBoundingClientRect();
				const left = Math.max(8, Math.min(window.innerWidth - mr.width - 8, align === 'right' ? r.right - mr.width : r.left));
				const top = r.bottom + mr.height + 8 < window.innerHeight ? r.bottom + 4 : Math.max(8, r.top - mr.height - 4);
				menu.style.left = `${left}px`;
				menu.style.top = `${top}px`;
			};
			place();
			const first = menu.querySelector('button');
			if (first) first.focus();
			return { menu, add: (it) => { add(it); place(); } };
		}

		/** A picked story file → { file: { mime, data }, thumb?, video? } (pictures scaled like chat pictures). */
		async function storyFile(file, kind) {
			const lim = limits();
			if (kind === 'image') {
				const img = await createImageBitmap(file);
				const main = await canvasBlob(img, lim.imageMaxSide || 2048, 'image/webp', 0.82);
				const thumb = await canvasBlob(img, 320, 'image/webp', 0.6);
				if (img.close) img.close();
				const out = { file: { mime: main.blob.type, data: await blobBytes(main.blob) } };
				if (thumb.blob && thumb.blob.size <= (lim.thumbMaxBytes || 65536)) out.thumb = { mime: thumb.blob.type, data: await blobBytes(thumb.blob) };
				return out;
			}
			const data = await blobBytes(file);
			const out = { file: { mime: file.type, data } };
			const pv = await videoPreview(new Blob([data]), lim.thumbMaxBytes || 65536, lim.thumbMaxSide || 640);
			if (pv && Object.keys(pv.video).length) out.video = pv.video;
			if (pv && pv.blob) out.thumb = { mime: pv.blob.type, data: await blobBytes(pv.blob) };
			return out;
		}

		/** The direct chat with a person (created when missing) → its id, or null. */
		async function directWith(userId) {
			const r = await api.create({ kind: 'direct', userIds: [userId] }).catch((e) => ({ ok: false, error: e && e.message }));
			if (!r || r.ok === false || !r.conversation) { toast(CS.errorText(r, t), 'error'); return null; }
			await refreshList();
			return r.conversation.id;
		}

		/** A reply to a story: a direct message to its owner with replyStory. */
		async function replyToStory(userId, storyId, text) {
			const cid = await directWith(userId);
			if (!cid) return false;
			const r = await api.send({ conversationId: cid, kind: 'text', text, replyStory: { storyId } }).catch((e) => ({ ok: false, error: e && e.message }));
			if (!r || r.ok === false) { toast(CS.errorText(r, t), 'error'); return false; }
			playSound('out');
			return true;
		}

		async function exportChat(c) {
			toast(t('chat.export.running'), 'info');
			const r = await api.exportChat(c.id).catch((e) => ({ ok: false, error: e && e.message }));
			if (r && r.ok) toast(t(r.truncated ? 'chat.export.savedPart' : 'chat.export.saved', { path: r.path, n: r.count }), 'success');
			else if (!(r && r.cancelled)) toast(CS.errorText(r, t), 'error');
		}

		// Sound of this PC (Einstellungen › Benachrichtigungen): a short tone for messages in the open chat.
		let audio = null;
		function playSound(kind) {
			if (!root.GCChatSettings || root.GCChatSettings.local.get('gc.chat.sound', true) === false) return;
			try {
				audio = audio || new (root.AudioContext || root.webkitAudioContext)();
				const osc = audio.createOscillator();
				const gain = audio.createGain();
				osc.type = 'sine';
				osc.frequency.value = kind === 'out' ? 660 : 880;
				gain.gain.setValueAtTime(0.0001, audio.currentTime);
				gain.gain.exponentialRampToValueAtTime(0.08, audio.currentTime + 0.01);
				gain.gain.exponentialRampToValueAtTime(0.0001, audio.currentTime + 0.18);
				osc.connect(gain).connect(audio.destination);
				osc.start();
				osc.stop(audio.currentTime + 0.2);
			} catch (_) { /* no audio */ }
		}

		/** Local settings of this PC: font size of the chat. */
		function applyLocal() {
			const size = root.GCChatSettings ? root.GCChatSettings.local.get('gc.chat.fontSize', 'medium') : 'medium';
			rootEl.style.setProperty('--cv-fs', String(CS.fontScale(size)));
		}
		const enterSends = () => !root.GCChatSettings || root.GCChatSettings.local.get('gc.chat.enterSends', true) !== false;

		const kit = {
			api, t, el, icon, iconBtn, clear, toast, CS, rootEl, netLogo,
			dialog: (...a) => dialog(...a),
			confirmDialog: (...a) => confirmDialog(...a),
			avatar: (a, size) => avatar(a, size),
			mediaUrl: (id) => mediaUrl(id),
			cardImageUrl,
			noticeImageUrl,
			clearMediaUrls,
			notify: o.notify || null,
			lightboxUrl: (u) => lightboxUrl(u),
			mapView: (mo) => mapView(mo),
			// Meine Orte: the profile's places (window.gatecontrol.places) for the place choice of an event
			places: o.places || null,
			getLocale: () => o.getLocale(),
			openExternal: typeof o.openExternal === 'function' ? o.openExternal : null,
			ctx: () => ctx(),
			me: () => me(),
			limits: () => limits(),
			popMenu,
			loadPeople: (fresh) => { if (fresh) S.people = null; return loadPeople(); },
			personRow: (p, opts) => personRow(p, opts),
			conversations: () => S.convs.slice(),
			storyFile,
			replyToStory,
			openDirect: async (userId) => { const cid = await directWith(userId); if (cid) openChat(cid); },
			openMessage: async (cid, mid) => { await openChat(cid); if (mid) jumpTo(mid); },
			// another plugin's page (card link) / the portal: false → not reachable now (no VPN)
			openRoute: typeof o.openRoute === 'function' ? (route, target) => Promise.resolve(o.openRoute(route, target || null)).then((ok) => { if (ok === false) toast(t('chat.card.noPortal'), 'warning'); }) : null,
			openPortal: typeof o.openPortal === 'function' ? () => Promise.resolve(o.openPortal()).then((ok) => { if (ok === false) toast(t('chat.card.noPortal'), 'warning'); }) : null,
			// the user profile: „Mein Profil“ in the portal
			openProfile: typeof o.openPortal === 'function' ? () => openProfile() : null,
			afterSend: () => { playSound('out'); scrollBottom(true); },
			exportChat,
			playSound,
			applyLocal,
			reloadStatus: () => loadStatus(),
			statusDialog: () => (status ? status.statusDialog() : null),
			ownStatus: () => (status ? status.mine() : null),
			listsChanged: (lists) => { S.lists = Array.isArray(lists) ? lists : []; renderList(); },
			refreshList: (opts) => refreshList(opts),
			onSettingsClosed: () => { renderList(); if (typeof S.cur === 'number') { renderComposer(false); renderMessages('keep'); } },
			mount: (node) => rootEl.appendChild(node),
		};
		const rich = root.GCChatRich ? root.GCChatRich.create(kit) : null;
		const status = root.GCChatStatus ? root.GCChatStatus.create(kit) : null;
		const settings = root.GCChatSettings ? root.GCChatSettings.create(kit) : null;
		if (status) status.onChange(() => { renderList(); renderMe(); });

		function openSettings(section) {
			closeMenu();
			if (settings) settings.open(section);
			else prefsDialog();
		}

		/** The own avatar in the list head (Messenger 1.4.0 status). */
		function renderMe() {
			const on = !!status && f14().status;
			refs.meBtn.hidden = !on;
			if (!on) return;
			const u = (me() && me().user) || {};
			const own = status.mine();
			// own active stories: the same glowing ring as in the status strip
			const stories = status.hasOwnStories();
			const av = avatar(CS.personAvatar({ name: u.name, initials: u.initials, colorHex: u.colorHex, avatarUrl: u.avatarUrl }), stories ? 30 : 34);
			clear(refs.meBtn).appendChild(stories ? el('span', { class: 'cv-ring is-own' }, [av]) : av);
			const line = CS.statusLine(own && own.status, ctx());
			const label = [line ? `${t('chat.st.yours')}: ${line}` : t('chat.st.yours'), stories ? CS.ownStoryLine(CS.ownStoryStats(own), t) : null].filter(Boolean).join(' · ');
			refs.meBtn.title = label;
			refs.meBtn.setAttribute('aria-label', label);
			refs.meBtn.classList.toggle('has-status', !!line);
			refs.meBtn.classList.toggle('has-stories', stories);
		}

		async function loadLists() {
			if (!f14().tools || typeof api.lists !== 'function') { S.lists = []; return; }
			const r = await api.lists().catch(() => null);
			S.lists = r && r.ok !== false && Array.isArray(r.lists) ? r.lists : [];
			renderList();
		}

		// ── State / availability ─────────────────────────────

		async function loadStatus() {
			try { S.status = await api.status(); } catch (_) { S.status = null; }
			applyStatus();
		}

		function applyStatus() {
			const st = S.status || { state: 'unknown' };
			if (typeof o.onStatus === 'function') o.onStatus(st);
			const available = st.state === 'available';
			refs.list.hidden = !available;
			refs.chat.hidden = !available;
			if (!available) refs.info.hidden = true;
			refs.state.hidden = available;
			if (!available) renderState(st);
			renderBanner();
			renderHint();
			renderMe();
			applyLocal();
			if (typeof o.onUnread === 'function') o.onUnread(available ? (st.unread || 0) : 0);
			// Messenger 1.4.0: status feed and chat lists once the server is known
			const key = available ? `${Object.keys((st.me && st.me.features) || {}).sort().join(',')}` : '';
			if (key !== S.featKey) {
				S.featKey = key;
				if (available && status && f14().status) status.load();
				if (available) loadLists();
			}
		}

		/**
		 * The server has chat functions this version does not know: a small
		 * banner on top, never blocking; closed → hidden for this set of features.
		 */
		function renderHint() {
			const h = CS.updateHint(S.status);
			clear(refs.hint);
			refs.hint.hidden = !h;
			if (!h) return;
			refs.hint.append(...[
				icon('info', 16),
				el('span', { class: 'cv-hint-tx', text: t('chat.updateHint.text') }),
				typeof o.checkUpdate === 'function' ? el('button', { type: 'button', class: 'btn btn-sec btn-sm cv-hint-check', text: t('chat.updateHint.check'), on: { click: () => o.checkUpdate() } }) : null,
				iconBtn('close', t('chat.updateHint.dismiss'), () => {
					refs.hint.hidden = true;
					if (S.status) S.status.updateHint = null;
					if (typeof api.dismissUpdateHint === 'function') api.dismissUpdateHint().catch(() => {});
				}, 'cv-ib-flat cv-ib-sm cv-hint-close'),
			].filter(Boolean));
		}

		function renderState(st) {
			clear(refs.state);
			if (st.state === 'checking' || st.state === 'unknown') {
				refs.state.append(el('strong', { text: t('chat.loading') }));
				return;
			}
			const err = st.state === 'error';
			refs.state.append(
				icon(err ? 'alert' : 'lock', 34, '1.6'),
				el('strong', { text: err ? t('chat.loadFailed') : t('chat.unavailable.title') }),
				el('span', { text: err ? CS.errorText(st.reason, t) : CS.unavailableText(st, t) }),
				el('button', { type: 'button', class: 'btn btn-sec btn-sm', text: t('chat.retry'), on: { click: () => { api.check().then((s) => { S.status = s; applyStatus(); refreshList(); }); } } }),
			);
		}

		function renderBanner() {
			const st = S.status || {};
			let text = null;
			if (st.state === 'available' && st.stale) text = t('chat.offline');
			else if (st.state === 'available' && !st.live) text = t('chat.polling');
			refs.banner.hidden = !text;
			refs.banner.textContent = text || '';
			refs.banner.classList.toggle('is-warn', !!(st.stale));
		}

		// ── Chat list ────────────────────────────────────────

		let listTimer = null;
		function refreshListSoon() {
			clearTimeout(listTimer);
			listTimer = setTimeout(refreshList, 40);
		}
		async function refreshList({ server = false } = {}) {
			const r = await api.conversations(server ? { refresh: true } : undefined).catch(() => null);
			if (!r || r.ok === false) return;
			const before = curConv();
			// what the bubbles show of the conversation: the ticks, and (a chat over a bridge) whether "Erneut senden" is offered
			const ticks = (c) => (c ? `${c.readUpTo}|${c.deliveredUpTo}|${c.can && c.can.send === false ? 0 : 1}` : '');
			S.convs = Array.isArray(r.conversations) ? r.conversations : [];
			// Messenger 1.20 (bridge_channels): the channels are not in the list — the entry „Kanäle“ and their page
			S.chanSum = r.channels && typeof r.channels === 'object' ? r.channels : null;
			if (S.chanSum && (S.chanSum.count > 0 || S.chans.length) && typeof api.channels === 'function') await loadChannels();
			else if (!S.chanSum) { S.chans = []; S.chanView = false; }
			if (typeof S.cur === 'number' && !conv(S.cur)) {
				// Messenger 1.21: the open chat became a way of a person — the person opens instead
				const e = entryOf(S.cur);
				if (e) setTimeout(() => openChat(e.id), 0); else closeChat();
			}
			renderList();
			if (typeof S.cur === 'number') {
				renderHead();
				renderComposer(false);
				if (S.infoOpen) renderInfo();
				// Read / delivered marks of the others changed → the ticks.
				if (S.view && ticks(before) !== ticks(curConv())) renderMessages('keep');
			}
		}

		/** Messenger 1.20: the channels (chat:channels, from the core's cache). */
		async function loadChannels() {
			const r = await api.channels().catch(() => null);
			if (!r || r.ok === false) return;
			S.chans = Array.isArray(r.channels) ? r.channels : [];
			if (r.summary) S.chanSum = r.summary;
			if (S.chanView && !S.chanSum) S.chanView = false;
		}

		/** Messenger 1.20: the entry „Kanäle“ above the list — a grey dot while a channel has a new post. */
		function chanEntryEl() {
			const sum = S.chanSum || { count: 0, unread: 0 };
			const sub = CS.channelEntryText(sum, t);
			const b = el('button', { type: 'button', class: `cv-row cv-row-chan${sum.unread ? ' has-new' : ''}`, role: 'listitem', 'data-row': 'channels',
				'aria-label': sum.unread ? t('chat.ch.entryAria') : t('chat.ch.entry'),
				on: { click: () => { S.chanView = true; S.q = ''; refs.q.value = ''; renderList(); loadChannels().then(renderList); } } }, [
				el('span', { class: 'cv-av cv-av-icon cv-av-chan', 'aria-hidden': 'true', style: 'width:42px;height:42px' }, [icon('tv', 20)]),
				el('span', { class: 'cv-row-tx' }, [
					el('span', { class: 'cv-row-top' }, [el('b', { class: 'cv-row-name', text: t('chat.ch.entry') })]),
					el('span', { class: 'cv-row-bottom' }, [el('span', { class: 'cv-row-pv', text: sub }), sum.unread ? el('span', { class: 'cv-dot', 'aria-hidden': 'true' }) : null]),
				]),
			]);
			return b;
		}

		/** Messenger 1.20: the page „Kanäle“ in the list pane (back arrow, the channels like chats, the hint under them). */
		function renderChannels() {
			const c = ctx();
			refs.chips.hidden = true;
			clear(refs.rows);
			const nets = CS.channelNetworks(S.chans);
			refs.rows.appendChild(el('div', { class: 'cv-chan-head' }, [
				iconBtn('back', t('chat.common.back'), () => { S.chanView = false; S.chanNet = null; S.q = ''; refs.q.value = ''; renderList(); }, 'cv-ib-flat'),
				el('span', { class: 'cv-chan-ht' }, [el('b', { text: t('chat.ch.title') }), nets ? el('small', { text: nets }) : null]),
			]));
			// Messenger 1.24: one chip per service once channels of two services are there (Alle · WhatsApp · Telegram)
			const services = CS.bridgeNetworks(S.chans);
			if (S.chanNet && !services.some((n) => n.id === S.chanNet)) S.chanNet = null;
			if (services.length > 1) {
				refs.rows.appendChild(el('div', { class: 'cv-chips cv-chan-chips', role: 'group', 'aria-label': t('chat.ch.filter') }, [[null, t('chat.filter.all')], ...services.map((n) => [n.id, n.label])].map(([id, label]) => el('button', {
					type: 'button', class: 'cv-chip-btn', 'data-net': id || 'all', 'aria-pressed': S.chanNet === id ? 'true' : 'false', on: { click: () => { S.chanNet = id; renderList(); } },
				}, [id ? netLogo(id, { size: 9, cls: 'cv-chip-net' }) : null, el('span', { text: label })]))));
			}
			const list = CS.filterChannels(CS.channelsOf(S.chans, S.chanNet), S.q, c);
			for (const cv of list) refs.rows.appendChild(rowEl(cv, c));
			if (list.length && !S.q) refs.rows.appendChild(el('p', { class: 'cv-chan-hint', text: t('chat.ch.pageHint') }));
			refs.listEmpty.hidden = list.length > 0;
			refs.listEmpty.textContent = S.chans.length ? t('chat.noMatch') : t('chat.ch.emptyList');
		}

		function renderList() {
			if (S.chanView) { renderChannels(); return; }
			const c = ctx();
			const f = f14();
			// Messenger 1.4.0: archived chats apart, chips (unread, groups, own lists)
			const arch = CS.archivedInfo(S.convs);
			if (S.archived && !arch.count) S.archived = false;
			const base = S.q ? S.convs : CS.listFilter(S.convs, { filter: S.filter, archived: S.archived, lists: S.lists });
			const list = CS.filterConversations(base, S.q, c);
			renderChips();
			clear(refs.rows);
			const strip = !S.q && !S.archived && status ? status.strip() : null;
			// Messenger 1.6: "Angeheftet" holds the GateControl entry and the chats the
			// server pins to the list (`listPinned`, the family group); "Chats" the rest.
			const sec = CS.listSections(list, { sectioned: !S.q && !S.archived });
			if (S.archived) {
				refs.rows.appendChild(el('button', { type: 'button', class: 'cv-archived-head', on: { click: () => { S.archived = false; renderList(); } } }, [icon('back', 16), el('b', { text: t('chat.archive.title') }), el('span', { class: 'cv-dim', text: String(arch.count) })]));
			} else {
				// Messenger 1.21: GateControl recognised a person on two ways — one card, merged only after „Zusammenführen“
				if (!S.q && S.sugg.length && CS.hasFeature(me(), 'chat_people')) refs.rows.appendChild(suggestionCard(S.sugg[0]));
				// Messenger 1.20: the entry „Kanäle“ as the first row, while the person follows a channel with a post
				if (!S.q && S.chanSum && S.chanSum.count > 0) refs.rows.appendChild(chanEntryEl());
				const inbox = !!o.notify && !S.q;
				const labels = !S.q && (!!strip || (f.status && !!o.notify) || sec.pinned.length > 0);
				// "Mein Status" above "Angeheftet"
				if (strip) refs.rows.appendChild(strip);
				if (labels && (inbox || sec.pinned.length)) refs.rows.appendChild(el('div', { class: 'cv-list-sec', text: t('chat.list.pinned') }));
				if (inbox) refs.rows.appendChild(inboxRowEl());
				for (const cv of sec.pinned) refs.rows.appendChild(rowEl(cv, c, { pinned: true }));
				if (arch.count && !S.q && S.filter === 'all') {
					refs.rows.appendChild(el('button', { type: 'button', class: 'cv-archived', on: { click: () => { S.archived = true; renderList(); } } }, [
						el('span', { class: 'cv-archived-ic' }, [icon('archive', 18)]),
						el('b', { text: t('chat.archive.title') }),
						el('span', { class: 'cv-grow' }),
						arch.unread ? el('span', { class: 'cv-badge is-muted', text: String(arch.unread) }) : el('span', { class: 'cv-dim', text: String(arch.count) }),
					]));
				}
				if (labels && sec.chats.length) refs.rows.appendChild(el('div', { class: 'cv-list-sec', text: t('chat.list.chats') }));
			}
			for (const cv of sec.chats) refs.rows.appendChild(rowEl(cv, c));
			const unread = S.convs.reduce((n, x) => n + (x.muted || x.archived ? 0 : (x.unread || 0)), 0);
			refs.count.textContent = unread > 0 ? String(unread) : '';
			refs.count.hidden = unread <= 0;
			refs.listEmpty.hidden = list.length > 0;
			refs.listEmpty.textContent = S.q ? t('chat.noMatch') : (S.filter !== 'all' ? t('chat.filter.empty') : t('chat.noChats'));
		}

		/** Filter chips of the list (Messenger 1.4.0 msg_tools): Alle, Ungelesen, Gruppen, own lists. */
		function renderChips() {
			// Messenger 1.14: „Nur GateControl“ and one chip per service as soon as there is a chat over a bridge
			const nets = CS.bridgeNetworks(S.convs);
			const tools = f14().tools;
			const on = (tools || nets.length > 0) && !S.archived;
			refs.chips.hidden = !on;
			if (!on) { S.filter = 'all'; return; }
			if (S.filter.startsWith('list:') && !S.lists.some((l) => `list:${l.id}` === S.filter)) S.filter = 'all';
			if ((S.filter === 'gc' && !nets.length) || (S.filter.startsWith('net:') && !nets.some((n) => `net:${n.id}` === S.filter))) S.filter = 'all';
			const chips = [
				['all', t('chat.filter.all')],
				...(tools ? [['unread', t('chat.filter.unread')], ['groups', t('chat.filter.groups')]] : []),
				...(nets.length ? [['gc', t('chat.bc.filter_gc')], ...nets.map((n) => [`net:${n.id}`, n.label])] : []),
				...(tools ? S.lists.map((l) => [`list:${l.id}`, l.name]) : []),
			];
			clear(refs.chips);
			const unread = S.convs.filter((x) => !x.archived && (x.unread || 0) > 0).length;
			for (const [k, label] of chips) {
				// Messenger 1.20: the source chips carry the messenger's logo
				const net = k === 'gc' ? 'gatecontrol' : (k.startsWith('net:') ? k.slice(4) : null);
				refs.chips.appendChild(el('button', { type: 'button', class: 'cv-chip-btn', 'data-filter': k, 'aria-pressed': S.filter === k ? 'true' : 'false', on: { click: () => { S.filter = k; renderList(); } } }, [
					net ? netLogo(net, { size: 9, cls: 'cv-chip-net' }) : null,
					el('span', { text: label }),
					k === 'unread' && unread ? el('small', { text: String(unread) }) : null,
				]));
			}
			if (tools) refs.chips.appendChild(iconBtn('plus', t('chat.lists.add'), () => openSettings('lists'), 'cv-ib-flat cv-ib-sm cv-chip-add'));
		}

		function inboxRowEl() {
			const r = CS.inboxRow(S.inbox, ctx());
			const on = S.cur === 'inbox';
			return el('button', { type: 'button', class: `cv-row is-pinned${on ? ' is-on' : ''}${r.unread ? ' is-unread' : ''}`, role: 'listitem', 'aria-current': on ? 'true' : 'false', on: { click: () => openInboxChat() } }, [
				avatar({ kind: 'icon', icon: 'system' }, 42),
				el('span', { class: 'cv-row-tx' }, [
					el('span', { class: 'cv-row-top' }, [el('b', { class: 'cv-row-name', text: r.title }), el('span', { class: 'cv-row-pin' }, [icon('pin', 12)]), el('span', { class: 'cv-row-time', text: r.time })]),
					el('span', { class: 'cv-row-bottom' }, [el('span', { class: 'cv-row-pv', text: r.text }), r.unread ? el('span', { class: 'cv-badge', text: String(r.unread) }) : null]),
				]),
			]);
		}

		/** A chat in the list; `pinned`: shown under "Angeheftet" (Messenger 1.6 `listPinned`). */
		function rowEl(c, cx, { pinned = false } = {}) {
			const pv = CS.preview(c, cx);
			const on = S.cur === c.id;
			const time = CS.listTime(c.lastMessage ? c.lastMessage.createdAt : (c.updatedAt || c.createdAt), cx);
			const name = CS.title(c, t);
			// Messenger 1.24: „Bot“ behind the name, „340 Mitglieder · …“ before the preview of a large group
			const ex = CS.bridgeExtras(c, t);
			const pvText = ex.members && !pv.typing ? `${ex.members} · ${pv.text}` : pv.text;
			const b = el('button', { type: 'button', class: `cv-row${pinned ? ' is-list-pinned' : ''}${on ? ' is-on' : ''}${c.unread ? ' is-unread' : ''}`, role: 'listitem', 'aria-current': on ? 'true' : 'false', 'data-id': String(c.id), on: { click: () => openChat(c.id) } }, [
				rowAvatar(c),
				el('span', { class: 'cv-row-tx' }, [
					el('span', { class: 'cv-row-top' }, [
						el('b', { class: 'cv-row-name', text: name }),
						// Messenger 1.21: the ways of a person behind the name (no sign at the picture)
						CS.isPerson(c) ? wayLogos(c, 9) : null,
						// Messenger 1.6: a notice channel (GateControl's notifications of one source, read only)
						CS.isNotice(c) ? el('span', { class: 'cv-chip cv-row-tag', text: t('chat.notice.tag') }) : null,
						ex.bot ? el('span', { class: 'cv-chip cv-row-tag', 'data-tag': 'bot', text: t('chat.bc.bot') }) : null,
						pinned ? el('span', { class: 'cv-row-pin' }, [icon('pin', 12)]) : null,
						c.muted ? el('span', { class: 'cv-row-muted', title: t('chat.mute.always') }, [icon('bellOff', 12)]) : null,
						el('span', { class: 'cv-row-time', text: time }),
					]),
					el('span', { class: 'cv-row-bottom' }, [
						el('span', { class: `cv-row-pv${pv.typing ? ' is-typing' : ''}`, text: pvText }),
						c.outbox ? el('span', { class: 'cv-row-out', title: t('chat.outbox.waiting') }, [icon('clock', 12)]) : null,
						c.unread ? el('span', { class: `cv-badge${c.muted ? ' is-muted' : ''}`, text: String(c.unread) }) : null,
					]),
				]),
			]);
			b.setAttribute('aria-label', `${name}${ex.bot ? ` (${t('chat.bc.bot')})` : ''}${c.unread ? `, ${c.unread}` : ''}: ${pvText}`);
			return b;
		}

		/** List avatar; a direct chat shows "online" as a dot (Messenger 1.4.0 privacy2). */
		function rowAvatar(c) {
			if (CS.bridgeOf(c)) return convAvatar(c, 42);
			const a = avatar(CS.avatarOf(c), 42);
			if (c.kind === 'direct' && c.peer && c.peer.online === true) {
				return el('span', { class: 'cv-av-wrap' }, [a, el('span', { class: 'cv-online', title: t('chat.seen.online') })]);
			}
			return a;
		}

		// ── Open / close ─────────────────────────────────────

		function reportOpen() {
			const visible = S.shown && document.visibilityState === 'visible' && document.hasFocus();
			api.open(typeof S.cur === 'number' ? S.cur : null, visible).catch(() => {});
			if (S.cur === 'inbox' && visible) markInboxSeen();
		}

		async function openChat(id0) {
			// Messenger 1.21: a way of a person opens the person (its entry's id)
			let id = id0;
			const known = entryOf(id);
			if (known) id = known.id;
			const c = conv(id);
			if (!c) {
				// From a toast before the list knew it.
				const r = await api.conversation(id).catch(() => null);
				if (!r || !r.conversation) return;
				id = r.conversation.id;
				await refreshList();
			}
			const cc = conv(id);
			if (!cc) return;
			if (S.cur === 'inbox') stopInboxObs();
			if (S.cur !== id) {
				stopRec(false);
				S.reply = null;
				S.edit = null;
				closeSearch();
				S.view = null;
				S.way = null;
				S.once = null;
				// Messenger 1.21: a person's ways are mixed by time — no unread line by id
				S.unreadFrom.set(id, cc.unread > 0 && cc.me && !CS.isPerson(cc) ? cc.me.lastReadId || 0 : null);
			}
			S.cur = id;
			rootEl.setAttribute('data-pane', 'chat');
			refs.pick.hidden = true;
			refs.head.hidden = false;
			renderList();
			renderHead();
			renderComposer(true);
			renderInfo();
			const cached = await api.messages(id, { cached: true }).catch(() => null);
			if (S.cur === id && cached && cached.ok !== false && (cached.messages.length || cached.pending.length)) { S.view = cached; renderMessages('bottom'); }
			reportOpen();
			const fresh = await api.messages(id).catch(() => null);
			if (S.cur !== id) return;
			if (fresh && fresh.ok !== false) {
				const first = !S.view;
				S.view = fresh;
				renderMessages(first ? 'bottom' : 'keep');
			} else if (!S.view) {
				clear(refs.msgs).appendChild(el('div', { class: 'cv-empty', text: CS.errorText(fresh, t) }));
			}
			// a chat over a bridge stored while its link was not well (abgemeldet, …): read again, so the bar does not hold on
			// to a state that is long gone
			if (CS.bridgeRecheck(curConv())) {
				const r = await api.conversation(id).catch(() => null);
				if (S.cur === id && r && r.ok !== false && r.conversation) await refreshList();
			}
			if (S.cur === id && refs.input && document.activeElement !== refs.q) refs.input.focus();
		}

		function closeChat() {
			stopRec(false);
			stopInboxObs();
			S.cur = null;
			S.view = null;
			S.infoOpen = false;
			rootEl.setAttribute('data-pane', 'list');
			refs.pick.hidden = false;
			refs.head.hidden = true;
			refs.bars.hidden = true;
			refs.composer.hidden = true;
			refs.toLatest.hidden = true;
			closeSearch();
			clear(refs.msgs);
			renderInfo();
			renderList();
			reportOpen();
		}

		// ── Pinned "GateControl" (notification inbox) ────────
		// Entries are marked read one by one once they have been in view while
		// the window is shown (notify.read(ids) → core ack of their seqs with
		// state "read"), not all at once when the chat is opened.

		let inboxObs = null;
		const inboxInView = new Set();   // unread entries in view right now
		const inboxSeenQ = new Set();    // seen, waiting for the next read call
		const inboxSent = new Map();     // id → time read was asked (no second call)
		let inboxReadTimer = null;

		async function loadInbox() {
			if (!o.notify) return;
			const r = await o.notify.list({ limit: 100 }).catch(() => null);
			if (!r) return;
			S.inbox = { items: Array.isArray(r.items) ? r.items : [], unread: Number(r.unread) || 0 };
			// A read that did not arrive may be asked again after a while.
			const now = Date.now();
			for (const e of S.inbox.items) if (e.state === 'delivered' && inboxSent.has(e.id) && now - inboxSent.get(e.id) > 10000) inboxSent.delete(e.id);
			renderList();
			if (S.cur === 'inbox') renderInbox('keep');
		}

		function openInboxChat() {
			stopRec(false);
			S.cur = 'inbox';
			S.view = null;
			S.infoOpen = false;
			S.inboxFrom = CS.inboxFirstUnread(S.inbox);
			closeSearch();
			rootEl.setAttribute('data-pane', 'chat');
			refs.pick.hidden = true;
			refs.head.hidden = false;
			refs.bars.hidden = true;
			refs.composer.hidden = true;
			renderInfo();
			renderList();
			renderInbox('open');
			reportOpen();
		}

		function inboxShown() {
			return S.cur === 'inbox' && S.shown && document.visibilityState === 'visible' && document.hasFocus();
		}

		/** The entries in view count as seen (only while the window is shown). */
		function markInboxSeen() {
			if (!o.notify || !inboxShown()) return;
			for (const id of inboxInView) if (!inboxSent.has(id)) inboxSeenQ.add(id);
			if (!inboxSeenQ.size) return;
			clearTimeout(inboxReadTimer);
			inboxReadTimer = setTimeout(flushInboxRead, 250);
		}

		function flushInboxRead() {
			const ids = [...inboxSeenQ].filter((id) => !inboxSent.has(id));
			inboxSeenQ.clear();
			if (!ids.length || !o.notify) return;
			const now = Date.now();
			for (const id of ids) {
				inboxSent.set(id, now);
				const b = refs.msgs.querySelector(`[data-nid="${id}"]`);
				if (b) b.classList.remove('is-unread');
			}
			o.notify.read(ids).catch(() => {});
		}

		function stopInboxObs() {
			if (inboxObs) inboxObs.disconnect();
			inboxObs = null;
			inboxInView.clear();
		}

		function onInboxIntersect(entries) {
			const viewPx = refs.msgs.clientHeight;
			for (const en of entries) {
				const id = Number(en.target.getAttribute('data-nid'));
				if (en.isIntersecting && CS.inboxSeen(en.intersectionRatio, en.intersectionRect.height, viewPx)) inboxInView.add(id);
				else inboxInView.delete(id);
			}
			markInboxSeen();
		}

		/** mode: 'open' (first unread entry, else the newest) | 'keep' (stay at the bottom, else keep the position) */
		function renderInbox(mode = 'keep') {
			const unread = Number(S.inbox.unread) || 0;
			clear(refs.head).append(...[
				iconBtn('back', t('chat.common.back'), () => closeChat(), 'cv-ib-flat cv-only-narrow'),
				avatar({ kind: 'icon', icon: 'system' }, 38),
				el('span', { class: 'cv-head-tx' }, [el('b', { text: t('chat.inbox.title') }), el('span', { class: 'cv-head-sub', text: t('chat.inbox.sub') })]),
				el('span', { class: 'cv-grow' }),
				unread > 0 && o.notify ? el('button', { type: 'button', class: 'btn btn-ghost btn-sm cv-inbox-readall', text: t('chat.inbox.readAll'), on: { click: () => { o.notify.read('all').catch(() => {}).then(() => loadInbox()); } } }) : null,
				o.openInbox ? el('button', { type: 'button', class: 'btn btn-sec btn-sm', on: { click: () => o.openInbox(null) } }, [icon('external', 14), t('chat.inbox.openAll')]) : null,
			].filter(Boolean));
			const wasBottom = atBottom();
			const prevTop = refs.msgs.scrollTop;
			if (inboxObs) inboxObs.disconnect();
			inboxInView.clear();
			clear(refs.msgs);
			const items = CS.inboxTimeline(S.inbox);
			if (!items.length) { refs.msgs.appendChild(el('div', { class: 'cv-empty', text: t('chat.inbox.empty') })); return; }
			inboxObs = typeof IntersectionObserver === 'function'
				? new IntersectionObserver(onInboxIntersect, { root: refs.msgs, threshold: [0, 0.25, 0.5, 0.6, 0.75, 1] })
				: null;
			const c = ctx();
			let lastDay = null;
			let anchor = null;
			for (const e of items) {
				const iso = e.created_at || e.received_at;
				const day = CS.dayLabel(iso, c);
				if (day !== lastDay) { refs.msgs.appendChild(el('div', { class: 'cv-day' }, [el('span', { text: day })])); lastDay = day; }
				if (S.inboxFrom !== null && e.id === S.inboxFrom) {
					anchor = el('div', { class: 'cv-unread-line' }, [el('span', { text: t('chat.unreadLine') })]);
					refs.msgs.appendChild(anchor);
				}
				const isUnread = e.state === 'delivered' && !inboxSent.has(e.id);
				const bubble = el('div', { class: `cv-bub cv-in cv-sysbub${isUnread ? ' is-unread' : ''}`, 'data-nid': String(e.id) }, [
					el('b', { class: 'cv-sys-title', text: e.title || '—' }),
					e.body ? el('div', { class: 'cv-text', text: e.body }) : null,
				]);
				const actions = Array.isArray(e.actions) ? e.actions : [];
				if (actions.length) {
					bubble.appendChild(el('div', { class: 'cv-sys-actions' }, actions.map((a) => el('button', { type: 'button', class: 'btn btn-sec btn-sm', text: a.label, on: { click: async () => {
						const r = await o.notify.action(e.id, a.id).catch((err) => ({ ok: false, error: err && err.message }));
						if (r && r.ok === false) toast(CS.errorText(r, t), 'error');
						loadInbox();
					} } }))));
				}
				bubble.appendChild(el('div', { class: 'cv-meta' }, [el('span', { text: CS.hm(iso, c.locale) })]));
				refs.msgs.appendChild(bubble);
				if (isUnread) {
					if (inboxObs) inboxObs.observe(bubble);
					else inboxInView.add(e.id); // no observer: everything shown counts as seen
				}
			}
			if (mode === 'open') {
				if (anchor) refs.msgs.scrollTop += anchor.getBoundingClientRect().top - refs.msgs.getBoundingClientRect().top - 8;
				else scrollBottom(false);
			} else if (wasBottom) scrollBottom(false);
			else refs.msgs.scrollTop = prevTop;
			if (!inboxObs) markInboxSeen();
		}

		// ── Header ───────────────────────────────────────────

		function renderHead() {
			const c = curConv();
			if (!c) return;
			const cx = ctx();
			const sub = CS.headSub(c, cx);
			clear(refs.head).append(...[
				iconBtn('back', t('chat.common.back'), () => closeChat(), 'cv-ib-flat cv-only-narrow'),
				el('button', { type: 'button', class: 'cv-head-who', 'aria-label': t('chat.info.open'), on: { click: () => toggleInfo() } }, [
					convAvatar(c, 38),
					el('span', { class: 'cv-head-tx' }, [el('b', { text: CS.title(c, t) }), sub.person
						// Messenger 1.21: the logos of the ways (1.27: only the logos, „über <Dienst>“ on each)
						? el('span', { class: 'cv-head-sub cv-head-ways', role: 'img', 'aria-label': sub.text, title: sub.text }, [wayLogos(c, 10)])
						: el('span', { class: `cv-head-sub${sub.typing ? ' is-typing' : ''}`, text: sub.text })]),
				]),
				el('span', { class: 'cv-grow' }),
				// Messenger 1.20: a channel's bell — struck through while it sends no pushes (the default)
				CS.isChannel(c) ? bellBtn(c) : null,
				iconBtn('search', t('chat.search.inChat'), () => toggleSearch(), 'cv-ib-flat'),
				iconBtn('info', t('chat.info.open'), () => toggleInfo(), `cv-ib-flat${S.infoOpen ? ' is-on' : ''}`),
			].filter(Boolean));
			const subEl = refs.head.querySelector('.cv-head-sub');
			if (subEl && sub.online) subEl.classList.add('is-online');
			renderBars();
			renderSrc();
		}

		/** Messenger 1.21: the source chips of a person's shared history (Alle · GateControl · WhatsApp). */
		function renderSrc() {
			const c = curConv();
			clear(refs.src);
			const chips = CS.sourceChips(c, t);
			refs.src.hidden = chips.length < 2;
			if (refs.src.hidden) return;
			for (const ch of chips) {
				refs.src.appendChild(el('button', { type: 'button', class: 'cv-chip-btn', 'data-way': ch.way || 'all', 'aria-pressed': (S.way || null) === ch.way ? 'true' : 'false', on: { click: () => setWay(ch.way) } }, [
					ch.way ? netLogo(ch.way, { size: 9, cls: 'cv-chip-net' }) : null,
					el('span', { text: ch.label }),
				]));
			}
		}

		async function setWay(way) {
			const c = curConv();
			if (!c || (S.way || null) === way || typeof api.personWay !== 'function') return;
			S.way = way;
			renderSrc();
			const r = await api.personWay(c.id, way).catch(() => null);
			if (S.cur !== c.id || S.way !== way) return;
			if (r && r.ok !== false) { S.view = r; renderMessages('bottom'); } else toast(CS.errorText(r, t), 'error');
		}

		/** Messenger 1.20: the bell of a channel → PATCH { notify: all | none }. */
		function bellBtn(c) {
			const label = c.muted ? t('chat.ch.bellOn') : t('chat.ch.bellOff');
			const b = iconBtn(c.muted ? 'bellOff' : 'bell', label, () => setChannelBell(c, !!c.muted), 'cv-ib-flat cv-chan-bell');
			b.setAttribute('aria-pressed', c.muted ? 'false' : 'true');
			return b;
		}
		function setChannelBell(c, on) {
			return patchConv(c, { notify: on ? 'all' : 'none', mutedUntil: null });
		}

		/**
		 * Bars under the header (Messenger 1.4.0): the next event of the chat
		 * (`nextEvent`) and the pinned messages (`pinned`, one at a time; a click
		 * jumps to it and shows the next one).
		 */
		function renderBars() {
			const c = curConv();
			clear(refs.bars);
			if (!c || typeof S.cur !== 'number') { refs.bars.hidden = true; return; }
			const cx = ctx();
			const f = f14();
			bridgeBars(c);
			const ne = f.events && c.nextEvent && c.nextEvent.messageId ? c.nextEvent : null;
			if (ne) {
				const when = CS.shortWhen(ne.startsAt, cx);
				refs.bars.appendChild(el('button', { type: 'button', class: 'cv-bar cv-bar-event', on: { click: () => jumpTo(ne.messageId) } }, [
					icon('calendar', 16),
					el('span', { class: 'cv-bar-tx' }, [el('b', { text: ne.title || '' }), el('span', { text: [when, t('chat.event.yesN', { n: Number(ne.yesCount) || 0 })].filter(Boolean).join(' · ') })]),
					el('span', { class: 'cv-bar-go', text: t('chat.event.view') }),
				]));
			}
			const pins = f.tools && Array.isArray(c.pinned) ? c.pinned.filter((x) => Number.isSafeInteger(x)) : [];
			if (pins.length) {
				let i = S.pinIdx.get(c.id) || 0;
				if (i >= pins.length) i = 0;
				const id = pins[pins.length - 1 - i];
				const m = S.view ? S.view.messages.find((x) => x.id === id) : null;
				const text = m ? CS.summary(m, c, cx) : t('chat.pin.message');
				refs.bars.appendChild(el('div', { class: 'cv-bar cv-bar-pin' }, [
					el('button', { type: 'button', class: 'cv-bar-main', 'aria-label': t('chat.pin.jump'), on: { click: () => { S.pinIdx.set(c.id, (i + 1) % pins.length); jumpTo(id); renderBars(); } } }, [
						icon('thumbtack', 16),
						el('span', { class: 'cv-bar-tx' }, [el('b', { text: pins.length > 1 ? t('chat.pin.titleN', { i: i + 1, n: pins.length }) : t('chat.pin.title') }), el('span', { text })]),
					]),
					c.can && c.can.pin ? iconBtn('close', t('chat.pin.unpin'), () => pinMsg(c, id, false), 'cv-ib-flat cv-ib-sm', { 'data-del': 'chat-pins', 'data-del-id': id }) : null,
				]));
			}
			refs.bars.hidden = !refs.bars.childNodes.length;
		}

		/**
		 * Messenger 1.14, a chat over a bridge: why it takes nothing right now (not reachable, signed out — with
		 * „Neu verknüpfen“ —, not linked, locked, switched off, no longer in the chat) and the line „Dieser Chat läuft
		 * über WhatsApp – nicht nur über deinen Server.“ with „Mehr“; on the first visit of a service the explanation
		 * stands open until „Verstanden“.
		 */
		function bridgeBars(c) {
			const b = CS.bridgeOf(c);
			if (!b) return;
			const network = CS.bridgeLabel(c);
			// Messenger 1.20: a channel — read only, muted until its bell is on; when the bridge is away new posts come later
			if (CS.isChannel(c)) {
				if (b.state === 'unreachable') {
					refs.bars.appendChild(el('div', { class: 'cv-bc-state is-warn', role: 'status', 'data-state': 'channel_down' }, [icon('alert', 16), el('span', { class: 'cv-bc-tx', text: t('chat.ch.down', { network }) })]));
					return;
				}
				const block = CS.bridgeBlock(c);
				if (block) {
					refs.bars.appendChild(el('div', { class: `cv-bc-state${block.warn ? ' is-warn' : ''}`, role: 'status', 'data-state': block.key }, [icon(block.warn ? 'alert' : 'info', 16), el('span', { class: 'cv-bc-tx', text: t(`chat.bc.${block.key}`, { network }) })]));
					return;
				}
				refs.bars.appendChild(el('div', { class: 'cv-bc-strip cv-chan-bar' }, [
					icon('info', 14),
					el('span', { class: 'cv-bc-tx', text: [t('chat.ch.bar', { network }), c.muted ? t('chat.ch.barMuted') : null].filter(Boolean).join(' ') }),
					c.muted ? el('button', { type: 'button', class: 'cv-bc-more', 'data-act': 'bell-on', text: t('chat.ch.turnOn'), on: { click: () => setChannelBell(c, true) } }) : null,
				]));
				return;
			}
			const block = CS.bridgeBlock(c);
			if (block) {
				refs.bars.appendChild(el('div', { class: `cv-bc-state${block.warn ? ' is-warn' : ''}`, role: 'status', 'data-state': block.key }, [
					icon(block.warn ? 'alert' : 'info', 16),
					el('span', { class: 'cv-bc-tx', text: t(`chat.bc.${block.key}`, { network }) }),
					block.relink && f14().linked && settings ? el('button', { type: 'button', class: 'btn btn-sec btn-sm', 'data-act': 'relink', text: t('chat.bc.relink'), on: { click: () => openSettings('linked') } }) : null,
				]));
			}
			if (S.bridgeIntro === c.id || !introSeen(b.network)) {
				refs.bars.appendChild(el('div', { class: 'cv-bc-first' }, [
					el('b', { text: t('chat.bc.first_title', { network }) }),
					el('p', { text: t('chat.bc.first_lead', { network }) }),
					el('ul', null, ['first_1', CS.bridgeTakesFiles(c) ? 'first_2_media' : 'first_2', 'first_3'].map((k) => el('li', { text: t(`chat.bc.${k}`, { network }) }))),
					el('button', { type: 'button', class: 'btn btn-pri btn-sm', 'data-act': 'intro-ok', text: t('chat.bc.first_ok'), on: { click: () => { markIntro(b.network); S.bridgeIntro = null; renderBars(); } } }),
				]));
			} else {
				refs.bars.appendChild(el('div', { class: 'cv-bc-strip' }, [
					icon('info', 14),
					el('span', { class: 'cv-bc-tx', text: t('chat.bc.strip', { network }) }),
					el('button', { type: 'button', class: 'cv-bc-more', 'data-act': 'intro', text: t('chat.bc.more'), on: { click: () => { S.bridgeIntro = c.id; renderBars(); } } }),
				]));
			}
			// Messenger 1.23: Signal — the safety numbers stay in the Signal app; a timer of the chat is set there only
			if (b.network === 'signal') refs.bars.appendChild(el('div', { class: 'cv-bc-strip', 'data-strip': 'signal-safety' }, [icon('lock', 14), el('span', { class: 'cv-bc-tx', text: t('chat.bc.signal_safety') })]));
			if (Number.isSafeInteger(c.disappearingS) && c.disappearingS > 0) {
				refs.bars.appendChild(el('div', { class: 'cv-bc-strip', 'data-strip': 'timer' }, [icon('timer', 14), el('span', { class: 'cv-bc-tx', text: t('chat.bc.timer', { time: CS.disLabel(c.disappearingS, t), network }) })]));
			}
		}

		/**
		 * Messenger 1.17: „Laden“ at a file of the older history → POST messages/:id/fetch; the placeholder then reads
		 * „wird geladen …“ and the file follows by itself (message.update). Nothing to fetch any more (400 invalid) or
		 * any other refusal → said in a toast, „Laden“ can be pressed again.
		 */
		async function fetchOld(m) {
			if (S.fetching.has(m.id)) return;
			S.fetching.add(m.id);
			renderMessages('stay');
			const r = await api.fetchFile(m.id).catch((e) => ({ ok: false, error: e && e.message }));
			S.fetching.delete(m.id);
			if (!r || r.ok === false) toast(r && r.code === 'invalid' ? t('chat.bc.fetch_invalid') : CS.errorText(r, t), 'error');
			renderMessages('stay');
		}

		async function resendMsg(m) {
			const r = await api.resend(m.id).catch((e) => ({ ok: false, error: e && e.message }));
			if (r && r.ok === false) toast(CS.errorText(r, t), 'error');
		}

		async function pinMsg(c, messageId, pinned) {
			const r = await api.pin(c.id, messageId, pinned).catch((e) => ({ ok: false, error: e && e.message }));
			if (!r || r.ok === false) { toast(CS.errorText(r, t), 'error'); return; }
			await refreshList();
		}

		// ── Messages ─────────────────────────────────────────

		function atBottom() {
			return refs.msgs.scrollHeight - refs.msgs.scrollTop - refs.msgs.clientHeight < 80;
		}
		function scrollEnd(smooth) {
			refs.msgs.scrollTo({ top: refs.msgs.scrollHeight, behavior: smooth ? 'smooth' : 'auto' });
			refs.toLatest.hidden = !(S.view && S.view.detached);
		}
		/** To the newest message — out of a jump window first (reload the newest page). */
		function scrollBottom(smooth) {
			if (S.view && S.view.detached) { goLatest(); return; }
			scrollEnd(smooth);
		}
		async function goLatest() {
			const id = S.cur;
			if (typeof id !== 'number') return;
			const r = await api.messages(id).catch(() => null);
			if (S.cur !== id || !r || r.ok === false) return;
			S.view = r;
			renderMessages('bottom');
		}

		/** mode: 'bottom' | 'keep' (stay at the bottom, else keep the position) | 'prepend' | 'stay' (keep the position) */
		function renderMessages(mode = 'keep') {
			const c = curConv();
			const v = S.view;
			if (!c || !v) return;
			// A jump window does not follow new messages: no auto-scroll to its end.
			if (v.detached && mode === 'keep') mode = 'stay';
			const wasBottom = atBottom();
			const prevHeight = refs.msgs.scrollHeight;
			const prevTop = refs.msgs.scrollTop;
			const cx = ctx();
			clear(refs.msgs);
			if (v.hasMore && v.messages.length) {
				refs.msgs.appendChild(el('button', { type: 'button', class: 'cv-older btn btn-ghost btn-sm', text: t('chat.loadOlder'), on: { click: () => loadOlder() } }));
			}
			if (!v.messages.length && !v.pending.length) {
				// Messenger 1.16: a chat just started by number — the number only from this session's memory, never stored
				// 1.18: … or with a contact of „Neuer Chat“ (WhatsApp, the address book)
				const st = S.startedByNumber && S.startedByNumber.id === c.id ? S.startedByNumber : null;
				if (st && CS.bridgeOf(c)) refs.msgs.appendChild(el('div', { class: 'cv-sys', 'data-sys': 'new-chat' }, [el('span', { text: CS.startedLine(st, c, t) })]));
				// Messenger 1.20: a channel without posts
				else refs.msgs.appendChild(el('div', { class: 'cv-empty', text: CS.isChannel(c) ? t('chat.ch.empty') : t('chat.empty') }));
			}
			const items = CS.timeline(v.messages, v.pending, c, cx, { unreadFrom: S.unreadFrom.has(c.id) ? S.unreadFrom.get(c.id) : null });
			for (const it of items) {
				if (it.type === 'day') refs.msgs.appendChild(el('div', { class: 'cv-day' }, [el('span', { text: it.label })]));
				else if (it.type === 'unread') refs.msgs.appendChild(el('div', { class: 'cv-unread-line' }, [el('span', { text: t('chat.unreadLine') })]));
				// Messenger 1.21: a message of a person is drawn as in its way's own chat (plus the way's logo)
				else refs.msgs.appendChild(it.m.kind === 'system' ? systemEl(it.m, CS.msgConv(c, it.m), cx) : bubbleEl(it, CS.msgConv(c, it.m), cx, CS.isPerson(c) ? c : null));
			}
			if (v.detached && v.hasMoreAfter) {
				refs.msgs.appendChild(el('button', { type: 'button', class: 'cv-newer btn btn-ghost btn-sm', text: t('chat.toLatest'), on: { click: () => goLatest() } }));
			}
			if (v.offline) refs.msgs.appendChild(el('div', { class: 'cv-note', text: t('chat.offline') }));
			if (v.detached) refs.toLatest.hidden = false;
			// a new message of someone else in the open chat: the sound of this PC
			const last = v.detached ? null : v.messages[v.messages.length - 1];
			const seen = S.newest.get(c.id);
			// Messenger 1.17: older messages of the history (at night, as read) make no sound
			if (last && seen !== undefined && last.id > seen && !last.mine && last.kind !== 'system' && !S.quietRender && S.shown && document.visibilityState === 'visible') playSound('in');
			if (last) S.newest.set(c.id, Math.max(seen || 0, last.id));
			if (refs.bars.querySelector('.cv-bar-pin') || (c.pinned && c.pinned.length)) renderBars();
			if (mode === 'bottom' || (mode === 'keep' && wasBottom)) scrollEnd(false);
			else if (mode === 'prepend') refs.msgs.scrollTop = refs.msgs.scrollHeight - prevHeight + prevTop;
			else refs.msgs.scrollTop = prevTop;
		}

		function systemEl(m, c, cx) {
			return el('div', { class: 'cv-sys', 'data-id': String(m.id) }, [el('span', { text: CS.systemText(m, c, cx) })]);
		}

		function ticks(status) {
			if (!status) return null;
			const map = { pending: 'clock', failed: 'alert', sent: 'check', delivered: 'checks', read: 'checks' };
			const s = el('span', { class: `cv-tick is-${status}`, title: t(`chat.status.${status}`), 'aria-label': t(`chat.status.${status}`) }, [icon(map[status], 14, '2.2')]);
			return s;
		}

		function quoteEl(q, c, cx) {
			if (!q) return null;
			const name = q.missing ? '' : CS.quoteName(q, c, cx);
			const text = q.missing ? t('chat.msg.quoteMissing') : (q.deleted ? t('chat.msg.deleted') : (q.text || t(`chat.kind.${q.kind || 'text'}`)));
			return el('button', { type: 'button', class: 'cv-quote', on: { click: (e) => { e.stopPropagation(); if (q.id && !q.missing) jumpTo(q.id); } } }, [
				name ? el('b', { text: name }) : null,
				el('span', { text }),
			]);
		}

		function bubbleEl(it, c, cx, person = null) {
			const m = it.m;
			const mine = !!m.mine;
			const wrap = el('div', { class: `cv-msg${mine ? ' is-out' : ' is-in'}${it.cont ? ' is-cont' : ''}`, 'data-id': m.id ? String(m.id) : '', 'data-client': m.clientId || '' });
			// Messenger 1.14: a contact of another messenger (no account: `bridge.sender`)
			const contact = m.bridge && m.bridge.sender ? m.bridge.sender : null;
			// Messenger 1.20: in a channel everything comes from the channel — no sender picture, no name
			const chan = CS.isChannel(c);
			if (chan) {
				// nothing in front of the bubble
			} else if (!mine && c.kind === 'group' && !it.cont && contact) {
				// Messenger 1.15: the contact's picture (`avatarMediaId`), fetched once a message of theirs was shown
				const cav = typeof contact.avatarMediaId === 'string' && contact.avatarMediaId ? contact.avatarMediaId : null;
				wrap.appendChild(el('span', { class: 'cv-msg-av' }, [avatar(contact.name ? { ...CS.personAvatar({ name: contact.name }), mediaId: cav } : { kind: 'icon', icon: 'gone', mediaId: cav }, 28)]));
			} else if (!mine && c.kind === 'group' && !it.cont) {
				const p = CS.member(c, m.senderId);
				wrap.appendChild(el('span', { class: 'cv-msg-av' }, [avatar(p && !p.gone ? CS.personAvatar(p) : { kind: 'icon', icon: m.senderId === null ? 'system' : 'gone' }, 28)]));
			} else if (!mine && c.kind === 'group') {
				wrap.appendChild(el('span', { class: 'cv-msg-av' }));
			}
			const richKind = !m.deleted && (!CS.isShownKind(m) || ['poll', 'event', 'arrival', 'action', 'card'].includes(m.kind));
			const b = el('div', { class: `cv-bub${mine ? ' cv-out' : ' cv-in'}${m.deleted ? ' is-deleted' : ''}${m.pending ? ' is-pending' : ''}${m.failed ? ' is-failed' : ''}${richKind ? ` cv-bub-rich is-${CS.isShownKind(m) ? m.kind : 'unknown'}` : ''}` });
			if (!mine && c.kind === 'group' && !it.cont && !chan) {
				const p = CS.member(c, m.senderId);
				const name = el('b', { class: 'cv-sender', text: CS.senderName(m, c, cx) });
				if (p && p.colorHex) name.style.color = p.colorHex;
				b.appendChild(name);
			}
			if (m.deleted) {
				b.appendChild(el('div', { class: 'cv-text cv-dim', text: mine ? t('chat.msg.deletedMine') : t('chat.msg.deleted') }));
			} else {
				if (m.replyTo) b.appendChild(quoteEl(m.replyTo, c, cx));
				if (m.replyStory) b.appendChild(storyQuoteEl(m.replyStory, c, cx));
				// Messenger 1.20: the link preview on top of the bubble
				const lp = CS.linkPreview(m);
				if (lp) b.appendChild(linkPreviewEl(lp));
				// Messenger 1.14: a file or kind of message that does not cross the bridge yet — said, never swallowed;
				// 1.15: „wird geladen …“ while the server fetches it, why it failed, a location on the map
				const ph = CS.placeholderOf(m);
				if (ph && ph.geo) b.appendChild(locationEl({ location: { lat: ph.geo.lat, lon: ph.geo.lon, label: m.text || null } }));
				else if (ph) {
					b.appendChild(el('div', { class: `cv-bc-ph${ph.state ? ` is-${ph.state}` : ''}${ph.reason === 'infected' ? ' is-infected' : ''}`, 'data-ph': ph.kind, 'data-state': ph.state || '', 'aria-busy': ph.state === 'loading' ? 'true' : null }, [
						icon(ph.state === 'failed' && ph.reason === 'infected' ? 'shield' : ph.kind === 'unsupported' ? 'info' : ph.kind === 'view_once' ? 'eye' : (ph.kind === 'image' || ph.kind === 'sticker' ? 'image' : ph.kind === 'video' ? 'video' : ph.kind === 'location' ? 'pin' : ph.kind === 'file' ? 'file' : 'mic'), 14),
						el('span', { text: CS.placeholderText(m, c, t) }),
					]));
					// Messenger 1.17: a file of the older history — fetched only when asked for
					if (ph.state === 'on_request' && typeof api.fetchFile === 'function') {
						b.appendChild(el('div', { class: 'cv-bc-fetch' }, [el('button', {
							type: 'button', class: 'btn btn-sec btn-sm', 'data-act': 'fetch', text: t('chat.bc.ph_fetch'), disabled: S.fetching.has(m.id) ? true : null,
							on: { click: (e) => { e.stopPropagation(); fetchOld(m); } },
						})]));
					}
					// Messenger 1.19: a file that failed and may be asked for once more
					if (ph.retry && typeof api.fetchFile === 'function') {
						b.appendChild(el('div', { class: 'cv-bc-fetch' }, [el('button', {
							type: 'button', class: 'btn btn-sec btn-sm', 'data-act': 'retry-file', disabled: S.fetching.has(m.id) ? true : null,
							on: { click: (e) => { e.stopPropagation(); fetchOld(m); } },
						}, [icon('retry', 13), t('chat.bc.ph_retry')])]));
					}
				}
				// Messenger 1.11: a file the host's virus scan checks or blocked — the state instead of picture / player / file
				const sc = CS.mediaScan(m, t);
				if (sc && sc.blocked && (m.kind === 'image' || m.kind === 'voice' || m.kind === 'file')) b.appendChild(blockedEl(m, sc));
				else if (m.kind === 'image') b.appendChild(imageEl(m));
				else if (m.kind === 'voice') b.appendChild(voiceEl(m));
				else if (m.kind === 'file') b.appendChild(CS.videoInfo(m) ? videoEl(m, cx) : fileEl(m, cx));
				else if (m.kind === 'location') b.appendChild(locationEl(m));
				if (sc && !sc.blocked && sc.text) b.appendChild(el('div', { class: `cv-scan-line${sc.warn ? ' is-warn' : ''}` }, [sc.warn ? icon('shield', 12) : null, el('span', { text: sc.text })]));
				const rb = richKind ? richBody(m, c, cx) : null;
				if (rb) b.appendChild(rb);
				if (m.undecryptable) b.appendChild(el('div', { class: 'cv-text cv-dim', text: t('chat.msg.undecryptable') }));
				// Messenger 1.20: the format of the text (`marks`) and clickable addresses — in every chat
				else if (m.text && m.kind !== 'location' && !(ph && ph.geo) && !(rb && (m.kind === 'card' || !CS.isShownKind(m)))) b.appendChild(richTextEl(m.text, m.marks));
			}
			const pmLine = CS.placeMessageLine(m, t);
			const meta = el('div', { class: 'cv-meta' }, [
				m.expiresAt ? el('span', { class: 'cv-exp', title: t('chat.msg.expires', { time: CS.when(m.expiresAt, cx.locale) }) }, [icon('timer', 11)]) : null,
				m.editedAt && !m.deleted ? el('span', { text: t('chat.msg.edited') }) : null,
				// Messenger 1.21: the way of a message in a person's shared history
				person && CS.wayOf(m) ? netLogo(CS.wayOf(m), { size: 9, label: t('chat.person.via', { network: CS.wayLabel(CS.wayOf(m)) }), cls: 'cv-way cv-msg-way' }) : null,
				// Messenger 1.27: sent by a place message — „Ortsnachricht · Zuhause“ (only the sender sees it)
				pmLine ? el('span', { class: 'cv-pmline' }, [icon('pin', 11), el('span', { text: pmLine })]) : null,
				el('span', { text: CS.hm(m.createdAt, cx.locale) }),
				mine ? ticks(it.status) : null,
			]);
			b.appendChild(meta);
			// Messenger 1.11: refused because of the file (malware / not checkable) — not sent again
			const notSent = m.pending && m.failed ? CS.notSentText(m, t) : null;
			if (m.pending && m.failed) {
				b.appendChild(el('div', { class: 'cv-failed' }, [
					notSent ? icon('shield', 13) : null,
					el('span', { text: notSent || t('chat.outbox.failed', { error: m.error === 'bridge_media_type' ? CS.mediaTypeText(m.reason, c, t) : CS.errorText(m.error, t) }) }),
					notSent ? null : el('button', { type: 'button', class: 'btn btn-sec btn-xs', on: { click: () => api.retry(m.clientId) } }, [icon('retry', 13), t('chat.outbox.retry')]),
					el('button', { type: 'button', class: 'btn btn-ghost btn-xs', 'data-del': 'chat-outbox', 'data-del-id': m.clientId, text: t('chat.outbox.discard'), on: { click: () => { for (const map of [S.local, S.localVideo]) { const u = map.get(m.clientId); if (u) { URL.revokeObjectURL(u); map.delete(m.clientId); } } api.discard(m.clientId); } } }),
				]));
			} else if (m.pending && m.scanWait) {
				// Messenger 1.15: 423 scan_pending — the file is still being checked, the queue sends it again by itself
				b.appendChild(el('div', { class: 'cv-waiting', 'data-wait': 'scan', text: t('chat.bc.scan_wait') }));
			} else if (m.pending && m.error) {
				b.appendChild(el('div', { class: 'cv-waiting', text: t('chat.outbox.waiting') }));
			}
			// Messenger 1.14: stored here, but the bridge did not take it — why, and „Erneut senden“
			const bf = CS.bridgeFailure(m, t);
			if (bf) {
				b.classList.add('is-failed');
				const again = el('button', { type: 'button', class: 'btn btn-sec btn-xs', 'data-act': 'resend', on: { click: async () => { again.disabled = true; await resendMsg(m); again.disabled = false; } } }, [icon('retry', 13), t('chat.bc.resend')]);
				b.appendChild(el('div', { class: 'cv-failed cv-bc-failed' }, [el('span', { text: bf.text }), c.can && c.can.send ? again : null]));
			}
			if (!m.deleted && Array.isArray(m.reactions) && m.reactions.length) b.appendChild(reactionsEl(m, c, cx));
			// Messenger 1.20: in a channel only the person's own reaction shows — said under it
			if (chan && !m.deleted && CS.hasOwnReaction(m, cx)) b.appendChild(el('div', { class: 'cv-chan-note', 'data-note': 'reactions' }, [icon('info', 12), el('span', { text: t('chat.ch.reactions', { network: CS.bridgeLabel(c) }) })]));
			const body = el('div', { class: 'cv-msg-body' }, [b]);
			if (!m.pending) {
				const acts = CS.messageActions(m, c, cx);
				const tools = el('div', { class: 'cv-tools' }, [
					acts.reply ? iconBtn('reply', t('chat.msg.reply'), (e) => { e.stopPropagation(); startReply(m); }, 'cv-ib-sm') : null,
					iconBtn('more', t('chat.msg.more'), (e) => { e.stopPropagation(); openMenu(m, wrap, e.currentTarget); }, 'cv-ib-sm'),
				]);
				body.appendChild(tools);
				b.addEventListener('contextmenu', (e) => { e.preventDefault(); openMenu(m, wrap, b); });
				b.addEventListener('dblclick', (e) => { if (acts.reply && !(e.target.closest && e.target.closest('button,audio,a'))) startReply(m); });
			}
			wrap.appendChild(body);
			return wrap;
		}

		/** Messenger 1.20: open an address of a message in the browser (only http / https; main checks it again). */
		function openLink(href) {
			const u = CS.safeHref(href);
			if (u && root.gatecontrol && root.gatecontrol.shell) root.gatecontrol.shell.openExternal(u);
		}

		/**
		 * Messenger 1.20: a text with its format and clickable addresses (CS.richText) — built from text nodes and elements,
		 * never HTML of anybody else.
		 */
		function richTextEl(text, marks) {
			const box = el('div', { class: 'cv-text' });
			for (const seg of CS.richText(text, marks)) {
				let node = seg.href
					? el('a', { class: 'cv-link', href: seg.href, title: seg.href, 'aria-label': `${seg.text} – ${t('chat.msg.openLink')}`, text: seg.text, on: { click: (e) => { e.preventDefault(); e.stopPropagation(); openLink(seg.href); } } })
					: document.createTextNode(seg.text);
				for (const [k, tag] of [['code', 'code'], ['strike', 's'], ['italic', 'i'], ['bold', 'b']]) {
					if (seg[k]) { const w = el(tag, { class: `cv-mk-${k}` }); w.appendChild(node); node = w; }
				}
				box.appendChild(node);
			}
			return box;
		}

		/** Messenger 1.20: a link preview — picture, title, description, site; a click opens the address in the browser. */
		function linkPreviewEl(p) {
			const card = el('button', { type: 'button', class: 'cv-lp', title: p.href, 'aria-label': [p.title, t('chat.msg.openLink')].filter(Boolean).join(' – '), on: { click: (e) => { e.stopPropagation(); openLink(p.href); } } });
			const im = p.image;
			if (im && im.loading) {
				card.appendChild(el('span', { class: 'cv-lp-wait', style: im.w && im.h ? `aspect-ratio:${im.w} / ${im.h}` : null }, [icon('image', 16), el('span', { text: t('chat.ch.picLoading') })]));
			} else if (im && im.mediaId) {
				const pic = el('span', { class: 'cv-lp-pic', style: im.w && im.h ? `aspect-ratio:${im.w} / ${im.h}` : null });
				card.appendChild(pic);
				mediaUrl(im.mediaId).then((u) => { if (u) pic.appendChild(el('img', { src: u, alt: '', draggable: 'false' })); else pic.remove(); });
			}
			card.appendChild(el('span', { class: 'cv-lp-tx' }, [
				p.title ? el('b', { text: p.title }) : null,
				p.description ? el('span', { text: p.description }) : null,
				el('small', { text: p.site }),
			]));
			return card;
		}

		/** Messenger 1.4.0 kinds (chat-rich.js); without the module: the "newer version" bubble. */
		function richBody(m, c, cx) {
			if (rich) return rich.body(m, c, cx);
			return el('div', { class: 'cv-text cv-dim cv-unsupported' }, [icon('info', 14), el('span', { text: t('chat.msg.unsupported') })]);
		}

		/** The story a message answers (Messenger 1.4.0 `replyStory`). */
		function storyQuoteEl(rs, c, cx) {
			const pv = rs.preview || {};
			const owner = rs.ownerId != null ? CS.nameOf(c, rs.ownerId, cx) : '';
			const box = el('div', { class: 'cv-quote cv-quote-story' }, [
				el('b', { text: t('chat.story.quote', { name: owner }) }),
				el('span', { text: pv.text || t(pv.kind === 'video' ? 'chat.kind.video' : pv.kind === 'image' ? 'chat.kind.image' : 'chat.story.title') }),
			]);
			if (pv.thumbMediaId) mediaUrl(pv.thumbMediaId).then((u) => { if (u) box.appendChild(el('img', { class: 'cv-quote-img', src: u, alt: '' })); });
			return box;
		}

		function imageEl(m) {
			const size = CS.bubbleSize(m.meta);
			const box = el('button', { type: 'button', class: 'cv-img', style: `width:${size.w}px;aspect-ratio:${size.w} / ${size.h}`, 'aria-label': t('chat.msg.openImage') });
			// The picture just sent from here: no need to download it again.
			const local = m.clientId ? S.local.get(m.clientId) || null : null;
			const show = (u) => { if (!u) { box.classList.add('is-missing'); box.appendChild(icon('image', 28, '1.6')); return; } box.appendChild(el('img', { src: u, alt: '', draggable: 'false' })); };
			if (local) show(local);
			else if (m.media) (m.media.thumbId ? mediaUrl(m.media.thumbId).then((u) => u || mediaUrl(m.media.id)) : mediaUrl(m.media.id)).then(show);
			else show(null);
			box.addEventListener('click', (e) => { e.stopPropagation(); if (m.media && m.media.id) lightbox(m); else if (local) lightboxUrl(local); });
			return box;
		}

		function lightbox(m) {
			mediaUrl(m.media.id).then((u) => { if (u) lightboxUrl(u, m); else toast(t('chat.msg.mediaUnavailable'), 'error'); });
		}
		function lightboxUrl(u, m) {
			const ov = el('div', { class: 'cv-overlay cv-lightbox', role: 'dialog', 'aria-modal': 'true', 'aria-label': t('chat.msg.openImage') });
			const close = () => { ov.remove(); document.removeEventListener('keydown', onKey, true); };
			const onKey = (e) => { if (e.key === 'Escape') { e.stopPropagation(); close(); } };
			ov.append(
				el('div', { class: 'cv-lightbox-bar' }, [
					m && m.media ? el('button', { type: 'button', class: 'btn btn-sec btn-sm', on: { click: () => saveMedia(m) } }, [icon('down', 14), t('chat.msg.saveAs')]) : null,
					iconBtn('close', t('chat.common.close'), close),
				]),
				el('img', { src: u, alt: '' }),
			);
			ov.addEventListener('click', (e) => { if (e.target === ov) close(); });
			document.addEventListener('keydown', onKey, true);
			rootEl.appendChild(ov);
		}

		function voiceEl(m) {
			const dur = (m.meta && m.meta.durationMs) || 0;
			const wf = m.meta && Array.isArray(m.meta.waveform) && m.meta.waveform.length ? m.meta.waveform : new Array(32).fill(40);
			const btn = el('button', { type: 'button', class: 'cv-play', 'aria-label': t('chat.msg.play') }, [icon('play', 14)]);
			const wave = el('div', { class: 'cv-wave', 'aria-hidden': 'true' }, wf.map((v) => el('i', { style: `height:${Math.max(3, Math.round((v / 255) * 26))}px` })));
			const time = el('span', { class: 'cv-voice-time', text: CS.duration(dur) });
			let audio = null;
			const paint = () => {
				const k = audio && audio.duration ? audio.currentTime / audio.duration : 0;
				const on = Math.round(k * wave.children.length);
				Array.prototype.forEach.call(wave.children, (bar, i) => bar.classList.toggle('is-on', i < on));
				time.textContent = CS.duration(audio && audio.currentTime ? audio.currentTime * 1000 : dur);
			};
			const setIcon = (playing) => { clear(btn).appendChild(icon(playing ? 'pause' : 'play', 14)); btn.setAttribute('aria-label', playing ? t('chat.msg.pause') : t('chat.msg.play')); };
			const ensure = async () => {
				if (audio) return audio;
				const u = (m.clientId && S.local.get(m.clientId)) || (m.media ? await mediaUrl(m.media.id) : null);
				if (!u) { toast(t('chat.msg.mediaUnavailable'), 'error'); return null; }
				audio = new Audio(u);
				audio.addEventListener('timeupdate', paint);
				audio.addEventListener('ended', () => { setIcon(false); audio.currentTime = 0; paint(); });
				audio.addEventListener('pause', () => setIcon(false));
				audio.addEventListener('play', () => setIcon(true));
				audio.addEventListener('error', () => { toast(t('chat.msg.mediaUnavailable'), 'error'); setIcon(false); });
				return audio;
			};
			btn.addEventListener('click', async (e) => {
				e.stopPropagation();
				const a = await ensure();
				if (!a) return;
				if (a.paused) a.play().catch(() => toast(t('chat.msg.mediaUnavailable'), 'error')); else a.pause();
			});
			wave.addEventListener('click', async (e) => {
				const a = await ensure();
				if (!a || !a.duration) return;
				const r = wave.getBoundingClientRect();
				a.currentTime = Math.max(0, Math.min(1, (e.clientX - r.left) / r.width)) * a.duration;
				paint();
			});
			return el('div', { class: 'cv-voice' }, [btn, wave, time]);
		}

		/** Preview picture of a file / video message: the one sent from here, else media.thumbId. */
		function previewUrl(m) {
			const local = m.clientId ? S.local.get(m.clientId) || null : null;
			if (local) return Promise.resolve(local);
			return m.media && m.media.thumbId ? mediaUrl(m.media.thumbId) : Promise.resolve(null);
		}

		function fileEl(m, cx) {
			const card = fileCard(m, cx);
			if (!(m.media && m.media.thumbId) && !(m.clientId && S.local.has(m.clientId))) return card;
			// Messenger 1.3.0: a preview of the file (e.g. the first page) above the card.
			const thumb = el('button', { type: 'button', class: 'cv-file-thumb', 'aria-label': t('chat.msg.open'), hidden: true, on: { click: (e) => { e.stopPropagation(); if (!m.pending && m.media) openMedia(m); } } });
			previewUrl(m).then((u) => { if (u) { thumb.appendChild(el('img', { src: u, alt: '', draggable: 'false' })); thumb.hidden = false; } });
			return el('div', { class: 'cv-file-wrap' }, [thumb, card]);
		}

		/** Video bubble: preview with play button and length; plays in an overlay. */
		function videoEl(m, cx) {
			const v = CS.videoInfo(m) || {};
			const size = CS.bubbleSize({ w: v.width, h: v.height });
			const box = el('button', { type: 'button', class: 'cv-video', style: `width:${size.w}px;aspect-ratio:${size.w} / ${size.h}`, 'aria-label': t('chat.msg.openVideo'), title: t('chat.msg.openVideo') });
			previewUrl(m).then((u) => {
				if (u) box.insertBefore(el('img', { src: u, alt: '', draggable: 'false' }), box.firstChild);
				else box.classList.add('is-missing');
			});
			box.append(...[
				el('span', { class: 'cv-video-play', 'aria-hidden': 'true' }, [icon('play', 22)]),
				v.durationMs ? el('span', { class: 'cv-video-dur' }, [icon('video', 12), CS.duration(v.durationMs)]) : null,
			].filter(Boolean));
			box.addEventListener('click', (e) => { e.stopPropagation(); playVideo(m); });
			const name = CS.fileName(m) || t('chat.kind.video');
			return el('div', { class: 'cv-video-wrap' }, [
				box,
				el('div', { class: 'cv-file-sub cv-video-sub' }, [
					el('span', { class: 'cv-video-name', text: name, title: name }),
					el('span', { text: m.media ? CS.bytes(m.media.bytes, cx.locale) : '' }),
					!m.pending && m.media ? el('button', { type: 'button', class: 'cv-link', text: t('chat.msg.saveAs'), on: { click: (e) => { e.stopPropagation(); saveMedia(m); } } }) : null,
				]),
			]);
		}

		async function playVideo(m) {
			const local = m.clientId ? S.localVideo.get(m.clientId) || null : null;
			const u = local || (m.media && m.media.id ? await mediaUrl(m.media.id) : null);
			if (!u) { toast(t('chat.msg.mediaUnavailable'), 'error'); return; }
			const ov = el('div', { class: 'cv-overlay cv-lightbox cv-player', role: 'dialog', 'aria-modal': 'true', 'aria-label': t('chat.msg.openVideo') });
			const video = el('video', { src: u, controls: true, autoplay: true, playsinline: true, preload: 'auto' });
			const close = () => { try { video.pause(); } catch (_) { /* gone */ } ov.remove(); document.removeEventListener('keydown', onKey, true); };
			const onKey = (e) => { if (e.key === 'Escape') { e.stopPropagation(); close(); } };
			video.addEventListener('error', () => toast(t('chat.msg.videoUnsupported'), 'warning'));
			ov.append(
				el('div', { class: 'cv-lightbox-bar' }, [
					m.media && m.media.id && !m.pending ? el('button', { type: 'button', class: 'btn btn-sec btn-sm', on: { click: () => saveMedia(m) } }, [icon('down', 14), t('chat.msg.saveAs')]) : null,
					iconBtn('close', t('chat.common.close'), close),
				]),
				video,
			);
			ov.addEventListener('click', (e) => { if (e.target === ov) close(); });
			document.addEventListener('keydown', onKey, true);
			rootEl.appendChild(ov);
		}

		/**
		 * Messenger 1.11: the file of a message the virus scan checks or blocked — for the receiver and the sender —
		 * „Wird auf Viren geprüft …“ / „Datei gesperrt“ with the reason; no picture, player, open or save.
		 */
		function blockedEl(m, sc) {
			const name = CS.fileName(m) || '';
			return el('div', { class: `cv-scan-box${sc.kind === 'checking' ? ' is-checking' : ''}`, role: 'note' }, [
				el('span', { class: 'cv-scan-ic' }, [icon('shield', 18)]),
				el('span', { class: 'cv-file-tx' }, [
					el('b', { text: sc.title }),
					sc.text ? el('span', { class: 'cv-file-sub', text: sc.text }) : null,
					name ? el('span', { class: 'cv-file-sub cv-scan-name', text: name }) : null,
				]),
			]);
		}

		function fileCard(m, cx) {
			const name = CS.fileName(m) || t('chat.kind.file');
			const mime = m.media && m.media.mime;
			return el('div', { class: 'cv-file' }, [
				el('span', { class: 'cv-file-badge', text: CS.fileBadge(name, mime) }),
				el('span', { class: 'cv-file-tx' }, [
					el('b', { text: name }),
					el('span', { class: 'cv-file-sub' }, [
						el('span', { text: m.media ? CS.bytes(m.media.bytes, cx.locale) : '' }),
						!m.pending && m.media ? el('button', { type: 'button', class: 'cv-link', text: t('chat.msg.open'), on: { click: (e) => { e.stopPropagation(); openMedia(m); } } }) : null,
						!m.pending && m.media ? el('button', { type: 'button', class: 'cv-link', text: t('chat.msg.saveAs'), on: { click: (e) => { e.stopPropagation(); saveMedia(m); } } }) : null,
					]),
				]),
			]);
		}

		function locationEl(m) {
			const loc = m.location;
			const url = CS.mapUrl(loc);
			const label = (loc && loc.label) || t('chat.kind.location');
			const open = (e) => { e.stopPropagation(); if (url && root.gatecontrol && root.gatecontrol.shell) root.gatecontrol.shell.openExternal(url); };
			let preview = null;
			if (url && typeof api.mapTile === 'function') {
				const mv = mapView({ lat: loc.lat, lon: loc.lon, zoom: 15, width: 260, height: 140 });
				mv.marker(loc.lat, loc.lon, loc.accuracy);
				preview = el('button', { type: 'button', class: 'cv-loc-map', 'aria-label': t('chat.msg.mapOpen'), title: t('chat.msg.mapOpen'), on: { click: open } }, [mv.el]);
			}
			const sub = [CS.coordText(loc), loc && Number.isFinite(loc.accuracy) ? t('chat.loc.accuracyShort', { m: Math.round(loc.accuracy) }) : null].filter(Boolean).join(' · ');
			return el('div', { class: 'cv-loc' }, [
				preview,
				el('div', { class: 'cv-loc-row' }, [
					icon('pin', 18),
					el('span', { class: 'cv-loc-tx' }, [
						el('b', { text: label }),
						sub ? el('span', { class: 'cv-loc-sub', text: sub }) : null,
						url ? el('button', { type: 'button', class: 'cv-link', text: t('chat.msg.mapOpen'), on: { click: open } }) : null,
					]),
				]),
			]);
		}

		// ── Map (OpenStreetMap tiles from the main process) ──

		const tileCache = new Map(); // 'z/x/y' → Promise<objectURL|null> (insertion order = LRU)
		const TILE_CACHE_MAX = 384;

		function tileUrl(z, x, y) {
			const key = `${z}/${x}/${y}`;
			let p = tileCache.get(key);
			if (p) { tileCache.delete(key); tileCache.set(key, p); return p; }
			p = api.mapTile(z, x, y)
				.then((r) => (r && r.ok !== false && r.data ? URL.createObjectURL(new Blob([r.data], { type: r.mime || 'image/png' })) : null))
				.catch(() => null);
			tileCache.set(key, p);
			// A tile that failed is asked again next time.
			p.then((u) => { if (!u && tileCache.get(key) === p) tileCache.delete(key); });
			while (tileCache.size > TILE_CACHE_MAX) {
				const [k, old] = tileCache.entries().next().value;
				tileCache.delete(k);
				old.then((u) => { if (u) setTimeout(() => URL.revokeObjectURL(u), 5000); });
			}
			return p;
		}

		/**
		 * Slippy map with a pin and an optional accuracy circle.
		 * mo: { lat, lon, zoom, height, width?, interactive?, onPick?(lat, lon), label? }
		 * → { el, center(lat, lon, zoom?), marker(lat, lon, accuracy?) (null = none) }
		 * Interactive: drag to move, wheel / buttons / +/- to zoom, click or
		 * Enter to pick (the centre with the keyboard), arrow keys to move.
		 */
		function mapView(mo) {
			let z = CS.clampZoom(mo.zoom);
			let c = CS.worldPx(mo.lat, mo.lon, z);
			let mark = null;
			const imgs = new Map(); // tile key → <img>
			const layer = el('div', { class: 'cv-map-tiles' });
			const acc = el('div', { class: 'cv-map-acc', hidden: true });
			const pin = el('div', { class: 'cv-map-pin', hidden: true }, [icon('pin', 30, '2')]);
			const box = el('div', { class: `cv-map${mo.interactive ? ' is-live' : ''}`, style: `${mo.width ? `width:${mo.width}px;` : ''}height:${mo.height}px` }, [layer, acc, pin]);
			const size = () => ({ w: box.clientWidth || mo.width || 0, h: box.clientHeight || mo.height || 0 });
			let raf = 0;
			const schedule = () => { if (!raf) raf = requestAnimationFrame(draw); };
			const resetTiles = () => { for (const img of imgs.values()) img.remove(); imgs.clear(); };
			const clampY = () => { const n = CS.TILE * 2 ** z; c = { x: c.x, y: Math.max(0, Math.min(n, c.y)) }; };

			function draw() {
				raf = 0;
				const { w, h } = size();
				if (!w || !h) return;
				const want = new Set();
				for (const tl of CS.tileGrid(c.x, c.y, z, w, h)) {
					want.add(tl.key);
					let img = imgs.get(tl.key);
					if (!img) {
						img = el('img', { class: 'cv-map-tile', alt: '', draggable: 'false' });
						imgs.set(tl.key, img);
						layer.appendChild(img);
						const mine = img;
						tileUrl(tl.z, tl.x, tl.y).then((u) => { if (u && imgs.get(tl.key) === mine) mine.src = u; });
					}
					img.style.transform = `translate(${tl.left}px, ${tl.top}px)`;
				}
				for (const [k, img] of imgs) if (!want.has(k)) { img.remove(); imgs.delete(k); }
				if (mark) {
					const p = CS.worldPx(mark.lat, mark.lon, z);
					const x = Math.round(p.x - c.x + w / 2);
					const y = Math.round(p.y - c.y + h / 2);
					pin.hidden = false;
					pin.style.transform = `translate(${x}px, ${y}px)`;
					const r = mark.accuracy ? mark.accuracy / CS.metersPerPx(mark.lat, z) : 0;
					acc.hidden = !(r >= 6);
					if (!acc.hidden) {
						acc.style.width = `${Math.round(r * 2)}px`;
						acc.style.height = `${Math.round(r * 2)}px`;
						acc.style.transform = `translate(${Math.round(x - r)}px, ${Math.round(y - r)}px)`;
					}
				} else {
					pin.hidden = true;
					acc.hidden = true;
				}
			}

			function zoomAt(dz, px, py) {
				const nz = CS.clampZoom(z + dz);
				if (nz === z) return;
				const { w, h } = size();
				const ox = px === undefined ? 0 : px - w / 2;
				const oy = py === undefined ? 0 : py - h / 2;
				const k = 2 ** (nz - z);
				c = { x: (c.x + ox) * k - ox, y: (c.y + oy) * k - oy };
				z = nz;
				clampY();
				resetTiles();
				schedule();
			}

			const pickAt = (px, py) => {
				if (!mo.onPick) return;
				const { w, h } = size();
				const p = CS.lonLat(c.x - w / 2 + px, c.y - h / 2 + py, z);
				mo.onPick(p.lat, p.lon);
			};

			if (mo.interactive) {
				box.setAttribute('tabindex', '0');
				box.setAttribute('role', 'application');
				box.setAttribute('aria-label', mo.label || t('chat.loc.map'));
				box.appendChild(el('div', { class: 'cv-map-zoom' }, [
					iconBtn('plus', t('chat.loc.zoomIn'), (e) => { e.stopPropagation(); zoomAt(1); }, 'cv-ib-sm'),
					iconBtn('minus', t('chat.loc.zoomOut'), (e) => { e.stopPropagation(); zoomAt(-1); }, 'cv-ib-sm'),
				]));
				let drag = null;
				box.addEventListener('pointerdown', (e) => {
					if (e.button !== 0 || (e.target.closest && e.target.closest('button'))) return;
					drag = { id: e.pointerId, x: e.clientX, y: e.clientY, moved: false };
					try { box.setPointerCapture(e.pointerId); } catch { /* pointer gone */ }
				});
				box.addEventListener('pointermove', (e) => {
					if (!drag || e.pointerId !== drag.id) return;
					const dx = e.clientX - drag.x;
					const dy = e.clientY - drag.y;
					if (!drag.moved && Math.abs(dx) + Math.abs(dy) < 5) return;
					drag.moved = true;
					box.classList.add('is-drag');
					c = { x: c.x - dx, y: c.y - dy };
					clampY();
					drag.x = e.clientX;
					drag.y = e.clientY;
					schedule();
				});
				const end = (e) => {
					if (!drag || e.pointerId !== drag.id) return;
					const click = !drag.moved && e.type === 'pointerup';
					drag = null;
					box.classList.remove('is-drag');
					if (click) { const r = box.getBoundingClientRect(); pickAt(e.clientX - r.left, e.clientY - r.top); }
				};
				box.addEventListener('pointerup', end);
				box.addEventListener('pointercancel', end);
				box.addEventListener('wheel', (e) => {
					e.preventDefault();
					const r = box.getBoundingClientRect();
					zoomAt(e.deltaY < 0 ? 1 : -1, e.clientX - r.left, e.clientY - r.top);
				}, { passive: false });
				box.addEventListener('keydown', (e) => {
					if (e.target !== box) return;
					const step = 96;
					const moves = { ArrowLeft: [-step, 0], ArrowRight: [step, 0], ArrowUp: [0, -step], ArrowDown: [0, step] };
					if (moves[e.key]) { e.preventDefault(); c = { x: c.x + moves[e.key][0], y: c.y + moves[e.key][1] }; clampY(); schedule(); }
					else if (e.key === '+' || e.key === '=') { e.preventDefault(); zoomAt(1); }
					else if (e.key === '-') { e.preventDefault(); zoomAt(-1); }
					else if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); const { w, h } = size(); pickAt(w / 2, h / 2); }
				});
			}
			box.appendChild(el('span', { class: 'cv-map-attr', text: t('chat.loc.attribution') }));
			if (typeof ResizeObserver === 'function') new ResizeObserver(() => schedule()).observe(box);
			schedule();

			return {
				el: box,
				center(lat, lon, zoom) {
					if (zoom !== undefined && CS.clampZoom(zoom) !== z) { z = CS.clampZoom(zoom); resetTiles(); }
					c = CS.worldPx(lat, lon, z);
					schedule();
				},
				marker(lat, lon, accuracy) {
					mark = lat === null || lat === undefined ? null : { lat, lon, accuracy: Number.isFinite(accuracy) ? accuracy : null };
					schedule();
				},
			};
		}

		// ── "Standort senden" ────────────────────────────────

		const DEFAULT_VIEW = { lat: 51.1657, lon: 10.4515, zoom: 5 };
		const VIEW_KEY = 'gc.chat.locView';

		/** Where the dialog opens: around the last sent location (~1 km), else Germany. */
		function lastView() {
			try {
				const v = JSON.parse(root.localStorage.getItem(VIEW_KEY) || 'null');
				if (v && Number.isFinite(v.lat) && Number.isFinite(v.lon)) return { lat: v.lat, lon: v.lon, zoom: CS.clampZoom(v.zoom) };
			} catch { /* storage unavailable */ }
			return DEFAULT_VIEW;
		}
		function saveView(loc) {
			try { root.localStorage.setItem(VIEW_KEY, JSON.stringify({ lat: Math.round(loc.lat * 100) / 100, lon: Math.round(loc.lon * 100) / 100, zoom: 12 })); } catch { /* storage unavailable */ }
		}

		function locationDialog() {
			const c = curConv();
			if (!c || CS.composerBlock(c)) return;
			const lang = o.getLocale() === 'en' ? 'en' : 'de';
			const st = { open: true, point: null, accuracy: null, manual: false, autoLabel: '', revSeq: 0, revTimer: null };
			const status = el('p', { class: 'cv-loc-status', role: 'status', text: t('chat.loc.hint') });
			const setStatus = (text, type = 'info') => { status.textContent = text; status.setAttribute('data-type', type); };
			const label = el('input', { class: 'inp', maxlength: '200', placeholder: t('chat.loc.labelPh'), 'aria-label': t('chat.loc.label') });
			const q = el('input', { class: 'inp cv-q', type: 'search', placeholder: t('chat.loc.searchPh'), 'aria-label': t('chat.loc.search'), spellcheck: 'false' });
			const results = el('div', { class: 'cv-loc-results', role: 'list', hidden: true });
			const map = mapView({ ...lastView(), height: 300, interactive: true, onPick: (lat, lon) => setPoint({ lat, lon }, null, 'map') });
			const mineBtn = el('button', { type: 'button', class: 'btn btn-sec btn-sm cv-loc-mine', on: { click: () => locate() } }, [icon('target', 14), t('chat.loc.mine')]);

			const setLabel = (v) => {
				if (!v) return;
				if (!label.value.trim() || label.value === st.autoLabel) { label.value = v; st.autoLabel = v; }
			};

			function setPoint(p, accuracy, source, text) {
				st.point = { lat: p.lat, lon: p.lon };
				st.accuracy = Number.isFinite(accuracy) ? accuracy : null;
				if (source !== 'gps') st.manual = true;
				map.marker(p.lat, p.lon, st.accuracy);
				if (source !== 'gps') setStatus(`${t('chat.loc.picked')}: ${CS.coordText(p)}`);
				if (source === 'search') { st.revSeq++; setLabel(text); return; }
				// Address of the point (core: Nominatim, one request per second).
				const seq = ++st.revSeq;
				clearTimeout(st.revTimer);
				st.revTimer = setTimeout(() => {
					api.mapReverse(p.lat, p.lon, lang)
						.then((r) => { if (st.open && seq === st.revSeq && r && r.ok !== false && r.label) setLabel(r.label); })
						.catch(() => {});
				}, source === 'gps' ? 0 : 600);
			}

			function locate() {
				const geo = root.navigator && root.navigator.geolocation;
				if (!geo) { setStatus(t('chat.loc.unavailable'), 'warn'); return; }
				st.manual = false;
				mineBtn.disabled = true;
				setStatus(t('chat.loc.locating'));
				geo.getCurrentPosition((pos) => {
					mineBtn.disabled = false;
					if (!st.open) return;
					const a = Number.isFinite(pos.coords.accuracy) ? pos.coords.accuracy : null;
					const msg = a !== null ? t('chat.loc.accuracy', { m: Math.round(a) }) : t('chat.loc.picked');
					// A point picked meanwhile stays.
					if (st.manual) return;
					const p = { lat: pos.coords.latitude, lon: pos.coords.longitude };
					map.center(p.lat, p.lon, CS.zoomForAccuracy(a));
					setPoint(p, a, 'gps');
					setStatus(msg, 'ok');
				}, (err) => {
					mineBtn.disabled = false;
					if (!st.open || st.manual) return;
					setStatus(t(`chat.loc.${CS.geoError(err)}`), 'warn');
				}, { enableHighAccuracy: true, timeout: 15000, maximumAge: 60000 });
			}

			async function search() {
				const text = q.value.trim();
				if (text.length < 2) return;
				clear(results).hidden = false;
				results.appendChild(el('div', { class: 'cv-loc-note', text: t('chat.loc.searching') }));
				const r = await api.mapSearch(text, lang).catch(() => null);
				if (!st.open) return;
				clear(results);
				if (!r || r.ok === false) { results.appendChild(el('div', { class: 'cv-loc-note', text: t('chat.loc.searchFailed') })); return; }
				if (!r.results.length) { results.appendChild(el('div', { class: 'cv-loc-note', text: t('chat.loc.noResults') })); return; }
				for (const hit of r.results) {
					results.appendChild(el('button', { type: 'button', class: 'cv-loc-hit', role: 'listitem', on: { click: () => {
						results.hidden = true;
						map.center(hit.lat, hit.lon, 17);
						setPoint(hit, null, 'search', hit.label);
					} } }, [icon('pin', 14), el('span', { text: hit.label })]));
				}
			}
			q.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); search(); } });

			const body = el('div', { class: 'cv-loc-dlg' }, [
				el('div', { class: 'cv-loc-tools' }, [
					el('label', { class: 'cv-search cv-loc-q' }, [icon('search', 15), q]),
					el('button', { type: 'button', class: 'btn btn-sec btn-sm', text: t('chat.loc.searchBtn'), on: { click: () => search() } }),
					mineBtn,
				]),
				results,
				map.el,
				status,
				el('label', { class: 'cv-field' }, [el('span', { text: t('chat.loc.label') }), label]),
				el('p', { class: 'cv-loc-src', text: t('chat.loc.source') }),
			]);

			dialog(t('chat.loc.title'), body, [
				{ label: t('chat.common.cancel'), value: null },
				{ label: t('chat.loc.send'), primary: true, onClick: async () => {
					const loc = CS.locationBody(st.point, label.value, st.accuracy);
					if (!loc) { setStatus(t('chat.loc.needPoint'), 'warn'); return false; }
					const once = onceOf(c);
					const req = withOnce({ conversationId: c.id, kind: 'location', location: loc }, once);
					if (S.reply) req.replyTo = S.reply.id;
					const r = await api.send(req).catch((e) => ({ ok: false, error: e && e.message }));
					if (r && r.ok === false) { setStatus(CS.errorText(r, t), 'warn'); return false; }
					if (once && S.once) { S.once = null; renderComposer(false); }
					saveView(loc);
					if (S.reply) { S.reply = null; renderComposer(false); }
					scrollBottom(true);
					return true;
				} },
			], { wide: true, onOpen: () => locate() }).then(() => { st.open = false; clearTimeout(st.revTimer); });
		}

		/** Messenger 1.11: a file the virus scan marked (not blocked) — „Nur öffnen, wenn du vertraust“ first → true. */
		function askScan(m) {
			const sc = CS.mediaScan(m, t);
			if (!sc || !sc.warn || !root.GCScanState) return Promise.resolve(true);
			const q = root.GCScanState.warnAsk(m.media.scan, CS.fileName(m) || '', t);
			return dialog(q.title, el('p', { class: 'cv-dlg-msg', text: q.text }), [
				{ label: t('chat.common.cancel'), value: false },
				{ label: q.confirm, danger: true, value: true },
			]).then((v) => v === true);
		}

		async function openMedia(m) {
			if (!(await askScan(m))) return;
			const r = await api.openMedia(m.media.id, CS.fileName(m)).catch((e) => ({ ok: false, error: e && e.message }));
			if (r && r.ok) return;
			if (r && r.code === 'unsafe') toast(t('chat.msg.unsafe'), 'warning');
			else toast(CS.errorText(r, t), 'error');
		}
		async function saveMedia(m) {
			if (!(await askScan(m))) return;
			const r = await api.saveMedia(m.media.id, CS.fileName(m)).catch((e) => ({ ok: false, error: e && e.message }));
			if (r && r.ok) toast(t('chat.msg.saved', { path: r.path }), 'success');
			else if (!(r && r.cancelled)) toast(CS.errorText(r, t), 'error');
		}

		function reactionsEl(m, c, cx) {
			const meId = cx.me && cx.me.user ? cx.me.user.id : null;
			return el('div', { class: 'cv-reacts' }, m.reactions.map((r) => {
				const mineR = Array.isArray(r.userIds) && r.userIds.includes(meId);
				return el('button', {
					type: 'button', class: `cv-react${mineR ? ' is-mine' : ''}`,
					title: (r.userIds || []).map((u) => CS.nameOf(c, u, cx)).join(', '),
					on: { click: (e) => { e.stopPropagation(); react(m, mineR ? null : r.emoji); } },
				}, [r.emoji, r.count > 1 ? el('small', { text: String(r.count) }) : null]);
			}));
		}

		async function loadOlder() {
			const c = curConv();
			const v = S.view;
			if (!c || !v || S.loadingOlder || !v.messages.length) return;
			S.loadingOlder = true;
			const r = await api.messages(c.id, { before: v.messages[0].id }).catch(() => null);
			S.loadingOlder = false;
			if (S.cur !== c.id || !r || r.ok === false) return;
			S.view = r;
			renderMessages('prepend');
		}

		/** The newer page of a jump window (it joins the newest messages at the end). */
		async function loadNewer() {
			const c = curConv();
			const v = S.view;
			if (!c || !v || !v.detached || !v.hasMoreAfter || S.loadingNewer || !v.messages.length) return;
			S.loadingNewer = true;
			const r = await api.messages(c.id, { after: v.messages[v.messages.length - 1].id }).catch(() => null);
			S.loadingNewer = false;
			if (S.cur !== c.id || !r || r.ok === false) return;
			S.view = r;
			renderMessages('stay');
		}

		async function jumpTo(id) {
			const find = () => refs.msgs.querySelector(`[data-id="${Number(id)}"]`);
			let node = find();
			const cid = S.cur;
			if (!node && typeof cid === 'number' && S.view) {
				// Messenger ≥ 1.1.0: the page around the message, however old it is.
				const r = await api.messages(cid, { around: Number(id) }).catch(() => null);
				if (S.cur !== cid) return;
				if (r && r.ok !== false) {
					S.view = r;
					renderMessages('stay');
					node = find();
				} else if (r && r.code === 'unsupported') {
					for (let i = 0; !node && i < 10 && S.view && S.view.hasMore; i++) {
						await loadOlder();
						node = find();
					}
				}
			}
			if (!node) { toast(t('chat.msg.quoteMissing'), 'info'); return; }
			node.scrollIntoView({ block: 'center', behavior: 'smooth' });
			node.classList.add('is-hl');
			setTimeout(() => node.classList.remove('is-hl'), 1800);
		}

		refs.msgs.addEventListener('scroll', () => {
			const detached = !!(S.view && S.view.detached);
			refs.toLatest.hidden = atBottom() && !detached;
			if (refs.msgs.scrollTop < 40 && S.view && S.view.hasMore) loadOlder();
			if (detached && S.view.hasMoreAfter && refs.msgs.scrollHeight - refs.msgs.scrollTop - refs.msgs.clientHeight < 40) loadNewer();
		});

		// ── Message menu ─────────────────────────────────────

		function closeMenu() {
			if (S.menu) { S.menu.remove(); S.menu = null; }
		}
		function openMenu(m, wrap, anchor) {
			closeMenu();
			const c = curConv();
			if (!c) return;
			const cx = ctx();
			const acts = CS.messageActions(m, c, cx);
			const meId = cx.me && cx.me.user ? cx.me.user.id : null;
			const mineR = (m.reactions || []).find((r) => Array.isArray(r.userIds) && r.userIds.includes(meId));
			const items = [];
			if (acts.react) {
				items.push(el('div', { class: 'cv-menu-emojis', role: 'group', 'aria-label': t('chat.msg.react') }, CS.EMOJIS.map((e) => el('button', {
					type: 'button', 'aria-pressed': mineR && mineR.emoji === e ? 'true' : 'false', 'aria-label': e, text: e,
					on: { click: () => { closeMenu(); react(m, mineR && mineR.emoji === e ? null : e); } },
				}))));
			}
			const item = (ic, label, fn, danger) => items.push(el('button', { type: 'button', role: 'menuitem', class: `cv-menu-item${danger ? ' is-danger' : ''}`, on: { click: () => { closeMenu(); fn(); } } }, [icon(ic, 15), label]));
			if (acts.reply) item('reply', t('chat.msg.reply'), () => startReply(m));
			if (acts.copy) item('copy', t('chat.msg.copy'), () => copyText(m.text));
			if (acts.edit) item('pen', t('chat.msg.edit'), () => startEdit(m));
			if (m.kind === 'file' && m.media) item('down', t('chat.msg.saveAs'), () => saveMedia(m));
			if (m.kind === 'image' && m.media) item('down', t('chat.msg.saveAs'), () => saveMedia(m));
			// Messenger 1.10 with Drive: picture / voice message / file into Drive (folder picker, then the plugin saves)
			if (o.driveSave && root.GCDriveState && root.GCDriveState.chatCanSave(m, me()) && typeof api.toDrive === 'function') {
				item('cloud', t('drive.save.menu'), () => o.driveSave.save((folderId) => api.toDrive(m.id, folderId), { fallback: t('drive.save.chatDefault') }));
			}
			// Messenger 1.4.0 (msg_tools): pin, "Erinnere mich", suggestions to Familie
			if (acts.pin) item('thumbtack', acts.pinned ? t('chat.pin.unpin') : t('chat.pin.pin'), () => pinMsg(c, m.id, !acts.pinned));
			if (acts.remind && rich) item('clock', t('chat.remind.menu'), () => rich.remindDialog(m));
			const sugg = acts.suggest && rich ? el('div', { class: 'cv-menu-sugg', 'aria-live': 'polite' }) : null;
			if (sugg) items.push(sugg);
			if (acts.deleteMe) item('trash', t('chat.msg.deleteMe'), () => removeMsg(m, 'me'), true);
			if (acts.deleteAll) item('trash', t('chat.msg.deleteAll'), () => removeMsg(m, 'all'), true);
			const menu = el('div', { class: 'cv-menu', role: 'menu' }, items);
			const layer = el('div', { class: 'cv-menu-layer', on: { click: (e) => { if (e.target === layer) closeMenu(); }, contextmenu: (e) => { e.preventDefault(); closeMenu(); } } }, [menu]);
			rootEl.appendChild(layer);
			S.menu = layer;
			const r = (anchor || wrap).getBoundingClientRect();
			const mr = menu.getBoundingClientRect();
			const left = Math.max(8, Math.min(window.innerWidth - mr.width - 8, m.mine ? r.right - mr.width : r.left));
			const top = r.bottom + mr.height + 8 < window.innerHeight ? r.bottom + 4 : Math.max(8, r.top - mr.height - 4);
			menu.style.left = `${left}px`;
			menu.style.top = `${top}px`;
			const first = menu.querySelector('button');
			if (first) first.focus();
			if (sugg) fillSuggestions(m, sugg, menu, r);
		}

		/** "Auf Einkaufsliste" / "Termin anlegen" when the server finds items or dates in the text (Familie offers them). */
		async function fillSuggestions(m, box, menu, anchorRect) {
			const fam = CS.familie(me());
			const r = await api.suggest(m.id).catch(() => null);
			if (!box.isConnected || !r || r.ok === false) return;
			const add = (ic, label, badge, fn) => box.appendChild(el('button', { type: 'button', role: 'menuitem', class: 'cv-menu-item is-suggest', on: { click: () => { closeMenu(); fn(); } } }, [icon(ic, 15), el('span', { text: label }), badge ? el('small', { class: 'cv-menu-badge', text: badge }) : null]));
			if (fam.lists && r.items.length) add('cart', t('chat.suggest.toList'), t('chat.suggest.points', { n: r.items.length }), () => rich.toListDialog(m, r.items));
			if (fam.calendar && r.dates.length) add('calendar', t('chat.suggest.toCalendar'), r.dates[0].label || '', () => rich.toCalendarDialog(m, r.dates));
			if (!box.childNodes.length) return;
			box.appendChild(el('div', { class: 'cv-menu-note', text: t('chat.suggest.menuHint') }));
			const mr = menu.getBoundingClientRect();
			if (mr.bottom > window.innerHeight - 8) menu.style.top = `${Math.max(8, Math.min(anchorRect.top - mr.height - 4, window.innerHeight - mr.height - 8))}px`;
		}

		function copyText(text) {
			const done = () => toast(t('chat.msg.copied'), 'success');
			if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(String(text || '')).then(done).catch(() => {});
		}

		async function react(m, emoji) {
			const r = await api.react(m.id, emoji).catch((e) => ({ ok: false, error: e && e.message }));
			if (r && r.ok === false) toast(CS.errorText(r, t), 'error');
		}

		async function removeMsg(m, scope) {
			const ok = await confirmDialog(scope === 'all' ? t('chat.msg.deleteAllQ') : t('chat.msg.deleteMeQ'), t('chat.common.delete'), true);
			if (!ok) return;
			const r = await api.remove(m.id, scope).catch((e) => ({ ok: false, error: e && e.message }));
			if (r && r.ok === false) toast(CS.errorText(r, t), 'error');
		}

		function startReply(m) {
			S.reply = m;
			S.edit = null;
			renderComposer(false);
			if (refs.input) refs.input.focus();
		}
		function startEdit(m) {
			S.edit = m;
			S.reply = null;
			renderComposer(false);
			if (refs.input) {
				refs.input.value = m.text || '';
				grow();
				refs.input.focus();
				refs.input.setSelectionRange(refs.input.value.length, refs.input.value.length);
			}
		}

		// ── Composer ─────────────────────────────────────────

		function grow() {
			const i = refs.input;
			if (!i) return;
			i.style.height = 'auto';
			i.style.height = `${Math.min(180, Math.max(42, i.scrollHeight + 2))}px`;
		}

		/** c: the chat — over a bridge (Messenger 1.15) only a type the service takes (WhatsApp: no WebM). */
		function recordingSupported(c) {
			const types = S.status && S.status.me && S.status.me.limits ? S.status.me.limits.types : [];
			return !!(navigator.mediaDevices && navigator.mediaDevices.getUserMedia && root.MediaRecorder
				&& CS.voiceMime(c || null, (m) => root.MediaRecorder.isTypeSupported(m), types));
		}

		/** keepText: rebuild without losing what is typed. */
		function renderComposer(reset) {
			const base = curConv();
			if (!base) { refs.composer.hidden = true; return; }
			// Messenger 1.27: „Nur diese Nachricht über …“ — the composer of the way chosen for the next message
			const once = onceOf(base);
			const entry = once ? once.entry : base;
			// Messenger 1.21: a person — the composer of the way the server picks (never chosen here); its id stays the entry's
			const c = CS.sendConv(entry);
			const rw = CS.replyWay(entry);
			refs.composer.hidden = false;
			const text = !reset && refs.input ? refs.input.value : '';
			// A re-render (e.g. the chat list refreshed while typing) keeps the
			// focus and the caret in the new field; otherwise keys typed right
			// then (Enter / Strg+Enter) would go nowhere.
			const prev = refs.input;
			const keep = !reset && !!prev && document.activeElement === prev ? { start: prev.selectionStart, end: prev.selectionEnd, dir: prev.selectionDirection } : null;
			clear(refs.composer);
			const block = CS.composerBlock(c);
			if (block) {
				refs.input = null;
				if (block === 'blocked') {
					// Messenger 1.4.0: the peer is blocked by me
					refs.composer.appendChild(el('div', { class: 'cv-blocked' }, [icon('block', 15), el('span', { class: 'cv-grow', text: t('chat.block.composer') }), el('button', { type: 'button', class: 'btn btn-sec btn-sm', text: t('chat.block.unblock'), on: { click: () => setBlocked(c, false) } })]));
					return;
				}
				// Messenger 1.20: a channel (only the channel writes), a group where only admins write
				if (block === 'channel' || block === 'admins_only') {
					refs.composer.appendChild(el('div', { class: 'cv-blocked cv-readonly', 'data-block': block }, [icon(block === 'channel' ? 'eye' : 'lock', 15), el('span', { text: t(block === 'channel' ? 'chat.ch.readonly' : 'chat.grp.adminsOnly') })]));
					return;
				}
				if (block === 'bridge') {
					// Messenger 1.14: the bar above says why (not reachable, signed out, …)
					refs.composer.appendChild(el('div', { class: 'cv-blocked cv-bc-closed' }, [icon('info', 15), el('span', { text: t('chat.bc.cannot_send', { network: CS.bridgeLabel(c) }) })]));
					return;
				}
				refs.composer.appendChild(el('div', { class: 'cv-blocked' }, [icon(block === 'readonly' ? 'shield' : 'lock', 15), el('span', { text: t(block === 'readonly' ? 'chat.readonly' : 'chat.peerGone') })]));
				return;
			}
			const cx = ctx();
			// Messenger 1.14: only text crosses a bridge — no locations, polls, events, actions; 1.15: files and voice
			// messages when the chat names them (`bridge.supports`), the mic only for a type the service takes
			const bridged = !!CS.bridgeOf(c);
			const bridgeFiles = bridged && CS.bridgeTakesFiles(c);
			// Messenger 1.21: „Nachricht über WhatsApp“ / „Nachricht über GateControl“ (1.27: no line above the composer any
			// more — only when „Immer <Netz>“ cannot send right now and GateControl took over)
			const placeholder = rw ? t(once ? 'chat.person.oncePlaceholder' : 'chat.person.placeholder', { way: CS.wayLabel(rw.way, rw.label) }) : (bridged ? t('chat.bc.placeholder', { network: CS.bridgeLabel(c) }) : t('chat.placeholder'));
			const fb = CS.replyFallback(entry);
			if (fb && !S.edit) refs.composer.appendChild(el('div', { class: 'cv-wayhint is-fallback', 'data-way': 'gatecontrol' }, [icon('info', 13), el('span', { text: t('chat.person.replyFallback', { network: fb }) })]));
			if (bridged && S.rec && !recordingSupported(c)) stopRec(false);
			if (S.reply || S.edit) {
				const m = S.reply || S.edit;
				refs.composer.appendChild(el('div', { class: 'cv-replybar' }, [
					icon(S.edit ? 'pen' : 'reply', 15),
					el('span', { class: 'cv-replybar-tx' }, [
						el('b', { text: S.edit ? t('chat.msg.editing') : t('chat.msg.replyTo', { name: CS.senderName(m, c, cx) }) }),
						el('span', { text: CS.summary(m, c, cx) }),
					]),
					iconBtn('close', t('chat.common.cancel'), () => { const wasEdit = !!S.edit; S.reply = null; S.edit = null; renderComposer(false); if (wasEdit && refs.input) { refs.input.value = ''; grow(); } }, 'cv-ib-flat'),
				]));
			}
			if (S.rec) {
				S.rec.timeEl = el('span', { class: 'cv-rec-time', text: CS.duration(Date.now() - S.rec.started) });
				refs.composer.appendChild(el('div', { class: 'cv-row-compose' }, [
					iconBtn('trash', t('chat.recCancel'), () => stopRec(false)),
					el('div', { class: 'cv-rec' }, [el('span', { class: 'cv-rec-dot' }), el('span', { text: t('chat.recording') }), S.rec.timeEl]),
					el('button', { type: 'button', class: 'cv-ib cv-ib-pri', 'aria-label': t('chat.recSend'), title: t('chat.recSend'), on: { click: () => stopRec(true) } }, [icon('send', 16, '2.2')]),
				]));
				refs.input = null;
				return;
			}
			refs.input = el('textarea', { class: 'cv-input', rows: '1', placeholder, 'aria-label': placeholder, maxlength: String((cx.me && cx.me.limits && cx.me.limits.textMax) || 4000) });
			refs.input.value = text;
			refs.input.addEventListener('input', () => { grow(); if (refs.input.value.trim() && !S.edit) api.typing(c.id).catch(() => {}); });
			refs.input.addEventListener('keydown', (e) => {
				// "Enter sendet" (Einstellungen › Chats, this PC); otherwise Strg+Enter sends
				if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && (enterSends() || e.ctrlKey || e.metaKey)) { e.preventDefault(); submit(); }
				else if (e.key === 'Escape' && (S.reply || S.edit)) { e.preventDefault(); const wasEdit = !!S.edit; S.reply = null; S.edit = null; renderComposer(false); if (wasEdit && refs.input) refs.input.value = ''; }
				else if (e.key === 'ArrowUp' && !refs.input.value && S.view) {
					const last = S.view.messages.slice().reverse().find((x) => x.mine && CS.messageActions(x, c, ctx()).edit);
					if (last) { e.preventDefault(); startEdit(last); }
				}
			});
			refs.input.addEventListener('paste', (e) => {
				const files = e.clipboardData && e.clipboardData.files ? Array.from(e.clipboardData.files) : [];
				if (files.length) { e.preventDefault(); files.forEach((f) => attach(f)); }
			});
			const features = (cx.me && cx.me.features) || {};
			// Messenger 1.27: what the plus menu offers — everything the entry can get over any of its ways
			const plus = CS.plusMenu(entry, { ...features, location: typeof api.mapTile === 'function' ? features.location : false });
			refs.composer.appendChild(el('div', { class: `cv-row-compose${bridged ? ' is-bridged' : ''}` }, [
				attachButton(entry, plus),
				// with the attach menu (Messenger 1.4.0) "Standort senden" is in there
				plus.location && !attachMenuOn(entry, plus) ? locationButton(plus) : null,
				refs.input,
				// an answer goes its message's way: no choice while answering or editing
				S.reply || S.edit ? null : wayButton(base, rw, !!once),
				features.voice !== false && recordingSupported(c) ? iconBtn('mic', t('chat.recStart'), () => startRec()) : null,
				el('button', { type: 'button', class: 'cv-ib cv-ib-pri', 'aria-label': t('chat.send'), title: t('chat.send'), on: { click: () => submit() } }, [icon('send', 16, '2.2')]),
			]));
			refs.composer.appendChild(el('div', { class: 'cv-compose-hint', text: bridged && !bridgeFiles ? (enterSends() ? t('chat.enterHint') : t('chat.enterHintCtrl')) : `${enterSends() ? t('chat.enterHint') : t('chat.enterHintCtrl')} · ${t('chat.dropHint')}` }));
			grow();
			if (keep) {
				refs.input.focus();
				try { refs.input.setSelectionRange(keep.start, keep.end, keep.dir || 'none'); } catch (_) { /* no selection */ }
			}
		}

		/**
		 * The paper clip: the file picker as before, or (Messenger 1.4.0 polls /
		 * events / actions) a menu: Foto oder Datei, Standort, Abstimmung,
		 * Ereignis and "Aus deinem Zuhause" (GET actions without the ones
		 * switched off in Einstellungen › Haus-Aktionen).
		 */
		// Messenger 1.27: GateControl's own kinds only where the entry has a GateControl way (`plus.gc`)
		const attachMenuOn = (entry, plus) => { const f = f14(); return !!rich && !!(plus && plus.gc) && (f.polls || f.events || f.actions); };

		function attachButton(entry, plus) {
			const pick = () => { refs.file.value = ''; refs.file.click(); };
			if (!attachMenuOn(entry, plus)) return plus.files ? iconBtn('attach', t('chat.attach'), pick, plus.mark ? 'cv-attach-btn' : '') : null;
			return iconBtn('attach', t('chat.attach'), (e) => attachMenu(entry, plus, e.currentTarget), 'cv-attach-btn');
		}

		/**
		 * Messenger 1.27: „Standort senden“ on its own (no plus menu: no polls, events, home actions) — as in the plus
		 * menu, with GateControl's small logo when the location goes over GateControl while the text goes over a bridge.
		 */
		function locationButton(plus) {
			const gc = plus.location === 'gc' && plus.mark;
			const label = gc ? `${t('chat.loc.button')} · ${t('chat.person.viaGc')}` : t('chat.loc.button');
			const b = iconBtn('pin', label, () => locationDialog(), `cv-loc-btn${gc ? ' has-gc' : ''}`);
			if (gc) b.appendChild(netLogo('gatecontrol', { size: 8, cls: 'cv-way cv-loc-gc' }));
			return b;
		}

		/**
		 * Messenger 1.27, „Nur diese Nachricht über …“ (Schnellwechsel im Schreibfeld): the small logo of the way the next
		 * message takes. A click only opens the choice (nothing changes by a stray click); the choice holds for one
		 * message, „Nachrichten senden über“ stays in the chat info. Only for a person with two ways that can send.
		 */
		function wayButton(base, rw, isOnce) {
			const ways = CS.onceWays(base, t);
			if (!ways.length || !rw) return null;
			const label = t('chat.person.onceButton', { way: CS.wayLabel(rw.way, rw.label) });
			return el('button', { type: 'button', class: `cv-ib cv-ib-flat cv-waybtn${isOnce ? ' is-once' : ''}`, 'aria-label': label, title: label, 'aria-haspopup': 'menu', 'data-way': rw.way, on: { click: (e) => wayMenu(base, ways, e.currentTarget) } }, [
				netLogo(rw.way, { size: 10, cls: 'cv-way' }),
				icon('chevron', 12),
			]);
		}

		function wayMenu(base, ways, anchor) {
			const cur = (onceOf(base) || { way: null }).way || (ways.find((w) => w.current) || {}).way || null;
			const pick = (w) => {
				closeMenu();
				// the way the server picks anyway: no choice of its own
				S.once = w.current ? null : { id: base.id, way: w.way };
				renderComposer(false);
				if (refs.input) refs.input.focus();
			};
			const items = [el('div', { class: 'cv-menu-sec cv-once-sec', text: t('chat.person.onceTitle') })];
			for (const w of ways) {
				items.push(el('button', { type: 'button', role: 'menuitemradio', 'aria-checked': w.way === cur ? 'true' : 'false', class: 'cv-menu-item cv-once-opt', 'data-item': `way:${w.way}`, on: { click: () => pick(w) } }, [
					netLogo(w.way, { size: 10, cls: 'cv-way' }),
					el('span', { class: 'cv-rp-tx' }, [el('b', { text: w.label }), w.sub ? el('small', { text: w.sub }) : null]),
					w.way === cur ? icon('check', 15) : null,
				]));
			}
			items.push(el('div', { class: 'cv-once-sep', role: 'separator' }));
			const name = (base.person && base.person.name) || base.title || '';
			items.push(['gear', t('chat.person.onceChange', { name }), () => openReplyPref(), { id: 'way:change' }]);
			popMenu(anchor, items, { align: 'right' });
		}

		/** „Standard für … ändern …“: the chat info at „Nachrichten senden über“. */
		function openReplyPref() {
			if (!S.infoOpen) toggleInfo();
			const sec = refs.info && refs.info.querySelector('.cv-reply-sec');
			if (!sec) return;
			sec.scrollIntoView({ block: 'nearest' });
			const on = sec.querySelector('input:checked') || sec.querySelector('input');
			if (on) on.focus();
		}

		/**
		 * Messenger 1.27: everything the entry can get over any way. Files follow the way of the text, a location too when
		 * its bridge sends one; GateControl's own kinds go to the GateControl way (the core sends them there) and carry
		 * GateControl's small logo while the text goes over a bridge.
		 */
		function attachMenu(c, plus, anchor) {
			const f = f14();
			const gcMark = () => (plus.mark ? netLogo('gatecontrol', { size: 9, label: t('chat.person.viaGc'), cls: 'cv-way cv-menu-gc' }) : null);
			const tw = CS.isPerson(c) ? CS.sendConv(c) : c;
			const items = [
				plus.files ? ['image', t('chat.attachMenu.file'), () => { refs.file.value = ''; refs.file.click(); }, { id: 'file' }] : null,
				plus.location ? ['pin', t('chat.loc.button'), () => locationDialog(), { id: 'location', mark: plus.location === 'gc' ? gcMark() : null }] : null,
				f.polls ? ['chart', t('chat.attachMenu.poll'), () => rich.pollDialog(c), { id: 'poll', mark: gcMark() }] : null,
				f.events ? ['calendar', t('chat.attachMenu.event'), () => rich.eventDialog(c), { id: 'event', mark: gcMark() }] : null,
			].filter(Boolean);
			if (f.actions) items.push({ section: t('chat.attachMenu.home') });
			const pm = popMenu(anchor, items);
			const note = () => (plus.mark ? pm.add(el('div', { class: 'cv-menu-note cv-menu-gcnote', text: t('chat.attachMenu.gcNote', { network: CS.bridgeLabel(tw) }) })) : null);
			if (!f.actions) { note(); return; }
			const wait = el('div', { class: 'cv-menu-note', text: t('chat.loading') });
			pm.add(wait);
			api.actions().then((r) => {
				wait.remove();
				const hidden = root.GCChatSettings ? root.GCChatSettings.local.get('gc.chat.hiddenActions', []) : [];
				const list = r && r.ok !== false ? CS.shownActions(r.actions, hidden) : [];
				if (!r || r.ok === false) pm.add(el('div', { class: 'cv-menu-note', text: CS.errorText(r, t) }));
				else if (!list.length) pm.add(el('div', { class: 'cv-menu-note', text: t('chat.attachMenu.noActions') }));
				for (const a of list) pm.add([rich.serverIcon(a.icon, 15), a.label || a.id, () => rich.actionDialog(c, a), { id: `action:${a.id}`, mark: gcMark() }]);
				pm.add(['gear', t('chat.attachMenu.manage'), () => openSettings('actions'), { id: 'manage' }]);
				note();
			}).catch(() => { wait.textContent = t('chat.error.failed'); note(); });
		}

		async function setBlocked(c, blocked) {
			const uid = c && c.peer ? c.peer.userId : null;
			if (!uid) return;
			if (blocked && !(await confirmDialog(t('chat.block.q', { name: c.peer.name || '' }), t('chat.block.block'), true))) return;
			const r = await api.block(uid, blocked).catch((e) => ({ ok: false, error: e && e.message }));
			if (!r || r.ok === false) { toast(CS.errorText(r, t), 'error'); return; }
			toast(t(blocked ? 'chat.block.done' : 'chat.block.undone', { name: c.peer.name || '' }), 'success');
			S.people = null;
			await refreshList({ server: true });
			if (status) status.load(true);
		}

		async function submit() {
			const c = curConv();
			if (!c || !refs.input) return;
			const text = refs.input.value.trim();
			if (!text) return;
			if (S.edit) {
				const m = S.edit;
				const r = await api.edit(m.id, text).catch((e) => ({ ok: false, error: e && e.message }));
				if (r && r.ok === false) { toast(CS.errorText(r, t), 'error'); return; }
				S.edit = null;
				refs.input.value = '';
				renderComposer(false);
				return;
			}
			const once = onceOf(c);
			const req = withOnce({ conversationId: c.id, kind: 'text', text }, once);
			if (S.reply) req.replyTo = S.reply.id;
			if (once) S.once = null;
			refs.input.value = '';
			grow();
			S.reply = null;
			renderComposer(false);
			api.typing(c.id, true).catch(() => {});
			const r = await api.send(req).catch((e) => ({ ok: false, error: e && e.message }));
			if (r && r.ok === false) {
				toast(CS.errorText(r, t), 'error');
				if (refs.input && !refs.input.value) refs.input.value = text;
				// the way chosen for this message stays chosen (not when it cannot send any more)
				if (once && r.code !== 'way_unavailable' && S.cur === c.id) { S.once = { id: c.id, way: once.way }; renderComposer(false); }
				return;
			}
			playSound('out');
			scrollBottom(true);
		}

		// ── Attachments ──────────────────────────────────────

		const limits = () => (S.status && S.status.me && S.status.me.limits) || {};

		async function blobBytes(blob) {
			return new Uint8Array(await blob.arrayBuffer());
		}

		/** src: ImageBitmap / <img> / <video>; w, h: its pixel size (default src.width / src.height). */
		function canvasBlob(img, max, type, quality, w = img.width, h = img.height) {
			const size = CS.scaledSize(w, h, max);
			const cv = document.createElement('canvas');
			cv.width = size.w;
			cv.height = size.h;
			cv.getContext('2d').drawImage(img, 0, 0, size.w, size.h);
			return new Promise((resolve) => {
				cv.toBlob((b) => {
					if (b && b.type === type) resolve({ blob: b, w: size.w, h: size.h });
					else cv.toBlob((j) => resolve({ blob: j, w: size.w, h: size.h }), 'image/jpeg', quality);
				}, type, quality);
			});
		}

		/** Preview ≤ maxBytes from a picture source: WebP (JPEG without a WebP encoder), smaller until it fits. */
		async function smallPreview(src, w, h, maxBytes, maxSide) {
			for (const [side, q] of CS.thumbSteps(maxSide)) {
				const out = await canvasBlob(src, side, 'image/webp', q, w, h);
				if (out.blob && out.blob.size <= maxBytes) return out.blob;
			}
			return null;
		}

		/**
		 * A video (Blob of the bytes read from the picked file — never the
		 * file object or its name) → { video: { durationMs, width, height },
		 * blob } (frame at ~1 s as preview, null when it cannot be drawn) or null
		 * when the engine cannot read it (no codec): sent as a plain file then.
		 */
		function videoPreview(bytes, maxBytes, maxSide) {
			return new Promise((resolve) => {
				const url = URL.createObjectURL(bytes);
				const v = document.createElement('video');
				let done = false;
				let timer = null;
				const finish = (res) => {
					if (done) return;
					done = true;
					clearTimeout(timer);
					v.removeAttribute('src');
					try { v.load(); } catch (_) { /* detached */ }
					URL.revokeObjectURL(url);
					resolve(res);
				};
				timer = setTimeout(() => finish(null), 10000);
				const grab = async () => {
					const d = Number.isFinite(v.duration) ? v.duration : 0;
					const video = {};
					if (d > 0) video.durationMs = Math.round(d * 1000);
					if (v.videoWidth > 0 && v.videoHeight > 0) { video.width = v.videoWidth; video.height = v.videoHeight; }
					let blob = null;
					try { if (video.width) blob = await smallPreview(v, v.videoWidth, v.videoHeight, maxBytes, maxSide); } catch (_) { blob = null; }
					finish({ video, blob });
				};
				v.muted = true;
				v.preload = 'auto';
				v.playsInline = true;
				v.addEventListener('error', () => finish(null));
				v.addEventListener('loadedmetadata', () => {
					const at = CS.videoFrameTime(v.duration);
					if (at > 0) { v.addEventListener('seeked', grab, { once: true }); v.currentTime = at; }
					else if (v.readyState >= 2) grab();
					else v.addEventListener('loadeddata', grab, { once: true });
				}, { once: true });
				v.src = url;
			});
		}

		/** A refusal of send(): Messenger 1.15 409 bridge_media_type names the service and the kind. */
		function sendErrorText(r, c) {
			return r && r.code === 'bridge_media_type' ? CS.mediaTypeText(r.reason, c, t) : CS.errorText(r, t);
		}

		async function attach(file) {
			// Messenger 1.21: a person — what the way of the answer takes (its id stays the entry's)
			const once = onceOf(curConv());
			const c = CS.sendConv(once ? once.entry : curConv());
			if (!c || CS.composerBlock(c)) return;
			// Messenger 1.14: no files into a chat over a bridge; 1.15: those it names (`bridge.supports` / `mediaTypes`)
			const bridged = !!CS.bridgeOf(c);
			if (bridged && !CS.bridgeTakesFiles(c)) { toast(CS.errorText('bridge_text_only', t), 'warning'); return; }
			const lim = limits();
			const k = CS.attachKind(file, lim);
			if (!k.kind) { toast(CS.errorText(k.reason, t), 'error'); return; }
			if (bridged) {
				const no = CS.bridgeMediaRefusal(c, k.kind === 'image' ? 'image' : 'file', k.kind === 'image' ? CS.bridgeImageType(c) : file.type);
				if (no === 'text_only') { toast(CS.errorText('bridge_text_only', t), 'warning'); return; }
				if (no) { toast(CS.mediaTypeText(no, c, t), 'warning'); return; }
			}
			const caption = refs.input && refs.input.value.trim() ? refs.input.value.trim() : null;
			const req = withOnce({ conversationId: c.id }, once);
			if (caption) req.text = caption;
			if (S.reply) req.replyTo = S.reply.id;
			try {
				if (k.kind === 'image') {
					const img = await createImageBitmap(file);
					// Messenger 1.15: into a chat over a bridge only a type the service takes (WhatsApp: JPEG, PNG, WebP)
					const outType = bridged ? CS.bridgeImageType(c) : 'image/webp';
					const main = await canvasBlob(img, lim.imageMaxSide || 2048, outType, 0.82);
					const thumb = await canvasBlob(img, 320, outType, 0.6);
					if (img.close) img.close();
					if (!main.blob || (lim.maxBytes && main.blob.size > lim.maxBytes)) { toast(t('chat.error.too_large'), 'error'); return; }
					req.kind = 'image';
					req.meta = { w: main.w, h: main.h };
					req.file = { name: file.name || 'foto.webp', mime: main.blob.type, data: await blobBytes(main.blob) };
					if (thumb.blob && thumb.blob.size <= (lim.thumbMaxBytes || 65536)) req.thumb = { mime: thumb.blob.type, data: await blobBytes(thumb.blob) };
					const r = await api.send(req);
					if (r && r.ok === false) { toast(sendErrorText(r, c), 'error'); return; }
					if (r && r.message && r.message.clientId) S.local.set(r.message.clientId, URL.createObjectURL(main.blob));
				} else {
					req.kind = 'file';
					req.meta = { fileName: (file.name || t('chat.kind.file')).slice(0, 200) };
					req.file = { name: file.name || null, mime: file.type, data: await blobBytes(file) };
					// Messenger 1.3.0: length and size of a video, a frame as preview.
					const me = S.status && S.status.me;
					const wantMeta = CS.hasFeature(me, 'video_meta');
					const wantThumb = CS.hasFeature(me, 'file_thumbs');
					let thumbBlob = null;
					// The video as a Blob of its bytes (preview and local playback).
					const videoBlob = k.kind === 'video' ? new Blob([req.file.data]) : null;
					if (videoBlob && (wantMeta || wantThumb)) {
						const pv = await videoPreview(videoBlob, lim.thumbMaxBytes || 65536, lim.thumbMaxSide || 640);
						if (pv && wantMeta && Object.keys(pv.video).length) req.video = pv.video;
						if (pv && wantThumb && pv.blob) { thumbBlob = pv.blob; req.thumb = { mime: pv.blob.type, data: await blobBytes(pv.blob) }; }
					}
					const r = await api.send(req);
					if (r && r.ok === false) { toast(sendErrorText(r, c), 'error'); return; }
					const cid = r && r.message && r.message.clientId;
					if (cid && thumbBlob) S.local.set(cid, URL.createObjectURL(thumbBlob));
					if (cid && videoBlob) S.localVideo.set(cid, URL.createObjectURL(videoBlob));
				}
			} catch (err) {
				toast(CS.errorText(null, t), 'error');
				return;
			}
			if (caption && refs.input) { refs.input.value = ''; grow(); }
			if (once && S.once) { S.once = null; renderComposer(false); }
			if (S.reply) { S.reply = null; renderComposer(false); }
			scrollBottom(true);
		}

		refs.file.addEventListener('change', () => { Array.from(refs.file.files || []).forEach((f) => attach(f)); });

		let dragDepth = 0;
		const hasFiles = (e) => e.dataTransfer && Array.from(e.dataTransfer.types || []).includes('Files');
		refs.chat.addEventListener('dragenter', (e) => {
			if (!hasFiles(e) || !curConv() || CS.composerBlock(curConv()) || (CS.bridgeOf(curConv()) && !CS.bridgeTakesFiles(curConv()))) return;
			e.preventDefault();
			dragDepth++;
			refs.drop.hidden = false;
		});
		refs.chat.addEventListener('dragover', (e) => { if (hasFiles(e) && curConv()) { e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; } });
		refs.chat.addEventListener('dragleave', () => { dragDepth = Math.max(0, dragDepth - 1); if (!dragDepth) refs.drop.hidden = true; });
		refs.chat.addEventListener('drop', (e) => {
			if (!hasFiles(e)) return;
			e.preventDefault();
			dragDepth = 0;
			refs.drop.hidden = true;
			Array.from(e.dataTransfer.files || []).forEach((f) => attach(f));
		});

		// ── Voice recording (MediaRecorder) ──────────────────

		async function startRec() {
			const once = onceOf(curConv());
			const c = CS.sendConv(once ? once.entry : curConv());
			if (!c || S.rec) return;
			const lim = limits();
			const mime = CS.voiceMime(c, (m) => root.MediaRecorder.isTypeSupported(m), lim.types);
			if (!mime) return;
			let stream;
			try {
				stream = await navigator.mediaDevices.getUserMedia({ audio: true });
			} catch (_) {
				toast(t('chat.micDenied'), 'error');
				return;
			}
			const rec = { stream, chunks: [], levels: [], started: Date.now(), mime, timer: null, analyser: null, ac: null, conversationId: c.id, replyTo: S.reply ? S.reply.id : null, way: once ? once.way : null };
			try {
				rec.recorder = new root.MediaRecorder(stream, { mimeType: mime });
			} catch (_) {
				stream.getTracks().forEach((tr) => tr.stop());
				toast(t('chat.micDenied'), 'error');
				return;
			}
			rec.recorder.ondataavailable = (e) => { if (e.data && e.data.size) rec.chunks.push(e.data); };
			try {
				rec.ac = new AudioContext();
				const src = rec.ac.createMediaStreamSource(stream);
				rec.analyser = rec.ac.createAnalyser();
				rec.analyser.fftSize = 512;
				src.connect(rec.analyser);
			} catch (_) { rec.analyser = null; }
			const buf = rec.analyser ? new Uint8Array(rec.analyser.fftSize) : null;
			rec.timer = setInterval(() => {
				if (rec.analyser) {
					rec.analyser.getByteTimeDomainData(buf);
					let sum = 0;
					for (let i = 0; i < buf.length; i++) { const v = (buf[i] - 128) / 128; sum += v * v; }
					rec.levels.push(Math.min(255, Math.round(Math.sqrt(sum / buf.length) * 255 * 3)));
				}
				if (rec.timeEl) rec.timeEl.textContent = CS.duration(Date.now() - rec.started);
				if (Date.now() - rec.started >= (lim.maxVoiceS || 300) * 1000) stopRec(true);
			}, 100);
			rec.recorder.start(250);
			S.rec = rec;
			renderComposer(false);
		}

		function stopRec(send) {
			const rec = S.rec;
			if (!rec) return;
			S.rec = null;
			clearInterval(rec.timer);
			const durationMs = Date.now() - rec.started;
			rec.recorder.onstop = async () => {
				rec.stream.getTracks().forEach((tr) => tr.stop());
				if (rec.ac && rec.ac.close) rec.ac.close().catch(() => {});
				if (curConv()) renderComposer(false);
				if (!send) return;
				if (durationMs < 800) { toast(t('chat.recShort'), 'info'); return; }
				const type = rec.mime.split(';')[0];
				const blob = new Blob(rec.chunks, { type });
				const lim = limits();
				const req = {
					conversationId: rec.conversationId,
					kind: 'voice',
					meta: { durationMs: Math.min(durationMs, (lim.maxVoiceS || 300) * 1000) },
					file: { name: 'sprachnachricht', mime: type, data: await blobBytes(blob) },
				};
				const wf = CS.waveform(rec.levels, Math.min(48, Math.max(8, rec.levels.length)));
				if (wf.length) req.meta.waveform = wf;
				if (rec.replyTo) { req.replyTo = rec.replyTo; S.reply = null; }
				if (rec.way) req.way = rec.way;
				const r = await api.send(req).catch((e) => ({ ok: false, error: e && e.message }));
				if (r && r.ok === false) { toast(sendErrorText(r, conv(rec.conversationId)), 'error'); return; }
				if (rec.way && S.once && S.once.id === rec.conversationId) S.once = null;
				if (r && r.message && r.message.clientId) S.local.set(r.message.clientId, URL.createObjectURL(blob));
				if (curConv()) renderComposer(false);
				scrollBottom(true);
			};
			try { rec.recorder.stop(); } catch (_) { rec.recorder.onstop(); }
		}

		// ── Search in a chat ─────────────────────────────────

		function closeSearch() {
			S.search = null;
			refs.searchBar.hidden = true;
			clear(refs.searchBar);
		}
		function toggleSearch() {
			if (S.search) { closeSearch(); return; }
			const c = curConv();
			if (!c) return;
			const input = el('input', { class: 'inp', type: 'search', placeholder: t('chat.search.placeholder'), 'aria-label': t('chat.search.inChat') });
			const results = el('div', { class: 'cv-results scroll', hidden: true });
			let timer = null;
			input.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => run(input.value), 300); });
			input.addEventListener('keydown', (e) => { if (e.key === 'Escape') { e.stopPropagation(); closeSearch(); } });
			async function run(q) {
				const s = q.trim();
				if (s.length < 2) { results.hidden = true; return; }
				const r = await api.search(c.id, s).catch(() => null);
				if (S.cur !== c.id || !S.search) return;
				clear(results);
				results.hidden = false;
				if (!r || r.ok === false) { results.appendChild(el('div', { class: 'cv-empty', text: CS.errorText(r, t) })); return; }
				if (!r.results.length) results.appendChild(el('div', { class: 'cv-empty', text: t('chat.search.none') }));
				const cx = ctx();
				for (const m of r.results) {
					results.appendChild(el('button', { type: 'button', class: 'cv-result', on: { click: () => { results.hidden = true; jumpTo(m.id); } } }, [
						el('span', { class: 'cv-result-top' }, [el('b', { text: CS.nameOf(c, m.senderId, cx) }), el('span', { text: CS.when(m.createdAt, cx.locale) })]),
						el('span', { class: 'cv-result-tx', text: CS.summary(m, c, cx) }),
					]));
				}
				if (r.truncated) results.appendChild(el('div', { class: 'cv-note', text: t('chat.search.truncated') }));
			}
			S.search = { input, results };
			clear(refs.searchBar).append(el('div', { class: 'cv-searchbar-row' }, [icon('search', 15), input, iconBtn('close', t('chat.common.close'), () => closeSearch(), 'cv-ib-flat')]), results);
			refs.searchBar.hidden = false;
			input.focus();
		}

		// ── Info pane ────────────────────────────────────────

		function toggleInfo() {
			S.infoOpen = !S.infoOpen;
			renderInfo();
			renderHead();
		}

		async function patchConv(c, patch, avatarFile) {
			const r = await api.update(c.id, patch, avatarFile).catch((e) => ({ ok: false, error: e && e.message }));
			if (r && r.ok === false) { toast(CS.errorText(r, t), 'error'); renderInfo(); return null; }
			await refreshList();
			return r;
		}

		function kv(label, ic, value) {
			return el('div', { class: 'cv-kv' }, [el('span', { class: 'cv-kv-l' }, [icon(ic, 15), label]), value]);
		}

		/**
		 * The info pane is drawn anew on every refresh of the list: the choice of „Nachrichten senden über“ keeps the focus
		 * (keyboard, „Standard für … ändern …“) instead of losing it to the page.
		 */
		function renderInfo() {
			const a = document.activeElement;
			const keep = a && refs.info.contains(a) && a.matches('input[data-act="reply-pref"]') ? a.value : null;
			drawInfo();
			if (keep === null) return;
			const n = refs.info.querySelector(`input[data-act="reply-pref"][value="${CSS.escape(keep)}"]`);
			if (n) n.focus();
		}

		function drawInfo() {
			const c = curConv();
			const open = !!(c && S.infoOpen);
			refs.info.hidden = !open;
			rootEl.setAttribute('data-info', open ? '1' : '0');
			if (!open) return;
			const cx = ctx();
			clear(refs.info);
			refs.info.appendChild(el('div', { class: 'cv-info-head' }, [el('b', { text: t('chat.info.title') }), iconBtn('close', t('chat.common.close'), () => toggleInfo(), 'cv-ib-flat')]));
			const notice = CS.isNotice(c);
			const bridge = CS.bridgeOf(c);
			const person = CS.isPerson(c);
			const sub = person
				// Messenger 1.21: „Nur für dich zusammengeführt – Jenny Backes sieht davon nichts.“
				? t('chat.person.onlyYou', { name: CS.title(c, t) })
				: CS.isChannel(c)
				// Messenger 1.20: „Kanal über WhatsApp · nur lesen“
				? t('chat.ch.info', { network: CS.bridgeLabel(c) })
				: bridge
				// Messenger 1.14: a contact or a group of another messenger
				? t(c.kind === 'group' ? 'chat.bc.info_kind_group' : 'chat.bc.info_kind_direct', { network: CS.bridgeLabel(c) })
				: notice
				// Messenger 1.6 notice channel: no "kept by a plugin" hint
				? (CS.noticeLabel(c) ? t('chat.notice.infoSub', { source: CS.noticeLabel(c) }) : t('chat.channelSub'))
				: c.kind === 'group'
					? (c.managedBy ? t('chat.info.managed', { plugin: pluginName(c.managedBy) }) : t('chat.membersN', { n: (c.members || []).length }))
					: (c.peer && c.peer.gone ? t('chat.peerGone') : (CS.lastSeenText(c.peer, cx) || t('chat.directSub')));
			const top = el('div', { class: 'cv-info-top' }, [convAvatar(c, 76), el('b', { text: CS.title(c, t) }), notice ? el('span', { class: 'cv-chip cv-row-tag', text: t('chat.notice.tag') }) : null, el('span', { class: 'cv-dim', text: sub })]);
			if (c.can && c.can.editInfo) {
				top.appendChild(el('div', { class: 'cv-info-btns' }, [
					el('button', { type: 'button', class: 'btn btn-sec btn-sm', on: { click: () => renameDialog(c) } }, [icon('pen', 13), t('chat.info.rename')]),
					el('button', { type: 'button', class: 'btn btn-sec btn-sm', on: { click: () => pickAvatar(c) } }, [icon('image', 13), t('chat.info.picture')]),
					c.avatarMediaId ? el('button', { type: 'button', class: 'btn btn-ghost btn-sm', text: t('chat.info.removePicture'), on: { click: () => patchConv(c, { avatarMediaId: null }) } }) : null,
				]));
			}
			refs.info.appendChild(top);
			// Messenger 1.27: „Nachrichten senden über“ (only the ways the person has), then (1.21) the ways of a person
			// („Trennen“), or „Mit Person zusammenführen …“ in a chat with one person
			if (person && CS.hasReplyPref(c) && typeof api.setReplyPref === 'function') refs.info.appendChild(replySection(c));
			if (person) refs.info.appendChild(waysSection(c));
			else if (CS.canMergeByHand(c, cx.me) && typeof api.personCandidates === 'function') {
				refs.info.appendChild(el('div', { class: 'cv-info-sec cv-merge-sec' }, [el('button', { type: 'button', class: 'btn btn-sec btn-sm', 'data-act': 'merge-person', on: { click: () => pickDialog(c) } }, [icon('plus', 13), t('chat.person.addWay')])]));
			}

			const sec = el('div', { class: 'cv-info-sec' }, [el('div', { class: 'cv-sec', text: t('chat.info.chat') })]);
			const mute = el('select', { class: 'inp cv-select', 'aria-label': t('chat.info.notifications') }, [
				el('option', { value: 'off', text: t('chat.mute.off') }),
				el('option', { value: '8h', text: t('chat.mute.8h') }),
				el('option', { value: '1w', text: t('chat.mute.1w') }),
				el('option', { value: 'always', text: t('chat.mute.always') }),
			]);
			const mv = CS.muteValue(c);
			if (mv === 'until') mute.insertBefore(el('option', { value: 'until', text: t('chat.mute.until', { time: CS.when(c.me.mutedUntil, cx.locale) }) }), mute.firstChild);
			mute.value = mv;
			mute.addEventListener('change', () => { const p = CS.mutePatch(mute.value); if (p) patchConv(c, p); });
			sec.appendChild(kv(t('chat.info.notifications'), c.muted ? 'bellOff' : 'bell', mute));
			// nothing disappears by itself in a chat over a bridge, and no files cross it yet
			if (!c.readonly && !bridge) {
				const opts = (cx.me && cx.me.limits && cx.me.limits.disappearingS) || [0, 86400, 604800, 2592000];
				if (c.can && c.can.setDisappearing && (!cx.me || !cx.me.features || cx.me.features.disappearing !== false)) {
					const dis = el('select', { class: 'inp cv-select', 'aria-label': t('chat.info.disappearing') }, opts.map((s) => el('option', { value: String(s), text: CS.disLabel(s, t) })));
					dis.value = String(c.disappearingS || 0);
					dis.addEventListener('change', () => patchConv(c, { disappearingS: Number(dis.value) }));
					sec.appendChild(kv(t('chat.info.disappearing'), 'timer', dis));
				} else {
					sec.appendChild(kv(t('chat.info.disappearing'), 'timer', el('span', { class: 'cv-dim', text: c.disappearingS ? CS.disLabel(c.disappearingS, t) : t('chat.info.disappearingOff') })));
				}
			}
			const mediaCount = el('span', { class: 'cv-dim', text: '…' });
			if (!bridge) sec.appendChild(kv(t('chat.info.media'), 'image', mediaCount));
			refs.info.appendChild(sec);

			if (!bridge) {
				const mediaSec = el('div', { class: 'cv-info-sec cv-media-sec', hidden: true }, [el('div', { class: 'cv-sec', text: t('chat.info.recentMedia') })]);
				refs.info.appendChild(mediaSec);
				mediaPane(c, cx, mediaSec, mediaCount);
			}

			// Messenger 1.4.0 (msg_tools): archive, lists, export, block
			if (f14().tools) {
				const tools = el('div', { class: 'cv-info-sec cv-info-tools' }, [el('div', { class: 'cv-sec', text: t('chat.info.tools') })]);
				const btn = (ic, label, fn, cls = 'btn-sec', id = null) => el('button', { type: 'button', class: `btn ${cls} btn-sm cv-tool`, 'data-tool': id, on: { click: fn } }, [icon(ic, 14), el('span', { text: label })]);
				tools.appendChild(btn('archive', c.archived ? t('chat.archive.unarchive') : t('chat.archive.archive'), () => archiveConv(c, !c.archived), 'btn-sec', 'archive'));
				tools.appendChild(btn('list', t('chat.lists.inLists'), () => listsForChat(c), 'btn-sec', 'lists'));
				tools.appendChild(btn('down', t('chat.export.button'), () => exportChat(c), 'btn-sec', 'export'));
				if (c.kind === 'direct' && c.peer && !c.peer.gone) {
					tools.appendChild(c.peer.blocked
						? btn('block', t('chat.block.unblock'), () => setBlocked(c, false), 'btn-sec', 'unblock')
						: btn('block', t('chat.block.block'), () => setBlocked(c, true), 'btn-danger cv-danger', 'block'));
				}
				refs.info.appendChild(tools);
			}

			if (c.kind === 'group' && !c.readonly && !bridge) {
				const ms = el('div', { class: 'cv-info-sec' }, [el('div', { class: 'cv-sec', text: `${t('chat.info.members')} · ${(c.members || []).length}` })]);
				if (c.can && c.can.manageMembers) ms.appendChild(el('button', { type: 'button', class: 'btn btn-sec btn-sm cv-add', on: { click: () => addMembersDialog(c) } }, [icon('plus', 13), t('chat.info.addMembers')]));
				const meId = cx.me && cx.me.user ? cx.me.user.id : null;
				for (const mb of c.members || []) {
					const me = mb.userId === meId;
					const row = el('div', { class: 'cv-member' }, [
						avatar(mb.gone ? { kind: 'icon', icon: 'gone' } : CS.personAvatar(mb), 34),
						el('span', { class: 'cv-member-tx' }, [el('b', { text: me ? t('chat.you') : (mb.name || t('chat.gone')) }), mb.role === 'admin' ? el('small', { text: t('chat.info.admin') }) : null]),
					]);
					if (c.can && c.can.manageMembers && !me) row.appendChild(iconBtn('more', t('chat.info.memberActions', { name: mb.name || '' }), () => memberDialog(c, mb), 'cv-ib-flat'));
					ms.appendChild(row);
				}
				if (c.managedBy && !notice) ms.appendChild(el('p', { class: 'cv-note', text: t('chat.info.managedHint', { plugin: pluginName(c.managedBy) }) }));
				refs.info.appendChild(ms);
			}
			// a chat over a bridge does not lie on the own server only: what runs where, and what does not work there
			// (Messenger 1.21: a person with a bridged way says it for that way)
			const pw = person ? c.person.ways.find((w) => w && w.bridge) : null;
			const foot = pw
				? el('div', { class: 'cv-info-sec cv-bc-info' }, [el('p', { class: 'cv-note cv-note-lock' }, [icon('info', 14), el('span', { text: t('chat.bc.info_note', { network: CS.wayLabel(pw.way, pw.label) }) })])])
				: bridge
				? el('div', { class: 'cv-info-sec cv-bc-info' }, [
					el('p', { class: 'cv-note cv-note-lock' }, [icon('info', 14), el('span', { text: t('chat.bc.info_note', { network: CS.bridgeLabel(c) }) })]),
					el('p', { class: 'cv-note', text: t(CS.bridgeTakesFiles(c) ? 'chat.bc.info_not_media' : 'chat.bc.info_not', { network: CS.bridgeLabel(c) }) }),
				])
				: el('div', { class: 'cv-info-sec' }, [el('p', { class: 'cv-note cv-note-lock' }, [icon('lock', 14), el('span', { text: t('chat.info.encrypted') })])]);
			if (c.can && c.can.leave) foot.appendChild(el('button', { type: 'button', class: 'btn btn-danger cv-danger btn-sm', text: t('chat.info.leave'), on: { click: () => leave(c) } }));
			refs.info.appendChild(foot);
		}

		/**
		 * "Zuletzt geteilt" with the filters Fotos / Videos / Dateien (Videos:
		 * kind=video of Messenger 1.3.0, shown when the server has it).
		 */
		function mediaPane(c, cx, sec, countEl) {
			let filters = CS.mediaFilters(cx.me, null);
			if (!filters.includes(S.mediaFilter)) S.mediaFilter = 'image';
			const tabs = el('div', { class: 'cv-tabs cv-media-tabs', role: 'group', 'aria-label': t('chat.info.recentMedia') });
			const body = el('div', { class: 'cv-media-body' });
			sec.append(tabs, body);
			const labels = { image: 'chat.info.filterImages', video: 'chat.info.filterVideos', file: 'chat.info.filterFiles' };
			let seq = 0;
			const drawTabs = () => {
				clear(tabs);
				for (const k of filters) {
					tabs.appendChild(el('button', { type: 'button', 'data-kind': k, 'aria-pressed': S.mediaFilter === k ? 'true' : 'false', text: t(labels[k]), on: { click: () => { if (S.mediaFilter === k) return; S.mediaFilter = k; drawTabs(); load(); } } }));
				}
			};
			async function load() {
				const mine = ++seq;
				const kind = S.mediaFilter;
				const r = await api.mediaList(c.id, { kind, limit: kind === 'file' ? 20 : 9 }).catch(() => null);
				if (mine !== seq || !sec.isConnected) return;
				if (!r || r.ok === false) { countEl.textContent = '–'; return; }
				const n = CS.mediaTotal(r.counts);
				countEl.textContent = String(n);
				sec.hidden = n <= 0;
				const next = CS.mediaFilters(cx.me, r.counts);
				if (next.length !== filters.length) { filters = next; drawTabs(); }
				clear(body);
				const items = r.items.filter((m) => m && m.media && (kind !== 'file' || !CS.videoInfo(m)));
				if (!items.length) { body.appendChild(el('p', { class: 'cv-dim cv-media-none', text: t('chat.info.noMedia') })); return; }
				if (kind === 'file') {
					const list = el('div', { class: 'cv-media-files' });
					for (const m of items) {
						const name = CS.fileName(m) || t('chat.kind.file');
						list.appendChild(el('button', { type: 'button', class: 'cv-media-file', title: name, on: { click: () => openMedia(m) } }, [
							el('span', { class: 'cv-file-badge', text: CS.fileBadge(name, m.media.mime) }),
							el('span', { class: 'cv-file-tx' }, [el('b', { text: name }), el('span', { class: 'cv-file-sub', text: `${CS.bytes(m.media.bytes, cx.locale)} · ${CS.when(m.createdAt, cx.locale)}` })]),
						]));
					}
					body.appendChild(list);
					return;
				}
				const grid = el('div', { class: 'cv-grid' });
				for (const m of items) {
					const video = kind === 'video' ? (CS.videoInfo(m) || {}) : null;
					const cell = el('button', { type: 'button', class: `cv-grid-cell${video ? ' is-video' : ''}`, 'aria-label': t(video ? 'chat.msg.openVideo' : 'chat.msg.openImage'), on: { click: () => (video ? playVideo(m) : lightbox(m)) } });
					const src = video ? m.media.thumbId : (m.media.thumbId || m.media.id);
					if (src) mediaUrl(src).then((u) => { if (u) cell.insertBefore(el('img', { src: u, alt: '' }), cell.firstChild); });
					if (video) {
						cell.appendChild(el('span', { class: 'cv-video-play is-small', 'aria-hidden': 'true' }, [icon('play', 14)]));
						if (video.durationMs) cell.appendChild(el('span', { class: 'cv-video-dur', text: CS.duration(video.durationMs) }));
					}
					grid.appendChild(cell);
				}
				body.appendChild(grid);
			}
			drawTabs();
			load();
		}

		const pluginName = (id) => (id === 'gatecontrol-familie' ? t('chat.info.pluginFamilie') : id);

		async function archiveConv(c, archived) {
			const r = await api.archive(c.id, archived).catch((e) => ({ ok: false, error: e && e.message }));
			if (!r || r.ok === false) { toast(CS.errorText(r, t), 'error'); return; }
			toast(t(archived ? 'chat.archive.done' : 'chat.archive.undone'), 'success');
			await refreshList();
		}

		/** Which of the own lists a chat is in (checkboxes; PUT lists). */
		function listsForChat(c) {
			if (!S.lists.length) { openSettings('lists'); return; }
			const box = el('div', { class: 'cv-stack' }, S.lists.map((l) => el('label', { class: 'cv-check' }, [el('input', { type: 'checkbox', value: l.id, checked: (l.conversationIds || []).includes(c.id) }), el('span', { text: l.name })])));
			dialog(t('chat.lists.inLists'), el('div', { class: 'cv-stack' }, [box, el('button', { type: 'button', class: 'btn btn-ghost btn-sm', on: { click: () => openSettings('lists') } }, [icon('gear', 13), t('chat.lists.manage')])]), [
				{ label: t('chat.common.cancel'), value: null },
				{ label: t('chat.common.save'), primary: true, onClick: async () => {
					const on = new Set(Array.from(box.querySelectorAll('input:checked')).map((x) => x.value));
					const next = S.lists.map((l) => {
						const ids = new Set(l.conversationIds || []);
						if (on.has(l.id)) ids.add(c.id); else ids.delete(c.id);
						return { ...l, conversationIds: [...ids] };
					});
					const r = await api.saveLists(next).catch((e) => ({ ok: false, error: e && e.message }));
					if (!r || r.ok === false) { toast(CS.errorText(r, t), 'error'); return false; }
					S.lists = r.lists;
					renderList();
					return true;
				} },
			]);
		}

		function pickAvatar(c) {
			refs.avatarFile.value = '';
			refs.avatarFile.onchange = async () => {
				const file = refs.avatarFile.files && refs.avatarFile.files[0];
				if (!file) return;
				try {
					const img = await createImageBitmap(file);
					const out = await canvasBlob(img, 512, 'image/webp', 0.85);
					await patchConv(c, {}, { mime: out.blob.type, data: await blobBytes(out.blob) });
				} catch (_) {
					toast(t('chat.error.media_invalid'), 'error');
				}
			};
			refs.avatarFile.click();
		}

		async function leave(c) {
			const meId = S.status && S.status.me && S.status.me.user ? S.status.me.user.id : null;
			if (!meId || !(await confirmDialog(t('chat.info.leaveQ'), t('chat.info.leave'), true))) return;
			const r = await patchConv(c, { remove: [meId] });
			if (r && r.left) closeChat();
		}

		// ── Messenger 1.21: persons ──────────────────────────

		/** Load the open suggestions (the core asks the server at most every 15 minutes). */
		async function loadSuggestions() {
			if (!CS.hasFeature(me(), 'chat_people') || typeof api.suggestions !== 'function') { S.sugg = []; return; }
			const r = await api.suggestions().catch(() => null);
			if (r && r.ok !== false) { S.sugg = Array.isArray(r.suggestions) ? r.suggestions : []; renderList(); }
		}

		/** The picture of a contact with the logo of its messenger at the corner. */
		function contactFace(name, mediaId, network, label, size = 40) {
			const a = avatar({ ...CS.personAvatar({ name }), mediaId: mediaId || null }, size);
			return el('span', { class: 'cv-av-wrap' }, [a, netLogo(network, { size: size < 40 ? 9 : 11, label: t('chat.bc.via', { network: label }), cls: `cv-net-mark${size < 40 ? ' is-sm' : ''}` })]);
		}
		function accountFace(acc, size = 40) {
			return el('span', { class: 'cv-av-wrap' }, [avatar(CS.personAvatar(acc), size), netLogo('gatecontrol', { size: size < 40 ? 9 : 11, label: t('chat.bc.via', { network: 'GateControl' }), cls: `cv-net-mark${size < 40 ? ' is-sm' : ''}` })]);
		}

		/** The suggestion card above the list: „„Schatzimausi 💕“ bei WhatsApp ist vielleicht Jenny Backes.“ · „Ansehen“. */
		function suggestionCard(s) {
			return el('div', { class: 'cv-sugg', role: 'region', 'aria-label': t('chat.person.cardAria'), 'data-sugg': s.id }, [
				contactFace(s.contact.name, s.contact.avatarMediaId, s.network, s.label || CS.wayLabel(s.network)),
				el('span', { class: 'cv-sugg-tx' }, [el('b', { text: s.text || '' }), el('span', { class: 'cv-dim', text: t('chat.person.cardSub') })]),
				el('button', { type: 'button', class: 'btn btn-sec btn-sm', 'data-act': 'sugg-open', text: t('chat.person.cardOpen'), on: { click: () => suggestionDialog(s) } }),
			]);
		}

		/** „Name in deiner Liste“: radio buttons [{ value, label }] → { node, value() }. */
		function nameChoice(options, current) {
			const group = `cv-pn-${Math.random().toString(36).slice(2, 8)}`;
			const box = el('div', { class: 'cv-pn', role: 'radiogroup', 'aria-label': t('chat.person.mergeName') }, [el('div', { class: 'cv-sec', text: t('chat.person.mergeName') })]);
			const radios = options.map((opt, i) => {
				const r = el('input', { type: 'radio', name: group, value: String(opt.value), checked: current != null ? String(opt.value) === String(current) : i === 0 });
				box.appendChild(el('label', { class: 'cv-pn-opt' }, [r, el('span', { text: opt.label })]));
				return r;
			});
			return { node: box, value: () => { const i = radios.findIndex((r) => r.checked); return options[i >= 0 ? i : 0].value; } };
		}

		/** After a merge: the list again and the person opened. */
		async function merged(r) {
			if (!r || r.ok === false) { toast(CS.errorText(r, t), 'error'); return false; }
			toast(t('chat.person.merged'), 'success');
			await refreshList();
			if (r.conversation && r.conversation.id) openChat(r.conversation.id);
			return true;
		}

		/** „Zu einer Person zusammenführen?“ for a suggestion: the pair, why, the name (the account's by default). */
		function suggestionDialog(s) {
			const choice = nameChoice([{ value: 'account', label: s.account.name }, { value: s.conversationId, label: s.contact.name }], 'account');
			const label = s.label || CS.wayLabel(s.network);
			const body = el('div', { class: 'cv-merge' }, [
				el('div', { class: 'cv-pair' }, [
					contactFace(s.contact.name, s.contact.avatarMediaId, s.network, label),
					el('span', { class: 'cv-pair-who' }, [el('b', { text: s.contact.name }), el('small', { text: t('chat.person.wayChat', { network: label }) })]),
					el('span', { class: 'cv-pair-plus', 'aria-hidden': 'true', text: '+' }),
					accountFace(s.account),
					el('span', { class: 'cv-pair-who' }, [el('b', { text: s.account.name }), el('small', { text: 'GateControl' })]),
				]),
				s.reason ? el('p', { class: `cv-why${s.strength === 'medium' ? ' is-medium' : ''}` }, [icon(s.strength === 'medium' ? 'info' : 'check', 15), el('span', { text: s.reason })]) : null,
				el('p', { class: 'cv-dlg-msg', text: t('chat.person.mergeText') }),
				choice.node,
			]);
			const answer = (action) => async () => {
				const r = await api.answerSuggestion(s.id, action).catch((e) => ({ ok: false, error: e && e.message }));
				if (!r || r.ok === false) { toast(CS.errorText(r, t), 'error'); return false; }
				S.sugg = S.sugg.filter((x) => x.id !== s.id);
				renderList();
				return true;
			};
			return dialog(t('chat.person.mergeTitle'), body, [
				{ label: t('chat.person.never'), onClick: answer('never') },
				{ label: t('chat.person.later'), onClick: answer('later') },
				{ label: t('chat.person.merge'), primary: true, onClick: async () => merged(await api.mergePersons({ conversationIds: [s.conversationId], userId: s.userId, name: choice.value() }).catch((e) => ({ ok: false, error: e && e.message }))) },
			], { cls: 'cv-merge-dlg' });
		}

		/** The name dialog of a merge by hand (an account or a chat picked). */
		function confirmMerge(c, pick) {
			const opts = CS.mergeNameOptions(c, pick);
			const choice = nameChoice(opts, CS.isPerson(c) && !pick.account ? CS.personNameValue(c) : null);
			const body = el('div', { class: 'cv-merge' }, [el('p', { class: 'cv-dlg-msg', text: t('chat.person.mergeText') }), opts.length > 1 ? choice.node : null]);
			return dialog(t('chat.person.mergeTitle'), body, [
				{ label: t('chat.common.cancel'), value: null },
				{ label: t('chat.person.merge'), primary: true, onClick: async () => merged(await api.mergePersons(CS.mergeRequest(c, pick, opts.length ? choice.value() : null)).catch((e) => ({ ok: false, error: e && e.message }))) },
			], { cls: 'cv-merge-dlg' });
		}

		/** „Mit Person zusammenführen …“: an account (while the chat has none) or another chat with one person. */
		async function pickDialog(c) {
			const r = await api.personCandidates(c.id).catch((e) => ({ ok: false, error: e && e.message }));
			if (!r || r.ok === false) { toast(CS.errorText(r, t), 'error'); return; }
			const q = el('input', { class: 'inp', type: 'search', placeholder: t('chat.person.pickSearch'), 'aria-label': t('chat.person.pickSearch'), spellcheck: 'false' });
			const list = el('div', { class: 'cv-pick-list', role: 'list' });
			let close = null;
			const choose = (pick) => { if (close) close(null); confirmMerge(c, pick); };
			const draw = () => {
				clear(list);
				const f = CS.filterCandidates(r, q.value);
				if (f.accounts.length) list.appendChild(el('div', { class: 'cv-sec', text: t('chat.person.pickAccounts') }));
				for (const a of f.accounts) {
					list.appendChild(el('button', { type: 'button', class: 'cv-person', 'data-user': String(a.userId), on: { click: () => choose({ account: a }) } }, [
						accountFace(a, 34), el('span', { class: 'cv-person-name' }, [el('b', { text: a.name }), el('small', { text: 'GateControl' })]),
					]));
				}
				if (f.chats.length) list.appendChild(el('div', { class: 'cv-sec', text: t('chat.person.pickChats') }));
				for (const x of f.chats) {
					list.appendChild(el('button', { type: 'button', class: 'cv-person', 'data-conv': String(x.conversationId), on: { click: () => choose({ chat: x }) } }, [
						contactFace(x.title, x.avatarMediaId, x.network || 'other', x.label || CS.wayLabel(x.network), 34),
						el('span', { class: 'cv-person-name' }, [el('b', { text: x.title }), el('small', { text: t('chat.person.wayChat', { network: x.label || CS.wayLabel(x.network) }) })]),
					]));
				}
				if (!f.accounts.length && !f.chats.length) list.appendChild(el('p', { class: 'cv-empty', text: t('chat.person.pickNone') }));
			};
			q.addEventListener('input', draw);
			draw();
			return dialog(t('chat.person.pickTitle'), el('div', { class: 'cv-stack' }, [el('p', { class: 'cv-note', text: t('chat.person.pickHint') }), q, list]), [], { onOpen: (done) => { close = done; } });
		}

		/** „Wege von …“ in the chat info: each way with its logo and „Trennen“, the name, „Mit Person zusammenführen …“. */
		function waysSection(c) {
			const p = c.person;
			const sec = el('div', { class: 'cv-info-sec cv-ways-sec' }, [el('div', { class: 'cv-sec', text: t('chat.person.waysTitle', { name: CS.title(c, t) }) })]);
			for (const w of p.ways) {
				const label = CS.wayLabel(w.way, w.label);
				const sub = w.bridge ? t('chat.person.wayAs', { name: w.title || '' }) : t('chat.person.wayAccount', { name: w.title || '' });
				sec.appendChild(el('div', { class: 'cv-wrow', 'data-way': w.way, 'data-conv': String(w.conversationId) }, [
					netLogo(w.way, { size: 18, cls: 'cv-br-mark' }),
					el('span', { class: 'cv-wrow-tx' }, [el('b', { text: label }), el('small', { text: sub })]),
					el('button', { type: 'button', class: 'btn btn-ghost btn-sm', 'data-act': 'split', text: t('chat.person.split'), on: { click: () => splitWay(c, w) } }),
				]));
			}
			const opts = CS.personNameOptions(c);
			if (opts.length > 1) {
				const sel = el('select', { class: 'inp cv-select', 'aria-label': t('chat.person.mergeName'), 'data-act': 'person-name' }, opts.map((x) => el('option', { value: x.value, text: x.label })));
				sel.value = CS.personNameValue(c);
				sel.addEventListener('change', async () => {
					const r = await api.renamePerson(c.id, sel.value === 'account' ? 'account' : Number(sel.value)).catch((e) => ({ ok: false, error: e && e.message }));
					if (!r || r.ok === false) toast(CS.errorText(r, t), 'error');
					await refreshList();
				});
				sec.appendChild(kv(t('chat.person.mergeName'), 'pen', sel));
			}
			sec.appendChild(el('p', { class: 'cv-note', text: t('chat.person.splitNote') }));
			if (typeof api.personCandidates === 'function') sec.appendChild(el('button', { type: 'button', class: 'btn btn-sec btn-sm', 'data-act': 'merge-person', on: { click: () => pickDialog(c) } }, [icon('plus', 13), t('chat.person.addWay')]));
			return sec;
		}

		/**
		 * Messenger 1.27: „Nachrichten senden über“ — Automatisch (· gerade <Weg>), Immer GateControl, Immer <Netz> →
		 * PUT persons/:id { replyPref }. An answer to a message still goes back over that message's way.
		 */
		function replySection(c) {
			const group = `cv-rp-${Math.random().toString(36).slice(2, 8)}`;
			const pref = CS.replyPref(c);
			const sec = el('div', { class: 'cv-info-sec cv-reply-sec', role: 'radiogroup', 'aria-label': t('chat.person.replyTitle') }, [el('div', { class: 'cv-sec', text: t('chat.person.replyTitle') })]);
			for (const o of CS.replyChoices(c, t)) {
				const r = el('input', { type: 'radio', name: group, value: o.value, checked: o.value === pref, 'data-act': 'reply-pref' });
				r.addEventListener('change', async () => {
					if (!r.checked) return;
					const res = await api.setReplyPref(c.id, o.value).catch((e) => ({ ok: false, error: e && e.message }));
					if (!res || res.ok === false) toast(CS.errorText(res, t), 'error');
					await refreshList();
					if (S.cur === c.id) renderComposer(false);
				});
				sec.appendChild(el('label', { class: 'cv-pn-opt cv-rp-opt', 'data-pref': o.value }, [
					r,
					o.way ? netLogo(o.way, { size: 9, cls: 'cv-way' }) : null,
					el('span', { class: 'cv-rp-tx' }, [el('b', { text: o.label }), o.sub ? el('small', { text: o.sub }) : null]),
				]));
			}
			sec.appendChild(el('p', { class: 'cv-note', text: t('chat.person.replyNote') }));
			return sec;
		}

		/** „Trennen“: the way is its own chat again — nothing is lost. */
		async function splitWay(c, w) {
			if (!(await confirmDialog(t('chat.person.splitQ', { network: CS.wayLabel(w.way, w.label) }), t('chat.person.split')))) return;
			const r = await api.splitPerson(c.id, w.conversationId).catch((e) => ({ ok: false, error: e && e.message }));
			if (!r || r.ok === false) { toast(CS.errorText(r, t), 'error'); return; }
			toast(t('chat.person.splitDone'), 'success');
			await refreshList();
			if (S.cur === c.id) reloadMessages();
		}

		// ── Dialogs ──────────────────────────────────────────

		function dialog(titleText, body, buttons = [], { onOpen, wide = false, head = null, cls = '' } = {}) {
			return new Promise((resolve) => {
				let ov = null;
				const done = (v) => { if (!ov || !ov.parentNode) return; ov.remove(); document.removeEventListener('keydown', onKey, true); resolve(v); };
				const onKey = (e) => { if (e.key === 'Escape') { e.stopPropagation(); done(null); } };
				const foot = buttons.length ? el('div', { class: 'cv-dlg-foot' }, buttons.map((b) => el('button', {
					type: 'button', class: `btn ${b.primary ? 'btn-pri' : b.danger ? 'btn-danger cv-danger' : 'btn-sec'}`, text: b.label,
					on: { click: async () => { if (b.onClick) { const r = await b.onClick(); if (r === false) return; done(b.value !== undefined ? b.value : r); } else done(b.value); } },
				}))) : null;
				ov = el('div', { class: 'cv-overlay', role: 'dialog', 'aria-modal': 'true', 'aria-label': titleText }, [
					el('div', { class: `cv-dlg card${wide ? ' is-wide' : ''}${cls ? ` ${cls}` : ''}` }, [
						el('div', { class: 'cv-dlg-head' }, [head || el('b', { text: titleText }), iconBtn('close', t('chat.common.close'), () => done(null), 'cv-ib-flat')]),
						el('div', { class: 'cv-dlg-body' }, [body]),
						foot,
					]),
				]);
				ov.addEventListener('mousedown', (e) => { if (e.target === ov) done(null); });
				document.addEventListener('keydown', onKey, true);
				rootEl.appendChild(ov);
				const f = ov.querySelector('input:not([type=checkbox]),textarea,select');
				if (f) setTimeout(() => f.focus(), 30);
				if (onOpen) onOpen(done);
			});
		}

		function confirmDialog(message, okLabel, danger) {
			return dialog(t('chat.common.confirm'), el('p', { class: 'cv-dlg-msg', text: message }), [
				{ label: t('chat.common.cancel'), value: false },
				{ label: okLabel, primary: !danger, danger: !!danger, value: true },
			]).then((v) => v === true);
		}

		async function loadPeople() {
			if (S.people) return S.people;
			const r = await api.people().catch(() => null);
			S.people = r && r.ok !== false ? r.people : [];
			return S.people;
		}

		function personRow(p, { check = false, onClick = null } = {}) {
			const kids = [avatar(CS.personAvatar(p), 36), el('span', { class: 'cv-person-name', text: p.name || t('chat.gone') })];
			if (check) return el('label', { class: 'cv-person' }, [...kids, el('input', { type: 'checkbox', value: String(p.id), 'aria-label': p.name || '' })]);
			return el('button', { type: 'button', class: 'cv-person', on: { click: onClick } }, kids);
		}

		async function newChatDialog() {
			// Messenger 1.15 / 1.16: „WhatsApp-Chat mit Nummer“ under the tabs, for a linked service (GET bridges);
			// 1.18 (`bridge_contacts`): instead the contacts — GateControl, WhatsApp, the address book — and the number
			// dialog only at the bottom („Nicht dabei? Nummer eingeben“)
			const f = f14();
			const contacts = f.bridgeContacts && typeof api.newChatContacts === 'function';
			const [people, br] = await Promise.all([
				loadPeople(),
				!contacts && f.bridgeNewChat && f.linked && typeof api.bridges === 'function' ? api.bridges().catch(() => null) : Promise.resolve(null),
			]);
			const services = br && br.ok !== false ? CS.newChatServices(br.bridges, S.status && S.status.me) : [];
			let mode = 'direct';
			let closeFn = null;
			const tabs = el('div', { class: 'cv-tabs', role: 'group' });
			const searchText = contacts ? t('chat.ncc.search') : t('chat.new.searchPeople');
			const filter = el('input', { class: 'inp', type: 'search', placeholder: searchText, 'aria-label': searchText });
			const titleInput = el('input', { class: 'inp', maxlength: String(limits().titleMax || 80), placeholder: t('chat.new.groupTitlePh'), 'aria-label': t('chat.new.groupTitle') });
			const titleGroup = el('label', { class: 'cv-field', hidden: true }, [el('span', { text: t('chat.new.groupTitle') }), titleInput]);
			const list = el('div', { class: 'cv-people scroll' });
			const msg = el('p', { class: 'cv-dlg-err', role: 'status' });
			const createBtn = el('button', { type: 'button', class: 'btn btn-pri', text: t('chat.new.create'), hidden: true, on: { click: async () => {
				const ids = Array.from(list.querySelectorAll('input[type=checkbox]:checked')).map((x) => Number(x.value));
				const tt = titleInput.value.trim();
				if (!tt) { msg.textContent = t('chat.new.needTitle'); return; }
				if (!ids.length) { msg.textContent = t('chat.new.needPeople'); return; }
				const r = await api.create({ kind: 'group', userIds: ids, title: tt }).catch((e) => ({ ok: false, error: e && e.message }));
				if (!r || r.ok === false) { msg.textContent = CS.errorText(r, t); return; }
				if (closeFn) closeFn(null);
				await refreshList();
				if (r.conversation) openChat(r.conversation.id);
			} } });
			const picker = contacts ? contactsPicker({ people, msg, close: () => { if (closeFn) closeFn(null); } }) : null;
			const draw = () => {
				clear(list);
				const q = filter.value.trim().toLowerCase();
				if (picker) {
					picker.show(mode === 'direct');
					list.hidden = mode === 'direct';
					if (mode === 'direct') picker.setQuery(filter.value);
				}
				if (mode === 'direct' && !q) {
					for (const sv of services) {
						list.appendChild(el('button', { type: 'button', class: 'cv-person cv-nc-row', 'data-net': sv.id, on: { click: () => { if (closeFn) closeFn(null); numberChatDialog(sv); } } }, [
							el('span', { class: 'cv-av-wrap' }, [
								el('span', { class: 'cv-av cv-av-icon', 'aria-hidden': 'true', style: 'width:36px;height:36px' }, [icon('phone', 17)]),
								netLogo(sv.id, { size: 9, cls: 'cv-net-mark is-sm' }),
							]),
							el('span', { class: 'cv-nc-row-tx' }, [el('b', { text: t('chat.nc.row', { network: sv.name }) }), el('small', { text: t('chat.nc.row_sub') })]),
						]));
					}
				}
				const ps = picker && mode === 'direct' ? [] : people.filter((p) => !q || String(p.name || '').toLowerCase().includes(q));
				if (!ps.length && !(picker && mode === 'direct')) list.appendChild(el('p', { class: 'cv-empty', text: t('chat.new.noPeople') }));
				for (const p of ps) {
					list.appendChild(personRow(p, mode === 'group' ? { check: true } : { onClick: async () => {
						const r = await api.create({ kind: 'direct', userIds: [p.id] }).catch((e) => ({ ok: false, error: e && e.message }));
						if (!r || r.ok === false) { msg.textContent = CS.errorText(r, t); return; }
						if (closeFn) closeFn(null);
						await refreshList();
						if (r.conversation) openChat(r.conversation.id);
					} }));
				}
				titleGroup.hidden = mode !== 'group';
				createBtn.hidden = mode !== 'group';
				for (const b of tabs.querySelectorAll('button')) b.setAttribute('aria-pressed', b.dataset.mode === mode ? 'true' : 'false');
			};
			for (const k of ['direct', 'group']) tabs.appendChild(el('button', { type: 'button', 'data-mode': k, text: t(`chat.new.${k}`), on: { click: () => { mode = k; draw(); } } }));
			filter.addEventListener('input', draw);
			draw();
			const kids = picker ? [tabs, titleGroup, filter, list, picker.box, msg, createBtn, picker.foot] : [tabs, titleGroup, filter, list, msg, createBtn];
			dialog(t('chat.newChat'), el('div', { class: `cv-new${picker ? ' cv-ncc-new' : ''}` }, kids), [], { cls: picker ? 'cv-ncc-dlg' : '', onOpen: (done) => { closeFn = done; } })
				.then(() => { closeFn = null; if (picker) picker.stop(); });
		}

		/**
		 * Messenger 1.18 (`bridge_contacts`): the person side of „Neuer Chat“ — one search, three sections in this order:
		 * GateControl, WhatsApp, „Aus deinem Adressbuch“ (GET contacts/new-chat, loaded again ~250 ms after typing, older
		 * answers dropped), a row „<Nummer> bei WhatsApp prüfen“ when the search looks like a number, and at the bottom
		 * „Nicht dabei? Nummer eingeben“ (numberChatDialog). A WhatsApp contact starts its chat at once; an address book
		 * number is checked only when it is tapped — its row shows the states in place (which number, checking, not at
		 * WhatsApp, too many checks, the bridge not reachable). Neither names nor numbers go anywhere else.
		 * host: { people (GET people, shown until the first answer), msg (the dialog's error line), close() }
		 */
		function contactsPicker(host) {
			const NET = CS.CONTACTS_NET;
			const network = CS.bridgeName(NET);
			const st = { q: null, data: null, seq: 0, timer: null, more: { wa: false, ab: false }, pick: null, rows: {}, busy: false, on: true, stopped: false };
			const box = el('div', { class: 'cv-people cv-ncc scroll', role: 'list', 'aria-live': 'polite' });
			const priv = el('p', { class: 'cv-nc-priv cv-ncc-priv', hidden: true }, [icon('lock', 13), el('span', { text: t('chat.ncc.privacy', { network }) })]);
			const footRow = el('button', { type: 'button', class: 'cv-ncc-nfoot', 'data-act': 'enter-number', on: { click: () => numberDialog({}) } }, [
				icon('phone', 16),
				el('span', {}, [el('span', { class: 'cv-ncc-lead', text: `${t('chat.ncc.not_here')} ` }), t('chat.ncc.enter_number')]),
				icon('chevron', 15),
			]);
			const foot = el('div', { class: 'cv-ncc-foot', hidden: true }, [priv, footRow]);

			const numberDialog = (opts) => { const sv = CS.contactsService(st.data); host.close(); numberChatDialog(sv, opts); };

			async function load() {
				const my = ++st.seq;
				const r = await api.newChatContacts(NET, st.q || '').catch(() => ({ ok: false, code: 'network' }));
				if (my !== st.seq || st.stopped) return;
				if (!r || r.ok === false) {
					// the accounts of this server at least; the number dialog says itself what goes
					st.data = { gatecontrol: localPeople(), whatsapp: null, addressBook: null, number: null, numberEntry: true, limit: null, failed: true };
					host.msg.textContent = r && r.code && r.code !== 'network' ? CS.errorText(r, t) : t('chat.ncc.failed');
				} else {
					st.data = r;
					host.msg.textContent = '';
				}
				draw();
			}
			function setQuery(q) {
				const v = String(q || '').trim().slice(0, 100);
				if (v === st.q) return;
				const first = st.q === null;
				st.q = v;
				st.pick = null;
				st.rows = {};
				clearTimeout(st.timer);
				if (first) { draw(); load(); } else st.timer = setTimeout(load, 250);
			}
			function reload() { st.rows = {}; st.pick = null; load(); }
			function localPeople() {
				const q = (st.q || '').toLowerCase();
				return (host.people || []).filter((p) => !q || String(p.name || '').toLowerCase().includes(q)).map((p) => ({ ...p, userId: p.id, conversationId: null }));
			}

			// ── pieces ──
			const cap = (ic, text, extra) => el('div', { class: 'cv-ncc-cap', role: 'presentation' }, [ic, el('span', { text }), extra || null]);
			const pill = (text, cls) => el('span', { class: `cv-ncc-pill${cls ? ` is-${cls}` : ''}`, text });
			const spin = () => el('span', { class: 'cv-nc-spin is-acc', 'aria-hidden': 'true' });
			const note = (text, cls) => el('div', { class: `cv-ncc-note${cls ? ` is-${cls}` : ''}`, role: 'status', text });
			function av(p, wa) {
				const a = avatar(wa ? { ...CS.personAvatar({ name: p.name }), mediaId: p.avatarMediaId || null } : CS.personAvatar(p), 36);
				return wa ? el('span', { class: 'cv-av-wrap' }, [a, netLogo(NET, { size: 9, cls: 'cv-net-mark is-sm' })]) : a;
			}
			function row(a, name, sub, right, o = {}) {
				return el('button', { type: 'button', class: `cv-person cv-ncc-row${o.cls ? ` ${o.cls}` : ''}`, role: 'listitem', disabled: o.disabled || null, 'data-row': o.key || null, on: o.onClick ? { click: o.onClick } : null }, [
					a,
					el('span', { class: 'cv-ncc-rt' }, [el('b', { class: 'cv-ncc-name', text: name || t('chat.gone') }), sub ? el('small', { text: sub }) : null]),
					right || null,
				]);
			}
			function moreRow(text, key) {
				return el('button', { type: 'button', class: 'cv-ncc-more', 'data-more': key, on: { click: () => { st.more[key] = true; draw(); } } }, [el('span', { text }), icon('chevron', 14)]);
			}
			function card(kind, ic, title, text, link, onLink) {
				return el('div', { class: `cv-nc-res cv-ncc-res${kind ? ` is-${kind}` : ''}` }, [
					el('span', { class: 'cv-nc-ri' }, [icon(ic, 18)]),
					el('span', { class: 'cv-nc-rb' }, [el('b', { text: title }), el('span', { text }), link ? el('button', { type: 'button', class: 'cv-ncc-link', text: link, on: { click: onLink } }) : null]),
				]);
			}
			const skeleton = () => el('div', { class: 'cv-ncc-sk', 'aria-hidden': 'true' }, [el('i'), el('span', {}, [el('em'), el('em')])]);

			// ── actions ──
			async function openConv(id, fallback) {
				if (st.busy) return;
				st.busy = true;
				const known = conv(id) || await api.conversation(id).then((r) => (r && r.ok !== false && r.conversation ? r.conversation : null)).catch(() => null);
				st.busy = false;
				// not reachable as it is (nothing written in it yet): the server hands the same chat out again
				if (!known) { if (fallback) fallback(); return; }
				host.close();
				await refreshList();
				await openChat(id);
			}
			async function started(r, info) {
				if (info && r.created) S.startedByNumber = { id: r.conversation.id, ...info };
				host.close();
				await refreshList();
				await openChat(r.conversation.id);
			}
			async function gcChat(p) {
				if (st.busy) return;
				st.busy = true;
				const r = await api.create({ kind: 'direct', userIds: [p.userId] }).catch((e) => ({ ok: false, error: e && e.message }));
				st.busy = false;
				if (!r || r.ok === false || !r.conversation) { host.msg.textContent = CS.errorText(r, t); return; }
				host.close();
				await refreshList();
				openChat(r.conversation.id);
			}
			async function startWa(c) {
				if (st.busy) return;
				st.busy = true;
				st.rows[`wa:${c.ref}`] = { view: 'starting' };
				host.msg.textContent = '';
				draw();
				const r = await api.bridgeContactChat(NET, { ref: c.ref }).catch(() => ({ ok: false, code: 'network' }));
				st.busy = false;
				if (st.stopped) return;
				delete st.rows[`wa:${c.ref}`];
				if (r && r.ok !== false && r.conversation) { started(r, { kind: 'contact', name: c.name }); return; }
				// the reference ran out (30 min, a restart of the server) or the link went: the list anew
				if (CS.contactChatError(r).view === 'reload') { reload(); return; }
				host.msg.textContent = CS.errorText(r, t);
				draw();
			}
			async function tapBook(x, p) {
				if (st.busy) return;
				st.busy = true;
				st.pick = null;
				st.rows[x.contactId] = { view: 'checking', key: p.key };
				host.msg.textContent = '';
				draw();
				const r = await api.bridgeContactChat(NET, { contactId: x.contactId, phoneKind: p.key }).catch(() => ({ ok: false, code: 'network' }));
				st.busy = false;
				if (st.stopped) return;
				if (r && r.ok !== false && r.conversation) { started(r, { kind: 'book', name: x.name, number: p.number }); return; }
				const e = CS.contactChatError(r);
				if (e.view === 'reload') { reload(); return; }
				if (e.view === 'none') p.notOnNetwork = true;
				const n = e.perHour || (st.data && st.data.limit && st.data.limit.perHour) || null;
				st.rows[x.contactId] = { ...e, key: p.key, at: e.view === 'rate' ? Date.now() + e.retryAfterS * 1000 : 0, n, text: e.view === 'failed' ? CS.errorText(r, t) : null };
				draw();
			}

			// ── sections ──
			function gcSection(list) {
				if (!list.length) return null;
				const sec = el('div', { class: 'cv-ncc-sec', 'data-sec': 'gatecontrol' }, [cap(icon('shield', 13), `${t('chat.ncc.sec_gc')} · ${list.length}`)]);
				for (const p of list) {
					sec.appendChild(row(av(p), p.name, null, p.conversationId ? pill(t('chat.ncc.open')) : null, { key: `gc:${p.userId}`, onClick: () => {
						if (p.conversationId) openConv(p.conversationId, () => gcChat(p)); else gcChat(p);
					} }));
				}
				return sec;
			}
			function waSection(wa, q) {
				const sec = el('div', { class: 'cv-ncc-sec', 'data-sec': 'whatsapp' });
				const loading = !wa;
				const head = `${network}${!q && wa && wa.state === 'ok' ? ` · ${wa.total}` : ''}`;
				sec.appendChild(cap(netLogo(NET, { size: 11, cls: 'cv-ncc-svc' }), head, loading ? spin() : null));
				if (loading) { sec.append(skeleton(), skeleton(), skeleton()); return sec; }
				if (wa.state === 'unreachable') { sec.appendChild(card('err', 'plug', t('chat.ncc.wa_down_title', { network }), t('chat.ncc.wa_down_text'), t('chat.nc.retry'), reload)); return sec; }
				if (wa.state === 'logged_out') {
					sec.appendChild(card('warn', 'logout', t('chat.ncc.wa_out_title', { network }), t('chat.ncc.wa_out_text', { network }), t('chat.nc.relink'), () => { host.close(); openSettings('linked'); }));
					return sec;
				}
				if (!wa.items.length) return null;
				for (const c of CS.contactsShown(wa.items, q, st.more.wa)) {
					const busy = st.rows[`wa:${c.ref}`];
					sec.appendChild(row(av(c, true), c.name, c.alsoInAddressBook ? t('chat.ncc.also_book') : t('chat.ncc.wa_contact', { network }),
						busy ? spin() : (c.conversationId ? pill(t('chat.ncc.open')) : null), { key: 'wa', cls: busy ? 'is-tap' : '', onClick: () => {
							if (c.conversationId) openConv(c.conversationId, () => startWa(c)); else startWa(c);
						} }));
				}
				if (!q && !st.more.wa && wa.items.length > CS.CONTACTS_FIRST) sec.appendChild(moreRow(t('chat.ncc.all_wa', { n: wa.items.length, network }), 'wa'));
				return sec;
			}
			function bookSection(ab, waState, q) {
				if (!ab || !ab.items.length) return null;
				const off = waState !== 'ok';
				const sec = el('div', { class: 'cv-ncc-sec', 'data-sec': 'book' }, [cap(icon('book', 13), `${t('chat.ncc.sec_book')}${q ? '' : ` · ${ab.total}`}`)]);
				if (off) sec.appendChild(note(waState === 'logged_out' ? t('chat.ncc.book_off_out', { network }) : t('chat.ncc.book_off_down', { network })));
				for (const x of CS.contactsShown(ab.items, q, st.more.ab)) {
					const rs = st.rows[x.contactId] || null;
					const one = x.phones.length === 1 ? x.phones[0] : null;
					const p0 = rs ? x.phones.find((p) => p.key === rs.key) || {} : {};
					let sub = CS.contactPhonesSub(x, t);
					let right = x.conversationId ? pill(t('chat.ncc.open')) : null;
					let cls = off ? 'is-off' : '';
					let after = null;
					if (one && one.notOnNetwork && !rs) { cls = 'is-off'; right = pill(t('chat.ncc.not_on', { network }), 'gray'); }
					if (rs && rs.view === 'checking') { cls = 'is-tap'; sub = t('chat.ncc.checking', { network }); right = spin(); }
					else if (rs && rs.view === 'none') {
						cls = 'is-off';
						right = pill(t('chat.ncc.not_on', { network }), 'gray');
						after = note(t('chat.ncc.none_text', { number: p0.number || '', name: CS.firstName(x.name), network }));
					} else if (rs && rs.view === 'rate') {
						cls = 'is-tap';
						right = pill(t('chat.ncc.from', { time: CS.hm(new Date(rs.at).toISOString(), ctx().locale) }), 'warn');
						after = note(rs.n ? t('chat.ncc.rate_text', { n: rs.n, network }) : t('chat.nc.rate_text_short', { network, time: CS.hm(new Date(rs.at).toISOString(), ctx().locale) }), 'warn');
					} else if (rs && rs.view === 'unreach') after = note(t('chat.ncc.unreach'), 'err');
					else if (rs && rs.view === 'failed') after = note(rs.text || t('chat.nc.failed'), 'err');
					const picking = st.pick === x.contactId && !off;
					if (picking) { cls = 'is-tap'; right = icon('chevron', 15); }
					sec.appendChild(row(av(x), x.name, sub, right, { key: `ab:${x.contactId}`, cls, disabled: off || (rs && rs.view === 'checking'), onClick: () => {
						if (x.conversationId) { openConv(x.conversationId, () => tapBook(x, x.phones.find((p) => !p.notOnNetwork) || x.phones[0])); return; }
						if (x.phones.length > 1) {
							st.pick = st.pick === x.contactId ? null : x.contactId;
							delete st.rows[x.contactId];
							draw();
							const pk = box.querySelector('.cv-ncc-pick');
							if (pk && pk.scrollIntoView) pk.scrollIntoView({ block: 'nearest' });
							return;
						}
						tapBook(x, x.phones[0]);
					} }));
					if (picking) {
						const pk = el('div', { class: 'cv-ncc-pick', role: 'group', 'aria-label': t('chat.ncc.which') }, [el('div', { class: 'cv-ncc-pkh', text: t('chat.ncc.which') })]);
						for (const p of x.phones) {
							const dim = p.landline || p.notOnNetwork;
							pk.appendChild(el('button', { type: 'button', class: `cv-ncc-pk${dim ? ' is-dim' : ''}`, 'data-key': p.key, on: { click: () => tapBook(x, p) } }, [
								el('span', { class: 'cv-ncc-pkt' }, [el('b', { text: CS.phoneKindText(p.kind, t) }), el('span', { class: 'cv-nc-numtx', text: p.number })]),
								p.notOnNetwork ? el('small', { text: t('chat.ncc.not_on', { network }) }) : (p.landline ? el('small', { text: t('chat.ncc.landline') }) : icon('chevron', 14)),
							]));
						}
						sec.appendChild(pk);
					}
					if (after) sec.appendChild(after);
				}
				if (!q && !st.more.ab && ab.items.length > CS.CONTACTS_FIRST) sec.appendChild(moreRow(t('chat.ncc.all_book', { n: ab.items.length }), 'ab'));
				return sec;
			}

			function draw() {
				clear(box);
				const d = st.data;
				const q = st.q || '';
				const loading = !d;
				const gc = d ? d.gatecontrol || [] : localPeople();
				let parts = [gcSection(gc)];
				if (loading) parts.push(waSection(null, q));
				else if (d.whatsapp) parts.push(waSection(d.whatsapp, q), bookSection(d.addressBook, d.whatsapp.state, q));
				if (d && d.number) {
					const n = d.number;
					parts.push(el('div', { class: 'cv-ncc-sec', 'data-sec': 'number' }, [row(el('span', { class: 'cv-av cv-av-icon cv-ncc-dial', 'aria-hidden': 'true', style: 'width:36px;height:36px' }, [icon('phone', 17)]),
						n.conversationId ? n.show : t('chat.ncc.check_number', { number: n.show, network }), null, n.conversationId ? pill(t('chat.ncc.open')) : null, { key: 'number', onClick: () => {
							if (n.conversationId) openConv(n.conversationId, () => numberDialog({ number: n.e164 })); else numberDialog({ number: n.e164 });
						} })]));
				}
				parts = parts.filter(Boolean);
				const empty = !loading && !parts.length;
				if (empty && q) {
					box.appendChild(el('div', { class: 'cv-ncc-empty', 'data-empty': 'search' }, [
						el('span', { class: 'cv-ncc-bub' }, [icon('search', 22)]),
						el('b', { text: t('chat.ncc.empty_title', { q }) }),
						el('span', { text: d.whatsapp ? t('chat.ncc.empty_text', { network }) : t('chat.ncc.empty_text_gc') }),
						d.numberEntry ? el('button', { type: 'button', class: 'btn btn-pri btn-sm', 'data-act': 'enter-number', on: { click: () => numberDialog({}) } }, [icon('phone', 15), t('chat.ncc.enter_number')]) : null,
					]));
				} else if (empty) box.appendChild(el('p', { class: 'cv-empty', text: t('chat.new.noPeople') }));
				for (const x of parts) box.appendChild(x);
				foot.hidden = !(d && d.numberEntry) || empty || !st.on;
				priv.hidden = !(d && d.whatsapp);
				footRow.classList.toggle('is-off', !!(d && d.whatsapp && d.whatsapp.state !== 'ok'));
			}
			function show(on) { st.on = !!on; box.hidden = !on; if (st.q !== null) draw(); }
			function stop() { st.stopped = true; clearTimeout(st.timer); }

			return { box, foot, setQuery, show, stop, reload };
		}

		/**
		 * Messenger 1.15 / 1.16: „Neuer WhatsApp-Chat“ per phone number. Checked only on „Prüfen“ (each check asks the
		 * service); the number lives only in this dialog — never stored, logged or put into a URL. States: input,
		 * invalid, checking, found, exists, none, rate, unreach, loggedout, unlinked, locked, off, failed.
		 * sv: { id, name, mark, state, limit } of CS.newChatServices.
		 */
		function numberChatDialog(sv, opts = {}) {
			const network = sv.name;
			let state = sv.state || 'input';
			let found = null;          // { number, name, avatarMediaId, existing }
			let retryAt = 0;
			let perHour = sv.limit && Number.isSafeInteger(sv.limit.perHour) ? sv.limit.perHour : null;
			let last = null;           // the action „Erneut versuchen“ repeats: 'check' | 'start'
			let busy = false;
			let closeFn = null;
			const cc = el('select', { class: 'inp cv-nc-cc', 'aria-label': t('chat.nc.cc') }, CS.NEW_CHAT_CC.map(([land, code]) => el('option', { value: code, text: `${land} ${code}` })));
			cc.value = '+49';
			const input = el('input', { class: 'inp cv-nc-num', type: 'tel', inputmode: 'tel', autocomplete: 'off', spellcheck: 'false', maxlength: '32', placeholder: t('chat.nc.placeholder'), 'aria-label': t('chat.nc.label') });
			// Messenger 1.18: „<Nummer> bei WhatsApp prüfen“ of the contacts brings its number (checked at once, below)
			if (typeof opts.number === 'string' && /^\+[1-9][0-9]{5,15}$/.test(opts.number)) input.value = CS.formatNumber(opts.number);
			const okMark = el('span', { class: 'cv-nc-ok', hidden: true, 'aria-hidden': 'true' }, [icon('check', 16, '2.4')]);
			const hint = el('div', { class: 'cv-nc-hint', role: 'status', 'aria-live': 'polite' });
			const field = el('div', { class: 'cv-nc-field' }, [
				el('label', { class: 'cv-nc-label', text: t('chat.nc.label') }),
				el('div', { class: 'cv-nc-fr' }, [cc, el('span', { class: 'cv-nc-in' }, [input, okMark])]),
				hint,
			]);
			const res = el('div', { class: 'cv-nc-res-wrap', 'aria-live': 'polite' });
			const priv = el('p', { class: 'cv-nc-priv' }, [icon('lock', 13), el('span', { text: t('chat.nc.privacy', { network }) })]);
			const foot = el('div', { class: 'cv-dlg-foot cv-nc-foot' });
			const body = el('div', { class: 'cv-nc' }, [field, res, priv]);
			const parsed = () => CS.newChatNumber(input.value, cc.value);

			function card(kind, ic, title, text, extra) {
				return el('div', { class: `cv-nc-res${kind ? ` is-${kind}` : ''}`, 'data-res': state }, [
					el('span', { class: 'cv-nc-ri' }, [ic]),
					el('span', { class: 'cv-nc-rb' }, [el('b', { text: title }), text ? el('span', { text }) : null, extra || null]),
				]);
			}
			function personCard(tag) {
				const a = avatar({ ...CS.personAvatar({ name: found.name || CS.formatNumber(found.number) }), mediaId: found.avatarMediaId || null }, 52);
				return el('div', { class: 'cv-nc-res is-ok', 'data-res': state }, [
					a,
					el('span', { class: 'cv-nc-rb' }, [
						el('b', { text: found.name || CS.formatNumber(found.number) }),
						el('span', { class: 'cv-nc-numtx', text: CS.formatNumber(found.number) }),
						el('span', { class: 'cv-nc-tag', text: tag }),
					]),
				]);
			}
			function btn(label, { primary = false, onClick = null, disabled = false, spin = false, iconName = null, act = null } = {}) {
				return el('button', { type: 'button', class: `btn ${primary ? 'btn-pri' : 'btn-sec'}`, disabled: disabled || null, 'data-act': act, on: onClick ? { click: onClick } : null }, [
					spin ? el('span', { class: 'cv-nc-spin', 'aria-hidden': 'true' }) : null,
					iconName ? icon(iconName, 15) : null,
					label,
				]);
			}
			const otherNumber = () => { found = null; state = 'input'; input.value = ''; draw(); input.focus(); };
			const close = () => { if (closeFn) closeFn(null); };
			const relink = () => { close(); openSettings('linked'); };

			function draw() {
				body.setAttribute('data-state', state);
				const fieldShown = !['loggedout', 'unlinked', 'locked', 'off'].includes(state);
				field.hidden = !fieldShown;
				priv.hidden = !fieldShown;
				const p = parsed();
				const locked = busy || state === 'checking' || state === 'rate';
				input.disabled = locked;
				cc.disabled = locked;
				const okState = state === 'found' || state === 'exists';
				okMark.hidden = !okState;
				input.classList.toggle('is-err', state === 'invalid');
				input.classList.toggle('is-ok', okState);
				// the line under the field: how it is checked, or why not
				hint.className = 'cv-nc-hint';
				if (state === 'invalid') { hint.classList.add('is-err'); hint.textContent = t(`chat.nc.${p.error && p.error !== 'empty' ? p.error : 'invalid'}`); }
				else if (state === 'input' && p.number) { hint.classList.add('is-ok'); hint.textContent = t('chat.nc.as', { number: CS.formatNumber(p.number) }); }
				else if (state === 'input' || state === 'none' || state === 'unreach' || state === 'failed') hint.textContent = t('chat.nc.hint');
				else hint.textContent = '';
				hint.hidden = !hint.textContent;
				clear(res);
				const shown = found ? CS.formatNumber(found.number) : (p.number ? CS.formatNumber(p.number) : '');
				switch (state) {
					case 'checking': res.appendChild(card('', el('span', { class: 'cv-nc-spin is-acc', 'aria-hidden': 'true' }), t('chat.nc.asking', { network }), t('chat.nc.asking_text'))); break;
					case 'found': res.appendChild(personCard(t('chat.nc.found', { network }))); break;
					case 'exists': res.appendChild(personCard(t('chat.nc.exists'))); break;
					case 'none': res.appendChild(card('', icon('userx', 20), t('chat.nc.none_title', { network }), t('chat.nc.none_text', { network, number: shown }))); break;
					case 'rate': {
						const time = CS.hm(new Date(retryAt).toISOString(), ctx().locale);
						const n = perHour;
						res.appendChild(card('warn', icon('clock', 20), t('chat.nc.rate_title'), n ? t('chat.nc.rate_text', { n, network, time }) : t('chat.nc.rate_text_short', { network, time })));
						break;
					}
					case 'unreach': res.appendChild(card('err', icon('plug', 20), t('chat.nc.unreach_title'), t('chat.nc.unreach_text', { network }))); break;
					case 'loggedout': res.appendChild(card('warn', icon('logout', 20), t('chat.nc.loggedout_title', { network }), t('chat.nc.loggedout_text', { network }))); break;
					case 'unlinked': res.appendChild(card('', icon('link', 20), t('chat.nc.unlinked_title', { network }), t('chat.nc.unlinked_text', { network }))); break;
					case 'locked': res.appendChild(card('', icon('lock', 20), t('chat.nc.locked_title'), t('chat.nc.locked_text', { network }))); break;
					case 'off': res.appendChild(card('', icon('info', 20), t('chat.nc.off_title'), t('chat.nc.off_text', { network }))); break;
					case 'failed': res.appendChild(card('err', icon('alert', 20), t('chat.nc.failed'), '')); break;
					default: break;
				}
				clear(foot);
				const cancel = btn(t('chat.common.cancel'), { onClick: close, act: 'cancel' });
				const other = btn(t('chat.nc.other'), { onClick: otherNumber, act: 'other' });
				switch (state) {
					case 'checking': foot.append(cancel, btn(t('chat.nc.checking'), { primary: true, disabled: true, spin: true, act: 'check' })); break;
					case 'found': foot.append(other, btn(busy ? t('chat.nc.starting') : t('chat.nc.start'), { primary: true, onClick: start, disabled: busy, spin: busy, act: 'start' })); break;
					case 'exists': foot.append(other, btn(t('chat.nc.open'), { primary: true, onClick: openExisting, disabled: busy, spin: busy, act: 'open' })); break;
					case 'rate': foot.append(cancel, btn(t('chat.nc.check'), { primary: true, disabled: true, act: 'check' })); break;
					case 'unreach': case 'failed': foot.append(cancel, btn(t('chat.nc.retry'), { primary: true, onClick: () => (last === 'start' ? start() : check()), iconName: 'retry', act: 'retry' })); break;
					case 'loggedout': foot.append(cancel, btn(t('chat.nc.relink'), { primary: true, onClick: relink, act: 'relink' })); break;
					case 'unlinked': foot.append(cancel, btn(t('chat.nc.link'), { primary: true, onClick: relink, act: 'link' })); break;
					case 'locked': case 'off': foot.append(btn(t('chat.nc.close'), { onClick: close, act: 'close' })); break;
					default: foot.append(cancel, btn(t('chat.nc.check'), { primary: true, onClick: check, disabled: state === 'invalid' || !input.value.trim(), act: 'check' })); break;
				}
			}

			/** A refusal → its state; only a refusal of the number keeps the found person away. */
			function failed(r) {
				const e = CS.newChatErrorState(r);
				if (e.state === 'rate') { retryAt = Date.now() + e.retryAfterS * 1000; if (e.perHour) perHour = e.perHour; }
				if (e.state !== 'failed' && e.state !== 'unreach') found = null;
				state = e.state;
				draw();
			}

			async function check() {
				const p = parsed();
				if (!p.number) { state = 'invalid'; draw(); input.focus(); return; }
				last = 'check';
				found = null;
				state = 'checking';
				draw();
				const r = await api.bridgeResolve(sv.id, p.number, cc.value).catch(() => ({ ok: false, code: 'network' }));
				if (!closeFn) return;
				if (!r || r.ok === false) { failed(r); return; }
				if (!r.found) { state = 'none'; draw(); input.focus(); return; }
				found = { number: p.number, name: r.name || null, avatarMediaId: r.avatarMediaId || null, existing: r.existing || null };
				state = found.existing ? 'exists' : 'found';
				draw();
				const pri = foot.querySelector('.btn-pri');
				if (pri) pri.focus();
			}

			async function start() {
				if (!found || busy) return;
				last = 'start';
				busy = true;
				draw();
				const r = await api.bridgeNewChat(sv.id, found.number, cc.value).catch(() => ({ ok: false, code: 'network' }));
				busy = false;
				if (!closeFn) return;
				if (!r || r.ok === false || !r.conversation) { failed(r); return; }
				S.startedByNumber = { id: r.conversation.id, kind: 'number', number: found.number, name: found.name };
				close();
				await refreshList();
				await openChat(r.conversation.id);
			}

			async function openExisting() {
				const id = found && found.existing ? found.existing.conversationId : null;
				if (!id) return;
				if (conv(id)) { close(); await openChat(id); return; }
				// not in the list (nothing was written in it yet): the server hands the same chat out again
				await start();
			}

			input.addEventListener('input', () => {
				if (state === 'checking' || state === 'rate') return;
				if (state !== 'input') { state = 'input'; found = null; }
				draw();
			});
			input.addEventListener('keydown', (e) => {
				if (e.key !== 'Enter') return;
				e.preventDefault();
				if (state === 'found') start();
				else if (state === 'exists') openExisting();
				else if (['input', 'invalid', 'none', 'unreach', 'failed'].includes(state)) check();
			});
			cc.addEventListener('change', () => { if (state !== 'checking') { state = 'input'; found = null; draw(); input.focus(); } });

			const head = el('span', { class: 'cv-nc-head' }, [
				el('span', { class: 'cv-av-wrap' }, [
					el('span', { class: 'cv-nc-hico', 'aria-hidden': 'true' }, [icon('phone', 18)]),
					netLogo(sv.id, { size: 9, cls: 'cv-net-mark is-sm' }),
				]),
				el('span', { class: 'cv-nc-ht' }, [el('b', { text: t('chat.nc.title', { network }) }), el('small', { text: t('chat.nc.sub') })]),
			]);
			draw();
			dialog(t('chat.nc.title', { network }), body, [], { head, cls: 'cv-nc-dlg', onOpen: (done) => {
				closeFn = done;
				// the foot belongs to the dialog box, below the body
				const box = rootEl.querySelector('.cv-nc-dlg');
				if (box) box.appendChild(foot);
				if (!input.disabled && !field.hidden) setTimeout(() => input.focus(), 40);
				if (input.value && state === 'input') check();
			} }).then(() => { closeFn = null; input.value = ''; found = null; });
		}

		async function addMembersDialog(c) {
			const people = await loadPeople();
			const list = el('div', { class: 'cv-people scroll' });
			const avail = people.filter((p) => !CS.member(c, p.id));
			if (!avail.length) list.appendChild(el('p', { class: 'cv-empty', text: t('chat.new.noPeople') }));
			for (const p of avail) list.appendChild(personRow(p, { check: true }));
			dialog(t('chat.info.addMembers'), list, [
				{ label: t('chat.common.cancel'), value: null },
				{ label: t('chat.info.add'), primary: true, onClick: async () => {
					const ids = Array.from(list.querySelectorAll('input[type=checkbox]:checked')).map((x) => Number(x.value));
					if (!ids.length) return false;
					await patchConv(c, { add: ids });
					return true;
				} },
			]);
		}

		function memberDialog(c, mb) {
			const admin = mb.role === 'admin';
			let closeFn = null;
			const body = el('div', { class: 'cv-stack' }, [
				el('button', { type: 'button', class: 'btn btn-sec', text: admin ? t('chat.info.unmakeAdmin') : t('chat.info.makeAdmin'), on: { click: () => { if (closeFn) closeFn(null); patchConv(c, { role: { userId: mb.userId, role: admin ? 'member' : 'admin' } }); } } }),
				el('button', { type: 'button', class: 'btn btn-danger cv-danger', text: t('chat.info.removeMember'), on: { click: () => { if (closeFn) closeFn(null); patchConv(c, { remove: [mb.userId] }); } } }),
			]);
			dialog(mb.name || t('chat.gone'), body, [], { onOpen: (done) => { closeFn = done; } });
		}

		function renameDialog(c) {
			const input = el('input', { class: 'inp', value: c.title || '', maxlength: String(limits().titleMax || 80), 'aria-label': t('chat.new.groupTitle') });
			dialog(t('chat.info.rename'), el('label', { class: 'cv-field' }, [el('span', { text: t('chat.new.groupTitle') }), input]), [
				{ label: t('chat.common.cancel'), value: null },
				{ label: t('chat.common.save'), primary: true, onClick: async () => { const v = input.value.trim(); if (!v) return false; await patchConv(c, { title: v }); return true; } },
			]);
		}

		async function prefsDialog() {
			const st = await api.status().catch(() => null);
			const prefs = (st && st.me && st.me.prefs) || {};
			const body = el('div', { class: 'cv-prefs' });
			for (const [k, label, hint] of [['readReceipts', 'chat.prefs.readReceipts', 'chat.prefs.readReceiptsHint'], ['typing', 'chat.prefs.typing', 'chat.prefs.typingHint'], ['preview', 'chat.prefs.preview', 'chat.prefs.previewHint']]) {
				const sw = el('button', { type: 'button', class: `sw${prefs[k] !== false ? ' on' : ''}`, role: 'switch', 'aria-checked': prefs[k] !== false ? 'true' : 'false', 'aria-label': t(label) }, [el('span')]);
				sw.addEventListener('click', async () => {
					const next = sw.getAttribute('aria-checked') !== 'true';
					sw.setAttribute('aria-checked', next ? 'true' : 'false');
					sw.classList.toggle('on', next);
					const r = await api.prefs({ [k]: next }).catch((e) => ({ ok: false, error: e && e.message }));
					if (!r || r.ok === false) {
						sw.setAttribute('aria-checked', next ? 'false' : 'true');
						sw.classList.toggle('on', !next);
						toast(CS.errorText(r, t), 'error');
					} else {
						loadStatus();
					}
				});
				body.appendChild(el('div', { class: 'cv-pref' }, [el('span', { class: 'cv-pref-tx' }, [el('b', { text: t(label) }), el('small', { text: t(hint) })]), sw]));
			}
			body.appendChild(el('p', { class: 'cv-note', text: t('chat.prefs.toastHint') }));
			// Messenger 1.14: with chats over a bridge the sentence about the own server does not hold for every chat
			if (!f14().bridgeChats) body.appendChild(el('p', { class: 'cv-note cv-note-lock' }, [icon('lock', 14), el('span', { text: t('chat.info.encrypted') })]));
			dialog(t('chat.prefs.title'), body, [{ label: t('chat.common.close'), value: null }]);
		}

		// ── Live updates ─────────────────────────────────────

		let msgTimer = null;
		/** Messenger 1.21: the messages of the open chat from the server (it became a person, or was split). */
		async function reloadMessages() {
			const id = S.cur;
			if (typeof id !== 'number') return;
			const r = await api.messages(id).catch(() => null);
			if (S.cur !== id || !r || r.ok === false) return;
			S.view = r;
			renderHead();
			renderComposer(false);
			renderMessages('bottom');
		}

		async function refreshMessages() {
			const id = S.cur;
			if (typeof id !== 'number') return;
			const r = await api.messages(id, { cached: true }).catch(() => null);
			if (S.cur !== id || !r || r.ok === false) return;
			const offline = S.view ? S.view.offline : false;
			S.view = { ...r, offline };
			S.quietRender = S.quietNext;
			S.quietNext = false;
			try { renderMessages('keep'); } finally { S.quietRender = false; }
		}

		api.onConversations(() => refreshListSoon());
		api.onTyping(() => refreshListSoon());
		api.onMessages((e) => {
			if (!e || e.conversationId !== S.cur) return;
			// Messenger 1.17: older messages were filed in (conversation.update reason history) — no sound for them
			if (e.reason === 'history') S.quietNext = true;
			clearTimeout(msgTimer);
			// Messenger 1.21: the chat became a person (or a person was split) — its messages from the server again
			if (e.reason === 'person') { S.way = null; msgTimer = setTimeout(reloadMessages, 30); return; }
			msgTimer = setTimeout(refreshMessages, 30);
		});
		// Messenger 1.21: the suggestions changed (answered, merged, asked again)
		if (typeof api.onSuggestions === 'function') api.onSuggestions((list) => { S.sugg = Array.isArray(list) ? list : []; renderList(); });
		api.onState((st) => { S.status = st; applyStatus(); if (st && st.state === 'available') refreshListSoon(); });
		api.onUnread((n) => { if (S.status) S.status.unread = n; if (typeof o.onUnread === 'function' && S.status && S.status.state === 'available') o.onUnread(n); });
		api.onNavigate((e) => { if (e && Number.isSafeInteger(e.conversationId)) openChat(e.conversationId); });
		// Messenger 1.23: the phone sent the linking step of Signal here („Im Windows-Client fortsetzen“) — „Verknüpfte
		// Dienste“ opens right at the QR code (GET bridges → handoff does the same when the section opens)
		if (typeof api.onHandoff === 'function') {
			api.onHandoff((h) => {
				if (!h || h.target !== 'windows' || !settings || typeof settings.handoff !== 'function' || !f14().linked) return;
				if (typeof o.showChats === 'function') o.showChats();
				openSettings('linked');
				settings.handoff(h);
			});
		}
		// Messenger 1.4.0
		if (typeof api.onFeed === 'function') api.onFeed((feed) => { if (status && feed) status.set(feed); });
		if (typeof api.onLists === 'function') api.onLists((lists) => { S.lists = Array.isArray(lists) ? lists : []; renderList(); if (settings && settings.isOpen()) settings.render(); });
		if (typeof api.onReminders === 'function') api.onReminders(() => { if (settings && settings.isOpen()) settings.render(); });
		if (o.notify) {
			o.notify.onNew((entry) => {
				loadInbox();
				// Messenger 1.17: „Handy seit N Tagen nicht gesehen“ — „Verknüpfte Dienste“, when open, shows it at once
				if (settings && typeof settings.reloadLinked === 'function' && CS.isBridgePush(entry)) settings.reloadLinked();
			});
			o.notify.onUpdate(() => loadInbox());
		}

		document.addEventListener('visibilitychange', () => reportOpen());
		window.addEventListener('focus', () => reportOpen());
		window.addEventListener('blur', () => reportOpen());
		refs.q.addEventListener('input', () => { S.q = refs.q.value; renderList(); });
		refs.q.addEventListener('keydown', (e) => {
			if (e.key === 'Escape') { refs.q.value = ''; S.q = ''; renderList(); }
			if (e.key === 'Enter') { const first = refs.rows.querySelector('.cv-row:not(.is-pinned)'); if (first) first.click(); }
		});
		document.addEventListener('keydown', (e) => {
			if (!S.shown) return;
			if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) { e.preventDefault(); refs.q.focus(); refs.q.select(); }
			else if (e.key === 'Escape' && S.menu) closeMenu();
		});

		// ── Public ───────────────────────────────────────────

		loadStatus().then(() => refreshList()).then(() => loadSuggestions());
		loadInbox();

		return {
			/** The page became visible. */
			show() {
				S.shown = true;
				api.view(true).catch(() => {});
				refreshList();
				// Messenger 1.21: the suggestions when „Chats“ opens (the core asks at most every 15 minutes)
				loadSuggestions();
				loadInbox();
				reportOpen();
				if (typeof S.cur === 'number') refreshMessages();
				if (status && f14().status) status.load();
			},
			/** The page was left. */
			hide() {
				S.shown = false;
				closeMenu();
				api.view(false).catch(() => {});
				reportOpen();
			},
			isShown: () => S.shown,
			open: (id) => openChat(id),
			/** Messenger 1.4.0: the settings page (optional section id). */
			openSettings: (section) => openSettings(section),
			openInbox: () => openInboxChat(),
			/** Reload the chat list ({ server: true }: ask the server, e.g. for a chat it just created). */
			refreshList: (opts) => refreshList(opts),
			status: () => S.status,
			/** Locale changed: rebuild the texts. */
			relabel() {
				refs.q.placeholder = t('chat.searchChats');
				refs.q.setAttribute('aria-label', t('chat.searchChats'));
				refs.h.textContent = t('chat.title');
				for (const [b, key] of [[refs.prefsBtn, 'chat.prefsOpen'], [refs.newBtn, 'chat.newChat'], [refs.toLatest, 'chat.toLatest']]) { b.title = t(key); b.setAttribute('aria-label', t(key)); }
				refs.pickTitle.textContent = t('chat.pickTitle');
				refs.pickText.textContent = t('chat.pickText');
				refs.drop.lastChild.textContent = t('chat.dropNow');
				refs.list.setAttribute('aria-label', t('chat.title'));
				renderList();
				if (typeof S.cur === 'number') { renderHead(); renderComposer(false); renderMessages('keep'); renderInfo(); } else if (S.cur === 'inbox') renderInbox();
				applyStatus();
				if (settings && settings.isOpen()) settings.render();
			},
		};
	}

	root.GCChatView = { mount, icon, netLogo };
})(typeof self !== 'undefined' ? self : this);
