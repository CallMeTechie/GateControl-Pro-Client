/**
 * GateControl -- Mail (renderer view of the plugin gatecontrol-mail, Phase 1)
 *
 * The page "Mail" like a mail program on the desktop, three columns:
 *
 * - Menu (left, mockup "Menue"): "Alle Posteingänge", "Zum Ablegen" (with
 *   Drive), "Postausgang" (while something waits or failed), the accounts
 *   with their colour and unread count — the account shown unfolds its
 *   folders (Posteingang, Entwürfe, Gesendet, Archiv, Spam, Papierkorb, own
 *   folders as a tree: the arrow of a parent opens or closes its children,
 *   closed by default and kept on this PC, a closed parent shows the unread
 *   mail below it) — and at the bottom "Konto hinzufügen",
 *   "Mail-Einstellungen" and the storage used.
 * - List (middle, mockup "Main"): title and unread count, search, "Neue
 *   Mail", the account chips (Alle / per account, colour dot), Relevant /
 *   Sonstige · n for inboxes, filters (Ungelesen, Markiert, Mit Anhang), the
 *   rows (picture with initials in the account's colour, sender, time,
 *   subject, preview, the AI's one-liner, symbols) with the swipe actions of
 *   the settings as quick buttons on hover, more on scrolling; offline the
 *   last lists of the cache with a note.
 * - Reading pane (right, mockup "Lesen"): Antworten / Allen antworten /
 *   Weiterleiten, Archivieren, Löschen, Spam, ungelesen, markieren,
 *   verschieben, Relevant ↔ Sonstige; subject, sender, account and time; the
 *   AI bar (Kurz gesagt, Zu tun as chips — deadlines into the family
 *   calendar —, reply suggestions); attachments with "In Drive speichern"
 *   and the suggestion ("Anderer Ordner", "künftig automatisch ablegen"),
 *   open / save as; "Bilder laden" (once / always for the sender); the mail
 *   in a sandboxed frame (no scripts, own CSP, links in the browser, pictures
 *   only through gcmail: with the client's sign-in); trackers removed; the
 *   older mails of the conversation. While the app is dark the mail is shown
 *   dark as the Outlook app does (the core's docDark: light backgrounds dark,
 *   dark text light, pictures untouched; "Mails dunkel darstellen" in the
 *   settings), the sun in the bar shows this one mail light ("Hell anzeigen").
 *
 * Writing (mockup "Schreiben") opens in the reading pane: Von (an account),
 * An / Cc / Bcc with suggestions, Betreff, the text in an editable sandboxed
 * frame (bold, italic, underline, list), attachments from this PC (button or
 * dropped files) or "Aus Drive" (search, copy or link with validity and
 * password), the server's warnings, the draft saved as it changes; "Senden"
 * leaves a bar with "Rückgängig" for 10 s, "Senden planen" picks a time.
 * "Zum Ablegen" (mockup "Ablegen") lists the attachments Drive was not sure
 * about; "Konto hinzufügen" (mockup "Konto") the providers (Microsoft with
 * the sign-in in the browser; without a client id on the server "noch nicht
 * eingerichtet"), the form with the provider's hint; the settings the
 * conversation view, the quick actions and per account name, colour, kind,
 * notifications, AI, attachments to Drive, signature, password, sign in
 * again, remove.
 *
 * Phase 2 (mockup "MenueNeu"): the menu's foot has "Einstellungen" on the
 * left and "Kontakte" / "Kalender" on the right (each only with its feature);
 * they switch the page's area — Mail, Kalender (calendar-view.js), Kontakte
 * (contacts-view.js) — and "Posteingänge" at the top of the menu goes back to
 * Mail. "Konto hinzufügen" is only in the settings (the "+" is gone; "Noch
 * kein Konto" opens them). A mail with an invitation shows its card above the
 * text, a row the label "Einladung"; the sender's page shows the real contact
 * (photo, position, numbers, "Kontakt öffnen") or "Als Kontakt speichern";
 * the suggestions while writing show contacts and groups (a group puts in its
 * members). Microsoft accounts without the new rights get a band "Kalender
 * und Kontakte freigeben" with "Neu anmelden" (still missing afterwards: the
 * administrator's consent link to pass on).
 *
 * Feature flags of `me`: without `ai` no AI bar, without `drive` no Drive
 * buttons, without `microsoft` Microsoft greyed, without `calendar` /
 * `contacts` no such area, no invitation card and the sender's page as in
 * Phase 1.
 *
 * Data: window.gatecontrol.mail (core MailService over IPC); texts: mail.*
 * of the app locales; view logic without DOM: mail-state.js
 * (window.GCMailState). Drive's folder picker and search come from
 * drive-view.js / window.gatecontrol.drive when Drive is there.
 *
 * Note: server text only ever goes into textContent / attributes; the mail's
 * HTML only into the sandboxed frames (srcdoc made by the core); icons are
 * built from static path data with createElementNS (no innerHTML).
 */
(function (root) {
	'use strict';

	const MS = root.GCMailState;
	// the live search (mail-find.js)
	const MF = root.GCMailFind;
	// „Mit KI“ in the search: the filters made from a sentence (mail-findai.js)
	const MA = root.GCMailFindAi;
	// Mail 1.13: several mails at once (mail-bulk-state.js)
	const MB = root.GCMailBulk;
	const NS = 'http://www.w3.org/2000/svg';
	const ICONS = {
		mail: 'M3 5h18v14H3z|M3 7l9 6 9-6',
		mailOpen: 'M3 10l9-6 9 6v9H3z|M3 10l9 6 9-6',
		inbox: 'M3 13h5l1 3h6l1-3h5|M5 5h14l2 8v6H3v-6z',
		send: 'M4 12l16-8-6 16-3-7z|M11 13l9-9',
		draft: 'M4 20h4L19 9l-4-4L4 16z',
		archive: 'M3 4h18v4H3z|M5 8v12h14V8|M10 12h4',
		trash: 'M4 7h16|M10 11v6M14 11v6|M6 7l1 13h10l1-13|M9 7V4h6v3',
		junk: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18|M5.6 5.6l12.8 12.8',
		folder: 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z',
		file: 'M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z|M14 3v5h5',
		search: 'M11 4a7 7 0 1 0 0 14a7 7 0 1 0 0-14|M21 21l-4.3-4.3',
		refresh: 'M21 12a9 9 0 1 1-3-6.7L21 8|M21 3v5h-5',
		pen: 'M4 20h4L19 9l-4-4L4 16z',
		reply: 'M10 9V5l-7 7 7 7v-4c5 0 8 1.5 11 5-1-5-4-10-11-11z',
		replyAll: 'M7 9V5l-6 7 6 7v-4|M13 9V5l-6 7 6 7v-4c5 0 7 1.5 10 5-1-5-3.5-10-10-11z',
		forward: 'M14 9V5l7 7-7 7v-4c-5 0-8 1.5-11 5 1-5 4-10 11-11z',
		flag: 'M5 21V4|M5 4h11l-2 4 2 4H5',
		move: 'M5 12h14|M13 6l6 6-6 6',
		tab: 'M4 6h16M4 12h10M4 18h6',
		clip: 'M21 12l-8.5 8.5a5 5 0 0 1-7-7L14 5a3.3 3.3 0 0 1 4.7 4.7l-8.5 8.5a1.7 1.7 0 0 1-2.4-2.4L15.5 8',
		cloud: 'M7 18h10a4 4 0 0 0 .5-8A6 6 0 0 0 6 9.5 4.3 4.3 0 0 0 7 18z',
		plus: 'M12 5v14M5 12h14',
		gear: 'M12.2 2h-.4a2 2 0 0 0-2 2v.2a2 2 0 0 1-1 1.7l-.4.3a2 2 0 0 1-2 0l-.2-.1a2 2 0 0 0-2.7.7l-.2.4a2 2 0 0 0 .7 2.7l.2.1a2 2 0 0 1 1 1.7v.5a2 2 0 0 1-1 1.8l-.2.1a2 2 0 0 0-.7 2.7l.2.4a2 2 0 0 0 2.7.7l.2-.1a2 2 0 0 1 2 0l.4.3a2 2 0 0 1 1 1.7v.2a2 2 0 0 0 2 2h.4a2 2 0 0 0 2-2v-.2a2 2 0 0 1 1-1.7l.4-.3a2 2 0 0 1 2 0l.2.1a2 2 0 0 0 2.7-.7l.2-.4a2 2 0 0 0-.7-2.7l-.2-.1a2 2 0 0 1-1-1.8v-.5a2 2 0 0 1 1-1.7l.2-.1a2 2 0 0 0 .7-2.7l-.2-.4a2 2 0 0 0-2.7-.7l-.2.1a2 2 0 0 1-2 0l-.4-.3a2 2 0 0 1-1-1.7V4a2 2 0 0 0-2-2z|M12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6',
		close: 'M6 6l12 12M18 6L6 18',
		chevron: 'M9 6l6 6-6 6',
		chevDown: 'M6 9l6 6 6-6',
		up: 'M12 19V5|M5 12l7-7 7 7',
		back: 'M15 6l-6 6 6 6',
		copy: 'M9 9h11v11H9z|M5 15H4V4h11v1',
		more: 'M5 12h.01M12 12h.01M19 12h.01',
		spark: 'M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8z|M19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8z',
		calendar: 'M4 6h16v14H4z|M4 10h16|M8 3v4M16 3v4',
		image: 'M4 5h16v14H4z|M4 16l5-5 4 4 3-3 4 4|M15 9h.01',
		shield: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z',
		alert: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18|M12 8v5M12 16h.01',
		check: 'M4 12l5 5L20 6',
		minus: 'M6 12h12',
		clock: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18|M12 7v5l3 3',
		open: 'M14 4h6v6|M20 4l-9 9|M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5',
		down: 'M12 4v11|M7 10l5 5 5-5|M5 20h14',
		link: 'M10 14a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-1 1|M14 10a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l1-1',
		bold: 'M7 5h6a3.5 3.5 0 0 1 0 7H7z|M7 12h7a3.5 3.5 0 0 1 0 7H7z',
		italic: 'M10 5h8M6 19h8M14 5l-4 14',
		underline: 'M7 4v7a5 5 0 0 0 10 0V4|M5 20h14',
		list: 'M9 6h11M9 12h11M9 18h11|M4.5 6h.01M4.5 12h.01M4.5 18h.01',
		sun: 'M12 8a4 4 0 1 0 0 8a4 4 0 1 0 0-8|M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4',
		moon: 'M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z',
		offline: 'M2 8.8a15 15 0 0 1 4.2-2.6|M10.7 5.1A15 15 0 0 1 22 8.8|M5 12.9a10 10 0 0 1 5.2-2.8|M16.8 11.5A10 10 0 0 1 19 12.9|M8.5 16.4a5 5 0 0 1 7 0|M12 20h.01|M3 3l18 18',
		person: 'M12 4a4 4 0 1 0 0 8a4 4 0 1 0 0-8|M4 21c0-4 3.6-7 8-7s8 3 8 7',
		users: 'M9 4a3.5 3.5 0 1 0 0 7a3.5 3.5 0 1 0 0-7|M2.5 20c0-3.6 2.9-6 6.5-6s6.5 2.4 6.5 6|M16 4.5a3.2 3.2 0 0 1 0 6.2|M18.5 14.5c2 .9 3 2.8 3 5.5',
		phone: 'M5 4h4l2 5-2.5 1.5a11 11 0 0 0 5 5L15 13l5 2v4a2 2 0 0 1-2 2A16 16 0 0 1 3 6a2 2 0 0 1 2-2',
		star: 'M12 3.5l2.6 5.3 5.9.9-4.3 4.1 1 5.8L12 16.9l-5.2 2.7 1-5.8-4.3-4.1 5.9-.9z',
		pin: 'M9 3h6|M10 3v6l-3 4h10l-3-4V3|M12 13v8',
		// Mail 1.9.0: the kinds of resources, sharing
		room: 'M4 4h16v16H4z|M9 20v-5h6v5',
		vehicle: 'M5 17h14l-1.5-6h-11z|M8 18.5a1.5 1.5 0 1 0 0 .01|M16 18.5a1.5 1.5 0 1 0 0 .01',
		device: 'M3 6h14v10H3z|M17 10l4-2v8l-4-2',
		resource: 'M12 3l9 5v8l-9 5-9-5V8z',
		share: 'M18 3a3 3 0 1 0 0 6a3 3 0 1 0 0-6|M6 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6|M18 15a3 3 0 1 0 0 6a3 3 0 1 0 0-6|M8.6 13.5l6.8 4|M15.4 6.5l-6.8 4',
		// "Ansicht": the reading pane right / below, widths back
		layout: 'M3 4h18v16H3z|M9 4v16|M15 4v16',
		layoutBottom: 'M3 4h18v16H3z|M9 4v16|M9 12h12',
		reset: 'M3 12a9 9 0 1 0 3-6.7L3 8|M3 3v5h5',
	};
	// the folders' roles in the narrow folder bar (icons only)
	const ROLE_ICON = { inbox: 'inbox', drafts: 'draft', sent: 'send', archive: 'archive', junk: 'junk', trash: 'trash' };
	const TONE = { err: ['var(--err-bg)', 'var(--err)'], info: ['var(--info-bg)', 'var(--info)'], acc: ['var(--acc-bg)', 'var(--acc-t)'], warn: ['var(--warn-bg)', 'var(--warn)'], pro: ['var(--pro-bg)', 'var(--pro)'], muted: ['var(--panel2)', 'var(--muted)'] };
	// marks nobody sees: they turn the order of a text around or hide something in it
	const TURNED = /[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g;
	/** A text of a mail or of the AI as it stands there: what a quote proves must not be turned around by the mail itself. */
	const upright = (s) => String(s === null || s === undefined ? '' : s).replace(TURNED, '');
	const SAVE_DELAY_MS = 2500;
	const LIST_RELOAD_MS = 800;

	function icon(name, size = 16, stroke = '2') {
		const s = document.createElementNS(NS, 'svg');
		s.setAttribute('viewBox', '0 0 24 24');
		s.setAttribute('width', String(size));
		s.setAttribute('height', String(size));
		s.setAttribute('fill', 'none');
		s.setAttribute('stroke', 'currentColor');
		s.setAttribute('stroke-width', stroke);
		s.setAttribute('stroke-linecap', 'round');
		s.setAttribute('stroke-linejoin', 'round');
		s.setAttribute('aria-hidden', 'true');
		for (const d of String(ICONS[name] || ICONS.file).split('|')) {
			const p = document.createElementNS(NS, 'path');
			p.setAttribute('d', d);
			s.appendChild(p);
		}
		return s;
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
			else if (k === 'style') n.setAttribute('style', v);
			else n.setAttribute(k, v === true ? '' : String(v));
		}
		for (const c of kids || []) if (c !== null && c !== undefined && c !== false && c !== '') n.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
		return n;
	}
	const clear = (n) => { while (n && n.firstChild) n.removeChild(n.firstChild); return n; };
	const dot = (color) => { const d = el('span', { class: 'ml-dot' }); d.style.background = color || 'var(--faint)'; return d; };
	let uid = 0;
	const nextId = (p) => `${p}-${++uid}`;
	const fail = (err) => ({ ok: false, code: (err && err.code) || 'failed', error: err && err.message });
	const call = (p) => Promise.resolve(p).catch(fail);

	function sw(on, label, onChange) {
		const b = el('button', { type: 'button', class: `sw${on ? ' on' : ''}`, role: 'switch', 'aria-checked': on ? 'true' : 'false', 'aria-label': label }, [el('span')]);
		b.addEventListener('click', () => {
			const next = !b.classList.contains('on');
			b.classList.toggle('on', next);
			b.setAttribute('aria-checked', next ? 'true' : 'false');
			onChange(next);
		});
		return b;
	}

	function seg(options, value, onChange, label) {
		const box = el('div', { class: 'seg', role: 'radiogroup', 'aria-label': label || null });
		for (const [v, text] of options) {
			const b = el('button', { type: 'button', role: 'radio', class: v === value ? 'on' : '', 'aria-checked': v === value ? 'true' : 'false', text });
			b.addEventListener('click', () => {
				for (const x of box.children) { x.classList.remove('on'); x.setAttribute('aria-checked', 'false'); }
				b.classList.add('on');
				b.setAttribute('aria-checked', 'true');
				onChange(v);
			});
			box.appendChild(b);
		}
		return box;
	}

	// ── Dialog (modal) ───────────────────────────────────

	function openDialog({ title, onClose = null, wide = false, closeLabel = 'Close', cls = '' }) {
		const before = document.activeElement;
		const titleId = nextId('ml-dlg-t');
		const h = el('h2', { id: titleId, class: 'ml-dlg-h', text: title });
		const body = el('div', { class: 'ml-dlg-body' });
		const foot = el('div', { class: 'ml-dlg-foot' });
		let closed = false;
		const close = (value) => {
			if (closed) return;
			closed = true;
			document.removeEventListener('keydown', onKey, true);
			scrim.remove();
			if (before && typeof before.focus === 'function' && before.isConnected) before.focus();
			if (onClose) onClose(value);
		};
		const box = el('div', { class: `ml-dlg${wide ? ' is-wide' : ''}${cls ? ` ${cls}` : ''}`, role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId, tabindex: '-1' }, [
			el('div', { class: 'ml-dlg-head' }, [h, el('button', { type: 'button', class: 'ml-ib', 'aria-label': closeLabel, title: closeLabel, on: { click: () => close(null) } }, [icon('close', 16)])]),
			body,
			foot,
		]);
		const scrim = el('div', { class: 'ml-scrim', on: { mousedown: (e) => { if (e.target === scrim) close(null); } } }, [box]);
		function onKey(e) {
			if (e.key === 'Escape') { e.stopPropagation(); close(null); }
		}
		document.addEventListener('keydown', onKey, true);
		document.body.appendChild(scrim);
		setTimeout(() => {
			const first = body.querySelector('input, select, textarea, button, [tabindex="0"]');
			(first || box).focus();
		}, 0);
		return { box, body, foot, close, setTitle: (s) => { h.textContent = s; }, get closed() { return closed; } };
	}

	/**
	 * A sandboxed frame for a mail's document (no scripts; same origin only so the page can size it / read the editor).
	 * A mail wider than the pane (a newsletter's table of a fixed width) is set smaller as a whole: the window
	 * measures the frame's #gc-fit (core mailDocument) at zoom 1 and gives it CSS zoom (MS.fitZoom) — the frame
	 * itself never runs a script.
	 */
	function mailFrame(doc, { title, editable = false, dark = false } = {}) {
		const f = el('iframe', {
			class: editable ? 'ml-editor' : `ml-frame${dark ? ' is-dark' : ''}`,
			title: title || null,
			sandbox: editable ? 'allow-same-origin' : 'allow-same-origin allow-popups allow-popups-to-escape-sandbox',
			referrerpolicy: 'no-referrer',
		});
		f.srcdoc = doc;
		if (!editable) {
			const fit = () => {
				try {
					const d = f.contentDocument;
					if (!d || !d.documentElement) return;
					const root = d.documentElement;
					const box = d.getElementById('gc-fit');
					if (box) {
						box.style.zoom = '';
						const z = MS.fitZoom(box.clientWidth, box.scrollWidth);
						if (z < 1) box.style.zoom = String(z);
					}
					const h = Math.max(root.scrollHeight, d.body ? d.body.scrollHeight : 0);
					// the frame is as tall as the mail: no scrollbar of its own (a Windows scrollbar, shown for a
					// rounded half pixel, would take width from the mail that was just made to fit)
					root.style.overflowY = h < 30000 ? 'hidden' : '';
					f.style.height = `${Math.min(Math.max(h + 1, 60), 30000)}px`;
				} catch { /* not there yet */ }
			};
			f.addEventListener('load', () => {
				fit();
				for (const ms of [120, 400, 1000, 2500, 6000]) setTimeout(fit, ms);
				// pictures that come later change the width; so does the pane
				try { f.contentDocument.addEventListener('load', fit, true); } catch { /* gone */ }
			});
			if (typeof ResizeObserver === 'function') {
				let w = 0;
				new ResizeObserver(() => { if (f.clientWidth !== w) { w = f.clientWidth; fit(); } }).observe(f);
			}
		}
		return f;
	}

	// the helpers the areas Kalender / Kontakte (calendar-view.js, contacts-view.js) build with
	root.GCMailUI = { icon, el, clear, dot, openDialog, mailFrame, sw, seg };

	/**
	 * @param {object} o
	 * @param {HTMLElement} o.root - #page-mail
	 * @param {object} o.api - window.gatecontrol.mail
	 * @param {Function} o.t
	 * @param {() => string} o.getLocale
	 * @param {(msg: string, type?: string) => void} o.toast
	 * @param {object} [o.driveApi] - window.gatecontrol.drive (search for "Aus Drive", the folder picker)
	 * @param {object} [o.driveView] - window.GCDriveView (pickFolder)
	 * @param {(st: object) => void} [o.onStatus] - availability (the nav entry)
	 * @param {(n: number) => void} [o.onUnread] - unread mails of all inboxes (the nav badge)
	 */
	function mount(o) {
		const { api, t } = o;
		const lang = () => (o.getLocale && o.getLocale() === 'en' ? 'en' : 'de');
		const toast = (msg, type) => { if (o.toast) o.toast(msg, type); };
		const errText = (r) => MS.errorText(r, t, lang());
		/** An attachment's failure: "still on its way from the provider" for busy (loading), else the code's text. */
		const attErr = (r) => { const b = MS.busyRetry(r); return b && b.loading ? t('mail.att.stillLoading') : errText(r); };

		// ── Account pictures (Mail 1.1.2) ────────────────

		const avatarUrls = new Map();     // media id → data: URL
		const avatarWaiting = new Map();  // media id → Promise<url | null>
		const avatarFailed = new Map();   // media id → when it last failed (asked again after a minute)

		function avatarUrl(mediaId) {
			if (avatarUrls.has(mediaId)) return Promise.resolve(avatarUrls.get(mediaId));
			if (avatarWaiting.has(mediaId)) return avatarWaiting.get(mediaId);
			if (!api.avatar || Date.now() - (avatarFailed.get(mediaId) || 0) < 60000) return Promise.resolve(null);
			const p = call(api.avatar(mediaId)).then((r) => {
				avatarWaiting.delete(mediaId);
				const url = r && r.ok && typeof r.url === 'string' && /^data:image\/(png|jpe?g|gif|webp|bmp|avif);base64,/.test(r.url) ? r.url : null;
				if (url) avatarUrls.set(mediaId, url);
				else avatarFailed.set(mediaId, Date.now());
				return url;
			});
			avatarWaiting.set(mediaId, p);
			return p;
		}

		/**
		 * An account as the Outlook app shows it: round, its picture (Microsoft) or the provider's mark (own simple
		 * signs, MS.accountMark), with a small dot in the account's colour.
		 */
		function avatarEl(a, size = 30, { dotted = true } = {}) {
			const box = el('span', { class: 'ml-av', 'aria-hidden': 'true' });
			box.style.width = `${size}px`;
			box.style.height = `${size}px`;
			const face = el('span', { class: 'ml-av-face' });
			const mark = MS.accountMark(a);
			face.style.background = mark.bg;
			face.style.color = mark.fg;
			if (mark.tiles) {
				const g = el('span', { class: 'ml-av-tiles' });
				for (const c of mark.tiles) { const q = el('span'); q.style.background = c; g.append(q); }
				face.append(g);
			} else {
				face.textContent = mark.text;
				face.style.fontSize = `${Math.round(size * (mark.small ? 0.3 : 0.46))}px`;
			}
			const picture = (url) => {
				clear(face);
				face.style.background = 'transparent';
				face.append(el('img', { src: url, alt: '', draggable: 'false' }));
			};
			const media = a && a.avatar && a.avatar.mediaId;
			if (media && avatarUrls.has(media)) picture(avatarUrls.get(media));
			else if (media) avatarUrl(media).then((url) => { if (url) picture(url); });
			box.append(face);
			if (dotted) {
				const d = el('span', { class: 'ml-av-dot' });
				d.style.background = (a && a.color) || 'var(--faint)';
				box.append(d);
			}
			return box;
		}

		const S = {
			status: null,
			shown: false,
			loaded: false,
			me: null,
			folders: null,
			view: { kind: 'box', box: 'all', folderId: null },
			lastBox: { kind: 'box', box: 'all', folderId: null },
			tab: 'relevant',
			filter: { unread: false, flagged: false, attachments: false },
			items: [],
			next: null,
			counts: null,
			offline: false,
			loading: false,
			listError: null,
			listSeq: 0,
			selectedId: null,
			listSel: null,          // the open mail when the list was drawn last (pulled into view only when it changes)
			shownIds: [],           // the mails the list showed last (ids in order)
			seenIds: new Set(),     // every mail shown in this list (box, folder, tab, filter, search)
			newAbove: [],           // mails that came in above the view while it was scrolled down (the pill)
			pane: 'empty',          // 'empty' | 'read' | 'compose' | 'sender'
			read: null,             // { message, doc, docDark, light, ai, thread, aiError, suggest: Map(aid → { suggestion, duplicate }) }
			readSeq: 0,
			senderSeq: 0,
			folds: new Map(),       // account id → its folders shown in the menu (this session)
			ffolds: new Map(),      // folder id → its children shown in the menu (kept on this PC, see loadFolderFolds)
			sender: null,           // the sender's page: { email, name, accountId, contact, items, next, loading, error }
			outbox: [],
			filing: [],
			undo: null,             // { outboxId, draftId, until, sendAt, timer }
			compose: null,
			area: 'mail',           // 'mail' | 'calendar' | 'contacts' (Phase 2)
			acting: new Map(),      // mail → the change under way on it (doAct)
			busy: new Set(),        // the mails of a change the server is at (running)
			runs: new Map(),        // its name → how far it is
			sel: null,              // Mail 1.13: the mails ticked { ids: Set, anchor, all: { total, truncated } | null, focus? } (MB)
			drag: null,             // mails dragged onto a folder of the menu { ids, items, accountId, mixed, folderIds }
			note: null,             // the note after an action with "Rückgängig" { timer }
		};
		// the areas (calendar-view.js, contacts-view.js), made below with the page's helpers
		let calendar = null;
		let contacts = null;

		// ── Mails in the dark ────────────────────────────

		const store = (() => { try { return root.localStorage || null; } catch { return null; } })();
		/** "Mails dunkel darstellen" (kept on this PC, on by default). */
		function darkMails() {
			try { return MS.darkSetting(store ? store.getItem(MS.DARK_KEY) : null); } catch { return true; }
		}
		/** The menu's folded folders, kept on this PC (MS.FOLDER_FOLDS_KEY). */
		function loadFolderFolds() {
			try { S.ffolds = MS.folderFoldsOf(store ? store.getItem(MS.FOLDER_FOLDS_KEY) : null); } catch { S.ffolds = new Map(); }
		}
		function saveFolderFolds() {
			try { if (store) store.setItem(MS.FOLDER_FOLDS_KEY, MS.folderFoldsJson(S.ffolds)); } catch { /* private */ }
		}
		loadFolderFolds();
		function setDarkMails(on) {
			try { if (store) store.setItem(MS.DARK_KEY, on ? '1' : '0'); } catch { /* private */ }
			if (S.pane === 'read') renderPane();
		}
		/** Whether the app is dark right now (the window's theme: no data-theme="light"). */
		const appDark = () => document.documentElement.getAttribute('data-theme') !== 'light';
		/** Whether the open mail is shown dark (the app dark, the setting on, not switched to light). */
		const readDark = () => MS.showDark(appDark(), darkMails(), !!(S.read && S.read.light));
		// the app's theme changed: the open mail follows
		if (typeof MutationObserver === 'function') {
			new MutationObserver(() => { if (S.pane === 'read' && S.read && S.read.message) renderPane(); })
				.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
		}

		const page = el('div', { class: 'ml' });
		const side = el('aside', { class: 'ml-side', 'aria-label': t('mail.menu') });
		const listCol = el('section', { class: 'ml-list', 'aria-label': t('mail.list') });
		const pane = el('section', { class: 'ml-pane', 'aria-live': 'polite' });
		// the areas Kalender and Kontakte (instead of the list and the reading pane)
		const mainCol = el('section', { class: 'ml-main', hidden: true });
		const gate = el('div', { class: 'ml-gate', hidden: true });
		const undoBar = el('div', { class: 'ml-undo', role: 'status', hidden: true });
		// Mail 1.13: "12 Mails nach „2026“ verschoben · Rückgängig"
		const noteBar = el('div', { class: 'ml-note-bar', role: 'status', hidden: true });
		page.append(side, listCol, pane, mainCol);
		o.root.append(gate, page, undoBar, noteBar);

		// ── Ansicht: reading pane right / below / off, folder bar full / narrow / off, density, the AI line ──
		//
		// Chosen in the menu "Ansicht" beside the search (Strg+Umschalt+L) and kept on this PC with the widths of the
		// dividers (gc.layout.mail, gc-split.js). Below 1100 px of window the folder bar is narrow for the time being.

		const LS = root.GCLayoutState || null;
		const GS = root.GCSplit || null;
		const V = { view: LS ? LS.mailView(GS ? GS.getPage('mail') : null) : { reading: 'right', folders: 'full', density: 'normal', ai: true }, folders: 'full', auto: false, pop: null };
		// the list above the reading pane ("unten")
		const stack = el('div', { class: 'ml-stack' });
		const splits = { folders: null, list: null, height: null };
		// (the dividers' keys in backticks: names of the layout on this PC, not texts)
		if (LS && GS) {
			// the folder bar takes its room from what grows: the reading pane, the list and pane below, or the list alone
			const grows = () => (V.view.reading === 'bottom' && !page.classList.contains('is-wide') ? stack : (!pane.hidden && V.view.reading === 'right' && !page.classList.contains('is-wide') ? pane : listCol));
			splits.folders = GS.create({ key: `mail.w.folders`, pane: side, other: grows, t, label: () => t('layout.split.mailFolders') });
			splits.list = GS.create({ key: `mail.w.list`, pane: listCol, other: pane, t, label: () => t('layout.split.mailList') });
			splits.height = GS.create({ key: `mail.h.list`, pane: listCol, other: pane, t, label: () => t('layout.split.mailHeight') });
			side.after(splits.folders.el);
			listCol.after(splits.list.el);
			stack.append(splits.height.el);
			splits.height.attach();
			splits.folders.attach();
			splits.list.attach();
		}
		const lineMode = () => V.view.reading === 'bottom';

		/** The list and the reading pane where the layout wants them (below: both in the stack); the iframe is drawn again. */
		function arrange() {
			const below = V.view.reading === 'bottom';
			if (below && listCol.parentElement !== stack) {
				listCol.style.width = '';
				stack.prepend(listCol);
				stack.append(pane);
				page.insertBefore(stack, mainCol);
				return true;
			}
			if (!below && listCol.parentElement === stack) {
				listCol.style.height = '';
				page.insertBefore(listCol, mainCol);
				if (splits.list) page.insertBefore(splits.list.el, mainCol);
				page.insertBefore(pane, mainCol);
				stack.remove();
				return true;
			}
			return false;
		}

		/** The dividers shown for the layout (not for "Zum Ablegen" / Postausgang, Kalender, Kontakte) and their sizes. */
		function syncSplits() {
			if (!splits.folders) return;
			const wide = page.classList.contains('is-wide');
			const area = page.classList.contains('is-area');
			const r = V.view.reading;
			splits.folders.el.hidden = V.folders !== 'full';
			splits.list.el.hidden = r !== 'right' || wide || area || pane.hidden;
			splits.height.el.hidden = r !== 'bottom' || wide || area || pane.hidden;
			if (V.folders !== 'full') side.style.width = '';
			if (splits.list.el.hidden) listCol.style.width = '';
			if (splits.height.el.hidden) listCol.style.height = '';
			for (const x of [splits.folders, splits.list, splits.height]) if (!x.el.hidden) x.apply();
		}

		/** The classes of the page for the layout; `draw`: the list (rows in one line or not) and the pane again. */
		function applyLayout({ draw = false } = {}) {
			const f = LS ? LS.mailFolders(V.view.folders, { width: root.innerWidth || 0, area: S.area !== 'mail' }) : { folders: 'full', auto: false };
			V.folders = f.folders;
			V.auto = f.auto;
			const r = V.view.reading;
			page.classList.toggle('is-read-bottom', r === 'bottom');
			page.classList.toggle('is-read-off', r === 'off');
			page.classList.toggle('is-folders-narrow', V.folders === 'narrow');
			page.classList.toggle('is-folders-off', V.folders === 'off');
			page.classList.toggle('is-compact', V.view.density === 'compact');
			page.classList.toggle('no-ai', !V.view.ai);
			const moved = arrange();
			if ((draw || moved) && !areaView()) {
				renderList();
				renderPane();
			}
			paneDrawn();
			if (V.pop) V.pop.sync();
		}

		function setView(what, value) {
			if (!LS || !GS) return;
			GS.setPage('mail', LS.withMailView(GS.getPage('mail'), what, value));
			const before = V.view;
			V.view = LS.mailView(GS.getPage('mail'));
			// "Lesebereich aus" chosen: the list (an open mail is opened again from it)
			if (what === 'reading' && value === 'off' && before.reading !== 'off' && S.pane === 'read') { S.pane = 'empty'; S.read = null; }
			applyLayout({ draw: before.reading !== V.view.reading });
		}

		/** The reading pane shows something (a mail, writing, a sender): with "Lesebereich aus" it takes the place of the list. */
		function paneDrawn() {
			const showing = !pane.hidden && !!S.pane && S.pane !== 'empty';
			page.classList.toggle('is-showing', showing);
			if (V.view.reading === 'off' && showing) {
				const bar = pane.querySelector(':scope > .ml-read-bar');
				const reading = pane.querySelector(':scope > .ml-read:not(.ml-sender)');
				if (bar && reading && !bar.querySelector('.ml-read-back')) {
					const back = el('button', { type: 'button', class: 'btn btn-ghost btn-sm ml-read-back', title: t('mail.view.back'), on: { click: backToList } }, [icon('back', 15), el('span', { text: t('mail.view.back') })]);
					bar.prepend(back);
					// the list that had the focus is hidden now: the focus goes to "Zurück"
					const a = document.activeElement;
					if (!a || a === document.body || listCol.contains(a)) back.focus({ preventScroll: true });
				}
			}
			syncSplits();
		}
		if (typeof MutationObserver === 'function') new MutationObserver(paneDrawn).observe(pane, { childList: true, attributes: true, attributeFilter: ['hidden'] });
		// Kalender / Kontakte in and out (their menu is the folder bar, always full), "Zum Ablegen": the dividers follow
		let wasArea = false;
		if (typeof MutationObserver === 'function') {
			new MutationObserver(() => {
				const area = page.classList.contains('is-area');
				if (area !== wasArea) { wasArea = area; applyLayout(); } else syncSplits();
			}).observe(page, { attributes: true, attributeFilter: ['class'] });
		}
		let resizeTimer = null;
		root.addEventListener('resize', () => {
			clearTimeout(resizeTimer);
			resizeTimer = setTimeout(() => { const was = V.folders; applyLayout(); if (was !== V.folders && V.pop) V.pop.sync(); }, 60);
		});

		// "Ansicht" (Strg+Umschalt+L); Esc with "Lesebereich aus" goes back to the list (on the document: the hidden list
		// may just have had the focus)
		document.addEventListener('keydown', (e) => {
			if (!S.shown || e.defaultPrevented || page.hidden || !page.isConnected || page.getClientRects().length === 0 || S.area !== 'mail') return;
			if ((e.ctrlKey || e.metaKey) && e.shiftKey && !e.altKey && e.key.toLowerCase() === 'l') {
				e.preventDefault();
				const b = listCol.querySelector('.ml-view-btn');
				if (V.pop) V.pop.close(); else if (b) openView(b);
			} else if (e.key === 'Escape' && V.view.reading === 'off' && S.pane === 'read' && !S.sel && !document.querySelector('.ml-scrim, .ml-menu-layer')) {
				e.preventDefault();
				backToList();
			} else if (S.sel && ofList(e.target)) {
				// Entf and Esc for the ticked mails also while nothing has the keyboard or a button of the list's head: ticking with
				// the mouse or a bar that was drawn again leaves it outside the rows
				const k = MB.keyAction(e);
				if (k === 'delete') { e.preventDefault(); if (!e.repeat) runBar('delete'); } else if (k === 'clear') { e.preventDefault(); clearSel(); }
			}
		});

		/**
		 * Does a key pressed at `n` mean the list? Only while the list is in view and nothing is in front of it (a dialog, a menu, the
		 * request of a remote session), and never where keys write — nor in the reading pane or while a mail is written.
		 */
		function ofList(n) {
			if (!listCol.getClientRects().length) return false;
			if ([...document.querySelectorAll('.scrim, .ml-scrim, .ml-menu-layer, dialog[open], [role="dialog"], [role="alertdialog"]')].some((x) => x.getClientRects().length)) return false;
			if (n && n !== document.body && n !== document.documentElement && !listCol.contains(n)) return false;
			// the chips of „Mit KI“ and the button of the question stand in the column but are not the list
			if (n && n.closest && n.closest('.ml-ki-card, .ml-ask-row')) return false;
			return !(n && n.closest && n.closest('input, textarea, select, [contenteditable]:not([contenteditable="false"])'));
		}

		/** The list gets the keyboard (ticked with the mouse: Umschalt+arrows, Strg+A and Entf go on from there). */
		function focusList() {
			const rows = listCol.querySelector('.ml-rows');
			if (rows) rows.focus({ preventScroll: true });
		}

		/** "Lesebereich aus": back from the mail to the list (also Esc). */
		function backToList() {
			S.pane = 'empty';
			S.read = null;
			renderPane();
			// the list is shown again now (not only when the observer runs), so it can take the focus
			paneDrawn();
			const r = S.selectedId != null && listCol.querySelector(`.ml-row[data-id="${CSS.escape(String(S.selectedId))}"]`);
			if (r) { r.scrollIntoView({ block: 'nearest' }); r.focus({ preventScroll: true }); }
		}

		/** The button "Ansicht" beside the search. */
		function viewButton() {
			const b = el('button', {
				type: 'button', class: `ml-ib ml-view-btn${V.pop ? ' on' : ''}`, title: t('mail.view.button'), 'aria-label': t('mail.view.title'), 'aria-haspopup': 'dialog', 'aria-expanded': V.pop ? 'true' : 'false',
				on: { click: (e) => { if (V.pop) V.pop.close(); else openView(e.currentTarget); } },
			}, [icon(lineMode() ? 'layoutBottom' : 'layout', 16)]);
			return b;
		}

		/** The menu "Ansicht": Lesebereich, Ordnerleiste, Dichte, the AI line, "Spaltenbreiten zurücksetzen". */
		function openView(btn) {
			if (V.pop) V.pop.close();
			const layer = el('div', { class: 'ml-menu-layer', on: { mousedown: (ev) => { if (ev.target === layer) close(); } } });
			const tiles = el('div', { class: 'vw-lays', role: 'radiogroup', 'aria-label': t('mail.view.reading') });
			const pic = (k) => el('span', { class: `vw-pic p-${k}`, 'aria-hidden': 'true' }, (k === 'off' ? ['', 'r'] : ['', '', 'r']).map((c) => el('i', { class: c || null })));
			for (const k of ['right', 'bottom', 'off']) {
				tiles.append(el('button', { type: 'button', role: 'radio', class: 'vw-lay', 'data-reading': k, on: { click: () => setView('reading', k) } }, [pic(k), el('span', { text: t(`mail.view.${k}`) })]));
			}
			const folders = seg([['full', t('mail.view.foldersFull')], ['narrow', t('mail.view.foldersNarrow')], ['off', t('mail.view.foldersOff')]], V.view.folders, (v) => setView('folders', v), t('mail.view.folders'));
			folders.classList.add('vw-seg');
			folders.setAttribute('data-seg', 'folders');
			const density = seg([['normal', t('mail.view.normal')], ['compact', t('mail.view.compact')]], V.view.density, (v) => setView('density', v), t('mail.view.density'));
			density.classList.add('vw-seg');
			density.setAttribute('data-seg', 'density');
			const auto = el('p', { class: 'ml-note vw-auto', text: t('mail.view.autoNarrow'), hidden: true });
			const ai = has('ai') ? sw(V.view.ai, t('mail.view.ai'), (on) => setView('ai', on)) : null;
			const pop = el('div', { class: 'ml-menu vw-pop', role: 'dialog', 'aria-label': t('mail.view.title') }, [
				el('div', { class: 'vw-h' }, [icon('layout', 16), el('span', { text: t('mail.view.title') })]),
				el('div', { class: 'vw-lab', text: t('mail.view.reading') }), tiles,
				el('div', { class: 'vw-lab', text: t('mail.view.folders') }), folders, auto,
				el('div', { class: 'vw-lab', text: t('mail.view.density') }), density,
				ai ? el('div', { class: 'vw-row' }, [el('span', { class: 'ml-grow', text: t('mail.view.ai') }), ai]) : null,
				el('button', { type: 'button', class: 'ml-menu-item vw-reset', on: { click: () => { if (GS) GS.resetPage('mail'); } } }, [icon('reset', 15), el('span', { text: t('mail.view.reset') })]),
				el('div', { class: 'vw-foot' }, [el('p', { class: 'ml-note', text: t('mail.view.note') }), el('span', { class: 'vw-kbd', text: t('mail.view.kbd') })]),
			]);
			layer.append(pop);
			document.body.append(layer);
			const r = btn.getBoundingClientRect();
			const w = pop.getBoundingClientRect().width;
			pop.style.left = `${Math.max(8, Math.min(r.left, root.innerWidth - w - 8))}px`;
			pop.style.top = `${r.bottom + 6}px`;
			const onKey = (ev) => { if (ev.key === 'Escape') { ev.stopPropagation(); close(); } };
			document.addEventListener('keydown', onKey, true);
			function close() {
				layer.remove();
				document.removeEventListener('keydown', onKey, true);
				V.pop = null;
				const b = listCol.querySelector('.ml-view-btn');
				if (b) { b.classList.remove('on'); b.setAttribute('aria-expanded', 'false'); b.focus(); }
			}
			function sync() {
				for (const b of tiles.children) {
					const on = b.getAttribute('data-reading') === V.view.reading;
					b.classList.toggle('on', on);
					b.setAttribute('aria-checked', on ? 'true' : 'false');
				}
				auto.hidden = !V.auto;
				const vb = listCol.querySelector('.ml-view-btn');
				if (vb) { vb.classList.add('on'); vb.setAttribute('aria-expanded', 'true'); }
			}
			V.pop = { close, sync };
			sync();
			const first = tiles.querySelector('.vw-lay.on') || tiles.firstChild;
			if (first) first.focus();
		}

		/** The column heads of the list in one line (reading pane below). */
		function lineHead() {
			return el('div', { class: 'ml-cols', 'aria-hidden': 'true' }, [
				el('span', { class: 'ml-cols-u' }),
				el('span', { class: 'ml-cols-av' }),
				el('span', { class: 'ml-line-from', text: t('mail.view.colFrom') }),
				el('span', { class: 'ml-line-tx', text: t('mail.view.colSubject') }),
				el('span', { class: 'ml-line-ic' }),
				el('span', { class: 'ml-line-time', text: t('mail.view.colDate') }),
			]);
		}

		/** A row in one line: picture, sender, subject – preview, symbols, time (the quick buttons on hover). */
		function lineCells(m, { unread, pick, acts, now }) {
			return [
				unread,
				pick,
				el('span', { class: 'ml-line-from' }, [rowText('ml-row-from', MS.senderName(m.from, t)), m.threadCount > 1 && S.me && S.me.settings.threads ? el('span', { class: 'ml-row-n', text: String(m.threadCount) }) : null]),
				el('span', { class: 'ml-line-tx' }, [
					m.invite ? el('span', { class: `ml-row-inv is-${m.invite}`, text: t(`mail.cal.label.${m.invite}`) }) : null,
					el('b', {}, [rowText('', m.subject || t('mail.noSubject'))]),
					m.hit || m.snippet ? rowText('ml-line-snip', ` – ${m.hit || m.snippet}`) : null,
				]),
				el('span', { class: 'ml-line-ic' }, [
					m.flagged ? el('span', { class: 'ml-row-flag', title: t('mail.act.flagged') }, [icon('flag', 13)]) : null,
					m.hasAttachments ? el('span', { class: 'ml-row-ic', title: t('mail.hasAttachments') }, [icon('clip', 13)]) : null,
					m.savedToDrive ? el('span', { class: 'ml-row-ic', title: t('mail.drive.saved') }, [icon('cloud', 13)]) : null,
				]),
				el('span', { class: 'ml-line-time ml-row-time', text: MS.timeLabel(m.date, now, lang(), t) }),
				acts,
			];
		}

		// ── Availability ─────────────────────────────────

		function setStatus(st) {
			S.status = st || null;
			if (o.onStatus) o.onStatus(st);
			const avail = st && st.state === 'available';
			gate.hidden = avail;
			page.hidden = !avail;
			if (!avail) {
				clear(gate);
				const key = !st || st.state === 'unknown' ? 'mail.gate.loading' : st.state === 'error' ? 'mail.gate.offline' : 'mail.gate.unavailable';
				gate.append(el('div', { class: 'ml-gate-ic' }, [icon(st && st.state === 'error' ? 'offline' : 'mail', 28)]), el('p', { class: 'ml-p', text: t(key) }));
				if (st && st.state === 'error') gate.append(el('button', { type: 'button', class: 'btn btn-sec', text: t('mail.retry'), on: { click: () => call(api.check()).then(setStatus) } }));
			} else if (S.shown && !S.loaded) {
				loadAll();
			}
		}

		api.onState && api.onState((st) => setStatus(st));
		call(api.status()).then((st) => setStatus(st && st.state ? st : null));

		// ── Loading ──────────────────────────────────────

		const features = () => (S.me && S.me.features) || ['mail'];
		const has = (f) => features().includes(f);

		async function loadMe() {
			const r = await call(api.me());
			if (r && r.ok) {
				S.me = r;
				if (o.onUnread) o.onUnread(r.unread ? r.unread.all : 0);
			}
			return r;
		}

		async function loadFolders() {
			const r = await call(api.folders());
			if (r && r.ok) S.folders = r;
		}

		async function loadOutbox() {
			const r = await call(api.outbox());
			if (r && r.ok) S.outbox = r.items;
			renderMenu();
			if (S.view.kind === 'outbox') renderOutbox();
		}

		async function loadFiling() {
			if (!has('drive')) { S.filing = []; return; }
			const r = await call(api.filing());
			if (r && r.ok) S.filing = r.items;
			renderMenu();
			if (S.view.kind === 'filing') renderFiling();
		}

		/** The first load; a push target or a link from another page that comes meanwhile waits for it (open()). */
		function loadAll() {
			S.loaded = true;
			S.loadingAll = loadAllNow().finally(() => { S.loadingAll = null; });
			return S.loadingAll;
		}

		async function loadAllNow() {
			await loadMe();
			await loadFolders();
			renderMenu();
			await loadList();
			loadOutbox();
			loadFiling();
		}

		/** What the changes under way have done already: an answer from before may still have it. After „Rückgängig“ it counts again. */
		const goneNow = () => new Set([...S.runs.values()].filter((x) => x.leaves && isHere(x.from)).flatMap((x) => [...x.gone]));
		/** The list on show as a change remembers where it started: mails leave that one (and the hits of a search), not the folder they go to. */
		const viewKey = () => JSON.stringify([S.view.kind, S.view.box, S.view.folderId]);
		const isHere = (from) => S.view.kind === 'search' || from === viewKey();

		async function loadList({ more = false, keep = false } = {}) {
			const seq = ++S.listSeq;
			const v = S.view;
			if (v.kind === 'filing') { renderFiling(); return; }
			if (v.kind === 'outbox') { renderOutbox(); return; }
			if (v.kind === 'search' && has('searchLive')) {
				const same = find.state.on && find.state.q === v.q && (find.state.filter.box || 'all') === (v.box || 'all');
				if (!same) { searchIn.value = v.q; find.enter(v.q, findFilter()); } else if (more) find.more(); else if (keep) find.refresh(); else find.retry();
				return;
			}
			S.loading = true;
			if (!more && !keep) { S.items = []; S.next = null; S.listError = null; S.resetScroll = true; S.seenIds = new Set(); S.newAbove = []; S.sel = null; }
			renderList();
			let r;
			if (v.kind === 'search') {
				r = await call(api.search({ q: v.q, box: v.box && v.box !== 'all' ? v.box : undefined, cursor: more ? S.next : undefined }));
			} else {
				const q = MS.listQuery(v, S.folders, S.tab, S.filter);
				if (more && S.next) q.before = S.next;
				r = await call(api.list(q));
			}
			if (seq !== S.listSeq) return;
			S.loading = false;
			if (r && r.ok) {
				// the answer may be from before a change under way had done them
				const gone = goneNow();
				const got = gone.size ? r.items.filter((m) => !gone.has(m.id)) : r.items;
				S.items = more ? MS.mergeItems(S.items, got) : got;
				if (keep && !more) S.sel = MB.prune(S.sel, S.items);
				S.next = r.next || null;
				if (r.counts) S.counts = r.counts;
				S.offline = !!r.offline;
				S.remote = !!r.remote;
				S.listError = null;
			} else {
				S.listError = errText(r);
			}
			renderList();
		}

		let reloadTimer = null;
		function reloadSoon() {
			clearTimeout(reloadTimer);
			reloadTimer = setTimeout(async () => {
				if (!S.shown) return;
				await loadMe();
				await loadFolders();
				renderMenu();
				if (S.view.kind === 'box' || S.view.kind === 'search') loadList({ keep: true });
			}, LIST_RELOAD_MS);
		}

		api.onChanged && api.onChanged((c) => {
			if (!S.loaded) return;
			// Mail 1.1.2: the body, an attachment or an embedded picture of the open mail has come
			const R = S.read;
			if (c && R && R.message && !R.loading) {
				if (R.message.bodyMissing && MS.bringsBody(c, R.message)) refreshBody(R.message.id);
				if (c.messageId === R.message.id && c.attachmentId) {
					const w = R.atts && R.atts.get(c.attachmentId);
					if (w && !w.inFlight) w.run();
					if (R.pics && R.pics.waiting.has(c.attachmentId)) reloadPictures(R);
					// Mail 1.8 'scan': the virus scan of the attachment changed → its state again
					if (!w && has('scan')) refreshScan(R.message.id);
				}
			}
			// Mail 1.8 'scan': the virus scan of an attachment of the draft open in the editor changed
			if (c && c.draftId && S.compose && S.compose.draftId === c.draftId) refreshDraftScan(c.draftId);
			const v = S.view;
			if (!c || !c.accountId || v.kind !== 'box' || v.box === 'all' || v.box === c.accountId) reloadSoon();
			else loadMe().then(renderMenu);
		});
		api.onOutbox && api.onOutbox(() => { if (S.loaded) loadOutbox(); });

		// ── Menu (left) ──────────────────────────────────

		function menuItem({ label, ic, color, count, on, onClick, sub = false, depth = 0, warn = false, title = null, below = 0, role = null }) {
			const b = el('button', { type: 'button', class: `ml-it${on ? ' on' : ''}${sub ? ' sub' : ''}`, 'aria-current': on ? 'page' : null, title: title || label, on: { click: onClick } }, [
				color ? dot(color) : (ic ? icon(ic, 16) : null),
				// a folder shows its icon only in the narrow folder bar ("Ansicht")
				sub && !ic && !color ? el('span', { class: 'ml-it-nic', 'aria-hidden': 'true' }, [icon(ROLE_ICON[role] || 'folder', 16)]) : null,
				el('span', { class: 'ml-it-tx', text: label }),
				warn ? el('span', { class: 'ml-it-warn', title: t('mail.accountProblem') }, [icon('alert', 14)]) : null,
				count ? el('span', { class: `ml-n${on ? ' on' : ''}`, text: count > 999 ? '999+' : String(count) }) : null,
				// a closed parent: the unread mail below it, quietly
				below ? el('span', { class: 'ml-n ml-n-below', title: t('mail.folderBelow', { count: below }), text: `${count ? '+' : ''}${below > 999 ? '999+' : below}` }) : null,
			]);
			if (depth) b.style.paddingLeft = `${50 + depth * 14}px`;
			return b;
		}

		/** An account in the menu: its picture or mark, the name and below the address (like the Outlook app). */
		function accountItem(a, { count, on, onClick }) {
			const warn = a.state === 'auth_failed' || a.state === 'unreachable';
			const sub = MS.accountSub(a);
			return el('button', { type: 'button', class: `ml-it ml-it-acc${on ? ' on' : ''}`, 'aria-current': on ? 'page' : null, title: `${a.name} · ${a.email}`, on: { click: onClick } }, [
				avatarEl(a, 30),
				el('span', { class: 'ml-it-tx' }, [el('span', { class: 'ml-it-name', text: a.name }), sub ? el('span', { class: 'ml-it-mail', text: sub }) : null]),
				warn ? el('span', { class: 'ml-it-warn', title: t('mail.accountProblem') }, [icon('alert', 14)]) : null,
				count ? el('span', { class: `ml-n${on ? ' on' : ''}`, text: count > 999 ? '999+' : String(count) }) : null,
			]);
		}

		function renderMenu() {
			clear(side);
			const v = S.view;
			const me = S.me || { accounts: [], unread: { all: 0, byAccount: {} } };
			const area = areaView();
			if (area) {
				// Kalender / Kontakte: back to the inboxes at the top, then the area's own menu
				side.append(el('h2', { class: 'ml-side-h', text: t(S.area === 'calendar' ? 'mail.cal.title' : 'mail.con.title') }));
				side.append(menuItem({ label: t('mail.inboxes'), ic: 'inbox', count: me.unread.all, onClick: () => setArea('mail') }));
				area.renderSide(side);
				side.append(menuFoot());
				return;
			}
			side.append(el('h2', { class: 'ml-side-h', text: t('mail.title') }));
			side.append(menuItem({ label: t('mail.allInboxes'), ic: 'inbox', count: me.unread.all, on: v.kind === 'box' && v.box === 'all', onClick: () => go({ kind: 'box', box: 'all', folderId: null }) }));
			if (has('drive')) side.append(menuItem({ label: t('mail.filing.title'), ic: 'cloud', count: S.filing.length, on: v.kind === 'filing', onClick: () => go({ kind: 'filing' }) }));
			if (S.outbox.length) side.append(menuItem({ label: t('mail.outbox.title'), ic: 'send', count: S.outbox.length, on: v.kind === 'outbox', onClick: () => go({ kind: 'outbox' }) }));
			if (me.accounts.length) side.append(el('div', { class: 'ml-lab', text: t('mail.accountsLabel') }));
			for (const a of me.accounts) {
				// a tap on the account (name / address) opens its inbox, its folders open with it; the arrow only opens or
				// closes the folders (the inbox is the tree's first entry)
				const open = MS.foldOpen(S.folds, a.id, v);
				const fold = () => { MS.toggleFold(S.folds, a.id, S.view); renderMenu(); };
				const item = accountItem(a, { count: (me.unread.byAccount || {})[String(a.id)] || 0, on: !open && v.kind === 'box' && v.box === a.id, onClick: () => go(MS.accountInbox(S.folds, a.id)) });
				const foldKey = open ? 'mail.folderClose' : 'mail.folderOpen';
				const row = el('div', { class: 'ml-acc' }, [
					item,
					el('button', { type: 'button', class: `ml-fold${open ? ' open' : ''}`, 'aria-expanded': open ? 'true' : 'false', 'aria-label': t(foldKey, { name: a.name }), title: t(foldKey, { name: a.name }), on: { click: fold } }, [icon('chevDown', 14)]),
				]);
				side.append(row);
				if (open) {
					const acc = ((S.folders && S.folders.accounts) || []).find((x) => x.accountId === a.id);
					const tree = MS.folderTree(acc ? acc.folders : []);
					const inboxOn = v.kind === 'box' && v.box === a.id && !v.folderId;
					const current = v.kind === 'box' && v.box === a.id ? v.folderId : null;
					if (!tree.some(({ folder }) => folder.role === 'inbox')) {
						side.append(menuItem({ label: t('mail.role.inbox'), sub: true, depth: 0, role: 'inbox', on: inboxOn, onClick: () => go({ kind: 'box', box: a.id, folderId: null }) }));
					}
					// the folders as a tree: the arrow of a parent opens or closes its children, the name opens the folder
					for (const r of MS.folderRows(tree, S.ffolds, current)) {
						const { folder } = r;
						const inbox = folder.role === 'inbox';
						const label = MS.folderName(folder, t);
						const item = menuItem({
							label, sub: true, depth: r.indent, role: folder.role, count: folder.role === 'sent' || folder.role === 'trash' ? 0 : folder.unread, below: r.unreadBelow,
							on: inbox ? inboxOn : v.kind === 'box' && v.folderId === folder.id,
							onClick: () => go({ kind: 'box', box: a.id, folderId: inbox ? null : folder.id }),
						});
						const frow = el('div', { class: 'ml-frow', 'data-folder': String(folder.id) }, [item]);
						dropTarget(frow, { id: folder.id, accountId: a.id, name: label });
						if (r.hasKids) {
							const key = r.open ? 'mail.folderClose' : 'mail.folderOpen';
							const arrow = el('button', {
								type: 'button', class: `ml-ffold${r.open ? ' open' : ''}`, 'aria-expanded': r.open ? 'true' : 'false', 'aria-label': t(key, { name: label }), title: t(key, { name: label }),
								on: { click: () => { MS.toggleFolder(tree, S.ffolds, folder.id, current); saveFolderFolds(); renderMenu(); } },
							}, [icon('chevDown', 14)]);
							arrow.style.left = `${26 + r.indent * 14}px`;
							frow.append(arrow);
						}
						side.append(frow);
					}
				}
			}
			side.append(menuFoot());
		}

		/**
		 * The menu's foot (mockup "MenueNeu"): the storage used, then "Einstellungen" on the left and "Kontakte" /
		 * "Kalender" on the right (only with their feature); the area shown is marked.
		 */
		function menuFoot() {
			const foot = el('div', { class: 'ml-side-foot' });
			const q = S.me ? MS.quotaView(S.me.limits, lang(), t) : null;
			if (q) {
				const bar = el('div', { class: 'ml-quota-bar' }, [el('span')]);
				bar.firstChild.style.width = `${q.pct}%`;
				if (q.pct >= 90) bar.classList.add('is-full');
				foot.append(el('div', { class: 'ml-quota', title: q.text }, [el('span', { class: 'ml-quota-tx', text: q.text }), bar]));
			}
			const areaBtn = (id, ic, key) => el('button', {
				type: 'button', class: `ml-ib ml-foot-ib ml-foot-${id}${S.area === id ? ' on' : ''}`, title: t(key), 'aria-label': t(key), 'aria-pressed': S.area === id ? 'true' : 'false',
				on: { click: () => setArea(S.area === id ? 'mail' : id) },
			}, [icon(ic, 20)]);
			foot.append(el('div', { class: 'ml-foot-row' }, [
				el('button', { type: 'button', class: 'ml-ib ml-foot-ib ml-foot-settings', title: t('mail.settings.title'), 'aria-label': t('mail.settings.title'), on: { click: () => openSettings() } }, [icon('gear', 20)]),
				el('span', { class: 'ml-grow' }),
				has('contacts') && contacts ? areaBtn('contacts', 'person', 'mail.con.title') : null,
				has('calendar') && calendar ? areaBtn('calendar', 'calendar', 'mail.cal.title') : null,
			]));
			return foot;
		}

		// ── Areas (Phase 2): Mail, Kalender, Kontakte ────

		function areaView() {
			if (S.area === 'calendar' && calendar && has('calendar')) return calendar;
			if (S.area === 'contacts' && contacts && has('contacts')) return contacts;
			return null;
		}

		/** Switches the area: Kalender / Kontakte take the place of the list and the reading pane. */
		function setArea(area) {
			const want = area === 'calendar' || area === 'contacts' ? area : 'mail';
			if (S.area === want && (want === 'mail' || !mainCol.hidden)) { renderMenu(); return; }
			if (S.compose && S.compose.dirty) saveDraft({ quiet: true }).catch(() => {});
			const before = areaView();
			if (before) before.hide();
			S.area = want;
			const view = areaView();
			if (!view) S.area = 'mail';
			page.classList.toggle('is-area', !!view);
			listCol.hidden = !!view;
			pane.hidden = !!view;
			mainCol.hidden = !view;
			clear(mainCol);
			renderMenu();
			if (view) view.show(mainCol);
			else { renderList(); renderPane(); }
		}

		function go(view) {
			if (view.kind !== 'search') endSearch();
			S.view = view;
			// the folder shown is never hidden in the menu: the folders above it open
			if (view.kind === 'box' && view.folderId && view.box !== 'all') {
				const acc = ((S.folders && S.folders.accounts) || []).find((x) => x.accountId === view.box);
				if (MS.revealFolder(MS.folderTree(acc ? acc.folders : []), S.ffolds, view.folderId)) saveFolderFolds();
			}
			if (view.kind === 'box') { S.lastBox = view; S.tab = 'relevant'; }
			S.sel = null;
			if (view.kind === 'filing' || view.kind === 'outbox') { S.selectedId = null; if (S.pane === 'read') S.pane = 'empty'; }
			page.classList.toggle('is-wide', view.kind === 'filing' || view.kind === 'outbox');
			renderMenu();
			if (view.kind === 'filing') { loadFiling(); renderFiling(); renderPane(); return; }
			if (view.kind === 'outbox') { loadOutbox(); renderOutbox(); renderPane(); return; }
			loadList();
			renderPane();
		}

		// ── List (middle) ────────────────────────────────

		const searchIn = el('input', { type: 'search', class: 'ml-search-in', placeholder: t('mail.search.placeholder'), 'aria-label': t('mail.search.placeholder'), maxlength: '200', spellcheck: 'false' });
		// the head of the list and the field in it stay for good: the list is drawn anew around them while the person types
		const headEl = el('div', { class: 'ml-head' });
		const searchRow = el('div', { class: 'ml-search-row' }, [el('label', { class: 'ml-search' }, [icon('search', 15), searchIn])]);

		// ── Live search (feature `searchLive`): what the field holds is looked for while typing (mail-find.js) ──

		const FIND_SID = `w${Math.random().toString(36).slice(2, 12)}`;
		let back = null;       // the list before the search { view, tab, filter, items, next, counts, offline, selectedId, sel, seenIds, scroll }
		let findShown = null;  // the words and filters whose hits the list shows
		// said to screen readers: how many hits, and what the search is doing
		const findSay = el('div', { class: 'sr-only', role: 'status', 'aria-live': 'polite' });
		page.append(findSay);

		function findFilter() {
			const box = S.view.kind === 'search' ? S.view.box : S.lastBox.box;
			return { box: box && box !== 'all' ? box : undefined, unread: S.filter.unread || undefined, flagged: S.filter.flagged || undefined, attachments: S.filter.attachments || undefined };
		}

		// „Mit KI“ (feature `aiSearch`): { q, filters, recipients, relaxed: the sender words left out | null, edit: chip id | null }
		let ki = null;
		let kiBusy = null;      // the sentence on its way
		let kiNote = null;      // why there are no filters (a text key)
		const kiKnown = new Map(); // day + sentence → answer: the same sentence costs once (this session)
		const kiBtn = el('button', { type: 'button', class: 'ml-ki-go', hidden: true, on: { mousedown: (e) => e.preventDefault(), click: (e) => { e.preventDefault(); askKi(); } } }, [icon('spark', 13), el('span')]);
		searchRow.firstChild.append(kiBtn);

		function kiButton() {
			kiBtn.hidden = !has('aiSearch') || [...searchIn.value.trim()].length < 3;
			kiBtn.lastChild.textContent = t('mail.search.ki.go');
			kiBtn.title = t('mail.search.ki.goHint');
			kiBtn.disabled = !!kiBusy;
		}

		const kiReason = (r) => {
			if (r && r.code === 'ai_unavailable' && r.detail && r.detail.reason === 'budget') return 'mail.search.ki.budget';
			if (r && r.code === 'rate_limited') return 'mail.search.ki.hour';
			if (r && r.code === 'nothing_understood') return 'mail.search.ki.nothing';
			return 'mail.search.ki.down';
		};

		/** The sentence in the field → filters: only on the button or Strg+Enter, never while typing. */
		async function askKi() {
			const q = searchIn.value.trim();
			if (!has('aiSearch') || kiBusy || [...q].length < 3) return;
			if (S.view.kind !== 'search') typed();
			const d = new Date();
			const key = `${d.getFullYear()}-${d.getMonth()}-${d.getDate()} ${q}`;
			kiNote = null;
			let r = kiKnown.get(key);
			if (!r) {
				kiBusy = q;
				kiButton();
				renderList();
				r = await call(api.understand(q));
				kiBusy = null;
				if (r && r.ok) kiKnown.set(key, r);
				kiButton();
			}
			// typed on, or gone from the search meanwhile: the answer belongs to another sentence
			if (S.view.kind !== 'search' || searchIn.value.trim() !== q) { renderList(); return; }
			if (!r || !r.ok) { kiNote = kiReason(r); renderList(); return; }
			// the filter buttons pressed before count too; from now on all of them are chips
			let filters = MA.copy(r.filters);
			for (const k of ['unread', 'flagged', 'attachments']) if (S.filter[k]) filters = MA.change(filters, k, true);
			ki = { q, filters, recipients: r.recipients, relaxed: null, edit: null };
			runKi();
			searchIn.focus();
		}

		const kiFilter = () => ({ box: findFilter().box, ...MA.query(ki.filters) });
		function runKi() { find.chosen(ki.q, kiFilter()); }

		function kiChange(id, value) {
			ki.filters = MA.change(ki.filters, id, value);
			ki.edit = null;
			if (MA.empty(ki.filters)) { endKi(); return; }
			runKi();
		}

		/** „Zurücksetzen“: the words as they stand are looked for. */
		function endKi() {
			ki = null;
			kiNote = null;
			find.chosen(searchIn.value, findFilter());
		}

		const find = MF.create({
			ask: (q) => call(api.search({ ...q, sid: FIND_SID })).then((r) => r || { ok: false, code: 'failed' }),
			draw: (st) => {
				if (!st.on || S.view.kind !== 'search') return;
				S.view.q = st.q;
				const key = JSON.stringify([st.q, st.filter]);
				// other words: the question belonged to the hits of before (one that is open stays until it is left)
				if (ask && findShown !== key) { if (S.pane === 'ask') ask.stale = true; else ask = null; }
				if (st.settled && findShown !== key) { findShown = key; S.resetScroll = true; S.seenIds = new Set(); S.newAbove = []; S.sel = null; }
				const gone = goneNow();
				S.items = gone.size ? st.items.filter((m) => !gone.has(m.id)) : st.items;
				S.next = st.next;
				S.loading = !!st.busy;
				S.listError = null;
				S.offline = false;
				S.sel = MB.prune(S.sel, S.items);
				// the sender was a guess of the AI: nothing found → once more without it, and the card says so
				if (ki && st.done && !st.items.length && !st.error && !ki.relaxed && MA.relaxed(ki.filters)) {
					ki.relaxed = ki.filters.from;
					ki.filters = MA.relaxed(ki.filters);
					runKi();
					return;
				}
				renderList();
				const say = st.settled && st.busy !== 'own' ? [findCount(st), findNote(st)].filter(Boolean).join('. ') : '';
				if (say && findSay.textContent !== say) findSay.textContent = say;
			},
		});

		// no answer is not „0 hits“
		const findCount = (st) => (st.error && !st.items.length ? '' : st.settled ? t('mail.search.hits', { count: `${st.items.length}${st.next ? '+' : ''}` }) : t('mail.search.going'));

		/** What the search is doing or could not do, in words — or null. */
		function findNote(st) {
			if (st.error) return t(find.offline() ? 'mail.search.offline' : st.error === 'rate_limited' || st.error === 'busy' ? 'mail.search.limited' : 'mail.search.failed');
			if (st.slow) return t('mail.search.slow');
			if (st.busy === 'text') return t('mail.search.text');
			if (st.busy === 'far') return t('mail.search.far');
			if (st.far === 'partial') return t('mail.search.partial');
			if (st.far === 'limited') return t('mail.search.farLimited');
			if (st.far === 'done') return t('mail.search.farDone');
			return null;
		}

		/** The field changed (or Enter: `now`): its words are looked for; too short: the list of before is back. */
		function typed(now = false) {
			const was = S.view.kind === 'search';
			// other words: the filters of the sentence are over
			ki = null;
			kiNote = null;
			kiButton();
			const rows = listCol.querySelector('.ml-rows');
			const before = S.view.kind === 'box'
				? { view: S.view, tab: S.tab, filter: { ...S.filter }, items: S.items, next: S.next, counts: S.counts, offline: S.offline, selectedId: S.selectedId, sel: S.sel, seenIds: S.seenIds, scroll: rows ? rows.scrollTop : 0 } : null;
			const view = was ? S.view : { kind: 'search', q: searchIn.value.trim(), box: S.lastBox.box };
			S.view = view;
			const on = now ? find.enter(searchIn.value, findFilter()) : find.type(searchIn.value, findFilter());
			if (on) {
				if (was) return;
				back = before;
				// a list still on its way is not shown any more
				S.listSeq++;
				S.sel = null;
				page.classList.remove('is-wide');
				renderMenu();
				renderList();
			} else if (was) leaveSearch();
			else S.view = before ? before.view : S.view;
		}

		/** Esc, the field emptied: the list as it was — its rows, ticks, filters and where it was scrolled to. */
		function leaveSearch() {
			const b = back;
			endSearch();
			if (!b) { go(S.lastBox); return; }
			const opened = S.selectedId !== b.selectedId;
			Object.assign(S, { view: b.view, tab: b.tab, filter: b.filter, items: b.items, next: b.next, counts: b.counts, offline: b.offline, sel: b.sel, seenIds: b.seenIds, newAbove: [], loading: false, listError: null });
			// a mail opened from the hits stays open beside the list
			if (!opened) S.selectedId = b.selectedId;
			S.shownIds = S.items.map((m) => m.id);
			S.listSel = S.selectedId;
			renderMenu();
			renderList();
			const rows = listCol.querySelector('.ml-rows');
			if (rows) rows.scrollTop = b.scroll;
			// what changed meanwhile comes in quietly
			loadList({ keep: true });
		}

		function endSearch() {
			find.end();
			back = null;
			findShown = null;
			findSay.textContent = '';
			searchIn.value = '';
			ki = null;
			kiNote = null;
			kiButton();
			endAsk();
		}

		/** An account or a filter in the search: the same words anew. */
		function refind() { if (S.view.kind === 'search') find.filter(ki ? kiFilter() : findFilter()); }

		const listText = (l) => l.join(', ');
		const dayText = (d) => { const [y, m, dd] = d.split('-').map(Number); return new Date(y, m - 1, dd).toLocaleDateString(lang() === 'en' ? 'en-GB' : 'de-DE', { day: 'numeric', month: 'long', year: 'numeric' }); };
		const dayOf = (ms) => { const d = new Date(ms); return `${d.getFullYear()}-${d.getMonth() + 1}-${d.getDate()}`; };
		function timeText(v) {
			if (v.after && v.before) return v.after === v.before ? dayText(v.after) : t('mail.search.ki.timeBoth', { after: dayText(v.after), before: dayText(v.before) });
			return v.after ? t('mail.search.ki.timeAfter', { day: dayText(v.after) }) : t('mail.search.ki.timeBefore', { day: dayText(v.before) });
		}
		/** The receivers by name; the one at home and one without a name in words — nobody is left out. */
		const kiNames = (w) => w.names.map((n) => n || t(n === null ? 'mail.search.ki.home' : 'mail.search.ki.other')).join(t('mail.search.ki.or'));

		function kiWho() {
			const w = MA.who(ki.recipients);
			if (w.kind === 'home') return t('mail.search.ki.onlyHome');
			if (w.kind === 'unknown') return t('mail.search.ki.only');
			return t('mail.search.ki.onlyNamed', { who: kiNames(w) });
		}

		/** The card below the field: the filters as chips, who got the sentence; or that the AI works, or why it could not. */
		function kiCard() {
			if (kiBusy && kiBusy === searchIn.value.trim()) return el('div', { class: 'ml-find is-busy ml-ki-busy', role: 'status' }, [el('span', { class: 'ml-grow', text: t('mail.search.ki.working') })]);
			if (kiNote) return el('div', { class: 'ml-banner is-info ml-ki-note', role: 'status' }, [icon('alert', 15), el('span', { class: 'ml-grow', text: t(kiNote) })]);
			if (!ki) return null;
			const box = el('div', { class: 'ml-ki-chips' });
			for (const c of MA.chips(ki.filters)) {
				const label = { words: 'mail.search.ki.words', from: 'mail.search.ki.from', time: 'mail.search.ki.time' }[c.kind];
				const text = c.kind === 'time' ? timeText(c.value) : label ? upright(listText(c.value)) : t(`mail.filter.${c.kind}`);
				const open = () => { ki.edit = ki.edit === c.id ? null : c.id; renderList(); focusEdit(); };
				// Entf on a chip takes the chip away, never a mail
				const gone = (e) => { if (e.key !== 'Delete' || e.repeat) return; e.preventDefault(); e.stopPropagation(); kiChange(c.id); searchIn.focus(); };
				box.append(el('span', { class: `ml-ki-chip${ki.edit === c.id ? ' on' : ''}`, on: { keydown: gone } }, [
					label ? el('button', { type: 'button', class: 'ml-ki-val', title: t('mail.search.ki.change'), 'aria-expanded': ki.edit === c.id ? 'true' : 'false', on: { click: open } }, [el('span', { class: 'ml-ki-kind', text: t(label) }), el('span', { text })])
						: el('span', { class: 'ml-ki-val', text }),
					el('button', { type: 'button', class: 'ml-ki-x', title: t('mail.search.ki.remove', { what: text }), 'aria-label': t('mail.search.ki.remove', { what: text }), on: { click: () => kiChange(c.id) } }, [icon('close', 12)]),
				]));
			}
			const more = MA.missing(ki.filters);
			if (more.length) {
				box.append(el('button', { type: 'button', class: 'ml-ki-add', 'aria-haspopup': 'menu', text: t('mail.search.ki.add'), on: { click: (e) => {
					const r = e.currentTarget.getBoundingClientRect();
					popMenu(r.left, r.bottom + 4, more.map((k) => [{ words: 'mail.search.ki.words', from: 'mail.search.ki.from', time: 'mail.search.ki.time' }[k] || `mail.filter.${k}`, { words: 'search', from: 'person', time: 'clock', attachments: 'clip', unread: 'mail', flagged: 'flag' }[k], () => {
						if (!ki) return;
						if (k === 'words' || k === 'from' || k === 'time') { ki.edit = k === 'words' ? 'words:new' : k; renderList(); focusEdit(); } else kiChange(k, true);
					}]));
				} } }));
			}
			return el('div', { class: 'ml-ki-card', role: 'group', 'aria-label': t('mail.search.ki.title') }, [
				el('div', { class: 'ml-ki-h' }, [icon('spark', 14), el('span', { class: 'ml-grow', text: t('mail.search.ki.title') }), el('button', { type: 'button', class: 'ml-ki-reset', text: t('mail.search.ki.reset'), on: { click: () => { endKi(); searchIn.focus(); } } })]),
				box,
				ki.edit ? kiEdit(ki.edit) : null,
				ki.relaxed ? el('p', { class: 'ml-note', text: t('mail.search.ki.relaxed', { from: upright(listText(ki.relaxed)) }) }) : null,
				el('p', { class: 'ml-note', text: kiWho() }),
			]);
		}

		function focusEdit() { const i = listCol.querySelector('.ml-ki-edit input'); if (i) { i.focus(); if (i.type === 'text') i.select(); } }

		// ── „Antwort aus den Treffern“: a question, answered by the AI from mails the person ticks ──

		// { question, picks: [{ m, on, ok }], state: 'form' | 'busy' | 'done', note: text key | null, result, seq }
		let ask = null;
		let askSeq = 0;
		const ASK_SHOWN = 10;
		const askMax = () => (has('aiSearch') && S.me && S.me.aiSearch ? S.me.aiSearch.answerMax : 0);
		const receivers = () => (S.me && S.me.aiSearch ? S.me.aiSearch.recipients : null);

		/** The button above the hits: a new question, or back to the one that is there. */
		function askButton() {
			if (!askMax() || !find.state.settled || find.state.error || !S.items.length) return null;
			return el('div', { class: 'ml-ask-row' }, [el('button', { type: 'button', class: 'btn btn-sec btn-sm ml-ask-go', on: { click: () => openAsk() } }, [icon('spark', 14), el('span', { text: t(ask && !ask.stale && ask.state !== 'form' ? 'mail.search.ask.back' : 'mail.search.ask.open') })])]);
		}

		async function openAsk() {
			if (S.compose && S.pane === 'compose' && !(await leaveCompose())) return;
			// the words have changed since: a question about the hits of now
			if (ask && ask.stale) ask = null;
			if (!ask) {
				const allowed = new Set(S.me.aiSearch.accounts);
				let n = 0;
				// the first hits, without advertising and newsletters (Sonstige); nothing of an account the AI may not read
				const picks = S.items.slice(0, ASK_SHOWN).map((m) => { const ok = allowed.has(m.accountId); const on = ok && m.tab !== 'other' && n < askMax(); if (on) n++; return { m, ok, on }; });
				const q = searchIn.value.trim();
				ask = { question: q.includes('?') ? q.slice(0, 300) : '', picks, state: 'form', note: null, result: null, seq: 0 };
			}
			S.pane = 'ask';
			renderPane();
			const input = pane.querySelector('.ml-ask-in');
			if (input) input.focus();
		}

		function endAsk() {
			ask = null;
			if (S.pane === 'ask') { S.pane = S.read ? 'read' : 'empty'; renderPane(); }
		}

		const askReason = (r) => {
			const d = (r && r.detail) || {};
			if (r && r.code === 'recipients_changed') return 'mail.search.ask.changed';
			if (r && r.code === 'ai_unavailable' && d.reason === 'budget') return 'mail.search.ask.budget';
			if (r && r.code === 'rate_limited') return 'mail.search.ask.hour';
			if (r && r.code === 'busy') return 'mail.search.ask.busy';
			if (r && r.code === 'ai_off') return 'mail.search.ask.off';
			if (r && r.code === 'not_found') return 'mail.search.ask.gone';
			if (r && r.code === 'unreachable') return 'mail.search.ask.noText';
			return 'mail.search.ask.down';
		};

		/** Sends the ticked mails — only from the button that says so, with the receivers shown above it. */
		async function sendAsk() {
			const A = ask;
			const picks = A.picks.filter((p) => p.on);
			if (A.state !== 'form' || !picks.length || [...A.question.trim()].length < 3) return;
			const seq = A.seq = ++askSeq;
			Object.assign(A, { state: 'busy', note: null, result: null, sent: picks.map((p) => p.m) });
			renderPane();
			const r = await call(api.answerFromMails({ question: A.question.trim(), ids: picks.map((p) => p.m.id), to: A.to }));
			if (ask !== A || A.seq !== seq) return;
			if (r && r.ok) Object.assign(A, { state: 'done', result: r });
			else {
				Object.assign(A, { state: 'form', note: askReason(r) });
				// another provider, a switch turned: what the form says must be true again
				if (r && (r.code === 'recipients_changed' || r.code === 'ai_off')) await loadMe();
				if (ask !== A) return;
				if (!askMax()) { endAsk(); renderList(); return; }
				const allowed = new Set(S.me.aiSearch.accounts);
				for (const p of A.picks) { p.ok = allowed.has(p.m.accountId); p.on = p.on && p.ok; }
			}
			if (S.pane === 'ask') renderPane();
			renderList();
		}

		const mailsN = (n, key) => t(`${key}.${n === 1 ? 'one' : 'other'}`, { count: n });

		function renderAsk() {
			const A = ask;
			// what stands on the page is what sendAsk tells the server: another receiver gets nothing
			A.to = receivers();
			const w = MA.who(A.to);
			const who = w.kind === 'named' ? kiNames(w) : '';
			const box = el('div', { class: 'ml-ask' }, [el('div', { class: 'ml-ask-head' }, [
				el('button', { type: 'button', class: 'ml-ib', title: t('mail.search.ask.close'), 'aria-label': t('mail.search.ask.close'), on: { click: () => { S.pane = S.read ? 'read' : 'empty'; renderPane(); searchIn.focus(); } } }, [icon('back', 18)]),
				el('h2', { class: 'ml-read-subj', text: t('mail.search.ask.open') }),
			])]);
			pane.append(box);
			if (A.state === 'done') {
				box.append(el('div', { class: 'ml-ask-q' }, [el('p', { class: 'ml-ask-said', text: A.question }), el('button', { type: 'button', class: 'btn btn-sec', text: t('mail.search.ask.again'), on: { click: () => { A.state = 'form'; A.note = null; renderPane(); const i = pane.querySelector('.ml-ask-in'); if (i) { i.focus(); i.select(); } } } })]));
				renderAnswer(box, A);
				return;
			}
			const busy = A.state === 'busy';
			const input = el('input', { type: 'text', class: 'ml-input ml-ask-in', maxlength: '300', value: A.question, placeholder: t('mail.search.ask.placeholder'), 'aria-label': t('mail.search.ask.question'), disabled: busy || null });
			const go = el('button', { type: 'button', class: 'btn btn-pri ml-ask-send', on: { click: () => sendAsk() } });
			const count = () => A.picks.filter((p) => p.on).length;
			const list = el('div', { class: 'ml-ask-list', role: 'group', 'aria-label': t('mail.search.ask.which') });
			const follow = () => {
				const n = count();
				go.textContent = n ? mailsN(n, w.kind === 'home' ? 'mail.search.ask.goHome' : 'mail.search.ask.go') : t('mail.search.ask.goNone');
				go.disabled = busy || !n || [...A.question.trim()].length < 3;
				for (const [i, c] of [...list.querySelectorAll('.ml-ask-pick')].entries()) { const p = A.picks[i]; c.disabled = busy || !p.ok || (!p.on && n >= askMax()); }
			};
			input.addEventListener('input', () => { A.question = input.value; follow(); });
			for (const p of A.picks) {
				const c = el('input', { type: 'checkbox', class: 'ml-check ml-ask-pick' });
				c.checked = p.on;
				c.addEventListener('change', () => { p.on = c.checked; follow(); });
				list.append(el('label', { class: `ml-ask-mail${p.ok ? '' : ' is-off'}` }, [c, el('span', { class: 'ml-ask-tx' }, [el('span', { text: upright(MS.senderName(p.m.from, t)) }), el('span', { class: 'ml-sub', text: p.ok ? upright(p.m.subject) || t('mail.noSubject') : t('mail.search.ask.excluded') })]), el('span', { class: 'ml-sub', text: MS.timeLabel(p.m.date, Date.now(), lang(), t) })]));
			}
			box.append(...[
				input,
				A.note ? el('div', { class: 'ml-banner is-warn', role: 'alert' }, [icon('alert', 15), el('span', { class: 'ml-grow', text: t(A.note) })]) : null,
				el('div', { class: 'ml-card' }, [
					el('div', { class: 'ml-ask-h', text: t(w.kind === 'home' ? 'mail.search.ask.whichHome' : 'mail.search.ask.which') }),
					list,
					el('div', { class: 'ml-ask-warn' }, [icon('shield', 17), el('span', { text: w.kind === 'home' ? t('mail.search.ask.warnHome') : w.kind === 'named' ? t('mail.search.ask.warnNamed', { who }) : t('mail.search.ask.warn') })]),
					busy ? el('div', { class: 'ml-find is-busy' }, [el('span', { class: 'ml-grow', text: mailsN(count(), 'mail.search.ask.working') })]) : null,
					el('div', { class: 'ml-ask-act' }, [go]),
				]),
			].filter(Boolean));
			follow();
		}

		/** The answer: plain text, each sentence with the place in its mail; only the mails can be clicked. */
		function renderAnswer(box, A) {
			const r = A.result;
			const home = MA.who(r.recipients).kind === 'home';
			const sources = new Set((r.answer || []).map((s) => s.source));
			// A mail may bring the AI to prove a false sentence with a true quote. So each sentence has its quote, whose it is and from
			// when right below it: always in view, as a whole — never folded, cut or only on hover.
			// anyone can call themselves „Deine Bank“: the address stands beside the name
			const whose = (f) => { const name = upright(MS.senderName(f, t)); const mail = upright(f && f.email); return mail && mail !== name ? `${name} (${mail})` : name; };
			const proven = (s) => {
				const m = A.sent.find((x) => x.id === s.source);
				return el('li', { class: 'ml-ask-claim' }, [
					el('p', { class: 'ml-ai-sum', text: upright(s.text) }),
					el('button', { type: 'button', class: 'ml-ask-src', title: t('mail.search.ask.openMail'), on: { click: () => openMessage(s.source) } }, [
						el('q', { class: 'ml-ask-quote', text: upright(s.quote) }),
						el('span', { class: 'ml-sub ml-ask-by', text: m ? t('mail.search.ask.by', { name: whose(m.from), date: dayText(dayOf(m.date)) }) : '' }),
						el('span', { class: 'ml-sub ml-ask-by', text: (m && upright(m.subject)) || t('mail.noSubject') }),
					]),
				]);
			};
			box.append(el('div', { class: 'ml-card ml-ai' }, [
				el('div', { class: 'ml-ai-h' }, [icon('spark', 14), el('span', { text: t('mail.search.ask.answer') })]),
				r.answer ? el('ul', { class: 'ml-ask-claims' }, r.answer.map(proven)) : el('p', { class: 'ml-ai-sum', text: t('mail.search.ask.none') }),
				r.answer && r.dropped ? el('p', { class: 'ml-note', text: t('mail.search.ask.dropped') }) : null,
				el('p', { class: 'ml-note ml-ask-careful', text: t(r.answer ? 'mail.search.ask.careful' : 'mail.search.ask.noneHint') }),
			]));
			box.append(el('p', { class: 'ml-note', text: `${mailsN(r.sent, home ? 'mail.search.ask.sentHome' : 'mail.search.ask.sent')}${r.answer ? ` ${t('mail.search.ask.used', { count: sources.size })}` : ''}` }));
		}

		/** One chip's form: words (one of them is enough) or the two days. Enter takes it, Esc leaves it. */
		function kiEdit(id) {
			const now = MA.chips(ki.filters).find((c) => c.id === id);
			let take;
			const fields = [];
			if (id === 'time') {
				const day = (v, key) => el('label', { class: 'ml-ki-day' }, [el('span', { class: 'ml-sub', text: t(key) }), el('input', { type: 'date', class: 'ml-input', value: v || '' })]);
				fields.push(day(now && now.value.after, 'mail.search.ki.first'), day(now && now.value.before, 'mail.search.ki.last'));
				take = () => { const [a, b] = fields.map((f) => f.lastChild.value || null); kiChange(id, a || b ? { after: a, before: b } : null); };
			} else {
				fields.push(el('input', { type: 'text', class: 'ml-input', maxlength: '400', spellcheck: 'false', value: now ? listText(now.value) : '', placeholder: t('mail.search.ki.wordsHint'), 'aria-label': t(id === 'from' ? 'mail.search.ki.from' : 'mail.search.ki.words') }));
				take = () => kiChange(id, MA.parts(fields[0].value));
			}
			const leave = () => { ki.edit = null; renderList(); searchIn.focus(); };
			return el('div', { class: 'ml-ki-edit', 'data-id': id, on: { keydown: (e) => {
				if (e.key === 'Enter') { e.preventDefault(); take(); } else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); leave(); }
			} } }, [...fields, el('button', { type: 'button', class: 'btn btn-sec btn-sm', text: t('mail.search.ki.take'), on: { click: () => take() } })]);
		}

		/** A text of a row as a span; in the search with its words marked — text nodes, never HTML. */
		function rowText(cls, text) {
			if (S.view.kind !== 'search' || !has('searchLive')) return el('span', { class: cls, text });
			// a direction of its own (.ml-find-tx), without marks that turn the order around: a mail cannot rearrange the row
			const node = el('span', { class: `${cls} ml-find-tx` });
			for (const p of MF.marks(upright(text), ki ? MA.terms(ki.filters) : S.view.q)) node.append(p.hit ? el('mark', { class: 'ml-hit', text: p.text }) : document.createTextNode(p.text));
			return node;
		}

		searchIn.addEventListener('input', () => { if (has('searchLive')) typed(); });
		// Esc in the hits: back to the list (ticked mails are cleared first, onListKey)
		listCol.addEventListener('keydown', (e) => {
			if (e.key === 'Escape' && !e.defaultPrevented && e.target !== searchIn && S.view.kind === 'search' && has('searchLive') && !S.sel) {
				e.preventDefault();
				leaveSearch();
				searchIn.focus();
			}
		});
		searchIn.addEventListener('keydown', (e) => {
			if (has('searchLive')) {
				if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && has('aiSearch')) { e.preventDefault(); askKi(); } else if (e.key === 'Enter') { if (!ki) typed(true); }
				else if (e.key === 'Escape' && (searchIn.value || S.view.kind === 'search')) {
					e.preventDefault();
					searchIn.value = '';
					typed();
				} else if (e.key === 'ArrowDown' && S.items.length) {
					const rows = listCol.querySelector('.ml-rows');
					if (rows) { e.preventDefault(); rows.focus({ preventScroll: true }); }
				}
				return;
			}
			if (e.key === 'Enter') {
				const q = searchIn.value.trim();
				if (q.length >= 2) go({ kind: 'search', q, box: S.lastBox.box });
				else if (!q && S.view.kind === 'search') go(S.lastBox);
			} else if (e.key === 'Escape' && S.view.kind === 'search') {
				searchIn.value = '';
				go(S.lastBox);
			}
		});

		function renderList() {
			if (S.view.kind === 'filing') return renderFiling();
			if (S.view.kind === 'outbox') return renderOutbox();
			const oldRows = listCol.querySelector('.ml-rows');
			// the list had the keyboard (arrows, Strg+A, Esc): it keeps it when drawn again
			const hadFocus = !!(oldRows && oldRows.contains(document.activeElement));
			// a filter switched by the keyboard keeps it too
			const filterFocus = listCol.contains(document.activeElement) ? document.activeElement.dataset.filter : null;
			const reset = !oldRows || S.resetScroll;
			const keepScroll = reset ? 0 : oldRows.scrollTop;
			S.resetScroll = false;
			// new mails in front (MS.newMailsAbove): at the top the list stays there, further down the first row in
			// view keeps its place and the pill counts the new ones above
			const ids = S.items.map((m) => m.id);
			const anchor = reset ? null : firstInView(oldRows);
			const fresh = MS.newMailsAbove({ before: S.shownIds, after: ids, anchor: anchor && anchor.id, atTop: keepScroll <= MS.TOP_SLOP, seen: [...S.seenIds], pending: S.newAbove });
			S.newAbove = fresh.pending;
			S.shownIds = ids;
			for (const id of ids) S.seenIds.add(id);
			const oldEdit = listCol.querySelector('.ml-ki-edit');
			const oldEditId = oldEdit && oldEdit.dataset.id;
			const oldEditFocus = oldEdit && oldEdit.contains(document.activeElement) ? document.activeElement : null;
			for (const n of [...listCol.childNodes]) if (n !== headEl && n !== searchRow) n.remove();
			const v = S.view;
			const live = v.kind === 'search' && has('searchLive') ? find.state : null;
			const head = MS.viewTitle(v, S.me, S.folders, t);
			if (live) head.sub = findCount(live);
			for (const n of [...headEl.childNodes]) if (n !== searchRow) n.remove();
			const headKids = [
				el('div', { class: 'ml-head-tx' }, [el('h1', { class: 'ml-h', text: head.title }), el('span', { class: 'ml-sub', text: head.sub })]),
				el('button', { type: 'button', class: 'ml-ib', title: t('mail.refresh'), 'aria-label': t('mail.refresh'), on: { click: () => reloadSoon() } }, [icon('refresh', 16)]),
				el('button', { type: 'button', class: 'btn btn-pri btn-sm ml-new', on: { click: () => openCompose({}) } }, [icon('pen', 15), el('span', { text: t('mail.newMail') })]),
			];
			if (headEl.parentNode !== listCol) listCol.prepend(headEl);
			searchIn.placeholder = t('mail.search.placeholder');
			searchIn.setAttribute('aria-label', t('mail.search.placeholder'));
			// the search and "Ansicht" beside it; with the reading pane below both sit in the head's line
			while (searchRow.childNodes.length > 1) searchRow.lastChild.remove();
			searchRow.append(viewButton());
			// taken out and put in only when the layout changes: the field keeps the keyboard
			const typing = document.activeElement === searchIn;
			if (lineMode()) { if (searchRow.parentNode !== headEl) headEl.append(searchRow); searchRow.before(headKids[0]); searchRow.after(...headKids.slice(1)); }
			else { if (searchRow.parentNode !== listCol) headEl.after(searchRow); headEl.append(...headKids); }
			if (typing && document.activeElement !== searchIn) searchIn.focus();
			kiButton();
			const card = live ? kiCard() : null;
			// a form being filled in keeps its text while the list is drawn again
			const editing = card && oldEdit && card.querySelector('.ml-ki-edit');
			if (editing && ki && ki.edit === oldEditId) editing.replaceWith(oldEdit);
			if (card) listCol.append(card);
			if (oldEditFocus && oldEdit && oldEdit.isConnected) oldEditFocus.focus();
			const accounts = (S.me && S.me.accounts) || [];
			const openBox = (box) => () => { if (!live) { go({ kind: 'box', box, folderId: null }); return; } v.box = box; refind(); };
			if (((v.kind === 'box' && !v.folderId) || live) && accounts.length > 1) {
				const chips = el('div', { class: 'ml-chips', role: 'group', 'aria-label': t('mail.boxes') });
				const chip = (label, color, on, box) => el('button', { type: 'button', class: `ml-chip${on ? ' on' : ''}`, 'aria-pressed': on ? 'true' : 'false', on: { click: openBox(box) } }, [dot(color), el('span', { text: label })]);
				chips.append(chip(t('mail.all'), 'var(--text)', v.box === 'all', 'all'));
				for (const a of accounts) chips.append(chip(a.name, a.color, v.box === a.id, a.id));
				listCol.append(chips);
			}
			if (MS.isInbox(v, S.folders)) {
				const tabs = el('div', { class: 'ml-tabs', role: 'tablist' });
				const tabBtn = (id, label) => el('button', { type: 'button', role: 'tab', class: `ml-tab${S.tab === id ? ' on' : ''}`, 'aria-selected': S.tab === id ? 'true' : 'false', text: label, on: { click: () => { if (S.tab !== id) { S.tab = id; loadList(); } } } });
				tabs.append(tabBtn('relevant', t('mail.tab.relevant')), tabBtn('other', S.counts ? t('mail.tab.otherCount', { count: S.counts.other }) : t('mail.tab.other')));
				listCol.append(tabs);
			}
			// with the filters of a sentence they are chips of the card
			if (v.kind === 'box' || (live && !ki)) {
				const f = el('div', { class: 'ml-filters', role: 'group', 'aria-label': t('mail.filter.label') });
				for (const k of ['unread', 'flagged', 'attachments']) {
					// switched on: the green of the account chip and a tick, so it does not hang on the colour alone
					f.append(el('button', { type: 'button', class: `ml-filter${S.filter[k] ? ' on' : ''}`, 'data-filter': k, 'aria-pressed': S.filter[k] ? 'true' : 'false', on: { click: () => { S.filter[k] = !S.filter[k]; if (live) refind(); else loadList(); } } }, [S.filter[k] ? icon('check', 12, '3') : null, el('span', { text: t(`mail.filter.${k}`) })]));
				}
				listCol.append(f);
			}
			const problem = accounts.find((a) => a.state === 'auth_failed');
			if (problem) {
				listCol.append(el('div', { class: 'ml-banner is-err' }, [icon('alert', 15), el('span', { class: 'ml-grow', text: t('mail.authFailed', { name: problem.name }) }), el('button', { type: 'button', class: 'btn btn-sec btn-xs', text: t('mail.check'), on: { click: () => openAccount(problem) } })]));
			}
			if (S.offline) listCol.append(el('div', { class: 'ml-banner' }, [icon('offline', 15), el('span', { text: t('mail.offline') })]));
			if (live) {
				// always there, also with nothing to say: the rows below never move when it comes and goes
				const note = findNote(live) || '';
				listCol.append(el('div', { class: `ml-find${live.busy && !live.slow ? ' is-busy' : ''}${live.error ? ' is-err' : ''}` }, [
					live.error ? icon(find.offline() ? 'offline' : 'alert', 15) : null,
					el('span', { class: 'ml-grow', text: note }),
					live.error ? el('button', { type: 'button', class: 'btn btn-sec btn-xs', text: t('mail.retry'), on: { click: () => find.retry() } }) : null,
				]));
			} else if (v.kind === 'search' && S.remote) listCol.append(el('div', { class: 'ml-note', text: t('mail.search.remote') }));
			const askRow = live ? askButton() : null;
			if (askRow) listCol.append(askRow);
			listCol.classList.toggle('is-selecting', !!S.sel);
			if (S.sel) listCol.append(selBar(head.title));
			if (lineMode()) {
				// below the list is short: account chips, Relevant / Sonstige and the filters in one line, then the column heads
				const bar = el('div', { class: 'ml-linebar' });
				for (const c of listCol.querySelectorAll(':scope > .ml-chips, :scope > .ml-tabs, :scope > .ml-filters')) bar.append(c);
				if (bar.firstChild && headEl) headEl.after(bar);
				listCol.append(lineHead());
			}
			const rows = el('div', { class: 'ml-rows', role: 'listbox', 'aria-label': head.title, 'aria-multiselectable': 'true', tabindex: '0' });
			rows.addEventListener('keydown', onListKey);
			if (!accounts.length && S.me && v.kind === 'box') {
				// "Konto hinzufügen" lives in the settings now (Phase 2): the empty list leads there
				rows.append(el('div', { class: 'ml-empty' }, [icon('mail', 28), el('p', { class: 'ml-p', text: t('mail.noAccounts') }), el('button', { type: 'button', class: 'btn btn-pri ml-empty-settings', text: t('mail.addAccountInSettings'), on: { click: () => openSettings({ focusAdd: true }) } })]));
			} else if (S.listError && !S.items.length) {
				rows.append(el('div', { class: 'ml-empty' }, [el('p', { class: 'ml-p', text: S.listError }), el('button', { type: 'button', class: 'btn btn-sec', text: t('mail.retry'), on: { click: () => loadList() } })]));
			} else if (!S.items.length) {
				rows.append(el('div', { class: 'ml-empty' }, [el('p', { class: 'ml-p', text: live ? (live.error ? '' : t(live.busy ? 'mail.search.goingLong' : 'mail.search.noneLive')) : S.loading ? t('mail.loading') : (v.kind === 'search' ? t('mail.search.none') : t('mail.empty')) })]));
			}
			let part = 'own';
			for (const m of S.items) {
				// the hits of the texts and of the providers below a line of their own: no row above moves
				const now = live ? live.part.get(m.id) || part : 'own';
				if (now !== part && now !== 'own') rows.append(el('div', { class: 'ml-find-part', role: 'presentation', text: t(now === 'far' ? 'mail.search.partFar' : 'mail.search.partText') }));
				part = now;
				rows.append(rowEl(m));
			}
			if (S.next) {
				const more = el('button', { type: 'button', class: 'btn btn-ghost btn-sm ml-more', text: S.loading ? t('mail.loading') : t('mail.more'), disabled: S.loading || null, on: { click: () => loadList({ more: true }) } });
				rows.append(more);
				rows.addEventListener('scroll', () => { if (!S.loading && S.next && rows.scrollTop + rows.clientHeight > rows.scrollHeight - 200) loadList({ more: true }); });
			}
			listCol.append(rows);
			if (hadFocus) rows.focus({ preventScroll: true });
			const filterBtn = filterFocus && listCol.querySelector(`.ml-filter[data-filter="${filterFocus}"]`);
			if (filterBtn) filterBtn.focus({ preventScroll: true });
			const kept = !fresh.toTop && anchor && rows.querySelector(`.ml-row[data-id="${anchor.id}"]`);
			if (kept) rows.scrollTop = kept.getBoundingClientRect().top - rows.getBoundingClientRect().top - anchor.off;
			else if (keepScroll && !fresh.toTop) rows.scrollTop = keepScroll;
			// the mail open further down is not pulled into view when new mails came in at the top, nor when the list is
			// only drawn again (a change from the server): only a newly opened one (the arrow keys) or a new list
			const sel = !fresh.toTop && S.selectedId && (reset || S.selectedId !== S.listSel) && rows.querySelector(`[data-id="${S.selectedId}"]`);
			if (sel) sel.scrollIntoView({ block: 'nearest' });
			S.listSel = S.selectedId;
			if (S.newAbove.length) {
				const pill = el('button', { type: 'button', class: 'ml-newabove', on: { click: () => rows.scrollTo({ top: 0, behavior: 'smooth' }) } }, [
					icon('up', 14),
					el('span', { text: t(S.newAbove.length === 1 ? 'mail.newAbove.one' : 'mail.newAbove.other', { count: S.newAbove.length }) }),
				]);
				pill.style.top = `${rows.offsetTop + 8}px`;
				listCol.append(pill);
				// gone once the list is at the top again
				rows.addEventListener('scroll', () => {
					if (rows.scrollTop > MS.TOP_SLOP || !S.newAbove.length) return;
					S.newAbove = [];
					pill.remove();
				});
			}
		}

		/** The row first in view of [rows] (its id as in S.items) and how far its top is below the list's top. */
		function firstInView(rows) {
			const top = rows.getBoundingClientRect().top;
			for (const r of rows.querySelectorAll('.ml-row')) {
				const b = r.getBoundingClientRect();
				if (b.bottom <= top + 1) continue;
				const id = S.shownIds.find((x) => String(x) === r.dataset.id);
				return id === undefined ? null : { id, off: b.top - top };
			}
			return null;
		}

		function rowEl(m) {
			const acc = MS.accountOf(S.me, m.accountId);
			const color = acc ? acc.color : 'var(--faint)';
			const now = Date.now();
			const picked = !!(S.sel && S.sel.ids.has(m.id));
			const on = !S.sel && S.selectedId === m.id;
			// the account's colour as a small dot on the picture; the dot in front of the row only for unread mail
			const av = el('span', { class: 'ml-av ml-row-av', text: MS.initials(m.from) });
			const accDot = el('span', { class: 'ml-av-dot' });
			accDot.style.background = color;
			av.append(accDot);
			const unread = el('span', { class: 'ml-row-u' }, m.unread ? [el('span', { class: 'sr-only', text: t('mail.filter.unread') })] : []);
			const acts = el('span', { class: 'ml-row-acts' });
			for (const a of MS.rowActions(S.me && S.me.settings, m)) {
				acts.append(el('button', { type: 'button', class: 'ml-ib ml-ib-sm', title: t(a.key), 'aria-label': t(a.key), tabindex: '-1', on: { click: (e) => { e.stopPropagation(); runAction(a.action, [m], { row: true }); } } }, [icon(a.icon, 15)]));
			}
			// Mail 1.13: the picture turns into a tick box (on hover, and on every row while mails are ticked)
			const pick = el('span', {
				class: 'ml-row-pick', role: 'checkbox', 'aria-checked': picked ? 'true' : 'false', 'aria-label': t('mail.bulk.tick', { name: MS.senderName(m.from, t) }), title: t('mail.bulk.tickHint'),
				on: { click: (e) => { e.stopPropagation(); tick(m.id); }, mousedown: (e) => e.preventDefault() },
			}, [av, el('span', { class: 'ml-cb' }, [icon('check', 13, '3')])]);
			const line = lineMode();
			const row = el('div', {
				class: `ml-row${line ? ' is-line' : ''}${on ? ' on' : ''}${picked ? ' is-picked' : ''}${S.busy.has(m.id) ? ' is-busy' : ''}${m.unread ? ' is-unread' : ''}`, role: 'option', 'aria-selected': on || picked ? 'true' : 'false', 'data-id': String(m.id), tabindex: on || (picked && S.sel.focus === m.id) ? '0' : '-1', draggable: 'true',
				on: {
					click: (e) => rowClick(e, m),
					contextmenu: (e) => { e.preventDefault(); rowMenu(e, m); },
					dragstart: (e) => dragStart(e, m),
					dragend: () => dragEnd(),
				},
			}, line ? lineCells(m, { unread, pick, acts, now }) : [
				unread,
				pick,
				el('span', { class: 'ml-row-main' }, [
					el('span', { class: 'ml-row-l1' }, [rowText('ml-row-from', MS.senderName(m.from, t)), m.threadCount > 1 && S.me && S.me.settings.threads ? el('span', { class: 'ml-row-n', text: String(m.threadCount) }) : null, el('span', { class: 'ml-row-time', text: MS.timeLabel(m.date, now, lang(), t) })]),
					el('span', { class: 'ml-row-subj' }, [m.invite ? el('span', { class: `ml-row-inv is-${m.invite}`, text: t(`mail.cal.label.${m.invite}`) }) : null, rowText('', m.subject || t('mail.noSubject'))]),
					rowText('ml-row-snip', m.hit || m.snippet || ''),
					m.ai && m.ai.summary && has('ai') ? el('span', { class: 'ml-row-ai' }, [icon('spark', 12), el('span', { text: m.ai.summary })]) : null,
				]),
				el('span', { class: 'ml-row-side' }, [
					m.flagged ? el('span', { class: 'ml-row-flag', title: t('mail.act.flagged') }, [icon('flag', 13)]) : null,
					m.hasAttachments ? el('span', { class: 'ml-row-ic', title: t('mail.hasAttachments') }, [icon('clip', 13)]) : null,
					m.savedToDrive ? el('span', { class: 'ml-row-ic', title: t('mail.drive.saved') }, [icon('cloud', 13)]) : null,
					acts,
				]),
			]);
			return row;
		}

		function onListKey(e) {
			if (!S.items.length) return;
			const i = S.items.findIndex((m) => m.id === S.selectedId);
			// Mail 1.13: Strg+A, Esc, Entf and Umschalt+↑/↓ for the ticked mails
			const k = MB.keyAction(e);
			if (k === 'all') { e.preventDefault(); S.sel = MB.selectLoaded(S.items); renderList(); return; }
			if (k === 'clear' && S.sel) { e.preventDefault(); clearSel(); return; }
			// held down or pressed again meanwhile: once (runBar)
			if (k === 'delete' && S.sel) { e.preventDefault(); if (!e.repeat) runBar('delete'); return; }
			if (k === 'extendUp' || k === 'extendDown') {
				e.preventDefault();
				S.sel = MB.extend(S.sel, S.items.map((m) => m.id), k === 'extendUp' ? 'up' : 'down', { current: S.selectedId, focus: S.sel && S.sel.focus });
				renderList();
				const r = S.sel && listCol.querySelector(`.ml-row[data-id="${S.sel.focus}"]`);
				if (r) r.scrollIntoView({ block: 'nearest' });
				return;
			}
			if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
				if (S.sel) S.sel = null;
				e.preventDefault();
				const next = S.items[Math.max(0, Math.min(S.items.length - 1, i + (e.key === 'ArrowDown' ? 1 : -1)))];
				if (next) openMessage(next.id);
			} else if (e.key === 'Delete' && i >= 0) {
				e.preventDefault();
				if (!e.repeat) runAction('delete', [S.items[i]]);
			}
		}

		function rowMenu(e, m) {
			// a right click on a ticked mail: the menu is for all ticked mails
			if (S.sel && S.sel.ids.has(m.id) && S.sel.ids.size > 1) {
				const f = selFacts();
				const list = MB.barActions(f, { me: S.me, inbox: MS.isInbox(S.view, S.folders) && S.view.kind === 'box', tab: S.tab }).filter((a) => !a.disabled);
				popMenu(e.clientX, e.clientY, [
					...list.map((a) => [null, a.icon, () => runBar(a.id), t(a.label)]),
					[null, 'close', () => clearSel(), t('mail.bulk.clear')],
				]);
				return;
			}
			if (S.sel) { S.sel = null; renderList(); }
			const items = [
				[m.unread ? 'mail.act.markRead' : 'mail.act.markUnread', m.unread ? 'mailOpen' : 'mail', () => runAction('read', [m])],
				[m.flagged ? 'mail.act.unflag' : 'mail.act.flag', 'flag', () => runAction('flag', [m])],
				['mail.act.archive', 'archive', () => runAction('archive', [m])],
				['mail.act.delete', 'trash', () => runAction('delete', [m])],
				['mail.act.junk', 'junk', () => runAction('junk', [m])],
				[m.tab === 'other' ? 'mail.act.toRelevant' : 'mail.act.toOther', 'tab', () => setTab([m], m.tab === 'other' ? 'relevant' : 'other')],
				['mail.act.move', 'move', () => moveTo([m])],
				has('copy') ? ['mail.bulk.copyDots', 'copy', () => pickFolder({ ids: [m.id], items: [m], mode: 'copy' })] : null,
			].filter(Boolean);
			popMenu(e.clientX, e.clientY, items);
		}

		function popMenu(x, y, items) {
			const layer = el('div', { class: 'ml-menu-layer', on: { mousedown: (ev) => { if (ev.target === layer) layer.remove(); } } });
			const menu = el('div', { class: 'ml-menu', role: 'menu' });
			for (const [key, ic, fn, label] of items) {
				menu.append(el('button', { type: 'button', role: 'menuitem', class: 'ml-menu-item', on: { click: () => { layer.remove(); fn(); } } }, [icon(ic, 15), el('span', { text: key ? t(key) : label })]));
			}
			layer.append(menu);
			document.body.append(layer);
			const r = menu.getBoundingClientRect();
			menu.style.left = `${Math.min(x, window.innerWidth - r.width - 8)}px`;
			menu.style.top = `${Math.min(y, window.innerHeight - r.height - 8)}px`;
			const onKey = (ev) => { if (ev.key === 'Escape') { layer.remove(); document.removeEventListener('keydown', onKey, true); } };
			document.addEventListener('keydown', onKey, true);
			const first = menu.querySelector('button');
			if (first) first.focus();
		}

		// ── Acting on mails ──────────────────────────────

		function dropFromList(ids) {
			const set = new Set(ids);
			const i = S.items.findIndex((m) => set.has(m.id));
			S.items = S.items.filter((m) => !set.has(m.id));
			if (S.view.kind === 'search') {
				find.drop(ids);
				// forgotten too, so that „Rückgängig“ brings them back with the next look (refresh)
				for (const id of ids) find.state.part.delete(id);
				// the list that waits behind the search too, with its ticks and its open mail: nothing there may mean a mail that is gone
				if (back) {
					back.items = back.items.filter((m) => !set.has(m.id));
					back.sel = MB.without(back.sel, ids);
					if (set.has(back.selectedId)) back.selectedId = null;
				}
			}
			S.sel = MB.without(S.sel, ids);
			if (set.has(S.selectedId)) {
				const next = S.items[Math.min(i, S.items.length - 1)];
				S.selectedId = null;
				if (next && !S.sel) openMessage(next.id);
				else { S.pane = 'empty'; S.read = null; renderPane(); }
			}
		}

		const flagKind = (f) => (typeof f.unread === 'boolean' ? (f.unread ? 'unread' : 'read') : (f.flagged ? 'flag' : 'unflag'));

		/**
		 * An action on one mail (the quick buttons of a row, its menu, the reading pane, Entf): read / flag toggle,
		 * archive, delete, junk, move (the folder picker). `row`: from the list (the conversation with it).
		 */
		async function runAction(action, list) {
			const ids = list.map((m) => m.id);
			if (action === 'move') { pickFolder({ ids, items: list, mode: 'move' }); return; }
			const c = MS.actionCall(action, list[0]);
			if (!c) return;
			if (c.flags) { await doAct(flagKind(c.flags), { ids, items: list, flags: c.flags }); return; }
			await doAct(c.act, { ids, items: list });
		}

		async function setTab(list, tab) {
			await doAct(tab === 'relevant' ? 'toRelevant' : 'toOther', { ids: list.map((m) => m.id), items: list, tab });
		}

		function moveTo(list) {
			pickFolder({ ids: list.map((m) => m.id), items: list, mode: 'move' });
		}

		/**
		 * Does an action on mails (one or many; ids not loaded with "Alle"): read / unread / flag / unflag, archive,
		 * delete (asked first per "Vor dem Löschen fragen", always in the trash), junk, move / copy (folder), Relevant /
		 * Sonstige. The list follows, then the note with "Rückgängig" (the server's tokens, Mail 1.13 `undo`; read, flag
		 * and the tab by the opposite call).
		 */
		async function doAct(kind, o) {
			if (!o.ids || !o.ids.length) return false;
			// one change per mail at a time: pressed again before the server has answered, a second call would name it again
			const before = o.ids.map((id) => S.acting.get(id)).filter(Boolean);
			const ids = o.ids.filter((id) => !S.acting.has(id));
			if (!ids.length) {
				if (before.some((x) => x.kind !== kind)) toast(t('mail.bulk.still'), 'error');
				return false;
			}
			const mine = { kind };
			for (const id of ids) S.acting.set(id, mine);
			try { return await change(kind, { ...o, ids, items: (o.items || []).filter((m) => ids.includes(m.id)) }); } finally { for (const id of ids) if (S.acting.get(id) === mine) S.acting.delete(id); }
		}

		async function change(kind, { ids, items = [], flags = null, tab = null, folder = null }) {
			const threads = MB.threadsFor(S.view, S.me);
			const f = MB.facts(ids, items.length ? items : S.items, { view: S.view, folders: S.folders, me: S.me });
			let purge = [];
			if (kind === 'delete') {
				const ask = MB.confirmKind(f, S.me && S.me.settings);
				if (ask && !(await askDelete(ask, ids.length))) return false;
				// for good only what the person saw in the trash and was asked about
				if (ask === 'purge') purge = f.trashed;
			}
			const before = f.items.map((m) => ({ ...m }));
			if (flags) {
				const r = await running(kind, ids, (op) => api.flags(ids, { ...flags, threads, op }));
				if (!r || !r.ok) { toast(errText(r), 'error'); return false; }
				const left = new Set(r.partial ? r.partial.ids : []);
				const hit = new Set([...(r.ids || []), ...ids].filter((id) => !left.has(id)));
				if (left.size) toast(MB.plural(t, 'mail.bulk.partial', left.size), 'error');
				for (const m of S.items) if (hit.has(m.id)) Object.assign(m, flags);
				if (S.read && S.read.message && hit.has(S.read.message.id)) Object.assign(S.read.message, flags);
				renderList();
				if (S.pane === 'read') renderPane();
				loadMe().then(renderMenu);
				if (ids.length > 1) {
					const back = MB.flagsBack(before, flags, ids);
					const v = MB.doneView(kind, { count: countOf(r, ids), back, t });
					showNote(v.text, v.undo ? () => undoBack(back.map((x) => () => api.flags(x.ids, { ...x.flags, threads }))) : null);
				}
				return true;
			}
			const act = kind === 'toOther' || kind === 'toRelevant' ? 'tab' : kind;
			const from = viewKey();
			const send = (op) => api.act(act, ids, { folderId: folder ? folder.id : undefined, tab: tab || undefined, threads, purge, op });
			const r = act === 'tab' ? await call(send()) : await running(act === 'delete' && purge.length === ids.length ? 'purge' : act, ids, send, act !== 'copy');
			if (!r || !r.ok) { toast(errText(r), 'error'); return false; }
			const notDone = new Set(r.partial ? r.partial.ids : []);
			const touched = [...new Set([...(r.ids || []), ...ids])].filter((id) => !notDone.has(id));
			if (act === 'tab') {
				if (MS.isInbox(S.view, S.folders)) dropFromList(touched);
				else for (const m of S.items) if (touched.includes(m.id)) m.tab = tab;
			} else if (act !== 'copy') {
				// another folder meanwhile, perhaps the one they went to: what came there shows
				if (isHere(from)) dropFromList(touched); else if (S.view.kind === 'box') loadList({ keep: true });
			}
			renderList();
			refill();
			loadMe().then(renderMenu);
			if (act === 'move' || act === 'copy') { loadFolders().then(renderMenu); rememberFolder(folder, f.accountId); }
			if (r.partial) toast(MB.plural(t, 'mail.bulk.partial', r.partial.ids.length), 'error');
			const count = countOf(r, ids);
			// nothing of it was done: what stayed is said already, or another change was faster (the list shows it)
			if (!count) return { left: [...notDone], here: isHere(from) };
			if (act === 'tab') {
				const back = MB.tabBack(before, tab);
				if (ids.length === 1) toast(t(tab === 'relevant' ? 'mail.done.toRelevant' : 'mail.done.toOther'), 'success');
				else {
					const v = MB.doneView(kind, { count, back, t });
					showNote(v.text, v.undo ? () => undoBack(back.map((x) => () => api.act('tab', x.ids, { tab: x.tab, threads }))) : null);
				}
				return true;
			}
			const v = MB.doneView(act, { count, folder: folder ? folder.name : '', purged: (r.purged || []).length, undo: r.undo, t });
			if (v.undo && r.undo) showNote(v.text, () => undoTokens(r.undo.tokens));
			else if (r.undo || ids.length > 1 || (r.purged || []).length || act === 'copy') showNote(v.text, null);
			else toast(act === 'move' ? t('mail.done.move', { folder: folder ? folder.name : '' }) : t(`mail.done.${act}`, { count }), 'success');
			return { left: [...notDone], here: isHere(from) };
		}

		const countOf = (r, ids) => (typeof r.count === 'number' ? r.count : ids.length);

		/** What is loaded has gone and the folder has more: the next mails move up. */
		function refill() {
			if (S.items.length >= 20 || !S.next || S.loading) return;
			// the search goes on from where it was, a folder has its first page again
			if (S.view.kind === 'search') loadList({ more: true }); else if (S.view.kind === 'box') loadList({ keep: true });
		}

		let ops = 0;
		/**
		 * A change to `ids` under way: `send(op)` asks for it, its rows are dimmed and the bar waits; with many mails (or when it takes
		 * longer) the note says how far it is ("120 von 600 gelöscht"). `leaves`: what is done goes from the list right away.
		 */
		async function running(kind, ids, send, leaves = false) {
			const op = `op-${++ops}`;
			for (const id of ids) S.busy.add(id);
			const run = { op, kind, total: ids.length, done: 0, leaves, gone: new Set(), from: viewKey(), due: false };
			S.runs.set(op, run);
			renderList();
			const show = setTimeout(() => { run.due = true; showRun(run); }, ids.length >= 50 ? 0 : 700);
			try { return await call(send(op)); } finally {
				clearTimeout(show);
				S.runs.delete(op);
				for (const id of ids) S.busy.delete(id);
				if (S.note && S.note.run === run) endNote();
				renderList();
			}
		}

		/** The note of a change under way: the text, a small bar. Another one's "Rückgängig" stays until its time is over. */
		function showRun(run) {
			if (!S.runs.has(run.op) || (S.note && !S.note.run)) return;
			const text = t(`mail.bulk.run.${run.kind}`, { done: run.done, total: run.total });
			if (!S.note || S.note.run !== run) {
				endNote();
				S.note = { timer: null, run, text: el('span', { class: 'ml-note-tx' }), bar: el('i'), box: null };
				S.note.box = el('div', { class: 'ml-run-bar', role: 'progressbar', 'aria-valuemin': '0', 'aria-label': t('mail.bulk.run.label') }, [S.note.bar]);
				// the bar says it to a screen reader, not every step of the text
				noteBar.setAttribute('aria-live', 'off');
				noteBar.append(el('div', { class: 'ml-run ml-grow' }, [S.note.text, S.note.box]));
				noteBar.classList.toggle('is-raised', !undoBar.hidden);
				noteBar.hidden = false;
			}
			S.note.text.textContent = text;
			S.note.box.setAttribute('aria-valuemax', String(run.total));
			S.note.box.setAttribute('aria-valuenow', String(run.done));
			S.note.bar.style.width = `${run.total ? Math.min(100, Math.round((run.done / run.total) * 100)) : 0}%`;
		}

		api.onProgress && api.onProgress((p) => {
			const run = p && S.runs.get(p.op);
			if (!run) return;
			run.done = Math.max(run.done, Number(p.done) || 0);
			run.total = Math.max(run.total, Number(p.total) || 0);
			if (run.leaves) {
				const gone = (p.ids || []).filter((id) => !run.gone.has(id));
				// done: free for the next action, in the folder they went to
				for (const id of gone) { run.gone.add(id); S.busy.delete(id); S.acting.delete(id); }
				if (gone.length && isHere(run.from)) { dropFromList(gone); renderList(); refill(); }
			}
			// also once the note of something else is gone
			if (S.note ? S.note.run === run : run.due) showRun(run);
		});


		/** "Vor dem Löschen fragen" (Mail 1.13 confirmDelete, "Nicht mehr fragen" turns it off) and always for mails in the trash. */
		function askDelete(kind, count) {
			return new Promise((resolve) => {
				const purge = kind === 'purge';
				let yes = false;
				const dlg = openDialog({ title: MB.plural(t, purge ? 'mail.bulk.purgeTitle' : 'mail.bulk.deleteTitle', count), closeLabel: t('mail.close'), cls: 'ml-dlg-ask', onClose: () => resolve(yes) });
				dlg.body.append(el('p', { class: 'ml-p', text: t(purge ? 'mail.bulk.purgeText' : 'mail.bulk.deleteText') }));
				const dont = el('input', { type: 'checkbox', class: 'ml-check' });
				if (!purge) dlg.body.append(el('label', { class: 'ml-check-row ml-dont-ask' }, [dont, el('span', { text: t('mail.bulk.dontAsk') })]));
				dlg.foot.append(
					el('button', { type: 'button', class: 'btn btn-sec', text: t('mail.cancel'), on: { click: () => dlg.close() } }),
					el('button', { type: 'button', class: 'btn btn-danger ml-ask-go', text: t(purge ? 'mail.bulk.purgeGo' : 'mail.bulk.deleteGo'), on: { click: async () => {
						yes = true;
						if (dont.checked) {
							const r = await call(api.settings({ confirmDelete: false }));
							if (r && r.ok && S.me) S.me.settings = r.settings;
						}
						dlg.close();
					} } }),
				);
			});
		}

		// ── The note after an action ("· Rückgängig") ────

		function endNote() {
			if (S.note) clearTimeout(S.note.timer);
			S.note = null;
			noteBar.removeAttribute('aria-live');
			noteBar.hidden = true;
			clear(noteBar);
		}

		function showNote(text, onUndo) {
			endNote();
			S.note = { timer: setTimeout(endNote, MB.UNDO_SHOW_MS) };
			noteBar.append(icon('check', 16), el('span', { class: 'ml-grow ml-note-tx', text }));
			if (onUndo) {
				noteBar.append(el('button', { type: 'button', class: 'btn btn-sec btn-sm ml-note-undo', text: t('mail.undo'), on: { click: () => { endNote(); onUndo(); } } }));
			}
			noteBar.append(el('button', { type: 'button', class: 'ml-ib ml-ib-sm', title: t('mail.close'), 'aria-label': t('mail.close'), on: { click: endNote } }, [icon('close', 14)]));
			// above the bar of "Senden … Rückgängig" when that one is there
			noteBar.classList.toggle('is-raised', !undoBar.hidden);
			noteBar.hidden = false;
		}

		async function afterUndo() {
			await loadMe();
			await loadFolders();
			renderMenu();
			if (S.view.kind === 'box' || S.view.kind === 'search') loadList({ keep: true });
		}

		/** "Rückgängig" by the server's tokens (Mail 1.13 `undo`): back where they were (copies removed). */
		async function undoTokens(tokens) {
			const r = await running('undo', [], (op) => api.undo(tokens, { op }));
			if (!r || !r.ok) {
				toast(r && (r.code === 'undo_expired' || r.code === 'not_found') ? t('mail.bulk.undoLate') : errText(r), 'error');
				return;
			}
			toast(r.failed ? MB.plural(t, 'mail.bulk.undoPartial', r.failed) : t('mail.bulk.undone'), r.failed ? 'error' : 'success');
			afterUndo();
		}

		/** "Rückgängig" of read / flag / the tab: the opposite calls. */
		async function undoBack(calls) {
			for (const fn of calls) {
				const r = await call(fn());
				if (!r || !r.ok) { toast(errText(r), 'error'); break; }
			}
			toast(t('mail.bulk.undone'), 'success');
			afterUndo();
		}

		// ── The selection (Mail 1.13) ────────────────────

		function selFacts() {
			return MB.facts(S.sel ? S.sel.ids : [], S.items, { view: S.view, folders: S.folders, me: S.me });
		}

		function clearSel() {
			S.sel = null;
			renderList();
		}

		/** After an action on `ids` (`ok`: doAct's answer): they leave the selection, what did not work stays ticked. */
		function leaveSel(ids, ok) {
			if (!ok || ok.here === false) return;
			const left = new Set(ok.left || []);
			S.sel = MB.without(S.sel, ids.filter((id) => !left.has(id)));
			renderList();
		}

		function rowClick(e, m) {
			// Umschalt+click picks a range of mails, not of the text
			if (e.shiftKey || e.ctrlKey || e.metaKey) { try { const ts = window.getSelection(); if (ts) ts.removeAllRanges(); } catch { /* no selection */ } }
			const r = MB.click(S.sel, S.items.map((x) => x.id), m.id, { ctrl: e.ctrlKey || e.metaKey, shift: e.shiftKey, current: S.selectedId });
			if (!r) { S.sel = null; openMessage(m.id); return; }
			S.sel = r.ids.size ? { ...r, focus: m.id } : null;
			renderList();
		}

		function tick(id) {
			const r = MB.toggle(S.sel, id, { current: S.pane === 'read' ? S.selectedId : null, ids: S.items.map((x) => x.id) });
			S.sel = r && r.ids.size ? { ...r, focus: id } : null;
			renderList();
			focusList();
		}

		/** "Alle N auswählen": every mail of the list on the server (Mail 1.13 `bulkAll`), else the loaded ones. */
		async function selectEvery() {
			if (!has('bulkAll') || S.view.kind !== 'box') { S.sel = MB.selectLoaded(S.items); renderList(); focusList(); return; }
			const q = MS.listQuery(S.view, S.folders, S.tab, S.filter);
			delete q.limit;
			S.selLoading = true;
			renderList();
			const r = await call(api.ids(q));
			S.selLoading = false;
			if (!r || !r.ok) { toast(errText(r), 'error'); renderList(); return; }
			S.sel = MB.selectAll(r, S.items);
			renderList();
			focusList();
		}

		/** The bar of the ticked mails (mockup 1 / portal): the count, "Alle N auswählen", the actions, "Auswahl aufheben". */
		function selBar(title) {
			const f = selFacts();
			const loaded = S.items.length;
			const allLoaded = S.items.every((m) => S.sel.ids.has(m.id));
			// while the server is at them no second action
			const atWork = [...S.sel.ids].some((id) => S.busy.has(id));
			const head = el('div', { class: 'ml-selbar-head' });
			const state = allLoaded && !S.next ? 'all' : 'some';
			head.append(
				el('button', {
					type: 'button', class: `ml-selbar-cb is-${state}`, role: 'checkbox', 'aria-checked': state === 'all' ? 'true' : 'mixed', title: t(allLoaded ? 'mail.bulk.none' : 'mail.bulk.allLoaded'), 'aria-label': t(allLoaded ? 'mail.bulk.none' : 'mail.bulk.allLoaded'),
					on: { click: () => { if (allLoaded) clearSel(); else { S.sel = MB.selectLoaded(S.items); renderList(); } focusList(); } },
				}, [el('span', { class: 'ml-cb' }, [icon(state === 'all' ? 'check' : 'minus', 13, '3')])]),
				el('span', { class: 'ml-selbar-n', text: t('mail.bulk.count', { count: f.count }) }),
			);
			if (S.sel.all) {
				head.append(el('span', { class: 'ml-sub ml-selbar-all', text: S.sel.all.truncated ? t('mail.bulk.newest', { count: f.count, total: S.sel.all.total, folder: title }) : MB.plural(t, 'mail.bulk.allIn', f.count, { folder: title }) }));
			} else if (S.selLoading) {
				head.append(el('span', { class: 'ml-sub', text: t('mail.bulk.loadingAll') }));
			} else if (!atWork && ((has('bulkAll') && S.view.kind === 'box' && S.next) || S.sel.ids.size < loaded)) {
				head.append(el('button', { type: 'button', class: 'ml-link ml-selbar-every', text: has('bulkAll') && S.view.kind === 'box' && S.next ? t('mail.bulk.every') : MB.plural(t, 'mail.bulk.allN', loaded), on: { click: () => selectEvery() } }));
			}
			head.append(el('span', { class: 'ml-grow' }), el('button', { type: 'button', class: 'ml-ib ml-ib-sm ml-selbar-clear', title: t('mail.bulk.clear'), 'aria-label': t('mail.bulk.clear'), on: { click: () => clearSel() } }, [icon('close', 15)]));
			// the actions as icons in one row, the text as the tooltip and for screen readers (a disabled one says why)
			const acts = el('div', { class: 'ml-selbar-acts' });
			for (const a of MB.barActions(f, { me: S.me, inbox: MS.isInbox(S.view, S.folders) && S.view.kind === 'box', tab: S.tab })) {
				acts.append(el('button', {
					type: 'button', class: `ml-selbar-btn is-${a.id}`, 'data-act': a.id, disabled: a.disabled || atWork || null, title: a.why ? `${t(a.label)} · ${t(a.why)}` : t(a.label), 'aria-label': t(a.label),
					on: { click: () => runBar(a.id) },
				}, [icon(a.icon, 15)]));
			}
			acts.append(el('button', { type: 'button', class: 'ml-selbar-btn is-clear', 'data-act': 'clear', title: t('mail.bulk.clear'), 'aria-label': t('mail.bulk.clear'), on: { click: () => clearSel() } }, [icon('close', 15)]));
			const bar = el('div', { class: 'ml-selbar', role: 'toolbar', 'aria-label': t('mail.bulk.barLabel') }, [head, acts]);
			if (f.mixed && !atWork) bar.append(el('div', { class: 'ml-selbar-hint' }, [icon('alert', 13), el('span', { text: t('mail.bulk.oneAccount') })]));
			return bar;
		}

		/** A button of the bar (or of the selection's menu) on all ticked mails. */
		async function runBar(id) {
			// a mail of a change under way is left out (doAct); in another folder the next action can go meanwhile
			if (!S.sel || !S.sel.ids.size) return;
			const c = MB.barCall(id);
			if (!c) return;
			const ids = [...S.sel.ids];
			const items = S.items.filter((m) => S.sel.ids.has(m.id));
			if (c.pick) { pickFolder({ ids, items, mode: c.pick }); return; }
			if (c.flags) { await doAct(id, { ids, items, flags: c.flags }); return; }
			if (c.act === 'tab') { await doAct(id, { ids, items, tab: c.tab }); return; }
			const ok = await doAct(c.act, { ids, items });
			leaveSel(ids, ok);
		}

		// ── Folder picker: Verschieben / Kopieren ────────

		const recentStore = () => { try { return MB.parseRecent(store ? store.getItem(MB.RECENT_KEY) : null); } catch { return []; } };

		function rememberFolder(folder, accountId) {
			if (!folder || !folder.id || !accountId || !store) return;
			try { store.setItem(MB.RECENT_KEY, MB.pushRecent(recentStore(), folder.id, accountId)); } catch { /* a full or blocked store: no "Zuletzt" */ }
		}

		/**
		 * One folder for the mails (mockup 2): Verschieben / Kopieren (copy only with Mail 1.13 `copy`), "Ordner suchen",
		 * "Zuletzt" (kept on this PC), the account's folders as a tree; one account only (the plugin refuses others).
		 */
		function pickFolder({ ids, items = [], mode = 'move' }) {
			const f = MB.facts(ids, items, { view: S.view, folders: S.folders, me: S.me });
			if (f.mixed || !f.accountId) { toast(t('mail.bulk.oneAccount'), 'error'); return; }
			const accountId = f.accountId;
			const acc = ((S.folders && S.folders.accounts) || []).find((a) => a.accountId === accountId);
			const all = acc ? acc.folders : [];
			const tree = MS.folderTree(all);
			const inboxF = all.find((x) => x.role === 'inbox');
			const froms = [...new Set(f.items.map((m) => m.folderId).filter(Boolean))];
			const here = froms.length === 1 ? froms[0] : (!f.items.length && S.view.kind === 'box' ? (S.view.folderId || (inboxF && inboxF.id) || null) : null);
			const P = { mode: mode === 'copy' && has('copy') ? 'copy' : 'move', chosen: null, q: '' };
			const dlg = openDialog({ title: '', closeLabel: t('mail.close'), cls: 'ml-dlg-pick' });
			const setTitle = () => dlg.setTitle(MB.plural(t, P.mode === 'copy' ? 'mail.bulk.pick.titleCopy' : 'mail.bulk.pick.titleMove', ids.length));
			const go = el('button', { type: 'button', class: 'btn btn-pri ml-pick-go', disabled: true, on: { click: () => run() } });
			const search = el('input', { type: 'search', class: 'ml-search-in ml-pick-search', placeholder: t('mail.bulk.pick.search'), 'aria-label': t('mail.bulk.pick.search'), maxlength: '100', spellcheck: 'false' });
			const recentBox = el('div', { class: 'ml-pick-recent' });
			const rows = el('div', { class: 'ml-pick-list', role: 'listbox', 'aria-label': t('mail.bulk.pick.folders') });
			const folds = new Map();
			const blocked = (folder) => P.mode === 'move' && folder.id === here;
			const refresh = () => {
				setTitle();
				go.textContent = MB.pickGo(P.mode, P.chosen ? MS.folderName(P.chosen, t) : '', t);
				go.disabled = !P.chosen || blocked(P.chosen);
				draw();
			};
			const choose = (folder) => { if (!blocked(folder)) { P.chosen = folder; refresh(); } };
			const folderBtn = (folder, label, extra = {}) => {
				const b = el('button', {
					type: 'button', role: 'option', class: `ml-pick-row${P.chosen && P.chosen.id === folder.id ? ' on' : ''}`, 'aria-selected': P.chosen && P.chosen.id === folder.id ? 'true' : 'false', 'data-folder': String(folder.id),
					disabled: blocked(folder) || null, on: { click: () => choose(folder), dblclick: () => { choose(folder); if (P.chosen) run(); } },
				}, [icon('folder', 15), el('span', { class: 'ml-grow', text: label }), folder.id === here ? el('span', { class: 'ml-sub', text: t('mail.bulk.pick.here') }) : null]);
				if (extra.indent !== undefined) b.style.paddingLeft = `${34 + extra.indent * 16}px`;
				return b;
			};
			function draw() {
				clear(rows);
				clear(recentBox);
				if (P.q) {
					const found = MB.searchFolders(all, P.q);
					if (!found.length) rows.append(el('div', { class: 'ml-sub ml-pick-none', text: t('mail.bulk.pick.none') }));
					for (const folder of found) rows.append(el('div', { class: 'ml-frow', role: 'presentation' }, [folderBtn(folder, folder.path && folder.role === null ? folder.path.replace(/[/.]/g, ' › ') : MS.folderName(folder, t))]));
					return;
				}
				const recent = MB.recentFolders(recentStore(), S.folders, accountId, { here, mode: P.mode });
				if (recent.length) {
					recentBox.append(el('div', { class: 'lbl', text: t('mail.bulk.pick.recent') }));
					const chips = el('div', { class: 'ml-pick-chips' });
					for (const folder of recent) {
						chips.append(el('button', { type: 'button', class: `ml-chip${P.chosen && P.chosen.id === folder.id ? ' on' : ''}`, 'aria-pressed': P.chosen && P.chosen.id === folder.id ? 'true' : 'false', on: { click: () => choose(folder) } }, [icon('folder', 13), el('span', { text: MS.folderName(folder, t) })]));
					}
					recentBox.append(chips);
				}
				// the folders as a tree like the menu (its own folds: closed but for the folders above the mails' own)
				for (const r of MS.folderRows(tree, folds, here)) {
					const { folder } = r;
					const label = MS.folderName(folder, t);
					const frow = el('div', { class: 'ml-frow', role: 'presentation', 'data-folder': String(folder.id) }, [folderBtn(folder, label, { indent: r.indent })]);
					if (r.hasKids) {
						const key = r.open ? 'mail.folderClose' : 'mail.folderOpen';
						const arrow = el('button', {
							type: 'button', class: `ml-ffold${r.open ? ' open' : ''}`, 'aria-expanded': r.open ? 'true' : 'false', 'aria-label': t(key, { name: label }), title: t(key, { name: label }),
							on: { click: () => { MS.toggleFolder(tree, folds, folder.id, here); draw(); } },
						}, [icon('chevDown', 14)]);
						arrow.style.left = `${8 + r.indent * 16}px`;
						frow.append(arrow);
					}
					rows.append(frow);
				}
			}
			async function run() {
				if (!P.chosen || blocked(P.chosen)) return;
				const folder = { id: P.chosen.id, name: MS.folderName(P.chosen, t) };
				dlg.close();
				const ok = await doAct(P.mode, { ids, items, folder });
				if (P.mode === 'move') leaveSel(ids, ok);
			}
			search.addEventListener('input', () => { P.q = search.value.trim(); draw(); });
			if (has('copy')) {
				dlg.body.append(seg([['move', t('mail.bulk.pick.move')], ['copy', t('mail.bulk.pick.copy')]], P.mode, (v) => { P.mode = v; if (P.chosen && blocked(P.chosen)) P.chosen = null; refresh(); }, t('mail.bulk.pick.mode')));
			}
			dlg.body.append(el('label', { class: 'ml-search ml-pick-find' }, [icon('search', 15), search]), recentBox, rows, el('p', { class: 'ml-sub ml-pick-note', text: t('mail.bulk.pick.note') }));
			dlg.foot.append(el('button', { type: 'button', class: 'btn btn-sec', text: t('mail.cancel'), on: { click: () => dlg.close() } }), go);
			refresh();
		}

		// ── Dragging mails onto a folder of the menu ─────

		function dragStart(e, m) {
			const ids = S.sel && S.sel.ids.has(m.id) ? [...S.sel.ids] : [m.id];
			const items = S.items.filter((x) => ids.includes(x.id));
			const f = MB.facts(ids, items, { view: S.view, folders: S.folders, me: S.me });
			S.drag = { ids, items, accountId: f.accountId, mixed: f.mixed, folderIds: [...new Set(items.map((x) => x.folderId).filter(Boolean))] };
			try {
				e.dataTransfer.effectAllowed = has('copy') ? 'copyMove' : 'move';
				e.dataTransfer.setData(MB.DRAG_TYPE, String(ids.length));
				// the picture while dragging: "3 Mails"
				const ghost = el('div', { class: 'ml-drag-ghost' }, [icon('mail', 14), el('span', { text: MB.plural(t, 'mail.bulk.mails', ids.length) })]);
				document.body.append(ghost);
				e.dataTransfer.setDragImage(ghost, 12, 12);
				setTimeout(() => ghost.remove(), 0);
			} catch { /* no drag image */ }
			side.classList.add('is-dragging');
		}

		function dragEnd() {
			S.drag = null;
			side.classList.remove('is-dragging');
			for (const n of side.querySelectorAll('.is-drop')) n.classList.remove('is-drop');
		}

		/** A folder of the menu takes dragged mails: move, with Strg held copy (Mail 1.13 `copy`). */
		function dropTarget(node, folder) {
			const copyOf = (e) => !!(e.ctrlKey && has('copy'));
			node.addEventListener('dragover', (e) => {
				if (!S.drag) return;
				const copy = copyOf(e);
				if (!MB.canDrop(S.drag, folder, { copy, me: S.me })) return;
				e.preventDefault();
				try { e.dataTransfer.dropEffect = copy ? 'copy' : 'move'; } catch { /* read only */ }
				node.classList.add('is-drop');
				node.title = `${MB.dropText(S.drag.ids.length, copy, t)} · ${folder.name}`;
			});
			node.addEventListener('dragleave', () => { node.classList.remove('is-drop'); node.removeAttribute('title'); });
			node.addEventListener('drop', async (e) => {
				node.classList.remove('is-drop');
				node.removeAttribute('title');
				const d = S.drag;
				const copy = copyOf(e);
				if (!d || !MB.canDrop(d, folder, { copy, me: S.me })) return;
				e.preventDefault();
				dragEnd();
				const ok = await doAct(copy ? 'copy' : 'move', { ids: d.ids, items: d.items, folder: { id: folder.id, name: folder.name } });
				if (!copy) leaveSel(d.ids, ok);
			});
		}

		// ── Reading pane (right) ─────────────────────────

		async function openMessage(id, { fromPush = false } = {}) {
			if (S.compose && S.pane === 'compose' && !(await leaveCompose())) return;
			const seq = ++S.readSeq;
			S.selectedId = id;
			S.pane = 'read';
			S.read = { loading: true, message: S.items.find((m) => m.id === id) || null };
			renderList();
			renderPane();
			const r = await call(api.message(id));
			if (seq !== S.readSeq) return;
			if (!r || !r.ok) {
				S.read = { error: errText(r), message: S.read.message };
				renderPane();
				if (fromPush) toast(errText(r), 'error');
				return;
			}
			S.read = { message: r.message, doc: r.doc, docDark: r.docDark, light: false, offline: !!r.offline, ai: null, thread: null, suggest: new Map(), atts: new Map(), attEls: new Map(), pics: null };
			const row = S.items.find((m) => m.id === id);
			if (row && row.unread) { row.unread = false; renderList(); loadMe().then(renderMenu); }
			renderPane();
			if (r.offline) return;
			// a body the provider has not sent yet: AI, conversation and Drive once it is there (refreshBody)
			if (r.message.bodyMissing) { S.read.later = true; return; }
			loadExtras(seq, r.message);
		}

		function loadExtras(seq, m) {
			const acc = MS.accountOf(S.me, m.accountId);
			if (has('ai') && (!acc || acc.ai)) loadAi(seq, m.id);
			if (S.me && S.me.settings.threads && m.threadCount > 1 && m.threadId) loadThread(seq, m.threadId);
			if (has('drive')) loadSuggestions(seq, m);
		}

		/** The open mail again (its body has come: the live event, or "Erneut versuchen"); not marked read again. */
		/** Mail 1.8 'scan': the attachments of the open mail again (their virus scan), quietly. */
		async function refreshScan(id) {
			const R = S.read;
			if (!R || !R.message || R.message.id !== id) return;
			const r = await call(api.message(id, { markRead: false }));
			if (S.read !== R || !r || !r.ok || !r.message) return;
			R.message.attachments = r.message.attachments;
			renderPane();
		}

		/** Mail 1.8 'scan': the attachments and warnings of the draft being written again (their virus scan). */
		async function refreshDraftScan(draftId) {
			const C = S.compose;
			const r = await call(api.draft(draftId));
			if (S.compose !== C || !C || !r || !r.ok || !r.draft) return;
			const byId = new Map(r.draft.attachments.map((a) => [a.id, a]));
			C.atts = C.atts.map((a) => (a.id && byId.has(a.id) ? { ...a, scan: byId.get(a.id).scan } : a));
			C.warnings = r.draft.warnings;
			renderComposeParts();
		}

		async function refreshBody(id) {
			const R = S.read;
			if (!R || !R.message || R.message.id !== id || R.bodyBusy) return;
			const seq = S.readSeq;
			R.bodyBusy = true;
			renderPane();
			const r = await call(api.message(id, { markRead: false }));
			if (seq !== S.readSeq || S.read !== R) return;
			R.bodyBusy = false;
			if (r && r.ok) {
				R.message = r.message;
				R.doc = r.doc;
				R.docDark = r.docDark;
				R.offline = !!r.offline;
			}
			renderPane();
			if (r && r.ok && R.later && !r.message.bodyMissing && !r.offline) {
				R.later = false;
				loadExtras(seq, r.message);
			}
		}

		// ── Embedded pictures the provider still sends (cid, 409 busy) ──

		function setPicsNote(R, on) {
			R.pics.show = on;
			if (R.picsNote) R.picsNote.hidden = !on;
		}

		/** The frame asks for its pictures again (those it has are kept by the core). */
		function reloadPictures(R) {
			if (!R || !R.pics) return;
			clearTimeout(R.pics.timer);
			R.pics.timer = null;
			R.pics.waiting.clear();
			setPicsNote(R, false);
			if (R.frame && R.frame.isConnected) R.frame.srcdoc = MS.frameDoc(R, R.frameDark);
		}

		/** mail:loading { messageId, attachmentId, retryAfter }: asked again after retryAfter (a few times) or with the live event. */
		function onPictureLoading(x) {
			const R = S.read;
			if (!R || !R.message || !x || x.messageId !== R.message.id) return;
			if (!R.pics) R.pics = { waiting: new Set(), tries: 0, timer: null, show: false };
			const P = R.pics;
			if (x.attachmentId) P.waiting.add(x.attachmentId);
			if (P.tries >= MS.BUSY_RETRIES) { setPicsNote(R, false); return; }
			setPicsNote(R, true);
			if (P.timer) return;
			const wait = Math.min(60, Math.max(1, Number(x.retryAfter) || 5)) * 1000;
			P.timer = setTimeout(() => {
				P.timer = null;
				if (S.read !== R) return;
				P.tries++;
				reloadPictures(R);
			}, wait);
		}
		api.onLoading && api.onLoading(onPictureLoading);

		async function loadAi(seq, id) {
			let r = await call(api.ai(id));
			if (seq !== S.readSeq) return;
			if (r && r.ok && r.ai.status === 'none') {
				S.read.aiBusy = true;
				renderPane();
				r = await call(api.runAi(id));
				if (seq !== S.readSeq) return;
				S.read.aiBusy = false;
			}
			if (r && r.ok) S.read.ai = r.ai;
			else if (r && r.code !== 'ai_off') S.read.aiError = errText(r);
			renderPane();
		}

		/** The conversation's mails (GET threads/<id>, oldest first, the open one among them). */
		async function loadThread(seq, threadId) {
			const R = S.read;
			if (!R || R.threadBusy) return;
			R.threadBusy = true;
			const r = await call(api.thread(threadId));
			if (seq !== S.readSeq || S.read !== R) return;
			R.threadBusy = false;
			if (r && r.ok) R.thread = r.items;
			else if (R.threadOpen) toast(errText(r), 'error');
			renderPane();
		}

		/** "Unterhaltung · n Mails": all its mails show (loaded now when not yet) or fold again. */
		function toggleThread() {
			const R = S.read;
			if (!R || !R.message) return;
			R.threadOpen = !R.threadOpen;
			if (R.threadOpen && !R.thread && R.message.threadId) loadThread(S.readSeq, R.message.threadId);
			renderPane();
		}

		async function loadSuggestions(seq, message) {
			const list = message.attachments.filter((a) => !a.inline && !a.savedTo && !a.suggestion).slice(0, 3);
			for (const a of list) {
				const r = await call(api.suggest(message.id, a.id));
				if (seq !== S.readSeq) return;
				if (r && r.ok) S.read.suggest.set(a.id, { suggestion: r.suggestion, duplicate: r.duplicate });
			}
			if (list.length) renderPane();
		}

		function renderPane() {
			if (S.compose && S.compose.frame && S.compose.frame.isConnected) editorHtml();
			// the same mail drawn again (its body, pictures, the theme): it stays where the wheel left it
			const was = pane.querySelector('.ml-read[data-id]');
			const wasFrame = was && was.querySelector('iframe.ml-frame');
			const keep = was && S.pane === 'read' && S.read && S.read.message && was.dataset.id === String(S.read.message.id)
				? { top: was.scrollTop, frameH: wasFrame ? wasFrame.style.height : '' } : null;
			clear(pane);
			if (S.view.kind === 'filing' || S.view.kind === 'outbox') { pane.hidden = S.pane !== 'compose'; if (S.pane === 'compose') renderCompose(); return; }
			pane.hidden = false;
			if (S.pane === 'compose' && S.compose) { renderCompose(); return; }
			if (S.pane === 'sender' && S.sender) { renderSender(); return; }
			if (S.pane === 'ask' && ask) { renderAsk(); return; }
			if (S.pane !== 'read' || !S.read) {
				pane.append(el('div', { class: 'ml-empty ml-pane-empty' }, [icon('mail', 34, '1.6'), el('p', { class: 'ml-p', text: t('mail.pickOne') })]));
				return;
			}
			const R = S.read;
			const m = R.message;
			if (R.loading || R.error) {
				pane.append(el('div', { class: 'ml-empty ml-pane-empty' }, [el('p', { class: 'ml-p', text: R.error || t('mail.loading') })]));
				return;
			}
			const acc = MS.accountOf(S.me, m.accountId);
			const bar = el('div', { class: 'ml-read-bar', role: 'toolbar', 'aria-label': t('mail.actions') });
			const tb = (ic, key, fn, primary) => el('button', { type: 'button', class: primary ? 'btn btn-sec btn-sm ml-read-btn' : 'ml-ib', title: t(key), 'aria-label': t(key), on: { click: fn } }, primary ? [icon(ic, 15), el('span', { text: t(key) })] : [icon(ic, 16)]);
			bar.append(...[
				tb('reply', 'mail.reply', () => openCompose({ mode: 'reply', message: m }), true),
				MS.canReplyAll(m, S.me) ? tb('replyAll', 'mail.replyAll', () => openCompose({ mode: 'replyAll', message: m }), true) : null,
				tb('forward', 'mail.forward', () => openCompose({ mode: 'forward', message: m }), true),
				el('span', { class: 'ml-grow' }),
				tb('archive', 'mail.act.archive', () => runAction('archive', [m])),
				tb('trash', 'mail.act.delete', () => runAction('delete', [m])),
				tb('junk', 'mail.act.junk', () => runAction('junk', [m])),
				tb(m.unread ? 'mailOpen' : 'mail', m.unread ? 'mail.act.markRead' : 'mail.act.markUnread', () => runAction('read', [m])),
				tb('flag', m.flagged ? 'mail.act.unflag' : 'mail.act.flag', () => runAction('flag', [m])),
				// "Hell anzeigen": this mail light as it was made (while the app is dark and mails are shown dark)
				appDark() && darkMails() && (R.docDark || (R.thread || []).some((x) => x.docDark))
					? tb(R.light ? 'moon' : 'sun', R.light ? 'mail.read.showDark' : 'mail.read.showLight', () => { R.light = !R.light; renderPane(); })
					: null,
				tb('more', 'mail.more', (e) => {
					const r = e.currentTarget.getBoundingClientRect();
					popMenu(r.left, r.bottom + 4, [
						['mail.act.move', 'move', () => moveTo([m])],
						[m.tab === 'other' ? 'mail.act.toRelevant' : 'mail.act.toOther', 'tab', () => setTab([m], m.tab === 'other' ? 'relevant' : 'other')],
						has('contacts') && contacts && m.from.email ? ['mail.con.saveContact', 'person', () => saveContact({ email: m.from.email, name: m.from.name, messageId: m.id })] : null,
					].filter(Boolean));
				}),
			].filter(Boolean));
			const scroll = el('div', { class: 'ml-read', 'data-id': String(m.id) });
			if (R.offline) scroll.append(el('div', { class: 'ml-banner' }, [icon('offline', 15), el('span', { text: t('mail.offlineMail') })]));
			scroll.append(el('h2', { class: 'ml-read-subj', text: m.subject || t('mail.noSubject') }));
			// the conversation: its line (a tap shows all its mails), the mails before this one above, those after it below
			const conv = S.me && S.me.settings.threads && m.threadCount > 1 && m.threadId ? MS.conversation(R.thread || [], m.id) : null;
			if (conv) {
				const count = Math.max(m.threadCount, (R.thread || []).length);
				const names = MS.participants(R.thread && R.thread.length ? R.thread : [m], t);
				scroll.append(el('button', { type: 'button', class: `ml-conv${R.threadOpen ? ' open' : ''}`, 'aria-expanded': R.threadOpen ? 'true' : 'false', title: t(R.threadOpen ? 'mail.thread.hide' : 'mail.thread.show'), on: { click: toggleThread } }, [
					el('span', { class: 'ml-conv-tx' }, [el('span', { class: 'ml-sub', text: t('mail.thread.count', { count }) }), el('span', { class: 'ml-conv-names', text: names.join(', ') })]),
					R.threadOpen && R.threadBusy ? el('span', { class: 'ml-sub', text: t('mail.loading') }) : null,
					el('span', { class: 'ml-conv-ic' }, [icon('chevDown', 14)]),
				]));
				if (R.threadOpen) for (const x of conv.older) scroll.append(threadCard(x));
			}
			const toLine = [...m.to, ...m.cc].map((a) => MS.senderName(a, t)).slice(0, 6).join(', ');
			scroll.append(el('div', { class: 'ml-read-from' }, [
				dot(acc ? acc.color : null),
				m.from.email
					? el('button', { type: 'button', class: 'ml-read-name ml-read-sender', title: t('mail.sender.show'), on: { click: () => openSender(m) } }, [el('span', { text: MS.senderName(m.from, t) })])
					: el('span', { class: 'ml-read-name', text: MS.senderName(m.from, t) }),
				m.from.email && m.from.name ? el('span', { class: 'ml-read-addr', text: `<${m.from.email}>` }) : null,
				el('span', { class: 'ml-grow' }),
				el('span', { class: 'ml-read-date', text: MS.fullDate(m.date, lang()) }),
			]));
			scroll.append(el('div', { class: 'ml-read-to', text: `${t('mail.to', { name: acc ? acc.name : '' })}${toLine ? ` · ${toLine}` : ''}` }));
			// Phase 2: the invitation's card above the text (Microsoft without the calendar right: "Kalender freigeben")
			if (has('calendar') && calendar && m.invite && !R.offline) scroll.append(calendar.inviteCard(m, { onDone: () => reloadRead(m.id) }));
			else if (has('calendar') && !m.invite && acc && (acc.missingScopes || []).length) {
				const row = S.items.find((x) => x.id === m.id);
				if (row && row.invite) scroll.append(consentBand(acc, 'mail.cal.inv.needConsent'));
			}
			// AI bar
			if (has('ai') && (R.ai || R.aiBusy || R.aiError)) scroll.append(aiCard(m, R));
			// attachments
			const atts = m.attachments.filter((a) => !a.inline);
			if (atts.length) {
				const box = el('div', { class: 'ml-atts' });
				for (const a of atts) box.append(attCard(m, a, R));
				if (atts.filter((a) => !MS.attScan(a, t).blocked).length > 1 && has('drive') && atts.some((a) => !a.savedTo && !MS.attScan(a, t).blocked)) {
					box.append(el('button', { type: 'button', class: 'btn btn-ghost btn-sm', on: { click: () => saveAll(m) } }, [icon('cloud', 14), el('span', { text: t('mail.drive.saveAll') })]));
				}
				scroll.append(box);
			}
			if (m.imagesBlocked) {
				scroll.append(el('div', { class: 'ml-banner is-info' }, [
					icon('image', 15),
					el('span', { class: 'ml-grow', text: t('mail.images.blocked') }),
					el('button', { type: 'button', class: 'btn btn-sec btn-xs', text: t('mail.images.once'), on: { click: () => allowImages(m, 'once') } }),
					m.from.email ? el('button', { type: 'button', class: 'btn btn-ghost btn-xs', text: t('mail.images.sender'), on: { click: () => allowImages(m, 'sender') } }) : null,
				]));
			}
			if (m.bodyMissing) {
				// the provider has not sent the body yet (the snippet below): it comes with the live event
				scroll.append(el('div', { class: 'ml-banner is-info' }, [
					icon('clock', 15),
					el('span', { class: 'ml-grow', text: t('mail.bodyMissing') }),
					el('button', { type: 'button', class: 'btn btn-sec btn-xs', text: R.bodyBusy ? t('mail.loading') : t('mail.retry'), disabled: R.bodyBusy || null, on: { click: () => refreshBody(m.id) } }),
				]));
			}
			R.picsNote = el('div', { class: 'ml-read-note', hidden: !(R.pics && R.pics.show) }, [icon('image', 13), el('span', { text: t('mail.picturesLoading') })]);
			scroll.append(R.picsNote);
			R.frame = null;
			if (!m.bodyMissing || m.html || m.text) {
				R.frameDark = readDark();
				R.frame = mailFrame(MS.frameDoc(R, R.frameDark), { title: m.subject || t('mail.noSubject'), dark: R.frameDark });
				// until it is measured again: the height it had (so the place in the mail can be kept)
				if (keep && keep.frameH) R.frame.style.height = keep.frameH;
				scroll.append(el('div', { class: `ml-frame-wrap${R.frameDark ? ' is-dark' : ''}` }, [R.frame]));
			}
			const notes = [];
			if (m.trackers > 0) notes.push(t('mail.trackers', { count: m.trackers }));
			if (!m.imagesBlocked && /gcmail:\/\/img\//.test(R.doc || '')) notes.push(t('mail.images.proxied'));
			const foot = el('div', { class: 'ml-read-foot' });
			if (notes.length) foot.append(el('span', { class: 'ml-read-note' }, [icon('shield', 13), el('span', { text: notes.join(' · ') })]));
			if (m.listUnsubscribe && m.listUnsubscribe.url) {
				foot.append(el('button', { type: 'button', class: 'btn btn-ghost btn-xs', text: t('mail.unsubscribe'), title: m.listUnsubscribe.url, on: { click: () => { if (window.gatecontrol && window.gatecontrol.shell) window.gatecontrol.shell.openExternal(m.listUnsubscribe.url); } } }));
			} else if (m.listUnsubscribe && m.listUnsubscribe.mail) {
				foot.append(el('button', { type: 'button', class: 'btn btn-ghost btn-xs', text: t('mail.unsubscribe'), title: m.listUnsubscribe.mail, on: { click: () => openCompose({ to: [{ name: null, email: m.listUnsubscribe.mail }], subject: 'unsubscribe', accountId: m.accountId }) } }));
			}
			if (foot.childNodes.length) scroll.append(foot);
			if (conv && R.threadOpen) for (const x of conv.newer) scroll.append(threadCard(x));
			// reply suggestions
			const replies = R.ai && R.ai.status === 'done' ? R.ai.replies : [];
			const bottom = el('div', { class: 'ml-read-bottom' });
			if (replies.length) {
				bottom.append(el('span', { class: 'ml-sub', text: t('mail.ai.replies') }));
				const row = el('div', { class: 'ml-sugs' });
				for (const r of replies) row.append(el('button', { type: 'button', class: 'ml-sug', title: r.text, text: r.label, on: { click: () => openCompose({ mode: 'reply', message: m, text: r.text }) } }));
				bottom.append(row);
				scroll.append(bottom);
			}
			pane.append(bar, scroll);
			if (keep && keep.top) scroll.scrollTop = keep.top;
		}

		function aiCard(m, R) {
			const card = el('div', { class: 'ml-card ml-ai' });
			card.append(el('span', { class: 'ml-ai-h' }, [icon('spark', 14), el('span', { text: t('mail.ai.short') })]));
			if (R.aiBusy) { card.append(el('span', { class: 'ml-sub', text: t('mail.ai.working') })); return card; }
			if (R.aiError) { card.append(el('span', { class: 'ml-sub', text: R.aiError })); return card; }
			const ai = R.ai;
			card.firstChild.append(el('button', { type: 'button', class: 'btn btn-ghost btn-xs ml-ai-again', text: t('mail.ai.again'), on: { click: async () => {
				const id = m.id;
				R.aiBusy = true;
				renderPane();
				const r = await call(api.runAi(id, true));
				if (!S.read || S.read.message.id !== id) return;
				S.read.aiBusy = false;
				if (r && r.ok) S.read.ai = r.ai;
				else toast(errText(r), 'error');
				renderPane();
			} } }));
			if (ai.summary) card.append(el('p', { class: 'ml-ai-sum', text: ai.summary }));
			else if (!ai.todos.length) card.append(el('span', { class: 'ml-sub', text: t('mail.ai.nothing') }));
			const chips = MS.todoChips(ai, features());
			if (chips.length) {
				const row = el('div', { class: 'ml-ai-todos' });
				const kindIcon = (c) => icon(c.kind === 'question' ? 'reply' : c.kind === 'amount' ? 'file' : 'check', 14);
				for (const c of chips) {
					if (c.task) {
						// Mail 1.19.0: a suggestion — „Als Aufgabe übernehmen“ / „Aus den Aufgaben nehmen“ (and the family calendar) in its menu
						const kids = [c.calendar ? icon('calendar', 14) : kindIcon(c), el('span', { text: c.text })];
						if (c.taken) kids.push(icon('check', 13));
						row.append(el('button', {
							type: 'button', class: `ml-chip ml-todo${c.taken ? ' is-taken' : ''}`, 'aria-haspopup': 'menu', 'data-index': String(c.index),
							title: t(c.taken ? 'mail.ai.taken' : 'mail.ai.suggestion'),
							on: { click: (e) => {
								const b = e.currentTarget;
								const r = b.getBoundingClientRect();
								const items = [[c.taken ? 'mail.ai.untask' : 'mail.ai.task', c.taken ? 'close' : 'plus', () => taskTodo(m, c.index, !c.taken)]];
								if (c.calendar) items.push(['mail.ai.toCalendar', 'calendar', async () => {
									const res = await call(api.todo(m.id, c.index));
									if (res && res.ok) toast(t('mail.ai.inCalendar', { where: res.where || '' }), 'success');
									else toast(errText(res), 'error');
								}]);
								popMenu(r.left, r.bottom + 4, items);
							} },
						}, kids));
					} else if (c.calendar) {
						row.append(el('button', { type: 'button', class: 'ml-chip ml-todo', title: t('mail.ai.toCalendar'), on: { click: async (e) => {
							const b = e.currentTarget;
							b.disabled = true;
							const r = await call(api.todo(m.id, c.index));
							b.disabled = false;
							if (r && r.ok) { toast(t('mail.ai.inCalendar', { where: r.where || '' }), 'success'); b.classList.add('on'); }
							else toast(errText(r), 'error');
						} } }, [icon('calendar', 14), el('span', { text: c.text })]));
					} else {
						row.append(el('span', { class: 'ml-chip ml-todo is-static' }, [kindIcon(c), el('span', { text: c.text })]));
					}
				}
				card.append(row);
			}
			return card;
		}

		/** Mail 1.19.0: a to-do of the AI into „Notizen & Aufgaben“ (or out again) — shown at once, back on a refusal. */
		async function taskTodo(m, index, on) {
			const id = m.id;
			const set = (v) => { if (S.read && S.read.message.id === id && S.read.ai) { S.read.ai = MS.withTaken(S.read.ai, index, v); renderPane(); } };
			set(on);
			const r = await call(api.todo(id, index, { action: on ? 'task' : 'untask' }));
			if (r && r.ok) {
				set(!!r.taken);
				toast(t(r.taken ? 'mail.ai.tasked' : 'mail.ai.untasked'), 'success');
			} else {
				set(!on);
				toast(errText(r), 'error');
			}
		}

		function attCard(m, a, R) {
			const attSub = el('span', { class: 'ml-sub' });
			if (R.attEls) R.attEls.set(a.id, attSub);
			attLabel(R, a);
			const ft = MS.fileTag(a.name, a.mime);
			const tag = el('span', { class: 'ml-ftag', text: ft.tag });
			const [bg, fg] = TONE[ft.tone] || TONE.muted;
			tag.style.background = bg;
			tag.style.color = fg;
			// Mail 1.8 'scan': blocked / removed → the reason instead of open, save and "In Drive ablegen"
			const sc = MS.attScan(a, t);
			const card = el('div', { class: `ml-card ml-att${sc.blocked ? ' is-blocked' : ''}` });
			card.append(el('div', { class: 'ml-att-top' }, [
				tag,
				el('span', { class: 'ml-att-tx' }, [el('span', { class: 'ml-att-name', text: a.name, title: a.name }), attSub]),
				sc.blocked ? null : el('button', { type: 'button', class: 'ml-ib', title: t('mail.att.open'), 'aria-label': t('mail.att.open'), on: { click: () => openAtt(m, a) } }, [icon('open', 15)]),
				sc.blocked ? null : el('button', { type: 'button', class: 'ml-ib', title: t('mail.att.save'), 'aria-label': t('mail.att.save'), on: { click: () => saveAtt(m, a) } }, [icon('down', 15)]),
			]));
			if (sc.chip) card.append(scanChip(sc.chip));
			if (sc.blocked) {
				card.append(el('div', { class: 'scan-reason', 'data-tone': sc.chip ? sc.chip.tone : 'blocked', role: 'note' }, [icon('shield', 14), el('span', { text: sc.reason })]));
				return card;
			}
			if (!has('drive')) return card;
			if (a.savedTo) {
				card.append(el('div', { class: 'ml-att-saved' }, [icon('check', 14), el('span', { text: t('mail.drive.savedIn', { where: a.savedTo.where || '' }) })]));
				return card;
			}
			const extra = R.suggest.get(a.id);
			const s = a.suggestion || (extra && extra.suggestion) || null;
			if (extra && extra.duplicate) card.append(el('span', { class: 'ml-sub', text: t('mail.drive.duplicate') }));
			if (s) {
				card.append(el('div', { class: 'ml-att-sug' }, [
					el('span', { class: 'ml-sub', text: t('mail.drive.saveAs') }),
					el('span', { class: 'ml-att-sugname', text: s.name || a.name }),
					el('span', { class: 'ml-sub', text: MS.suggestionLine(s, t) }),
				]));
			}
			const remember = el('input', { type: 'checkbox', class: 'ml-check' });
			const sender = MS.senderName(m.from, t);
			card.append(el('div', { class: 'ml-att-acts' }, [
				el('button', { type: 'button', class: 'btn btn-pri btn-sm ml-grow', text: t('mail.drive.save'), on: { click: () => saveToDrive(m, a, { folderId: s ? null : undefined, remember: remember.checked }, !s) } }),
				el('button', { type: 'button', class: 'btn btn-sec btn-sm', text: t('mail.drive.other'), on: { click: () => saveToDrive(m, a, { remember: remember.checked }, true) } }),
			]));
			if (m.from.email) card.append(el('label', { class: 'ml-check-row' }, [remember, el('span', { text: t('mail.drive.remember', { sender }) })]));
			return card;
		}

		/** The chip of the virus scan (scan-state.js chip()) — the long text as tooltip. */
		function scanChip(c) {
			return el('span', { class: 'scan-chip', 'data-tone': c.tone, 'data-scan': c.kind, title: c.title }, [c.tone === 'quiet' ? null : icon('shield', 12), el('span', { text: c.text })]);
		}

		/** Mail 1.8 'scan': a marked attachment (not blocked) — „Nur öffnen, wenn du vertraust“ first → true to go on. */
		function askScan(a) {
			const sc = MS.attScan(a, t);
			if (!sc.warn || !root.GCScanState) return Promise.resolve(true);
			const q = root.GCScanState.warnAsk(a.scan, a.name, t);
			return new Promise((resolve) => {
				let yes = false;
				const dlg = openDialog({ title: q.title, closeLabel: t('mail.close'), onClose: () => resolve(yes) });
				dlg.body.append(el('p', { class: 'ml-p', text: q.text }));
				dlg.foot.append(
					el('button', { type: 'button', class: 'btn btn-sec', text: t('mail.cancel'), on: { click: () => dlg.close() } }),
					el('button', { type: 'button', class: 'btn btn-danger', text: q.confirm, on: { click: () => { yes = true; dlg.close(); } } }),
				);
			});
		}

		/** Another mail of the conversation: sender, date and preview; unfolds to its body and "Mail öffnen". */
		function threadCard(x) {
			const card = el('details', { class: 'ml-card ml-thread', 'data-id': String(x.id) });
			const acc = MS.accountOf(S.me, x.accountId);
			const av = el('span', { class: 'ml-av ml-av-sm', text: MS.initials(x.from) });
			av.style.background = acc ? acc.color : 'var(--faint)';
			card.append(el('summary', { class: 'ml-thread-h' }, [
				av,
				el('span', { class: 'ml-read-name', text: MS.senderName(x.from, t) }),
				el('span', { class: 'ml-row-snip ml-grow', text: x.snippet || '' }),
				el('span', { class: 'ml-read-date', text: MS.timeLabel(x.date, Date.now(), lang(), t) }),
			]));
			card.addEventListener('toggle', () => {
				if (card.open && !card.querySelector('iframe')) {
					const dark = readDark();
					card.append(mailFrame(MS.frameDoc(x, dark), { title: x.subject || '', dark }));
					card.append(el('div', { class: 'ml-thread-foot' }, [el('button', { type: 'button', class: 'btn btn-ghost btn-xs', text: t('mail.thread.open'), on: { click: () => openMessage(x.id) } })]));
				}
			}, { once: false });
			return card;
		}

		// ── A sender (a tap on the sender of a mail) ─────

		/** The sender's page: who it is (the contacts' name when there is one), "Mail schreiben", "Adresse kopieren", their mails in the account. */
		async function openSender(m) {
			const email = m.from && m.from.email;
			if (!email) return;
			const seq = ++S.senderSeq;
			S.sender = { email, name: m.from.name || null, accountId: m.accountId, messageId: m.id || null, contact: null, lookup: null, photo: null, items: [], next: null, loading: true, error: null, back: S.read };
			S.pane = 'sender';
			renderPane();
			if (has('contacts') && api.lookup) {
				// Phase 2: the real contact (GET cards/lookup), its photo
				call(api.lookup(email)).then((r) => {
					if (seq !== S.senderSeq || !S.sender || !r || !r.ok) return;
					S.sender.lookup = r;
					if (S.pane === 'sender') renderPane();
					const c = r.card;
					if (c && c.photo) call(api.cardPhoto(c.id, c.photo.etag)).then((p) => { if (seq === S.senderSeq && S.sender && p && p.ok) { S.sender.photo = p.url; if (S.pane === 'sender') renderPane(); } });
				});
			} else {
				call(api.contacts(email)).then((r) => {
					if (seq !== S.senderSeq || !S.sender || !r || !r.ok) return;
					S.sender.contact = MS.contactOf(r.items, email);
					if (S.pane === 'sender') renderPane();
				});
			}
			await loadSender(seq);
		}

		async function loadSender(seq, more = false) {
			const P = S.sender;
			if (!P) return;
			P.loading = true;
			const r = await call(api.search({ from: P.email, box: P.accountId || undefined, cursor: more ? P.next : undefined }));
			if (seq !== S.senderSeq || S.sender !== P) return;
			P.loading = false;
			if (r && r.ok) {
				const got = MS.fromSender(r.items, P.email);
				P.items = more ? MS.mergeItems(P.items, got) : got;
				P.next = r.next || null;
				P.error = null;
			} else P.error = errText(r);
			if (S.pane === 'sender') renderPane();
		}

		function renderSender() {
			const P = S.sender;
			const acc = MS.accountOf(S.me, P.accountId);
			const card = P.lookup && P.lookup.card;
			const person = P.lookup && P.lookup.person;
			const name = (card && (card.name.display || [card.name.given, card.name.family].filter(Boolean).join(' '))) || (P.contact && P.contact.name) || (person && person.name) || P.name || P.email;
			const bar = el('div', { class: 'ml-read-bar', role: 'toolbar', 'aria-label': t('mail.actions') }, [
				el('button', { type: 'button', class: 'ml-ib', title: t('mail.sender.back'), 'aria-label': t('mail.sender.back'), on: { click: () => { S.pane = S.read ? 'read' : 'empty'; renderPane(); } } }, [icon('back', 16)]),
				el('span', { class: 'ml-sub', text: t('mail.sender.title') }),
			]);
			const scroll = el('div', { class: 'ml-read ml-sender' });
			const av = el('span', { class: 'ml-av ml-av-lg', text: MS.initials({ name: name === P.email ? null : name, email: P.email }) });
			av.style.background = acc ? acc.color : 'var(--faint)';
			if (P.photo) { clear(av); av.append(el('img', { src: P.photo, alt: '', draggable: 'false' })); av.classList.add('has-photo'); }
			scroll.append(el('div', { class: 'ml-sender-head' }, [
				av,
				el('span', { class: 'ml-sender-tx' }, [
					el('h2', { class: 'ml-read-subj ml-sender-name', text: name }),
					card && (card.title || card.company) ? el('span', { class: 'ml-sender-job', text: [card.title, card.company].filter(Boolean).join(' · ') }) : null,
					name !== P.email ? el('span', { class: 'ml-read-addr ml-sender-mail', text: P.email }) : null,
					// a GateControl person (the same server): as before
					(P.contact || person) && !card ? el('span', { class: 'ml-sub ml-sender-contact', text: t('mail.sender.inContacts') }) : null,
				]),
			]));
			if (card && card.phones.length) {
				const nums = el('div', { class: 'ml-sender-phones' });
				for (const ph of card.phones) {
					nums.append(el('button', { type: 'button', class: 'ml-chip ml-sender-phone', title: t('mail.con.call'), on: { click: () => call(api.call(ph.value)).then((r) => { if (!r || !r.ok) toast(t('mail.con.noPhoneApp'), 'error'); }) } }, [icon('phone', 14), el('span', { text: `${t(`mail.con.type.phone.${ph.type}`)} · ${ph.value}` })]));
				}
				scroll.append(nums);
			}
			scroll.append(el('div', { class: 'ml-sender-acts' }, [
				has('contacts') && contacts && card ? el('button', { type: 'button', class: 'btn btn-sec btn-sm ml-sender-open', on: { click: () => openContact(card.id) } }, [icon('person', 15), el('span', { text: t('mail.con.open') })]) : null,
				has('contacts') && contacts && P.lookup && !card ? el('button', { type: 'button', class: 'btn btn-sec btn-sm ml-sender-save', on: { click: () => saveContact({ email: P.email, name: P.name, messageId: P.messageId }) } }, [icon('person', 15), el('span', { text: t('mail.con.saveContact') })]) : null,
				el('button', { type: 'button', class: 'btn btn-pri btn-sm', on: { click: () => openCompose({ to: [{ name: P.name, email: P.email }], accountId: P.accountId }) } }, [icon('pen', 15), el('span', { text: t('mail.sender.write') })]),
				el('button', { type: 'button', class: 'btn btn-sec btn-sm', on: { click: () => {
					const done = () => toast(t('mail.sender.copied'), 'success');
					if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(P.email).then(done).catch(() => toast(t('mail.err.failed'), 'error'));
				} } }, [icon('copy', 15), el('span', { text: t('mail.sender.copy') })]),
			]));
			scroll.append(el('h3', { class: 'ml-lab ml-sender-lab', text: acc ? t('mail.sender.mailsIn', { name: acc.name }) : t('mail.sender.mails') }));
			const rows = el('div', { class: 'ml-rows ml-sender-rows', role: 'listbox', 'aria-label': t('mail.sender.mails') });
			for (const x of P.items) rows.append(rowEl(x));
			if (P.loading) rows.append(el('div', { class: 'ml-empty' }, [el('p', { class: 'ml-p', text: t('mail.loading') })]));
			else if (P.error && !P.items.length) rows.append(el('div', { class: 'ml-empty' }, [el('p', { class: 'ml-p', text: P.error }), el('button', { type: 'button', class: 'btn btn-sec', text: t('mail.retry'), on: { click: () => loadSender(S.senderSeq) } })]));
			else if (!P.items.length) rows.append(el('div', { class: 'ml-empty' }, [el('p', { class: 'ml-p', text: t('mail.sender.none') })]));
			else if (P.next) rows.append(el('button', { type: 'button', class: 'btn btn-ghost btn-sm ml-more', text: t('mail.more'), on: { click: () => loadSender(S.senderSeq, true) } }));
			scroll.append(rows);
			pane.append(bar, scroll);
		}

		async function allowImages(m, allow) {
			const r = await call(api.allowImages(m.id, allow));
			if (!r || !r.ok) { toast(errText(r), 'error'); return; }
			if (S.read && S.read.message.id === m.id) {
				S.read.message = r.message;
				S.read.doc = r.doc;
				S.read.docDark = r.docDark;
				renderPane();
			}
			if (allow === 'sender') toast(t('mail.images.senderDone', { sender: MS.senderName(m.from, t) }), 'success');
		}

		/** The size below an attachment's name, "Wird gerade geladen …" while it is fetched or still on its way. */
		function attLabel(R, a) {
			const e = R && R.attEls && R.attEls.get(a.id);
			if (e) e.textContent = R.atts && R.atts.has(a.id) ? t('mail.att.loading') : MS.bytes(a.size, lang());
		}

		/**
		 * Opens an attachment. While the provider still sends it (409 busy, reason 'loading') it shows "Wird gerade
		 * geladen …" and asks again after retryAfter (MS.BUSY_RETRIES times) or at once with the live event.
		 */
		async function openAtt(m, a) {
			const R = S.read;
			if (!R || !R.atts || R.atts.has(a.id)) return;
			if (MS.attScan(a, t).blocked) { toast(MS.attScan(a, t).reason, 'error'); return; }
			if (!(await askScan(a)) || S.read !== R || R.atts.has(a.id)) return;
			const w = { tries: 0, scanTries: 0, timer: null, inFlight: false, run: null };
			w.run = async () => {
				clearTimeout(w.timer);
				w.timer = null;
				w.inFlight = true;
				const r = await call(api.openAttachment(m.id, a.id, { name: a.name, mime: a.mime }));
				w.inFlight = false;
				if (S.read !== R) return;
				const b = MS.busyRetry(r);
				if (b && b.loading && w.tries < MS.BUSY_RETRIES) {
					w.tries++;
					w.timer = setTimeout(w.run, b.waitMs);
					return;
				}
				// Mail 1.8: the virus scan still checks the copy — "Wird geprüft …", again after its Retry-After (twice)
				const wait = root.GCScanState ? root.GCScanState.retryDelay(r, w.scanTries) : null;
				if (wait) {
					if (!w.scanTries) toast(errText(r), 'info');
					w.scanTries++;
					w.timer = setTimeout(w.run, wait);
					return;
				}
				R.atts.delete(a.id);
				attLabel(R, a);
				if (r && r.ok) return;
				// blocked or removed meanwhile: show it so
				if (r && r.scan) { a.scan = r.scan; renderPane(); }
				else if (r && r.code === 'attachment_removed') { a.scan = { state: 'infected', blocked: true, finding: null, removed: true }; renderPane(); }
				if (r && r.code === 'unsafe') { toast(t('mail.att.unsafe'), 'error'); return; }
				toast(attErr(r), 'error');
			};
			R.atts.set(a.id, w);
			attLabel(R, a);
			w.run();
		}

		async function saveAtt(m, a) {
			if (MS.attScan(a, t).blocked) { toast(MS.attScan(a, t).reason, 'error'); return; }
			if (!(await askScan(a))) return;
			const r = await call(api.saveAttachment(m.id, a.id, { name: a.name }));
			if (r && r.ok) toast(t('mail.att.saved'), 'success');
			else if (r && r.code !== 'cancelled') toast(attErr(r), 'error');
		}

		async function pickDriveFolder(title) {
			if (!o.driveView || !o.driveApi) return null;
			return o.driveView.pickFolder({ api: o.driveApi, t, title, confirm: t('mail.drive.pickHere') });
		}

		async function saveToDrive(m, a, opts, pick) {
			let folderId = null;
			if (pick) {
				const p = await pickDriveFolder(t('mail.drive.pickTitle'));
				if (!p || !p.folderId) return;
				folderId = p.folderId;
			}
			const r = await call(api.saveToDrive(m.id, a.id, { folderId, remember: opts.remember === true }));
			if (!r || !r.ok) { toast(attErr(r), 'error'); return; }
			a.savedTo = r.savedTo;
			toast(t('mail.drive.savedIn', { where: r.savedTo.where || '' }), 'success');
			const row = S.items.find((x) => x.id === m.id);
			if (row) row.savedToDrive = true;
			if (S.read && S.read.message.id === m.id) renderPane();
		}

		async function saveAll(m) {
			const r = await call(api.saveAll(m.id));
			if (!r || !r.ok) { toast(errText(r), 'error'); return; }
			for (const s of r.saved) { const a = m.attachments.find((x) => x.id === s.attachmentId); if (a) a.savedTo = s.savedTo; }
			toast(r.failed.length ? t('mail.drive.savedSome', { saved: r.saved.length, failed: r.failed.length }) : t('mail.drive.savedAll', { count: r.saved.length }), r.failed.length ? 'info' : 'success');
			if (S.read && S.read.message.id === m.id) renderPane();
		}

		// ── Zum Ablegen ──────────────────────────────────

		function renderFiling() {
			clear(listCol);
			const head = MS.viewTitle(S.view, S.me, S.folders, t);
			const allBtn = S.filing.some((f) => f.suggestion) ? el('button', { type: 'button', class: 'btn btn-ghost btn-sm', text: t('mail.filing.all'), on: { click: () => fileAll() } }) : null;
			listCol.append(el('div', { class: 'ml-head' }, [el('div', { class: 'ml-head-tx' }, [el('h1', { class: 'ml-h', text: head.title })]), allBtn]));
			listCol.append(el('p', { class: 'ml-p ml-filing-intro', text: t('mail.filing.intro') }));
			const rows = el('div', { class: 'ml-rows ml-filing' });
			if (!S.filing.length) rows.append(el('div', { class: 'ml-empty' }, [icon('check', 26), el('p', { class: 'ml-p', text: t('mail.filing.empty') })]));
			for (const f of S.filing) {
				const acc = MS.accountOf(S.me, f.accountId);
				const ft = MS.fileTag(f.name, null);
				const tag = el('span', { class: 'ml-ftag', text: ft.tag });
				const [bg, fg] = TONE[ft.tone] || TONE.muted;
				tag.style.background = bg;
				tag.style.color = fg;
				const pct = MS.confidence(f.suggestion);
				rows.append(el('div', { class: 'ml-card ml-file' }, [
					el('div', { class: 'ml-att-top' }, [tag, el('span', { class: 'ml-att-tx' }, [
						el('span', { class: 'ml-att-name', text: f.name }),
						el('span', { class: 'ml-sub ml-file-from' }, [dot(acc ? acc.color : null), el('span', { text: [MS.senderName(f.from, t), acc ? acc.name : null].filter(Boolean).join(' · ') })]),
					])]),
					f.suggestion ? el('span', { class: 'ml-sub' }, [t('mail.filing.suggestion'), ' ', el('b', { text: f.suggestion.path || f.suggestion.where || '' }), pct !== null ? ` · ${t('mail.drive.sure', { pct })}` : '']) : el('span', { class: 'ml-sub', text: t('mail.filing.noSuggestion') }),
					el('div', { class: 'ml-att-acts' }, [
						f.suggestion ? el('button', { type: 'button', class: 'btn btn-pri btn-sm', 'data-del': 'mail-filing', 'data-del-id': f.id, text: t('mail.filing.file'), on: { click: () => fileOne(f, null) } }) : null,
						el('button', { type: 'button', class: 'btn btn-sec btn-sm', text: t('mail.drive.other'), on: { click: async () => { const p = await pickDriveFolder(t('mail.drive.pickTitle')); if (p && p.folderId) fileOne(f, p.folderId); } } }),
						el('button', { type: 'button', class: 'btn btn-ghost btn-sm', 'data-del': 'mail-filing', 'data-del-id': f.id, text: t('mail.filing.dismiss'), on: { click: () => dismissOne(f) } }),
					]),
				]));
			}
			const auto = ((S.me && S.me.accounts) || []).map((a) => `${a.name}: ${t(`mail.settings.attachments.${a.attachments}`)}`).join(' · ');
			if (auto) rows.append(el('p', { class: 'ml-note', text: t('mail.filing.perAccount', { list: auto }) }));
			listCol.append(rows);
		}

		async function fileOne(f, folderId) {
			const r = await call(api.confirmFiling(f.id, folderId ? { folderId } : {}));
			if (!r || !r.ok) { toast(errText(r), 'error'); return false; }
			S.filing = S.filing.filter((x) => x.id !== f.id);
			toast(t('mail.drive.savedIn', { where: r.savedTo.where || '' }), 'success');
			renderFiling();
			renderMenu();
			return true;
		}

		async function fileAll() {
			for (const f of S.filing.filter((x) => x.suggestion)) {
				const r = await call(api.confirmFiling(f.id, {}));
				if (!r || !r.ok) { toast(errText(r), 'error'); break; }
				S.filing = S.filing.filter((x) => x.id !== f.id);
			}
			renderFiling();
			renderMenu();
		}

		async function dismissOne(f) {
			const r = await call(api.dismissFiling(f.id));
			if (!r || !r.ok) { toast(errText(r), 'error'); return; }
			S.filing = S.filing.filter((x) => x.id !== f.id);
			renderFiling();
			renderMenu();
		}

		// ── Postausgang ──────────────────────────────────

		function renderOutbox() {
			clear(listCol);
			listCol.append(el('div', { class: 'ml-head' }, [el('div', { class: 'ml-head-tx' }, [el('h1', { class: 'ml-h', text: t('mail.outbox.title') })])]));
			const rows = el('div', { class: 'ml-rows ml-filing' });
			if (!S.outbox.length) rows.append(el('div', { class: 'ml-empty' }, [icon('check', 26), el('p', { class: 'ml-p', text: t('mail.outbox.empty') })]));
			for (const x of S.outbox) {
				const acc = MS.accountOf(S.me, x.accountId);
				const st = x.state === 'failed' ? t('mail.outbox.failed', { error: MS.outboxError(x.error, t, x.errorName) }) : x.state === 'sending' ? t('mail.outbox.sending') : t('mail.outbox.waiting', { at: MS.fullDate(x.sendAt, lang()) });
				rows.append(el('div', { class: `ml-card ml-file${x.state === 'failed' ? ' is-failed' : ''}` }, [
					el('div', { class: 'ml-att-top' }, [icon(x.state === 'failed' ? 'alert' : 'clock', 18), el('span', { class: 'ml-att-tx' }, [
						el('span', { class: 'ml-att-name', text: x.subject || t('mail.noSubject') }),
						el('span', { class: 'ml-sub ml-file-from' }, [dot(acc ? acc.color : null), el('span', { text: [acc ? acc.name : null, st].filter(Boolean).join(' · ') })]),
					])]),
					x.state !== 'sending' ? el('div', { class: 'ml-att-acts' }, [el('button', { type: 'button', class: 'btn btn-sec btn-sm', text: t('mail.outbox.edit'), on: { click: () => takeBack(x.id) } })]) : null,
				]));
			}
			listCol.append(rows);
		}

		async function takeBack(outboxId) {
			const r = await call(api.cancelSend(outboxId));
			if (!r || !r.ok) { toast(errText(r), 'error'); return; }
			if (S.undo && S.undo.outboxId === outboxId) endUndo();
			loadOutbox();
			if (r.draft) openCompose({ draft: r.draft });
			else toast(t('mail.outbox.back'), 'success');
		}

		// ── Undo bar ─────────────────────────────────────

		function endUndo() {
			if (!S.undo) return;
			clearInterval(S.undo.timer);
			S.undo = null;
			undoBar.hidden = true;
			clear(undoBar);
		}

		function startUndo(r) {
			endUndo();
			const scheduled = r.sendAt && r.sendAt > r.undoUntil + 1000;
			S.undo = { outboxId: r.outboxId, until: scheduled ? Date.now() + 10000 : r.undoUntil, sendAt: r.sendAt, scheduled, timer: null };
			const text = el('span', { class: 'ml-grow' });
			const btn = el('button', { type: 'button', class: 'btn btn-sec btn-sm', text: t('mail.undo'), on: { click: () => takeBack(r.outboxId) } });
			clear(undoBar);
			undoBar.append(icon(scheduled ? 'clock' : 'send', 16), text, btn);
			undoBar.hidden = false;
			const tick = () => {
				const left = MS.undoLeft(S.undo.until, Date.now());
				if (left <= 0) { endUndo(); if (!scheduled) loadOutbox(); return; }
				text.textContent = scheduled ? t('mail.scheduled', { at: MS.fullDate(r.sendAt, lang()) }) : t('mail.sending', { s: left });
			};
			tick();
			S.undo.timer = setInterval(tick, 250);
		}

		// ── Writing ──────────────────────────────────────

		function defaultAccountId() {
			const accs = (S.me && S.me.accounts) || [];
			const v = S.lastBox;
			if (v.box !== 'all' && accs.some((a) => a.id === v.box)) return v.box;
			return accs.length ? accs[0].id : null;
		}

		/**
		 * Opens the editor: { mode, message, text } (reply / reply all / forward, prefilled by the server), { draft }
		 * (a draft again), { to, subject, accountId } (new).
		 */
		async function openCompose(x) {
			if (S.compose && !(await leaveCompose())) return;
			const accs = (S.me && S.me.accounts) || [];
			if (!accs.length) { openSettings({ focusAdd: true }); return; }
			const C = {
				draftId: null, accountId: x.accountId || defaultAccountId(), to: x.to || [], cc: [], bcc: [], subject: x.subject || '',
				atts: [], warnings: [], mode: x.mode || null, html: '', dirty: false, saving: null, uploading: 0, frame: null, showCc: false, title: t('mail.compose.new'),
			};
			const acc = () => MS.accountOf(S.me, C.accountId);
			if (x.draft) {
				Object.assign(C, { draftId: x.draft.id, accountId: x.draft.accountId || C.accountId, to: x.draft.to, cc: x.draft.cc, bcc: x.draft.bcc, subject: x.draft.subject, atts: x.draft.attachments, warnings: x.draft.warnings, html: x.draft.html, title: t('mail.compose.draft') });
			} else if (x.mode && x.message) {
				const body = { replyTo: x.message.id, mode: x.mode };
				if (x.mode === 'forward') body.attachments = x.message.attachments.filter((a) => !a.inline).map((a) => ({ messageId: x.message.id, attachmentId: a.id }));
				S.compose = { busy: true, title: t(`mail.compose.${x.mode}`) };
				S.pane = 'compose';
				renderPane();
				const r = await call(api.createDraft(body));
				if (!r || !r.ok) { S.compose = null; S.pane = S.read ? 'read' : 'empty'; renderPane(); toast(errText(r), 'error'); return; }
				const d = r.draft;
				Object.assign(C, { draftId: d.id, accountId: d.accountId || x.message.accountId, to: d.to, cc: d.cc, bcc: d.bcc, subject: d.subject, atts: d.attachments, warnings: d.warnings, title: t(`mail.compose.${x.mode}`) });
				const a = acc();
				C.html = (x.text ? MS.textToHtml(x.text) : '<p><br></p>') + MS.signatureHtml(a && a.signature) + d.html;
				C.dirty = !!x.text;
			} else {
				const a = acc();
				C.html = `<p><br></p>${MS.signatureHtml(a && a.signature)}`;
			}
			C.showCc = C.cc.length > 0 || C.bcc.length > 0;
			S.compose = C;
			S.pane = 'compose';
			const doc = await call(api.editor(C.html));
			C.doc = doc && doc.ok ? doc.doc : '';
			C.docHtml = C.html;
			renderPane();
			if (C.dirty) scheduleSave();
		}

		function editorHtml() {
			const C = S.compose;
			try {
				const d = C && C.frame && C.frame.contentDocument;
				if (d && d.body && d.body.isContentEditable !== undefined && C.frameReady) { C.html = d.body.innerHTML; C.captured = true; }
			} catch { /* frame gone */ }
			return C ? C.html : '';
		}

		let saveTimer = null;
		let watchTimer = null;
		function scheduleSave() {
			const C = S.compose;
			if (!C) return;
			C.dirty = true;
			clearTimeout(saveTimer);
			saveTimer = setTimeout(() => { saveDraft().catch(() => {}); }, SAVE_DELAY_MS);
		}

		/** Saves the draft now (made on the first save) → the draft, or null on failure (toast). */
		async function saveDraft({ quiet = false } = {}) {
			const C = S.compose;
			if (!C) return null;
			clearTimeout(saveTimer);
			if (C.saving) await C.saving.catch(() => {});
			if (S.compose !== C) return null;
			editorHtml();
			const body = {
				accountId: C.accountId, to: C.to, cc: C.cc, bcc: C.bcc, subject: C.subject, html: C.html,
				attachments: C.atts.map((a) => (a.pending ? a.pending : { id: a.id })),
			};
			C.dirty = false;
			const p = call(C.draftId ? api.updateDraft(C.draftId, body) : api.createDraft(body));
			C.saving = p;
			const r = await p;
			C.saving = null;
			if (S.compose !== C) return r && r.ok ? r.draft : null;
			if (!r || !r.ok) {
				C.dirty = true;
				if (!quiet) toast(errText(r), 'error');
				return null;
			}
			C.draftId = r.draft.id;
			// what changed meanwhile stays (pending attachments added during the save)
			const sent = new Set(body.attachments.map((a) => JSON.stringify(a)));
			const later = C.atts.filter((a) => a.pending && !sent.has(JSON.stringify(a.pending)));
			// files of this PC stay marked (a Microsoft account cannot send them)
			const known = new Map(C.atts.filter((a) => a.id).map((a) => [a.id, !!a.foreign]));
			const fromPc = body.attachments.filter((a) => a.mediaId).map((a) => a.name);
			C.atts = r.draft.attachments.map((a) => ({ ...a, foreign: known.has(a.id) ? known.get(a.id) : fromPc.includes(a.name) })).concat(later);
			C.warnings = r.draft.warnings;
			if (later.length) scheduleSave();
			renderComposeParts();
			return r.draft;
		}

		/** Leaving the editor: saved as a draft (nothing typed: nothing kept) → true when it may close. */
		async function leaveCompose() {
			const C = S.compose;
			if (!C) return true;
			if (C.busy) return false;
			editorHtml();
			if (C.dirty || C.saving) {
				const d = await saveDraft({ quiet: true });
				if (!d && C.dirty) {
					toast(t('mail.compose.notSaved'), 'error');
					return false;
				}
				toast(t('mail.compose.savedDraft'), 'info');
			}
			closeCompose();
			return true;
		}

		function closeCompose() {
			clearTimeout(saveTimer);
			clearInterval(watchTimer);
			S.compose = null;
			S.pane = S.read ? 'read' : 'empty';
			renderPane();
		}

		async function discard() {
			const C = S.compose;
			if (!C) return;
			if (C.draftId) {
				const r = await call(api.deleteDraft(C.draftId));
				if (!r || !r.ok) { toast(errText(r), 'error'); return; }
			}
			closeCompose();
			toast(t('mail.compose.discarded'), 'info');
		}

		async function send(sendAt = null) {
			const C = S.compose;
			if (!C || C.busy) return;
			flushRecipients();
			if (!C.to.length && !C.cc.length && !C.bcc.length) { toast(t('mail.compose.noRecipients'), 'error'); return; }
			if (C.badRecipients) { toast(t('mail.compose.badRecipients'), 'error'); return; }
			if (C.uploading) { toast(t('mail.compose.uploading'), 'error'); return; }
			if (msBlocked(C)) { C.unsupported = true; renderComposeParts(); toast(t('mail.compose.msUnsupported'), 'error'); return; }
			C.busy = true;
			renderComposeParts();
			const d = await saveDraft();
			if (!d) { C.busy = false; renderComposeParts(); return; }
			const r = await call(api.send(d.id, sendAt));
			C.busy = false;
			if (r && r.code === 'attachments_unsupported') { C.unsupported = true; renderComposeParts(); toast(t('mail.compose.msUnsupported'), 'error'); return; }
			if (r && (r.code === 'attachment_blocked' || r.code === 'attachment_gone')) { askRemoveBlocked(r, sendAt); return; }
			if (!r || !r.ok) { toast(errText(r), 'error'); renderComposeParts(); return; }
			closeCompose();
			startUndo(r);
			loadOutbox();
		}

		function schedule() {
			const now = Date.now();
			const dlg = openDialog({ title: t('mail.schedule.title'), closeLabel: t('mail.close') });
			for (const p of MS.sendPresets(now)) {
				dlg.body.append(el('button', { type: 'button', class: 'ml-pick-row', on: { click: () => { dlg.close(); send(p.at); } } }, [icon('clock', 15), el('span', { class: 'ml-grow', text: t(p.key) }), el('span', { class: 'ml-sub', text: MS.fullDate(p.at, lang()) })]));
			}
			const inId = nextId('ml-at');
			const input = el('input', { id: inId, type: 'datetime-local', class: 'ml-input', value: MS.localInputValue(now + 60 * 60 * 1000) });
			const err = el('span', { class: 'ml-dlg-err', role: 'alert' });
			dlg.body.append(el('label', { class: 'ml-field', for: inId }, [el('span', { class: 'ml-sub', text: t('mail.schedule.own') }), input]));
			dlg.foot.append(err, el('button', { type: 'button', class: 'btn btn-sec', text: t('mail.cancel'), on: { click: () => dlg.close() } }), el('button', { type: 'button', class: 'btn btn-pri', text: t('mail.schedule.send'), on: { click: () => {
				const at = MS.localInputMs(input.value, Date.now());
				if (!at) { err.textContent = t('mail.schedule.past'); return; }
				dlg.close();
				send(at);
			} } }));
		}

		// recipients
		const recipientInputs = new Map();   // 'to' | 'cc' | 'bcc' → input

		function flushRecipients() {
			const C = S.compose;
			if (!C) return;
			C.badRecipients = false;
			for (const [field, input] of recipientInputs) {
				if (!input.value.trim()) continue;
				const p = MS.parseRecipients(input.value);
				for (const a of p.list) if (!C[field].some((x) => x.email.toLowerCase() === a.email.toLowerCase())) C[field].push(a);
				input.value = p.bad.join(', ');
				input.classList.toggle('is-bad', p.bad.length > 0);
				if (p.bad.length) C.badRecipients = true;
				if (p.list.length) scheduleSave();
			}
		}

		function recipientField(field, label) {
			const C = S.compose;
			const wrap = el('div', { class: 'ml-f' });
			const chips = el('span', { class: 'ml-rcpts' });
			const input = el('input', { type: 'text', class: 'ml-rcpt-in', 'aria-label': label, spellcheck: 'false', autocomplete: 'off' });
			recipientInputs.set(field, input);
			const sug = el('div', { class: 'ml-sug-list', role: 'listbox', hidden: true });
			const drawChips = () => {
				clear(chips);
				for (const r of C[field]) {
					chips.append(el('span', { class: 'ml-rcpt', title: r.email }, [
						el('span', { text: MS.recipientLabel(r) }),
						el('button', { type: 'button', class: 'ml-rcpt-x', 'data-del': `mail-${field}`, 'data-del-id': r.email || MS.recipientLabel(r), 'aria-label': t('mail.compose.removeRecipient', { name: MS.recipientLabel(r) }), on: { click: () => { C[field] = C[field].filter((x) => x !== r); drawChips(); scheduleSave(); } } }, [icon('close', 11)]),
					]));
				}
			};
			drawChips();
			let q = 0;
			let sugTimer = null;
			const add = (a) => { if (!C[field].some((x) => x.email.toLowerCase() === a.email.toLowerCase())) C[field].push(a); input.value = ''; sug.hidden = true; drawChips(); scheduleSave(); input.focus(); };
			// the first of the suggestions with Enter (a group: all its members)
			sug.pickFirst = () => { const f = sug.firstChild; if (f) f.dispatchEvent(new MouseEvent('mousedown')); };
			input.addEventListener('input', () => {
				input.classList.remove('is-bad');
				clearTimeout(sugTimer);
				const v = input.value.trim();
				if (/[,;]$/.test(input.value)) { flushRecipients(); drawChips(); return; }
				if (v.length < 2) { sug.hidden = true; return; }
				sugTimer = setTimeout(async () => {
					const my = ++q;
					const r = await call(api.contacts(v));
					if (my !== q || !r || !r.ok) return;
					clear(sug);
					for (const c of r.items) sug.append(suggestionRow(c, (list) => { for (const a of list) add(a); }));
					sug.hidden = !r.items.length;
				}, 220);
			});
			input.addEventListener('keydown', (e) => {
				if (e.key === 'Enter' || e.key === 'Tab') {
					if (!sug.hidden && sug.firstChild && e.key === 'Enter') { e.preventDefault(); sug.pickFirst(); return; }
					if (input.value.trim()) { if (e.key === 'Enter') e.preventDefault(); flushRecipients(); drawChips(); }
				} else if (e.key === 'Backspace' && !input.value && C[field].length) {
					C[field].pop();
					drawChips();
					scheduleSave();
				} else if (e.key === 'Escape') {
					sug.hidden = true;
				}
			});
			input.addEventListener('blur', () => { setTimeout(() => { sug.hidden = true; }, 150); if (input.value.trim()) { flushRecipients(); drawChips(); } });
			wrap.append(el('span', { class: 'ml-f-k', text: label }), el('span', { class: 'ml-rcpt-box' }, [chips, input, sug]));
			return wrap;
		}

		const composeParts = { atts: null, warn: null, sendBtn: null };

		const isMsAccount = (id) => { const a = MS.accountOf(S.me, id); return !!a && (a.provider === 'm365' || a.provider === 'outlook'); };
		/** A Microsoft account sends through Graph: files of this PC (or another account's mail) cannot go along. */
		function msBlocked(C) {
			return isMsAccount(C.accountId) && C.atts.some((a) => a.as !== 'link' && (a.foreign || (a.pending && a.pending.mediaId)));
		}

		function renderComposeParts() {
			const C = S.compose;
			if (!C || !composeParts.atts) return;
			clear(composeParts.atts);
			for (const a of C.atts) {
				const ft = MS.fileTag(a.name, a.mime);
				composeParts.atts.append(el('span', { class: 'ml-catt', title: a.url || a.name }, [
					el('span', { class: 'ml-ftag ml-ftag-sm', text: a.as === 'link' ? t('mail.att.link') : ft.tag }),
					el('span', { class: 'ml-catt-name', text: a.name }),
					a.size ? el('span', { class: 'ml-sub', text: MS.bytes(a.size, lang()) }) : null,
					// Mail 1.8 'scan': a forwarded attachment the virus scan blocks (it cannot be sent)
					MS.attScan(a, t).chip ? scanChip(MS.attScan(a, t).chip) : null,
					el('button', { type: 'button', class: 'ml-rcpt-x', 'data-del': 'mail-files', 'data-del-id': C.atts.indexOf(a), 'aria-label': t('mail.att.remove', { name: a.name }), on: { click: () => { C.atts = C.atts.filter((x) => x !== a); renderComposeParts(); scheduleSave(); } } }, [icon('close', 11)]),
				]));
			}
			if (C.uploading) composeParts.atts.append(el('span', { class: 'ml-catt is-busy', text: t('mail.compose.uploadingN', { count: C.uploading }) }));
			composeParts.atts.hidden = !C.atts.length && !C.uploading;
			clear(composeParts.warn);
			for (const w of C.warnings) {
				// Mail 1.8: an attachment the virus scan blocks — „Entfernen“ takes it out of the draft
				// Mail 1.20.1: one whose mail was deleted — the same way out
				const gone = w.kind === 'attachment_gone';
				const blockedAtt = gone ? C.atts.find((a) => a.id && a.id === w.attachmentId)
					: w.kind === 'attachment_blocked' ? C.atts.find((a) => (w.attachmentId ? a.id === w.attachmentId : MS.attScan(a, t).blocked)) : null;
				composeParts.warn.append(el('div', { class: `ml-banner${w.kind === 'too_large' ? ' is-info' : gone || w.kind === 'attachment_blocked' ? ' is-err' : ''}` }, [
					icon(w.kind === 'attachment_blocked' ? 'shield' : 'alert', 14),
					el('span', { class: 'ml-grow', text: gone ? MS.goneText(w.name || (blockedAtt && blockedAtt.name), t) : w.text || t(`mail.warn.${w.kind}`) }),
					blockedAtt ? el('button', { type: 'button', class: 'btn btn-sec btn-xs', 'data-del': 'mail-blocked', 'data-del-id': blockedAtt.id || blockedAtt.name, text: t('scan.remove'), on: { click: () => removeAtt(blockedAtt) } }) : null,
				]));
			}
			if (C.unsupported && !msBlocked(C)) C.unsupported = false;
			if (msBlocked(C)) {
				composeParts.warn.append(el('div', { class: 'ml-banner is-err' }, [
					icon('alert', 14),
					el('span', { class: 'ml-grow', text: t('mail.compose.msUnsupported') }),
					has('drive') && o.driveApi ? el('button', { type: 'button', class: 'btn btn-sec btn-xs', text: t('mail.compose.driveLink'), on: { click: () => attachFromDrive('link') } }) : null,
				]));
			}
			composeParts.warn.hidden = !composeParts.warn.childNodes.length;
			if (composeParts.sendBtn) composeParts.sendBtn.disabled = !!C.busy;
		}

		/** Takes an attachment out of the draft (saved at once). */
		function removeAtt(a) {
			const C = S.compose;
			if (!C) return;
			C.atts = C.atts.filter((x) => x !== a && !(a.id && x.id === a.id));
			C.warnings = C.warnings.filter((w) => !(/^attachment_/.test(w.kind) && (!w.attachmentId || w.attachmentId === a.id)));
			renderComposeParts();
			return saveDraft();
		}

		/**
		 * Mail 1.8: sending refused with 409 attachment_blocked { attachmentId, name } — „Der Anhang <name> ist gesperrt
		 * (Schadsoftware)“; „Ohne Anhang senden“ takes it out and sends. The same with 409 attachment_gone (Mail 1.20.1).
		 */
		function askRemoveBlocked(r, sendAt) {
			const C = S.compose;
			if (!C) return;
			const aid = r.attachmentId || (r.detail && r.detail.attachmentId);
			const att = C.atts.find((a) => a.id && a.id === aid) || null;
			if (att && r.scan) att.scan = r.scan;
			renderComposeParts();
			const dlg = openDialog({ title: t(r.code === 'attachment_gone' ? 'mail.compose.goneTitle' : 'scan.fileBlocked'), closeLabel: t('mail.close') });
			const name = r.name || (r.detail && r.detail.name) || (att && att.name) || null;
			// without the attachment here nothing can be taken out: only why
			const text = att ? (r.code === 'attachment_gone' ? t('mail.compose.goneAsk', { name }) : MS.blockedAsk(name, att.scan, t)) : r.code === 'attachment_gone' ? MS.goneText(name, t) : errText(r);
			dlg.body.append(el('p', { class: 'ml-p', text }));
			dlg.foot.append(...[
				el('button', { type: 'button', class: 'btn btn-sec', text: t('mail.cancel'), on: { click: () => dlg.close() } }),
				att ? el('button', { type: 'button', class: 'btn btn-pri', 'data-key': 'mail-send-without', text: t('mail.compose.sendWithout'), on: { click: async () => {
					dlg.close();
					const d = await removeAtt(att);
					if (d && S.compose === C) send(sendAt);
				} } }) : null,
			].filter(Boolean));
		}

		async function addFiles(paths, dropped) {
			const C = S.compose;
			if (!C) return;
			C.uploading += dropped ? dropped.length : paths.length;
			renderComposeParts();
			const r = await call(dropped ? api.uploadDropped(dropped) : api.upload(paths));
			C.uploading = 0;
			if (S.compose !== C) return;
			if (!r || !r.ok) { toast(errText(r), 'error'); renderComposeParts(); return; }
			for (const it of r.items) C.atts.push({ id: null, name: it.name, size: it.size, mime: it.mime, as: 'copy', foreign: true, pending: { mediaId: it.mediaId, name: it.name } });
			for (const x of r.rejected) toast(`${x.name}: ${errText({ code: x.code })}`, 'error');
			renderComposeParts();
			if (r.items.length) scheduleSave();
		}

		async function attachFromPc() {
			const p = await call(api.pick());
			if (p && p.ok) addFiles(p.paths);
		}

		function attachFromDrive(prefer) {
			const C = S.compose;
			if (!C || !o.driveApi) return;
			const dlg = openDialog({ title: t('mail.fromDrive.title'), wide: true, closeLabel: t('mail.close') });
			const picked = new Map();   // nodeId → { node, as }
			const q = el('input', { type: 'search', class: 'ml-input', placeholder: t('mail.fromDrive.search'), 'aria-label': t('mail.fromDrive.search'), maxlength: '100' });
			const list = el('div', { class: 'ml-pick-list', role: 'list' });
			const days = el('select', { class: 'ml-input ml-input-sm', 'aria-label': t('mail.fromDrive.days') });
			for (const d of [1, 7, 14, 30, 90]) days.append(el('option', { value: String(d), text: t(d === 1 ? 'mail.fromDrive.day' : 'mail.fromDrive.daysN', { count: d }), selected: d === 14 || null }));
			const pw = el('input', { type: 'password', class: 'ml-input ml-input-sm', placeholder: t('mail.fromDrive.password'), 'aria-label': t('mail.fromDrive.password'), maxlength: '200', autocomplete: 'new-password' });
			const linkOpts = el('div', { class: 'ml-linkopts', hidden: true }, [el('span', { class: 'ml-sub', text: t('mail.fromDrive.linkOpts') }), days, pw]);
			const addBtn = el('button', { type: 'button', class: 'btn btn-pri', disabled: true, on: { click: () => {
				const exp = Number(days.value) || 14;
				for (const { node, as } of picked.values()) {
					const pending = { driveNodeId: node.id, as };
					if (as === 'link') { pending.expiresDays = exp; if (pw.value) pending.password = pw.value; }
					C.atts.push({ id: null, name: node.name, size: node.size, mime: node.mime, as, pending });
				}
				dlg.close();
				renderComposeParts();
				scheduleSave();
			} } });
			const sync = () => {
				addBtn.textContent = t(picked.size === 1 ? 'mail.fromDrive.addOne' : 'mail.fromDrive.add', { count: picked.size });
				addBtn.disabled = !picked.size;
				linkOpts.hidden = ![...picked.values()].some((p) => p.as === 'link');
			};
			sync();
			let seq = 0;
			let timer = null;
			const search = async () => {
				const v = q.value.trim();
				clear(list);
				if (v.length < 2) { list.append(el('p', { class: 'ml-note', text: t('mail.fromDrive.hint') })); return; }
				const my = ++seq;
				list.append(el('p', { class: 'ml-note', text: t('mail.loading') }));
				const r = await call(o.driveApi.search(v));
				if (my !== seq) return;
				clear(list);
				const files = r && r.ok ? r.items.filter((n) => !n.isDir) : [];
				if (!files.length) { list.append(el('p', { class: 'ml-note', text: r && r.ok ? t('mail.fromDrive.none') : errText(r) })); return; }
				list.append(el('div', { class: 'ml-sub', text: t('mail.fromDrive.hits') }));
				for (const n of files.slice(0, 50)) {
					const big = n.size > 20 * 1024 * 1024;
					const state = picked.get(n.id);
					const cb = el('input', { type: 'checkbox', class: 'ml-check', checked: !!state || null, 'aria-label': n.name });
					// Microsoft accounts: Drive files go as links anyway
					let as = state ? state.as : (big || prefer === 'link' || isMsAccount(C.accountId) ? 'link' : 'copy');
					const segBox = seg([['copy', t('mail.fromDrive.copy')], ['link', t('mail.fromDrive.link')]], as, (v2) => { as = v2; if (picked.has(n.id)) picked.set(n.id, { node: n, as }); sync(); }, n.name);
					cb.addEventListener('change', () => { if (cb.checked) picked.set(n.id, { node: n, as }); else picked.delete(n.id); sync(); });
					const ft = MS.fileTag(n.name, n.mime);
					const tag = el('span', { class: 'ml-ftag', text: ft.tag });
					const [bg, fg] = TONE[ft.tone] || TONE.muted;
					tag.style.background = bg;
					tag.style.color = fg;
					list.append(el('label', { class: 'ml-drive-row', role: 'listitem' }, [cb, tag, el('span', { class: 'ml-att-tx' }, [
						el('span', { class: 'ml-att-name', text: n.name }),
						el('span', { class: 'ml-sub', text: [n.path, MS.bytes(n.size, lang()), big ? t('mail.fromDrive.tooBig') : null].filter(Boolean).join(' · ') }),
					]), segBox]));
				}
			};
			q.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(search, 300); });
			search();
			dlg.body.append(q, list, linkOpts);
			dlg.foot.append(el('button', { type: 'button', class: 'btn btn-sec', text: t('mail.cancel'), on: { click: () => dlg.close() } }), addBtn);
		}

		function renderCompose() {
			const C = S.compose;
			if (!C) return;
			if (C.busy && !C.doc) { pane.append(el('div', { class: 'ml-empty ml-pane-empty' }, [el('p', { class: 'ml-p', text: t('mail.loading') })])); return; }
			recipientInputs.clear();
			const accs = (S.me && S.me.accounts) || [];
			const from = el('select', { class: 'ml-from', 'aria-label': t('mail.compose.from') });
			for (const a of accs) from.append(el('option', { value: String(a.id), text: `${a.email} · ${a.name}`, selected: a.id === C.accountId || null }));
			let fromAv = avatarEl(MS.accountOf(S.me, C.accountId), 22, { dotted: false });
			from.addEventListener('change', () => {
				C.accountId = Number(from.value);
				const next = avatarEl(MS.accountOf(S.me, C.accountId), 22, { dotted: false });
				fromAv.replaceWith(next);
				fromAv = next;
				renderComposeParts();
				scheduleSave();
			});
			const subj = el('input', { type: 'text', class: 'ml-subj-in', value: C.subject, 'aria-label': t('mail.compose.subject'), maxlength: '998' });
			subj.addEventListener('input', () => { C.subject = subj.value; scheduleSave(); });
			const sendBtn = el('button', { type: 'button', class: 'btn btn-pri btn-sm', on: { click: () => send(null) } }, [icon('send', 15), el('span', { text: t('mail.compose.send') })]);
			composeParts.sendBtn = sendBtn;
			const attachBtn = el('button', { type: 'button', class: 'btn btn-sec btn-sm', on: { click: (e) => {
				const r = e.currentTarget.getBoundingClientRect();
				const items = [['mail.compose.fromPc', 'file', attachFromPc]];
				if (has('drive') && o.driveApi) items.push(['mail.compose.fromDrive', 'cloud', attachFromDrive]);
				if (items.length === 1) attachFromPc();
				else popMenu(r.left, r.bottom + 4, items);
			} } }, [icon('clip', 15), el('span', { text: t('mail.compose.attach') })]);
			const head = el('div', { class: 'ml-read-bar' }, [
				el('h2', { class: 'ml-compose-h', text: C.title }),
				el('span', { class: 'ml-grow' }),
				attachBtn,
				el('span', { class: 'ml-split' }, [
					sendBtn,
					el('button', { type: 'button', class: 'btn btn-pri btn-sm ml-split-more', title: t('mail.schedule.title'), 'aria-label': t('mail.schedule.title'), on: { click: () => schedule() } }, [icon('clock', 15)]),
				]),
				el('button', { type: 'button', class: 'ml-ib', title: t('mail.compose.discard'), 'aria-label': t('mail.compose.discard'), on: { click: () => discard() } }, [icon('trash', 16)]),
				el('button', { type: 'button', class: 'ml-ib', title: t('mail.compose.close'), 'aria-label': t('mail.compose.close'), on: { click: () => leaveCompose() } }, [icon('close', 16)]),
			]);
			const fields = el('div', { class: 'ml-fields' });
			fields.append(el('div', { class: 'ml-f' }, [el('span', { class: 'ml-f-k', text: t('mail.compose.from') }), fromAv, from]));
			const toRow = recipientField('to', t('mail.compose.to'));
			if (!C.showCc) toRow.append(el('button', { type: 'button', class: 'btn btn-ghost btn-xs', text: t('mail.compose.ccBcc'), on: { click: () => { flushRecipients(); C.showCc = true; renderPane(); } } }));
			fields.append(toRow);
			if (C.showCc) fields.append(recipientField('cc', t('mail.compose.cc')), recipientField('bcc', t('mail.compose.bcc')));
			fields.append(el('div', { class: 'ml-f' }, [el('span', { class: 'ml-f-k', text: t('mail.compose.subject') }), subj]));
			composeParts.warn = el('div', { class: 'ml-cwarn' });
			composeParts.atts = el('div', { class: 'ml-catts' });
			const fmt = el('div', { class: 'ml-fmt', role: 'toolbar', 'aria-label': t('mail.compose.format') });
			for (const [cmd, ic, key] of [['bold', 'bold', 'mail.compose.bold'], ['italic', 'italic', 'mail.compose.italic'], ['underline', 'underline', 'mail.compose.underline'], ['insertUnorderedList', 'list', 'mail.compose.list']]) {
				fmt.append(el('button', { type: 'button', class: 'ml-ib ml-ib-sm', title: t(key), 'aria-label': t(key), on: { mousedown: (e) => e.preventDefault(), click: () => {
					try { const d = C.frame.contentDocument; d.body.focus(); d.execCommand(cmd, false, null); scheduleSave(); } catch { /* frame not ready */ }
				} } }, [icon(ic, 15)]));
			}
			// built again (Cc / Bcc shown, another view): the frame gets a new document with what was typed
			const fresh = !C.captured || C.docHtml === C.html;
			const frame = mailFrame(fresh ? (C.doc || '') : '', { title: t('mail.compose.body'), editable: true });
			C.frame = frame;
			C.frameReady = false;
			if (fresh) {
				frame.dataset.ok = '1';
			} else {
				const want = C.html;
				call(api.editor(want)).then((r) => {
					if (!r || !r.ok || C.frame !== frame) return;
					C.doc = r.doc;
					C.docHtml = want;
					frame.dataset.ok = '1';
					frame.srcdoc = r.doc;
				});
			}
			frame.addEventListener('load', () => {
				if (frame.dataset.ok !== '1') return;
				try {
					const d = frame.contentDocument;
					if (!C.captured && d.body && d.body.firstChild) {
						// the caret above the signature / the quote
						const range = d.createRange();
						range.setStart(d.body.firstChild, 0);
						range.collapse(true);
						const sel = d.getSelection();
						sel.removeAllRanges();
						sel.addRange(range);
					}
					C.frameReady = true;
					d.addEventListener('input', () => scheduleSave());
					d.addEventListener('drop', (e) => { if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) { e.preventDefault(); addFiles(null, e.dataTransfer.files); } });
				} catch { /* no access */ }
			});
			// typing in the frame is also noticed without its events (a changed text is saved)
			clearInterval(watchTimer);
			let last = C.html;
			watchTimer = setInterval(() => {
				if (S.compose !== C) { clearInterval(watchTimer); return; }
				const now = editorHtml();
				if (now !== last) { last = now; scheduleSave(); }
			}, 3000);
			const box = el('div', { class: 'ml-compose' }, [head, fields, composeParts.warn, composeParts.atts, fmt, el('div', { class: 'ml-editor-wrap' }, [frame])]);
			box.addEventListener('dragover', (e) => { if (e.dataTransfer && [...e.dataTransfer.types].includes('Files')) { e.preventDefault(); box.classList.add('is-drop'); } });
			box.addEventListener('dragleave', () => box.classList.remove('is-drop'));
			box.addEventListener('drop', (e) => { box.classList.remove('is-drop'); if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) { e.preventDefault(); addFiles(null, e.dataTransfer.files); } });
			pane.append(box);
			renderComposeParts();
		}

		// ── Konto hinzufügen ─────────────────────────────

		async function openAddAccount() {
			const dlg = openDialog({ title: t('mail.add.title'), wide: true, closeLabel: t('mail.close'), cls: 'ml-add' });
			const r = await call(api.providers());
			if (dlg.closed) return;
			if (!r || !r.ok) { dlg.body.append(el('p', { class: 'ml-p', text: errText(r) })); return; }
			const rows = MS.providerRows(r.providers, features(), lang());
			const list = el('div', { class: 'ml-provs', role: 'list' });
			const form = el('div', { class: 'ml-add-form', hidden: true });
			for (const p of rows) {
				const logo = el('span', { class: 'ml-logo', text: p.look[0] });
				logo.style.background = p.look[1];
				logo.style.color = p.look[2];
				const tagKey = `mail.add.auth.${p.auth}`;
				const b = el('button', { type: 'button', role: 'listitem', class: 'ml-prov', 'aria-disabled': p.disabled ? 'true' : null, on: { click: () => { for (const x of list.children) x.classList.remove('on'); b.classList.add('on'); showForm(p); } } }, [
					logo,
					el('span', { class: 'ml-att-tx' }, [el('span', { class: 'ml-att-name', text: p.label }), p.disabled ? el('span', { class: 'ml-sub', text: t('mail.add.msNotSetUp') }) : null]),
					el('span', { class: 'ml-ptag', text: t(tagKey) }),
				]);
				list.append(b);
			}
			dlg.body.append(list, form);
			dlg.foot.append(el('button', { type: 'button', class: 'btn btn-sec', text: t('mail.cancel'), on: { click: () => dlg.close() } }));

			function field(label, input) {
				const id = nextId('ml-in');
				input.id = id;
				return el('label', { class: 'ml-field', for: id }, [el('span', { class: 'ml-sub', text: label }), input]);
			}

			function colorPicker(value, onPick) {
				const box = el('div', { class: 'ml-colors', role: 'radiogroup', 'aria-label': t('mail.add.color') });
				for (const c of MS.COLORS) {
					const b = el('button', { type: 'button', role: 'radio', class: `ml-color${c === value ? ' on' : ''}`, 'aria-checked': c === value ? 'true' : 'false', 'aria-label': c, on: { click: () => { for (const x of box.children) { x.classList.remove('on'); x.setAttribute('aria-checked', 'false'); } b.classList.add('on'); b.setAttribute('aria-checked', 'true'); onPick(c); } } });
					b.style.background = c;
					box.append(b);
				}
				return box;
			}

			function showForm(p) {
				clear(form);
				form.hidden = false;
				form.append(el('h3', { class: 'ml-add-h', text: t('mail.add.setUp', { name: p.label }) }));
				let color = MS.freeColor(S.me);
				let kind = p.id === 'm365' ? 'business' : 'personal';
				const name = el('input', { type: 'text', class: 'ml-input', maxlength: '120', placeholder: p.label, spellcheck: 'false' });
				const err = el('div', { class: 'ml-dlg-err', role: 'alert' });
				const kindSeg = seg([['personal', t('mail.kind.personal')], ['business', t('mail.kind.business')]], kind, (v) => { kind = v; }, t('mail.add.kind'));
				if (p.auth === 'microsoft') {
					if (p.disabled) {
						form.append(el('div', { class: 'ml-banner is-warn' }, [icon('alert', 15), el('span', { text: t('mail.add.msNotSetUpLong') })]));
						return;
					}
					form.append(field(t('mail.add.name'), name), colorPicker(color, (c) => { color = c; }), kindSeg);
					form.append(el('p', { class: 'ml-note', text: t('mail.add.msNote') }));
					const waiting = el('div', { class: 'ml-banner is-info', hidden: true }, [icon('clock', 15), el('span', { class: 'ml-grow', text: t('mail.add.msWaiting') }), el('button', { type: 'button', class: 'btn btn-ghost btn-xs', text: t('mail.cancel'), on: { click: () => api.cancelSignIn() } })]);
					const go2 = el('button', { type: 'button', class: 'btn btn-pri', text: t('mail.add.msSignIn'), on: { click: async () => {
						go2.disabled = true;
						waiting.hidden = false;
						err.textContent = '';
						const r2 = await call(api.microsoft({ name: name.value.trim() || undefined, color, kind }));
						go2.disabled = false;
						waiting.hidden = true;
						if (r2 && r2.ok) { dlg.close(); added(r2.account); return; }
						if (r2 && r2.code === 'cancelled') return;
						err.textContent = errText(r2 && r2.code === 'timeout' ? { code: 'timeout_signin' } : r2);
					} } });
					form.append(waiting, err, go2);
					return;
				}
				const email = el('input', { type: 'email', class: 'ml-input', maxlength: '320', spellcheck: 'false', autocomplete: 'off' });
				const pass = el('input', { type: 'password', class: 'ml-input', maxlength: '1024', autocomplete: 'new-password' });
				form.append(field(t('mail.add.email'), email), field(p.auth === 'app_password' ? t('mail.add.appPassword') : t('mail.add.password'), pass));
				form.append(field(t('mail.add.name'), name), colorPicker(color, (c) => { color = c; }), kindSeg);
				const srv = { imapHost: null, imapPort: null, imapSec: null, smtpHost: null, smtpPort: null, smtpSec: null, user: null };
				let servers = null;
				if (p.auth === 'imap' || p.id === 'imap') {
					servers = el('div', { class: 'ml-servers' });
					const host = () => el('input', { type: 'text', class: 'ml-input', maxlength: '253', spellcheck: 'false' });
					const port = (v) => el('input', { type: 'number', class: 'ml-input ml-input-port', min: '1', max: '65535', value: String(v) });
					const sec = (v) => { const s = el('select', { class: 'ml-input ml-input-sec' }); for (const x of ['tls', 'starttls']) s.append(el('option', { value: x, text: t(`mail.add.sec.${x}`), selected: x === v || null })); return s; };
					srv.imapHost = host(); srv.imapPort = port(993); srv.imapSec = sec('tls');
					srv.smtpHost = host(); srv.smtpPort = port(587); srv.smtpSec = sec('starttls');
					srv.user = el('input', { type: 'text', class: 'ml-input', maxlength: '320', spellcheck: 'false', placeholder: t('mail.add.userSame') });
					servers.append(
						el('div', { class: 'ml-server-row' }, [field(t('mail.add.imap'), srv.imapHost), field(t('mail.add.port'), srv.imapPort), field(t('mail.add.security'), srv.imapSec)]),
						el('div', { class: 'ml-server-row' }, [field(t('mail.add.smtp'), srv.smtpHost), field(t('mail.add.port'), srv.smtpPort), field(t('mail.add.security'), srv.smtpSec)]),
						field(t('mail.add.user'), srv.user),
					);
					form.append(servers);
					email.addEventListener('change', async () => {
						if (!MS.isEmail(email.value) || srv.imapHost.value) return;
						const d = await call(api.discover(email.value.trim()));
						if (!d || !d.ok) return;
						if (d.imap && !srv.imapHost.value) { srv.imapHost.value = d.imap.host; if (d.imap.port) srv.imapPort.value = String(d.imap.port); srv.imapSec.value = d.imap.security; }
						if (d.smtp && !srv.smtpHost.value) { srv.smtpHost.value = d.smtp.host; if (d.smtp.port) srv.smtpPort.value = String(d.smtp.port); srv.smtpSec.value = d.smtp.security; }
						const h = d.hint ? (lang() === 'en' ? d.hint.en : d.hint.de) : null;
						if (h) hintBox.querySelector('span').textContent = h;
						hintBox.hidden = !h;
					});
				}
				const hintBox = el('div', { class: 'ml-banner is-warn', hidden: !p.hint }, [icon('alert', 15), el('span', { text: p.hint || '' })]);
				form.append(hintBox);
				if (p.help) form.append(el('button', { type: 'button', class: 'btn btn-ghost btn-xs ml-help', text: t('mail.add.help'), on: { click: () => { if (window.gatecontrol && window.gatecontrol.shell) window.gatecontrol.shell.openExternal(p.help); } } }));
				form.append(el('p', { class: 'ml-note', text: t('mail.add.passwordNote') }));
				const connect = el('button', { type: 'button', class: 'btn btn-pri', text: t('mail.add.connect'), on: { click: async () => {
					err.textContent = '';
					if (!MS.isEmail(email.value)) { err.textContent = t('mail.add.badEmail'); return; }
					if (!pass.value) { err.textContent = t('mail.add.noPassword'); return; }
					const body = { provider: p.id, email: email.value.trim(), password: pass.value, name: name.value.trim() || undefined, color, kind };
					if (servers) {
						const portOf = (x) => Number(x.value);
						if (!srv.imapHost.value.trim() || !srv.smtpHost.value.trim()) { err.textContent = t('mail.add.noServer'); return; }
						body.imap = { host: srv.imapHost.value.trim(), port: portOf(srv.imapPort), security: srv.imapSec.value };
						body.smtp = { host: srv.smtpHost.value.trim(), port: portOf(srv.smtpPort), security: srv.smtpSec.value };
						if (srv.user.value.trim()) body.username = srv.user.value.trim();
					}
					connect.disabled = true;
					connect.textContent = t('mail.add.checking');
					const r2 = await call(api.addAccount(body));
					connect.disabled = false;
					connect.textContent = t('mail.add.connect');
					pass.value = '';
					if (r2 && r2.ok) { dlg.close(); added(r2.account); return; }
					err.textContent = errText(r2);
				} } });
				form.append(err, connect);
				email.focus();
			}

			async function added(account) {
				toast(t('mail.add.done', { name: account.name }), 'success');
				await loadMe();
				await loadFolders();
				go({ kind: 'box', box: account.id, folderId: null });
			}
		}

		// ── Settings ─────────────────────────────────────

		/** The Mail settings (focusAdd: "Konto hinzufügen" stands out and has the focus — the way to a first account). */
		function openSettings({ focusAdd = false } = {}) {
			const me = S.me;
			if (!me) return;
			const dlg = openDialog({ title: t('mail.settings.title'), wide: true, closeLabel: t('mail.close') });
			const put = async (patch) => {
				const r = await call(api.settings(patch));
				if (!r || !r.ok) { toast(errText(r), 'error'); return; }
				me.settings = r.settings;
				renderList();
			};
			// the quick buttons of a row are the swipe sides of the app: seven actions with Mail 1.13 `swipeV2`, else four
			const swOpts = MB.swipeChoices(me);
			const sel = (value, onChange, label) => {
				const s = el('select', { class: 'ml-input ml-input-sm ml-quick-sel', 'aria-label': label });
				const v = swOpts.includes(value) ? value : 'none';
				for (const x of swOpts) s.append(el('option', { value: x, text: t(`mail.swipe.${x}`), selected: x === v || null }));
				s.addEventListener('change', () => onChange(s.value));
				return s;
			};
			dlg.body.append(...[
				el('div', { class: 'lbl', text: t('mail.settings.general') }),
				el('div', { class: 'ml-set-row' }, [el('span', { class: 'ml-grow', text: t('mail.settings.threads') }), sw(me.settings.threads, t('mail.settings.threads'), (v) => put({ threads: v }))]),
				el('div', { class: 'lbl', text: t('mail.settings.quickTitle') }),
				el('div', { class: 'ml-set-row' }, [el('span', { class: 'ml-grow' }, [t('mail.settings.quick1'), el('span', { class: 'ml-sub ml-block', text: t('mail.settings.quick1Hint') })]), sel(me.settings.swipeRight, (v) => put({ swipeRight: v }), t('mail.settings.quick1'))]),
				el('div', { class: 'ml-set-row' }, [el('span', { class: 'ml-grow' }, [t('mail.settings.quick2'), el('span', { class: 'ml-sub ml-block', text: t('mail.settings.quick2Hint') })]), sel(me.settings.swipeLeft, (v) => put({ swipeLeft: v }), t('mail.settings.quick2'))]),
				el('p', { class: 'ml-sub ml-set-note', text: t(has('swipeV2') ? 'mail.settings.quickHint' : 'mail.settings.quickMoreLater') }),
				// Mail 1.13: ask before "Löschen" (mails in the trash are always asked for)
				has('swipeV2') ? el('div', { class: 'ml-set-row ml-set-confirm' }, [el('span', { class: 'ml-grow' }, [t('mail.settings.confirmDelete'), el('span', { class: 'ml-sub ml-block', text: t('mail.settings.confirmDeleteHint') })]), sw(me.settings.confirmDelete === true, t('mail.settings.confirmDelete'), (v) => put({ confirmDelete: v }))]) : null,
				el('div', { class: 'lbl', text: t('mail.settings.display') }),
				el('div', { class: 'ml-set-row' }, [el('span', { class: 'ml-grow' }, [t('mail.settings.darkMails'), el('span', { class: 'ml-sub ml-block', text: t('mail.settings.darkMailsHint') })]), sw(darkMails(), t('mail.settings.darkMails'), (v) => setDarkMails(v))]),
			].filter(Boolean));
			// Mail 1.9.0 (freeBusy): „Frei/Gebucht für alle in GateControl“ — the calendar settings, the same switch as in „Kalender teilen“
			if (has('freeBusy') && calendar && api.calSettings) {
				const row = el('div', { class: 'ml-set-row ml-set-fb' });
				const whSlot = el('div');
				dlg.body.append(el('div', { class: 'lbl', text: t('mail.cal.title') }), row, whSlot);
				calendar.calPrefs().then((prefs) => {
					if (!prefs || dlg.closed) return;
					row.append(el('span', { class: 'ml-grow' }, [t('mail.fb.setting'), el('span', { class: 'ml-sub ml-block', text: t('mail.fb.settingHint') })]), sw(prefs.freeBusy !== false, t('mail.fb.setting'), async (on) => {
						const r = await call(api.calSettings({ freeBusy: on }));
						if (!r || !r.ok) { toast(errText(r), 'error'); return; }
						calendar.setCalPrefs(r.prefs);
						toast(t('mail.fb.settingSaved'), 'success');
					}));
					// Mail 1.9.0: „Arbeitszeit“ — the window of „Frei/Gebucht“ and of the planner's suggestions
					whSlot.append(workHoursRow(prefs.workHours || MS.DEFAULT_WORK_HOURS));
				});
			}
			const q = MS.quotaView(me.limits, lang(), t);
			if (q) {
				const bar = el('div', { class: 'ml-quota-bar' }, [el('span')]);
				bar.firstChild.style.width = `${q.pct}%`;
				dlg.body.append(el('div', { class: 'lbl', text: t('mail.settings.storageTitle') }), el('div', { class: 'ml-quota is-wide' }, [bar, el('span', { class: 'ml-quota-tx', text: q.text })]));
			}
			dlg.body.append(el('div', { class: 'lbl', text: t('mail.accountsLabel') }));
			for (const a of me.accounts) {
				dlg.body.append(el('button', { type: 'button', class: 'ml-pick-row', on: { click: () => { dlg.close(); openAccount(a); } } }, [avatarEl(a, 32), el('span', { class: 'ml-att-tx' }, [el('span', { class: 'ml-att-name', text: a.name }), el('span', { class: 'ml-sub', text: `${a.email} · ${t(`mail.state.${a.state}`)}` })]), icon('chevron', 14)]));
			}
			const addBtn = el('button', { type: 'button', class: `btn ${focusAdd || !me.accounts.length ? 'btn-pri' : 'btn-ghost'} btn-sm ml-set-add`, on: { click: () => { dlg.close(); openAddAccount(); } } }, [icon('plus', 14), el('span', { text: t('mail.addAccount') })]);
			dlg.body.append(addBtn);
			dlg.foot.append(el('button', { type: 'button', class: 'btn btn-sec', text: t('mail.close'), on: { click: () => dlg.close() } }));
			if (focusAdd) setTimeout(() => { addBtn.scrollIntoView({ block: 'nearest' }); addBtn.focus(); }, 30);
		}

		/** „Arbeitszeit“: the days and from … to; each valid change goes to `PUT calendar/settings { workHours }`. */
		function workHoursRow(initial) {
			let wh = { days: initial.days.slice(), from: initial.from, to: initial.to };
			const box = el('div', { class: 'ml-set-wh' });
			const err = el('span', { class: 'ml-dlg-err', role: 'alert', hidden: true });
			const save = async (next) => {
				err.hidden = true;
				const r = await call(api.calSettings({ workHours: next }));
				if (!r || !r.ok) { toast(errText(r), 'error'); draw(); return; }
				calendar.setCalPrefs(r.prefs);
				wh = (r.prefs && r.prefs.workHours) || next;
				draw();
				toast(t('mail.fb.workHoursSaved'), 'success');
			};
			const refuse = (key) => { err.textContent = t(key); err.hidden = false; };
			const days = el('div', { class: 'cal-wdays', role: 'group', 'aria-label': t('mail.fb.workHoursDays') });
			const from = el('input', { type: 'time', class: 'ml-input ml-input-sm', 'aria-label': t('mail.fb.workHoursFrom') });
			const to = el('input', { type: 'time', class: 'ml-input ml-input-sm', 'aria-label': t('mail.fb.workHoursTo') });
			const draw = () => {
				clear(days);
				for (let d = 1; d <= 7; d += 1) {
					const on = wh.days.includes(d);
					days.append(el('button', { type: 'button', class: `cal-wd${on ? ' on' : ''}`, 'aria-pressed': on ? 'true' : 'false', 'data-day': String(d), text: MS.weekdayName(MS.WEEKDAYS[d - 1], lang()), on: { click: () => {
						const next = MS.workHoursOf(on ? wh.days.filter((x) => x !== d) : wh.days.concat(d), wh.from, wh.to);
						if (!next) { refuse('mail.fb.workHoursNoDay'); return; }
						save(next);
					} } }));
				}
				from.value = wh.from;
				to.value = wh.to === '24:00' ? '00:00' : wh.to;
			};
			const onTime = () => {
				const next = MS.workHoursOf(wh.days, from.value, to.value);
				if (!next) { refuse('mail.fb.workHoursBad'); return; }
				if (next.from === wh.from && next.to === wh.to) return;
				save(next);
			};
			from.addEventListener('change', onTime);
			to.addEventListener('change', onTime);
			draw();
			box.append(
				el('span', { class: 'ml-grow' }, [t('mail.fb.workHours'), el('span', { class: 'ml-sub ml-block', text: t('mail.fb.workHoursHint') })]),
				days,
				el('div', { class: 'ml-set-wh-time' }, [el('span', { class: 'ml-sub', text: t('mail.fb.workHoursFrom') }), from, el('span', { class: 'ml-sub', text: t('mail.fb.workHoursTo') }), to]),
				err,
			);
			return box;
		}

		function openAccount(a) {
			const dlg = openDialog({ title: a.name, wide: true, closeLabel: t('mail.close') });
			const patch = {};
			const name = el('input', { type: 'text', class: 'ml-input', value: a.name, maxlength: '120' });
			name.addEventListener('input', () => { patch.name = name.value.trim(); });
			const field = (label, input) => { const id = nextId('ml-in'); input.id = id; return el('label', { class: 'ml-field', for: id }, [el('span', { class: 'ml-sub', text: label }), input]); };
			const colors = el('div', { class: 'ml-colors', role: 'radiogroup', 'aria-label': t('mail.add.color') });
			for (const c of MS.COLORS) {
				const b = el('button', { type: 'button', role: 'radio', class: `ml-color${c === a.color ? ' on' : ''}`, 'aria-checked': c === a.color ? 'true' : 'false', 'aria-label': c, on: { click: () => { for (const x of colors.children) x.classList.remove('on'); b.classList.add('on'); patch.color = c; } } });
				b.style.background = c;
				colors.append(b);
			}
			const sig = el('textarea', { class: 'ml-input ml-sig', rows: '4', maxlength: '10000' });
			sig.value = a.signature || '';
			sig.addEventListener('input', () => { patch.signature = sig.value; });
			dlg.body.append(
				el('div', { class: 'ml-acc-head' }, [
					avatarEl(a, 48),
					el('span', { class: 'ml-att-tx' }, [el('span', { class: 'ml-att-name', text: a.name }), el('span', { class: 'ml-sub', text: `${a.email} · ${t(`mail.state.${a.state}`)}` })]),
				]),
				field(t('mail.add.name'), name),
				colors,
				el('div', { class: 'ml-set-row' }, [el('span', { class: 'ml-grow', text: t('mail.add.kind') }), seg([['personal', t('mail.kind.personal')], ['business', t('mail.kind.business')]], a.kind, (v) => { patch.kind = v; }, t('mail.add.kind'))]),
				el('div', { class: 'ml-set-row' }, [el('span', { class: 'ml-grow', text: t('mail.settings.push') }), seg([['off', t('mail.push.off')], ['relevant', t('mail.push.relevant')], ['all', t('mail.push.all')]], a.push, (v) => { patch.push = v; }, t('mail.settings.push'))]),
			);
			if (has('ai')) dlg.body.append(el('div', { class: 'ml-set-row' }, [el('span', { class: 'ml-grow' }, [t('mail.settings.ai'), el('span', { class: 'ml-sub ml-block', text: t('mail.settings.aiHint') })]), sw(a.ai, t('mail.settings.ai'), (v) => { patch.ai = v; })]));
			if (has('drive')) dlg.body.append(el('div', { class: 'ml-set-row' }, [el('span', { class: 'ml-grow' }, [t('mail.settings.attachmentsTitle'), el('span', { class: 'ml-sub ml-block', text: t('mail.settings.attachmentsHint') })]), seg([['off', t('mail.settings.attachments.off')], ['suggest', t('mail.settings.attachments.suggest')], ['auto', t('mail.settings.attachments.auto')]], a.attachments, (v) => { patch.attachments = v; }, t('mail.settings.attachmentsTitle'))]));
			dlg.body.append(field(t('mail.settings.signature'), sig));
			const isMs = a.provider === 'm365' || a.provider === 'outlook';
			const err = el('span', { class: 'ml-dlg-err', role: 'alert' });
			if (isMs) {
				// Phase 2: the rights of calendar / contacts still missing → "Neu anmelden"
				if ((a.missingScopes || []).length) dlg.body.append(el('div', { class: 'ml-banner is-info ml-consent' }, [icon('calendar', 15), el('span', { class: 'ml-grow', text: t('mail.consent.band', { name: a.name }) })]));
				dlg.body.append(el('button', { type: 'button', class: 'btn btn-sec btn-sm', on: { click: async (e) => {
					const b = e.currentTarget;
					b.disabled = true;
					err.textContent = t('mail.add.msWaiting');
					const r = await relogin(a, { quiet: true });
					b.disabled = false;
					err.textContent = r && r.ok ? '' : (r && r.code === 'cancelled' ? '' : errText(r && r.code === 'timeout' ? { code: 'timeout_signin' } : r));
				} } }, [icon('refresh', 14), el('span', { text: t('mail.settings.relogin') })]));
			} else {
				const pw = el('input', { type: 'password', class: 'ml-input', maxlength: '1024', autocomplete: 'new-password', placeholder: t('mail.settings.passwordKeep') });
				pw.addEventListener('input', () => { if (pw.value) patch.password = pw.value; else delete patch.password; });
				dlg.body.append(field(t('mail.settings.password'), pw));
			}
			dlg.body.append(el('button', { type: 'button', class: 'btn btn-danger btn-sm ml-remove', on: { click: () => removeAccount(a, dlg) } }, [icon('trash', 14), el('span', { text: t('mail.settings.remove') })]));
			const save = el('button', { type: 'button', class: 'btn btn-pri', text: t('mail.save'), on: { click: async () => {
				if (!Object.keys(patch).length) { dlg.close(); return; }
				save.disabled = true;
				const r = await call(api.updateAccount(a.id, patch));
				save.disabled = false;
				if (!r || !r.ok) { err.textContent = errText(r); return; }
				dlg.close();
				toast(t('mail.saved'), 'success');
				await loadMe();
				renderMenu();
				renderList();
			} } });
			dlg.foot.append(err, el('button', { type: 'button', class: 'btn btn-sec', text: t('mail.cancel'), on: { click: () => dlg.close() } }), save);
		}

		function removeAccount(a, parent) {
			const dlg = openDialog({ title: t('mail.settings.removeTitle', { name: a.name }), closeLabel: t('mail.close') });
			dlg.body.append(el('p', { class: 'ml-p', text: t('mail.settings.removeText') }));
			dlg.foot.append(el('button', { type: 'button', class: 'btn btn-sec', text: t('mail.cancel'), on: { click: () => dlg.close() } }), el('button', { type: 'button', class: 'btn btn-danger', text: t('mail.settings.remove'), on: { click: async () => {
				const r = await call(api.deleteAccount(a.id));
				if (!r || !r.ok) { toast(errText(r), 'error'); return; }
				dlg.close();
				parent.close();
				toast(t('mail.settings.removed', { name: a.name }), 'success');
				await loadMe();
				await loadFolders();
				go({ kind: 'box', box: 'all', folderId: null });
			} } }));
		}

		// ── Page ─────────────────────────────────────────

		o.root.addEventListener('keydown', (e) => {
			if (!S.shown || e.defaultPrevented) return;
			if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'n' && !e.shiftKey) { e.preventDefault(); openCompose({}); }
			else if ((e.ctrlKey || e.metaKey) && e.key === 'Enter' && S.pane === 'compose') { e.preventDefault(); send(null); }
		});

		function render() {
			renderMenu();
			if (areaView()) areaView().relabel(); else { renderList(); renderPane(); }
		}

		// ── Phase 2: Microsoft "Neu anmelden", contacts, the areas ──

		/**
		 * "Neu anmelden" of a Microsoft account (the rights of calendar and contacts): the browser sign-in again; still
		 * missing afterwards (refused, or the company blocks them) → the administrator's consent link to pass on.
		 */
		async function relogin(a, { quiet = false } = {}) {
			const r = await call(api.microsoft({ accountId: a.id }));
			if (!r || !r.ok) { if (!quiet && r && r.code !== 'cancelled') toast(errText(r), 'error'); return r; }
			await loadMe();
			renderMenu();
			const now = MS.accountOf(S.me, a.id);
			if (now && (now.missingScopes || []).length) adminConsent(now);
			else toast(t('mail.consent.done', { name: a.name }), 'success');
			const view = areaView();
			if (view) view.show(mainCol);
			return r;
		}

		function adminConsent(a) {
			const url = S.me && S.me.microsoft ? S.me.microsoft.adminConsentUrl : null;
			const dlg = openDialog({ title: t('mail.consent.adminTitle'), closeLabel: t('mail.close'), cls: 'ml-admin-consent' });
			dlg.body.append(el('p', { class: 'ml-p', text: t('mail.consent.adminText', { name: a.name }) }));
			if (url) {
				dlg.body.append(el('input', { type: 'text', class: 'ml-input', readonly: true, value: url, 'aria-label': t('mail.consent.adminLink') }));
				dlg.foot.append(el('button', { type: 'button', class: 'btn btn-sec', on: { click: () => {
					if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(url).then(() => toast(t('mail.consent.copied'), 'success')).catch(() => toast(t('mail.err.failed'), 'error'));
				} } }, [icon('copy', 14), el('span', { text: t('mail.consent.copy') })]));
			}
			dlg.foot.append(el('button', { type: 'button', class: 'btn btn-pri', text: t('mail.close'), on: { click: () => dlg.close() } }));
		}

		/** The band "Kalender und Kontakte von <Konto> freigeben" with "Neu anmelden" (key: another text). */
		function consentBand(a, key = 'mail.consent.band') {
			const b = el('button', { type: 'button', class: 'btn btn-sec btn-xs ml-consent-btn', text: t('mail.settings.relogin'), on: { click: async () => {
				b.disabled = true;
				b.textContent = t('mail.add.msWaiting');
				await relogin(a);
				b.disabled = false;
				b.textContent = t('mail.settings.relogin');
			} } });
			return el('div', { class: 'ml-banner is-info ml-consent' }, [icon('calendar', 15), el('span', { class: 'ml-grow', text: t(key, { name: a.name }) }), b]);
		}

		function consentBands() {
			return MS.consentAccounts(S.me).filter((a) => a.provider === 'm365' || a.provider === 'outlook').map((a) => consentBand(a));
		}

		/** A suggestion while writing: picture or initials, the name, the address or the group's size, its source. */
		function suggestionRow(c, onPick) {
			const group = c.source === 'group';
			const av = el('span', { class: 'ml-av ml-av-sm ml-sug-av', text: group ? '' : MS.initials({ name: c.name, email: c.email }) });
			if (group) av.append(icon('users', 14));
			if (!group && c.photo && c.contactId && api.cardPhoto) {
				call(api.cardPhoto(c.contactId)).then((p) => { if (p && p.ok) { clear(av); av.append(el('img', { src: p.url, alt: '' })); } });
			}
			const label = group ? t('mail.compose.group', { name: c.name, count: (c.members || []).length }) : (c.name || c.email);
			return el('button', { type: 'button', role: 'option', class: `ml-sug-row${group ? ' is-group' : ''}`, on: { mousedown: (e) => { e.preventDefault(); onPick(MS.suggestionRecipients(c)); } } }, [
				av,
				el('span', { class: 'ml-sug-tx' }, [el('span', { class: 'ml-sug-name', text: label }), !group && c.name ? el('span', { class: 'ml-sub', text: c.email }) : null]),
				el('span', { class: 'ml-sug-src', text: t(`mail.compose.src.${c.source}`) }),
			]);
		}

		/**
		 * Recipients as chips with suggestions (the event's attendees): { label, list(), onChange(list) } → the element
		 * (its .flush() takes what is still typed).
		 */
		function recipientInput({ label, list, onChange }) {
			const wrap = el('div', { class: 'ml-field ml-rcpt-field' });
			const chips = el('span', { class: 'ml-rcpts' });
			const input = el('input', { type: 'text', class: 'ml-rcpt-in', 'aria-label': label, spellcheck: 'false', autocomplete: 'off', placeholder: t('mail.cal.attendeesPh') });
			const sug = el('div', { class: 'ml-sug-list', role: 'listbox', hidden: true });
			const draw = () => {
				clear(chips);
				for (const r of list()) {
					chips.append(el('span', { class: 'ml-rcpt', title: r.email }, [
						el('span', { text: MS.recipientLabel(r) }),
						el('button', { type: 'button', class: 'ml-rcpt-x', 'data-del': 'mail-people', 'data-del-id': r.email || MS.recipientLabel(r), 'aria-label': t('mail.compose.removeRecipient', { name: MS.recipientLabel(r) }), on: { click: () => { onChange(list().filter((x) => x !== r)); draw(); } } }, [icon('close', 11)]),
					]));
				}
			};
			const add = (items) => {
				const cur = list().slice();
				for (const a of items) if (!cur.some((x) => x.email.toLowerCase() === a.email.toLowerCase())) cur.push(a);
				onChange(cur);
				input.value = '';
				sug.hidden = true;
				draw();
				input.focus();
			};
			const flush = () => {
				if (!input.value.trim()) return;
				const p = MS.parseRecipients(input.value);
				if (p.list.length) add(p.list);
				input.value = p.bad.join(', ');
				input.classList.toggle('is-bad', p.bad.length > 0);
			};
			let q = 0;
			let timer = null;
			input.addEventListener('input', () => {
				input.classList.remove('is-bad');
				clearTimeout(timer);
				const v = input.value.trim();
				if (/[,;]$/.test(input.value)) { flush(); return; }
				if (v.length < 2) { sug.hidden = true; return; }
				timer = setTimeout(async () => {
					const my = ++q;
					const r = await call(api.contacts(v));
					if (my !== q || !r || !r.ok) return;
					clear(sug);
					for (const c of r.items) sug.append(suggestionRow(c, add));
					sug.hidden = !r.items.length;
				}, 200);
			});
			input.addEventListener('keydown', (e) => {
				if (e.key === 'Enter') {
					e.preventDefault();
					if (!sug.hidden && sug.firstChild) sug.firstChild.dispatchEvent(new MouseEvent('mousedown'));
					else flush();
				} else if (e.key === 'Backspace' && !input.value && list().length) { onChange(list().slice(0, -1)); draw(); }
				else if (e.key === 'Escape' && !sug.hidden) { e.stopPropagation(); sug.hidden = true; }
			});
			input.addEventListener('blur', () => { setTimeout(() => { sug.hidden = true; }, 150); flush(); });
			draw();
			wrap.append(el('span', { class: 'ml-sub', text: label }), el('span', { class: 'ml-rcpt-box ml-rcpt-boxed' }, [chips, input, sug]));
			wrap.flush = flush;
			return wrap;
		}

		/** The open mail again (an answered invitation): not marked read again. */
		async function reloadRead(id) {
			const R = S.read;
			if (!R || !R.message || R.message.id !== id) return;
			const r = await call(api.message(id, { markRead: false }));
			if (S.read !== R || !r || !r.ok) return;
			R.message = r.message;
			R.doc = r.doc;
			R.docDark = r.docDark;
			if (S.pane === 'read' && S.area === 'mail') renderPane();
		}

		function openContact(id) {
			setArea('contacts');
			if (contacts) contacts.openCard(id);
		}

		function saveContact(x) {
			setArea('contacts');
			if (contacts) contacts.saveFrom(x);
		}

		const ctx = {
			api, t, lang, nextId,
			toast,
			errText,
			me: () => S.me,
			has,
			popMenu,
			renderMenu,
			consentBands,
			recipientInput,
			mailDark: () => appDark() && darkMails(),
			openCompose: (x) => { setArea('mail'); openCompose(x || {}); },
			openMessage: (id) => { setArea('mail'); if (S.view.kind !== 'box') go(S.lastBox); openMessage(id); },
			openSender: ({ email, name }) => { setArea('mail'); openSender({ id: null, accountId: null, from: { email, name: name || null } }); },
			openEvent: (eventId, occurrence) => { setArea('calendar'); if (calendar) calendar.openEvent(eventId, occurrence); },
			openContact,
			saveContact,
		};
		calendar = root.GCCalendarView ? root.GCCalendarView.create(ctx) : null;
		contacts = root.GCContactsView ? root.GCContactsView.create(ctx) : null;

		api.onCalendar && api.onCalendar((c) => {
			if (!S.loaded || !c) return;
			if (calendar) calendar.onLive(c);
			// an invitation of the open mail changed (answered elsewhere, a newer one)
			if (c.kind === 'invitation' && c.messageId && S.read && S.read.message && S.read.message.id === c.messageId) reloadRead(c.messageId);
		});
		api.onContacts && api.onContacts((c) => { if (S.loaded && contacts) contacts.onLive(c); });
		// Mail 1.9.0: booking requests / own bookings / the resources changed
		api.onResources && api.onResources((c) => { if (S.loaded && calendar && (has('resources') || has('bookingRequests'))) calendar.onResources(c); });

		o.root.addEventListener('keydown', (e) => {
			if (!S.shown || e.defaultPrevented || e.key !== 'Escape' || S.area !== 'contacts' || !contacts) return;
			if (contacts.escape()) e.preventDefault();
		});

		applyLayout();
		renderMenu();
		renderList();
		renderPane();

		return {
			show() {
				S.shown = true;
				if (S.status && S.status.state === 'available') {
					if (!S.loaded) loadAll();
					else reloadSoon();
				}
				// back on the page in the calendar / contacts: that area is shown again (hide() hid it; the start page opens a contact there)
				const view = S.loaded ? areaView() : null;
				if (view && !mainCol.hidden) view.show(mainCol);
			},
			hide() {
				S.shown = false;
				if (S.compose && S.compose.dirty) saveDraft({ quiet: true }).catch(() => {});
				const view = areaView();
				if (view) view.hide();
			},
			relabel() {
				render();
				setStatus(S.status);
			},
			/**
			 * A push target: { kind: 'message', messageId, accountId } | { kind: 'outbox', outboxId } | Phase 2:
			 * { kind: 'event', eventId, occurrence } (a reminder) | { kind: 'invitation', invitationId } | { kind: 'calendar' }
			 * | the start page: { kind: 'contact', contactId } | { kind: 'contacts' } | Drive 1.18: { kind: 'filing' }
			 * | Mail 1.9.0: { kind: 'requests', bookingId } (a booking request) | { kind: 'bookings', bookingId } | { kind: 'shared',
			 * calendarId } (a calendar shared with the person); the answer to a booking comes as { kind: 'event' }.
			 * | Notizen & Aufgaben 1.9.0: { kind: 'newEvent', prefill } („Mehr Angaben …“ — the form of a new event, filled in).
			 */
			async open(context) {
				S.shown = true;
				if (!S.loaded && S.status && S.status.state === 'available') await loadAll();
				// the page was just shown and is still loading (S.me, the features): the target waits for it
				else if (S.loadingAll) await S.loadingAll;
				if (!context) return;
				// the start page (Mail 1.4.0): a favourite's tile opens its contact
				if (context.kind === 'contact' || context.kind === 'contacts') {
					if (!contacts || !has('contacts')) return;
					setArea('contacts');
					if (context.kind === 'contact' && context.contactId) contacts.openCard(context.contactId);
					return;
				}
				if (context.kind === 'event' || context.kind === 'invitation' || context.kind === 'calendar' || context.kind === 'requests' || context.kind === 'bookings' || context.kind === 'shared' || context.kind === 'newEvent') {
					if (!calendar || !has('calendar')) return;
					setArea('calendar');
					if (context.kind === 'event') calendar.openEvent(context.eventId, context.occurrence || null);
					else if (context.kind === 'newEvent') calendar.newEvent(null, context.prefill && typeof context.prefill === 'object' ? context.prefill : null);
					else if (context.kind === 'invitation') calendar.openInvitation(context.invitationId);
					else if (context.kind === 'requests' && has('bookingRequests')) calendar.openRequests('open', context.bookingId || null);
					else if ((context.kind === 'requests' || context.kind === 'bookings') && has('resources')) calendar.openRequests('mine', context.bookingId || null);
					else if (context.kind === 'shared' && has('calendarSharing')) calendar.openShared(context.calendarId || null);
					return;
				}
				if (context.kind === 'outbox') { go({ kind: 'outbox' }); return; }
				// Drive 1.18: the overview's "Mail-Anhänge zum Ablegen"
				if (context.kind === 'filing') { if (has('drive')) go({ kind: 'filing' }); return; }
				if (context.kind === 'message' && context.messageId) {
					setArea('mail');
					// the mail's account: its inbox, unless the list holds it already (another account's folder would not)
					const box = MS.pushBox(S.me, S.view.kind === 'box' ? S.view : S.lastBox, context.accountId);
					if (box) go(MS.accountInbox(S.folds, box.box));
					else if (S.view.kind !== 'box') go(S.lastBox);
					openMessage(context.messageId, { fromPush: true });
				}
			},
			/** Unread mails of all inboxes (for the nav badge). */
			unread: () => (S.me && S.me.unread ? S.me.unread.all : 0),
		};
	}

	root.GCMailView = { mount };
})(typeof self !== 'undefined' ? self : this);
