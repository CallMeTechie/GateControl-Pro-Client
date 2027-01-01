/**
 * GateControl -- "Ordner sichern" (renderer view, part of the page Drive)
 *
 * Folders of this PC in Drive (core DriveSync in the main process, also while
 * the window is closed): the Windows folders (Desktop, Dokumente, Bilder,
 * Videos, Musik) with a switch each ("Nur sichern" into Meine Dateien ›
 * Geräte › <PC>), "Weitere Ordner" — any folder, "Nur sichern" or
 * "Abgleichen" with a Drive folder picked in Drive's folder picker — with
 * their state (aktuell / läuft n von m Dateien / pausiert / wartet / Fehler
 * mit Grund, zuletzt gesichert), pause, "Jetzt abgleichen", "Im Explorer
 * öffnen" and "Entfernen" (stops, deletes nothing), the question after a
 * mass delete ("Löschen übertragen" / "Wiederherstellen"), the question after
 * many files changed in an unusual way (ransomware check: "Hochladen" /
 * "Pausiert lassen"), "Von Drive gestoppt" (Drive 1.6 guard; the banner with
 * the decision is on top of the Drive page) and the settings
 * (node_modules / .git, size, upload / download limit, home network, VPN).
 *
 * On top: "GateControl Drive im Explorer" (Dateien bei Bedarf, its own view
 * drive-ondemand-view.js with the Windows folders that can be moved into the
 * Drive) when the Pro client hands over window.gatecontrol.driveOnDemand. A
 * Windows folder moved into the Drive cannot be backed up here as well, and
 * one backed up here cannot be moved (both views lock it).
 *
 * Drive 1.11: the settings card (node_modules / .git, size, upload / download
 * limit, home network, VPN) lives in the Drive settings (drive-settings-view.js
 * shows `settingsCard`); here a line leads there (`openSettings`).
 *
 * Mounted by drive-view.js (it hands over its helpers el / icon / clear /
 * openDialog and its folder picker). Data: window.gatecontrol.drive.sync;
 * texts: drive.sync.*; view logic without DOM: drive-sync-state.js
 * (window.GCDriveSyncState). Server and path text only ever goes into
 * textContent / attributes.
 */
(function (root) {
	'use strict';

	const SS = root.GCDriveSyncState;
	const ANSWER_MS = 30000;
	const fail = (err) => ({ ok: false, code: (err && err.code) || 'failed', error: err && err.message });
	let uid = 0;
	const nextId = (p) => `${p}-${++uid}`;

	/**
	 * @param {object} o
	 * @param {object} o.api - window.gatecontrol.drive.sync
	 * @param {Function} o.t
	 * @param {Function} o.getLocale
	 * @param {Function} [o.now]
	 * @param {Function} [o.toast]
	 * @param {HTMLElement} [o.host] - dialogs
	 * @param {object} o.ui - { el, icon, clear, openDialog } of drive-view.js
	 * @param {Function} o.pickDriveFolder - (opts) → Promise<{ folderId, path } | null>
	 * @param {Function} [o.onSummary] - (summary) after every status
	 * @param {object} [o.onDemandApi] - window.gatecontrol.driveOnDemand (Dateien bei Bedarf)
	 * @param {Function} [o.openSettings] - Drive 1.11: the Drive settings show the settings card (then a link here)
	 */
	function mount(o) {
		const api = o.api;
		const t = o.t;
		const { el, icon, clear, openDialog } = o.ui;
		const now = typeof o.now === 'function' ? o.now : () => Date.now();
		const locale = () => o.getLocale();
		const toast = typeof o.toast === 'function' ? o.toast : () => {};
		const host = o.host || document.body;
		let st = null;
		let shown = false;
		let settingsKey = '';
		let settingsShown = false;
		const moved = typeof o.openSettings === 'function';

		const wrap = el('div', { class: 'dsv', hidden: true });
		const head = el('div', { class: 'dsv-head' });
		const asks = el('div', { class: 'dsv-asks' });
		const knownCard = el('section', { class: 'card dsv-card' });
		const moreCard = el('section', { class: 'card dsv-card' });
		const setCard = el('section', { class: 'card dsv-card dsv-set' });
		// "GateControl Drive im Explorer" (Dateien bei Bedarf)
		const od = o.onDemandApi && root.GCDriveOnDemandView ? root.GCDriveOnDemandView.mount({
			api: o.onDemandApi, t, getLocale: o.getLocale, toast, host, ui: o.ui,
			onRender: () => lockAsks(),
			send: (ask, fn) => send(ask, fn, true),
			onKnown: () => { if (shown && st) keepFocus(renderKnown); },
		}) : null;
		// Drive 1.11: the settings are in the Drive settings; a line leads there
		const setLink = moved ? el('section', { class: 'card dsv-card dsv-set-link' }, [
			el('div', { class: 'dsv-card-head' }, [
				el('div', { class: 'dsv-card-tx' }, [el('h3', { class: 'dsv-card-h', 'data-i18n-key': 'drive.sync.set.title' }), el('p', { class: 'dv-p dsv-set-link-tx' })]),
				el('button', { type: 'button', class: 'btn btn-sec btn-sm', 'data-key': 'open-settings', on: { click: () => o.openSettings('backup') } }, [icon('gear', 14), el('span', { class: 'dsv-set-link-btn' })]),
			]),
		]) : null;
		const relabelLink = () => {
			if (!setLink) return;
			setLink.querySelector('.dsv-card-h').textContent = t('drive.sync.set.title');
			setLink.querySelector('.dsv-set-link-tx').textContent = t('drive.sync.set.moved');
			setLink.querySelector('.dsv-set-link-btn').textContent = t('drive.settings.open');
		};
		relabelLink();
		wrap.append(head, asks, ...(od ? [od.el] : []), knownCard, moreCard, moved ? setLink : setCard);

		function apply(s) {
			if (!s || !s.ok) return;
			st = s;
			if (od) od.setSync(st);
			if (typeof o.onSummary === 'function') o.onSummary(SS.summary(st, ctx()));
			if (shown) render();
			else if (settingsShown) settingsNow();
		}

		/** The settings card alone (shown in the Drive settings). */
		function settingsNow() {
			if (!st) return;
			const key = JSON.stringify([st.settings, st.network, st.device, locale()]);
			if (key !== settingsKey) { settingsKey = key; keepFocus(renderSettings); }
		}
		api.onChange(apply);
		Promise.resolve(api.status()).then(apply).catch(() => {});

		const ctx = () => ({ t, locale: locale(), now: now() });

		async function call(fn, okKey) {
			let r;
			try { r = await fn(); } catch (err) { r = fail(err); }
			if (r && r.ok === false) { if (r.code !== 'cancelled') toast(SS.errorText(r, t), 'error'); return null; }
			if (okKey) toast(t(okKey), 'success');
			if (r && r.folders) apply(r);
			return r;
		}

		// ── Rendering ────────────────────────────────────

		/** Re-renders a part and puts the focus back on the control it was on. */
		function keepFocus(fn) {
			const a = document.activeElement;
			// the settings card may sit in the Drive settings (Drive 1.11)
			const box = a && wrap.contains(a) ? wrap : a && setCard.contains(a) ? setCard : null;
			const key = box ? a.getAttribute('data-key') : null;
			fn();
			if (key) {
				const back = box.querySelector(`[data-key="${CSS.escape(key)}"]`);
				if (back) back.focus();
			}
		}

		function render() {
			if (!st) { clear(head); head.appendChild(el('p', { class: 'dv-p', text: t('drive.loading') })); return; }
			keepFocus(() => {
				renderHead();
				renderAsks();
				renderKnown();
				renderMore();
			});
			lockAsks();
			if (!moved) settingsNow();
		}

		function renderHead() {
			clear(head);
			const sum = SS.summary(st, ctx());
			const anyFolder = st.folders.length > 0;
			head.append(...[
				el('div', { class: 'dsv-head-tx' }, [
					el('h2', { class: 'dsv-h', text: t('drive.sync.title') }),
					el('p', { class: 'dv-p', text: t('drive.sync.intro') }),
				]),
				el('span', { class: `dsv-pill is-${sum.cls}`, role: 'status' }, [icon(sum.cls === 'ok' ? 'check' : sum.cls === 'run' ? 'refresh' : sum.cls === 'pause' ? 'pause' : 'alert', 14, '2.4'), el('span', { text: sum.text })]),
				anyFolder ? el('button', { type: 'button', class: 'btn btn-sec btn-sm', 'data-key': 'pause-all', on: { click: () => call(() => api.pause(null, !st.paused)) } }, [icon(st.paused ? 'play' : 'pause', 14), el('span', { text: t(st.paused ? 'drive.sync.resumeAll' : 'drive.sync.pauseAll') })]) : null,
				anyFolder ? el('button', { type: 'button', class: 'btn btn-sec btn-sm', 'data-key': 'run-all', disabled: st.paused ? true : null, on: { click: () => call(() => api.run(null), 'drive.sync.done.run') } }, [icon('refresh', 14), el('span', { text: t('drive.sync.runAll') })]) : null,
			].filter(Boolean));
		}

		// The questions, here and in the card "Im Explorer" below: when one goes or comes, the others move under the pointer
		const lock = SS.askLock(now);
		const sending = new Map(); // question (data-ask) → its answer on the way
		const waits = (b) => lock.locked() || sending.has(b.closest('.dsv-ask').getAttribute('data-ask'));
		let lockTimer = null;

		function lockAsks() {
			const left = lock.seen([...wrap.querySelectorAll('.dsv-ask')].map((x) => x.textContent).join('\n'));
			clearTimeout(lockTimer);
			// aria-disabled, not disabled: the focus stays where it is
			for (const b of wrap.querySelectorAll('.dsv-ask button')) { if (waits(b)) b.setAttribute('aria-disabled', 'true'); else b.removeAttribute('aria-disabled'); }
			if (left) lockTimer = setTimeout(lockAsks, left);
		}
		wrap.addEventListener('click', (e) => {
			const b = e.target.closest('.dsv-ask button');
			if (b && waits(b)) { e.preventDefault(); e.stopPropagation(); }
		}, true);

		/** One answer to a question at a time: its buttons wait until this one is through, but not for ever. hold: only until then (a second answer is no good there). */
		async function send(ask, fn, hold = false) {
			const mine = {};
			const free = () => { if (sending.get(ask) !== mine) return false; sending.delete(ask); lockAsks(); return true; };
			sending.set(ask, mine);
			lockAsks();
			const long = setTimeout(() => {
				if (hold) toast(t('drive.od.ask.long'), 'info');
				else if (free()) toast(t('drive.sync.ask.long'), 'info');
			}, ANSWER_MS);
			try { return await fn(); } finally { clearTimeout(long); free(); }
		}

		/** The answer to the question as it was shown; it is about other files by now: that one is shown instead. */
		async function answer(c, decision, both) {
			const r = await Promise.resolve(api.deletes(c.id, decision, both, c.sum)).catch(fail);
			if (!r || r.code !== 'changed') { await call(() => r); return; }
			toast(t('drive.sync.ask.changed'), 'info');
			apply(await Promise.resolve(api.status()).catch(fail));
		}

		/** "Weiter sichern": refused when the folder in Drive is not there for this access. */
		async function goOn(c) {
			const r = await Promise.resolve(api.continue(c.id, c.areaId || undefined)).catch(fail);
			if (r && r.code === 'target_other') { toast(t('drive.sync.again.other'), 'error'); return; }
			if (r && r.code === 'changed') { toast(t('drive.sync.ask.changed'), 'info'); apply(await Promise.resolve(api.status()).catch(fail)); return; }
			await call(() => r);
		}

		function renderAsks() {
			clear(asks);
			for (const c of SS.suspects(st)) {
				asks.appendChild(el('div', { class: 'dsv-ask is-guard', role: 'alert', 'data-ask': c.id }, [
					el('span', { class: 'dsv-ask-ic' }, [icon('lock', 18)]),
					el('div', { class: 'dsv-ask-tx' }, [
						el('div', { class: 'dsv-ask-h', text: t('drive.sync.suspect.title', { name: c.name, count: c.count }) }),
						el('div', { class: 'dv-p', text: t(c.why === 'extension' ? 'drive.sync.suspect.textExtension' : 'drive.sync.suspect.textEntropy') }),
						c.sample.length ? el('div', { class: 'dsv-detail', text: c.sample.join(', ') }) : null,
					]),
					el('button', { type: 'button', class: 'btn btn-pri btn-sm', 'data-key': `sus-keep-${c.id}`, text: t('drive.sync.suspect.keep'), on: { click: () => send(c.id, () => call(() => api.suspect(c.id, 'keep'))) } }),
					el('button', { type: 'button', class: 'btn btn-ghost btn-sm dv-danger', 'data-key': `sus-upload-${c.id}`, text: t('drive.sync.suspect.upload'), on: { click: () => send(c.id, () => call(() => api.suspect(c.id, 'upload'))) } }),
				]));
			}
			for (const c of SS.olders(st, t)) {
				asks.appendChild(el('div', { class: 'dsv-ask', role: 'alert', 'data-ask': c.id }, [
					el('span', { class: 'dsv-ask-ic' }, [icon('alert', 18)]),
					el('div', { class: 'dsv-ask-tx' }, [
						el('div', { class: 'dsv-ask-h', text: c.title }),
						el('div', { class: 'dv-p', text: c.text }),
					]),
					el('button', { type: 'button', class: 'btn btn-sec btn-sm', 'data-key': `older-keep-${c.id}`, text: t('drive.sync.suspect.keep'), on: { click: () => send(c.id, () => call(() => api.older(c.id, 'keep'))) } }),
					el('button', { type: 'button', class: 'btn btn-pri btn-sm', 'data-key': `older-go-${c.id}`, text: c.go, on: { click: () => send(c.id, () => call(() => api.older(c.id, 'go'))) } }),
				]));
			}
			for (const c of SS.unsure(st)) {
				asks.appendChild(el('div', { class: 'dsv-ask', role: 'alert', 'data-ask': c.id }, [
					el('span', { class: 'dsv-ask-ic' }, [icon('alert', 18)]),
					el('div', { class: 'dsv-ask-tx' }, [
						el('div', { class: 'dsv-ask-h', text: t(c.area ? 'drive.sync.moved.title' : 'drive.sync.again.title', { name: c.name, area: c.area }) }),
						el('div', { class: 'dv-p', text: t(c.area ? 'drive.sync.moved.text' : ({ installation: 'drive.sync.again.textServer', number: 'drive.sync.again.textNumber' }[c.why] || 'drive.sync.again.text')) }),
					]),
					el('button', { type: 'button', class: 'btn btn-sec btn-sm', 'data-key': `ask-again-${c.id}`, text: t('drive.sync.again.go'), on: { click: () => send(c.id, () => goOn(c)) } }),
				]));
			}
			for (const c of SS.confirms(st)) {
				const q = SS.askText(c, t);
				asks.appendChild(el('div', { class: 'dsv-ask', role: 'alert', 'data-ask': c.id }, [
					el('span', { class: 'dsv-ask-ic' }, [icon('alert', 18)]),
					el('div', { class: 'dsv-ask-tx' }, [
						el('div', { class: 'dsv-ask-h', text: q.title }),
						el('div', { class: 'dv-p', text: q.text }),
					]),
					el('button', { type: 'button', class: 'btn btn-sec btn-sm', 'data-key': `ask-restore-${c.id}`, text: t('drive.sync.ask.restore'), on: { click: () => send(c.id, () => answer(c, 'restore', q.both)) } }),
					el('button', { type: 'button', class: 'btn btn-ghost btn-sm dv-danger', 'data-key': `ask-apply-${c.id}`, text: t('drive.sync.ask.apply'), on: { click: () => send(c.id, () => answer(c, 'apply', q.both)) } }),
				]));
			}
		}

		function stateLine(f) {
			const v = SS.folderView(f, ctx());
			const box = el('div', { class: `dsv-state is-${v.cls}` }, [
				el('span', { class: 'dsv-dot', 'aria-hidden': 'true' }),
				el('span', { class: 'dsv-state-tx', text: v.text }),
			]);
			const out = [box];
			if (v.pct !== null) out.push(el('div', { class: 'dv-tr-bar dsv-bar', role: 'progressbar', 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(v.pct), 'aria-label': v.text }, [el('span', { style: `width:${v.pct}%` })]));
			if (v.detail.length) out.push(el('div', { class: 'dsv-detail', text: v.detail.join(' · ') }));
			if (v.apart) out.push(el('div', { class: 'dsv-detail is-warn', text: v.apart }));
			return { v, nodes: out };
		}

		function folderActions(f, v) {
			const b = (ic, label, key, fn, cls = '') => el('button', { type: 'button', class: `dv-ib dsv-act ${cls}`, title: label, 'aria-label': `${label}: ${v.name}`, 'data-key': `${key}-${f.id}`, on: { click: fn } }, [icon(ic, 15)]);
			return el('div', { class: 'dsv-acts' }, [
				b(f.paused ? 'play' : 'pause', t(f.paused ? 'drive.sync.resume' : 'drive.sync.pause'), 'pause', () => call(() => api.pause(f.id, !f.paused))),
				b('refresh', t('drive.sync.run'), 'run', () => call(() => api.run(f.id), 'drive.sync.done.run')),
				b('open', t('drive.sync.openLocal'), 'open', () => call(() => api.open(f.id))),
				b('trash', t('drive.sync.remove'), 'remove', () => removeFolder(f, v), 'dv-danger'),
			]);
		}

		function renderKnown() {
			clear(knownCard);
			const rows = SS.knownRows(st, t);
			knownCard.hidden = !rows.length;
			if (!rows.length) return;
			knownCard.append(
				el('div', { class: 'dsv-card-head' }, [
					el('div', { class: 'dsv-card-tx' }, [el('h3', { class: 'dsv-card-h', text: t('drive.sync.known.title') }), el('p', { class: 'dv-p', text: t('drive.sync.known.text', { device: st.device.name }) })]),
				]),
			);
			for (const k of rows) {
				const f = k.folder;
				const on = !!f;
				// in den Drive verlegt (Dateien bei Bedarf): hier nicht zusätzlich sichern
				const locked = !on && od ? od.w2Lock(k.path) : null;
				const sw = el('button', {
					type: 'button', class: `sw${on ? ' on' : ''}`, role: 'switch', 'aria-checked': on ? 'true' : 'false', 'aria-label': t('drive.sync.known.switch', { name: k.label }), 'data-key': `known-${k.key}`,
					disabled: locked ? true : null, title: locked || null,
					on: { click: () => (on ? removeFolder(f, SS.folderView(f, ctx())) : call(() => api.add({ path: k.path, mode: 'backup' }), 'drive.sync.done.add')) },
				}, [el('span')]);
				const info = f ? stateLine(f) : null;
				knownCard.appendChild(el('div', { class: 'dsv-row', 'data-folder': f ? f.id : null }, [
					el('span', { class: 'dsv-ic' }, [icon('folder', 17)]),
					el('div', { class: 'dsv-main' }, [
						el('div', { class: 'dsv-name', text: k.label }),
						el('div', { class: 'dsv-path', text: k.path }),
						...(info ? info.nodes : [el('div', { class: 'dsv-detail', text: locked || t('drive.sync.known.off') })]),
					]),
					f ? el('div', { class: 'dsv-target' }, [el('span', { class: 'dsv-mode', text: info.v.modeText }), el('span', { class: 'dsv-target-tx', text: info.v.target })]) : el('div', { class: 'dsv-target' }),
					f ? folderActions(f, info.v) : el('div', { class: 'dsv-acts' }),
					sw,
				]));
			}
		}

		function renderMore() {
			clear(moreCard);
			const list = SS.otherFolders(st);
			moreCard.append(el('div', { class: 'dsv-card-head' }, [
				el('div', { class: 'dsv-card-tx' }, [el('h3', { class: 'dsv-card-h', text: t('drive.sync.more.title') }), el('p', { class: 'dv-p', text: t('drive.sync.more.text') })]),
				el('button', { type: 'button', class: 'btn btn-pri btn-sm', 'data-key': 'add', on: { click: () => addDialog() } }, [icon('plus', 14), el('span', { text: t('drive.sync.add.button') })]),
			]));
			if (!list.length) {
				moreCard.appendChild(el('div', { class: 'dsv-empty', text: t('drive.sync.more.empty') }));
				return;
			}
			for (const f of list) {
				const info = stateLine(f);
				moreCard.appendChild(el('div', { class: 'dsv-row', 'data-folder': f.id }, [
					el('span', { class: 'dsv-ic' }, [icon(f.mode === 'sync' ? 'sync' : 'upload', 17)]),
					el('div', { class: 'dsv-main' }, [
						el('div', { class: 'dsv-name', text: info.v.name }),
						el('div', { class: 'dsv-path', text: info.v.path }),
						...info.nodes,
					]),
					el('div', { class: 'dsv-target' }, [el('span', { class: `dsv-mode is-${f.mode}`, text: info.v.modeText }), el('span', { class: 'dsv-target-tx', text: info.v.target })]),
					folderActions(f, info.v),
				]));
			}
		}

		function setRow(title, desc, control, id) {
			return el('div', { class: 'set-row dsv-set-row' }, [
				el('div', { class: 'grow' }, [el('div', { class: 'set-row-title', id, text: title }), desc ? el('div', { class: 'set-row-desc', text: desc }) : null]),
				control,
			]);
		}

		function switchFor(key, on, labelId, disabled = false) {
			return el('button', {
				type: 'button', class: `sw${on ? ' on' : ''}`, role: 'switch', 'aria-checked': on ? 'true' : 'false', 'aria-labelledby': labelId, 'data-key': `set-${key}`, disabled: disabled ? true : null,
				on: { click: () => call(() => api.settings({ [key]: !on })) },
			}, [el('span')]);
		}

		function selectFor(key, values, current, label, labelId) {
			const s = el('select', { class: 'inp dsv-select', 'aria-labelledby': labelId, 'data-key': `set-${key}`, on: { change: () => call(() => api.settings({ [key]: Number(s.value) })) } });
			for (const v of SS.options(values, current)) {
				const opt = el('option', { value: String(v), text: label(v) });
				if (v === Number(current)) opt.selected = true;
				s.appendChild(opt);
			}
			return s;
		}

		function renderSettings() {
			clear(setCard);
			const s = st.settings || {};
			const ids = {};
			for (const k of ['skipDev', 'maxFileBytes', 'upKBs', 'downKBs', 'homeOnly', 'vpnOnly']) ids[k] = nextId(`dsv-${k}`);
			const net = st.network || {};
			const homeTx = net.known ? t(net.home ? 'drive.sync.set.atHome' : 'drive.sync.set.notHome', { n: net.known }) : t('drive.sync.set.noHome');
			setCard.append(
				el('div', { class: 'dsv-card-head' }, [el('div', { class: 'dsv-card-tx' }, [el('h3', { class: 'dsv-card-h', text: t('drive.sync.set.title') }), el('p', { class: 'dv-p', text: [t('drive.sync.set.device', { device: st.device.name }), st.device.key ? t('drive.sync.set.deviceKey', { key: st.device.key }) : ''].filter(Boolean).join(' ') })])]),
				setRow(t('drive.sync.set.skipDev'), t('drive.sync.set.skipDevDesc'), switchFor('skipDev', !!s.skipDev, ids.skipDev), ids.skipDev),
				setRow(t('drive.sync.set.maxSize'), t('drive.sync.set.maxSizeDesc'), selectFor('maxFileBytes', SS.SIZES, s.maxFileBytes, (v) => SS.sizeLabel(v, locale(), t), ids.maxFileBytes), ids.maxFileBytes),
				setRow(t('drive.sync.set.up'), null, selectFor('upKBs', SS.RATES, s.upKBs, (v) => SS.rateLabel(v, locale(), t), ids.upKBs), ids.upKBs),
				setRow(t('drive.sync.set.down'), null, selectFor('downKBs', SS.RATES, s.downKBs, (v) => SS.rateLabel(v, locale(), t), ids.downKBs), ids.downKBs),
				setRow(t('drive.sync.set.homeOnly'), homeTx, el('div', { class: 'dsv-home' }, [
					el('button', { type: 'button', class: 'btn btn-sec btn-xs', 'data-key': 'home-set', text: t('drive.sync.set.markHome'), on: { click: () => call(() => api.home(true), 'drive.sync.done.home') } }),
					net.known ? el('button', { type: 'button', class: 'btn btn-ghost btn-xs', 'data-key': 'home-clear', text: t('drive.sync.set.forgetHome'), on: { click: () => call(() => api.home(false)) } }) : null,
					switchFor('homeOnly', !!s.homeOnly, ids.homeOnly, !net.known),
				]), ids.homeOnly),
				setRow(t('drive.sync.set.vpnOnly'), t('drive.sync.set.vpnOnlyDesc'), switchFor('vpnOnly', !!s.vpnOnly, ids.vpnOnly), ids.vpnOnly),
				el('p', { class: 'dsv-foot dv-p', text: t('drive.sync.set.always') }),
			);
		}

		// ── Actions ──────────────────────────────────────

		function removeFolder(f, v) {
			const dlg = openDialog({ title: t('drive.sync.removeTitle', { name: v.name }), host, closeLabel: t('drive.close') });
			const err = el('span', { class: 'dv-dlg-err', role: 'alert' });
			dlg.body.appendChild(el('p', { class: 'dv-p', text: t(f.mode === 'sync' ? 'drive.sync.removeTextSync' : 'drive.sync.removeText', { target: v.target }) }));
			const go = el('button', { type: 'button', class: 'btn btn-sec btn-danger', text: t('drive.sync.remove'), on: { click: async () => {
				go.disabled = true;
				const r = await call(() => api.remove(f.id), 'drive.sync.done.remove');
				if (r) { dlg.close(); Promise.resolve(api.status()).then(apply).catch(() => {}); } else go.disabled = false;
			} } });
			dlg.foot.append(err, el('button', { type: 'button', class: 'btn btn-sec', text: t('drive.cancel'), on: { click: () => dlg.close() } }), go);
		}

		function addDialog(preset = {}) {
			const draft = { path: preset.path || '', mode: preset.mode || 'backup', targetId: null, targetLabel: '' };
			const dlg = openDialog({ title: t('drive.sync.add.title'), host, closeLabel: t('drive.close'), wide: true });
			const err = el('span', { class: 'dv-dlg-err', role: 'alert' });
			const add = el('button', { type: 'button', class: 'btn btn-pri', text: t('drive.sync.add.confirm'), on: { click: () => submit() } });
			const pathId = nextId('dsv-path');
			const modeId = nextId('dsv-mode');
			const targetId = nextId('dsv-target');
			const pathTx = el('div', { class: 'dsv-pick-val dsv-mono', id: pathId });
			const targetTx = el('div', { class: 'dsv-pick-val', id: targetId });
			const modeDesc = el('p', { class: 'dv-p dsv-mode-desc' });
			const seg = el('div', { class: 'seg dv-seg', role: 'radiogroup', 'aria-labelledby': modeId });
			const targetRow = el('div', { class: 'dsv-field' }, [
				el('div', { class: 'lbl', text: t('drive.sync.add.target') }),
				el('div', { class: 'dsv-pick' }, [targetTx, el('button', { type: 'button', class: 'btn btn-sec btn-sm', 'aria-describedby': targetId, text: t('drive.sync.add.pickTarget'), on: { click: pickTarget } })]),
			]);
			dlg.body.append(
				el('div', { class: 'dsv-field' }, [
					el('div', { class: 'lbl', text: t('drive.sync.add.local') }),
					el('div', { class: 'dsv-pick' }, [pathTx, el('button', { type: 'button', class: 'btn btn-sec btn-sm', 'aria-describedby': pathId, text: t('drive.sync.add.pickLocal'), on: { click: pickLocal } })]),
				]),
				el('div', { class: 'dsv-field' }, [el('div', { class: 'lbl', id: modeId, text: t('drive.sync.add.mode') }), seg, modeDesc]),
				targetRow,
			);
			dlg.foot.append(err, el('button', { type: 'button', class: 'btn btn-sec', text: t('drive.cancel'), on: { click: () => dlg.close() } }), add);

			function paint() {
				pathTx.textContent = draft.path || t('drive.sync.add.noLocal');
				pathTx.classList.toggle('is-empty', !draft.path);
				targetTx.textContent = draft.targetLabel || t('drive.sync.add.noTarget');
				targetTx.classList.toggle('is-empty', !draft.targetLabel);
				clear(seg);
				for (const m of SS.MODES) {
					seg.appendChild(el('button', { type: 'button', role: 'radio', 'aria-checked': draft.mode === m ? 'true' : 'false', class: draft.mode === m ? 'on' : '', text: t(`drive.sync.mode.${m}`), on: { click: () => { draft.mode = m; paint(); } } }));
				}
				modeDesc.textContent = t(`drive.sync.mode.${draft.mode}Desc`, { device: st && st.device ? st.device.name : 'PC' });
				targetRow.hidden = draft.mode !== 'sync';
				add.disabled = !SS.addCheck(draft).ok;
			}
			async function pickLocal() {
				const r = await Promise.resolve(api.pick()).catch(fail);
				if (r && r.ok && r.path) { draft.path = r.path; err.textContent = ''; paint(); }
			}
			async function pickTarget() {
				const to = await o.pickDriveFolder({ title: t('drive.sync.add.pickTargetTitle'), confirm: t('drive.sync.add.pickTargetHere'), remember: false, host });
				if (to && to.folderId) { draft.targetId = to.folderId; draft.targetLabel = to.path; err.textContent = ''; paint(); }
			}
			async function submit() {
				if (!SS.addCheck(draft).ok) return;
				add.disabled = true;
				let r;
				try { r = await api.add({ path: draft.path, mode: draft.mode, targetId: draft.mode === 'sync' ? draft.targetId : null }); } catch (e) { r = fail(e); }
				if (r && r.ok) {
					toast(t('drive.sync.done.add'), 'success');
					dlg.close();
					Promise.resolve(api.status()).then(apply).catch(() => {});
					return;
				}
				err.textContent = SS.errorText(r, t);
				add.disabled = false;
			}
			paint();
		}

		return {
			el: wrap,
			show() {
				shown = true;
				wrap.hidden = false;
				settingsKey = '';
				if (od) od.show();
				Promise.resolve(api.status()).then(apply).catch(() => {});
				render();
			},
			hide() {
				shown = false;
				wrap.hidden = true;
				if (od) od.hide();
			},
			relabel() { settingsKey = ''; relabelLink(); if (od) od.relabel(); if (shown) render(); else if (settingsShown) settingsNow(); },
			/** Drive 1.11: the settings card for the Drive settings; show / hide it there. */
			settingsCard: setCard,
			showSettings() {
				settingsShown = true;
				settingsKey = '';
				Promise.resolve(api.status()).then(apply).catch(() => {});
				settingsNow();
			},
			hideSettings() { settingsShown = false; },
			summary: () => (st ? SS.summary(st, ctx()) : null),
			addDialog,
		};
	}

	root.GCDriveSyncView = { mount };
})(typeof self !== 'undefined' ? self : this);
