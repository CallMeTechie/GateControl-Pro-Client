/**
 * GateControl -- Drive "Fotos" (renderer view, part of the page Drive)
 *
 * Drive 1.7 'photos' / 'albums' / 'frame': the pictures and videos of every
 * area one can read (or of one area) as a timeline by month, newest first
 * (Drive 1.18: "Vor einem Jahr" is on the overview, drive-overview-view.js); a
 * month can be jumped to. A photo opens large (arrows for the next one, across the months, the next page loaded before
 * the last photo) with
 * "Öffnen", "Speichern unter …", "Im Ordner zeigen" and "Im Portal öffnen".
 * "Auswählen" picks several photos (Shift for a range, "Alle" / "Keine" per
 * month) to add them to an album and — Drive 1.12 — to download them as a
 * ZIP, move them, share one link or delete them. "Alben": the albums one can see (cover, count, area, photo frame),
 * new album, rename, delete (the photos stay), photos out of an album, the
 * cover, and the switch "Im Fotorahmen zeigen" for those one may change.
 * Drive 1.14 'photoSearch': a search field above the timeline finds photos by what is on them (the labels the
 * phones recognised, GET photos?q=) with the chips of the hits ("+ Meer") and how many there are.
 * Drive 1.31 'framePhotos': „Für Fotorahmen freigeben“ / „Aus Fotorahmen entfernen“ in the bar of the selection and in
 * the large view (only with pictures; GET frame/photos?ids= tells which are shared already), a small mark on the tiles
 * of the photos the photo frame of the GateControl TV shows, a toast with the photos left out and why.
 * Drive 1.16 'photoPlaces' / 'photoPeople' (drive-places-people-view.js): the switch Zeitachse | Karte | Personen
 * (| Alben), a place, a person and naming; the search finds people and places too, with suggestions while typing
 * (then a search runs on Enter) and the people and places it recognised; the lightbox names the place.
 *
 * Mounted by drive-view.js (it hands over el / icon / clear / openDialog and
 * what it knows: me, the areas, opening a folder or a file). Data:
 * window.gatecontrol.drive; texts: drive.photos.*; view logic without DOM:
 * drive-photos-state.js (window.GCDrivePhotosState). Server text only ever
 * goes into textContent / attributes.
 */
(function (root) {
	'use strict';

	const PS = root.GCDrivePhotosState;
	const BS = root.GCDriveBulkState;
	const PPS = root.GCDrivePlacesPeopleState;
	const SCAN = root.GCScanState;
	const fail = (err) => ({ ok: false, code: (err && err.code) || 'failed', error: err && err.message });
	// the large view asks for the next page this many photos before the last one (as the Android app)
	const AHEAD = 5;
	let uid = 0;
	const nextId = (p) => `${p}-${++uid}`;

	/**
	 * @param {object} o
	 * @param {object} o.api - window.gatecontrol.drive
	 * @param {Function} o.t
	 * @param {Function} o.getLocale
	 * @param {Function} [o.toast]
	 * @param {HTMLElement} [o.host] - dialogs
	 * @param {object} o.ui - { el, icon, clear, openDialog } of drive-view.js
	 * @param {() => object} o.getMe - GET me of the page
	 * @param {() => object[]} o.getAreas
	 * @param {Function} o.areaLabel - GCDriveState.areaLabel
	 * @param {Function} o.errorText - GCDriveState.errorText
	 * @param {(folderId: number) => void} o.openFolder - "Im Ordner zeigen"
	 * @param {object} [o.bulk] - Drive 1.12: { actions(items), zip(items), move(items, mode), trash(items), link(items) }
	 *   of drive-view.js for the photos selected
	 * @param {Function} [o.openSettings] - Drive 1.16: (section) the Drive settings ("Orte und Personen": 'places')
	 */
	function mount(o) {
		const api = o.api;
		const t = o.t;
		const { el, icon, clear, openDialog } = o.ui;
		const locale = () => o.getLocale();
		const toast = typeof o.toast === 'function' ? o.toast : () => {};
		const host = o.host || document.body;
		const err = (r) => o.errorText(r, t);
		const P = {
			shown: false,
			tab: 'timeline',     // timeline | map | people (Drive 1.16) | albums
			area: '',
			items: [],
			next: null,
			months: [],
			memories: [],
			albums: null,
			album: null,         // { album, items, next } while an album is open
			loading: false,
			error: null,
			selecting: false,
			sel: new Set(),
			last: null,
			seq: 0,
			// Drive 1.14 'photoSearch': the words searched, the chips of the hits, their number
			query: '',
			terms: [],
			total: null,
			// Drive 1.16: the people and places a search recognised
			marks: null,
			// Drive 1.25 'mediaFilter': '' (both) | 'image' | 'video'
			media: '',
			// Drive 1.31 'framePhotos': the ids of the photos in the photo frame (as far as known)
			frame: new Set(),
		};
		const previews = new Map();
		const limit = PS.limiter(6);
		const seen = typeof root.IntersectionObserver === 'function'
			? new root.IntersectionObserver((entries) => {
				for (const e of entries) {
					if (!e.isIntersecting) continue;
					seen.unobserve(e.target);
					if (typeof e.target._load === 'function') e.target._load();
				}
			}, { rootMargin: '300px' })
			: null;

		const wrap = el('div', { class: 'dpv', hidden: true });
		const head = el('div', { class: 'dpv-head' });
		const selBar = el('div', { class: 'dpv-selbar', hidden: true });
		const body = el('div', { class: 'dpv-body scroll' });
		wrap.append(head, selBar, body);
		const sentinel = el('div', { class: 'dpv-sentinel' });
		const moreObs = typeof root.IntersectionObserver === 'function'
			? new root.IntersectionObserver((entries) => { if (entries.some((e) => e.isIntersecting)) loadMore(); }, { root: body, rootMargin: '400px' })
			: null;
		if (moreObs) moreObs.observe(sentinel);

		const feats = () => PS.features(o.getMe());
		const KS = () => root.GCDriveKiState || null;
		const meFeats = () => { const me = o.getMe(); return me && Array.isArray(me.features) ? me.features : []; };
		// Drive 1.16: places / people (the switch, the map, people, the search by names)
		const ppOn = () => !!PPS && (meFeats().includes('photoPlaces') || meFeats().includes('photoPeople'));
		// Drive 1.31: single photos for the photo frame
		const frameOn = () => PS.framePhotosOn(o.getMe());
		const canSearch = () => (!!KS() && meFeats().includes('photoSearch')) || ppOn();
		const qInput = el('input', { type: 'search', class: 'dv-input dpv-q', maxlength: '100', spellcheck: 'false' });
		const qLabel = el('label', { class: 'dv-search dpv-search' }, [icon('search', 15), qInput]);
		// Drive 1.16: the field and its suggestions
		const qWrap = PPS ? el('div', { class: 'dpp-sug-wrap' }, [qLabel]) : qLabel;
		let qTimer = null;
		/** Away from the timeline (map, people, a place or a person): a search shows its hits in the timeline. */
		const away = () => !!pp && (pp.hasOpen() || P.tab === 'map' || P.tab === 'people');
		const search = (q) => {
			clearTimeout(qTimer);
			const v = String(q || '').trim();
			if (away() && v) { pp.close(); P.tab = 'timeline'; P.query = v; clearSel(); loadTimeline(); return; }
			if (v === P.query) return;
			P.query = v;
			clearSel();
			if (away()) { render(); return; }
			loadTimeline();
		};
		// with places / people a search runs on Enter (suggestions while typing); emptied, the timeline is back
		qInput.addEventListener('input', () => {
			clearTimeout(qTimer);
			if (ppOn()) { if (!qInput.value.trim() && P.query) search(''); return; }
			qTimer = setTimeout(() => search(qInput.value), 400);
		});
		qInput.addEventListener('keydown', (e) => {
			if (e.key === 'Enter') search(qInput.value);
			else if (e.key === 'Escape' && qInput.value) { e.preventDefault(); e.stopPropagation(); qInput.value = ''; search(''); }
		});

		// ── Loading ──────────────────────────────────────
		async function loadTimeline({ before = null } = {}) {
			const seq = ++P.seq;
			P.loading = true;
			P.error = null;
			P.items = [];
			P.next = null;
			render();
			const area = P.area || null;
			// Drive 1.25: only pictures or only videos (sent only while Drive knows it)
			const media = PS.mediaOf(P.media, o.getMe());
			const mf = media ? { media } : {};
			if (P.query && canSearch()) {
				const r = await Promise.resolve(api.photos({ area, before, limit: PS.PAGE, q: P.query, ...mf })).catch(fail);
				if (seq !== P.seq) return;
				P.loading = false;
				if (!r || !r.ok) { P.error = r; render(); return; }
				P.items = r.items;
				P.next = r.next;
				P.terms = r.terms || [];
				P.total = typeof r.total === 'number' ? r.total : null;
				P.marks = r.marks || null;
				P.months = [];
				P.memories = [];
				render();
				return;
			}
			P.query = '';
			const [page, months] = await Promise.all([
				Promise.resolve(api.photos({ area, before, limit: PS.PAGE, ...mf })).catch(fail),
				Promise.resolve(media && typeof api.photoMonthsBy === 'function' ? api.photoMonthsBy(area, mf) : api.photoMonths(area)).catch(fail),
			]);
			if (seq !== P.seq) return;
			P.loading = false;
			if (!page || !page.ok) { P.error = page; render(); return; }
			P.items = page.items;
			P.next = page.next;
			P.months = months && months.ok ? months.months : [];
			P.memories = [];
			render();
			loadFrame();
		}

		// ── Drive 1.31 'framePhotos' ─────────────────────
		/** All ids in the photo frame (for the marks on the tiles); without the feature nothing is asked. */
		async function loadFrame() {
			if (!frameOn() || typeof api.framePhotos !== 'function') return;
			const r = await Promise.resolve(api.framePhotos()).catch(fail);
			if (!r || !r.ok) return;
			P.frame = PS.frameMerge(P.frame, r, null);
			frameMarks();
		}

		/** Asks which of `ids` (≤ 500) are in the frame (GET frame/photos?ids=) → true when it answered. */
		async function askFrame(ids) {
			const asked = ids.slice(0, 500);
			if (!asked.length || !frameOn() || typeof api.framePhotos !== 'function') return false;
			const r = await Promise.resolve(api.framePhotos(asked)).catch(fail);
			if (!r || !r.ok) return false;
			P.frame = PS.frameMerge(P.frame, r, asked);
			frameMarks();
			return true;
		}

		let frameTimer = null;
		/** After the selection changed: which of the pictures selected are shared already (then „Entfernen“). */
		function checkSelFrame() {
			clearTimeout(frameTimer);
			if (!frameOn() || !P.sel.size) return;
			frameTimer = setTimeout(() => {
				const ids = PS.frameChoice(selPhotos(), null).pictures;
				askFrame(ids).then((ok) => { if (ok && P.selecting) renderSel(); });
			}, 250);
		}

		/** The marks on the tiles shown, without drawing the page again. */
		function frameMarks() {
			for (const b of body.querySelectorAll('.dpv-tile[data-id]')) {
				const on = P.frame.has(Number(b.getAttribute('data-id')));
				const mark = b.querySelector('.dpv-framed');
				if (on && !mark) b.appendChild(frameMark());
				else if (!on && mark) mark.remove();
			}
		}

		function frameMark() {
			return el('span', { class: 'dpv-framed', title: t('drive.photos.frame.badge'), 'aria-label': t('drive.photos.frame.badge') }, [icon('frame', 12)]);
		}

		/**
		 * „Für Fotorahmen freigeben“ / „Aus Fotorahmen entfernen“ for `ids` (in parts of 500) → the answer (summed up);
		 * the toast says how many and which were left out and why.
		 */
		async function setFrame(ids, remove) {
			const sum = { ok: true, added: 0, removed: 0, skipped: [], ids: null };
			let bad = null;
			for (const part of PS.chunks(ids, 500)) {
				const r = await Promise.resolve(remove ? api.removeFromFrame(part) : api.addToFrame(part)).catch(fail);
				if (!r || !r.ok) { bad = r || fail(null); break; }
				sum.added += r.added || 0;
				sum.removed += r.removed || 0;
				sum.skipped.push(...(r.skipped || []));
				sum.ids = r.ids;
			}
			if (sum.ids) P.frame = PS.frameMerge(P.frame, sum, null);
			frameMarks();
			// a refusal (403: this account may not share photos) or an error says so, else how many and what was left out
			const msg = PS.frameToast(bad || sum, { remove, t, errorText: err });
			toast(msg.text, msg.tone);
			return !bad;
		}

		let loadingMore = null;
		/** The next page of the timeline, the hits or the album; asked again while it runs: the same one. */
		function loadMore() {
			if (!loadingMore) loadingMore = loadPage().finally(() => { loadingMore = null; });
			return loadingMore;
		}
		async function loadPage() {
			if (P.loading || !P.shown) return;
			const inAlbum = P.tab === 'albums' && P.album;
			const cursor = inAlbum ? P.album.next : P.tab === 'timeline' ? P.next : null;
			if (!cursor) return;
			const seq = P.seq;
			const r = inAlbum
				? await Promise.resolve(api.album(P.album.album.id, { before: cursor, limit: PS.PAGE })).catch(fail)
				: await Promise.resolve(api.photos({ area: P.area || null, before: cursor, limit: PS.PAGE, ...(P.query ? { q: P.query } : {}), ...(PS.mediaOf(P.media, o.getMe()) ? { media: P.media } : {}) })).catch(fail);
			if (seq !== P.seq) return;
			if (!r || !r.ok) { toast(err(r), 'error'); return; }
			if (inAlbum) { P.album.items = PS.mergePage(P.album.items, r); P.album.next = r.next; } else { P.items = PS.mergePage(P.items, r); P.next = r.next; }
			keepScroll(render);
		}

		async function loadAlbums() {
			const seq = ++P.seq;
			P.loading = true;
			P.error = null;
			P.album = null;
			render();
			const r = await Promise.resolve(api.albums()).catch(fail);
			if (seq !== P.seq) return;
			P.loading = false;
			if (r && r.ok) P.albums = r.albums;
			else P.error = r;
			render();
		}

		async function openAlbum(id) {
			const seq = ++P.seq;
			P.loading = true;
			P.error = null;
			clearSel();
			render();
			const r = await Promise.resolve(api.album(id, { limit: PS.PAGE })).catch(fail);
			if (seq !== P.seq) return;
			P.loading = false;
			if (r && r.ok) { P.album = { album: r.album, items: r.items, next: r.next }; loadFrame(); }
			else P.error = r;
			render();
		}

		function reload() {
			if (pp && pp.hasOpen()) return pp.refresh(P.tab);
			if (pp && (P.tab === 'map' || P.tab === 'people')) { pp.show(P.tab); return render(); }
			if (P.tab === 'albums') return P.album ? openAlbum(P.album.album.id) : loadAlbums();
			return loadTimeline();
		}

		function keepScroll(fn) {
			const top = body.scrollTop;
			fn();
			body.scrollTop = top;
		}

		// ── Previews ─────────────────────────────────────
		function previewUrl(p, large = false, tries = 0) {
			const key = `${p.id}|${large ? 'l' : 's'}`;
			if (previews.has(key)) return previews.get(key);
			const ask = () => (p.mediaId ? api.preview(p.mediaId, { large }) : api.previewOf(p.id, { large }));
			const run = limit.run(() => Promise.resolve(ask())).then((r) => {
				if (r && r.ok && r.data) return URL.createObjectURL(new Blob([r.data], { type: r.mime || 'image/jpeg' }));
				previews.delete(key);
				if (r && r.code === 'preview_pending' && tries < 3) return new Promise((res) => setTimeout(() => res(previewUrl(p, large, tries + 1)), 4000));
				return null;
			}).catch(() => { previews.delete(key); return null; });
			previews.set(key, run);
			while (previews.size > 1500) {
				const [k, v] = previews.entries().next().value;
				previews.delete(k);
				Promise.resolve(v).then((u) => { if (u) URL.revokeObjectURL(u); }).catch(() => {});
			}
			return run;
		}

		function picture(box, p, large = false) {
			if (!p.preview && !p.mediaId) return;
			const load = () => previewUrl(p, large).then((u) => {
				if (!u || !box.isConnected) return;
				box.classList.add('has-img');
				box.appendChild(el('img', { src: u, alt: '', draggable: 'false' }));
			});
			if (seen && !large) { box._load = load; seen.observe(box); } else load();
		}

		// ── Selection ────────────────────────────────────
		function clearSel() {
			P.sel = new Set();
			P.last = null;
			P.selecting = false;
		}

		function currentList() {
			return P.tab === 'albums' && P.album ? P.album.items : P.items;
		}

		/** The photos selected (of the timeline, "Vor einem Jahr" or the album shown). */
		function selPhotos() {
			const all = new Map();
			for (const p of [...P.items, ...P.memories.flatMap((g) => g.items || []), ...(P.album ? P.album.items : [])]) if (p && !all.has(p.id)) all.set(p.id, p);
			return [...P.sel].map((id) => all.get(id)).filter(Boolean);
		}

		/** Drive 1.12: a job for the photos selected; the selection ends once it started. */
		async function bulkRun(fn) {
			const r = await Promise.resolve(fn()).catch(() => null);
			if (r) { clearSel(); keepScroll(render); }
		}

		function renderSel() {
			clear(selBar);
			selBar.hidden = !P.selecting;
			if (!P.selecting) return;
			const n = P.sel.size;
			const inAlbum = P.tab === 'albums' && P.album;
			const f = feats();
			const items = o.bulk && n ? selPhotos() : [];
			const acts = o.bulk && n ? o.bulk.actions(items) : null;
			// Drive 1.31: the photo frame, only with pictures among the photos selected
			const fc = frameOn() && n ? PS.frameChoice(selPhotos(), P.frame) : null;
			const frameBtn = (remove) => el('button', {
				type: 'button', class: 'btn btn-sec btn-sm', 'data-act': remove ? 'frame-remove' : 'frame-add',
				on: { click: async () => { if (await setFrame(remove ? fc.remove : fc.add, remove)) { clearSel(); keepScroll(render); } } },
			}, [icon('frame', 14), el('span', { text: t(remove ? 'drive.photos.frame.remove' : 'drive.photos.frame.add') })]);
			// Drive 1.12: greyed with the reason when not possible
			const bulkBtn = (key, ic, label, fn, danger) => {
				const a = acts ? acts[key] : { on: false, why: null };
				return el('button', {
					type: 'button', class: `btn btn-sec btn-sm${danger ? ' dv-danger' : ''}`, 'data-act': key, disabled: !n || null, 'aria-disabled': n && !a.on ? 'true' : null,
					title: a.on || !a.why ? label : `${label} – ${t(a.why)}`, on: { click: () => (a.on ? fn() : (a.why ? toast(t(a.why), 'info') : null)) },
				}, [icon(ic, 14), el('span', { text: label })]);
			};
			selBar.append(...[
				el('span', { class: 'dpv-sel-n', text: n ? t('drive.photos.selected', { count: n }) : t('drive.photos.selectHint') }),
				el('span', { class: 'dv-grow' }),
				!inAlbum && f.albums ? el('button', { type: 'button', class: 'btn btn-pri btn-sm', disabled: !n, on: { click: () => addDialog(Array.from(P.sel)) } }, [icon('plus', 14), el('span', { text: t('drive.photos.addTo') })]) : null,
				fc && fc.pictures.length && fc.add.length ? frameBtn(false) : null,
				fc && fc.remove.length ? frameBtn(true) : null,
				!inAlbum && o.bulk ? bulkBtn('zip', 'down', t('drive.bulk.zip'), () => o.bulk.zip(items)) : null,
				!inAlbum && o.bulk ? bulkBtn('move', 'move', t('drive.bulk.moveTo'), () => bulkRun(() => o.bulk.move(items, 'move'))) : null,
				!inAlbum && o.bulk ? bulkBtn('link', 'link', t('drive.bulk.link'), () => o.bulk.link(items)) : null,
				!inAlbum && o.bulk ? bulkBtn('trash', 'trash', t('drive.bulk.trash'), () => bulkRun(() => o.bulk.trash(items)), true) : null,
				inAlbum && P.album.album.canEdit ? el('button', { type: 'button', class: 'btn btn-sec btn-sm', disabled: n !== 1, on: { click: () => setCover(Array.from(P.sel)[0]) } }, [el('span', { text: t('drive.photos.album.cover') })]) : null,
				inAlbum && P.album.album.canEdit ? el('button', { type: 'button', class: 'btn btn-sec btn-sm dv-danger', disabled: !n, on: { click: () => removeFromAlbum(Array.from(P.sel)) } }, [el('span', { text: t('drive.photos.album.removeItems') })]) : null,
				el('button', { type: 'button', class: 'btn btn-ghost btn-sm', text: t('drive.cancel'), on: { click: () => { clearSel(); render(); } } }),
			].filter(Boolean));
		}

		/**
		 * `whole`: what the tile's grid is a part of (a month of the timeline, a day of a place) — { all() → every photo loaded
		 * so far in the order shown, next() → is there more on the server?, more() → Promise, loads it }.
		 */
		function onTile(e, p, whole) {
			const list = whole.all();
			const i = list.indexOf(p);
			// a place / person shows its photos to look at (the selection is the timeline's)
			if (pp && pp.hasOpen()) { lightbox(list, i, whole); return; }
			if (P.selecting || e.ctrlKey || e.metaKey || e.shiftKey) {
				P.selecting = true;
				P.sel = e.shiftKey && P.last !== null ? PS.selectRange(P.sel, list, P.last, p.id) : PS.toggle(P.sel, p.id);
				P.last = p.id;
				keepScroll(render);
				checkSelFrame();
				return;
			}
			lightbox(list, i, whole);
		}

		// ── Render ───────────────────────────────────────
		function tile(p, whole) {
			const on = P.sel.has(p.id);
			const box = el('span', { class: `dpv-img dv-k-${p.kind === 'video' ? 'video' : 'image'}` }, [icon(p.kind === 'video' ? 'video' : 'image', 22, '1.6')]);
			picture(box, p);
			const b = el('button', {
				type: 'button', role: 'listitem', class: `dpv-tile${on ? ' is-sel' : ''}${P.selecting ? ' is-selecting' : ''}`, 'data-id': String(p.id),
				'aria-pressed': P.selecting ? (on ? 'true' : 'false') : null, title: [p.name, PS.photoWhen(p, locale()), p.kind === 'video' && PS.durationText(p.durationMs) ? t('drive.photos.duration', { d: PS.durationText(p.durationMs) }) : ''].filter(Boolean).join(' · '),
				on: { click: (e) => onTile(e, p, whole) },
			}, [
				box,
				// Drive 1.25: a video's length next to its play mark, where the phone sent it
				p.kind === 'video' ? el('span', { class: `dpv-play${PS.durationText(p.durationMs) ? ' has-time' : ''}`, 'aria-hidden': 'true' }, [icon('play', 12), PS.durationText(p.durationMs) ? el('span', { text: PS.durationText(p.durationMs) }) : null]) : null,
				// Drive 1.19: the host's virus scan (blocked: no picture)
				scanMark(p),
				// Drive 1.31: shown by the photo frame
				frameOn() && P.frame.has(p.id) ? frameMark() : null,
				P.selecting ? el('span', { class: 'dpv-check', 'aria-hidden': 'true' }, on ? [icon('check', 12, '3')] : []) : null,
			]);
			b.setAttribute('aria-label', p.name);
			return b;
		}

		/** The mark of the virus scan on a tile (Drive 1.19), or null. */
		function scanMark(p) {
			const c = SCAN ? SCAN.chip(p.scan, t) : null;
			if (!c || c.tone === 'quiet') return null;
			return el('span', { class: 'dpv-scan', 'data-tone': c.tone, title: c.title, 'aria-label': c.text }, [icon('shield', 12)]);
		}

		function grid(list, whole) {
			const g = el('div', { class: 'dpv-grid', role: 'list' });
			list.forEach((p) => g.appendChild(tile(p, whole)));
			return g;
		}

		function renderHead() {
			clear(head);
			const f = feats();
			const tabs = el('div', { class: 'seg dv-seg', role: 'tablist', 'aria-label': t('drive.photos.title') });
			const open = !!pp && pp.hasOpen();
			const tab = (key, label) => tabs.appendChild(el('button', {
				type: 'button', role: 'tab', 'aria-selected': P.tab === key && !open ? 'true' : 'false', class: P.tab === key && !open ? 'on' : '', 'data-tab': key, text: label,
				on: { click: () => {
					if (P.tab === key && !P.album && !open) return;
					P.tab = key;
					clearSel();
					if (pp) pp.close();
					if (key === 'albums') loadAlbums();
					else if (key === 'timeline') loadTimeline();
					else { pp.show(key); render(); }
				} },
			}));
			// Drive 1.16: Zeitachse | Karte | Personen (| Alben)
			if (pp) for (const sg of PPS.segments(o.getMe(), t)) tab(sg.key, sg.label);
			else {
				tab('timeline', t('drive.photos.timeline'));
				if (f.albums) tab('albums', t('drive.photos.albums'));
			}
			head.append(el('h2', { class: 'dsv-h', text: t('drive.photos.title') }), tabs, el('span', { class: 'dv-grow' }));
			if ((P.tab === 'timeline' || ppOn()) && P.tab !== 'albums' && canSearch()) {
				const focused = document.activeElement === qInput;
				qInput.placeholder = t(ppOn() ? 'drive.pp.search.placeholder' : 'drive.ki.photos.placeholder');
				qInput.setAttribute('aria-label', t('drive.ki.photos.label'));
				if (qInput.value.trim() !== P.query && !focused) qInput.value = P.query;
				head.appendChild(qWrap);
				if (focused) qInput.focus();
			}
			if (P.tab === 'timeline' && !open) {
				const areaId = nextId('dpv-area');
				const sel = el('select', { id: areaId, class: 'dv-input dpv-select', 'aria-label': t('drive.photos.area') });
				for (const c of PS.areaChoices(o.getAreas(), o.areaLabel, t)) sel.appendChild(el('option', { value: c.id, text: c.label }));
				sel.value = P.area;
				sel.addEventListener('change', () => { P.area = sel.value; clearSel(); loadTimeline(); });
				head.appendChild(sel);
				// Drive 1.25 'mediaFilter': "Alle · Fotos · Videos"
				if (f.media) {
					const seg = el('div', { class: 'seg dv-seg dpv-media', role: 'radiogroup', 'aria-label': t('drive.photos.media.label') });
					for (const c of PS.mediaChoices(t)) {
						const onIt = P.media === c.key;
						seg.appendChild(el('button', { type: 'button', role: 'radio', 'aria-checked': onIt ? 'true' : 'false', class: onIt ? 'on' : '', 'data-media': c.key || 'all', text: c.label,
							on: { click: () => { if (P.media === c.key) return; P.media = c.key; clearSel(); loadTimeline(); } } }));
					}
					head.appendChild(seg);
				}
				if (P.months.length > 1 && !P.query) {
					const jump = el('select', { class: 'dv-input dpv-select', 'aria-label': t('drive.photos.jump') });
					jump.appendChild(el('option', { value: '', text: t('drive.photos.jump') }));
					for (const m of P.months) jump.appendChild(el('option', { value: m.month, text: `${PS.monthLabel(m.month, locale())} (${m.count})` }));
					jump.addEventListener('change', () => { if (jump.value) loadTimeline({ before: PS.monthStart(jump.value) }); });
					head.appendChild(jump);
				}
			}
			if ((P.tab === 'timeline' && !open) || (P.tab === 'albums' && P.album && P.album.album.canEdit)) {
				head.appendChild(el('button', { type: 'button', class: `btn btn-sm ${P.selecting ? 'btn-sec' : 'btn-ghost'}`, 'aria-pressed': P.selecting ? 'true' : 'false', on: { click: () => { if (P.selecting) clearSel(); else P.selecting = true; keepScroll(render); } } }, [icon('check', 14), el('span', { text: t('drive.photos.select') })]));
			}
			if (P.tab === 'albums' && !P.album) {
				head.appendChild(el('button', { type: 'button', class: 'btn btn-pri btn-sm', on: { click: () => newAlbumDialog() } }, [icon('plus', 14), el('span', { text: t('drive.photos.album.new') })]));
			}
			const me = o.getMe();
			if (me && me.links && me.links.drive) {
				head.appendChild(el('button', { type: 'button', class: 'btn btn-ghost btn-sm', on: { click: () => portal(null) } }, [icon('cloud', 14), el('span', { text: t('drive.portal.open') })]));
			}
		}

		function render() {
			if (!P.shown) return;
			renderHead();
			renderSel();
			clear(body);
			body.classList.remove('is-map');
			// Drive 1.16: the map, people, a place or a person
			if (pp && (pp.hasOpen() || P.tab === 'map' || P.tab === 'people') && pp.render(P.tab, body)) return;
			if (P.loading) { body.appendChild(el('div', { class: 'dv-empty', text: t('drive.loading') })); return; }
			if (P.error) {
				body.appendChild(el('div', { class: 'dv-empty' }, [icon('alert', 26, '1.6'), el('span', { text: err(P.error) }), el('button', { type: 'button', class: 'btn btn-sec btn-sm', text: t('drive.retry'), on: { click: () => reload() } })]));
				return;
			}
			if (P.tab === 'albums') { if (P.album) renderAlbum(); else renderAlbums(); return; }
			renderTimeline();
		}

		/** Drive 1.14: the hits of a photo search — chips, how many, the photos, where the labels come from. */
		function renderSearch() {
			const marks = pp ? pp.marksEl(P.marks) : null;
			if (marks) body.appendChild(marks);
			const chips = el('div', { class: 'dv-ki-chips dpv-chips', role: 'group', 'aria-label': t('drive.ki.photos.chips') });
			for (const c of KS() ? KS().photoChips(P.query, P.terms) : []) {
				chips.appendChild(el('button', { type: 'button', class: `dv-chip${c.on ? ' is-on' : ''}`, 'aria-pressed': c.on ? 'true' : 'false', 'data-term': c.term, text: c.label, on: { click: () => { const q = KS().photoToggle(P.query, c.term); qInput.value = q; search(q); } } }));
			}
			if (chips.firstChild) body.appendChild(chips);
			const n = P.total !== null ? P.total : P.items.length;
			const labels = !!KS() && meFeats().includes('photoSearch');
			body.appendChild(el('div', { class: 'dpv-month-h dpv-hits' }, [el('span', { class: 'dpv-month-name', text: DSPlural('drive.photos.count', n) }), labels ? el('span', { class: 'dpv-month-n', text: t('drive.ki.photos.source') }) : null]));
			if (!P.items.length) body.appendChild(el('div', { class: 'dv-empty' }, [icon('image', 28, '1.6'), el('span', { text: t(ppOn() ? 'drive.pp.search.none' : 'drive.ki.photos.none') })]));
			else body.appendChild(grid(P.items, { all: () => P.items, next: () => !!P.next, more: loadMore }));
			moreFoot(P.next);
			if (ppOn()) body.appendChild(el('p', { class: 'dv-ki-note dpv-search-note', text: t('drive.pp.sug.tip') }));
			if (labels) body.appendChild(el('p', { class: 'dv-ki-note dpv-search-note', text: t('drive.ki.photos.note') }));
		}

		function renderTimeline() {
			if (P.query && canSearch()) { renderSearch(); return; }
			if (!P.items.length) {
				body.appendChild(el('div', { class: 'dv-empty' }, [icon('image', 28, '1.6'), el('span', { text: t('drive.photos.empty') })]));
				return;
			}
			const byMonth = () => PS.groupByMonth(P.items, P.months, locale(), t);
			const whole = { all: () => PS.inOrder(byMonth()), next: () => !!P.next, more: loadMore };
			for (const g of byMonth()) {
				// Drive 1.12: "Alle" / "Keine" of a month while selecting
				const mst = P.selecting && BS ? BS.monthState(P.sel, g.items) : null;
				const monthSel = mst ? el('button', {
					type: 'button', class: 'btn btn-ghost btn-xs dpv-month-sel', 'data-month': g.key, text: t(mst === 'all' ? 'drive.bulk.photos.none' : 'drive.bulk.photos.all'),
					'aria-label': t(mst === 'all' ? 'drive.bulk.photos.noneLabel' : 'drive.bulk.photos.allLabel', { month: g.label }),
					on: { click: () => { P.sel = BS.selectMonth(P.sel, g.items, mst !== 'all'); keepScroll(render); checkSelFrame(); } },
				}) : null;
				body.appendChild(el('section', { class: 'dpv-month', 'data-month': g.key }, [
					el('div', { class: 'dpv-month-h' }, [el('span', { class: 'dpv-month-name', text: g.label }), el('span', { class: 'dpv-month-n', text: DSPlural('drive.photos.count', g.count) }), monthSel]),
					grid(g.items, whole),
				]));
			}
			moreFoot(P.next);
		}

		function DSPlural(key, n, params) {
			return t(`${key}.${Number(n) === 1 ? 'one' : 'other'}`, { ...(params || {}), count: Number(n) || 0 });
		}

		function moreFoot(next) {
			if (!next) return;
			body.appendChild(el('div', { class: 'dpv-more' }, [el('button', { type: 'button', class: 'btn btn-sec btn-sm', text: t('drive.photos.more'), on: { click: () => loadMore() } })]));
			body.appendChild(sentinel);
		}

		function renderAlbums() {
			const list = P.albums || [];
			if (!list.length) {
				body.appendChild(el('div', { class: 'dv-empty' }, [icon('folder', 28, '1.6'), el('span', { text: t('drive.photos.album.none') })]));
				return;
			}
			const g = el('div', { class: 'dpv-albums', role: 'list' });
			for (const a of list) {
				const v = PS.albumView(a, { areas: o.getAreas(), areaLabel: o.areaLabel, t });
				const cover = el('span', { class: 'dpv-cover dv-k-image' }, [icon('image', 26, '1.6')]);
				if (v.coverId) picture(cover, { id: v.coverId, preview: true, mediaId: null });
				g.appendChild(el('button', { type: 'button', role: 'listitem', class: 'dpv-album', 'data-id': String(v.id), on: { click: () => openAlbum(v.id) } }, [
					cover,
					el('span', { class: 'dpv-album-tx' }, [
						el('span', { class: 'dpv-album-name', text: v.name }),
						el('span', { class: 'dpv-album-sub', text: v.sub }),
					]),
					v.frame ? el('span', { class: 'dpv-frame-badge', title: t('drive.photos.album.frameOn'), text: t('drive.photos.album.frameBadge') }) : null,
				]));
			}
			body.appendChild(g);
		}

		function renderAlbum() {
			const a = P.album.album;
			const v = PS.albumView(a, { areas: o.getAreas(), areaLabel: o.areaLabel, t });
			const top = el('div', { class: 'dpv-album-head' }, [
				el('button', { type: 'button', class: 'btn btn-ghost btn-sm', on: { click: () => { clearSel(); loadAlbums(); } } }, [icon('back', 14), el('span', { text: t('drive.photos.albums') })]),
				el('div', { class: 'dpv-album-tx' }, [el('span', { class: 'dpv-album-title', text: v.name }), el('span', { class: 'dpv-album-sub', text: v.sub })]),
				el('span', { class: 'dv-grow' }),
			]);
			if (PS.frameSwitch(a, o.getMe())) {
				const sw = el('button', { type: 'button', class: `sw${a.frame ? ' on' : ''}`, role: 'switch', 'aria-checked': a.frame ? 'true' : 'false', 'aria-label': t('drive.photos.album.frame') }, [el('span')]);
				sw.addEventListener('click', async () => {
					sw.disabled = true;
					const r = await Promise.resolve(api.updateAlbum(a.id, { frame: !a.frame })).catch(fail);
					sw.disabled = false;
					if (!r || !r.ok) { toast(err(r), 'error'); return; }
					P.album.album = r.album;
					toast(t(r.album.frame ? 'drive.photos.album.frameOnDone' : 'drive.photos.album.frameOffDone'), 'success');
					keepScroll(render);
				});
				top.appendChild(el('label', { class: 'dpv-frame' }, [el('span', { text: t('drive.photos.album.frame') }), sw]));
			}
			if (a.canEdit) {
				top.append(
					el('button', { type: 'button', class: 'btn btn-ghost btn-sm', on: { click: () => renameAlbum(a) } }, [icon('pen', 14), el('span', { text: t('drive.rename') })]),
					el('button', { type: 'button', class: 'btn btn-ghost btn-sm dv-danger', on: { click: () => deleteAlbum(a) } }, [icon('trash', 14), el('span', { text: t('drive.photos.album.delete') })]),
				);
			}
			body.appendChild(top);
			if (a.canEdit && P.album.items.length === 0) body.appendChild(el('p', { class: 'dv-note', text: t('drive.photos.album.howToAdd') }));
			if (!P.album.items.length) {
				body.appendChild(el('div', { class: 'dv-empty' }, [icon('image', 28, '1.6'), el('span', { text: t('drive.photos.album.empty') })]));
				return;
			}
			const album = P.album;
			body.appendChild(grid(album.items, { all: () => album.items, next: () => !!album.next, more: loadMore }));
			moreFoot(P.album.next);
		}

		// ── Lightbox ─────────────────────────────────────
		// Drive 1.21 (drive-viewer.js): pictures zoom and load their original, videos play here (gcdrive:, streamed
		// with Range); also opened from "Dateien" with the pictures and videos of the folder (drive-view.js)
		const viewer = root.GCDriveViewer && root.GCDriveViewerState ? root.GCDriveViewer.create({ api, t, ui: { el, icon, clear } }) : null;
		const askWarned = (p, go) => {
			const q = SCAN.warnAsk(p.scan, p.name, t);
			const dlg = openDialog({ title: q.title, host, closeLabel: t('drive.close') });
			dlg.body.append(el('p', { class: 'dv-p', text: q.text }));
			dlg.foot.append(
				el('button', { type: 'button', class: 'btn btn-sec', text: t('drive.cancel'), on: { click: () => dlg.close(null) } }),
				el('button', { type: 'button', class: 'btn btn-danger', text: q.confirm, on: { click: () => { dlg.close(null); go(); } } }),
			);
		};
		/** `whole` (onTile): then it goes on beyond `list`, as far as there are photos. */
		function lightbox(list, start, whole = null) {
			let i = start;
			let closed = false;
			let waiting = false; // „weiter“ on the last photo loaded: on as soon as the next page is there
			const more = () => !!whole && whole.next();
			/** The photos loaded meanwhile (also by scrolling underneath); the photo shown stays. */
			const grow = () => {
				const all = whole ? whole.all() : list;
				const at = all.findIndex((x) => x.id === list[i].id);
				if (at >= 0) { list = all; i = at; }
			};
			let loading = false;
			let stuck = false;   // nothing came: asked again only by „weiter“ on the last photo
			const load = async () => {
				if (loading) return;
				loading = true;
				const had = list.length;
				await whole.more();
				loading = false;
				if (closed) return;
				const go1 = waiting;
				waiting = false;
				grow();
				stuck = list.length <= had;
				if (go1 && i < list.length - 1) go(1); else place();
			};
			let cur = null;      // the stage's picture or video (drive-viewer.js)
			const typing = (e) => e.target && /^(INPUT|TEXTAREA|SELECT|VIDEO)$/.test(e.target.tagName || '');
			const onKey = (e) => {
				if (typing(e)) return;
				if (e.key === 'ArrowLeft') { e.preventDefault(); go(-1); } else if (e.key === 'ArrowRight') { e.preventDefault(); go(1); }
				else if (cur && cur.kind === 'image' && (e.key === '+' || e.key === '=')) { e.preventDefault(); cur.by(1.5); }
				else if (cur && cur.kind === 'image' && e.key === '-') { e.preventDefault(); cur.by(1 / 1.5); }
				else if (cur && cur.kind === 'image' && e.key === '0') { e.preventDefault(); cur.reset(); }
				else if (viewer && (e.key === 'f' || e.key === 'F')) { e.preventDefault(); full(); }
			};
			const dlg = openDialog({
				title: '', host, wide: true, closeLabel: t('drive.close'),
				onClose: () => { closed = true; document.removeEventListener('keydown', onKey); if (cur) cur.destroy(); cur = null; },
			});
			dlg.box.classList.add('dpv-light');
			const stage = el('div', { class: 'dpv-stage' });
			const meta = el('div', { class: 'dpv-meta' });
			const tools = el('div', { class: 'dvw-tools' });
			const prev = el('button', { type: 'button', class: 'dv-ib dpv-nav is-prev', 'aria-label': t('drive.photos.prev'), title: t('drive.photos.prev'), on: { click: () => go(-1) } }, [icon('back', 18)]);
			const next = el('button', { type: 'button', class: 'dv-ib dpv-nav is-next', 'aria-label': t('drive.photos.next'), title: t('drive.photos.next'), on: { click: () => go(1) } }, [icon('chevron', 18)]);
			dlg.body.append(el('div', { class: 'dpv-stage-wrap' }, [prev, stage, next]), el('div', { class: 'dvw-bar' }, [meta, tools]));
			document.addEventListener('keydown', onKey);
			function go(d) {
				grow();
				const j = i + d;
				if (j < 0) return;
				if (j >= list.length) {
					if (more() && !waiting) { waiting = true; load(); }
					return;
				}
				waiting = false;
				i = j;
				show();
			}
			/** Where the photo is among those loaded: its number, and whether it goes on. */
			function place() {
				const p = list[i];
				meta.textContent = [list.length > 1 || more() ? `${i + 1} / ${list.length}${more() ? '+' : ''}` : '', PS.photoWhen(p, locale()), pp ? pp.placeText(p) : '', p.kind === 'video' ? t('drive.photos.video') : '',
					p.size && o.formatBytes ? o.formatBytes(p.size, locale()) : '', p.mime || ''].filter(Boolean).join(' · ');
				prev.disabled = i === 0;
				next.disabled = i >= list.length - 1 && !more();
			}
			function full() {
				if (!viewer) return;
				const v = cur && cur.kind === 'video' ? cur.element : null;
				viewer.fullscreen(v || stage);
			}
			function show() {
				const p = list[i];
				if (cur) { cur.destroy(); cur = null; }
				dlg.setTitle(p.name);
				clear(stage);
				clear(tools);
				// Drive 1.19: blocked by the virus scan — the reason instead of "Speichern unter" / "Öffnen"
				const blocked = SCAN && SCAN.isBlocked(p.scan);
				if (viewer && p.kind === 'video') {
					cur = viewer.video(stage, p, {
						blocked,
						// asked already when it was opened from "Dateien" (drive-view.js openNode)
						ask: !blocked && !p.scanAsked && SCAN && SCAN.isWarning(p.scan) ? (play) => askWarned(p, play) : null,
						openExternal: (x) => openFile(x, true),
					});
				} else if (viewer && !blocked) {
					cur = viewer.picture(stage, p, { previewUrl: (x, large) => previewUrl(x, large), onSwipe: (d) => go(d) });
					tools.append(
						el('button', { type: 'button', class: 'dv-ib', 'aria-label': t('drive.viewer.zoomOut'), title: t('drive.viewer.zoomOut'), on: { click: () => cur && cur.by(1 / 1.5) } }, [icon('minus', 16)]),
						el('button', { type: 'button', class: 'dv-ib', 'aria-label': t('drive.viewer.zoomIn'), title: t('drive.viewer.zoomIn'), on: { click: () => cur && cur.by(1.5) } }, [icon('plus', 16)]),
					);
				} else {
					const box = el('span', { class: 'dpv-big' }, [icon(p.kind === 'video' ? 'video' : 'image', 40, '1.4')]);
					stage.appendChild(box);
					if (!blocked) picture(box, p, true);
				}
				if (viewer && !blocked) tools.append(el('button', { type: 'button', class: 'dv-ib', 'aria-label': t('drive.viewer.fullscreen'), title: t('drive.viewer.fullscreen'), on: { click: full } }, [icon('expand', 16)]));
				// the details: where in the list, when, where, size and type
				place();
				if (i >= list.length - AHEAD && more() && !stuck) load();
				clear(dlg.foot);
				const me = o.getMe();
				const c = SCAN ? SCAN.chip(p.scan, t) : null;
				// Drive 1.31: „Für Fotorahmen freigeben“ / „Aus Fotorahmen entfernen“ for a picture (asked again when shown)
				const frameBtn = frameOn() && PS.frameChoice([p], null).pictures.length ? el('button', { type: 'button', class: 'btn btn-ghost btn-sm dpv-frame-btn' }) : null;
				if (frameBtn) {
					const label = () => {
						const on = P.frame.has(p.id);
						clear(frameBtn);
						frameBtn.setAttribute('data-act', on ? 'frame-remove' : 'frame-add');
						frameBtn.append(icon('frame', 14), el('span', { text: t(on ? 'drive.photos.frame.remove' : 'drive.photos.frame.add') }));
					};
					label();
					frameBtn.addEventListener('click', async () => {
						frameBtn.disabled = true;
						await setFrame([p.id], P.frame.has(p.id));
						frameBtn.disabled = false;
						if (list[i] === p) label();
					});
					askFrame([p.id]).then((ok) => { if (ok && list[i] === p && frameBtn.isConnected) label(); });
				}
				if (c) meta.appendChild(el('div', { class: 'scan-reason dpv-scan-reason', 'data-tone': c.tone, role: 'note' }, [icon('shield', 14), el('span', { text: SCAN.reason(p.scan, t) })]));
				dlg.foot.append(...[
					el('span', { class: 'dv-grow' }),
					p.parentId ? el('button', { type: 'button', class: 'btn btn-ghost btn-sm', on: { click: () => { dlg.close(null); o.openFolder(p.parentId); } } }, [icon('folder', 14), el('span', { text: t('drive.search.showFolder') })]) : null,
					me && me.links && me.links.node ? el('button', { type: 'button', class: 'btn btn-ghost btn-sm', on: { click: () => portal(p.id) } }, [icon('cloud', 14), el('span', { text: t('drive.portal.open') })]) : null,
					feats().albums ? el('button', { type: 'button', class: 'btn btn-ghost btn-sm', on: { click: () => addDialog([p.id]) } }, [icon('plus', 14), el('span', { text: t('drive.photos.addTo') })]) : null,
					frameBtn,
					!blocked && o.share && o.canShare && o.canShare(p) ? el('button', { type: 'button', class: 'btn btn-ghost btn-sm', on: { click: () => o.share(p) } }, [icon('link', 14), el('span', { text: t('drive.viewer.share') })]) : null,
					// Drucken (when the app offers it for this picture)
					!blocked && o.print && o.print.can(p) ? el('button', { type: 'button', class: 'btn btn-ghost btn-sm dpv-print', on: { click: () => o.print.go([p]) } }, [icon('print', 14), el('span', { text: t('print.menu.viewer') })]) : null,
					blocked ? null : el('button', { type: 'button', class: 'btn btn-sec btn-sm', on: { click: () => saveAs(p) } }, [icon('down', 14), el('span', { text: t('drive.saveAs') })]),
					blocked ? null : el('button', { type: 'button', class: 'btn btn-pri btn-sm', on: { click: () => openFile(p) } }, [icon('open', 14), el('span', { text: t('drive.open') })]),
				].filter(Boolean));
			}
			show();
		}

		async function openFile(p, asked = false) {
			// Drive 1.19: marked by the virus scan (not blocked) — ask first
			if (!asked && SCAN && SCAN.isWarning(p.scan)) {
				const q = SCAN.warnAsk(p.scan, p.name, t);
				const dlg = openDialog({ title: q.title, host, closeLabel: t('drive.close') });
				dlg.body.append(el('p', { class: 'dv-p', text: q.text }));
				dlg.foot.append(
					el('button', { type: 'button', class: 'btn btn-sec', text: t('drive.cancel'), on: { click: () => dlg.close(null) } }),
					el('button', { type: 'button', class: 'btn btn-danger', text: q.confirm, on: { click: () => { dlg.close(null); openFile(p, true); } } }),
				);
				return;
			}
			const r = await Promise.resolve(api.open(p.id)).catch(fail);
			if (!r || !r.ok) toast(err(r), r && r.code === 'scan_pending' ? 'info' : 'error');
		}

		async function saveAs(p) {
			const r = await Promise.resolve(api.saveAs(p.id)).catch(fail);
			if (r && r.ok) toast(t('drive.saved', { path: r.path }), 'success');
			else if (!(r && r.cancelled)) toast(err(r), 'error');
		}

		async function portal(id) {
			const r = await Promise.resolve(api.openInPortal(id)).catch(fail);
			if (!r || !r.ok) toast(err(r), 'error');
		}

		// ── Albums: dialogs ──────────────────────────────
		function nameField(label, value) {
			const id = nextId('dpv-name');
			const input = el('input', { id, type: 'text', class: 'dv-input', maxlength: '200', value: value || '', spellcheck: 'false' });
			const errEl = el('span', { class: 'dv-field-err', role: 'alert' });
			return { input, errEl, nodes: [el('label', { class: 'lbl', for: id, text: label }), input, errEl] };
		}

		function areaField(selected) {
			const areas = PS.albumAreas(o.getAreas());
			if (areas.length < 2) return { value: () => (areas[0] ? areas[0].id : null), nodes: [] };
			const id = nextId('dpv-aarea');
			const sel = el('select', { id, class: 'dv-input' });
			for (const a of areas) sel.appendChild(el('option', { value: a.id, text: o.areaLabel(a, t) }));
			if (selected) sel.value = selected;
			return { value: () => sel.value || null, nodes: [el('label', { class: 'lbl', for: id, text: t('drive.photos.album.area') }), sel, el('span', { class: 'dv-pick-note', text: t('drive.photos.album.areaHint') })] };
		}

		function newAlbumDialog({ then = null } = {}) {
			const dlg = openDialog({ title: t('drive.photos.album.new'), host, closeLabel: t('drive.close') });
			const nf = nameField(t('drive.photos.album.name'), '');
			const af = areaField(null);
			const ok = el('button', { type: 'button', class: 'btn btn-pri', text: t('drive.create') });
			const submit = async () => {
				const e = PS.albumNameError(nf.input.value, t);
				if (e) { nf.errEl.textContent = e; return; }
				ok.disabled = true;
				const r = await Promise.resolve(api.createAlbum(nf.input.value.trim(), af.value())).catch(fail);
				ok.disabled = false;
				if (!r || !r.ok) { nf.errEl.textContent = err(r); return; }
				dlg.close(r);
				toast(t('drive.photos.album.created', { name: r.album.name }), 'success');
				if (then) then(r.album);
				else if (P.tab === 'albums') loadAlbums();
			};
			nf.input.addEventListener('keydown', (e) => { if (e.key === 'Enter') submit(); });
			ok.addEventListener('click', submit);
			dlg.body.append(...nf.nodes, ...af.nodes);
			dlg.foot.append(el('span', { class: 'dv-grow' }), el('button', { type: 'button', class: 'btn btn-sec', text: t('drive.cancel'), on: { click: () => dlg.close(null) } }), ok);
			setTimeout(() => nf.input.focus(), 0);
		}

		async function addTo(albumId, ids) {
			let last = null;
			for (const part of PS.chunks(ids)) {
				last = await Promise.resolve(api.addToAlbum(albumId, part)).catch(fail);
				if (!last || !last.ok) return last;
			}
			return last;
		}

		/** "Zu Album hinzufügen": the albums one may change, or a new one. */
		async function addDialog(ids) {
			if (!ids.length) return;
			const dlg = openDialog({ title: DSPlural('drive.photos.addTitle', ids.length), host, closeLabel: t('drive.close') });
			const list = el('div', { class: 'dv-pick-list', role: 'list' }, [el('div', { class: 'dv-pick-note', text: t('drive.loading') })]);
			const errEl = el('span', { class: 'dv-dlg-err', role: 'alert' });
			dlg.body.appendChild(list);
			const added = (r) => {
				toast(DSPlural('drive.photos.added', ids.length, { name: r.album.name }), 'success');
				clearSel();
				if (P.tab === 'albums' && !P.album) loadAlbums();
				else keepScroll(render);
			};
			const done = async (album) => {
				const r = await addTo(album.id, ids);
				if (!r || !r.ok) { errEl.textContent = err(r); return; }
				dlg.close(r);
				added(r);
			};
			// a new album: made, then the photos go into it
			const fresh = async (album) => {
				const r = await addTo(album.id, ids);
				if (!r || !r.ok) { toast(err(r), 'error'); return; }
				added(r);
			};
			dlg.foot.append(errEl,
				el('button', { type: 'button', class: 'btn btn-ghost', on: { click: () => { dlg.close(null); newAlbumDialog({ then: (a) => { fresh(a); } }); } } }, [icon('plus', 14), el('span', { text: t('drive.photos.album.new') })]),
				el('button', { type: 'button', class: 'btn btn-sec', text: t('drive.cancel'), on: { click: () => dlg.close(null) } }));
			const r = await Promise.resolve(api.albums()).catch(fail);
			clear(list);
			if (!r || !r.ok) { errEl.textContent = err(r); return; }
			P.albums = r.albums;
			const mine = PS.editableAlbums(r.albums);
			if (!mine.length) list.appendChild(el('div', { class: 'dv-pick-note', text: t('drive.photos.album.noneEditable') }));
			for (const a of mine) {
				const v = PS.albumView(a, { areas: o.getAreas(), areaLabel: o.areaLabel, t });
				list.appendChild(el('button', { type: 'button', role: 'listitem', class: 'dv-pick-row', on: { click: () => done(a) } }, [
					el('span', { class: 'dv-pick-ic' }, [icon('image', 16)]),
					el('span', { class: 'dv-pick-tx' }, [el('span', { class: 'dv-pick-name', text: v.name }), el('span', { class: 'dv-pick-sub', text: v.sub })]),
					icon('plus', 14),
				]));
			}
		}

		async function removeFromAlbum(ids) {
			const a = P.album && P.album.album;
			if (!a || !ids.length) return;
			for (const part of PS.chunks(ids)) {
				const r = await Promise.resolve(api.removeFromAlbum(a.id, part)).catch(fail);
				if (!r || !r.ok) { toast(err(r), 'error'); return; }
			}
			toast(DSPlural('drive.photos.album.removed', ids.length), 'success');
			clearSel();
			openAlbum(a.id);
		}

		async function setCover(id) {
			const a = P.album && P.album.album;
			if (!a || !id) return;
			const r = await Promise.resolve(api.updateAlbum(a.id, { coverId: id })).catch(fail);
			if (!r || !r.ok) { toast(err(r), 'error'); return; }
			P.album.album = r.album;
			toast(t('drive.photos.album.coverDone'), 'success');
			clearSel();
			keepScroll(render);
		}

		function renameAlbum(a) {
			const dlg = openDialog({ title: t('drive.photos.album.renameTitle', { name: a.name }), host, closeLabel: t('drive.close') });
			const nf = nameField(t('drive.photos.album.name'), a.name);
			const ok = el('button', { type: 'button', class: 'btn btn-pri', text: t('drive.rename') });
			const submit = async () => {
				const e = PS.albumNameError(nf.input.value, t);
				if (e) { nf.errEl.textContent = e; return; }
				ok.disabled = true;
				const r = await Promise.resolve(api.updateAlbum(a.id, { name: nf.input.value.trim() })).catch(fail);
				ok.disabled = false;
				if (!r || !r.ok) { nf.errEl.textContent = err(r); return; }
				dlg.close(r);
				if (P.album) P.album.album = r.album;
				render();
			};
			nf.input.addEventListener('keydown', (e) => { if (e.key === 'Enter') submit(); });
			ok.addEventListener('click', submit);
			dlg.body.append(...nf.nodes);
			dlg.foot.append(el('span', { class: 'dv-grow' }), el('button', { type: 'button', class: 'btn btn-sec', text: t('drive.cancel'), on: { click: () => dlg.close(null) } }), ok);
			setTimeout(() => { nf.input.focus(); nf.input.select(); }, 0);
		}

		function deleteAlbum(a) {
			const dlg = openDialog({ title: t('drive.photos.album.deleteTitle', { name: a.name }), host, closeLabel: t('drive.close') });
			const errEl = el('span', { class: 'dv-dlg-err', role: 'alert' });
			const ok = el('button', { type: 'button', class: 'btn btn-danger', text: t('drive.photos.album.delete') });
			ok.addEventListener('click', async () => {
				ok.disabled = true;
				const r = await Promise.resolve(api.deleteAlbum(a.id)).catch(fail);
				if (!r || !r.ok) { ok.disabled = false; errEl.textContent = err(r); return; }
				dlg.close(r);
				toast(t('drive.photos.album.deleted'), 'success');
				clearSel();
				loadAlbums();
			});
			dlg.body.append(el('p', { class: 'dv-p', text: t('drive.photos.album.deleteText') }));
			dlg.foot.append(errEl, el('button', { type: 'button', class: 'btn btn-sec', text: t('drive.cancel'), on: { click: () => dlg.close(null) } }), ok);
		}

		// Drive 1.16: places and people (drive-places-people-view.js)
		const pp = root.GCDrivePlacesPeopleView && PPS ? root.GCDrivePlacesPeopleView.create({
			api, t, getLocale: o.getLocale, toast, host, ui: o.ui, getMe: o.getMe, errorText: err,
			previewUrl, picture, grid, inOrder: PS.inOrder,
			render: (keep = false) => { if (P.shown) { if (keep) keepScroll(render); else render(); } },
			search: (q) => { qInput.value = q; search(q); },
			resetInput: () => { qInput.value = P.query; },
			openSettings: typeof o.openSettings === 'function' ? o.openSettings : null,
			onOpen: () => { clearSel(); body.scrollTop = 0; },
		}) : null;
		if (pp) pp.attachSuggest(qInput, qWrap);

		return {
			el: wrap,
			show() {
				P.shown = true;
				wrap.hidden = false;
				if (P.tab === 'albums' && !feats().albums) P.tab = 'timeline';
				const pf = PPS ? PPS.features(o.getMe()) : { places: false, people: false };
				if ((P.tab === 'map' && !pf.places) || (P.tab === 'people' && !pf.people)) { P.tab = 'timeline'; if (pp) pp.close(); }
				if (pp && pp.hasOpen() && !pf.places && !pf.people) pp.close();
				reload();
			},
			hide() {
				P.shown = false;
				wrap.hidden = true;
			},
			refresh: () => reload(),
			relabel: () => render(),
			/**
			 * Drive 1.18: where the overview's tiles lead, set before show(): { tab: 'timeline' | 'map' | 'people' },
			 * a person ({ person }) or a place ({ place, name }).
			 */
			prepare(target) {
				const x = target || {};
				P.query = '';
				qInput.value = '';
				clearSel();
				if (pp) pp.close();
				P.tab = x.tab === 'map' || x.tab === 'people' ? x.tab : 'timeline';
				if (!pp) return;
				if (x.person) pp.openPerson(x.person);
				else if (x.place) pp.openPlace(x.place, { name: x.name || null });
				else if (P.tab !== 'timeline') pp.show(P.tab);
			},
			/** The photos large (the overview's memories). */
			lightbox: (list, start = 0) => { if (Array.isArray(list) && list.length) lightbox(list, Math.max(0, Math.min(start, list.length - 1))); },
			/** "Wer ist das?" of the overview (onClose: after the dialog). */
			nameDialog: pp ? (person, onClose) => pp.nameDialog(person, { onClose }) : null,
		};
	}

	root.GCDrivePhotosView = { mount };
})(typeof self !== 'undefined' ? self : this);
