/**
 * GateControl -- lists with "Löschen" on every row, without a question (renderer)
 *
 * When a row goes, the next one moves into its place: the second click of a
 * double click would be for that one. One place for all lists: the button has
 * data-del="<list>" and data-del-id="<row>". For a moment after a row of a
 * list went, a click on another row of the same list does not count if it
 * can only be meant for the row before: the pointer is where it was, or it is
 * the second click of a double click. The same row
 * counts once for a double click. With the keyboard: the focus went there
 * by itself (no Tab, no arrow key since), or the key is held down. Whoever
 * goes on to the next row on purpose is not slowed down.
 *
 * Rows that go by themselves (from another device) are not covered, only what
 * follows a click of one's own.
 */
(function (root, factory) {
	const api = factory();
	if (typeof module !== 'undefined' && module.exports) module.exports = api;
	else { root.GCListGuard = api; api.install(root.document); }
})(typeof self !== 'undefined' ? self : this, function () {
	'use strict';

	const REST_MS = 700;
	const NEAR_PX = 4;
	const WATCH_MS = 30000;
	const STAY_KEYS = ['Enter', ' ', 'Shift', 'Control', 'Alt', 'AltGraph', 'Meta'];

	/** The rule, without DOM. */
	function create({ now = () => Date.now() } = {}) {
		let last = null; // the click that counted last: { list, id, x, y, keys, nav, known, rows, at, since }
		const seen = (ids) => {
			if (!last) return;
			const went = last.rows.some((x) => !ids.includes(x));
			const back = ids.some((x) => last.known.includes(x) && !last.rows.includes(x)); // drawn anew: empty for a moment
			if (went || back) last.at = now(); // a new row alone is nothing the click could have been meant for
			last.rows = ids;
		};
		return {
			/** A key went down: with any but the ones that press a button the person moved on. */
			key(k) { if (last && !STAY_KEYS.includes(k)) last.nav = true; },
			/** The rows of the list of the last click, after the page changed */
			rows: seen,
			/** Nobody watches the rows any more: the next click stands for itself. */
			forget() { last = null; },
			/** Does this click count? c: { list, id, x, y, detail } (detail 0: keyboard), rows: the rows as they are */
			click(c, rows) {
				const keys = !c.detail;
				if (last && last.list === c.list) seen(rows);
				const from = last && last.list === c.list ? (last.id === c.id ? last.since : last.at) : null;
				if (from !== null && now() - from < REST_MS) {
					const stayed = keys ? !last.nav : c.detail > 1 || (!last.keys && Math.hypot(c.x - last.x, c.y - last.y) <= NEAR_PX);
					if (stayed) return false;
				}
				last = { list: c.list, id: c.id, x: c.x, y: c.y, keys, nav: false, known: rows, rows, at: null, since: now() };
				return true;
			},
		};
	}

	function install(doc) {
		const g = create();
		const rowsOf = (list) => [...doc.querySelectorAll('[data-del]')].filter((b) => b.dataset.del === list).map((b) => b.dataset.delId);
		const button = (e) => (e.target && e.target.closest ? e.target.closest('[data-del]') : null);
		const stop = (e) => { e.preventDefault(); e.stopPropagation(); };
		let watch = null;
		let end = null;
		doc.addEventListener('keydown', (e) => {
			g.key(e.key);
			if (e.repeat && e.key === 'Enter' && button(e)) stop(e);
		}, true);
		doc.addEventListener('click', (e) => {
			const b = button(e);
			if (!b) return;
			const list = b.dataset.del;
			if (!g.click({ list, id: b.dataset.delId, x: e.clientX, y: e.clientY, detail: e.detail }, rowsOf(list))) { stop(e); return; }
			if (watch) watch.disconnect();
			clearTimeout(end);
			watch = new MutationObserver(() => g.rows(rowsOf(list)));
			watch.observe(doc.body, { childList: true, subtree: true });
			end = setTimeout(() => { watch.disconnect(); g.forget(); }, WATCH_MS);
		}, true);
	}

	return { create, install, REST_MS };
});
