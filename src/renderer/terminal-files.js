/**
 * GateControl -- the files of a device in the terminal window („Dateien“)
 *
 * Puts the file list of the server's page (vendor/remote-files, taken over by scripts/sync-remote-files.js) into a tab
 * and gives it the way to the main process: `app`, as remote-files.js calls it. Here is neither network nor access to
 * the files of the PC: window.gcFiles (terminal-preload.js) takes numbers and names, ../main/terminal-files.js does the
 * rest. One area for each tab, made when it is opened for the first time.
 */
'use strict';

(function () {
	const api = window.gcFiles;
	/** `${tab} ${key}` → what hears of its progress */
	const hears = new Map();
	const tabs = new Map(); // tab → { shows, waiting, host, texts }
	let next = 1;

	if (api) api.onProgress((p) => { const fn = hears.get(`${p.tab} ${p.key}`); if (fn) fn(p); });

	if (api) api.onKept((k) => { const me = tabs.get(k.tab); if (me) kept(me, k.name); });

	/** A file that stays although its download was stopped. */
	function kept(me, name) {
		const note = document.createElement('div');
		note.className = 'files-kept';
		note.setAttribute('role', 'status');
		const text = document.createElement('span');
		text.textContent = String(me.texts.down_kept || '').replace('{{name}}', () => name);
		const x = document.createElement('button');
		x.type = 'button';
		x.className = 'tbtn';
		x.textContent = '×';
		x.setAttribute('aria-label', me.texts.kept_close || '');
		x.addEventListener('click', () => note.remove());
		note.append(text, x);
		for (const old of me.host.querySelectorAll('.files-kept')) old.remove();
		me.host.append(note);
	}

	async function heard(tab, key, onProgress, work) {
		const k = `${tab} ${key}`;
		hears.set(k, onProgress);
		try { return await work(); } finally { hears.delete(k); }
	}

	/** After one of these an area is at its end; only a new ticket goes on. */
	const OVER = ['ended', 'device_disabled', 'account_disabled'];

	function appOf(tab) {
		const me = tabs.get(tab);
		return {
			over: (code) => OVER.includes(code),
			open: () => api.open(tab),
			act: (body) => api.act(tab, body),
			finish: (o) => api.finish(tab, o),
			pick: (folder) => api.pick(tab, folder),
			send: (id, o, onProgress) => heard(tab, id, (p) => onProgress(p.sent, p.again), () => api.send(tab, id, o)),
			sendBytes: (o) => api.sendBytes(tab, `t${next++}`, o),
			save(o, onProgress) {
				const key = `d${next++}`;
				return { stop: () => api.stop(tab, key), done: heard(tab, key, (p) => onProgress(p.got, p.size), () => api.save(tab, key, o)) };
			},
			picture(o, onProgress, signal) {
				const key = `p${next++}`;
				if (signal) signal.addEventListener('abort', () => api.stop(tab, key));
				return heard(tab, key, (p) => onProgress(p.got), async () => (await api.picture(tab, key, o)).bytes);
			},
			stop: (key) => api.stop(tab, key),
			show: (key) => api.show(tab, key),
			visible: () => me.shows,
			whenVisible: () => (me.shows ? Promise.resolve() : new Promise((ok) => { me.waiting.push(ok); })),
		};
	}

	/**
	 * @param {object} o
	 * @param {string} o.tab - the tab's id
	 * @param {HTMLElement} o.host
	 * @param {string} o.title - name of the device
	 * @param {object} o.texts / {string} o.lang - from term:init
	 * @param {Function} [o.insert] - puts a text into the line of the terminal → was it possible?
	 * @param {Function} o.onClose
	 * → { shows(on), focus(), look(), close(), busy(), gone() }
	 */
	function mount(o) {
		tabs.set(o.tab, { shows: true, waiting: [], host: o.host, texts: o.texts });
		const me = tabs.get(o.tab);
		const area = window.GCFiles.mount(o.host, { app: appOf(o.tab), lang: o.lang, texts: o.texts, title: o.title, insert: o.insert, onClose: o.onClose });
		return {
			shows(on) {
				me.shows = on;
				if (on) for (const ok of me.waiting.splice(0)) ok();
			},
			focus: area.focus,
			look: area.look,
			close: area.close,
			busy: area.busy,
			gone() { area.gone(); tabs.delete(o.tab); },
		};
	}

	window.GCTermFiles = { mount };
})();
