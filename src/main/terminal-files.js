'use strict';

/**
 * GateControl – files of SSH sessions in the terminal window („Fernzugriff“): the protected side
 *
 * The page (../renderer/terminal-files.js with the server's own file list) reads no file and has no network. It names
 * what the person wants over the channels files:*, core's RemoteFiles carries it out:
 *   - files to send are chosen here, in the window of Windows; the page only gets a number, a name and a size for each.
 *     There is no channel that takes a path. Dragging from the Explorer is off: it needs a window with the rights of
 *     the person;
 *   - reading, saving and „Im Ordner zeigen“ are done with the rights of the person signed in (core UserFiles, the
 *     helper of its files-helper/), never by this process, which runs as administrator;
 *   - „Vor jeder Sitzung bestätigen“ is asked here, not in the page;
 *   - every channel accepts only the terminal window, and only a tab that is open and has files.
 * Neither ref, names, paths, contents nor the sudo password are logged or kept.
 *
 * Tabs: a terminal's (its id of RemoteTerm, the ticket of the terminal, later one of its own) or one with files alone
 * („ftab_…“, the button „Dateien“ on the page „Fernzugriff“).
 */

const crypto = require('crypto');

const KEY_RE = /^[a-z]\d{1,9}$/;
const TEXT_MAX = 1024 * 1024;
const ITEMS_MAX = 60000; // chosen and not sent yet, in one tab
const TABS_MAX = 12;
const PROGRESS_MS = 100;
const SPAN_MS = 10 * 60 * 1000;
const LINES = { save: { atOnce: 2, span: 200 }, picture: { atOnce: 1, span: 200 } }; // the server carries two transfers of a person

const fault = (code) => Object.assign(new Error(code), { code });

/**
 * @param {object} o
 * @param {object} o.files - core's RemoteFiles
 * @param {object} o.term - core's RemoteTerm
 * @param {object} o.log
 * @param {object} o.dialog - Electron dialog
 * @param {object|null} o.userFiles - core's UserFiles; null: nothing is sent or saved
 * @param {Function} o.t - the app's texts
 * @param {() => object|null} o.getWindow - the terminal window
 * @param {(ch: string, payload: object) => void} o.send - to the terminal window
 * @param {() => string} [o.who] - whose server and sign-in the app is set up with; a tab belongs to those it was opened with
 * @param {() => string|undefined} [o.startDir] - where the window for choosing files begins
 * @param {string} [o.platform] / {() => number} [o.now] - tests
 */
function setupFiles({ files, userFiles, term, log, dialog, t: text, getWindow, send, who = () => '', startDir = () => undefined, platform = process.platform, now = Date.now }) {
  /** id → { id, deviceId, deviceName, only, area, usedTicket, items, running, saved, choosing } */
  const tabs = new Map();

  function make(id, o) {
    const t = { id, who: who(), only: false, area: null, usedTicket: false, items: new Map(), next: 1, running: new Map(), saved: new Map(), choosing: false, opening: null, gone: false, lines: new Map(), started: [], ...o };
    tabs.set(id, t);
    return t;
  }

  /** Asked again after every wait: set up with another server meanwhile, the tab is at its end. */
  function still(t) {
    if (t.who !== who()) close(t.id);
    if (t.gone) throw fault('ended');
    return t;
  }

  /** The tab of a message; one of a terminal comes into being with the first. */
  function tabOf(id) {
    if (typeof id !== 'string') throw fault('invalid');
    if (tabs.has(id)) return still(tabs.get(id));
    const ticket = term.filesTicket ? term.filesTicket(id) : null;
    if (!ticket) throw fault('ended');
    return make(id, { deviceId: ticket.deviceId, deviceName: ticket.deviceName });
  }

  /** A tab with files alone; its ticket is asked for by the page (files:open). */
  function openOnly({ deviceId, deviceName }) {
    if (!Number.isSafeInteger(deviceId) || deviceId <= 0) throw fault('invalid');
    if ([...tabs.values()].filter((t) => t.only).length >= TABS_MAX) throw fault('limit');
    const id = 'ftab_' + crypto.randomBytes(9).toString('base64url');
    const t = make(id, { only: true, deviceId, deviceName: typeof deviceName === 'string' ? deviceName.slice(0, 100) : '' });
    return { id: t.id, deviceName: t.deviceName };
  }

  function close(id) {
    const t = tabs.get(id);
    if (!t) return;
    t.gone = true;
    tabs.delete(id);
    for (const h of t.running.values()) h.abort();
    for (const i of t.items.values()) i.forget();
    if (t.area) files.close(t.area);
  }

  /** The area of the tab: the ticket of its terminal once, then one of its own from the plugin. */
  async function open(t) {
    if (t.opening) return t.opening;
    t.opening = (async () => {
      if (t.area) { files.close(t.area); t.area = null; }
      for (const h of t.running.values()) h.abort();
      const beside = !t.only && !t.usedTicket && term.filesTicket ? term.filesTicket(t.id) : null;
      const area = beside ? files.attach(beside) : await ticket(t);
      t.usedTicket = true;
      try { still(t); } catch (e) { files.close(area); throw e; }
      t.area = area;
      return {};
    })().finally(() => { t.opening = null; });
    return t.opening;
  }
  /** One of its own. The device wants every session confirmed: a window of the app asks, which no page can answer. */
  async function ticket(t) {
    try { return await files.ticket(t.deviceId, { confirm: false }); } catch (e) { if (!e || e.code !== 'confirm_required') throw e; }
    still(t);
    const w = (k) => text(`terminal.filesConfirm.${k}`, { name: t.deviceName });
    const r = await dialog.showMessageBox(getWindow(), { type: 'question', title: 'GateControl', message: w('title'), detail: w('text'), buttons: [w('ok'), w('cancel')], defaultId: 0, cancelId: 1, noLink: true });
    still(t); // the yes was for the device of this server
    if (r.response !== 0) throw fault('confirm_required');
    return files.ticket(t.deviceId, { confirm: true });
  }
  const areaOf = (t) => { if (!t.area) throw fault('ended'); return t.area; };

  /** What runs under `key`, to be stopped with it; its progress at most ten times a second. */
  async function run(t, key, fn) {
    if (typeof key !== 'string' || !KEY_RE.test(key) || t.running.has(key)) throw fault('invalid');
    const halt = new AbortController();
    t.running.set(key, halt);
    let last = 0;
    const say = (o, now) => {
      const at = Date.now();
      if (!now && at - last < PROGRESS_MS) return;
      last = at;
      send('files:progress', { tab: t.id, key, ...o });
    };
    try { return await fn(halt.signal, say); } finally { t.running.delete(key); }
  }

  /**
   * Only so many of a kind at a time in a tab, the others wait in line; and only so many in ten minutes. A page that was
   * taken over could otherwise fill the disk and the memory without a click.
   */
  async function inLine(t, kind, fn, signal) {
    const l = LINES[kind];
    t.started = t.started.filter((x) => now() - x.at < SPAN_MS);
    if (t.started.filter((x) => x.kind === kind).length >= l.span) throw fault('busy');
    t.started.push({ kind, at: now() });
    if (!t.lines.has(kind)) t.lines.set(kind, { on: 0, waiting: [] });
    const q = t.lines.get(kind);
    if (q.on >= l.atOnce) {
      await new Promise((go, no) => {
        // stopped while it waits: out of the line at once
        const stop = () => { q.waiting = q.waiting.filter((x) => x !== turn); no(fault('stopped')); };
        const turn = () => { signal.removeEventListener('abort', stop); go(); };
        if (signal.aborted) { stop(); return; }
        signal.addEventListener('abort', stop);
        q.waiting.push(turn);
      });
    } else q.on += 1;
    try { return await fn(); } finally { const next = q.waiting.shift(); if (next) next(); else q.on -= 1; }
  }

  const helper = () => { if (!userFiles) throw fault('local_helper'); return userFiles; };

  /** What was chosen, as the page may see it: a number for each file, never a path of it. */
  async function take(t, paths) {
    const { items, skipped } = await helper().choose(paths);
    if (t.gone || t.items.size + items.length > ITEMS_MAX) { for (const i of items) if (i.forget) i.forget(); throw fault(t.gone ? 'ended' : 'too_many'); }
    return {
      // a link the person chose: said before anything is sent, with where it really leads
      links: items.filter((i) => i.link).slice(0, 50).map((i) => ({ name: i.folders.length ? i.folders[0] : i.name, to: i.link })),
      items: items.map((i) => {
        if (i.name === null) return { id: null, name: null, size: 0, folders: i.folders };
        const id = 'i' + t.next++;
        t.items.set(id, i);
        return { id, name: i.name, size: i.size, folders: i.folders };
      }),
      skipped,
    };
  }

  async function pick(t, folder) {
    const no = helper().unavailable;
    if (no) throw fault(no); // said before anybody has chosen something
    if (t.choosing) return null;
    t.choosing = true;
    try {
      const r = await dialog.showOpenDialog(getWindow(), { defaultPath: startDir(), properties: [folder === true ? 'openDirectory' : 'openFile', 'multiSelections', 'dontAddToRecent'] });
      return r.canceled || !r.filePaths.length ? null : await take(t, r.filePaths);
    } finally { t.choosing = false; }
  }

  const word = (v) => (typeof v === 'string' && /^[A-Za-z0-9_-]{1,8000}$/.test(v) ? v : undefined);
  const root = (o) => o.root === true;
  const entry = (o) => {
    const e = { dir: word(o.dir), id: word(o.id), root: root(o) };
    if (!e.dir || !e.id) throw fault('invalid');
    return e;
  };

  const calls = {
    'files:open': (t) => open(t),
    'files:act': (t, body) => files.act(areaOf(t), body),
    'files:pick': (t, folder) => pick(t, folder),
    'files:send': async (t, id, o) => {
      const item = t.items.get(id);
      if (!item) throw fault('invalid');
      try {
        return await run(t, id, async (signal, say) => {
          await files.send(areaOf(t), { item, upload: word(o.upload), part: o.part, root: root(o) }, (sent, again) => say({ sent, again }, again || sent === item.size), signal);
          return {};
        });
      } finally { t.items.delete(id); item.forget(); }
    },
    'files:send-bytes': (t, key, o) => run(t, key, async (signal) => {
      if (!(o.bytes instanceof Uint8Array) || o.bytes.length > TEXT_MAX) throw fault('invalid');
      await files.send(areaOf(t), { bytes: o.bytes, upload: word(o.upload), part: o.part, root: root(o) }, () => {}, signal);
      return {};
    }),
    'files:finish': (t, o) => files.finish(areaOf(t), { upload: word(o.upload), stamp: word(o.stamp), root: root(o) }),
    'files:save': (t, key, o) => run(t, key, async (signal, say) => {
      const what = o.download === undefined ? entry(o) : { download: word(o.download), root: root(o) };
      if (typeof o.name !== 'string' || o.name.length > 5000 || (o.download !== undefined && !what.download)) throw fault('invalid');
      const r = await inLine(t, 'save', () => files.save(areaOf(t), { ...what, name: o.name }, (got, size) => say({ got, size }, got === size), signal,
        // stopped when it was finished already and it could not be deleted safely: it stays, the page says so
        (name) => send('files:kept', { tab: t.id, name })), signal);
      t.saved.set(key, r.id);
      if (t.saved.size > 500) t.saved.delete(t.saved.keys().next().value);
      // FAT and some network drives cannot keep the mark „from the internet“: Windows will not warn, so the page says it
      return { id: key, name: r.name, changed: r.changed, unmarked: platform === 'win32' && r.marked === false };
    }),
    'files:show': (t, key) => (t.saved.has(key) ? helper().show(t.saved.get(key)) : false),
    'files:picture': (t, key, o) => run(t, key, async (signal, say) => ({ bytes: new Uint8Array(await inLine(t, 'picture', () => files.picture(areaOf(t), entry(o), (got) => say({ got }), signal), signal)) })),
    'files:stop': (t, key) => {
      if (t.running.has(key)) t.running.get(key).abort();
      if (t.items.has(key) && !t.running.has(key)) { t.items.get(key).forget(); t.items.delete(key); }
      return true;
    },
  };

  // a refusal reaches the page as { error } (an Error loses its code over IPC); its text stays here
  const handlers = Object.fromEntries(Object.entries(calls).map(([ch, fn]) => [ch, async (_e, id, ...args) => {
    try {
      const t = tabOf(id);
      // the last argument is an object of the page where one belongs; anything else is refused below
      return { ok: await fn(t, ...args.map((a) => (a === null ? {} : a))) };
    } catch (e) {
      const code = e && typeof e.code === 'string' && /^[a-z0-9_]{1,40}$/.test(e.code) ? e.code : 'failed';
      if (code === 'failed') log.warn(`Remote files: ${ch} failed (${e && e.name})`);
      return { error: { code, ...Object.fromEntries(['at', 'left', 'wait'].filter((k) => e && Number.isSafeInteger(e[k])).map((k) => [k, e[k]])) } };
    }
  }]));

  return {
    handlers,
    openOnly,
    close,
    closeAll() { for (const id of [...tabs.keys()]) close(id); },
    /** Tabs with files alone, for the window that is opened. */
    only: () => [...tabs.values()].filter((t) => t.only).map((t) => ({ id: t.id, deviceName: t.deviceName })),
    get size() { return tabs.size; },
  };
}

module.exports = { setupFiles };
