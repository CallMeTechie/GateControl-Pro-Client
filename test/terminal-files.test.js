'use strict';

// „Dateien“ in the terminal window, the protected side (src/main/terminal-files.js) with a fake RemoteFiles: the page
// gets numbers and names, never a path; a path it names is not read; only the window of the terminal and only its tabs;
// a ticket of the terminal first, then one of its own; a confirmation no page can give; limits; stopping, closing; and what the
// window may load at all.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { EventEmitter } = require('node:events');
const { setupFiles } = require('../src/main/terminal-files');
const { setupTerminal, mayLoad } = require('../src/main/terminal');
const { pathToFileURL } = require('node:url');

const fault = (code, more) => Object.assign(new Error('secret text of the error'), { code }, more);

function setup({ platform = 'win32', marked = true, helper = true, answer = 0, saving = null, who = undefined, files: own = null } = {}) {
  const calls = [];
  let n = 0;
  const files = {
    attach: (t) => { calls.push(['attach', t.ref]); return `area${++n}`; },
    ticket: async (id, o) => { calls.push(['ticket', id, o.confirm]); if (id === 9 && !o.confirm) throw fault('confirm_required'); return `area${++n}`; },
    act: async (a, body) => { calls.push(['act', a, body]); if (body.op === 'root_on') throw fault('password_wrong', { left: 1 }); return { ok: true }; },
    send: (a, o, onProgress, signal) => { calls.push(['send', a, o]); onProgress(1, true); return new Promise((ok, no) => { if (o.item && o.item.name === 'wait') signal.addEventListener('abort', () => no(fault('stopped'))); else ok(); }); },
    finish: async () => ({ id: 'x' }),
    save: async (a, o) => { calls.push(['save', a, o]); if (saving) await saving(); return { id: { n: 7 }, name: 'a.txt', changed: false, marked }; },
    picture: async () => Buffer.from('abc'),
    close: (a) => calls.push(['close', a]),
    closeAll: () => calls.push(['closeAll']),
  };
  const tickets = { term_1: { ref: 'R', deviceId: 2, deviceName: 'pi' } };
  const sent = [];
  const shown = [];
  const lines = [];
  const chosen = [];
  const asked = [];
  const clock = { t: 1 };
  // names and sizes as core's UserFiles gives them; no path, only what it stands for here
  const item = (p) => ({ name: path.basename(p), size: 3, folders: [], link: p.includes('link') ? 'C:\\Windows\\x' : null, forget: () => calls.push(['forget', path.basename(p)]) });
  const userFiles = { choose: async (paths) => ({ items: paths.map(item), skipped: { links: [], denied: [], other: [], more: 0 } }), show: async (id) => { shown.push(id); return true; } };
  const s = setupFiles({
    files, who, userFiles: own || (helper ? userFiles : null), t: (k, v) => `${k}${v ? ` ${v.name}` : ''}`, now: () => clock.t, term: { filesTicket: (id) => tickets[id] || null }, log: { warn: (x) => lines.push(x), info() {} },
    dialog: { showOpenDialog: async (_w, o) => { calls.push(['dialog', o.properties[0]]); return chosen.length ? { canceled: false, filePaths: chosen.splice(0) } : { canceled: true, filePaths: [] }; }, showMessageBox: async (_w, o) => { asked.push(o.message); return { response: typeof answer === 'function' ? answer() : answer }; } },
    getWindow: () => ({}), send: (c, p) => sent.push([c, p]), platform,
  });
  const call = (ch, ...a) => s.handlers[ch]({}, ...a);
  return { s, files, call, calls, sent, shown, lines, chosen, tickets, asked, clock };
}
const temp = (names) => names.map((x) => path.join(os.tmpdir(), x));

test('the ticket of the terminal first, then one of its own; unknown tabs get nothing', async () => {
  const { call, calls } = setup();
  assert.deepEqual(await call('files:open', 'term_2', false), { error: { code: 'ended' } });
  assert.deepEqual(await call('files:open', { toString: () => 'term_1' }), { error: { code: 'invalid' } });
  assert.deepEqual(await call('files:act', 'term_1', { op: 'start' }), { error: { code: 'ended' } }, 'not opened yet');
  assert.deepEqual(await call('files:open', 'term_1'), { ok: {} });
  assert.deepEqual(await call('files:act', 'term_1', { op: 'start' }), { ok: { ok: true } });
  await call('files:open', 'term_1', false);
  assert.deepEqual(calls.filter((c) => c[0] !== 'act'), [['attach', 'R'], ['close', 'area1'], ['ticket', 2, false]]);
});

test('refusals: a code and numbers, nothing of the error', async () => {
  const { s, call, lines } = setup();
  await call('files:open', 'term_1');
  assert.deepEqual(await call('files:act', 'term_1', { op: 'root_on', password: 'geheim' }), { error: { code: 'password_wrong', left: 1 } });
  assert.throws(() => s.openOnly({ deviceId: '9' }), (e) => e.code === 'invalid');
  assert.ok(!lines.join().includes('geheim'));
});

test('a session that has to be confirmed: the app asks itself, a yes of the page counts for nothing', async () => {
  const no = setup({ answer: 1 });
  let tab = no.s.openOnly({ deviceId: 9, deviceName: 'nas' });
  assert.deepEqual(await no.call('files:open', tab.id, true), { error: { code: 'confirm_required' } });
  assert.deepEqual(no.calls, [['ticket', 9, false]]);
  assert.deepEqual(no.asked, ['terminal.filesConfirm.title nas']);
  const yes = setup({ answer: 0 });
  tab = yes.s.openOnly({ deviceId: 9, deviceName: 'nas' });
  assert.deepEqual(await yes.call('files:open', tab.id), { ok: {} });
  assert.deepEqual(yes.calls, [['ticket', 9, false], ['ticket', 9, true]]);
});

test('chosen files: numbers instead of paths, each good once; a number nobody gave is none', async () => {
  const { call, calls, chosen } = setup();
  await call('files:open', 'term_1');
  assert.deepEqual(await call('files:pick', 'term_1', false), { ok: null });
  chosen.push(...temp(['a.txt', 'b.txt']));
  const { ok } = await call('files:pick', 'term_1', false);
  assert.deepEqual(ok.items, [{ id: 'i1', name: 'a.txt', size: 3, folders: [] }, { id: 'i2', name: 'b.txt', size: 3, folders: [] }]);
  assert.ok(!JSON.stringify(ok).includes(os.tmpdir()));
  const o = { upload: 'a'.repeat(24), part: 8, root: false };
  assert.deepEqual(await call('files:send', 'term_1', 'i1', o), { ok: {} });
  assert.equal(calls.filter((c) => c[0] === 'send').at(-1)[2].item.name, 'a.txt');
  for (const id of ['i1', 'i99', '/etc/passwd', { path: '/etc/passwd' }, null, undefined, '__proto__']) assert.deepEqual(await call('files:send', 'term_1', id, o), { error: { code: 'invalid' } }, String(id));
  // a link the person chose is named with where it leads
  chosen.push(...temp(['link.txt']));
  assert.deepEqual((await call('files:pick', 'term_1', false)).ok.links, [{ name: 'link.txt', to: 'C:\\Windows\\x' }]);
});

test('without the helper nothing is read or saved here instead', async () => {
  const { call, chosen, calls } = setup({ helper: false });
  await call('files:open', 'term_1');
  chosen.push(...temp(['a.txt']));
  assert.deepEqual(await call('files:pick', 'term_1', false), { error: { code: 'local_helper' } });
  assert.deepEqual(await call('files:show', 'term_1', 'd1'), { ok: false });
  assert.ok(!calls.some((c) => c[0] === 'send'));
  const source = fs.readFileSync(path.join(__dirname, '..', 'src', 'main', 'terminal-files.js'), 'utf8');
  assert.ok(!/require\('(node:)?fs'\)|showItemInFolder|openPath/.test(source));
});

test('two downloads at a time, the others wait; 200 in ten minutes', async () => {
  let on = 0;
  let most = 0;
  const { call, clock } = setup({ saving: async () => { on += 1; most = Math.max(most, on); await new Promise((r) => { setImmediate(r); }); on -= 1; } });
  await call('files:open', 'term_1');
  const get = (i) => call('files:save', 'term_1', `d${i}`, { dir: 'YQ', id: 'Yg', name: 'x' });
  const all = await Promise.all(Array.from({ length: 300 }, (_x, i) => get(i)));
  assert.equal(all.filter((x) => x.ok).length, 200);
  assert.deepEqual(all.at(-1), { error: { code: 'busy' } });
  assert.equal(most, 2);
  clock.t += 11 * 60 * 1000;
  assert.ok((await get(999)).ok);
});

test('another server: a tab of before is at its end, also while something is asked', async () => {
  let who = 'a';
  const { s, call, calls } = setup({ who: () => who });
  await call('files:open', 'term_1');
  who = 'b';
  assert.deepEqual(await call('files:act', 'term_1', { op: 'list' }), { error: { code: 'ended' } });
  assert.deepEqual([s.size, calls.at(-1)], [0, ['close', 'area1']]);

  // during the ticket, and during the question of the app
  who = 'a';
  const only = setup({ who: () => who, answer: () => { who = 'b'; return 0; } });
  const tab = only.s.openOnly({ deviceId: 9 });
  assert.deepEqual(await only.call('files:open', tab.id), { error: { code: 'ended' } });
  assert.deepEqual(only.calls.filter((c) => c[0] === 'ticket'), [['ticket', 9, false]]);
  who = 'a';
  const late = setup({ who: () => who });
  const t2 = late.s.openOnly({ deviceId: 2 });
  const opening = late.call('files:open', t2.id);
  who = 'b';
  assert.deepEqual(await opening, { error: { code: 'ended' } });
  assert.deepEqual(late.calls, [['ticket', 2, false], ['close', 'area1']]);
});

test('the portable app: said before the window for choosing opens', async () => {
  const { noUserFiles } = require('../src/main/no-user-files');
  const { call, calls, chosen } = setup({ files: noUserFiles() });
  await call('files:open', 'term_1');
  chosen.push(...temp(['a.txt']));
  assert.deepEqual(await call('files:pick', 'term_1', false), { error: { code: 'local_unsafe' } });
  assert.ok(!calls.some((c) => c[0] === 'dialog'));
});

test('what the terminal window may load: the files of the app, nothing of the PC or of a server', () => {
  const root = pathToFileURL(path.join(__dirname, '..', 'src', 'renderer') + path.sep);
  const own = (p) => pathToFileURL(path.join(__dirname, '..', 'src', 'renderer', p)).href;
  for (const u of [own('terminal.html'), own('vendor/xterm/xterm.js'), own('terminal.html') + '#x', 'blob:file:///6f0c', 'blob:null/6f0c']) assert.equal(mayLoad(u, root), true, u);
  for (const u of [own('../main/main.js'), 'file:///etc/passwd', 'file://angreifer.invalid/s/x.png', 'file:////angreifer.invalid/s/x.png', 'file:///%5C%5Cangreifer.invalid/s/x.png', own('') + '%2e%2e/main/main.js', own('') + '..%2fmain/main.js',
    'https://angreifer.invalid/', 'http://127.0.0.1/', 'ws://127.0.0.1/', 'data:text/html,x', 'gcdrive://x', 'blob:https://angreifer.invalid/x', '', 'x']) assert.equal(mayLoad(u, root), false, u);
});

test('download: the page learns the name only; shown is what was downloaded, nothing else', async () => {
  const { call, calls, shown } = setup();
  await call('files:open', 'term_1');
  assert.deepEqual(await call('files:save', 'term_1', 'd1', { dir: 'YQ', id: 'Yg', name: 'a.txt', root: true, path: 'C:\\Windows\\x' }), { ok: { id: 'd1', name: 'a.txt', changed: false, unmarked: false } });
  assert.deepEqual(calls.at(-1)[2], { dir: 'YQ', id: 'Yg', root: true, name: 'a.txt' });
  assert.deepEqual(await call('files:show', 'term_1', 'd1'), { ok: true });
  assert.deepEqual(await call('files:show', 'term_1', 'C:\\Windows\\notepad.exe'), { ok: false });
  assert.deepEqual(shown, [{ n: 7 }]);
  for (const o of [{ dir: '../x', id: 'Yg', name: 'a' }, { download: '../x', name: 'a' }, { dir: 'YQ', id: 'Yg' }]) assert.deepEqual(await call('files:save', 'term_1', 'd2', o), { error: { code: 'invalid' } });
  assert.deepEqual(await call('files:save', 'term_1', '../d', { dir: 'YQ', id: 'Yg', name: 'a' }), { error: { code: 'invalid' } });
});

test('a drive that cannot keep the mark „from the internet“: the page is told, only on Windows', async () => {
  for (const [platform, marked, unmarked] of [['win32', false, true], ['win32', true, false], ['linux', false, false]]) {
    const { call } = setup({ platform, marked });
    await call('files:open', 'term_1');
    assert.equal((await call('files:save', 'term_1', 'd1', { dir: 'YQ', id: 'Yg', name: 'a.txt' })).ok.unmarked, unmarked);
  }
});

test('stopped by its number; closing the tab ends everything', async () => {
  const { s, call, calls, chosen, sent } = setup();
  await call('files:open', 'term_1');
  chosen.push(...temp(['wait']));
  await call('files:pick', 'term_1', false);
  const run = call('files:send', 'term_1', 'i1', { upload: 'a'.repeat(24), part: 8 });
  await new Promise((r) => { setImmediate(r); });
  assert.deepEqual(sent.at(-1), ['files:progress', { tab: 'term_1', key: 'i1', sent: 1, again: true }]);
  await call('files:stop', 'term_1', 'i1');
  assert.deepEqual(await run, { error: { code: 'stopped' } });
  chosen.push(...temp(['wait']));
  await call('files:pick', 'term_1', false);
  const run2 = call('files:send', 'term_1', 'i2', { upload: 'a'.repeat(24), part: 8 });
  await new Promise((r) => { setImmediate(r); });
  s.close('term_1');
  assert.deepEqual(await run2, { error: { code: 'stopped' } });
  assert.ok(calls.some((c) => c[0] === 'close' && c[1] === 'area1'));
  assert.equal(s.size, 0);
});

test('the channels take only the page of the terminal window, no frame in it; without the service there are none', async () => {
  const make = (remoteFiles) => {
    const handlers = new Map();
    const wins = [];
    class W extends EventEmitter {
      constructor() { super(); this.webContents = Object.assign(new EventEmitter(), { setWebRTCIPHandlingPolicy(v) { this.rtc = v; }, send() {}, setWindowOpenHandler() {}, mainFrame: { id: 1 } }); wins.push(this); }
      loadFile() { return Promise.resolve(); }
      isDestroyed() { return false; }
      show() {}
      focus() {}
      isMinimized() { return false; }
    }
    const rt = Object.assign(new EventEmitter(), { list: () => [{ id: 'term_1', state: 'ready', files: { mode: 'control', sudo: true } }], closeAll() {}, filesTicket: () => null });
    const t = setupTerminal({ core: {}, term: rt, apiClient: {}, log: { warn() {}, info() {} }, store: { get: (_k, d) => d, set() {} }, t: (k) => k,
      BrowserWindow: W, ipcMain: { handle: (c, fn) => handlers.set(c, fn) }, clipboard: {}, preload: 'p', html: 'h', getMainWindow: () => null, remoteFiles });
    return { handlers, wins, t };
  };
  const { handlers, wins, t } = make({ ticket: async () => 'a', close() {}, closeAll() {} });
  const { tab } = await t.channels['remote-files:open']({}, { deviceId: 2, deviceName: 'pi' });
  const wc = wins[0].webContents;
  assert.equal(wc.rtc, 'disable_non_proxied_udp');
  await assert.rejects(async () => handlers.get('files:open')({ sender: {} }, tab), /not from this window/);
  await assert.rejects(async () => handlers.get('files:open')({ sender: wc, senderFrame: { id: 2 } }, tab), /not from this window/);
  assert.deepEqual(await handlers.get('files:open')({ sender: wc, senderFrame: wc.mainFrame }, tab), { ok: {} });
  const init = await handlers.get('term:ready')({ sender: wc, senderFrame: wc.mainFrame });
  assert.deepEqual([init.files.tabs, init.sessions[0].files], [[{ id: tab, deviceName: 'pi' }], { mode: 'control', sudo: true }]);
  const none = make(null);
  assert.ok(![...none.handlers.keys()].some((c) => c.startsWith('files:')));
  assert.deepEqual(await none.t.channels['remote-files:open']({}, { deviceId: 2 }), { error: 'invalid' });
});

test('two downloads at a time; one stopped while it waits in line is gone at once and never begins', async () => {
  const { call, files } = setup();
  await call('files:open', 'term_1');
  const begun = [];
  files.save = (_a, o, _p, signal) => new Promise((ok, no) => {
    begun.push({ name: o.name, ok: () => ok({ id: {}, name: o.name, changed: false, marked: true }) });
    signal.addEventListener('abort', () => no(Object.assign(new Error('stopped'), { code: 'stopped' })));
  });
  const save = (k) => call('files:save', 'term_1', k, { dir: 'ZA', id: 'ZQ', name: k });
  const [a, b, c, d] = ['a1', 'a2', 'a3', 'a4'].map(save);
  await new Promise((r) => { setImmediate(r); });
  assert.deepEqual(begun.map((x) => x.name), ['a1', 'a2']);
  await call('files:stop', 'term_1', 'a3');
  assert.equal((await c).error.code, 'stopped');
  begun[0].ok();
  assert.ok((await a).ok);
  await new Promise((r) => { setImmediate(r); });
  assert.deepEqual(begun.map((x) => x.name), ['a1', 'a2', 'a4']);
  await call('files:stop', 'term_1', 'a2');
  assert.equal((await b).error.code, 'stopped');
  begun[2].ok();
  assert.ok((await d).ok);
});

test('a stopped download whose file stays: the page hears of it', async () => {
  const { call, files, sent } = setup();
  await call('files:open', 'term_1');
  files.save = (_a, _o, _p, signal, onKept) => new Promise((ok, no) => { signal.addEventListener('abort', () => { no(Object.assign(new Error('stopped'), { code: 'stopped' })); setImmediate(() => onKept('a.txt')); }); });
  const saving = call('files:save', 'term_1', 'd1', { dir: 'YQ', id: 'Yg', name: 'a.txt' });
  await new Promise((r) => { setImmediate(r); });
  await call('files:stop', 'term_1', 'd1');
  assert.equal((await saving).error.code, 'stopped');
  await new Promise((r) => { setTimeout(r, 10); });
  assert.deepEqual(sent.at(-1), ['files:kept', { tab: 'term_1', name: 'a.txt' }]);
});
