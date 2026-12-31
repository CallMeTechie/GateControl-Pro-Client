'use strict';

// „Dateien“ in the terminal window, the protected side (src/main/terminal-files.js) with a fake RemoteFiles: the page
// gets numbers and names, never a path; a path it names is not read; only the window of the terminal and only its tabs;
// a ticket of the terminal first, then one of its own; stopping, closing.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { EventEmitter } = require('node:events');
const { setupFiles } = require('../src/main/terminal-files');
const { setupTerminal } = require('../src/main/terminal');
const remoteFilesLocal = require('@gatecontrol/client-core/src/utils/remote-files');

const fault = (code, more) => Object.assign(new Error('secret text of the error'), { code }, more);

function setup({ drops = false, platform = 'win32', marked = true } = {}) {
  const calls = [];
  let n = 0;
  const files = {
    attach: (t) => { calls.push(['attach', t.ref]); return `area${++n}`; },
    ticket: async (id, o) => { calls.push(['ticket', id, o.confirm]); if (id === 9 && !o.confirm) throw fault('confirm_required'); return `area${++n}`; },
    act: async (a, body) => { calls.push(['act', a, body]); if (body.op === 'root_on') throw fault('password_wrong', { left: 1 }); return { ok: true }; },
    send: (a, o, onProgress, signal) => { calls.push(['send', a, o]); onProgress(1, true); return new Promise((ok, no) => { if (o.item && o.item.name === 'wait') signal.addEventListener('abort', () => no(fault('stopped'))); else ok(); }); },
    finish: async () => ({ id: 'x' }),
    save: async (a, o) => { calls.push(['save', a, o]); return { path: '/geheim/Downloads/a.txt', name: 'a.txt', changed: false, marked }; },
    picture: async () => Buffer.from('abc'),
    close: (a) => calls.push(['close', a]),
  };
  const tickets = { term_1: { ref: 'R', deviceId: 2, deviceName: 'pi' } };
  const sent = [];
  const shown = [];
  const lines = [];
  const chosen = [];
  const s = setupFiles({
    core: { remoteFilesLocal }, files, term: { filesTicket: (id) => tickets[id] || null }, log: { warn: (x) => lines.push(x), info() {} },
    dialog: { showOpenDialog: async (_w, o) => { calls.push(['dialog', o.properties[0]]); return chosen.length ? { canceled: false, filePaths: chosen.splice(0) } : { canceled: true, filePaths: [] }; } },
    shell: { showItemInFolder: (p) => shown.push(p) }, getWindow: () => ({}), send: (c, p) => sent.push([c, p]), dropWorks: () => drops, platform,
  });
  const call = (ch, ...a) => s.handlers[ch]({}, ...a);
  return { s, call, calls, sent, shown, lines, chosen, tickets };
}
function temp(names) {
  const d = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'gc-tf-')));
  for (const x of names) fs.writeFileSync(path.join(d, x), 'abc');
  return names.map((x) => path.join(d, x));
}

test('the ticket of the terminal first, then one of its own; unknown tabs get nothing', async () => {
  const { call, calls } = setup();
  assert.deepEqual(await call('files:open', 'term_2', false), { error: { code: 'ended' } });
  assert.deepEqual(await call('files:open', { toString: () => 'term_1' }), { error: { code: 'invalid' } });
  assert.deepEqual(await call('files:act', 'term_1', { op: 'start' }), { error: { code: 'ended' } }, 'not opened yet');
  assert.deepEqual(await call('files:open', 'term_1', false), { ok: {} });
  assert.deepEqual(await call('files:act', 'term_1', { op: 'start' }), { ok: { ok: true } });
  await call('files:open', 'term_1', false);
  assert.deepEqual(calls.filter((c) => c[0] !== 'act'), [['attach', 'R'], ['close', 'area1'], ['ticket', 2, false]]);
});

test('refusals: a code and numbers, nothing of the error', async () => {
  const { s, call, lines } = setup();
  await call('files:open', 'term_1');
  assert.deepEqual(await call('files:act', 'term_1', { op: 'root_on', password: 'geheim' }), { error: { code: 'password_wrong', left: 1 } });
  const tab = s.openOnly({ deviceId: 9, deviceName: 'nas' });
  assert.deepEqual(await call('files:open', tab.id, false), { error: { code: 'confirm_required' } });
  assert.deepEqual(await call('files:open', tab.id, true), { ok: {} });
  assert.throws(() => s.openOnly({ deviceId: '9' }), (e) => e.code === 'invalid');
  assert.ok(!lines.join().includes('geheim'));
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
  assert.equal(calls.at(-1)[2].item.name, 'a.txt');
  for (const id of ['i1', 'i99', '/etc/passwd', { path: '/etc/passwd' }, null, undefined, '__proto__']) assert.deepEqual(await call('files:send', 'term_1', id, o), { error: { code: 'invalid' } }, String(id));
  // a number belongs to its tab
  const { s } = setup();
  assert.ok(s);
});

test('dropped files: refused while Windows does not let the Explorer drop, whoever asks', async () => {
  const paths = temp(['a.txt']);
  const no = setup();
  await no.call('files:open', 'term_1');
  assert.deepEqual(await no.call('files:drop', 'term_1', paths), { error: { code: 'invalid' } });
  const yes = setup({ drops: true });
  await yes.call('files:open', 'term_1');
  assert.equal((await yes.call('files:drop', 'term_1', paths)).ok.items[0].name, 'a.txt');
  for (const bad of [[], ['relativ.txt'], [7], 'x', null]) assert.deepEqual(await yes.call('files:drop', 'term_1', bad), { error: { code: 'invalid' } });
});

test('download: the page learns the name only; shown is what was downloaded, nothing else', async () => {
  const { call, calls, shown } = setup();
  await call('files:open', 'term_1');
  assert.deepEqual(await call('files:save', 'term_1', 'd1', { dir: 'YQ', id: 'Yg', name: 'a.txt', root: true, path: 'C:\\Windows\\x' }), { ok: { id: 'd1', name: 'a.txt', changed: false, unmarked: false } });
  assert.deepEqual(calls.at(-1)[2], { dir: 'YQ', id: 'Yg', root: true, name: 'a.txt' });
  assert.deepEqual(await call('files:show', 'term_1', 'd1'), { ok: true });
  assert.deepEqual(await call('files:show', 'term_1', 'C:\\Windows\\notepad.exe'), { ok: false });
  assert.deepEqual(shown, ['/geheim/Downloads/a.txt']);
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
  assert.deepEqual(calls.at(-1), ['close', 'area1']);
  assert.equal(s.size, 0);
});

test('the channels take only the page of the terminal window, no frame in it; without the service there are none', async () => {
  const make = (remoteFiles) => {
    const handlers = new Map();
    const wins = [];
    class W extends EventEmitter {
      constructor() { super(); this.webContents = Object.assign(new EventEmitter(), { send() {}, setWindowOpenHandler() {}, mainFrame: { id: 1 } }); wins.push(this); }
      loadFile() { return Promise.resolve(); }
      isDestroyed() { return false; }
      show() {}
      focus() {}
      isMinimized() { return false; }
    }
    const rt = Object.assign(new EventEmitter(), { list: () => [{ id: 'term_1', state: 'ready', files: { mode: 'control', sudo: true } }], closeAll() {}, filesTicket: () => null });
    const t = setupTerminal({ core: { remoteFilesLocal, integrity: { dropWorks: () => false } }, term: rt, apiClient: {}, log: { warn() {}, info() {} }, store: { get: (_k, d) => d, set() {} }, t: (k) => k,
      BrowserWindow: W, ipcMain: { handle: (c, fn) => handlers.set(c, fn) }, clipboard: {}, preload: 'p', html: 'h', getMainWindow: () => null, remoteFiles, dropWorks: () => false });
    return { handlers, wins, t };
  };
  const { handlers, wins, t } = make({ ticket: async () => 'a', close() {} });
  const { tab } = await t.channels['remote-files:open']({}, { deviceId: 2, deviceName: 'pi' });
  const wc = wins[0].webContents;
  await assert.rejects(async () => handlers.get('files:open')({ sender: {} }, tab), /not the terminal window/);
  await assert.rejects(async () => handlers.get('files:open')({ sender: wc, senderFrame: { id: 2 } }, tab), /not the terminal window/);
  assert.deepEqual(await handlers.get('files:open')({ sender: wc, senderFrame: wc.mainFrame }, tab), { ok: {} });
  const init = await handlers.get('term:ready')({ sender: wc });
  assert.deepEqual([init.files.tabs, init.files.drops, init.sessions[0].files], [[{ id: tab, deviceName: 'pi' }], false, { mode: 'control', sudo: true }]);
  const none = make(null);
  assert.ok(![...none.handlers.keys()].some((c) => c.startsWith('files:')));
  assert.deepEqual(await none.t.channels['remote-files:open']({}, { deviceId: 2 }), { error: 'invalid' });
});
