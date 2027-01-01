'use strict';

// Terminal and files of „Fernzugriff“ with core's RemoteTerm and RemoteFiles against two servers: set up with another one,
// nothing of a session of the first reaches the second.

const { test, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const ApiClient = require('@gatecontrol/client-core/src/services/api-client');
const RemoteTerm = require('@gatecontrol/client-core/src/services/remote-term');
const RemoteFiles = require('@gatecontrol/client-core/src/services/remote-files');
const { setupTerminal } = require('../src/main/terminal');

const ends = [];
afterEach(() => { for (const f of ends.splice(0)) f(); });

async function server(name) {
  const srv = { got: [], confirm: false, wait: null };
  const s = http.createServer((q, r) => {
    let body = '';
    q.on('data', (d) => { body += d; });
    q.on('end', async () => {
      srv.got.push([q.url, body]);
      const say = (o, c = 200) => { r.writeHead(c, { 'content-type': 'application/json' }); r.end(JSON.stringify(o)); };
      const session = (engine, kind) => ({ ok: true, session: { ref: (name + kind).padEnd(43, 'x'), engine, files: { mode: 'control', sudo: true }, device: { id: 7, name } } });
      if (/\/files$/.test(q.url)) {
        if (srv.confirm && !/true/.test(body)) { say({ ok: false, code: 'confirm_required', error: 'x' }, 409); return; }
        if (srv.wait) await srv.wait;
        say(session('files', 'F'));
      } else if (/connect$/.test(q.url)) say(session('term', 'T'));
      else if (/devices$/.test(q.url)) say({ ok: true, rights: { ssh: true }, devices: [{ id: 7, name, protocol: 'ssh', engine: 'term', kind: 'target', files: { mode: 'control', sudo: true } }] });
      else if (/term-token/.test(q.url)) say({ ok: false, code: 'expired' }, 410);
      else say({ ok: true, dir: 'Lw', entries: [] });
    });
  });
  await new Promise((ok) => { s.listen(0, '127.0.0.1', ok); });
  ends.push(() => s.close());
  srv.url = `http://127.0.0.1:${s.address().port}`;
  return srv;
}

async function world() {
  const [a, b] = [await server('A'), await server('B')];
  const settings = { 'server.url': a.url, 'server.apiKey': 'token_a' };
  const log = { info() {}, warn() {}, debug() {}, error() {} };
  const apiClient = new ApiClient(a.url, 'token_a', log, null, { clientType: 'pro' });
  const handlers = {};
  let asked = null;
  const webContents = { mainFrame: {}, send() {}, on() {}, removeAllListeners() {}, setWebRTCIPHandlingPolicy() {}, setWindowOpenHandler() {} };
  class Window {
    constructor() { this.webContents = webContents; }
    removeMenu() {} once() {} on() {} show() {} focus() {} destroy() {} close() {}
    loadFile() { return Promise.resolve(); }
    isDestroyed() { return false; }
    isMinimized() { return false; }
  }
  const t = setupTerminal({
    core: { RemoteTerm, RemoteFiles }, apiClient, log, store: { get: (k, d) => (k in settings ? settings[k] : d), set() {} }, t: (k) => k, BrowserWindow: Window,
    ipcMain: { handle: (c, f) => { handlers[c] = f; } }, clipboard: {}, preload: 'p', html: '/x/t.html', getMainWindow: () => null,
    dialog: { showMessageBox: async () => { if (asked) asked(); return { response: 0 }; } },
  });
  ends.push(() => t.stop());
  return {
    a, b, t, call: (c, ...x) => handlers[c]({ sender: webContents, senderFrame: webContents.mainFrame }, ...x), whenAsked: (f) => { asked = f; },
    // in the order of the setup (core ipc/base-handlers): both settings, then the client
    move() {
      settings['server.url'] = b.url;
      t.serverChanged();
      settings['server.apiKey'] = 'token_b';
      t.serverChanged();
      apiClient.configure(b.url, 'token_b');
    },
  };
}
const ENDED = { error: { code: 'ended' } };
const settle = () => new Promise((ok) => { setTimeout(ok, 100); });

test('files beside a terminal, not opened before', async () => {
  const w = await world();
  await w.t.channels['remote-term:devices']();
  const { session } = await w.t.channels['remote-term:open']({}, { deviceId: 7 });
  w.move();
  assert.deepEqual(await w.call('files:open', session.id), ENDED);
  assert.equal(w.t.term.list().length, 0);
  await settle();
  assert.deepEqual(w.b.got, []);
});

test('a tab with files: nothing goes on and it cannot be opened again', async () => {
  const w = await world();
  const { tab } = await w.t.channels['remote-files:open']({}, { deviceId: 7 });
  await w.call('files:open', tab);
  assert.ok((await w.call('files:act', tab, { op: 'list' })).ok);
  w.move();
  for (const again of [['files:act', tab, { op: 'root_on', password: 'x' }], ['files:open', tab], ['files:act', tab, { op: 'list' }]]) assert.deepEqual(await w.call(...again), ENDED);
  await settle();
  assert.deepEqual(w.b.got, []);
  assert.match(w.a.got.at(-1)[1], /bye/, 'the goodbye goes to the server it belongs to');
});

test('a ticket on its way, and the question before it', async () => {
  const w = await world();
  let go;
  w.a.wait = new Promise((ok) => { go = ok; });
  const { tab } = await w.t.channels['remote-files:open']({}, { deviceId: 7 });
  const opening = w.call('files:open', tab);
  while (!w.a.got.length) await new Promise((ok) => { setTimeout(ok, 5); });
  w.move();
  go();
  assert.deepEqual(await opening, ENDED);
  const q = await world();
  q.a.confirm = true;
  q.whenAsked(() => q.move());
  const only = await q.t.channels['remote-files:open']({}, { deviceId: 7 });
  assert.deepEqual(await q.call('files:open', only.tab), ENDED);
  await settle();
  assert.deepEqual([w.b.got, q.b.got], [[], []]);
});
