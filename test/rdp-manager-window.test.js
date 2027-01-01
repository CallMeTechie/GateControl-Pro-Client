'use strict';

// RdpManager with the GateControl window (gc-rdp-host.exe, here the fake of test/e2e/support/rdp-host-fake.js):
//   - "Verbinden" opens the window by default; credentials only over the host's stdin, never on its command
//     line, no .rdp file launch and no cmdkey;
//   - the app setting, the host's local choice and the click's choice decide; RemoteApp, a missing host and a
//     host that does not start fall back to Windows-Remotedesktop (with a notice);
//   - audit start / end from the window's disconnect, plain text for the error view, its buttons, the bar's
//     drives setting (only within the server's permission), "Fenster anzeigen", disconnect, app exit.

const { describe, it, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const RdpManager = require('../src/services/rdp/rdp-manager');
const { createRdpHostFake } = require('./e2e/support/rdp-host-fake');

const log = { info() {}, warn() {}, error() {}, debug() {} };

function memStore(init = {}) {
  const data = JSON.parse(JSON.stringify(init));
  const walk = (key, create) => {
    const parts = key.split('.');
    let o = data;
    for (const p of parts.slice(0, -1)) {
      if (!o[p] || typeof o[p] !== 'object') { if (!create) return [null, null]; o[p] = {}; }
      o = o[p];
    }
    return [o, parts.at(-1)];
  };
  return {
    data,
    get(key, d) { const [o, k] = walk(key, false); return o && o[k] !== undefined ? o[k] : d; },
    set(key, v) { const [o, k] = walk(key, true); o[k] = v; },
  };
}

const ROUTE = {
  id: 7, name: 'Buchhaltung-PC', host: '10.0.0.21', port: 3389, access_mode: 'internal', credential_mode: 'full',
  username: 'anna', password: 'test-pass-1', domain: 'BUERO', resolution_mode: 'dynamic', redirect_clipboard: 1, redirect_drives: 1,
  audio_mode: 'local', nla_enabled: 1,
};

const managers = [];
function setup({ route = ROUTE, store = {}, hostAvailable = true, failStart = null } = {}) {
  const { fake, spawn, mstsc } = createRdpHostFake();
  fake.failStart = failStart;
  const calls = [];
  const api = {
    getRdpConnect: async () => ({ ...route }),
    startRdpSession: async (id) => { calls.push(['start', id]); return { session: { id: 501 } }; },
    endRdpSession: async (id, d) => { calls.push(['end', id, d]); },
    updateRdpSession: async () => {},
    getRdpServices: async () => [{ ...route }],
  };
  const m = new RdpManager({
    apiClient: api, log, store: memStore(store), getTunnelState: () => ({ connected: true }), getPeerInfo: async () => ({}),
    hostExePath: 'C:\\gc\\resources\\rdp-host\\gc-rdp-host.exe', spawnHost: spawn, hostExists: () => hostAvailable, platform: 'win32',
    mstsc, getTheme: () => 'dark', t: (k) => `T:${k}`,
  });
  m._tcpCheck = async () => true;
  m.rdpServices = [{ ...route }];
  const events = [];
  for (const e of ['session-start', 'session-end', 'notice', 'host-action', 'progress']) m.on(e, (d) => events.push([e, d]));
  managers.push(m);
  return { m, fake, calls, events };
}

const tick = (ms = 60) => new Promise((r) => setTimeout(r, ms));

afterEach(() => {
  for (const m of managers.splice(0)) { m.monitor.stopAll(); m.activeSessions.clear(); }
});

describe('RdpManager: GateControl window', () => {
  it('another server or token: every session ends, the server of now is told nothing', async () => {
    const { m, fake, calls, events } = setup();
    assert.equal((await m.connect(7)).success, true);
    m.serverChanged();
    await tick();
    assert.deepEqual([fake.children.map((c) => c.exited), m.getActiveSessions(), m.hostSessions.size], [[true], [], 0]);
    assert.deepEqual(calls, [['start', 7]]);
    assert.equal(events.filter(([e]) => e === 'session-end').length, 1);
    assert.equal((await m.connect(7)).success, true); // and with the new one it goes on
  });

  it('another server or token while it connects: nothing opens for the one before', async () => {
    for (const via of ['window', 'mstsc']) {
      for (const at of ['getRdpConnect', '_tcpCheck', 'startRdpSession']) {
        const { m, fake } = setup();
        const o = at === '_tcpCheck' ? m : m.api;
        const real = o[at].bind(o);
        o[at] = async (...a) => { const r = await real(...a); m.serverChanged(); return r; };
        const r = await m.connect(7, { via });
        await tick();
        assert.deepEqual([via, at, r.success, r.error], [via, at, false, 'Der Zugang wurde inzwischen gewechselt.']);
        assert.deepEqual([fake.received.filter((x) => x.type === 'connect').length, fake.mstsc.length, m.activeSessions.size, m.entries.size], [0, 0, 0, 0], `${via} ${at}`);
        assert.ok(fake.children.every((c) => c.exited));
      }
    }
  });

  it('opens the window by default, credentials only over stdin', async () => {
    const { m, fake, calls, events } = setup();
    const r = await m.connect(7);
    assert.deepEqual(r, { success: true, via: 'window' });
    assert.equal(fake.spawns.length, 1);
    assert.deepEqual(fake.spawns[0].args, [], 'no arguments: nothing on the command line');
    assert.ok(!JSON.stringify(fake.spawns).includes('test-pass-1'));
    const connect = fake.messages('connect')[0];
    assert.equal(connect.password, 'test-pass-1');
    assert.equal(connect.username, 'anna');
    assert.equal(connect.domain, 'BUERO');
    assert.equal(connect.texts.retry, 'T:rdpWindow.host.retry');
    assert.equal(fake.mstsc.length, 0, 'no mstsc');
    assert.equal(fake.stored.length, 0, 'nothing in Windows');
    assert.deepEqual(calls[0], ['start', 7]);
    assert.ok(events.some(([e, d]) => e === 'progress' && d.step === 'mode' && d.status === 'window'));
    assert.ok(events.some(([e, d]) => e === 'session-start' && d.via === 'window'));
    assert.equal(m.getActiveSessions()[0].via, 'window');

    // the person disconnects: audit end "normal", the window closes
    await tick();
    fake.disconnect(1, 0, true);
    await tick();
    const end = calls.find((c) => c[0] === 'end');
    assert.equal(end[2].endReason, 'normal');
    assert.equal(end[2].sessionId, 501);
    assert.equal(m.isSessionActive(7), false);
    assert.ok(events.some(([e, d]) => e === 'session-end' && d.via === 'window'));
    assert.equal(fake.child.exited, true);
  });

  it('the app setting "Windows-Remotedesktop" keeps the previous way', async () => {
    const { m, fake } = setup({ store: { rdp: { openIn: 'mstsc' } } });
    const r = await m.connect(7);
    assert.deepEqual(r, { success: true, via: 'mstsc' });
    assert.equal(fake.spawns.length, 0);
    assert.equal(fake.mstsc.length, 1);
    assert.match(fake.mstsc[0].args[0], /gatecontrol_rdp_[0-9a-f]+\.rdp$/);
    assert.deepEqual(fake.stored, [{ target: '10.0.0.21', username: 'BUERO\\anna' }]);
    fake.endMstsc();
    assert.deepEqual(fake.windows, [], 'gone after the session');
  });

  it('a password the person saved in Windows is never replaced without asking, and stays', async () => {
    const theirs = (user) => ({ target: '10.0.0.21', type: 2, user, own: false });
    const start = (user) => { const x = setup({ store: { rdp: { openIn: 'mstsc' } } }); x.fake.windows = [theirs(user)]; return x; };
    // the same user: it is used
    const a = start('buero\\Anna');
    assert.equal((await a.m.connect(7)).via, 'mstsc');
    a.fake.endMstsc();
    assert.deepEqual([a.fake.stored, a.fake.windows], [[], [theirs('buero\\Anna')]]);
    // another one: asked before anything is opened
    const b = start('chef');
    assert.deepEqual(await b.m.connect(7), { success: false, savedCredential: { users: ['chef'], ours: 'BUERO\\anna', gateway: false, shared: false, typed: false, seen: ['2|chef|'] } });
    assert.deepEqual([b.fake.mstsc.length, b.fake.stored.length, b.calls.length], [0, 0, 0]);
    // the saved one: also named in the .rdp file
    let file = null;
    const { launch } = b.m.mstsc;
    b.m.mstsc.launch = (args, done) => { file = require('node:fs').readFileSync(args[0]).toString('utf16le') + require('node:fs').readFileSync(args[0], 'utf8'); return launch(args, done); };
    assert.equal((await b.m.connect(7, { saved: 'keep', seen: ['2|chef|'] })).via, 'mstsc');
    assert.ok(!/username:s:.*anna/i.test(file), file);
    b.fake.endMstsc();
    assert.deepEqual([b.fake.stored, b.fake.windows], [[], [theirs('chef')]]);
    // ours, but it cannot be saved: theirs is still there
    const { save } = b.m.mstsc;
    b.m.mstsc.save = () => { throw new Error('CredWrite: error 8'); };
    assert.equal((await b.m.connect(7, { saved: 'replace', seen: ['2|chef|'] })).via, 'mstsc');
    assert.deepEqual(b.fake.windows, [theirs('chef')]);
    b.fake.endMstsc();
    assert.deepEqual(b.fake.windows, [theirs('chef')]);
    b.m.mstsc.save = save;
    // ours: theirs goes, ours after the session
    assert.equal((await b.m.connect(7, { saved: 'replace', seen: ['2|chef|'] })).via, 'mstsc');
    assert.deepEqual(b.fake.windows.map((c) => [c.user, c.own]), [['BUERO\\anna', true]]);
    b.fake.endMstsc();
    assert.deepEqual(b.fake.windows, []);
  });

  const mstscOnly = { store: { rdp: { openIn: 'mstsc' } } };
  const entry = (target, user, more = {}) => ({ target, type: 2, user, own: false, ...more });

  it('devices behind a gateway share a name: also asked for the same user; ours goes with the last session', async () => {
    const at = (id) => ({ ...ROUTE, id, host: `192.168.1.${id}`, access_mode: 'gateway', connect_address: 'gw.example.com', connect_port: 40000 + id, username: 'admin', domain: null });
    const x = setup(mstscOnly);
    x.m.api.getRdpConnect = async (id) => at(id);
    x.fake.windows = [entry('gw.example.com', 'admin')];
    const { savedCredential: q } = await x.m.connect(2);
    assert.deepEqual([q.gateway, q.users, x.fake.mstsc.length], [true, ['admin'], 0]);
    await x.m.connect(2, { saved: 'replace', seen: q.seen });
    const first = x.fake.endMstsc;
    await x.m.connect(3);
    const names = () => x.fake.windows.map((c) => c.target).sort();
    assert.deepEqual(names(), ['gw.example.com'], 'only where the .rdp file leads');
    first();
    assert.deepEqual(names(), ['gw.example.com'], 'the other one still needs it');
    x.fake.endMstsc();
    assert.deepEqual(names(), []);
    // the same device twice
    const y = setup(mstscOnly);
    await y.m.connect(7);
    const one = y.fake.endMstsc;
    await y.m.connect(7);
    one();
    assert.equal(y.fake.windows.length, 1);
    y.fake.endMstsc();
    assert.equal(y.fake.windows.length, 0);
  });

  it('another port, or a second device with this address: also asked for the same user', async () => {
    const other = (more) => [{ ...ROUTE }, { ...ROUTE, id: 8, ...more }];
    for (const [what, port, services, asks] of [
      ['as always', 3389, [{ ...ROUTE }], false],
      ['another port', 3390, [{ ...ROUTE }], true],
      ['the same address', 3389, other({ port: 3390 }), true],
      ['behind a gateway, the same number in its network', 3389, other({ access_mode: 'gateway', connect_address: 'gw.example.com' }), false],
      ['the same number at home, another one outside', 3389, other({ access_mode: 'external', external_hostname: 'rdp.example.com' }), false],
      ['reached from outside at this address', 3389, other({ host: '192.168.1.9', access_mode: 'both', external_hostname: '10.0.0.21' }), true],
      ['another address', 3389, other({ host: '10.0.0.22' }), false],
    ]) {
      const x = setup({ ...mstscOnly, route: { ...ROUTE, port } });
      x.m.rdpServices = services;
      x.fake.windows = [entry('10.0.0.21', 'BUERO\\anna')];
      const { savedCredential: q } = await x.m.connect(7);
      assert.equal(!!q, asks, what);
      if (q) assert.deepEqual([q.gateway, q.shared, x.fake.mstsc.length], [false, true, 0], what);
    }
  });

  it('one address for everything: the file, the check, the password in Windows and what goes afterwards', async () => {
    const out = { external_hostname: 'rdp.example.com', external_port: 3390 };
    for (const [what, more, file, address, entries] of [
      ['external', { ...out, access_mode: 'external', peer_fqdn: 'pc.gc.internal' }, 'rdp.example.com:3390', ['rdp.example.com', 3390], ['rdp.example.com']],
      ['both', { ...out, access_mode: 'both' }, 'rdp.example.com:3390', ['rdp.example.com', 3390], ['rdp.example.com']],
      ['both, with its name in the VPN', { ...out, access_mode: 'both', peer_fqdn: 'pc.gc.internal' }, 'pc.gc.internal:3390', ['rdp.example.com', 3390], ['pc.gc.internal', 'rdp.example.com']],
      ['the server says it', { ...out, access_mode: 'external', connect_address: 'srv.example.com', connect_port: 40001 }, 'srv.example.com:40001', ['srv.example.com', 40001], ['srv.example.com']],
      ['internal, with its name', { peer_fqdn: 'pc.gc.internal' }, 'pc.gc.internal:3389', ['10.0.0.21', 3389], ['10.0.0.21', 'pc.gc.internal']],
    ]) {
      const x = setup({ ...mstscOnly, route: { ...ROUTE, ...more } });
      x.m.hasDnsRuleFor = () => true;
      x.m.rdpServices = [];
      const checked = [];
      x.m._tcpCheck = async (host, port) => { checked.push([host, port]); return true; };
      const built = [];
      const build = x.m.configBuilder.build.bind(x.m.configBuilder);
      x.m.configBuilder.build = async (r) => { const f = await build(r); built.push(/^full address:s:(\S+)/m.exec(fs.readFileSync(f, 'utf8'))[1]); return f; };
      assert.equal((await x.m.connect(7)).success, true, what);
      assert.deepEqual([built, checked], [[file], [address]], what);
      assert.deepEqual(x.fake.windows.map((c) => c.target).sort(), entries, what);
      x.fake.endMstsc();
      assert.deepEqual(x.fake.windows, [], what);
      // a password of the person for exactly this address is noticed, one for the address at home is not about it
      x.fake.windows = [entry(entries.includes('pc.gc.internal') ? 'pc.gc.internal' : entries[0], 'chef')];
      assert.deepEqual((await x.m.connect(7)).savedCredential?.users, ['chef'], what);
    }
  });

  it('not reached from outside, but with a name in the VPN: that one counts, also after waking it', async () => {
    const both = { access_mode: 'both', external_hostname: 'rdp.example.com', external_port: 3390 };
    for (const [what, more, open, asked, ok] of [
      ['from outside', { ...both, peer_fqdn: 'pc.gc.internal' }, ['rdp.example.com'], ['rdp.example.com:3390'], true],
      ['only inside', { ...both, peer_fqdn: 'pc.gc.internal' }, ['pc.gc.internal'], ['rdp.example.com:3390', 'pc.gc.internal:3390'], true],
      ['nowhere', { ...both, peer_fqdn: 'pc.gc.internal' }, [], ['rdp.example.com:3390', 'pc.gc.internal:3390'], false],
      ['no name', both, [], ['rdp.example.com:3390'], false],
      ['only outside', { ...both, access_mode: 'external', peer_fqdn: 'pc.gc.internal' }, [], ['rdp.example.com:3390'], false],
      ['internal: the name is the same device', { peer_fqdn: 'pc.gc.internal' }, [], ['10.0.0.21:3389'], false],
    ]) {
      const x = setup({ ...mstscOnly, route: { ...ROUTE, ...more } });
      x.m.hasDnsRuleFor = () => true;
      const seen = [];
      x.m._tcpCheck = async (h, p) => { seen.push(`${h}:${p}`); return open.includes(h); };
      assert.deepEqual([(await x.m.connect(7)).success, seen], [ok, asked], what);
    }
    const w = setup({ ...mstscOnly, route: { ...ROUTE, ...both, peer_fqdn: 'pc.gc.internal', wol_enabled: 1, wol_mac_address: '02:00:00:00:00:01' } });
    w.m.hasDnsRuleFor = () => true;
    w.m.api.sendWol = async () => { w.awake = true; };
    w.m._sleep = async () => {};
    w.m._tcpCheck = async (h) => !!w.awake && h === 'pc.gc.internal';
    assert.equal((await w.m.connect(7)).success, true);
    assert.deepEqual(w.fake.windows.map((c) => c.target).sort(), ['pc.gc.internal', 'rdp.example.com'], 'exactly the addresses in the file');
  });

  it('an entry of the person under the second address of the file: also asked about', async () => {
    const both = { ...ROUTE, access_mode: 'both', external_hostname: 'rdp.example.com', peer_fqdn: 'pc.gc.internal' };
    const [NAME, OUT] = ['pc.gc.internal', 'rdp.example.com'];
    const start = (windows, { route = both, inside = false } = {}) => {
      const x = setup({ ...mstscOnly, route });
      x.m.hasDnsRuleFor = () => true;
      x.m._tcpCheck = async (h) => !inside || h === NAME;
      x.fake.windows = windows;
      x.built = [];
      const build = x.m.configBuilder.build.bind(x.m.configBuilder);
      x.m.configBuilder.build = async (r) => { const f = await build(r); const t = fs.readFileSync(f, 'utf8'); x.built.push(/^full address:s:([^:]+)/m.exec(t)[1], /^username:s:(\S+)/m.exec(t)[1]); return f; };
      x.left = () => x.fake.windows.map((c) => `${c.target} ${c.own ? 'ours' : c.user}`).sort();
      return x;
    };
    // another user there: asked; the same one, for sure this device: not
    const q = async (windows, route) => (await start(windows, { route }).m.connect(7)).savedCredential;
    assert.deepEqual((await q([entry(OUT, 'chef')])).users, ['chef']);
    assert.deepEqual((await q([entry(NAME, 'BUERO\\anna'), entry(OUT, 'chef')])).users, ['BUERO\\anna', 'chef']);
    assert.ok(await q([entry(OUT, 'BUERO\\anna')], { ...both, external_port: 3390 }), 'another port');
    assert.equal(await q([]), undefined);
    const quiet = start([entry(OUT, 'BUERO\\anna')]);
    assert.equal((await quiet.m.connect(7)).success, true);
    assert.deepEqual(quiet.left(), [`${NAME} ours`, `${OUT} BUERO\\anna`]);
    // the answer
    const answer = async (x, saved) => { const { seen } = (await x.m.connect(7)).savedCredential; assert.equal((await x.m.connect(7, { saved, seen })).success, true); return x; };
    const keep = await answer(start([entry(OUT, 'chef')]), 'keep');
    assert.deepEqual([keep.built, keep.left()], [[OUT, 'chef'], [`${OUT} chef`]], 'straight to where it is');
    const only = await answer(start([entry(OUT, 'chef')], { inside: true }), 'keep');
    assert.deepEqual(only.built, [NAME, 'chef']);
    const first = await answer(start([entry(NAME, 'chef'), entry(OUT, 'BUERO\\anna')]), 'keep');
    assert.deepEqual(first.built, [NAME, 'chef'], 'the first address counts');
    const replace = await answer(start([entry(NAME, 'chef'), entry(OUT, 'chef')]), 'replace');
    assert.deepEqual(replace.left(), [`${NAME} ours`, `${OUT} ours`]);
    replace.fake.endMstsc();
    assert.deepEqual(replace.left(), []);
    // it came under the second address in the meantime: what was answered does not count for it
    const late = start([entry(NAME, 'chef')]);
    const { seen } = (await late.m.connect(7)).savedCredential;
    late.fake.windows.push(entry(OUT, 'chef'));
    assert.ok((await late.m.connect(7, { saved: 'replace', seen })).savedCredential);
  });

  it('at the start: entries of ours go, whatever address they are under; what is not marked stays', () => {
    const x = setup(mstscOnly);
    x.fake.windows = [entry('10.0.0.21', 'anna', { own: true }), entry('192.168.1.2', 'anna'), entry('gw.example.com', 'anna', { own: true })];
    x.m.removeLeftovers();
    assert.deepEqual(x.fake.windows.map((c) => c.target), ['192.168.1.2']);
  });

  it('all users are named; an answer counts only for what was shown', async () => {
    const x = setup(mstscOnly);
    x.fake.windows = [entry('10.0.0.21', 'chef', { at: '1.1' }), entry('10.0.0.21', 'boss', { type: 1, at: '2.1' })];
    const { savedCredential: q } = await x.m.connect(7);
    assert.deepEqual(q.users, ['chef', 'boss']);
    x.fake.windows[1].at = '3.1'; // written again since
    for (const saved of ['replace', 'keep']) assert.ok((await x.m.connect(7, { saved, seen: q.seen })).savedCredential, saved);
    assert.ok((await x.m.connect(7, { saved: 'replace' })).savedCredential, 'without what was shown');
    assert.deepEqual(x.fake.windows.map((c) => c.user), ['chef', 'boss']);
    assert.equal(x.fake.mstsc.length, 0);
  });

  it('a password typed a moment ago is not dropped without a word', async () => {
    const x = setup({ ...mstscOnly, route: { ...ROUTE, credential_mode: 'user_only', password: undefined } });
    x.fake.windows = [entry('10.0.0.21', 'BUERO\\anna')];
    assert.equal((await x.m.connect(7)).needsPassword, true);
    const { savedCredential: q } = await x.m.connect(7, { password: 'test-pass-2' });
    assert.deepEqual([q.typed, q.users], [true, ['BUERO\\anna']]);
    assert.equal((await x.m.connect(7, { password: 'test-pass-2', saved: 'replace', seen: q.seen })).via, 'mstsc');
    assert.deepEqual(x.fake.windows.map((c) => c.own), [true]);
    x.fake.endMstsc();
  });

  it('something saved between the look and the writing: asked, nothing written over', async () => {
    const x = setup(mstscOnly);
    const { configBuilder: b } = x.m;
    const build = b.build.bind(b);
    b.build = async (r) => { const f = await build(r); x.fake.windows = [entry('10.0.0.21', 'chef', { type: 1 })]; return f; };
    assert.deepEqual((await x.m.connect(7)).savedCredential.users, ['chef']);
    assert.deepEqual(x.fake.windows.map((c) => c.user), ['chef']);
    assert.equal(x.fake.mstsc.length, 0);
  });

  it('closed while it starts, or mstsc is missing: no entry of ours stays', async () => {
    const x = setup(mstscOnly);
    let go;
    x.m.api.startRdpSession = () => new Promise((ok) => { go = () => ok({ session: { id: 1 } }); });
    const starting = x.m.connect(7);
    while (!go) await tick(5);
    assert.equal(x.fake.windows.length, 1);
    x.m.cleanupAll();
    assert.equal(x.fake.windows.length, 0);
    go();
    assert.equal((await starting).success, false);
    assert.deepEqual([x.fake.windows.length, x.fake.mstsc.length], [0, 0]);
    const y = setup(mstscOnly);
    y.m.mstsc.launch = () => { throw new Error('mstsc: not found'); };
    assert.equal((await y.m.connect(7)).success, false);
    assert.equal(y.fake.windows.length, 0);
  });

  it('connection data without an address: only the names of its fields in the log', async () => {
    const x = setup({ route: { ...ROUTE, host: null } });
    const lines = [];
    x.m.log = { info() {}, warn() {}, debug() {}, error: (...a) => lines.push(a.join(' ')) };
    assert.equal((await x.m.connect(7)).success, false);
    assert.ok(lines[0].includes('password') && !lines.join().includes('test-pass-1') && !lines.join().includes('anna'), lines.join());
  });

  it('entries of Windows not readable: nothing is saved, Windows asks; the end of the app and the next start leave those of the person', async () => {
    const { m, fake } = setup({ store: { rdp: { openIn: 'mstsc' } } });
    const { find } = m.mstsc;
    m.mstsc.find = () => { throw new Error('error 5'); };
    assert.equal((await m.connect(7)).via, 'mstsc');
    assert.equal(fake.stored.length, 0);
    m.mstsc.find = find;
    fake.windows = [{ target: 'a', type: 2, user: 'x', own: false }, { target: '10.0.0.21', type: 1, user: 'x', own: true }];
    const kill = process.kill;
    process.kill = () => true;
    try { m.cleanupAll(); } finally { process.kill = kill; }
    assert.deepEqual(fake.windows.map((c) => c.target), ['a']);
    fake.windows.push({ target: 'b', type: 1, user: 'x', own: true });
    m.removeLeftovers();
    assert.deepEqual(fake.windows.map((c) => c.target), ['a']);
  });

  it('per host and per click: the choice wins', async () => {
    const a = setup({ store: { rdp: { openIn: 'mstsc', hosts: { 7: { open: 'window' } } } } });
    assert.equal((await a.m.connect(7)).via, 'window');
    const b = setup();
    assert.equal((await b.m.connect(7, { via: 'mstsc' })).via, 'mstsc');
    b.fake.endMstsc();
    const c = setup({ store: { rdp: { openIn: 'mstsc' } } });
    assert.equal((await c.m.connect(7, { via: 'window' })).via, 'window');
  });

  it('RemoteApp routes and a missing host open with Windows-Remotedesktop, with a notice', async () => {
    const a = setup({ route: { ...ROUTE, remote_app: '||notepad' } });
    assert.equal((await a.m.connect(7)).via, 'mstsc');
    assert.ok(a.events.some(([e, d]) => e === 'notice' && d.kind === 'remoteapp'));
    a.fake.endMstsc();
    const b = setup({ hostAvailable: false });
    assert.equal((await b.m.connect(7)).via, 'mstsc');
    assert.ok(b.events.some(([e, d]) => e === 'notice' && d.kind === 'host-missing'));
    b.fake.endMstsc();
  });

  for (const failStart of ['error', 'exit']) {
    it(`a host that does not start (${failStart}) falls back to Windows-Remotedesktop`, async () => {
      const { m, fake, events, calls } = setup({ failStart });
      const r = await m.connect(7);
      assert.equal(r.via, 'mstsc');
      assert.equal(fake.mstsc.length, 1);
      assert.ok(events.some(([e, d]) => e === 'notice' && d.kind === 'host-failed'));
      assert.equal(calls.filter((c) => c[0] === 'start').length, 1, 'one audit start (mstsc), none for the window');
      fake.endMstsc();
    });
  }

  it('a disconnect by the server: plain text for the error view, "Erneut verbinden" reuses the window', async () => {
    const { m, fake, calls, events } = setup();
    await m.connect(7);
    await tick();
    fake.disconnect(3, 5, false);
    await tick();
    const explain = fake.messages('explain')[0];
    assert.deepEqual(explain, { type: 'explain', title: 'T:rdpWindow.err.replaced.title', text: 'T:rdpWindow.err.replaced.text' });
    assert.equal(calls.find((c) => c[0] === 'end')[2].endReason, 'replaced');
    assert.equal(fake.child.exited, false, 'the window stays with its error view');

    fake.action('reconnect');
    await tick();
    assert.ok(events.some(([e, d]) => e === 'host-action' && d.action === 'reconnect'));
    await m.connect(7, { via: 'window' });
    assert.equal(fake.spawns.length, 1, 'same window');
    assert.equal(fake.messages('connect').length, 2);
    assert.equal(m.isSessionActive(7), true);
  });

  it('"Mit Windows-Remotedesktop öffnen" in the error view closes the window and asks for mstsc', async () => {
    const { m, fake, events } = setup();
    await m.connect(7);
    await tick();
    fake.disconnect(3, 0, false);
    await tick();
    fake.action('mstsc');
    await tick();
    assert.ok(fake.messages('close').length >= 1);
    assert.ok(events.some(([e, d]) => e === 'host-action' && d.action === 'mstsc'));
    assert.equal(fake.child.exited, true);
    assert.equal(m.hostSessions.size, 0);
  });

  it('a running window session: "Verbinden" brings it to the front', async () => {
    const { m, fake } = setup();
    await m.connect(7);
    const r = await m.connect(7);
    assert.deepEqual(r, { success: true, via: 'window', focused: true });
    assert.equal(fake.spawns.length, 1);
    assert.equal(fake.messages('focus').length, 1);
    assert.equal(m.focusWindow(7), true);
    await tick();
    assert.equal(fake.messages('focus').length, 2);
  });

  it('the bar\'s drives setting is kept per host, only within what the server permits', async () => {
    const { m, fake } = setup({ route: { ...ROUTE, redirect_drives: 0 } });
    await m.connect(7);
    await tick();
    fake.setting('drives', true);
    await tick();
    assert.deepEqual(m.getLocalSettings(7), {}, 'not permitted: not stored');
    fake.setting('drives', false);
    await tick();
    assert.deepEqual(m.getLocalSettings(7), { drives: false }, 'switching off is always allowed');

    const b = setup();
    await b.m.connect(7);
    await tick();
    b.fake.setting('drives', false);
    await tick();
    assert.deepEqual(b.m.getLocalSettings(7), { drives: false });
    b.fake.setting('drives', true);
    await tick();
    assert.deepEqual(b.m.getLocalSettings(7), { drives: true });
    assert.equal(b.m.getLocalSettings(7).drives && true, true);
  });

  it('local settings: only known keys, never beyond the route; null resets', () => {
    const { m } = setup({ route: { ...ROUTE, redirect_drives: 0, multi_monitor: 0 } });
    assert.deepEqual(m.setLocalSettings(7, { drives: true, display: 'multimon', clipboard: false, evil: 'x', open: 'mstsc' }), { clipboard: false, open: 'mstsc' });
    assert.deepEqual(m.setLocalSettings(7, { clipboard: null }), { open: 'mstsc' });
    assert.deepEqual(m.setLocalSettings('../x', { open: 'mstsc' }), {});
    assert.equal(m.setOpenIn('mstsc'), 'mstsc');
    assert.equal(m.getOpenIn(), 'mstsc');
    assert.equal(m.setOpenIn('bogus'), 'window');
  });

  it('disconnect asks the window; app exit ends its stdin and audits app_exit', async () => {
    const { m, fake, calls } = setup();
    await m.connect(7);
    await tick();
    m.disconnect(7);
    await tick();
    assert.ok(fake.messages('close').length >= 1);
    assert.equal(m.isSessionActive(7), false);

    const b = setup();
    await b.m.connect(7);
    await tick();
    b.m.cleanupAll();
    await tick();
    assert.equal(b.fake.child.exited, true);
    assert.ok(b.calls.some((c) => c[0] === 'end' && c[2].endReason === 'app_exit'));
    assert.ok(calls.some((c) => c[0] === 'end'));
  });

  it('the host crashes: the session ends with its audit', async () => {
    const { m, fake, calls } = setup();
    await m.connect(7);
    await tick();
    fake.child.exit(255);
    await tick();
    assert.equal(m.isSessionActive(7), false);
    assert.equal(calls.find((c) => c[0] === 'end')[2].endReason, 'error');
  });

  it('the theme follows the app', async () => {
    const { m, fake } = setup();
    await m.connect(7);
    m.setTheme('light');
    await tick();
    assert.deepEqual(fake.messages('theme')[0], { type: 'theme', theme: 'light' });
  });
});

describe('RdpManager: the name of a running session (tray, session lists)', () => {
  it('a session carries the name of its route, the window and Windows-Remotedesktop alike', async () => {
    const { m, fake } = setup();
    await m.connect(7);
    assert.equal(m.getActiveSessions()[0].name, 'Buchhaltung-PC');
    assert.equal(m.getActiveSession(7).name, 'Buchhaltung-PC');
    await tick();
    fake.disconnect(1, 0, true);
    await tick();

    const r = await m.connect(7, { via: 'mstsc' });
    assert.equal(r.via, 'mstsc');
    assert.equal(m.getActiveSessions()[0].name, 'Buchhaltung-PC');
  });

  it('connect data without a name: the name from the services list, none at all → null (the host is the fallback)', async () => {
    const nameless = { ...ROUTE, name: undefined };
    const { m } = setup({ route: nameless });
    m.rdpServices = [{ ...ROUTE, name: 'Aus der Liste' }];
    await m.connect(7);
    assert.equal(m.getActiveSessions()[0].name, 'Aus der Liste');
    m.rdpServices = [];
    m.activeSessions.get(7).name = null;
    assert.equal(m.getActiveSessions()[0].name, null);
    assert.equal(m.getActiveSessions()[0].host, '10.0.0.21');
  });
});
