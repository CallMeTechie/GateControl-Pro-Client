'use strict';

// services/rdp/rdp-saved.js with a stand-in for the functions of Windows; on Windows (elevated or not) also with the real ones.

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const { RdpSaved, loadApi, MARK, GENERIC, DOMAIN_PASSWORD } = require('../src/services/rdp/rdp-saved');

const log = { info() {}, warn() {} };

describe('passwords for Windows-Remotedesktop', () => {
  it('ours are marked; only ours go, unless the person decided', () => {
    let all = [{ target: 'TERMSRV/PC1', type: DOMAIN_PASSWORD, user: 'chef', comment: '', at: '1.2' }, { target: 'TERMSRV/pc2', type: GENERIC, user: 'x', comment: '' }, { target: 'git:x', type: GENERIC, user: 'y', comment: MARK }];
    const api = {
      list: (f) => all.filter((c) => !f || c.target.startsWith(f.slice(0, -1))),
      write: (target, user, _p, comment) => { all.push({ target, type: GENERIC, user, comment }); },
      remove: (target, type) => { all = all.filter((c) => c.target !== target || c.type !== type); return true; },
    };
    const s = new RdpSaved({ log, api });
    assert.deepEqual(s.find('pc1'), [{ target: 'TERMSRV/PC1', type: DOMAIN_PASSWORD, user: 'chef', at: '1.2', own: false }]);
    s.save('pc1', 'anna', 'test-pass-1');
    s.remove('pc1');
    assert.equal(all.length, 3);
    s.save('pc3', 'anna', 'test-pass-1');
    assert.equal(s.removeOwn(), 1);
    assert.deepEqual(all.map((c) => c.target), ['TERMSRV/PC1', 'TERMSRV/pc2', 'git:x']);
    s.save('pc1', 'anna', 'test-pass-1');
    s.remove('pc1', { theirs: true });
    assert.deepEqual(all.filter((c) => c.target.toLowerCase() === 'termsrv/pc1').map((c) => c.user), ['anna']);
    s.remove('pc1');
    assert.deepEqual(all.map((c) => c.target), ['TERMSRV/pc2', 'git:x']);
  });
});

describe('with Windows', { skip: process.platform !== 'win32' }, () => {
  const api = process.platform === 'win32' ? loadApi() : null;
  const s = new RdpSaved({ log, api });
  const host = `gc-test-${process.pid}.example.com`;
  after(() => { s.remove(host); s.remove(host, { theirs: true }); });

  it('written, found with its user and our mark, removed', () => {
    assert.deepEqual(s.find(host), []);
    s.save(host, 'BUERO\\jürgen', 'test-päss-1');
    assert.deepEqual(s.find(host).map((c) => [c.user, c.own, c.type]), [['BUERO\\jürgen', true, GENERIC]]);
    api.write(`TERMSRV/${host}`, 'chef', 'test-pass-2', 'somebody');
    s.remove(host);
    assert.deepEqual(s.find(host).map((c) => [c.user, c.own]), [['chef', false]]);
    // writing replaces an entry of the same kind by itself
    s.save(host, 'BUERO\\jürgen', 'test-päss-1');
    s.remove(host, { theirs: true });
    assert.deepEqual(s.find(host).map((c) => [c.user, c.own]), [['BUERO\\jürgen', true]]);
    s.remove(host);
    assert.deepEqual(s.find(host), []);
  });

  it('an entry as Windows-Remotedesktop saves it (domain) is found and stays; removeOwn takes ours only', () => {
    const { execFileSync } = require('node:child_process');
    const { systemExe } = require('@gatecontrol/client-core/src/utils/windows-paths');
    const other = `gc-test-b-${process.pid}.example.com`;
    execFileSync(systemExe('cmdkey'), [`/add:TERMSRV/${host}`, '/user:BUERO\\chef', '/pass:test-pass-3'], { windowsHide: true });
    try {
      assert.deepEqual(s.find(host).map((c) => [c.user, c.own, c.type]), [['BUERO\\chef', false, DOMAIN_PASSWORD]]);
      const { at } = s.find(host)[0];
      assert.match(at, /^\d+\.\d+$/);
      s.save(host, 'BUERO\\anna', 'test-pass-1');
      s.save(other, 'BUERO\\anna', 'test-pass-1');
      assert.equal(s.find(host).length, 2, 'beside it');
      assert.ok(s.removeOwn() >= 2);
      assert.deepEqual([s.find(host).map((c) => c.user), s.find(other)], [['BUERO\\chef'], []]);
      s.save(host, 'BUERO\\anna', 'test-pass-1');
      s.remove(host, { theirs: true });
      assert.deepEqual(s.find(host).map((c) => c.own), [true]);
    } finally { for (const h of [host, other]) { s.remove(h); s.remove(h, { theirs: true }); } }
  });
});
