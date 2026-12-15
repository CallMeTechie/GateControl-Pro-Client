'use strict';

// Drive plugin 1.35 'vaultDelete' („Tresor löschen“) on the page "Drive" (no DOM): "Tresor löschen …" only with the
// feature; the confirmation names what goes and who it touches, the name — or „LÖSCHEN“ with the recovery key / as the
// area's manager — is typed before "Endgültig löschen" works; at once and for good (no trash, no undo, no 30 days);
// „Noch nicht möglich“ names the folders of „Nur auf diesem Gerät“ and their devices.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const VS = require('../src/renderer/drive-vault-state');

const ROOT = path.join(__dirname, '..');
const t = (key, p) => (p ? `${key}(${Object.entries(p).map(([k, v]) => `${k}=${v}`).join(',')})` : key);
const RK = 'R30W-5GY4-'.repeat(7).slice(0, -1);
const summary = (o = {}) => ({ vaultId: 'Vt9bJm0n2QwErTyUiOpAsD', scope: 'mine', files: 214, folders: 3, bytes: 1932735283, people: 1, devices: 2, keyless: false, ways: ['device', 'recovery'], ...o });

describe('Drive 1.35: "Tresor löschen"', () => {
  it('only with the feature vaultDelete', () => {
    assert.equal(VS.canDeleteVault({ features: ['vault', 'vaultDelete'] }), true);
    assert.equal(VS.canDeleteVault({ features: ['vault'] }), false);
    assert.equal(VS.canDeleteVault(null), false);
  });

  it('this PC with its key: the name to type, private, what goes, the offline copies', () => {
    const v = VS.deleteView({ summary: summary(), how: 'device', name: 'Alte Unterlagen' }, { t, size: '1,8 GB' });
    assert.equal(v.title, 'drive.vault.del.title(name=Alte Unterlagen)');
    assert.equal(v.facts, 'drive.vault.del.files.other(count=214) · 1,8 GB');
    assert.equal(v.scope, 'drive.vault.del.private');
    assert.equal(v.text, 'drive.vault.del.text');
    assert.equal(v.offline, 'drive.vault.del.offline');
    assert.equal(v.recovery, false);
    assert.equal(v.label, 'drive.vault.del.typeName');
    assert.equal(v.word, 'Alte Unterlagen');
    assert.equal(v.go, 'drive.vault.del.go');
  });

  it('a shared vault names its scope and the people; one file is singular', () => {
    const v = VS.deleteView({ summary: summary({ scope: 'family', people: 4, files: 1 }), how: 'device', name: 'Ausweise' }, { t, scopeLabel: 'Mit Familie geteilt' });
    assert.equal(v.scope, 'Mit Familie geteilt · drive.vault.del.people.other(count=4)');
    assert.equal(v.text, 'drive.vault.del.textShared');
    assert.equal(v.facts, 'drive.vault.del.files.one(count=1)');
  });

  it('without a key here: „LÖSCHEN“ — with the recovery key, or as the manager of a keyless vault', () => {
    const r = VS.deleteView({ summary: summary(), how: 'recovery', name: 'ignored' }, { t });
    assert.equal(r.title, 'drive.vault.del.titleLocked');
    assert.equal(r.word, 'drive.vault.del.word');
    assert.equal(r.label, 'drive.vault.del.typeWord(word=drive.vault.del.word)');
    assert.equal(r.recovery, true);
    assert.equal(r.recoveryText, 'drive.vault.del.recoveryText');
    const m = VS.deleteView({ summary: summary({ keyless: true, ways: ['manage', 'recovery'] }), how: 'manage', name: null }, { t });
    assert.equal(m.scope, 'drive.vault.del.keyless');
    assert.equal(m.text, 'drive.vault.del.textKeyless');
    assert.equal(m.offline, null);
    assert.equal(m.recovery, false);
  });

  it('"Endgültig löschen" only when the name is typed exactly (spaces around, NFC); with the recovery key its shape too', () => {
    const v = VS.deleteView({ summary: summary(), how: 'device', name: 'Café' }, { t });
    assert.equal(VS.deleteReady(v, ''), false);
    assert.equal(VS.deleteReady(v, 'Caf'), false);
    assert.equal(VS.deleteReady(v, 'café'), false);
    assert.equal(VS.deleteReady(v, '  Café '), true);
    assert.equal(VS.deleteReady(v, 'Café'), true);
    const r = VS.deleteView({ summary: summary(), how: 'recovery' }, { t: (k) => (k === 'drive.vault.del.word' ? 'LÖSCHEN' : k) });
    assert.equal(VS.deleteReady(r, 'LÖSCHEN', ''), false);
    assert.equal(VS.deleteReady(r, 'LÖSCHEN', 'kurz'), false);
    assert.equal(VS.deleteReady(r, 'löschen', RK), false);
    assert.equal(VS.deleteReady(r, 'LÖSCHEN', RK), true);
    assert.equal(VS.deleteReady(null, 'x'), false);
  });

  it('the refusals: a wrong recovery key, a used proof, not allowed; else the page\'s error text', () => {
    const errorText = (r) => `err:${r.code}`;
    assert.equal(VS.deleteErrorText({ code: 'recovery_key' }, t, errorText), 'drive.err.recoveryKey');
    assert.equal(VS.deleteErrorText({ code: 'forbidden', reason: 'recovery_auth' }, t, errorText), 'drive.err.recoveryKey');
    assert.equal(VS.deleteErrorText({ code: 'forbidden', reason: 'proof' }, t, errorText), 'drive.vault.del.proof');
    assert.equal(VS.deleteErrorText({ code: 'forbidden', reason: 'manage' }, t, errorText), 'drive.vault.del.notAllowed');
    assert.equal(VS.deleteErrorText({ code: 'vault_locked' }, t, errorText), 'err:vault_locked');
    assert.equal(VS.deleteErrorText(null, t, null), 'drive.err.generic(code=failed)');
  });

  it('„Noch nicht möglich“: each folder with its device; a name without a key here, a device without a name', () => {
    assert.deepEqual(VS.blockedRows([{ name: 'Steuer 2019', deviceName: 'Pixel 8' }, { name: null, deviceName: null }], { t }), [
      { name: 'Steuer 2019', device: 'drive.vault.del.onDevice(device=Pixel 8)' },
      { name: 'drive.vault.del.lockedFolder', device: 'drive.vault.del.onDevice(device=drive.vault.del.someDevice)' },
    ]);
    assert.deepEqual(VS.blockedRows(null, { t }), []);
  });

  it('every text in both languages — at once and for good: no trash, no 30 days, no undo button', () => {
    const de = JSON.parse(fs.readFileSync(path.join(ROOT, 'src', 'i18n', 'de.json'), 'utf8'));
    const en = JSON.parse(fs.readFileSync(path.join(ROOT, 'src', 'i18n', 'en.json'), 'utf8'));
    const get = (o, k) => k.split('.').reduce((x, p) => (x && typeof x === 'object' ? x[p] : undefined), o);
    const keys = ['menu', 'menuHint', 'menuTitle', 'title', 'titleLocked', 'files.one', 'files.other', 'people.one', 'people.other', 'private', 'keyless',
      'text', 'textShared', 'textKeyless', 'offline', 'recoveryText', 'typeName', 'typeWord', 'word', 'go', 'done', 'donePlain', 'elsewhere',
      'notAllowed', 'proof', 'blockedTitle', 'blockedText', 'blockedHint', 'onDevice', 'someDevice', 'lockedFolder'].map((k) => `drive.vault.del.${k}`);
    for (const k of keys.concat(['drive.vault.recovery.label', 'drive.err.recoveryKey'])) {
      assert.equal(typeof get(de, k), 'string', `de ${k}`);
      assert.equal(typeof get(en, k), 'string', `en ${k}`);
    }
    assert.equal(get(de, 'drive.vault.del.go'), 'Endgültig löschen');
    assert.equal(get(de, 'drive.vault.del.word'), 'LÖSCHEN');
    assert.equal(get(de, 'drive.vault.del.menu'), 'Tresor löschen …');
    assert.equal(get(de, 'drive.vault.del.blockedTitle'), 'Noch nicht möglich');
    const all = JSON.stringify(get(de, 'drive.vault.del')) + JSON.stringify(get(en, 'drive.vault.del'));
    assert.doesNotMatch(all, /30 Tage|30 days|Rückgängig machen|wiederherstellbar|restorable/i);
  });

  it('the page wires both places: a right click in "Tresore" and ⋯ in the vault, only with the feature', () => {
    const view = fs.readFileSync(path.join(ROOT, 'src', 'renderer', 'drive-view.js'), 'utf8');
    assert.match(view, /addEventListener\('contextmenu', \(e\) => \{ e\.preventDefault\(\); vaultMenu\(v\.vaultId/);
    assert.match(view, /dv-vault-more/);
    assert.match(view, /canDeleteVault\(S\.me\)/);
    // the live event deleted closes a vault shown
    assert.match(view, /e\.event === 'deleted' && e\.vault/);
  });
});

// ── the dialog itself (drive-vault-view.js deleteVault) with a minimal fake DOM ──

function fakeUi() {
  const dialogs = [];
  const node = (tag, attrs = {}, kids = []) => {
    const n = {
      tag, attrs: {}, children: [], listeners: {}, classes: new Set(), textContent: '', value: '', disabled: false,
      classList: { add: (...c) => c.forEach((x) => n.classes.add(x)) },
      addEventListener: (ev, fn) => { (n.listeners[ev] = n.listeners[ev] || []).push(fn); },
      fire: async (ev, e = {}) => { for (const fn of n.listeners[ev] || []) await fn({ key: '', ...e }); },
      append: (...k) => { for (const x of k) { if (x === null || x === undefined) throw new Error('append(null) writes "null"'); n.children.push(x); } },
      appendChild: (x) => { n.children.push(x); return x; },
      focus() {},
      find: (pred) => { if (pred(n)) return n; for (const c of n.children) { const f = c && c.find ? c.find(pred) : null; if (f) return f; } return null; },
      text: () => [n.textContent, ...n.children.map((c) => (c && c.text ? c.text() : ''))].join(' '),
    };
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined) continue;
      if (k === 'text') n.textContent = String(v);
      else if (k === 'class') String(v).split(/\s+/).filter(Boolean).forEach((c) => n.classes.add(c));
      else if (k === 'on') for (const [ev, fn] of Object.entries(v)) n.addEventListener(ev, fn);
      else if (k === 'disabled') n.disabled = !!v;
      else n.attrs[k] = v;
    }
    for (const c of [].concat(kids || [])) if (c) n.children.push(typeof c === 'string' ? node('#text', { text: c }) : c);
    return n;
  };
  const openDialog = ({ title }) => {
    const d = { title, box: node('div', { class: 'dv-dlg' }), body: node('div'), foot: node('div'), closed: undefined };
    d.close = (v) => { d.closed = v; };
    d.setTitle = (x) => { d.title = x; };
    d.find = (pred) => d.body.find(pred) || d.foot.find(pred);
    d.text = () => `${d.body.text()} ${d.foot.text()}`;
    dialogs.push(d);
    return d;
  };
  return { ui: { el: node, icon: (name) => node('svg', { 'data-icon': name }), clear() {}, openDialog }, dialogs };
}

function loadView() {
  global.self = { GCDriveVaultState: VS, GCDriveState: require('../src/renderer/drive-state') };
  delete require.cache[require.resolve('../src/renderer/drive-vault-view')];
  require('../src/renderer/drive-vault-view');
  const V = global.self.GCDriveVaultView;
  delete global.self;
  return V;
}

describe('Drive 1.35: the dialog of "Tresor löschen" (fake DOM)', () => {
  const INFO = { ok: true, summary: summary(), how: 'device', name: 'Alte Unterlagen', blocked: [] };
  const make = (vault) => {
    const { ui, dialogs } = fakeUi();
    const toasts = [];
    const calls = [];
    const view = loadView().create({ api: { vault }, t, ui, host: {}, toast: (x, type) => toasts.push([x, type]), errorText: (r) => `err:${r && r.code}`, changed: () => calls.push('changed') });
    return { view, dialogs, toasts, calls };
  };
  const byClass = (c) => (n) => n.classes && n.classes.has(c);

  it('the name typed enables "Endgültig löschen"; sent via this PC; the page hears it', async () => {
    const sent = [];
    const { view, dialogs, toasts } = make({ deleteInfo: async () => INFO, remove: async (id, o) => { sent.push([id, o]); return { ok: true, via: 'device' }; } });
    const gone = [];
    const busy = [];
    await view.deleteVault('V1', { scopeLabel: () => 'Privat', size: () => '1,8 GB', busy: (x) => busy.push(x), deleted: (id) => gone.push(id) });
    const dlg = dialogs.at(-1);
    assert.equal(dlg.title, 'drive.vault.del.title(name=Alte Unterlagen)');
    assert.match(dlg.text(), /drive\.vault\.del\.text\b/);
    assert.match(dlg.text(), /drive\.vault\.del\.offline/);
    const go = dlg.find(byClass('dv-vdel-go'));
    const input = dlg.find(byClass('dv-vdel-in'));
    assert.equal(go.disabled, true);
    input.value = 'Alte';
    await input.fire('input');
    assert.equal(go.disabled, true);
    await go.fire('click');
    assert.deepEqual(sent, [], 'nothing sent before the name is right');
    input.value = 'Alte Unterlagen';
    await input.fire('input');
    assert.equal(go.disabled, false);
    await go.fire('click');
    assert.deepEqual(sent, [['V1', { via: 'device', recoveryKey: undefined }]]);
    assert.equal(dlg.closed, true);
    assert.deepEqual(gone, ['V1']);
    assert.deepEqual(busy, ['V1', null]);
    assert.deepEqual(toasts, [['drive.vault.del.done(name=Alte Unterlagen)', 'success']]);
  });

  it('approved but locked: Windows Hello first, then the summary again; cancelled: nothing', async () => {
    let n = 0;
    const unlocks = [];
    const vault = {
      deleteInfo: async () => (++n === 1 ? { ...INFO, how: 'unlock', name: null } : INFO),
      unlock: async (id) => { unlocks.push(id); return { ok: true }; },
      remove: async () => ({ ok: true }),
    };
    const a = make(vault);
    await a.view.deleteVault('V1');
    assert.deepEqual(unlocks, ['V1']);
    assert.deepEqual(a.calls, ['changed']);
    assert.equal(a.dialogs.at(-1).title, 'drive.vault.del.title(name=Alte Unterlagen)');
    const b = make({ deleteInfo: async () => ({ ...INFO, how: 'unlock' }), unlock: async () => ({ ok: false, code: 'hello_cancelled' }) });
    await b.view.deleteVault('V1');
    assert.equal(b.dialogs.length, 0);
    assert.deepEqual(b.toasts, []);
  });

  it('with the recovery key: its field, „LÖSCHEN“; a wrong key named; 409 local_only → „Noch nicht möglich“', async () => {
    const answers = [{ ok: false, code: 'forbidden', reason: 'recovery_auth' }, { ok: false, code: 'local_only', blocked: [{ name: null, deviceName: 'Pixel 8' }] }];
    const sent = [];
    const { view, dialogs } = make({ deleteInfo: async () => ({ ...INFO, how: 'recovery', name: null }), remove: async (id, o) => { sent.push(o); return answers.shift(); } });
    await view.deleteVault('V1');
    const dlg = dialogs.at(-1);
    assert.equal(dlg.title, 'drive.vault.del.titleLocked');
    const key = dlg.find(byClass('dv-rk-in'));
    const input = dlg.find(byClass('dv-vdel-in'));
    const go = dlg.find(byClass('dv-vdel-go'));
    input.value = 'drive.vault.del.word';
    await input.fire('input');
    assert.equal(go.disabled, true, 'the key is missing');
    key.value = RK;
    await key.fire('input');
    assert.equal(go.disabled, false);
    await go.fire('click');
    assert.deepEqual(sent, [{ via: 'recovery', recoveryKey: RK }]);
    assert.match(dlg.text(), /drive\.err\.recoveryKey/);
    assert.equal(dlg.closed, undefined);
    await go.fire('click');
    assert.equal(dlg.closed, null);
    const blocked = dialogs.at(-1);
    assert.equal(blocked.title, 'drive.vault.del.blockedTitle');
    assert.match(blocked.text(), /drive\.vault\.del\.lockedFolder/);
    assert.match(blocked.text(), /drive\.vault\.del\.onDevice\(device=Pixel 8\)/);
  });

  it('blocked already in the summary, not allowed, or an error: no confirmation', async () => {
    const a = make({ deleteInfo: async () => ({ ...INFO, blocked: [{ name: 'Steuer 2019', deviceName: 'Pixel 8' }] }) });
    await a.view.deleteVault('V1');
    assert.equal(a.dialogs.at(-1).title, 'drive.vault.del.blockedTitle');
    assert.match(a.dialogs.at(-1).text(), /Steuer 2019/);
    const b = make({ deleteInfo: async () => ({ ...INFO, how: null }) });
    await b.view.deleteVault('V1');
    assert.equal(b.dialogs.at(-1).title, 'drive.vault.del.titleLocked');
    assert.match(b.dialogs.at(-1).text(), /drive\.vault\.del\.notAllowed/);
    const c = make({ deleteInfo: async () => ({ ok: false, code: 'unsupported' }) });
    await c.view.deleteVault('V1');
    assert.equal(c.dialogs.length, 0);
    assert.deepEqual(c.toasts, [['err:unsupported', 'error']]);
  });
});
