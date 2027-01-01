'use strict';

// View logic of "Ordner sichern" on the page Drive (src/renderer/drive-sync-state.js, no DOM):
// the state of a folder and of the whole in words, the time of the last run, the Windows
// folders and "Weitere Ordner", the question after a mass delete, the size / bandwidth
// options, the add dialog's check and the error texts; that the page loads the scripts in
// order, never uses innerHTML, and that every drive.sync.* key exists in de and en.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const SS = require('../src/renderer/drive-sync-state');

const ROOT = path.join(__dirname, '..');
const t = (key, p) => (p ? `${key}(${Object.entries(p).map(([k, v]) => `${k}=${v}`).join(',')})` : key);
const NOW = new Date(2026, 9, 27, 9, 30).getTime();
const ctx = { t, locale: 'de', now: NOW };

const folder = (o = {}) => ({
  id: 'abcdef0123456789', path: 'C:\\Users\\Marc\\Documents', name: 'Documents', mode: 'backup',
  target: { nodeId: 101, areaId: 'mine:2', label: 'Meine Dateien › Geräte › Desktop-PC › Documents' },
  paused: false, state: 'idle', reason: null, total: 0, done: 0, current: null, failed: 0, failure: null, confirm: null,
  files: 120, bytes: 5 * 1024 * 1024, skipped: 0, pendingDeletes: 0, conflicts: 0, watching: true, lastSyncAt: NOW - 120000, ...o,
});

describe('folders in words', () => {
  it('idle, running with progress, paused, waiting, errors, asking', () => {
    let v = SS.folderView(folder(), ctx);
    assert.equal(v.cls, 'ok');
    assert.equal(v.text, 'drive.sync.state.idleSince(when=drive.sync.ago.min(n=2))');
    assert.equal(v.modeText, 'drive.sync.mode.backup');
    assert.deepEqual(v.detail, ['drive.sync.files.other(count=120) · 5,0 MB']);

    v = SS.folderView(folder({ state: 'syncing', total: 10, done: 3, current: { name: 'Brief.pdf', sent: 50, total: 100 } }), ctx);
    assert.equal(v.cls, 'run');
    assert.equal(v.text, 'drive.sync.state.running(done=3,total=10)');
    assert.equal(v.pct, 35);
    assert.equal(v.detail[0], 'Brief.pdf');
    assert.equal(SS.folderView(folder({ state: 'syncing', total: 0 }), ctx).text, 'drive.sync.state.checking');

    assert.equal(SS.folderView(folder({ state: 'paused', reason: 'all' }), ctx).text, 'drive.sync.state.pausedAll');
    v = SS.folderView(folder({ state: 'waiting', reason: 'not_home' }), ctx);
    assert.equal(v.cls, 'warn');
    assert.equal(v.text, 'drive.sync.state.waiting(reason=drive.sync.reason.not_home)');
    assert.ok(v.detail.includes('drive.sync.last(when=drive.sync.ago.min(n=2))'));
    v = SS.folderView(folder({ state: 'error', reason: 'some_failed', failed: 2, failure: { name: 'x.iso', code: 'quota' } }), ctx);
    assert.equal(v.text, 'drive.sync.state.failed.other(count=2)');
    assert.ok(v.detail.includes('drive.sync.failure(name=x.iso,code=drive.sync.reason.quota)'));
    assert.equal(SS.fileText('file_access', ctx.t), 'drive.sync.reason.file_access');
    assert.equal(SS.fileText('timeout', ctx.t), 'drive.sync.reason.offline');
    assert.equal(SS.fileText('weird', ctx.t), 'drive.sync.reason.file(code=weird)');
    assert.equal(SS.folderView(folder({ state: 'error', reason: 'weird' }), ctx).text, 'drive.sync.state.error(reason=drive.sync.reason.generic(code=weird))');
    assert.equal(SS.folderView(folder({ state: 'confirm' }), ctx).cls, 'ask');
    assert.equal(SS.folderView(folder({ state: 'confirm', confirm: { count: 12, total: 40 } }), ctx).text, 'drive.sync.state.confirm');
    assert.equal(SS.folderView(folder({ state: 'confirm', confirm: { count: 1, total: 14 } }), ctx).text, 'drive.sync.state.confirmFew');
    // in step until one side gave it a name the other does not take
    assert.equal(SS.folderView(folder({}), ctx).apart, null);
    assert.ok(SS.folderView(folder({ waits: 3 }), ctx).detail.includes('drive.sync.waits.other(count=3)'));
    assert.equal(SS.folderView(folder({ apart: { count: 1, items: [{ pc: 'a.txt', drive: 'a?.txt' }] } }), ctx).apart, 'drive.sync.apart(list=drive.sync.apartItem(pc=a.txt,drive=a?.txt),n=0)');
    assert.match(SS.folderView(folder({ apart: { count: 7, items: [{ pc: 'a', drive: 'b' }] } }), ctx).apart, /^drive\.sync\.apartMore\(.*n=6\)$/);
    // the names that do not go to the other side
    const left = (o) => SS.folderView(folder({ skipped: 7, lastSyncAt: null, ...o }), ctx).detail.at(-1);
    assert.equal(left({ skippedNames: { count: 0, names: [] } }), 'drive.sync.skipped.other(count=7)');
    assert.equal(left({ skippedNames: { count: 1, names: ['a:b'] } }), 'drive.sync.skipped.other(count=7) (drive.sync.skippedNames(names=drive.sync.quoted(name=a:b),n=0))');
    assert.match(left({ skippedNames: { count: 7, names: ['a', 'b', 'c', 'd', 'e'] } }), /skippedNamesMore\(.*,n=2\)/);
    v = SS.folderView(folder({ pendingDeletes: 1, conflicts: 3, skipped: 2, lastSyncAt: null }), ctx);
    assert.equal(v.text, 'drive.sync.state.idle');
    assert.deepEqual(v.detail.slice(1), ['drive.sync.pendingDeletes.one(count=1)', 'drive.sync.conflicts.other(count=3)', 'drive.sync.skipped.other(count=2)']);
  });

  it('times: just now, minutes, hours, a date', () => {
    assert.equal(SS.ago(NOW - 10000, NOW, 'de', t), 'drive.sync.ago.now');
    assert.equal(SS.ago(NOW - 3 * 3600000, NOW, 'de', t), 'drive.sync.ago.hour(n=3)');
    assert.equal(SS.ago(new Date(2026, 9, 18, 8).getTime(), NOW, 'de', t), 'drive.sync.ago.date(date=18.10.2026)');
    assert.equal(SS.ago(null, NOW, 'de', t), '');
  });

  it('the pill: none, running, asking, waiting, error, paused, all up to date', () => {
    const st = (folders, o = {}) => ({ ok: true, paused: false, lastSyncAt: NOW - 60000, folders, known: [], ...o });
    assert.equal(SS.summary(st([]), ctx).cls, 'none');
    assert.deepEqual(SS.summary(st([folder({ state: 'syncing', total: 4, done: 1 }), folder({ state: 'syncing', total: 6, done: 6 })]), ctx), { cls: 'run', text: 'drive.sync.sum.running(done=7,total=10)' });
    assert.equal(SS.summary(st([folder({ state: 'confirm' }), folder({ state: 'syncing' })]), ctx).cls, 'ask');
    assert.equal(SS.summary(st([folder({ state: 'waiting', reason: 'offline' })]), ctx).text, 'drive.sync.sum.waiting(reason=drive.sync.reason.offline)');
    assert.equal(SS.summary(st([folder({ state: 'error' }), folder({ state: 'waiting' })]), ctx).cls, 'err');
    assert.equal(SS.summary(st([folder()], { paused: true }), ctx).cls, 'pause');
    assert.equal(SS.summary(st([folder({ state: 'paused' })]), ctx).cls, 'pause');
    assert.deepEqual(SS.summary(st([folder()]), ctx), { cls: 'ok', text: 'drive.sync.sum.okSince(when=drive.sync.ago.min(n=1))' });
  });

  it('Windows folders, more folders, mass deletes', () => {
    const a = folder({ id: 'a1a1a1a1a1a1a1a1' });
    const b = folder({ id: 'b2b2b2b2b2b2b2b2', path: 'D:\\Projekte', mode: 'sync', state: 'confirm', confirm: { count: 600, total: 900 } });
    const st = {
      folders: [a, b],
      known: [
        { key: 'music', path: 'C:\\Users\\Marc\\Music', folderId: null },
        { key: 'documents', path: 'C:\\Users\\Marc\\Documents', folderId: a.id },
        { key: 'other', path: 'C:\\X', folderId: null },
      ],
    };
    const rows = SS.knownRows(st, t);
    assert.deepEqual(rows.map((r) => [r.key, r.label, !!r.folder]), [['documents', 'drive.sync.known.documents', true], ['music', 'drive.sync.known.music', false]]);
    assert.deepEqual(SS.otherFolders(st).map((f) => f.id), [b.id]);
    assert.deepEqual(SS.confirms(st), [{ id: b.id, name: 'Documents', count: 600, total: 900, mode: 'sync', from: 'pc', also: 0, sum: '' }]);
    const fromDrive = { folders: [{ ...b, confirm: { count: 30, total: 40, from: 'drive' } }] };
    assert.equal(SS.confirms(fromDrive)[0].from, 'drive');
    // deleted on both sides: both are named, the answer is for both
    const ask = (confirm, mode = 'sync') => SS.askText(SS.confirms({ folders: [{ ...b, mode, confirm }] })[0], ctx.t);
    assert.deepEqual(ask({ count: 11, total: 14, from: 'drive', also: 3 }), { title: 'drive.sync.ask.titleBoth(name=Documents,pc=3,drive=11,total=14)', text: 'drive.sync.ask.textBoth', both: true });
    assert.deepEqual(ask({ count: 12, total: 14, from: 'pc', also: 1 }).title, 'drive.sync.ask.titleBoth(name=Documents,pc=12,drive=1,total=14)');
    assert.deepEqual(ask({ count: 1, total: 14, from: 'pc' }, 'backup'), { title: 'drive.sync.ask.titleOne(name=Documents,count=1,total=14)', text: 'drive.sync.ask.textBackupOne', both: false });
    assert.deepEqual(ask({ count: 20, total: 30, from: 'drive' }), { title: 'drive.sync.ask.titleDrive(name=Documents,count=20,total=30)', text: 'drive.sync.ask.textDrive', both: false });
    // which files it is about goes back with the answer
    assert.equal(SS.confirms({ folders: [{ ...b, confirm: { count: 11, total: 14, from: 'drive', sum: 'ab12' } }] })[0].sum, 'ab12');
    // after every change of the questions no answer counts for a moment
    let at = 1000;
    const lock = SS.askLock(() => at);
    assert.equal(lock.seen('a\nb'), 700);
    at += 300;
    assert.equal(lock.seen('a\nb'), 400);
    assert.equal(lock.locked(), true);
    at += 400;
    assert.deepEqual([lock.seen('a\nb'), lock.locked()], [0, false]);
    assert.deepEqual([lock.seen('b'), lock.locked()], [700, true]);
  });

  it('options, labels, the add check and error texts', () => {
    assert.deepEqual(SS.options([0, 512, 1024], 700), [512, 700, 1024, 0]);
    assert.deepEqual(SS.options(SS.SIZES, SS.GB * 10), SS.SIZES.filter((x) => x).concat([0]));
    assert.equal(SS.rateLabel(0, 'de', t), 'drive.sync.unlimited');
    assert.equal(SS.rateLabel(512, 'de', t), '512 KB/s');
    assert.equal(SS.rateLabel(2048, 'de', t), '2 MB/s');
    assert.equal(SS.rateLabel(5120 + 512, 'en', t), '5.5 MB/s');
    assert.equal(SS.sizeLabel(0, 'de', t), 'drive.sync.noLimit');
    assert.equal(SS.sizeLabel(SS.GB * 10, 'de', t), '10,0 GB');
    assert.deepEqual(SS.addCheck({}), { ok: false, code: 'path' });
    assert.deepEqual(SS.addCheck({ path: 'C:\\X', mode: 'backup' }), { ok: true, code: null });
    assert.deepEqual(SS.addCheck({ path: 'C:\\X', mode: 'sync' }), { ok: false, code: 'target' });
    assert.deepEqual(SS.addCheck({ path: 'C:\\X', mode: 'sync', targetId: 10 }), { ok: true, code: null });
    assert.equal(SS.errorText({ code: 'overlap' }, t), 'drive.sync.err.overlap');
    assert.equal(SS.errorText({ code: 'network' }, t), 'drive.sync.err.offline');
    assert.equal(SS.errorText({ code: 'boom' }, t), 'drive.sync.err.generic(code=boom)');
  });
});

describe('the page', () => {
  const read = (...p) => fs.readFileSync(path.join(ROOT, ...p), 'utf8');

  it('loads the scripts in order', () => {
    const html = read('src', 'renderer', 'index.html');
    const a = html.indexOf('src="drive-state.js"');
    const b = html.indexOf('src="drive-sync-state.js"');
    const c = html.indexOf('src="drive-sync-view.js"');
    const d = html.indexOf('src="drive-view.js"');
    assert.ok(a > 0 && b > a && c > b && d > c);
  });

  it('folders that wait for "Weiter sichern": a new access, or another area; whose it is, in words', () => {
    const st = { folders: [
      { id: 'a', name: 'A', canContinue: true, why: 'installation', moved: null },
      { id: 'b', name: 'B', canContinue: true, why: null, moved: { areaId: 'family:1', area: 'Familie' } },
      { id: 'c', name: 'C', canContinue: false },
    ] };
    assert.deepEqual(SS.unsure(st).map((f) => [f.id, f.why, f.area, f.areaId]), [['a', 'installation', '', null], ['b', '', 'Familie', 'family:1']]);
    const key = (k, p) => (p && p.reason ? p.reason : p && p.person ? `${k}:${p.person}` : k);
    assert.equal(SS.reasonText('other_person', key, 'Alex'), 'drive.sync.reason.other_person:Alex');
    assert.equal(SS.reasonText('other_person', key), 'drive.sync.reason.other_person_unknown');
  });

  it('never uses innerHTML / insertAdjacentHTML / eval', () => {
    for (const f of ['drive-sync-view.js', 'drive-sync-state.js']) {
      assert.doesNotMatch(read('src', 'renderer', f), /\.(?:innerHTML|outerHTML)\s*=|insertAdjacentHTML\(|document\.write\(|\beval\(|new Function\(/, f);
    }
  });

  it('every drive.sync.* key exists in de and en (also those built at runtime)', () => {
    const flat = (o, pre = '', out = {}) => { for (const [k, v] of Object.entries(o)) { const key = pre ? `${pre}.${k}` : k; if (v && typeof v === 'object') flat(v, key, out); else out[key] = v; } return out; };
    const de = flat(JSON.parse(read('src', 'i18n', 'de.json')));
    const en = flat(JSON.parse(read('src', 'i18n', 'en.json')));
    const src = ['drive-sync-view.js', 'drive-sync-state.js', 'drive-view.js'].map((f) => read('src', 'renderer', f)).join('\n') + read('src', 'main', 'main.js');
    const keys = new Set();
    for (const m of src.matchAll(/['"`](drive\.sync\.[A-Za-z0-9_.]+)['"`]/g)) if (!m[1].endsWith('.')) keys.add(m[1]);
    for (const m of SS.MODES) { keys.add(`drive.sync.mode.${m}`); keys.add(`drive.sync.mode.${m}Desc`); }
    for (const k of SS.KNOWN) keys.add(`drive.sync.known.${k}`);
    for (const r of ['all', 'disk_full', 'folder', 'offline', 'unavailable', 'not_home', 'no_vpn', 'other_server', 'folder_missing', 'target_gone', 'no_seat', 'not_licensed', 'forbidden', 'quota', 'some_failed', 'mass_delete', 'guard_locked', 'suspect', 'generic',
      'other_person', 'other_person_unknown', 'unsure', 'moved_area']) keys.add(`drive.sync.reason.${r}`);
    for (const r of ['title', 'other_server', 'other_person', 'other_person_unknown', 'unsure', 'moved_area']) keys.add(`drive.sync.stopped.${r}`);
    for (const k of ['drive.sync.again.text', 'drive.sync.again.textServer', 'drive.sync.again.textNumber', 'drive.sync.again.title', 'drive.sync.moved.title', 'drive.sync.moved.text']) keys.add(k);
    for (const k of ['ask', 'askDrive', 'askTitle', 'question', 'installation', 'number', 'names', 'unknown', 'dropped', 'quit', 'hint', 'view', 'ok', 'failed', 'failedText', 'send', 'drop', 'later', 'title', 'chats', 'chatsOne', 'notes', 'notesOne', 'drive', 'driveOne', 'wait.notes', 'wait.notesOne', 'wait.drive', 'wait.driveOne']) keys.add(`ui.unsent.${k}`);
    for (const e of ['overlap', 'folder_missing', 'not_a_folder', 'drive_root', 'too_many', 'target_taken', 'forbidden', 'no_home', 'no_network', 'invalid', 'offline', 'not_found', 'generic']) keys.add(`drive.sync.err.${e}`);
    const plurals = ['drive.sync.state.failed', 'drive.sync.files', 'drive.sync.pendingDeletes', 'drive.sync.pendingDeletesAt', 'drive.sync.held', 'drive.sync.conflicts', 'drive.sync.skipped', 'drive.sync.waits'];
    for (const p of plurals) { keys.delete(p); keys.add(`${p}.one`); keys.add(`${p}.other`); }
    assert.ok(keys.size > 80, `only ${keys.size} keys found`);
    for (const k of keys) {
      assert.ok(k in de, `de: ${k}`);
      assert.ok(k in en, `en: ${k}`);
    }
  });
});

describe('Drive 1.5 / 1.6 in "Ordner sichern"', () => {
  it('Drive deletes at a date, held-back files, stopped by Drive, unusual changes', () => {
    const until = new Date(2026, 10, 26, 10, 0).getTime();
    let v = SS.folderView(folder({ state: 'idle', pendingDeletes: 2, pendingUntil: until, held: 1 }), ctx);
    assert.ok(v.detail.includes('drive.sync.pendingDeletesAt.other(date=26.11.2026,count=2)'), v.detail.join(' | '));
    assert.ok(v.detail.includes('drive.sync.held.one(count=1)'));
    v = SS.folderView(folder({ state: 'idle', pendingDeletes: 1, pendingUntil: null }), ctx);
    assert.ok(v.detail.includes('drive.sync.pendingDeletes.one(count=1)'));
    v = SS.folderView(folder({ state: 'locked', reason: 'guard_locked' }), ctx);
    assert.deepEqual([v.cls, v.text], ['err', 'drive.sync.state.locked']);
    v = SS.folderView(folder({ state: 'confirm', reason: 'suspect', suspect: { count: 9, sample: ['a'], why: 'entropy' } }), ctx);
    assert.deepEqual([v.cls, v.text], ['ask', 'drive.sync.state.suspect']);
    const st = { ok: true, state: 'confirm', folders: [
      folder({ id: 'aaaaaaaaaaaaaaaa', state: 'confirm', reason: 'suspect', suspect: { count: 9, sample: ['a', 'b'], why: 'extension' } }),
      folder({ id: 'bbbbbbbbbbbbbbbb', state: 'confirm', reason: 'mass_delete', confirm: { count: 20, total: 40, from: 'pc' } }),
    ] };
    assert.deepEqual(SS.suspects(st).map((x) => [x.id, x.count, x.why, x.sample]), [['aaaaaaaaaaaaaaaa', 9, 'extension', ['a', 'b']]]);
    assert.deepEqual(SS.confirms(st).map((x) => x.id), ['bbbbbbbbbbbbbbbb']);
    assert.deepEqual(SS.summary({ ok: true, state: 'locked', guard: { locked: true }, folders: [folder({ state: 'locked' })] }, ctx), { cls: 'err', text: 'drive.sync.sum.locked' });
  });
});

describe('Drive is on an older state', () => {
  const ask = (older, o = {}) => SS.olders({ folders: [folder({ id: 'f1', name: 'Projekte', mode: 'sync', state: 'confirm', reason: 'older', older: { up: 0, down: 0, both: 0, total: 40, ...older }, ...o })] }, t);

  it('says only what applies, and is no question about deletes', () => {
    const [q] = ask({ up: 12, down: 1, both: 2 });
    assert.equal(q.title, 'drive.sync.older.title(name=Projekte)');
    assert.deepEqual(q.text.split(' '), ['drive.sync.older.text', 'drive.sync.older.up.other(count=12)', 'drive.sync.older.both.other(count=2)', 'drive.sync.older.down.one(count=1)', 'drive.sync.older.renamed', 'drive.sync.older.safe']);
    assert.equal(q.go, 'drive.sync.older.go');
    // without files on both sides nothing can have been renamed
    assert.ok(!ask({ up: 12 })[0].text.includes('renamed') && !ask({ down: 12 })[0].text.includes('renamed'));
    const [b] = ask({ up: 12, both: 1 }, { mode: 'backup' });
    assert.deepEqual([b.go, b.text.split(' ').slice(2)], ['drive.sync.older.goBackup', ['drive.sync.older.bothBackup.one(count=1)', 'drive.sync.older.renamed', 'drive.sync.older.safe']]);
    const st = { folders: [folder({ state: 'confirm', reason: 'older', older: { up: 1 }, confirm: { count: 3 } })] };
    assert.deepEqual([SS.confirms(st), SS.suspects(st), SS.olders(st, t).length], [[], [], 1]);
    assert.equal(SS.folderView(st.folders[0], ctx).text, 'drive.sync.state.older');
    assert.deepEqual(SS.olders({ folders: [folder()] }, t), []);
  });
});
