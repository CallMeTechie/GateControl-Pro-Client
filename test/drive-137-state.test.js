'use strict';

// Drive plugin 1.37 'vaultPurge' on the page "Drive" (no DOM): every delete of a node of a vault is „Endgültig löschen“
// with a warning — no trash text, no undo; the job of several says so ("Lösche … endgültig", "… endgültig gelöscht",
// no "Rückgängig"); the time travel of a vault folder warns; „Platzhalter entfernen“ deletes for good; „Tresor löschen“
// knows the way 'member' and 'manage' while devices are approved. Without the feature everything stays as it was.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const DS = require('../src/renderer/drive-state');
const BS = require('../src/renderer/drive-bulk-state');
const VS = require('../src/renderer/drive-vault-state');

const ROOT = path.join(__dirname, '..');
const t = (key, p) => (p ? `${key}(${Object.entries(p).map(([k, v]) => `${k}=${v}`).join(',')})` : key);
const ME = { features: ['vault', 'bulk', 'vaultDelete', 'vaultPurge'] };
const OLD = { features: ['vault', 'bulk', 'vaultDelete'] };
const file = { id: 7, name: 'Pass.pdf', isDir: false, encrypted: true, vaultId: 'Vt9bJm0n2QwErTyUiOpAsD' };
const dir = { id: 8, name: 'Steuer', isDir: true, encrypted: true, vaultId: 'Vt9bJm0n2QwErTyUiOpAsD' };

describe('Drive 1.37: deleting in a vault', () => {
  it('purgeOf: only nodes of a vault, only with vaultPurge', () => {
    assert.equal(DS.purgeOf(file, ME), true);
    assert.equal(DS.purgeOf(file, OLD), false);
    assert.equal(DS.purgeOf({ id: 3, name: 'a.txt' }, ME), false);
    assert.equal(DS.purgeOf(null, ME), false);
  });

  it('purgeView: a file, a folder, several — "Endgültig löschen" with the warning', () => {
    const one = DS.purgeView([file], { t });
    assert.equal(one.title, 'drive.purge.title(name=Pass.pdf)');
    assert.equal(one.text, 'drive.purge.textFile');
    assert.equal(one.warn, 'drive.purge.warn');
    assert.equal(one.go, 'drive.purge.go');
    assert.equal(DS.purgeView(dir, { t }).text, 'drive.purge.textFolder');
    const many = DS.purgeView([file, dir], { t });
    assert.equal(many.title, 'drive.purge.titleMany.other(count=2)');
    assert.equal(many.text, 'drive.purge.textMany');
  });

  it('the refusal of a vault\'s own folder points to „Tresor löschen …“', () => {
    assert.equal(DS.errorText({ code: 'forbidden', reason: 'vault_delete' }, t), 'drive.err.vaultDelete');
    assert.equal(DS.errorText({ code: 'forbidden' }, t), 'drive.err.forbidden');
  });

  it('the job: "Lösche … endgültig", "… endgültig gelöscht", never "Rückgängig"', () => {
    const now = 1000;
    const row = { kind: 'trash', state: 'done', count: 2, name: 'Pass.pdf', forGood: true, undoable: true, undoUntil: now + 5000, results: { done: 2 } };
    assert.equal(BS.opTitle({ ...row, count: 2, name: null }, t), 'drive.bulk.op.purge.other(target=…,count=2)');
    assert.equal(BS.opTitle({ ...row, count: 1 }, t), 'drive.bulk.op.purgeOne(name=Pass.pdf,target=…)');
    const s = BS.snackView(row, { t, now });
    assert.equal(s.text, 'drive.bulk.snack.purge.other(count=2)');
    assert.equal(s.undo, false);
    assert.equal(BS.opView(row, { t, now }).undo, false);
    // without forGood (older Drive, outside a vault): as before
    const before = { ...row, forGood: false };
    assert.equal(BS.snackView(before, { t, now }).text, 'drive.bulk.snack.trash.other(count=2)');
    assert.equal(BS.snackView(before, { t, now }).undo, true);
  });

  it('the time travel of a vault folder: "endgültig gelöscht", the warning instead of "nichts geht verloren"', () => {
    const v = DS.timeTravelView({ trash: 3, restore: 1, forGood: true, sample: [{ op: 'trash', name: 'neu.pdf' }] }, { t });
    assert.equal(v.forGood, true);
    assert.deepEqual(v.lines, ['drive.tt.restore.one(count=1)', 'drive.tt.purge.other(count=3)']);
    assert.equal(v.sample[0].op, 'drive.tt.op.purge');
    assert.equal(v.safe, 'drive.tt.purgeWarn');
    assert.equal(DS.timeTravelResultText({ trashed: 3 }, t, { forGood: true }), 'drive.tt.done(what=drive.tt.purged.other(count=3))');
    const old = DS.timeTravelView({ trash: 3 }, { t });
    assert.equal(old.forGood, false);
    assert.equal(old.safe, 'drive.tt.safe');
    assert.deepEqual(old.lines, ['drive.tt.trash.other(count=3)']);
  });

  it("„Tresor löschen“: 'member' and 'manage' while devices are approved — „LÖSCHEN“ with the reason", () => {
    const summary = { scope: 'family', people: 3, files: 4, keyless: false, ways: ['member', 'recovery', 'manage'] };
    const m = VS.deleteView({ summary, how: 'member', name: null }, { t, scopeLabel: 'Familie' });
    assert.equal(m.title, 'drive.vault.del.titleLocked');
    assert.equal(m.word, 'drive.vault.del.word');
    assert.equal(m.recovery, false);
    assert.equal(m.text, 'drive.vault.del.textShared');
    assert.equal(m.why, 'drive.vault.del.memberText');
    assert.equal(m.offline, 'drive.vault.del.offline');
    const g = VS.deleteView({ summary, how: 'manage', name: null }, { t });
    assert.equal(g.text, 'drive.vault.del.textShared', 'not "no device any more" while devices are approved');
    assert.equal(g.why, 'drive.vault.del.manageText');
    const k = VS.deleteView({ summary: { ...summary, keyless: true }, how: 'manage' }, { t });
    assert.equal(k.text, 'drive.vault.del.textKeyless');
    assert.equal(k.why, null);
    assert.equal(VS.deleteView({ summary, how: 'device', name: 'Ausweise' }, { t }).why, null);
  });

  it('every text in both languages; nothing of them promises a trash or an undo', () => {
    const de = JSON.parse(fs.readFileSync(path.join(ROOT, 'src', 'i18n', 'de.json'), 'utf8'));
    const en = JSON.parse(fs.readFileSync(path.join(ROOT, 'src', 'i18n', 'en.json'), 'utf8'));
    const get = (o, k) => k.split('.').reduce((x, p) => (x && typeof x === 'object' ? x[p] : undefined), o);
    const keys = ['drive.purge.menu', 'drive.purge.title', 'drive.purge.titleMany.one', 'drive.purge.titleMany.other', 'drive.purge.textFile',
      'drive.purge.textFolder', 'drive.purge.textMany', 'drive.purge.warn', 'drive.purge.go', 'drive.bulk.snack.purge.one', 'drive.bulk.snack.purge.other',
      'drive.bulk.op.purgeOne', 'drive.bulk.op.purge.one', 'drive.bulk.op.purge.other', 'drive.done.purge', 'drive.err.vaultDelete',
      'drive.tt.purge.one', 'drive.tt.purge.other', 'drive.tt.op.purge', 'drive.tt.purged.one', 'drive.tt.purged.other', 'drive.tt.purgeWarn',
      'drive.local.forgetTextPurge', 'drive.vault.del.memberText', 'drive.vault.del.manageText'];
    for (const k of keys) {
      assert.equal(typeof get(de, k), 'string', `de ${k}`);
      assert.equal(typeof get(en, k), 'string', `en ${k}`);
    }
    assert.equal(get(de, 'drive.purge.menu'), 'Endgültig löschen');
    assert.equal(get(de, 'drive.purge.go'), 'Endgültig löschen');
    const texts = keys.filter((k) => !/warn|purgeWarn/.test(k)).map((k) => get(de, k) + get(en, k)).join(' ');
    assert.doesNotMatch(texts, /in den Papierkorb|to the trash|into the trash|30 Tage|30 days|wiederherstellbar|restorable/i);
    assert.match(get(de, 'drive.purge.warn'), /keinen Papierkorb und kein Rückgängig/);
    assert.match(get(de, 'drive.local.forgetTextPurge'), /endgültig gelöscht/);
  });

  it('the page wires every way: menu, selection bar, right click, Entf, time travel, „Platzhalter entfernen“', () => {
    const view = fs.readFileSync(path.join(ROOT, 'src', 'renderer', 'drive-view.js'), 'utf8');
    const bulk = fs.readFileSync(path.join(ROOT, 'src', 'renderer', 'drive-bulk-view.js'), 'utf8');
    // ⋯ of a node and the right click of one: "Endgültig löschen" → purgeDialog
    assert.match(view, /item\('trash', t\(DS\.purgeOf\(n, S\.me\) \? 'drive\.purge\.menu' : 'drive\.remove'\)/);
    assert.match(view, /if \(DS\.purgeOf\(n, S\.me\)\) \{ purgeDialog\(\[n\]\); return; \}/);
    // selection bar and the menu of a selection; Entf goes through doTrash
    assert.match(view, /btn\('trash', 'trash', t\(selPurge\(selItems\(\)\) \? 'drive\.purge\.menu' : 'drive\.bulk\.trash'\)/);
    assert.match(view, /label: t\(selPurge\(items\) \? 'drive\.purge\.menu' : 'drive\.bulk\.trashMenu'\)/);
    assert.match(view, /if \(act === 'trash'\) \{ const a = selActions\(items\); if \(a\.trash\.on\) doTrash\(items\)/);
    assert.match(view, /purge: selPurge\(items\)/);
    // the job asks first and tells the core it goes for good
    assert.match(bulk, /const forGood = op === 'trash' && \(!!p\.purge \|\| Number\(check\.forGood\) > 0\);/);
    assert.match(bulk, /if \(forGood && !\(await confirmPurge\(go\)\)\) return null;/);
    assert.match(bulk, /forGood: true/);
    // the time travel: no "Rückgängig" once something went for good
    assert.match(view, /const canUndo = !undo && Number\.isFinite\(r\.before\) && !\(forGood && r\.trashed\);/);
    assert.match(view, /'drive\.local\.forgetTextPurge'/);
  });
});
