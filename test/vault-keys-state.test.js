'use strict';

// Signing keys from files on the Vault page (renderer/vault-state.js): the check list's chips, lines and counts, when
// „Importieren“ is active, the drop on the list (backup codes or keys), the detail's key file, validity and save
// label, the keystore's own custom field order and the list's second line. Rows as core VaultService.keysRows()
// sends them (no secret).

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const VS = require('../src/renderer/vault-state.js');
const de = require('../src/i18n/de.json');
const en = require('../src/i18n/en.json');

/** A t() of the app's locales ({{ name }} filled). */
function tOf(dict) {
  return (key, params = {}) => {
    const v = key.split('.').reduce((o, k) => (o && typeof o === 'object' ? o[k] : undefined), dict);
    if (typeof v !== 'string') return key;
    return v.replace(/\{\{\s*(\w+)\s*\}\}/g, (_, k) => (params[k] === undefined ? '' : String(params[k])));
  };
}
const t = tOf(de);
const tEn = tOf(en);
const NOW = Date.UTC(2026, 11, 23, 12);

const file = (name, size = 2048) => ({ id: `f${name}`.padEnd(18, 'x'), name, size });
const jks = (extra = {}) => ({
  id: 'r1'.padEnd(18, 'x'), kind: 'keystore', title: 'upload-keystore.jks', files: [file('upload-keystore.jks', 2765)], format: 'jks', algo: 'RSA 2048',
  state: 'ready', code: '', errors: {}, needs: { password: true, keyPassword: false }, aliases: ['upload'], alias: 'upload',
  info: { fingerprint: '4F:1C:A0:7E:2B:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:D4:5D:9B:22', validFrom: '2026-12-01', validTo: '2051-11-30', subject: 'CN=Beispiel, O=Beispiel' },
  pairedBy: null, ...extra,
});
const ssh = (extra = {}) => ({
  id: 'r2'.padEnd(18, 'x'), kind: 'ssh', title: 'id_ed25519', files: [file('id_ed25519', 464), file('id_ed25519.pub', 96)], format: 'openssh', algo: 'Ed25519',
  state: 'passphrase', code: '', errors: {}, needs: { passphrase: true }, aliases: [], alias: '', info: { fingerprint: 'SHA256:7bK2abcdefghijklmnopqrstuvwxyzABCDEFmQ0c', validFrom: '', validTo: '', subject: '' },
  pairedBy: 'key', ...extra,
});
const skipped = (code, name = 'release.jks', size = 1200) => ({ id: `s${code}`.padEnd(18, 'x'), kind: 'skip', title: name, files: [file(name, size)], format: '', algo: '', state: 'skipped', code, errors: {}, needs: {}, aliases: [], alias: '', info: null, pairedBy: null });

describe('signing keys: the check list', () => {
  it('chips: ready, waiting, public only, duplicate, too large, skipped, taken out', () => {
    assert.deepEqual(VS.keyRowChip(t, jks()), { cls: 'c-ok', text: 'Bereit' });
    assert.deepEqual(VS.keyRowChip(t, ssh()), { cls: 'c-warn', text: 'Passphrase nötig' });
    assert.deepEqual(VS.keyRowChip(t, jks({ state: 'locked' })), { cls: 'c-warn', text: 'Passwort nötig' });
    assert.deepEqual(VS.keyRowChip(t, jks({ state: 'key_password' })), { cls: 'c-warn', text: 'Key-Passwort nötig' });
    assert.deepEqual(VS.keyRowChip(t, ssh({ state: 'public', files: [file('deploy.pub')] })), { cls: '', text: 'Nur öffentlich' });
    assert.deepEqual(VS.keyRowChip(t, jks({ state: 'duplicate' })), { cls: '', text: 'Duplikat' });
    assert.deepEqual(VS.keyRowChip(t, skipped('too_large')), { cls: 'c-err', text: 'Zu groß' });
    assert.deepEqual(VS.keyRowChip(t, skipped('damaged')), { cls: 'c-err', text: 'Übersprungen' });
    assert.deepEqual(VS.keyRowChip(t, jks(), true), { cls: '', text: 'Nicht importieren' });
    assert.deepEqual([VS.keyRowIcon(jks()).icon, VS.keyRowIcon(ssh()).icon, VS.keyRowIcon(skipped('no_key')).tone, VS.keyRowIcon(jks(), true).tone], ['key', 'lock', 1, 'n']);
  });

  it('lines: what was recognised, the pair, why a file is left out', () => {
    assert.equal(VS.keyRowTitle(ssh()), 'id_ed25519 + id_ed25519.pub');
    assert.equal(VS.keyRowSub(t, jks(), 'de'), 'Java-Keystore · Alias upload · SHA-256 4F:1C:…:9B:22 · gültig bis 30.11.2051');
    assert.equal(VS.keyRowSub(t, ssh(), 'de'), 'Ed25519 · Paar erkannt (gleicher öffentlicher Schlüssel)');
    assert.equal(VS.keyRowSub(t, ssh({ state: 'ready' }), 'de'), 'Ed25519 · Paar erkannt (gleicher öffentlicher Schlüssel) · Passphrase geprüft');
    assert.equal(VS.keyRowSub(t, ssh({ state: 'public', pairedBy: null, needs: {}, files: [file('deploy.pub')] }), 'de'), 'Ed25519 · keine passende .key gewählt – Eintrag nur mit öffentlichem Schlüssel');
    assert.equal(VS.keyRowSub(t, ssh({ pairedBy: 'name', algo: '' , format: 'pem' }), 'de'), 'PEM · Paar erkannt (gleicher Dateiname)');
    assert.equal(VS.keyRowSub(t, jks({ format: 'pkcs12', state: 'locked', info: null, alias: '' }), 'de'), 'PKCS#12 · Passwort nötig');
    assert.match(VS.keyRowSub(t, jks({ state: 'duplicate' }), 'de'), /schon im Tresor \(gleicher Fingerprint\) – wird übersprungen$/);
    assert.equal(VS.keyRowSub(t, skipped('damaged'), 'de'), 'Datei beschädigt: kein gültiger Keystore (JKS oder PKCS#12)');
    assert.equal(VS.keyRowSub(t, skipped('damaged', 'id_rsa'), 'de'), 'Datei beschädigt oder unvollständig');
    assert.equal(VS.keyRowSub(t, skipped('too_large', 'big-store.jks', 48 * 1024), 'de'), '48 KB – größer als 20 KB pro Eintrag');
    assert.equal(VS.keyRowSub(t, skipped('no_key', 'notizen.txt'), 'de'), 'Kein Schlüssel erkannt');
    assert.equal(VS.keyRowSub(tEn, skipped('unsupported', 'x.jks'), 'en'), 'This format is not supported (e.g. JCEKS)');
    assert.equal(VS.keyRowSub(t, skipped('something-new'), 'de'), 'Datei beschädigt: kein gültiger Keystore (JKS oder PKCS#12)');
  });

  it('field errors at the field', () => {
    assert.equal(VS.keyFieldError(t, jks({ errors: { password: 'wrong' } }), 'password'), 'Keystore-Passwort stimmt nicht.');
    assert.equal(VS.keyFieldError(t, jks({ errors: { keyPassword: 'wrong' } }), 'keyPassword'), 'Key-Passwort stimmt nicht.');
    assert.equal(VS.keyFieldError(t, ssh({ errors: { passphrase: 'wrong' } }), 'passphrase'), 'Passphrase falsch – der Schlüssel ließ sich nicht entschlüsseln.');
    assert.equal(VS.keyFieldError(t, jks(), 'password'), '');
  });

  it('„Importieren“: active once everything is checked or the waiting row is taken out', () => {
    const rows = [jks(), ssh(), ssh({ id: 'r3'.padEnd(18, 'x'), state: 'public', files: [file('deploy.pub', 96)] }), skipped('damaged'), jks({ id: 'r4'.padEnd(18, 'x'), state: 'duplicate' })];
    assert.deepEqual(VS.keysImportable(rows, new Set()), { n: 2, blocked: true, ok: false });
    assert.deepEqual(VS.keysImportable(rows, new Set([rows[1].id])), { n: 2, blocked: false, ok: true });
    assert.deepEqual(VS.keysImportable(rows.map((r) => (r.state === 'passphrase' ? { ...r, state: 'ready' } : r)), []), { n: 3, blocked: false, ok: true });
    assert.deepEqual(VS.keysImportable([skipped('no_key')], []), { n: 0, blocked: false, ok: false });
    assert.equal(VS.keysCountText(t, rows, new Set()), '6 Dateien · 3 Einträge möglich · 2 übersprungen');
    assert.equal(VS.keysCountText(t, [jks()], new Set()), '1 Datei · 1 Eintrag möglich');
    assert.equal(VS.keysCountText(tEn, rows, new Set([rows[0].id])), '6 files · 2 entries possible · 3 skipped');
  });

  it('a drop on the list: text and PDF to the backup codes, everything else (also without ending) to the keys', () => {
    assert.deepEqual(VS.keysDropSplit(['codes.txt', 'upload.jks', 'id_ed25519', 'scan.PDF', 'deploy.pub', 'cert.pem', 'x.ppk']), { backup: [0, 3], keys: [1, 2, 4, 5, 6] });
  });
});

describe('signing keys: the detail', () => {
  it('the key file, its size and save label', () => {
    assert.equal(VS.keyFileText(t, { fileName: 'upload-keystore.jks', size: 2765, format: 'jks' }, 'de'), 'upload-keystore.jks · 2,7 KB · JKS');
    assert.equal(VS.keyFileText(tEn, { fileName: 'signing.p12', size: 1014, format: 'pkcs12' }, 'en'), 'signing.p12 · 1014 B · PKCS#12');
    assert.equal(VS.sizeText(48 * 1024, 'de'), '48 KB');
    assert.equal(VS.keySaveLabel(t, { ext: '.jks' }), '.jks speichern …');
    assert.equal(VS.keySaveLabel(tEn, { ext: '.p12' }), 'Save .p12 …');
    assert.equal(VS.shortFingerprint('SHA256:7bK2abcdefghijklmnopqrstuvwxyzABCDEFmQ0c'), 'SHA256:7bK2…mQ0c');
  });

  it('validity with what is left', () => {
    assert.equal(VS.validityText(t, '2026-12-01', '2051-11-30', 'de', NOW), '01.12.2026 – 30.11.2051 (noch 24 Jahre)');
    assert.equal(VS.validityText(t, '2026-12-01', '2027-01-15', 'de', NOW), '01.12.2026 – 15.01.2027 (noch 23 Tage)');
    assert.equal(VS.validityText(t, '2026-01-01', '2027-06-01', 'de', NOW), '01.01.2026 – 01.06.2027 (noch 5 Monate)');
    assert.equal(VS.validityText(tEn, '2025-01-01', '2026-03-02', 'en', NOW), '01/01/2025 – 02/03/2026 (expired)');
  });

  it('the certificate expiry notice of a keystore (the API key reminder)', () => {
    const x = VS.expiryOf({ type: 'apikey', fields: { preset: 'keystore', expires: '2027-01-15', remind: '30' } }, NOW);
    assert.deepEqual([x.state, x.days], ['soon', 23]);
    const n = VS.expiryNotice(t, x, 'de', 'keystore');
    assert.deepEqual([n.kind, n.text, n.hint], ['warn', 'Zertifikat läuft in 23 Tagen ab (15.01.2027).', 'Neue Signatur-Schlüssel rechtzeitig erstellen.']);
    const gone = VS.expiryNotice(t, VS.expiryOf({ type: 'apikey', fields: { preset: 'keystore', expires: '2026-03-02', remind: '30' } }, NOW), 'de', 'keystore');
    assert.equal(gone.hint, 'Bereits signierte Apps bleiben gültig, neue Updates nicht.');
    assert.match(VS.expiryNotice(t, x, 'de').text, /^Läuft in 23 Tagen ab/);
  });

  it('the keystore shows its custom fields in its own order; the rest stays below', () => {
    const data = { custom: [{ name: 'Notiz', value: 'x' }, { name: 'Fingerprint', value: 'AA' }, { name: 'Key-Passwort', value: 'k', secret: true }, { name: 'Keystore-Passwort', value: 's', secret: true }] };
    assert.deepEqual(VS.keystoreCustom(data), [3, 2, 1]);
    assert.deepEqual(VS.keystoreCustom({}), []);
  });

  it('labels and templates: „Keystore-Datei“, „Alias“, „Variable“; the keystore template only for a keystore entry', () => {
    assert.deepEqual(['secret', 'keyId', 'envName'].map((k) => t(VS.apikeyLabel(k, 'keystore'))), ['Keystore-Datei (Base64)', 'Alias', 'Variable']);
    assert.equal(VS.presetOf({ fields: { preset: 'keystore' } }), 'keystore');
    assert.equal(VS.presetChoices('').includes('keystore'), false);
    assert.equal(VS.presetChoices('keystore').includes('keystore'), true);
    assert.deepEqual(VS.presetCustom('keystore', t), []);
  });

  it('the list: „Keystore · upload“, „SSH-Schlüssel · ssh-ed25519“, „… · nur öffentlich“', () => {
    const sum = (extra) => ({ type: 'apikey', known: true, service: '', environment: '', keyIdHint: '', envName: '', hasSecret: true, ...extra });
    assert.equal(VS.entrySub(sum({ preset: 'keystore', keyIdHint: 'upload', envName: 'KEYSTORE_BASE64' }), t), 'Keystore · upload');
    assert.equal(VS.entrySub(sum({ preset: 'ssh', keyIdHint: 'ssh-ed25519' }), t), 'SSH-Schlüssel · ssh-ed25519');
    assert.equal(VS.entrySub(sum({ preset: 'ssh', keyIdHint: 'ssh-ed25519', hasSecret: false }), t), 'SSH-Schlüssel · nur öffentlich');
    assert.equal(VS.entrySub(sum({ preset: 'ssh', service: 'GitHub', keyIdHint: 'ssh-ed25519' }), t), 'GitHub · ssh-ed25519');
  });

  it('the fixed custom field names are the same as core writes them', () => {
    assert.deepEqual(VS.KEY_FIELDS, { storePassword: 'Keystore-Passwort', keyPassword: 'Key-Passwort', fingerprint: 'Fingerprint', passphrase: 'Passphrase' });
  });
});
