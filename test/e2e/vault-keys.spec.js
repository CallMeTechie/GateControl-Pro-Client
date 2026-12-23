'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

// Vault: signing keys from files (core vault:keys:*). „Importieren“ › card „Signing-Keys“ › „Dateien wählen …“ (several
// files, read in main) › the check list: a JKS asks for its password (wrong → error at the field), a key pair with a
// passphrase is one row, a lone .pub, skipped files stay visible, „Nicht importieren“ from the row menu, the button
// active only once everything is checked › the entries: a keystore with „Keystore-Datei“, alias, passwords,
// fingerprint, validity, holder, „.jks speichern …“ (Save dialog with the original name), „Als Base64 kopieren“; an
// SSH key with „Privaten Schlüssel speichern …“ / „.pub speichern …“; the same keystore again is a duplicate. The files
// are the core's throwaway test keys (test/fixtures/signing-key-vectors.json, password „test123“); the server is the
// core's in-memory Vault fake (support/vault-mock.js) and only ever sees ciphertext.
// GC_E2E_SHOTS=<folder>: screenshots of the check list and the details, light and dark.

const MASTER = 'Sonnenblume-Kanu-Turm-47';
const SHOTS = process.env.GC_E2E_SHOTS || null;

function coreDir() {
  const root = path.join(__dirname, '..', '..');
  try { return path.dirname(require.resolve('@gatecontrol/client-core/package.json', { paths: [root] })); } catch { return path.join(root, '..', 'gatecontrol-client-core'); }
}
const V = JSON.parse(fs.readFileSync(path.join(coreDir(), 'test', 'fixtures', 'signing-key-vectors.json'), 'utf8'));

/** Vector files written to a temporary folder (as: another name) → their paths. */
function keyFiles(list) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-keys-'));
  return list.map(([name, as = name]) => {
    const p = path.join(dir, as);
    fs.writeFileSync(p, Buffer.from(V.files[name], 'base64'));
    return p;
  });
}

async function setupVault(page) {
  await expect.poll(() => page.evaluate(() => window.gatecontrol.vault.status().then((s) => s.account))).toBe('none');
  await page.locator('#nav-vault').click();
  await expect(page.locator('#page-vault')).toHaveClass(/active/);
  await page.locator('#vault-setup-start').click();
  await page.locator('#vault-pw-new').fill(MASTER);
  await page.locator('#vault-pw-repeat').fill(MASTER);
  await page.locator('#vault-setup-next').click();
  await page.locator('#vault-recovery-ok').check();
  await page.locator('#vault-recovery-next').click();
  await page.locator('#vault-setup-finish').click();
  await expect(page.locator('#vault-list')).toBeVisible();
}

/** The next „Dateien wählen …“ answers with these files (several at once). */
const answerPick = (app, paths) => app.evaluate(({ dialog }, p) => {
  if (!globalThis.__keysOpen) globalThis.__keysOpen = dialog.showOpenDialog;
  dialog.showOpenDialog = async (...a) => { dialog.showOpenDialog = globalThis.__keysOpen; globalThis.__keysAsked = a[a.length - 1]; return { canceled: false, filePaths: p }; };
}, paths);
/** The next Save dialog answers with this path (its options kept). */
const answerSave = (app, file) => app.evaluate(({ dialog }, f) => {
  if (!globalThis.__keysSave) globalThis.__keysSave = dialog.showSaveDialog;
  dialog.showSaveDialog = async (...a) => { dialog.showSaveDialog = globalThis.__keysSave; globalThis.__keysSaveAsked = a[a.length - 1]; return { canceled: false, filePath: f }; };
}, file);
const saveAsked = (app) => app.evaluate(() => globalThis.__keysSaveAsked);

const row = (page, name) => page.locator('#vault-keys-list .vt-key-row').filter({ has: page.locator('.vt-key-name', { hasText: name }) });
const entryData = (page, title) => page.evaluate(async (tt) => {
  const v = window.gatecontrol.vault;
  const e = (await v.entries()).entries.find((x) => x.title === tt);
  return e ? (await v.entry(e.id)).entry.data : null;
}, title);
const clip = (app) => app.evaluate(({ clipboard }) => clipboard.readText());

async function shots(page, name) {
  if (!SHOTS) return;
  fs.mkdirSync(SHOTS, { recursive: true });
  for (const theme of ['light', 'dark']) {
    await page.evaluate((th) => { if (th === 'light') document.documentElement.setAttribute('data-theme', 'light'); else document.documentElement.removeAttribute('data-theme'); }, theme);
    await page.waitForTimeout(150);
    await page.screenshot({ path: path.join(SHOTS, `${name}-${theme}.png`) });
  }
  await page.evaluate(() => document.documentElement.removeAttribute('data-theme'));
}

test.describe('vault: signing keys from files', () => {
  test('import page › check list › passwords › entries with save and Base64', async ({ launchApp, mock }) => {
    mock.setVault();
    const { app, page } = await launchApp();
    await page.setViewportSize({ width: 1280, height: 860 }).catch(() => {});
    await setupWithApiKey(page, mock);
    if (SHOTS) await page.evaluate(() => window.gatecontrol.locale.set('de'));
    await setupVault(page);

    // „Importieren“: the second card
    await page.locator('#vault-more').click();
    await page.locator('#vault-menu-import').click();
    await expect(page.locator('#vault-keys-card')).toBeVisible();
    await shots(page, 'w1-import');

    const files = keyFiles([['upload.jks', 'upload-keystore.jks'], ['id_ed25519'], ['id_ed25519.pub'], ['deploy.pub'], ['broken.jks', 'release.jks'], ['notizen.txt']]);
    await answerPick(app, files);
    await page.locator('#vault-keys-pick').click();
    await expect(page.locator('#vault-keys-list .vt-key-row')).toHaveCount(5);
    const asked = await app.evaluate(() => globalThis.__keysAsked);
    expect(asked.properties).toEqual(['openFile', 'multiSelections']);
    expect(asked.filters.map((f) => f.extensions)).toEqual([['jks', 'keystore', 'p12', 'pfx', 'key', 'pub', 'pem', 'ppk'], ['*']]);
    await expect(page.locator('#vault-keys-count')).toHaveText(/6 (Dateien|files) · 3 (Einträge möglich|entries possible) · 2 (übersprungen|skipped)/);
    await expect(row(page, 'id_ed25519 + id_ed25519.pub')).toHaveAttribute('data-state', 'passphrase');
    await expect(row(page, 'deploy.pub')).toHaveAttribute('data-state', 'public');
    await expect(row(page, 'release.jks')).toHaveAttribute('data-state', 'skipped');
    await expect(row(page, 'notizen.txt')).toHaveAttribute('data-state', 'skipped');
    await expect(page.locator('#vault-keys-save')).toBeDisabled();

    // wrong keystore password: the error at the field; the right one
    const jksRow = row(page, 'upload-keystore.jks');
    const pw = jksRow.locator('input[id^="vault-keys-password-"]');
    await pw.fill('falsch');
    await pw.press('Enter');
    await expect(jksRow.locator('.vt-err')).toHaveText(/Keystore-Passwort stimmt nicht|Keystore password is wrong/);
    await pw.fill('test123');
    await pw.press('Enter');
    await expect(jksRow).toHaveAttribute('data-state', 'ready');
    await expect(jksRow.locator('.vt-key-sub')).toContainText('upload');

    // wrong passphrase, then the right one
    const pairRow = row(page, 'id_ed25519 + id_ed25519.pub');
    const pp = pairRow.locator('input[id^="vault-keys-passphrase-"]');
    await pp.fill('test1234');
    await pp.press('Enter');
    await expect(pairRow.locator('.vt-err')).toBeVisible();
    await shots(page, 'w2-check-errors');
    await pp.fill('test123');
    await pp.press('Enter');
    await expect(pairRow).toHaveAttribute('data-state', 'ready');
    await expect(page.locator('#vault-keys-save')).toBeEnabled();

    // „Nicht importieren“ at the lone .pub
    await row(page, 'deploy.pub').locator('[data-row-menu]').click();
    await page.locator('#vault-keys-toggle').click();
    await expect(row(page, 'deploy.pub')).toHaveAttribute('data-state', 'excluded');
    await expect(page.locator('#vault-keys-save')).toHaveText(/2 (Einträge importieren|entries)/);
    await shots(page, 'w2-check-ready');
    await page.locator('#vault-keys-save').click();
    await expect(page.locator('#vault-list')).toBeVisible();
    await expect(page.locator('#vault-list .vt-row', { hasText: 'upload-keystore.jks' })).toBeVisible();

    const ks = await entryData(page, 'upload-keystore.jks');
    expect([ks.type, ks.fields.preset, ks.fields.keyId, ks.fields.envName, ks.fields.remind, ks.fields.secret]).toEqual(['apikey', 'keystore', 'upload', 'KEYSTORE_BASE64', '30', V.files['upload.jks']]);
    expect(ks.custom.map((c) => c.name)).toEqual(['Keystore-Passwort', 'Fingerprint']);
    const key = await entryData(page, 'id_ed25519');
    expect([key.fields.preset, key.fields.keyId, key.custom.map((c) => c.name)]).toEqual(['ssh', V.expect.id_ed25519.keyId, ['Fingerprint', 'Passphrase']]);
    expect(await entryData(page, 'deploy.pub')).toBe(null);

    // the keystore's detail: file, alias, validity, holder; save with the original name; Base64
    await page.locator('#vault-list .vt-row', { hasText: 'upload-keystore.jks' }).click();
    await expect(page.locator('#vault-keyfile')).toHaveText(/upload-keystore\.jks · 2[,.]1 KB · JKS/);
    await expect(page.locator('#vault-detail [data-field="holder"]')).toHaveText('CN=Beispiel, O=Beispiel');
    await expect(page.locator('#vault-detail [data-field="validity"]')).toContainText('2051');
    await expect(page.locator('#vault-detail [data-custom="Fingerprint"]')).toHaveText(V.expect['upload.jks'].fingerprint);
    await shots(page, 'w3-keystore');
    const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'gc-keys-out-')), 'kopie.jks');
    await answerSave(app, out);
    await page.locator('#vault-key-save').click();
    await expect.poll(() => fs.existsSync(out)).toBe(true);
    expect(fs.readFileSync(out).equals(Buffer.from(V.files['upload.jks'], 'base64'))).toBe(true);
    expect((await saveAsked(app)).defaultPath).toBe('upload-keystore.jks');
    await page.locator('#vault-copy-base64').click();
    await expect.poll(() => clip(app)).toBe(V.files['upload.jks']);

    // the SSH key: the private key and the .pub
    await page.locator('#vault-list .vt-row', { hasText: 'id_ed25519' }).click();
    await expect(page.locator('#vault-key-save-private')).toBeVisible();
    await shots(page, 'w4-ssh');
    const pub = path.join(path.dirname(out), 'id_ed25519.pub');
    await answerSave(app, pub);
    await page.locator('#vault-key-save-public').click();
    await expect.poll(() => fs.existsSync(pub) && fs.readFileSync(pub, 'utf8')).toBe(`${V.expect.id_ed25519.keyId}\n`);
    expect((await saveAsked(app)).defaultPath).toBe('id_ed25519.pub');

    // the same keystore again (dropped / picked): a duplicate, nothing to import
    await page.locator('#vault-more').click();
    await page.locator('#vault-menu-import').click();
    await answerPick(app, keyFiles([['upload.jks']]));
    await page.locator('#vault-keys-pick').click();
    await expect(row(page, 'upload.jks')).toHaveAttribute('data-state', 'duplicate');
    await expect(page.locator('#vault-keys-save')).toBeDisabled();
    await page.locator('#vault-keys-cancel').click();
    await expect(page.locator('#vault-keys-card')).toBeVisible();
  });

  test('a keystore with two aliases: the alias chosen, its own key password; the certificate reminder', async ({ launchApp, mock }) => {
    mock.setVault();
    const { app, page } = await launchApp();
    await page.setViewportSize({ width: 1280, height: 860 }).catch(() => {});
    await setupWithApiKey(page, mock);
    if (SHOTS) await page.evaluate(() => window.gatecontrol.locale.set('de'));
    await setupVault(page);
    await page.locator('#vault-more').click();
    await page.locator('#vault-menu-import').click();
    await answerPick(app, keyFiles([['two-alias.jks', 'debug.keystore'], ['ed-v3.ppk'], ['signing.p12']]));
    await page.locator('#vault-keys-pick').click();
    const ks = row(page, 'debug.keystore');
    await ks.locator('input[id^="vault-keys-password-"]').fill('test123');
    await ks.locator('input[id^="vault-keys-password-"]').press('Enter');
    await expect(ks.locator('input[id^="vault-keys-password-"]')).not.toHaveAttribute('aria-invalid', 'true');
    await ks.locator('select[id^="vault-keys-alias-"]').selectOption('debug');
    await expect(ks).toHaveAttribute('data-state', 'ready');
    await ks.locator('select[id^="vault-keys-alias-"]').selectOption('release');
    await expect(ks).toHaveAttribute('data-state', 'key_password');
    await expect(ks.locator('.vt-err')).toHaveText(/Key-Passwort stimmt nicht|Key password is wrong/);
    await ks.locator('input[id^="vault-keys-keyPassword-"]').fill('test123-key');
    await ks.locator('input[id^="vault-keys-keyPassword-"]').press('Enter');
    await expect(ks).toHaveAttribute('data-state', 'ready');
    const ppk = row(page, 'ed-v3.ppk');
    await ppk.locator('input[id^="vault-keys-passphrase-"]').fill('test123');
    await ppk.locator('input[id^="vault-keys-passphrase-"]').press('Enter');
    await expect(ppk).toHaveAttribute('data-state', 'ready');
    const p12 = row(page, 'signing.p12');
    await p12.locator('input[id^="vault-keys-password-"]').fill('test123');
    await p12.locator('input[id^="vault-keys-password-"]').press('Enter');
    await expect(p12).toHaveAttribute('data-state', 'ready');
    await page.locator('#vault-keys-save').click();
    await expect(page.locator('#vault-list')).toBeVisible();
    const d = await entryData(page, 'debug.keystore');
    expect([d.fields.keyId, d.custom.map((c) => c.name)]).toEqual(['release', ['Keystore-Passwort', 'Key-Passwort', 'Fingerprint']]);
    expect((await entryData(page, 'ed-v3.ppk')).fields.secret).toBe(Buffer.from(V.files['ed-v3.ppk'], 'base64').toString('utf8'));
    // the reminder of API keys: a certificate due soon shows its notice
    await page.evaluate(async () => {
      const v = window.gatecontrol.vault;
      const e = (await v.entries()).entries.find((x) => x.title === 'signing.p12');
      const data = (await v.entry(e.id)).entry.data;
      const day = new Date(Date.now() + 23 * 86400000);
      data.fields.expires = `${day.getFullYear()}-${String(day.getMonth() + 1).padStart(2, '0')}-${String(day.getDate()).padStart(2, '0')}`;
      await v.save({ id: e.id, vaultId: e.vaultId, data });
    });
    await page.locator('#vault-list .vt-row', { hasText: 'signing.p12' }).click();
    await expect(page.locator('#vault-expiry-note')).toContainText(/Zertifikat läuft in 23 Tagen ab|Certificate expires in 23 days/);
    await expect(page.locator('#vault-rotate')).toHaveCount(0);
    await shots(page, 'w5-expiry');
  });
});
