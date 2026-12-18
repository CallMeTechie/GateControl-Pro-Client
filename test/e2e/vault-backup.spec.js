'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

// Vault backup codes (plugin gatecontrol-vault 1.8.0, core vault:backup:*): the section at a login (counter, codes
// masked until „Anzeigen“, ticks, copy with the question „Als verbraucht“, never ticked by itself), the badge „2/10“,
// the banner and the filter „Wenige Backup-Codes“, the import dialog (pasted text, a file from the dialog — a PDF read
// in main —, preview, target, a new set replaces the old one, „Originaldatei löschen?“ into the recycle bin), a file
// of codes on „Importieren“ sent to the dialog, and the offer of codes in the note. The server is the core's in-memory
// Vault fake (support/vault-mock.js): it only ever sees ciphertext. Every code is made up.

const MASTER = 'Sonnenblume-Kanu-Turm-47';
const FILE = 'BEISPIEL-CLOUD BACKUP-CODES\ntestperson\n\n1. 1047 2291    6. 6219 0458\n2. 3385 6102    7. 8803 1462\n3. 7741 9023    8. 2950 7781\n'
  + '4. 5520 7314    9. 4416 3307\n5. 9068 2475   10. 1173 8864\n\n* Jeder Code kann nur einmal verwendet werden.\n* Erstellt am 18.12.2026\n';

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

async function save(page, list) {
  return page.evaluate(async (items) => {
    const v = window.gatecontrol.vault;
    const vaultId = (await v.vaults()).vaults[0].id;
    const ids = [];
    for (const data of items) ids.push((await v.save({ vaultId, data })).id);
    return ids;
  }, list);
}

const login = (title, extra = {}) => ({ v: 1, type: 'login', title, urls: [], apps: [], fields: { username: 'testperson', password: 'x-Geheim-1' }, custom: [], ...extra });
const codes = (n, used) => Array.from({ length: n }, (_, i) => ({ c: `1047 ${2000 + i}`, ...(i < used ? { used: '2026-12-01' } : {}) }));
const entryData = (page, title) => page.evaluate(async (tt) => {
  const v = window.gatecontrol.vault;
  const e = (await v.entries()).entries.find((x) => x.title === tt);
  return e ? (await v.entry(e.id)).entry.data : null;
}, title);
const clip = (app) => app.evaluate(({ clipboard }) => clipboard.readText());

/** The PDF fixture of the core (a browser's print with two columns), copied to a temporary folder. */
function corePdf(name) {
  const root = path.join(__dirname, '..', '..');
  let core;
  try { core = path.dirname(require.resolve('@gatecontrol/client-core/package.json', { paths: [root] })); } catch { core = path.join(root, '..', 'gatecontrol-client-core'); }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-bk-'));
  const p = path.join(dir, name);
  fs.copyFileSync(path.join(core, 'test', 'fixtures', 'backup-pdf', name), p);
  return p;
}

test.describe('vault: backup codes', () => {
  test('section, badge, „Wenige Backup-Codes“, ticks, copy with „Als verbraucht“', async ({ launchApp, mock }) => {
    const v = mock.setVault();
    const { app, page } = await launchApp();
    await setupWithApiKey(page, mock);
    await setupVault(page);
    await save(page, [
      login('Beispiel-Cloud', { backup: { codes: codes(10, 7), added: '2026-12-18', source: 'file' } }),
      login('Mail-Konto'),
    ]);
    expect(JSON.stringify([...v.srv.items.values()])).not.toContain('1047');

    // the badge and the banner / filter (3 left: not yet low)
    const row = page.locator('#vault-list .vt-row', { hasText: 'Beispiel-Cloud' });
    await expect(row.locator('.vt-bk-badge')).toHaveText('3/10');
    await expect(row.locator('.vt-bk-badge')).not.toHaveClass(/c-warn/);
    await expect(page.locator('#vault-backup-banner')).toHaveCount(0);

    await row.click();
    await expect(page.locator('#vault-backup-count')).toContainText(/3 (von|of) 10/);
    const cells = page.locator('#vault-backup-codes .vt-bk-cell');
    await expect(cells).toHaveCount(10);
    // used ones visible and struck through, open ones masked until „Anzeigen“
    await expect(cells.nth(0)).toHaveClass(/is-used/);
    await expect(cells.nth(0).locator('.vt-bk-code')).toHaveText('1047 2000');
    await expect(cells.nth(8).locator('.vt-bk-code')).toHaveText('•••• ••••');
    await page.locator('#vault-backup-show').click();
    await expect(cells.nth(8).locator('.vt-bk-code')).toHaveText('1047 2008');
    await expect(page.locator('#vault-backup-meta')).toContainText(/18[./]12[./]2026/);

    // copy: on the clipboard, the question „Als verbraucht“ — nothing ticked by itself
    await app.evaluate(({ clipboard }) => clipboard.writeText(''));
    await page.locator('#vault-backup-next').click();
    await expect.poll(() => clip(app)).toBe('1047 2007');
    await expect(page.locator('#vault-backup-ask')).toBeVisible();
    expect((await entryData(page, 'Beispiel-Cloud')).backup.codes[7].used).toBeUndefined();
    await page.locator('#vault-backup-mark').click();
    await expect(page.locator('#vault-backup-count')).toContainText(/2 (von|of) 10/);
    expect((await entryData(page, 'Beispiel-Cloud')).backup.codes[7].used).toMatch(/^\d{4}-\d{2}-\d{2}$/);

    // 2 left: yellow, the notice, the banner and the filter
    await expect(page.locator('#vault-backup-notice')).toBeVisible();
    await expect(row.locator('.vt-bk-badge')).toHaveText('2/10');
    await expect(row.locator('.vt-bk-badge')).toHaveClass(/c-warn/);
    await expect(page.locator('#vault-backup-banner')).toBeVisible();
    await page.locator('#vault-filter-backup').click();
    await expect(page.locator('#vault-list .vt-row')).toHaveCount(1);
    await expect(page.locator('#vault-list .vt-list-sec')).toContainText(/Wenige Backup-Codes|Few backup codes/);

    // tick the last two: red; untick one again
    await page.locator('#vault-backup-codes .vt-bk-cell[data-code="1047 2008"] .vt-bk-cb').check();
    await expect(page.locator('#vault-backup-count')).toContainText(/1 (von|of) 10/);
    await page.locator('#vault-backup-codes .vt-bk-cell[data-code="1047 2009"] .vt-bk-cb').check();
    await expect(page.locator('#vault-list .vt-bk-badge')).toHaveClass(/c-err/);
    await page.locator('#vault-backup-codes .vt-bk-cell[data-code="1047 2009"] .vt-bk-cb').uncheck();
    await expect(page.locator('#vault-backup-count')).toContainText(/1 (von|of) 10/);
  });

  test('import: pasted text replaces the old set; a PDF from the file dialog into a new entry, the original into the recycle bin', async ({ launchApp, mock }) => {
    mock.setVault();
    const { page, answerOpenDialogs, events } = await launchApp();
    await setupWithApiKey(page, mock);
    await setupVault(page);
    await save(page, [login('Beispiel-Cloud', { backup: { codes: codes(10, 3) } }), login('Mail-Konto')]);

    // „Neu“ › „Backup-Codes importieren“ → paste → preview, target suggested, „ersetzen“
    await page.locator('#vault-new').click();
    await page.locator('#vault-new-backup').click();
    await page.locator('#vault-backup-paste').fill(FILE);
    await page.locator('.vt-dialog .vt-dlg-actions .btn-pri').click();
    await expect(page.locator('#vault-backup-found')).toContainText('Beispiel-Cloud');
    await expect(page.locator('#vault-backup-src .vt-bk-line.is-code')).toHaveCount(5);
    await expect(page.locator('#vault-backup-choices .vt-bk-cell')).toHaveCount(10);
    await expect(page.locator('#vault-backup-target option:checked')).toContainText('Beispiel-Cloud');
    await expect(page.locator('#vault-backup-replace')).toBeVisible();
    await expect(page.locator('#vault-backup-save')).toHaveText(/10/);
    // „Codes bearbeiten“: one code less
    await page.locator('#vault-backup-edit-toggle').click();
    const edited = (await page.locator('#vault-backup-edit').inputValue()).split('\n').slice(0, 9).join('\n');
    await page.locator('#vault-backup-edit').fill(edited);
    await expect(page.locator('#vault-backup-save')).toHaveText(/9/);
    await page.locator('#vault-backup-save').click();
    // pasted: offer to clear the clipboard; nothing chosen beforehand
    await expect(page.locator('#vault-backup-clip')).not.toBeChecked();
    await page.locator('#vault-backup-done').click();
    const d = await entryData(page, 'Beispiel-Cloud');
    expect(d.backup.codes.map((x) => x.c)).toEqual(['1047 2291', '3385 6102', '7741 9023', '5520 7314', '9068 2475', '6219 0458', '8803 1462', '2950 7781', '4416 3307']);
    expect(d.backup.source).toBe('paste');
    await expect(page.locator('#vault-detail-title')).toHaveText('Beispiel-Cloud');
    await expect(page.locator('#vault-backup-count')).toContainText(/9 (von|of) 9/);

    // a PDF from the file dialog: read in main, no entry fits → „Neuer Eintrag“
    const pdf = corePdf('chat-app-backup-codes.pdf');
    await answerOpenDialogs([pdf]);
    await page.locator('#vault-new').click();
    await page.locator('#vault-new-backup').click();
    await page.locator('#vault-backup-pick').click();
    await expect(page.locator('#vault-backup-choices .vt-bk-cell')).toHaveCount(10);
    await expect(page.locator('#vault-backup-target')).toHaveValue('new');
    await expect(page.locator('#vault-backup-title')).toHaveValue('Chat-App');
    await page.locator('#vault-backup-save').click();
    // „Originaldatei löschen?“ — not chosen beforehand; chosen: into the recycle bin
    await expect(page.locator('#vault-backup-trash')).not.toBeChecked();
    await page.locator('#vault-backup-trash').check();
    await page.locator('#vault-backup-done').click();
    await expect.poll(() => events().filter((e) => e.type === 'shell.trashItem').map((e) => e.path)).toEqual([pdf]);
    const chat = await entryData(page, 'Chat-App');
    expect([chat.type, chat.fields.password, chat.backup.codes.length, chat.backup.source]).toEqual(['login', undefined, 10, 'pdf']);
  });

  test('„Importieren“ hands a file of codes to the dialog; codes in the note are offered', async ({ launchApp, mock }) => {
    mock.setVault();
    const { page } = await launchApp();
    await setupWithApiKey(page, mock);
    await setupVault(page);
    await save(page, [login('Beispiel-Cloud', { notes: 'PIN 4711\nBackup-Codes:\n1047 2291\n3385 6102\n7741 9023' })]);

    await page.locator('#vault-more').click();
    await page.locator('#vault-menu-import').click();
    await page.locator('#vault-import-file').setInputFiles({ name: 'beispiel-cloud-backup-codes.txt', mimeType: 'text/plain', buffer: Buffer.from(FILE, 'utf8') });
    await expect(page.locator('#vault-backup-choices .vt-bk-cell')).toHaveCount(10);
    await page.locator('.vt-dialog .vt-dlg-actions .btn-ghost', { hasText: /Abbrechen|Cancel/ }).click();
    await expect(page.locator('.vt-dialog')).toHaveCount(0);

    await page.locator('#vault-back').click();
    await page.locator('#vault-list .vt-row', { hasText: 'Beispiel-Cloud' }).click();
    await expect(page.locator('#vault-backup-offer-note')).toBeVisible();
    await expect(page.locator('#vault-backup-empty')).toBeVisible();
    await page.locator('#vault-backup-offer').click();
    await expect(page.locator('#vault-backup-take-remove')).toBeChecked();
    await page.locator('.vt-dialog .vt-dlg-actions .btn-pri').click();
    await expect(page.locator('#vault-backup-count')).toContainText(/3 (von|of) 3/);
    const d = await entryData(page, 'Beispiel-Cloud');
    expect([d.notes, d.backup.source, d.backup.codes.length]).toEqual(['PIN 4711', 'note', 3]);
    await expect(page.locator('#vault-backup-offer-note')).toHaveCount(0);
  });
});
