'use strict';

const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

// Drive plugin 1.35 'vaultDelete' („Tresor löschen“): a right click on a vault in the menu "Tresore" and ⋯ in the vault
// open "Tresor löschen …" (only with the feature); the dialog says what goes and who it touches, "Endgültig löschen" works
// only once the name is typed — at once and for good, no trash, no undo. Approved but locked: Windows Hello first.
// A folder of „Nur auf diesem Gerät“ stops it („Noch nicht möglich“ with the folder and the phone). The live event
// `vault` 'deleted' (elsewhere) closes the vault shown. The plugin is the core's fake Drive server (support/drive-mock.js).
// Selectors by id/class, texts in both languages.

async function openDrive(page) {
  await expect(page.locator('#nav-drive')).toBeVisible();
  await page.locator('#nav-drive').click();
  await expect(page.locator('#page-drive')).toHaveClass(/active/);
  const root = page.locator('#page-drive');
  const files = root.locator('.dv-pages [data-page="files"]');
  await expect(files.or(root.locator('.dv-gate:visible')).first()).toBeVisible();
  if (await files.isVisible()) await files.click();
  return root;
}

const theme = (page, th) => page.evaluate((x) => { if (x === 'light') document.documentElement.setAttribute('data-theme', 'light'); else document.documentElement.removeAttribute('data-theme'); }, th);

test.describe('drive 1.35: Tresor löschen', () => {
  test('menu, confirmation with the name, „Noch nicht möglich“, at once and for good', async ({ launchApp, mock }, testInfo) => {
    const d = await mock.setDrive({ features: ['vault', 'vaultsApart', 'vaultDelete'] });
    const { app, page } = await launchApp();
    await app.evaluate(() => globalThis.__gcE2E.useFakeConsent());
    await setupWithApiKey(page, mock);
    await page.evaluate(() => window.gatecontrol.locale.set('de'));
    const root = await openDrive(page);

    const made = await page.evaluate(() => window.gatecontrol.drive.vault.create(1, 'Alte Unterlagen'));
    expect(made.ok).toBe(true);
    const sub = await page.evaluate((id) => window.gatecontrol.drive.mkdir(id, 'Steuer 2019'), made.node.id);
    expect(sub.ok).toBe(true);
    await root.locator('.dv-head .dv-ib').first().click();
    const item = root.locator(`.dv-vault-item[data-vault="${made.vault.id}"]`);
    await expect(item).toBeVisible();

    // a right click in "Tresore": the menu with "Tresor löschen …"
    await item.click({ button: 'right' });
    const menu = page.locator('.dv-menu');
    const del = menu.locator('[data-item="vault-delete"]');
    await expect(del).toBeVisible();
    await expect(del).toHaveClass(/is-danger/);
    await expect(del).toContainText(/Tresor löschen …|Delete vault …/);
    await expect(del).toContainText(/Sofort und unwiderruflich|At once and for good/);
    await theme(page, 'light');
    await page.screenshot({ path: testInfo.outputPath('tresor-loeschen-menue.png') });

    // a folder only on the phone: „Noch nicht möglich“ with the folder and the device, nothing deleted
    d.srv.setLocal(sub.node.id, { deviceName: 'Pixel 8' });
    await del.click();
    const blocked = page.locator('.dv-dlg.dv-vdel-blocked');
    await expect(blocked.locator('.dv-dlg-h')).toHaveText(/Noch nicht möglich|Not possible yet/);
    await expect(blocked.locator('.dv-vdel-local-row')).toHaveCount(1);
    await expect(blocked.locator('.dv-vdel-local-row')).toContainText('Steuer 2019');
    await expect(blocked.locator('.dv-vdel-local-row')).toContainText(/nur auf Pixel 8|only on Pixel 8/);
    await page.screenshot({ path: testInfo.outputPath('tresor-loeschen-noch-nicht.png') });
    await blocked.locator('.dv-dlg-foot .btn-pri').click();
    await expect(blocked).toHaveCount(0);
    expect(d.srv.state.vaultDeletes).toEqual([]);
    d.srv.clearLocal(sub.node.id);

    // in the vault: ⋯ → the confirmation (approved but locked: Windows Hello first, then the name)
    await item.click();
    const more = root.locator('.dv-vault-more');
    await expect(more).toBeVisible();
    await more.click();
    await page.locator('.dv-menu [data-item="vault-delete"]').click();
    const dlg = page.locator('.dv-dlg.dv-vdel-dlg').filter({ has: page.locator('.dv-vdel-go') });
    await expect(dlg.locator('.dv-dlg-h')).toHaveText(/„Alte Unterlagen“ löschen\?|Delete “Alte Unterlagen”\?/);
    await expect(dlg.locator('.dv-vdel-scope')).toHaveText(/Privat · nur deine Geräte haben den Schlüssel|Private · only your devices have the key/);
    await expect(dlg.locator('.dv-vdel-text')).toContainText(/sofort und unwiderruflich|at once and for good/);
    // at once and for good: no 30 days, no trash to restore from, no "null" of an empty part
    await expect(dlg).not.toContainText(/30 Tage|30 days|in den Papierkorb|into the trash|wiederherstellbar|restorable|null/);
    await expect(dlg.locator('.dv-vdel-offline')).toBeVisible();
    const go = dlg.locator('.dv-vdel-go');
    await expect(go).toHaveText(/Endgültig löschen|Delete for good/);
    await expect(go).toBeDisabled();
    await dlg.locator('.dv-vdel-in').fill('Alte Unterlage');
    await expect(go).toBeDisabled();
    await dlg.locator('.dv-vdel-in').fill('Alte Unterlagen');
    await expect(go).toBeEnabled();
    await page.screenshot({ path: testInfo.outputPath('tresor-loeschen-dialog.png') });
    await theme(page, 'dark');
    await page.screenshot({ path: testInfo.outputPath('tresor-loeschen-dialog-dunkel.png') });
    await theme(page, 'light');
    await go.click();
    await expect(dlg).toHaveCount(0);
    await expect(page.locator('#toasts .toast').filter({ hasText: /„Alte Unterlagen“ wurde gelöscht\.|“Alte Unterlagen” was deleted\./ })).toBeVisible();
    await expect(root.locator('.dv-vault-item')).toHaveCount(0);
    await expect(root.locator('.dv-vault-more')).toHaveCount(0);
    expect(d.srv.state.vaults.size).toBe(0);
    const sent = d.srv.state.vaultDeletes.at(-1);
    expect(sent.confirm).toBe('DELETE');
    expect(sent.proof).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  test('without the feature no menu; the live event deleted closes the vault shown', async ({ launchApp, mock }) => {
    // the push stream (live events) exists only with the notification center
    mock.setPush({ topics: [], items: [] });
    const d = await mock.setDrive({ features: ['vault', 'vaultsApart'] });
    const { app, page } = await launchApp();
    await app.evaluate(() => globalThis.__gcE2E.useFakeConsent());
    await setupWithApiKey(page, mock);
    const root = await openDrive(page);
    const made = await page.evaluate(() => window.gatecontrol.drive.vault.create(1, 'Ausweise'));
    expect(made.ok).toBe(true);
    await root.locator('.dv-head .dv-ib').first().click();
    const item = root.locator(`.dv-vault-item[data-vault="${made.vault.id}"]`);
    await item.click();
    await expect(root.locator('.dv-crumbs')).toContainText('Ausweise');
    await expect(root.locator('.dv-vault-more')).toHaveCount(0);
    await item.click({ button: 'right' });
    await expect(page.locator('.dv-menu [data-item="vault-delete"]')).toHaveCount(0);

    // deleted on another device: the live event closes it here
    await expect.poll(() => mock.pushStreams()).toBeGreaterThan(0);
    d.srv.state.vaults.delete(made.vault.id);
    d.srv.state.nodes.delete(made.node.id);
    mock.pushPlugin('gatecontrol-drive', 'vault', { vault: made.vault.id, event: 'deleted', node: made.node.id });
    await expect(page.locator('#toasts .toast').filter({ hasText: /Dieser Tresor wurde gelöscht\.|This vault was deleted\./ })).toBeVisible();
    await expect(root.locator('.dv-vault-item')).toHaveCount(0);
    await expect(root.locator('.dv-crumbs')).not.toContainText('Ausweise');
  });
});
