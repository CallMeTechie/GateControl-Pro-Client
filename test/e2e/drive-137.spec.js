'use strict';

const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

// Drive plugin 1.37 'vaultPurge': in a vault every delete is „Endgültig löschen“ with a warning — ⋯ of a row, the
// selection bar and the right click of a selection (Entf goes the same way: doTrash); no trash text, no "Rückgängig"; the nodes are gone on the
// server. Without the feature „In den Papierkorb“ as before. „Tresor löschen“ from a PC that is not approved, while the
// person has another approved device: „LÖSCHEN“ (way 'member'). The plugin is the core's fake Drive server.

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
const row = (root, id) => root.locator(`.dv-row[data-id="${id}"]`);

async function vaultWith(page, root, names) {
  const made = await page.evaluate(() => window.gatecontrol.drive.vault.create(1, 'Privat'));
  expect(made.ok).toBe(true);
  const ids = [];
  for (const n of names) {
    const r = await page.evaluate(([id, name]) => window.gatecontrol.drive.mkdir(id, name), [made.node.id, n]);
    expect(r.ok).toBe(true);
    ids.push(r.node.id);
  }
  await root.locator('.dv-head .dv-ib').first().click();
  const item = root.locator(`.dv-vault-item[data-vault="${made.vault.id}"]`);
  await item.click();
  await expect(root.locator('.dv-crumbs')).toContainText('Privat');
  return { made, ids, item };
}

test.describe('drive 1.37: Tresor-Inhalte endgültig löschen', () => {
  test('⋯, selection bar and right click: „Endgültig löschen“ with the warning, no trash, no undo', async ({ launchApp, mock }, testInfo) => {
    const d = await mock.setDrive({ features: ['vault', 'vaultsApart', 'vaultDelete', 'bulk', 'vaultPurge'] });
    const { app, page } = await launchApp();
    await app.evaluate(() => globalThis.__gcE2E.useFakeConsent());
    await setupWithApiKey(page, mock);
    await page.evaluate(() => window.gatecontrol.locale.set('de'));
    const root = await openDrive(page);
    const { ids: [one, two, three] } = await vaultWith(page, root, ['Steuer 2019', 'Ausweise', 'Alt']);
    await expect(row(root, one)).toBeVisible();

    // ⋯ of one folder: „Endgültig löschen“
    await row(root, one).locator('.dv-more-btn').click();
    const del = page.locator('.dv-menu .dv-menu-item.is-danger');
    await expect(del).toHaveText(/Endgültig löschen|Delete for good/);
    await expect(page.locator('.dv-menu')).not.toContainText(/In den Papierkorb|Move to trash/);
    await del.click();
    const dlg = page.locator('.dv-dlg.dv-purge-dlg');
    await expect(dlg.locator('.dv-dlg-h')).toHaveText(/„Steuer 2019“ endgültig löschen\?|Delete “Steuer 2019” for good\?/);
    await expect(dlg.locator('.dv-purge-text')).toContainText(/sofort und unwiderruflich|at once and for good/);
    await expect(dlg.locator('.dv-purge-warn')).toContainText(/keinen Papierkorb und kein Rückgängig|no trash and no undo/);
    await expect(dlg).not.toContainText(/in den Papierkorb|into the trash|30 Tage|30 days|null/);
    await theme(page, 'light');
    await page.screenshot({ path: testInfo.outputPath('tresor-endgueltig-loeschen.png') });
    await theme(page, 'dark');
    await page.screenshot({ path: testInfo.outputPath('tresor-endgueltig-loeschen-dunkel.png') });
    await theme(page, 'light');
    await dlg.locator('.dv-purge-go').click();
    await expect(dlg).toHaveCount(0);
    await expect(page.locator('#toasts .toast').filter({ hasText: /Endgültig gelöscht|Deleted for good/ })).toBeVisible();
    await expect(row(root, one)).toHaveCount(0);
    expect(d.srv.state.nodes.has(one)).toBe(false);

    // a selection of two: the bar and the right click say „Endgültig löschen“, asked first
    await row(root, two).locator('.dv-cb').check();
    await row(root, three).locator('.dv-cb').check();
    await expect(root.locator('.dv-selbar [data-act="trash"]')).toHaveText(/Endgültig löschen|Delete for good/);
    await row(root, three).locator('.dv-c-date').click({ button: 'right' });
    const viaMenu = page.locator('.dv-sel-menu [data-item="trash"]');
    await expect(viaMenu).toContainText(/Endgültig löschen|Delete for good/);
    await viaMenu.click();
    const ask = page.locator('.dv-dlg.dv-purge-dlg');
    await expect(ask.locator('.dv-dlg-h')).toHaveText(/2 Elemente endgültig löschen\?|Delete 2 items for good\?/);
    await expect(ask.locator('.dv-purge-warn')).toBeVisible();
    await page.screenshot({ path: testInfo.outputPath('tresor-endgueltig-loeschen-auswahl.png') });
    await ask.locator('.dv-purge-go').click();
    await expect(root.locator('.dv-snack .dv-snack-tx')).toHaveText(/2 Elemente endgültig gelöscht|2 items deleted for good/);
    await expect(root.locator('.dv-snack .dv-snack-act')).toBeHidden();
    await expect.poll(() => d.srv.state.nodes.has(two) || d.srv.state.nodes.has(three)).toBe(false);
  });

  test('without vaultPurge (older Drive): „In den Papierkorb“ as before', async ({ launchApp, mock }) => {
    await mock.setDrive({ features: ['vault', 'vaultsApart', 'vaultDelete', 'bulk'] });
    const { app, page } = await launchApp();
    await app.evaluate(() => globalThis.__gcE2E.useFakeConsent());
    await setupWithApiKey(page, mock);
    await page.evaluate(() => window.gatecontrol.locale.set('de'));
    const root = await openDrive(page);
    const { ids: [one] } = await vaultWith(page, root, ['Steuer 2019']);
    await row(root, one).locator('.dv-more-btn').click();
    await expect(page.locator('.dv-menu .dv-menu-item.is-danger')).toHaveText(/In den Papierkorb|Move to trash/);
  });

  test("„Tresor löschen“ from a PC that is not approved, with another approved device: „LÖSCHEN“ (way member)", async ({ launchApp, mock }, testInfo) => {
    const d = await mock.setDrive({ features: ['vault', 'vaultsApart', 'vaultDelete', 'vaultPurge'] });
    const { app, page } = await launchApp();
    await app.evaluate(() => globalThis.__gcE2E.useFakeConsent());
    await setupWithApiKey(page, mock);
    await page.evaluate(() => window.gatecontrol.locale.set('de'));
    const root = await openDrive(page);
    const made = await page.evaluate(() => window.gatecontrol.drive.vault.create(1, 'Ausweise'));
    expect(made.ok).toBe(true);
    // this PC is no longer approved; the person's phone is
    const v = d.srv.state.vaults.get(made.vault.id);
    for (const x of v.devices.values()) x.state = 'declined';
    v.devices.set('PixelDevice00000000000A', { deviceId: 'PixelDevice00000000000A', userId: 2, name: 'Pixel 8', platform: 'android', publicKey: 'AAAA', state: 'approved', via: 'approve', createdAt: new Date().toISOString(), approvedAt: new Date().toISOString(), approvedBy: 2, revokedAt: null });

    await root.locator('.dv-head .dv-ib').first().click();
    const item = root.locator(`.dv-vault-item[data-vault="${made.vault.id}"]`);
    await item.click({ button: 'right' });
    await page.locator('.dv-menu [data-item="vault-delete"]').click();
    const dlg = page.locator('.dv-dlg.dv-vdel-dlg').filter({ has: page.locator('.dv-vdel-go') });
    await expect(dlg.locator('.dv-vdel-why')).toContainText(/freigegebenes Gerät|approved device/);
    await expect(dlg.locator('.dv-rk-in')).toHaveCount(0);
    await expect(dlg).not.toContainText(/null/);
    const go = dlg.locator('.dv-vdel-go');
    await expect(go).toBeDisabled();
    await dlg.locator('.dv-vdel-in').fill('LÖSCHEN');
    await expect(go).toBeEnabled();
    await page.screenshot({ path: testInfo.outputPath('tresor-loeschen-member.png') });
    await go.click();
    await expect(dlg).toHaveCount(0);
    expect(d.srv.state.vaults.has(made.vault.id)).toBe(false);
    expect(d.srv.state.vaultDeletes.at(-1)).toEqual({ confirm: 'DELETE' });
  });
});
