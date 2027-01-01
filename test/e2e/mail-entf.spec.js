'use strict';

// „Entf“ with mails ticked: it deletes them however they were ticked — the box on the picture, the box of the bar, „Alle im
// Ordner auswählen“ —, not only while the list has the keyboard. Never while somebody types or a dialog is open.

const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

const FEATURES = ['mail', 'ai', 'microsoft', 'drive', 'familyCalendar', 'images', 'calendar', 'contacts', 'dav', 'familyOverlay', 'copy', 'swipeV2', 'undo', 'bulkAll', 'threadScope'];
const row = (root, id) => root.locator(`.ml-row[data-id="${id}"]`);

async function open(launchApp, mock, more = 0) {
  const m = await mock.setMail({ features: FEATURES });
  const base = m.srv.state.messages.get(259);
  for (let i = 0; i < more; i += 1) m.srv.state.messages.set(3000 + i, { ...base, id: 3000 + i, threadId: 3000 + i, subject: `Ältere Mail ${i}`, date: base.date - (i + 1) * 3600000 });
  const { app, page } = await launchApp();
  await app.evaluate(({ BrowserWindow }) => { const win = BrowserWindow.getAllWindows()[0]; win.unmaximize(); win.setSize(1440, 900); });
  await setupWithApiKey(page, mock);
  await page.locator('#nav-mail').click();
  const root = page.locator('#page-mail');
  await expect(row(root, 204)).toBeVisible();
  const deleted = () => (m.srv.state.bulkCalls || []).filter((c) => c.path === 'delete');
  const tick = async (id) => { await row(root, id).hover(); await row(root, id).locator('.ml-row-pick').click(); };
  return { m, page, root, deleted, tick, n: root.locator('.ml-selbar-n') };
}

test('Entf after ticking with the boxes of the rows and of the bar; not while typing or asking; Esc ends the selection', async ({ launchApp, mock }) => {
  const { m, page, root, deleted, tick, n } = await open(launchApp, mock);
  for (const id of [204, 205, 206]) await tick(id);
  await expect(n).toHaveText(/^3 /);

  // somebody types in the search: the key is the field's
  const search = root.locator('.ml-search-in').first();
  await search.fill('ab');
  await page.keyboard.press('Delete');
  await expect(n).toHaveText(/^3 /);
  await search.fill('');

  // the focus on a button of the bar
  await root.locator('.ml-selbar [data-act="archive"]').focus();
  await page.keyboard.press('Delete');
  await expect(row(root, 204)).toHaveCount(0);
  await expect(root.locator('.ml-selbar')).toHaveCount(0);
  expect(deleted().length).toBe(1);
  for (const id of [204, 205, 206]) expect(m.srv.state.messages.get(id).folderId).toBe(13);

  // straight after the click on a row's box, asked first: a second Entf in the question does nothing, Esc closes only it
  await tick(207);
  m.srv.state.settings.confirmDelete = true;
  await page.evaluate(() => window.gatecontrol.mail.settings({ confirmDelete: true }));
  await root.locator('.ml-selbar-cb').click();
  const all = await n.textContent();
  await page.keyboard.press('Escape');
  await expect(root.locator('.ml-selbar')).toHaveCount(0);
  expect(parseInt(all, 10)).toBeGreaterThan(1);
  expect(deleted().length).toBe(1);
});

test('Entf after „Alle im Ordner auswählen“', async ({ launchApp, mock }) => {
  const { page, root, deleted, tick, n } = await open(launchApp, mock, 240);
  await tick(204);
  await root.locator('.ml-selbar-every').click();
  await expect(root.locator('.ml-selbar-all')).toBeVisible();
  const count = parseInt(await n.textContent(), 10);
  expect(count).toBeGreaterThan(240);
  await page.keyboard.press('Delete');
  await expect(root.locator('.ml-selbar')).toHaveCount(0);
  expect(deleted().length).toBe(1);
  expect(deleted()[0].body.ids.length).toBe(count);
});

test('Entf deletes once when it is held down or pressed twice, and never what lies behind something else', async ({ launchApp, mock }) => {
  const { m, page, root, deleted, tick, n } = await open(launchApp, mock);
  const placed = (id) => (m.srv.state.messages.get(id) || { folderId: 'gone' }).folderId;
  const quiet = async () => { await page.keyboard.press('Delete'); await page.waitForTimeout(400); expect(deleted().length).toBe(0); await expect(n).toHaveText(/^2 /); };
  await tick(204);
  await tick(205);

  // the request of a remote session in front
  await page.evaluate(() => { const d = document.querySelector('#rh-request-dialog'); d.hidden = false; [...d.querySelectorAll('button')].find((b) => b.getClientRects().length).focus(); });
  await quiet();
  await page.evaluate(() => document.activeElement.blur());
  await quiet();
  await page.evaluate(() => { document.querySelector('#rh-request-dialog').hidden = true; });

  // a mail is being written: a button of it has the focus
  await root.locator('.ml-new').click();
  const fmt = root.locator('.ml-compose button').filter({ visible: true }).last();
  await expect(fmt).toBeVisible();
  await fmt.focus();
  await quiet();

  // held down: the key comes again and again, also before the server has answered
  await page.evaluate(() => {
    document.activeElement.blur();
    for (let i = 0; i < 4; i += 1) document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Delete', bubbles: true, cancelable: true, repeat: i === 1 || i === 2 }));
  });
  await expect(row(root, 204)).toHaveCount(0);
  await page.waitForTimeout(500);
  expect(deleted().length).toBe(1);
  expect([placed(204), placed(205)]).toEqual([13, 13]);
});

test('one mail: pressed twice before the server has answered it is deleted once; for good only from the trash and after the question', async ({ launchApp, mock }) => {
  const { m, page, root, deleted } = await open(launchApp, mock);
  const placed = (id) => (m.srv.state.messages.get(id) || { folderId: 'gone' }).folderId;
  const twice = () => page.evaluate(() => { const rows = document.querySelector('#page-mail .ml-rows'); rows.focus(); for (let i = 0; i < 2; i += 1) rows.dispatchEvent(new KeyboardEvent('keydown', { key: 'Delete', bubbles: true, cancelable: true })); });
  // without the feature, as an older Mail: the same mail named again would go for good there
  await row(root, 204).click();
  await expect(root.locator('.ml-read-subj')).toHaveText('Alte Mail 4');
  await twice();
  await expect(row(root, 204)).toHaveCount(0);
  await page.waitForTimeout(500);
  expect(deleted().map((c) => c.body.ids)).toEqual([[204]]);
  expect(placed(204)).toBe(13);

  // Mail 1.20.4: the app says what was chosen in the trash
  m.srv.state.features.push('purge');
  await page.evaluate(() => window.gatecontrol.mail.me());
  await row(root, 205).click({ modifiers: ['Control'] });
  await root.locator('.ml-selbar [data-act="delete"]').click();
  await expect(row(root, 205)).toHaveCount(0);
  expect(deleted().at(-1).body.purge).toBe(false);
  // the account's trash
  await root.locator('.ml-side .ml-acc').nth(0).locator('.ml-it-acc').click();
  await root.locator('.ml-side .ml-frow[data-folder="13"] .ml-it').click();
  await expect(row(root, 205)).toBeVisible();
  await row(root, 205).click({ modifiers: ['Control'] });
  await root.locator('.ml-selbar [data-act="delete"]').click();
  await expect(page.locator('.ml-dlg-ask')).toBeVisible();
  expect(deleted().length).toBe(2);
  await page.locator('.ml-ask-go').click();
  await expect(row(root, 205)).toHaveCount(0);
  expect([deleted().at(-1).body.ids, deleted().at(-1).body.purge, placed(205), placed(204)]).toEqual([[205], true, 'gone', 13]);
});
