'use strict';

// Very many mails at once (Mail 1.23 `jobs`): right after the click the rows are dimmed, the bar waits and the note says how far it is
// („120 von 600 gelöscht …“); what is done leaves the list at once, „Rückgängig“ is for all of it. What did not work stays in the
// list, ticked, and is said. An older Mail: the parts of 500 as before.

const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

const OLD = ['mail', 'ai', 'microsoft', 'drive', 'familyCalendar', 'images', 'calendar', 'contacts', 'dav', 'familyOverlay', 'copy', 'swipeV2', 'undo', 'bulkAll', 'threadScope'];
const row = (root, id) => root.locator(`.ml-row[data-id="${id}"]`);
const setTheme = (page, th) => page.evaluate((x) => { if (x === 'light') document.documentElement.setAttribute('data-theme', 'light'); else document.documentElement.removeAttribute('data-theme'); }, th);

async function open(launchApp, mock, { more, features = [...OLD, 'purge', 'jobs'] }) {
  const m = await mock.setMail({ features });
  const st = m.srv.state;
  const base = st.messages.get(259);
  const ids = [];
  for (let i = 0; i < more; i += 1) { const id = 3000 + i; ids.push(id); st.messages.set(id, { ...base, id, threadId: id, subject: `Ältere Mail ${i}`, date: base.date - (i + 1) * 3600000 }); }
  const { app, page } = await launchApp();
  await app.evaluate(({ BrowserWindow }) => { const win = BrowserWindow.getAllWindows()[0]; win.unmaximize(); win.setSize(1440, 900); });
  await setupWithApiKey(page, mock);
  await page.locator('#nav-mail').click();
  const root = page.locator('#page-mail');
  await expect(row(root, 204)).toBeVisible();
  const all = async () => { await row(root, 204).hover(); await row(root, 204).locator('.ml-row-pick').click(); await root.locator('.ml-selbar-every').click(); await expect(root.locator('.ml-selbar-all')).toBeVisible(); return parseInt(await root.locator('.ml-selbar-n').textContent(), 10); };
  const inTrash = () => [...st.messages.values()].filter((x) => x.folderId === 13 || x.folderId === 23).length;
  return { m, st, page, root, ids, all, inTrash, note: root.locator('.ml-note-bar'), bar: root.locator('.ml-selbar') };
}

test('600 mails: the progress, dimmed rows, the bar waits; then „Rückgängig“ for all', async ({ launchApp, mock }) => {
  const { m, st, page, root, all, inTrash, note, bar } = await open(launchApp, mock, { more: 600 });
  const n = await all();
  const before = inTrash();
  st.jobMs = 250;
  await bar.locator('[data-act="delete"]').click();
  await expect(note.locator('.ml-note-tx')).toHaveText(/^\d+ (von|of) \d+ (gelöscht|deleted) …$/, { timeout: 1500 });
  await expect(bar.locator('[data-act="delete"]')).toBeDisabled();
  await expect(bar.locator('[data-act="archive"]')).toBeDisabled();
  await expect(root.locator('.ml-row.is-busy').first()).toBeVisible();
  // pressed again: nothing
  await page.keyboard.press('Delete');
  await expect.poll(async () => Number(await note.locator('.ml-run-bar').getAttribute('aria-valuenow'))).toBeGreaterThan(80);
  const now = Number(await note.locator('.ml-run-bar').getAttribute('aria-valuenow'));
  expect(now).toBeLessThan(n);
  await expect(row(root, 204)).toHaveCount(0);
  // the loaded ones are gone: the next ones move up, dimmed as they are still to go
  await expect(root.locator('.ml-row.is-busy').first()).toBeVisible();
  for (const th of ['dark', 'light']) { await setTheme(page, th); await page.screenshot({ path: test.info().outputPath(`viele-laeuft-${th}.png`) }); }
  st.jobMs = 1;
  await expect(note.locator('.ml-note-tx')).toHaveText(new RegExp(`^${n} (Mails in den Papierkorb gelegt|mails)`), { timeout: 30000 });
  await expect(bar).toHaveCount(0);
  await expect(root.locator('.ml-row.is-busy')).toHaveCount(0);
  expect(inTrash() - before).toBe(n);
  expect(st.jobs.size).toBe(1);
  await page.screenshot({ path: test.info().outputPath('viele-fertig.png') });
  await note.locator('.ml-note-undo').click();
  await expect.poll(inTrash, { timeout: 15000 }).toBe(before);
  await expect(row(root, 204)).toBeVisible();
  expect(m.srv.state.bulkCalls.filter((c) => c.path === 'delete').every((c) => c.body.purge === false)).toBe(true);
});

test('what did not work stays in the list, ticked, and is said', async ({ launchApp, mock }) => {
  const { st, page, root, all, inTrash, note, bar } = await open(launchApp, mock, { more: 120 });
  const n = await all();
  st.jobMs = 20;
  st.jobStop = 60;
  const before = inTrash();
  await bar.locator('[data-act="delete"]').click();
  await expect(note.locator('.ml-note-undo')).toBeVisible({ timeout: 15000 });
  await expect(bar.locator('.ml-selbar-n')).toHaveText(new RegExp(`^${n - 60} `));
  await expect(bar.locator('[data-act="delete"]')).toBeEnabled();
  await expect(root.locator('.ml-row.is-picked').first()).toBeVisible();
  expect(inTrash() - before).toBe(60);
  await expect(note.locator('.ml-note-tx')).toHaveText(/^60 /);
  await expect(page.getByText(new RegExp(`^${n - 60} (Mails wurden nicht geändert|mails were not changed)`))).toBeVisible();
  await page.screenshot({ path: test.info().outputPath('viele-rest.png') });
  // once more: the rest
  st.jobStop = 0;
  await bar.locator('[data-act="delete"]').click();
  await expect.poll(() => inTrash() - before, { timeout: 15000 }).toBe(n);
  await expect(bar).toHaveCount(0);
  await expect(root.locator('.ml-row.is-busy')).toHaveCount(0);
});

test('an older Mail without jobs: parts of 500, the rows dimmed meanwhile', async ({ launchApp, mock }) => {
  const { st, root, all, inTrash, bar } = await open(launchApp, mock, { more: 600, features: OLD });
  const n = await all();
  const before = inTrash();
  await bar.locator('[data-act="delete"]').click();
  await expect.poll(() => inTrash() - before, { timeout: 15000 }).toBe(n);
  await expect(bar).toHaveCount(0);
  await expect(root.locator('.ml-row.is-busy')).toHaveCount(0);
  expect(st.jobs.size).toBe(0);
  expect(st.bulkCalls.filter((c) => c.path === 'delete').map((c) => c.body.ids.length)).toEqual([500, n - 500]);
});

test('in the live search too: what is done leaves the hits and does not come back with a look at the server, the next hits follow; „Rückgängig“ brings them back', async ({ launchApp, mock }) => {
  const { st, page, root, ids, inTrash, note, bar } = await open(launchApp, mock, { more: 120, features: [...OLD, 'purge', 'jobs', 'searchLive'] });
  for (const id of ids) st.messages.get(id).subject = `Wochenbericht ${id}`;
  const field = root.locator('.ml-search-in');
  await field.click();
  await field.pressSequentially('wochenbericht', { delay: 20 });
  await expect(row(root, 3000)).toBeVisible();
  await row(root, 3000).hover();
  await row(root, 3000).locator('.ml-row-pick').click();
  await page.keyboard.press('Control+a');
  const n = parseInt(await bar.locator('.ml-selbar-n').textContent(), 10);
  expect(n).toBeGreaterThan(20);
  const before = inTrash();
  st.jobStep = 10;
  st.jobMs = 700;
  await bar.locator('[data-act="delete"]').click();
  await expect.poll(async () => (await note.locator('.ml-run-bar').count() ? Number(await note.locator('.ml-run-bar').getAttribute('aria-valuenow')) : 0), { timeout: 15000 }).toBeGreaterThanOrEqual(10);
  await expect(row(root, 3000)).toHaveCount(0);
  // a look at the server meanwhile, answered from before
  const first = st.messages.get(3000);
  first.folderId = 11;
  await root.locator('.ml-head .ml-ib').first().click();
  await page.waitForTimeout(800);
  await expect(row(root, 3000)).toHaveCount(0);
  first.folderId = 13;
  st.jobMs = 1;
  await expect(note.locator('.ml-note-undo')).toBeVisible({ timeout: 20000 });
  expect(inTrash() - before).toBe(n);
  // not ticked, as they were not loaded: the next hits
  await expect(root.locator('.ml-row').first()).toBeVisible();
  await expect(root.locator('.ml-row.is-busy')).toHaveCount(0);
  await note.locator('.ml-note-undo').click();
  await expect.poll(inTrash, { timeout: 15000 }).toBe(before);
  await expect(row(root, 3000)).toBeVisible({ timeout: 15000 });
});

test('the trash opened while mails go there shows them; the progress is there again after the note of something else', async ({ launchApp, mock }) => {
  const { st, root, all, note, bar } = await open(launchApp, mock, { more: 200 });
  const n = await all();
  st.jobMs = 1500;
  await bar.locator('[data-act="delete"]').click();
  await expect.poll(async () => Number(await note.locator('.ml-run-bar').getAttribute('aria-valuenow')), { timeout: 20000 }).toBeGreaterThan(20);
  await root.locator('.ml-side .ml-acc').nth(0).locator('.ml-it-acc').click();
  await root.locator('.ml-side .ml-frow[data-folder="13"] .ml-it').click();
  await expect(row(root, 204)).toBeVisible();
  await expect(bar).toHaveCount(0);
  // another note comes and is closed: the progress goes on
  await row(root, 204).click({ modifiers: ['Control'] });
  await bar.locator('[data-act="flag"]').click();
  await expect(row(root, 204).locator('.ml-row-flag')).toBeVisible();
  await expect(note.locator('.ml-run-bar')).toBeVisible();
  expect(st.messages.get(204).flagged).toBe(true);
  const now = Number(await note.locator('.ml-run-bar').getAttribute('aria-valuenow'));
  expect(now).toBeLessThan(n);
  st.jobMs = 1;
  await expect(note.locator('.ml-note-tx')).toHaveText(new RegExp(`^${n} `), { timeout: 30000 });
  // at its end they are still there, and so is the tick made here
  await expect(row(root, 204)).toBeVisible();
  await expect(bar.locator('.ml-selbar-n')).toHaveText(/^1 /);
});
