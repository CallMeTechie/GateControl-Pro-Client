'use strict';

const path = require('path');
const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

// Notizen & Aufgaben: what was entered without a connection and then refused by the server stays on this PC, and every page of
// the hub says so until the person sends it again or throws it away. Screenshots in both themes, wide and narrow (GC_SHOTS_DIR).

const root = path.join(__dirname, '..', '..');
const core = () => {
  try { return path.dirname(require.resolve('@gatecontrol/client-core/package.json', { paths: [root] })); } catch { return path.join(root, '..', 'gatecontrol-client-core'); }
};
const LIST = '6f1c2a90-1111-4c1d-9a00-000000000001';
const ROUTES = ['POST shopping/ops', 'POST events'];

async function shot(page, name) {
  const dir = process.env.GC_SHOTS_DIR || test.info().outputPath();
  await page.evaluate(() => { const box = document.querySelector('#toasts'); if (box) box.replaceChildren(); });
  for (const theme of ['hell', 'dunkel']) {
    await page.evaluate((t) => (t === 'hell' ? document.documentElement.setAttribute('data-theme', 'light') : document.documentElement.removeAttribute('data-theme')), theme);
    await page.waitForTimeout(250);
    await page.screenshot({ path: path.join(dir, `${name}-${theme}.png`) });
  }
}

test('refused changes: said on every page, looked at, sent again or thrown away', async ({ launchApp, mock }) => {
  const F = require(path.join(core(), 'test', 'fixtures', 'notes-server.js'));
  await mock.setMail();
  const n = await mock.setNotes({ features: [...F.FEATURES, ...F.STAGE1, ...F.STAGE2, ...F.STAGE3, ...F.STAGE4, ...F.STAGE5, ...F.STAGE6, ...F.STAGE7] });
  n.srv.addShopList({ id: LIST, name: 'Einkauf', items: [{ text: 'Milch' }, { text: 'Brot' }] });
  const { app, page } = await launchApp();
  await setupWithApiKey(page, mock);
  const size = (w, h) => app.evaluate(({ BrowserWindow }, [x, y]) => { const win = BrowserWindow.getAllWindows()[0]; win.unmaximize(); win.setSize(x, y); }, [w, h]);
  await size(1440, 900);
  await page.evaluate(() => window.gatecontrol.locale.set('de'));
  await page.locator('#nav-notizen').click();
  const hub = page.locator('#page-notizen');
  await expect(hub.locator('.nz-sec').first()).toBeVisible();
  const banner = hub.locator('.nz-refused');
  await expect(banner).toHaveCount(0);

  const fail = (status, code) => { for (const r of ROUTES) { if (status) n.srv.state.fail[r] = { status, code }; else delete n.srv.state.fail[r]; } };
  const day = await page.evaluate(async () => (await window.gatecontrol.notes.me()).me.today);
  fail(502, 'failed');
  await page.evaluate(async ([list, date]) => {
    const notes = window.gatecontrol.notes;
    await notes.shoppingOps([{ op: 'item_add', listId: list, text: 'Kaffee' }]);
    await notes.createEvent({ title: 'Zahnarzt Max', date, allDay: false, time: '14:30' });
  }, [LIST, day]);
  await expect(banner).toHaveCount(0);

  // the server answers again, and takes neither
  n.srv.state.fail['POST shopping/ops'] = { status: 404, code: 'not_found' };
  n.srv.state.fail['POST events'] = { status: 400, code: 'invalid' };
  await page.evaluate(() => window.gatecontrol.notes.shopping());
  await page.evaluate(() => window.gatecontrol.notes.check());
  await expect(banner).toContainText('2 Änderungen wurden nicht angenommen');
  await shot(page, 'nicht-angenommen-breit');
  await banner.locator('[data-act="view"]').click();
  const box = page.locator('.nz-dlg');
  await expect(box.locator('.nz-refused-row')).toHaveCount(2);
  await expect(box).toContainText('Zahnarzt Max');
  await expect(box).toContainText('Der Server konnte mit dieser Angabe nichts anfangen.');
  await expect(box).toContainText('Hinzufügen · Liste „Einkauf“');
  await expect(box).toContainText('Das gibt es auf dem Server nicht mehr.');
  await shot(page, 'nicht-angenommen-ansehen');

  // thrown away only after a question, and „Behalten“ keeps it
  await box.locator('[data-act="drop"]').click();
  await expect(page.locator('.nz-dlg').last()).toContainText('Wirklich verwerfen?');
  await shot(page, 'nicht-angenommen-verwerfen');
  await page.locator('[data-act="keep"]').click();
  await expect(box.locator('.nz-refused-row')).toHaveCount(2);

  // the text can be marked and copied
  expect(await box.locator('.nz-refused-row b').first().evaluate((b) => getComputedStyle(b).userSelect)).toBe('text');

  // sent again: one is taken, the other is refused once more and stays
  delete n.srv.state.fail['POST shopping/ops'];
  await box.locator('[data-act="retry"]').click();
  await expect(banner).toContainText('1 Änderung wurde nicht angenommen');
  await expect(box.locator('.nz-refused-row')).toHaveCount(1);
  await expect(box).toContainText('Zahnarzt Max');
  await page.keyboard.press('Escape');
  expect([...n.srv.state.shopItems.values()].map((i) => i.text)).toContain('Kaffee');

  // on another page of the hub as well, and in a narrow window
  await size(940, 760);
  await shot(page, 'nicht-angenommen-schmal');
  await banner.locator('[data-act="view"]').click();
  await shot(page, 'nicht-angenommen-schmal-ansehen');
  // one alone; with the last one the window closes
  await box.locator('[data-act="drop-one"]').click();
  await expect(page.locator('.nz-dlg').last()).toContainText('„Zahnarzt Max“ wird von diesem PC gelöscht');
  await page.locator('[data-act="drop-yes"]').click();
  await expect(page.locator('.nz-dlg')).toHaveCount(0);
  await expect(banner).toHaveCount(0);
  expect((await page.evaluate(() => window.gatecontrol.notes.refused())).count).toBe(0);
});

test('only what was shown is thrown away: something new while it asks, and another person while the window is open', async ({ launchApp, mock }) => {
  const F = require(path.join(core(), 'test', 'fixtures', 'notes-server.js'));
  const n = await mock.setNotes({ features: [...F.FEATURES, ...F.STAGE1, ...F.STAGE2] });
  n.srv.addShopList({ id: LIST, name: 'Einkauf', items: [{ text: 'Milch' }] });
  const { page } = await launchApp();
  await setupWithApiKey(page, mock);
  await page.evaluate(() => window.gatecontrol.locale.set('de'));
  await page.locator('#nav-notizen').click();
  const hub = page.locator('#page-notizen');
  await expect(hub.locator('.nz-sec').first()).toBeVisible();
  n.srv.state.fail['POST shopping/ops'] = { status: 400, code: 'invalid' };
  const add = (...texts) => page.evaluate(async ([list, all]) => { for (const text of all) await window.gatecontrol.notes.shoppingOps([{ op: 'item_add', listId: list, text }]); }, [LIST, texts]);
  const kept = () => page.evaluate(async () => (await window.gatecontrol.notes.refused()).shop.map((x) => x.op.text));
  const banner = hub.locator('.nz-refused');
  const windows = page.locator('.nz-dlg');
  const rows = page.locator('.nz-refused-row b');

  await add('Brot', 'Salz');
  await banner.locator('[data-act="view"]').click();
  await page.locator('[data-act="drop"]').click();
  await expect(windows).toHaveCount(2);
  await add('Tee');
  await expect(windows).toHaveCount(1); // the question was about two
  await expect(rows).toHaveText(['Brot', 'Salz', 'Tee']);
  await windows.locator('[data-act="drop-one"]').nth(1).click();
  await add('Zucker');
  await expect(windows).toHaveCount(2); // the question about one of them stays
  await page.locator('[data-act="drop-yes"]').click();
  await expect(rows).toHaveText(['Brot', 'Tee', 'Zucker']);

  // the same access now belongs to somebody else
  await page.locator('[data-act="drop"]').click();
  const max = n.srv.state.user;
  n.srv.state.user = { ...max, id: 99, name: 'Anna Muster' };
  await page.evaluate(() => window.gatecontrol.notes.me({ refresh: true }));
  await expect(windows).toHaveCount(0);
  await expect(banner).toHaveCount(0);
  await add('Kaffee');
  await expect(banner).toContainText('1 Änderung');
  await banner.locator('[data-act="view"]').click();
  await expect(rows).toHaveText(['Kaffee']);
  n.srv.state.user = max;
  await page.evaluate(() => window.gatecontrol.notes.me({ refresh: true }));
  await expect(windows).toHaveCount(0);
  await expect(banner).toContainText('3 Änderungen');

  await banner.locator('[data-act="view"]').click();
  await page.locator('[data-act="drop"]').click();
  await page.locator('[data-act="drop-yes"]').click();
  await expect(windows).toHaveCount(0);
  expect(await kept()).toEqual([]);
  n.srv.state.user = { ...max, id: 99, name: 'Anna Muster' };
  await page.evaluate(() => window.gatecontrol.notes.me({ refresh: true }));
  expect(await kept()).toEqual(['Kaffee']);
});
