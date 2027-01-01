'use strict';

// Ordner sichern: the question about many deleted files. An answer goes out only to the question that was shown.

const fs = require('fs');
const path = require('path');
const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

test('many files deleted in Drive: a click while the question changes does not answer it, the next one does', async ({ launchApp, mock }, ti) => {
  const d = await mock.setDrive();
  const { page } = await launchApp();
  await setupWithApiKey(page, mock);
  await page.evaluate(() => window.gatecontrol.locale.set('de'));
  await page.reload();
  await page.locator('#nav-drive').click();
  await page.locator('#page-drive .dv-tool[data-view="sync"]').click();
  const p = ti.outputPath('Projekte');
  fs.mkdirSync(p);
  for (let i = 0; i < 20; i++) fs.writeFileSync(path.join(p, `d${i}.txt`), 'x' + i);
  await page.evaluate((x) => window.gatecontrol.drive.sync.add({ path: x, mode: 'sync', targetId: 10 }), p);
  const row = page.locator('.dsv-row[data-folder]', { hasText: 'Projekte' });
  await expect(row.locator('.dsv-state-tx')).toHaveText(/^Aktuell/, { timeout: 30000 });
  const live = () => [...d.srv.state.nodes.values()].filter((n) => !n.deleted && /^d\d+\.txt$/.test(n.name));
  const remove = (a, b) => { for (const n of live().filter((x) => Number(x.name.slice(1, -4)) >= a && Number(x.name.slice(1, -4)) < b)) d.srv.mutate.remove(n.id); };
  const here = () => fs.readdirSync(p).filter((x) => /^d/.test(x)).length;
  const h = page.locator('.dsv-ask-h');
  remove(0, 12);
  await row.locator('.dsv-act').nth(1).click();
  await expect(h).toContainText('12 von', { timeout: 20000 });
  // the question changes, and the click comes at the same moment
  await page.evaluate(() => {
    const box = document.querySelector('.dsv-asks');
    window.clicked = 0;
    new MutationObserver(() => {
      const t = box.querySelector('.dsv-ask-h');
      if (!window.clicked && t && /13 von/.test(t.textContent)) { window.clicked = 1; box.querySelector('[data-key^="ask-apply-"]').click(); }
    }).observe(box, { childList: true, subtree: true });
  });
  remove(12, 13);
  await row.locator('.dsv-act').nth(1).click();
  await expect(h).toContainText('13 von', { timeout: 20000 });
  await expect.poll(() => page.evaluate(() => window.clicked)).toBe(1);
  await page.waitForTimeout(2500);
  expect(here()).toBe(20);
  await expect(h).toHaveCount(1);
  await page.locator('[data-key^="ask-apply-"]').click();
  await expect(h).toHaveCount(0, { timeout: 20000 });
  await expect.poll(here).toBe(7);
});
