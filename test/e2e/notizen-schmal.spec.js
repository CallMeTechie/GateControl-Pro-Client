'use strict';

const path = require('path');
const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

// Notizen & Aufgaben in a narrow window: no word of a title is torn apart, the chips and the date go below it.

test('a narrow list: titles break between words only', async ({ launchApp, mock }) => {
  await mock.setMail();
  await mock.setNotes();
  const { app, page } = await launchApp();
  await setupWithApiKey(page, mock);
  await page.evaluate(() => window.gatecontrol.locale.set('de'));
  await page.locator('#nav-notizen').click();
  const hub = page.locator('#page-notizen');
  await expect(hub.locator('.nz-row').first()).toBeVisible();
  for (const [w, below] of [[1000, true], [1440, false]]) {
    await app.evaluate(({ BrowserWindow }, x) => { const win = BrowserWindow.getAllWindows()[0]; win.unmaximize(); win.setSize(x, 760); }, w);
    await expect.poll(() => page.evaluate(() => window.innerWidth)).toBe(w);
    const rows = await hub.locator('.nz-main .nz-row').evaluateAll((all) => all.map((row) => {
      const title = row.querySelector('.nz-row-title');
      const range = document.createRange();
      const torn = [];
      for (const m of title.textContent.matchAll(/\S+/g)) {
        range.setStart(title.firstChild, m.index);
        range.setEnd(title.firstChild, m.index + m[0].length);
        if (new Set([...range.getClientRects()].map((r) => Math.round(r.top))).size > 1 && !m[0].includes('-')) torn.push(m[0]);
      }
      const when = row.querySelector('.nz-when');
      return { torn, below: !when || when.getBoundingClientRect().top >= title.getBoundingClientRect().bottom, when: !!when };
    }));
    expect(rows.flatMap((r) => r.torn), `${w}`).toEqual([]);
    expect(rows.some((r) => r.when)).toBe(true);
    expect(rows.filter((r) => r.when).every((r) => r.below), `${w}`).toBe(below);
    const dir = process.env.GC_SHOTS_DIR || test.info().outputPath();
    await page.screenshot({ path: path.join(dir, `liste-${w}.png`) });
  }
});
