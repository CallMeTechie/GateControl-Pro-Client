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

test('two folders ask at the same time: a double click on the upper question does not answer the lower one', async ({ launchApp, mock }, ti) => {
  const d = await mock.setDrive();
  const { page } = await launchApp();
  await setupWithApiKey(page, mock);
  await page.evaluate(() => window.gatecontrol.locale.set('de'));
  await page.reload();
  await page.locator('#nav-drive').click();
  await page.locator('#page-drive .dv-tool[data-view="sync"]').click();
  const dirs = ['Alpha', 'Gamma'].map((name) => ti.outputPath(name));
  const live = (k) => [...d.srv.state.nodes.values()].filter((n) => !n.deleted && n.name.startsWith(k) && n.name.endsWith('.txt'));
  const row = (name) => page.locator('.dsv-row[data-folder]', { hasText: name });
  for (const [i, dir] of dirs.entries()) {
    fs.mkdirSync(dir);
    for (let n = 0; n < 15; n++) fs.writeFileSync(path.join(dir, `k${i}-${n}.txt`), `x${i}${n}`);
    await page.evaluate((x) => window.gatecontrol.drive.sync.add({ path: x, mode: 'backup' }), dir);
    await expect.poll(() => live(`k${i}-`).length, { timeout: 30000 }).toBe(15);
    await expect(row(path.basename(dir)).locator('.dsv-state-tx')).toHaveText(/^Aktuell/, { timeout: 30000 });
  }
  for (const [i, dir] of dirs.entries()) for (let n = 0; n < 12; n++) fs.unlinkSync(path.join(dir, `k${i}-${n}.txt`));
  await page.locator('[data-key="run-all"]').click();
  const asks = page.locator('.dsv-asks .dsv-ask');
  await expect(asks).toHaveCount(2, { timeout: 20000 });
  const upper = asks.first().locator('[data-key^="ask-apply-"]');
  const lowerKey = await asks.last().locator('[data-key^="ask-apply-"]').getAttribute('data-key');
  await expect(upper).not.toHaveAttribute('aria-disabled', 'true');
  await upper.scrollIntoViewIfNeeded();
  const b = await upper.boundingBox();
  // the second click comes as soon as the lower question is in the place of the upper one
  await page.evaluate(([x, y]) => {
    window.hit = null;
    const box = document.querySelector('.dsv-asks');
    new MutationObserver(() => {
      if (window.hit || box.querySelectorAll('.dsv-ask').length !== 1) return;
      const at = document.elementFromPoint(x, y).closest('button');
      window.hit = at ? at.getAttribute('data-key') : 'none';
      if (at) at.click();
    }).observe(box, { childList: true });
  }, [b.x + b.width / 2, b.y + b.height / 2]);
  await page.mouse.click(b.x + b.width / 2, b.y + b.height / 2);
  await expect.poll(() => page.evaluate(() => window.hit), { timeout: 20000 }).toBe(lowerKey);
  await page.waitForTimeout(2500);
  await expect(asks).toHaveCount(1);
  // (a backup leaves them in Drive for a while: they count as waiting)
  const answered = () => page.evaluate(async () => (await window.gatecontrol.drive.sync.status()).folders.map((f) => f.pendingDeletes).sort((x, y) => x - y));
  await expect.poll(answered).toEqual([0, 12]);
  await page.locator(`[data-key="${lowerKey}"]`).click();
  await expect(asks).toHaveCount(0, { timeout: 20000 });
  await expect.poll(answered).toEqual([12, 12]);
});

test('an answer goes out once; when it is about other files by now, the page says so', async ({ launchApp, mock }, ti) => {
  const d = await mock.setDrive();
  const { app, page } = await launchApp();
  await setupWithApiKey(page, mock);
  await page.evaluate(() => window.gatecontrol.locale.set('de'));
  await page.reload();
  await page.locator('#nav-drive').click();
  await page.locator('#page-drive .dv-tool[data-view="sync"]').click();
  const p = ti.outputPath('Projekte');
  fs.mkdirSync(p);
  for (let i = 0; i < 15; i++) fs.writeFileSync(path.join(p, `d${i}.txt`), 'x' + i);
  await page.evaluate((x) => window.gatecontrol.drive.sync.add({ path: x, mode: 'sync', targetId: 10 }), p);
  const row = page.locator('.dsv-row[data-folder]', { hasText: 'Projekte' });
  await expect(row.locator('.dsv-state-tx')).toHaveText(/^Aktuell/, { timeout: 30000 });
  for (const n of [...d.srv.state.nodes.values()].filter((x) => !x.deleted && /^d\d+\.txt$/.test(x.name)).slice(0, 12)) d.srv.mutate.remove(n.id);
  await row.locator('.dsv-act').nth(1).click();
  const apply = page.locator('[data-key^="ask-apply-"]');
  await expect(apply).toBeVisible({ timeout: 20000 });
  // the core: another question by now, a slow answer, and its status cannot be read
  await app.evaluate(({ ipcMain }) => {
    globalThis.answers = [];
    ipcMain.removeHandler('drive:sync:deletes');
    ipcMain.handle('drive:sync:deletes', async (_, a) => { globalThis.answers.push(a); await new Promise((r) => { setTimeout(r, 1500); }); return { ok: false, code: 'changed' }; });
    ipcMain.removeHandler('drive:sync:status');
    ipcMain.handle('drive:sync:status', () => { throw new Error('no status'); });
  });
  await apply.click();
  await expect(apply).toHaveAttribute('aria-disabled', 'true');
  await page.evaluate(() => { document.querySelector('[data-key^="ask-apply-"]').click(); document.querySelector('[data-key^="ask-restore-"]').click(); });
  await expect(page.locator('.toast-text').last()).toHaveText('Inzwischen geht es um andere Dateien, bitte noch einmal ansehen.');
  const answers = await app.evaluate(() => globalThis.answers);
  expect(answers.map((a) => a.decision)).toEqual(['apply']);
  expect(answers[0].sum).toMatch(/^[0-9a-f]{16}$/);
  await expect(apply).not.toHaveAttribute('aria-disabled', 'true');
  // no answer at all: the buttons are free again after a while
  await app.evaluate(({ ipcMain }) => {
    ipcMain.removeHandler('drive:sync:deletes');
    ipcMain.handle('drive:sync:deletes', () => new Promise(() => {}));
  });
  await page.clock.install();
  await apply.click();
  await expect(apply).toHaveAttribute('aria-disabled', 'true');
  await page.clock.fastForward(29000);
  await expect(apply).toHaveAttribute('aria-disabled', 'true');
  await page.clock.fastForward(2000);
  await expect(page.locator('.toast-text').last()).toHaveText(/^Dauert noch/);
  await expect(apply).not.toHaveAttribute('aria-disabled', 'true');
});

test('Drive is put back to an older backup: many files are asked about, and nothing is deleted', async ({ launchApp, mock }, ti) => {
  const d = await mock.setDrive();
  const { page } = await launchApp();
  await setupWithApiKey(page, mock);
  await page.evaluate(() => window.gatecontrol.locale.set('de'));
  await page.reload();
  await page.locator('#nav-drive').click();
  await page.locator('#page-drive .dv-tool[data-view="sync"]').click();
  const dirs = { Projekte: ti.outputPath('Projekte'), Bilder: ti.outputPath('Bilder') };
  const row = (name) => page.locator('.dsv-row[data-folder]', { hasText: name });
  const put = (dir, name, text) => fs.writeFileSync(path.join(dir, name), text);
  for (const [name, dir] of Object.entries(dirs)) {
    fs.mkdirSync(dir);
    for (const n of ['a', 'b', 'c']) put(dir, `${n}.txt`, `${name} ${n}`);
    await page.evaluate((a) => window.gatecontrol.drive.sync.add(a), name === 'Projekte' ? { path: dir, mode: 'sync', targetId: 10 } : { path: dir, mode: 'backup' });
    await expect(row(name).locator('.dsv-state-tx')).toHaveText(/^Aktuell/, { timeout: 30000 });
  }
  const saved = d.srv.backup();
  const live = (re) => [...d.srv.state.nodes.values()].filter((n) => !n.deleted && re.test(n.name)).length;
  for (const [name, dir] of Object.entries(dirs)) {
    for (let i = 0; i < 12; i++) put(dir, `neu${i}.txt`, `${name} neu ${i}`);
    put(dir, 'a.txt', `${name} a, neuer`);
    fs.unlinkSync(path.join(dir, 'b.txt'));
  }
  await page.locator('[data-key="run-all"]').click();
  await expect.poll(() => live(/^neu\d+\.txt$/), { timeout: 30000 }).toBe(24);
  for (const name of Object.keys(dirs)) await expect(row(name).locator('.dsv-state-tx')).toHaveText(/^Aktuell/, { timeout: 30000 });
  d.srv.putBack(saved);
  await page.locator('[data-key="run-all"]').click();
  const ask = (name) => page.locator('.dsv-ask', { hasText: `„${name}“` });
  await expect(ask('Projekte')).toContainText('12 Dateien von diesem PC fehlen dort', { timeout: 20000 });
  await expect(ask('Projekte')).toContainText('1 Datei gibt es in zwei Fassungen, beide bleiben. 1 Datei, die hier fehlt, kommt aus dem Drive zurück, auch wenn du sie inzwischen gelöscht hast. Was seitdem umbenannt wurde, liegt danach unter beiden Namen da. Gelöscht wird nichts.');
  await expect(ask('Bilder')).toContainText('die ältere bleibt im Verlauf. Was seitdem umbenannt wurde, liegt danach unter beiden Namen da. Gelöscht wird nichts.', { timeout: 20000 });
  expect(live(/^neu\d+\.txt$/)).toBe(0);
  if (process.env.GC_SHOT) { await page.waitForTimeout(1200); await page.evaluate(() => { const w = document.createTreeWalker(document.body, 4); while (w.nextNode()) if (w.currentNode.data.trim() === 'Marc') w.currentNode.data = 'Max'; }); await page.screenshot({ path: process.env.GC_SHOT }); }
  await ask('Bilder').locator('[data-key^="older-keep-"]').click();
  await expect(row('Bilder').locator('.dsv-state-tx')).toHaveText(/^Pausiert/);
  await expect(ask('Projekte').locator('[data-key^="older-go-"]')).not.toHaveAttribute('aria-disabled', 'true');
  await page.waitForTimeout(1000);
  await ask('Projekte').locator('[data-key^="older-go-"]').click();
  await expect.poll(() => live(/^neu\d+\.txt$/), { timeout: 30000 }).toBe(12);
  await expect(row('Projekte').locator('.dsv-state-tx')).toHaveText(/^Aktuell/, { timeout: 30000 });
  const here = fs.readdirSync(dirs.Projekte);
  expect(here.filter((n) => /^(neu\d+|a|b|c)\.txt$/.test(n))).toHaveLength(15);
  expect(here.filter((n) => n.startsWith('a (Konflikt '))).toHaveLength(1);
});
