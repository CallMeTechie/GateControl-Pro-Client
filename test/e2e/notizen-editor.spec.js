'use strict';

const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

// The editor of a note (notes-view.js noteEditor, notes-state.js noteSaver): whatever happens to one request — slow, failed, its
// answer lost — what was typed is saved by the next one, and leaving the note saves too. The requests are held in the main
// process (the service's api); the plugin is the core's fake server.

async function open({ launchApp, mock }) {
  const n = await mock.setNotes();
  const { app, page } = await launchApp();
  await setupWithApiKey(page, mock);
  await page.locator('#nav-notizen').click();
  const root = page.locator('#page-notizen');
  await expect(root.locator('.nz-sec').first()).toBeVisible();
  await root.locator('.nz-it[data-view="notes"]').click();
  await root.locator('.nz-nc[data-id="41"]').click();
  const d = root.locator('.nz-detail');
  await d.locator('[data-act="edit"]').click();
  await expect(d.locator('.nz-editor')).toBeVisible();
  // `how`: 'slow' (the first request), 'fail' (all), 'lost' (the first one's answer), null
  await app.evaluate(() => {
    const a = globalThis.__gcE2E.notes.api;
    const real = a.updateNote;
    const s = globalThis.__ed = { how: null, n: 0 };
    a.updateNote = async function (...z) {
      const nth = ++s.n;
      if (s.how === 'slow' && nth === 1) await new Promise((r) => { setTimeout(r, 4000); });
      if (s.how === 'fail') throw Object.assign(new Error('network'), { code: 'network' });
      const r = await real.apply(a, z);
      if (s.how === 'lost' && nth === 1) throw Object.assign(new Error('network'), { code: 'network' });
      return r;
    };
  });
  const how = (x) => app.evaluate((_e, v) => { globalThis.__ed.how = v; }, x);
  const sent = (k) => expect.poll(() => app.evaluate(() => globalThis.__ed.n), { timeout: 15000 }).toBeGreaterThanOrEqual(k);
  const body = () => n.srv.state.notes.get(41).body;
  return { n, app, page, root, d, ta: d.locator('.nz-editor'), title: d.locator('.nz-ed-title'), how, sent, body, other: root.locator('.nz-nc:not([data-id="41"])').first() };
}

test.describe('the editor of a note', () => {
  test('typed on during a slow request, then another note opened: the last text and title are saved', async ({ launchApp, mock }) => {
    const x = await open({ launchApp, mock });
    await x.how('slow');
    await x.ta.fill('Unterwegs');
    await x.sent(1);
    await x.ta.fill('Unterwegs und weiter');
    await x.title.fill('Neuer Titel');
    await x.other.click();
    await expect.poll(x.body, { timeout: 15000 }).toBe('Unterwegs und weiter');
    await expect.poll(() => x.n.srv.state.notes.get(41).title).toBe('Neuer Titel');
  });

  test('typed on during a slow request, then "Abbrechen": what was typed is saved', async ({ launchApp, mock }) => {
    const x = await open({ launchApp, mock });
    await x.how('slow');
    await x.ta.fill('Erster Stand');
    await x.sent(1);
    await x.ta.fill('Zweiter Stand');
    await x.d.locator('.dlg-actions .btn-ghost').click();
    await expect.poll(x.body, { timeout: 15000 }).toBe('Zweiter Stand');
  });

  test('the answer of a request is lost: what comes after is saved; a change of somebody else is not overwritten', async ({ launchApp, mock }) => {
    const x = await open({ launchApp, mock });
    await x.how('lost');
    await x.ta.fill('Erster Stand');
    await x.sent(1);
    await x.ta.fill('Zweiter Stand');
    await expect.poll(x.body, { timeout: 15000 }).toBe('Zweiter Stand');
    await x.page.waitForTimeout(400);
    const note = x.n.srv.state.notes.get(41);
    note.body = 'Vom Handy';
    note.rev += 1;
    await x.ta.fill('Dritter Stand');
    await expect(x.d.locator('.nz-err')).not.toBeEmpty({ timeout: 15000 });
    expect(x.body()).toBe('Vom Handy');
  });

  test('another note opened and the request fails: said, and the text is there again', async ({ launchApp, mock }) => {
    const x = await open({ launchApp, mock });
    await x.how('fail');
    await x.ta.fill('Nicht verloren');
    await x.other.click();
    await expect(x.page.locator('.toast, [role="status"], [role="alert"]').filter({ hasText: /nicht gespeichert|not saved/ }).first()).toBeVisible({ timeout: 15000 });
    await x.how(null);
    await x.root.locator('.nz-nc[data-id="41"]').click();
    await expect(x.ta).toHaveValue('Nicht verloren');
    await expect.poll(x.body, { timeout: 15000 }).toBe('Nicht verloren');
  });

  test('pinned just before, the answer is slow: the editor stays, the text is saved', async ({ launchApp, mock }) => {
    const x = await open({ launchApp, mock });
    await x.d.locator('.dlg-actions .btn-ghost').click();
    await expect(x.ta).toHaveCount(0);
    await x.how('slow');
    await x.app.evaluate(() => { globalThis.__ed.n = 0; });
    await x.d.locator('.nz-note button[aria-label="Pin"], .nz-note button[aria-label="Anheften"], .nz-note button[aria-label="Unpin"], .nz-note button[aria-label="Lösen"]').first().click();
    await x.d.locator('[data-act="edit"]').click();
    await x.ta.fill('Trotzdem da');
    await x.page.waitForTimeout(5000);
    await expect(x.ta).toHaveValue('Trotzdem da');
    await expect.poll(x.body, { timeout: 15000 }).toBe('Trotzdem da');
  });

  test('a Tresor note, no connection, then locked: nothing typed stays in the page', async ({ launchApp, mock }) => {
    await mock.setNotes();
    const { app, page } = await launchApp();
    await app.evaluate(() => globalThis.__gcE2E.useFakeConsent());
    await setupWithApiKey(page, mock);
    await page.locator('#nav-notizen').click();
    const root = page.locator('#page-notizen');
    await expect(root.locator('.nz-sec').first()).toBeVisible();
    const v = await page.evaluate(async () => {
      const api = window.gatecontrol.notes;
      await api.vaultUnlock();
      const m = await api.createNotebook({ name: 'Geheim', area: 'private', vault: true });
      const r = await api.createNote({ notebookId: m.notebook.id, vaultId: m.vault.id, title: 'Alt', body: 'alt' });
      return { nb: m.notebook.id, vid: m.vault.id, id: r.note.id };
    });
    await page.reload();
    await page.locator('#nav-notizen').click();
    const openNote = async () => { await root.locator('.nz-it[data-view="notes"]').click(); await root.locator(`.nz-it[data-view="notebook:${v.nb}"]`).click(); await root.locator(`.nz-nc[data-id="${v.id}"]`).click(); };
    await expect(root.locator(`.nz-it[data-view="notebook:${v.nb}"]`)).toBeVisible();
    await openNote();
    const d = root.locator('.nz-detail');
    await d.locator('[data-act="edit"]').click();
    await expect(d.locator('.nz-editor')).toHaveValue('alt');
    await app.evaluate(() => { const a = globalThis.__gcE2E.notes.api; globalThis.__net = { off: true }; for (const k of ['note', 'updateNote']) { const real = a[k]; a[k] = async (...z) => { if (globalThis.__net.off) throw Object.assign(new Error('network'), { code: 'network' }); return real.apply(a, z); }; } });
    await d.locator('.nz-editor').fill('STRENG GEHEIM');
    await page.evaluate(() => window.gatecontrol.notes.vaultLock());
    await page.waitForTimeout(1200);
    await app.evaluate(() => { globalThis.__net.off = false; });
    expect((await page.evaluate((id) => window.gatecontrol.notes.vaultUnlock(id), v.vid)).ok).toBe(true);
    await openNote();
    await expect(d.locator('.nz-note-h')).toHaveText('Alt');
    await expect(d.locator('.nz-editor')).toHaveCount(0);
  });

  test('another server while a change waits: nothing of it goes there', async ({ launchApp, mock }) => {
    const x = await open({ launchApp, mock });
    await x.how('fail');
    await x.ta.fill('Vom ersten Server');
    await x.sent(1);
    // the same mock stands for the other server: note 41 there has the same rev
    await x.app.evaluate(async () => { const s = globalThis.__gcE2E.notes; globalThis.__ed.n = 0; await s.resetForNewServer(); globalThis.__ed.how = null; });
    await x.page.waitForTimeout(7000);
    expect(await x.app.evaluate(() => globalThis.__ed.n)).toBe(0);
    expect(x.body()).not.toBe('Vom ersten Server');
  });

  test('the language changed while typing: the text stays; a draft is gone only when the person says so', async ({ launchApp, mock }) => {
    const x = await open({ launchApp, mock });
    await x.ta.fill('Mitten im Satz');
    await x.page.evaluate(() => window.gatecontrol.locale.set('de'));
    await x.page.waitForTimeout(600);
    await expect(x.ta).toHaveValue('Mitten im Satz');
    await expect.poll(x.body, { timeout: 15000 }).toBe('Mitten im Satz');
    await x.how('fail');
    await x.ta.fill('Entwurf');
    await x.other.click();
    await x.page.waitForTimeout(500);
    await x.root.locator('.nz-nc[data-id="41"]').click();
    await expect(x.ta).toHaveValue('Entwurf');
    const cancel = x.d.locator('.nz-editor-wrap .btn-ghost');
    await cancel.click();
    if (process.env.GC_E2E_SHOTS) await x.page.screenshot({ path: `${process.env.GC_E2E_SHOTS}/notiz-verwerfen.png` });
    await x.page.locator('.nz-dlg .btn-ghost').click();
    await expect(x.ta).toHaveValue('Entwurf');
    await cancel.click();
    await x.page.locator('[data-act="discard"]').click();
    await expect(x.ta).toHaveCount(0);
  });

  test('the word beside the notebook says what is so', async ({ launchApp, mock }) => {
    const x = await open({ launchApp, mock });
    await x.page.evaluate(() => window.gatecontrol.locale.set('de'));
    const word = x.d.locator('.nz-state');
    await x.ta.fill('A');
    await expect(word).toHaveText('wird gespeichert …');
    await expect(word).toHaveText('gespeichert', { timeout: 15000 });
    await x.how('fail');
    await x.ta.fill('B');
    await expect(word).toHaveText('nicht gespeichert', { timeout: 15000 });
    if (process.env.GC_E2E_SHOTS) await x.page.screenshot({ path: `${process.env.GC_E2E_SHOTS}/notiz-stand.png` });
    await x.other.click();
    await x.page.waitForTimeout(500);
    await x.root.locator('.nz-nc[data-id="41"]').click();
    await expect(word).toHaveText('nicht gespeichert');
    await x.how(null);
    await expect(word).toHaveText('gespeichert', { timeout: 15000 });
  });
});
