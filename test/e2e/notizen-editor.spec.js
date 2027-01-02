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
    expect(x.n.srv.state.notes.get(41).title).toBe('Neuer Titel');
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
});
