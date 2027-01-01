'use strict';

// Another access is set up, and what the app says about it (Ordner sichern: whose folder it is).

const fs = require('fs');
const path = require('path');
const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

const german = async (page) => { await page.evaluate(() => window.gatecontrol.locale.set('de')); await page.reload(); };
const setup = (page, mock, apiKey) => page.evaluate((o) => window.gatecontrol.server.setup(o), { url: mock.url, apiKey });
const toasts = (app) => app.evaluate(() => globalThis.__gcE2E.toasts.map((x) => x.text));

test('the server redirects to another address: the overview names it as text and leads to the settings', async ({ launchApp, mock }, ti) => {
  const { app, page } = await launchApp();
  await setupWithApiKey(page, mock);
  await german(page);
  const banner = page.locator('#redirect-banner');
  await expect(banner).toBeHidden();
  mock.setRedirect('https://gate.example.com');
  await app.evaluate(() => globalThis.__gcE2E.apiClient.ping().catch(() => {}));
  await expect(banner).toBeVisible();
  await expect(page.locator('#redirect-text')).toContainText('https://gate.example.com');
  await expect(banner.locator('a')).toHaveCount(0);
  await page.screenshot({ path: ti.outputPath('umleitung.png') });
  await page.reload();
  await expect(banner).toBeVisible();
  await page.locator('#redirect-settings').click();
  await expect(page.locator('#page-settings')).toHaveClass(/active/);
  await expect(page.locator('#server-url')).toBeVisible();
  // set up again: what the server before said is gone
  mock.setRedirect(null);
  expect((await setup(page, mock, mock.token)).success).toBe(true);
  await expect.poll(() => page.evaluate(() => window.gatecontrol.tunnel.getStatus().then((s) => s.redirectedTo))).toBe(null);
  await expect(banner).toBeHidden();
});

test('the server only became https: after a restart it is the same server for what was stored before', async ({ launchApp, mock }) => {
  const one = await launchApp();
  await setupWithApiKey(one.page, mock);
  await one.app.evaluate((_e, url) => globalThis.__gcE2E.apiClient.onHttps({ url, before: 'http://127.0.0.1' }), mock.url);
  await one.app.evaluate(({ app }) => app.exit(0)).catch(() => {});
  await one.exited;
  const { app, page } = await launchApp({ again: one.dir });
  const known = () => app.evaluate(() => { const c = globalThis.__gcE2E.apiClient; return [c.serverUrl, c.scopeUrl, String(c.peerId)]; });
  expect(await known()).toEqual([mock.url, 'http://127.0.0.1', String(mock.peerId)]);
  // another access: both go together
  mock.addToken('gc_e2e_other');
  expect((await setup(page, mock, 'gc_e2e_other')).success).toBe(true);
  expect((await known()).slice(0, 2)).toEqual([mock.url, null]);
});

test('chat messages that wait when another access is set up: how many is said once, not what', async ({ launchApp, mock }) => {
  mock.setMessenger();
  const { app, page } = await launchApp();
  await setupWithApiKey(page, mock);
  await german(page);
  await app.evaluate(() => { globalThis.__gcE2E.messenger.outbox.emit('dropped', { count: 3 }); });
  await expect.poll(async () => (await toasts(app)).filter((x) => /3 Chat-Nachrichten wurden nicht gesendet/.test(x)).length).toBe(1);
  expect((await page.evaluate(() => window.gatecontrol.chat.status())).dropped).toBeUndefined();
});

test('Ordner sichern after a new access: the same person goes on, nobody known is asked once, somebody else is told', async ({ launchApp, mock }, ti) => {
  const d = await mock.setDrive();
  for (const k of ['two', 'three', 'four']) mock.addToken(`gc_e2e_${k}`);
  const { app, page } = await launchApp();
  await setupWithApiKey(page, mock);
  await german(page);
  const open = async () => { await page.locator('#nav-drive').click(); await page.locator('#page-drive .dv-tool[data-view="sync"]').click(); };
  await open();
  const p = ti.outputPath('Projekte');
  fs.mkdirSync(p);
  for (let i = 0; i < 12; i++) fs.writeFileSync(path.join(p, `d${i}.txt`), 'x' + i);
  await page.evaluate((x) => window.gatecontrol.drive.sync.add({ path: x, mode: 'backup' }), p);
  const state = page.locator('.dsv-row[data-folder]', { hasText: 'Projekte' }).locator('.dsv-state-tx');
  const ask = page.locator('.dsv-ask');
  await expect(state).toHaveText(/^Aktuell/, { timeout: 30000 });
  const commits = () => d.srv.state.requests.filter((r) => /commit/.test(r.path)).length;
  const sent = commits();

  // the same person: no question, nothing sent again
  expect((await setup(page, mock, 'gc_e2e_two')).success).toBe(true);
  await expect(state).toHaveText(/^Aktuell/, { timeout: 30000 });
  await expect(ask).toHaveCount(0);

  // a folder of an earlier version: nobody knows whose it is
  await app.evaluate(() => { const s = globalThis.__gcE2E.driveSync; for (const f of s._cfg.folders) delete f.owner; s._person = null; s._save(); });
  expect((await setup(page, mock, 'gc_e2e_three')).success).toBe(true);
  await expect(ask).toContainText('weiter sichern?', { timeout: 30000 });
  await expect(state).toContainText('nicht sicher, ob er zum neuen Zugang gehört');
  await expect.poll(async () => (await toasts(app)).filter((x) => /nicht sicher/.test(x)).length).toBe(1);
  await page.waitForTimeout(900);
  await page.screenshot({ path: ti.outputPath('weiter-sichern.png') });
  await ask.locator('button').click();
  await expect(ask).toHaveCount(0, { timeout: 20000 });
  await expect(state).toHaveText(/^Aktuell/, { timeout: 30000 });
  expect(commits()).toBe(sent);

  // somebody else
  d.srv.state.meId = 3;
  d.srv.state.meName = 'Alex';
  expect((await setup(page, mock, 'gc_e2e_four')).success).toBe(true);
  await expect(state).toContainText('gehört einer anderen Person, angemeldet ist Alex', { timeout: 30000 });
  await expect(ask).toHaveCount(0);
  await expect.poll(async () => (await toasts(app)).filter((x) => /Angemeldet ist jetzt Alex/.test(x)).length).toBe(1);
  await state.scrollIntoViewIfNeeded();
  await page.screenshot({ path: ti.outputPath('andere-person.png') });
});

test('Notizen: what waits goes on only when the person says it is theirs; a click on the notification asks', async ({ launchApp, mock }) => {
  const { app, page } = await launchApp();
  await setupWithApiKey(page, mock);
  await german(page);
  const answers = () => app.evaluate(() => globalThis.__gcE2E.answered);
  await app.evaluate(() => {
    const e = globalThis.__gcE2E;
    e.answered = [];
    e.notes.answerLeft = (yes) => e.answered.push(yes);
  });
  for (const [answer, expected] of [[2, []], [1, [false]], [0, [false, true]]]) {
    await app.evaluate(() => globalThis.__gcE2E.notes.emit('ask', { count: 2, was: 'Max Muster', now: 'Jenny Muster', why: 'name' }));
    await app.evaluate((_e, a) => { globalThis.__gcE2E.dialogAnswers.push(a); }, answer);
    expect(await app.evaluate(() => globalThis.__gcE2E.clickToast('2 Änderungen an Einkaufslisten oder Terminen warten'))).toBe(true);
    await expect.poll(answers).toEqual(expected);
  }
  const d = await app.evaluate(() => globalThis.__gcE2E.dialogs);
  expect(d).toHaveLength(3);
  // Enter, Esc and closing it: later
  expect([d[0].buttons[d[0].defaultId], d[0].buttons[d[0].cancelId]]).toEqual(['Später', 'Später']);
  expect(d[0].detail).toBe('Gespeichert wurde es für Max Muster. Angemeldet ist jetzt Jenny Muster.\n\n„Nicht senden“ löscht sie von diesem Gerät.');
});

test('Ordner sichern: its folder in Drive was moved to another area: it stands still and asks with its name', async ({ launchApp, mock }, ti) => {
  const d = await mock.setDrive();
  const { app, page } = await launchApp();
  await setupWithApiKey(page, mock);
  await german(page);
  await page.locator('#nav-drive').click();
  await page.locator('#page-drive .dv-tool[data-view="sync"]').click();
  const p = ti.outputPath('Projekte');
  fs.mkdirSync(p);
  fs.writeFileSync(path.join(p, 'Angebot.txt'), 'eins');
  await page.evaluate((x) => window.gatecontrol.drive.sync.add({ path: x, mode: 'backup' }), p);
  const row = page.locator('.dsv-row[data-folder]', { hasText: 'Projekte' });
  const state = row.locator('.dsv-state-tx');
  const ask = page.locator('.dsv-ask');
  await expect(state).toHaveText(/^Aktuell/, { timeout: 30000 });
  const nodes = d.srv.state.nodes;
  const folder = [...nodes.values()].find((n) => n.name === 'Projekte' && n.isDir);
  const into = (n, areaId) => { n.areaId = areaId; for (const c of nodes.values()) if (c.parentId === n.id) into(c, areaId); };
  folder.parentId = 2;
  into(folder, 'family:1');
  fs.writeFileSync(path.join(p, 'Neu.txt'), 'zwei');
  await row.locator('.dsv-act').nth(1).click();
  await expect(ask.locator('.dsv-ask-h')).toHaveText('„Projekte“ liegt jetzt in „Familie Muster“', { timeout: 30000 });
  await expect(state).toContainText('liegt in Drive jetzt in einem anderen Bereich');
  await page.waitForTimeout(900);
  await ask.scrollIntoViewIfNeeded();
  await page.screenshot({ path: ti.outputPath('anderer-bereich.png') });
  await expect.poll(async () => (await toasts(app)).filter((x) => /liegt in Drive jetzt in „Familie Muster“/.test(x)).length).toBe(1);
  const sent = () => [...nodes.values()].some((n) => n.name === 'Neu.txt');
  expect(sent()).toBe(false);
  await ask.locator('button').click();
  await expect(ask).toHaveCount(0, { timeout: 20000 });
  await expect(state).toHaveText(/^Aktuell/, { timeout: 30000 });
  expect(sent()).toBe(true);
  await expect(row.locator('.dsv-target-tx')).toHaveText('Familie Muster › Projekte');
  await state.scrollIntoViewIfNeeded();
});
