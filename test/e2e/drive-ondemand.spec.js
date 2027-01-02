'use strict';

const fs = require('fs');
const path = require('path');
const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

// Drive „Dateien bei Bedarf“ (card on top of "Ordner sichern"): switched on and
// off, state, pause, "Im Explorer öffnen", the space on this PC, the question
// after a mass delete, a Windows folder moved into the Drive and put back (only
// after the explicit "yes"), the lock against "Ordner sichern", the Explorer menu
// ("Link teilen …" opens the share dialog of the page) and switching off that
// stops while changes are not uploaded. gc-drive-sync is the fake of
// support/drive-sync-fake.js (a real named pipe in the main process; no sync
// root, no registry, no Known Folder of the runner is touched). Selectors by
// id/class, texts in both languages.

async function openSync(page) {
  await expect(page.locator('#nav-drive')).toBeVisible();
  await page.locator('#nav-drive').click();
  const root = page.locator('#page-drive');
  await expect(root).toHaveClass(/active/);
  await root.locator('.dv-tool[data-view="sync"]').click();
  const card = root.locator('.dod');
  await expect(card).toBeVisible();
  return { root, card };
}

const fake = (app) => app.evaluate(() => {
  const f = globalThis.__gcE2E.driveSyncFake;
  return { received: f.received, known: Object.fromEntries(f.known) };
});

test.describe('drive on demand', () => {
  test('on, state, folders into the Drive and back, mass delete, Explorer menu, off', async ({ launchApp, mock }) => {
    await mock.setDrive();
    const { app, page, dir } = await launchApp();
    await setupWithApiKey(page, mock);
    const { root, card } = await openSync(page);

    // off by default: nothing started
    const sw = card.locator('.dsv-card-head .sw');
    await expect(sw).toHaveAttribute('aria-checked', 'false');
    expect((await fake(app)).received).toEqual([]);
    await page.screenshot({ path: test.info().outputPath('ondemand-off.png') });

    // switch on → started over the launcher, token only in configure
    await sw.click();
    await expect(sw).toHaveAttribute('aria-checked', 'true');
    await expect(card.locator('.dsv-pill')).toHaveText(/^(Aktuell|Up to date)$/);
    let f = await fake(app);
    expect(f.received.map((m) => m.cmd).slice(0, 3)).toEqual(['hello', 'configure', 'start']);
    expect(JSON.stringify(f.received)).not.toContain(mock.apiKey || 'never-there');
    await expect(card.locator('.dod-usage-v').first()).toHaveText(/^3[,.]2 GB$/);
    await expect(card.locator('.dod-usage-v').nth(1)).toHaveText('184 GB');

    // pause / resume, open in the Explorer
    await card.locator('[data-key="od-pause"]').click();
    await expect(card.locator('.dsv-pill')).toHaveText(/Pausiert|Paused/);
    await card.locator('[data-key="od-pause"]').click();
    await expect(card.locator('.dsv-pill')).toHaveText(/^(Aktuell|Up to date)$/);
    await card.locator('[data-key="od-open"]').click();
    await expect.poll(() => app.evaluate(() => globalThis.__gcE2E.openedPaths.length)).toBe(1);
    expect(await app.evaluate(() => globalThis.__gcE2E.openedPaths[0])).toMatch(/GateControl Drive$/);

    // Windows folders: five rows; Bilder is backed up by "Ordner sichern" → locked
    const known = root.locator('.dod-known');
    await expect(known.locator('.dod-krow')).toHaveCount(5);
    const pictures = path.join(dir, 'profile', 'Pictures');
    fs.mkdirSync(pictures, { recursive: true });
    const add = await page.evaluate((p) => window.gatecontrol.drive.sync.add({ path: p, mode: 'backup' }), pictures);
    expect(add.ok).toBe(true);
    await expect(known.locator('[data-known="pictures"] .dod-lock')).toBeVisible();
    await expect(known.locator('[data-known="pictures"] .btn')).toBeDisabled();
    // and the main process refuses it too
    const refused = await page.evaluate(() => window.gatecontrol.driveOnDemand.relocate('pictures'));
    expect(refused).toEqual({ ok: false, code: 'w2_active' });

    // move Dokumente into the Drive: only after the explicit "yes"
    await known.locator('[data-known="documents"] .btn').click();
    const dlg = page.locator('.dv-dlg');
    await expect(dlg.locator('[data-key="od-move-go"]')).toBeDisabled();
    await dlg.locator('[data-key="od-move-agree"]').check();
    await page.screenshot({ path: test.info().outputPath('ondemand-move.png') });
    await dlg.locator('[data-key="od-move-go"]').click();
    await expect(known.locator('[data-known="documents"] .dsv-state-tx')).toHaveText(/^(Im Drive|In Drive)$/);
    f = await fake(app);
    const rel = f.received.find((m) => m.cmd === 'relocate');
    expect(rel.folder).toBe('documents');
    expect(rel.name).toMatch(/^(Dokumente|Documents)$/);
    await expect(known.locator('[data-known="documents"] .dsv-path')).toHaveText(/GateControl Drive.(Meine Dateien|My files)?.*(Dokumente|Documents)$/);

    // mass delete in the Explorer → question → "Wiederherstellen"
    // (a click in the moment it appears was meant for something else)
    await page.evaluate(() => {
      const box = document.querySelector('.dod');
      new MutationObserver((_, o) => {
        const b = box.querySelector('[data-key="od-ask-apply"]');
        if (b) { o.disconnect(); window.early = true; b.click(); }
      }).observe(box, { childList: true });
    });
    await app.evaluate(() => globalThis.__gcE2E.driveSyncFake.massDelete(640));
    const ask = card.locator('.dod-ask');
    await expect(ask).toBeVisible();
    await expect(ask.locator('.dsv-ask-h')).toHaveText(/640/);
    await expect(card.locator('.dsv-pill')).toHaveText(/Antwort|answer/);
    expect(await page.evaluate(() => window.early)).toBe(true);
    await ask.locator('[data-key="od-ask-restore"]').click();
    await expect(ask).toHaveCount(0);
    expect((await fake(app)).received.find((m) => m.cmd === 'deletes').decision).toBe('restore');

    // missing when it looked again: what is there and what to choose is said
    await app.evaluate(() => globalThis.__gcE2E.driveSyncFake.massDelete(3, true));
    await expect(ask.locator('.dsv-ask-h')).toHaveText(/^3 (Dateien gelöscht, während GateControl nicht lief|files deleted while GateControl was not running)$/);
    await expect(ask.locator('.dv-p')).toContainText(/(Im Drive ist noch alles da|Everything is still in Drive)/);
    if (process.env.GC_E2E_SHOTS) await page.screenshot({ path: `${process.env.GC_E2E_SHOTS}/drive-nachfrage-beim-start.png` });
    await ask.locator('[data-key="od-ask-restore"]').click();
    await expect(ask).toHaveCount(0);

    // Explorer menu "Link teilen …" → the share dialog of the page
    await app.evaluate(() => globalThis.__gcE2E.driveSyncFake.action('share', 11));
    await expect(page.locator('.dv-dlg .dv-share')).toBeVisible();
    await expect(page.locator('.dv-dlg')).toContainText('Foto.jpg');
    await page.locator('.dv-dlg .dv-dlg-head .dv-ib').click();
    await expect(page.locator('.dv-dlg')).toHaveCount(0);
    await root.locator('.dv-tool[data-view="sync"]').click();

    // switch off while Dokumente lies in the Drive → refused, stays on
    await sw.click();
    await page.locator('.dv-dlg [data-key="od-off-go"]').click();
    await expect(page.locator('.dv-dlg .dod-off-err')).toContainText(/zurücklegen|put back/);
    await page.locator('.dv-dlg .btn-sec', { hasText: /Abbrechen|Cancel/ }).click();
    await expect(sw).toHaveAttribute('aria-checked', 'true');

    // put Dokumente back
    await known.locator('[data-known="documents"] .btn').click();
    await page.locator('.dv-dlg [data-key="od-restore-go"]').click();
    await expect(known.locator('[data-known="documents"] .dsv-state-tx')).toHaveText(/Auf diesem PC|On this PC/);

    // switch off with changes not uploaded → list, then "Trotzdem ausschalten"
    await app.evaluate(() => { globalThis.__gcE2E.driveSyncFake.unsynced = 2; });
    await sw.click();
    const off = page.locator('.dv-dlg');
    await off.locator('[data-key="od-off-go"]').click();
    await expect(off.locator('.dod-paths li')).toHaveText([/Notiz\.txt$/]);
    await page.screenshot({ path: test.info().outputPath('ondemand-unsynced.png') });
    await expect(sw).toHaveAttribute('aria-checked', 'true');
    await off.locator('button', { hasText: /Trotzdem ausschalten|Switch off anyway/ }).click();
    await expect(off).toHaveCount(0);
    await expect(sw).toHaveAttribute('aria-checked', 'false');
    const unreg = (await fake(app)).received.filter((m) => m.cmd === 'unregister');
    expect(unreg.map((m) => m.force)).toEqual([false, false, true]);
    await expect(known).toBeHidden();
  });

  test('no answer for a while: said, one answer only; free again when the program ends', async ({ launchApp, mock }) => {
    await mock.setDrive();
    const { app, page } = await launchApp();
    await setupWithApiKey(page, mock);
    const { card } = await openSync(page);
    await card.locator('.dsv-card-head .sw').click();
    await expect(card.locator('.dsv-pill')).toHaveText(/^(Aktuell|Up to date)$/);
    await app.evaluate(() => { globalThis.__gcE2E.driveSyncFake.silent = true; });
    const answers = async (cmd) => (await fake(app)).received.filter((m) => m.cmd === cmd).length;
    await app.evaluate(() => globalThis.__gcE2E.driveSyncFake.pushStatus({ state: 'suspect', suspect: { count: 60, sample: ['a.docx'], why: 'entropy' } }));
    await app.evaluate(() => globalThis.__gcE2E.driveSyncFake.massDelete(640));
    const held = [card.locator('[data-key="od-ask-restore"]'), card.locator('[data-key="od-ask-apply"]'), card.locator('[data-key="od-sus-keep"]'), card.locator('[data-key="od-sus-upload"]')];
    for (const b of held) await expect(b).not.toHaveAttribute('aria-disabled', 'true');
    await page.clock.install();
    await held[0].click();
    await held[2].click();
    await page.clock.fastForward(31000);
    await expect(page.locator('.toast-text').last()).toHaveText(/^(Dauert noch\.|Still working on it\.)$/);
    for (const b of held) {
      await expect(b).toHaveAttribute('aria-disabled', 'true');
      await b.evaluate((n) => n.click());
    }
    await page.clock.fastForward(600000);
    for (const b of held) await expect(b).toHaveAttribute('aria-disabled', 'true');
    // the window loaded anew: still one answer
    const again = await page.evaluate(() => Promise.all([window.gatecontrol.driveOnDemand.deletes('apply', 'sum-640'), window.gatecontrol.driveOnDemand.suspect('upload')]));
    expect(again.map((r) => r.code)).toEqual(['busy', 'busy']);
    expect([await answers('deletes'), await answers('suspect')]).toEqual([1, 1]);
    await app.evaluate(() => globalThis.__gcE2E.driveSyncFake.crash());
    await page.clock.runFor(1000);
    for (const b of held) await expect(b).not.toHaveAttribute('aria-disabled', 'true');
  });

  test('the answer names its question; another one by now, or one that is settled: said', async ({ launchApp, mock }) => {
    await mock.setDrive();
    const { app, page } = await launchApp();
    await setupWithApiKey(page, mock);
    const { card } = await openSync(page);
    await card.locator('.dsv-card-head .sw').click();
    await expect(card.locator('.dsv-pill')).toHaveText(/^(Aktuell|Up to date)$/);
    const toast = page.locator('.toast-text').last();
    const restore = card.locator('[data-key="od-ask-restore"]');
    await app.evaluate(() => globalThis.__gcE2E.driveSyncFake.massDelete(640));
    await expect(restore).toBeVisible();
    await app.evaluate(() => { globalThis.__gcE2E.driveSyncFake.status.massDelete.sum = 'other'; });
    await restore.click();
    await expect(toast).toHaveText(/^(Inzwischen geht es um andere Dateien|It is about other files by now)/);
    await app.evaluate(() => { globalThis.__gcE2E.driveSyncFake.status.massDelete = null; });
    await restore.click();
    await expect(toast).toHaveText(/^(Die Frage ist schon erledigt\.|This question is already settled\.)$/);
    const sums = (await fake(app)).received.filter((m) => m.cmd === 'deletes').map((m) => m.sum);
    expect(sums).toEqual(['sum-640', 'sum-640']);
  });

  test('standing still: a Windows folder comes back, what is online only is named', async ({ launchApp, mock }, ti) => {
    await mock.setDrive();
    const { app, page } = await launchApp();
    await setupWithApiKey(page, mock);
    const { root, card } = await openSync(page);
    await app.evaluate(() => {
      const f = globalThis.__gcE2E.driveSyncFake;
      const k = f.known.get('documents');
      f.known.set('documents', { path: `${f.status.syncRoot}\\Meine Dateien\\Dokumente`, inDrive: true, from: k.path });
      f.left = { count: 2, paths: ['Nur online.txt', 'Steuer\\2024.pdf'] };
    });
    await card.locator('.dsv-card-head .sw').click();
    const row = root.locator('.dod-known [data-known="documents"]');
    await expect(row.locator('.btn')).toBeEnabled();
    await app.evaluate(() => globalThis.__gcE2E.driveSyncFake.pushStatus({ state: 'error', errors: [{ code: 'other_account', message: 'x', at: new Date().toISOString() }] }));
    await expect(card.locator('.dsv-pill')).not.toHaveText(/^(Aktuell|Up to date)$/);
    const back = page.locator('[data-key="od-restore-documents"]');
    await expect(back).toBeEnabled();
    await page.screenshot({ path: ti.outputPath('still-karte.png') });
    await back.click();
    const dlg = page.locator('.dv-dlg');
    await expect(dlg).toContainText(/Alle geladenen Dateien|All loaded files/);
    await page.screenshot({ path: ti.outputPath('still-frage.png') });
    await dlg.locator('[data-key="od-restore-go"]').click();
    await expect(dlg.locator('.dod-paths li')).toHaveText(['Nur online.txt', 'Steuer\\2024.pdf']);
    await page.screenshot({ path: ti.outputPath('still-fehlt.png') });
    await dlg.locator('[data-key="od-left-close"]').click();
    await expect(row.locator('.dsv-state-tx')).toHaveText(/Auf diesem PC|On this PC/);
  });
});
