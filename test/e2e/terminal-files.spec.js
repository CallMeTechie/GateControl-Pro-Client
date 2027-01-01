'use strict';

const fs = require('fs');
const path = require('path');
const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

// „Dateien“ in the terminal window (the server is the core's fake device, core test/fixtures/files-server.js):
//   - the button only when GateControl offers files; beside the terminal and alone from the page „Fernzugriff“;
//   - upload through the window of Windows (here: queued paths), links named, progress, stop; download into „Downloads“;
//   - F2, Entf, Strg+C, Strg+X, Strg+A, arrows, Strg+S; text, pictures, ZIP, search, rights, path into the terminal;
//   - as administrator; the access withdrawn; closing with an unsaved text asks; CSP without a violation.
// GC_SHOTS=<folder>: writes pictures of the surface.

const HOME = '/home/demo/webseite';
const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAFklEQVR4nGNk+M/AwMDAxMDAwMDAAAANHQEDasKb6QAAAABJRU5ErkJggg==', 'base64');

function fill(f) {
  f.home = HOME;
  const day = 86400;
  const now = Math.floor(Date.now() / 1000);
  f.dir(`${HOME}/bilder`, { mtime: now - 3 * day });
  f.dir(`${HOME}/css`, { mtime: now - 9 * day });
  f.put(`${HOME}/index.html`, '<p>Hallo</p>\n', { mtime: now - 3600 });
  f.put(`${HOME}/kontakt.html`, '<form></form>\n');
  f.put(`${HOME}/logo.png`, PNG, { mtime: now - 5 * day });
  f.put(`${HOME}/notizen.txt`, 'Notizen zur Webseite\n\n- Logo austauschen\n', { mtime: now - day });
  f.put(`${HOME}/start.sh`, '#!/bin/sh\n', { mode: 0o755, mtime: now - 12 * day });
}

async function shot(win, name) {
  const dir = process.env.GC_SHOTS;
  if (!dir) return;
  fs.mkdirSync(dir, { recursive: true });
  for (const theme of ['hell', 'dunkel']) {
    await win.evaluate((t) => { if (t === 'hell') document.documentElement.setAttribute('data-theme', 'light'); else document.documentElement.removeAttribute('data-theme'); }, theme);
    await win.waitForTimeout(120);
    await win.screenshot({ path: path.join(dir, `${name}-${theme}.png`) });
  }
  await win.evaluate(() => document.documentElement.removeAttribute('data-theme'));
}

async function openRemote(page) {
  await page.evaluate(() => window.gatecontrol.locale.set('de'));
  await page.locator('#nav-rdp').click();
  await page.locator('#rdp-list [data-ssh="2"]').click();
}
async function windowFrom(app, page, sel) {
  const [win] = await Promise.all([app.waitForEvent('window'), page.locator(sel).click()]);
  await win.waitForLoadState('domcontentloaded');
  win.csp = [];
  win.on('console', (m) => { if (/Content Security Policy|Refused to/i.test(m.text())) win.csp.push(m.text()); });
  win.on('pageerror', (e) => win.csp.push(String(e)));
  return win;
}
async function start({ launchApp, mock }, opts = {}, sel = '#ssh-connect') {
  const term = await mock.setTerm();
  const f = term.srv.withFiles({ mode: 'control', sudo: true, ...opts });
  fill(f);
  const a = await launchApp();
  const downloads = path.join(a.dir, 'Downloads'); // of the stand-in for gc-files-helper.exe (app-hooks.js)
  await setupWithApiKey(a.page, mock);
  await openRemote(a.page);
  const win = await windowFrom(a.app, a.page, sel);
  return { ...a, term, f, win, downloads, area: win.locator('.files') };
}
/** The X of the window. */
const closeWindow = (app) => app.evaluate(({ BrowserWindow }) => { BrowserWindow.getAllWindows().find((w) => /terminal\.html/.test(w.webContents.getURL())).close(); });
const row = (area, name) => area.locator('.rf-row', { has: area.page().locator('.rf-nm').getByText(name, { exact: true }) });
const names = (area) => area.locator('.rf-row:not(.is-head) .rf-nm b').allTextContents();

test('an older GateControl: no button, neither on the page nor in the window', async ({ launchApp, mock }) => {
  await mock.setTerm();
  const { app, page } = await launchApp();
  await setupWithApiKey(page, mock);
  await openRemote(page);
  await expect(page.locator('#ssh-connect')).toBeVisible();
  await expect(page.locator('#ssh-files')).toHaveCount(0);
  const win = await windowFrom(app, page, '#ssh-connect');
  await expect(win.locator('#st-state')).toHaveText('Verbunden');
  await expect(win.locator('#btn-files')).toBeHidden();
});

test('beside the terminal: list, upload, download, stop, keys', async ({ launchApp, mock }) => {
  const s = await start({ launchApp, mock });
  const { win, area, f, term, app, downloads } = s;
  expect(term.srv.connects[0].files).toBe(true);
  await expect(win.locator('#st-state')).toHaveText('Verbunden');
  term.srv.sockets[0].send(Buffer.from('demo@debian:~/webseite$ '));
  await expect(win.locator('.xterm-rows')).toContainText('demo@debian');
  await shot(win, '1-terminal');
  await win.locator('#btn-files').click();
  await expect(row(area, 'index.html')).toBeVisible();
  expect(await names(area)).toEqual(['bilder', 'css', 'index.html', 'kontakt.html', 'logo.png', 'notizen.txt', 'start.sh']);
  expect(f.refs.size).toBe(1);
  // the terminal goes on beside it, and typing there still arrives
  const t = await win.locator('.term').boundingBox();
  const a = await area.boundingBox();
  expect(t.x + t.width).toBeLessThanOrEqual(a.x + 1);
  await win.locator('.xterm-helper-textarea').focus();
  await win.keyboard.type('ls');
  await expect.poll(() => term.srv.received.filter((m) => m.bin).map((m) => m.bin).join('')).toContain('ls');

  // upload: a folder with a link in it
  const up = path.join(s.dir, 'auswahl', 'fotos');
  fs.mkdirSync(path.join(up, 'leer'), { recursive: true });
  fs.writeFileSync(path.join(up, 'garten.jpg'), 'jpg');
  fs.symlinkSync(s.dir, path.join(up, 'raus'), 'junction');
  await s.answerOpenDialogs([up]);
  await area.locator('.rf-head button[aria-label="Mehr"]').click();
  await area.locator('.rf-menu button', { hasText: 'Ordner hochladen' }).click();
  await expect(area.locator('dialog')).toContainText('fotos/raus');
  await area.locator('dialog button', { hasText: 'Schließen' }).click();
  await expect.poll(() => String(f.read(`${HOME}/fotos/garten.jpg`))).toBe('jpg');
  await expect.poll(() => f.has(`${HOME}/fotos/leer`)).toBe(true);
  expect(f.has(`${HOME}/fotos/raus`)).toBe(false);

  // a large one: progress, then stopped; nothing of it stays
  const big = path.join(s.dir, 'auswahl', 'sommerfest-video.mp4');
  fs.writeFileSync(big, Buffer.alloc(6 * 1024 * 1024));
  f.onPart = (n, { req, res }) => { if (req.url.includes('at=0')) return undefined; res.on('close', () => {}); return n < 3 ? undefined : { status: 429, code: 'busy' }; };
  await s.answerOpenDialogs([big]);
  await area.locator('.rf-tools button', { hasText: 'Hochladen' }).click();
  await expect(area.locator('.rf-up.is-run small')).toContainText(/%|versucht|neu/i);
  await shot(win, '4-hochladen');
  await area.locator('.rf-up.is-run button').click();
  await expect.poll(() => f.ops.some((o) => o.op === 'upload_cancel')).toBe(true);
  expect(f.has(`${HOME}/sommerfest-video.mp4`)).toBe(false);
  f.onPart = null;

  // a stopped download whose file was finished already and changed since: said until it is closed
  await app.evaluate(({ ipcMain }) => {
    const act = ipcMain._invokeHandlers.get('files:act');
    ipcMain._invokeHandlers.set('files:act', (e, tab, ...x) => { ipcMain._invokeHandlers.set('files:act', act); e.sender.send('files:kept', { tab, name: 'be<b>richt</b>.txt' }); return act(e, tab, ...x); });
  });
  await area.locator('.rf-head button[aria-label="Neu laden"], .rf-head button[aria-label="Aktualisieren"]').first().click();
  await expect(area.locator('.files-kept')).toContainText('„be<b>richt</b>.txt“ liegt trotzdem in „Downloads“');
  if (process.env.GC_SHOTS) await win.screenshot({ path: `${process.env.GC_SHOTS}/dateien-bleibt.png` });
  await area.locator('.files-kept button').click();
  await expect(area.locator('.files-kept')).toHaveCount(0);

  // download: into „Downloads“, a name Windows does not take is changed and said
  f.put(`${HOME}/12:30.log`, 'log');
  await area.locator('.rf-head button[aria-label="Neu laden"], .rf-head button[aria-label="Aktualisieren"]').first().click();
  await row(area, '12:30.log').click({ button: 'right' });
  await shot(win, '3-menue');
  await area.locator('.rf-menu button', { hasText: 'Herunterladen' }).click();
  await expect(area.locator('.rf-up.is-done', { hasText: '12:30.log' })).toContainText('Gespeichert als „12_30.log“');
  expect(fs.readFileSync(path.join(downloads, '12_30.log'), 'utf8')).toBe('log');
  await area.locator('.rf-link', { hasText: 'Im Ordner zeigen' }).click();
  // shown by the helper (the stand-in notes which file)
  await expect.poll(() => { try { return fs.readFileSync(path.join(s.dir, 'shown.txt'), 'utf8'); } catch { return ''; } }).toBe(path.join(downloads, '12_30.log'));
  await shot(win, '5-heruntergeladen');

  // a drive that cannot keep the mark „from the internet“ (the answer of the main process, as it comes from such a drive)
  await app.evaluate(({ ipcMain }) => {
    const real = ipcMain._invokeHandlers.get('files:save');
    ipcMain.removeHandler('files:save');
    ipcMain.handle('files:save', async (...x) => { const r = await real(...x); ipcMain.removeHandler('files:save'); ipcMain.handle('files:save', (...y) => real(...y)); return { ok: { ...r.ok, unmarked: true } }; });
  });
  await row(area, 'start.sh').click({ button: 'right' });
  await area.locator('.rf-menu button', { hasText: 'Herunterladen' }).click();
  await expect(area.locator('.rf-up.is-done', { hasText: 'start.sh' })).toContainText('Windows warnt deshalb beim Öffnen nicht');
  await shot(win, '13-ohne-kennzeichnung');

  // keys, only in the list
  await row(area, 'kontakt.html').locator('.rf-open').focus();
  await win.keyboard.press('F2');
  await area.locator('dialog input').fill('impressum.html');
  await win.keyboard.press('Enter');
  await expect(row(area, 'impressum.html')).toBeVisible();
  await expect(row(area, 'kontakt.html')).toHaveCount(0);
  await row(area, 'impressum.html').locator('.rf-open').focus();
  await win.keyboard.press('ArrowDown');
  await expect(win.locator(':focus')).toContainText('index.html');
  await win.keyboard.press('Control+x');
  await area.locator('dialog .rf-pick button', { hasText: 'css' }).click();
  await area.locator('dialog .rf-acts .is-pri').click();
  await expect(row(area, 'index.html')).toHaveCount(0);
  expect(f.has(`${HOME}/css/index.html`)).toBe(true);
  await row(area, 'start.sh').locator('.rf-open').focus();
  await win.keyboard.press('Control+c');
  await area.locator('dialog .rf-acts .is-pri').click();
  await expect(row(area, 'start (2).sh')).toBeVisible();
  await row(area, 'start (2).sh').locator('.rf-open').focus();
  await win.keyboard.press('Delete');
  await shot(win, '6-loeschen');
  await area.locator('dialog .is-danger').click();
  await expect(row(area, 'start (2).sh')).toHaveCount(0);
  await row(area, 'start.sh').locator('.rf-open').focus();
  await win.keyboard.press('Control+a');
  await expect(area.locator('.rf-sel b')).toContainText(/ausgewählt/);
  await area.locator('.rf-sel button[aria-label="Auswahl aufheben"]').click();

  // the path into the terminal: quoted, nothing is run
  const before = term.srv.received.length;
  await row(area, 'start.sh').click({ button: 'right' });
  await area.locator('.rf-menu button', { hasText: 'ins Terminal' }).click();
  await expect.poll(() => term.srv.received.slice(before).map((m) => m.bin || '').join('')).toBe(`'${HOME}/start.sh' `);

  // closed: the terminal has the whole width again
  await win.locator('#btn-files').click();
  await expect(area).toBeHidden();
  await expect.poll(async () => (await win.locator('.term').boundingBox()).width).toBeGreaterThan(900);
  expect(win.csp).toEqual([]);
});

test('files alone: text, picture, ZIP, search, rights; closing with an unsaved text asks', async ({ launchApp, mock }) => {
  const s = await start({ launchApp, mock }, {}, '#ssh-files');
  const { win, area, f, app, page, term, downloads } = s;
  expect(term.srv.connects.length).toBe(0);
  await expect(row(area, 'notizen.txt')).toBeVisible();
  expect(term.srv.fileTickets).toEqual([{}]);
  await expect(win.locator('#btn-copy')).toBeHidden();
  await shot(win, '7-nur-dateien');
  if (process.env.GC_SHOTS) await page.screenshot({ path: path.join(process.env.GC_SHOTS, '2-fernzugriff.png') });

  await row(area, 'notizen.txt').locator('.rf-open').click();
  const text = area.locator('textarea');
  await expect(text).toHaveValue(/Logo austauschen/);
  await text.press('Control+End');
  await win.keyboard.type('- Kontaktformular testen');
  await shot(win, '8-text');
  await win.keyboard.press('Control+s');
  await expect.poll(() => String(f.read(`${HOME}/notizen.txt`))).toContain('Kontaktformular testen');
  await expect(area.locator('.rf-state')).toHaveText('');
  await win.keyboard.type('!');
  await closeWindow(app);
  await expect(win.locator('#dlg-title')).toHaveText('Noch nicht fertig');
  await win.locator('#dlg .btn-pri').click();
  await win.keyboard.press('Control+s');
  await expect.poll(() => String(f.read(`${HOME}/notizen.txt`))).toContain('testen!');
  await area.locator('.rf-edit .rf-back-on').click();

  await row(area, 'logo.png').locator('.rf-open').click();
  await expect(area.locator('.rf-stage img')).toHaveJSProperty('naturalWidth', 2);
  await area.locator('.rf-edit .rf-head button').first().click();

  await row(area, 'css').locator('input').check();
  await area.locator('.rf-sel button', { hasText: 'Herunterladen' }).click();
  await expect(area.locator('.rf-up.is-done')).toContainText('css.zip');
  expect(fs.readdirSync(downloads)).toEqual(['css.zip']);

  await area.locator('.rf-head button[aria-label="Suchen"]').click();
  await area.locator('.rf-find input').fill('html');
  await win.keyboard.press('Enter');
  await expect(area.locator('.rf-row.is-found')).toHaveCount(2);
  await win.keyboard.press('Escape');

  await row(area, 'start.sh').click({ button: 'right' });
  await expect(area.locator('.rf-menu')).not.toContainText('ins Terminal');
  await area.locator('.rf-menu button', { hasText: 'Rechte' }).click();
  await area.locator('dialog input[type="checkbox"]').nth(4).check();
  await area.locator('dialog .is-pri').click();
  await expect.poll(() => f.ops.some((o) => o.op === 'chmod' && o.mode === 0o775)).toBe(true);
  expect(win.csp).toEqual([]);
  // nothing open any more: the window closes without a question
  const closed = win.waitForEvent('close');
  await closeWindow(app);
  await closed;
  await expect.poll(() => f.ops.at(-1).op).toBe('bye');
});

test('as administrator; withdrawn; opened again', async ({ launchApp, mock }) => {
  const s = await start({ launchApp, mock }, {}, '#ssh-files');
  const { win, area, f, term } = s;
  await area.locator('.rf-crumbs button').first().click();
  await row(area, 'root').locator('.rf-open').click();
  await expect(area.locator('.rf-empty.is-err')).toContainText('Keine Rechte');
  await shot(win, '9-keine-rechte');
  await area.locator('.rf-empty button', { hasText: 'Als Administrator' }).click();
  await area.locator('dialog input[type="password"]').fill('geheim');
  await shot(win, '10-passwort');
  await win.keyboard.press('Enter');
  await expect(area.locator('.rf-root')).toBeVisible();
  await shot(win, '11-administrator');
  expect(f.ops.filter((o) => o.password).length).toBe(1);

  f.end();
  await area.locator('.rf-crumbs button').first().click();
  await expect(area.locator('.rf-empty.is-err')).toContainText('Beendet');
  await expect(area.locator('.rf-root')).toBeHidden();
  await shot(win, '12-beendet');
  f.over = null;
  await area.locator('.rf-empty button', { hasText: 'Neu öffnen' }).click();
  await expect(row(area, 'index.html')).toBeVisible();
  expect(term.srv.fileTickets.length).toBe(2);
  const log = fs.readdirSync(s.dir, { recursive: true }).filter((x) => /\.log$/.test(String(x))).map((x) => fs.readFileSync(path.join(s.dir, String(x)), 'utf8')).join('\n');
  expect(log).not.toMatch(/geheim|FFFFFFFF|index\.html/);
  expect(win.csp).toEqual([]);
});

test('only to look at: nothing that changes; the device wants a confirmation', async ({ launchApp, mock }) => {
  const term = await mock.setTerm();
  const f = term.srv.withFiles({ mode: 'view', sudo: false });
  fill(f);
  term.srv.confirm = true;
  const { app, page, answerDialogs, dialogs } = await launchApp();
  await setupWithApiKey(page, mock);
  await openRemote(page);
  await answerDialogs([0]);
  const win = await windowFrom(app, page, '#ssh-files');
  const area = win.locator('.files');
  await expect(row(area, 'index.html')).toBeVisible();
  // the app itself asked, not the page
  expect((await dialogs()).at(-1).message).toContain('pi-werkstatt');
  expect(term.srv.fileTickets).toEqual([{}, { confirm: true }]);
  await expect(area.locator('.rf-tools')).toContainText('nur ansehen');
  await row(area, 'index.html').locator('.rf-open').focus();
  await win.keyboard.press('Delete');
  await win.keyboard.press('F2');
  await expect(area.locator('dialog')).toHaveCount(0);
});

test('two tabs: a question of the one behind waits until it is in front; a taken name is asked, never written over', async ({ launchApp, mock }) => {
  const s = await start({ launchApp, mock }, {}, '#ssh-files');
  const { win, f, page } = s;
  const first = win.locator('.files').nth(0);
  await expect(row(first, 'index.html')).toBeVisible();
  // the answer to the upload comes only when the other tab is in front
  let go = null;
  f.onOp = (b, res) => {
    if (b.op !== 'upload' || go) return false;
    go = () => { res.writeHead(409, { 'content-type': 'application/json' }); res.end(JSON.stringify({ ok: false, error: 'exists' })); };
    return true;
  };
  const up = path.join(s.dir, 'index.html');
  fs.writeFileSync(up, 'neu');
  await s.answerOpenDialogs([up]);
  await first.locator('.rf-tools button', { hasText: 'Hochladen' }).click();
  await expect.poll(() => !!go).toBe(true);
  await page.locator('#ssh-files').click();
  await expect(win.locator('.tab')).toHaveCount(2);
  const second = win.locator('.files').nth(1);
  await expect(row(second, 'index.html')).toBeVisible();
  await expect(first).toBeHidden();
  go();
  await win.waitForTimeout(500);
  await expect(win.locator('dialog')).toHaveCount(0);
  await win.locator('.tab').nth(0).click();
  await expect(first.locator('dialog')).toContainText('index.html');
  // while it is open, its tab stays in front
  await win.evaluate(() => document.querySelectorAll('.tab')[1].click());
  await expect(first).toBeVisible();
  await first.locator('dialog .is-pri').click();
  await expect.poll(() => String(f.read(`${HOME}/index (2).html`))).toBe('neu');
  expect(String(f.read(`${HOME}/index.html`))).toContain('Hallo');
  await expect(second).toBeVisible();
  // closing one tab leaves the other
  await win.locator('.tab').nth(0).locator('.tclose').click();
  await expect(win.locator('.tab')).toHaveCount(1);
  await expect(row(win.locator('.files'), 'index.html')).toBeVisible();
  expect(win.csp).toEqual([]);
});

test('a chosen link is named first; the window loads nothing foreign', async ({ launchApp, mock }) => {
  const s = await start({ launchApp, mock }, {}, '#ssh-files');
  const { win, area, f } = s;
  await expect(row(area, 'index.html')).toBeVisible();
  const target = path.join(s.dir, 'ziel');
  fs.mkdirSync(target);
  fs.writeFileSync(path.join(target, 'x.txt'), 'x');
  fs.symlinkSync(target, path.join(s.dir, 'link'), 'junction');
  await s.answerOpenDialogs([path.join(s.dir, 'link')]);
  await area.locator('.rf-head button[aria-label="Mehr"]').click();
  await area.locator('.rf-menu button', { hasText: 'Ordner hochladen' }).click();
  await expect(area.locator('dialog')).toContainText('Verknüpfung');
  await area.locator('dialog button', { hasText: 'Abbrechen' }).click();
  expect(f.ops.some((o) => o.op === 'folders' || o.op === 'upload')).toBe(false);

  // the whole network of this window is what lies in the app: no other file, no server (file://server would sign in there)
  const other = path.join(s.dir, 'fremd.png');
  fs.writeFileSync(other, PNG);
  const loads = (u) => win.evaluate((x) => new Promise((ok) => { const i = new Image(); i.onload = () => ok('geladen'); i.onerror = () => ok('nein'); i.src = x; setTimeout(() => ok('nein'), 3000); }), u);
  expect(await loads(require('url').pathToFileURL(other).href)).toBe('nein');
  expect(await loads('file://angreifer.invalid/s/x.png')).toBe('nein');

  // both were refused; a blob of the page still shows (the pictures of the other test)
});

test('the helper does not start: said, nothing saved, the rest goes on', async ({ launchApp, mock }) => {
  const s = await start({ launchApp, mock }, {}, '#ssh-files');
  const { win, area, app } = s;
  await app.evaluate(() => { globalThis.__gcE2E.filesHelper = 'not_safe'; });
  await row(area, 'index.html').click({ button: 'right' });
  await area.locator('.rf-menu button', { hasText: 'Herunterladen' }).click();
  await expect(area.locator('.rf-up.is-failed')).toContainText('portablen Fassung');
  await shot(win, '14-kein-helfer');
  expect(fs.existsSync(s.downloads)).toBe(false);
  await row(area, 'notizen.txt').locator('.rf-open').click();
  await expect(area.locator('textarea')).toHaveValue(/Logo/);
});

test('the app gets another sign-in: terminal and files end, the window says why', async ({ launchApp, mock }) => {
  const { page, win, area, f } = await start({ launchApp, mock });
  await win.locator('#btn-files').click();
  await expect(row(area, 'index.html')).toBeVisible();
  const setup = () => page.evaluate((url) => window.gatecontrol.server.setup({ url, apiKey: 'gc_another_token' }), mock.url);
  // a setup that does not work changes nothing: what runs goes on
  expect((await setup()).success).toBe(false);
  await row(area, 'notizen.txt').locator('.rf-open').click();
  await expect(area.locator('textarea')).toHaveValue(/Logo/);
  const asked = f.ops.length;
  mock.addToken('gc_another_token');
  expect((await setup()).success).toBe(true);
  await expect(win.locator('#dlg-title')).toHaveText('Die Sitzungen sind beendet');
  if (process.env.GC_SHOTS) await win.screenshot({ path: `${process.env.GC_SHOTS}/serverwechsel.png` });
  await expect(win.locator('#tab-list .tab')).toHaveCount(0);
  await expect(win.locator('.files')).toHaveCount(0);
  expect(f.ops.slice(asked).filter((o) => !['bye', 'list'].includes(o.op))).toEqual([]);
  // the window may be gone before the click has returned
  await Promise.all([win.waitForEvent('close'), win.locator('#moved-close').click().catch(() => {})]);
});
