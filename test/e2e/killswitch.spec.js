'use strict';

const fs = require('fs');
const path = require('path');

// The kill switch in the window: the switch shows what the person wants, the status bar says where that differs from what is
// so (the firewall is a fake, support/app-hooks.js). After an error a notification says whether it still blocks.

const { test, expect } = require('./support/fixtures');
const { setupWithApiKey, openSettingsTab } = require('./support/ui');

const isOn = (sw, on) => expect(sw).toHaveAttribute('aria-checked', String(on));

test.describe('kill switch', () => {
  test('on blocks at once, off', async ({ launchApp, mock }) => {
    const { page, events } = await launchApp();
    await setupWithApiKey(page, mock);
    await openSettingsTab(page, 'sec');
    const sw = page.locator('#killswitch-toggle');
    const bar = page.locator('#sb-ks');
    await expect(bar).toHaveText(/Kill-Switch aus|Kill switch off/);
    await sw.click();
    await isOn(sw, true);
    await expect.poll(() => events().map((e) => e.type)).toContain('killswitch.enable');
    await expect(bar).toHaveText(/^(Kill-Switch an|Kill switch on)$/);
    await expect(page.locator('#ks-chip')).toHaveClass(/c-ok/);
    await sw.click();
    await isOn(sw, false);
    await expect(bar).toHaveText(/Kill-Switch aus|Kill switch off/);
  });

  for (const so of ['blocking', 'open']) {
    test(`off does not work completely, ${so}: the switch follows, a notification says it`, async ({ launchApp, mock }) => {
      const { app, page } = await launchApp();
      await setupWithApiKey(page, mock);
      await openSettingsTab(page, 'sec');
      const sw = page.locator('#killswitch-toggle');
      const toasts = () => app.evaluate(() => JSON.stringify(globalThis.__gcE2E.toasts || []));
      await sw.click();
      await isOn(sw, true);
      await app.evaluate((_e, v) => { globalThis.__gcE2E.killSwitchStuck = v; }, so);
      await sw.click();
      if (so === 'blocking') {
        await expect.poll(toasts).toMatch(/sperrt weiter|still blocks/);
        await isOn(sw, true);
        await expect(page.locator('#sb-ks')).toHaveText(/^(Kill-Switch an|Kill switch on)$/);
      } else {
        await expect.poll(toasts).toMatch(/sperrt nicht mehr|no longer blocks/);
        await isOn(sw, false);
        await expect(page.locator('#sb-ks')).toHaveText(/Kill-Switch aus|Kill switch off/);
      }
      const wanted = () => page.evaluate(() => window.gatecontrol.config.get('tunnel.killSwitch'));
      await expect.poll(wanted).toBe(so === 'blocking');
      // the page is loaded again: the same
      await app.evaluate(() => { globalThis.__gcE2E.killSwitchStuck = null; });
      await page.reload();
      await openSettingsTab(page, 'sec');
      await isOn(sw, so === 'blocking');
    });
  }

  test('off, and GateControl Community goes on blocking: a notification says so and how to unblock it there', async ({ launchApp, mock }) => {
    const { app, page } = await launchApp();
    await setupWithApiKey(page, mock);
    await openSettingsTab(page, 'sec');
    const sw = page.locator('#killswitch-toggle');
    await sw.click();
    await isOn(sw, true);
    await app.evaluate(() => { globalThis.__gcE2E.otherBlocks = true; });
    await sw.click();
    await isOn(sw, false);
    await expect.poll(() => app.evaluate(() => JSON.stringify(globalThis.__gcE2E.toasts || []))).toMatch(/GateControl Community (sperrt das Internet weiter|goes on blocking)/);
  });

  // on Windows a virus scanner can hold the settings file: here a folder stands in its place, nothing can be written over it
  test('the settings file is held: the app goes on, „on“ does not count, other settings are written later', async ({ launchApp, mock }) => {
    const { app, page, dir } = await launchApp();
    await setupWithApiKey(page, mock);
    await openSettingsTab(page, 'sec');
    const file = path.join(dir, 'userData', 'gatecontrol-pro-config.json');
    const aside = `${file}.aside`;
    const get = (key) => page.evaluate((k) => window.gatecontrol.config.get(k), key);
    const blocking = () => app.evaluate(() => JSON.stringify(globalThis.__gcE2E.toasts || []));
    fs.renameSync(file, aside);
    fs.mkdirSync(file);
    await page.evaluate(() => window.gatecontrol.config.set('app.theme', 'light'));
    expect(await get('app.theme')).toBe('light');
    const sw = page.locator('#killswitch-toggle');
    await sw.click();
    await expect.poll(blocking, { timeout: 15000 }).toMatch(/ließ sich nicht einschalten|could not be turned on/);
    await isOn(sw, false);
    expect(await get('tunnel.killSwitch')).toBe(false);
    // free again
    fs.rmdirSync(file);
    fs.renameSync(aside, file);
    const old = fs.readFileSync(file, 'hex');
    await expect.poll(() => fs.readFileSync(file, 'hex') !== old, { timeout: 30000 }).toBe(true);
    expect(await get('app.theme')).toBe('light');
    expect(await get('server.url')).toBe(mock.url);
    await sw.click();
    await isOn(sw, true);
    await expect.poll(() => get('tunnel.killSwitch')).toBe(true);
  });

  test('the settings file is held when the app starts: it waits, and nothing is missing', async ({ launchApp, mock }) => {
    const first = await launchApp();
    await setupWithApiKey(first.page, mock);
    await first.page.evaluate(() => window.gatecontrol.config.set('app.theme', 'light'));
    await first.app.evaluate(({ app }) => { app.isQuitting = true; app.quit(); }).catch(() => {});
    await first.exited;
    const file = path.join(first.dir, 'userData', 'gatecontrol-pro-config.json');
    const log = path.join(first.dir, 'userData', 'logs', 'main.log');
    const waits = () => /cannot be opened just now/.test(fs.readFileSync(log, 'utf8'));
    expect(waits()).toBe(false);
    fs.renameSync(file, `${file}.aside`);
    fs.mkdirSync(file);
    let waited = false;
    const free = setInterval(() => {
      if (!waits()) return;
      waited = true;
      clearInterval(free);
      fs.rmdirSync(file);
      fs.renameSync(`${file}.aside`, file);
    }, 50);
    try {
      const { page } = await launchApp({ again: first.dir });
      expect(waited).toBe(true);
      await expect(page.locator('#page-status')).toHaveClass(/active/);
      expect(await page.evaluate(() => window.gatecontrol.config.get('app.theme'))).toBe('light');
      expect(await page.evaluate(() => window.gatecontrol.config.get('server.url'))).toBe(mock.url);
    } finally { clearInterval(free); }
  });
});
