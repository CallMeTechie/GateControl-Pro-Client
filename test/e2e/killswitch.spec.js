'use strict';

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
});
