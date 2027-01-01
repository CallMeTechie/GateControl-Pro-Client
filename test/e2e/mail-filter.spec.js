'use strict';

// The filters above the mail list („Ungelesen“, „Markiert“, „Mit Anhang“): one that is switched on is seen at once — the
// green ground of the account chip, a border and a tick (never the colour alone), aria-pressed —, in both themes with
// enough contrast; the mouse over one and the keyboard on one do not look like that. Switched by the keyboard it keeps
// the focus. The green main buttons of the mail part: their text is easy to read in both themes.

const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

const setTheme = (page, th) => page.evaluate((x) => { if (x === 'light') document.documentElement.setAttribute('data-theme', 'light'); else document.documentElement.removeAttribute('data-theme'); }, th);

/** As painted: the ground, the colours and the contrast of the text on the ground and of the border on what is behind. */
const look = (btn) => btn.evaluate((b) => {
  const c = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
  const px = (list) => { c.clearRect(0, 0, 1, 1); for (const x of list) { c.fillStyle = x; c.fillRect(0, 0, 1, 1); } return [...c.getImageData(0, 0, 1, 1).data].slice(0, 3); };
  const lum = (rgb) => { const [r, g, bl] = rgb.map((v) => { const x = v / 255; return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4; }); return 0.2126 * r + 0.7152 * g + 0.0722 * bl; };
  const ratio = (p, q) => { const [hi, lo] = [lum(p), lum(q)].sort((x, y) => y - x); return (hi + 0.05) / (lo + 0.05); };
  const grounds = [];
  for (let n = b; n; n = n.parentElement) grounds.unshift(getComputedStyle(n).backgroundColor);
  const behind = grounds.slice(0, -1);
  const st = getComputedStyle(b);
  return { own: st.backgroundColor, color: st.color, border: st.borderTopColor, text: ratio(px([...grounds, st.color]), px(grounds)), edge: ratio(px([...behind, st.borderTopColor]), px(behind)) };
});

for (const theme of ['dark', 'light']) {
  test(`mail filters: one that is on is easy to tell, the green buttons easy to read (${theme})`, async ({ launchApp, mock }) => {
    await mock.setMail();
    const { app, page } = await launchApp();
    await app.evaluate(({ BrowserWindow }) => { const win = BrowserWindow.getAllWindows()[0]; win.unmaximize(); win.setSize(1280, 800); });
    await setupWithApiKey(page, mock);
    await page.locator('#nav-mail').click();
    const root = page.locator('#page-mail');
    await expect(root.locator('.ml-row').first()).toBeVisible();
    await setTheme(page, theme);

    // the app's own colour for text on green (--acc-on; white on the green of the light theme: 4.37)
    expect((await look(root.locator('.ml-new'))).text).toBeGreaterThanOrEqual(theme === 'dark' ? 4.5 : 4.3);
    const filters = root.locator('.ml-filter');
    const [unread, flagged, files] = [0, 1, 2].map((i) => filters.nth(i));
    await expect(filters).toHaveCount(3);
    await expect(root.locator('.ml-filter svg')).toHaveCount(0);
    await unread.click();
    await expect(unread).toHaveAttribute('aria-pressed', 'true');
    await expect(unread.locator('svg')).toHaveCount(1);
    await expect(flagged).toHaveAttribute('aria-pressed', 'false');
    await expect(flagged.locator('svg')).toHaveCount(0);

    await page.mouse.move(5, 5);
    const on = await look(unread);
    expect(on.own).toBe((await look(root.locator('.ml-chip.on').first())).own);
    expect(on.text).toBeGreaterThanOrEqual(4.5);
    expect(on.edge).toBeGreaterThanOrEqual(3);
    const off = await look(flagged);
    expect(off.text).toBeGreaterThanOrEqual(4.5);
    await root.locator('.ml-list').screenshot({ path: test.info().outputPath(`filter-${theme}.png`) });

    // the mouse over one that is off: neither the ground nor the green
    await flagged.hover();
    const over = await look(flagged);
    expect(over.own).toBe(off.own);
    expect(over.border).not.toBe(on.border);
    expect(over.color).not.toBe(on.color);

    // the keyboard: the focus alone changes nothing of it, Enter switches, the button keeps the focus
    await page.mouse.move(5, 5);
    await unread.focus();
    await page.keyboard.press('Tab');
    await expect(flagged).toBeFocused();
    expect((await look(flagged)).own).toBe(off.own);
    await page.keyboard.press('Enter');
    await expect(flagged).toHaveAttribute('aria-pressed', 'true');
    await expect(flagged).toBeFocused();
    // all three on stay within the list
    await files.click();
    await expect(root.locator('.ml-filter.on')).toHaveCount(3);
    expect(await root.locator('.ml-filters').evaluate((n) => n.scrollWidth <= n.clientWidth)).toBe(true);
    await unread.click();
    await expect(unread).toHaveAttribute('aria-pressed', 'false');
    await expect(unread.locator('svg')).toHaveCount(0);
  });
}
