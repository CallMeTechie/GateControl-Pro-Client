'use strict';

const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

// "Fotos" over the end of a month (the core's fake Drive server, support/drive-mock.js): the large view goes on to the next
// month and back, loads the next page before the last photo (120 in a page), and Umschalt + click takes the whole range.
// The photos have fixed times, so the months do not depend on the day the test runs.

const HOUR = 3600000;
const at = (month, day) => new Date(2026, month - 1, day, 12).getTime();

async function openPhotos(page) {
  await expect(page.locator('#nav-drive')).toBeVisible();
  await page.locator('#nav-drive').click();
  const root = page.locator('#page-drive');
  const files = root.locator('.dv-pages [data-page="files"]');
  await expect(files.or(root.locator('.dv-gate:visible')).first()).toBeVisible();
  if (await files.isVisible()) await files.click();
  await root.locator('.dv-tool[data-view="photos"]').click();
  const pv = root.locator('.dpv');
  await expect(pv).toBeVisible();
  return pv;
}

test.describe('drive: photos over the end of a month', () => {
  test('the large view goes on to the next month and back; Umschalt takes the range over both', async ({ launchApp, mock }) => {
    const d = await mock.setDrive({ features: ['photos', 'albums'] });
    const bilder = d.srv.mutate.dir(1, 'Bilder');
    for (let i = 1; i <= 3; i++) d.srv.mutate.photo(bilder.id, `Nov_${i}.jpg`, { takenAt: at(11, 15) - i * HOUR });
    for (let i = 1; i <= 3; i++) d.srv.mutate.photo(bilder.id, `Okt_${i}.jpg`, { takenAt: at(10, 15) - i * HOUR });
    const { page } = await launchApp();
    await setupWithApiKey(page, mock);
    const pv = await openPhotos(page);
    const november = pv.locator('.dpv-month[data-month="2026-11"] .dpv-tile');
    const october = pv.locator('.dpv-month[data-month="2026-10"] .dpv-tile');
    await expect(november).toHaveCount(3);
    await expect(october).toHaveCount(3);

    await november.nth(2).click();
    const light = page.locator('.dv-dlg.dpv-light');
    const name = light.locator('.dv-dlg-h');
    await expect(name).toHaveText('Nov_3.jpg');
    await expect(light.locator('.dpv-meta')).toContainText('3 / 7'); // with Foto.jpg of the mock
    await light.locator('.dpv-nav.is-next').click();
    await expect(name).toHaveText('Okt_1.jpg');
    await page.keyboard.press('ArrowRight');
    await expect(name).toHaveText('Okt_2.jpg');
    await page.keyboard.press('ArrowLeft');
    await page.keyboard.press('ArrowLeft');
    await expect(name).toHaveText('Nov_3.jpg');
    await page.keyboard.press('ArrowLeft');
    await page.keyboard.press('ArrowLeft');
    await expect(name).toHaveText('Nov_1.jpg');
    await expect(light.locator('.dpv-nav.is-prev')).toBeDisabled();
    // to the very last one: it ends there
    for (let i = 0; i < 6; i++) await page.keyboard.press('ArrowRight');
    await expect(name).toHaveText('Foto.jpg');
    await expect(light.locator('.dpv-nav.is-next')).toBeDisabled();
    await page.keyboard.press('ArrowRight');
    await expect(name).toHaveText('Foto.jpg');
    await page.keyboard.press('Escape');

    await pv.locator('.dpv-head .btn', { hasText: /Auswählen|Select/ }).click();
    await november.nth(1).click();
    await october.nth(1).click({ modifiers: ['Shift'] });
    await expect(pv.locator('.dpv-tile.is-sel')).toHaveCount(4);
    await expect(november.nth(0)).not.toHaveClass(/is-sel\b/);
    await expect(october.nth(2)).not.toHaveClass(/is-sel\b/);
  });

  test('more photos than one page: the next one is there before the last photo', async ({ launchApp, mock }) => {
    const d = await mock.setDrive({ features: ['photos', 'albums'] });
    const bilder = d.srv.mutate.dir(1, 'Bilder');
    // 118 in November, 12 in October: the first page (120) ends within October
    for (let i = 1; i <= 118; i++) d.srv.mutate.photo(bilder.id, `Nov_${i}.jpg`, { takenAt: at(11, 20) - i * HOUR });
    for (let i = 1; i <= 12; i++) d.srv.mutate.photo(bilder.id, `Okt_${i}.jpg`, { takenAt: at(10, 15) - i * HOUR });
    const pages = () => d.srv.state.requests.filter((r) => /(^|\/)photos$/.test(r.path) && r.query.before).length;
    const { page } = await launchApp();
    await setupWithApiKey(page, mock);
    const pv = await openPhotos(page);
    const tiles = pv.locator('.dpv-month .dpv-tile');
    await expect(tiles).toHaveCount(120);
    expect(pages()).toBe(0);

    // opened from the keyboard: scrolling to the photo would load the next page as well
    await tiles.nth(113).evaluate((b) => b.click());
    const light = page.locator('.dv-dlg.dpv-light');
    const name = light.locator('.dv-dlg-h');
    await expect(name).toHaveText('Nov_114.jpg');
    await expect(light.locator('.dpv-meta')).toContainText('114 / 120+');
    expect(pages()).toBe(0);
    await page.keyboard.press('ArrowRight');
    await expect(name).toHaveText('Nov_115.jpg');
    expect(pages()).toBe(0);
    await page.keyboard.press('ArrowRight'); // five before the last one loaded
    await expect.poll(pages).toBe(1);
    await expect(light.locator('.dpv-meta')).toContainText('116 / 131');
    for (let i = 117; i <= 118; i++) await page.keyboard.press('ArrowRight');
    await expect(name).toHaveText('Nov_118.jpg');
    for (let i = 1; i <= 12; i++) await page.keyboard.press('ArrowRight');
    await expect(name).toHaveText('Okt_12.jpg');
    await expect(light.locator('.dpv-meta')).toContainText('130 / 131');
    await page.keyboard.press('ArrowRight');
    await expect(name).toHaveText('Foto.jpg');
    await expect(light.locator('.dpv-nav.is-next')).toBeDisabled();
    await page.keyboard.press('Escape');
    await expect(tiles).toHaveCount(131);
    expect(pages()).toBe(1);
  });
});
