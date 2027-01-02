'use strict';

// Die Live-Suche (Mail-Plugin mit `searchLive`): Treffer beim Tippen aus dem eigenen Bestand, danach die des Anbieters darunter,
// Esc bringt die Liste zurück. Ohne die Funktion sucht das Feld wie bisher mit Enter. Das Plugin ist der Testserver des Core.

const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

const BASE = ['mail', 'ai', 'images'];

async function openMail(launch, mock, features) {
  const m = await mock.setMail({ features });
  const { page: p } = await launch();
  await setupWithApiKey(p, mock);
  await p.locator('#nav-mail').click();
  const root = p.locator('#page-mail');
  await expect(root.locator('.ml-row[data-id="101"]')).toBeVisible();
  return { m, p, root };
}
const asked = (m) => m.srv.state.requests.filter((r) => r.path.endsWith('/api/search')).map((r) => r.query);

test.describe('mail: Live-Suche', () => {
  test('tippen sucht, der Anbieter kommt darunter dazu, Esc bringt die Liste zurück', async ({ launchApp, mock }) => {
    const { m, p, root } = await openMail(launchApp, mock, [...BASE, 'searchLive']);
    const own = m.srv.state.messages.get(101);
    m.srv.state.farItems = [{ ...own, id: 990, threadId: 990, subject: 'Rechnung von früher', date: own.date - 900 * 86400000 }];
    const field = root.locator('.ml-search-in');
    await field.click();
    await field.pressSequentially('rechnung', { delay: 40 });
    await expect(root.locator('.ml-row[data-id="101"] .ml-hit').first()).toHaveText(/rechnung/i);
    await expect(field).toBeFocused();
    await expect(root.locator('.ml-row[data-id="990"]')).toBeVisible();
    await expect(root.locator('.ml-find-part')).toHaveCount(1);
    expect(asked(m).map((q) => q.stage)).toEqual(['quick', 'text', 'far']);
    await field.press('Escape');
    await expect(root.locator('.ml-row[data-id="990"]')).toHaveCount(0);
    await expect(root.locator('.ml-row[data-id="102"]')).toBeVisible();
    await expect(field).toHaveValue('');
    await expect(p.locator('#page-mail .ml-hit')).toHaveCount(0);
  });

  test('ein Plugin ohne Live-Suche: erst Enter sucht', async ({ launchApp, mock }) => {
    const { m, p, root } = await openMail(launchApp, mock, BASE);
    const field = root.locator('.ml-search-in');
    await field.click();
    await field.pressSequentially('rechnung', { delay: 40 });
    await p.waitForTimeout(600);
    expect(asked(m)).toEqual([]);
    await field.press('Enter');
    await expect(root.locator('.ml-row')).toHaveCount(1);
    expect(asked(m).map((q) => q.stage)).toEqual([undefined]);
  });
});
