'use strict';

// „Mit KI“ und „Antwort aus den Treffern“ (Mail-Plugin mit `aiSearch`): gefragt wird nur auf Knopfdruck, vor dem Senden steht da,
// welche Mails an wen gehen, und unter jedem Satz der Antwort steht sein Zitat mit Absender und Datum. Testserver des Core.

const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

const KI = ['mail', 'ai', 'images', 'searchLive', 'aiSearch'];

async function openMail(launch, mock, features) {
  const m = await mock.setMail({ features });
  const { page: p } = await launch();
  await setupWithApiKey(p, mock);
  await p.locator('#nav-mail').click();
  const root = p.locator('#page-mail');
  await expect(root.locator('.ml-row[data-id="101"]')).toBeVisible();
  return { m, p, root };
}
const asked = (m, end) => m.srv.state.requests.filter((r) => r.path.endsWith(end));

test.describe('mail: KI-Suche', () => {
  test('ein Satz wird zu Filtern, die man ändern kann; beim Tippen geht nichts an die KI', async ({ launchApp, mock }) => {
    const { m, p, root } = await openMail(launchApp, mock, KI);
    m.srv.state.understood = { filters: { words: [['Rechnung']], from: [], after: null, before: null, attachments: false, unread: false, flagged: false }, recipients: [{ name: 'Beispiel KI', local: false }] };
    const field = root.locator('.ml-search-in');
    await field.click();
    await field.pressSequentially('rechnung vom amt', { delay: 20 });
    await p.waitForTimeout(1200);
    expect(asked(m, '/search/understand')).toHaveLength(0);
    await root.locator('.ml-ki-go').click();
    await expect(root.locator('.ml-ki-chip')).toHaveCount(1);
    await expect(root.locator('.ml-ki-card')).toContainText('Beispiel KI');
    expect(asked(m, '/search/understand')).toHaveLength(1);
    expect(Object.keys(asked(m, '/search/understand')[0].body).sort()).toEqual(['q', 'today']);
    await expect.poll(() => asked(m, '/api/search').some((r) => r.query.f === '{"words":[["Rechnung"]],"from":[]}' && !r.query.q)).toBe(true);
    // Entf auf einem Filterknopf nimmt den Knopf weg, nie eine angehakte Mail
    await root.locator('.ml-row[data-id="101"]').hover();
    await root.locator('.ml-row[data-id="101"] .ml-row-pick').click();
    await expect(root.locator('.ml-row.is-picked')).toHaveCount(1);
    await root.locator('.ml-ki-x').focus();
    await p.keyboard.press('Delete');
    await expect(root.locator('.ml-ki-card')).toHaveCount(0);
    expect(asked(m, '/messages/delete')).toHaveLength(0);
  });

  test('Antwort aus den Treffern: erst der Knopf sendet, das Zitat steht unter dem Satz', async ({ launchApp, mock }) => {
    const { m, root } = await openMail(launchApp, mock, KI);
    const field = root.locator('.ml-search-in');
    await field.click();
    await field.pressSequentially('rechnung', { delay: 20 });
    await root.locator('.ml-ask-go').click();
    await expect(root.locator('.ml-ask-warn')).toContainText('Beispiel KI');
    await root.locator('.ml-ask-in').fill('Wann läuft der Vertrag aus?');
    await root.locator('.ml-ask-in').press('Enter');
    expect(asked(m, '/search/answer')).toHaveLength(0);
    await root.locator('.ml-ask-send').click();
    const claim = root.locator('.ml-ask-claim');
    await expect(claim).toHaveCount(1);
    await expect(claim.locator('.ml-ask-quote')).toBeVisible();
    await expect(claim.locator('.ml-ask-quote')).toHaveText('Mindestlaufzeit 24 Monate');
    await expect(claim.locator('.ml-ask-by').first()).toHaveText(/.+\(.+@.+\), .*\d{4}/);
    await expect(root.locator('.ml-ask-careful')).toBeVisible();
    const sent = asked(m, '/search/answer')[0].body;
    expect(sent.ids).toEqual([101]);
    expect(sent.to).toEqual([{ name: 'Beispiel KI', local: false }]);
  });

  test('ohne KI im Plugin: kein Knopf, die Suche geht wie gewohnt', async ({ launchApp, mock }) => {
    const { root } = await openMail(launchApp, mock, ['mail', 'images', 'searchLive']);
    const field = root.locator('.ml-search-in');
    await field.click();
    await field.pressSequentially('rechnung', { delay: 20 });
    await expect(root.locator('.ml-hit').first()).toBeVisible();
    await expect(root.locator('.ml-ki-go')).toBeHidden();
    await expect(root.locator('.ml-ask-go')).toHaveCount(0);
  });
});
