'use strict';

const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

// A Mail push in "Mitteilungen": „In „Mail“ öffnen“ opens the mail on the page Mail (main opens it like a click on
// its toast: MailService.clickContext → { kind: 'message', messageId, accountId }), and the page shows it in the
// inbox of its account even when another account's list was open. The plugin is the core's fake Mail server.

const TOPICS = [{ id: 'plugin:gatecontrol-mail:mail', label: 'Mail · Neue Mail' }];
const NEW_MAIL = {
  id: 77,
  topic: 'plugin:gatecontrol-mail:mail',
  priority: 'normal',
  title: 'Sabine Keller',
  body: 'Projektbesprechung Dienstag',
  data: { mail: { messageId: 102, accountId: 2 } },
};

const row = (root, id) => root.locator(`.ml-row[data-id="${id}"]`);

test.describe('mail from a notification', () => {
  test('„In „Mail“ öffnen“ opens the mail in the inbox of its account', async ({ launchApp, mock }) => {
    await mock.setMail();
    mock.setPush({ topics: TOPICS, items: [NEW_MAIL] });
    const { page } = await launchApp();
    await setupWithApiKey(page, mock);

    // the list of the other account is open (the mail is not in it)
    await expect(page.locator('#nav-mail')).toBeVisible();
    await page.locator('#nav-mail').click();
    const root = page.locator('#page-mail');
    await expect(root).toHaveClass(/active/);
    await root.locator('.ml-chip', { hasText: 'Privat · GMX' }).click();
    await expect(row(root, 101)).toBeVisible();
    await expect(row(root, 102)).toHaveCount(0);

    // Mitteilungen: the entry has the button (no buttons of its own)
    await expect(page.locator('#inbox-badge')).toHaveText('1');
    await page.locator('#nav-inbox').click();
    await page.locator('#inbox-list .inbox-row').first().click();
    await expect(page.locator('#inbox-detail .inbox-detail-title')).toHaveText('Sabine Keller');
    const open = page.locator('#inbox-detail .inbox-actions .btn');
    await expect(open).toHaveText([/^(In „Mail“ öffnen|Open in “Mail”)$/]);
    await open.click();

    // the page Mail on the mail, in the inbox of account 2
    await expect(root).toHaveClass(/active/);
    await expect(root.locator('.ml-read-subj')).toHaveText('Projektbesprechung Dienstag');
    await expect(row(root, 102)).toBeVisible();
    await expect(row(root, 101)).toHaveCount(0);
  });
});
