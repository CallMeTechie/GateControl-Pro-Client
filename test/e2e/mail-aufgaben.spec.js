'use strict';

const { test, expect } = require('./support/fixtures');
const { setupWithApiKey } = require('./support/ui');

// Mail 1.19.0: „Zu tun“ of the AI is a suggestion. With the feature `todoTasks` a to-do's chip opens its menu —
// „Als Aufgabe übernehmen“ (POST ai/<id>/todo/<n> { action: 'task' }) puts it into „Notizen & Aufgaben“, „Aus den
// Aufgaben nehmen“ (`untask`) takes it out; a taken one has the accent border and a check (`taken` of the server).
// Without the feature the chips stay as before (a deadline: straight into the family calendar).

const FEATURES = ['mail', 'ai', 'microsoft', 'drive', 'familyCalendar', 'images', 'calendar', 'contacts', 'dav', 'familyOverlay'];

async function openMail(page) {
  await expect(page.locator('#nav-mail')).toBeVisible();
  await page.locator('#nav-mail').click();
  await expect(page.locator('#page-mail')).toHaveClass(/active/);
  return page.locator('#page-mail');
}

const theme = (page, th) => page.evaluate((x) => { if (x === 'light') document.documentElement.setAttribute('data-theme', 'light'); else document.documentElement.removeAttribute('data-theme'); }, th);

test.describe('mail: „Zu tun“ als Aufgabe', () => {
  test('take a to-do over as a task and out again; the state from `taken`', async ({ launchApp, mock }) => {
    const m = await mock.setMail({ features: [...FEATURES, 'todoTasks'] });
    m.srv.state.ai.get(101).todos[1].taken = true;
    const { app, page } = await launchApp();
    await app.evaluate(({ BrowserWindow }) => { const win = BrowserWindow.getAllWindows()[0]; win.unmaximize(); win.setSize(1440, 900); });
    await setupWithApiKey(page, mock);
    const root = await openMail(page);
    await theme(page, 'light');
    await root.locator('.ml-row[data-id="101"]').click();
    const chips = root.locator('.ml-ai .ml-todo');
    await expect(chips).toHaveCount(2);
    await expect(chips.nth(0)).not.toHaveClass(/is-taken/);
    await expect(chips.nth(1)).toHaveClass(/is-taken/);
    await page.screenshot({ path: test.info().outputPath('mail-aufgabe-hell.png') });

    // the deadline: its menu — „Als Aufgabe übernehmen“ and the family calendar
    await chips.nth(0).click();
    const menu = page.locator('.ml-menu');
    await expect(menu.locator('.ml-menu-item')).toHaveText([/Als Aufgabe übernehmen|Take over as a task/, /Familienkalender|family calendar/]);
    await page.screenshot({ path: test.info().outputPath('mail-aufgabe-menue.png') });
    await menu.locator('.ml-menu-item').first().click();
    await expect.poll(() => m.srv.state.todos.at(-1)).toEqual({ id: 101, index: 0, body: { action: 'task' } });
    await expect(chips.nth(0)).toHaveClass(/is-taken/);
    expect(m.srv.state.ai.get(101).todos[0].taken).toBe(true);

    // a taken one: „Aus den Aufgaben nehmen“
    await chips.nth(1).click();
    await expect(page.locator('.ml-menu .ml-menu-item')).toHaveText([/Aus den Aufgaben nehmen|Remove from the tasks/]);
    await page.locator('.ml-menu .ml-menu-item').first().click();
    await expect.poll(() => m.srv.state.todos.at(-1)).toEqual({ id: 101, index: 1, body: { action: 'untask' } });
    await expect(chips.nth(1)).not.toHaveClass(/is-taken/);

    await theme(page, 'dark');
    await page.screenshot({ path: test.info().outputPath('mail-aufgabe-dunkel.png') });
  });

  test('without todoTasks: no menu, a deadline goes straight into the family calendar as before', async ({ launchApp, mock }) => {
    const m = await mock.setMail({ features: FEATURES });
    const { page } = await launchApp();
    await setupWithApiKey(page, mock);
    const root = await openMail(page);
    await root.locator('.ml-row[data-id="101"]').click();
    const chips = root.locator('.ml-ai .ml-todo');
    await expect(chips).toHaveCount(2);
    await expect(chips.nth(1)).toHaveClass(/is-static/);
    await chips.nth(0).click();
    await expect.poll(() => m.srv.state.todos.at(-1)).toEqual({ id: 101, index: 0, body: { action: 'family_calendar' } });
    await expect(page.locator('.ml-menu')).toHaveCount(0);
    await expect(root.locator('.ml-todo.is-taken')).toHaveCount(0);
  });
});
