'use strict';

// Lists with "Löschen" on every row (src/renderer/list-guard.js): which click counts.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const LG = require('../src/renderer/list-guard');

function start() {
  const o = { at: 1000, now: ['a', 'b', 'c'] };
  o.g = LG.create({ now: () => o.at });
  const rows = o.g.rows;
  o.g.rows = (x) => { o.now = x; rows(x); };
  o.click = (id, over = {}) => o.g.click({ list: 'l', id, x: 100, y: 50, detail: 1, ...over }, o.now);
  return o;
}

describe('list guard', () => {
  it('pointer: the same place waits a moment, another place does not', () => {
    const o = start();
    assert.equal(o.click('a'), true);
    o.at += 300;
    o.g.rows(['b', 'c']);
    o.at += 100;
    assert.equal(o.click('b'), false);
    assert.equal(o.click('b', { x: 103 }), false);
    assert.equal(o.click('b', { list: 'other' }), true);
    const p = start();
    p.click('a');
    p.g.rows(['b', 'c']);
    assert.equal(p.click('c', { y: 90 }), true);
    const q = start();
    q.click('a');
    q.g.rows(['b', 'c']);
    assert.equal(q.click('b', { y: 90, detail: 2 }), false);
    q.at += LG.REST_MS;
    assert.equal(q.click('b'), true);
  });

  it('counts from the last change of the rows, also when the list was empty in between', () => {
    const o = start();
    o.click('a');
    o.g.rows([]);
    o.at += 1000;
    o.g.rows(['b', 'c']);
    o.at += 100;
    assert.equal(o.click('b'), false);
  });

  it('the click itself sees that the rows changed', () => {
    const o = start();
    o.click('a');
    o.now = ['b', 'c'];
    assert.equal(o.click('b'), false);
  });

  it('a new row in an empty list can be clicked at once', () => {
    const o = start();
    o.now = ['a'];
    o.click('a');
    o.g.rows([]);
    o.at += 5000;
    o.g.rows(['n']);
    assert.equal(o.click('n'), true);
  });

  it('the same row counts once for a double click, and again later or from another place', () => {
    const o = start();
    assert.equal(o.click('a'), true);
    o.at += 200;
    assert.equal(o.click('a'), false);
    assert.equal(o.click('a', { y: 51, detail: 2 }), false);
    assert.equal(o.click('a', { y: 90 }), true);
    o.at += LG.REST_MS;
    assert.equal(o.click('a', { y: 90 }), true);
    // rows named by their place in the list: the next one has the name of the one that went
    const q = start();
    q.click('0');
    q.g.rows(['0', '1']);
    q.at += 200;
    assert.equal(q.click('0'), false);
  });

  it('after the watch ended, the next click stands for itself', () => {
    const o = start();
    o.click('a');
    o.at += 31000;
    o.g.forget();
    o.now = ['a', 'c'];
    o.at += 3000;
    assert.equal(o.click('c'), true);
  });

  it('nothing went: every row can be clicked', () => {
    const o = start();
    o.click('a');
    o.g.rows(['a', 'b', 'c']);
    assert.equal(o.click('b'), true);
  });

  it('keyboard: a focus that moved by itself waits, after Tab or an arrow key it counts', () => {
    const o = start();
    o.click('a', { detail: 0, x: 0, y: 0 });
    o.g.rows(['b', 'c']);
    o.g.key('Enter');
    assert.equal(o.click('b', { detail: 0, x: 0, y: 0 }), false);
    o.g.key('Tab');
    assert.equal(o.click('b', { detail: 0, x: 0, y: 0 }), true);
  });

  it('the page loads it, and the lists have their rows marked', () => {
    const read = (f) => fs.readFileSync(path.join(__dirname, '..', 'src', 'renderer', f), 'utf8');
    assert.match(read('index.html'), /src="list-guard\.js"/);
    const lists = {
      'notes-view.js': ['note-subtasks', 'note-places', 'note-files', 'note-shop', 'note-unsent', 'note-favs'],
      'drive-view.js': ['drive-links', 'drive-transfers'],
      'chat-settings.js': ['chat-reminders', 'chat-blocks'],
      'chat-view.js': ['chat-outbox', 'chat-pins'],
      'chat-rich.js': ['chat-poll'],
      'print-view.js': ['print-jobs'],
      'mail-view.js': ['mail-filing', 'mail-people', 'mail-files', 'mail-blocked', 'mail-${field}'],
      'calendar-view.js': ['cal-reminders', 'cal-resources', 'cal-requests'],
      'contacts-view.js': ['con-conflicts', 'con-addresses', 'con-members', 'con-${listKey}'],
      'gatedrop-view.js': ['gatedrop-files'],
      'home-view.js': ['home-contacts'],
      'quick-actions-view.js': ['home-devices'],
      'media-sources-view.js': ['media-notes'],
      'vault-view.js': ['vault-urls', 'vault-apps', 'vault-custom', 'vault-tags'],
      'renderer.js': ['split-routes', 'rdp-sessions'],
    };
    // how a list is named there: an attribute, a template, or the dataset of an element
    const marks = (n) => [`'data-del': '${n}'`, `'data-del': \`${n}\``, `'data-del': a === 'again' ? null : '${n}'`, `dataset.del = '${n}'`];
    for (const [f, names] of Object.entries(lists)) {
      const src = read(f);
      for (const n of names) assert.ok(marks(n).some((m) => src.includes(m)), `${f}: ${n}`);
    }
  });
});
