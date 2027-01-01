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
    const lists = { 'notes-view.js': ['note-subtasks', 'note-places', 'note-files'], 'drive-view.js': ['drive-links'], 'chat-settings.js': ['chat-reminders', 'chat-blocks'], 'chat-view.js': ['chat-outbox'], 'print-view.js': ['print-jobs'] };
    for (const [f, names] of Object.entries(lists)) for (const n of names) assert.ok(read(f).includes(`'data-del': '${n}'`) || read(f).includes(`'data-del': a === 'again' ? null : '${n}'`), `${f}: ${n}`);
  });
});
