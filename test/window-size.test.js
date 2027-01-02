'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { rememberSize } = require('../src/main/window-size');

const wait = (ms) => new Promise((r) => { setTimeout(r, ms); });

function setup({ fails = 0, delay = 20 } = {}) {
  const win = new EventEmitter();
  win.size = [1000, 700];
  win.getSize = () => win.size;
  win.isDestroyed = () => win.gone === true;
  const saved = [];
  const warned = [];
  const store = {
    set: (values) => {
      if (fails-- > 0) throw Object.assign(new Error('EPERM: operation not permitted, rename'), { code: 'EPERM' });
      saved.push(values);
    },
  };
  rememberSize(win, { store, log: { warn: (m) => warned.push(m) }, delay });
  return { win, saved, warned };
}

describe('the size of the main window', () => {
  it('is saved once, after the pulling', async () => {
    const { win, saved } = setup();
    for (let i = 0; i < 30; i++) { win.size = [1000 + i, 700]; win.emit('resize'); }
    assert.deepEqual(saved, []);
    await wait(60);
    assert.deepEqual(saved, [{ 'app.windowWidth': 1029, 'app.windowHeight': 700 }]);
  });

  it('a settings file that cannot be written does not end the app; the next size is saved', async () => {
    const { win, saved, warned } = setup({ fails: 1 });
    win.emit('resize');
    await wait(60); // an error in the timer would fail this test
    assert.equal(warned.length, 1);
    assert.match(warned[0], /EPERM/);
    win.size = [1100, 800];
    win.emit('resize');
    await wait(60);
    assert.deepEqual(saved, [{ 'app.windowWidth': 1100, 'app.windowHeight': 800 }]);
  });

  it('closed or hidden right after: saved at once; nothing is written without a new size or for a window that is gone', async () => {
    const { win, saved } = setup({ delay: 10000 });
    win.emit('close');
    win.emit('hide');
    assert.deepEqual(saved, []);
    win.emit('resize');
    win.emit('close');
    assert.equal(saved.length, 1);
    win.emit('hide');
    assert.equal(saved.length, 1);
    win.emit('resize');
    win.gone = true;
    win.emit('hide');
    assert.equal(saved.length, 1);
  });
});
