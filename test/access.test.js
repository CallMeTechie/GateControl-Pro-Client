'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { accessOf } = require('../src/main/access');

test('the access: another address or token is another one, the same server with https is not', () => {
  const of = (o) => accessOf({ get: (k, d) => (o[k.slice('server.'.length)] === undefined ? d : o[k.slice('server.'.length)]) });
  const was = of({ url: 'http://gc.test', apiKey: 'gc_a' });
  assert.equal(of({ url: 'https://gc.test', scopeUrl: 'http://gc.test', apiKey: 'gc_a' }), was);
  for (const o of [{ url: 'http://gc2.test', apiKey: 'gc_a' }, { url: 'http://gc.test', apiKey: 'gc_b' }, { url: 'https://gc.test', scopeUrl: '', apiKey: 'gc_a' }, {}]) assert.notEqual(of(o), was);
});
