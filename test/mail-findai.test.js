'use strict';

// Die Filterknöpfe von „Mit KI“ (src/renderer/mail-findai.js, unverändert aus dem Mail-Plugin, dort ui/findai.js): ändern, wegnehmen, hinzufügen, und was die Suche daraus bekommt.

process.env.TZ = 'Europe/Berlin';
const test = require('node:test');
const assert = require('node:assert/strict');
const A = require('../src/renderer/mail-findai');

const F = { words: [['Rechnung', 'Abrechnung']], from: ['Strom', 'Stadtwerke'], after: '2026-06-01', before: '2026-08-31', attachments: true, unread: false, flagged: false };

test('Knöpfe: zeigen, ändern, wegnehmen, hinzufügen; die Vorlage bleibt unverändert', () => {
  const before = JSON.stringify(F);
  assert.deepEqual(A.chips(F).map((c) => c.id), ['words:0', 'from', 'time', 'attachments']);
  assert.deepEqual(A.missing(F), ['words', 'unread', 'flagged']);
  let f = A.change(F, 'from');
  assert.deepEqual(A.chips(f).map((c) => c.id), ['words:0', 'time', 'attachments']);
  f = A.change(f, 'words:new', ['Juli']);
  f = A.change(f, 'words:0', ['Mahnung']);
  assert.deepEqual(f.words, [['Mahnung'], ['Juli']]);
  f = A.change(f, 'words:0');
  f = A.change(f, 'time', { after: '2026-09-01', before: '2026-07-01' });
  assert.deepEqual([f.words, f.after, f.before], [[['Juli']], '2026-07-01', '2026-09-01'], 'the days in order');
  f = A.change(A.change(f, 'attachments'), 'unread', true);
  assert.deepEqual(A.chips(f).map((c) => c.id), ['words:0', 'time', 'unread']);
  assert.equal(A.empty(A.change(A.change(A.change(f, 'words:0'), 'time'), 'unread')), true);
  assert.equal(JSON.stringify(F), before);
  assert.deepEqual(A.parts(' Rechnung, rechnung;„Ab rechnung“ , x,,'), ['Rechnung', 'Ab rechnung']);
});

test('die Suche: beide Tage ganz dabei, in der Zeitzone der Person, auch über die Umstellung', () => {
  const q = A.query(F);
  assert.deepEqual(q.f, { words: [['Rechnung', 'Abrechnung']], from: ['Strom', 'Stadtwerke'] });
  assert.deepEqual([new Date(q.after).toISOString(), new Date(q.before).toISOString()], ['2026-05-31T22:00:00.000Z', '2026-08-31T22:00:00.000Z']);
  assert.equal(new Date(A.query({ before: '2026-10-25' }).before).toISOString(), '2026-10-25T23:00:00.000Z');
  assert.deepEqual([q.attachments, 'unread' in q], [true, false]);
  assert.deepEqual(A.terms(F), ['Rechnung', 'Abrechnung', 'Strom', 'Stadtwerke']);
});

test('der geratene Absender wird gelockert, wenn sonst noch etwas übrig ist', () => {
  assert.deepEqual(A.relaxed(F).from, []);
  assert.equal(A.relaxed({ ...F, from: [] }), null);
  assert.equal(A.relaxed({ from: ['Strom'] }), null);
});

test('wer den Satz bekam: „zu Hause“ nur, wenn es für alle stimmt', () => {
  assert.deepEqual(A.who(null), { kind: 'unknown' });
  assert.deepEqual(A.who([{ name: null, local: true }]), { kind: 'home' });
  assert.deepEqual(A.who([{ name: null, local: true }, { name: 'Beispiel KI', local: false }]), { kind: 'named', names: [null, 'Beispiel KI'] });
  assert.deepEqual(A.who([{ name: null, local: true }, { name: null, local: false }]), { kind: 'named', names: [null, ''] }, 'ein Fremder ohne Namen wird nie verschwiegen');
  assert.deepEqual(A.who([{ name: null, local: false }]), { kind: 'unknown' });
});
