'use strict';

// Der Ablauf der Live-Suche (src/renderer/mail-find.js, unverändert aus dem Mail-Plugin, dort ui/find.js): wann was gefragt wird, und dass nie eine alte Antwort eine neue überholt.

const test = require('node:test');
const assert = require('node:assert/strict');
const F = require('../src/renderer/mail-find');

/** A clock by hand, and answers by hand. */
function rig() {
  let now = 0; let n = 0;
  const timers = new Map();
  const asked = [];
  let drawn = 0;
  const f = F.create({
    ask: (q) => new Promise((resolve) => { asked.push({ ...q, at: now, answer: async (r) => { resolve({ ok: true, items: [], next: null, more: null, ...r }); await flush(); } }); }),
    draw: () => { drawn++; },
    setTimer: (fn, ms) => { timers.set(++n, { fn, at: now + ms }); return n; },
    clearTimer: (id) => timers.delete(id),
  });
  const flush = async () => { for (let i = 0; i < 10; i++) await null; };
  const pass = async (ms) => {
    const to = now + ms;
    for (;;) {
      const next = [...timers].filter(([, t]) => t.at <= to).sort((a, b) => a[1].at - b[1].at)[0];
      if (!next) break;
      timers.delete(next[0]); now = next[1].at; next[1].fn(); await flush();
    }
    now = to; await flush();
  };
  return { f, st: f.state, asked, pass, flush, drawn: () => drawn };
}
const m = (id, date = 1000 - id) => ({ id, date, subject: 'M' + id });
const ids = (st) => st.items.map((x) => x.id);

test('Tippen: eine Anfrage nach der Pause, ab zwei Zeichen; beim Anbieter erst, wenn jemand innehält', async () => {
  const r = rig();
  assert.equal(r.f.type('r'), false);
  for (const q of ['re', 'rec', 'rech']) { assert.equal(r.f.type(q), true); await r.pass(100); }
  assert.equal(r.asked.length, 0, 'not while typing');
  await r.pass(200);
  assert.deepEqual(r.asked.map((x) => [x.stage, x.q]), [['quick', 'rech']]);
  await r.asked[0].answer({ items: [m(1), m(2)], more: 'text' });
  assert.deepEqual([ids(r.st), r.asked.length], [[1, 2], 1], 'the person may go on typing');
  await r.pass(700);
  assert.equal(r.asked[1].stage, 'text');
  assert.equal(r.st.busy, 'text');
  await r.asked[1].answer({ items: [m(2), m(0)] });
  assert.deepEqual(ids(r.st), [1, 2, 0], 'below, nothing twice, no row moves — though newer');
  assert.equal(r.asked[2].stage, 'far');
  assert.equal(r.st.part.get(0), 'text');
  await r.asked[2].answer({ items: [m(900)], far: 'partial' });
  assert.deepEqual([ids(r.st), r.st.far, r.st.busy, r.st.part.get(900)], [[1, 2, 0, 900], 'partial', null, 'far']);
  await r.pass(5000);
  assert.equal(r.asked.length, 3);
});

test('zwei Zeichen fragen nie beim Anbieter; Enter fragt sofort und geht gleich weiter', async () => {
  const r = rig();
  r.f.type('re'); await r.pass(2000);
  await r.asked[0].answer({ items: [m(1)] });
  await r.pass(5000);
  assert.equal(r.asked.length, 1);
  r.f.type('rechnung'); await r.flush();
  r.f.enter('rechnung'); await r.flush();
  assert.equal(r.asked.length, 2, 'at once');
  await r.pass(3000);
  assert.equal(r.asked.length, 2, 'and not a second time');
  await r.asked[1].answer({});
  assert.equal(r.asked[2].stage, 'far');
  r.f.enter('rechnung'); await r.flush();
  assert.equal(r.asked.length, 3, 'Enter again while it runs');
});

test('eine überholte Antwort zählt nie, auch wenn sie später kommt; höchstens zwei sind unterwegs, es wartet nur die neueste', async () => {
  const r = rig();
  for (const q of ['re', 'rec', 'rech', 'rechn', 'rechnu']) { r.f.type(q); await r.pass(300); }
  assert.deepEqual(r.asked.map((x) => x.q), ['re', 'rec']);
  await r.asked[1].answer({ items: [m(7)] });
  assert.deepEqual([ids(r.st), r.st.settled], [[], false], 'the hits of „rec“ are not those of „rechnu“');
  assert.deepEqual(r.asked.map((x) => x.q), ['re', 'rec', 'rechnu'], 'the ones between were never sent');
  await r.asked[2].answer({ items: [m(1)] });
  await r.asked[0].answer({ items: [m(9)] });
  assert.deepEqual(ids(r.st), [1]);
});

test('eine lange Suche beim Anbieter hält die nächsten Wörter nicht auf', async () => {
  const r = rig();
  for (const q of ['rechnung', 'mahnung', 'steuer']) {
    r.f.enter(q); await r.flush();
    await r.asked.at(-1).answer({ items: [m(1)] });
    assert.deepEqual([r.asked.at(-1).stage, r.asked.at(-1).q], ['far', q]);
  }
  r.f.enter('miete'); await r.flush();
  assert.deepEqual([r.asked.length, r.asked[6].stage, r.asked[6].q], [7, 'quick', 'miete'], 'three are still with the providers');
  await r.asked[1].answer({ items: [m(9)] });
  await r.asked[6].answer({ items: [m(2)] });
  assert.deepEqual(ids(r.st), [2]);
});

test('weiterblättern, dann erst die nächste Stufe; Filter suchen dieselben Wörter neu; Leeren beendet alles', async () => {
  const r = rig();
  r.f.type('rechnung', { box: 1 }); await r.pass(300);
  await r.asked[0].answer({ items: [m(1)], next: 'c1', more: 'text' });
  await r.pass(3000);
  assert.equal(r.asked.length, 1, 'there is a page left: no later stage yet');
  r.f.more(); await r.flush(); r.f.more(); await r.flush();
  assert.deepEqual([r.asked.length, r.asked[1].stage, r.asked[1].cursor, r.asked[1].box], [2, 'quick', 'c1', 1]);
  await r.asked[1].answer({ items: [m(2)] });
  assert.equal(r.asked[2].stage, 'text');
  await r.asked[2].answer({ items: [m(3)], next: 'c2' });
  r.f.more(); await r.flush();
  assert.deepEqual([r.asked[3].stage, r.asked[3].cursor], ['text', 'c2']);
  r.f.filter({ box: 1, unread: true }); await r.flush();
  assert.deepEqual([r.asked[4].stage, r.asked[4].q, r.asked[4].unread], ['quick', 'rechnung', true]);
  await r.asked[3].answer({ items: [m(4)] });
  assert.deepEqual(ids(r.st), [1, 2, 3], 'the hits of before stay until the new ones are here');
  assert.equal(r.f.type(''), false);
  await r.asked[4].answer({ items: [m(5)] });
  await r.pass(9000);
  assert.deepEqual([ids(r.st), r.st.on, r.asked.length], [[], false, 5]);
});

test('ohne Verbindung und bei langsamer: ehrlich gesagt, keine Treffer anderer Wörter, „Erneut versuchen“', async () => {
  const r = rig();
  r.f.type('re'); await r.pass(300);
  await r.asked[0].answer({ items: [m(1)] });
  r.f.type('rex'); await r.pass(300);
  assert.equal(r.st.slow, false);
  await r.pass(2000);
  assert.equal(r.st.slow, true);
  await r.asked[1].answer({ ok: false, code: 'network' });
  assert.deepEqual([r.st.error, ids(r.st), r.st.slow, r.f.offline()], ['network', [], false, true]);
  await r.pass(9000);
  assert.equal(r.asked.length, 2, 'no flood of tries');
  r.f.retry(); await r.flush();
  await r.asked[2].answer({ items: [m(2)] });
  assert.deepEqual([r.st.error, ids(r.st)], [null, [2]]);
  // the providers failed: the own hits stay
  await r.asked[3].answer({ ok: false, code: 'timeout' });
  assert.deepEqual([r.st.error, ids(r.st)], ['timeout', [2]]);
});

test('zu viele Anfragen: genau ein weiterer Versuch', async () => {
  const r = rig();
  r.f.type('rex'); await r.pass(300);
  await r.asked[0].answer({ ok: false, code: 'rate_limited' });
  assert.deepEqual([r.st.error, r.st.busy], [null, 'own']);
  await r.pass(1500);
  assert.equal(r.asked.length, 2);
  await r.asked[1].answer({ ok: false, code: 'rate_limited' });
  await r.pass(9000);
  assert.deepEqual([r.st.error, r.asked.length], ['rate_limited', 2]);
});

test('ein Abgleich im Hintergrund: Neues oben dazu, Verschwundenes weg, der Rest bleibt', async () => {
  const r = rig();
  r.f.enter('rechnung'); await r.flush();
  await r.asked[0].answer({ items: [m(3), m(4)] });
  await r.asked[1].answer({ items: [m(50)] });
  const p = r.f.refresh(); await r.flush();
  await r.asked[2].answer({ items: [m(1), m(4)] });
  await p;
  assert.deepEqual(ids(r.st), [1, 4, 50]);
  r.f.drop([4]);
  assert.deepEqual(ids(r.st), [1, 50]);
});

test('Filter mit Auswahl statt Wörtern („Mit KI“): sofort, bis zum Anbieter, beim Weitertippen wieder die Wörter', async () => {
  const r = rig();
  r.f.type('Rechnung vom Amt'); await r.pass(100);
  r.f.chosen('Rechnung vom Amt', { f: { words: [['Rechnung']], from: [] }, unread: true }); await r.flush();
  assert.deepEqual([r.asked.length, r.asked[0].q, r.asked[0].f, r.asked[0].unread], [1, undefined, { words: [['Rechnung']], from: [] }, true]);
  await r.asked[0].answer({ items: [m(1)] });
  assert.deepEqual([r.asked[1].stage, r.asked[1].f.words.length], ['far', 1]);
  await r.asked[1].answer({ far: null });
  assert.deepEqual([r.st.done, r.st.far, r.st.q], [true, null, 'Rechnung vom Amt']);
  r.f.type('Rechnung vom Am', {}); await r.pass(300);
  assert.deepEqual([r.asked[2].q, r.asked[2].f], ['Rechnung vom Am', undefined]);
});

test('Fundstellen: Umlaute und ß in jeder Schreibweise, mehrere Wörter, nie HTML', () => {
  const hits = (t, q) => F.marks(t, q).filter((x) => x.hit).map((x) => x.text);
  assert.deepEqual(hits('Frau MÜLLER und joerg.mueller@x', 'müll'), ['MÜLL', 'muell']);
  assert.deepEqual(hits('Frau Müller, Muller', 'mueller'), ['Müller']);
  assert.deepEqual(hits('Gartenstraße, Strasse', 'strasse'), ['straße', 'Strasse']);
  assert.deepEqual(hits('Rechnung Strom, Stromrechnung', 'strom rechnu'), ['Rechnu', 'Strom', 'Strom', 'rechnu']);
  assert.deepEqual(hits('a.b axb', 'a.b'), ['a.b']);
  assert.deepEqual(F.marks('<b>x</b>', 'x'), [{ text: '<b>', hit: false }, { text: 'x', hit: true }, { text: '</b>', hit: false }]);
  assert.deepEqual(F.marks('', 'x'), [{ text: '', hit: false }]);
  assert.equal(F.marks('wie es war', '').length, 1);
  assert.deepEqual(hits('Die Abrechnung der Stadtwerke', ['Rechnung', 'stadtwerke']), ['rechnung', 'Stadtwerke']);
});

test('die Seite: das Skript vor mail-view.js, jeder Text in beiden Sprachen, Treffer nie als HTML', () => {
  const fs = require('fs');
  const path = require('path');
  const read = (...p) => fs.readFileSync(path.join(__dirname, '..', ...p), 'utf8');
  const html = read('src', 'renderer', 'index.html');
  const at = (f) => html.indexOf(`<script src="${f}"></script>`);
  assert.ok(at('mail-find.js') > 0 && at('mail-find.js') < at('mail-view.js'));
  const view = read('src', 'renderer', 'mail-view.js');
  const keys = new Set([...view.matchAll(/'mail\.search\.([A-Za-z]+)'/g)].map((x) => x[1]));
  assert.ok(keys.size > 15);
  for (const l of ['de', 'en']) { const d = JSON.parse(read('src', 'i18n', `${l}.json`)).mail.search; for (const k of keys) assert.equal(typeof d[k], 'string', `${l}: mail.search.${k}`); }
  assert.ok(!/innerHTML\s*=/.test(view));
  assert.ok(at('mail-findai.js') > 0 && at('mail-findai.js') < at('mail-view.js'));
  const deep = new Set([...view.matchAll(/'mail\.search\.((?:ki|ask)\.[A-Za-z]+)'/g)].map((x) => x[1]));
  assert.ok(deep.size > 55, String(deep.size));
  for (const l of ['de', 'en']) {
    const d = JSON.parse(read('src', 'i18n', `${l}.json`)).mail.search;
    for (const k of deep) { const v = k.split('.').reduce((o, x) => o && o[x], d); assert.ok(typeof v === 'string' || (v && typeof v.one === 'string' && typeof v.other === 'string'), `${l}: mail.search.${k}`); }
    // the home network: no word of a provider
    for (const k of ['onlyHome']) assert.doesNotMatch(d.ki[k], /anbieter|provider/i);
    for (const k of ['warnHome', 'whichHome']) assert.doesNotMatch(d.ask[k], /anbieter|provider/i);
  }
});

test('feste Regel: unter jedem Satz der KI steht sein Zitat mit Absender und Datum, nie versteckt, gekürzt oder erst beim Überfahren', () => {
  const fs = require('fs');
  const path = require('path');
  const read = (...p) => fs.readFileSync(path.join(__dirname, '..', ...p), 'utf8');
  const view = read('src', 'renderer', 'mail-view.js');
  const claim = view.slice(view.indexOf('const proven = (s) =>'), view.indexOf("el('ul', { class: 'ml-ask-claims' }"));
  for (const part of ['text: upright(s.text)', "class: 'ml-ask-quote', text: upright(s.quote)", 'whose(m.from)', "'mail.search.ask.by'"]) assert.ok(claim.includes(part), part);
  assert.ok(view.includes("'mail.search.ask.careful'"));
  const css = read('src', 'renderer', 'styles', 'mail.css').split('\n').filter((x) => /ml-ask-(?:claim|quote|by|src)/.test(x)).join('\n');
  assert.doesNotMatch(css, /display: none|visibility|opacity|max-height|ellipsis|line-clamp|nowrap|overflow: hidden/);
});
