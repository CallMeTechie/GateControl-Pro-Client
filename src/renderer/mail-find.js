/* Mail (gatecontrol-mail) — the live search of an app's page: what is asked when, and where the words are found. No DOM here.
 * window.GCMailFind in the page, module.exports in the tests (test/find.test.js). The Windows app has this file unchanged
 * (src/renderer/mail-find.js there).
 *
 *   create(o)   the course of a search: typing asks the own copy (stage quick) after a short pause; once the person rests — or
 *               presses Enter — the texts (text) and then the providers (far). What a later stage finds goes below what is there:
 *               no row moves. Only answers to the words shown now count, and at most two requests are on their way.
 *   marks(t, q) a text cut where the words of the input are found: [{ text, hit }] — set as text, never as HTML.
 */
(function (root) {
  'use strict';

  const PAIR = { a: 'ä', o: 'ö', u: 'ü' };
  const BASE = { ä: 'a', ö: 'o', ü: 'u' };
  const esc = (s) => s.replace(/[\\^$.*+?()[\]{}|/]/g, '\\$&');

  /** The input → its words (as server/words.js): lower case, "in quotes" one. */
  function words(input) {
    const s = String(input == null ? '' : input).normalize('NFC').replace(/[„“”]/g, '"');
    const out = [];
    for (const m of s.matchAll(/"([^"]+)"|([^\s"]+)/g)) {
      const w = (m[1] || m[2]).toLowerCase().trim();
      if (w && !out.includes(w) && out.length < 10) out.push(w);
    }
    return out;
  }

  /** One RegExp for the words (the input, or a list of texts): ä/ö/ü = a/o/u = ae/oe/ue, ß = ss — or null. */
  function pattern(input) {
    const one = (w) => w.replace(/[aou]e|ss|[\s\S]/gu, (c) => {
      if (/^[aou]e$/.test(c)) return `(?:${classOf(c[0])}e|${PAIR[c[0]]})`;
      if (c === 'ss' || c === 'ß') return '(?:ss|ß)';
      if (BASE[c]) return `(?:${BASE[c]}e|${classOf(c)})`;
      return classOf(c);
    });
    const classOf = (c) => (PAIR[c] ? `[${c}${PAIR[c]}]` : BASE[c] ? `[${c}${BASE[c]}]` : esc(c));
    // the longest word first: „rechnung“ before „rech“
    const list = (Array.isArray(input) ? input.map((w) => String(w).toLowerCase().trim()).filter(Boolean) : words(input)).sort((a, b) => b.length - a.length).map(one);
    return list.length ? new RegExp(list.join('|'), 'giu') : null;
  }

  function marks(text, input) {
    const s = String(text == null ? '' : text);
    const re = input instanceof RegExp ? input : pattern(input || '');
    if (!re) return [{ text: s, hit: false }];
    const out = [];
    let at = 0;
    re.lastIndex = 0;
    for (const m of s.matchAll(re)) {
      if (!m[0]) continue;
      if (m.index > at) out.push({ text: s.slice(at, m.index), hit: false });
      out.push({ text: m[0], hit: true });
      at = m.index + m[0].length;
    }
    if (at < s.length || !out.length) out.push({ text: s.slice(at), hit: false });
    return out;
  }

  const MIN = 2;          // characters before anything is asked
  const MIN_FAR = 3;      // … before the providers are asked
  const WAIT_MS = 250;    // the pause after a letter
  const REST_MS = 900;    // the pause after which the person rests
  const SLOW_MS = 2000;   // an answer that takes longer is said to
  const PARALLEL = 2;
  const AGAIN_MS = 1500;
  const DEAD = ['network', 'timeout', 'offline'];

  /**
   * @param {object} o
   * @param {(query: object) => Promise<object>} o.ask - { stage, q, cursor?, …filter } → { ok, items, next, more, far } | { ok: false, code }
   * @param {(st: object) => void} o.draw - after every change of the state
   * @param {Function} [o.setTimer] @param {Function} [o.clearTimer] (tests)
   *
   * The state: { on, q, filter, items, part (Map id → 'own' | 'text' | 'far'), next, busy: null | 'own' | 'text' | 'far' | 'more',
   * settled (the first answer to these words is here), slow, error: null | code, far: null | 'done' | 'partial' | 'limited', done }
   */
  function create(o) {
    const setTimer = o.setTimer || ((fn, ms) => setTimeout(fn, ms));
    const clearTimer = o.clearTimer || ((id) => clearTimeout(id));
    const st = { on: false, q: '', filter: {}, items: [], part: new Map(), next: null, busy: null, settled: false, slow: false, error: null, far: null, done: false };
    let run = 0;             // counts the searches: an answer to an older one is dropped
    let flying = 0;
    let queued = null;       // the newest request that waits for a free place
    let stage = 'quick';     // whose pages `next` goes on with
    let after = null;        // the stage after the pages of this one: 'text' | 'far' | null
    let rested = false;
    const timers = {};
    const stop = (...names) => { for (const n of names) { clearTimer(timers[n]); timers[n] = null; } };
    const start = (n, ms, fn) => { stop(n); timers[n] = setTimer(() => { timers[n] = null; fn(); }, ms); };
    const draw = () => o.draw(st);

    // filters with a choice (`f`, „Mit KI“) stand in place of the words
    const query = () => (st.filter.f ? { ...st.filter } : { ...st.filter, q: st.q });

    /**
     * One request, at most PARALLEL at a time; while none is free only the newest waits. What the providers are asked may take many
     * seconds: it takes no place of the next words. → the answer, or null: overtaken.
     */
    function request(query) {
      const mine = run;
      const place = query.stage === 'far' ? 0 : 1;
      return new Promise((resolve) => {
        const go = async () => {
          flying += place;
          let r;
          try { r = await o.ask(query); } catch (e) { r = { ok: false, code: (e && e.code) || 'failed' }; }
          flying -= place;
          if (queued && flying < PARALLEL) { const q = queued; queued = null; q.go(); }
          resolve(mine === run && !(r && r.code === 'superseded') ? r || { ok: false, code: 'failed' } : null);
        };
        if (!place || flying < PARALLEL) go();
        else { if (queued) queued.drop(); queued = { go, drop: () => resolve(null) }; }
      });
    }

    function put(items, part) {
      const fresh = (items || []).filter((m) => m && !st.part.has(m.id));
      for (const m of fresh) st.part.set(m.id, part);
      st.items = st.items.concat(fresh);
      return fresh.length;
    }

    async function load(what, { cursor = null, retry = true } = {}) {
      const mine = run;
      stage = what;
      st.busy = cursor ? 'more' : what === 'quick' ? 'own' : what;
      st.error = null;
      start('slow', SLOW_MS, () => { if (st.busy && st.busy !== 'far') { st.slow = true; draw(); } });
      draw();
      const r = await request({ ...query(), stage: what, ...(cursor ? { cursor } : {}) });
      if (mine !== run) return;
      stop('slow');
      st.busy = null; st.slow = false;
      // overtaken on the server although these words still stand (another search of this window): once more
      if (!r || ((r.code === 'busy' || r.code === 'rate_limited') && retry)) {
        if (retry) { st.busy = what === 'quick' ? 'own' : what; start('again', AGAIN_MS, () => load(what, { cursor, retry: false })); draw(); return; }
      }
      if (!r || !r.ok) {
        st.error = (r && r.code) || 'failed';
        // the hits shown belonged to other words
        if (!st.settled) { st.items = []; st.part = new Map(); }
        st.settled = true;
        draw();
        return;
      }
      if (what === 'quick' && !cursor) { st.items = []; st.part = new Map(); after = r.more === 'text' ? 'text' : 'far'; } else if (what === 'text' && !cursor) after = 'far';
      st.settled = true;
      put(r.items, what === 'quick' ? 'own' : what);
      st.next = r.next || null;
      if (what === 'far') { st.far = r.far || null; after = null; }
      goOn();
      draw();
    }

    /** The next stage, once the person rests and the pages of this one are through. */
    function goOn() {
      if (!st.on || !st.settled || st.busy || st.error || st.next || !rested) return;
      if (after === 'far' && !st.filter.f && [...st.q].length < MIN_FAR) after = null;
      if (after) load(after);
      else st.done = true;
    }

    function rest() { rested = true; goOn(); }

    function begin(q, filter, { now = false } = {}) {
      run++;
      stop('type', 'rest', 'slow', 'again');
      if (queued) { queued.drop(); queued = null; }
      Object.assign(st, { on: true, q, filter: { ...filter }, next: null, busy: 'own', settled: false, slow: false, error: null, far: null, done: false });
      after = null; rested = now;
      if (now) { load('quick'); return; }
      start('type', WAIT_MS, () => load('quick'));
      start('rest', REST_MS, rest);
      draw();
    }

    function end() {
      run++;
      stop('type', 'rest', 'slow', 'again');
      if (queued) { queued.drop(); queued = null; }
      Object.assign(st, { on: false, q: '', items: [], part: new Map(), next: null, busy: null, settled: false, slow: false, error: null, far: null, done: false });
    }

    return {
      state: st,
      /** The input changed → true while there is a search (false: too short, the list of before belongs there). */
      type(value, filter = {}) {
        const q = String(value || '').trim();
        if ([...q].length < MIN) { if (st.on) end(); return false; }
        if (st.on && q === st.q) return true;
        begin(q, filter);
        return true;
      },
      /** Enter: at once, and on to the texts and the providers. */
      enter(value, filter = {}) {
        const q = String(value || '').trim();
        if ([...q].length < MIN) return false;
        if (!st.on || q !== st.q || !st.settled || st.error) { if (st.on && q === st.q && st.busy && !timers.type && !timers.again) { rested = true; return true; } begin(q, filter, { now: true }); } else { rest(); draw(); }
        return true;
      },
      /** Filters with a choice ({ f, after, … }) made from the sentence `q`: at once. */
      chosen(q, filter) { begin(String(q || '').trim(), filter, { now: true }); },
      /** An account or filter button: the same words anew. */
      filter(filter) { if (st.on) begin(st.q, filter, { now: true }); },
      /** The end of the list is near: its next page. */
      more() { if (st.on && st.next && !st.busy && !st.error) { rested = true; load(stage, { cursor: st.next }); } },
      retry() { if (st.on) begin(st.q, st.filter, { now: true }); },
      /** Something changed on the server: the first page again, quietly — rows that stay keep their place. */
      async refresh() {
        if (!st.on || !st.settled || st.busy || st.error) return;
        const mine = run;
        const r = await request({ ...query(), stage: 'quick' });
        if (!r || !r.ok || mine !== run || st.busy) return;
        const now = new Map((r.items || []).map((m) => [m.id, m]));
        const last = (r.items || [])[r.items.length - 1];
        // own hits of this page that did not come again are gone; what lies below the page stays
        const gone = (m) => st.part.get(m.id) === 'own' && !now.has(m.id) && (!r.next || !last || m.date > last.date);
        const kept = st.items.filter((m) => { if (!gone(m)) return true; st.part.delete(m.id); return false; }).map((m) => now.get(m.id) || m);
        const fresh = (r.items || []).filter((m) => !st.part.has(m.id));
        for (const m of fresh) st.part.set(m.id, 'own');
        const own = [...fresh, ...kept.filter((m) => st.part.get(m.id) === 'own')].sort((x, y) => y.date - x.date || y.id - x.id);
        st.items = [...own, ...kept.filter((m) => st.part.get(m.id) !== 'own')];
        draw();
      },
      /** Mails that left the list (deleted, moved). */
      drop(ids) { const set = new Set(ids); st.items = st.items.filter((m) => !set.has(m.id)); },
      end,
      offline: () => DEAD.includes(st.error),
    };
  }

  const api = { create, marks, pattern, words, MIN, WAIT_MS, REST_MS };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.GCMailFind = api;
})(typeof window !== 'undefined' ? window : this);
