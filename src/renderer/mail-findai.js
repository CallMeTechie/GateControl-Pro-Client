/* Mail (gatecontrol-mail) — „Mit KI“ in the search of an app's page: the filters made from a sentence, as chips a person changes
 * or takes away. Plain logic, no DOM, no AI: POST search/understand gives the filters, from then on they are the person's.
 * window.GCMailFindAi in the page, module.exports in the tests (test/findai.test.js). The Windows app has this file unchanged
 * (src/renderer/mail-findai.js there).
 *
 *   filters     { words: [[one of these, …], …], from: [one of these, …], after, before ('YYYY-MM-DD', both days included),
 *               attachments, unread, flagged }
 *   chips(f)    [{ id, kind: 'words' | 'from' | 'time' | 'attachments' | 'unread' | 'flagged', value }]
 *   query(f)    what the live search takes: { f, after, before (ms), attachments, unread, flagged }
 */
(function (root) {
  'use strict';

  const MARKS = ['attachments', 'unread', 'flagged'];
  const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;

  function copy(f) {
    const x = f || {};
    const list = (l) => (Array.isArray(l) ? l.filter((w) => typeof w === 'string' && w.trim()) : []);
    const out = { words: (Array.isArray(x.words) ? x.words : []).map(list).filter((g) => g.length), from: list(x.from), after: DAY_RE.test(x.after || '') ? x.after : null, before: DAY_RE.test(x.before || '') ? x.before : null };
    for (const k of MARKS) out[k] = x[k] === true;
    return out;
  }

  function chips(f) {
    const x = copy(f);
    const out = x.words.map((g, i) => ({ id: `words:${i}`, kind: 'words', value: g }));
    if (x.from.length) out.push({ id: 'from', kind: 'from', value: x.from });
    if (x.after || x.before) out.push({ id: 'time', kind: 'time', value: { after: x.after, before: x.before } });
    for (const k of MARKS) if (x[k]) out.push({ id: k, kind: k, value: true });
    return out;
  }

  const empty = (f) => !chips(f).length;
  /** The kinds „+ Filter“ offers: words always (a further group), the others once. */
  const missing = (f) => ['words', 'from', 'time', ...MARKS].filter((k) => (k === 'words' ? copy(f).words.length < 4 : !chips(f).some((c) => c.kind === k)));

  /** A chip changed (value as chips() gives it) or, without a value, taken away → new filters. `words:new`: one more group. */
  function change(f, id, value) {
    const x = copy(f);
    if (id.startsWith('words:')) {
      const i = id === 'words:new' ? x.words.length : Number(id.slice(6));
      if (value && value.length) x.words[i] = value; else x.words.splice(i, 1);
    } else if (id === 'from') x.from = value || [];
    else if (id === 'time') { x.after = (value && value.after) || null; x.before = (value && value.before) || null; if (x.after && x.before && x.after > x.before) [x.after, x.before] = [x.before, x.after]; } else if (MARKS.includes(id)) x[id] = value === true;
    return copy(x);
  }

  /** "Rechnung, Abrechnung" → its parts (≤ 8, two characters at least, none twice). */
  function parts(text) {
    const out = [];
    for (const p of String(text || '').split(/[,;\n]/)) {
      const w = p.replace(/["„“”]/g, '').replace(/\s+/g, ' ').trim().slice(0, 80);
      if ([...w].length >= 2 && !out.some((o) => o.toLowerCase() === w.toLowerCase()) && out.length < 8) out.push(w);
    }
    return out;
  }

  /** Local midnight at the start of a day; `next`: of the day after (the last day counts as a whole). */
  function midnight(day, next) { const [y, m, d] = day.split('-').map(Number); return new Date(y, m - 1, d + (next ? 1 : 0)).getTime(); }

  function query(f) {
    const x = copy(f);
    const out = { f: { words: x.words, from: x.from } };
    if (x.after) out.after = midnight(x.after, false);
    if (x.before) out.before = midnight(x.before, true);
    for (const k of MARKS) if (x[k]) out[k] = true;
    return out;
  }

  /** The texts to mark in the hits. */
  const terms = (f) => { const x = copy(f); return [].concat(...x.words, x.from); };

  /**
   * Nothing found with the sender the AI guessed: the filters without it, when others are left — else null. (The AI does not know
   * who a person's electricity company is.)
   */
  function relaxed(f) { const x = copy(f); if (!x.from.length) return null; const y = { ...x, from: [] }; return empty(y) ? null : y; }

  /**
   * Who got the sentence, for „An … ging nur dein Satz“: { kind: 'home' } every one in the home network, { kind: 'named', names }
   * (null among the names: the one at home; '': somebody else GateControl has no name for — never left out),
   * { kind: 'unknown' } GateControl does not say.
   */
  function who(recipients) {
    const l = Array.isArray(recipients) ? recipients.filter((r) => r && typeof r === 'object') : [];
    if (!l.some((r) => r.local === true || r.name)) return { kind: 'unknown' };
    if (l.every((r) => r.local === true)) return { kind: 'home' };
    return { kind: 'named', names: l.map((r) => (r.local === true ? null : String(r.name || ''))) };
  }

  const api = { copy, chips, empty, missing, change, parts, query, terms, relaxed, who };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.GCMailFindAi = api;
})(typeof window !== 'undefined' ? window : this);
