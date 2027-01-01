#!/usr/bin/env node
'use strict';

/**
 * The file area of SSH sessions is the one of the server's page: this script takes it over into the app, so there is
 * one file list to maintain.
 *
 *   node scripts/sync-remote-files.js <checkout of CallMeTechie/gatecontrol>
 *
 *   public/js/remote-files-kit.js   → src/renderer/vendor/remote-files/remote-files-kit.js   unchanged
 *   public/js/remote-files.js       → src/renderer/vendor/remote-files/remote-files.js       with PATCHES below
 *   public/css/app.css (.rf…)       → src/renderer/vendor/remote-files/remote-files.css      only these rules, the phone layout later
 *   src/i18n/{de,en}.json           → src/i18n/remote-files.{de,en}.json                     remote.files.*
 *   source.json                     the commit and the checksums (test/remote-files-vendor.test.js)
 *
 * PATCHES put the way to the server and to the files of the PC behind `o.app` (src/renderer/terminal-files.js). Each
 * piece of the original has to be there exactly once: when the page changed there, the script stops and says where.
 */

const { execFileSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

const PATCHES = [
  // ─── requests ───
  ["    var S = { dir: null,", "    var A = o.app || null; // the Windows app: what goes to the server or touches the PC is done by its main process\n    var S = { dir: null,"],
  ["      if (code === 'ended') S.over = true;\n",
    "      if (code === 'ended' || (A && A.over(code))) { var first = !S.over; S.over = true; if (A && first && S.home) { setRoot(false); S.fault = { code: code, dir: null }; S.bin = false; noFind(); draw(); } }\n"],
  ["      return fetch(o.base + '/do', {", "      if (A) return A.act(Object.assign({ op: op, dir: w.dir }, a, { as: w.root ? 'root' : undefined })).catch(function (e) { lost(e.code, w); throw fault(e.code || 'other', e); });\n      return fetch(o.base + '/do', {"],
  ["    function why(code, root) { return T(", "    /** The end of an upload. The app asks again when the answer is lost. */\n    function finish(w, a) { return A ? A.finish(Object.assign({ root: w.root }, a)).catch(function (e) { lost(e.code, w); throw fault(e.code || 'other', e); }) : act(w, 'upload_finish', a); }\n    function why(code, root) { return T(A && !root && o.texts['err_' + code] ? 'err_' + code : "],
  ["        return during(act(w, 'upload', { name: name, size: 0, taken: 'ask', owner: owner }).then(function (u) { return act(w, 'upload_finish', { upload: u.upload }); }))",
    "        return during(act(w, 'upload', { name: name, size: 0, taken: 'ask', owner: owner }).then(function (u) { return finish(w, { upload: u.upload }); }))"],
  ["          return act(w, 'upload_finish', { upload: u.upload, stamp: stampNow });", "          return finish(w, { upload: u.upload, stamp: stampNow });"],
  // the answer was lost: reading the file again tells whether it is ours
  ["function (e) { if (u) takeAway({ w: w }, u, 0); throw e; });", "function (e) { if (u) takeAway({ w: w }, u, 0); throw A && e.code === 'unsure' && a.taken === 'replace' ? fault('stale') : e; });"],
  ["return actOf(j, 'upload_finish', { upload: u.upload }); })", "return finish(j.w, { upload: u.upload }); })"],

  // ─── opening ───
  ["      return act(AREA, 'start').then(function (r) {", "      S.over = false;\n      return ticket().then(function () { return act(AREA, 'start'); }).then(function (r) {"],
  ["    // ─── „Als Administrator“ ───\n", `    /** The app needs a ticket before anything else; whether the person has to confirm it asks itself. */
    function ticket() {
      if (!A) return Promise.resolve();
      return A.open().catch(function (e) { throw fault(e.code || 'other', e); });
    }

    // ─── „Als Administrator“ ───
`],
  ["          S.over || denied ? null : el('button', { class: 'rf-btn is-pri', text: T('retry')", "          A && S.over ? el('button', { class: 'rf-btn is-pri', text: T('reopen'), on: { click: begin } }) : null,\n          S.over || denied ? null : el('button', { class: 'rf-btn is-pri', text: T('retry')"],
  ["el('h3', { text: T(over ? 'root_over_title' : denied ?", "el('h3', { text: T(over ? 'root_over_title' : A && S.over ? 'over_title' : denied ?"],

  // ─── files of the PC ───
  ["    function round(name, label, fn, cls) {", `    /** The app asks for files with the window of Windows; the page only gets names and sizes. */
    function choose(folder) {
      if (!A) { pickFor = here(); (folder ? pickFolder : pickFiles).click(); return; }
      var w = here();
      A.pick(folder).then(function (r) { taken(r, w); }, function (e) { tell(T('upload'), say(e.code, null, w)); });
    }
    function taken(r, w) {
      if (!r) return;
      if (r.links && r.links.length) {
        // chosen, but it leads elsewhere: said before anything goes to the device
        ask(T('links_title'), [el('p', { text: T('links_text') }), el('ul', { class: 'rf-names' }, r.links.map(function (l) { return el('li', null, [el('span', { text: l.name + ' → ' + l.to })]); }))], [{ text: T('links_do'), cls: 'is-pri', value: true }]).then(function (y) {
          if (y) taken({ items: r.items, skipped: r.skipped }, w); else r.items.forEach(function (i) { if (i.id) A.stop(i.id); });
        });
        return;
      }
      add(r.items.map(function (i) { return { file: i.id ? { id: i.id, name: i.name, size: i.size } : null, folders: i.folders }; }), w);
      var s = r.skipped;
      var says = [['skipped_links', s.links], ['skipped_denied', s.denied], ['skipped_other', s.other]].filter(function (x) { return x[1].length; });
      if (!says.length) return;
      var body = [];
      says.forEach(function (x) { body.push(el('p', { text: T(x[0]) }), el('ul', { class: 'rf-names' }, x[1].map(function (n) { return el('li', null, [el('span', { text: n })]); }))); });
      if (s.more) body.push(el('p', { text: N('and_more', s.more) }));
      ask(T('skipped_title'), body, []);
    }
    function round(name, label, fn, cls) {`],
  ["drop, live, frame, pickFiles, pickFolder].forEach(", "drop, live].concat(A ? [] : [frame, pickFiles, pickFolder]).forEach("],
  ["run: function () { pickFor = here(); pickFolder.click(); } }", "run: function () { choose(true); } }"],
  ["on: { click: function () { pickFor = here(); pickFiles.click(); } } }, [icon('up', 15), T('upload')]", "on: { click: function () { choose(false); } } }, [icon('up', 15), T('upload')]"],
  ["    function sendText(w, u, bytes) {\n", "    function sendText(w, u, bytes) {\n      if (A) return A.sendBytes({ upload: u.upload, part: u.part, root: w.root, bytes: bytes }).catch(function (e) { lost(e.code, w); throw fault(e.code || 'other', e); });\n"],
  ["    function send(j, u) {\n", `    function send(j, u) {
      if (A) {
        check(j);
        j.began = Date.now();
        return A.send(j.file.id, { upload: u.upload, part: u.part, root: j.root }, function (sent, again) { j.sent = sent; j.note = again ? T('up_again') : ''; paint(j); })
          .catch(function (e) { lost(e.code, j.w); throw fault(e.code || 'other', e); });
      }
`],
  ["j.state = 'stopped'; if (j.xhr) j.xhr.abort(); }", "j.state = 'stopped'; if (j.xhr) j.xhr.abort(); if (A && j.file) A.stop(j.file.id); }"],
  ["      if (j.state === 'run') return j.note || (j.size ? Math.min(99, Math.floor(100 * j.sent / j.size)) + ' %' : '…');", `      if (j.state === 'run') return j.note || (j.size ? Math.min(99, Math.floor(100 * j.sent / j.size)) + ' %' + left(j) : '…');`],
  ["    function paint(j) {\n", `    /** „ · noch 40 s“, once it can be told (the app only) */
    function left(j) {
      var ms = j.began ? Date.now() - j.began : 0;
      if (ms < 3000 || !j.sent || j.sent >= j.size) return '';
      var s = Math.ceil(ms / j.sent * (j.size - j.sent) / 1000);
      return ' · ' + (s < 90 ? T('left_s', { n: s }) : T('left_min', { n: Math.round(s / 60).toLocaleString(o.lang) }));
    }
    function paint(j) {
`],
  ["Array.prototype.indexOf.call(e.dataTransfer.types || [], 'Files') >= 0; }", "Array.prototype.indexOf.call(e.dataTransfer.types || [], 'Files') >= 0 && !A; }"],

  // ─── downloads ───
  ["    function download(e) {\n      var w = hereOf(e);\n", "    function download(e) {\n      var w = hereOf(e);\n      if (A) { save(w, { dir: w.dir, id: e.id }, e.name); return; }\n"],
  ["    function fetchAway(w, key, name) {\n", `    function fetchAway(w, key, name) {
      if (A) { save(w, { download: key }, name); return; }
`],
  ["    /** What the server has ready under `key`. */\n", `    /** Into „Downloads“ of the PC. what: { dir, id } or { download }. The row stays until the person closes it. */
    function save(w, what, name) {
      var d = { name: name, got: 0, size: 0, state: 'run', id: null };
      downs.push(d);
      drawUps();
      live.textContent = T('download_started', { name: name });
      var x = A.save(Object.assign({ name: name, root: w.root }, what), function (got, size) { d.got = got; d.size = size || 0; paintDown(d); });
      d.stop = x.stop;
      x.done.then(function (r) { d.state = 'done'; d.id = r.id; d.unmarked = r.unmarked; if (r.changed) d.as = r.name; else d.name = r.name; live.textContent = T('down_done', { name: r.name }); }, function (e) {
        lost(e.code, w);
        d.state = e.code === 'stopped' ? 'stopped' : 'failed';
        d.why = say(e.code, null, w);
      }).then(function () { if (d.state === 'stopped') downs = downs.filter(function (y) { return y !== d; }); drawUps(); });
    }
    function paintDown(d) {
      if (!d.row) return;
      var part = d.size ? d.got / d.size : 0;
      d.row.querySelector('i').style.width = (d.state === 'done' ? 100 : 100 * part) + '%';
      d.row.querySelector('small').textContent = d.state === 'failed' ? d.why : d.state === 'done' ? T('up_done') : d.size ? Math.min(99, Math.floor(100 * part)) + ' %' : K.size(d.got, o.lang);
    }
    function drawDowns() {
      if (!downs.length) return;
      var on = downs.some(function (d) { return d.state === 'run'; });
      ups.appendChild(el('div', { class: 'rf-ups-head' }, [el('b', { text: T('downs') }), on ? null : round('close', T('close'), function () { downs = []; drawUps(); })]));
      downs.slice(-20).reverse().forEach(function (d) {
        d.row = el('div', { class: 'rf-up is-' + d.state }, [el('div', null, [el('span', { text: d.name }), el('small'),
          d.state === 'run' ? round('close', T('down_stop', { name: d.name }), function () { d.stop(); }) : el('span', { class: 'rf-ib' }, [d.state === 'done' ? icon('check', 15) : null]),
          d.state === 'done' ? el('button', { class: 'rf-link', text: T('down_show'), on: { click: function () { A.show(d.id); } } }) : null]),
        d.as ? el('p', { class: 'rf-note', text: T('down_as', { name: d.as }) }) : null,
        d.unmarked ? el('p', { class: 'rf-note', text: T('down_unmarked') }) : null,
        el('div', { class: 'rf-bar' }, [el('i')])]);
        ups.appendChild(d.row);
        paintDown(d);
      });
    }
    /** What the server has ready under \`key\`. */
`],
  ["    var pastes = []; //", "    var downs = []; // downloads of the app: { name, as, got, size, state: run | done | failed, id, stop() }\n    var pastes = []; //"],
  ["      clear(ups).hidden = !jobs.length && !pastes.length;\n", "      clear(ups).hidden = !jobs.length && !pastes.length && !downs.length;\n      if (A) drawDowns();\n"],
  ["      return act(w, 'download', { id: e.id, view: true }).then(function (r) { return load(K.downloadUrl(o.base, r.download, w.root)); }).then(function (blob) {",
    "      return (A ? A.picture({ dir: w.dir, id: e.id, root: w.root }, function (n) { size.textContent = K.size(n, o.lang); }, halt.signal).then(function (b) { return new Blob([b], { type: K.pictureType(b) || '' }); }, function (x) { lost(x.code, w); throw fault(x.code || 'other', x); })\n        : act(w, 'download', { id: e.id, view: true }).then(function (r) { return load(K.downloadUrl(o.base, r.download, w.root)); })).then(function (blob) {"],

  // ─── dialogs, menu, keys ───
  ["    function ask(title, body, actions, first, noCancel) {\n", "    function ask(title, body, actions, first, noCancel) {\n      // another tab is in front: a modal dialog in this one would block the window without being seen\n      if (A && !A.visible()) return A.whenVisible().then(function () { return ask(title, body, actions, first, noCancel); });\n"],
  ["[icon(i.icon, 16), el('span', { text: i.text })]));", "[icon(i.icon, 16), el('span', { text: i.text }), A && i.key ? el('kbd', { text: i.key }) : null]));"],
  // the list has no room of its own around it here: the menu stays inside
  ["      box.style.top = y - h.top + 'px';", "      if (A) y = Math.max(h.top + 4, Math.min(y, h.bottom - box.offsetHeight - 4));\n      box.style.top = y - h.top + 'px';"],
  ["        { icon: 'copy', text: T('copy_to'), run:", "        { icon: 'copy', text: T('copy_to'), key: T('key_ctrl') + '+C', run:"],
  ["        { icon: 'move', text: T('move_to'), run:", "        { icon: 'move', text: T('move_to'), key: T('key_ctrl') + '+X', run:"],
  ["{ icon: 'edit', text: T('rename'), run:", "{ icon: 'edit', text: T('rename'), key: 'F2', run:"],
  ["        S.write ? { icon: 'trash', text: T('delete'), danger: true, run:", "        S.write ? { icon: 'trash', text: T('delete'), key: T('key_del'), danger: true, run:"],
  ["      if (!e.dir) rows[e.id] = { li: li, tick: tick };\n", "      if (!e.dir) rows[e.id] = { li: li, tick: tick };\n      li.rfEntry = e;\n"],
  ["    function draw() {\n      var top = main.scrollTop;\n", `    /** The app: the list keeps the keyboard when it is drawn anew. */
    function draw() {
      var at = A && main.contains(document.activeElement) ? document.activeElement.closest('.rf-row') : null;
      var had = A && main.contains(document.activeElement);
      var typing = A && S.find && document.activeElement === S.find.input;
      drawAll();
      if (typing && S.find && S.find.input.isConnected) S.find.input.focus();
      if (!had || !A.visible()) return;
      var r = at && at.rfEntry && rows[at.rfEntry.id];
      (r ? r.li.querySelector('.rf-open') : main).focus({ preventScroll: true });
    }
    function drawAll() {
      var top = main.scrollTop;
`],
  ["    function busy() { return jobs.some(active) || !!(edit && edit.dirty()); }\n    window.addEventListener('beforeunload', function (e) { if (busy())", `    if (A) {
      main.tabIndex = -1;
      host.addEventListener('keydown', keys);
      host.addEventListener('pointerdown', function () { S.used = Date.now(); }, true);
      host.addEventListener('keydown', function () { S.used = Date.now(); }, true);
    }
    /** The keys of the Explorer, only in the list itself. */
    function keys(e) {
      if (edit || S.fault || S.bin || !S.dir || !main.contains(e.target) || e.altKey || e.metaKey || host.querySelector('.rf-menu')) return;
      var li = e.target.closest('.rf-row');
      var mine = li && li.rfEntry;
      var some = chosen();
      if (!some.length && mine) some = [mine];
      var ctrl = e.ctrlKey && !e.shiftKey ? e.key.toLowerCase() : null;
      var go = null;
      if (ctrl === 'a' && !S.find) go = function () { var l = shown(); l.forEach(function (x) { S.picked[x.id] = true; }); picked(l, l); };
      else if (ctrl === 'c' && S.write && some.length && !String(window.getSelection())) go = function () { paste(some, false); };
      else if (ctrl === 'x' && S.write && some.length) go = function () { paste(some, true); };
      else if (e.ctrlKey || e.shiftKey) return;
      else if (e.key === 'F2' && S.write && some.length === 1) go = function () { rename(some[0]); };
      else if (e.key === 'Delete' && S.write && some.length) go = function () { remove(some); };
      else if (e.key === 'Enter' && mine && e.target.type === 'checkbox') go = function () { use(mine); };
      else if (['ArrowDown', 'ArrowUp', 'Home', 'End'].indexOf(e.key) >= 0) {
        go = function () {
          var all = Array.prototype.slice.call(main.querySelectorAll('.rf-open'));
          var n = li ? all.indexOf(li.querySelector('.rf-open')) : -1;
          var to = e.key === 'Home' ? 0 : e.key === 'End' ? all.length - 1 : e.key === 'ArrowDown' ? Math.min(n + 1, all.length - 1) : Math.max(n - 1, 0);
          if (all[to]) all[to].focus();
        };
      }
      if (!go) return;
      e.preventDefault();
      e.stopPropagation();
      go();
    }
    /** Nobody tells the app that the access was withdrawn: asked now and then while somebody uses it. */
    function look() {
      if (S.over || S.fault || S.bin || !S.dir || jobs.some(active) || S.running) return;
      act(here(), 'list').catch(function () { /* what matters says lost() */ });
    }
    var looks = A ? setInterval(function () { if (A.visible() && document.visibilityState === 'visible' && Date.now() - (S.used || 0) < 600000) look(); }, 30000) : null;
    function busy() { return jobs.some(active) || pastes.length > 0 || downs.some(function (d) { return d.state === 'run'; }) || !!(edit && edit.dirty()); }
    if (!A) window.addEventListener('beforeunload', function (e) { if (busy())`],
  ["    window.addEventListener('pagehide', function (e) {\n", "    if (!A) window.addEventListener('pagehide', function (e) {\n"],
  ["    return { reload: reload, busy: busy };", "    return { reload: reload, busy: busy, look: look, close: close, focus: function () { S.used = Date.now(); var r = edit ? page.querySelector('textarea, .rf-stage') : main.querySelector('.rf-open'); (r || main).focus({ preventScroll: true }); }, gone: function () { clearInterval(looks); S.over = true; } };"],
];

function patched(source) {
  let s = source;
  for (const [from, to] of PATCHES) {
    const n = s.split(from).length - 1;
    if (n !== 1) throw new Error(`remote-files.js of the server changed: ${n} times instead of once:\n${from}`);
    s = s.replace(from, () => to);
  }
  return s;
}

/** The rules of the file area out of app.css; those for the page and for the place beside the browser's terminal stay there. */
function rules(css) {
  const from = css.indexOf('/* The file area of the SSH sessions (rf-)');
  const to = css.indexOf('.rf-page{', from);
  if (from < 0 || to < 0) throw new Error('app.css of the server changed: the rules of the file area are not where they were');
  // half of the terminal window is narrow, but no phone: the layout for fingers only when it is really small
  const out = css.slice(from, to).split('@container rf (max-width:520px)');
  if (out.length !== 2) throw new Error('app.css of the server changed: the layout for the phone is not where it was');
  return out.join('@container rf (max-width:400px)');
}

function texts(json) {
  const all = JSON.parse(json);
  const out = {};
  for (const [k, v] of Object.entries(all)) if (k.startsWith('remote.files.')) out[k.slice(13)] = v;
  if (Object.keys(out).length < 200) throw new Error('the texts remote.files.* are not where they were');
  return JSON.stringify(out, null, 2) + '\n';
}

function build(server) {
  const read = (p) => fs.readFileSync(path.join(server, p), 'utf8');
  const head = '/* Taken over from the GateControl server by scripts/sync-remote-files.js. Do not change it here. */\n';
  return {
    'src/renderer/vendor/remote-files/remote-files-kit.js': head + read('public/js/remote-files-kit.js'),
    'src/renderer/vendor/remote-files/remote-files.js': head + patched(read('public/js/remote-files.js')),
    'src/renderer/vendor/remote-files/remote-files.css': head + rules(read('public/css/app.css')),
    'src/i18n/remote-files.de.json': texts(read('src/i18n/de.json')),
    'src/i18n/remote-files.en.json': texts(read('src/i18n/en.json')),
  };
}

module.exports = { build, sha, PATCHES };

if (require.main === module) {
  const server = process.argv[2];
  if (!server) { console.error('usage: node scripts/sync-remote-files.js <checkout of the server>'); process.exit(2); }
  const root = path.join(__dirname, '..');
  const files = build(path.resolve(server));
  for (const [p, s] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(root, p)), { recursive: true }); fs.writeFileSync(path.join(root, p), s); }
  const commit = execFileSync('git', ['-C', server, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  fs.writeFileSync(path.join(root, 'src/renderer/vendor/remote-files/source.json'), JSON.stringify({ repository: 'CallMeTechie/gatecontrol', commit, sha256: Object.fromEntries(Object.entries(files).map(([p, s]) => [p, sha(s)])) }, null, 2) + '\n');
  console.log(`remote files of ${commit}`);
}
