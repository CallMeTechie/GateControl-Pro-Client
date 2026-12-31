'use strict';

// The file list in the terminal window is the one of the server (scripts/sync-remote-files.js): what lies in the
// package is what the script wrote, both languages have the same texts, every text the list asks for exists. With
// GC_SERVER_DIR=<checkout of CallMeTechie/gatecontrol at the commit of source.json> it is compared with the original.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { build, sha } = require('../scripts/sync-remote-files');
const { FILE_KEYS } = require('../src/main/terminal');

const ROOT = path.join(__dirname, '..');
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8').replace(/\r\n/g, '\n');
const source = JSON.parse(read('src/renderer/vendor/remote-files/source.json'));

test('unchanged since it was taken over', () => {
  assert.match(source.commit, /^[0-9a-f]{40}$/);
  for (const [p, sum] of Object.entries(source.sha256)) assert.equal(sha(read(p)), sum, `${p}: change scripts/sync-remote-files.js and run it, not the copy`);
});

test('the same as on the server', { skip: process.env.GC_SERVER_DIR ? false : 'GC_SERVER_DIR is not set' }, () => {
  for (const [p, s] of Object.entries(build(process.env.GC_SERVER_DIR))) assert.equal(read(p), s, p);
});

test('texts: both languages, all that are asked for', () => {
  const [de, en] = ['de', 'en'].map((l) => JSON.parse(read(`src/i18n/remote-files.${l}.json`)));
  assert.deepEqual(Object.keys(de).sort(), Object.keys(en).sort());
  const own = JSON.parse(read('src/i18n/de.json')).terminal.filesTexts;
  assert.deepEqual(Object.keys(own).sort(), [...FILE_KEYS].sort());
  const js = read('src/renderer/vendor/remote-files/remote-files.js');
  const all = { ...de, ...own };
  for (const [, k] of js.matchAll(/\bT\('([a-z_]+)'[,)]/g)) assert.ok(k in all, k);
  for (const [, k] of js.matchAll(/\bN\('([a-z_]+)'/g)) assert.ok(`${k}_one` in all && `${k}_other` in all, k);
  for (const v of Object.values(own)) assert.ok(!/\{\{ /.test(v), 'the list fills {{x}} without spaces: ' + v);
});
