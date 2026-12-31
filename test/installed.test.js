'use strict';

// main/installed.js: installed or portable, decided by the place of the exe, not by the environment.

const { it } = require('node:test');
const assert = require('node:assert/strict');
const { isInstalled, noUserFiles } = require('../src/main/installed');

const api = { regGet: (_h, _k, name) => (name === 'ProgramFilesDir' ? 'C:\\Program Files' : 'C:\\Program Files (x86)') };
const at = (exe, more = {}) => isInstalled({ platform: 'win32', exe, api, realpath: (p) => p, ...more });

it('only below „Program Files“', () => {
  assert.equal(at('C:\\Program Files\\GateControl Pro Client\\GateControl Pro Client.exe'), true);
  assert.equal(at('c:\\program files (x86)\\GateControl\\a.exe'), true);
  for (const p of ['C:\\Users\\a\\AppData\\Local\\Temp\\x\\a.exe', 'D:\\Tools\\a.exe', 'C:\\Program Files2\\a.exe']) assert.equal(at(p), false, p);
});

it('a link does not count, nor what cannot be found out; the environment changes nothing', () => {
  assert.equal(at('C:\\Program Files\\l\\a.exe', { realpath: (p) => p.replace('C:\\Program Files\\l', 'D:\\x') }), false);
  assert.equal(at('C:\\Program Files\\a.exe', { api: null }), false);
  assert.equal(at('C:\\Program Files\\a.exe', { api: { regGet: () => { throw new Error('x'); } } }), false);
  assert.equal(at('C:\\Program Files\\a.exe', { realpath: () => null }), false);
  const { ProgramFiles } = process.env;
  process.env.ProgramFiles = 'D:\\Tools';
  try { assert.equal(at('D:\\Tools\\a.exe'), false); } finally { if (ProgramFiles === undefined) delete process.env.ProgramFiles; else process.env.ProgramFiles = ProgramFiles; }
});

it('without the helper: every call says why', async () => {
  const u = noUserFiles();
  for (const k of ['choose', 'begin', 'show']) await assert.rejects(u[k](), { code: 'local_unsafe' });
  u.stop();
});
