'use strict';

// main/no-user-files.js: the portable app without the files helper; every call says why.

const { it } = require('node:test');
const assert = require('node:assert/strict');
const { noUserFiles } = require('../src/main/no-user-files');

it('nothing is started, every call says why', async () => {
  const u = noUserFiles();
  for (const k of ['choose', 'begin', 'show']) await assert.rejects(u[k](), { code: 'local_unsafe' });
  u.stop();
});

it('the pinned core (core.ref) has what the app starts with', () => {
  assert.equal(typeof require('@gatecontrol/client-core/src/utils/windows-paths').isInstalled, 'function');
  assert.equal(typeof require('@gatecontrol/client-core/src/services/user-files'), 'function');
  assert.equal(typeof require('@gatecontrol/client-core/src/services/remote-files'), 'function');
});
