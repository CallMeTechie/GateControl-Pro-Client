'use strict';

/**
 * GateControl – is this the installed app (below „Program Files“, only administrators can change it) or the portable one?
 *
 * Decided by where the running exe really is and by what HKEY_LOCAL_MACHINE says „Program Files“ is. Variables like
 * PORTABLE_EXECUTABLE_DIR or ProgramFiles are not asked: the person, and every program of theirs, can set them.
 */

const fs = require('fs');
const path = require('path');

const KEY = 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion';
const real = (p) => { try { return fs.realpathSync.native(p); } catch { return null; } };

function isInstalled({ platform = process.platform, exe = process.execPath, api = undefined, realpath = real } = {}) {
  if (platform !== 'win32') return true;
  const { loadWinApi, HKEY_LOCAL_MACHINE } = require('@gatecontrol/client-core/src/utils/user-folders');
  const a = api === undefined ? loadWinApi() : api;
  const at = realpath(exe);
  if (!a || !at) return false;
  return ['ProgramFilesDir', 'ProgramFilesDir (x86)'].some((name) => {
    let dir = null;
    try { dir = a.regGet(HKEY_LOCAL_MACHINE, KEY, name); } catch { /* not there */ }
    const root = dir && path.win32.isAbsolute(dir) ? realpath(dir) : null;
    return !!root && at.toLowerCase().startsWith(path.win32.join(root, '\\').toLowerCase());
  });
}

/** In place of core's UserFiles: nothing is started, nothing read or saved. */
function noUserFiles() {
  const no = async () => { throw Object.assign(new Error('local_unsafe'), { code: 'local_unsafe' }); };
  return { choose: no, begin: no, show: no, stop() {} };
}

module.exports = { isInstalled, noUserFiles };
