'use strict';

// recoverKillSwitch() itself lives in core (src/lifecycle/killswitch-startup.js,
// unit-tested there); this checks how main.js wires it up.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');

describe('main.js kill-switch wiring', () => {
  const main = fs.readFileSync(path.join(ROOT, 'src', 'main', 'main.js'), 'utf8');

  it('uses the shared core implementation', () => {
    assert.doesNotMatch(main, /require\('\.\/killswitch-startup'\)/);
    assert.match(main, /recoverKillSwitch[\s\S]*?require\('@gatecontrol\/client-core[^']*'\)/);
  });

  it('runs the startup recovery before auto-connect', () => {
    assert.match(main, /recoverKillSwitch\(\{ killSwitch: killSwitchSvc, store, wgService, log \}\)/);
    assert.match(main, /await killSwitchRecovery;[\s\S]{0,300}?if \(flow\.stops !== stops \|\|[^\n]*return; \}\s*const trying = autoConnect\.run\(/);
  });

  it('an error while the modules are loading is shown, and the app ends', () => {
    const at = 'let app, BrowserWindow, Tray,';
    assert.equal(main.split(at).length, 2);
    const electron = `const M = require('module'); const load = M._load; M._load = function (r, ...x) { return r === 'electron' ? { dialog: { showErrorBox: (t) => console.log('SHOWN ' + t) } } : load.call(this, r, ...x); };`;
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-main-'));
    try {
      const file = path.join(home, 'main.js');
      fs.writeFileSync(file, `${electron}\n${main.replace(at, `JSON.parse('{broken');\n${at}`)}`);
      const run = spawnSync(process.execPath, [file], { encoding: 'utf8', env: { ...process.env, HOME: home, USERPROFILE: home } });
      assert.deepEqual([run.status, run.stdout.trim(), run.stderr], [1, 'SHOWN GateControl Pro Error', '']);
      assert.match(fs.readFileSync(path.join(home, 'gatecontrol-pro-crash.log'), 'utf8'), /uncaughtException: SyntaxError/);
    } finally { fs.rmSync(home, { recursive: true, force: true }); }
  });

  it('an error after the window ends the RDP sessions, before the block is lifted and it is said', () => {
    assert.match(main, /async function endAfterError\(err\) \{[\s\S]*?stopVaultCopies\(\)[\s\S]*?rdpManager\?\.cleanupAll\(\)[\s\S]*?liftBlock\(\)[\s\S]*?dialog\.showErrorBox\(/);
  });

  it('the opened copies of vault files: a folder of their own, gone also when Windows ends the session', () => {
    assert.equal(main.match(/^ {4}vaultDir,$/gm).length, 2, 'Drive and Notizen');
    assert.match(main, /const vaultDir = process\.platform === 'win32' \?/);
    assert.match(main, /mainWindow\.on\('session-end', \(\) => \{ store\.set\('endedWithWindows', true\); stopVaultCopies\(\); \}\)/);
    // said only once, as soon as Notizen has started
    assert.ok(main.indexOf("notes?.on('oldCopies'") > 0 && main.indexOf("notes?.on('oldCopies'") < main.indexOf('notes?.start()'));
    assert.match(main, /function stopVaultCopies\(\) \{\s*for \(const service of \[drive, notes\]\) try \{ service\?\.stop\(\)/);
  });

  it('does not rely on an async will-quit handler (Electron does not await it)', () => {
    assert.doesNotMatch(main, /app\.on\('will-quit',\s*async/);
    assert.match(main, /app\.on\('before-quit', \(e\) => \{[\s\S]*?e\.preventDefault\(\);[\s\S]*?releaseFirewallOnQuit\(\)/);
  });

  it('keeps the kill-switch preference on quit', () => {
    assert.doesNotMatch(main, /store\.set\('tunnel\.killSwitch',\s*false\)/);
  });
});
