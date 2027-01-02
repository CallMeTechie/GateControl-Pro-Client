'use strict';

// The way out of the kill switch on a real Windows (job "Notausgang"): what runs beside the app starts it once more after a crash,
// asks when that does not work, and lifts exactly the block of GateControl Pro. The "app" is a copy of node.exe under „Program
// Files“, the block is made with the firewall of the runner. Needs administrator rights. GC_EXIT_SHOTS: pictures of the windows.

const { describe, it, before, after, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');

const ON = process.platform === 'win32' && process.env.GC_EXIT === '1';
const SOURCE = path.join(__dirname, '..', 'resources', 'notausgang', 'internet-freigeben.ps1');
const PROGRAMS = process.env.ProgramFiles || '';
const APP = path.join(PROGRAMS, 'gc-exit-app');
const EXE = path.join(APP, 'gc-exit-app.exe');
const DIR = path.join(PROGRAMS, 'GateControl Pro Notausgang');
const SCRIPT = path.join(DIR, 'internet-freigeben.ps1');
const LOG = path.join(APP, 'starts.txt');
const SHOTS = process.env.GC_EXIT_SHOTS;
const POWERSHELL = path.join(process.env.SystemRoot || '', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });

const env = { ...process.env };
for (const k of Object.keys(env)) if (k.toLowerCase() === 'psmodulepath') delete env[k];
function ps(script) {
  const r = spawnSync(POWERSHELL, ['-NoProfile', '-NonInteractive', '-Command', `$ErrorActionPreference='Stop'; ${script}`], { encoding: 'utf8', env, timeout: 120000 });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout.trim();
}
const RULES = ['GateControl_Pro_KS_Allow_Loopback', 'GateControl_Pro_KS_Allow_VPN_Out'];
const OTHERS = ['GateControl_Community_KS_Allow_Loopback', 'GateControl Pro WireGuard gc-exit', 'My GateControl_Pro_KS_ rule'];
const shut = () => ps("(Get-NetFirewallProfile -PolicyStore PersistentStore | Sort-Object Name | ForEach-Object { '{0} {1}' -f $_.DefaultOutboundAction, $_.DefaultInboundAction }) -join ','");
const rules = () => ps("(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object DisplayName -like '*GateControl*' | ForEach-Object DisplayName | Sort-Object -Unique) -join ','").split(',');
/** As the kill switch does it: rules first, then the default. The runner keeps its way to GitHub. */
function block({ only = RULES, policy = true } = {}) {
  for (const n of [...only, ...OTHERS]) ps(`New-NetFirewallRule -PolicyStore PersistentStore -DisplayName '${n}' -Direction Outbound -Action Allow -LocalPort 65000 -Protocol UDP | Out-Null`);
  // what the runner itself needs goes on, except for the test's own connections (node.exe)
  ps("New-NetFirewallRule -PolicyStore PersistentStore -DisplayName 'gc-exit keep' -Direction Outbound -Action Allow -Protocol Any | Out-Null; New-NetFirewallRule -PolicyStore PersistentStore -DisplayName 'gc-exit probe' -Direction Outbound -Action Block -Protocol TCP -RemotePort 65123 | Out-Null");
  if (policy) ps("Set-NetFirewallProfile -PolicyStore PersistentStore -All -DefaultOutboundAction Block");
}
const names = [...RULES, ...OTHERS, 'GateControl_KS_Allow_Loopback', 'gc-exit keep', 'gc-exit probe'].map((n) => `'${n}'`).join(',');
const clean = (was) => ps(`Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { ${names} -contains $_.DisplayName } | Remove-NetFirewallRule; ${was ? `Set-NetFirewallProfile -PolicyStore PersistentStore -All -DefaultOutboundAction ${was}` : ''}`);

/** The windows of the script: their title and texts, and a click on one of the buttons (UI Automation) */
const WINDOW = `Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
  $root = [Windows.Automation.AutomationElement]::RootElement
  $w = $root.FindFirst('Children', (New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::NameProperty, 'GateControl Pro')))`;
function seen() {
  const out = ps(`${WINDOW}
    if ($w) { $all = $w.FindAll('Descendants', [Windows.Automation.Condition]::TrueCondition) | Where-Object { $_.Current.Name -and $_.Current.ClassName -in 'TextBlock','Button' }
      ConvertTo-Json -Compress @{ off = $w.Current.IsOffscreen; text = @($all | Where-Object { $_.Current.ClassName -eq 'TextBlock' } | ForEach-Object { $_.Current.Name }); buttons = @($all | Where-Object { $_.Current.ClassName -eq 'Button' } | ForEach-Object { $_.Current.Name }) } }`);
  return out ? JSON.parse(out) : null;
}
async function window(what = '', ms = 60000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(500)) { const w = seen(); if (w && w.text.join(' ').includes(what)) return w; }
  return null;
}
function click(n) {
  ps(`${WINDOW}
    $b = @($w.FindAll('Descendants', (New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::ClassNameProperty, 'Button'))))[${n}]
    $b.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()`);
}
function shot(name) {
  if (!SHOTS) return;
  fs.mkdirSync(SHOTS, { recursive: true });
  ps(`${WINDOW}
    Add-Type -AssemblyName System.Drawing
    $r = $w.Current.BoundingRectangle
    $b = New-Object Drawing.Bitmap ([int]$r.Width), ([int]$r.Height)
    [Drawing.Graphics]::FromImage($b).CopyFromScreen([int]$r.X, [int]$r.Y, 0, 0, $b.Size)
    $b.Save('${path.join(SHOTS, `${name}.png`)}')`);
}

const starts = () => { try { return fs.readFileSync(LOG, 'utf8').split('\n').filter(Boolean); } catch { return []; } };
const watchers = () => Number(ps("@(Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -like '*internet-freigeben.ps1*' }).Count"));
/** The app: writes down that it was started, starts the script beside itself, and ends with the code in its file. */
const quoted = (t) => `@"${t.replace(/"/g, '""')}"`;
const PROGRAM = `using System; using System.Diagnostics; using System.IO; using System.Threading;
class App { static int Main(string[] args) {
  File.AppendAllText(${quoted(LOG)}, (args.Length == 0 ? "-" : string.Join(" ", args)) + "\\n");
  Process.Start(new ProcessStartInfo(${quoted(POWERSHELL)}, ${quoted(`-NoProfile -ExecutionPolicy Bypass -File "${SCRIPT}" -Watch`)}) { UseShellExecute = false, CreateNoWindow = true });
  string file = Path.Combine(${quoted(APP)}, args.Length == 0 ? "first" : "second");
  while (true) { Thread.Sleep(200); if (File.Exists(file)) return int.Parse(File.ReadAllText(file)); }
} }`;
/** The same as a script for node.exe, started as the app does it (src/main/block-exit.js) */
const MAIN = `require('fs').appendFileSync(${JSON.stringify(LOG)}, '-\\n');
require(${JSON.stringify(path.join(__dirname, '..', 'src', 'main', 'block-exit.js'))}).startApart(${JSON.stringify(POWERSHELL)}, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ${JSON.stringify(SCRIPT)}, '-Watch'], process.env);
setInterval(() => {}, 1000);
`;
const will = (when, code) => fs.writeFileSync(path.join(APP, when), String(code));
const app = () => spawn(EXE, [], { stdio: 'ignore' });
const gone = async () => { for (let i = 0; i < 120 && watchers() > 0; i++) await sleep(500); return watchers() === 0; };

describe('the way out of the kill switch', { skip: ON ? false : 'GC_EXIT is not set', concurrency: false }, () => {
  let was;
  before(() => {
    was = ps('(Get-NetFirewallProfile -PolicyStore PersistentStore -Name Public).DefaultOutboundAction');
    for (const d of [APP, DIR]) fs.mkdirSync(d, { recursive: true });
    fs.writeFileSync(path.join(APP, 'app.cs'), PROGRAM);
    const made = spawnSync(path.join(process.env.SystemRoot, 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe'), ['/nologo', '/target:winexe', `/out:${EXE}`, path.join(APP, 'app.cs')], { encoding: 'utf8' });
    assert.equal(made.status, 0, made.stdout);
    fs.writeFileSync(path.join(APP, 'main.js'), MAIN);
    fs.copyFileSync(SOURCE, SCRIPT);
  });
  afterEach(() => {
    try { console.log(`fehler.txt: ${fs.readFileSync(path.join(DIR, 'fehler.txt'), 'utf8')}`); fs.rmSync(path.join(DIR, 'fehler.txt')); } catch { /* nothing went wrong */ }
    spawnSync('taskkill', ['/f', '/im', 'gc-exit-app.exe']);
    ps("Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -like '*internet-freigeben.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }");
    clean(was);
    for (const f of [LOG, path.join(APP, 'first'), path.join(APP, 'second'), path.join(DIR, 'freigegeben.txt')]) fs.rmSync(f, { force: true });
  });
  after(() => { clean(was); for (const d of [APP, DIR]) fs.rmSync(d, { recursive: true, force: true }); });

  it('a crash while it blocks: started once more, and nobody is asked as long as it runs', async () => {
    block();
    const before = shut();
    const a = app();
    await sleep(6000);
    spawnSync('taskkill', ['/f', '/pid', String(a.pid)]);
    for (let i = 0; i < 60 && starts().length < 2; i++) await sleep(500);
    await sleep(5000);
    assert.deepEqual(starts(), ['-', '--after-crash']);
    assert.equal(seen(), null);
    assert.equal(shut(), before, 'nothing was opened');
  });

  it('it crashes again: no loop, the question; kept blocked it stays so', async () => {
    block();
    const before = shut();
    will('second', 7);
    const a = app();
    await sleep(6000);
    spawnSync('taskkill', ['/f', '/pid', String(a.pid)]);
    const w = await window();
    assert.ok(w, 'it asks');
    assert.equal(w.off, false, 'and can be seen');
    assert.match(w.text.join(' '), /no longer running|nicht mehr/);
    shot('fenster-nach-zwei-abstuerzen');
    click(1);
    assert.equal(await gone(), true);
    await sleep(5000);
    assert.deepEqual([starts(), seen(), shut()], [['-', '--after-crash'], null, before]);
    assert.equal(fs.existsSync(path.join(DIR, 'freigegeben.txt')), false);
  });

  it('unblocked: exactly the block of GateControl Pro is gone, and the app hears of it', async () => {
    block({ only: [...RULES, 'GateControl_KS_Allow_Loopback'] });
    const before = shut();
    assert.match(before, /^Block /);
    spawn(POWERSHELL, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', SCRIPT], { stdio: 'ignore', env });
    assert.ok(await window());
    shot('fenster-startmenue');
    click(0);
    assert.ok(await window('free again') || await window('wieder frei', 1000));
    shot('fenster-frei');
    click(0);
    assert.equal(shut(), before.replace(/Block (\w+)/g, 'Allow $1'), 'the way in is as it was');
    assert.deepEqual(rules().filter((r) => [...RULES, ...OTHERS, 'GateControl_KS_Allow_Loopback'].includes(r)).sort(), [...OTHERS].sort());
    assert.match(fs.readFileSync(path.join(DIR, 'freigegeben.txt'), 'utf8'), /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
  });

  // the counter-checks
  it('ended in order, and nothing blocks: nothing happens', async () => {
    const a = app();
    await sleep(6000);
    spawnSync('taskkill', ['/f', '/pid', String(a.pid)]);
    assert.equal(await gone(), true);
    assert.deepEqual([starts(), seen()], [['-'], null]);
  });

  it('ended by the person, only the block is left: it asks, and does not start it again', async () => {
    block();
    app();
    await sleep(6000);
    will('first', 0);
    assert.ok(await window());
    assert.deepEqual(starts(), ['-']);
  });

  it('a block of somebody else is none of its business', async () => {
    block({ only: [] });
    const before = shut();
    spawn(POWERSHELL, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', SCRIPT], { stdio: 'ignore', env });
    const w = await window();
    assert.ok(w && w.buttons.length === 1, JSON.stringify(w));
    shot('fenster-sperrt-nicht');
    click(0);
    assert.equal(shut(), before);
  });

  it('an app that does not lie under „Program Files“ is not started by it', async () => {
    block();
    const copy = path.join(process.env.RUNNER_TEMP || process.env.TEMP, 'gc-exit-app.exe');
    fs.copyFileSync(process.execPath, copy);
    try {
      const a = spawn(copy, [path.join(APP, 'main.js')], { stdio: 'ignore' });
      await sleep(6000);
      spawnSync('taskkill', ['/f', '/pid', String(a.pid)]);
      assert.ok(await window());
      assert.deepEqual(starts(), ['-']);
    } finally { spawnSync('taskkill', ['/f', '/im', 'gc-exit-app.exe']); await sleep(500); fs.rmSync(copy, { force: true }); }
  });
});
