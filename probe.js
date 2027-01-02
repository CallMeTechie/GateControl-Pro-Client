// temporary: how does a detached PowerShell behave
const { spawn } = require('child_process'); const fs = require('fs'); const path = require('path');
const T = process.env.RUNNER_TEMP; const PS = path.join(process.env.SystemRoot, 'System32/WindowsPowerShell/v1.0/powershell.exe');
const run = (name, o, args = []) => new Promise((r) => {
  const out = path.join(T, `${name}.txt`); const f = path.join(T, `${name}.ps1`);
  fs.writeFileSync(f, `trap { [IO.File]::AppendAllText('${out}', "trap $_"); exit 1 }\n$ErrorActionPreference='Stop'\n[IO.File]::AppendAllText('${out}', "start ")\n$env:PSModulePath = "$PSHOME\\Modules"\n$me = Get-CimInstance Win32_Process -Filter "ProcessId=$PID"\n[IO.File]::AppendAllText('${out}', "parent $($me.ParentProcessId) ")\n$a=[Diagnostics.Process]::GetProcessById([int]$me.ParentProcessId); [void]$a.Handle; [IO.File]::AppendAllText('${out}', "$($a.MainModule.FileName) $($a.StartTime) ")\nStart-Sleep 2\n[IO.File]::AppendAllText('${out}', "end")\n`);
  const c = spawn(PS, ['-NoProfile', '-ExecutionPolicy', 'Bypass', ...args, '-File', f], o);
  const t = setTimeout(() => done('still there'), 15000);
  const done = (x) => { clearTimeout(t); console.log(name, process.pid, '| exit', x, '|', fs.existsSync(out) ? fs.readFileSync(out, 'utf8') : 'nothing'); r(); };
  c.on('exit', done); c.on('error', (e) => done(e.message));
});
(async () => {
  await run('detached', { detached: true, windowsHide: true, stdio: 'ignore' });
  await run('detached-hidden-arg', { detached: true, windowsHide: true, stdio: 'ignore' }, ['-WindowStyle', 'Hidden']);
  await run('detached-noninteractive', { detached: true, windowsHide: true, stdio: 'ignore' }, ['-NonInteractive']);
  await run('plain', { windowsHide: true, stdio: 'ignore' });
})();
