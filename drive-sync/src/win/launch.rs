//! `gc-drive-sync.exe launch --parent-pid <pid>`: gc-drive-sync mit den Rechten
//! des angemeldeten Benutzers starten, obwohl der Pro-Client mit
//! Administratorrechten läuft (`requireAdministrator`).
//!
//! Warum: Dateien, die gc-drive-sync anlegt (Platzhalter, verlegte
//! Windows-Ordner), sollen dem Benutzer gehören, nicht der Gruppe
//! Administratoren; `SHSetKnownFolderPath` wirkt auf das HKCU des Benutzers.
//!
//! Wege, der Reihe nach:
//!   1. `token`: Token der Shell (Explorer, über `GetShellWindow`) duplizieren
//!      und `CreateProcessWithTokenW` – dafür reicht SeImpersonatePrivilege,
//!      das ein erhöhter Administrator hat; läuft über den Dienst „Sekundäre
//!      Anmeldung“ (seclogon). Umgebung per `CreateEnvironmentBlock` aus dem
//!      Shell-Token (ohne sie bekäme das Kind die des Aufrufers).
//!   2. `parent`: Ist seclogon abgeschaltet: `CreateProcessW` mit der Shell als
//!      Elternprozess (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`) – der neue
//!      Prozess erbt dann deren Token. Die Standard-Handles werden dazu in den
//!      Explorer dupliziert und danach dort wieder geschlossen; Umgebung per
//!      `CreateEnvironmentBlock` aus dem Shell-Token.
//!
//! Sonst startet nichts: Ohne Explorer (`no_shell`), mit einem erhöhten Explorer (`elevated_shell`) oder wenn beide Wege
//! scheitern (`launch`, bei fremdem Konto `wrong_user`), endet der Starter mit diesem Fehler, und der Pro-Client versucht
//! es später wieder. `inprocess` – der Dienst in diesem Prozess – gibt es nur, wenn nichts erhöht ist oder dieser PC keine
//! niedrigere Stufe kennt (Benutzerkontensteuerung aus: beide Token ungeteilt, dasselbe Konto; core/launch_plan.rs).
//! Das gilt für jeden Aufruf aus einem erhöhten Prozess, auch `unregister` und `relocated` der Deinstallation (`relay`).
//!
//! Das Kind entsteht angehalten und läuft erst, wenn Konto und Stufe die des Explorers sind.
//!
//! Erwogen und verworfen: eine geplante Aufgabe „nur wenn Benutzer angemeldet“
//! mit niedrigster Berechtigung (wie der Autostart). Sie liefert weder stdout
//! (die Pipe-Adresse steht nur dort) noch die Prozess-ID, die Argumente je Start
//! stünden in der Aufgabe, und ein Start ist nur über den Aufgabendienst zu
//! steuern und zu beenden.
//!
//! Der Starter bleibt als Wächter laufen: Er reicht die erste Zeile des
//! Kindes (`ready`, mit `launch` und `elevated`) an den Pro-Client weiter,
//! prüft dabei die Prozess-ID, und endet mit dem Kind. Das Kind liest stdin
//! (`--watch-stdin`); endet der Starter – der Pro-Client hat ihn beendet oder
//! ist selbst weg –, schließt sich stdin und das Kind beendet sich sauber. Der
//! Pro-Client-Prozess selbst ist für das Kind (Benutzerrechte) nicht zu öffnen,
//! deshalb dieser Weg.

use super::util::{wide, wide_str, OwnedHandle};
use crate::core::launch_plan::{decide, Decision, Side};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::FromRawHandle;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::*;
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::*;
use windows::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};

pub struct Child {
    pub process: OwnedHandle,
    pub pid: u32,
    pub stdout: OwnedHandle,
    /// Schreibende Seite von stdin des Kindes – schließen = Kind beendet sich.
    pub stdin: OwnedHandle,
    pub method: &'static str,
}

fn token_of(process: HANDLE, access: TOKEN_ACCESS_MASK) -> Result<OwnedHandle, String> {
    let mut t = HANDLE::default();
    unsafe { OpenProcessToken(process, access, &mut t) }.map_err(|e| format!("OpenProcessToken: {e}"))?;
    Ok(OwnedHandle(t))
}

pub fn token_elevated(token: HANDLE) -> bool {
    let mut e = TOKEN_ELEVATION::default();
    let mut len = 0u32;
    unsafe { GetTokenInformation(token, TokenElevation, Some(&mut e as *mut _ as _), std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut len) }.is_ok()
        && e.TokenIsElevated != 0
}

/// Ungeteiltes Token? (Bei Fehlern: geteilt, das ist die strengere Annahme.)
fn token_whole(token: HANDLE) -> bool {
    let mut t = TOKEN_ELEVATION_TYPE::default();
    let mut len = 0u32;
    unsafe { GetTokenInformation(token, TokenElevationType, Some(&mut t as *mut _ as _), std::mem::size_of::<TOKEN_ELEVATION_TYPE>() as u32, &mut len) }.is_ok()
        && t == TokenElevationTypeDefault
}

fn side(token: HANDLE) -> Result<Side, String> {
    Ok(Side { sid: token_sid(token)?, elevated: token_elevated(token), whole: token_whole(token) })
}

/// Umgebung aus dem Profil des Benutzers, dem das Token gehört.
struct UserEnv(*mut core::ffi::c_void);
impl UserEnv {
    fn of(token: HANDLE) -> Result<UserEnv, String> {
        let mut env = std::ptr::null_mut();
        unsafe { CreateEnvironmentBlock(&mut env, Some(token), false) }.map_err(|e| format!("CreateEnvironmentBlock: {e}"))?;
        Ok(UserEnv(env))
    }
}
impl Drop for UserEnv {
    fn drop(&mut self) {
        unsafe {
            let _ = DestroyEnvironmentBlock(self.0);
        }
    }
}

/// Schalter der eigenen Tests; in einer Veröffentlichung gibt es sie nicht (Merkmal `test-hooks`).
enum Hook {
    /// Startweg: „token“, „parent“ oder „fail“ (beide scheitern)
    Force,
    /// „none“: so tun, als liefe kein Explorer
    Shell,
}
#[cfg(feature = "test-hooks")]
fn hook(h: Hook) -> Option<String> {
    match h {
        Hook::Force => {
            const NAME: &str = "GC_DRIVE_SYNC_FORCE_LAUNCH";
            let v = std::env::var(NAME).ok().filter(|f| ["token", "parent", "fail"].contains(&f.as_str()));
            std::env::remove_var(NAME); // gilt nur für diesen Start, nicht für das Kind
            v
        }
        Hook::Shell => std::env::var("GC_DRIVE_SYNC_TEST_SHELL").ok(),
    }
}
#[cfg(not(feature = "test-hooks"))]
fn hook(h: Hook) -> Option<String> {
    match h {
        Hook::Force | Hook::Shell => None,
    }
}

/// Läuft dieser Prozess erhöht?
pub fn self_elevated() -> bool {
    token_of(unsafe { GetCurrentProcess() }, TOKEN_QUERY).map(|t| token_elevated(t.0)).unwrap_or(false)
}

fn token_sid(token: HANDLE) -> Result<String, String> {
    unsafe {
        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
        let mut buf = vec![0u8; len as usize];
        GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr() as _), len, &mut len).map_err(|e| e.to_string())?;
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut s = PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut s).map_err(|e| e.to_string())?;
        let out = s.to_string().map_err(|e| e.to_string());
        let _ = LocalFree(Some(HLOCAL(s.0 as _)));
        out
    }
}

/// Prozess der Shell (Explorer) dieser Sitzung.
fn shell_process() -> Option<(u32, OwnedHandle)> {
    let pid = shell_pid()?;
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_CREATE_PROCESS | PROCESS_DUP_HANDLE, false, pid) }.ok()?;
    let h = OwnedHandle(h);
    // inzwischen beendet und die Nummer neu vergeben? Der offene Handle hält sie ab hier fest
    (shell_pid() == Some(pid)).then_some((pid, h))
}

fn shell_pid() -> Option<u32> {
    if hook(Hook::Shell).as_deref() == Some("none") {
        return None;
    }
    let mut pid = 0u32;
    unsafe {
        let hwnd = GetShellWindow();
        if !hwnd.0.is_null() {
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
        }
    }
    (pid != 0).then_some(pid)
}

/// Das angehaltene Kind laufen lassen, wenn es Konto und Stufe des Explorers hat – sonst beenden.
fn release(pi: &PROCESS_INFORMATION, shell: &Side) -> Result<(), String> {
    let thread = OwnedHandle(pi.hThread);
    let ok = token_of(pi.hProcess, TOKEN_QUERY).and_then(|t| side(t.0)).and_then(|c| {
        if c.sid != shell.sid || c.elevated != shell.elevated {
            return Err("Kind mit falschen Rechten".into());
        }
        if unsafe { ResumeThread(thread.0) } == u32::MAX {
            return Err("ResumeThread".into());
        }
        Ok(())
    });
    if ok.is_err() {
        unsafe {
            let _ = TerminateProcess(pi.hProcess, 1);
        }
    }
    ok
}

/// Pipe: (lesende Seite, schreibende Seite); `inherit_read`/`inherit_write` steuern die Vererbbarkeit.
fn pipe(inherit_read: bool, inherit_write: bool) -> Result<(OwnedHandle, OwnedHandle), String> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: true.into(),
    };
    let (mut r, mut w) = (HANDLE::default(), HANDLE::default());
    unsafe { CreatePipe(&mut r, &mut w, Some(&sa), 0) }.map_err(|e| format!("CreatePipe: {e}"))?;
    unsafe {
        let _ = SetHandleInformation(r, HANDLE_FLAG_INHERIT.0, if inherit_read { HANDLE_FLAG_INHERIT } else { HANDLE_FLAGS(0) });
        let _ = SetHandleInformation(w, HANDLE_FLAG_INHERIT.0, if inherit_write { HANDLE_FLAG_INHERIT } else { HANDLE_FLAGS(0) });
    }
    Ok((OwnedHandle(r), OwnedHandle(w)))
}

fn command_line(exe: &std::path::Path, args: &[String]) -> Vec<u16> {
    let mut s = format!("\"{}\"", exe.display());
    for a in args {
        if a.is_empty() || a.contains(' ') || a.contains('\t') {
            s.push_str(&format!(" \"{}\"", a.replace('"', "")));
        } else {
            s.push(' ');
            s.push_str(a);
        }
    }
    wide_str(&s)
}

/// Weg 1: CreateProcessWithTokenW mit dem Token der Shell.
fn with_token(shell_token: HANDLE, who: &Side, exe: &std::path::Path, args: &[String]) -> Result<Child, String> {
    let mut dup = HANDLE::default();
    unsafe {
        DuplicateTokenEx(
            shell_token,
            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut dup,
        )
    }
    .map_err(|e| format!("DuplicateTokenEx: {e}"))?;
    let dup = OwnedHandle(dup);
    let env = UserEnv::of(shell_token)?;
    let (in_r, in_w) = pipe(true, false)?;
    let (out_r, out_w) = pipe(false, true)?;
    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        dwFlags: STARTF_USESTDHANDLES,
        hStdInput: in_r.0,
        hStdOutput: out_w.0,
        hStdError: out_w.0,
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();
    let mut cmd = command_line(exe, args);
    let dir = wide(exe.parent().unwrap_or(std::path::Path::new("C:\\")));
    unsafe {
        CreateProcessWithTokenW(
            dup.0,
            LOGON_WITH_PROFILE,
            PCWSTR::null(),
            Some(PWSTR(cmd.as_mut_ptr())),
            CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            Some(env.0 as *const _),
            PCWSTR(dir.as_ptr()),
            &si,
            &mut pi,
        )
    }
    .map_err(|e| format!("CreateProcessWithTokenW: {e}"))?;
    let process = OwnedHandle(pi.hProcess);
    release(&pi, who)?;
    drop((in_r, out_w));
    Ok(Child { process, pid: pi.dwProcessId, stdout: out_r, stdin: in_w, method: "token" })
}

/// Weg 2: Shell als Elternprozess.
fn with_parent(shell: HANDLE, shell_token: HANDLE, who: &Side, exe: &std::path::Path, args: &[String]) -> Result<Child, String> {
    let env = UserEnv::of(shell_token)?;
    let (in_r, in_w) = pipe(false, false)?;
    let (out_r, out_w) = pipe(false, false)?;
    // die Handles des Kindes müssen im Elternprozess (Explorer) liegen
    let me = unsafe { GetCurrentProcess() };
    let (mut r_in, mut r_out) = (HANDLE::default(), HANDLE::default());
    unsafe {
        DuplicateHandle(me, in_r.0, shell, &mut r_in, 0, true, DUPLICATE_SAME_ACCESS).map_err(|e| format!("DuplicateHandle: {e}"))?;
        if let Err(e) = DuplicateHandle(me, out_w.0, shell, &mut r_out, 0, true, DUPLICATE_SAME_ACCESS) {
            let _ = DuplicateHandle(shell, r_in, HANDLE::default(), std::ptr::null_mut(), 0, false, DUPLICATE_CLOSE_SOURCE);
            return Err(format!("DuplicateHandle: {e}"));
        }
    }
    let close_remote = || unsafe {
        let _ = DuplicateHandle(shell, r_in, HANDLE::default(), std::ptr::null_mut(), 0, false, DUPLICATE_CLOSE_SOURCE);
        let _ = DuplicateHandle(shell, r_out, HANDLE::default(), std::ptr::null_mut(), 0, false, DUPLICATE_CLOSE_SOURCE);
    };
    let result = (|| -> Result<PROCESS_INFORMATION, String> {
        let mut size = 0usize;
        let _ = unsafe { InitializeProcThreadAttributeList(None, 2, None, &mut size) };
        let mut buf = vec![0u8; size];
        let list = LPPROC_THREAD_ATTRIBUTE_LIST(buf.as_mut_ptr() as _);
        unsafe { InitializeProcThreadAttributeList(Some(list), 2, None, &mut size) }.map_err(|e| format!("Attribute: {e}"))?;
        let parent = shell;
        let handles = [r_in, r_out];
        let r = unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_PARENT_PROCESS as usize,
                Some(&parent as *const _ as _),
                std::mem::size_of::<HANDLE>(),
                None,
                None,
            )
            .and_then(|_| {
                UpdateProcThreadAttribute(
                    list,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    Some(handles.as_ptr() as _),
                    std::mem::size_of_val(&handles),
                    None,
                    None,
                )
            })
        };
        if let Err(e) = r {
            unsafe { DeleteProcThreadAttributeList(list) };
            return Err(format!("Attribute: {e}"));
        }
        let si = STARTUPINFOEXW {
            StartupInfo: STARTUPINFOW {
                cb: std::mem::size_of::<STARTUPINFOEXW>() as u32,
                dwFlags: STARTF_USESTDHANDLES,
                hStdInput: r_in,
                hStdOutput: r_out,
                hStdError: r_out,
                ..Default::default()
            },
            lpAttributeList: list,
        };
        let mut pi = PROCESS_INFORMATION::default();
        let mut cmd = command_line(exe, args);
        let dir = wide(exe.parent().unwrap_or(std::path::Path::new("C:\\")));
        let r = unsafe {
            CreateProcessW(
                PCWSTR::null(),
                Some(PWSTR(cmd.as_mut_ptr())),
                None,
                None,
                true,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                Some(env.0 as *const _),
                PCWSTR(dir.as_ptr()),
                &si.StartupInfo,
                &mut pi,
            )
        };
        unsafe {
            DeleteProcThreadAttributeList(list);
        }
        r.map_err(|e| format!("CreateProcessW: {e}"))?;
        Ok(pi)
    })();
    close_remote();
    let pi = result?;
    let process = OwnedHandle(pi.hProcess);
    release(&pi, who)?;
    drop((in_r, out_w));
    Ok(Child { process, pid: pi.dwProcessId, stdout: out_r, stdin: in_w, method: "parent" })
}

pub enum Plan {
    /// In diesem Prozess laufen (`elevated`: mit Administratorrechten, es gibt hier keine anderen).
    InProcess {
        elevated: bool,
        why: String,
    },
    Child(Child),
}

/// Code für den Pro-Client und Einzelheiten fürs Protokoll.
pub type Fail = (&'static str, String);

/// Kind mit Benutzerrechten starten, hier laufen – oder sagen, warum beides nicht geht.
/// `args`: Argumente des Kindes (ohne Programmnamen); `serve`: der Dienst (`run`), er liest stdin und öffnet die Pipe.
pub fn plan(args: &[String], serve: bool) -> Result<Plan, Fail> {
    let launch = |e: String| ("launch", e);
    let me = token_of(unsafe { GetCurrentProcess() }, TOKEN_QUERY).and_then(|t| side(t.0)).map_err(launch)?;
    let shell = if me.elevated { shell_process() } else { None };
    let shell = match shell {
        Some((_pid, p)) => {
            let t = token_of(p.0, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY).map_err(launch)?;
            let s = side(t.0).map_err(launch)?;
            Some((p, t, s))
        }
        None => None,
    };
    let force = hook(Hook::Force);
    match decide(&me, shell.as_ref().map(|s| &s.2)) {
        Decision::Refuse(code, why) => return Err((code, why.into())),
        // Tests (CI-Runner ohne Benutzerkontensteuerung): einen Weg erzwingen, damit er auch dort läuft
        Decision::Here { elevated } if force.is_none() || shell.is_none() => {
            let why = if elevated { "Benutzerkontensteuerung aus" } else { "nicht erhöht" };
            return Ok(Plan::InProcess { elevated, why: why.into() });
        }
        _ => {}
    }
    let Some((process, token, who)) = shell else { return Err(("no_shell", "kein Explorer".into())) };
    let exe = std::env::current_exe().map_err(|e| launch(e.to_string()))?;
    let mut child_args = args.to_vec();
    if serve {
        child_args.push("--watch-stdin".into());
        if who.sid != me.sid {
            // Pro-Client läuft als anderes Konto (Administrator): Pipe auch für dieses öffnen
            child_args.push("--client-sid".into());
            child_args.push(me.sid.clone());
        }
    }
    let mut errs = Vec::new();
    for way in ["token", "parent"] {
        if force.as_deref().is_some_and(|f| f != way) {
            errs.push(format!("{way}: ausgelassen"));
            continue;
        }
        let r = if way == "token" { with_token(token.0, &who, &exe, &child_args) } else { with_parent(process.0, token.0, &who, &exe, &child_args) };
        match r {
            Ok(c) => return Ok(Plan::Child(c)),
            Err(e) => errs.push(e),
        }
    }
    Err((if who.sid != me.sid { "wrong_user" } else { "launch" }, errs.join("; ")))
}

/// Ein kurzer Befehl (`unregister`, `relocated`) im Kind: Ausgabe durchreichen → Exit-Code.
pub fn relay(child: Child) -> i32 {
    let Child { process, stdout, stdin, .. } = child;
    let mut out = unsafe { std::fs::File::from_raw_handle(stdout.0 .0 as _) };
    std::mem::forget(stdout); // gehört jetzt `out`
    let _ = std::io::copy(&mut out, &mut std::io::stdout().lock());
    let mut code = 1u32;
    unsafe {
        WaitForSingleObject(process.0, INFINITE);
        let _ = GetExitCodeProcess(process.0, &mut code);
    }
    drop(stdin);
    code as i32
}

/// Wächter: erste Zeile prüfen und weiterreichen, dann warten. → Exit-Code
pub fn supervise(child: Child, parent_pid: Option<u32>) -> i32 {
    let out = unsafe { std::fs::File::from_raw_handle(child.stdout.0 .0 as _) };
    std::mem::forget(child.stdout); // gehört jetzt `out`
    let mut reader = BufReader::new(out);
    let mut first = String::new();
    let _ = reader.read_line(&mut first);
    let mut v: Value = serde_json::from_str(first.trim()).unwrap_or_else(|_| json!({ "event": "error", "code": "launch", "message": "keine Startzeile" }));
    if v["event"] == "ready" && v["pid"].as_u64() != Some(child.pid as u64) {
        v = json!({ "event": "error", "code": "launch", "message": "Prozess-ID passt nicht" });
        unsafe {
            let _ = TerminateProcess(child.process.0, 1);
        }
    } else if v["event"] == "ready" {
        v["launch"] = json!(child.method);
        // das Kind sagt es selbst: es hat die Stufe des Explorers (release)
    }
    {
        let mut o = std::io::stdout().lock();
        let _ = writeln!(o, "{v}");
        let _ = o.flush();
    }
    // weitere Ausgaben des Kindes (Fehler) nach stderr
    std::thread::spawn(move || {
        for line in reader.lines().map_while(Result::ok) {
            eprintln!("{line}");
        }
    });
    let parent = parent_pid.and_then(|p| unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, p) }.ok()).map(OwnedHandle);
    let mut handles = vec![child.process.0];
    if let Some(p) = &parent {
        handles.push(p.0);
    }
    let r = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
    if r.0 != WAIT_OBJECT_0.0 {
        // Pro-Client weg: stdin schließen → Kind beendet sich sauber
        drop(child.stdin);
        if unsafe { WaitForSingleObject(child.process.0, 15_000) } != WAIT_OBJECT_0 {
            unsafe {
                let _ = TerminateProcess(child.process.0, 1);
            }
        }
        return 0;
    }
    let mut code = 0u32;
    unsafe {
        let _ = GetExitCodeProcess(child.process.0, &mut code);
    }
    code as i32
}

/// Für `info`: wie würde gestartet? (ohne zu starten)
pub fn describe() -> Value {
    let elevated = self_elevated();
    let shell = shell_process();
    let shell_info = shell
        .as_ref()
        .and_then(|(pid, h)| token_of(h.0, TOKEN_QUERY).ok().map(|t| json!({ "pid": pid, "elevated": token_elevated(t.0), "sid": token_sid(t.0).ok() })));
    json!({ "elevated": elevated, "sid": super::util::current_user_sid().ok(), "shell": shell_info, "exe": std::env::current_exe().ok() })
}
