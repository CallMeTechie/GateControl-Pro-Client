use super::*;
use crate::core::guard;
use crate::core::localfs::LocalFs;
use crate::core::model::Role;
use crate::core::testing::{p, FakeDrive, FakeFs};
use std::sync::atomic::AtomicUsize;

type OnEvent = Box<dyn Fn(WatchEvent) + Send + Sync>;
type SinkData = Arc<Mutex<(Vec<u8>, Option<(u64, u64)>)>>;

struct FakePlatform {
    root: PathBuf,
    data: PathBuf,
    fs: Arc<FakeFs>,
    registered: AtomicBool,
    unregistered: AtomicUsize,
    callbacks: Mutex<Option<Arc<dyn Callbacks>>>,
    watcher: Mutex<Option<OnEvent>>,
    known: Arc<FakeKnown>,
    menu: Mutex<Vec<(bool, Option<String>)>>,
}

struct FakeKnown(Mutex<std::collections::HashMap<KnownFolder, PathBuf>>);

impl KnownFolders for FakeKnown {
    fn get(&self, f: KnownFolder) -> Result<PathBuf, String> {
        self.0.lock().unwrap().get(&f).cloned().ok_or_else(|| "unknown".into())
    }
    fn set(&self, f: KnownFolder, path: &Path) -> Result<(), String> {
        self.0.lock().unwrap().insert(f, path.to_path_buf());
        Ok(())
    }
    fn default_path(&self, f: KnownFolder) -> PathBuf {
        PathBuf::from("/home/max").join(f.default_leaf())
    }
}

impl Platform for FakePlatform {
    fn sync_root(&self) -> PathBuf {
        self.root.clone()
    }
    fn data_dir(&self) -> PathBuf {
        self.data.clone()
    }
    fn register(&self) -> Result<(), String> {
        self.registered.store(true, Ordering::SeqCst);
        if self.fs.stat(&self.root).unwrap().is_none() {
            self.fs.add_root(&self.root);
        }
        Ok(())
    }
    fn unregister(&self) -> Result<(), String> {
        self.registered.store(false, Ordering::SeqCst);
        self.unregistered.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn is_registered(&self) -> bool {
        self.registered.load(Ordering::SeqCst)
    }
    fn fs(&self) -> Arc<dyn LocalFs> {
        self.fs.clone()
    }
    fn connect(&self, cb: Arc<dyn Callbacks>) -> Result<Guard, String> {
        *self.callbacks.lock().unwrap() = Some(cb);
        Ok(Box::new(()))
    }
    fn watch(&self, on_event: Box<dyn Fn(WatchEvent) + Send + Sync>) -> Result<Guard, String> {
        *self.watcher.lock().unwrap() = Some(on_event);
        Ok(Box::new(()))
    }
    fn known(&self) -> Option<Arc<dyn KnownFolders>> {
        Some(self.known.clone())
    }
    fn context_menu(&self, on: bool, app_exe: Option<&str>, _lang: Option<&str>) -> Result<(), String> {
        self.menu.lock().unwrap().push((on, app_exe.map(str::to_string)));
        Ok(())
    }
}

struct Ctx {
    svc: Arc<Service<FakePlatform>>,
    plat: Arc<FakePlatform>,
    drive: Arc<FakeDrive>,
    mine: u64,
    /// Der Server, an dem der PC eingerichtet ist.
    server: Arc<Mutex<Arc<FakeDrive>>>,
    _tmp: tempfile::TempDir,
}

fn ctx() -> Ctx {
    ctx_at("/sync")
}

fn ctx_at(root: &str) -> Ctx {
    let tmp = tempfile::tempdir().unwrap();
    let root = PathBuf::from(root);
    let fs = Arc::new(FakeFs::new(&root));
    for x in ["/home", "/home/max", "/home/max/Music"] {
        fs.add_root(Path::new(x));
    }
    fs.user_write(Path::new("/home/max/Music/Lied.mp3"), b"la la la");
    let known = Arc::new(FakeKnown(Mutex::new(std::collections::HashMap::from([(KnownFolder::Music, PathBuf::from("/home/max/Music"))]))));
    let drive = Arc::new(FakeDrive::new());
    let mine = drive.add_area("mine:1", "Meine Dateien", Role::Manage);
    let plat = Arc::new(FakePlatform {
        root,
        data: tmp.path().to_path_buf(),
        fs,
        registered: AtomicBool::new(false),
        unregistered: AtomicUsize::new(0),
        callbacks: Mutex::new(None),
        watcher: Mutex::new(None),
        known,
        menu: Mutex::new(Vec::new()),
    });
    let server = Arc::new(Mutex::new(drive.clone()));
    let svc = service(&plat, &server);
    Ctx { svc, plat, drive, mine, server, _tmp: tmp }
}

fn service(plat: &Arc<FakePlatform>, server: &Arc<Mutex<Arc<FakeDrive>>>) -> Arc<Service<FakePlatform>> {
    let s = server.clone();
    Service::new(plat.clone(), Box::new(move |_c: &Config| Ok(s.lock().unwrap().clone() as Arc<dyn Remote>)))
}

fn configure() -> Command {
    match protocol::parse_request(r#"{"cmd":"configure","serverUrl":"https://gc.test","token":"geheim-123","deviceName":"PC"}"#).unwrap().cmd {
        c @ Command::Configure(_) => c,
        _ => unreachable!(),
    }
}

fn wait_for(f: impl Fn() -> bool) {
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timeout");
}

#[test]
fn start_requires_configure() {
    let c = ctx();
    assert_eq!(c.svc.handle(Command::Start).unwrap_err().code, "not_configured");
    assert_eq!(c.svc.status().state, "unconfigured");
    assert_eq!(c.svc.handle(Command::SyncNow).unwrap_err().code, "not_running");
}

#[test]
fn start_syncs_and_stop_disconnects() {
    let c = ctx();
    c.drive.add_file(c.mine, "a.txt", b"a");
    c.svc.handle(configure()).unwrap();
    assert_eq!(c.svc.status().state, "stopped");
    c.svc.handle(Command::Start).unwrap();
    assert!(c.plat.is_registered());
    wait_for(|| c.svc.status().state == "idle");
    assert!(c.plat.fs.get(&p(&c.plat.root, &["Meine Dateien", "a.txt"])).is_some());
    assert!(c.svc.status().last_sync.is_some());

    // lokale Änderung über die Beobachtung
    c.plat.fs.user_write(&p(&c.plat.root, &["Meine Dateien", "neu.txt"]), b"neu");
    (c.plat.watcher.lock().unwrap().as_ref().unwrap())(WatchEvent::Changed(p(&c.plat.root, &["Meine Dateien", "neu.txt"])));
    wait_for(|| c.drive.find(c.mine, "neu.txt").is_some());

    // Server-Änderung + sync-now
    c.drive.add_file(c.mine, "b.txt", b"b");
    c.svc.handle(Command::SyncNow).unwrap();
    wait_for(|| c.plat.fs.get(&p(&c.plat.root, &["Meine Dateien", "b.txt"])).is_some());

    c.svc.handle(Command::Pause).unwrap();
    assert_eq!(c.svc.status().state, "paused");
    c.svc.handle(Command::Resume).unwrap();
    c.svc.handle(Command::Stop).unwrap();
    assert_eq!(c.svc.status().state, "stopped");
    // Zustand gespeichert, ohne Token
    let files: Vec<_> = std::fs::read_dir(&c.plat.data).unwrap().filter_map(|e| e.ok()).collect();
    let state = files.iter().find(|f| f.file_name().to_string_lossy().starts_with("state-")).expect("state file");
    let text = std::fs::read_to_string(state.path()).unwrap();
    assert!(text.contains("neu.txt"));
    for f in files {
        assert!(!std::fs::read_to_string(f.path()).unwrap_or_default().contains("geheim-123"));
    }
}

#[test]
fn callbacks_check_rights() {
    let c = ctx();
    let ro = c.drive.add_area("team:1", "Team", Role::Read);
    let f = c.drive.add_file(c.mine, "weg.txt", b"x");
    let r = c.drive.add_file(ro, "fest.txt", b"y");
    c.svc.handle(configure()).unwrap();
    c.svc.handle(Command::Start).unwrap();
    wait_for(|| c.svc.status().state == "idle");
    let cb = c.plat.callbacks.lock().unwrap().clone().unwrap();
    let id = |n: &crate::core::model::Node| Some(Identity::new(n.id, n.rev, &n.area_id, n.media_id.as_deref()));

    // Wurzel eines Bereichs
    assert!(!cb.notify_delete(Some(Identity::new(c.mine, 0, "mine:1", None)), p(&c.plat.root, &["Meine Dateien"])));
    // nur Lesen
    assert!(!cb.notify_delete(id(&r), p(&c.plat.root, &["Team", "fest.txt"])));
    assert!(!cb.notify_rename(id(&r), p(&c.plat.root, &["Team", "fest.txt"]), Some(p(&c.plat.root, &["Team", "x.txt"]))));
    // in einen Bereich nur zum Lesen hinein / direkt in den Sync-Root
    assert!(!cb.notify_rename(id(&f), p(&c.plat.root, &["Meine Dateien", "weg.txt"]), Some(p(&c.plat.root, &["Team", "weg.txt"]))));
    assert!(!cb.notify_rename(id(&f), p(&c.plat.root, &["Meine Dateien", "weg.txt"]), Some(p(&c.plat.root, &["weg.txt"]))));
    // fremde Dateien (keine Identität) immer
    assert!(cb.notify_delete(None, p(&c.plat.root, &["Meine Dateien", "x"])));
    // erlaubt → Papierkorb
    let path = p(&c.plat.root, &["Meine Dateien", "weg.txt"]);
    assert!(cb.notify_delete(id(&f), path.clone()));
    c.plat.fs.user_delete(&path);
    wait_for(|| c.drive.get(f.id).unwrap().deleted);
    c.svc.handle(Command::Stop).unwrap();
}

struct VecSink(SinkData);

impl TransferSink for VecSink {
    fn transfer(&mut self, offset: u64, data: &[u8]) -> Result<(), String> {
        let mut g = self.0.lock().unwrap();
        assert_eq!(offset as usize, g.0.len());
        g.0.extend_from_slice(data);
        Ok(())
    }
    fn progress(&mut self, _: u64, _: u64) {}
    fn fail(&mut self, o: u64, l: u64) {
        self.0.lock().unwrap().1 = Some((o, l));
    }
}

#[test]
fn fetch_data_through_pool() {
    let c = ctx();
    let f = c.drive.add_file(c.mine, "f.bin", &vec![7u8; 10_000]);
    c.svc.handle(configure()).unwrap();
    c.svc.handle(Command::Start).unwrap();
    let cb = c.plat.callbacks.lock().unwrap().clone().unwrap();
    let out = Arc::new(Mutex::new((Vec::new(), None)));
    let req = FetchRequest {
        identity: Some(Identity::new(f.id, f.rev, "mine:1", f.media_id.as_deref())),
        file_size: 10_000,
        required_offset: 0,
        required_length: 10_000,
        optional_offset: 0,
        optional_length: 0,
    };
    cb.fetch_data(1, req.clone(), Box::new(VecSink(out.clone())));
    wait_for(|| out.lock().unwrap().0.len() == 10_000);
    // veraltete Identität → Fehler an Windows
    c.drive.modify(f.id, b"neu");
    let out2 = Arc::new(Mutex::new((Vec::new(), None)));
    cb.fetch_data(2, req, Box::new(VecSink(out2.clone())));
    wait_for(|| out2.lock().unwrap().1.is_some());
    c.svc.handle(Command::Stop).unwrap();
}

#[test]
fn unregister_cleans_up() {
    let c = ctx();
    c.drive.add_file(c.mine, "a.txt", b"a");
    c.svc.handle(configure()).unwrap();
    c.svc.handle(Command::Start).unwrap();
    wait_for(|| c.svc.status().state == "idle");
    c.svc.handle(Command::Stop).unwrap();
    c.svc.handle(Command::Unregister { force: false }).unwrap();
    assert_eq!(c.plat.unregistered.load(Ordering::SeqCst), 1);
    assert!(c.plat.fs.get(&p(&c.plat.root, &["Meine Dateien", "a.txt"])).is_none());
    assert!(!std::fs::read_dir(&c.plat.data).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with("state-")));
}

/// Schreibziel für `serve` (gemeinsamer Puffer).
#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn serve_speaks_json_lines() {
    let c = ctx();
    let input = [
        r#"{"id":1,"cmd":"hello","version":"1.48.0"}"#,
        r#"{"id":2,"cmd":"configure","serverUrl":"https://gc.test","token":"geheim-123","deviceName":"PC"}"#,
        r#"{"id":3,"cmd":"status"}"#,
        "kaputt",
        r#"{"id":4,"cmd":"bogus"}"#,
        r#"{"id":5,"cmd":"shutdown"}"#,
        r#"{"id":6,"cmd":"status"}"#,
    ]
    .join("\n");
    let out = Buf::default();
    c.svc.serve(std::io::Cursor::new(input), out.clone());
    let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
    assert!(!text.contains("geheim-123"));
    let lines: Vec<Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let resp: Vec<&Value> = lines.iter().filter(|l| l.get("event").is_none()).collect();
    assert_eq!(resp.len(), 6, "{text}");
    assert_eq!(resp[0]["result"]["protocol"], 3);
    assert_eq!(resp[1]["result"]["configured"], true);
    assert_eq!(resp[2]["result"]["state"], "stopped");
    assert_eq!(resp[3]["error"]["code"], "bad_json");
    assert_eq!((resp[4]["id"].clone(), resp[4]["error"]["code"].clone()), (json!(4), json!("unknown_command")));
    assert_eq!(resp[5]["result"]["shutdown"], true);
    assert!(c.svc.quit.load(Ordering::SeqCst));
    // Logzeile des hello als Ereignis
    assert!(lines.iter().any(|l| l["event"] == "log"));
}

#[test]
fn state_file_per_server() {
    let a = state_file(Path::new("/d"), "https://A.example");
    let b = state_file(Path::new("/d"), "https://a.example");
    let c = state_file(Path::new("/d"), "https://b.example");
    assert_eq!(a, b);
    assert_ne!(a, c);
    assert!(a.file_name().unwrap().to_string_lossy().starts_with("state-"));
}

fn started() -> Ctx {
    let c = ctx();
    c.svc.handle(configure()).unwrap();
    c.svc.handle(Command::Start).unwrap();
    wait_for(|| c.svc.status().state == "idle");
    c
}

#[test]
fn context_menu_follows_start_and_unregister() {
    let c = ctx();
    let hello = protocol::parse_request(r#"{"cmd":"hello","appExe":"C:\\GC\\GateControl Pro Client.exe"}"#).unwrap().cmd;
    c.svc.handle(hello).unwrap();
    c.svc.handle(configure()).unwrap();
    c.svc.handle(Command::Start).unwrap();
    wait_for(|| c.svc.status().state == "idle");
    c.svc.handle(Command::Unregister { force: false }).unwrap();
    let m = c.plat.menu.lock().unwrap().clone();
    assert_eq!(m, vec![(true, Some(r"C:\GC\GateControl Pro Client.exe".to_string())), (false, None)]);
}

#[test]
fn unregister_refuses_unsynced_changes_unless_forced() {
    let c = started();
    let f = p(&c.plat.root, &["Meine Dateien", "offen.txt"]);
    c.plat.fs.user_write(&f, b"noch nicht oben");
    c.plat.fs.lock(&f, true); // ein Programm hält die Datei offen → kann nicht hoch
    let e = c.svc.handle(Command::Unregister { force: false }).unwrap_err();
    assert_eq!(e.code, "unsynced");
    let d = e.data.unwrap();
    assert_eq!(d["count"], 1);
    assert!(d["paths"][0].as_str().unwrap().ends_with("offen.txt"));
    assert!(c.plat.is_registered(), "nichts abgemeldet");
    // Abgleich läuft weiter (nicht angehalten): der Hintergrund-Abgleich kann die geänderte
    // Datei gerade noch bearbeiten ("syncing") – er muss aber wieder zu "idle" finden.
    wait_for(|| c.svc.status().state == "idle");

    // Datei frei → wird beim nächsten Versuch hochgeladen, dann klappt es
    c.plat.fs.lock(&f, false);
    c.svc.handle(Command::Unregister { force: false }).unwrap();
    assert!(c.drive.find(c.mine, "offen.txt").is_some());
    assert!(!c.plat.is_registered());
    // hochgeladen und geladen → bleibt als normale Datei
    assert_eq!(c.plat.fs.data(&f).unwrap(), b"noch nicht oben");
    assert!(c.plat.fs.get(&f).unwrap().placeholder.is_none());
}

#[test]
fn unregister_force_keeps_unsynced_files() {
    let c = started();
    let f = p(&c.plat.root, &["Meine Dateien", "offen.txt"]);
    c.plat.fs.user_write(&f, b"lokal");
    c.plat.fs.lock(&f, true);
    c.svc.handle(Command::Unregister { force: true }).unwrap();
    assert_eq!(c.plat.fs.data(&f).unwrap(), b"lokal");
    assert!(!c.plat.is_registered());
}

#[test]
fn unregister_refuses_while_a_windows_folder_is_in_the_drive() {
    let c = started();
    let r = c.svc.handle(Command::Relocate { folder: KnownFolder::Music, name: Some("Musik".into()) }).unwrap();
    assert_eq!(Path::new(r["to"].as_str().unwrap()), p(&c.plat.root, &["Meine Dateien", "Musik"]));
    let e = c.svc.handle(Command::Unregister { force: true }).unwrap_err();
    assert_eq!(e.code, "relocated");
    assert_eq!(e.data.unwrap()["folders"], json!(["music"]));
    // auch über die Kommandozeile (Deinstallation) nicht
    assert_eq!(c.svc.relocated(), vec!["music"]);
    assert_eq!(c.svc.unregister_cli().unwrap_err().code, "relocated");
    assert!(c.plat.is_registered(), "nichts abgemeldet");
    assert!(c.plat.fs.get(&p(&c.plat.root, &["Meine Dateien", "Musik", "Lied.mp3"])).is_some());
    // Liste der Windows-Ordner
    let l = c.svc.handle(Command::KnownFolders).unwrap();
    let music = l["folders"].as_array().unwrap().iter().find(|f| f["key"] == "music").unwrap().clone();
    assert_eq!(music["inDrive"], true);
    // hochgeladen
    wait_for(|| c.drive.find(c.mine, "Musik").is_some_and(|d| c.drive.find(d.id, "Lied.mp3").is_some()));
    // zurück, dann abmelden
    let r = c.svc.handle(Command::Restore { folder: KnownFolder::Music }).unwrap();
    assert_eq!(r["to"], "/home/max/Music");
    assert_eq!(c.plat.fs.data(Path::new("/home/max/Music/Lied.mp3")).unwrap(), b"la la la");
    c.svc.handle(Command::Unregister { force: false }).unwrap();
    // die Datei bleibt im Drive
    let d = c.drive.find(c.mine, "Musik").unwrap();
    assert!(c.drive.find(d.id, "Lied.mp3").is_some_and(|n| !n.deleted));
}

#[test]
fn relocate_needs_a_running_sync() {
    let c = ctx();
    assert_eq!(c.svc.handle(Command::Relocate { folder: KnownFolder::Music, name: None }).unwrap_err().code, "not_running");
}

#[test]
fn mass_delete_is_asked_and_restored() {
    let c = ctx();
    let fotos = c.drive.add_dir(c.mine, "Fotos");
    for i in 0..25 {
        c.drive.add_file(fotos.id, &format!("{i}.jpg"), b"x");
    }
    c.svc.handle(configure()).unwrap();
    c.svc.handle(Command::Start).unwrap();
    wait_for(|| c.svc.status().state == "idle" && c.plat.fs.get(&p(&c.plat.root, &["Meine Dateien", "Fotos", "3.jpg"])).is_some());
    let cb = c.plat.callbacks.lock().unwrap().clone().unwrap();
    let path = p(&c.plat.root, &["Meine Dateien", "Fotos"]);
    let id = Identity::new(fotos.id, fotos.rev, "mine:1", None);
    // Explorer: Ordner in den Papierkorb
    assert!(cb.notify_rename(Some(id), path.clone(), None));
    c.plat.fs.user_delete(&path);
    wait_for(|| c.svc.status().mass_delete.is_some());
    let md = c.svc.status().mass_delete.unwrap();
    assert_eq!((md.files, md.items, md.offline), (25, 1, false));
    assert!(!c.drive.get(fotos.id).unwrap().deleted);
    let r = c.svc.handle(Command::Deletes { apply: false, sum: Some(md.sum) }).unwrap();
    assert_eq!(r["decided"], 1);
    assert!(c.svc.status().mass_delete.is_none());
    wait_for(|| c.plat.fs.get(&p(&c.plat.root, &["Meine Dateien", "Fotos", "3.jpg"])).is_some());
    assert!(!c.drive.get(fotos.id).unwrap().deleted);
    let u = c.svc.handle(Command::Usage).unwrap();
    assert_eq!(u["files"], 25);
    c.svc.handle(Command::Stop).unwrap();
}

#[test]
fn context_menu_actions_become_events() {
    let c = started();
    let f = c.drive.add_file(c.mine, "x.pdf", b"x");
    c.svc.handle(Command::SyncNow).unwrap();
    let path = p(&c.plat.root, &["Meine Dateien", "x.pdf"]);
    wait_for(|| c.plat.fs.get(&path).is_some());
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let l2 = lines.clone();
    c.svc.set_event_sink(Some(Arc::new(move |s: String| l2.lock().unwrap().push(s))));
    assert_eq!(c.svc.handle_action("share", &path), Ok(true));
    let ev: Value = lines.lock().unwrap().iter().map(|l| serde_json::from_str::<Value>(l).unwrap()).find(|v| v["event"] == "action").unwrap();
    assert_eq!((ev["action"].as_str(), ev["node"].as_u64(), ev["isDir"].as_bool()), (Some("share"), Some(f.id), Some(false)));
    assert!(c.svc.handle_action("rm", &path).is_err());
    assert!(c.svc.handle_action("share", Path::new("/etc/passwd")).is_err());
    assert!(c.svc.handle_action("share", &c.plat.root).is_err());
    c.svc.handle(Command::Stop).unwrap();
}

#[test]
fn drive_stops_the_device_and_the_pro_client_frees_it() {
    let c = started();
    c.drive.set_features(&["guard"]);
    c.drive.set_locked(true);
    // eine lokale Änderung: der Commit wird abgelehnt → gestoppt
    let path = p(&c.plat.root, &["Meine Dateien", "neu.txt"]);
    c.plat.fs.user_write(&path, b"neu");
    let w = c.plat.watcher.lock().unwrap();
    (w.as_ref().unwrap())(WatchEvent::Changed(path.clone()));
    drop(w);
    wait_for(|| c.svc.status().state == "locked");
    let st = c.svc.status();
    assert!(st.locked);
    assert!(st.pending >= 1);
    assert!(c.drive.find(c.mine, "neu.txt").is_none());
    // der Pro-Client meldet: frei (nach „War ich – freigeben“)
    c.drive.set_locked(false);
    let r = c.svc.handle(Command::Guard { locked: false, undo: false }).unwrap();
    assert_eq!(r["locked"], false);
    wait_for(|| c.drive.find(c.mine, "neu.txt").is_some());
    wait_for(|| c.svc.status().state == "idle");
    // der Pro-Client meldet die Sperre zuerst (Ereignis guard): sofort gestoppt
    c.svc.handle(Command::Guard { locked: true, undo: false }).unwrap();
    assert_eq!(c.svc.status().state, "locked");
    c.svc.handle(Command::Guard { locked: false, undo: true }).unwrap();
    wait_for(|| c.svc.status().state == "idle");
    c.svc.handle(Command::Stop).unwrap();
}

#[test]
fn the_local_check_asks_and_keep_pauses() {
    local_check(None, Duration::ZERO);
}

/// Die 8 Änderungen kommen über 350 ms verteilt (langsame Platte, Virenscanner): sie bilden
/// trotzdem einen Schub, die Prüfung sieht alle 8, nichts geht vorher hoch.
#[test]
fn the_local_check_takes_changes_a_moment_apart_as_one_batch() {
    local_check(None, Duration::from_millis(50));
}

/// Die Änderungen kommen in zwei Schüben: der erste (4 von 25, unter der Schwelle von 20 %)
/// geht hoch, der zweite löst die Prüfung aus – mit allen 8 Dateien des Zeitfensters.
#[test]
fn the_local_check_counts_an_earlier_batch_below_the_threshold() {
    local_check(Some(4), Duration::ZERO);
}

/// 25 Briefe hoch, dann 8 davon verrauscht. `split`: nach so vielen Dateien länger als
/// SETTLE (und BATCH_GRACE) warten, damit sie als eigener Schub verarbeitet werden. `gap`:
/// Pause zwischen den verrauschten Dateien.
fn local_check(split: Option<usize>, gap: Duration) {
    let c = started();
    let dir = p(&c.plat.root, &["Meine Dateien", "Briefe"]);
    c.plat.fs.user_mkdir(&dir);
    let w = c.plat.watcher.lock().unwrap();
    let send = w.as_ref().unwrap();
    send(WatchEvent::Changed(dir.clone()));
    for i in 0..25 {
        let f = dir.join(format!("brief{i}.txt"));
        c.plat.fs.user_write(&f, format!("Zeile {i}: ein Brief mit Text.\n").repeat(200).as_bytes());
        send(WatchEvent::Changed(f));
    }
    drop(w);
    wait_for(|| c.drive.find(c.mine, "Briefe").is_some_and(|b| c.drive.live_children(b.id).len() == 25));
    let commits = c.drive.commits().len();
    let noise: Vec<u8> = (0..70_000u32).map(|x| (x.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let w = c.plat.watcher.lock().unwrap();
    for i in 0..8 {
        if split == Some(i) {
            std::thread::sleep(SETTLE + BATCH_GRACE + Duration::from_millis(300));
        } else if i > 0 && !gap.is_zero() {
            std::thread::sleep(gap);
        }
        let f = dir.join(format!("brief{i}.txt"));
        c.plat.fs.user_write(&f, &noise);
        (w.as_ref().unwrap())(WatchEvent::Changed(f));
    }
    drop(w);
    wait_for(|| c.svc.status().state == "suspect");
    let s = c.svc.status().suspect.unwrap();
    assert!(s.count >= 5 && s.why == "entropy", "{s:?}");
    // Kamen die Änderungen in Schüben, ging ein Schub unter der Schwelle schon hoch: bei 25
    // Dateien höchstens 4 (5 = 20 % lösen aus); der Rest wartet.
    let below = (guard::GUARD_SHARE * 25.0).ceil() as usize - 1;
    let held = c.drive.commits().len();
    assert!(held <= commits + below, "{held} {commits}");
    if let Some(n) = split {
        assert_eq!(held, commits + n);
        assert_eq!(s.count, 8);
    } else if !gap.is_zero() {
        assert_eq!(held, commits);
        assert_eq!(s.count, 8);
    }
    // „Pausiert lassen“
    c.svc.handle(Command::Suspect { upload: false }).unwrap();
    assert_eq!(c.svc.status().state, "paused");
    assert!(c.svc.status().suspect.is_none());
    // weiter: fragt erneut; „Hochladen“
    c.svc.handle(Command::Resume).unwrap();
    wait_for(|| c.svc.status().state == "suspect");
    c.svc.handle(Command::Suspect { upload: true }).unwrap();
    wait_for(|| c.drive.commits().len() == commits + 8);
    wait_for(|| c.svc.status().state == "idle");
    c.svc.handle(Command::Stop).unwrap();
}

/// Der PC bekommt einen neuen Zugang.
fn set_up(c: &Ctx, svc: &Arc<Service<FakePlatform>>, url: &str, token: &str, d: &Arc<FakeDrive>) {
    *c.server.lock().unwrap() = d.clone();
    let line = format!(r#"{{"cmd":"configure","serverUrl":"{url}","token":"{token}","deviceName":"PC"}}"#);
    svc.handle(protocol::parse_request(&line).unwrap().cmd).unwrap();
}

fn of_somebody(id: u64, name: &str) -> (Arc<FakeDrive>, u64) {
    let d = Arc::new(FakeDrive::new());
    d.set_up_later();
    d.set_me(id, name);
    let mine = d.add_area(&format!("mine:{id}"), "Meine Dateien", Role::Manage);
    d.add_file(mine, "Ihrs.txt", b"ihrs");
    d.clear_calls();
    (d, mine)
}

fn stopped_for(svc: &Arc<Service<FakePlatform>>) -> Option<String> {
    let s = svc.status();
    (s.state == "error").then(|| s.errors.last().map(|e| e.code.clone()).unwrap_or_default())
}

fn wrote(d: &FakeDrive) -> bool {
    d.calls().iter().any(|c| ["upload", "commit", "trash", "mkdir", "update"].contains(&c.as_str()))
}

#[test]
fn another_account_gets_nothing_and_the_folder_stays() {
    let c = ctx_at("/home/max/GateControl Drive");
    let old = p(&c.plat.root, &["Meine Dateien", "Alt.txt"]);
    let new = p(&c.plat.root, &["Meine Dateien", "Neu.txt"]);
    c.drive.add_file(c.mine, "Alt.txt", b"alt");
    let dd = c.drive.clone();
    c.plat.fs.set_hydrator(move |id| dd.file_data(id.node));
    c.svc.handle(configure()).unwrap();
    c.svc.handle(Command::Start).unwrap();
    wait_for(|| c.svc.status().state == "idle");
    c.plat.fs.hydrate(&old).unwrap();
    c.svc.handle(Command::Pause).unwrap();
    c.plat.fs.user_write(&new, b"noch nicht oben");

    let (kim, kims) = of_somebody(2, "Kim");
    c.svc.handle(Command::Resume).unwrap();
    c.svc.handle(Command::Stop).unwrap();
    c.plat.fs.user_write(&new, b"noch nicht oben");
    c.drive.find(c.mine, "Neu.txt").into_iter().for_each(|n| c.drive.never_was(n.id));
    let before = c.plat.fs.paths();
    set_up(&c, &c.svc, "https://gc.test", "anderer", &kim);
    c.svc.handle(Command::Start).unwrap();
    wait_for(|| stopped_for(&c.svc).as_deref() == Some("other_account"));
    // eine Änderung, ein „jetzt abgleichen“, ein Neustart des Programms: es bleibt dabei
    (c.plat.watcher.lock().unwrap().as_ref().unwrap())(WatchEvent::Changed(new.clone()));
    c.svc.handle(Command::SyncNow).unwrap();
    std::thread::sleep(Duration::from_millis(2500));
    c.svc.handle(Command::Shutdown).unwrap();
    let svc = service(&c.plat, &c.server);
    set_up(&c, &svc, "https://gc.test", "anderer", &kim);
    svc.handle(Command::Start).unwrap();
    wait_for(|| stopped_for(&svc).as_deref() == Some("other_account"));
    assert!(!wrote(&kim) && c.plat.fs.paths() == before);

    // Ausschalten: nichts verloren, nichts bei ihr; wieder ein: ihr Ordner ist ein neuer, der alte liegt daneben
    let e = svc.handle(Command::Unregister { force: false }).unwrap_err();
    assert_eq!((e.code, e.data.unwrap()["count"].as_u64()), ("unsynced", Some(1)));
    svc.handle(Command::Unregister { force: true }).unwrap();
    assert!(c.plat.fs.data(&old).is_some() && c.plat.fs.data(&new).is_some());
    svc.handle(Command::Start).unwrap();
    wait_for(|| svc.status().state == "idle");
    let aside = PathBuf::from("/home/max/GateControl Drive (bisher)");
    assert_eq!(c.plat.fs.data(&p(&aside, &["Meine Dateien", "Alt.txt"])).unwrap(), b"alt");
    assert_eq!(c.plat.fs.data(&p(&aside, &["Meine Dateien", "Neu.txt"])).unwrap(), b"noch nicht oben");
    assert!(svc.status().errors.iter().any(|e| e.code == "set_aside"));
    assert!(c.plat.fs.get(&p(&c.plat.root, &["Meine Dateien", "Ihrs.txt"])).is_some());
    assert!(!wrote(&kim) && kim.live_children(kims).len() == 1);
    svc.handle(Command::Stop).unwrap();
}

#[test]
fn back_to_the_first_account_it_goes_on() {
    let c = ctx();
    c.drive.add_file(c.mine, "Alt.txt", b"alt");
    c.svc.handle(configure()).unwrap();
    c.svc.handle(Command::Start).unwrap();
    wait_for(|| c.svc.status().state == "idle");
    c.svc.handle(Command::Stop).unwrap();
    c.plat.fs.user_write(&p(&c.plat.root, &["Meine Dateien", "Neu.txt"]), b"neu");
    let (kim, _) = of_somebody(2, "Kim");
    set_up(&c, &c.svc, "https://gc.test", "anderer", &kim);
    c.svc.handle(Command::Start).unwrap();
    wait_for(|| stopped_for(&c.svc).as_deref() == Some("other_account"));
    set_up(&c, &c.svc, "https://gc.test", "geheim-123", &c.drive);
    wait_for(|| c.drive.find(c.mine, "Neu.txt").is_some());
    assert!(!wrote(&kim) && c.drive.find(c.mine, "Alt.txt").is_some());
    c.svc.handle(Command::Stop).unwrap();
}

#[test]
fn the_same_person_goes_on_where_the_content_proves_it() {
    for (url, name, installation, goes) in [
        ("https://gc.test", "Max", None, true),
        ("https://gc.test", "Maximilian", None, true),
        ("https://neu.test", "Max", None, true),
        ("https://gc.test", "Max", Some("b"), true),
        ("https://gc.test", "Kim", Some("b"), false),
        ("https://neu.test", "Maximilian", Some("a"), true),
    ] {
        let c = ctx();
        c.drive.set_installation(&"a".repeat(32));
        if installation.is_none() {
            c.drive.set_installation("");
        }
        c.drive.add_file(c.mine, "Alt.txt", b"alt");
        c.svc.handle(configure()).unwrap();
        c.svc.handle(Command::Start).unwrap();
        wait_for(|| c.svc.status().state == "idle");
        c.svc.handle(Command::Stop).unwrap();
        c.plat.fs.user_write(&p(&c.plat.root, &["Meine Dateien", "Neu.txt"]), b"neu");
        c.drive.set_me(1, name);
        if let Some(i) = installation {
            c.drive.set_installation(&i.repeat(32));
        }
        c.drive.clear_calls();
        set_up(&c, &c.svc, url, "neuer", &c.drive);
        c.svc.handle(Command::Start).unwrap();
        if goes {
            wait_for(|| c.drive.find(c.mine, "Neu.txt").is_some());
            assert!(!c.drive.calls().iter().any(|x| x == "trash"));
        } else {
            wait_for(|| stopped_for(&c.svc).as_deref() == Some("other_account"));
            assert!(!wrote(&c.drive));
        }
        c.svc.handle(Command::Stop).unwrap();
    }
}

#[test]
fn nothing_of_value_in_the_folder_it_goes_on_with_the_new_account() {
    let c = ctx();
    for i in 0..20 {
        c.drive.add_file(c.mine, &format!("Online {i}.txt"), b"nur online");
    }
    c.svc.handle(configure()).unwrap();
    c.svc.handle(Command::Start).unwrap();
    wait_for(|| c.svc.status().state == "idle");
    let (kim, _) = of_somebody(2, "Kim");
    set_up(&c, &c.svc, "https://gc.test", "anderer", &kim);
    wait_for(|| c.plat.fs.get(&p(&c.plat.root, &["Meine Dateien", "Ihrs.txt"])).is_some());
    wait_for(|| c.plat.fs.list(&p(&c.plat.root, &["Meine Dateien"])).unwrap().len() == 1);
    assert!(!wrote(&kim));
    // und zurück: dort fehlt nichts, und nichts gilt als gelöscht
    c.drive.clear_calls();
    set_up(&c, &c.svc, "https://gc.test", "geheim-123", &c.drive);
    wait_for(|| c.plat.fs.list(&p(&c.plat.root, &["Meine Dateien"])).unwrap().len() == 20);
    wait_for(|| c.svc.status().state == "idle");
    assert!(!wrote(&c.drive) && c.svc.status().mass_delete.is_none());
    c.svc.handle(Command::Stop).unwrap();
}

#[test]
fn a_server_set_up_anew_gets_the_files_only_after_off_and_on() {
    let c = ctx();
    let old = p(&c.plat.root, &["Meine Dateien", "Alt.txt"]);
    c.drive.add_file(c.mine, "Alt.txt", b"alt");
    c.drive.add_file(c.mine, "Online.txt", b"nur online");
    let dd = c.drive.clone();
    c.plat.fs.set_hydrator(move |id| dd.file_data(id.node));
    c.svc.handle(configure()).unwrap();
    c.svc.handle(Command::Start).unwrap();
    wait_for(|| c.svc.status().state == "idle");
    c.plat.fs.hydrate(&old).unwrap();
    let fresh = Arc::new(FakeDrive::new());
    fresh.set_up_later();
    let mine = fresh.add_area("mine:1", "Meine Dateien", Role::Manage);
    set_up(&c, &c.svc, "https://gc.test", "neuer", &fresh);
    wait_for(|| stopped_for(&c.svc).as_deref() == Some("server_reset"));
    assert!(!wrote(&fresh) && c.plat.fs.data(&old).unwrap() == b"alt");
    c.svc.handle(Command::Unregister { force: false }).unwrap();
    assert!(c.plat.fs.data(&old).unwrap() == b"alt");
    c.svc.handle(Command::Start).unwrap();
    wait_for(|| fresh.find(mine, "Alt.txt").is_some());
    wait_for(|| c.svc.status().state == "idle");
    assert_eq!(c.plat.fs.data(&old).unwrap(), b"alt");
    c.svc.handle(Command::Stop).unwrap();
}

#[test]
fn after_an_update_from_a_version_without_owner_json() {
    // was lag wo, und ist es noch derselbe Server?
    for (area, same) in [("mine:1", true), ("family:1", true), ("", true), ("mine:1", false), ("family:1", false)] {
        let c = ctx();
        let root = if area == "family:1" { c.drive.add_area("family:1", "Familie", Role::Write) } else { c.mine };
        let dir = if area == "family:1" { "Familie" } else { "Meine Dateien" };
        if !area.is_empty() {
            for i in 0..5 {
                c.drive.add_file(root, &format!("Alt {i}.txt"), b"alt");
            }
        }
        c.svc.handle(configure()).unwrap();
        c.svc.handle(Command::Start).unwrap();
        wait_for(|| c.svc.status().state == "idle");
        c.svc.handle(Command::Shutdown).unwrap();
        // so hinterließ es die frühere Fassung
        std::fs::remove_file(c.plat.data.join("owner.json")).unwrap();
        let f = owner::state_files(&c.plat.data).remove(0);
        let mut v: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
        v.as_object_mut().unwrap().remove("marks").unwrap();
        std::fs::write(&f, v.to_string()).unwrap();
        let new = p(&c.plat.root, &[dir, "Neu.txt"]);
        c.plat.fs.user_write(&new, b"neu");

        let d = if same { c.drive.clone() } else { Arc::new(FakeDrive::new()) };
        if !same {
            d.set_up_later();
            d.add_area("mine:1", "Meine Dateien", Role::Manage);
            d.add_area("family:1", "Familie", Role::Write);
        }
        d.clear_calls();
        let svc = service(&c.plat, &c.server);
        set_up(&c, &svc, "https://gc.test", "geheim-123", &d);
        svc.handle(Command::Start).unwrap();
        if same {
            wait_for(|| d.find(root, "Neu.txt").is_some());
            wait_for(|| svc.status().state == "idle");
        } else {
            wait_for(|| stopped_for(&svc).as_deref() == Some("server_reset"));
            assert!(!wrote(&d) && c.plat.fs.data(&new).unwrap() == b"neu");
        }
        svc.handle(Command::Stop).unwrap();
    }
}

/// Musik liegt im Drive, mit vier weiteren Liedern; der Ordner gehört jetzt zu einem anderen Zugang und steht still.
fn music_of_another() -> (Ctx, u64) {
    let c = ctx();
    let dd = c.drive.clone();
    c.plat.fs.set_hydrator(move |id| dd.file_data(id.node));
    c.svc.handle(configure()).unwrap();
    c.svc.handle(Command::Start).unwrap();
    wait_for(|| c.svc.status().state == "idle");
    for i in 0..4 {
        c.plat.fs.user_write(&p(Path::new("/home/max"), &["Music", &format!("S{i}.mp3")]), format!("Lied {i}").as_bytes());
    }
    c.svc.handle(Command::Relocate { folder: KnownFolder::Music, name: None }).unwrap();
    wait_for(|| c.drive.find(c.mine, "Music").is_some_and(|d| c.drive.live_children(d.id).len() == 5));
    wait_for(|| c.svc.status().state == "idle");
    let music = c.drive.find(c.mine, "Music").unwrap().id;
    let (d, _) = of_somebody(2, "Kim");
    set_up(&c, &c.svc, "https://gc.test", "anderer", &d);
    wait_for(|| stopped_for(&c.svc).is_some());
    c.drive.clear_calls();
    (c, music)
}

/// Im Drive ist noch alles da, auch nach einem weiteren Start.
fn nothing_is_missing(c: &Ctx, svc: &Arc<Service<FakePlatform>>, music: u64) {
    for _ in 0..2 {
        wait_for(|| svc.status().state == "idle");
        assert!(!c.drive.calls().iter().any(|x| x == "trash") && svc.status().mass_delete.is_none());
        assert_eq!(c.drive.live_children(music).len(), 5);
        svc.handle(Command::Stop).unwrap();
        svc.handle(Command::Start).unwrap();
    }
    svc.handle(Command::Shutdown).unwrap();
}

#[test]
fn the_former_account_returns_while_its_folder_is_on_the_way_back() {
    let (c, music) = music_of_another();
    // das zweite Lied hängt, bis es weitergehen darf
    let (at, go, n) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)), AtomicUsize::new(0));
    let (at2, go2) = (at.clone(), go.clone());
    c.plat.fs.on_move(move |_| {
        if n.fetch_add(1, Ordering::SeqCst) == 1 {
            at2.store(true, Ordering::SeqCst);
            while !go2.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        false
    });
    let svc = c.svc.clone();
    let job = std::thread::spawn(move || svc.handle(Command::Restore { folder: KnownFolder::Music }));
    wait_for(|| at.load(Ordering::SeqCst));
    // alles antwortet sofort, und der Stand sagt, was läuft
    set_up(&c, &c.svc, "https://gc.test", "geheim-123", &c.drive);
    assert_eq!(c.svc.handle(Command::Start).unwrap()["state"], "restoring");
    assert_eq!(c.svc.handle(Command::Restore { folder: KnownFolder::Music }).unwrap_err().code, "busy");
    assert_eq!(c.svc.handle(Command::Unregister { force: true }).unwrap_err().code, "busy");
    std::thread::sleep(Duration::from_millis(200));
    assert!(c.drive.calls().is_empty(), "so lange fragt niemand den Server");
    go.store(true, Ordering::SeqCst);
    assert_eq!(job.join().unwrap().unwrap()["moved"], 5);
    nothing_is_missing(&c, &c.svc, music);
    assert_eq!(c.plat.fs.data(Path::new("/home/max/Music/S3.mp3")).unwrap(), b"Lied 3");
}

#[test]
fn the_program_ends_while_a_folder_is_on_the_way_back() {
    let (c, music) = music_of_another();
    let n = AtomicUsize::new(0);
    c.plat.fs.on_move(move |_| {
        assert!(n.fetch_add(1, Ordering::SeqCst) != 2, "hier endet das Programm");
        false
    });
    let svc = c.svc.clone();
    assert!(std::thread::spawn(move || svc.handle(Command::Restore { folder: KnownFolder::Music })).join().is_err());
    c.plat.fs.on_move(|_| false);
    *c.server.lock().unwrap() = c.drive.clone();
    let svc = service(&c.plat, &c.server);
    set_up(&c, &svc, "https://gc.test", "geheim-123", &c.drive);
    svc.handle(Command::Start).unwrap();
    nothing_is_missing(&c, &svc, music);
    assert!(c.plat.fs.contents().iter().filter(|d| d.starts_with(b"Lied")).count() >= 4);
}

#[test]
fn a_copy_whose_original_stays_is_named() {
    for still in [true, false] {
        let (c, _) = music_of_another();
        if !still {
            set_up(&c, &c.svc, "https://gc.test", "geheim-123", &c.drive);
            wait_for(|| c.svc.status().state == "idle");
        }
        c.plat.fs.on_move(|to| to.ends_with("S1.mp3") && to.starts_with("/home/max/Music"));
        let e = c.svc.handle(Command::Restore { folder: KnownFolder::Music }).unwrap_err();
        let data = e.data.unwrap();
        assert_eq!(
            (e.code, &data["rolledBack"], &data["left"]),
            ("move_failed", &json!(false), &json!([Path::new("/home/max/Music").join("S1.mp3")])),
            "{still}"
        );
        assert!(c.plat.fs.data(Path::new("/home/max/Music/S1.mp3")).is_some());
        assert_eq!(c.svc.relocated(), vec!["music"]);
        c.svc.handle(Command::Shutdown).unwrap();
    }
}

#[test]
fn a_windows_folder_comes_back_while_the_folder_stands_still() {
    for other in [true, false] {
        let c = ctx();
        let dd = c.drive.clone();
        c.plat.fs.set_hydrator(move |id| dd.file_data(id.node));
        for i in 0..5 {
            c.drive.add_file(c.mine, &format!("Alt {i}.txt"), b"alt");
        }
        c.svc.handle(configure()).unwrap();
        c.svc.handle(Command::Start).unwrap();
        wait_for(|| c.svc.status().state == "idle");
        c.svc.handle(Command::Relocate { folder: KnownFolder::Music, name: None }).unwrap();
        wait_for(|| c.drive.find(c.mine, "Music").is_some_and(|d| c.drive.find(d.id, "Lied.mp3").is_some()));
        let music = c.drive.find(c.mine, "Music").unwrap().id;
        c.drive.add_file(music, "Online.mp3", b"nur online");
        c.svc.handle(Command::SyncNow).unwrap();
        let online = p(&c.plat.root, &["Meine Dateien", "Music", "Online.mp3"]);
        wait_for(|| c.plat.fs.get(&online).is_some());
        wait_for(|| c.svc.status().state == "idle");

        let (d, _) = of_somebody(if other { 2 } else { 1 }, if other { "Kim" } else { "Max" });
        let code = if other { "other_account" } else { "server_reset" };
        set_up(&c, &c.svc, "https://gc.test", "anderer", &d);
        wait_for(|| stopped_for(&c.svc).as_deref() == Some(code));
        assert_eq!(c.svc.handle(Command::Unregister { force: true }).unwrap_err().code, "relocated");
        let r = c.svc.handle(Command::Restore { folder: KnownFolder::Music }).unwrap();
        assert_eq!(r["left"], json!({ "count": 1, "paths": ["Online.mp3"] }), "{code}");
        let home = PathBuf::from("/home/max/Music");
        assert_eq!(c.plat.known.get(KnownFolder::Music).unwrap(), home);
        assert_eq!(c.plat.fs.data(&home.join("Lied.mp3")).unwrap(), b"la la la");
        assert!(c.plat.fs.get(&online).is_some() && !wrote(&d) && c.svc.relocated().is_empty());

        // der frühere Zugang kommt zurück: in seinem Drive fehlt nichts
        c.drive.clear_calls();
        set_up(&c, &c.svc, "https://gc.test", "geheim-123", &c.drive);
        wait_for(|| c.svc.status().state == "idle");
        wait_for(|| c.plat.fs.get(&p(&c.plat.root, &["Meine Dateien", "Music", "Lied.mp3"])).is_some());
        assert_eq!(c.drive.live_children(music).len(), 2);
        assert!(!c.drive.calls().iter().any(|x| x == "trash") && c.svc.status().mass_delete.is_none());
        c.svc.handle(Command::Unregister { force: false }).unwrap();
    }
}
