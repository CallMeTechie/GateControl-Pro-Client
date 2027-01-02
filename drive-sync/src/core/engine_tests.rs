use super::*;
use crate::core::model::Role;
use crate::core::testing::{p, Event, FakeDrive, FakeFs};
use chrono::TimeZone;

struct T {
    d: Arc<FakeDrive>,
    fs: Arc<FakeFs>,
    e: Engine,
    root: PathBuf,
    mine: u64,
}

fn root() -> PathBuf {
    PathBuf::from("/sync")
}

fn setup() -> T {
    let d = Arc::new(FakeDrive::new());
    let mine = d.add_area("mine:1", "Meine Dateien", Role::Manage);
    let fs = Arc::new(FakeFs::new(&root()));
    let dd = d.clone();
    fs.set_hydrator(move |id| dd.file_data(id.node));
    let mut e = Engine::new(EngineConfig { root: root(), device_name: "PC-Max".into() }, d.clone(), fs.clone(), State::new("acc"), Arc::new(Shared::default()));
    e.set_clock(|| chrono::Local.with_ymd_and_hms(2026, 10, 27, 14, 5, 0).unwrap());
    T { d, fs, e, root: root(), mine }
}

impl T {
    fn path(&self, parts: &[&str]) -> PathBuf {
        p(&self.root, parts)
    }
    fn ph(&self, parts: &[&str]) -> Placeholder {
        self.fs.get(&self.path(parts)).expect("exists").placeholder.expect("placeholder")
    }
    fn local_change(&mut self, parts: &[&str]) {
        let path = self.path(parts);
        self.e.queue_local(path);
        self.e.process_local().unwrap();
    }
}

#[test]
fn full_sync_builds_placeholder_tree() {
    let mut t = setup();
    let fotos = t.d.add_dir(t.mine, "Fotos");
    for i in 0..5 {
        t.d.add_file(fotos.id, &format!("Bild {i}.jpg"), format!("bild{i}").as_bytes());
    }
    let brief = t.d.add_file(t.mine, "Brief.pdf", b"%PDF");
    t.d.clear_calls();
    t.e.sync().unwrap();

    assert!(t.ph(&["Meine Dateien"]).in_sync);
    for i in 0..5 {
        let ph = t.ph(&["Meine Dateien", "Fotos", &format!("Bild {i}.jpg")]);
        assert!(ph.in_sync && !ph.hydrated);
    }
    let b = t.ph(&["Meine Dateien", "Brief.pdf"]);
    assert_eq!(b.identity.as_ref().unwrap().node, brief.id);
    assert_eq!(b.identity.unwrap().media, brief.media_id);
    assert_eq!(t.e.state.cursor, t.d.latest());
    assert!(t.e.state.last_sync.is_some());
    // nichts hochgeladen
    assert!(!t.d.calls().iter().any(|c| c == "upload" || c == "commit"));
}

#[test]
fn local_new_file_and_folder_go_up() {
    let mut t = setup();
    t.e.sync().unwrap();
    t.fs.user_write(&t.path(&["Meine Dateien", "Notiz.txt"]), b"hallo");
    t.fs.user_mkdir(&t.path(&["Meine Dateien", "Projekt"]));
    t.fs.user_write(&t.path(&["Meine Dateien", "Projekt", "a.txt"]), b"aaa");
    t.local_change(&["Meine Dateien", "Notiz.txt"]);
    t.local_change(&["Meine Dateien", "Projekt"]);

    let n = t.d.find(t.mine, "Notiz.txt").unwrap();
    assert_eq!(t.d.file_data(n.id).unwrap(), b"hallo");
    let ph = t.ph(&["Meine Dateien", "Notiz.txt"]);
    assert!(ph.in_sync);
    assert_eq!(ph.identity.unwrap().node, n.id);
    let proj = t.d.find(t.mine, "Projekt").unwrap();
    assert!(proj.is_dir);
    let a = t.d.find(proj.id, "a.txt").unwrap();
    assert_eq!(t.d.file_data(a.id).unwrap(), b"aaa");
    assert!(t.ph(&["Meine Dateien", "Projekt", "a.txt"]).in_sync);
    assert_eq!(t.e.pending(), 0);
}

#[test]
fn new_file_in_new_folder_creates_parent_first() {
    let mut t = setup();
    t.e.sync().unwrap();
    t.fs.user_mkdir(&t.path(&["Meine Dateien", "A"]));
    t.fs.user_mkdir(&t.path(&["Meine Dateien", "A", "B"]));
    t.fs.user_write(&t.path(&["Meine Dateien", "A", "B", "c.txt"]), b"c");
    // nur das Ereignis der Datei kommt an
    t.local_change(&["Meine Dateien", "A", "B", "c.txt"]);
    let a = t.d.find(t.mine, "A").unwrap();
    let b = t.d.find(a.id, "B").unwrap();
    assert!(t.d.find(b.id, "c.txt").is_some());
}

#[test]
fn ignored_and_empty_files_stay_local() {
    let mut t = setup();
    t.e.sync().unwrap();
    t.fs.user_write(&t.path(&["Meine Dateien", "~$Bericht.docx"]), b"lock");
    t.fs.user_write(&t.path(&["Meine Dateien", "Neu.txt"]), b"");
    t.local_change(&["Meine Dateien", "~$Bericht.docx"]);
    t.local_change(&["Meine Dateien", "Neu.txt"]);
    assert!(t.d.live_children(t.mine).is_empty());
    assert!(t.e.errors().is_empty());
}

#[test]
fn same_file_already_on_server_is_adopted_without_upload() {
    let mut t = setup();
    t.e.sync().unwrap();
    // gleiche Datei: auf dem Server angelegt, aber Platzhalter noch nicht da
    t.fs.user_write(&t.path(&["Meine Dateien", "x.bin"]), b"same");
    let n = t.d.add_file(t.mine, "x.bin", b"same");
    t.d.clear_calls();
    t.local_change(&["Meine Dateien", "x.bin"]);
    assert!(!t.d.calls().contains(&"upload".to_string()));
    assert_eq!(t.ph(&["Meine Dateien", "x.bin"]).identity.unwrap().node, n.id);
}

#[test]
fn remote_changes_are_applied() {
    let mut t = setup();
    let doc = t.d.add_file(t.mine, "Doc.txt", b"v1");
    let old = t.d.add_file(t.mine, "Alt.txt", b"alt");
    t.e.sync().unwrap();
    // geladen, damit das Umbenennen die Daten behält
    t.fs.hydrate(&t.path(&["Meine Dateien", "Doc.txt"])).unwrap();

    let neu = t.d.add_file(t.mine, "Neu.txt", b"neu");
    t.d.rename(doc.id, "Dokument.txt");
    t.d.delete(old.id);
    let ordner = t.d.add_dir(t.mine, "Ordner");
    t.e.sync().unwrap();

    assert!(t.fs.get(&t.path(&["Meine Dateien", "Doc.txt"])).is_none());
    let moved = t.fs.get(&t.path(&["Meine Dateien", "Dokument.txt"])).unwrap();
    assert_eq!(moved.placeholder.as_ref().unwrap().identity.as_ref().unwrap().node, doc.id);
    assert!(moved.placeholder.unwrap().hydrated, "rename keeps local data");
    assert!(t.fs.get(&t.path(&["Meine Dateien", "Alt.txt"])).is_none());
    assert_eq!(t.ph(&["Meine Dateien", "Neu.txt"]).identity.unwrap().node, neu.id);
    assert_eq!(t.ph(&["Meine Dateien", "Ordner"]).identity.unwrap().node, ordner.id);

    // neue Fassung von jemand anderem → Platzhalter dehydriert, neue Identität
    let v2 = t.d.modify(doc.id, b"version 2");
    t.e.sync().unwrap();
    let ph = t.ph(&["Meine Dateien", "Dokument.txt"]);
    assert!(!ph.hydrated && ph.in_sync);
    assert_eq!(ph.identity.unwrap().media, v2.media_id);
    assert_eq!(t.fs.get(&t.path(&["Meine Dateien", "Dokument.txt"])).unwrap().size, 9);
}

#[test]
fn remote_folder_with_content_arrives_complete() {
    let mut t = setup();
    let other = t.d.add_area("family:1", "Familie", Role::Write);
    let f = t.d.add_dir(other, "Urlaub");
    t.d.add_file(f.id, "1.jpg", b"1");
    t.d.add_file(f.id, "2.jpg", b"2");
    t.e.sync().unwrap();
    assert!(t.fs.get(&t.path(&["Familie", "Urlaub", "2.jpg"])).is_some());
    // aus einem anderen Bereich hereinverschoben: nur der Ordner steht im Protokoll
    t.d.move_to_area(f.id, t.mine);
    t.e.sync().unwrap();
    assert!(t.fs.get(&t.path(&["Familie", "Urlaub"])).is_none());
    assert!(t.fs.get(&t.path(&["Meine Dateien", "Urlaub", "1.jpg"])).is_some());
    assert!(t.fs.get(&t.path(&["Meine Dateien", "Urlaub", "2.jpg"])).is_some());
}

#[test]
fn local_edit_uploads_new_version_with_base_rev() {
    let mut t = setup();
    let n = t.d.add_file(t.mine, "Text.txt", b"eins");
    t.e.sync().unwrap();
    t.fs.user_write(&t.path(&["Meine Dateien", "Text.txt"]), b"zwei");
    assert!(!t.ph(&["Meine Dateien", "Text.txt"]).in_sync);
    t.local_change(&["Meine Dateien", "Text.txt"]);
    let now = t.d.get(n.id).unwrap();
    assert_eq!(now.rev, n.rev + 1);
    assert_eq!(t.d.file_data(n.id).unwrap(), b"zwei");
    let ph = t.ph(&["Meine Dateien", "Text.txt"]);
    assert!(ph.in_sync);
    assert_eq!(ph.identity.unwrap().rev, now.rev);
    // das eigene Update kommt im Protokoll zurück – nichts passiert
    t.fs.take_ops();
    t.e.sync().unwrap();
    assert!(t.fs.take_ops().iter().all(|o| !o.contains("dehydrate")));
}

#[test]
fn edit_conflict_keeps_both_versions() {
    let mut t = setup();
    let n = t.d.add_file(t.mine, "Plan.xlsx", b"original");
    t.e.sync().unwrap();
    t.fs.user_write(&t.path(&["Meine Dateien", "Plan.xlsx"]), b"lokal");
    t.d.modify(n.id, b"server");
    // lokale Änderung zuerst verarbeitet → 409 → Konfliktkopie
    t.local_change(&["Meine Dateien", "Plan.xlsx"]);
    let cname = "Plan (Konflikt PC-Max 2026-10-27 14-05).xlsx";
    let c = t.d.find(t.mine, cname).expect("conflict copy on server");
    assert_eq!(t.d.file_data(c.id).unwrap(), b"lokal");
    assert_eq!(t.d.file_data(n.id).unwrap(), b"server");
    assert!(t.ph(&["Meine Dateien", cname]).in_sync);
    let orig = t.ph(&["Meine Dateien", "Plan.xlsx"]);
    assert_eq!(orig.identity.unwrap().rev, t.d.get(n.id).unwrap().rev);
}

#[test]
fn edit_conflict_found_by_poll() {
    let mut t = setup();
    let n = t.d.add_file(t.mine, "Plan.txt", b"original");
    t.e.sync().unwrap();
    t.fs.user_write(&t.path(&["Meine Dateien", "Plan.txt"]), b"lokal");
    t.d.modify(n.id, b"server");
    // die Server-Änderung kommt zuerst an
    t.e.sync().unwrap();
    let cname = "Plan (Konflikt PC-Max 2026-10-27 14-05).txt";
    assert_eq!(t.fs.data(&t.path(&["Meine Dateien", cname])).unwrap(), b"lokal");
    let c = t.d.find(t.mine, cname).expect("uploaded");
    assert_eq!(t.d.file_data(c.id).unwrap(), b"lokal");
    assert_eq!(t.ph(&["Meine Dateien", "Plan.txt"]).identity.unwrap().node, n.id);
}

#[test]
fn new_local_file_with_taken_name_becomes_conflict_copy() {
    let mut t = setup();
    t.e.sync().unwrap();
    t.fs.user_write(&t.path(&["Meine Dateien", "Liste.txt"]), b"meine");
    let theirs = t.d.add_file(t.mine, "Liste.txt", b"deren");
    t.local_change(&["Meine Dateien", "Liste.txt"]);
    let cname = "Liste (Konflikt PC-Max 2026-10-27 14-05).txt";
    let c = t.d.find(t.mine, cname).unwrap();
    assert_eq!(t.d.file_data(c.id).unwrap(), b"meine");
    assert_eq!(t.ph(&["Meine Dateien", "Liste.txt"]).identity.unwrap().node, theirs.id);
}

#[test]
fn local_rename_and_move_go_to_server() {
    let mut t = setup();
    let dir = t.d.add_dir(t.mine, "Archiv");
    let f = t.d.add_file(t.mine, "a.txt", b"a");
    t.e.sync().unwrap();
    t.fs.user_rename(&t.path(&["Meine Dateien", "a.txt"]), &t.path(&["Meine Dateien", "Archiv", "b.txt"]));
    t.local_change(&["Meine Dateien", "Archiv", "b.txt"]);
    let now = t.d.get(f.id).unwrap();
    assert_eq!((now.parent_id, now.name.as_str()), (Some(dir.id), "b.txt"));
    assert_eq!(t.ph(&["Meine Dateien", "Archiv", "b.txt"]).identity.unwrap().rev, now.rev);
    assert_eq!(t.e.state.rel_path(f.id).unwrap(), p(Path::new("Meine Dateien"), &["Archiv", "b.txt"]));
}

#[test]
fn local_rename_onto_taken_server_name() {
    let mut t = setup();
    let f = t.d.add_file(t.mine, "a.txt", b"a");
    t.e.sync().unwrap();
    t.fs.user_rename(&t.path(&["Meine Dateien", "a.txt"]), &t.path(&["Meine Dateien", "b.txt"]));
    t.d.add_file(t.mine, "b.txt", b"b"); // gleichzeitig auf dem Server
    t.local_change(&["Meine Dateien", "b.txt"]);
    let now = t.d.get(f.id).unwrap();
    assert_eq!(now.name, "b (Konflikt PC-Max 2026-10-27 14-05).txt");
    assert!(t.fs.get(&t.path(&["Meine Dateien", "b (Konflikt PC-Max 2026-10-27 14-05).txt"])).is_some());
}

#[test]
fn delete_notification_trashes_on_server() {
    let mut t = setup();
    let f = t.d.add_file(t.mine, "weg.txt", b"x");
    t.e.sync().unwrap();
    let path = t.path(&["Meine Dateien", "weg.txt"]);
    t.fs.user_delete(&path);
    t.e.note_deleted(f.id, path);
    t.e.process_local().unwrap();
    assert!(t.d.get(f.id).unwrap().deleted);
    assert!(t.e.state.get(f.id).is_none());
    // Netzfehler: bleibt vorgemerkt
    let g = t.d.add_file(t.mine, "auch.txt", b"y");
    t.e.sync().unwrap();
    let path = t.path(&["Meine Dateien", "auch.txt"]);
    t.fs.user_delete(&path);
    t.e.note_deleted(g.id, path);
    t.d.fail_next("trash", ApiError::network("down"));
    assert!(t.e.process_local().is_err());
    assert_eq!(t.e.pending(), 1);
    t.e.process_local().unwrap();
    assert!(t.d.get(g.id).unwrap().deleted);
}

#[test]
fn read_only_area_is_not_uploaded() {
    let mut t = setup();
    let ro = t.d.add_area("team:1", "Team", Role::Read);
    t.d.add_file(ro, "r.txt", b"r");
    t.e.sync().unwrap();
    assert_eq!(t.e.shared.area_writable("team:1"), Some(false));
    assert!(t.e.shared.is_root(ro));
    t.fs.user_write(&t.path(&["Team", "neu.txt"]), b"n");
    t.local_change(&["Team", "neu.txt"]);
    assert!(t.d.find(ro, "neu.txt").is_none());
    assert!(t.e.errors().iter().any(|e| e.code == "read_only"));
}

#[test]
fn child_area_seen_as_parent_is_not_synced() {
    let mut t = setup();
    let c = t.d.add_area("child:5", "Kinder · Lena", Role::Read);
    t.d.set_area("child:5", |a| a.via = Some("parent".into()));
    t.d.add_file(c, "x.txt", b"x");
    t.e.sync().unwrap();
    assert!(t.fs.get(&t.path(&["Kinder · Lena"])).is_none());
    assert!(t.e.state.area("child:5").is_none());
}

#[test]
fn removed_area_folder_goes_but_local_changes_stay() {
    let mut t = setup();
    let fam = t.d.add_area("family:1", "Familie", Role::Write);
    t.d.add_file(fam, "a.txt", b"a");
    let b = t.d.add_file(fam, "b.txt", b"b");
    t.e.sync().unwrap();
    t.fs.user_write(&t.path(&["Familie", "b.txt"]), b"lokal geaendert");
    let _ = b;
    t.d.remove_area("family:1");
    t.e.sync().unwrap();
    assert!(t.fs.get(&t.path(&["Familie", "a.txt"])).is_none());
    let kept = t.fs.get(&t.path(&["Familie", "b.txt"])).unwrap();
    assert!(kept.placeholder.is_none(), "kept as a normal file");
    assert_eq!(t.fs.data(&t.path(&["Familie", "b.txt"])).unwrap(), b"lokal geaendert");
}

#[test]
fn pinning_hydrates_and_unpinning_frees_space() {
    let mut t = setup();
    t.d.add_file(t.mine, "Video.mp4", b"0123456789");
    t.e.sync().unwrap();
    let path = t.path(&["Meine Dateien", "Video.mp4"]);
    t.fs.user_pin(&path, Pin::Pinned);
    t.local_change(&["Meine Dateien", "Video.mp4"]);
    assert!(t.ph(&["Meine Dateien", "Video.mp4"]).hydrated);
    assert_eq!(t.fs.data(&path).unwrap(), b"0123456789");
    t.fs.user_pin(&path, Pin::Unpinned);
    t.local_change(&["Meine Dateien", "Video.mp4"]);
    assert!(!t.ph(&["Meine Dateien", "Video.mp4"]).hydrated);
}

#[test]
fn pinned_folder_hydrates_files_below() {
    let mut t = setup();
    let d = t.d.add_dir(t.mine, "Offline");
    t.d.add_file(d.id, "1.txt", b"1");
    t.d.add_file(d.id, "2.txt", b"2");
    t.e.sync().unwrap();
    t.fs.user_pin(&t.path(&["Meine Dateien", "Offline"]), Pin::Pinned);
    t.local_change(&["Meine Dateien", "Offline"]);
    assert!(t.ph(&["Meine Dateien", "Offline", "1.txt"]).hydrated);
    assert!(t.ph(&["Meine Dateien", "Offline", "2.txt"]).hydrated);
    // neue Fassung eines angehefteten Elements wird gleich wieder geladen
    let n = t.d.find(d.id, "1.txt").unwrap();
    t.d.modify(n.id, b"neu");
    t.e.sync().unwrap();
    assert_eq!(t.fs.data(&t.path(&["Meine Dateien", "Offline", "1.txt"])).unwrap(), b"neu");
}

#[test]
fn offline_delete_is_sent_after_restart() {
    let mut t = setup();
    let f = t.d.add_file(t.mine, "a.txt", b"a");
    for i in 0..20 {
        t.d.add_file(t.mine, &format!("f{i}.txt"), b"x");
    }
    t.e.sync().unwrap();
    t.fs.user_delete(&t.path(&["Meine Dateien", "a.txt"]));
    t.e.needs_full = true; // wie nach einem Neustart mit gespeichertem Zustand
    t.e.sync().unwrap();
    assert!(t.d.get(f.id).unwrap().deleted);
}

#[test]
fn mass_offline_delete_waits_for_an_answer() {
    let mut t = setup();
    for i in 0..30 {
        t.d.add_file(t.mine, &format!("f{i}.txt"), b"x");
    }
    t.e.sync().unwrap();
    for i in 0..20 {
        t.fs.user_delete(&t.path(&["Meine Dateien", &format!("f{i}.txt")]));
    }
    t.e.needs_full = true;
    t.e.sync().unwrap();
    // nicht übertragen, wartet auf die Antwort
    assert_eq!(t.d.live_children(t.mine).len(), 30);
    assert!(t.e.errors().iter().any(|e| e.code == "mass_delete"));
    let held = t.e.shared.held.read().unwrap().clone().expect("Nachfrage");
    assert_eq!((held.files, held.items, held.offline), (20, 20, true));
    // ein weiterer voller Abgleich zählt nicht doppelt
    t.e.needs_full = true;
    t.e.sync().unwrap();
    assert_eq!(t.e.shared.held.read().unwrap().as_ref().unwrap().items, 20);
    // „Wiederherstellen“: Platzhalter kommen zurück, nichts gelöscht
    assert_eq!(t.e.decide_deletes(false, None).unwrap(), 20);
    assert!(t.fs.get(&t.path(&["Meine Dateien", "f3.txt"])).unwrap().placeholder.is_some());
    assert!(t.e.shared.held.read().unwrap().is_none());
    assert!(!t.e.errors().iter().any(|e| e.code == "mass_delete"));
    t.e.sync().unwrap();
    assert_eq!(t.d.live_children(t.mine).len(), 30);
}

#[test]
fn mass_delete_in_explorer_is_sent_after_confirmation() {
    let mut t = setup();
    let ordner = t.d.add_dir(t.mine, "Fotos");
    for i in 0..30 {
        t.d.add_file(ordner.id, &format!("Bild {i}.jpg"), b"x");
    }
    t.d.add_file(t.mine, "a.txt", b"a");
    t.e.sync().unwrap();
    // Ordner in den Papierkorb des Explorers (ein NOTIFY_RENAME nach außen)
    let path = t.path(&["Meine Dateien", "Fotos"]);
    t.fs.user_delete(&path);
    t.e.note_deleted(ordner.id, path);
    t.e.process_local().unwrap();
    assert!(!t.d.get(ordner.id).unwrap().deleted, "noch nicht gelöscht");
    assert_eq!(t.e.shared.held.read().unwrap().as_ref().unwrap().files, 30);
    // weitere Löschungen während der Nachfrage warten mit
    let a = t.d.find(t.mine, "a.txt").unwrap();
    t.fs.user_delete(&t.path(&["Meine Dateien", "a.txt"]));
    t.e.note_deleted(a.id, t.path(&["Meine Dateien", "a.txt"]));
    t.e.process_local().unwrap();
    assert!(!t.d.get(a.id).unwrap().deleted);
    // „Löschen übertragen“
    assert_eq!(t.e.decide_deletes(true, None).unwrap(), 2);
    t.e.process_local().unwrap();
    assert!(t.d.get(ordner.id).unwrap().deleted);
    assert!(t.d.get(a.id).unwrap().deleted);
}

fn folder_with_files(t: &mut T, name: &str) -> u64 {
    let d = t.d.add_dir(t.mine, name);
    for i in 0..30 {
        t.d.add_file(d.id, &format!("Bild {i}.jpg"), b"x");
    }
    d.id
}

fn delete_folder(t: &mut T, id: u64, name: &str) {
    let p = t.path(&["Meine Dateien", name]);
    t.fs.user_delete(&p);
    t.e.note_deleted(id, p);
    t.e.process_local().unwrap();
}

fn question(t: &T) -> Option<String> {
    t.e.shared.held.read().unwrap().as_ref().map(|m| m.sum.clone())
}

#[test]
fn an_answer_counts_for_one_question() {
    for (first, second, between) in
        [(true, true, true), (true, true, false), (true, false, true), (false, true, true), (false, true, false), (false, false, true)]
    {
        let mut t = setup();
        let (a, b) = (folder_with_files(&mut t, "Alt"), folder_with_files(&mut t, "Neu"));
        t.e.sync().unwrap();
        delete_folder(&mut t, a, "Alt");
        let sum = question(&t);
        assert_eq!(t.e.decide_deletes(first, sum.as_deref()).unwrap(), 1);
        if between {
            t.e.process_local().unwrap();
        }
        assert_eq!(t.e.decide_deletes(second, sum.as_deref()).unwrap_err().code, "not_pending");
        assert_eq!(t.e.decide_deletes(second, None).unwrap_err().code, "not_pending");
        t.e.process_local().unwrap();
        assert_eq!(t.d.get(a).unwrap().deleted, first);
        // die nächste wird wieder gefragt, die Antwort auf die frühere gilt nicht für sie
        delete_folder(&mut t, b, "Neu");
        assert!(question(&t).is_some() && question(&t) != sum);
        assert!(!t.d.get(b).unwrap().deleted);
        assert_eq!(t.e.decide_deletes(true, sum.as_deref()).unwrap_err().code, "changed");
        t.e.process_local().unwrap();
        assert!(!t.d.get(b).unwrap().deleted && question(&t).is_some());
    }
}

#[test]
fn a_new_file_in_a_confirmed_folder_is_asked_again() {
    let mut t = setup();
    let a = folder_with_files(&mut t, "Alt");
    t.e.sync().unwrap();
    delete_folder(&mut t, a, "Alt");
    let sum = question(&t);
    t.d.add_file(a, "später.jpg", b"neu");
    t.e.poll().unwrap();
    t.e.decide_deletes(true, sum.as_deref()).unwrap();
    t.e.process_local().unwrap();
    assert!(!t.d.get(a).unwrap().deleted);
    assert_eq!(t.e.shared.held.read().unwrap().as_ref().unwrap().files, 31);
    assert_ne!(question(&t), sum);
    t.e.decide_deletes(true, None).unwrap();
    t.e.process_local().unwrap();
    assert!(t.d.get(a).unwrap().deleted);
}

#[test]
fn a_confirmed_delete_is_not_asked_again_by_a_full_scan() {
    let mut t = setup();
    let a = folder_with_files(&mut t, "Alt");
    t.e.sync().unwrap();
    delete_folder(&mut t, a, "Alt");
    t.e.decide_deletes(true, None).unwrap();
    t.e.needs_full = true;
    t.e.sync().unwrap();
    assert!(t.d.get(a).unwrap().deleted);
    assert!(question(&t).is_none());
}

#[test]
fn restore_says_when_something_did_not_come_back() {
    let mut t = setup();
    let (a, b) = (folder_with_files(&mut t, "Alt"), folder_with_files(&mut t, "Neu"));
    t.e.sync().unwrap();
    delete_folder(&mut t, a, "Alt");
    delete_folder(&mut t, b, "Neu");
    // in Drive inzwischen endgültig weg: es gibt nichts mehr, woraus es zurückkommt
    t.e.state.remove(a);
    let e = t.e.decide_deletes(false, None).unwrap_err();
    assert_eq!(e.code, "not_restored");
    assert!(t.fs.get(&t.path(&["Meine Dateien", "Neu", "Bild 3.jpg"])).is_some());
    assert!(question(&t).is_none());
    t.e.process_local().unwrap();
    assert!(!t.d.get(b).unwrap().deleted);
}

#[test]
fn few_deletes_go_through_without_asking() {
    let mut t = setup();
    for i in 0..40 {
        t.d.add_file(t.mine, &format!("f{i}.txt"), b"x");
    }
    t.e.sync().unwrap();
    for i in 0..3 {
        let n = t.d.find(t.mine, &format!("f{i}.txt")).unwrap();
        let path = t.path(&["Meine Dateien", &format!("f{i}.txt")]);
        t.fs.user_delete(&path);
        t.e.note_deleted(n.id, path);
    }
    t.e.process_local().unwrap();
    assert_eq!(t.d.live_children(t.mine).len(), 37);
    assert!(t.e.shared.held.read().unwrap().is_none());
}

#[test]
fn unsynced_lists_what_is_not_on_the_server() {
    let mut t = setup();
    t.d.add_file(t.mine, "a.txt", b"a");
    t.e.sync().unwrap();
    assert_eq!(t.e.unsynced(10).0, 0);
    t.fs.user_write(&t.path(&["Meine Dateien", "neu.txt"]), b"neu");
    t.fs.user_write(&t.path(&["Meine Dateien", "a.txt"]), b"geaendert");
    t.fs.user_write(&t.path(&["Meine Dateien", "~$sperre.docx"]), b"x");
    t.fs.user_mkdir(&t.path(&["Meine Dateien", "Leer"]));
    let (n, paths) = t.e.unsynced(10);
    assert_eq!(n, 3, "{paths:?}");
    assert_eq!(t.e.unsynced(1).1.len(), 1);
}

#[test]
fn moved_while_offline_is_a_move_not_a_delete() {
    let mut t = setup();
    let d = t.d.add_dir(t.mine, "Ziel");
    let f = t.d.add_file(t.mine, "a.txt", b"a");
    t.e.sync().unwrap();
    t.fs.user_rename(&t.path(&["Meine Dateien", "a.txt"]), &t.path(&["Meine Dateien", "Ziel", "a.txt"]));
    t.e.needs_full = true;
    t.e.sync().unwrap();
    let now = t.d.get(f.id).unwrap();
    assert!(!now.deleted);
    assert_eq!(now.parent_id, Some(d.id));
}

#[test]
fn existing_local_files_on_first_sync() {
    let mut t = setup();
    t.d.add_file(t.mine, "gleich.txt", b"gleich");
    t.d.add_file(t.mine, "anders.txt", b"server");
    t.fs.user_mkdir(&t.path(&["Meine Dateien"]));
    t.fs.user_write(&t.path(&["Meine Dateien", "gleich.txt"]), b"gleich");
    t.fs.user_write(&t.path(&["Meine Dateien", "anders.txt"]), b"lokal");
    t.fs.user_write(&t.path(&["Meine Dateien", "nur-lokal.txt"]), b"nl");
    t.e.sync().unwrap();
    assert!(t.ph(&["Meine Dateien", "gleich.txt"]).in_sync);
    assert!(t.ph(&["Meine Dateien", "gleich.txt"]).hydrated);
    assert!(t.d.find(t.mine, "nur-lokal.txt").is_some());
    let c = t.d.find(t.mine, "anders (Konflikt PC-Max 2026-10-27 14-05).txt").unwrap();
    assert_eq!(t.d.file_data(c.id).unwrap(), b"lokal");
}

#[test]
fn busy_file_is_retried() {
    let mut t = setup();
    t.e.sync().unwrap();
    let path = t.path(&["Meine Dateien", "offen.docx"]);
    t.fs.user_write(&path, b"wird geschrieben");
    t.fs.lock(&path, true);
    t.local_change(&["Meine Dateien", "offen.docx"]);
    assert_eq!(t.e.pending(), 1);
    assert!(t.d.find(t.mine, "offen.docx").is_none());
    t.fs.lock(&path, false);
    t.e.process_local().unwrap();
    assert!(t.d.find(t.mine, "offen.docx").is_some());
}

#[test]
fn files_outside_areas_are_reported() {
    let mut t = setup();
    t.e.sync().unwrap();
    t.fs.user_write(&t.path(&["lose.txt"]), b"x");
    t.local_change(&["lose.txt"]);
    assert!(t.e.errors().iter().any(|e| e.code == "outside_area"));
}

#[test]
fn network_errors_bubble_up_and_keep_work() {
    let mut t = setup();
    t.e.sync().unwrap();
    t.fs.user_write(&t.path(&["Meine Dateien", "n.txt"]), b"n");
    t.d.fail_next("check", ApiError::network("down"));
    t.e.queue_local(t.path(&["Meine Dateien", "n.txt"]));
    assert!(t.e.process_local().unwrap_err().offline());
    assert_eq!(t.e.pending(), 1);
    t.e.process_local().unwrap();
    assert!(t.d.find(t.mine, "n.txt").is_some());
}

#[test]
fn detach_removes_online_only_and_keeps_local_data() {
    let mut t = setup();
    t.d.add_file(t.mine, "online.txt", b"o");
    t.d.add_file(t.mine, "geladen.txt", b"g");
    t.e.sync().unwrap();
    t.fs.hydrate(&t.path(&["Meine Dateien", "geladen.txt"])).unwrap();
    t.e.detach_all().unwrap();
    assert!(t.fs.get(&t.path(&["Meine Dateien", "online.txt"])).is_none());
    let g = t.fs.get(&t.path(&["Meine Dateien", "geladen.txt"])).unwrap();
    assert!(g.placeholder.is_none());
    assert!(t.fs.get(&t.path(&["Meine Dateien"])).unwrap().placeholder.is_none());
    assert!(t.e.state.areas.is_empty());
}

#[test]
fn area_label_change_renames_folder() {
    let mut t = setup();
    t.d.add_file(t.mine, "a.txt", b"a");
    t.e.sync().unwrap();
    t.d.set_area("mine:1", |a| a.label = "Meine Ablage".into());
    t.e.sync().unwrap();
    assert!(t.fs.get(&t.path(&["Meine Ablage", "a.txt"])).is_some());
    assert!(t.fs.get(&t.path(&["Meine Dateien"])).is_none());
}

#[test]
fn duplicate_area_labels_get_unique_folders() {
    let mut t = setup();
    t.d.add_area("team:1", "Team", Role::Write);
    t.d.add_area("team:2", "Team", Role::Write);
    t.e.sync().unwrap();
    assert!(t.fs.get(&t.path(&["Team"])).is_some());
    assert!(t.fs.get(&t.path(&["Team (2)"])).is_some());
}

#[test]
fn stop_flag_cancels() {
    let mut t = setup();
    t.e.shared.stop.store(true, Ordering::SeqCst);
    assert_eq!(t.e.sync().unwrap_err().code, "cancelled");
}

#[test]
fn empty_files_go_up_only_where_drive_takes_them() {
    let mut t = setup();
    t.e.sync().unwrap();
    // älteres Drive: bleibt lokal, kein Fehler
    t.fs.user_write(&t.path(&["Meine Dateien", "leer.txt"]), b"");
    t.local_change(&["Meine Dateien", "leer.txt"]);
    assert!(t.d.find(t.mine, "leer.txt").is_none());
    // Drive 1.5 emptyFiles: ohne Medium (size 0)
    t.d.set_features(&["emptyFiles", "devices"]);
    t.e.needs_full = true;
    t.e.sync().unwrap();
    let n = t.d.find(t.mine, "leer.txt").expect("hochgeladen");
    assert_eq!((n.size, n.media_id.clone()), (Some(0), None));
    assert!(t.ph(&["Meine Dateien", "leer.txt"]).in_sync);
    // eine Datei wird geleert → neue Fassung mit size 0
    t.fs.user_write(&t.path(&["Meine Dateien", "voll.txt"]), b"inhalt");
    t.local_change(&["Meine Dateien", "voll.txt"]);
    t.fs.user_write(&t.path(&["Meine Dateien", "voll.txt"]), b"");
    t.local_change(&["Meine Dateien", "voll.txt"]);
    let v = t.d.find(t.mine, "voll.txt").unwrap();
    assert_eq!((v.size, v.rev), (Some(0), 2));
    // eine leere Datei vom Server: Platzhalter, sofort vollständig
    let req = CommitRequest {
        media_id: None,
        size: Some(0),
        parent_id: t.mine,
        name: "vom Server.txt".into(),
        base_rev: None,
        mtime: None,
        on_conflict: None,
        entropy: None,
    };
    t.d.commit(&req).unwrap();
    t.e.sync().unwrap();
    let ph = t.ph(&["Meine Dateien", "vom Server.txt"]);
    assert!(ph.in_sync && ph.hydrated);
}

// ───────────── Drive 1.6: Schutz vor Erpressungstrojanern ─────────────

/// Pseudo-Zufallsbytes (hohe Entropie) ohne zusätzliche Abhängigkeit.
fn noise(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn text(i: usize) -> Vec<u8> {
    format!("Zeile {i}: Das ist ein ganz normaler Brief mit Text.\n").repeat(200).into_bytes()
}

/// 25 Briefe lokal angelegt und hochgeladen (Entropie gemerkt).
fn with_letters(features: &[&str]) -> T {
    let mut t = setup();
    t.d.set_features(features);
    t.e.sync().unwrap();
    t.fs.user_mkdir(&t.path(&["Meine Dateien", "Briefe"]));
    for i in 0..25 {
        let path = t.path(&["Meine Dateien", "Briefe", &format!("brief{i}.txt")]);
        t.fs.user_write(&path, &text(i));
        t.e.queue_local(path);
    }
    t.e.queue_local(t.path(&["Meine Dateien", "Briefe"]));
    t.e.process_local().unwrap();
    t
}

#[test]
fn entropy_goes_with_commits_to_guard_drives_and_is_kept() {
    let t = with_letters(&["guard"]);
    let c = t.d.commits();
    assert_eq!(c.len(), 25);
    assert!(c.iter().all(|r| r.entropy.is_some_and(|e| e > 0.0 && e < 5.0)));
    let briefe = t.d.find(t.mine, "Briefe").unwrap();
    let n = t.d.find(briefe.id, "brief0.txt").unwrap();
    assert!(t.e.state.get(n.id).unwrap().ent.is_some_and(|m| m < 5000));
    // ein älteres Drive bekommt keine Entropie
    let t2 = with_letters(&[]);
    assert!(t2.d.commits().iter().all(|r| r.entropy.is_none()));
}

#[test]
fn many_files_turned_into_noise_wait_for_an_answer() {
    let mut t = with_letters(&[]);
    let before = t.d.commits().len();
    for i in 0..6 {
        let path = t.path(&["Meine Dateien", "Briefe", &format!("brief{i}.txt")]);
        t.fs.user_write(&path, &noise(i as u64 + 1, 70_000));
        t.e.queue_local(path);
    }
    t.e.process_local().unwrap();
    let s = t.e.shared.suspect.read().unwrap().clone().expect("angeschlagen");
    assert_eq!((s.count, s.why.as_str(), s.sample.len()), (6, "entropy", 5));
    assert_eq!(t.d.commits().len(), before);
    assert!(t.e.pending() >= 6);
    assert!(t.e.errors().iter().any(|e| e.code == "suspect"));
    // nichts geht hoch, solange die Antwort fehlt
    t.e.process_local().unwrap();
    assert_eq!(t.d.commits().len(), before);
    // „Hochladen“
    t.e.decide_suspect(true);
    t.e.process_local().unwrap();
    assert_eq!(t.d.commits().len(), before + 6);
    assert!(t.e.shared.suspect.read().unwrap().is_none());
}

#[test]
fn few_changes_and_compressed_types_go_up() {
    let mut t = with_letters(&[]);
    let before = t.d.commits().len();
    for i in 0..3 {
        let path = t.path(&["Meine Dateien", "Briefe", &format!("brief{i}.txt")]);
        t.fs.user_write(&path, &noise(i as u64 + 9, 70_000));
        t.e.queue_local(path);
    }
    t.e.process_local().unwrap();
    assert_eq!(t.d.commits().len(), before + 3);
    // Fotos (ohne bekannte Entropie) dürfen hoch-entropisch sein
    t.fs.user_mkdir(&t.path(&["Meine Dateien", "Fotos"]));
    for i in 0..25 {
        let path = t.path(&["Meine Dateien", "Fotos", &format!("f{i}.jpg")]);
        t.fs.user_write(&path, &noise(100 + i as u64, 70_000));
        t.e.queue_local(path);
    }
    t.e.queue_local(t.path(&["Meine Dateien", "Fotos"]));
    t.e.process_local().unwrap();
    assert!(t.e.shared.suspect.read().unwrap().is_none());
    assert_eq!(t.d.commits().len(), before + 28);
}

#[test]
fn renamed_to_a_ransomware_extension_waits() {
    let mut t = with_letters(&[]);
    let briefe = t.d.find(t.mine, "Briefe").unwrap();
    for i in 0..6 {
        let from = t.path(&["Meine Dateien", "Briefe", &format!("brief{i}.txt")]);
        let to = t.path(&["Meine Dateien", "Briefe", &format!("brief{i}.txt.locked")]);
        t.fs.user_rename(&from, &to);
        t.e.queue_local(to);
    }
    t.e.process_local().unwrap();
    let s = t.e.shared.suspect.read().unwrap().clone().expect("angeschlagen");
    assert_eq!(s.why, "extension");
    // nichts umbenannt auf dem Server
    assert!(t.d.find(briefe.id, "brief0.txt").is_some());
    assert!(t.d.find(briefe.id, "brief0.txt.locked").is_none());
}

#[test]
fn a_stopped_device_writes_nothing_until_released() {
    let mut t = with_letters(&["guard"]);
    let before = t.d.commits().len();
    t.d.set_locked(true);
    let path = t.path(&["Meine Dateien", "Briefe", "brief1.txt"]);
    t.fs.user_write(&path, b"neu");
    t.e.queue_local(path.clone());
    let e = t.e.process_local().unwrap_err();
    assert_eq!((e.code.as_str(), e.status), ("device_locked", Some(423)));
    assert!(t.e.shared.locked.load(Ordering::Relaxed));
    assert_eq!(t.e.pending(), 1, "bleibt vorgemerkt");
    // weitere Durchläufe versuchen nichts
    t.d.clear_calls();
    assert_eq!(t.e.process_local().unwrap_err().code, "device_locked");
    assert!(t.d.calls().is_empty());
    // me.guard meldet die Sperre auch beim Vollabgleich
    t.e.shared.locked.store(false, Ordering::Relaxed);
    t.e.needs_full = true;
    assert_eq!(t.e.sync().unwrap_err().code, "device_locked");
    // freigegeben: es geht weiter
    t.d.set_locked(false);
    t.e.needs_full = true;
    t.e.sync().unwrap();
    assert!(!t.e.shared.locked.load(Ordering::Relaxed));
    assert!(t.d.commits().len() > before);
}

#[test]
fn after_undo_drive_versions_come_back_and_local_ones_are_held() {
    let mut t = with_letters(&["guard"]);
    let briefe = t.d.find(t.mine, "Briefe").unwrap();
    let b0 = t.d.find(briefe.id, "brief0.txt").unwrap();
    // „die Schadsoftware“: brief0 verschlüsselt und hochgeladen, brief1 nur lokal verschlüsselt, eine neue Datei
    let p0 = t.path(&["Meine Dateien", "Briefe", "brief0.txt"]);
    t.fs.user_write(&p0, &noise(1, 5000));
    t.e.queue_local(p0.clone());
    t.e.process_local().unwrap();
    assert_eq!(t.d.file_data(b0.id).unwrap(), noise(1, 5000));
    let p1 = t.path(&["Meine Dateien", "Briefe", "brief1.txt"]);
    t.fs.user_write(&p1, &noise(2, 5000));
    let pn = t.path(&["Meine Dateien", "Briefe", "LIESMICH.txt"]);
    t.fs.user_write(&pn, b"Zahle 1 BTC");
    // Drive macht rückgängig: brief0 bekommt seine alte Fassung
    t.d.modify(b0.id, &text(0));
    t.e.after_undo();
    t.e.sync().unwrap();
    let before = t.d.commits().len();
    // die Drive-Fassungen liegen am Namen
    let ph0 = t.ph(&["Meine Dateien", "Briefe", "brief0.txt"]);
    assert_eq!(ph0.identity.as_ref().unwrap().node, b0.id);
    let ph1 = t.ph(&["Meine Dateien", "Briefe", "brief1.txt"]);
    assert!(ph1.in_sync);
    // brief0 war schon hochgeladen (die verschlüsselte Fassung bleibt in Drives Versionen);
    // brief1 war nur lokal geändert: daneben als Konfliktkopie, zurückgehalten – wie die neue Datei
    let copies: Vec<String> = t.fs.paths().into_iter().filter(|p| p.contains("konflikt")).collect();
    assert_eq!(copies.len(), 1, "{copies:?}");
    assert!(copies[0].contains("brief1"));
    assert_eq!(t.fs.data(&PathBuf::from(&copies[0])).unwrap(), noise(2, 5000));
    assert_eq!(t.e.shared.held_files.load(Ordering::Relaxed), 2);
    t.e.queue_local(PathBuf::from(&copies[0]));
    t.e.queue_local(pn.clone());
    t.e.process_local().unwrap();
    assert_eq!(t.d.commits().len(), before, "nichts Zurückgehaltenes geht hoch");
    assert!(t.d.find(briefe.id, "LIESMICH.txt").is_none());
    // geändert: dann wie jede neue Datei
    t.fs.user_write(&pn, b"meine echte Notiz");
    t.e.queue_local(pn);
    t.e.process_local().unwrap();
    assert!(t.d.find(briefe.id, "LIESMICH.txt").is_some());
    assert_eq!(t.e.shared.held_files.load(Ordering::Relaxed), 1);
}

#[test]
fn changes_bit_by_bit_count_together() {
    let mut t = with_letters(&[]);
    let before = t.d.commits().len();
    for round in 0..2 {
        for i in 0..3 {
            let n = round * 3 + i;
            let path = t.path(&["Meine Dateien", "Briefe", &format!("brief{n}.txt")]);
            t.fs.user_write(&path, &noise(50 + n as u64, 70_000));
            t.e.queue_local(path);
        }
        t.e.process_local().unwrap();
    }
    // die ersten drei gingen hoch, dann schlägt die Prüfung an (6 von 25)
    assert_eq!(t.d.commits().len(), before + 3);
    assert_eq!(t.e.shared.suspect.read().unwrap().as_ref().map(|s| s.count), Some(6));
}

#[test]
fn vault_folders_never_come_down_and_nothing_goes_into_them() {
    let mut t = setup();
    let tresor = t.d.add_dir(t.mine, "Tresor");
    t.d.add_file(tresor.id, "geheim.pdf", b"chiffre");
    t.d.make_vault(tresor.id);
    let opaque = t.d.get(tresor.id).unwrap().name;
    t.d.add_file(t.mine, "offen.txt", b"x");
    t.e.sync().unwrap();
    assert!(t.fs.get(&t.path(&["Meine Dateien", "offen.txt"])).is_some());
    assert!(t.fs.get(&t.path(&["Meine Dateien", &opaque])).is_none(), "kein Platzhalter für den Tresor");
    assert!(t.fs.get(&t.path(&["Meine Dateien", "Tresor"])).is_none());
    // eine Änderung im Tresor (anderes Gerät) kommt nicht an
    let neu = t.d.add_file(tresor.id, "neu.bin", b"chiffre2");
    t.d.make_vault(neu.id);
    t.e.sync().unwrap();
    assert!(t.fs.get(&t.path(&["Meine Dateien", &opaque])).is_none());
    // ein lokaler Ordner mit dem opaken Namen wird nie in den Tresor geladen
    t.fs.user_mkdir(&t.path(&["Meine Dateien", &opaque]));
    t.fs.user_write(&t.path(&["Meine Dateien", &opaque, "a.txt"]), b"klartext");
    t.local_change(&["Meine Dateien", &opaque]);
    let kids = t.d.live_children(tresor.id);
    assert!(kids.iter().all(|n| n.encrypted), "nichts Unverschlüsseltes im Tresor");
    assert!(!kids.iter().any(|n| n.name == "a.txt"));
}

/// Dasselbe Gerät nach einem Neustart, an diesem Server.
fn again(t: &T, d: &Arc<FakeDrive>) -> Engine {
    let st: State = State::load_from(&serde_json::to_vec(&t.e.state.for_disk()).unwrap());
    let mut e = Engine::new(EngineConfig { root: root(), device_name: "PC-Max".into() }, d.clone(), t.fs.clone(), st, Arc::new(Shared::default()));
    e.set_clock(|| chrono::Local.with_ymd_and_hms(2026, 10, 27, 14, 5, 0).unwrap());
    e
}

fn writes(d: &FakeDrive) -> usize {
    d.calls().iter().filter(|c| ["upload", "commit", "trash", "mkdir", "update"].contains(&c.as_str())).count()
}

#[test]
fn a_server_that_knows_nothing_of_it_changes_nothing_here() {
    let mut t = setup();
    for i in 0..30 {
        t.d.add_file(t.mine, &format!("Bild {i}.jpg"), format!("bild{i}").as_bytes());
    }
    t.e.sync().unwrap();
    for i in 0..3 {
        t.fs.hydrate(&t.path(&["Meine Dateien", &format!("Bild {i}.jpg")])).unwrap();
    }
    t.fs.user_write(&t.path(&["Meine Dateien", "Neu.txt"]), b"noch nicht oben");
    let before = t.fs.paths();
    // leer; gleiche Nummern für andere Dateien; eine andere Nummer für „Meine Dateien“
    for kind in 0..3 {
        let d = Arc::new(FakeDrive::new());
        d.set_up_later();
        if kind == 2 {
            d.add_area("family:1", "Familie", Role::Write);
        }
        let mine = d.add_area("mine:1", "Meine Dateien", Role::Manage);
        if kind == 1 {
            for i in 0..50 {
                d.add_file(mine, &format!("Anderes {i}.txt"), b"anders");
            }
        }
        d.clear_calls();
        let mut e = again(&t, &d);
        for _ in 0..2 {
            assert_eq!(e.sync().unwrap_err().code, "server_reset", "{kind}");
            e.queue_local(t.path(&["Meine Dateien", "Neu.txt"]));
            assert_eq!(e.process_local().unwrap_err().code, "server_reset", "{kind}");
        }
        assert_eq!((t.fs.paths(), writes(&d)), (before.clone(), 0), "{kind}");
    }
    // der richtige Server ist wieder da: weiter wie vorher
    let mut e = again(&t, &t.d.clone());
    e.sync().unwrap();
    assert!(t.d.find(t.mine, "Neu.txt").is_some());
    assert!(before.iter().all(|p| t.fs.paths().contains(p)));
}

#[test]
fn many_deletes_of_the_person_elsewhere_still_arrive() {
    let mut t = setup();
    let dir = t.d.add_dir(t.mine, "Alt");
    for i in 0..30 {
        t.d.add_file(dir.id, &format!("Bild {i}.jpg"), b"jpg");
    }
    t.d.add_file(t.mine, "Bleibt.txt", b"da");
    t.e.sync().unwrap();
    t.fs.hydrate(&t.path(&["Meine Dateien", "Alt", "Bild 1.jpg"])).unwrap();
    // dieser PC ist aus, auf einem anderen wird der Ordner gelöscht
    t.d.delete(dir.id);
    let mut e = again(&t, &t.d.clone());
    e.sync().unwrap();
    assert!(t.fs.get(&t.path(&["Meine Dateien", "Alt"])).is_none());
    assert!(t.fs.get(&t.path(&["Meine Dateien", "Bleibt.txt"])).is_some());
    // … und während er läuft
    for i in 0..30 {
        t.d.add_file(t.mine, &format!("Neu {i}.jpg"), b"jpg");
    }
    e.sync().unwrap();
    for i in 0..30 {
        t.d.delete(t.d.find(t.mine, &format!("Neu {i}.jpg")).unwrap().id);
    }
    e.sync().unwrap();
    assert_eq!(t.fs.list(&t.path(&["Meine Dateien"])).unwrap().len(), 1);
}

#[test]
fn a_server_with_an_older_state_loses_nothing_here() {
    let mut t = setup();
    for i in 0..10 {
        t.d.add_file(t.mine, &format!("Alt {i}.txt"), b"alt");
    }
    let dir = t.d.add_dir(t.mine, "Ordner");
    let mut later = vec![dir.id];
    for (name, parent) in [("Geladen.txt", t.mine), ("Online.txt", t.mine), ("Tief.txt", dir.id)] {
        later.push(t.d.add_file(parent, name, name.as_bytes()).id);
    }
    t.e.sync().unwrap();
    let (loaded, deep) = (t.path(&["Meine Dateien", "Geladen.txt"]), t.path(&["Meine Dateien", "Ordner", "Tief.txt"]));
    t.fs.hydrate(&loaded).unwrap();
    t.fs.hydrate(&deep).unwrap();
    for id in later {
        t.d.never_was(id);
    }
    t.d.clear_calls();
    let mut e = again(&t, &t.d.clone());
    e.sync().unwrap();
    e.sync().unwrap();
    assert_eq!(t.fs.data(&loaded).unwrap(), b"Geladen.txt");
    assert_eq!(t.fs.data(&deep).unwrap(), b"Tief.txt");
    assert!(t.fs.get(&t.path(&["Meine Dateien", "Online.txt"])).is_none(), "nur der Platzhalter");
    assert!(!t.d.calls().iter().any(|c| c == "upload" || c == "commit"), "zurückgehalten");
    assert_eq!(e.shared.held_files.load(Ordering::Relaxed), 2);
    // von da an zählt, was der Server meldet
    t.d.add_file(t.mine, "Danach.txt", b"neu");
    e.sync().unwrap();
    assert!(t.fs.get(&t.path(&["Meine Dateien", "Danach.txt"])).is_some());
}

fn family(t: &T) -> u64 {
    t.d.add_area("family:1", "Familie", Role::Write)
}

fn newer(areas: &[(&str, &str)]) -> Arc<FakeDrive> {
    let d = Arc::new(FakeDrive::new());
    d.set_up_later();
    for (id, label) in areas {
        d.add_area(id, label, Role::Manage);
    }
    d
}

fn here(t: &T, data: &[u8]) -> usize {
    t.fs.contents().iter().filter(|c| c.as_slice() == data).count()
}

#[test]
fn an_area_with_content_is_missing_and_nothing_else_is_known() {
    let mut t = setup();
    let f = family(&t);
    for i in 0..30 {
        t.d.add_file(f, &format!("F{i}.jpg"), b"familie");
    }
    t.e.sync().unwrap();
    for i in 0..3 {
        t.fs.hydrate(&t.path(&["Familie", &format!("F{i}.jpg")])).unwrap();
    }
    let before = t.fs.paths();
    assert_eq!(again(&t, &newer(&[("mine:1", "Meine Dateien")])).sync().unwrap_err().code, "server_reset");
    assert_eq!(t.fs.paths(), before);
    // wer nur die Familie verlässt, behält hier, was geladen ist
    t.d.add_file(t.mine, "Meins.txt", b"meins");
    t.e.sync().unwrap();
    t.d.remove_area("family:1");
    t.e.sync().unwrap();
    assert_eq!((here(&t, b"familie"), t.fs.list(&t.path(&["Familie"])).unwrap().len()), (3, 3));
}

#[test]
fn nothing_goes_up_before_the_first_full_sync() {
    let mut t = setup();
    for i in 0..5 {
        t.d.add_file(t.mine, &format!("M{i}.txt"), b"m");
    }
    t.e.sync().unwrap();
    let d = newer(&[("mine:1", "Meine Dateien")]);
    let m = d.live_children(0).first().map_or(1, |n| n.id);
    for i in 0..5 {
        d.add_file(m, &format!("Anders{i}.txt"), b"anders");
    }
    let mut e = again(&t, &d);
    d.fail_next("me", ApiError::network("weg"));
    assert!(e.sync().unwrap_err().offline());
    let new = t.path(&["Meine Dateien", "Neu.txt"]);
    t.fs.user_write(&new, b"neu");
    e.queue_local(new);
    t.fs.user_delete(&t.path(&["Meine Dateien", "M1.txt"]));
    e.note_deleted(3, t.path(&["Meine Dateien", "M1.txt"]));
    d.clear_calls();
    assert!(e.process_local().unwrap_err().offline());
    assert_eq!(e.sync().unwrap_err().code, "server_reset");
    assert_eq!((writes(&d), d.live_children(m).len()), (0, 5));
}

#[test]
fn an_older_backup_and_numbers_given_again() {
    for running in [false, true] {
        for later in [false, true] {
            let mut t = setup();
            for i in 0..10 {
                t.d.add_file(t.mine, &format!("Alt{i}.txt"), b"alt");
            }
            let b = t.d.backup();
            let x = t.d.add_file(t.mine, "Wichtig.txt", b"wichtig");
            t.e.sync().unwrap();
            t.fs.hydrate(&t.path(&["Meine Dateien", "Wichtig.txt"])).unwrap();
            t.d.restore(b);
            let y = t.d.add_file(t.mine, "Anderes.txt", b"anderes");
            assert_eq!(x.id, y.id);
            for i in 0..5 {
                t.d.add_file(t.mine, &format!("Neu{i}.txt"), b"neu");
            }
            let mut e = if running { t.e } else { again(&t, &t.d.clone()) };
            if later {
                e.sync().unwrap();
            }
            t.d.delete(y.id);
            e.sync().unwrap();
            e.sync().unwrap();
            let all = t.fs.contents();
            assert_eq!(all.iter().filter(|c| *c == b"wichtig").count(), 1, "läuft {running}, später {later}");
            assert!(t.d.find(t.mine, "Alt3.txt").is_some());
        }
    }
}

/// Sicherung von vor drei Tagen, seitdem Neues, Geändertes und Gelöschtes; der Server sagt es selbst (`reset`).
#[test]
fn drive_says_that_it_is_on_an_older_state() {
    for running in [false, true] {
        let mut t = setup();
        for i in 0..10 {
            t.d.add_file(t.mine, &format!("Alt{i}.txt"), b"alt");
        }
        let f = t.d.add_file(t.mine, "Brief.txt", b"fassung 1");
        let gone = t.d.add_file(t.mine, "Weg.txt", b"weg");
        t.e.sync().unwrap();
        let b = t.d.backup();
        t.d.add_file(t.mine, "Neu.txt", b"neu");
        t.d.modify(f.id, b"fassung 2");
        t.d.delete(gone.id);
        t.e.sync().unwrap();
        for n in ["Neu.txt", "Brief.txt"] {
            t.fs.hydrate(&t.path(&["Meine Dateien", n])).unwrap();
        }
        t.d.put_back(b);
        t.d.add_file(t.mine, "Danach.txt", b"danach");
        t.d.clear_calls();
        // ohne den gemerkten Eintrag zeigt es nur die Meldung des Servers
        t.e.state.marks.clear();
        let paths: Vec<_> = ["Weg.txt", "Danach.txt", "Alt3.txt"].iter().map(|n| t.path(&["Meine Dateien", n])).collect();
        let mut e = if running { t.e } else { again(&t, &t.d.clone()) };
        e.sync().unwrap();
        e.sync().unwrap();
        let all = t.fs.contents();
        for data in [&b"neu"[..], b"fassung 2"] {
            assert_eq!(all.iter().filter(|c| c.as_slice() == data).count(), 1, "läuft {running}");
        }
        for p in paths {
            assert!(t.fs.get(&p).is_some(), "{}", p.display());
        }
        assert!(!t.d.calls().iter().any(|c| c == "trash"));
        assert_eq!(e.state.cursor, t.d.latest());
    }
}

#[test]
fn a_backup_with_an_older_version_does_not_replace_the_newer_one_here() {
    let mut t = setup();
    for i in 0..10 {
        t.d.add_file(t.mine, &format!("Alt{i}.txt"), b"alt");
    }
    let f = t.d.add_file(t.mine, "Brief.txt", b"fassung 1");
    let b = t.d.backup();
    t.d.modify(f.id, b"fassung 2");
    t.e.sync().unwrap();
    t.fs.hydrate(&t.path(&["Meine Dateien", "Brief.txt"])).unwrap();
    t.d.restore(b);
    t.e.sync().unwrap();
    assert_eq!(here(&t, b"fassung 2"), 1);
    // eine neuere Fassung ersetzt sie wie immer
    let g = t.d.find(t.mine, "Alt1.txt").unwrap();
    t.fs.hydrate(&t.path(&["Meine Dateien", "Alt1.txt"])).unwrap();
    t.d.modify(g.id, b"neuer");
    t.e.sync().unwrap();
    assert_eq!(t.fs.list(&t.path(&["Meine Dateien"])).unwrap().len(), 12);
}

#[test]
fn a_folder_that_cannot_be_read_is_not_empty() {
    for (times, known) in [(1, true), (1, false), (2, false)] {
        let mut t = setup();
        for i in 0..60 {
            t.d.add_file(t.mine, &format!("M{i}.txt"), b"m");
        }
        let d = t.d.add_dir(t.mine, "Urlaub");
        let files: Vec<u64> = (0..5).map(|i| t.d.add_file(d.id, &format!("B{i}.jpg"), b"bild").id).collect();
        t.e.sync().unwrap();
        let dir = t.path(&["Meine Dateien", "Urlaub"]);
        for i in 0..5 {
            t.fs.hydrate(&dir.join(format!("B{i}.jpg"))).unwrap();
        }
        if !known {
            files.into_iter().chain([d.id]).for_each(|id| t.d.never_was(id));
        }
        t.fs.unreadable(&dir, times);
        let mut e = again(&t, &t.d.clone());
        for _ in 0..3 {
            let _ = e.sync();
        }
        assert_eq!(here(&t, b"bild"), 5, "{times} {known}");
        assert!(!known || t.d.live_children(d.id).len() == 5);
    }
}

#[test]
fn without_its_state_only_the_content_proves_a_file() {
    let mut t = setup();
    for i in 0..10 {
        t.d.add_file(t.mine, &format!("Meins{i}.txt"), b"meins");
    }
    t.e.sync().unwrap();
    for i in 0..3 {
        t.fs.hydrate(&t.path(&["Meine Dateien", &format!("Meins{i}.txt")])).unwrap();
    }
    for d in [newer(&[("mine:1", "Meine Dateien")]), t.d.clone()] {
        let same = Arc::ptr_eq(&d, &t.d);
        if !same {
            for i in 0..20 {
                d.add_file(1, &format!("Anderes{i}.txt"), b"anders");
            }
        }
        let mut e =
            Engine::new(EngineConfig { root: root(), device_name: "PC".into() }, d.clone(), t.fs.clone(), State::new("acc"), Arc::new(Shared::default()));
        e.sync().unwrap();
        assert!(here(&t, b"meins") >= 3, "{same}");
        assert_eq!(d.live_children(1).len(), if same { 10 } else { 20 });
    }
}

/// Zufällige Abläufe an einem neu aufgesetzten Server, an einem auf älterem Stand und an demselben: Was hier geladen oder neu
/// ist, liegt danach noch hier oder auf dem Server, außer jemand hat genau diese Datei dort gelöscht.
#[test]
fn random_histories_lose_nothing() {
    let mut x = 0x1234_5678_9abc_def1u64;
    let mut r = move |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    let (mut stood, mut went, mut lost) = ([0; 3], [0; 3], Vec::new());
    for run in 0..3000 {
        let mut t = setup();
        let mut dirs = vec![(t.mine, t.path(&["Meine Dateien"]))];
        if r(2) == 0 {
            dirs.push((family(&t), t.path(&["Familie"])));
        }
        let mut files: Vec<(u64, PathBuf, Vec<u8>)> = Vec::new();
        let (first, mut backup) = (r(25), None);
        for i in 0..first + r(15) {
            if i == first {
                backup = Some(t.d.backup());
            }
            let (pid, pp) = dirs[r(dirs.len())].clone();
            if r(5) == 0 {
                dirs.push((t.d.add_dir(pid, &format!("d{i}")).id, pp.join(format!("d{i}"))));
            } else if !files.is_empty() && r(6) == 0 {
                let f = r(files.len());
                files[f].2 = format!("inhalt {run} {i}").into_bytes();
                t.d.modify(files[f].0, &files[f].2);
            } else {
                let data = format!("inhalt {run} {i}").into_bytes();
                files.push((t.d.add_file(pid, &format!("f{i}.txt"), &data).id, pp.join(format!("f{i}.txt")), data));
            }
        }
        t.e.sync().unwrap();
        let mut worth = Vec::new();
        for (id, path, data) in &files {
            if r(3) == 0 {
                t.fs.hydrate(path).unwrap();
                if r(3) == 0 {
                    t.fs.user_pin(path, Pin::Pinned);
                }
                worth.push((Some(*id), data.clone()));
            }
        }
        for i in 0..r(3) {
            let data = format!("neu {run} {i}").into_bytes();
            t.fs.user_write(&dirs[r(dirs.len())].1.join(format!("neu{i}.txt")), &data);
            worth.push((None, data));
        }
        let kind = r(3);
        let mut meant = HashSet::new();
        let d = match kind {
            0 => {
                let d = newer(&[("mine:1", "Meine Dateien")]);
                if r(2) == 0 {
                    d.add_area("family:1", "Familie", Role::Write);
                }
                for i in 0..r(30) {
                    d.add_file(1, &format!("f{i}.txt"), b"fremd");
                }
                d
            }
            1 => {
                if let Some(b) = backup {
                    t.d.restore(b);
                }
                for i in 0..r(12) {
                    let n = t.d.add_file(t.mine, &format!("z{i}.txt"), b"z");
                    if r(2) == 0 {
                        t.d.delete(n.id);
                    }
                }
                t.d.clone()
            }
            _ => {
                for (id, _, _) in &files {
                    if r(4) == 0 {
                        t.d.delete(*id);
                        meant.insert(*id);
                    }
                }
                t.d.clone()
            }
        };
        d.clear_calls();
        // neu gestartet, oder das Programm lief die ganze Zeit
        let fs = t.fs.clone();
        let mut e = if r(2) == 0 {
            again(&t, &d)
        } else if Arc::ptr_eq(&d, &t.d) {
            t.e
        } else {
            again(&t, &d)
        };
        let mut ok = true;
        for round in 0..3 {
            if let Err(x) = e.sync() {
                assert_eq!(x.code, "server_reset");
                ok = false;
            }
            if kind == 1 && round == 0 && ok && r(2) == 0 {
                let n = d.add_file(1, "danach.txt", b"danach");
                d.delete(n.id);
            }
        }
        assert!(ok || d.calls().iter().filter(|c| ["upload", "trash", "update"].contains(&c.as_str())).count() == 0, "{run} {kind} {:?}", d.calls());
        (if ok { &mut went } else { &mut stood })[kind] += 1;
        let all = fs.contents();
        for (id, data) in worth {
            if !id.is_some_and(|i| meant.contains(&i)) && !d.holds(&data) && !all.contains(&data) {
                lost.push((kind, run, String::from_utf8(data).unwrap()));
            }
        }
    }
    println!("weiter {went:?}, still {stood:?}");
    assert!(lost.is_empty(), "{} verloren: {:?}", lost.len(), &lost[..lost.len().min(5)]);
    assert!(went[1] > 300 && went[2] > 300 && stood[0] > 300 && stood[2] == 0, "{went:?} {stood:?}");
}

// ───────────────── gelöscht, während es ankommt; nicht angelegt ─────────────────

/// Der Ordner „Fotos“ wird gelöscht, während sein Platzhalter `at` gerade angelegt werden soll.
fn delete_while_arriving(t: &mut T, fotos: u64, at: &str) {
    let (fs, top, at) = (t.fs.clone(), t.path(&["Meine Dateien", "Fotos"]), at.to_string());
    let gone = top.clone();
    let mut once = false;
    t.fs.set_on_create(move |p| {
        if !once && p.ends_with(&at) {
            once = true;
            fs.user_delete(&gone);
        }
        Ok(())
    });
    t.e.sync().unwrap();
    assert!(t.fs.get(&top).is_none(), "gelöscht");
    t.e.note_deleted(fotos, top);
    t.e.process_local().unwrap();
}

#[test]
fn a_folder_deleted_while_it_arrives_is_asked_about() {
    let mut t = setup();
    t.e.sync().unwrap();
    let fotos = t.d.add_dir(t.mine, "Fotos");
    for i in 0..15 {
        t.d.add_file(fotos.id, &format!("Bild {i}.jpg"), b"jpg");
    }
    delete_while_arriving(&mut t, fotos.id, "Bild 2.jpg");
    assert!(!t.d.get(fotos.id).unwrap().deleted, "nichts an den Server gegeben");
    assert_eq!(t.e.shared.held.read().unwrap().as_ref().expect("Nachfrage").files, 15);
    t.e.decide_deletes(false, None).unwrap();
    for i in 0..15 {
        assert!(t.fs.get(&t.path(&["Meine Dateien", "Fotos", &format!("Bild {i}.jpg")])).is_some(), "Bild {i}");
    }
    assert_eq!(t.d.live_children(fotos.id).len(), 15);
}

#[test]
fn a_tree_deleted_while_it_arrives_is_asked_about_in_full() {
    let mut t = setup();
    t.e.sync().unwrap();
    let fotos = t.d.add_dir(t.mine, "Fotos");
    let mut subs = Vec::new();
    for s in 0..4 {
        let d = t.d.add_dir(fotos.id, &format!("Jahr {s}"));
        for i in 0..10 {
            t.d.add_file(d.id, &format!("Bild {i}.jpg"), b"jpg");
        }
        subs.push(d.id);
    }
    delete_while_arriving(&mut t, fotos.id, "Jahr 1");
    assert!(!t.d.get(fotos.id).unwrap().deleted, "nichts an den Server gegeben");
    assert_eq!(t.e.shared.held.read().unwrap().as_ref().expect("Nachfrage").files, 40);
    t.e.decide_deletes(false, None).unwrap();
    for s in 0..4 {
        for i in 0..10 {
            assert!(t.fs.get(&t.path(&["Meine Dateien", "Fotos", &format!("Jahr {s}"), &format!("Bild {i}.jpg")])).is_some(), "Jahr {s} Bild {i}");
        }
    }
}

#[test]
fn what_could_not_be_put_here_was_not_deleted_by_anyone() {
    for (name, later) in [("Fotos", false), ("Fotos", true), ("Bild 3.jpg", false), ("Bild 3.jpg", true)] {
        let mut t = setup();
        if later {
            t.e.sync().unwrap();
        }
        let fotos = t.d.add_dir(t.mine, "Fotos");
        for i in 0..5 {
            t.d.add_file(fotos.id, &format!("Bild {i}.jpg"), b"jpg");
        }
        let (n, mut left) = (name.to_string(), 2);
        t.fs.set_on_create(move |p| {
            if left > 0 && p.ends_with(&n) {
                left -= 1;
                return Err(io::Error::other("gerade nicht"));
            }
            Ok(())
        });
        let _ = t.e.sync();
        for _ in 0..3 {
            t.e.needs_full = true;
            t.e.sync().unwrap();
        }
        assert!(!t.d.calls().iter().any(|c| c == "trash"), "{name} {later}: {:?}", t.d.calls());
        assert!(t.e.shared.held.read().unwrap().is_none(), "{name} {later}");
        assert_eq!(t.d.live_children(fotos.id).len(), 5, "{name} {later}");
        for i in 0..5 {
            assert!(t.fs.get(&t.path(&["Meine Dateien", "Fotos", &format!("Bild {i}.jpg")])).is_some(), "{name} {later}: Bild {i}");
        }
    }
}

#[test]
fn a_deleted_folder_the_server_changes_is_never_half() {
    let mut t = setup();
    let fotos = t.d.add_dir(t.mine, "Fotos");
    for i in 0..5 {
        t.d.add_file(fotos.id, &format!("Bild {i}.jpg"), b"jpg");
    }
    t.e.sync().unwrap();
    // hier gelöscht, und bevor das gemeldet ist, benennt ihn jemand auf dem Server um
    t.fs.user_delete(&t.path(&["Meine Dateien", "Fotos"]));
    t.d.update_node(fotos.id, Some("Bilder"), None).unwrap();
    t.e.sync().unwrap();
    t.e.note_deleted(fotos.id, t.path(&["Meine Dateien", "Fotos"]));
    let _ = t.e.process_local();
    t.e.needs_full = true;
    t.e.sync().unwrap();
    let there = t.fs.get(&t.path(&["Meine Dateien", "Bilder"])).is_some();
    assert_eq!(there, !t.d.get(fotos.id).unwrap().deleted, "hier und dort dasselbe");
    if there {
        assert_eq!(t.d.live_children(fotos.id).len(), 5);
        assert!(t.fs.get(&t.path(&["Meine Dateien", "Bilder", "Bild 3.jpg"])).is_some());
    }
}

/// Was der Server ändert, während das Programm aus ist, ist keine Löschung von hier.
#[test]
fn a_folder_the_server_renamed_or_moved_meanwhile_keeps_its_files() {
    for moved in [false, true] {
        let mut t = setup();
        let fotos = t.d.add_dir(t.mine, "Fotos");
        let ziel = t.d.add_dir(t.mine, "Ziel");
        let sub = t.d.add_dir(fotos.id, "Jahr");
        for i in 0..4 {
            t.d.add_file(fotos.id, &format!("Bild {i}.jpg"), b"jpg");
            t.d.add_file(sub.id, &format!("Alt {i}.jpg"), b"jpg");
        }
        t.e.sync().unwrap();
        t.d.clear_calls();
        if moved {
            t.d.update_node(fotos.id, None, Some(ziel.id)).unwrap();
        } else {
            t.d.update_node(fotos.id, Some("Bilder"), None).unwrap();
        }
        t.e.needs_full = true; // wie nach einem Neustart mit gespeichertem Zustand
        t.e.full_sync().unwrap();
        t.e.process_local().unwrap();
        t.e.sync().unwrap();
        assert!(!t.d.calls().iter().any(|c| c == "trash"), "{moved}: {:?}", t.d.calls());
        assert!(t.e.shared.held.read().unwrap().is_none());
        let at: &[&str] = if moved { &["Meine Dateien", "Ziel", "Fotos"] } else { &["Meine Dateien", "Bilder"] };
        for f in [vec!["Bild 2.jpg"], vec!["Jahr", "Alt 3.jpg"]] {
            assert!(t.fs.get(&t.path(&[at, &f[..]].concat())).is_some(), "{moved} {f:?}");
        }
    }
}

/// Der ganze Bereichsordner fehlt (Ordner verlegt, Laufwerk leer): neu anlegen, nichts löschen – auch bei wenigen Dateien.
#[test]
fn a_missing_area_folder_deletes_nothing() {
    let mut t = setup();
    for i in 0..5 {
        t.d.add_file(t.mine, &format!("Brief {i}.txt"), b"x");
    }
    t.e.sync().unwrap();
    t.d.clear_calls();
    t.fs.user_delete(&t.path(&["Meine Dateien"]));
    t.e.needs_full = true;
    t.e.sync().unwrap();
    assert!(!t.d.calls().iter().any(|c| c == "trash"), "{:?}", t.d.calls());
    assert!(t.fs.get(&t.path(&["Meine Dateien", "Brief 3.txt"])).is_some());
}

/// Umgekehrt: eine echte Löschung bleibt eine, auch nach einem Fehler an derselben Datei.
#[test]
fn a_real_delete_stays_one() {
    for what in ["Fotos", "Brief.txt"] {
        let mut t = setup();
        let fotos = t.d.add_dir(t.mine, "Fotos");
        t.d.add_file(fotos.id, "Bild.jpg", b"jpg");
        let brief = t.d.add_file(t.mine, "Brief.txt", b"x");
        let id = if what == "Fotos" { fotos.id } else { brief.id };
        t.e.sync().unwrap();
        for _ in 0..2 {
            t.e.needs_full = true;
            t.e.sync().unwrap();
        }
        t.fs.user_delete(&t.path(&["Meine Dateien", what]));
        t.e.needs_full = true;
        t.e.sync().unwrap();
        if what == "Fotos" {
            assert!(!t.d.get(id).unwrap().deleted, "ein Ordner mit Inhalt: erst fragen");
            t.e.decide_deletes(true, None).unwrap();
            t.e.process_local().unwrap();
        }
        assert!(t.d.get(id).unwrap().deleted, "{what}");
        t.e.sync().unwrap();
        assert!(t.fs.get(&t.path(&["Meine Dateien", what])).is_none(), "{what} kommt nicht wieder");
    }
}

/// Dateien, deren Name hier nicht geht, liegen trotzdem im Ordner: Die Nachfrage zählt sie mit.
#[test]
fn files_with_names_windows_cannot_have_count_too() {
    let mut t = setup();
    t.e.sync().unwrap();
    let fotos = t.d.add_dir(t.mine, "Fotos");
    for i in 0..12 {
        let n = t.d.add_file(fotos.id, &format!("Bild {i}.jpg"), b"jpg");
        t.d.name_as_is(n.id, &format!("Bild {i}?.jpg"));
    }
    t.e.sync().unwrap();
    t.e.needs_full = true;
    t.e.sync().unwrap();
    assert!(!t.d.calls().iter().any(|c| c == "trash"));
    let p = t.path(&["Meine Dateien", "Fotos"]);
    t.fs.user_delete(&p);
    t.e.note_deleted(fotos.id, p);
    t.e.process_local().unwrap();
    assert!(!t.d.get(fotos.id).unwrap().deleted);
    assert_eq!(t.e.shared.held.read().unwrap().as_ref().expect("Nachfrage").files, 12);
}

/// Hier gesperrt, als der Server sie änderte: Sie ist da, und eine spätere Löschung gilt.
#[test]
fn a_file_that_could_not_be_updated_is_still_here() {
    let mut t = setup();
    let f = t.d.add_file(t.mine, "Brief.txt", b"x");
    t.e.sync().unwrap();
    let p = t.path(&["Meine Dateien", "Brief.txt"]);
    let l = t.fs.stat(&p).unwrap().unwrap();
    let old = t.e.state.get(f.id).cloned();
    t.e.state.set_partial(f.id, true);
    assert!(l.identity().is_some());
    t.e.not_placed(f.id, old.as_ref(), &p);
    t.fs.user_delete(&p);
    t.e.needs_full = true;
    t.e.sync().unwrap();
    assert!(t.d.get(f.id).unwrap().deleted);
}

/// Was sich nie anlegen lässt (zu langer Weg), hält nicht ständig den ganzen Abgleich in Gang.
#[test]
fn what_never_fits_is_tried_soon_once() {
    let mut t = setup();
    t.d.add_file(t.mine, "Lang.txt", b"x");
    t.fs.set_on_create(|p| if p.ends_with("Lang.txt") { Err(io::Error::other("zu lang")) } else { Ok(()) });
    t.e.sync().unwrap();
    assert!(t.e.needs_full_later);
    for _ in 0..3 {
        t.e.needs_full = true;
        t.e.sync().unwrap();
        assert!(!t.e.needs_full_later);
    }
    assert!(!t.d.calls().iter().any(|c| c == "trash"));
}

/// Neu gestartet mit dem, was gespeichert ist.
fn from_disk(t: &T, file: &Path) -> Engine {
    let st = State::load(file, "acc");
    let mut e = Engine::new(EngineConfig { root: root(), device_name: "PC-Max".into() }, t.d.clone(), t.fs.clone(), st, Arc::new(Shared::default()));
    e.set_clock(|| chrono::Local.with_ymd_and_hms(2026, 10, 27, 14, 5, 0).unwrap());
    e
}

/// Bis hierher, dann endet das Programm beim `n`-ten Zugriff → ob es so weit kam.
fn crash_after(t: &mut T, n: usize, f: impl FnOnce(&mut Engine)) -> bool {
    t.fs.after(n, Event::Crash);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut t.e)));
    t.fs.back();
    r.is_err()
}

fn trashed(t: &T) -> usize {
    t.d.calls().iter().filter(|c| *c == "trash").count()
}

/// Der Ordner heißt am Server anders, und das Programm endet beim Nachziehen – an jeder möglichen Stelle.
#[test]
fn ended_while_a_renamed_folder_is_put_in_its_place() {
    for moved in [false, true] {
        for n in 0..200 {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("state.json");
            let mut t = setup();
            let fotos = t.d.add_dir(t.mine, "Fotos");
            let sub = t.d.add_dir(fotos.id, "Jahr");
            let ziel = t.d.add_dir(t.mine, "Ziel");
            for i in 0..3 {
                t.d.add_file(fotos.id, &format!("Bild {i}.jpg"), b"jpg");
                t.d.add_file(sub.id, &format!("Alt {i}.jpg"), b"jpg");
            }
            t.e.sync().unwrap();
            t.e.state.save(&file).unwrap();
            let to = if moved { (None, Some(ziel.id)) } else { (Some("Bilder"), None) };
            t.d.update_node(fotos.id, to.0, to.1).unwrap();
            t.e = from_disk(&t, &file);
            let ended = crash_after(&mut t, n, |e| {
                let _ = e.sync();
            });
            if ended {
                t.e = from_disk(&t, &file);
            }
            for _ in 0..2 {
                t.e.needs_full = true;
                t.e.sync().unwrap();
            }
            assert_eq!(trashed(&t), 0, "{moved} {n}");
            assert!(t.e.shared.held.read().unwrap().is_none(), "{moved} {n}");
            let at: &[&str] = if moved { &["Meine Dateien", "Ziel", "Fotos", "Jahr", "Alt 2.jpg"] } else { &["Meine Dateien", "Bilder", "Jahr", "Alt 2.jpg"] };
            assert!(t.fs.get(&t.path(at)).is_some(), "{moved} {n}");
            if !ended {
                break;
            }
            assert!(n < 199, "nie fertig");
        }
    }
}

/// Zwei Fassungen: Die vom Server kommt an ihren Platz, auch wenn das erst nicht geht oder das Programm dabei endet.
#[test]
fn the_other_version_of_a_conflict_is_not_deleted() {
    for how in ["geändert", "neu", "ersetzt"] {
        for n in 0..60 {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("state.json");
            let mut t = setup();
            t.e.sync().unwrap();
            let f = t.d.add_file(t.mine, "Brief.txt", b"alt");
            let p = t.path(&["Meine Dateien", "Brief.txt"]);
            if how != "neu" {
                t.e.sync().unwrap();
                t.fs.hydrate(&p).unwrap();
            }
            t.e.state.save(&file).unwrap();
            t.e = from_disk(&t, &file);
            if how != "neu" {
                t.e.sync().unwrap();
                t.e.state.save(&file).unwrap();
            }
            if how == "geändert" {
                t.d.modify(f.id, b"vom Server");
            }
            if how == "ersetzt" {
                t.fs.user_delete(&p);
            }
            t.fs.user_write(&p, b"von hier");
            t.e.queue_local(p.clone());
            // n = 0: Das Anlegen geht nicht, sonst endet das Programm beim n-ten Zugriff
            let ended = if n == 0 {
                t.fs.set_on_create(|p| if p.ends_with("Brief.txt") { Err(io::Error::other("gerade nicht")) } else { Ok(()) });
                let _ = t.e.process_local();
                t.fs.set_on_create(|_| Ok(()));
                false
            } else {
                crash_after(&mut t, n - 1, |e| {
                    let _ = e.process_local();
                })
            };
            if ended {
                t.e = from_disk(&t, &file);
            }
            for _ in 0..3 {
                t.e.needs_full = true;
                t.e.sync().unwrap();
            }
            assert_eq!(trashed(&t), 0, "{how} {n}");
            assert!(t.fs.get(&p).is_some(), "{how} {n}");
            let want: &[u8] = if how == "geändert" { b"vom Server" } else { b"alt" };
            assert!(t.d.holds(want) && t.d.holds(b"von hier"), "{how} {n}: beide Fassungen");
            if n > 0 && !ended {
                break;
            }
        }
    }
}

/// Der Ordner (oder der ganze Datenträger) ist mitten im Abgleich weg: Er gilt nicht als leer.
#[test]
fn a_folder_that_goes_away_in_the_middle_is_not_empty() {
    for which in 0..3 {
        for n in 0..120 {
            let mut t = setup();
            let d = t.d.add_dir(t.mine, "Ordner");
            let s = t.d.add_dir(d.id, "Tief");
            for i in 0..3 {
                t.d.add_file(d.id, &format!("f{i}"), b"x");
                t.d.add_file(s.id, &format!("t{i}"), b"x");
            }
            t.e.sync().unwrap();
            let gone = [t.root.clone(), t.path(&["Meine Dateien"]), t.path(&["Meine Dateien", "Ordner", "Tief"])][which].clone();
            t.fs.after(n, Event::Away(gone));
            t.e.needs_full = true;
            let _ = t.e.sync();
            let _ = t.e.sync();
            t.fs.back();
            for _ in 0..2 {
                t.e.needs_full = true;
                t.e.sync().unwrap();
            }
            // der einzelne Ordner fehlte beim Nachsehen wirklich – das ist von einer Löschung nicht zu unterscheiden
            if which < 2 {
                assert_eq!(trashed(&t), 0, "{which} {n}");
                assert!(t.e.shared.held.read().unwrap().is_none(), "{which} {n}");
            } else {
                assert_eq!(t.d.live_children(d.id).iter().filter(|x| !x.is_dir).count(), 3, "{n}");
            }
        }
    }
}

/// „Ärger“ und „ärger“: für den Server zwei Namen, hier einer. Hier bleibt, was schon da war.
#[test]
fn two_names_that_are_one_here() {
    for dir in [false, true] {
        for (first, second) in [("Ärger", "ärger"), ("ärger", "Ärger")] {
            for live in [false, true] {
                let mut t = setup();
                let ab = t.d.add_dir(t.mine, "Ablage");
                let b = if dir { t.d.add_dir(ab.id, "x") } else { t.d.add_file(ab.id, "x", b"zwei") };
                let a = if dir { t.d.add_dir(t.mine, first) } else { t.d.add_file(t.mine, first, b"eins") };
                if dir {
                    for i in 0..5 {
                        t.d.add_file(a.id, &format!("f{i}"), b"x");
                    }
                }
                t.e.sync().unwrap();
                t.d.update_node(b.id, None, Some(t.mine)).unwrap();
                t.d.name_as_is(b.id, second);
                if live {
                    let n = t.d.get(b.id).unwrap();
                    t.e.remote_upsert(&n).unwrap();
                    // und dasselbe mit etwas ganz Neuem
                    let mut n = t.d.add_file(t.mine, "neu", b"drei");
                    t.d.delete(n.id);
                    t.d.clear_calls();
                    n.name = second.into();
                    t.e.remote_upsert(&n).unwrap();
                    assert_eq!(t.fs.get(&t.path(&["Meine Dateien", first])).unwrap().identity().unwrap().node, a.id, "der Platz ist belegt");
                }
                for _ in 0..3 {
                    t.e.needs_full = !live;
                    t.e.sync().unwrap();
                }
                assert_eq!(trashed(&t), 0, "{dir} {first} {live}");
                assert!(t.e.shared.held.read().unwrap().is_none());
                let p = t.path(&["Meine Dateien", first]);
                assert_eq!(t.fs.get(&p).unwrap().identity().unwrap().node, a.id, "{dir} {first} {live}");
                assert!(t.e.errors().iter().any(|e| e.code == "name_unsupported"));
                // gelöscht wird nur, was hier war
                t.fs.user_delete(&p);
                t.e.note_deleted(a.id, p.clone());
                t.e.process_local().unwrap();
                assert!(t.d.get(a.id).unwrap().deleted && !t.d.get(b.id).unwrap().deleted);
                t.e.needs_full = true;
                t.e.sync().unwrap();
                assert_eq!(t.fs.get(&p).unwrap().identity().unwrap().node, b.id, "jetzt ist Platz");
            }
        }
    }
}

/// Was in einem gelöschten Ordner liegt, sagt der Server nicht: danach fragen, und alles andere geht weiter.
#[test]
fn a_folder_that_cannot_be_looked_into_is_asked_about() {
    let mut t = setup();
    let f = t.d.add_dir(t.mine, "Fotos");
    for i in 0..3 {
        t.d.add_file(f.id, &format!("b{i}"), b"x");
    }
    let w = t.d.add_file(t.mine, "Weg.txt", b"w");
    t.e.sync().unwrap();
    t.e.state.set_partial(f.id, true);
    let (p, q) = (t.path(&["Meine Dateien", "Fotos"]), t.path(&["Meine Dateien", "Weg.txt"]));
    t.fs.user_delete(&p);
    t.fs.user_delete(&q);
    t.e.note_deleted(f.id, p);
    t.e.note_deleted(w.id, q);
    t.d.fail_next("children", ApiError::new(Some(403), "forbidden", "nein"));
    t.e.process_local().unwrap();
    assert!(t.d.get(w.id).unwrap().deleted, "die andere Löschung geht weiter");
    assert!(!t.d.get(f.id).unwrap().deleted);
    assert_eq!(t.e.shared.held.read().unwrap().as_ref().expect("Nachfrage").items, 1);
    t.e.decide_deletes(true, None).unwrap();
    t.e.process_local().unwrap();
    assert!(t.d.get(f.id).unwrap().deleted, "bestätigt");
}

/// Zufällige Abläufe: Auf dem Server wird angelegt, umbenannt (auch nur in der Schreibweise), verschoben, geändert; hier geht
/// manches Anlegen schief, Ordner oder Datenträger sind mitten im Abgleich weg, das Programm endet an beliebiger Stelle und
/// startet neu. Hat hier niemand gelöscht, geht nichts in den Papierkorb; was hier gelöscht wurde, schon.
#[test]
fn only_what_was_deleted_here_is_deleted_there() {
    let mut x = 0x0dd0_5eed_cafe_f00du64;
    let mut r = move |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    let tmp = tempfile::tempdir().unwrap();
    let (mut ended, mut away) = (0, 0);
    for run in 0..4000 {
        let file = tmp.path().join(format!("s{run}.json"));
        let mut t = setup();
        t.e = from_disk(&t, &file);
        let (d, fs) = (t.d.clone(), t.fs.clone());
        let mut dirs = vec![t.mine];
        let mut files: Vec<u64> = Vec::new();
        let bad = Arc::new(std::sync::Mutex::new((0u64, run as u64 + 1)));
        let b2 = bad.clone();
        fs.set_on_create(move |_| {
            let mut b = b2.lock().unwrap();
            b.1 = b.1.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            if (b.1 >> 33) % 100 < b.0 {
                Err(io::Error::other("gerade nicht"))
            } else {
                Ok(())
            }
        });
        let under = |id: u64, top: u64| {
            let mut i = Some(id);
            while let Some(n) = i {
                if n == top {
                    return true;
                }
                i = d.get(n).and_then(|n| n.parent_id);
            }
            false
        };
        // liegt hier nicht, weil ein anderer Name hier derselbe ist
        let twin = |id: u64| {
            let mut i = d.get(id);
            while let Some(n) = i {
                let Some(p) = n.parent_id else { return false };
                if d.live_children(p).iter().any(|o| o.id != n.id && names::key(&o.name) == names::key(&n.name)) {
                    return true;
                }
                i = d.get(p);
            }
            false
        };
        let mut gone: Vec<u64> = Vec::new();
        for step in 0..6 {
            bad.lock().unwrap().0 = [0, 0, 20, 50][r(4)];
            for i in 0..r(6) {
                let live: Vec<u64> = dirs.iter().copied().filter(|x| !gone.iter().any(|g| under(*x, *g))).collect();
                let parent = live[r(live.len())];
                match r(7) {
                    0 | 1 => dirs.push(d.add_dir(parent, &format!("d{step}-{i}")).id),
                    2 | 3 => files.push(d.add_file(parent, &format!("f{step}-{i}"), format!("{run} {step} {i}").as_bytes()).id),
                    k => {
                        let all: Vec<u64> = dirs[1..].iter().chain(&files).copied().filter(|x| !gone.iter().any(|g| under(*x, *g))).collect();
                        if all.is_empty() {
                            continue;
                        }
                        let id = all[r(all.len())];
                        if k == 4 {
                            d.update_node(id, Some(&format!("n{step}-{i}")), None).unwrap();
                        } else if k == 5 {
                            let p = d.get(id).unwrap().parent_id.unwrap();
                            let name = ["Ärger", "ärger", "ÄRGER", "Öl"][r(4)];
                            if !d.live_children(p).iter().any(|o| o.name == name) {
                                d.update_node(id, Some(&format!("n{step}-{i}")), None).unwrap();
                                d.name_as_is(id, name);
                            }
                        } else if !under(parent, id) && !d.live_children(parent).iter().any(|o| o.name == d.get(id).unwrap().name) {
                            let name = d.get(id).unwrap().name;
                            d.update_node(id, Some(&format!("n{step}-{i}")), Some(parent)).unwrap();
                            d.name_as_is(id, &name);
                        }
                    }
                }
            }
            if r(3) == 0 {
                t.e = from_disk(&t, &file);
            } else if r(3) == 0 {
                t.e.needs_full = true;
            }
            match r(4) {
                0 if step > 0 => {
                    if crash_after(&mut t, r(60), |e| {
                        let _ = e.sync();
                    }) {
                        t.e = from_disk(&t, &file);
                        ended += 1;
                    }
                }
                1 if step > 0 => {
                    let what = [t.root.clone(), t.path(&["Meine Dateien"])][r(2)].clone();
                    fs.after(r(40), Event::Away(what));
                    let _ = t.e.sync();
                    fs.back();
                    away += 1;
                }
                _ => {
                    let _ = t.e.sync();
                }
            }
            t.e.state.save(&file).unwrap();
            assert!(t.e.shared.held.read().unwrap().is_none(), "{run}/{step}: gefragt, obwohl niemand gelöscht hat");
            assert_eq!(d.calls().iter().filter(|c| *c == "trash").count(), gone.len(), "{run}/{step}: {:?}", d.calls());
            // hier löschen (was hier auch liegt), bei laufendem Programm oder nicht
            if run % 2 == 1 && step == 3 {
                bad.lock().unwrap().0 = 0;
                t.e.needs_full = true;
                t.e.sync().unwrap();
                t.e.state.save(&file).unwrap();
                let all: Vec<u64> = dirs[1..].iter().chain(&files).copied().filter(|x| !twin(*x)).collect();
                if !all.is_empty() {
                    let id = all[r(all.len())];
                    let p = t.e.path_of(id).unwrap();
                    assert!(fs.get(&p).is_some(), "{run}: {p:?}");
                    fs.user_delete(&p);
                    gone.push(id);
                    if r(2) == 0 {
                        t.e.note_deleted(id, p);
                        t.e.process_local().unwrap();
                    } else {
                        t.e = from_disk(&t, &file);
                        t.e.sync().unwrap();
                    }
                    if t.e.shared.held.read().unwrap().is_some() {
                        t.e.decide_deletes(true, None).unwrap();
                        t.e.process_local().unwrap();
                    }
                    assert!(d.get(id).unwrap().deleted, "{run}: eine echte Löschung gilt");
                    t.e.state.save(&file).unwrap();
                }
            }
        }
        bad.lock().unwrap().0 = 0;
        for _ in 0..3 {
            t.e.needs_full = true;
            t.e.sync().unwrap();
        }
        assert_eq!(d.calls().iter().filter(|c| *c == "trash").count(), gone.len(), "{run}: {:?}", d.calls());
        for id in dirs[1..].iter().chain(&files) {
            let deleted = gone.iter().any(|g| under(*id, *g));
            if !deleted && twin(*id) {
                continue;
            }
            let p = t.e.path_of(*id);
            assert_eq!(p.is_some_and(|p| fs.get(&p).is_some()), !deleted, "{run}: Knoten {id}");
        }
    }
    assert!(ended > 300 && away > 300, "{ended} {away}");
}

/// Was von einem Ordner bekannt ist (am Server liegt mehr darin, hier ist er noch nicht ganz da), bleibt beim Umbenennen bekannt.
#[test]
fn a_folder_keeps_what_is_known_of_it() {
    for how in ["nichts", "hier umbenannt", "am Server berührt", "am Server umbenannt"] {
        for half in [false, true] {
            let mut t = setup();
            for i in 0..40 {
                t.d.add_file(t.mine, &format!("andere {i}"), b"x");
            }
            let f = t.d.add_dir(t.mine, "Papiere");
            if half {
                for i in 0..20 {
                    t.d.add_file(f.id, &format!("b{i}"), b"x");
                }
            } else {
                t.d.add_file(f.id, "a.txt", b"x");
                let v = t.d.add_dir(f.id, "Tresor");
                t.d.make_vault(v.id);
            }
            t.e.sync().unwrap();
            let (p, q) = (t.path(&["Meine Dateien", "Papiere"]), t.path(&["Meine Dateien", "Papiere 2"]));
            if half {
                // wie nach einem Abbruch der Verbindung: der Ordner ist da, sein Inhalt noch nicht
                for n in t.d.live_children(f.id) {
                    t.e.state.remove(n.id);
                    t.fs.user_delete(&p.join(&n.name));
                }
                t.e.state.set_partial(f.id, true);
            }
            let at = match how {
                "hier umbenannt" => {
                    t.fs.user_rename(&p, &q);
                    t.e.queue_local(q.clone());
                    t.e.process_local().unwrap();
                    q
                }
                "am Server berührt" => {
                    t.d.update_node(f.id, Some("Papiere"), None).unwrap();
                    t.e.sync().unwrap();
                    p
                }
                "am Server umbenannt" => {
                    t.d.update_node(f.id, Some("Papiere 2"), None).unwrap();
                    t.e.sync().unwrap();
                    q
                }
                _ => p,
            };
            t.fs.user_delete(&at);
            t.e.note_deleted(f.id, at);
            t.e.process_local().unwrap();
            assert!(!t.d.get(f.id).unwrap().deleted, "{how} {half}: erst fragen");
            let held = t.e.shared.held.read().unwrap().as_ref().map(|h| h.files);
            assert_eq!(held, Some(if half { 20 } else { 1 }), "{how} {half}");
        }
    }
}

/// Ein neuer Ordner hier, den es am Server schon gibt: Sein Inhalt kommt, und bis dahin zählt er beim Löschen mit.
#[test]
fn a_new_folder_that_is_there_already_counts_its_files() {
    let mut t = setup();
    t.e.sync().unwrap();
    let f = t.d.add_dir(t.mine, "Fotos");
    for i in 0..15 {
        t.d.add_file(f.id, &format!("Bild {i}"), b"x");
    }
    let p = t.path(&["Meine Dateien", "Fotos"]);
    t.fs.create_dir(&p).unwrap();
    t.e.queue_local(p.clone());
    t.e.process_local().unwrap();
    t.fs.user_delete(&p);
    t.e.note_deleted(f.id, p);
    t.e.process_local().unwrap();
    assert!(!t.d.get(f.id).unwrap().deleted);
    assert_eq!(t.e.shared.held.read().unwrap().as_ref().expect("Nachfrage").files, 15);
}

/// Was erst beim Nachsehen fehlt, fragt früher als das, was Windows beim Löschen meldet: ab 3 Dateien und bei jedem Ordner,
/// in dem etwas lag.
#[test]
fn what_is_only_noticed_later_is_asked_about_sooner() {
    // (gelöscht, fragt: erst beim Nachsehen, fragt: gemeldet)
    for (gone, later, live) in [
        (vec!["a0", "a1"], false, false),
        (vec!["a0", "a1", "a2"], true, false),
        (vec!["Voll"], true, false),
        (vec!["Leer"], false, false),
        (vec!["Leer", "a0", "Tief"], true, false),
    ] {
        for seen in [false, true] {
            let mut t = setup();
            for i in 0..100 {
                t.d.add_file(t.mine, &format!("a{i}"), b"x");
            }
            t.d.add_dir(t.mine, "Leer");
            let voll = t.d.add_dir(t.mine, "Voll");
            t.d.add_file(voll.id, "eins", b"x");
            let tief = t.d.add_dir(t.mine, "Tief");
            let tiefer = t.d.add_dir(tief.id, "tiefer");
            t.d.add_file(tiefer.id, "eins", b"x");
            t.e.sync().unwrap();
            let ids: Vec<u64> = gone.iter().map(|n| t.d.find(t.mine, n).unwrap().id).collect();
            for (n, id) in gone.iter().zip(&ids) {
                let p = t.path(&["Meine Dateien", n]);
                t.fs.user_delete(&p);
                if seen {
                    t.e.note_deleted(*id, p);
                }
            }
            if seen {
                t.e.process_local().unwrap();
            } else {
                t.e.needs_full = true;
                t.e.sync().unwrap();
            }
            let asks = if seen { live } else { later };
            assert_eq!(t.e.shared.held.read().unwrap().as_ref().map(|h| h.offline), asks.then_some(true), "{gone:?} {seen}");
            assert!(ids.iter().all(|id| t.d.get(*id).unwrap().deleted != asks), "{gone:?} {seen}");
            if asks {
                t.e.decide_deletes(false, None).unwrap();
                t.e.sync().unwrap();
                assert!(gone.iter().all(|n| t.fs.get(&t.path(&["Meine Dateien", n])).is_some()) && ids.iter().all(|id| !t.d.get(*id).unwrap().deleted));
            }
        }
    }
}
