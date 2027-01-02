//! Der Abgleich zwischen Drive und dem Sync-Root – ohne Windows-Abhängigkeit,
//! gegen `Remote` und `LocalFs` geschrieben (Tests: `testing::FakeDrive`,
//! `testing::FakeFs`).
//!
//! Ablauf:
//!   * `full_sync` – beim ersten Start, nach Fehlern im Zustand oder einem
//!     Überlauf der Dateisystem-Ereignisse: Bereiche → Ordner unter dem
//!     Sync-Root, dann jeder Ordner des Servers gegen den lokalen Ordner
//!     (Platzhalter anlegen/ändern, lokale neue Dateien hochladen, offline
//!     gelöschte Platzhalter in den Papierkorb – mit Bremse bei Massenlöschung).
//!   * `poll` – `GET changes?since=` ab dem Cursor, jede Änderung einzeln.
//!   * `process_local` – Pfade aus der Dateisystem-Beobachtung und den
//!     Rückrufen NOTIFY_DELETE/RENAME: neue Dateien/Ordner hoch, geänderte
//!     Platzhalter als neue Fassung (`baseRev`), Umbenennen/Verschieben,
//!     Löschen, Pin-Zustände (laden / Speicher freigeben).
//!
//! Konflikte gehen nie verloren: die lokale Fassung bleibt als
//! „Name (Konflikt <Gerät> <Datum>).ext“ und wird hochgeladen.

use super::guard;
use super::identity::Identity;
use super::localfs::*;
use super::model::*;
use super::names;
use super::protocol::{MassDelete, StatusError, Suspect};
use super::remote::{ApiError, ReadAt, Remote};
use super::state::{AreaDir, Entry, Mark, State};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

/// Werden mehr Dateien auf einmal gelöscht als das (oder mehr als 20 %, ab 10
/// Dateien), gehen die Löschungen nicht an den Server, sondern warten auf die
/// Antwort im Pro-Client: „Löschen übertragen“ oder „Wiederherstellen“. Gilt
/// für Löschungen im Explorer, die Windows meldet (auch ein Ordner in den Papierkorb zählt mit
/// allen Dateien darunter, innerhalb von `MASS_DELETE_WINDOW` zusammengezählt).
/// Was erst beim Nachsehen fehlt: `UNSEEN_DELETE_MIN`.
pub const MASS_DELETE_MAX: usize = 500;
pub const MASS_DELETE_RATIO: f64 = 0.2;
pub const MASS_DELETE_MIN: usize = 10;
pub const MASS_DELETE_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
/// Fehlt etwas erst beim vollen Abgleich (gelöscht, während das Programm nicht
/// lief), hat niemand das Löschen gesehen: schon ab so vielen Dateien fragen,
/// und bei jedem Ordner, in dem etwas lag.
pub const UNSEEN_DELETE_MIN: usize = 3;
/// Verdächtige Änderungen der letzten 10 Minuten zählen bei der lokalen Prüfung mit
/// (eine Schadsoftware verschlüsselt nach und nach).
pub const SUSPECT_WINDOW: std::time::Duration = std::time::Duration::from_secs(600);
const MAX_ERRORS: usize = 20;
/// Zusätzlich zum Änderungsprotokoll regelmäßig alles vergleichen (verpasste Ereignisse).
pub const FULL_SYNC_EVERY: std::time::Duration = std::time::Duration::from_secs(6 * 3600);
const FULL_SYNC_RETRY: std::time::Duration = std::time::Duration::from_secs(15 * 60);

pub struct EngineConfig {
    pub root: PathBuf,
    pub device_name: String,
}

/// Zustand, den der Abgleich mit Rückrufen und Status teilt.
#[derive(Default)]
pub struct Shared {
    /// Bereich → schreibbar? (für NOTIFY_DELETE/RENAME ohne Engine-Sperre)
    pub writable: RwLock<HashMap<String, bool>>,
    /// Wurzelordner der Bereiche (dürfen nicht gelöscht/umbenannt werden).
    pub roots: RwLock<HashSet<u64>>,
    /// Ordnername unter dem Sync-Root → Bereich.
    pub area_dirs: RwLock<HashMap<String, String>>,
    pub pending: AtomicU64,
    pub transferring: AtomicU64,
    /// Zurückgehaltene Massenlöschung (Nachfrage im Pro-Client).
    pub held: RwLock<Option<MassDelete>>,
    /// Laufende Uploads/Durchläufe abbrechen (stop, pause, unregister).
    pub stop: AtomicBool,
    /// Drive 1.6 `guard`: Drive hat dieses Gerät gestoppt (423 `device_locked`, `me.guard`,
    /// oder vom Pro-Client gemeldet) – nichts geht hoch, nichts wird gelöscht.
    pub locked: AtomicBool,
    /// Lokale Prüfung: viele Dateien ungewöhnlich geändert – wartet auf „Hochladen“ / „Pausiert lassen“.
    pub suspect: RwLock<Option<Suspect>>,
    /// Nach „Rückgängig machen“ zurückgehaltene Dateien.
    pub held_files: AtomicU64,
    /// Wem der Ordner gehört, ist nicht bestätigt (owner.rs): nichts wird geladen.
    pub foreign: AtomicBool,
}

impl Shared {
    pub fn area_writable(&self, area: &str) -> Option<bool> {
        self.writable.read().ok().and_then(|m| m.get(area).copied())
    }
    pub fn is_root(&self, node: u64) -> bool {
        self.roots.read().is_ok_and(|r| r.contains(&node))
    }
    /// Bereich, zu dem ein Ordnername unter dem Sync-Root gehört.
    pub fn area_of_dir(&self, dir: &str) -> Option<String> {
        self.area_dirs.read().ok().and_then(|m| m.get(&names::key(dir)).cloned())
    }
}

/// Was vor dem Vollabgleich bekannt war, und was das Protokoll des Servers seitdem sagt.
struct Known {
    before: State,
    feed: Feed,
}

/// Das Änderungsprotokoll seit dem letzten Abgleich, gelesen ab dem letzten Eintrag, der damals schon da war.
#[derive(Default)]
struct Feed {
    mark: Option<Mark>,
    /// Der Eintrag steht noch genau so da: Es ist dasselbe Protokoll.
    met: bool,
    /// Er steht nicht mehr so da (Server neu aufgesetzt oder auf einem älteren Stand): Seine Nummern sagen nichts.
    broken: bool,
    cursor: u64,
    /// Gibt es nicht mehr: gelöscht, auch endgültig, oder verschoben.
    gone: HashSet<u64>,
    /// Kam seitdem dazu: Die Nummer kann neu vergeben sein.
    made: HashSet<u64>,
}

impl Feed {
    fn take(&mut self, c: &Change) -> bool {
        if let Some(m) = &self.mark {
            if c.seq == m.seq {
                self.met = *m == Mark::of(c);
                self.broken |= !self.met;
            } else if c.seq > m.seq && !self.met {
                self.broken = true;
            }
        }
        if c.seq <= self.cursor {
            return false;
        }
        if c.op == "create" {
            self.made.insert(c.node_id);
        }
        if c.node.as_ref().is_none_or(|n| n.deleted) {
            self.gone.insert(c.node_id);
        } else {
            self.gone.remove(&c.node_id);
        }
        true
    }

    /// Nennt es den Eintrag oder einen Ordner darüber als weg?
    fn names(&self, of: &State, e: &Entry, sure: bool) -> bool {
        if sure && self.made.contains(&e.id) {
            return false;
        }
        let mut up = Some(e);
        for _ in 0..200 {
            let Some(x) = up else { break };
            if self.gone.contains(&x.id) && !(sure && self.made.contains(&x.id)) {
                return true;
            }
            up = of.get(x.parent);
        }
        false
    }
}

#[derive(PartialEq)]
enum Fate {
    /// Der Server kennt ihn: da, oder dort gelöscht.
    There,
    Deleted,
    /// Der Server weiß nichts davon. Dann ist, was hier geladen ist, vielleicht die letzte Kopie.
    Unknown,
}

/// So viele bekannte Einträge fragt `knows` höchstens ab.
const SAMPLE: usize = 40;

/// Derselbe Knoten, auch umbenannt oder geändert? Ein neu aufgesetzter Server vergibt dieselben Nummern an andere.
fn same_node(e: &Entry, n: &Node) -> bool {
    let (was, is) = (e.ctime_ms, n.created_ms());
    e.is_dir == n.is_dir && if was > 0 && is > 0 { was == is } else { e.name == n.name || (e.media.is_some() && e.media == n.media_id) }
}

enum Outcome {
    Done,
    Descend,
    OfflineDelete,
}

type Clock = Box<dyn Fn() -> chrono::DateTime<chrono::Local> + Send>;
type Logger = Box<dyn Fn(&str, &str) + Send>;

pub struct Engine {
    pub cfg: EngineConfig,
    remote: Arc<dyn Remote>,
    fs: Arc<dyn LocalFs>,
    pub state: State,
    pub shared: Arc<Shared>,
    errors: VecDeque<StatusError>,
    /// Beim nächsten Durchlauf alles vergleichen.
    pub needs_full: bool,
    /// Lokaler Fehler beim Anwenden: beim nächsten regelmäßigen Vollabgleich nachholen.
    needs_full_later: bool,
    /// Was sich nicht anlegen ließ und schon einmal bald danach wieder versucht wurde.
    missed: HashSet<u64>,
    last_full: Option<std::time::Instant>,
    queue: BTreeSet<PathBuf>,
    /// Pfade, die gerade nicht lesbar waren (Programm schreibt noch).
    retry: BTreeSet<PathBuf>,
    /// NOTIFY_DELETE: Knoten → Pfad, noch an den Server zu geben.
    deletes: Vec<(u64, PathBuf)>,
    /// Massenlöschung: wartet auf „Löschen übertragen“ / „Wiederherstellen“.
    held: Vec<(u64, PathBuf)>,
    held_offline: bool,
    /// Die gezeigte Frage: Knoten → Dateien, um die es ging (`MassDelete::sum`).
    asked: HashMap<u64, HashSet<u64>>,
    /// „Löschen übertragen“: gilt je Knoten für die Dateien der Frage, bis er übertragen ist. Nur im Speicher.
    confirmed: HashMap<u64, HashSet<u64>>,
    /// Zuletzt übertragene Löschungen (Zeit, Dateien) für das Zeitfenster.
    recent_deletes: VecDeque<(std::time::Instant, usize)>,
    clock: Clock,
    log: Logger,
    /// Drive 1.5: Fähigkeiten aus `me` (`emptyFiles` …).
    features: Vec<String>,
    /// „Hochladen“ nach der lokalen Prüfung: der nächste Durchlauf prüft nicht.
    allow_suspect: bool,
    /// Nach „Rückgängig machen“: der nächste Vollabgleich lädt nichts hoch, sondern holt die
    /// Fassungen aus Drive; abweichende lokale Fassungen bleiben als zurückgehaltene Kopie.
    restoring: bool,
    /// Entropie der Dateien, die die lokale Prüfung gelesen hat (für den Commit).
    ent_cache: HashMap<PathBuf, f64>,
    /// Verdächtige Änderungen, die schon hochgingen (Zeit, Ordner, Name) – im Zeitfenster.
    recent_suspect: VecDeque<(std::time::Instant, String, String, PathBuf)>,
    /// Ein Vollabgleich hat bestätigt, dass der Server kennt, was hier liegt. Vorher geht nichts hoch, und nichts wird entfernt.
    checked: bool,
    /// … und er hat das Gegenteil ergeben.
    reset: bool,
    /// Nur während des Vollabgleichs.
    known: Option<Known>,
    /// Nur während `poll`.
    feed: Feed,
}

fn io_err(e: io::Error) -> ApiError {
    ApiError::new(None, "local_io", e.to_string())
}

fn ident(n: &Entry) -> Identity {
    Identity::new(n.id, n.rev, &n.area, n.media.as_deref())
}

fn meta(n: &Entry) -> PlaceholderMeta {
    PlaceholderMeta { identity: ident(n), is_dir: n.is_dir, size: n.size, mtime_ms: n.mtime_ms, ctime_ms: n.ctime_ms }
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
}

/// Bricht ein Hochladen ab, sobald `stop` gesetzt ist.
struct StopReader<'a> {
    inner: Box<dyn ReadAt>,
    stop: &'a AtomicBool,
}

impl ReadAt for StopReader<'_> {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if self.stop.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "stopped"));
        }
        self.inner.read_at(offset, buf)
    }
}

impl Engine {
    pub fn new(cfg: EngineConfig, remote: Arc<dyn Remote>, fs: Arc<dyn LocalFs>, state: State, shared: Arc<Shared>) -> Engine {
        let needs_full = state.cursor == 0 || state.areas.is_empty();
        let e = Engine {
            cfg,
            remote,
            fs,
            state,
            shared,
            errors: VecDeque::new(),
            needs_full,
            needs_full_later: false,
            missed: HashSet::new(),
            last_full: None,
            queue: BTreeSet::new(),
            retry: BTreeSet::new(),
            deletes: Vec::new(),
            held: Vec::new(),
            held_offline: false,
            checked: false,
            reset: false,
            known: None,
            feed: Feed::default(),
            asked: HashMap::new(),
            confirmed: HashMap::new(),
            recent_deletes: VecDeque::new(),
            clock: Box::new(chrono::Local::now),
            log: Box::new(|_, _| {}),
            features: Vec::new(),
            allow_suspect: false,
            restoring: false,
            ent_cache: HashMap::new(),
            recent_suspect: VecDeque::new(),
        };
        e.publish_roles();
        e
    }

    pub fn set_clock(&mut self, f: impl Fn() -> chrono::DateTime<chrono::Local> + Send + 'static) {
        self.clock = Box::new(f);
    }

    pub fn set_logger(&mut self, f: impl Fn(&str, &str) + Send + 'static) {
        self.log = Box::new(f);
    }

    pub fn set_features(&mut self, f: Vec<String>) {
        self.features = f;
    }

    /// Drive 1.5 `emptyFiles`: leere Dateien gehen ohne Medium hoch (`size: 0`).
    fn empty_ok(&self) -> bool {
        self.features.iter().any(|f| f == "emptyFiles")
    }

    /// Drive 1.6 `guard`: die Entropie geht mit jedem Commit.
    fn guard_ok(&self) -> bool {
        self.features.iter().any(|f| f == "guard")
    }

    fn locked(&self) -> bool {
        self.shared.locked.load(Ordering::Relaxed)
    }

    /// Ein Schreibfehler, weil Drive dieses Gerät gestoppt hat?
    fn note_locked(&self, e: &ApiError) -> bool {
        if e.status == Some(423) || e.code == "device_locked" {
            self.shared.locked.store(true, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// Antwort auf die lokale Prüfung: `true` = hochladen (die Änderungen sind gewollt).
    pub fn decide_suspect(&mut self, upload: bool) {
        if let Ok(mut s) = self.shared.suspect.write() {
            *s = None;
        }
        self.errors.retain(|e| e.code != "suspect");
        self.allow_suspect = upload;
    }

    /// Drive hat die Änderungen dieses Geräts rückgängig gemacht: beim nächsten
    /// Vollabgleich die Fassungen aus Drive holen, Lokales zurückhalten.
    pub fn after_undo(&mut self) {
        self.restoring = true;
        self.needs_full = true;
        self.info("Drive hat die Änderungen dieses PCs rückgängig gemacht – die Dateien kommen aus Drive zurück");
    }

    /// Schlüssel eines zurückgehaltenen Pfads: klein, mit `/` (Windows kennt keinen Unterschied).
    fn held_key(path: &Path) -> String {
        path.to_string_lossy().replace('\\', "/").to_lowercase()
    }

    /// Lokale Datei zurückhalten (nicht hochladen, solange sie unverändert ist).
    fn hold_back(&mut self, path: &Path) -> Result<(), ApiError> {
        if let Some(l) = self.fs.stat(path).map_err(io_err)? {
            if !l.is_dir {
                self.state.held.insert(Self::held_key(path), (l.size, l.mtime_ms));
                self.info(&format!("Zurückgehalten (nicht hochgeladen): {}", path.display()));
            }
        }
        self.shared.held_files.store(self.state.held.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    /// Zurückgehalten und unverändert? (Geändert oder weg: nicht mehr zurückgehalten.)
    fn is_held(&mut self, path: &Path, l: &LocalEntry) -> bool {
        let key = Self::held_key(path);
        let Some((size, mtime)) = self.state.held.get(&key).copied() else { return false };
        let same = !l.is_dir && l.size == size && l.mtime_ms == mtime;
        if !same {
            self.state.held.remove(&key);
            self.shared.held_files.store(self.state.held.len() as u64, Ordering::Relaxed);
        }
        same
    }

    /// Entropie der ersten 64 KB (`None`: nicht lesbar, leer).
    fn file_entropy(&self, path: &Path) -> Option<f64> {
        if let Some(e) = self.ent_cache.get(path) {
            return Some(*e);
        }
        let mut r = self.fs.open_read(path).ok()?;
        let len = (r.len() as usize).min(guard::ENTROPY_BYTES);
        let mut buf = vec![0u8; len];
        let n = r.read_at(0, &mut buf).ok()?;
        guard::entropy(&buf[..n])
    }

    /// Der frühere Inhalt liegt jetzt neben dem Ordner: im Status nennen.
    pub fn note_aside(&mut self, path: &Path) {
        self.error("set_aside", "Hier liegt der bisherige Inhalt des Ordners", Some(path));
    }

    pub fn errors(&self) -> Vec<StatusError> {
        self.errors.iter().cloned().collect()
    }

    pub fn pending(&self) -> u64 {
        (self.queue.len() + self.retry.len() + self.deletes.len()) as u64
    }

    pub fn fs(&self) -> Arc<dyn LocalFs> {
        self.fs.clone()
    }

    /// Der Bereich „Meine Dateien“ (Art `mine`).
    pub fn personal_area(&self) -> Option<&AreaDir> {
        self.state.areas.iter().find(|a| a.kind == "mine")
    }

    fn update_pending(&self) {
        self.shared.pending.store(self.pending(), Ordering::Relaxed);
    }

    fn info(&self, msg: &str) {
        (self.log)("info", msg);
    }

    fn error(&mut self, code: &str, message: &str, path: Option<&Path>) {
        let path = path.map(|p| p.to_string_lossy().to_string());
        (self.log)("warn", &format!("{code}: {message}{}", path.as_deref().map(|p| format!(" ({p})")).unwrap_or_default()));
        self.errors.retain(|e| !(e.code == code && e.path == path));
        self.errors.push_back(StatusError { code: code.into(), message: message.chars().take(300).collect(), path, at: chrono::Utc::now().to_rfc3339() });
        while self.errors.len() > MAX_ERRORS {
            self.errors.pop_front();
        }
    }

    fn clear_error(&mut self, path: &Path) {
        let p = path.to_string_lossy();
        self.errors.retain(|e| e.path.as_deref() != Some(&*p));
    }

    /// Fehler ohne Pfad (Netz, Server) nach einem gelungenen Durchlauf entfernen.
    pub fn clear_general_errors(&mut self) {
        self.errors.retain(|e| e.path.is_some() || e.code == "mass_delete");
    }

    fn check_stop(&self) -> Result<(), ApiError> {
        if self.shared.stop.load(Ordering::Relaxed) {
            return Err(ApiError::new(None, "cancelled", "stopped"));
        }
        Ok(())
    }

    pub fn path_of(&self, id: u64) -> Option<PathBuf> {
        self.state.rel_path(id).map(|r| self.cfg.root.join(r))
    }

    fn rel<'a>(&self, path: &'a Path) -> Option<&'a Path> {
        path.strip_prefix(&self.cfg.root).ok()
    }

    fn publish_roles(&self) {
        if let Ok(mut m) = self.shared.writable.write() {
            m.clear();
            for a in &self.state.areas {
                m.insert(a.id.clone(), a.writable());
            }
        }
        if let Ok(mut r) = self.shared.roots.write() {
            *r = self.state.areas.iter().map(|a| a.root_id).collect();
        }
        if let Ok(mut d) = self.shared.area_dirs.write() {
            *d = self.state.areas.iter().map(|a| (names::key(&a.dir), a.id.clone())).collect();
        }
    }

    fn writable_area(&self, area: &str) -> bool {
        self.state.area(area).is_some_and(AreaDir::writable)
    }

    // ───────────────────────── Durchläufe ─────────────────────────

    /// Ein Durchlauf: voller Abgleich oder Änderungen seit dem Cursor, dann lokale Änderungen.
    pub fn sync(&mut self) -> Result<(), ApiError> {
        self.clear_general_errors();
        let periodic = self.last_full.is_none_or(|t| t.elapsed() >= FULL_SYNC_EVERY);
        if self.needs_full_later && self.last_full.is_none_or(|t| t.elapsed() >= FULL_SYNC_RETRY) {
            self.needs_full = true;
        }
        if self.needs_full || !self.checked || self.state.cursor == 0 || periodic {
            self.full_sync()?;
        } else {
            self.poll()?;
        }
        self.process_local()?;
        self.state.last_sync = Some(chrono::Utc::now().to_rfc3339());
        Ok(())
    }

    fn server_reset(&mut self) -> ApiError {
        self.checked = false;
        self.reset = true;
        self.needs_full = true;
        ApiError::new(Some(409), "server_reset", "Der Server kennt den bisherigen Inhalt nicht – nichts wird hochgeladen oder entfernt")
    }

    /// Der Server kennt nicht, was hier liegt: Es steht still, bis die Person etwas ändert.
    pub fn stands(&self) -> bool {
        self.reset
    }

    pub fn checked(&self) -> bool {
        self.checked
    }

    /// Der jüngste gemerkte Eintrag aus einem Bereich, den es noch gibt.
    fn new_feed(&self, areas: &[Area]) -> Feed {
        let mark = self.state.marks.iter().filter(|(a, _)| areas.iter().any(|n| n.id == **a)).map(|(_, m)| m).max_by_key(|m| m.seq).cloned();
        Feed { mark, cursor: self.state.cursor, ..Default::default() }
    }

    /// Das Protokoll seit dem letzten Abgleich, ohne etwas zu ändern.
    fn read_feed(&self, latest: u64, areas: &[Area]) -> Result<Feed, ApiError> {
        let mut feed = self.new_feed(areas);
        if feed.cursor == 0 {
            return Ok(Feed::default());
        }
        if latest < feed.cursor {
            return Ok(Feed { broken: true, ..Default::default() });
        }
        let mut at = feed.mark.as_ref().map_or(feed.cursor, |m| (m.seq - 1).min(feed.cursor));
        for _ in 0..10_000 {
            self.check_stop()?;
            let page = self.remote.changes(at)?;
            feed.broken |= page.reset;
            for c in &page.changes {
                feed.take(c);
                at = at.max(c.seq);
            }
            if feed.broken || !page.more || page.changes.is_empty() {
                break;
            }
        }
        if feed.broken || (feed.mark.is_some() && !feed.met) {
            return Ok(Feed { broken: true, ..Default::default() });
        }
        Ok(feed)
    }

    /// Nach einem Vollabgleich: den letzten sichtbaren Eintrag je Bereich merken.
    fn remember_feed(&mut self) -> Result<(), ApiError> {
        self.state.marks.clear();
        let latest = self.state.cursor;
        for back in [50, 1000, 20_000] {
            let mut at = latest.saturating_sub(back);
            for _ in 0..1000 {
                self.check_stop()?;
                let page = self.remote.changes(at)?;
                for c in page.changes.iter().filter(|c| c.seq <= latest) {
                    self.state.marks.insert(c.area_id.clone(), Mark::of(c));
                }
                let end = page.changes.last().map_or(latest, |c| c.seq);
                at = at.max(end);
                if !page.more || at >= latest {
                    break;
                }
            }
            if !self.state.marks.is_empty() || back >= latest {
                break;
            }
        }
        Ok(())
    }

    fn fate(&self, known: &Known, e: &Entry) -> Result<Fate, ApiError> {
        if known.feed.names(&known.before, e, false) {
            return Ok(Fate::Deleted);
        }
        match self.remote.node(e.id) {
            Ok(n) if n.deleted => Ok(Fate::Deleted),
            Ok(n) if same_node(e, &n) => Ok(Fate::There),
            Ok(_) => Ok(Fate::Unknown),
            Err(x) if x.not_found() || x.forbidden() => Ok(Fate::Unknown),
            Err(x) => Err(x),
        }
    }

    /// Kennt der Server, was dieser PC zuletzt von ihm wusste? Eine Stichprobe; `None`: es gibt nichts zu vergleichen.
    /// Gelöschtes zählt als bekannt, solange das Protokoll es nennt: Viel zu löschen ist erlaubt, nicht zu wissen, was weg
    /// ist, nicht. Deshalb genügt die Hälfte. `mine`: nur aus „Meine Dateien“, das beweist auch die Person.
    pub fn knows(&self, latest: u64, mine: bool) -> Result<Option<bool>, ApiError> {
        let areas = self.remote.areas()?;
        let known = Known { before: self.state.clone(), feed: self.read_feed(latest, &areas)? };
        self.knows_of(&known, &areas, mine)
    }

    fn knows_of(&self, known: &Known, now: &[Area], mine: bool) -> Result<Option<bool>, ApiError> {
        let offered = |a: &AreaDir| now.iter().any(|n| n.id == a.id && n.root_id == a.root_id);
        if known.before.areas.iter().any(|a| a.kind == "mine" && !offered(a)) {
            return Ok(Some(false));
        }
        // ein Bereich, der dazukam oder wegfiel, sagt nichts über den Server
        let areas: HashSet<&str> = known.before.areas.iter().filter(|a| offered(a) && (!mine || a.kind == "mine")).map(|a| a.id.as_str()).collect();
        let mut all: Vec<&Entry> = known.before.entries().filter(|e| e.parent != 0 && areas.contains(e.area.as_str())).collect();
        if all.is_empty() {
            // nichts zu vergleichen, aber ein Bereich mit Inhalt fehlt: nicht zu wissen ist kein Ja
            let lost = known.before.entries().any(|e| e.parent != 0 && known.before.area(&e.area).is_none_or(|a| !offered(a)));
            return Ok(if lost && !mine { Some(false) } else { None });
        }
        all.sort_by_key(|e| e.id);
        let n = all.len().min(SAMPLE);
        let mut good = 0;
        for i in 0..n {
            self.check_stop()?;
            good += usize::from(self.fate(known, all[i * all.len() / n])? != Fate::Unknown);
        }
        Ok(Some(good * 2 >= n))
    }

    /// Darf der geladene Inhalt dieses Platzhalters hier weg? Nur wenn der Server sicher sagt, dass genau diese Datei gelöscht
    /// wurde, oder sie selbst noch hat, in dieser oder einer neueren Fassung.
    fn may_go(&self, id: &Identity) -> Result<bool, ApiError> {
        let (of, feed) = self.known.as_ref().map_or((&self.state, &self.feed), |k| (&k.before, &k.feed));
        let e = of.get(id.node);
        match self.remote.node(id.node) {
            Ok(n) => {
                // ohne Zustand beweist nur die Medien-Kennung, dass es dieselbe ist
                let same = e.map_or(id.media.is_some() && n.media_id == id.media, |e| same_node(e, &n));
                Ok(same && (n.deleted || n.media_id == id.media || n.rev > id.rev))
            }
            Err(x) if x.not_found() => Ok(feed.met && !feed.broken && e.is_some_and(|e| feed.names(of, e, true))),
            Err(x) if x.forbidden() => Ok(false),
            Err(x) => Err(x),
        }
    }

    /// Liegt hier etwas, das mehr ist als ein Platzhalter „nur online“?
    fn precious(l: &LocalEntry) -> bool {
        l.size > 0 && l.placeholder.as_ref().is_none_or(|p| !p.in_sync || p.hydrated || p.pin == Pin::Pinned)
    }

    /// Die einzige Stelle, an der der Abgleich hier eine Datei löscht. → weg?
    fn drop_file(&mut self, path: &Path, l: &LocalEntry) -> Result<bool, ApiError> {
        if Self::precious(l) {
            let Some(id) = l.identity().filter(|_| l.in_sync()) else { return Ok(false) };
            if !self.may_go(id)? {
                return Ok(false);
            }
        }
        self.fs.remove_file(path).map_err(io_err)?;
        Ok(true)
    }

    /// Sie bleibt: Geladenes als normale Datei und zurückgehalten, unvollständig Geladenes so, wie es ist.
    fn keep(&mut self, path: &Path, l: &LocalEntry) -> Result<(), ApiError> {
        if l.placeholder.as_ref().is_some_and(|p| !p.hydrated) {
            return Ok(());
        }
        if l.placeholder.is_some() {
            self.fs.revert_placeholder(path).map_err(io_err)?;
        }
        self.hold_back(path)
    }

    /// Wie `keep`, unter einem eigenen Namen: Der alte gehört jetzt einer anderen Datei oder Fassung.
    fn keep_aside(&mut self, path: &Path, l: &LocalEntry) -> Result<(), ApiError> {
        let to = self.set_aside(path, l)?;
        self.queue.remove(&to);
        if l.placeholder.as_ref().is_some_and(|p| !p.hydrated) {
            return Ok(());
        }
        self.hold_back(&to)
    }

    /// Ein Ordner hier. Nicht lesbar ist nicht leer.
    fn list(&self, dir: &Path) -> Result<Vec<LocalEntry>, ApiError> {
        match self.fs.list(dir) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(io_err(e)),
            r => Ok(r.unwrap_or_default()),
        }
    }

    pub fn full_sync(&mut self) -> Result<(), ApiError> {
        self.check_stop()?;
        let had_state = self.state.cursor > 0 && !self.state.is_empty();
        let me = self.remote.me()?;
        self.features = me.features.clone();
        if me.guard.as_ref().is_some_and(|g| g.locked) {
            self.shared.locked.store(true, Ordering::Relaxed);
        } else if me.guard.is_some() {
            self.shared.locked.store(false, Ordering::Relaxed);
        }
        let areas = self.remote.areas()?;
        let known = Known { before: self.state.clone(), feed: self.read_feed(me.latest, &areas)? };
        if self.knows_of(&known, &areas, false)? == Some(false) {
            return Err(self.server_reset());
        }
        self.known = Some(known);
        let done = self.scan(had_state);
        let known = self.known.take();
        done?;
        self.checked = true;
        self.reset = false;
        // ein anderes Protokoll (etwa der Server auf einem älteren Stand): seine Zählung gilt
        let back = known.is_some_and(|k| k.feed.broken);
        self.state.cursor = if back { me.latest } else { self.state.cursor.max(me.latest) };
        self.needs_full = false;
        self.remember_feed()?;
        if self.restoring {
            // was noch in der Warteschlange liegt (lokal geändert, neu): zurückhalten statt hochladen
            for path in std::mem::take(&mut self.queue) {
                self.restore_path(&path)?;
            }
            self.restoring = false;
        }
        self.last_full = Some(std::time::Instant::now());
        self.info(&format!("Vollständiger Abgleich: {} Einträge", self.state.len()));
        Ok(())
    }

    fn scan(&mut self, had_state: bool) -> Result<(), ApiError> {
        self.sync_areas()?;
        self.needs_full_later = false;
        let roots: Vec<u64> = self.state.areas.iter().map(|a| a.root_id).collect();
        let mut offline_deletes: Vec<(u64, PathBuf)> = Vec::new();
        let mut orphans: Vec<(Identity, PathBuf, LocalEntry)> = Vec::new();
        for root in roots {
            self.populate(root, had_state, &mut offline_deletes, &mut orphans)?;
        }
        self.resolve_after_scan(offline_deletes, orphans)?;
        Ok(())
    }

    pub fn poll(&mut self) -> Result<(), ApiError> {
        self.check_stop()?;
        self.sync_areas()?;
        let areas = self.remote.areas()?;
        self.feed = self.new_feed(&areas);
        let mut at = self.feed.mark.as_ref().map_or(self.state.cursor, |m| (m.seq - 1).min(self.state.cursor));
        for _ in 0..10_000 {
            let page = self.remote.changes(at)?;
            self.feed.broken |= page.reset;
            if page.reset {
                break;
            }
            for c in &page.changes {
                self.check_stop()?;
                at = at.max(c.seq);
                let new = self.feed.take(c);
                if self.feed.broken {
                    break;
                }
                if !new {
                    continue;
                }
                match self.apply_change(c) {
                    Ok(()) => {}
                    Err(e) if e.code == "local_io" => {
                        self.error(&e.code, &e.message, None);
                        self.needs_full_later = true;
                    }
                    Err(e) => return Err(e),
                }
                self.state.cursor = self.state.cursor.max(c.seq);
                self.state.marks.insert(c.area_id.clone(), Mark::of(c));
            }
            if self.feed.broken {
                break;
            }
            self.state.cursor = self.state.cursor.max(page.next);
            at = at.max(page.next);
            if !page.more || page.changes.is_empty() {
                break;
            }
        }
        if self.feed.broken || (self.feed.mark.is_some() && !self.feed.met) {
            self.needs_full = true;
        }
        if self.needs_full {
            self.full_sync()?;
        }
        Ok(())
    }

    // ───────────────────────── Bereiche ─────────────────────────

    fn unique_dir(&self, label: &str, area_id: &str) -> String {
        let base = names::dir_name_for_label(label);
        let taken = |d: &str| self.state.areas.iter().any(|a| a.id != area_id && names::same_name(&a.dir, d));
        if !taken(&base) {
            return base;
        }
        (2..).map(|i| format!("{base} ({i})")).find(|d| !taken(d)).unwrap()
    }

    fn sync_areas(&mut self) -> Result<(), ApiError> {
        // Kinder-Ordner, die ein Elternteil nur einsehen darf, werden nicht im
        // Hintergrund abgeglichen: jedes Auflisten meldet dem Kind „angesehen“.
        let areas: Vec<Area> = self.remote.areas()?.into_iter().filter(|a| a.via.as_deref() != Some("parent")).collect();
        let gone: Vec<AreaDir> = self.state.areas.iter().filter(|o| !areas.iter().any(|a| a.id == o.id && a.root_id == o.root_id)).cloned().collect();
        if gone.iter().any(|a| a.kind == "mine") {
            return Err(self.server_reset()); // „Meine Dateien“ gibt es immer, solange es derselbe Drive ist
        }
        for g in gone {
            let path = self.cfg.root.join(&g.dir);
            self.info(&format!("Bereich {} nicht mehr verfügbar", g.id));
            self.state.displaced(g.root_id);
            self.remove_local_tree(&path)?;
            self.state.remove(g.root_id);
            self.state.areas.retain(|a| a.id != g.id);
        }
        for a in &areas {
            let existing = self.state.area(&a.id).cloned();
            let dir = match &existing {
                Some(e) if e.label == a.label => e.dir.clone(),
                _ => self.unique_dir(&a.label, &a.id),
            };
            if let Some(e) = &existing {
                if e.dir != dir {
                    let (from, to) = (self.cfg.root.join(&e.dir), self.cfg.root.join(&dir));
                    if self.fs.stat(&from).map_err(io_err)?.is_some() && self.fs.stat(&to).map_err(io_err)?.is_none() {
                        self.fs.rename(&from, &to).map_err(io_err)?;
                    }
                }
            }
            let ad = AreaDir {
                id: a.id.clone(),
                root_id: a.root_id,
                dir: dir.clone(),
                label: a.label.clone(),
                role: a.role,
                archived: a.archived,
                kind: a.kind.clone(),
            };
            self.state.areas.retain(|x| x.id != a.id);
            self.state.areas.push(ad);
            let root_entry = Entry {
                id: a.root_id,
                parent: 0,
                area: a.id.clone(),
                name: dir.clone(),
                is_dir: true,
                rev: 0,
                size: 0,
                media: None,
                sha256: None,
                mtime_ms: 0,
                ctime_ms: 0,
                ent: None,
                partial: false,
                more: false,
            };
            let path = self.cfg.root.join(&dir);
            let here = self.fs.stat(&path).map_err(io_err)?;
            // fehlt der Ordner des Bereichs, wurde nicht sein Inhalt gelöscht
            let known = here.as_ref().and_then(|l| l.identity()).is_some_and(|i| i.node == a.root_id);
            let partial = !known || self.state.get(a.root_id).is_some_and(|e| e.partial);
            self.state.upsert(Entry { partial, ..root_entry.clone() });
            match here {
                None => self.fs.create_placeholder(&self.cfg.root, &dir, &meta(&root_entry)).map_err(io_err)?,
                Some(l) if l.is_dir => match l.identity() {
                    None => self.fs.convert_to_placeholder(&path, &ident(&root_entry)).map_err(io_err)?,
                    Some(i) if i.node != a.root_id => self.fs.update_placeholder(&path, &meta(&root_entry), false).map_err(io_err)?,
                    Some(_) => {}
                },
                Some(_) => {
                    // eine Datei mit dem Namen des Bereichs: beiseite legen
                    let c = self.free_conflict_name(&self.cfg.root.clone(), &dir);
                    self.fs.rename(&path, &self.cfg.root.join(&c)).map_err(io_err)?;
                    self.fs.create_placeholder(&self.cfg.root, &dir, &meta(&root_entry)).map_err(io_err)?;
                }
            }
        }
        self.publish_roles();
        Ok(())
    }

    // ───────────────────────── Server → lokal ─────────────────────────

    /// Was auf dem Server in `dir_id` liegt, und ob es dort noch mehr gibt (Tresor-Ordner).
    fn list_all(&self, dir_id: u64) -> Result<(Vec<Node>, bool), ApiError> {
        let (mut out, mut more) = (Vec::new(), false);
        let mut offset = 0;
        for _ in 0..100_000 {
            let page = self.remote.children(dir_id, offset)?;
            let n = page.items.len() as u64;
            // Drive 1.9: Tresor-Ordner (verschlüsselt) gibt es hier nicht
            more |= page.items.iter().any(|x| x.encrypted);
            out.extend(page.items.into_iter().filter(|x| !x.encrypted));
            match page.next {
                Some(next) if next > offset && n > 0 => offset = next,
                _ => break,
            }
        }
        Ok((out, more))
    }

    /// Was hier in dem Ordner `id` liegt – nur, wenn er da und derselbe ist. Ein fehlender Ordner ist kein leerer.
    fn list_known(&self, id: u64, dir: &Path) -> Result<Vec<LocalEntry>, ApiError> {
        if !self.is_here(id, dir) {
            return Err(ApiError::new(None, "local_io", "Der Ordner ist gerade nicht da"));
        }
        self.fs.list(dir).map_err(io_err)
    }

    fn is_here(&self, id: u64, path: &Path) -> bool {
        self.fs.stat(path).ok().flatten().is_some_and(|l| l.identity().is_some_and(|i| i.node == id))
    }

    /// Namen, die Windows für gleich hält (der Server nicht: „Ärger“ und „ärger“): Hier bleibt, was schon da ist, sonst das erste.
    /// Die anderen gibt es nur auf dem Server → ob es solche gibt.
    fn drop_twins(&mut self, dir: &Path, remote: &mut Vec<Node>, local: &HashMap<String, LocalEntry>) -> bool {
        let mut keep: HashMap<String, (u8, u64)> = HashMap::new();
        for r in remote.iter() {
            let key = names::key(&r.name);
            let here = local.get(&key).and_then(|l| l.identity()).is_some_and(|i| i.node == r.id);
            let known = self.state.get(r.id).is_some_and(|e| !e.partial && names::key(&e.name) == key);
            let rank = if here { 2 } else { u8::from(known) };
            if keep.get(&key).is_none_or(|(best, _)| rank > *best) {
                keep.insert(key, (rank, r.id));
            }
        }
        let twins: Vec<(u64, String)> = remote.iter().filter(|r| keep[&names::key(&r.name)].1 != r.id).map(|r| (r.id, r.name.clone())).collect();
        for (id, name) in &twins {
            self.error("name_unsupported", &format!("„{name}“: Unter Windows gibt es diesen Namen hier schon"), Some(&dir.join(name)));
            self.state.displaced(*id);
            self.state.remove(*id);
        }
        remote.retain(|r| keep[&names::key(&r.name)].1 == r.id);
        !twins.is_empty()
    }

    fn populate(
        &mut self,
        start: u64,
        had_state: bool,
        offline: &mut Vec<(u64, PathBuf)>,
        orphans: &mut Vec<(Identity, PathBuf, LocalEntry)>,
    ) -> Result<(), ApiError> {
        let mut queue = VecDeque::from([start]);
        while let Some(dir_id) = queue.pop_front() {
            self.check_stop()?;
            let Some(dir_path) = self.path_of(dir_id) else { continue };
            let (mut remote, mut more) = self.list_all(dir_id)?;
            // gerade erst angelegt (neu, am Server umbenannt oder verschoben, hier verschwunden): was darin fehlt, hat niemand gelöscht
            let fresh = self.state.get(dir_id).is_none_or(|e| e.partial);
            let had_state = had_state && !fresh;
            let here = match self.list_known(dir_id, &dir_path) {
                Ok(v) => v,
                Err(e) => {
                    // gerade nicht lesbar: beim nächsten Mal, und bis dahin gilt hier nichts als gelöscht
                    self.error(&e.code, &e.message, Some(&dir_path));
                    self.needs_full_later = true;
                    continue;
                }
            };
            let mut local: HashMap<String, LocalEntry> = here.into_iter().map(|l| (names::key(&l.name), l)).collect();
            let ids: HashSet<u64> = remote.iter().map(|n| n.id).collect();
            let stale: Vec<u64> = self.state.children_of(dir_id).iter().filter(|e| !ids.contains(&e.id)).map(|e| e.id).collect();
            let mut stale_entries: HashMap<u64, Entry> = HashMap::new();
            for id in stale {
                if let Some(e) = self.state.get(id).cloned() {
                    stale_entries.insert(id, e);
                }
                self.state.displaced(id);
                self.state.remove(id);
            }
            more |= self.drop_twins(&dir_path, &mut remote, &local);
            for r in &remote {
                if !names::is_valid_name(&r.name) {
                    self.error("name_unsupported", &format!("„{}“ ist unter Windows kein gültiger Name", r.name), Some(&dir_path));
                    self.state.upsert(Self::arriving(r, None, None, true)); // liegt trotzdem in diesem Ordner
                    continue;
                }
                let old = self.state.get(r.id).cloned();
                let l = local.remove(&names::key(&r.name));
                self.state.upsert(Self::arriving(r, old.as_ref(), l.as_ref(), fresh));
                match self.reconcile(&dir_path, r, old.as_ref(), l, had_state) {
                    Ok(Outcome::Descend) => queue.push_back(r.id),
                    Ok(Outcome::OfflineDelete) => {
                        self.state.set_partial(r.id, false);
                        offline.push((r.id, dir_path.join(&r.name)));
                    }
                    Ok(Outcome::Done) => self.state.set_partial(r.id, false),
                    // eine gesperrte Datei hält nicht den ganzen Abgleich auf
                    Err(e) if e.code == "local_io" => {
                        let path = dir_path.join(&r.name);
                        self.not_placed(r.id, old.as_ref(), &path);
                        self.error(&e.code, &e.message, Some(&path));
                    }
                    Err(e) => return Err(e),
                }
            }
            for (_, l) in local {
                let path = dir_path.join(&l.name);
                if names::is_ignored(&l.name) {
                    continue;
                }
                match l.identity().cloned() {
                    Some(id) => orphans.push((id, path, l)),
                    None => {
                        self.queue.insert(path);
                    }
                }
            }
            self.state.set_partial(dir_id, false);
            self.state.set_more(dir_id, more);
        }
        Ok(())
    }

    /// Der Eintrag, bevor der Knoten hier angelegt oder geprüft ist: erst danach gilt er als da.
    /// Ein Ordner ist nur dann noch mit Inhalt da, wenn er am selben Platz liegt wie im Zustand und das auch für den Ordner
    /// darüber gilt (`fresh`: der ist gerade erst angelegt) – sonst kann ein abgebrochener Abgleich ihn leer angelegt haben.
    fn arriving(r: &Node, old: Option<&Entry>, local: Option<&LocalEntry>, fresh: bool) -> Entry {
        let same = old.is_some_and(|o| !o.partial && o.name == r.name && Some(o.parent) == r.parent_id);
        let here = r.is_dir && !fresh && same && local.and_then(|l| l.identity()).is_some_and(|i| i.node == r.id);
        Entry { partial: !here, ..Entry::from_node(r) }
    }

    /// Anlegen oder Ändern ging nicht. Liegt der Knoten schon hier (etwa gesperrt), bleibt er da; sonst bald noch einmal, danach
    /// mit jedem regelmäßigen Vollabgleich.
    fn not_placed(&mut self, id: u64, old: Option<&Entry>, path: &Path) {
        if self.is_here(id, path) {
            self.state.set_partial(id, old.is_some_and(|o| o.partial && o.is_dir));
        } else if self.missed.insert(id) {
            self.needs_full_later = true;
        }
    }

    /// Was in gelöschten Ordnern liegt, die hier noch nicht ganz angekommen waren: Die Nachfrage zählt es mit.
    fn learn(&mut self, items: &[(u64, PathBuf)]) -> Result<(), ApiError> {
        let all = items.iter().flat_map(|(id, _)| std::iter::once(*id).chain(self.state.descendants(*id)));
        let mut todo: Vec<u64> = all.filter(|i| self.state.get(*i).is_some_and(|e| e.is_dir && e.partial)).collect();
        while let Some(dir) = todo.pop() {
            self.check_stop()?;
            let (nodes, mut more) = match self.list_all(dir) {
                Ok(v) => v,
                Err(e) if e.not_found() => continue,
                Err(e) if e.transient() || e.offline() => return Err(e),
                // verweigert: Was darin liegt, ist nicht zu erfahren – also fragen, und alles andere geht weiter
                Err(_) => (Vec::new(), true),
            };
            for n in nodes {
                if self.state.get(n.id).is_some() {
                    continue;
                }
                if self.state.child(dir, &n.name).is_some() {
                    more = true; // gibt es hier unter diesem Namen schon
                    continue;
                }
                self.state.upsert(Self::arriving(&n, None, None, true));
                if n.is_dir {
                    todo.push(n.id);
                }
            }
            self.state.set_more(dir, more);
            self.needs_full_later = true; // bleibt der Ordner doch da, fehlt noch etwas
        }
        Ok(())
    }

    /// Liegt auf dem Server darin mehr, als hier bekannt ist? Dann nicht ohne Nachfrage löschen.
    fn unsure(&self, id: u64) -> bool {
        std::iter::once(id).chain(self.state.descendants(id)).any(|i| self.state.get(i).is_some_and(|e| e.more))
    }

    /// Ein Server-Knoten `r` gegen das, was lokal unter seinem Namen liegt.
    fn reconcile(&mut self, dir: &Path, r: &Node, old: Option<&Entry>, local: Option<LocalEntry>, offline_delete_ok: bool) -> Result<Outcome, ApiError> {
        let path = dir.join(&r.name);
        let e = Entry::from_node(r);
        let Some(l) = local else {
            if let Some(o) = old {
                if offline_delete_ok && !o.partial && o.rev == r.rev && o.parent == e.parent && o.name == e.name && same_node(o, r) {
                    return Ok(Outcome::OfflineDelete);
                }
            }
            self.fs.create_placeholder(dir, &r.name, &meta(&e)).map_err(io_err)?;
            return Ok(if r.is_dir { Outcome::Descend } else { Outcome::Done });
        };
        match l.identity().cloned() {
            Some(id) if id.node == r.id && l.is_dir == r.is_dir => {
                if r.is_dir {
                    if id.rev != r.rev || !l.in_sync() {
                        self.fs.update_placeholder(&path, &meta(&e), false).map_err(io_err)?;
                    }
                    return Ok(Outcome::Descend);
                }
                let content_changed = id.media != e.media;
                if id.rev == r.rev && !content_changed {
                    if !l.in_sync() {
                        self.queue.insert(path);
                    } else {
                        self.apply_pin(&path, &l);
                    }
                } else if content_changed && l.in_sync() && Self::precious(&l) && !(r.rev > id.rev && old.is_some_and(|o| same_node(o, r))) {
                    // die Nummer gehört jetzt einer anderen Datei, oder der Server hat nur noch eine ältere Fassung
                    self.keep_aside(&path, &l)?;
                    self.fs.create_placeholder(dir, &r.name, &meta(&e)).map_err(io_err)?;
                } else if !l.in_sync() && content_changed {
                    self.local_conflict(&path, &l, &e)?;
                } else if !l.in_sync() {
                    // Nur Name/Metadaten auf dem Server geändert, Inhalt lokal geändert: hochladen
                    self.queue.insert(path);
                } else {
                    self.fs.update_placeholder(&path, &meta(&e), content_changed).map_err(io_err)?;
                    if content_changed {
                        if let Some(l2) = self.fs.stat(&path).map_err(io_err)? {
                            self.apply_pin(&path, &l2);
                        }
                    }
                }
                Ok(Outcome::Done)
            }
            Some(other) => {
                // Platzhalter eines anderen Knotens unter diesem Namen
                self.state.displaced(other.node);
                if l.in_sync() && l.is_dir && r.is_dir {
                    self.fs.update_placeholder(&path, &meta(&e), false).map_err(io_err)?;
                    return Ok(Outcome::Descend);
                }
                if l.in_sync() && !l.is_dir {
                    if !self.drop_file(&path, &l)? {
                        self.keep_aside(&path, &l)?;
                    }
                } else if !(l.is_dir && l.in_sync() && self.remove_local_tree(&path)?) {
                    // (ein Ordner, der am Server umgezogen ist: dort entsteht er neu, hier bleibt nur, was noch nicht oben ist)
                    if let Some(l) = self.fs.stat(&path).map_err(io_err)? {
                        self.set_aside(&path, &l)?;
                    }
                }
                self.fs.create_placeholder(dir, &r.name, &meta(&e)).map_err(io_err)?;
                Ok(if r.is_dir { Outcome::Descend } else { Outcome::Done })
            }
            None => match (l.is_dir, r.is_dir) {
                (true, true) => {
                    self.fs.convert_to_placeholder(&path, &ident(&e)).map_err(io_err)?;
                    Ok(Outcome::Descend)
                }
                (false, false) => {
                    let same = match self.hash_file(&path) {
                        Ok((hex, _, size)) => Some(hex) == e.sha256 && size == e.size,
                        Err(_) => false,
                    };
                    if same {
                        self.fs.convert_to_placeholder(&path, &ident(&e)).map_err(io_err)?;
                    } else {
                        self.set_aside(&path, &l)?;
                        self.fs.create_placeholder(dir, &r.name, &meta(&e)).map_err(io_err)?;
                    }
                    Ok(Outcome::Done)
                }
                _ => {
                    self.set_aside(&path, &l)?;
                    self.fs.create_placeholder(dir, &r.name, &meta(&e)).map_err(io_err)?;
                    Ok(if r.is_dir { Outcome::Descend } else { Outcome::Done })
                }
            },
        }
    }

    /// Lokales Element unter einen Konfliktnamen legen und zum Hochladen vormerken.
    fn set_aside(&mut self, path: &Path, l: &LocalEntry) -> Result<PathBuf, ApiError> {
        let dir = path.parent().unwrap_or(&self.cfg.root).to_path_buf();
        if let Some(i) = l.identity() {
            self.state.displaced(i.node);
        }
        if l.placeholder.as_ref().is_some_and(|p| p.hydrated || l.is_dir) {
            self.fs.revert_placeholder(path).map_err(io_err)?;
        }
        let c = self.free_conflict_name(&dir, &l.name);
        let to = dir.join(&c);
        self.fs.rename(path, &to).map_err(io_err)?;
        self.info(&format!("Konfliktkopie: {}", to.display()));
        if self.restoring {
            self.hold_back(&to)?;
        } else {
            self.queue.insert(to.clone());
        }
        Ok(to)
    }

    /// Lokal geändert und auf dem Server geändert: lokale Fassung als Konfliktkopie, Server-Fassung an den Namen.
    fn local_conflict(&mut self, path: &Path, l: &LocalEntry, e: &Entry) -> Result<(), ApiError> {
        self.set_aside(path, l)?;
        let dir = path.parent().unwrap_or(&self.cfg.root).to_path_buf();
        self.fs.create_placeholder(&dir, &e.name, &meta(e)).map_err(io_err)?;
        Ok(())
    }

    fn free_conflict_name(&self, dir: &Path, name: &str) -> String {
        let stamp = names::conflict_stamp((self.clock)());
        for n in 1..1000 {
            let c = names::conflict_name(name, &self.cfg.device_name, &stamp, n);
            if self.fs.stat(&dir.join(&c)).ok().flatten().is_none() {
                return c;
            }
        }
        names::conflict_name(name, &self.cfg.device_name, &stamp, 1000)
    }

    /// Nach dem vollen Durchlauf: lokal verschobene Platzhalter, veraltete
    /// Platzhalter und offline gelöschte Dateien.
    fn resolve_after_scan(&mut self, mut offline: Vec<(u64, PathBuf)>, orphans: Vec<(Identity, PathBuf, LocalEntry)>) -> Result<(), ApiError> {
        for (id, path, l) in orphans {
            if let Some(pos) = offline.iter().position(|(n, _)| *n == id.node) {
                // verschoben, während das Programm nicht lief
                offline.remove(pos);
                self.queue.insert(path);
                continue;
            }
            if l.in_sync() && self.state.get(id.node).is_none_or(|e| self.path_of(e.id).is_some_and(|p| !same_path(&p, &path))) {
                self.remove_local_tree(&path)?;
            } else {
                if l.placeholder.as_ref().is_some_and(|p| p.hydrated || l.is_dir) {
                    self.fs.revert_placeholder(&path).map_err(io_err)?;
                    self.queue.insert(path);
                } else {
                    self.drop_file(&path, &l)?;
                }
            }
        }
        // was schon zur Übertragung ansteht, ist keine neue Löschung
        offline.retain(|(id, _)| !self.deletes.iter().any(|(d, _)| d == id));
        // nur, was sicher hier lag und jetzt fehlt: Der Ordner darüber ist noch da und derselbe
        let seen = offline.len();
        offline.retain(|(id, path)| {
            let parent = self.state.get(*id).map(|e| e.parent);
            matches!(self.fs.stat(path), Ok(None)) && path.parent().zip(parent).is_some_and(|(dir, p)| self.is_here(p, dir))
        });
        self.needs_full_later |= offline.len() < seen;
        if offline.is_empty() {
            return Ok(());
        }
        self.learn(&offline)?;
        let (unsure, offline): (Vec<_>, Vec<_>) = offline.into_iter().partition(|(id, _)| self.unsure(*id));
        if !unsure.is_empty() {
            self.hold(unsure, true);
        }
        if offline.is_empty() {
            return Ok(());
        }
        let filled = offline.iter().any(|(id, _)| !self.state.descendants(*id).is_empty());
        if !self.held.is_empty() || filled || self.count_files(&offline) >= UNSEEN_DELETE_MIN {
            self.hold(offline, true);
            return Ok(());
        }
        for (id, path) in offline {
            self.deletes.push((id, path));
        }
        Ok(())
    }

    fn apply_change(&mut self, c: &Change) -> Result<(), ApiError> {
        if self.state.area(&c.area_id).is_none() {
            return Ok(());
        }
        match &c.node {
            // Drive 1.9: ein Knoten eines Tresor-Ordners zählt wie nicht vorhanden
            Some(n) if !n.deleted && !n.encrypted && n.area_id == c.area_id => self.remote_upsert(n),
            _ => self.remote_gone(c.node_id, &c.area_id),
        }
    }

    fn remote_gone(&mut self, id: u64, area: &str) -> Result<(), ApiError> {
        let Some(e) = self.state.get(id).cloned() else { return Ok(()) };
        if e.area != area {
            return Ok(()); // inzwischen in einem anderen Bereich
        }
        if let Some(path) = self.path_of(id) {
            if let Some(l) = self.fs.stat(&path).map_err(io_err)? {
                if l.identity().is_some_and(|i| i.node == id) {
                    self.state.displaced(id);
                    self.remove_local_tree(&path)?;
                }
            }
        }
        self.state.remove(id);
        Ok(())
    }

    fn remote_upsert(&mut self, n: &Node) -> Result<(), ApiError> {
        let Some(parent) = n.parent_id else { return Ok(()) };
        if self.state.get(parent).is_none() {
            self.needs_full = true;
            return Ok(());
        }
        if !names::is_valid_name(&n.name) {
            self.error("name_unsupported", &format!("„{}“ ist unter Windows kein gültiger Name", n.name), None);
            if self.state.get(n.id).is_none() {
                self.state.upsert(Self::arriving(n, None, None, true));
            }
            return Ok(());
        }
        let old = self.state.get(n.id).cloned();
        let old_path = self.path_of(n.id);
        let Some(dir) = self.path_of(parent) else { return Ok(()) };
        let new_path = dir.join(&n.name);
        // der Platz ist hier noch belegt (ein Name, den nur der Server unterscheidet, oder die andere Änderung kommt noch)
        if self.state.child(parent, &n.name).is_some_and(|o| o.id != n.id && self.is_here(o.id, &new_path)) {
            self.needs_full = true;
            return Ok(());
        }
        if let (Some(_), Some(op)) = (&old, &old_path) {
            if op != &new_path {
                if let Some(l) = self.fs.stat(op).map_err(io_err)? {
                    if l.identity().is_some_and(|i| i.node == n.id) {
                        match self.fs.stat(&new_path).map_err(io_err)? {
                            None => self.fs.rename(op, &new_path).map_err(io_err)?,
                            Some(t) if same_path(op, &new_path) && t.identity().is_some_and(|i| i.node == n.id) => {
                                self.fs.rename(op, &new_path).map_err(io_err)?; // nur Groß/Klein
                            }
                            Some(_) => {
                                self.needs_full = true;
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }
        let local = self.fs.stat(&new_path).map_err(io_err)?;
        let fresh = self.state.get(parent).is_none_or(|p| p.partial);
        let e = Self::arriving(n, old.as_ref(), local.as_ref(), fresh);
        let fill = e.partial;
        self.state.upsert(e);
        let done = self.reconcile(&dir, n, old.as_ref(), local, false);
        if done.is_err() {
            self.not_placed(n.id, old.as_ref(), &new_path);
        }
        if let Outcome::Descend = done? {
            if fill {
                // neuer (oder hereinverschobener) Ordner, oder noch nicht ganz da: Inhalt holen
                let (mut o, mut orph) = (Vec::new(), Vec::new());
                self.populate(n.id, false, &mut o, &mut orph)?;
                self.resolve_after_scan(o, orph)?;
            }
        } else {
            self.state.set_partial(n.id, false);
        }
        Ok(())
    }

    /// Lokal entfernen, was abgeglichen ist (`drop_file`); Geändertes und Neues bleibt
    /// (als normale Datei) und wird später neu hochgeladen.
    fn remove_local_tree(&mut self, path: &Path) -> Result<bool, ApiError> {
        let Some(l) = self.fs.stat(path).map_err(io_err)? else { return Ok(true) };
        if !l.is_dir {
            if l.in_sync() {
                let gone = self.drop_file(path, &l)?;
                if !gone {
                    self.keep(path, &l)?;
                }
                return Ok(gone);
            }
            if l.placeholder.is_some() {
                self.fs.revert_placeholder(path).map_err(io_err)?;
            }
            self.queue.insert(path.to_path_buf());
            return Ok(false);
        }
        let mut all = true;
        for c in self.list(path)? {
            all &= self.remove_local_tree(&path.join(&c.name))?;
        }
        if all {
            self.fs.remove_dir(path).map_err(io_err)?;
        } else if l.placeholder.is_some() {
            self.fs.revert_placeholder(path).map_err(io_err)?;
        }
        Ok(all)
    }

    // ───────────────────────── lokal → Server ─────────────────────────

    /// Pfad aus der Dateisystem-Beobachtung vormerken.
    pub fn queue_local(&mut self, path: PathBuf) {
        self.queue.insert(path);
        self.update_pending();
    }

    /// NOTIFY_DELETE (bereits bestätigt): Knoten in den Papierkorb, sobald der Pfad weg ist.
    pub fn note_deleted(&mut self, node: u64, path: PathBuf) {
        self.deletes.push((node, path));
        self.update_pending();
    }

    /// Alle vorgemerkten Pfade abarbeiten (Eltern vor Kindern).
    pub fn process_local(&mut self) -> Result<(), ApiError> {
        if !self.checked {
            self.update_pending();
            return Err(if self.reset { self.server_reset() } else { ApiError::network("noch nicht abgeglichen") });
        }
        let retry = std::mem::take(&mut self.retry);
        self.queue.extend(retry);
        if self.locked() {
            self.update_pending();
            return Err(ApiError::new(Some(423), "device_locked", "Drive hat dieses Gerät gestoppt"));
        }
        if self.shared.suspect.read().is_ok_and(|s| s.is_some()) || self.check_suspect()? {
            self.update_pending();
            return Ok(());
        }
        self.allow_suspect = false;
        while let Some(path) = self.queue.pop_first() {
            self.update_pending();
            self.check_stop()?;
            match self.process_path(&path) {
                Ok(()) => {}
                Err(e) if e.code == "busy" => {
                    self.retry.insert(path);
                }
                Err(e) if e.transient() || e.code == "cancelled" || self.note_locked(&e) => {
                    self.queue.insert(path);
                    self.update_pending();
                    return Err(e);
                }
                Err(e) => self.error(&e.code, &e.message, Some(&path)),
            }
        }
        let waiting = self.deletes.clone();
        self.learn(&waiting)?;
        let (mut deletes, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.deletes).into_iter().partition(|(id, _)| self.is_confirmed(*id));
        if !deletes.is_empty() {
            let files = self.count_files(&deletes);
            self.recent_deletes.push_back((std::time::Instant::now(), files));
        }
        let (unsure, rest): (Vec<_>, Vec<_>) = rest.into_iter().partition(|(id, _)| self.unsure(*id));
        if !rest.is_empty() {
            let now = std::time::Instant::now();
            while self.recent_deletes.front().is_some_and(|(t, _)| now.duration_since(*t) > MASS_DELETE_WINDOW) {
                self.recent_deletes.pop_front();
            }
            let recent: usize = self.recent_deletes.iter().map(|(_, n)| n).sum();
            let files = self.count_files(&rest);
            if !self.held.is_empty() || self.is_mass(files + recent) {
                self.hold(rest, false);
            } else {
                self.recent_deletes.push_back((now, files));
                deletes.extend(rest);
            }
        }
        if !unsure.is_empty() {
            self.hold(unsure, false);
        }
        for (i, (node, path)) in deletes.iter().enumerate() {
            if let Err(e) = self.process_delete(*node, path) {
                if e.transient() || self.note_locked(&e) {
                    self.deletes.extend(deletes[i..].iter().cloned());
                    self.update_pending();
                    return Err(e);
                }
                self.error(&e.code, &e.message, Some(path));
            }
            self.confirmed.remove(node);
        }
        self.ent_cache.clear();
        self.update_pending();
        Ok(())
    }

    /// Die lokale Prüfung vor dem Hochladen (guard.rs): viele bestehende Dateien plötzlich
    /// hoch-entropisch oder auf eine Ransomware-Endung umbenannt → nichts hoch, Nachfrage.
    fn check_suspect(&mut self) -> Result<bool, ApiError> {
        let now = std::time::Instant::now();
        while self.recent_suspect.front().is_some_and(|(t, _, _, _)| now.duration_since(*t) > SUSPECT_WINDOW) {
            self.recent_suspect.pop_front();
        }
        if self.allow_suspect {
            self.recent_suspect.clear();
            return Ok(false);
        }
        if self.queue.is_empty() {
            return Ok(false);
        }
        let mut items: Vec<(String, String)> = Vec::new();
        let mut dirs: HashMap<String, PathBuf> = self.recent_suspect.iter().map(|(_, d, _, p)| (d.clone(), p.clone())).collect();
        let (mut by_ent, mut by_ext) = (0usize, 0usize);
        for path in self.queue.clone() {
            let Some(l) = self.fs.stat(&path).map_err(io_err)? else { continue };
            if l.is_dir {
                continue;
            }
            let dir = path.parent().unwrap_or(&self.cfg.root).to_path_buf();
            let dkey = dir.to_string_lossy().to_lowercase();
            let suspicious = match l.identity().and_then(|i| self.state.get(i.node)).cloned() {
                Some(e) if !e.is_dir => {
                    if e.name != l.name && guard::ransom_rename(&l.name, std::slice::from_ref(&e.name)) {
                        by_ext += 1;
                        true
                    } else if !l.in_sync() {
                        let ent = self.file_entropy(&path);
                        if let Some(v) = ent {
                            self.ent_cache.insert(path.clone(), v);
                        }
                        let hit = guard::suspicious_change(&l.name, ent, e.ent.map(guard::from_milli));
                        by_ent += usize::from(hit);
                        hit
                    } else {
                        false
                    }
                }
                Some(_) => false,
                None => {
                    let siblings: Vec<String> = self
                        .rel(&dir)
                        .and_then(|r| self.state.lookup(r))
                        .map(|id| self.state.children_of(id).iter().filter(|c| !c.is_dir).map(|c| c.name.clone()).collect())
                        .unwrap_or_default();
                    let hit = guard::ransom_rename(&l.name, &siblings);
                    by_ext += usize::from(hit);
                    hit
                }
            };
            if suspicious {
                items.push((dkey.clone(), l.name.clone()));
                dirs.insert(dkey, dir);
            }
        }
        let files_in = |d: &str| -> usize {
            dirs.get(d)
                .and_then(|p| self.rel(p))
                .and_then(|r| self.state.lookup(r))
                .map(|id| self.state.children_of(id).iter().filter(|c| !c.is_dir).count())
                .unwrap_or(0)
        };
        let fresh = items.len();
        let mut all: Vec<(String, String)> = self.recent_suspect.iter().map(|(_, d, n, _)| (d.clone(), n.clone())).collect();
        all.extend(items.iter().cloned());
        let t = guard::trips(&all, files_in);
        if !t.trip {
            for (d, n) in items.into_iter().take(fresh) {
                let p = dirs.get(&d).cloned().unwrap_or_default();
                self.recent_suspect.push_back((now, d, n, p));
            }
            return Ok(false);
        }
        let why = if by_ext > by_ent { "extension" } else { "entropy" };
        let msg = format!("{} Dateien ungewöhnlich geändert ({why}) – nichts hochgeladen, wartet auf Bestätigung", t.count);
        self.error("suspect", &msg, None);
        if let Ok(mut s) = self.shared.suspect.write() {
            *s = Some(Suspect { count: t.count as u64, sample: t.sample, why: why.into() });
        }
        Ok(true)
    }

    /// Nach „Rückgängig machen“: eine lokal geänderte Datei bekommt die Fassung aus Drive,
    /// die lokale bleibt als zurückgehaltene Konfliktkopie; neue lokale Dateien werden zurückgehalten.
    fn restore_path(&mut self, path: &Path) -> Result<(), ApiError> {
        let Some(l) = self.fs.stat(path).map_err(io_err)? else { return Ok(()) };
        if l.is_dir {
            return Ok(());
        }
        match l.identity().and_then(|i| self.state.get(i.node)).cloned() {
            Some(e) if !e.is_dir && !l.in_sync() => {
                let (hex, _, size) = self.hash_file(path)?;
                if e.sha256.as_deref() == Some(hex.as_str()) && e.size == size {
                    self.fs.update_placeholder(path, &meta(&e), false).map_err(io_err)?;
                    return Ok(());
                }
                // die Drive-Fassung an den Namen, die lokale daneben (zurückgehalten)
                let cur = self.path_of(e.id).unwrap_or_else(|| path.to_path_buf());
                self.set_aside(path, &l)?;
                if let Some(dir) = cur.parent() {
                    if self.fs.stat(&cur).map_err(io_err)?.is_none() {
                        self.fs.create_placeholder(dir, &e.name, &meta(&e)).map_err(io_err)?;
                    }
                    let here = self.is_here(e.id, &cur);
                    self.state.set_partial(e.id, !here);
                }
                Ok(())
            }
            Some(_) => Ok(()),
            None => self.hold_back(path),
        }
    }

    fn process_delete(&mut self, node: u64, path: &Path) -> Result<(), ApiError> {
        if let Some(l) = self.fs.stat(path).map_err(io_err)? {
            if l.identity().is_some_and(|i| i.node == node) {
                return Ok(()); // doch noch da
            }
        }
        let Some(e) = self.state.get(node).cloned() else { return Ok(()) };
        if !self.writable_area(&e.area) {
            self.needs_full = true; // wiederherstellen
            return Err(ApiError::new(Some(403), "read_only", "Nur Lesen – nicht gelöscht"));
        }
        // die Nummer kann inzwischen einer anderen Datei gehören
        match self.remote.node(node) {
            Ok(n) if !same_node(&e, &n) => {
                self.needs_full = true;
                return Ok(());
            }
            Ok(_) => {}
            Err(x) if x.not_found() => {}
            Err(x) => return Err(x),
        }
        match self.remote.trash(node) {
            Ok(()) => {}
            Err(err) if err.not_found() => {}
            Err(err) if err.forbidden() => {
                self.needs_full = true;
                return Err(err);
            }
            Err(err) => return Err(err),
        }
        self.state.remove(node);
        self.info(&format!("Gelöscht (Papierkorb): {}", path.display()));
        Ok(())
    }

    fn process_path(&mut self, path: &Path) -> Result<(), ApiError> {
        let Some(rel) = self.rel(path).map(Path::to_path_buf) else { return Ok(()) };
        let comps: Vec<String> = rel.iter().map(|c| c.to_string_lossy().to_string()).collect();
        let Some(name) = comps.last().cloned() else { return Ok(()) };
        let Some(l) = self.fs.stat(path).map_err(io_err)? else { return Ok(()) };
        if comps.len() == 1 {
            if self.state.area_by_dir(&name).is_none() && !names::is_ignored(&name) {
                self.error("outside_area", "Nur in den Ordnern der Bereiche wird abgeglichen", Some(path));
            }
            if l.is_dir {
                if let Some(a) = self.state.area_by_dir(&name).cloned() {
                    self.pin_dir(&a.root_id.clone());
                }
            }
            return Ok(());
        }
        if names::is_ignored(&name) {
            return Ok(());
        }
        if !names::is_valid_name(&name) {
            self.error("name_unsupported", "Name wird vom Server nicht angenommen", Some(path));
            return Ok(());
        }
        if self.is_held(path, &l) {
            return Ok(()); // nach „Rückgängig machen“ zurückgehalten
        }
        if self.restoring {
            return self.restore_path(path);
        }
        let parent_path = path.parent().unwrap_or(&self.cfg.root).to_path_buf();
        let Some(parent_id) = self.dir_id_for(&parent_path)? else { return Ok(()) };
        let area = self.state.get(parent_id).map(|e| e.area.clone()).unwrap_or_default();
        let writable = self.writable_area(&area);
        match l.identity().cloned() {
            Some(id) => match self.state.get(id.node).cloned() {
                Some(e) => {
                    let cur = self.path_of(e.id);
                    if cur.as_ref().is_none_or(|c| c.as_os_str() != path.as_os_str()) {
                        if !writable || !self.writable_area(&e.area) {
                            self.error("read_only", "Nur Lesen – Umbenennen/Verschieben nicht übertragen", Some(path));
                            return Ok(());
                        }
                        self.remote_move(&e, parent_id, &name, path)?;
                    }
                    if !l.is_dir && !l.in_sync() {
                        if !writable {
                            self.error("read_only", "Nur Lesen – Änderung nicht hochgeladen", Some(path));
                            return Ok(());
                        }
                        self.upload_version(path, &l, &id)?;
                    } else if l.is_dir {
                        if !l.in_sync() {
                            self.fs.set_in_sync(path, true).map_err(io_err)?;
                        }
                        self.pin_dir(&e.id);
                    } else {
                        self.apply_pin(path, &l);
                    }
                    self.clear_error(path);
                    Ok(())
                }
                None => {
                    // Platzhalter eines unbekannten Knotens: als neue Datei behandeln
                    let hydrated = l.placeholder.as_ref().is_some_and(|p| p.hydrated);
                    if !l.is_dir && !hydrated {
                        self.drop_file(path, &l)?;
                        return Ok(());
                    }
                    self.fs.revert_placeholder(path).map_err(io_err)?;
                    let l = self.fs.stat(path).map_err(io_err)?.unwrap_or(l);
                    self.new_local(path, parent_id, &name, &l, writable)
                }
            },
            None => self.new_local(path, parent_id, &name, &l, writable),
        }
    }

    fn new_local(&mut self, path: &Path, parent_id: u64, name: &str, l: &LocalEntry, writable: bool) -> Result<(), ApiError> {
        if !writable {
            self.error("read_only", "Nur Lesen – nicht hochgeladen", Some(path));
            return Ok(());
        }
        if l.is_dir {
            self.adopt_new_dir(path, parent_id, name)?;
        } else {
            self.upload_new(path, parent_id, name, l)?;
        }
        self.clear_error(path);
        Ok(())
    }

    /// ID des Server-Ordners für einen lokalen Ordner (legt ihn bei Bedarf an).
    fn dir_id_for(&mut self, dir: &Path) -> Result<Option<u64>, ApiError> {
        if same_path(dir, &self.cfg.root) {
            return Ok(None);
        }
        let Some(l) = self.fs.stat(dir).map_err(io_err)? else { return Ok(None) };
        if !l.is_dir {
            return Ok(None);
        }
        if let Some(i) = l.identity() {
            if self.state.get(i.node).is_some_and(|e| e.is_dir) {
                return Ok(Some(i.node));
            }
        }
        if let Some(id) = self.rel(dir).and_then(|r| self.state.lookup(r)) {
            if self.state.get(id).is_some_and(|e| e.is_dir) {
                return Ok(Some(id));
            }
        }
        // ein neuer lokaler Ordner: zuerst er
        let depth = self.rel(dir).map(|r| r.components().count()).unwrap_or(0);
        if depth < 2 {
            return Ok(None);
        }
        self.process_path(dir)?;
        Ok(self.fs.stat(dir).map_err(io_err)?.and_then(|l| l.identity().map(|i| i.node)).filter(|id| self.state.get(*id).is_some()))
    }

    fn adopt_new_dir(&mut self, path: &Path, parent_id: u64, name: &str) -> Result<(), ApiError> {
        let mut known_there = false;
        let node = match self.remote.mkdir(parent_id, name) {
            Ok(n) => n,
            Err(e) if e.code == "exists" => match e
                .current
                .clone()
                .map(|b| *b)
                .or_else(|| self.list_all(parent_id).ok().and_then(|(v, _)| v.into_iter().find(|n| names::same_name(&n.name, name))))
            {
                // nie in einen Tresor-Ordner (Drive 1.9) – dann wie eine Datei im Weg: lokal umbenennen
                Some(c) if c.is_dir && !c.encrypted => {
                    known_there = true;
                    c
                }
                _ => {
                    // eine Datei dieses Namens auf dem Server: Ordner lokal umbenennen
                    let l = self.fs.stat(path).map_err(io_err)?.ok_or_else(|| ApiError::new(None, "local_io", "gone"))?;
                    self.set_aside(path, &l)?;
                    return Ok(());
                }
            },
            Err(e) => return Err(e),
        };
        self.fs.convert_to_placeholder(path, &ident(&Entry::from_node(&node))).map_err(io_err)?;
        // gab es ihn am Server schon, ohne dass er hier war: sein Inhalt kommt noch
        let partial = known_there && self.state.get(node.id).is_none_or(|e| e.partial);
        self.needs_full_later |= partial;
        self.state.upsert(Entry { partial, ..Entry::from_node(&node) });
        self.info(&format!("Ordner angelegt: {}", path.display()));
        for c in self.fs.list(path).map_err(io_err)? {
            self.queue.insert(path.join(c.name));
        }
        Ok(())
    }

    fn hash_file(&self, path: &Path) -> Result<(String, [u8; 32], u64), ApiError> {
        let mut r = self.fs.open_read(path).map_err(|e| {
            if e.kind() == io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(32) || e.raw_os_error() == Some(33) {
                ApiError::new(None, "busy", "file in use")
            } else {
                io_err(e)
            }
        })?;
        let size = r.len();
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1024 * 1024];
        let mut off = 0u64;
        while off < size {
            let n = r.read_at(off, &mut buf).map_err(io_err)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            off += n as u64;
        }
        let sha: [u8; 32] = h.finalize().into();
        Ok((sha.iter().map(|b| format!("{b:02x}")).collect(), sha, size))
    }

    fn upload_media(&mut self, path: &Path, sha: &[u8; 32]) -> Result<String, ApiError> {
        let inner = self.fs.open_read(path).map_err(|e| {
            if e.kind() == io::ErrorKind::PermissionDenied {
                ApiError::new(None, "busy", "file in use")
            } else {
                io_err(e)
            }
        })?;
        let shared = self.shared.clone();
        let mut r = StopReader { inner, stop: &shared.stop };
        shared.transferring.fetch_add(1, Ordering::Relaxed);
        let res = self.remote.upload(&mut r, sha, &mut |_, _| {});
        shared.transferring.fetch_sub(1, Ordering::Relaxed);
        match res {
            Err(e) if shared.stop.load(Ordering::Relaxed) => Err(ApiError { code: "cancelled".into(), ..e }),
            Err(e) if e.code == "changed" => Err(ApiError::new(None, "busy", "file changed while uploading")),
            r => r,
        }
    }

    /// Nach dem Hochladen: Platzhalter, wenn die Datei unverändert ist, sonst noch einmal.
    fn finish_upload(&mut self, path: &Path, before: &LocalEntry, node: &Node, existing_placeholder: bool) -> Result<(), ApiError> {
        let e = Entry::from_node(node);
        self.state.upsert(e.clone());
        let now = self.fs.stat(path).map_err(io_err)?;
        let unchanged = now.as_ref().is_some_and(|n| n.size == before.size && n.mtime_ms == before.mtime_ms);
        if now.is_none() {
            return Ok(());
        }
        if existing_placeholder {
            self.fs.update_placeholder(path, &meta(&e), false).map_err(io_err)?;
        } else {
            self.fs.convert_to_placeholder(path, &ident(&e)).map_err(io_err)?;
        }
        if !unchanged {
            // währenddessen erneut geändert: als neue Fassung auf dieser Grundlage
            self.fs.set_in_sync(path, false).map_err(io_err)?;
            self.queue.insert(path.to_path_buf());
        }
        Ok(())
    }

    fn upload_new(&mut self, path: &Path, parent_id: u64, name: &str, l: &LocalEntry) -> Result<(), ApiError> {
        if l.size == 0 && !self.empty_ok() {
            // Ältere Drives nehmen keine leeren Dateien an; sobald Inhalt da ist, geht sie hoch.
            return Ok(());
        }
        let (hex, sha, size) = self.hash_file(path)?;
        let chk = self.remote.check(parent_id, name, &hex, size)?;
        if chk.same {
            if let Some(n) = chk.node {
                self.state.upsert(Entry::from_node(&n));
                self.fs.convert_to_placeholder(path, &ident(&Entry::from_node(&n))).map_err(io_err)?;
                return Ok(());
            }
        }
        let (media, empty) = if size == 0 { (None, Some(0)) } else { (Some(self.upload_media(path, &sha)?), None) };
        let ent = if size > 0 { self.file_entropy(path) } else { None };
        let req = CommitRequest {
            media_id: media,
            size: empty,
            parent_id,
            name: name.to_string(),
            base_rev: None,
            mtime: Some(l.mtime_ms).filter(|m| *m > 0),
            on_conflict: None,
            entropy: ent.filter(|_| self.guard_ok()),
        };
        match self.remote.commit(&req) {
            Ok(node) => {
                self.info(&format!("Hochgeladen: {}", path.display()));
                self.finish_upload(path, l, &node, false)?;
                self.keep_entropy(node.id, ent);
                Ok(())
            }
            Err(e) if e.status == Some(409) => self.commit_as_conflict(path, l, req, e.current.map(|b| *b), false),
            Err(e) => Err(e),
        }
    }

    /// Der Name ist auf dem Server belegt: lokale Fassung als Konfliktkopie
    /// hochladen, die Server-Fassung bekommt den Namen.
    fn commit_as_conflict(
        &mut self,
        path: &Path,
        l: &LocalEntry,
        mut req: CommitRequest,
        current: Option<Node>,
        was_placeholder: bool,
    ) -> Result<(), ApiError> {
        let dir = path.parent().unwrap_or(&self.cfg.root).to_path_buf();
        // die Fassung vom Server liegt hier erst wieder, wenn alles Folgende gelungen ist
        for id in l.identity().map(|i| i.node).into_iter().chain(current.as_ref().map(|c| c.id)) {
            self.state.displaced(id);
        }
        let later = std::mem::replace(&mut self.needs_full_later, true);
        if was_placeholder {
            self.fs.revert_placeholder(path).map_err(io_err)?;
        }
        let cname = self.free_conflict_name(&dir, &l.name);
        let cpath = dir.join(&cname);
        self.fs.rename(path, &cpath).map_err(io_err)?;
        req.name = cname;
        req.base_rev = None;
        req.on_conflict = Some("rename".into());
        let node = self.remote.commit(&req)?;
        let mut final_path = cpath.clone();
        if !names::same_name(&node.name, &req.name) || node.name != req.name {
            final_path = dir.join(&node.name);
            self.fs.rename(&cpath, &final_path).map_err(io_err)?;
        }
        let before = LocalEntry { name: node.name.clone(), ..l.clone() };
        self.finish_upload(&final_path, &before, &node, false)?;
        self.info(&format!("Konflikt: lokale Fassung als {}", final_path.display()));
        match current {
            Some(cur) if !cur.deleted => {
                let e = Entry::from_node(&cur);
                self.state.upsert(Entry { partial: true, ..e.clone() });
                if self.fs.stat(path).map_err(io_err)?.is_none() {
                    self.fs.create_placeholder(&dir, &cur.name, &meta(&e)).map_err(io_err)?;
                }
                let here = self.is_here(e.id, &dir.join(&cur.name));
                self.state.set_partial(e.id, !here);
                self.needs_full_later = later || !here;
            }
            _ => self.needs_full = true,
        }
        Ok(())
    }

    fn upload_version(&mut self, path: &Path, l: &LocalEntry, id: &Identity) -> Result<(), ApiError> {
        let Some(e) = self.state.get(id.node).cloned() else { return Ok(()) };
        let (hex, sha, size) = self.hash_file(path)?;
        if size == 0 && !self.empty_ok() {
            self.error("empty_file", "Leere Dateien werden nicht hochgeladen", Some(path));
            return Ok(());
        }
        if e.sha256.as_deref() == Some(hex.as_str()) && e.size == size {
            self.fs.update_placeholder(path, &meta(&e), false).map_err(io_err)?;
            return Ok(());
        }
        let (media, empty) = if size == 0 { (None, Some(0)) } else { (Some(self.upload_media(path, &sha)?), None) };
        let ent = if size > 0 { self.file_entropy(path) } else { None };
        // Konflikt nur, wenn sich der Inhalt auf dem Server seit unserer Fassung geändert hat.
        let base = if e.media == id.media { e.rev } else { id.rev };
        let req = CommitRequest {
            media_id: media,
            size: empty,
            parent_id: e.parent,
            name: e.name.clone(),
            base_rev: Some(base),
            mtime: Some(l.mtime_ms).filter(|m| *m > 0),
            on_conflict: None,
            entropy: ent.filter(|_| self.guard_ok()),
        };
        match self.remote.commit(&req) {
            Ok(node) => {
                self.info(&format!("Neue Fassung hochgeladen: {}", path.display()));
                self.finish_upload(path, l, &node, true)?;
                self.keep_entropy(node.id, ent);
                Ok(())
            }
            Err(err) if err.status == Some(409) => self.commit_as_conflict(path, l, req, err.current.map(|b| *b), true),
            Err(err) => Err(err),
        }
    }

    /// Die Entropie der hochgeladenen Fassung im Zustand (Vergleich bei der nächsten Änderung).
    fn keep_entropy(&mut self, id: u64, ent: Option<f64>) {
        if let Some(mut e) = self.state.get(id).cloned() {
            e.ent = ent.map(guard::milli);
            self.state.upsert(e);
        }
    }

    fn remote_move(&mut self, e: &Entry, parent_id: u64, name: &str, path: &Path) -> Result<(), ApiError> {
        let name_arg = (e.name != name).then_some(name);
        let parent_arg = (e.parent != parent_id).then_some(parent_id);
        if name_arg.is_none() && parent_arg.is_none() {
            return Ok(());
        }
        match self.remote.update_node(e.id, name_arg, parent_arg) {
            Ok(node) => {
                let ne = Entry { partial: e.partial, ..Entry::from_node(&node) };
                self.state.upsert(ne.clone());
                self.fs.update_placeholder(path, &meta(&ne), false).map_err(io_err)?;
                self.info(&format!("Verschoben/umbenannt: {}", path.display()));
                Ok(())
            }
            Err(err) if err.code == "exists" => {
                // Ziel auf dem Server belegt: lokal einen freien Namen nehmen und noch einmal
                let dir = path.parent().unwrap_or(&self.cfg.root).to_path_buf();
                let c = self.free_conflict_name(&dir, name);
                let to = dir.join(&c);
                self.fs.rename(path, &to).map_err(io_err)?;
                let node = self.remote.update_node(e.id, Some(&c), parent_arg)?;
                let ne = Entry { partial: e.partial, ..Entry::from_node(&node) };
                self.state.upsert(ne.clone());
                self.fs.update_placeholder(&to, &meta(&ne), false).map_err(io_err)?;
                Ok(())
            }
            Err(err) if err.forbidden() => {
                if let Some(back) = self.path_of(e.id) {
                    if self.fs.stat(&back).map_err(io_err)?.is_none() {
                        let _ = self.fs.rename(path, &back);
                    }
                }
                Err(err)
            }
            Err(err) if err.not_found() => {
                self.needs_full = true;
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    // ───────────────────────── Massenlöschung ─────────────────────────

    /// Dateien, die mit diesen Knoten gelöscht würden (Ordner: alle Dateien darunter).
    fn count_files(&self, items: &[(u64, PathBuf)]) -> usize {
        let mut seen = HashSet::new();
        let mut n = 0;
        for (id, _) in items {
            for i in std::iter::once(*id).chain(self.state.descendants(*id)) {
                if seen.insert(i) && self.state.get(i).is_some_and(|e| !e.is_dir) {
                    n += 1;
                }
            }
        }
        n.max(items.len().min(1))
    }

    fn is_mass(&self, files: usize) -> bool {
        let all = self.state.files().max(1);
        files > MASS_DELETE_MAX || (files >= MASS_DELETE_MIN && files as f64 > MASS_DELETE_RATIO * all as f64)
    }

    fn hold(&mut self, items: Vec<(u64, PathBuf)>, offline: bool) {
        for (id, path) in items {
            if !self.held.iter().any(|(h, _)| *h == id) {
                self.held.push((id, path));
                self.confirmed.clear(); // eine andere Frage: die frühere Antwort gilt nicht weiter
            }
        }
        self.held_offline |= offline;
        let files = self.count_files(&self.held.clone());
        let msg = if self.held_offline {
            format!("{files} Dateien wurden gelöscht, während das Programm nicht lief – wartet auf Bestätigung")
        } else {
            format!("{files} Dateien wurden im Explorer gelöscht – wartet auf Bestätigung")
        };
        self.error("mass_delete", &msg, None);
        self.publish_held();
        self.update_pending();
    }

    /// Die Dateien eines gelöschten Eintrags (ein Ordner: alles darunter).
    fn files_of(&self, id: u64) -> HashSet<u64> {
        std::iter::once(id).chain(self.state.descendants(id)).filter(|i| self.state.get(*i).is_some_and(|e| !e.is_dir)).collect()
    }

    /// Bestätigt, und es geht um keine Datei mehr als in der Frage?
    fn is_confirmed(&self, id: u64) -> bool {
        self.confirmed.get(&id).is_some_and(|asked| self.files_of(id).is_subset(asked))
    }

    /// Kurzer Name der Frage: um welche Einträge und Dateien es geht.
    fn asked_sum(&self) -> String {
        let mut h = Sha256::new();
        for (id, files) in self.asked.iter().collect::<std::collections::BTreeMap<_, _>>() {
            h.update(format!("{id}:"));
            for f in files.iter().collect::<BTreeSet<_>>() {
                h.update(format!("{f},"));
            }
        }
        h.finalize().iter().take(8).map(|b| format!("{b:02x}")).collect()
    }

    fn publish_held(&mut self) {
        self.asked = self.held.iter().map(|(id, _)| (*id, self.files_of(*id))).collect();
        let info = if self.held.is_empty() {
            None
        } else {
            Some(MassDelete {
                files: self.count_files(&self.held) as u64,
                items: self.held.len() as u64,
                offline: self.held_offline,
                sample: self.held.iter().take(5).map(|(_, p)| p.to_string_lossy().to_string()).collect(),
                sum: self.asked_sum(),
            })
        };
        if let Ok(mut h) = self.shared.held.write() {
            *h = info;
        }
    }

    /// Die Antwort auf die Nachfrage: `apply` = an den Server (Papierkorb),
    /// sonst lokal wiederherstellen (Platzhalter „nur online“).
    /// `sum`: die Frage, die gezeigt wurde; ist es inzwischen eine andere, gilt die Antwort nicht (`changed`).
    /// Wartet nichts, gibt es nichts zu bestätigen (`not_pending`).
    pub fn decide_deletes(&mut self, apply: bool, sum: Option<&str>) -> Result<usize, ApiError> {
        if self.held.is_empty() {
            return Err(ApiError::new(None, "not_pending", "Es wartet keine Löschung auf eine Antwort"));
        }
        if sum.is_some_and(|s| s != self.asked_sum()) {
            return Err(ApiError::new(None, "changed", "Die Frage ist inzwischen eine andere"));
        }
        let held = std::mem::take(&mut self.held);
        let n = held.len();
        let mut result = Ok(n);
        if apply {
            let files = self.count_files(&held);
            self.confirmed = std::mem::take(&mut self.asked);
            self.info(&format!("Massenlöschung bestätigt: {files} Dateien in den Papierkorb"));
            self.deletes.extend(held);
        } else {
            let mut failed = None;
            for (id, path) in &held {
                if let Err(e) = self.restore_deleted(*id, path) {
                    self.error(&e.code, &e.message, Some(path));
                    failed = Some(e);
                }
            }
            // erst danach zählen: was in einem Ordner lag, kommt mit ihm zurück
            let missing: Vec<_> = held.into_iter().filter(|(id, path)| !self.is_back(*id, path)).collect();
            let back = n - missing.len();
            self.info(&format!("Massenlöschung: {back} von {n} Einträgen wiederhergestellt"));
            if !missing.is_empty() {
                let why = failed.map(|e| format!(": {}", e.message)).unwrap_or_default();
                result = Err(ApiError::new(None, "not_restored", format!("{} von {n} Einträgen nicht wiederhergestellt{why}", missing.len())));
            }
            // was es in Drive noch gibt, wartet weiter auf eine Antwort
            self.held = missing.into_iter().filter(|(id, _)| self.state.get(*id).is_some()).collect();
        }
        if self.held.is_empty() {
            self.held_offline = false;
            self.errors.retain(|e| e.code != "mass_delete");
        }
        self.publish_held();
        self.update_pending();
        result
    }

    /// Der Ort eines Eintrags: laut Zustand (inzwischen verschoben oder umbenannt), sonst der alte.
    fn place_of(&self, id: u64, path: &Path) -> PathBuf {
        self.state.get(id).and_then(|e| Some(self.path_of(e.parent)?.join(&e.name))).unwrap_or_else(|| path.to_path_buf())
    }

    fn is_back(&self, id: u64, path: &Path) -> bool {
        self.fs.stat(&self.place_of(id, path)).is_ok_and(|l| l.is_some())
    }

    fn restore_deleted(&mut self, id: u64, path: &Path) -> Result<(), ApiError> {
        let Some(e) = self.state.get(id).cloned() else { return Ok(()) };
        let place = self.place_of(id, path);
        let Some(dir) = place.parent() else { return Ok(()) };
        // schon da, oder der Ordner darüber ist selbst eine wiederhergestellte Löschung (kommt mit)
        if self.fs.stat(&place).map_err(io_err)?.is_some() || self.fs.stat(dir).map_err(io_err)?.is_none() {
            return Ok(());
        }
        self.fs.create_placeholder(dir, &e.name, &meta(&e)).map_err(io_err)?;
        if e.is_dir {
            let (mut o, mut orph) = (Vec::new(), Vec::new());
            self.populate(id, false, &mut o, &mut orph)?;
        } else {
            self.state.set_partial(id, false);
        }
        Ok(())
    }

    // ───────────────────────── Abmelden: was noch fehlt ─────────────────────────

    /// Lokale Änderungen, die noch nicht auf dem Server sind: neue Dateien und
    /// Ordner, geänderte Platzhalter (nicht „in sync“). Gesperrte und
    /// Zwischendateien zählen nicht. Höchstens `max` Pfade.
    pub fn unsynced(&self, max: usize) -> (usize, Vec<PathBuf>) {
        let mut count = 0;
        let mut out = Vec::new();
        let mut stack: Vec<PathBuf> = self.state.areas.iter().map(|a| self.cfg.root.join(&a.dir)).collect();
        while let Some(dir) = stack.pop() {
            let Ok(list) = self.list(&dir) else {
                // nicht lesbar: lieber einmal zu viel nennen
                count += 1;
                out.push(dir);
                continue;
            };
            for l in list {
                if names::is_ignored(&l.name) {
                    continue;
                }
                let path = dir.join(&l.name);
                let open = match &l.placeholder {
                    None => !l.is_dir || self.fs.list(&path).map(|v| v.iter().all(|c| names::is_ignored(&c.name))).unwrap_or(false),
                    Some(ph) => !l.is_dir && !ph.in_sync,
                };
                if open {
                    count += 1;
                    if out.len() < max {
                        out.push(path.clone());
                    }
                }
                if l.is_dir {
                    stack.push(path);
                }
            }
        }
        (count, out)
    }

    /// Dateien unter `dir`, die nicht vollständig lokal sind (Platzhalter „nur online“ oder teilweise).
    pub fn not_hydrated(&self, dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(list) = self.fs.list(&d) else { continue };
            for l in list {
                let path = d.join(&l.name);
                if l.is_dir {
                    stack.push(path);
                } else if l.placeholder.as_ref().is_some_and(|p| !p.hydrated) {
                    out.push(path);
                }
            }
        }
        out
    }

    /// Einträge unterhalb von `id` aus dem Zustand nehmen (der nächste volle
    /// Abgleich legt sie wieder als Platzhalter an, statt sie als „offline
    /// gelöscht“ zu behandeln).
    pub fn forget_below(&mut self, id: u64) {
        self.state.forget_below(id);
        self.needs_full = true;
    }

    // ───────────────────────── Pin-Zustände ─────────────────────────

    fn effective_pin(&self, path: &Path, own: Pin) -> Pin {
        if matches!(own, Pin::Pinned | Pin::Unpinned) {
            return own;
        }
        let mut cur = path.parent();
        while let Some(p) = cur {
            if same_path(p, &self.cfg.root) || self.rel(p).is_none() {
                break;
            }
            match self.fs.stat(p).ok().flatten().and_then(|l| l.placeholder.map(|ph| ph.pin)) {
                Some(Pin::Pinned) => return Pin::Pinned,
                Some(Pin::Unpinned) => return Pin::Unpinned,
                _ => {}
            }
            cur = p.parent();
        }
        Pin::Unspecified
    }

    /// „Immer auf diesem Gerät behalten“ → laden; „Speicher freigeben“ → dehydrieren.
    fn apply_pin(&mut self, path: &Path, l: &LocalEntry) {
        let Some(ph) = &l.placeholder else { return };
        if l.is_dir {
            return;
        }
        match self.effective_pin(path, ph.pin) {
            Pin::Pinned if !ph.hydrated => {
                if let Err(e) = self.fs.hydrate(path) {
                    self.error("hydrate", &e.to_string(), Some(path));
                }
            }
            Pin::Unpinned if ph.hydrated && ph.in_sync && l.size > 0 => {
                // freigeben, was der Server wirklich noch hat
                let there = ph.identity.as_ref().is_some_and(|i| self.remote.node(i.node).is_ok_and(|n| n.media_id == i.media));
                if !there {
                    self.needs_full_later = true;
                    return;
                }
                if let Err(e) = self.fs.dehydrate(path) {
                    self.error("dehydrate", &e.to_string(), Some(path));
                }
            }
            _ => {}
        }
    }

    /// Ein Ordner wurde angeheftet/freigegeben: alle Dateien darunter prüfen.
    fn pin_dir(&mut self, id: &u64) {
        let Some(path) = self.path_of(*id) else { return };
        let pin = self.fs.stat(&path).ok().flatten().and_then(|l| l.placeholder.map(|p| p.pin)).unwrap_or_default();
        if !matches!(pin, Pin::Pinned | Pin::Unpinned) {
            return;
        }
        for d in self.state.descendants(*id) {
            if let (Some(e), Some(p)) = (self.state.get(d).cloned(), self.path_of(d)) {
                if !e.is_dir {
                    if let Ok(Some(l)) = self.fs.stat(&p) {
                        self.apply_pin(&p, &l);
                    }
                }
            }
        }
    }

    // ───────────────────────── Abmelden ─────────────────────────

    /// Vor dem Abmelden des Sync-Roots: nur-online-Platzhalter entfernen,
    /// geladene und geänderte Dateien als normale Dateien behalten.
    pub fn detach_all(&mut self) -> Result<(), ApiError> {
        for a in self.state.areas.clone() {
            let path = self.cfg.root.join(&a.dir);
            self.detach(&path)?;
        }
        self.state = self.state.emptied();
        self.publish_roles();
        Ok(())
    }

    fn detach(&mut self, path: &Path) -> Result<(), ApiError> {
        let Some(l) = self.fs.stat(path).map_err(io_err)? else { return Ok(()) };
        if l.is_dir {
            for c in self.fs.list(path).map_err(io_err)? {
                self.detach(&path.join(&c.name))?;
            }
            if self.fs.list(path).map_err(io_err)?.is_empty() {
                self.fs.remove_dir(path).map_err(io_err)?;
            } else if l.placeholder.is_some() {
                self.fs.revert_placeholder(path).map_err(io_err)?;
            }
            return Ok(());
        }
        match &l.placeholder {
            Some(ph) if !ph.hydrated && ph.in_sync => self.fs.remove_file(path).map_err(io_err),
            Some(ph) => match self.fs.revert_placeholder(path) {
                Ok(()) => Ok(()),
                // nicht vollständig geladen und geändert: liegt so bleiben (die Daten sind auf dem Server)
                Err(e) if !ph.hydrated => {
                    (self.log)("warn", &format!("Nicht zurückverwandelt (nicht vollständig geladen): {} – {e}", path.display()));
                    Ok(())
                }
                Err(e) => Err(io_err(e)),
            },
            None => Ok(()),
        }
    }
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;
