//! Wem der Ordner „GateControl Drive“ auf diesem PC gehört: Server, Installation und Person, gespeichert neben dem Zustand
//! (`owner.json`, ohne Token). Ohne Bestätigung geht nichts hinauf und nichts wird entfernt (`claim`).

use super::localfs::{LocalFs, Pin};
use super::model::MeAnswer;
use super::names;
use super::remote::ApiError;
use super::service::{hash16, state_file};
use super::state::State;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const FILE: &str = "owner.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner {
    pub server: String,
    #[serde(default)]
    pub installation: Option<String>,
    pub user: u64,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Who {
    Same,
    /// Dieselbe Nummer, aber anderer Name, andere Adresse oder andere Installation: Nur der Inhalt kann es beweisen.
    Unsure,
    Other,
}

impl Owner {
    pub fn of(server_url: &str, me: &MeAnswer, installation: Option<String>) -> Result<Owner, ApiError> {
        let user = me.me.id.filter(|id| *id > 0).ok_or_else(|| ApiError::new(Some(409), "other_account", "Der Server nennt keine Person"))?;
        Ok(Owner { server: hash16(&server_url.to_lowercase()), installation, user, name: me.me.name.clone().unwrap_or_default() })
    }

    pub fn load(data_dir: &Path) -> Option<Owner> {
        serde_json::from_slice(&std::fs::read(data_dir.join(FILE)).ok()?).ok()
    }

    pub fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(data_dir)?;
        let tmp = data_dir.join("owner.json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(self).map_err(std::io::Error::other)?)?;
        std::fs::rename(tmp, data_dir.join(FILE))
    }

    /// Der Zustand gehört zu Server und Person (wie in den Zustandsdateien).
    pub fn account(server_url: &str, user: u64) -> String {
        hash16(&format!("{}\n{user}", server_url.to_lowercase()))
    }

    pub fn is(&self, now: &Owner) -> Who {
        if let (Some(a), Some(b)) = (&self.installation, &now.installation) {
            return match (a == b, self.user == now.user) {
                (true, true) => Who::Same,
                // neu aufgesetzt, oder aus einer Sicherung, die die Kennung noch nicht kannte
                (false, true) if self.server == now.server && !self.name.is_empty() && self.name == now.name => Who::Unsure,
                _ => Who::Other,
            };
        }
        if self.user != now.user {
            return Who::Other;
        }
        // war sie bekannt, und der Server nennt sie nicht mehr, kann er neu aufgesetzt sein
        if self.installation.is_none() && self.server == now.server && !self.name.is_empty() && self.name == now.name {
            Who::Same
        } else {
            Who::Unsure
        }
    }
}

/// Liegt im Ordner etwas, das es woanders vielleicht nicht gibt: geladene, angeheftete oder noch nicht hochgeladene Dateien?
/// Nicht lesbar heißt ja.
pub fn in_use(fs: &dyn LocalFs, root: &Path) -> bool {
    let list = match fs.list(root) {
        Ok(l) => l,
        Err(e) => return e.kind() != std::io::ErrorKind::NotFound,
    };
    list.iter().any(|l| {
        if l.is_dir {
            return in_use(fs, &root.join(&l.name));
        }
        let only_online = l.placeholder.as_ref().is_some_and(|p| p.in_sync && p.pin != Pin::Pinned && (!p.hydrated || l.size == 0));
        !names::is_ignored(&l.name) && !only_online
    })
}

/// Ein Zustand, wie er auf der Platte liegt, gleich zu welchem Konto.
pub fn load_any(path: &Path) -> State {
    let account = std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v.get("account").and_then(serde_json::Value::as_str).map(str::to_string))
        .unwrap_or_default();
    State::load(path, &account)
}

pub fn state_files(data_dir: &Path) -> Vec<PathBuf> {
    let mut all: Vec<PathBuf> = std::fs::read_dir(data_dir)
        .map(|d| {
            d.filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("state-") && n.ends_with(".json")))
                .collect()
        })
        .unwrap_or_default();
    all.sort();
    all
}

fn other() -> ApiError {
    ApiError::new(Some(409), "other_account", "Der Ordner auf diesem PC gehört zu einem anderen Zugang – nichts wird hochgeladen oder entfernt")
}

/// Der Zustand, mit dem es weitergeht, oder warum nicht. `proof`: Kennt der Server den Inhalt aus diesem Zustand
/// (`Engine::knows`), mit `true` nur den von „Meine Dateien“? Alles hier Gespeicherte bleibt, wie es ist, solange es nicht bestätigt ist.
pub fn claim(
    data_dir: &Path,
    server_url: &str,
    now: &Owner,
    in_use: bool,
    proof: &dyn Fn(State, bool) -> Result<Option<bool>, ApiError>,
) -> Result<State, ApiError> {
    let account = Owner::account(server_url, now.user);
    let path = state_file(data_dir, server_url);
    let was = Owner::load(data_dir);
    let who = was.as_ref().map(|w| w.is(now));
    let mut mine = None;
    let mut others = Vec::new();
    for f in state_files(data_dir) {
        let s = load_any(&f);
        if s.account == account && f == path {
            mine = Some(s);
        } else if !s.is_empty() {
            others.push((f, s));
        }
    }
    let st = match (who, mine) {
        // ausdrücklich jemand anderes
        (Some(Who::Other), _) if in_use => return Err(other()),
        (Some(Who::Other), _) => State::new(&account),
        (Some(Who::Same), Some(s)) => s,
        // vor dieser Fassung gab es owner.json nicht. Server und Nummer der Person stehen im Zustand selbst; dass es noch
        // derselbe Server ist, zeigt sein Inhalt. Widerspricht nichts, geht es nach dem Update weiter wie vorher
        (None, Some(s)) => {
            if in_use && (proof(s.clone(), true)? == Some(false) || proof(s.clone(), false)? == Some(false)) {
                return Err(ApiError::new(Some(409), "server_reset", "Der Server kennt den bisherigen Inhalt nicht – nichts wird hochgeladen oder entfernt"));
            }
            s
        }
        (Some(Who::Unsure), Some(s)) => {
            if in_use && proof(s.clone(), true)? != Some(true) {
                return Err(other());
            }
            s
        }
        // kein Zustand für diesen Zugang, aber einer für einen anderen: dieselbe Person unter einer neuen Adresse?
        (who, None) => {
            let own = format!("mine:{}", now.user);
            let mut found = None;
            for (f, s) in &others {
                let theirs = s.areas.iter().any(|a| a.kind == "mine" && a.id == own);
                if theirs && (who == Some(Who::Same) || proof(s.clone(), true)? == Some(true)) {
                    found = Some((f.clone(), s.clone()));
                    break;
                }
            }
            match found {
                Some((f, mut s)) => {
                    s.account = account;
                    s.save(&path).map_err(|e| ApiError::new(None, "local_io", e.to_string()))?;
                    let _ = std::fs::remove_file(f);
                    s
                }
                None if in_use && who != Some(Who::Same) => return Err(other()),
                None => State::new(&account),
            }
        }
    };
    if st.is_empty() {
        // kein Stand, der noch gilt: käme ein früherer später zurück, sähe das Fehlende wie gelöscht aus
        for (f, _) in others {
            std::fs::remove_file(f).map_err(|e| ApiError::new(None, "local_io", e.to_string()))?;
        }
    }
    if was.as_ref() != Some(now) {
        // ohne gemerkten Besitzer wird später nichts bestätigt: dann lieber gar nicht anfangen
        now.save(data_dir).map_err(|e| ApiError::new(None, "local_io", e.to_string()))?;
    }
    Ok(st.kept_at(&path))
}

/// Der Ordner ist abgemeldet, und darin liegt noch etwas von früher: Gehört es sicher demselben, kann es dort bleiben.
pub fn leftover_is_theirs(data_dir: &Path, now: &Owner) -> bool {
    Owner::load(data_dir).is_some_and(|w| w.is(now) == Who::Same)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn o(server: &str, installation: Option<&str>, user: u64, name: &str) -> Owner {
        Owner { server: server.into(), installation: installation.map(str::to_string), user, name: name.into() }
    }

    #[test]
    fn who_is_it() {
        let (a, b) = ("a".repeat(32), "b".repeat(32));
        let was = o("s", None, 1, "Max");
        for (now, want) in [
            (o("s", None, 1, "Max"), Who::Same),
            (o("s", Some(&a), 1, "Max"), Who::Same),
            (o("s", None, 1, "Kim"), Who::Unsure),
            (o("t", None, 1, "Max"), Who::Unsure),
            (o("s", None, 2, "Max"), Who::Other),
        ] {
            assert_eq!(was.is(&now), want, "{now:?}");
        }
        assert_eq!(o("s", None, 1, "").is(&o("s", None, 1, "")), Who::Unsure);
        let was = o("s", Some(&a), 1, "Max");
        assert_eq!(was.is(&o("t", Some(&a), 1, "Kim")), Who::Same);
        assert_eq!(was.is(&o("s", Some(&b), 1, "Max")), Who::Unsure);
        assert_eq!(was.is(&o("s", None, 1, "Max")), Who::Unsure);
        assert_eq!(was.is(&o("s", Some(&b), 1, "Kim")), Who::Other);
        assert_eq!(was.is(&o("t", Some(&b), 1, "Max")), Who::Other);
        assert_eq!(was.is(&o("s", Some(&a), 2, "Max")), Who::Other);
    }

    #[test]
    fn stored_and_read() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(Owner::load(d.path()), None);
        let w = o("s", None, 1, "Max");
        w.save(d.path()).unwrap();
        assert_eq!(Owner::load(d.path()), Some(w));
        std::fs::write(d.path().join(FILE), b"{").unwrap();
        assert_eq!(Owner::load(d.path()), None);
    }
}
