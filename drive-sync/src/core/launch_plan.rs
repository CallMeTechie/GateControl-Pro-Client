//! Mit welchen Rechten gc-drive-sync läuft, wenn der Aufrufer erhöht ist (win/launch.rs) – die Entscheidung ohne Windows.

/// Ein Prozess, wie ihn sein Token zeigt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Side {
    pub sid: String,
    pub elevated: bool,
    /// Ungeteiltes Token (`TokenElevationTypeDefault`): Zu diesem Konto gibt es keine zweite, niedrigere Stufe.
    pub whole: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// In diesem Prozess: nicht erhöht, oder dieser PC kennt keine niedrigere Stufe (Benutzerkontensteuerung aus).
    Here { elevated: bool },
    /// Als Kind mit den Rechten des Explorers.
    Child,
    /// Gar nicht: Code für den Pro-Client, Grund fürs Protokoll.
    Refuse(&'static str, &'static str),
}

pub fn decide(me: &Side, shell: Option<&Side>) -> Decision {
    if !me.elevated {
        return Decision::Here { elevated: false };
    }
    match shell {
        None => Decision::Refuse("no_shell", "kein Explorer in dieser Sitzung"),
        Some(s) if !s.elevated => Decision::Child,
        Some(s) if s.whole && me.whole && s.sid == me.sid => Decision::Here { elevated: true },
        Some(_) => Decision::Refuse("elevated_shell", "der Explorer läuft selbst erhöht"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn side(sid: &str, elevated: bool, whole: bool) -> Side {
        Side { sid: sid.into(), elevated, whole }
    }

    #[test]
    fn the_rights_of_the_explorer_or_nothing() {
        let admin = side("max", true, false);
        // der Normalfall, auch mit dem Kennwort eines anderen Kontos
        assert_eq!(decide(&admin, Some(&side("max", false, false))), Decision::Child);
        assert_eq!(decide(&side("chef", true, false), Some(&side("max", false, true))), Decision::Child);
        assert_eq!(decide(&side("chef", true, true), Some(&side("max", false, true))), Decision::Child);
        // ohne Explorer: nie im erhöhten Prozess, auch nicht mit ungeteiltem Token
        for me in [admin.clone(), side("max", true, true)] {
            assert!(matches!(decide(&me, None), Decision::Refuse("no_shell", _)));
        }
        // selbst nicht erhöht: nichts zu tun
        assert_eq!(decide(&side("max", false, false), None), Decision::Here { elevated: false });
    }

    #[test]
    fn elevated_only_where_there_is_no_lower_level() {
        let whole = side("max", true, true);
        assert_eq!(decide(&whole, Some(&whole)), Decision::Here { elevated: true });
        for (me, shell) in [
            (side("max", true, false), whole.clone()),
            (whole.clone(), side("max", true, false)),
            (whole.clone(), side("chef", true, true)),
            (side("max", true, false), side("max", true, false)),
        ] {
            assert!(matches!(decide(&me, Some(&shell)), Decision::Refuse("elevated_shell", _)), "{me:?} {shell:?}");
        }
    }
}
