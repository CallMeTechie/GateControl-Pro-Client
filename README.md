# GateControl Pro Client

Windows VPN client with integrated Remote Desktop (RDP) management.

## Features
- WireGuard VPN with auto-connect, kill-switch, split-tunneling
- One-click RDP connections to VMs in the GateControl network
- Slide-out RDP panel with pin support
- E2EE credential handling
- Wake-on-LAN integration
- Session tracking and audit
- Notizen & Aufgaben (plugin gatecontrol-notizen): Mein Tag with the to-dos of the other plugins, lists, notes in Markdown,
  Tresor notebooks (end-to-end encrypted, Windows Hello), quick entry with Strg+N, the move from Microsoft To Do and DS Note
  — with plugin 1.3.0 also the card "Gestern offen geblieben" in Mein Tag, a task's marks (Erinnerung, Später, im Kalender)
  and the buttons of the reminder messages (the app sets no alarm of its own; the server's push is the reminder)
  — with plugin 1.4.0 the shopping lists of the hub (tick off, add, change and delete items — also without the server,
  sent later in order), the list at a task ("Einkauf 0/8", chosen in the details or suggested by the quick entry), "Alles
  abgehakt" with undo, and the reminder's button "Liste öffnen" that opens the list in the app
  — with plugin 1.5.0 a task at a place: the mark and the line "Ort" at a task, the dialog "Welcher …?" (the places near
  one of the person's places with estimated minutes and kilometres, "Jeder …", "Meine Orte", on arriving / on leaving,
  remembering), the place chip of the quick entry, "Orte" on the page "Quellen" and the consent for a place someone else
  set. The phone watches the places and reminds — the PC shows and changes them, has no position and sends none
  — with plugin 1.6.0 whose turn ("Wer ist dran?": Eine Person · Reihum · Wer zuerst — in the quick entry from two
  people on and in a task's details), stars and the family's list: the marks of a row ("Reihum · Lena ist dran", "2
  Sterne", "Erledigt von …"), stars given by parents only, a parent ticks off for a child and hands a task back ("Noch
  nicht fertig", also a button of the message to the parents), a child changes only what no parent made, the note "Umzug
  abgeschlossen" once and "Meldung, wenn ein Kind abhakt" on the page "Quellen". The stars are counted in the Familie plugin
  — with plugin 1.7.0 and Drive 1.30.0 the reminders of Drive's deadlines ring from "Notizen & Aufgaben" (the
  administrator's choice in Drive): such a task shows "Frist … · the file · 3 Tage vorher" at its row and in its details,
  "Datei öffnen" opens the file on the Drive page (from the task and from the reminder's fourth button), deleting the
  task says what that means; Drive's "Fristen" and "Details" say "über Notizen & Aufgaben" at such a reminder. A list the
  person only reads has no quick entry, its tasks are shown but not changed
  — with plugin 1.8.0 (`profilePlaces`) the places are those of "Meine Orte" in the profile: their symbol and who sees
  them on "Quellen", deleting a place another plugin uses asks first, a task's place goes as `profile:<id>`
- Meine Orte (GateControl 1.299, Mein Profil › Meine Orte): the list of the own places ("Genutzt von", "kein Standort")
  and Familie's places to look at, the map with each place's radius, new and changed places (address search on "Suchen"
  with the attribution — this PC's search while the server's is off —, a click on the map, seven symbols, the radius in
  steps of 50 m, who sees it), deleting a place in use only on "Trotzdem löschen". The event dialog of Chats (Messenger
  1.28 `profilePlaces`) chooses its place with three chips and "Alle Orte…". The phone watches the places — the PC only
  shows and changes them
- Medien (films and series from the NAS, core docs/media.md): the entry "Medien" with the overview (the sources, the
  way — "Zuhause · direkt von der NAS" or "Unterwegs · 18 Mbit/s" —, Weiterschauen, Zuletzt hinzugefügt, Filme,
  Serien), Filme and Serien as a grid with sorting, "Ungesehen" and the genre and the detail column (sound, subtitles
  and quality with what this PC plays itself and what Jellyfin converts; seasons and episodes), the search over all
  sources and Medien › Quellen: Jellyfin (search in the LAN, Quick Connect or name and password, a self-signed
  certificate confirmed once), SMB through Windows (error 1219 → "Mit dem Explorer-Zugang verwenden") and WebDAV,
  "Immer Original", "Gerät anmelden" (confirms the Quick Connect code of a TV or another PC) and the card
  "Weiterschauen" on the overview (can be switched off). The access stays encrypted on this PC (DPAPI); the page only
  sees gcmedia:// addresses. The player plays in the app's window with its own controls (HTML5 video, hls.js from
  `src/renderer/vendor/hls` for Jellyfin's converted streams): the info line (direct or converted, the measurement away),
  sound, subtitles (WebVTT) and quality in the side panel, Leertaste / ← → / F / U / T / Esc, full screen,
  picture-in-picture, the progress at Jellyfin, "Nächste Folge"; Windows stays awake while it plays (free one minute
  after a pause), HEVC without the Windows decoder is asked for again as H.264. The NAS shares (SMB at home, WebDAV
  away): their films and series (title, year, season and episode from the file names, the picture beside the video) in
  the rows, the grid and the search with the mark "NAS" — a title Jellyfin has too once, Jellyfin's —, "Weiterschauen"
  over all sources, and the tab "Ordner" with the folders and files of a share (picture, size, length, "noch 19 Min.";
  the place of a share's file is kept on this PC). A file plays as it is; what Chromium cannot (DTS / AC3 sound, HEVC
  without the decoder, avi …) is said before the start, with "In VLC öffnen" (VLC installed: a loopback address, never
  the access) or "In anderer App öffnen" (SMB) and "Trotzdem abspielen"

## Development
```bash
npm install
npm run dev
```

## Core-Abhängigkeit (gatecontrol-client-core)

Die gemeinsame Logik liegt in [gatecontrol-client-core](https://github.com/CallMeTechie/gatecontrol-client-core). Welcher Core-Stand gebaut wird, ist in **`core.ref`** als vollständiger 40-stelliger Commit-SHA festgelegt. Alle Workflows (PR-Check, Security, Release) holen genau diesen Commit nach `.core` (`scripts/fetch-core.sh --link`) – ein neuer Merge in Core ändert einen Client-Build also erst, wenn `core.ref` angehoben wird.

**Lokale Entwicklung:** `package.json` zeigt auf den Nachbar-Checkout `../gatecontrol-client-core`. Diesen auf den gepinnten Stand bringen (legt das Verzeichnis bei Bedarf an, bricht bei uncommitteten Änderungen ab):

```bash
npm run core:fetch -- ../gatecontrol-client-core
npm install
```

**Core anheben:**

```bash
npm run core:bump             # core.ref auf aktuellen core master setzen
npm run core:bump -- <SHA>    # oder auf einen bestimmten Commit
npm run core:fetch -- ../gatecontrol-client-core && npm test
```

Die Änderung an `core.ref` per Pull Request einreichen; der PR-Check testet dann gegen den neuen Core-Stand.

## Build
```bash
npm run build:installer   # NSIS installer
npm run build:portable    # Portable ZIP
```

## Deinstallation

Still mit `"C:\Program Files\GateControl Pro Client\Uninstall GateControl Pro Client.exe" /S`. Exit-Codes, bei denen nichts
entfernt wurde:

| Code | Grund | Weg |
|---|---|---|
| 4 | Windows-Ordner (Desktop, Dokumente, …) liegen noch im „GateControl Drive“ | in der App unter Drive › Ordner sichern zurücklegen, dann erneut |
| 5 | Auf dem PC ist ein Ordner „GateControl Drive“ angemeldet, aber der Windows-Explorer läuft nicht. Nur mit den Rechten der angemeldeten Person lässt er sich abmelden | in der Sitzung dieser Person deinstallieren, oder sie schaltet „Dateien bei Bedarf“ vorher in der App aus. Danach geht es auch ohne Anmeldung, zum Beispiel über eine Softwareverteilung |

Updates, das Installieren über eine vorhandene Version und die Reparatur prüfen das nicht und melden nichts ab. Eine
Ausnahme ist der Installer mit `--delete-app-data`: Er deinstalliert vorher vollständig.

## Signierte Updates

Der Client hat kein Authenticode-Zertifikat. Auto-Updates sind deshalb mit einem eigenen Ed25519-Schlüssel abgesichert:

- Die Release-Pipeline (`scripts/sign-update.js`) schreibt zu jedem Release `update-manifest.json` (Produkt, Version, Dateiname, SHA-256 und Größe des Installers) und die Signatur `update-manifest.json.sig` und lädt beide als Release-Assets hoch. Der private Schlüssel liegt ausschließlich im GitHub-Secret `UPDATE_SIGNING_KEY`.
- Der Client installiert nur Updates, deren Manifest mit dem Public Key aus `build/update-signing.pub` gültig signiert ist und deren Download Größe und SHA-256 aus dem Manifest trifft. Unsignierte Updates werden abgelehnt.
- Solange `build/update-signing.pub` den Platzhalter `REPLACE_WITH_UPDATE_PUBLIC_KEY` enthält, ist der Auto-Updater im Client deaktiviert und die Release-Pipeline bricht ab.

**Einmalig einrichten** (lokal, der private Schlüssel verlässt den Rechner nur als Secret):

```bash
# Schlüsselpaar erzeugen (OpenSSL)
openssl genpkey -algorithm ed25519 -out gc-update-signing.pem
openssl pkey -in gc-update-signing.pem -pubout -out update-signing.pub

# Alternative ohne OpenSSL (Node.js)
node -e "const c=require('crypto'),fs=require('fs');const {publicKey,privateKey}=c.generateKeyPairSync('ed25519');fs.writeFileSync('gc-update-signing.pem',privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});fs.writeFileSync('update-signing.pub',publicKey.export({type:'spki',format:'pem'}))"
```

1. Secret `UPDATE_SIGNING_KEY` mit dem **Inhalt** von `gc-update-signing.pem` in **beiden** Client-Repos (Pro und Community) anlegen – derselbe Schlüssel für beide, z. B. `gh secret set UPDATE_SIGNING_KEY < gc-update-signing.pem` (einmal pro Repo).
2. `update-signing.pub` in **beiden** Repos als `build/update-signing.pub` committen (ersetzt den Platzhalter).
3. `gc-update-signing.pem` sicher offline aufbewahren (Passwort-Manager/Tresor) und vom Arbeitsrechner löschen. Geht der Schlüssel verloren, muss ein neuer Public Key ausgeliefert werden; installierte Clients mit dem alten Key nehmen danach signierte Updates erst nach einer manuellen Neuinstallation an.

## Update-Kanal und Pflicht-Updates

Welche Builds ein Client angeboten bekommt, legt der GateControl-Server fest (Einstellungen → Client-Updates bzw. pro Peer):

- **Kanal** `stable` (Standard, neueste reguläre Version) oder `beta` (zusätzlich GitHub-Pre-Releases). Der Client zeigt den zugewiesenen Kanal unter Einstellungen → Über nur an; wählen kann er ihn nicht.
- **Mindestversion** pro Produkt. Liegt die installierte Version darunter und ist ein geprüftes, neueres Update heruntergeladen, erscheint „Update erforderlich“: ein nicht ausblendbares Banner auf der Übersicht, die Update-Karte in der Seitenleiste ohne „Später“, ein Eintrag ganz oben im Tray-Menü und eine Benachrichtigung (bei jedem App-Start erneut).
- Kanal, Mindestversion und `mandatory` sind **nicht** signiert und dienen nur der Anzeige. Signatur, Produkt, Version (strikt neuer – kein Downgrade), Größe und SHA-256 werden immer geprüft; der Server kann so weder unsignierte Builds noch ältere Versionen ausrollen.
- Ein Pflicht-Update wird **nicht automatisch** installiert: Der Installer beendet die App und trennt den VPN-Tunnel (Kill-Switch wird vorher gelöst). Das soll nicht ohne Zutun mitten in einer Sitzung passieren – der Nutzer startet die Installation über Banner, Karte oder Tray.
- Nach einem Update aus der App beendet sich der Installer selbst, und GateControl startet wieder wie davor: im Hintergrund oder mit Fenster, mit oder ohne VPN. Zwischen dem Trennen und dem neuen Verbinden ist der PC ohne VPN, und der Kill-Switch sperrt nicht. Bei einer Installation von Hand bleibt die letzte Seite des Installers stehen.
- Windows fragt beim Start der App noch einmal nach Administratorrechten. Lehnt jemand das ab, läuft GateControl nicht: kein VPN, keine Sperre. Dann zeigt der Installer seine letzte Seite, und „Fertig stellen“ startet die App erneut.

## Kill-Switch

Blockiert mit der Windows-Firewall alles außerhalb des VPN-Tunnels. Frei bleiben der GateControl-Server, das Heimnetz und DHCP.

**Einstellung und Wirkung sind zweierlei.** Die Einstellung sagt, was die Person will. Ob die Firewall gerade sperrt, steht in der Statusleiste. Beim Trennen, Neuverbinden, Aktualisieren und Beenden hebt die App die Sperre auf, die Einstellung bleibt. Gelingt das Aus- oder Einschalten nicht ganz, sagt eine Mitteilung, ob noch gesperrt wird.

**Verbunden heißt gesperrt.** Ist der Kill-Switch eingestellt und sperrt nicht, gilt das Verbinden als gescheitert, und der Tunnel wird wieder geschlossen. Trennen gilt immer: Es beendet auch ein Verbinden oder Neuverbinden, das gerade läuft.

**Stürzt die App ab, bleibt das Internet gesperrt.** GateControl startet sich dann einmal selbst neu und verbindet wieder. Gelingt das nicht, erscheint ein Hinweis mit „Internet freigeben“. Nach dem Freigeben sperrt der Kill-Switch erst wieder, sobald das VPN das nächste Mal steht. Beenden, Trennen und Ausschalten geben das Internet wie immer frei.

Nach dem Abmelden oder Herunterfahren mit eingeschaltetem VPN bleibt das Internet gesperrt, bis GateControl wieder geöffnet wird.

**So kommst du immer wieder ins Internet:**

| Lage | Weg |
|---|---|
| GateControl läuft, das VPN steht nicht | „Internet freigeben“ im Hinweis, sonst „Abbrechen“ oder Kill-Switch ausschalten |
| GateControl startet nicht mehr, auch nach einem Neustart von Windows oder einem gescheiterten Update | Startmenü: „GateControl Pro - Internet freigeben“. Windows fragt nach Administratorrechten |
| Deinstallation | Sie hebt die Sperre zuerst auf |
| Auch der Eintrag im Startmenü fehlt | Windows-Suche: „Windows Defender Firewall mit erweiterter Sicherheit“ öffnen, rechts „Eigenschaften“, auf den Seiten Domäne, Privat und Öffentlich „Ausgehende Verbindungen“ auf „Zulassen“ stellen |

Der Eintrag im Startmenü ist da, solange der Kill-Switch eingeschaltet ist. Er braucht die App nicht: Ein Skript in `C:\Program Files\GateControl Pro Notausgang` läuft mit dem PowerShell von Windows und hebt nur die Sperre von GateControl Pro auf. Schreibt der Administrator den Kill-Switch vor, geht es trotzdem, und der Server erfährt davon. Die portable App startet sich nach einem Absturz nicht selbst neu, sie fragt gleich.

Sperrt zugleich der Kill-Switch von GateControl Community, hebt der Eintrag im Startmenü nur die Sperre von GateControl Pro auf. Das Fenster sagt dann, wie du Community freigibst. Hat deine Fassung von Community noch keinen solchen Eintrag, geht es dort mit einem zweiten Knopf. Auch beim Deinstallieren von GateControl Pro bleibt die Sperre von Community, wenn Community einen eigenen Eintrag hat.

**Pro und Community gleichzeitig:** Beide Apps nutzen dieselbe Grundeinstellung der Windows-Firewall. Sperren beide, geht das Internet erst wieder, wenn beide aus sind. Schaltest du hier aus, sagt GateControl, dass GateControl Community weiter sperrt und wie du dort freigibst.

**Eigene Sperre für ausgehende Verbindungen:** Wer sie in der Windows-Firewall selbst eingerichtet hat, bekommt sie nach dem Ausschalten zurück. Ausnahme: Sind beim Einschalten noch Kill-Switch-Regeln der anderen App da, hält GateControl die Sperre für deren Rest und lässt ausgehende Verbindungen danach zu.

## Remotedesktop: Kennwörter in Windows

Öffnet GateControl ein Gerät mit Windows-Remotedesktop, liegt die Anmeldung für die Dauer der Sitzung in der Anmeldeinformationsverwaltung von Windows, gekennzeichnet als die von GateControl. Hat die Person dort schon ein eigenes Kennwort gespeichert, fragt die App, welches gelten soll. Nur wenn es sicher dasselbe Gerät und derselbe Benutzer ist, nimmt sie das gespeicherte ohne Frage.

- **Eine Anmeldung je Adresse:** Windows merkt sich je Adresse nur eine. Sind zwei Geräte hinter demselben Gateway zugleich geöffnet, liegt dort das Kennwort des zuletzt geöffneten. Verbindet sich das erste neu, kann Windows deshalb nach dem Kennwort fragen oder das falsche nehmen. Dann das Gerät über GateControl neu öffnen.
- **Eine gespeicherte lässt sich nicht ersetzen:** Dann liegen für die Dauer der Sitzung zwei Einträge nebeneinander. Welchen Windows nimmt, ist nicht festgelegt. Der von GateControl verschwindet am Ende, der eigene bleibt.
- **Reste älterer Versionen:** Sie haben ihre Anmeldungen nicht gekennzeichnet. Ist nach einem Absturz eine liegen geblieben, hält GateControl sie für eine eigene der Person und benutzt sie bei gleichem Benutzernamen weiter, auch mit veraltetem Kennwort. Abhilfe: in der Anmeldeinformationsverwaltung von Windows löschen.

## Client-Richtlinien vom Server

Der Administrator kann auf dem Server (Einstellungen → Client-Richtlinien, pro Peer-Gruppe oder pro Peer) festlegen, was der Client erzwingt. Der Client lädt die Richtlinie über `GET /api/v1/client/policy`, speichert die zuletzt bekannte verschlüsselt im Config-Store und wendet sie auch offline an. Ist der Server nicht erreichbar, bleibt die letzte bekannte Richtlinie aktiv; wurde nie eine geladen, gibt es keine Einschränkung.

| Richtlinie | Wirkung im Client |
|---|---|
| Kill-Switch erzwungen | Kill-Switch an, Schalter (Einstellungen, Übersicht, Tray) gesperrt |
| Automatisch verbinden erzwungen / immer verbunden | Auto-Connect an und gesperrt; bei „immer verbunden“ kein manuelles Trennen, Neuverbindung im Minutentakt |
| Autostart erzwungen / verboten | Autostart an bzw. aus, Schalter gesperrt |
| Split-Tunnel-Modi | nur erlaubte Modi wählbar (Windows: „Gesamter Verkehr“ / „Nur ausgewählte Ziele“; bleibt keiner übrig, gilt Full Tunnel) |
| Einstellungen sperren | alle Einstellungen außer Sprache und Design gesperrt |
| Serverwechsel ausblenden | Server-/Einrichtungsbereich ausgeblendet, `server:setup` und Config-Import abgelehnt |

Gesperrte Einstellungen zeigen den Hinweis „Vom Administrator festgelegt“. Die Sperren prüft der Main-Prozess (IPC), nicht nur die Oberfläche. Die Richtlinie ist eine Verwaltungshilfe und **keine Sicherheitsgrenze** gegen Benutzer mit lokalen Administratorrechten.
