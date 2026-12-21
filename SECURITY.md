# Sicherheit

## Schwachstelle in exposure-check melden

Bitte keine Details in öffentlichen Issues posten. Nutze im Repository den Reiter **Security > Report a vulnerability** (private Meldung an den Betreiber). Falls diese Funktion nicht verfügbar ist, eröffne ein Issue ohne technische Details und bitte um einen vertraulichen Kanal.

Relevant sind insbesondere:

- Cross-Site-Scripting oder andere Wege, über Daten aus DNS, Zertifikaten, Shodan oder importierten Dateien Code in der Seite oder in exportierten Reports auszuführen
- Wege, den angezeigten Collector-Befehl zu manipulieren
- Wege, die Collector-Skripte zu Verbindungen ins interne Netz zu bringen
- Preisgabe von Cookie-Werten oder anderen Geheimnissen in Collector-Dateien oder Reports

## Schwachstellen bei Dritten

exposure-check zeigt öffentlich sichtbare Schwächen fremder Systeme. Melde solche Funde dem Betreiber des Systems (Kontakt in dessen `/.well-known/security.txt`) oder dem [Bundesamt für Cybersicherheit BACS](https://www.ncsc.admin.ch/). Reports nicht veröffentlichen.

## Integrität der Collector-Skripte

Die Weboberfläche zeigt einen Befehl, der das Skript in einen eigenen Ordner lädt und seine SHA-256-Prüfsumme gegen `docs/collector/checksums.json` prüft. Python läuft mit `-I` (isolierter Modus), damit keine Dateien aus dem Arbeitsordner als Module geladen werden.

Grenze: Skript und Prüfsumme liegen im selben Repository. Die Prüfung schützt vor einem veränderten Download, nicht vor einem kompromittierten Repository oder Konto. Wer das ausschliessen will, liest das Skript vor dem Start oder lädt es von einem festen Commit.

Der Collector löst jeden Host genau einmal auf, prüft die Adresse und verbindet sich mit genau dieser Adresse. Weiterleitungen folgt er nur per http/https auf Port 80/443 innerhalb der geprüften Domain. So kann ein geprüfter Dritter ihn weder per DNS-Eintrag noch per DNS-Rebinding ins interne Netz lenken.
