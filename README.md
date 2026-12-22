# <img src="docs/assets/logo.svg" width="30" height="30" alt=""> exposure-check

Externe Angriffsfläche einer Domain prüfen, als Aussensicht für die Lieferantenbewertung (TPRM): Subdomains, DNS- und E-Mail-Sicherheit, offene Ports, mögliche Schwachstellen, TLS und Security-Header, dazu Hosting, Drittanbieter und ähnliche Domains. Ergebnis ist ein Report mit Note von A bis F, Massnahmenplan und Bezug zu gängigen Standards.

**Web-Version:** https://pere-d.github.io/exposure-check/

![Beispielreport mit Testdaten](docs/assets/screenshot.png)

exposure-check ersetzt keine TPRM-Plattform: gestohlene Zugangsdaten einzelner Mitarbeitender, Dark-Web-Daten und laufende Überwachung fehlen. Es zeigt, was ohne Zugangsdaten und ohne Kosten von aussen sichtbar ist.

## Funktionen

| Bereich | Was |
|---|---|
| Netzwerk | Offene Ports nach Risiko: Fernzugriff, Datenbanken, SMB/NFS/FTP, OT/ICS (Modbus, S7, DNP3, IEC 104, EtherNet/IP, BACnet, OPC UA), Container-APIs, Admin-Oberflächen |
| Schwachstellen | Mögliche CVEs nach Version (als nicht verifiziert markiert), CISA KEV inkl. Ransomware-Nutzung, CVSS, EPSS, End-of-Life, IP auf Bedrohungsliste |
| DNS & E-Mail | SPF (10-Lookup-Limit, ptr), DMARC (inkl. sp und Vererbung), DKIM-Schlüssellänge, MTA-STS, TLS-RPT, CAA, DNSSEC, verwaiste CNAMEs und möglicher Subdomain-Takeover |
| TLS & Web | Zertifikat, TLS 1.0/1.1/1.3, HTTPS-Umleitung, HSTS, CSP, Clickjacking, nosniff, Cookie-Flags, security.txt, Erkennung von SSL-Inspection |
| Lecks & Ruf | Bekannte Datenlecks der Domain (Have I Been Pwned), Mailserver auf Spam-Blacklists, Domain und ähnliche Domains auf einer Schadsoftware- und Phishing-Liste, offene Cloud-Speicher (Google, AWS, Azure) |
| Ohne Bewertung | Netzbetreiber und Land je IP (Team Cymru), erkannte Drittanbieter aus MX, SPF, NS, TXT und CNAME, registrierte ähnliche Domains (Typosquatting) |
| Auswertung | Management-Zusammenfassung, Massnahmenplan mit Aufwand und Frist, Bezug zu IKT-Minimalstandard, NIST CSF 2.0, ISO/IEC 27001:2022 und, nur bei OT- und Fernzugriffs-Findings, IEC 62443-3-3 |
| Arbeiten mit Ergebnissen | Mehrere Domains vergleichen, Verlauf und Vergleich mit früherem Report, Findings als Fehlalarm oder akzeptiertes Risiko markieren, Export als HTML, gestalteter PDF-Report zum Weitergeben (vollständig oder Kurzfassung), CSV, JSON und Lieferantenbrief (Markdown) |

## Drei Arten der Nutzung

### 1. Web-Version

Domain eingeben (mehrere mit Komma für einen Vergleich), *Prüfen* klicken. Alles läuft im Browser, es gibt keinen eigenen Server. Unter «Weitere Hosts oder IP-Adressen» lassen sich Systeme ohne DNS-Namen ergänzen (Firewall, VPN- oder OT-Gateway).

### 2. Web-Version plus lokaler Collector

Browser dürfen Zertifikate und Header fremder Websites nicht auslesen und erreichen keine Mailserver. Die Seite zeigt deshalb direkt unter der Note einen Befehl für PowerShell oder das Terminal, mit den gefundenen Hosts und Mailservern:

```bash
mkdir -p ~/exposure-check-run && cd ~/exposure-check-run
curl -fsSLO https://pere-d.github.io/exposure-check/collector/collect.py
echo "<sha256>  collect.py" | shasum -a 256 -c - && \
python3 -I collect.py --domain example.ch --hosts example.ch,www.example.ch --mx mail.example.ch
```

Das Skript ([collect.py](docs/collector/collect.py), nur Python-Standardbibliothek, für Windows [collect.ps1](docs/collector/collect.ps1)) schreibt `exposure-<domain>-lokal.json`. Diese Datei in die Seite ziehen.

**Standard** (nur Verbindungen wie ein Browser oder sendender Mailserver): TLS-Versionen und Zertifikate, Security-Header, CSP-Schwächen, CORS, Cookies, Mixed Content, Skripte ohne SRI, veraltete JavaScript-Bibliotheken, CMS-Version, robots.txt, security.txt, STARTTLS der Mailserver.

**Tiefenprüfung** (`--deep`, in der Seite nur nach Bestätigung der Berechtigung): offen liegende `.git`, `.env`, Backups und Dumps, Status-, Debug- und Verwaltungsseiten, Verzeichnislisten, TRACE, DNS-Zonentransfer (`--ns`) und Verbindungsaufbau zu 68 kritischen Ports (`--scan-ips`, nur eigene Adressen, nie CDN oder Drittanbieter). Das sind aktive Testanfragen: nur für eigene Systeme oder mit schriftlicher Erlaubnis.

Der Collector

- verbindet sich nur mit öffentlichen Adressen und folgt Weiterleitungen nur innerhalb der Domain,
- speichert nur die bewerteten Header, Cookie-Namen mit Attributen und Fundstellen (Art und Pfad), nie Cookie-Werte oder den Inhalt gefundener Dateien,
- warnt bei SSL-Inspection (z. B. FortiGate, Zscaler). Dann zeigen die TLS-Werte den Proxy und werden nicht bewertet. Am besten ausserhalb des Firmennetzes ausführen.

### 3. Kommandozeile

```bash
git clone https://github.com/Pere-D/exposure-check.git
cd exposure-check
python3 -m venv .venv && source .venv/bin/activate
pip install -e .

exposure-check scan example.ch --open
exposure-check scan --list lieferanten.txt --csv        # mehrere Domains, Vergleich als CSV
```

| Option | Wirkung |
|---|---|
| `--list DATEI` | Eine Domain pro Zeile, erzeugt zusätzlich `exposure-portfolio-*.csv` |
| `--osint` | Nur öffentliche Quellen, keine Verbindung zu Systemen des Ziels |
| `--extra-hosts`, `--extra-ips` | Zusätzliche Hosts der Domain bzw. öffentliche IPv4-Adressen |
| `--no-ct`, `--no-common`, `--no-cve`, `--no-lookalikes`, `--no-sources` | Einzelne Schritte auslassen |
| `--shodan-key KEY` | Shodan Host-API statt InternetDB (oder `SHODAN_API_KEY`), liefert Produkt und Version je Port |
| `--system-dns` | System-Resolver statt 1.1.1.1/9.9.9.9/8.8.8.8 (Achtung: Split-DNS verfälscht die Aussensicht) |
| `--csv`, `--out DIR`, `--open` | Findings als CSV, Ausgabeordner, Report im Browser öffnen |
| `--fail-under SCORE` | Exit-Code 3, wenn eine Domain darunter liegt (für automatisierte Prüfungen) |

#### Aktiver Modus (nur mit schriftlicher Autorisierung)

```bash
brew install nmap
cp scope.example.txt scope.txt
exposure-check scan example.ch --active --scope scope.txt --i-have-authorization --auth-ref "Auftrag 2026-17"
```

nmap scannt ausschliesslich Ziele aus der Scope-Datei (max. 1024 Adressen, `-sV --top-ports 1000`). Die Datei enthält nur IP-Adressen und CIDR-Netze, keine Hostnamen. Adressen von CDN, Shared Hosting oder Drittanbietern werden abgelehnt. Vor dem Start zeigt das Tool die Ziele mit Netzbetreiber und verlangt eine Bestätigung. Die Scope-Adressen müssen zu den gefundenen IPs der Domain gehören (sonst `--extra-ips` oder `--allow-foreign-scope`). Die Referenz der Autorisierung steht im Report.

## Bewertung

| Kategorie | Gewicht |
|---|---|
| Netzwerk-Exponierung | 30 % |
| Schwachstellen & Patching | 25 % |
| DNS & E-Mail-Sicherheit | 15 % |
| TLS & Zertifikate | 15 % |
| Web-Applikation | 15 % |

- Punkte je Finding nach Schweregrad (kritisch 40, hoch 20, mittel 8, tief 3), gewichtet mit dem Anteil betroffener Systeme (Faktor 0.5 bis 1.5). So bleibt eine Firma mit 40 Hosts mit einer Firma mit einem Host vergleichbar. Kritische und hohe Findings werden nie abgeschwächt (Faktor mindestens 1).
- Kategorie-Score = 100 × e^(−Punkte/100). Gesamtnote = gewichteter Mittelwert der **geprüften** Kategorien. A ab 90, B ab 80, C ab 70, D ab 60.
- Ohne Daten keine Note: Kategorien ohne Daten (z. B. Shodan nicht erreichbar, kein Collector) gelten als «nicht geprüft», die Note ist dann als vorläufig markiert. Einen Buchstaben gibt es erst ab drei geprüften Kategorien, ausser eine Obergrenze greift. IPs, die Dritten gehören, zählen nicht als geprüft.
- Obergrenzen nur für bestätigte Findings: hoch höchstens B, kritisch höchstens D, offener Fernzugriff, Datenbank oder OT-Protokoll (oder drei kritische Findings) höchstens F.
- Nicht verifizierte Findings (vermutete Schwachstellen, möglicher Subdomain-Takeover, Blocklisten-Eintrag) lösen diese Obergrenzen nicht aus. Ausnahme: eine mögliche KEV-Schwachstelle begrenzt die Note auf C, bis sie geprüft und markiert ist.
- Ausfälle sind keine Entwarnung: Schlägt mehr als ein Fünftel der IP-Abfragen fehl oder sind SPF und DMARC nicht abfragbar, gilt die Kategorie als nicht geprüft. Im Vergleich mit einem früheren Lauf heissen verschwundene Findings dann «nicht prüfbar» statt «behoben».
- Geteilte Adressen und Adressen von SaaS-Anbietern werden nicht angelastet. Kritische Ports, Kompromittierungs-Hinweise oder KEV-Schwachstellen dort erscheinen als «Zuordnung unbestätigt» (hoch, ohne Obergrenze). Systeme bei AWS, Azure und anderen IaaS-Anbietern zählen als eigene Systeme.
- Shared Hosting: Sind auf einer Adresse mindestens zwei cPanel-Ports offen (2082, 2083, 2086, 2087, 2095, 2096) oder liegen dort mehr als drei fremde Domains, zählen offene Datenbanken (MySQL, PostgreSQL) nur als «Mittel» und ohne Obergrenze. Bei cPanel gilt das auch für FTP. Zuständig ist dort der Hoster. Ein eigener Server mit cPanel zählt wieder voll, wenn seine IP unter «Weitere Hosts oder IPs» (Kommandozeile: `--extra-ips`) eingetragen ist und dort nicht mehr als drei fremde Domains liegen.
- Datenlecks, ähnliche Domains auf Schadsoftware-Listen, ein Eintrag auf nur einer Blacklist und Cloud-Speicher mit geratenem Namen erscheinen als «Info» und ändern die Note nicht. Es zählen: Mailserver auf mindestens zwei Blacklists (mittel), die Domain selbst auf der Schadsoftware-Liste (hoch, nicht verifiziert) und Cloud-Speicher, die nachweislich zur Domain gehören (Dateiliste offen: mittel, für jeden beschreibbar: kritisch).
- Fristen hängen vom Finding ab: offene OT- und Fernzugriffsdienste 2 Tage, KEV 15 Tage, ablaufendes Zertifikat 14 Tage, sonst nach Schweregrad.
- IPs von CDNs, geteilte Hosting-IPs und IPs von SaaS-Anbietern werden aufgeführt, aber nicht dem geprüften Unternehmen angelastet.
- DNS-Fehler gelten nicht als «Record fehlt», die Prüfung ist dann «nicht prüfbar».

Alle Regeln, Texte, Gewichte und Zuordnungen stehen in [docs/rules.json](docs/rules.json) und gelten für Web und Kommandozeile gleichermassen.

## Wie bei den TPRM-Anbietern

Diese Funktionen sind den kommerziellen Rating-Plattformen nachgebildet:

- **Massnahmen-Planer:** Jede Massnahme zeigt, um wie viele Punkte der Score steigt, wenn sie umgesetzt ist.
- **Offene Ports je Server:** alle bekannten offenen Ports mit Dienst, Erklärung in einfachen Worten und Einschätzung der Gefahr, auch wenn sie nicht in die Note einfliessen.
- **Schwachstellen je Server:** alle möglichen CVEs mit deutscher Kurzbeschreibung und Einschätzung (dringend, zuerst prüfen, prüfen, gering). Gekennzeichnet ist, was laut CVE-Eintrag bestritten ist, nur den Client betrifft oder von Red Hat für diese Paketversion behoben wurde. Die Note ändert sich dadurch nicht.
- **Nachricht an den Hoster:** je Server fertige Fragen aus den Ergebnissen, zum Anpassen und Kopieren. Texte in `rules.json` unter `host_message`.
- **Priorität nach Asset-Wert:** P1 bis P6 aus Schweregrad und Wert des betroffenen Systems (aus dem Hostnamen abgeleitet), mit Matrix.
- **Ransomware-Anfälligkeit:** Zahl von 0 bis 1 aus sichtbaren Einfallstoren. Offene Heuristik mit festen Gewichten in `rules.json`, keine Prognose.
- **Firmen vergleichen (Web):** Alle geprüften Domains stehen in einer Liste, bis zu fünf davon nebeneinander mit Note, Teilnoten, Ports, CVEs und einer Übersicht, wer welches Finding hat. Grundlage ist der Verlauf im Browser.
- **Scan-Verlauf (Web):** Der Reiter «Verlauf» zeigt je Domain, was seit einem früheren Scan neu, weg oder verändert ist (Note, Findings, Ports, Subdomains, CVEs). Gespeichert wird nur im Browser.
- **Verwandte Domains:** weitere Domains aus denselben Zertifikaten.
- **Fragebogen für den Lieferanten:** Rückfragen zu den Beobachtungen und zehn Grundfragen als Markdown.
- **Laufende Überwachung:** Vorlage für GitHub Actions unter [examples/monitor-workflow.yml](examples/monitor-workflow.yml). Sie prüft eine Lieferantenliste wöchentlich und schlägt an, wenn eine Domain unter den Schwellwert fällt.

Nicht nachbildbar ohne bezahlte Daten: geleakte Zugangsdaten einzelner Personen, Dark-Web-Quellen, Botnetz-Telemetrie, Branchenvergleich und Schaden in Franken.

## Quellen und Datenschutz

| Quelle | Wofür |
|---|---|
| DNS-over-HTTPS (dns.google, Fallback Cloudflare), in der Kommandozeile direkte DNS-Abfragen | DNS-Records, ähnliche Domains, Team Cymru (Netzbetreiber je IP) |
| crt.sh und Cert Spotter | Subdomains aus Certificate-Transparency-Logs |
| Shodan InternetDB | Offene Ports, Tags, mögliche CVEs je IP (kostenlos, ohne Key) |
| CISA KEV, FIRST EPSS, CVE-Liste (CVEProject/cvelistV5) | Priorisierung der CVEs |
| ipsum (stamparm) | IP-Adressen auf mehreren Blocklisten |
| [Have I Been Pwned](https://haveibeenpwned.com) (CC BY 4.0) | Datenlecks, bei denen der Dienst dieser Domain betroffen war |
| SpamCop, PSBL, DroneBL, blocklist.de, Mailspike (über DNS) | Mailserver auf Spam-Blacklists. Vor jeder Prüfung testet das Tool, ob die Liste richtig antwortet |
| [HaGeZi Threat Intelligence Feeds](https://github.com/hagezi/dns-blocklists) | Domain, Subdomains und ähnliche Domains auf Schadsoftware- und Phishing-Listen |
| Google Cloud Storage, AWS S3, Azure Blob Storage | Cloud-Speicher mit naheliegenden Namen. Gefragt wird nur nach den Rechten, Dateien werden nicht gelesen |

Die Web-Version schickt Domain, Hostnamen, IPs und CVE-Nummern direkt an diese Dienste. Verlauf und Markierungen liegen nur im lokalen Speicher des Browsers. Details: [Datenschutz und Nutzungshinweise](https://pere-d.github.io/exposure-check/datenschutz.html).

## Grenzen

- Gefunden werden nur Systeme mit DNS-Namen unter der geprüften Domain, plus manuell ergänzte. Zweitdomains, IP-Bereiche ohne DNS-Eintrag und IPv6 fehlen. «Kein Finding» heisst nicht «kein Risiko».
- Shodan-Daten können Tage bis Wochen alt sein und decken nicht alle Ports ab.
- CVEs werden über Versionsangaben zugeordnet und sind nicht verifiziert (Backports der Distributionen führen zu Fehlalarmen).
- Das Land einer IP ist das Land der Netz-Registrierung, kein Serverstandort.
- Bei AWS und Azure sieht der Browser nur, ob es einen Speicher mit diesem Namen gibt, nicht ob er offen ist. Bei AWS prüft das die Kommandozeile (ohne `--osint`).
- Ob ein Subdomain-Takeover wirklich möglich ist, wird nicht getestet.
- Die Zuordnung zu Standards dient der Orientierung.
- Die Note ist ein Indikator und ersetzt weder Penetrationstest noch Audit.

## Verantwortungsvolle Nutzung

Passive Abfragen öffentlicher Quellen und normale HTTPS-Aufrufe sind unkritisch. Aktive Scans nur mit schriftlicher Autorisierung des Eigentümers. Reports vertraulich behandeln. Schwachstellen bei Dritten über deren `security.txt` oder das [BACS](https://www.ncsc.admin.ch/) melden. Schwachstellen in exposure-check: siehe [SECURITY.md](SECURITY.md).

## Entwicklung

```bash
pip install -e ".[dev]"
pytest
python3 scripts/update_checksums.py     # nach Änderungen an den Collector-Skripten
```

Die Tests prüfen unter anderem, dass die Bewertung in Python und JavaScript identisch ist, dass Browser-Sammler und Python-Scanner aus denselben gemockten Daten dieselben Findings ableiten, den Collector gegen lokale TLS- und HTTP-Server und die Weboberfläche End-to-End in Chrome (inklusive CSP-Verstössen).

## Lizenz

MIT

## Gestaltung und Schriften

Die Startseite ist ein Raum über die ganze Fensterbreite: An der Wand hängen links Frage und Eingabe, rechts eine Punkt-Weltkarte, die auf die gefundenen Adressen zoomt. Davor sitzt ein Büro voller Analysten, die mit dem Rücken zu uns an ihren Bildschirmen sitzen. Das Team, das gerade dran ist, zeigt die echten Funde auf seinen Bildschirmen, die anderen schauen Videos oder legen Karten. Man kann sie hochheben, werfen und befehligen (Pause hält die Prüfung an). Dazu eine Schritt-Anzeige und ein Finale, in dem die Note als Stempel erscheint und das Büro sie auf Schildern hochhält. Die Kartendaten stammen aus Natural Earth (Public Domain). Alle Erklärungen stehen in der [Doku](https://pere-d.github.io/exposure-check/doku.html). Die Oberfläche nutzt die selbst gehosteten Schriften Chakra Petch, IBM Plex Sans und IBM Plex Mono (SIL Open Font License 1.1, Lizenztexte unter `docs/fonts/`). Es werden keine Schriften von Dritten nachgeladen. Der Druck und der PDF-Export schalten auf ein helles Schema um.
