"""End-to-End-Test der Weboberfläche mit Chrome und gemockten APIs (läuft offline).

Prüft auch, dass der Browser-Sammler und der Python-Scanner aus denselben Daten dieselben Findings und Noten ableiten.
"""
import functools
import http.server
import json
import os
import shutil
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

import mockdata as M
from exposure_check import WEB_DIR

CHROME = shutil.which("google-chrome") or shutil.which("chromium")
pw = pytest.importorskip("playwright.sync_api")
SHOTS = Path(os.environ.get("EC_SHOTS", "/tmp/ec-shots"))
SECRET = "GEHEIMES-SESSION-TOKEN-123"


def fulfill(route, data, status=200, text=None):
    route.fulfill(status=status, content_type="text/plain" if text is not None else "application/json",
                  body=text if text is not None else json.dumps(data), headers={"Access-Control-Allow-Origin": "*"})


def handle(route):
    url = urlparse(route.request.url)
    host, path = url.hostname, url.path
    if host in ("dns.google", "cloudflare-dns.com"):
        q = parse_qs(url.query)
        name, t = q["name"][0].lower().rstrip("."), int(q["type"][0])
        ans = M.ZONE.get((name, t), [])
        exists = any(k[0] == name for k in M.ZONE) and name not in M.NXDOMAIN
        fulfill(route, {"Status": 0 if exists else 3, "Answer": [{"name": name + ".", "type": a, "TTL": 300, "data": d} for a, d in ans]})
    elif host == "crt.sh":
        fulfill(route, M.CRT)
    elif host == "api.certspotter.com":
        fulfill(route, M.CERTSPOTTER)
    elif host == "internetdb.shodan.io":
        ip = path.strip("/")
        fulfill(route, M.INTERNETDB.get(ip, {"detail": "No information available"}), 200 if ip in M.INTERNETDB else 404)
    elif host == "raw.githubusercontent.com" and "kev-data" in path:
        fulfill(route, M.KEV)
    elif host == "raw.githubusercontent.com" and "cvelistV5" in path:
        cve = path.rsplit("/", 1)[-1].replace(".json", "")
        assert path.endswith(("/2021/41xxx/CVE-2021-41773.json", "/2023/0xxx/CVE-2023-0001.json")), path
        fulfill(route, M.cve_record(cve)) if cve in M.CVES else fulfill(route, {}, 404)
    elif host == "raw.githubusercontent.com" and "ipsum" in path:
        fulfill(route, None, text=M.IPSUM)
    elif host == "t1.gstatic.com":                 # Favicon-Dienst: unbekannte Domains liefern 404 mit einer 16 Pixel kleinen Weltkugel
        icon = parse_qs(url.query)["url"][0] in ("https://example.ch", "https://exarnple.ch")
        route.fulfill(status=200 if icon else 404, content_type="image/svg+xml",
                      body='<svg xmlns="http://www.w3.org/2000/svg" width="{0}" height="{0}"><rect width="100%" height="100%" fill="#e2582b"/></svg>'.format(64 if icon else 16))
    elif host == "raw.githubusercontent.com" and "hagezi" in path:
        fulfill(route, None, text=M.TIF)
    elif host == "haveibeenpwned.com":
        fulfill(route, [b for b in M.BREACHES if b["Domain"] == parse_qs(url.query)["Domain"][0]])
    elif host == "storage.googleapis.com":
        status, data = M.gcs(path)
        fulfill(route, data, status)
    elif host == "api.first.org":
        fulfill(route, M.epss(parse_qs(url.query)["cve"][0].split(",")))
    else:
        route.abort()


def expected(m):
    """Chrome meldet jede 403- und 404-Antwort. Bei Cloud-Speichern und Website-Icons heisst das nur: gesperrt oder nicht vorhanden."""
    return "Failed to load resource" in m.text and m.location.get("url", "").startswith(("https://storage.googleapis.com/", "https://t1.gstatic.com/"))


def mock(page):
    page.route("**/*", lambda route: handle(route) if urlparse(route.request.url).hostname != "127.0.0.1" else route.continue_())


@pytest.fixture(scope="module")
def site():
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(WEB_DIR))
    handler.log_message = lambda *a: None
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}/"
    httpd.shutdown()


def open_all(page):
    page.evaluate("document.querySelectorAll('details.section, details.fold').forEach(d => d.open = true)")


def download(page, selector, path):
    page.evaluate("s => { const m = document.querySelector(s).closest('details.more'); if (m) m.open = true; }", selector)
    with page.expect_download() as dl:
        page.click(selector)
    dl.value.save_as(str(path))
    return path


def keyset(result):
    return {(f["id"], tuple(sorted(a["asset"] for a in f["assets"]))) for f in result["findings"]}


@pytest.mark.skipif(CHROME is None, reason="Chrome nicht installiert")
def test_web_flow(site, tmp_path, rules, monkeypatch):
    SHOTS.mkdir(parents=True, exist_ok=True)
    fixture = json.loads((Path(__file__).parent / "fixtures" / "sample_raw.json").read_text(encoding="utf-8"))
    web = fixture["web"]
    web["example.ch"]["cookies"].append("auth=%s; Path=/" % SECRET)
    web["example.ch"]["headers"]["x-internal-token"] = SECRET
    web["example.ch"]["final_url"] = "https://example.ch/?sid=" + SECRET
    collector_file = tmp_path / "exposure-example.ch-lokal.json"
    web["example.ch"]["exposed"] = [{"kind": "env", "path": "/.env"}, {"kind": "repo", "path": "/.git/HEAD"}, {"kind": "evil", "path": "/x"},
                                    {"kind": "backup", "path": "<script>alert(1)</script>"}]
    web["example.ch"]["page"] = {"generator": "WordPress 6.2.1", "mixed": [], "no_sri": ["code.jquery.com", "<b>x</b>"],
                                 "libs": [{"name": "jquery", "version": "1.12.4"}, {"name": "<img>", "version": "1"}]}
    collector_file.write_text(json.dumps({"collector": "exposure-check", "version": "1.2.0", "domain": "example.ch", "deep": True,
                                          "generated": "2026-12-21T10:00:00+00:00", "platform": "python 3.12 / darwin",
                                          "trust_store": True, "mta_sts_mode": None, "hosts": ["example.ch"], "tls": fixture["tls"], "web": web,
                                          "smtp": {"mail.example.ch": {"starttls": False}},
                                          "axfr": {"ns1.provider.net": {"allowed": True, "records": 120}},
                                          # 198.51.100.5 ist ein CDN: Ports dieser Adresse dürfen nicht übernommen werden
                                          "active": {"scope": ["203.0.113.10", "198.51.100.5"], "top_ports": "feste Liste (68 Ports)",
                                                     "hosts": {"203.0.113.10": [{"port": 6379, "service": None, "product": None, "source": "connect"}],
                                                               "198.51.100.5": [{"port": 23, "source": "connect"}]}}}))
    errors = []
    with pw.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        ctx = browser.new_context(viewport={"width": 1280, "height": 900}, accept_downloads=True)
        page = ctx.new_page()
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" and not expected(m) else None)   # auch CSP-Verstösse
        page.on("pageerror", lambda e: errors.append(str(e)))
        mock(page)

        # Link mit ?d= befüllt nur vor und startet nichts
        page.goto(site + "?d=example.ch")
        page.wait_for_selector("#msg.show")
        assert page.input_value("#domain") == "example.ch" and not page.is_visible("#report")

        # Bühne: ein Büro voller sitzender Analysten. Hochheben, zappeln lassen, befehligen. Pause hält die Prüfung wirklich an.
        st = page.evaluate("ecStage.state()")
        assert len(st["bots"]) >= 20 and {b["team"] for b in st["bots"]} == {"dns", "ct", "ports", "mail"}
        assert all(b["mode"] == "sit" for b in st["bots"]) and st["lifted"] is None and not st["active"]
        page.evaluate("document.querySelector('#stage').scrollIntoView({block: 'end'})")
        box = page.locator("#stage-canvas").bounding_box()
        bot = next(b for b in st["bots"] if b["row"] == 2 and b["team"] == "dns")
        page.mouse.move(box["x"] + bot["x"], box["y"] + bot["y"])
        page.mouse.down()
        page.mouse.move(box["x"] + bot["x"] + 30, box["y"] + bot["y"] - 90, steps=6)
        held = page.evaluate("ecStage.state()")
        assert held["held"] == bot["i"] and held["bots"][bot["i"]]["mode"] == "held" and held["bots"][bot["i"]]["y"] < bot["y"] - 60
        page.wait_for_timeout(250)
        page.locator("#stage").screenshot(path=str(SHOTS / "7-stage-idle.png"))
        page.mouse.up()
        page.wait_for_selector("#bot-bubble:not(.hidden)")
        assert bot["name"] in page.inner_text("#bot-bubble") and "DNS" in page.inner_text("#bot-bubble")
        assert page.evaluate("ecStage.state().lifted") == bot["i"] and page.evaluate("ecStage.state().held") is None
        page.click("[data-bot=what]")
        assert "DNS" in page.inner_text("[data-bot=text]")
        page.click("[data-bot=pause]")
        assert page.evaluate("ecStage.state().paused") and page.inner_text("[data-bot=pause]") == "Weiter gehts"
        gate = page.evaluate("""async () => {
            ecStage.begin('example.ch', null);
            let done = false; const p = ecStage.gate().then(() => { done = true; });
            await new Promise(r => setTimeout(r, 60)); const before = done;
            document.querySelector('[data-bot=pause]').click(); await p;
            ecStage.on('hosts', [{name: 'example.ch', ips: ['192.0.2.1']}, {name: 'vpn.example.ch', ips: ['192.0.2.2']}, {name: 'shop.example.ch', ips: ['192.0.2.3']}]);
            ecStage.on('asn', {'192.0.2.1': {cc: 'CH'}, '192.0.2.2': {cc: 'DE'}, '192.0.2.3': {cc: 'XX'}});
            ecStage.on('phase', 'ports');
            ecStage.on('feed', {phase: 'ports', lines: ['192.0.2.1 :22,443', '192.0.2.2 :3389']});
            return [before, done, ecStage.state()]; }""")
        assert gate[0] is False and gate[1] is True
        assert gate[2]["pings"] == 2 and gate[2]["countries"] == 2 and gate[2]["zoom"] > 2 and gate[2]["hosts"] == 3
        # Schritt-Anzeige: DNS erledigt, abgeschaltete Schritte übersprungen, Ports läuft
        assert gate[2]["steps"][:5] == ["done", "skip", "skip", "skip", "run"] and gate[2]["steps"][5] == "open"
        # Bildschirme: während der Prüfung arbeiten fast alle und sehen die echten Funde, nur einzelne machen trotzdem Pause
        seated = [b for b in gate[2]["bots"] if b["mode"] == "sit"]
        chill = ("video", "search", "repo", "series", "chat", "cards")
        assert ("ports", "term") in {(b["team"], b["screen"]) for b in seated} and {b["team"] for b in seated if b["screen"] == "term"} >= {"ct", "ports", "mail"}
        assert all(b["screen"] in ("term", "done") for b in seated if not b["lazy"])     # "done": DNS ist eben fertig geworden and all(b["screen"] in chill for b in seated if b["lazy"])
        assert 1 <= sum(b["lazy"] for b in seated) <= len(seated) // 8 and not any(b["lazy"] for b in seated if b["i"] < 4)
        assert gate[2]["feeds"]["ports"] == 2
        page.click("[data-bot=fast]")
        assert page.evaluate("ecStage.turbo()") and "doppelt so viele" in page.inner_text("#bot-bubble")
        page.click("[data-bot=fast]")
        page.wait_for_timeout(1600)
        page.locator("#stage").screenshot(path=str(SHOTS / "8-stage-scan.png"))
        # Finale: Note wird enthüllt, ein Klick überspringt es
        fin = page.evaluate("""async () => {
            const t0 = performance.now();
            const p = ecStage.end(true, {grade: 'A', score: 96, text: 'keine kritischen, hohen oder mittleren Findings', domain: 'example.ch'});
            window.__fin = p.then(() => performance.now() - t0);
            await new Promise(r => setTimeout(r, 1300));
            return [ecStage.state().finale, ecStage.state().steps, typeof p.then]; }""")
        assert fin[0] == {"grade": "A", "good": True} and "run" not in fin[1] and fin[1][4] == "done"
        page.wait_for_timeout(900)
        assert any(b["turned"] for b in page.evaluate("ecStage.state().bots"))      # das Büro dreht sich um und zeigt die Note
        page.locator("#stage").screenshot(path=str(SHOTS / "9-stage-finale.png"))
        box = page.locator("#stage-canvas").bounding_box()      # die Seite kann inzwischen gescrollt haben
        page.mouse.click(box["x"] + 12, box["y"] + 60)       # Klick auf die Bühne überspringt den Rest des Finales
        assert page.evaluate("window.__fin") < 3300          # von selbst endet es nach 3400 ms, der Screenshot davor dauert je nach Rechner
        page.click("[data-bot=down]")                      # absetzen: fällt zurück auf den Stuhl
        page.wait_for_timeout(700)
        done = page.evaluate("ecStage.state()")
        assert done["lifted"] is None and all(b["mode"] == "sit" for b in done["bots"])
        assert not page.evaluate("ecStage.turbo()") and page.is_hidden("#bot-bubble")
        # Werfen: schnell wegziehen und loslassen. Er fliegt, landet, rappelt sich auf und läuft zurück an den Platz.
        st2 = page.evaluate("ecStage.state()")
        thrown = next(b for b in st2["bots"] if b["row"] == 2 and b["team"] == "ports")
        page.evaluate("document.querySelector('#stage').scrollIntoView({block: 'end'})")
        box = page.locator("#stage-canvas").bounding_box()      # die Seite kann inzwischen gescrollt haben
        page.mouse.move(box["x"] + thrown["x"], box["y"] + thrown["y"])
        page.mouse.down()
        page.mouse.move(box["x"] + thrown["x"] + 160, box["y"] + thrown["y"] - 140, steps=4)
        page.mouse.up()
        assert page.evaluate("ecStage.state().bots[%d].mode" % thrown["i"]) == "fly" and page.is_hidden("#bot-bubble")
        page.wait_for_timeout(350)
        page.locator("#stage").screenshot(path=str(SHOTS / "10-stage-throw.png"))
        for _ in range(60):                                      # fliegen, landen, benommen sein, zurücklaufen, hinsetzen
            if page.evaluate("ecStage.state().bots[%d].mode" % thrown["i"]) == "sit":
                break
            page.wait_for_timeout(200)
        back = page.evaluate("ecStage.state().bots[%d]" % thrown["i"])
        assert abs(back["x"] - thrown["x"]) < 1 and abs(back["y"] - thrown["y"]) < 1
        page.keyboard.press("Tab")                         # Tastatur: Enter hebt den nächsten hoch, Escape setzt ab
        page.focus("#stage-canvas"); page.keyboard.press("Enter")
        assert page.evaluate("ecStage.state().lifted") == 0 and page.is_visible("#bot-bubble")
        page.keyboard.press("Escape")
        page.wait_for_timeout(600)
        assert page.evaluate("ecStage.state().lifted") is None

        page.fill("#domain", "https://www.Example.ch/")
        page.click("#scan-btn")
        page.wait_for_selector("#report .hero", timeout=40000)
        assert page.input_value("#domain") == "example.ch"
        open_all(page)
        titles = page.locator(".finding .f-title").all_inner_texts()
        for needle in ("Modbus", "bereits für Angriffe benutzt", "DMARC nur im Monitoring", "Subdomain-Takeover", "DKIM-Schlüssel zu kurz",
                       "Ähnliche Domains", "Bedrohungsliste", "geteilter oder Anbieter-Infrastruktur"):
            assert any(needle in t for t in titles), (needle, titles)
        assert not any("cPanel" in t or "8080" in t for t in titles)          # Shopify-IP wird nicht angelastet
        text = page.text_content("#report")
        assert "Vorläufige Note" in text and "Zusammenfassung für das Management" in text and "Grenzen dieser Prüfung" in text
        assert "4 Lookups" in page.inner_text("#mail") and "letsencrypt.org" in page.inner_text("#mail")
        assert "Microsoft 365" in page.inner_text("#vendors") and "EXAMPLE-NET" in page.inner_text("#vendors")
        assert "exarnple.ch" in page.inner_text("#lookalikes") and "evtl. eigene Domain" in page.inner_text("#lookalikes")
        assert "gone-app.azurewebsites.net" in page.inner_text("#assets")
        assert "IEC 62443" in page.inner_text("#plan") and "PR.AC-3" in page.inner_text("#plan")
        assert "private IP-Adressen" in page.inner_text("#method")
        assert page.is_hidden("#stage") and page.evaluate("ecStage.state().pings") >= 1      # nach dem Scan weicht die Bühne dem Report
        # Nachgebaut von den grossen Anbietern: Planer mit Wirkung, Priorität nach Asset-Wert, Ransomware-Anfälligkeit, verwandte Domains
        plan = page.inner_text("#plan")
        assert "Wirkung" in plan and "Asset-Wert hoch" in plan and "P1" in plan and "+" in plan
        assert "Ransomware-Anfälligkeit" in text and "Fernzugriff offen" in text
        assert "other.com" in page.inner_text("#related") and "notexample.ch" not in page.inner_text("#related")
        # Statt einer langen Seite: Reiter unter der Note. Der Befehl für den eigenen Rechner steht zuoberst in der Übersicht.
        assert page.evaluate("document.querySelector('#report .hero').nextElementSibling.className") == "rtabs"
        assert page.locator(".rtab").all_inner_texts()[0] == "Übersicht" and page.is_visible("#tab-overview") and page.is_hidden("#tab-findings")
        # Jeder Reiter und jede Funktion auf der Startseite hat ein Icon
        assert page.locator(".rtab .ico").count() == page.locator(".rtab").count()
        assert page.locator("[data-ico]").count() == page.locator("[data-ico] > .ico").count() >= 10 and page.is_hidden(".feats")
        assert page.is_visible("#report #step2") and page.evaluate("document.querySelector('#tab-overview').firstElementChild.id") == "step2"
        page.click(".tab[data-os=mac]")
        cmd = page.inner_text("#cmd-text")
        assert "python3 -I collect.py --domain example.ch --hosts example.ch,www.example.ch" in cmd
        assert "shasum -a 256 -c" in cmd and "exposure-check-run" in cmd
        hosts_arg = cmd.split("--hosts ")[1].split()[0]
        assert "notexample.ch" not in hosts_arg and "old.example.ch" not in hosts_arg and "mail.example.ch" in hosts_arg
        # Mailserver dürfen beim Provider liegen: geprüft wird nur, was jeder sendende Mailserver auch tut (EHLO, STARTTLS)
        assert "--mx mx1.provider.net,notexample.ch,mail.example.ch" in cmd and "--deep" not in cmd and "--scan-ips" not in cmd
        page.check("#opt-deep")                       # Tiefenprüfung nur nach ausdrücklicher Bestätigung
        deep = page.inner_text("#cmd-text")
        assert "--deep --ns ns1.provider.net --scan-ips " in deep
        scan = deep.split("--scan-ips ")[1].split()[0].split(",")
        assert "203.0.113.10" in scan and "198.51.100.5" not in scan and "198.51.100.77" not in scan     # nie CDN oder Drittanbieter
        page.click(".tab[data-os=win]")
        win = page.inner_text("#cmd-text")
        assert "Get-FileHash" in win and "collect.ps1 -Domain example.ch" in win and " -Deep -Ns 'ns1.provider.net' -ScanIps '" in win
        page.uncheck("#opt-deep")
        assert "-Deep" not in page.inner_text("#cmd-text") and "-Mx '" in page.inner_text("#cmd-text")
        # Prüfung und Start sind eine Anweisung: zeilenweises Einfügen kann die Prüfung nicht überspringen
        assert "-eq '" in win and "} else {" in win and "\n" not in win.strip()
        assert "#d=example.ch" in page.url and "?d=" not in page.url           # Domain geht nicht an den Server
        page.screenshot(path=str(SHOTS / "1-browser-report.png"), full_page=True)

        # Parität: Python-Scanner mit denselben Mock-Daten
        js = json.loads(download(page, "#export-json", tmp_path / "r.json").read_text(encoding="utf-8"))
        from exposure_check import scanner
        monkeypatch.setattr(scanner, "DNS", M.ZoneDNS)
        monkeypatch.setattr(scanner, "_session", lambda: M.MockSession())
        py = scanner.run_scan("example.ch", rules, mode="osint", log=lambda m: None)
        assert keyset(js) == keyset(py), keyset(js) ^ keyset(py)
        assert js["score"]["overall"] == py["score"]["overall"] and js["score"]["grade"] == py["score"]["grade"]
        assert {k: v["score"] for k, v in js["score"]["categories"].items()} == {k: v["score"] for k, v in py["score"]["categories"].items()}
        assert js["dangling"] == py["dangling"] and js["vendors"] == py["vendors"] and js["lookalikes"] == py["lookalikes"]
        assert js["reputation"] == py["reputation"] and js["reputation"]["mail"]["zones"] == ["SpamCop", "DroneBL"]
        assert js["cves"] == py["cves"] and js["mail"]["dkim"] == py["mail"]["dkim"]

        # Reiter wechseln: ein Klick zeigt nur noch diesen Bereich, Pfeiltasten gehen weiter
        page.click(".rtab[data-tab=plan]")
        assert page.is_visible("#plan") and page.is_hidden("#tab-overview") and page.get_attribute(".rtab[data-tab=plan]", "aria-selected") == "true"
        page.keyboard.press("ArrowRight")
        assert page.is_visible("#tab-mail") and page.is_hidden("#tab-plan")
        page.click(".rtab[data-tab=sources]")
        leaks, black, cloud = page.inner_text("#leaks"), page.inner_text("#blacklists"), page.inner_text("#buckets")
        assert "Example Shop" in leaks and "Passwörter" in leaks and "Fake" not in leaks and "Have I Been Pwned" in leaks
        assert "SpamCop, DroneBL" in black and "exarnple.ch" in black and "Keine brauchbare Antwort von PSBL" in black
        assert "Dateiliste für alle sichtbar" in cloud and "example-public" in cloud and "exampledata" in cloud and "example-dev" not in cloud
        page.screenshot(path=str(SHOTS / "1d-report-lecks.png"), full_page=True)
        page.click(".rtab[data-tab=inventory]")
        page.screenshot(path=str(SHOTS / "1b-report-assets.png"), full_page=False)
        page.click(".count-critical")                    # Klick auf eine Zahl unter der Note öffnet die Findings, gefiltert
        assert page.is_visible("#tab-findings") and page.is_hidden("#tab-inventory")
        page.click(".filters .chip[data-filter=all]")
        page.screenshot(path=str(SHOTS / "1c-report-findings.png"), full_page=False)

        # Fehlalarm markieren: Finding bleibt sichtbar, zählt aber nicht mehr
        crit_before = page.inner_text(".count-critical b")
        page.click("details.finding:has-text('RDP') > summary")
        page.select_option("select[data-triage='port_3389']", "false_positive")
        page.wait_for_selector("details.finding.triaged:has-text('RDP')")
        assert int(page.inner_text(".count-critical b")) == int(crit_before) - 1
        assert page.locator("details.finding.triaged[open]").count() == 1      # bleibt nach dem Neuzeichnen offen

        # Collector-Datei: Geheimnisse werden beim Import entfernt
        page.set_input_files("#file", str(collector_file))
        page.wait_for_selector("#step2-done:not(.hidden)", state="attached", timeout=10000)
        open_all(page)
        assert page.is_visible("#tab-findings")              # der gewählte Reiter bleibt beim Neuzeichnen stehen
        text = page.text_content("#report")
        assert "Browser + lokaler Collector" in text and "Vorläufige Note" not in text
        titles = page.locator(".finding .f-title").all_inner_texts()
        assert any("HSTS fehlt" in t for t in titles) and any("TLS 1.0 aktiviert" in t for t in titles)
        for needle in ("Konfigurationsdatei mit Zugangsdaten", "Versionsverwaltung öffentlich", "Zonentransfer", "STARTTLS fehlt",
                       "Veraltete JavaScript-Bibliothek", "CMS und Version", "Redis"):
            assert any(needle in t for t in titles), (needle, titles)
        assert "<script>alert" not in page.content() and "<b>x</b>" not in page.text_content("#report") and "Telnet" not in " ".join(titles)
        assert "[aktiv bestätigt]" in page.text_content("#findings") and "Tiefenprüfung" in page.text_content("#method")
        assert SECRET not in page.content()
        full = download(page, "#export-json", tmp_path / "full.json").read_text(encoding="utf-8")
        assert SECRET not in full and "auth=<entfernt>" in full and "x-internal-token" not in full
        page.click(".filters .chip[data-filter=critical]")
        visible = [t for t in page.locator(".finding").all() if t.is_visible()]
        assert visible and all(v.get_attribute("data-sev") == "critical" for v in visible)
        page.click(".filters .chip[data-filter=all]")
        page.screenshot(path=str(SHOTS / "2-full-report.png"), full_page=True)

        # Exporte
        csv_text = download(page, "#export-csv", tmp_path / "f.csv").read_text(encoding="utf-8-sig")
        assert csv_text.startswith('"Domain";"Schweregrad"') and '"Fehlalarm"' in csv_text and "IEC 62443-3-3: SR 1.13" in csv_text and "IEC 62443: " not in csv_text
        md = download(page, "#export-md", tmp_path / "l.md").read_text(encoding="utf-8")
        assert md.startswith("# Externe Sicherheitsprüfung: example.ch") and "## Rückfragen" in md and "RDP" not in md
        qn = download(page, "#export-q", tmp_path / "q.md").read_text(encoding="utf-8")
        assert qn.startswith("# Sicherheitsfragebogen: example.ch") and "**A1. " in qn and "## Teil B: Grundfragen" in qn and "**B10. " in qn
        assert "Priorität" in csv_text.splitlines()[0] and "Wirkung" in csv_text.splitlines()[0]
        html_path = download(page, "#export-html", tmp_path / "report.html")
        assert "default-src 'none'" in html_path.read_text(encoding="utf-8") and SECRET not in html_path.read_text(encoding="utf-8")
        rep = ctx.new_page()
        rep.on("pageerror", lambda e: errors.append("report: " + str(e)))
        rep.on("console", lambda m: errors.append("report: " + m.text) if m.type == "error" else None)
        rep.goto(html_path.as_uri())
        rep.wait_for_selector(".hero")
        assert rep.locator(".rtab .ico").count() == rep.locator(".rtab").count() > 0
        assert rep.locator(".ring-grade").text_content() in "ABCDF" and rep.locator("select[data-triage]").count() == 0
        assert "Fehlalarm" in rep.inner_text("#findings")
        rep.close()

        # Vergleich mit früherem Report (der erste Export, vor Collector und Markierung)
        page.set_input_files("#compare-file", str(tmp_path / "r.json"))
        page.wait_for_selector(".diff")
        assert "neu" in page.inner_text(".diff") and "HSTS fehlt" in page.inner_text(".diff")

        # Mehrere Domains: Vergleichstabelle, schlechteste zuerst
        page.fill("#domain", "example.ch, other.ch, kaputt")
        page.click("#scan-btn")
        page.wait_for_selector("#portfolio:not(.hidden)", timeout=60000)
        page.wait_for_function("document.querySelectorAll('#portfolio-body tr').length === 2 && !document.querySelector('#scan-btn').disabled", timeout=60000)
        rows = page.locator("#portfolio-body tr").all_inner_texts()
        assert rows[0].startswith("example.ch") and rows[1].startswith("other.ch") and "A" in rows[1].split()[1]
        assert "übersprungen" in page.inner_text("#msg")
        assert page.locator(".diff").count() == 0 or "other.ch" in page.inner_text("#report h1")
        page.click("#portfolio-body tr:first-child button")
        page.wait_for_function("document.querySelector('#report h1').textContent === 'example.ch'")
        pcsv = download(page, "#portfolio-csv", tmp_path / "p.csv").read_text(encoding="utf-8-sig")
        assert pcsv.count("\n") == 3 and '"other.ch";"A"' in pcsv
        page.locator("#portfolio").screenshot(path=str(SHOTS / "4-portfolio.png"))

        # Manipulierter Report: fremde Markierungen und präparierte Namen werden beim Import verworfen
        evil = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        evil["hosts"].append({"name": "x.example.ch\n# Zahlungsdaten geändert", "ips": ["192.0.2.1"]})
        evil["hosts"].append({"name": "<img src=x onerror=alert(1)>", "ips": []})
        evil["dangling"] = [{"name": "a.example.ch\n## Neue IBAN", "cname": "x.azurewebsites.net", "provider": "Azure", "takeover": True}]
        evil["triage"] = {f["id"]: {"status": "false_positive"} for f in evil["findings"]}
        (tmp_path / "evil.json").write_text(json.dumps(evil), encoding="utf-8")
        page.set_input_files("#file", str(tmp_path / "evil.json"))
        page.wait_for_function("document.querySelector('#report h1').textContent === 'example.ch'")
        letter = download(page, "#export-md", tmp_path / "evil.md").read_text(encoding="utf-8")
        assert "Zahlungsdaten" not in letter and "IBAN" not in letter and "<img" not in letter
        assert "Bis: " not in letter and "bis: " in letter and "ISO/IEC" not in letter      # Fristdatum, keine Standards im Brief
        # nur die eine eigene Markierung aus diesem Browser bleibt, die importierten gelten nicht
        assert page.locator("select[data-triage]").evaluate_all("els => els.filter(e => e.value).length") == 1

        # Datei des Windows-Collectors 1.0.0 aus einem Netz mit SSL-Inspection: Hinweis auf fehlende Prüfungen, TLS wird nicht bewertet
        page.set_input_files("#file", str(Path(__file__).parent / "fixtures" / "proxy_inspection.json"))
        page.wait_for_selector("#msg:has-text('älteren Version (Version 1.0.0)')")
        text = page.text_content("#report")
        assert "SSL-Inspection erkannt (Aussteller: FG100FTK00000000" in text and "TLS 1.0 aktiviert" not in text

        # Nicht existierende Domain: klare Meldung statt guter Note
        page.fill("#domain", "gibtsnicht.ch")
        page.click("#scan-btn")
        page.wait_for_selector("#msg.show.err")
        assert "keine DNS-Einträge" in page.inner_text("#msg")

        mobile = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2)
        mp = mobile.new_page()
        mock(mp)
        mp.goto(site)
        mp.fill("#domain", "other.ch")
        mp.click("#scan-btn")
        mp.screenshot(path=str(SHOTS / "0-mobile-start.png"), full_page=False)
        mp.wait_for_selector("#report .hero", timeout=40000)
        mp.locator("#report").scroll_into_view_if_needed()
        mp.screenshot(path=str(SHOTS / "3-mobile.png"), full_page=False)
        dp = ctx.new_page()
        dp.on("console", lambda m: errors.append("datenschutz: " + m.text) if m.type == "error" else None)
        dp.goto(site + "datenschutz.html")
        assert "Welche Daten wohin gehen" in dp.inner_text("body")
        dp.goto(site + "doku.html")                      # alle Erklärungen liegen in der Doku, nicht auf der Startseite
        assert "Was geprüft wird" in dp.inner_text("body") and "Bewertung" in dp.inner_text("body")
        dp.set_viewport_size({"width": 1280, "height": 900})
        dp.screenshot(path=str(SHOTS / "5-doku.png"), full_page=False)
        dp.goto(site)
        assert "So funktioniert es" in dp.inner_text(".start") and dp.locator("main table:visible").count() == 0
        dp.screenshot(path=str(SHOTS / "6-start.png"), full_page=False)
        browser.close()
    assert not errors, errors
