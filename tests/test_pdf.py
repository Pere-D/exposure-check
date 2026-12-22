"""PDF zum Weitergeben: eigenes Druckdokument in der Weboberfläche und im exportierten HTML-Report (Chrome)."""
import copy
import json
import re

import pytest

import test_web_e2e as web
from exposure_check.evaluate import evaluate
from exposure_check.report import build_html
from test_web_e2e import site  # noqa: F401

pytestmark = pytest.mark.skipif(web.CHROME is None, reason="Chrome nicht installiert")
EVIL = '<img src=x onerror="document.title=1">'


def raw_with_extras(sample_raw):
    r = copy.deepcopy(sample_raw)
    ip = r["ips"]["203.0.113.10"]
    ip["asn"] = {"asn": "64500", "name": EVIL, "cc": "CH"}
    for i in range(20):
        ip["vulns"].append(f"CVE-2024-{1000 + i}")
        r["cves"][f"CVE-2024-{1000 + i}"] = {"cvss": 5.0, "epss": 0.001, "kev": False, "summary": EVIL + " long text" * 30}
    r["web"]["example.ch"]["headers"]["server"] = EVIL
    r["reputation"] = {"breaches": {"ok": True, "list": [{"name": EVIL, "date": "2024-05-01", "count": 1200, "classes": ["Passwords", EVIL], "verified": True}]},
                       "mail": {"ok": True, "zones": ["SpamCop"], "dead": [EVIL], "ips": [{"ip": "203.0.113.10", "why": EVIL, "lists": ["SpamCop"]}]},
                       "domains": {"ok": False, "own": [], "lookalikes": []},
                       "buckets": {"ok": True, "checked": 43, "errors": 0, "found": [{"kind": "gcs", "name": "www.example.ch", "own": True, "access": ["list"]}]}}
    return r


def pdf(page, path):
    """Druckt wie der Browser (löst beforeprint aus) und liefert die Seitenzahl."""
    data = page.pdf(path=str(path), prefer_css_page_size=True)
    return len(re.findall(rb"/Type\s*/Page\b", data))


def text(page, sel="#ec-print"):
    return " ".join(page.locator(sel).text_content().split())


def test_web_pdf(site, sample_raw, tmp_path):  # noqa: F811
    web.SHOTS.mkdir(parents=True, exist_ok=True)
    file = tmp_path / "r.json"
    file.write_text(json.dumps(raw_with_extras(sample_raw)))
    errors = []
    with web.pw.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=web.CHROME, args=["--no-sandbox"])
        page = browser.new_page(viewport={"width": 1280, "height": 900}, reduced_motion="reduce")
        # auch CSP-Verstösse. Fehlende Website-Icons meldet der Browser als 404, das ist gewollt.
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" and "gstatic" not in m.location["url"] else None)
        page.on("pageerror", lambda e: errors.append(str(e)))
        web.mock(page)
        page.goto(site)
        assert pdf(page, tmp_path / "start.pdf") >= 1 and page.locator("#ec-print").count() == 0      # ohne Report druckt die Seite normal
        # Ein früherer Scan, damit es einen Verlauf gibt
        page.evaluate("""async raw => { const rules = await (await fetch('rules.json')).json(), hist = {};
            const add = r => ECHistory.add(hist, 'example.ch', ECHistory.entry(ECEngine.evaluate(r, rules), ECEngine));
            const old = JSON.parse(JSON.stringify(raw)); old.meta.started = '2026-11-01T10:00:00+00:00'; old.ips['203.0.113.30'].ports = [443];
            add(old); add(JSON.parse(JSON.stringify(raw)));
            localStorage.setItem('ec-history-v1', JSON.stringify(hist)); }""", json.loads(file.read_text()))
        page.set_input_files("#file", str(file))
        page.wait_for_selector("#report .hero")
        page.click(".rtab[data-tab=history]")
        page.locator("[data-compare]").first.click()
        page.evaluate("window.print = () => { window.printed = true; }")

        def create(size, internal=True):
            page.evaluate("window.printed = false")
            page.click("#export-print")
            page.check(f"input[name=pdf-size][value={size}]")
            page.set_checked("#pdf-internal", internal)
            page.fill("#pdf-for", "Muster <b>AG</b>")
            page.click("#pdf-go")
            page.wait_for_function("window.printed")
            assert not page.is_visible("#pdf-dialog")

        # Begründung einer Markierung ist intern und lässt sich weglassen
        page.click(".rtab[data-tab=findings]")
        page.locator(".finding", has_text="Port 3306").locator("summary").click()
        page.fill("[data-note='port:3306'], [data-note*='3306']", "GEHEIMER GRUND")
        page.locator(".finding", has_text="Port 3306").locator("select").select_option("accepted")

        page.evaluate("window.addEventListener('beforeprint', () => { window.titleInPrint = document.title; })")
        before = page.title()
        create("full")
        pages = pdf(page, web.SHOTS / "20-report.pdf")
        body = text(page)
        for part in ("Muster <b>AG</b>", "Auf einen Blick", "Massnahmenplan", "Findings im Detail", "Offene Ports", "Mögliche Schwachstellen", "E-Mail, DNS und Verschlüsselung",
                     "Geprüfte Systeme", "Lecks, Blacklists und Cloud-Speicher", "Dateiliste für alle sichtbar", "keine Entwarnung", "Score der letzten Scans", "Veränderung seit", "502 Modbus/TCP", "GEHEIMER GRUND", "So ist der Report zu lesen", "im HTML-Report"):
            assert part in body, part
        assert 8 < pages < 30 and page.locator("#ec-print img").count() == 0
        assert not page.is_visible("#ec-print") and page.is_visible("#report .hero")
        assert page.evaluate("titleInPrint").startswith("Exposure-Report-example.ch-2026-12-21") and page.title() == before
        # Jeder Eintrag im Inhalt führt zu einem Kapitel, und nichts ragt über den Seitenrand
        assert page.evaluate("[...document.querySelectorAll('.px-toc a')].every(a => document.querySelector(a.getAttribute('href')))")
        page.emulate_media(media="print")
        page.set_viewport_size({"width": 665, "height": 900})                       # 176 mm Satzspiegel
        wide = page.evaluate("[...document.querySelectorAll('.px-body table, .px-body article, .px-body svg')].filter(e => e.getBoundingClientRect().right > 667).length")
        assert wide == 0 and not page.is_visible("#report")
        page.emulate_media(media="null")                                          # zurück auf Normal, «screen» gälte auch für page.pdf()
        page.set_viewport_size({"width": 1280, "height": 900})

        # Kurzfassung ohne interne Angaben
        create("short", internal=False)
        short = pdf(page, web.SHOTS / "21-kurzfassung.pdf")
        body = text(page)
        assert short < pages and "Massnahmenplan" in body
        assert not any(t in body for t in ("Findings im Detail", "GEHEIMER GRUND", "Score der letzten Scans"))
        # Direkt gedruckt (Ctrl+P) gilt wieder der Normalfall, ohne den Empfänger von vorhin
        pdf(page, tmp_path / "direct.pdf")
        assert "Muster" not in text(page) and "Findings im Detail" in text(page)
        browser.close()
    assert not errors, errors


def test_exported_report_prints_the_same_document(sample_raw, rules, tmp_path):
    path = tmp_path / "report.html"
    path.write_text(build_html(evaluate(raw_with_extras(sample_raw), rules), rules), encoding="utf-8")
    errors = []
    with web.pw.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=web.CHROME, args=["--no-sandbox"])
        page = browser.new_page()
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(path.as_uri())
        assert page.is_visible("#report .hero")
        assert pdf(page, tmp_path / "report.pdf") > 8
        assert "Findings im Detail" in text(page) and "Verlauf" not in text(page, ".px-toc") and page.locator("#ec-print img").count() == 0
        browser.close()
    assert not errors, errors


@pytest.mark.parametrize("raw", [
    {"meta": {"domain": "x.ch", "mode": "osint", "checks": {}}},
    {"meta": {"domain": "a-very-long-label-for-a-domain-name.example-organisation.ch", "mode": "browser", "checks": {"dns_mail": True}},
     "hosts": [{"name": "x.ch", "ips": []}]},
])
def test_sparse_report_has_a_pdf(raw, rules, tmp_path):
    path = tmp_path / "report.html"
    path.write_text(build_html(evaluate(raw, rules), rules), encoding="utf-8")
    errors = []
    with web.pw.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=web.CHROME, args=["--no-sandbox"])
        page = browser.new_page()
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(path.as_uri())
        assert pdf(page, tmp_path / "report.pdf") >= 2
        body = text(page)
        assert "keine Note" in body and "undefined" not in body and "null" not in body and "NaN" not in body
        browser.close()
    assert not errors, errors
