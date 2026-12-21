"""Shared Hosting von Anfang bis Ende: Website in Chrome und aktiver Modus der Kommandozeile (gemockte APIs)."""
import copy

import pytest

import mockdata as M
import test_web_e2e as web
from test_evaluate import CPANEL
from test_web_e2e import site  # noqa: F401


def one_server(ports):
    """Zone, in der other.ch auf einem einzigen Server mit diesen Ports liegt."""
    db = copy.deepcopy(M.INTERNETDB)
    db["203.0.113.99"]["ports"] = ports
    return db


@pytest.mark.skipif(web.CHROME is None, reason="Chrome nicht installiert")
def test_web_rates_cpanel_server_milder(site, monkeypatch):  # noqa: F811
    web.SHOTS.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(M, "INTERNETDB", one_server(CPANEL))
    errors = []
    with web.pw.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=web.CHROME, args=["--no-sandbox"])
        page = browser.new_context(viewport={"width": 1280, "height": 900}, reduced_motion="reduce").new_page()
        page.on("pageerror", lambda e: errors.append(str(e)))
        web.mock(page)
        page.goto(site)

        def run(extra=""):
            page.evaluate("document.querySelector('#report').textContent = ''")
            page.evaluate("v => { document.querySelector('#extra').value = v; }", extra)
            page.fill("#domain", "other.ch")
            page.click("#scan-btn")
            page.wait_for_selector("#report .hero", timeout=40000)
            page.wait_for_function("!document.querySelector('#scan-btn').disabled")
            page.click(".rtab[data-tab=findings]")
            web.open_all(page)
            page.evaluate("document.querySelectorAll('.finding').forEach(d => d.open = true)")
            return page.locator(".finding", has_text="Port 3306")

        finding = run()
        text = finding.inner_text()
        assert "mittel" in text.lower() and "Remote MySQL" in text and "vermutlich Shared Hosting (cPanel)" in text and "90 Tage" in text
        finding.scroll_into_view_if_needed()
        finding.screenshot(path=str(web.SHOTS / "14-shared-hosting.png"))
        # Alle offenen Ports mit Erklärung und Einschätzung, auch unbewertete und unbekannte
        page.click(".rtab[data-tab=ports]")
        rows = {int(r.locator("td").first.inner_text()): " ".join(r.inner_text().split()) for r in page.locator("#ports tbody tr").all()}
        assert sorted(rows) == CPANEL and "Offene Ports (19)" in page.inner_text("#ports h2")
        for port, needles in ((3306, ("MySQL", "Datenbank", "Mittel", "Hoster")), (443, ("HTTPS", "Nein")), (2096, ("Webmail", "Nein")), (52230, ("Unbekannter Dienst", "Unklar"))):
            assert all(n in rows[port] for n in needles), rows[port]
        page.locator("#ports").screenshot(path=str(web.SHOTS / "15-ports.png"))
        page.set_viewport_size({"width": 390, "height": 844})
        page.locator("#ports").screenshot(path=str(web.SHOTS / "16-ports-mobil.png"))
        assert page.evaluate("document.documentElement.scrollWidth") <= 390
        page.set_viewport_size({"width": 1280, "height": 900})
        page.click(".rtab[data-tab=inventory]")
        assert "vermutlich Shared Hosting (cPanel)" in page.inner_text("#assets")
        assert "p-medium" in page.locator("#assets .port", has_text="3306").get_attribute("class")
        assert page.inner_text("#ip-count") == "0"          # fremder Server: nicht im Befehl für die Portprüfung

        # Als eigener Server eingetragen: zählt voll
        assert "Remote MySQL" not in run("203.0.113.99").inner_text()
        page.click(".rtab[data-tab=inventory]")
        assert "Ja, kritisch" in page.locator("#ports tr", has_text="3306").text_content()
        assert "p-critical" in page.locator("#assets .port", has_text="3306").get_attribute("class")
        assert page.inner_text("#ip-count") == "1"
        browser.close()
    assert not errors, errors


def test_active_scan_refuses_shared_hosting(rules, monkeypatch, tmp_path):
    from exposure_check import scanner
    monkeypatch.setattr(M, "INTERNETDB", one_server(CPANEL))
    monkeypatch.setattr(scanner, "DNS", M.ZoneDNS)
    monkeypatch.setattr(scanner, "_session", lambda: M.MockSession())
    monkeypatch.setattr(scanner, "load_collector", lambda: type("C", (), {"collect": staticmethod(
        lambda d, h, log=None, **kw: {"tls": {}, "web": {}, "trust_store": True, "mta_sts_mode": None})})())
    monkeypatch.setattr(scanner, "run_nmap", lambda nets, top_ports=1000: "<nmaprun></nmaprun>")
    scope = tmp_path / "scope.txt"
    scope.write_text("203.0.113.99\n")

    def scan(**kw):
        return scanner.run_scan("other.ch", rules, mode="active", scope_file=str(scope), auth_ref="T-1", lookalikes=False, log=lambda m: None, **kw)
    with pytest.raises(SystemExit) as exc:
        scan()
    assert "Shared Hosting" in str(exc.value) and "--extra-ips" in str(exc.value)
    r = scan(extra_ips=["203.0.113.99"])                    # ausdrücklich als eigener Server angegeben
    assert next(f for f in r["findings"] if f["id"] == "port_3306")["severity"] == "critical"
