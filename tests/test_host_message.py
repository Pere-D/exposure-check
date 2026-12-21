"""Nachricht an den Hoster: welche Fragen je Server entstehen, was wegbleibt, und das Kopieren."""
import re

import pytest

import test_web_e2e as web
from exposure_check.evaluate import evaluate
from exposure_check.report import build_html
from test_cve_list import CVES
from test_evaluate import CPANEL

HOSTED, OWN, CDN, SAAS, CLEAN = "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"


def ip(ports, **kw):
    return {"ports": ports, "vulns": [], "tags": [], "cpes": [], "hostnames": [], "source": "internetdb", **kw}


def raw():
    return {"meta": {"domain": "x.ch", "mode": "osint", "checks": {"intel": True}, "finished": "2026-12-21T12:00:00Z"}, "cves": dict(CVES),
            "hosts": [{"name": "x.ch", "ips": [HOSTED]}, {"name": "vpn.x.ch", "ips": [OWN]}, {"name": "cdn.x.ch", "ips": [CDN]},
                      {"name": "mail.x.ch", "ips": [SAAS], "provider": "Microsoft 365"}, {"name": "ok.x.ch", "ips": [CLEAN]}],
            "ips": {HOSTED: ip(CPANEL, shared=True, blocklisted=True, vulns=list(CVES), cpes=["cpe:/a:openbsd:openssh:8.0"]),
                    OWN: ip([110, 443, 3389, 5900], vulns=["CVE-2024-0007"]),
                    CDN: ip([3306], cdn=True, vulns=["CVE-2024-0001"]), SAAS: ip([3389]), CLEAN: ip([80, 443])}}


@pytest.mark.skipif(web.CHROME is None, reason="Chrome nicht installiert")
def test_messages(rules, tmp_path):
    web.SHOTS.mkdir(parents=True, exist_ok=True)
    data = evaluate(raw(), rules)
    path = tmp_path / "report.html"
    path.write_text(build_html(data, rules), encoding="utf-8")
    errors = []
    with web.pw.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=web.CHROME, args=["--no-sandbox"])
        page = browser.new_page(viewport={"width": 1280, "height": 1000})
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(path.as_uri())

        def letters():
            return {d.get_attribute("data-letter"): d.locator("textarea").input_value() for d in page.locator("[data-letter]").all()}
        texts = letters()
        assert set(texts) == {HOSTED, OWN}                  # CDN, SaaS-Anbieter und unauffällige Server brauchen keine Nachricht

        hosted = texts[HOSTED]
        assert hosted.startswith(f"Betreff: Fragen zur Sicherheit von x.ch (Server {HOSTED})") and "vom 21.12.2026 hat" in hosted
        questions = re.findall(r"^\d+\. .*$", hosted, re.M)
        assert [q.split(".")[0] for q in questions] == [str(i + 1) for i in range(len(questions))]
        assert "Bedrohungsliste" in questions[0] and "Port 3306 (MySQL/MariaDB)" in questions[1] and "Port 21 (FTP)" in questions[2]
        assert "Port 52230" in questions[3] and "2083" not in hosted and "Port 110" not in hosted      # Angebot des Hostings
        assert "OpenSSH 8.0" in questions[4] and "CVE-2024-0001 (wird bereits für Angriffe genutzt), CVE-2024-0002" in questions[4]
        for cve in ("0004", "0005", "0006", "0007"):        # gering, behoben, nur Client, umstritten
            assert f"CVE-2024-{cve}" not in hosted

        own = texts[OWN]
        assert "Port 3389 (RDP), Port 5900 (VNC)" in own and "Port 110 (POP3)." in own and "443" not in own and "CVE" not in own
        for text in texts.values():
            assert "{" not in text and "undefined" not in text and "–" not in text and "—" not in text

        # Abkürzung von der Übersicht und vom Server zur passenden Nachricht
        assert page.is_visible("#tab-overview [data-message]")
        page.click(".rtab[data-tab=ports]")
        page.click(f"#ports [data-message='{OWN}']")
        page.wait_for_function("ip => { const r = document.querySelector(`[data-letter='${ip}'] textarea`).getBoundingClientRect(); return r.top >= 0 && r.top < innerHeight; }", arg=OWN)
        page.locator("#message").screenshot(path=str(web.SHOTS / "17-nachricht.png"))

        # Kopiert wird der angepasste Text, auch ohne Zugriff auf die Zwischenablage-Schnittstelle
        box = page.locator(f"[data-letter='{OWN}']")
        box.locator("textarea").fill("Hallo, angepasst")
        page.evaluate("Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: t => { window.copied = t; return Promise.resolve(); } } })")
        box.locator("[data-copy-letter]").click()
        page.wait_for_function("window.copied === 'Hallo, angepasst'")
        page.evaluate("""() => { window.copied = ''; document.addEventListener('copy', () => { window.copied = document.activeElement.value; });
            Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: () => Promise.reject() } }); }""")
        box.locator("[data-copy-letter]").click()
        page.wait_for_function("window.copied === 'Hallo, angepasst'")

        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth") <= 390
        page.emulate_media(media="print")
        assert not page.is_visible("#message")
        browser.close()
    assert not errors, errors


@pytest.mark.skipif(web.CHROME is None, reason="Chrome nicht installiert")
def test_accepted_findings_are_not_asked(rules, tmp_path):
    data = evaluate(raw(), rules)
    for f in data["findings"]:
        if f["id"] in ("port_3389", "port_5900", "port_110"):
            f["triage"] = "accepted"
    path = tmp_path / "report.html"
    path.write_text(build_html(data, rules), encoding="utf-8")
    with web.pw.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=web.CHROME, args=["--no-sandbox"])
        page = browser.new_page()
        page.goto(path.as_uri())
        assert [d.get_attribute("data-letter") for d in page.locator("[data-letter]").all()] == [HOSTED]
        browser.close()


def test_rules_point_to_existing_ids(rules):
    t = rules["host_message"]
    for pattern, _ in t["alarms"] + t["findings"]:
        assert any(re.search(pattern, f) for f in rules["findings"]), pattern
    groups = {p["group"] for p in rules["ports"].values()} | set(rules["ports"]) | {"unknown"}
    for pattern, _ in t["ports"]:
        assert any(re.search(pattern, g) for g in groups), pattern
    assert t["ports"][-1][0] == "" and set(t["hosting_skip"]) <= groups
