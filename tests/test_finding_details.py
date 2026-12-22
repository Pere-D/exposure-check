"""Findings im Detail: Erklärung für jedes Finding und Karte je Schwachstelle (Produkt, CVSS, Angriff, Lösung) in Report und PDF."""
import json
import re

import pytest

import test_web_e2e as web
from exposure_check.evaluate import evaluate
from exposure_check.report import build_html

VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"


def cve(**kw):
    return {"cvss": None, "epss": None, "kev": False, "ransomware": False, "summary": "", "cwe": "", "disputed": False, "fixed": [], **kw}


CVES = {
    "CVE-2024-4577": cve(cvss=9.8, epss=0.94, kev=True, ransomware=True, kev_added="2024-06-12", vendor="PHP Group", product="PHP", vector=VECTOR,
                         summary="PHP allows remote code execution.", affected=[{"from": "8.1.*", "to": "8.1.29", "incl": False}, {"from": "8.2.*", "to": "8.2.20", "incl": False}]),
    "CVE-2021-40438": cve(cvss=9.0, epss=0.9, kev=True, kev_added="2021-12-01", vendor="Apache", product="Apache HTTP Server", vector="CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:P/VC:L/VI:N/VA:H",
                          affected=[{"from": "Apache HTTP Server 2.4", "to": "2.4.48", "incl": True}]),
    "CVE-2023-0001": cve(cvss=7.5, kev=True, product="<img src=x onerror=alert(1)>", vendor="<b>Böse</b>"),
    "CVE-2010-0001": cve(kev=True),                                      # wie in alten gespeicherten Reports: keine neuen Felder
}


def raw():
    def ip(cpes, vulns):
        return {"ports": [23, 443], "vulns": vulns, "tags": [], "source": "internetdb", "cpes": cpes}
    return {"meta": {"domain": "x.ch", "mode": "osint", "checks": {"intel": True}}, "cves": json.loads(json.dumps(CVES)),
            "hosts": [{"name": "www.x.ch", "ips": ["192.0.2.1"]}, {"name": "alt.x.ch", "ips": ["192.0.2.2"]}],
            "ips": {"192.0.2.1": ip(["cpe:/a:php:php:8.1.12", "cpe:/a:apache:http_server:2.4.49"], list(CVES)),
                    "192.0.2.2": ip(["cpe:/a:apache:http_server:2.4.38"], ["CVE-2021-40438"])}}


def test_every_finding_is_explained(rules):
    texts = rules["finding_help"]
    groups = {"port:" + p["group"] for p in rules["ports"].values()} | {"hosting:" + g for g in rules["hosting"]["texts"]}
    missing = [f for f in rules["findings"] if f not in texts] + [g for g in groups if g not in texts]
    assert not missing, missing
    for key, h in texts.items():
        assert h["risk"] and h["steps"] and h["check"], key
        flat = json.dumps(h, ensure_ascii=False)
        assert set(re.findall(r"\{(\w+)\}", flat)) <= {"domain", "asset", "port"}, key
        assert "\u2013" not in flat and "\u2014" not in flat and flat.count("`") % 2 == 0, key


def test_findings_name_their_cves(rules):
    kev = next(f for f in evaluate(raw(), rules)["findings"] if f["id"] == "vuln_kev")
    assert {a["asset"]: sorted(a["cves"]) for a in kev["assets"]} == {"192.0.2.1": sorted(CVES), "192.0.2.2": ["CVE-2021-40438"]}


@pytest.mark.skipif(web.CHROME is None, reason="Chrome nicht installiert")
@pytest.mark.parametrize("saved_before", [False, True])
def test_vulnerability_cards(rules, tmp_path, saved_before):
    result = evaluate(raw(), rules)
    if saved_before:                                                     # gespeicherter Report ohne CVE-Liste am Asset
        for f in result["findings"]:
            for a in f["assets"]:
                a.pop("cves", None)
    path = tmp_path / "report.html"
    path.write_text(build_html(result, rules), encoding="utf-8")
    errors = []
    with web.pw.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=web.CHROME, args=["--no-sandbox"])
        page = browser.new_page(viewport={"width": 1280, "height": 1000})
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(path.as_uri())
        page.click(".rtab[data-tab=findings]")
        page.evaluate("document.querySelectorAll('.finding').forEach(d => d.open = true)")
        cards = {c.locator("header .mono").inner_text(): c.inner_text() for c in page.locator("#findings .cc").all()}
        assert list(cards) == ["CVE-2024-4577", "CVE-2021-40438", "CVE-2023-0001", "CVE-2010-0001"]     # eine Karte je CVE, auch bei zwei Servern
        php, apache, evil, bare = cards.values()
        for t in ("9.8", "CVSS kritisch", "PHP von PHP Group", "PHP 8.1.12", "www.x.ch", "ohne Anmeldung", "Daten lesen, Daten oder Programme verändern",
                  "seit 12.06.2024", "Ransomware", "94 %", "8.1 bis vor 8.1.29", "Behoben ab Version 8.1.29"):
            assert t in php, t
        assert "Apache 2.4.49 liegt ausserhalb" in apache and "Apache 2.4.38 ist betroffen" in apache and "2.4 bis und mit 2.4.48" in apache
        assert "mit einem normalen Benutzerkonto" in apache and "Daten lesen (begrenzt), Dienst lahmlegen" in apache and "Ransomware" not in apache
        assert "<img src=x" in evil and page.locator("#findings img").count() == 0
        assert "ohne Wert" in bare and "Im CVE-Verzeichnis nicht genannt" in bare
        telnet = page.locator(".finding", has_text="Telnet").inner_text()
        assert "Was kann passieren?" in telnet and "Port 23 an der Firewall" in telnet and "nmap -Pn -p 23 192.0.2.1" in telnet
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth") <= 390
        page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
        printed = page.locator("#ec-print").text_content()
        assert "CVSS kritisch" in printed and "Behoben ab Version 8.1.29" in printed and "Port 23 an der Firewall" in printed
        browser.close()
    assert not errors, errors
