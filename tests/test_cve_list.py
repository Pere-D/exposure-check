"""Reiter «Schwachstellen»: Angaben aus dem CVE-Eintrag (Web und Kommandozeile gleich) und Einschätzung je CVE."""
import json
import shutil
import subprocess

import pytest

import test_web_e2e as web
from exposure_check import WEB_DIR
from exposure_check.evaluate import evaluate
from exposure_check.intel import details_from_record
from exposure_check.report import build_html

NODE = shutil.which("node")
EL8 = "Red Hat Enterprise Linux 8"


def rpm(version, product=EL8, status="unaffected"):
    return {"product": product, "versions": [{"version": version, "versionType": "rpm", "status": status}]}


RECORDS = [
    {"containers": {"cna": {"tags": ["disputed"]}, "adp": [{"problemTypes": [{"descriptions": [{"cweId": "CWE-78"}, {"cweId": "CWE-20"}]}]}]}},
    {"containers": {"cna": {"affected": [rpm("0:8.0p1-26.el8_10"), rpm("0:8.0p1-26.el8_10"), rpm("1:8.7p1-45.el9", "Red Hat Enterprise Linux 9"),
                                         rpm("0:8.0p1-1.el8", EL8 + ".6 Extended Update Support"), rpm("0:1", status="affected"), {"product": None}]}}},
    {"containers": {"cna": {"problemTypes": [{"descriptions": [{"description": "n/a"}, {"cweId": "x<b>"}]}], "affected": [{"product": "n/a", "versions": [{"version": "n/a"}]}]}}},
    {}, {"containers": {"cna": {"tags": None, "affected": None}, "adp": None}},
    {"cveMetadata": {"datePublished": "2024-06-09T19:42:36Z"}, "containers": {"cna": {
        "metrics": [{"cvssV3_1": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}],
        "affected": [{"vendor": "PHP Group", "product": "PHP", "versions": [{"version": "8.1.*", "lessThan": "8.1.29", "status": "affected"},
                      {"version": "7", "status": "unaffected"}, {"version": "abc", "versionType": "git", "status": "affected"}]},
                     {"vendor": "x", "product": "Anderes", "versions": [{"version": "1", "status": "affected"}]}]}}},
    {"cveMetadata": {"datePublished": "bald"}, "containers": {"cna": {"affected": [{"vendor": "n/a", "product": "n/a"}],
        "metrics": [{"cvssV3_1": {"baseScore": 7.5, "vectorString": "<b>"}}]}, "adp": [
        {"providerMetadata": {"shortName": "CVE"}, "affected": [{"product": "falsch"}]},
        {"providerMetadata": {"shortName": "CISA-ADP"}, "affected": [{"packageName": "openssh", "vendor": "unknown", "versions": [
            {"version": "0", "lessThanOrEqual": "9.9p1", "status": "affected"}]}]}]}},
]


@pytest.mark.skipif(NODE is None, reason="node nicht installiert")
def test_record_details_match():
    script = "global.window = global; const c = require(process.argv[process.argv.length - 1] + '/collect.js');" \
             "const m = c._internal;" \
             "process.stdout.write(JSON.stringify(JSON.parse(require('fs').readFileSync(0, 'utf8')).map(m.detailsFromRecord)));"
    js = json.loads(subprocess.run([NODE, "-e", script, str(WEB_DIR)], input=json.dumps(RECORDS), capture_output=True, text=True, check=True).stdout)
    py = [details_from_record(r) for r in RECORDS]
    assert js == py
    none = {"vector": "", "published": "", "vendor": "", "product": "", "affected": []}
    assert py[0] == {"cwe": "CWE-78", "disputed": True, "fixed": [], **none}
    assert py[1]["fixed"] == [EL8 + ": 8.0p1-26.el8_10", "Red Hat Enterprise Linux 9: 8.7p1-45.el9"]
    assert py[2] == py[3] == py[4] == {"cwe": "", "disputed": False, "fixed": [], **none}
    assert py[5] == {"cwe": "", "disputed": False, "fixed": [], "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "published": "2024-06-09",
                     "vendor": "PHP Group", "product": "PHP", "affected": [{"from": "8.1.*", "to": "8.1.29", "incl": False}]}
    assert py[6] == {"cwe": "", "disputed": False, "fixed": [], **none, "product": "openssh", "affected": [{"from": "0", "to": "9.9p1", "incl": True}]}


def cve(summary, cvss=None, epss=None, **kw):
    return {"cvss": cvss, "epss": epss, "kev": False, "ransomware": False, "summary": summary, "cwe": "", "disputed": False, "fixed": [], **kw}


CVES = {
    "CVE-2024-0001": cve("sshd in OpenSSH allows remote code execution.", 5.0, 0.2, kev=True, ransomware=True),
    "CVE-2024-0002": cve("sshd in OpenSSH before 9.9 has a flaw.", 9.8, 0.01, cwe="CWE-287"),
    "CVE-2024-0003": cve("sshd in OpenSSH <img src=x onerror=alert(1)> denial of service.", 7.5, 0.004),
    "CVE-2024-0004": cve("sshd in OpenSSH mishandles something.", 5.3, 0.001),
    "CVE-2024-0005": cve("sshd in OpenSSH has a race condition.", 8.1, 0.5, fixed=[EL8 + ": 8.0p1-26.el8_10"]),
    "CVE-2024-0006": cve("In ssh in OpenSSH before 9.6, OS command injection might occur.", 6.5, 0.2),
    "CVE-2024-0007": cve("OpenSSH allows user enumeration.", 9.9, 0.9, disputed=True),
    "CVE-2024-0008": cve("sshd in OpenSSH: gilt nur für andere Version.", 7.0, 0.001, fixed=[EL8 + ": 8.0.1-1.el8"]),
}
LABELS = {"0001": "Dringend", "0002": "Zuerst prüfen", "0003": "Prüfen", "0004": "Gering", "0005": "Vermutlich behoben", "0006": "Kaum relevant",
          "0007": "Umstritten", "0008": "Prüfen", "0009": "Ohne Bewertung"}


@pytest.mark.skipif(web.CHROME is None, reason="Chrome nicht installiert")
def test_cve_tab(rules, tmp_path):
    web.SHOTS.mkdir(parents=True, exist_ok=True)
    extra = [f"CVE-2010-{i}" for i in range(1000, 1006)]                 # ältere CVEs ohne Angaben: hinter «weitere anzeigen»
    ids = list(CVES) + ["CVE-2024-0009"] + extra
    raw = {"meta": {"domain": "x.ch", "mode": "osint", "checks": {"intel": True}}, "cves": dict(CVES), "hosts": [{"name": "x.ch", "ips": ["192.0.2.1"]}],
           "ips": {"192.0.2.1": {"ports": [22], "vulns": ids, "tags": [], "source": "internetdb", "cpes": ["cpe:/a:openbsd:openssh", "cpe:/a:openbsd:openssh:8.0"]},
                   "192.0.2.2": {"ports": [443], "vulns": ["CVE-2024-0001"], "tags": ["cdn"], "cdn": True, "source": "internetdb", "cpes": []}}}
    path = tmp_path / "report.html"
    path.write_text(build_html(evaluate(raw, rules), rules), encoding="utf-8")
    errors = []
    with web.pw.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=web.CHROME, args=["--no-sandbox"])
        page = browser.new_page(viewport={"width": 1280, "height": 1700})
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(path.as_uri())
        page.click(".rtab[data-tab=cves]")
        rows = [r.text_content() for r in page.locator("#cves tbody tr").all()]
        assert len(rows) == len(ids) and page.locator("#cves .srv").count() == 1       # CDN-Adressen fehlen
        for key, label in LABELS.items():
            assert label in next(r for r in rows if f"CVE-2024-{key}" in r), key
        assert "CVE-2024-0001" in rows[0] and "Fremder Code ausführbar" in rows[0] and "Ransomware" in rows[0]
        assert "Anmeldung umgehbar" in rows[1] and "OpenSSH 8.0" in rows[1]
        assert "Red Hat Enterprise Linux 8 und verwandten" in page.inner_text("#cves .reco") and page.locator("#cves img").count() == 0
        assert not page.is_visible("#cves .more-rows table")
        page.click("#cves .more-rows summary")
        assert page.is_visible("#cves .more-rows table")
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth") <= 390
        browser.close()
    assert not errors, errors


def test_cve_help_is_complete(rules):
    h = rules["cve_help"]
    assert set(h["levels"]) == {"kev", "first", "check", "low", "fixed", "client", "disputed", "unknown"}
    assert {b[0] for b in h["backports"]} <= {s[1] for s in h["software"]}
