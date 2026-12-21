"""Scan-Verlauf: Vergleich zweier Scans (node) und Reiter «Verlauf» in der Weboberfläche (Chrome, gemockte APIs)."""
import copy
import json
import re
import shutil
import subprocess

import pytest

import mockdata as M
import test_web_e2e as web
from exposure_check import WEB_DIR
from test_web_e2e import site  # noqa: F401

NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node nicht installiert")
OK_SOURCES = {"crt.sh": "ok (3 Namen)", "certspotter": "ok (2 Namen)", "DNS-over-HTTPS": "ok (90 Abfragen)", "CISA KEV": "ok (Katalog 1)"}

PRELUDE = r"""
const fs = require('fs');
const dir = process.argv[process.argv.length - 1];
const engine = require(dir + '/engine.js'), history = require(dir + '/history.js');
const rules = JSON.parse(fs.readFileSync(dir + '/rules.json', 'utf8'));
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
"""


def node(script, data=None):
    proc = subprocess.run([NODE, "-e", PRELUDE + script, str(WEB_DIR)], input=json.dumps(data), capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def scan(hosts, ips, cves=None, sources=None, started="2026-12-01T10:00:00Z", notes=None):
    """hosts: {Name: ([IPs], [Quellen])}, ips: {IP: (Ports, CVEs)} oder "Fehler"."""
    recs = {ip: {"ports": [], "vulns": [], "tags": [], "source": "Fehler"} if v == "Fehler" else
            {"ports": v[0], "vulns": v[1], "tags": [], "source": "internetdb"} for ip, v in ips.items()}
    return {"meta": {"domain": "x.ch", "mode": "browser", "started": started, "checks": {"intel": True}, "sources": {**OK_SOURCES, **(sources or {})}, "notes": notes or []},
            "hosts": [{"name": n, "ips": i, "sources": s} for n, (i, s) in hosts.items()], "ips": recs, "cves": cves or {}}


def compare(before, after):
    return node(r"""
const a = engine.evaluate(input[0], rules), b = engine.evaluate(input[1], rules);
const stored = JSON.parse(JSON.stringify(history.entry(a, engine)));
process.stdout.write(JSON.stringify(history.compare(stored, b, rules, engine)));
""", [before, after])


def labels(rows):
    return [r["label"] for r in rows]


APEX = {"x.ch": (["192.0.2.1"], ["eingabe", "ct"])}
CVE = {"cvss": 9.8, "epss": 0.1, "kev": False, "ransomware": False, "summary": ""}


@needs_node
def test_same_scan_has_no_changes(sample_raw):
    d = compare(sample_raw, copy.deepcopy(sample_raw))
    assert d["total"] == 0 and d["cats"] == []
    assert all(not rows for g in d["groups"].values() for rows in g.values())


@needs_node
def test_new_gone_and_changed():
    before = scan({**APEX, "alt.x.ch": (["192.0.2.2"], ["ct"]), "vpn.x.ch": (["192.0.2.3"], ["gängig"])},
                  {"192.0.2.1": ([443, 3389], ["CVE-2020-0001", "CVE-2020-0002"]), "192.0.2.2": ([443], []), "192.0.2.3": ([443], [])},
                  {"CVE-2020-0001": CVE, "CVE-2020-0002": CVE})
    after = scan({**APEX, "neu.x.ch": (["192.0.2.4"], ["ct"]), "vpn.x.ch": (["192.0.2.1"], ["gängig"])},
                 {"192.0.2.1": ([443, 3306], ["CVE-2020-0001", "CVE-2020-0003"]), "192.0.2.4": ([502], [])},
                 {"CVE-2020-0001": {**CVE, "kev": True}, "CVE-2020-0003": CVE})
    g = compare(before, after)["groups"]
    assert [r["label"].split()[0] for r in g["ports"]["added"]] == ["502", "3306"] and [r["label"].split()[0] for r in g["ports"]["removed"]] == ["3389"]
    assert "neu.x.ch" in g["ports"]["added"][0]["detail"] and g["ports"]["added"][0]["sev"] == "critical"
    assert labels(g["hosts"]["added"]) == ["neu.x.ch"] and labels(g["hosts"]["removed"]) == ["alt.x.ch"]
    assert g["hosts"]["changed"] == [{"label": "vpn.x.ch", "detail": "192.0.2.3 → 192.0.2.1"}]
    assert labels(g["cves"]["added"]) == ["CVE-2020-0003 (CVSS 9.8)"] and labels(g["cves"]["removed"]) == ["CVE-2020-0002 (CVSS 9.8)"]
    assert "KEV" in g["cves"]["changed"][0]["detail"]
    assert any("RDP" in x for x in labels(g["findings"]["removed"])) and g["findings"]["added"]


@needs_node
def test_failed_sources_are_neither_new_nor_gone():
    """Fällt eine Quelle aus, ist nichts «weg». War sie beim früheren Scan ausgefallen, ist nichts «neu»."""
    full = scan({**APEX, "a.x.ch": (["192.0.2.2"], ["ct"])}, {"192.0.2.1": ([443, 3389], ["CVE-2020-0001"]), "192.0.2.2": ([3306], [])}, {"CVE-2020-0001": CVE})
    poor = scan(APEX, {"192.0.2.1": "Fehler"}, sources={"crt.sh": "Fehler: HTTP 502"})
    lost, first = compare(full, poor), compare(poor, full)
    assert lost["total"] == 0 and first["total"] == 0
    for key in ("ports", "hosts", "cves", "findings"):
        assert lost["groups"][key]["lost"] and first["groups"][key]["first"], key
    # wegen des Limits gekürzte Hostliste: fehlende Namen gelten nicht als weg
    cut = scan(APEX, {"192.0.2.1": ([443], [])}, notes=["5 weitere Hostnamen wurden wegen des Limits nicht geprüft."])
    assert compare(full, cut)["groups"]["hosts"]["removed"] == []


@needs_node
def test_provider_addresses_do_not_count_as_changes():
    def cdn(ip):
        s = scan({**APEX, "cdn.x.ch": ([ip], ["ct"])}, {"192.0.2.1": ([443], []), ip: ([80, 443], [])})
        s["ips"][ip]["cdn"] = True
        return s
    assert compare(cdn("198.51.100.1"), cdn("198.51.100.2"))["total"] == 0


@needs_node
def test_shared_hosting_ports_use_the_milder_severity():
    """Wie im Report: Datenbank auf Shared Hosting ist «Mittel», auf einem eigenen Server «Kritisch»."""
    panel = [21, 80, 443, 2082, 2083, 2086, 2087]
    for shared in (False, True):
        before, after = (scan(APEX, {"192.0.2.1": (p, [])}) for p in (panel, panel + [3306]))
        before["ips"]["192.0.2.1"]["shared"] = after["ips"]["192.0.2.1"]["shared"] = shared
        g = compare(before, after)["groups"]
        assert [r["sev"] for r in g["ports"]["added"]] == ["medium"] and "3306" in g["ports"]["added"][0]["label"], shared
        assert [r["sev"] for r in g["findings"]["added"]] == ["medium"], shared
        back = compare(after, before)["groups"]
        assert [r["sev"] for r in back["ports"]["removed"]] == ["medium"] and [r["sev"] for r in back["findings"]["removed"]] == ["medium"], shared
    own = compare(scan(APEX, {"192.0.2.1": ([443], [])}), scan(APEX, {"192.0.2.1": ([443, 3306], [])}))["groups"]
    assert [r["sev"] for r in own["ports"]["added"]] == ["critical"]


@needs_node
def test_old_entries_without_snapshot_and_storage_limits(sample_raw):
    out = node(r"""
const r = engine.evaluate(input, rules), e = history.entry(r, engine);
const legacy = {t: '2026-01-01T00:00:00Z', mode: e.mode, score: 50, grade: 'F', keys: e.keys};
const d = history.compare(legacy, r, rules, engine);
const hist = {};
for (let i = 10; i < 40; i++) history.add(hist, 'x.ch', {t: '2026-01-' + i, mode: i % 2 ? 'browser' : 'browser_local'});
for (let i = 100; i < 180; i++) history.add(hist, 'd' + i + '.ch', {t: '2026-02-' + i, mode: 'browser'});
// Voller Speicher: die ältesten Scans weichen, der aktuelle bleibt
const box = {v: '', setItem(k, v) { if (v.length > 300) throw new Error('quota'); this.v = v; }, getItem() { return this.v; }};
const h2 = {}, keep = {t: '2026-03-01', mode: 'browser', pad: 'x'.repeat(60)};
for (let i = 1; i < 9; i++) history.add(h2, 'a.ch', {t: '2026-02-0' + i, mode: 'browser', pad: 'x'.repeat(60)});
history.add(h2, 'b.ch', keep);
const saved = history.save(box, h2, keep), back = history.load(box);
const broken = history.load({getItem: () => '{"x.ch": [1, null, {"t": 5}], "y.ch": "z"}'});
const none = history.save({setItem() { throw new Error('gesperrt'); }}, {'a.ch': [keep]}, keep);
process.stdout.write(JSON.stringify({d, domains: Object.keys(hist).length, first: 'x.ch' in hist, saved, back, broken, none, noStore: Object.keys(history.load(null)).length,
  perMode: (() => { const h = {}; for (let i = 10; i < 60; i++) history.add(h, 'x.ch', {t: 't' + i, mode: i % 2 ? 'a' : 'b'}); return h['x.ch'].map(x => x.t); })()}));
""", sample_raw)
    assert out["d"]["groups"]["ports"] is None and out["d"]["groups"]["findings"]["added"] == [] and out["d"]["total"] == 0
    assert out["domains"] == 60 and not out["first"]
    assert len(out["perMode"]) == 24 and out["perMode"][0] == "t36" and out["perMode"][-1] == "t59"
    assert out["saved"] and out["back"]["b.ch"][0]["t"] == "2026-03-01" and 0 < len(out["back"].get("a.ch", [])) < 8
    assert out["back"]["a.ch"][-1]["t"] == "2026-02-08"
    assert out["broken"] == {} and out["none"] is False and out["noStore"] == 0


@pytest.mark.skipif(web.CHROME is None, reason="Chrome nicht installiert")
def test_history_tab(site, monkeypatch):  # noqa: F811
    web.SHOTS.mkdir(parents=True, exist_ok=True)
    errors = []
    with web.pw.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=web.CHROME, args=["--no-sandbox"])
        page = browser.new_context(viewport={"width": 1280, "height": 900}, reduced_motion="reduce").new_page()
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" and "404" not in m.text and not web.expected(m) else None)
        page.on("pageerror", lambda e: errors.append(str(e)))
        web.mock(page)
        page.goto(site)

        def run():
            page.evaluate("document.querySelector('#report').textContent = ''")
            page.fill("#domain", "example.ch")
            page.click("#scan-btn")
            page.wait_for_selector("#report .hero", timeout=40000)
            page.wait_for_function("!document.querySelector('#scan-btn').disabled")

        # Erster Scan: noch kein Vergleich, der Reiter erklärt, was kommt
        run()
        assert page.locator(".diff").count() == 0
        page.click(".rtab[data-tab=history]")
        assert "Noch kein früherer Scan" in page.inner_text("#tab-history") and page.locator("[data-compare]").count() == 0

        # Zweiter Scan: RDP zu, Redis offen, neue Subdomain, eine CVE weniger
        db = copy.deepcopy(M.INTERNETDB)
        db["203.0.113.20"]["ports"] = [443, 6379]
        db["203.0.113.10"]["vulns"] = ["CVE-2021-41773"]
        zone = {**M.ZONE, ("neu.example.ch", 1): [(1, "203.0.113.20")]}
        monkeypatch.setattr(M, "INTERNETDB", db)
        monkeypatch.setattr(M, "ZONE", zone)
        monkeypatch.setattr(M, "CRT", M.CRT + [{"name_value": "neu.example.ch", "common_name": "neu.example.ch"}])
        page.wait_for_timeout(1100)
        run()
        assert page.is_visible("#tab-overview") and "Veränderung seit" in page.inner_text(".diff")
        page.locator(".diff").scroll_into_view_if_needed()
        page.screenshot(path=str(web.SHOTS / "11-verlauf-uebersicht.png"))
        page.click("[data-goto=history]")
        assert page.is_visible("#tab-history") and page.is_hidden("#tab-overview")
        rows = [re.sub(r"\s+", " ", t) for t in page.locator("#changes tbody tr").all_inner_texts()]
        for status, needle in (("Neu", "6379"), ("Weg", "3389"), ("Neu", "neu.example.ch"), ("Weg", "CVE-2023-0001"), ("Behoben", "RDP"), ("Neu", "Redis")):
            assert any(r.startswith(status) and needle in r for r in rows), (status, needle, rows)
        assert page.locator("[data-compare]").count() == 1 and page.get_attribute("[data-compare]", "aria-pressed") == "true"
        nav = page.evaluate("(e => [e.scrollWidth, e.clientWidth])(document.querySelector('.rtabs'))")
        assert nav[0] <= nav[1], nav                     # alle Reiter passen auf dem Desktop nebeneinander
        page.screenshot(path=str(web.SHOTS / "12-verlauf-reiter.png"), full_page=True)

        # Markieren ändert die Note: der Verlauf führt sie nach, der gewählte Reiter bleibt stehen
        before = page.evaluate("JSON.parse(localStorage['ec-history-v1'])['example.ch'].map(e => e.score)")
        page.click(".rtab[data-tab=findings]")
        page.evaluate("document.querySelectorAll('.finding').forEach(d => d.open = true)")
        page.select_option("select[data-triage='port_6379']", "false_positive")
        page.wait_for_selector("details.finding.triaged:has-text('Redis')")
        after = page.evaluate("JSON.parse(localStorage['ec-history-v1'])['example.ch'].map(e => e.score)")
        assert page.is_visible("#tab-findings") and len(after) == 2 and after[0] == before[0] and after[1] >= before[1]

        # Dritter Scan nach dem Neuladen: Verlauf ist noch da, ein älterer Scan lässt sich zum Vergleich wählen
        page.reload()
        page.wait_for_timeout(1100)
        run()
        page.click(".rtab[data-tab=history]")
        assert "Keine Änderungen" in page.inner_text("#changes") and page.locator("[data-compare]").count() == 2
        page.locator("[data-compare]").last.click()
        assert "3389" in page.inner_text("#changes") and page.is_visible("#tab-history")
        assert page.locator("[data-compare]").last.get_attribute("aria-pressed") == "true"

        page.set_viewport_size({"width": 390, "height": 844})
        page.evaluate("document.querySelector('.rtabs').scrollIntoView()")
        page.screenshot(path=str(web.SHOTS / "13-verlauf-mobil.png"))
        assert page.evaluate("document.documentElement.scrollWidth") <= 390
        page.set_viewport_size({"width": 1280, "height": 900})

        page.evaluate("document.querySelector('details.more').open = true")
        page.click("#clear-history"); page.click("#clear-history")
        assert page.evaluate("localStorage.getItem('ec-history-v1')") is None and page.locator("#changes").count() == 0
        browser.close()
    assert not errors, errors
