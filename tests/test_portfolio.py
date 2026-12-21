"""Firmen nebeneinander vergleichen: Auswertung (node) und Anzeige in der Weboberfläche (Chrome, gemockte APIs)."""
import copy
import json

import pytest

import test_web_e2e as web
from test_history import APEX, CVE, needs_node, node, scan
from test_web_e2e import site  # noqa: F401

SETUP = r"""
const portfolio = require(dir + '/portfolio.js');
function saved(raw) { return JSON.parse(JSON.stringify(history.entry(engine.evaluate(raw, rules), engine))); }
"""


@needs_node
def test_rows_take_the_latest_and_most_complete_scan(sample_raw):
    local = copy.deepcopy(sample_raw)
    local["meta"]["mode"] = "browser_local"
    passive = copy.deepcopy(sample_raw)
    passive["meta"]["mode"] = "browser"
    passive["tls"], passive["web"] = {}, {}
    old = copy.deepcopy(passive)
    old["meta"]["started"] = "2020-01-01T00:00:00Z"
    out = node(SETUP + r"""
const [local, passive, old] = input.map(saved), clean = Object.assign({}, passive, {keys: {}, score: 99, grade: 'A'});
const hist = {'a.ch': [old, local, passive], 'b.ch': [clean], 'kaputt.ch': [{t: '2026-01-01', mode: 'browser', keys: 5, snap: {hosts: {}, ips: {}, cats: 7}}]};
const session = {'a.ch': old, 'neu.ch': passive};
process.stdout.write(JSON.stringify(portfolio.rows(hist, session, rules)));
""", [local, passive, old])
    by = {r["domain"]: r for r in out}
    assert by["a.ch"]["mode"] == "browser_local" and not by["a.ch"]["live"] and by["neu.ch"]["live"]
    assert by["a.ch"]["cats"]["tls"] is not None and by["neu.ch"]["cats"]["tls"] is None and by["neu.ch"]["partial"]
    names = [r["domain"] for r in out]
    assert names.index("a.ch") < names.index("b.ch") and names[-1] == "kaputt.ch"        # schlechteste zuerst, ohne Note zuletzt


@needs_node
def test_counts_match_the_report_and_skip_marked_findings(sample_raw):
    out = node(SETUP + r"""
const r = engine.evaluate(input, rules), id = r.findings.filter(f => f.severity !== 'info')[0].id;
r.triage = {[id]: {status: 'accepted'}};
const e = history.entry(engine.evaluate(r, rules), engine), row = portfolio.rows({'x.ch': [e]}, {}, rules)[0];
process.stdout.write(JSON.stringify({score: r.score.counts, row: row.counts, marked: row.findings[id].marked, cell: portfolio.matrix([row], rules).filter(x => x.id === id)[0].cells[0].state}));
""", sample_raw)
    assert out["marked"] and out["cell"] == "marked"
    assert {k: v for k, v in out["row"].items() if k != "info"} == {k: v for k, v in out["score"].items() if k != "info"}


@needs_node
def test_unchecked_is_never_shown_as_not_found():
    rdp = scan(APEX, {"192.0.2.1": ([443, 3389], ["CVE-2020-0001"])}, {"CVE-2020-0001": {**CVE, "kev": True}})
    fine = scan(APEX, {"192.0.2.1": ([443], [])})
    failed = scan(APEX, {"192.0.2.1": "Fehler"})
    out = node(SETUP + r"""
const [rdp, fine, failed] = input.map(saved);
const legacy = {t: '2026-01-01', mode: 'browser', score: 50, grade: 'F', keys: {'dmarc_missing|l.ch': 'Kein DMARC-Record (l.ch)'}};
const deep = Object.assign({}, fine, {mode: 'browser_deep', keys: {'smtp_no_starttls|mx.d.ch': 'Kein STARTTLS (mx.d.ch)', 'zone_transfer|ns.d.ch': 'AXFR (ns.d.ch)'}});
const list = ['rdp', 'fine', 'failed', 'legacy', 'deep'].map((d, i) => portfolio.rows({[d]: [[rdp, fine, failed, legacy, deep][i]]}, {}, rules)[0]);
const m = {};
portfolio.matrix(list, rules).forEach(x => { m[x.id] = x.cells.map(c => c.state); });
process.stdout.write(JSON.stringify({m, title: portfolio.matrix(list, rules)[0].title, ports: list.map(r => r.ports && r.ports.map(p => p.port)), cves: list.map(r => r.cves)}));
""", [rdp, fine, failed])
    assert out["m"]["port_3389"] == ["hit", "none", "na", "na", "none"]
    assert out["m"]["vuln_kev"][:4] == ["hit", "none", "na", "na"]
    assert out["m"]["smtp_no_starttls"] == ["na", "na", "na", "na", "hit"] and out["m"]["zone_transfer"][:4] == ["na"] * 4
    assert out["m"]["dmarc_missing"][3] == "hit"
    assert out["ports"][:4] == [[3389, 443], [443], None, None] and out["cves"][0]["kev"] == 1 and out["cves"][2] is None


@needs_node
def test_extra_sources_are_only_compared_when_they_answered():
    out = node(SETUP + r"""
const hit = saved(input), id = 'domain_blocklisted', copy = src => Object.assign({}, hit, {keys: {}, snap: Object.assign({}, hit.snap, {src})});
hit.keys = {[id + '|a.ch']: 'Domain auf Liste (a.ch)'};
const list = [hit, copy({dom: 'ok'}), copy({dom: ''}), copy(undefined)].map((e, i) => portfolio.rows({['d' + i]: [e]}, {}, rules)[0]);
process.stdout.write(JSON.stringify(portfolio.matrix(list, rules)[0].cells.map(c => c.state)));
""", scan(APEX, {"192.0.2.1": ([443], [])}))
    assert out == ["hit", "none", "na", "na"]          # Quelle ausgefallen oder Scan älter als die Quelle: nicht geprüft


@pytest.mark.skipif(web.CHROME is None, reason="Chrome nicht installiert")
def test_compare_in_browser(site, tmp_path):  # noqa: F811
    web.SHOTS.mkdir(parents=True, exist_ok=True)
    errors = []
    with web.pw.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=web.CHROME, args=["--no-sandbox"])
        page = browser.new_context(viewport={"width": 1280, "height": 900}, reduced_motion="reduce", accept_downloads=True).new_page()
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" and "404" not in m.text and not web.expected(m) else None)
        page.on("pageerror", lambda e: errors.append(str(e)))
        web.mock(page)
        page.goto(site)
        assert page.is_hidden("#portfolio")

        def run(text):
            page.fill("#domain", text)
            page.click("#scan-btn")
            page.wait_for_selector("#scan-btn:disabled")
            page.wait_for_selector("#scan-btn:not(:disabled)", timeout=60000)

        # Zwei Firmen in einem Lauf: Liste und Gegenüberstellung stehen offen da
        run("example.ch, other.ch")
        assert page.locator("#portfolio-side thead th").all_inner_texts()[1:] == ["example.ch", "other.ch"]
        rdp = page.locator("#portfolio-matrix tbody tr", has_text="RDP").first
        assert "Kritisch" in rdp.inner_text() and "nicht gefunden" in rdp.inner_text()
        assert "nicht geprüft" in page.locator("#portfolio-side tr", has_text="TLS").first.inner_text()
        page.locator("#portfolio").screenshot(path=str(web.SHOTS / "14-firmen.png"))

        # Nach dem Neuladen sind alle gespeicherten Firmen da, auch präparierte Einträge werden nur als Text gezeigt
        page.evaluate("""() => {
          const h = JSON.parse(localStorage['ec-history-v1']), e = h['other.ch'][0];
          for (const d of ['a.ch', 'b.ch', 'c.ch', 'd.ch']) h[d] = [e];
          h['<img src=x onerror=alert(1)>'] = [Object.assign({}, e, {grade: '<b>A</b>', keys: {'x|y': '<img src=x> (y)'}})];
          localStorage['ec-history-v1'] = JSON.stringify(h);
        }""")
        page.reload()
        page.wait_for_selector("#portfolio summary")
        assert page.is_hidden("#portfolio-body")                     # Startseite bleibt ruhig, die Liste ist eingeklappt
        page.click("#portfolio summary")
        assert page.locator("#portfolio-body tr").count() == 7 and page.locator("#portfolio :not(.fav) > img").count() == 0
        assert page.locator("#portfolio-side thead th").count() == 4 and page.locator("[data-open]").count() == 0
        page.screenshot(path=str(web.SHOTS / "15-firmen-start.png"), full_page=True)

        # Höchstens fünf ankreuzen, unter zwei kommt ein Hinweis
        for d in ("a.ch", "b.ch", "c.ch", "d.ch"):
            page.set_checked(f"[data-pick='{d}']", True) if page.is_enabled(f"[data-pick='{d}']") else None
        assert page.locator("[data-pick]:checked").count() == 5 and page.locator("[data-pick]:disabled").count() == 2
        assert page.locator("#portfolio-side thead th").count() == 6
        page.locator("#portfolio").screenshot(path=str(web.SHOTS / "17-firmen-fuenf.png"))
        while page.locator("[data-pick]:checked").count() > 1:
            page.locator("[data-pick]:checked").first.uncheck()
        assert "Mindestens zwei" in page.inner_text("#portfolio-compare") and page.locator("[data-pick]:disabled").count() == 0
        page.locator("[data-pick]:checked").first.uncheck()

        # Nur Unterschiede: gleiche Zeilen fallen weg
        page.check("[data-pick='a.ch']"); page.check("[data-pick='b.ch']")
        page.click("[data-diff]")
        assert "Keine Unterschiede" in page.inner_text("#portfolio-compare")
        page.check("[data-pick='example.ch']")
        assert page.locator("#portfolio-matrix tbody tr").count() > 0
        page.set_viewport_size({"width": 390, "height": 844})
        page.locator("#portfolio-compare").scroll_into_view_if_needed()
        page.screenshot(path=str(web.SHOTS / "16-firmen-mobil.png"))
        assert page.evaluate("document.documentElement.scrollWidth") <= 390
        page.set_viewport_size({"width": 1280, "height": 900})

        # Entfernen braucht zwei Klicks und löscht nur diese Firma
        page.click("[data-remove='b.ch']"); page.click("[data-remove='b.ch']")
        left = page.evaluate("Object.keys(JSON.parse(localStorage['ec-history-v1']))")
        assert "b.ch" not in left and len(left) == 6 and page.locator("#portfolio-body tr").count() == 6
        text = web.download(page, "#portfolio-csv", tmp_path / "p.csv").read_text(encoding="utf-8-sig")
        assert len(text.strip().splitlines()) == 7 and text.startswith('"Domain";"Note"')

        # Eine Firma neu prüfen: ihr Report öffnet sich, die Liste klappt zu
        page.click("[data-scan='other.ch']")
        page.wait_for_selector("#report h1", timeout=60000)
        page.wait_for_selector("#scan-btn:not(:disabled)")
        assert page.text_content("#report h1") == "other.ch" and page.evaluate("document.querySelector('#portfolio').open") is False
        assert page.is_visible("#portfolio summary") and page.is_hidden("#portfolio-body")
        browser.close()
    assert not errors, errors
