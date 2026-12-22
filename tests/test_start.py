"""Startseite: Eingabe und Büro sind ohne Scrollen sichtbar, nichts läuft über den Rand, Meldungen bleiben lesbar."""
import pytest

from test_web_e2e import CHROME, mock, pw, site  # noqa: F401

VISIBLE = """s => { const e = document.querySelector(s), r = e.getBoundingClientRect(), t = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
                    return r.top >= 0 && r.bottom <= innerHeight && (t === e || e.contains(t)); }"""


@pytest.mark.skipif(CHROME is None, reason="Chrome nicht installiert")
def test_start_page(site):  # noqa: F811
    with pw.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        page = browser.new_context(viewport={"width": 1440, "height": 900}, reduced_motion="reduce").new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        mock(page)
        for width, height, wide in ((1920, 1080, True), (1440, 900, True), (1280, 760, True), (900, 800, True), (768, 1024, False), (390, 844, False)):
            page.set_viewport_size({"width": width, "height": height})
            page.goto(site)
            size = (width, height)
            assert page.evaluate("document.documentElement.scrollWidth") <= width, size
            assert all(page.evaluate(VISIBLE, s) for s in (".start h1", "#domain", "#scan-btn")), size
            # Die Köpfe der vordersten Reihe sind ohne Scrollen zu sehen, und auf breiten Fenstern liegt der Text über dem Büro an der Wand
            box, front = page.locator("#stage-canvas").bounding_box(), page.evaluate("ecStage.state().bots.filter(b => b.row === 2)")
            assert front and all(box["y"] + b["y"] < height for b in front), size
            text = page.locator(".under").bounding_box()
            first = min(b["y"] for b in page.evaluate("ecStage.state().bots"))
            assert (text["y"] > box["y"]) == wide and text["y"] + text["height"] < box["y"] + first, size
        page.set_viewport_size({"width": 1440, "height": 900})
        page.goto(site)
        # Das Büro ist mit verschiedenen Menschen besetzt, und jede Nummer sieht bei jedem Aufruf gleich aus
        looks = page.evaluate("[0, 1].map(() => [...Array(40).keys()].map(i => ECPeople.look(i, '#3ee6d2', 1)))")
        assert looks[0] == looks[1] and all(len({p[k] for p in looks[0]}) >= 4 for k in ("style", "wear", "skin", "hair", "top"))
        page.click(".adv summary")                       # offene Optionen verdecken die Fehlermeldung nicht
        page.fill("#domain", "kaputt")
        page.click("#scan-btn")
        page.wait_for_selector("#msg.show")
        assert page.evaluate(VISIBLE, "#msg") and page.evaluate(VISIBLE, "#extra")
        page.click(".adv summary")
        page.fill("#domain", "gibtsnicht.ch")            # gescheiterte Prüfung: Meldung und Protokoll passen an die Wand
        page.click("#scan-btn")
        page.wait_for_selector("#msg.show.err")
        wall, log = page.locator(".wall").bounding_box(), page.locator("#log").bounding_box()
        assert page.is_hidden(".start h1") and log["y"] + log["height"] <= wall["y"] + wall["height"]
        browser.close()
    assert not errors, errors
