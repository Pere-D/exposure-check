"""Website-Icons neben den Domains: nur vom Favicon-Dienst, erst bei Bedarf, abschaltbar, nicht in gespeicherten Reports."""
from urllib.parse import parse_qs, urlparse

import pytest

import test_web_e2e as web
from test_web_e2e import site  # noqa: F401


@pytest.mark.skipif(web.CHROME is None, reason="Chrome nicht installiert")
def test_domain_icons(site, tmp_path):  # noqa: F811
    asked, errors = [], []
    with web.pw.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=web.CHROME, args=["--no-sandbox"])
        page = browser.new_context(viewport={"width": 1280, "height": 900}, reduced_motion="reduce", accept_downloads=True).new_page()
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: errors.append(m.text) if "Content Security" in m.text else None)
        page.on("request", lambda r: asked.append(parse_qs(urlparse(r.url).query)["url"][0]) if "gstatic" in r.url else None)
        web.mock(page)
        page.goto(site)

        def run(domains="example.ch"):
            page.fill("#domain", domains)
            page.click("#scan-btn")
            page.wait_for_selector("#report .hero", timeout=40000)
            page.wait_for_selector("#scan-btn:not(:disabled)", timeout=40000)

        run()
        page.wait_for_selector("#report h1 .fav.on img")
        assert page.text_content("#report h1") == "example.ch"
        assert set(asked) == {"https://example.ch"}                     # Hosts erst, wenn ihr Reiter offen ist
        page.click(".rtab[data-tab=inventory]")
        page.evaluate("document.querySelector('#lookalikes').open = true")
        page.locator("#lookalikes").scroll_into_view_if_needed()
        page.wait_for_selector("#lookalikes [data-fav='exarnple.ch'].on")
        # Ohne eigenes Icon bleibt die Weltkugel stehen, nicht das graue Ersatzbild des Dienstes
        page.wait_for_selector("#assets [data-fav='vpn.example.ch'] img", state="detached")
        assert page.locator("#assets [data-fav='vpn.example.ch'] .ico").is_visible()
        run("example.ch, other.ch")
        page.evaluate("document.querySelector('#portfolio').open = true")
        page.wait_for_selector("#portfolio [data-fav='example.ch'].on")

        # Gespeicherte Reports laden nichts nach
        html = web.download(page, "#export-html", tmp_path / "r.html")
        rep = page.context.new_page()
        rep.goto(html.as_uri())
        assert rep.locator("h1 .fav").is_hidden() and rep.locator(".fav img").count() == 0
        rep.close()

        # Abschalten wirkt sofort und gilt auch nach dem Neuladen
        page.evaluate("document.querySelector('details.adv').open = true")
        page.uncheck("#opt-fav")
        assert page.locator(".fav img").count() == 0
        page.reload()
        asked.clear()
        assert not page.is_checked("#opt-fav")
        run()
        page.wait_for_timeout(300)
        assert page.locator(".fav .ico").count() > 0 and page.locator(".fav img").count() == 0 and asked == []
        browser.close()
    assert not errors, errors
