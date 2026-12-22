"""Tests für Discovery, Mail-Parsing, Intel (mit Fake-Session), aktiven Modus und Report."""
import ipaddress
import json

import pytest

from exposure_check.active import in_scope, load_scope, parse_nmap_xml
from exposure_check.discovery import _clean_names, normalize_domain, provider_from_cname
from exposure_check.evaluate import evaluate
from exposure_check.intel import enrich_cves, lookup_ips  # noqa: F401
from exposure_check.mailsec import count_spf_lookups, parse_dmarc, parse_spf
from exposure_check.report import build_html, write_reports


def test_normalize_domain():
    assert normalize_domain("https://www.Example.CH/path?x") == "example.ch"
    assert normalize_domain("sub.example.ch.") == "sub.example.ch"
    for bad in ("", "localhost", "exa mple.ch", "-x.ch", "a..ch"):
        with pytest.raises(ValueError):
            normalize_domain(bad)


def test_clean_names():
    names = _clean_names(["*.example.ch\nmail.example.ch", "EXAMPLE.CH", "evil.com", "notexample.ch", "bad_name.example.ch"], "example.ch")
    assert names == {"example.ch", "mail.example.ch"}


def test_provider_from_cname(rules):
    assert provider_from_cname(["foo.azurewebsites.net"], rules) == "Azure App Service"
    assert provider_from_cname(["x.elb.amazonaws.com"], rules) is None and provider_from_cname(["d1.cloudfront.net"], rules) == "AWS CloudFront"
    assert provider_from_cname(["host.example.ch"], rules) is None


def test_parse_spf_and_dmarc():
    p = parse_spf("v=spf1 a mx include:_spf.google.com ip4:1.2.3.4 exists:%{i}.x.ch redirect=_spf.x.ch")
    assert p["lookups"] == 5 and p["all"] is None and p["redirect"] == "_spf.x.ch"
    assert parse_spf("v=spf1 -all")["all"] == "-all"
    assert parse_spf("v=spf1 all")["all"] == "+all"
    assert parse_spf("v=spf1 ?ALL")["all"] == "?all"
    assert parse_dmarc("v=DMARC1; p=reject; rua=mailto:a@b.ch;pct=100") == {
        "v": "DMARC1", "p": "reject", "rua": "mailto:a@b.ch", "pct": "100"}


class FakeDNS:
    def __init__(self, txt):
        self._txt = txt

    def txt(self, name):
        return self._txt.get(name, [])


def test_count_spf_lookups_recursive_and_loop_safe():
    dns = FakeDNS({
        "a.ch": ["v=spf1 include:b.ch include:c.ch mx -all"],
        "b.ch": ["v=spf1 include:c.ch a -all"],
        "c.ch": ["v=spf1 include:a.ch ip4:1.1.1.1 -all"],
    })
    # a: 3 + b: 2 + c (über a): 1 + a (Schleife, einmal): 3 + b/c bereits gesehen
    total = count_spf_lookups(dns, dns.txt("a.ch")[0])
    assert total == 9


class FakeResp:
    def __init__(self, status, data):
        self.status_code = status
        self._data = data

    def json(self):
        return self._data

    def raise_for_status(self):
        import requests
        if self.status_code >= 400:
            err = requests.HTTPError(f"HTTP {self.status_code}")
            err.response = self
            raise err


class FakeSession:
    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def get(self, url, params=None, timeout=None):
        self.calls.append(url)
        for prefix, resp in self.routes.items():
            if url.startswith(prefix):
                return resp(url) if callable(resp) else resp
        return FakeResp(404, {})


def test_lookup_ips_internetdb():
    s = FakeSession({
        "https://internetdb.shodan.io/1.1.1.1": FakeResp(200, {"ip": "1.1.1.1", "ports": [443, 22], "tags": ["cdn"], "hostnames": ["x"], "cpes": [], "vulns": ["CVE-1"]}),
        "https://internetdb.shodan.io/2.2.2.2": FakeResp(404, {"detail": "No information available"}),
    })
    res, status = lookup_ips(["1.1.1.1", "2.2.2.2"], s, log=lambda m: None)
    assert res["1.1.1.1"]["ports"] == [22, 443] and res["1.1.1.1"]["cdn"] is True and res["1.1.1.1"]["source"] == "internetdb"
    assert res["2.2.2.2"]["ports"] == [] and res["2.2.2.2"]["source"] == "keine Daten"
    assert status["internetdb"] == "ok"


def test_lookup_ips_shodan_key_fallback():
    s = FakeSession({
        "https://api.shodan.io/shodan/host/": FakeResp(403, {"error": "Requires membership"}),
        "https://internetdb.shodan.io/": FakeResp(200, {"ip": "3.3.3.3", "ports": [3389], "tags": [], "hostnames": [], "cpes": [], "vulns": []}),
    })
    res, status = lookup_ips(["3.3.3.3", "4.4.4.4"], s, shodan_key="k", log=lambda m: None)
    assert res["3.3.3.3"]["ports"] == [3389]
    assert "InternetDB" in status["shodan-api"]


def test_lookup_ips_shodan_host_api():
    s = FakeSession({"https://api.shodan.io/shodan/host/": FakeResp(200, {
        "ports": [22, 443], "tags": ["vpn"], "hostnames": ["h"], "vulns": ["CVE-9"],
        "data": [{"port": 22, "transport": "tcp", "product": "OpenSSH", "version": "7.4", "cpe23": ["cpe:2.3:a:openbsd:openssh:7.4"], "tags": ["eol-product"]}]})})
    res, _ = lookup_ips(["5.5.5.5"], s, shodan_key="k", log=lambda m: None)
    rec = res["5.5.5.5"]
    assert rec["source"] == "shodan" and rec["services"][0]["product"] == "OpenSSH" and "eol-product" in rec["tags"]
    assert rec["vulns"] == ["CVE-9"]


def test_enrich_cves_same_sources_as_web():
    from mockdata import MockSession
    out, status = enrich_cves(["CVE-2023-0001", "CVE-2021-41773", "CVE-2019-9999"], MockSession(), log=lambda m: None)
    assert out["CVE-2021-41773"] == {"cvss": 7.5, "epss": 0.97, "kev": True, "ransomware": True, "summary": "Path traversal",
                                     "cwe": "", "disputed": False, "fixed": [], "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                     "published": "2021-10-05", "vendor": "Apache", "product": "HTTP Server", "affected": [], "kev_added": "2021-11-03"}
    assert out["CVE-2023-0001"]["cvss"] == 9.8 and out["CVE-2023-0001"]["kev"] is False
    assert out["CVE-2019-9999"]["cvss"] is None
    assert status["CISA KEV"].startswith("ok") and status["FIRST EPSS"] == "ok" and "1 ohne CVSS" in status["CVE-Liste (CVSS)"]


def test_enrich_cves_limit_keeps_kev_and_newest():
    from mockdata import MockSession
    cves = ["CVE-2021-41773"] + [f"CVE-2010-{1000 + i}" for i in range(200)] + ["CVE-2025-1234"]
    calls = []

    class S(MockSession):
        def get(self, url, **kw):
            calls.append(url)
            return super().get(url, **kw)
    out, status = enrich_cves(cves, S(), limit=5, log=lambda m: None)
    fetched = {u.rsplit("/", 1)[-1][:-5] for u in calls if "cvelistV5" in u}
    assert {"CVE-2021-41773", "CVE-2025-1234"} <= fetched and len(fetched) == 5
    assert out["CVE-2021-41773"]["kev"] and "ältere CVEs" in status["CVE-Liste (CVSS)"]


def test_blocklist_and_public_ip():
    from mockdata import MockSession
    from exposure_check.intel import apply_blocklist, is_public_ip
    data = {"203.0.113.30": {}, "8.8.8.8": {}}
    assert apply_blocklist(data, {"blocklist_url": "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt"}, MockSession()).startswith("ok (2")
    assert data["203.0.113.30"]["blocklisted"] is True and data["8.8.8.8"]["blocklisted"] is False
    assert is_public_ip("8.8.8.8") and not is_public_ip("10.0.0.5") and not is_public_ip("169.254.169.254") and not is_public_ip("x")


def test_extras(rules):
    from exposure_check import extras
    assert extras.registrable("a.b.example.co.uk") == {"label": "example", "tld": "co.uk", "name": "example.co.uk"}
    assert extras.registrable("www.firma.ch")["name"] == "firma.ch"
    perms = extras.permutations("example", "ch", rules["lookalike"])
    assert {"exarnple.ch", "exmaple.ch", "example.com", "examle.ch", "example-login.ch", "exa-mple.ch"} <= set(perms)
    assert "example.ch" not in perms and len(perms) <= 150
    assert extras.parse_origin("64500 23456 | 203.0.113.0/24 | CH | ripencc | 2020-01-01") == {"asn": "64500", "prefix": "203.0.113.0/24", "cc": "CH"}
    assert extras.parse_as_name("64500 | CH | ripencc | 2020-01-01 | EXAMPLE-NET, CH") == "EXAMPLE-NET, CH"
    assert extras.dkim_key_bits("v=DKIM1; k=rsa; p=" + "A" * 216) == 1024
    assert extras.dkim_key_bits("v=DKIM1; k=rsa; p=" + "A" * 392) == 2048
    assert extras.dkim_key_bits("v=DKIM1; k=ed25519; p=abc") == 256 and extras.dkim_key_bits("v=DKIM1; p=") == 0
    mail = {"mx": ["example-ch.mail.protection.outlook.com"], "ns": ["ns-12.awsdns-34.com", "anna.ns.cloudflare.com"],
            "spf": {"records": ["v=spf1 include:spf.protection.outlook.com include:_spf.salesforce.com -all"]}}
    v = extras.detect_vendors(rules, mail, [{"name": "shop.example.ch", "provider": "Shopify"}], ["MS=ms1", "atlassian-domain-verification=x", "v=spf1 x"])
    names = {x["name"] for x in v}
    assert names == {"Microsoft 365", "Amazon Route 53", "Cloudflare", "Salesforce", "Atlassian", "Shopify"}
    assert not any("ms1" in e for x in v for e in x["evidence"])      # keine Token-Werte im Report


def test_collect_mail_errors_and_inheritance(rules):
    from mockdata import ZoneDNS
    from exposure_check.mailsec import collect_mail

    class Broken(ZoneDNS):
        def is_err(self, name, rtype):
            return (name, rtype) in {("example.ch", "TXT"), ("example.ch", "CAA")}
    m = collect_mail("example.ch", Broken(), rules)
    assert m["errors"] == ["spf", "caa"]
    m = collect_mail("example.ch", ZoneDNS(), rules)
    assert m["errors"] == [] and m["spf"]["lookups"] == 4 and m["dkim"]["keys"] == [{"selector": "selector1", "bits": 1024, "type": "rsa"}]
    assert m["caa"] == ['0 issue "letsencrypt.org"'] and m["dnssec"] is False
    sub = collect_mail("vpn.example.ch", ZoneDNS(), rules)        # erbt DMARC und CAA von der Organisationsdomain
    assert sub["dmarc"]["inherited_from"] == "example.ch" and sub["dmarc"]["tags"]["p"] == "none"
    assert sub["caa"] == ['0 issue "letsencrypt.org"']


def test_run_scan_with_mocks(rules, monkeypatch):
    from mockdata import MockSession, ZoneDNS
    from exposure_check import scanner
    monkeypatch.setattr(scanner, "DNS", ZoneDNS)
    monkeypatch.setattr(scanner, "_session", lambda: MockSession())
    r = scanner.run_scan("example.ch", rules, mode="osint", extra_ips=["192.0.2.200", "10.1.1.1"], log=lambda m: None)
    got = {f["id"] for f in r["findings"]}
    assert {"port_3306", "port_3389", "port_502", "ics_device", "ip_blocklisted", "vuln_kev", "vuln_critical", "shared_infra",
            "subdomain_takeover", "lookalike_domains", "dkim_weak_key", "dmarc_p_none", "spf_softfail"} <= got
    assert r["dangling"] == [{"name": "old.example.ch", "cname": "gone-app.azurewebsites.net", "provider": "Azure App Service", "takeover": True}]
    assert r["ips"]["203.0.113.10"]["asn"]["name"] == "EXAMPLE-NET, CH" and r["ips"]["192.0.2.200"]["manual"] is True
    assert "10.1.1.1" not in r["ips"] and "10.0.0.5" not in r["ips"] and any("private IP" in n for n in r["meta"]["notes"])
    assert {v["name"] for v in r["vendors"]} >= {"Microsoft 365", "AWS CloudFront", "Shopify"}
    assert [x["domain"] for x in r["lookalikes"]["found"]] == ["example.com", "exarnple.ch"]
    assert r["score"]["grade"] == "F" and r["score"]["preliminary"] is True
    with pytest.raises(ValueError):
        scanner.run_scan("gibtsnicht.ch", rules, mode="osint", log=lambda m: None)


def test_cli_portfolio(rules, monkeypatch, tmp_path, capsys):
    from mockdata import MockSession, ZoneDNS
    from exposure_check import scanner
    from exposure_check.cli import main
    monkeypatch.setattr(scanner, "DNS", ZoneDNS)
    monkeypatch.setattr(scanner, "_session", lambda: MockSession())
    with pytest.raises(SystemExit) as exc:
        main(["scan", "example.ch", "other.ch", "--osint", "--csv", "--out", str(tmp_path), "--fail-under", "70"])
    assert exc.value.code == 3
    files = sorted(p.name for p in tmp_path.iterdir())
    assert sum(f.endswith(".csv") for f in files) == 3 and sum(f.endswith(".html") for f in files) == 2
    port = next(p for p in tmp_path.iterdir() if "portfolio" in p.name).read_text(encoding="utf-8-sig").splitlines()
    assert port[1].startswith('"example.ch";"F"') and port[2].startswith('"other.ch"')
    csv_text = next(p for p in tmp_path.iterdir() if p.name.startswith("exposure-example.ch") and p.suffix == ".csv").read_text(encoding="utf-8-sig")
    assert "IKT-Minimalstandard (NIST CSF 1.1): PR.AC-3, PR.MA-2" in csv_text and '"nein"' in csv_text
    assert "nicht verifiziert" in capsys.readouterr().out


NMAP_XML = """<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1"/></port>
<port protocol="tcp" portid="25"><state state="filtered"/><service name="smtp"/></port>
<port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server"/></port></ports></host>
<host><address addr="192.0.2.11" addrtype="ipv4"/><ports/></host></nmaprun>"""


def test_parse_nmap():
    res = parse_nmap_xml(NMAP_XML)
    assert [p["port"] for p in res["192.0.2.10"]] == [22, 3389]
    assert res["192.0.2.10"][0]["product"] == "OpenSSH" and res["192.0.2.10"][0]["source"] == "nmap"
    assert res["192.0.2.11"] == []


def test_scope(tmp_path):
    class D:
        def a_with_cname(self, name):
            return (["192.0.2.50"], []) if name == "vpn.example.ch" else ([], [])
    f = tmp_path / "scope.txt"
    f.write_text("# Kommentar\n192.0.2.0/29\n198.51.100.7\n")
    nets, notes = load_scope(str(f), D())
    assert ipaddress.ip_network("192.0.2.0/29") in nets
    assert in_scope("192.0.2.5", nets) and in_scope("198.51.100.7", nets) and not in_scope("192.0.2.9", nets)
    named = tmp_path / "named.txt"                 # Hostnamen im Scope: der DNS des Geprüften darf das Ziel nicht bestimmen
    named.write_text("192.0.2.1\nvpn.example.ch\n")
    with pytest.raises(SystemExit):
        load_scope(str(named), D())
    big = tmp_path / "big.txt"
    big.write_text("10.0.0.0/16\n")
    with pytest.raises(SystemExit):
        load_scope(str(big), D())


def test_report_html(sample_raw, rules, tmp_path):
    r = evaluate(sample_raw, rules)
    r["meta"]["notes"].append("</script><script>alert(1)</script>")
    html = build_html(r, rules)
    assert "alert(1)" in html and "</script><script>alert" not in html
    assert html.count("<script") == 5 and html.count("</script>") == 5
    assert "default-src 'none'" in html
    paths = write_reports(r, rules, str(tmp_path), "rep")
    assert json.loads(open(paths["json"], encoding="utf-8").read())["meta"]["domain"] == "example.ch"


def test_cli_active_requires_authorization(capsys, tmp_path):
    from exposure_check.cli import main
    scope = tmp_path / "scope.txt"
    scope.write_text("192.0.2.1\n")
    for argv in (["scan", "example.ch", "--active"],
                 ["scan", "example.ch", "--active", "--scope", str(scope), "--i-have-authorization"],       # ohne --auth-ref
                 ["scan", "example.ch", "other.ch", "--active", "--scope", str(scope), "--i-have-authorization", "--auth-ref", "T-1"]):
        with pytest.raises(SystemExit) as exc:
            main(argv)
        assert exc.value.code == 2
    assert "Autorisierung" in capsys.readouterr().err


def test_active_scope_must_match_domain_ips(rules, monkeypatch, tmp_path):
    from mockdata import MockSession, ZoneDNS
    from exposure_check import scanner
    monkeypatch.setattr(scanner, "DNS", ZoneDNS)
    monkeypatch.setattr(scanner, "_session", lambda: MockSession())
    seen = {}
    monkeypatch.setattr(scanner, "load_collector", lambda: type("C", (), {"collect": staticmethod(
        lambda d, h, log=None, **kw: seen.update(kw) or {"tls": {}, "web": {}, "trust_store": True, "mta_sts_mode": None,
                                                         "smtp": {"mail.example.ch": {"starttls": False}},
                                                         "axfr": {"ns1.provider.net": {"allowed": True, "records": 9}}})})())
    monkeypatch.setattr(scanner, "run_nmap", lambda nets, top_ports=1000: NMAP_XML.replace("192.0.2.10", "203.0.113.20"))
    scope = tmp_path / "scope.txt"
    scope.write_text("8.8.8.8\n")
    with pytest.raises(SystemExit) as exc:
        scanner.run_scan("example.ch", rules, mode="active", scope_file=str(scope), auth_ref="T-1", lookalikes=False, log=lambda m: None)
    assert "nicht zu den gefundenen IPs" in str(exc.value)
    scope.write_text("203.0.113.20\n")
    r = scanner.run_scan("example.ch", rules, mode="active", scope_file=str(scope), auth_ref="Auftrag 2026-17", lookalikes=False, log=lambda m: None)
    got = {f["id"] for f in r["findings"]}
    assert r["meta"]["auth_ref"] == "Auftrag 2026-17" and "port_22" in got
    # Aktiver Modus: Tiefenprüfung des Sammlers mit Mail- und Nameservern der Domain
    assert seen["deep"] is True and "mail.example.ch" in seen["mx"] and seen["ns"] == ["ns1.provider.net"]
    assert {"smtp_no_starttls", "zone_transfer", "mx_no_ptr"} <= got


def test_shodan_404_falls_back_to_internetdb():
    """Kennt die Shodan-API eine IP nicht, wird InternetDB gefragt statt «geprüft, sauber» gemeldet."""
    from exposure_check import intel

    class R:
        def __init__(self, data): self._d = data
        def json(self): return self._d

    def fake_get(session, url, limiter, params=None, not_found_ok=False):
        return None if "api.shodan.io" in url else R({"ip": "192.0.2.9", "ports": [3306], "hostnames": [], "tags": [], "cpes": [], "vulns": []})
    old = intel._get
    intel._get = fake_get
    try:
        ips, _ = intel.lookup_ips(["192.0.2.9"], None, shodan_key="k", log=lambda m: None)
    finally:
        intel._get = old
    assert ips["192.0.2.9"]["source"] == "internetdb" and ips["192.0.2.9"]["ports"] == [3306]


def test_related_domains(rules):
    from exposure_check.discovery import related_domains
    certs = [["example.ch", "www.example.ch", "example-gruppe.ch"], ["*.example.ch", "shop.example-gruppe.ch", "x.cloudflaressl.com"],
             ["example.ch"] + [f"kunde{i}.ch" for i in range(45)], ["mail.example.ch", "partner.ch"]]
    assert related_domains(certs, "example.ch", rules) == [{"domain": "example-gruppe.ch", "certs": 2}, {"domain": "partner.ch", "certs": 1}]
