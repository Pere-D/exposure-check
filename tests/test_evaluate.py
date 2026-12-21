from exposure_check.evaluate import compute_score, cookie_issues, evaluate, js_fixed, js_round


def ids(result):
    return {f["id"] for f in result["findings"]}


def by_id(result, fid):
    return next(f for f in result["findings"] if f["id"] == fid)


def test_expected_findings(sample_raw, rules):
    r = evaluate(sample_raw, rules)
    got = ids(r)
    expected = {
        # Mail
        "spf_softfail", "spf_too_many_lookups", "dmarc_p_none", "dmarc_pct", "dmarc_no_rua", "dkim_not_found",
        "mta_sts_missing", "tlsrpt_missing", "caa_missing", "dnssec_missing", "ns_single", "wildcard_dns",
        # Netzwerk
        "port_22", "port_3306", "port_3389", "port_10443", "port_102", "port_502", "port_23", "ics_device",
        # Schwachstellen
        "vuln_kev", "vuln_critical", "vuln_high", "vuln_other", "eol_product",
        # TLS
        "tls_cert_expiring", "tls_10", "tls_11", "tls_no_13", "tls_cert_hostname", "tls_weak_key", "tls_weak_sig",
        "tls_cert_untrusted", "tls_cert_expired",
        # Web
        "http_no_redirect", "hsts_missing", "hsts_short", "csp_missing", "xfo_missing", "xcto_missing",
        "referrer_missing", "server_version", "powered_by", "cookie_insecure", "http_no_https", "securitytxt_missing",
    }
    assert expected <= got, expected - got
    # Erwartete Webports und Mailports erzeugen keine Findings, CDN-IP wird nicht bewertet
    assert "port_80" not in got and "port_443" not in got and "port_8080" not in got
    assert not any(a["asset"] == "198.51.100.5" for f in r["findings"] for a in f["assets"])
    # Unbekannter nmap-Port 9999 erzeugt kein Finding
    assert "port_9999" not in got


def test_aggregation_and_evidence(sample_raw, rules):
    r = evaluate(sample_raw, rules)
    untrusted = by_id(r, "tls_cert_untrusted")
    assets = {a["asset"] for a in untrusted["assets"]}
    assert assets == {"vpn.example.ch"}
    telnet = by_id(r, "port_23")
    assert telnet["severity"] == "critical"
    assert "[nmap]" in telnet["assets"][0]["evidence"]
    assert "BusyBox" in telnet["assets"][0]["evidence"]
    mysql = by_id(r, "port_3306")
    assert "MySQL 5.7.30" in mysql["assets"][0]["evidence"]
    assert "Hosts: example.ch, www.example.ch" in mysql["assets"][0]["evidence"]
    crit = by_id(r, "vuln_critical")["assets"][0]["evidence"]
    assert crit.startswith("4 CVE(s): CVE-2023-0006 (CVSS 9.9")
    kev = by_id(r, "vuln_kev")["assets"][0]["evidence"]
    assert "CVE-2021-41773 (CVSS 7.5, EPSS 0.97, KEV)" in kev
    high = by_id(r, "vuln_high")["assets"][0]["evidence"]
    assert "CVE-2023-0007 (CVSS unbekannt, EPSS 0.50)" in high and "CVE-2099-9999 (CVSS unbekannt)" in high
    # JS-kompatible Rundung bei exakten Halbwerten
    assert "CVE-2023-0001 (CVSS 9.8, EPSS 0.13)" in crit
    assert "CVE-2023-0002 (CVSS 7.3, EPSS 0.38)" in high or "CVE-2023-0002 (CVSS 7.2, EPSS 0.38)" in high


def test_vpn_redirect_to_third_party_skips_headers(sample_raw, rules):
    r = evaluate(sample_raw, rules)
    for f in r["findings"]:
        if f["category"] == "web":
            assert all(a["asset"] != "vpn.example.ch" for a in f["assets"])


def test_score_structure_and_caps(sample_raw, rules):
    r = evaluate(sample_raw, rules)
    sc = r["score"]
    assert sc["grade"] in "ABCDF"
    assert sc["overall"] <= rules["caps"]["exposed"]
    assert sc["counts"]["critical"] >= 1
    assert all(c["checked"] for c in sc["categories"].values()) and sc["preliminary"] is False
    assert sc["grade"] == "F"
    assert sc["coverage"] == {"checked": 5, "total": 5, "ips_data": 4, "ips_total": 5, "ips_third": 0}


def test_clean_domain_scores_a(rules):
    result = {"meta": {"domain": "good.ch", "checks": {"dns_mail": True, "intel": True, "tls": True, "web": True}},
              "hosts": [], "ips": {}, "cves": {}, "tls": {}, "web": {},
              "mail": {"mx": ["mx.good.ch"], "null_mx": False, "ns": ["a", "b"],
                       "spf": {"records": ["v=spf1 mx -all"], "all": "-all", "lookups": 1},
                       "dmarc": {"records": ["v=DMARC1; p=reject; rua=mailto:x@good.ch"], "tags": {"p": "reject", "rua": "mailto:x@good.ch"}},
                       "dkim": {"found": ["selector1"], "checked": ["selector1"]},
                       "mta_sts": {"txt": "v=STSv1; id=1", "mode": "enforce"}, "tlsrpt": "v=TLSRPTv1; rua=mailto:x@good.ch",
                       "caa": ['0 issue "letsencrypt.org"'], "dnssec": True, "wildcard": False}}
    r = evaluate(result, rules)
    assert r["findings"] == []
    # nur eine von fünf Kategorien prüfbar: Punktzahl ja, Buchstabe nein
    assert r["score"]["overall"] == 100 and r["score"]["grade"] is None and r["score"]["preliminary"]


def test_unchecked_categories_excluded(rules):
    """Ohne Daten gibt es keine Note: weder für nicht geprüfte Kategorien noch für IPs ohne Shodan-Daten."""
    result = {"meta": {"domain": "x.ch", "checks": {"dns_mail": True, "intel": True, "tls": True, "web": True}},
              "hosts": [{"name": "x.ch", "ips": ["192.0.2.1"]}], "mail": None, "tls": {}, "web": {},
              "ips": {"192.0.2.1": {"ports": [], "vulns": [], "tags": [], "source": "Fehler"}}}
    sc = evaluate(result, rules)["score"]
    assert all(c["score"] is None for c in sc["categories"].values())
    assert sc["grade"] is None and sc["preliminary"] and sc["coverage"] == {"checked": 0, "total": 5, "ips_data": 0, "ips_total": 1, "ips_third": 0}
    result["ips"]["192.0.2.1"]["source"] = "internetdb"
    sc = evaluate(result, rules)["score"]
    assert sc["categories"]["netzwerk"]["score"] == 100 and sc["categories"]["tls"]["score"] is None


def test_penalty_scales_with_share_not_count(rules):
    def web(n_hosts, n_bad):
        hosts = {f"h{i}.x.ch": {} for i in range(n_hosts)}
        f = [{"id": "x", "severity": "high", "category": "web", "assets": [{"asset": f"h{i}.x.ch"} for i in range(n_bad)]}]
        return compute_score(f, {"meta": {"checks": {"web": True}}, "web": hosts}, rules)["categories"]["web"]["score"]
    assert web(1, 1) == web(12, 12) == 74      # gleiche Konfiguration, gleiche Note, unabhängig von der Grösse
    assert web(40, 3) > web(40, 30) > web(40, 40)


def _base(ips, hosts=None, **extra):
    r = {"meta": {"domain": "x.ch", "checks": {"dns_mail": False, "intel": True}}, "ips": ips,
         "hosts": hosts or [{"name": "x.ch", "ips": list(ips)}], "cves": {}}
    r.update(extra)
    return r


def test_shared_and_provider_ips_are_not_scored(rules):
    rec = {"ports": [21, 22, 2083], "vulns": ["CVE-1"], "tags": ["eol-product"], "source": "internetdb", "shared": True}
    r = evaluate(_base({"192.0.2.1": rec}), rules)
    # geteilte IP: nichts wird dem Unternehmen angelastet, aber Netzwerk gilt auch nicht als geprüft
    assert ids(r) == {"shared_infra"} and r["score"]["grade"] is None and r["score"]["coverage"]["ips_data"] == 0
    assert "Ports: 21, 22, 2083; 1 mögliche CVE(s)" in by_id(r, "shared_infra")["assets"][0]["evidence"]
    rec2 = dict(rec, shared=False, ports=[21, 22, 3306, 2083])
    r = evaluate(_base({"192.0.2.1": dict(rec2, ports=[21])}, hosts=[{"name": "shop.x.ch", "ips": ["192.0.2.1"], "provider": "Shopify"}]), rules)
    assert ids(r) == {"shared_infra"}
    # Alarmzeichen (kritischer Port) auf fremder Adresse: gemeldet als «Zuordnung unbestätigt», ohne Obergrenze
    r = evaluate(_base({"192.0.2.1": dict(rec2, shared=True, ports=[21, 22, 3389, 2083])}), rules)
    t = by_id(r, "third_party_exposed")
    assert ids(r) == {"third_party_exposed"} and t["severity"] == "high" and t["confirmed"] is False
    assert "kritische Ports: 3389" in t["assets"][0]["evidence"] and r["score"]["capped_by"] is None
    assert r["score"]["categories"]["netzwerk"]["checked"] and r["score"]["categories"]["netzwerk"]["score"] < 100
    r = evaluate(_base({"192.0.2.1": rec2}), rules)
    assert "port_3306" in ids(r) and r["score"]["overall"] <= 54 and r["score"]["grade"] == "F"


# Offene Ports eines echten cPanel-Servers (Stand Dezember 2026)
CPANEL = [21, 22, 25, 80, 110, 143, 443, 465, 587, 993, 995, 2082, 2083, 2086, 2087, 2095, 2096, 3306, 52230]


def _host(ports=CPANEL, **extra):
    return {"ports": ports, "vulns": [], "tags": [], "source": "internetdb", **extra}


def test_shared_hosting_lowers_database_severity(rules):
    r = evaluate(_base({"192.0.2.1": _host()}), rules)
    f = by_id(r, "port_3306")
    assert f["severity"] == "medium" and f["sla_days"] == 90 and "Hoster" in f["recommendation"] and "Remote MySQL" in f["recommendation"]
    assert f["assets"][0]["evidence"].endswith("vermutlich Shared Hosting (cPanel)") and r["hosting"] == {"192.0.2.1": "Shared Hosting (cPanel)"}
    assert by_id(r, "port_21")["severity"] == "medium" and r["score"]["capped_by"] is None
    # Viele fremde Domains auf derselben IP: dasselbe Finding, der Rest bleibt ohne Bewertung und wird nicht doppelt aufgeführt
    r = evaluate(_base({"192.0.2.1": _host(shared=True)}), rules)
    assert ids(r) == {"port_3306", "shared_infra"} and by_id(r, "port_3306")["severity"] == "medium"
    assert "3306" not in by_id(r, "shared_infra")["assets"][0]["evidence"]
    r = evaluate(_base({"192.0.2.1": _host([443, 3306], shared=True)}), rules)
    assert ids(r) == {"port_3306"} and by_id(r, "port_3306")["severity"] == "medium" and r["hosting"] == {"192.0.2.1": "Shared Hosting"}


def test_every_rated_port_is_explained(rules):
    h = rules["port_help"]
    assert set(h["what"]) == set(rules["ports"]) and not set(h["other"]) & set(rules["ports"])
    assert set(rules["port_groups"]) <= set(h["why"]) and set(rules["severity_order"]) <= set(h["danger"])
    assert all(o["danger"] in ("ok", "check") and o["service"] and o["what"] for o in h["other"].values())


def test_shared_hosting_does_not_hide_real_risks(rules):
    def sev(rec, **extra):
        return by_id(evaluate(_base({"192.0.2.1": rec}, **extra), rules), "port_3306")["severity"]
    assert sev(_host([3306, 2083])) == "critical"                       # ein einzelner Panel-Port reicht nicht
    assert sev(_host(manual=True)) == "critical"                        # als eigener Server angegeben
    assert sev(_host(manual=True, shared=True)) == "medium"             # Panel und viele fremde Domains: trotzdem Shared Hosting
    assert sev(_host(), active={"hosts": {"192.0.2.1": [{"port": 3306, "source": "nmap"}]}}) == "critical"
    # Fernzugriff bleibt kritisch, Alarmzeichen auf geteilten Adressen bleiben gemeldet
    assert by_id(evaluate(_base({"192.0.2.1": _host(CPANEL + [3389])}), rules), "port_3389")["severity"] == "critical"
    r = evaluate(_base({"192.0.2.1": _host(CPANEL + [3389], shared=True)}), rules)
    assert ids(r) == {"port_3306", "third_party_exposed"} and "kritische Ports: 3389;" in by_id(r, "third_party_exposed")["assets"][0]["evidence"]
    # Dieselbe Datenbank auch auf einem eigenen Server: das Finding bleibt kritisch
    r = evaluate(_base({"192.0.2.1": _host(), "192.0.2.2": _host([3306])}), rules)
    f = by_id(r, "port_3306")
    assert f["severity"] == "critical" and len(f["assets"]) == 2 and "Remote MySQL" not in f["recommendation"] and r["score"]["grade"] == "F"


def test_caps_need_confirmed_findings(rules):
    one = {"192.0.2.1": {"ports": [], "vulns": ["CVE-K"], "tags": [], "source": "internetdb"}}
    r = evaluate(_base(one, cves={"CVE-K": {"cvss": 9.8, "epss": 0.9, "kev": True, "ransomware": True}}), rules)
    kev = by_id(r, "vuln_kev")
    assert kev["severity"] == "high" and kev["confirmed"] is False and "KEV, Ransomware" in kev["assets"][0]["evidence"]
    assert r["score"]["capped_by"] == "kev" and r["score"]["overall"] == 79 and r["score"]["grade"] == "C"
    ssh = evaluate(_base({"192.0.2.1": {"ports": [22], "vulns": [], "tags": [], "source": "internetdb"}}), rules)
    assert by_id(ssh, "port_22")["severity"] == "low"
    many = {"192.0.2.1": {"ports": [23, 445, 2375], "vulns": [], "tags": [], "source": "internetdb"}}
    assert evaluate(_base(many), rules)["score"]["overall"] <= 54
    bl = evaluate(_base({"192.0.2.1": {"ports": [], "vulns": [], "tags": [], "source": "internetdb", "blocklisted": True}}), rules)
    assert by_id(bl, "ip_blocklisted")["confirmed"] is False and bl["score"]["capped_by"] is None


def test_triage_removes_finding_from_score(rules):
    ips = {"192.0.2.1": {"ports": [3389], "vulns": [], "tags": [], "source": "internetdb"}}
    r = evaluate(_base(ips), rules)
    assert r["score"]["grade"] == "F"
    r = evaluate(_base(ips, triage={"port_3389": {"status": "false_positive", "note": "Honeypot"}}), rules)
    f = by_id(r, "port_3389")
    assert f["triage"] == "false_positive" and f["note"] == "Honeypot"
    assert r["score"]["overall"] == 100 and r["score"]["triaged"] == 1 and r["score"]["counts"]["critical"] == 0


def test_dns_extras_and_refs(rules):
    r = {"meta": {"domain": "x.ch", "checks": {"dns_mail": True}}, "hosts": [], "ips": {},
         "mail": {"mx": ["mx.x.ch"], "ns": ["a", "b"], "errors": ["spf", "caa"],
                  "spf": {"records": []}, "dmarc": {"records": ["v=DMARC1; p=reject; sp=none; rua=mailto:a@x.ch"],
                                                    "tags": {"p": "reject", "sp": "none", "rua": "mailto:a@x.ch"}},
                  "dkim": {"found": ["s1"], "checked": ["s1"], "keys": [{"selector": "s1", "bits": 1024}]},
                  "mta_sts": {"txt": "v=STSv1; id=1", "mode": "enforce"}, "tlsrpt": "v=TLSRPTv1", "caa": [], "dnssec": None},
         "dangling": [{"name": "old.x.ch", "cname": "x.azurewebsites.net", "provider": "Azure App Service", "takeover": True},
                      {"name": "tmp.x.ch", "cname": "gone.partner.ch", "provider": None, "takeover": False}],
         "lookalikes": {"checked": 90, "found": [{"domain": "x.com", "ips": ["198.51.100.9"], "mx": True, "same_ns": False},
                                                 {"domain": "x.li", "ips": [], "mx": False, "same_ns": True}]}}
    r = evaluate(r, rules)
    got = ids(r)
    assert got == {"subdomain_takeover", "dangling_cname", "lookalike_domains", "dmarc_sp_none", "dkim_weak_key"}
    assert "spf_missing" not in got and "caa_missing" not in got       # DNS-Fehler sind kein fehlender Record
    la = by_id(r, "lookalike_domains")["assets"]            # gleiche Nameserver blenden nichts mehr aus
    assert [a["asset"] for a in la] == ["x.com", "x.li"] and "identische Nameserver" in la[1]["evidence"]
    assert by_id(r, "dkim_weak_key")["assets"][0]["asset"] == "s1._domainkey.x.ch"
    t = by_id(r, "subdomain_takeover")
    assert t["refs"]["iso"] == ["A.8.21", "A.8.9"] and t["effort"] == "S" and t["confirmed"] is False and t["sla_days"] == 14


def test_refs_by_port_group(rules):
    r = evaluate(_base({"192.0.2.1": {"ports": [502, 3389, 3306], "vulns": [], "tags": [], "source": "internetdb"}}), rules)
    assert by_id(r, "port_502")["refs"]["iec"] == ["SR 5.1", "SR 5.2", "SR 1.13"] and by_id(r, "port_502")["effort"] == "L"
    assert by_id(r, "port_3389")["refs"]["ikt"] == ["PR.AC-3", "PR.MA-2"]
    assert by_id(r, "port_3306")["refs"]["csf"] == ["PR.IR-01"]


def test_helpers():
    assert js_round(2.5) == 3 and js_round(3.5) == 4 and js_round(84.49) == 84
    assert js_fixed(0.125, 2) == "0.13" and js_fixed(9.8, 1) == "9.8"
    assert cookie_issues("a=1; Secure; HttpOnly; SameSite=Strict") is None
    assert cookie_issues("sid=1; path=/") == "sid (fehlt: Secure, HttpOnly, SameSite)"


def _proxy_result():
    import json
    from pathlib import Path
    data = json.loads((Path(__file__).parent / "fixtures" / "proxy_inspection.json").read_text(encoding="utf-8-sig"))
    return {"meta": {"domain": "example.ch", "checks": {"tls": True, "web": True}}, "hosts": [], "ips": {},
            "tls": data["tls"], "web": data["web"]}


def test_ssl_inspection_is_not_scored(rules):
    """Erfundene Collector-Datei: so sieht das Ergebnis hinter einer Firewall mit SSL-Inspection aus."""
    r = evaluate(_proxy_result(), rules)
    got = ids(r)
    icpt = by_id(r, "tls_interception")
    assert {a["asset"] for a in icpt["assets"]} == {"example.ch", "www.example.ch", "portal.example.ch", "files.example.ch"}
    assert "FG100FTK00000000" in icpt["assets"][0]["evidence"]
    assert not got & {"tls_10", "tls_11", "tls_no_13", "tls_cert_expiring", "tls_cert_untrusted"}
    assert r["score"]["categories"]["tls"]["score"] is None
    # Web-Header gehen durch den Proxy und werden weiter bewertet
    assert {"csp_missing", "powered_by", "server_version", "securitytxt_missing"} <= got


def test_cookie_fragment_ignored(rules):
    r = evaluate(_proxy_result(), rules)
    cookie = by_id(r, "cookie_insecure")
    assert [a["asset"] for a in cookie["assets"]] == ["files.example.ch"]
    assert "lb_route (fehlt: HttpOnly, SameSite)" in cookie["assets"][0]["evidence"]
    assert cookie_issues("Path=/; HttpOnly; Secure", frozenset(rules["cookie_attributes"])) is None


def test_interception_patterns(rules):
    from exposure_check.evaluate import is_intercepted, issuer_matches
    for issuer in ("FG100FTK00000000", "FGT60FTK20012345", "Fortinet_CA_SSL", "Zscaler Intermediate Root CA", "Palo Alto Networks"):
        assert issuer_matches(issuer, rules), issuer
    proxy = {"verified": False, "cert": {"issuer": "FG100FTK00000000", "subject": "a.ch", "sans": ["a.ch", "*.a.ch"]}}
    assert is_intercepted("www.a.ch", proxy, 2, rules)          # Mac: CA nicht vertraut, aber mehrfach
    assert not is_intercepted("www.a.ch", proxy, 1, rules)      # einzelnes, nicht vertrautes Zertifikat
    assert not is_intercepted("x.y.a.ch", proxy, 2, rules)      # Wildcard deckt nur eine Ebene
    portal = {"verified": False, "cert": {"issuer": "FG100FTK00000000", "subject": "FG100FTK00000000", "sans": []}}
    assert not is_intercepted("vpn.a.ch", portal, 1, rules)     # FortiGate-Werkszertifikat am VPN-Portal
    for issuer in ("R11", "E5", "GTS CA 1P5", "Cloudflare Inc ECC CA-3", "Sectigo RSA Domain Validation Secure Server CA",
                   "DigiCert Global G2 TLS RSA SHA256 2020 CA1", "Amazon RSA 2048 M02", "SwissSign RSA TLS DV ICA 2022 - 1",
                   "Microsoft Azure RSA TLS Issuing CA 03", "GlobalSign GCC R6 AlphaSSL CA 2025", ""):
        assert not issuer_matches(issuer, rules), issuer


def test_severe_findings_are_not_diluted_and_few_categories_give_no_grade(rules):
    """Runde 2: KEV auf einem von 30 Systemen darf nicht als A durchgehen, Ed25519 ist kein schwacher Schlüssel."""
    ips = {f"192.0.2.{i}": {"ports": [443], "vulns": [], "tags": [], "source": "internetdb"} for i in range(1, 31)}
    ips["192.0.2.1"]["vulns"] = ["CVE-K"]
    hosts = [{"name": f"h{i}.x.ch", "ips": [f"192.0.2.{i}"]} for i in range(1, 31)]
    r = evaluate(_base(ips, hosts=hosts, cves={"CVE-K": {"cvss": 9.8, "epss": 0.9, "kev": True}}), rules)
    assert r["score"]["capped_by"] == "kev" and r["score"]["grade"] == "C" and by_id(r, "vuln_kev")["sla_days"] == 15
    one = evaluate(_base({"192.0.2.1": {"ports": [21], "vulns": [], "tags": [], "source": "internetdb"}}), rules)
    many = dict(ips); many["192.0.2.1"] = {"ports": [21], "vulns": [], "tags": [], "source": "internetdb"}
    big = evaluate(_base(many, hosts=hosts), rules)
    assert one["score"]["categories"]["netzwerk"]["score"] == 74 and big["score"]["categories"]["netzwerk"]["score"] == 82   # volle 20 Punkte, nicht verdünnt
    ok = evaluate(_base({"192.0.2.1": {"ports": [443], "vulns": [], "tags": [], "source": "internetdb"}}), rules)
    assert ok["score"]["overall"] == 100 and ok["score"]["grade"] is None          # zwei von fünf Kategorien: kein Buchstabe
    m = {"meta": {"domain": "x.ch", "checks": {"dns_mail": True}}, "hosts": [], "ips": {},
         "mail": {"mx": ["mx.x.ch"], "ns": ["a", "b"], "errors": [], "spf": {"records": ["v=spf1 -all"], "all": "-all", "lookups": 0},
                  "dmarc": {"records": ["v=DMARC1; p=reject; rua=mailto:a@x.ch"], "tags": {"p": "reject", "rua": "mailto:a@x.ch"}},
                  "dkim": {"found": ["s1"], "checked": ["s1"], "keys": [{"selector": "s1", "bits": 256, "type": "ed25519"}]},
                  "mta_sts": {"txt": "v=STSv1; id=1", "mode": "enforce"}, "tlsrpt": "v=TLSRPTv1", "caa": ["0 issue \"x\""], "dnssec": True}}
    assert "dkim_weak_key" not in ids(evaluate(m, rules))


def test_triage_only_covers_known_assets(rules):
    ips = {"192.0.2.1": {"ports": [3389], "vulns": [], "tags": [], "source": "internetdb"},
           "192.0.2.2": {"ports": [3389], "vulns": [], "tags": [], "source": "internetdb"}}
    hosts = [{"name": "a.x.ch", "ips": ["192.0.2.1"]}, {"name": "b.x.ch", "ips": ["192.0.2.2"]}]
    f = by_id(evaluate(_base(ips, hosts=hosts), rules), "port_3389")
    first = f["assets"][0]["asset"]
    r = evaluate(_base(ips, hosts=hosts, triage={"port_3389": {"status": "accepted", "assets": [first]}}), rules)
    assert "triage" not in by_id(r, "port_3389") or not by_id(r, "port_3389").get("triage")      # neuer Host: wieder offen
    r = evaluate(_base(ips, hosts=hosts, triage={"port_3389": {"status": "accepted", "assets": [a["asset"] for a in f["assets"]]}}), rules)
    assert by_id(r, "port_3389")["triage"] == "accepted"


def test_failed_lookups_are_not_a_clean_result(rules):
    """Ausfälle dürfen keine gute Note und kein «behoben» ergeben."""
    ok = {"ports": [443], "vulns": [], "tags": [], "source": "internetdb"}
    err = {"ports": [], "vulns": [], "tags": [], "source": "Fehler"}
    hosts = [{"name": f"h{i}.x.ch", "ips": [f"192.0.2.{i}"]} for i in (1, 2, 3)]
    r = evaluate(_base({"192.0.2.1": ok, "192.0.2.2": err, "192.0.2.3": err}, hosts=hosts), rules)
    cats = r["score"]["categories"]
    assert not cats["netzwerk"]["checked"] and not cats["schwachstellen"]["checked"] and r["score"]["grade"] is None
    r = evaluate(_base({"192.0.2.1": ok, "192.0.2.2": ok, "192.0.2.3": ok}, hosts=hosts), rules)
    assert r["score"]["categories"]["netzwerk"]["checked"]
    m = {"meta": {"domain": "x.ch", "checks": {"dns_mail": True}}, "hosts": [], "ips": {},
         "mail": {"mx": ["mx.x.ch"], "ns": ["a", "b"], "errors": ["spf", "dmarc", "caa", "dkim", "mta_sts", "tlsrpt", "ns"], "spf": {"records": []}, "dmarc": {"records": [], "tags": {}},
                  "dkim": {"found": [], "checked": []}, "mta_sts": {"txt": None}, "tlsrpt": None, "caa": [], "dnssec": None}}
    r = evaluate(m, rules)
    assert r["findings"] == [] and not r["score"]["categories"]["dns_mail"]["checked"] and r["score"]["grade"] is None


def test_cdn_pattern_does_not_match_linode(rules):
    import re
    pat = re.compile("|".join(rules["cdn_asn_patterns"]), re.I)
    assert pat.search("AKAMAI-AS, US") and pat.search("CLOUDFLARENET, US")
    assert not pat.search("AKAMAI-LINODE-AP Akamai Connected Cloud, SG") and not pat.search("NOT-CLOUDFLARE-HOSTING")
    assert "amazonaws.com" not in rules["cname_providers"] and "cloudapp.azure.com" not in rules["cname_providers"]


def test_priority_gain_and_ransomware(rules):
    """Priorität aus Schweregrad und Asset-Wert, Wirkung je Massnahme und Ransomware-Anfälligkeit."""
    from exposure_check.evaluate import asset_value
    assert asset_value(["vpn.x.ch"], rules) == "high" and asset_value(["test.x.ch"], rules) == "low"
    assert asset_value(["www.x.ch"], rules) == "medium" and asset_value(["test.x.ch", "mail2.x.ch"], rules) == "high"
    ips = {"192.0.2.1": {"ports": [3389], "vulns": [], "tags": [], "source": "internetdb"},
           "192.0.2.2": {"ports": [3389, 21], "vulns": [], "tags": [], "source": "internetdb"}}
    hosts = [{"name": "vpn.x.ch", "ips": ["192.0.2.1"]}, {"name": "test.x.ch", "ips": ["192.0.2.2"]}]
    r = evaluate(_base(ips, hosts=hosts), rules)
    rdp, ftp = by_id(r, "port_3389"), by_id(r, "port_21")
    assert rdp["priority"] == 1 and rdp["asset_value"] == "high" and {a["value"] for a in rdp["assets"]} == {"high", "low"}
    assert ftp["priority"] == 4 and ftp["asset_value"] == "low"          # hoch auf einem Testsystem
    assert rdp["gain"] > ftp["gain"] >= 0 and all("gain" in f for f in r["findings"])
    rw = r["score"]["ransomware"]
    assert rw["level"] == "hoch" and rw["index"] == 61 and rw["partial"] is True         # 1 - 0.55 * 0.70 = 0.615
    assert [s["label"][:11] for s in rw["signals"]] == ["Fernzugriff", "Dateifreiga"]
    clean = evaluate(_base({"192.0.2.1": {"ports": [443], "vulns": [], "tags": [], "source": "internetdb"}}), rules)
    assert clean["score"]["ransomware"]["index"] == 0 and clean["score"]["ransomware"]["level"] == "keine Anzeichen"
    done = evaluate(_base(ips, hosts=hosts, triage={"port_3389": {"status": "accepted"}}), rules)
    assert by_id(done, "port_3389")["gain"] == 0 and done["score"]["ransomware"]["index"] == 30


def test_deep_checks(rules):
    """Neue Prüfungen ab 1.8: Web-Härtung, offen liegende Dateien, Mail-Transport, DNS und Software ohne Support."""
    raw = {"meta": {"domain": "example.ch", "checks": {"dns_mail": True, "intel": True, "tls": True, "web": True, "active": True}},
           "hosts": [{"name": "example.ch", "ips": ["203.0.113.10"]}, {"name": "jenkins-01.dev.example.ch", "ips": ["203.0.113.10"]},
                     {"name": "shop.example.ch", "ips": ["203.0.113.10"]}, {"name": "detest.example.ch", "ips": ["203.0.113.10"]}],
           "ips": {"203.0.113.10": {"ports": [22, 443], "vulns": [], "tags": [], "source": "internetdb", "hostnames": [],
                                    "cpes": ["cpe:/a:nginx:nginx:1.24.0", "cpe:/a:php:php:7.4.3"]},
                   "203.0.113.11": {"ports": [443], "vulns": [], "tags": [], "source": "internetdb", "hostnames": [], "cpes": ["cpe:/a:php:php:8.3.2"]}},
           "cves": {}, "tls": {},
           "active": {"hosts": {"203.0.113.10": [{"port": 22, "service": "ssh", "product": "OpenSSH_7.4", "source": "connect"}]}},
           "mail": {"mx": ["mx1.example.ch"], "ns": ["ns1.example.ch", "ns2.example.ch"], "spf": {"records": ["v=spf1 -all"], "all": "-all"},
                    "dmarc": {"records": ["v=DMARC1; p=reject; rua=mailto:a@example.ch"], "tags": {"p": "reject", "rua": "mailto:a@example.ch"}},
                    "dkim": {"found": ["s1"], "checked": ["s1"], "keys": []}, "mta_sts": {"txt": "v=STSv1; id=1", "mode": "enforce"}, "tlsrpt": "v=TLSRPTv1",
                    "caa": ["0 issue \"letsencrypt.org\""], "dnssec": True, "errors": [],
                    "mx_ptr": [{"host": "mx1.example.ch", "ip": "203.0.113.25", "ptr": False}],
                    "ns_ips": {"ns1.example.ch": ["203.0.113.53"], "ns2.example.ch": ["203.0.113.54"]}},
           "axfr": {"ns1.example.ch": {"allowed": True, "records": 214}, "ns2.example.ch": {"allowed": False}},
           "smtp": {"mx1.example.ch": {"starttls": True, "version": "TLSv1", "verified": False, "verify_error": "certificate has expired"},
                    "mx9.example.ch": {"starttls": False}},
           "web": {"example.ch": {
               "host": "example.ch", "https": True, "status": 200, "final_url": "https://example.ch/", "same_site": True,
               "headers": {"strict-transport-security": "max-age=31536000", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer",
                           "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline' *; frame-ancestors 'none'"},
               "cookies": [], "http": {"status": 301, "location": "https://example.ch/", "redirects_https": True}, "security_txt": True,
               "security_txt_expired": True, "trace": True, "robots": ["/admin/"], "cors": {"origin": "https://exposure-check.invalid", "credentials": True},
               "page": {"generator": "TYPO3 CMS 11.5", "mixed": ["script http://cdn.example.net/a.js"], "no_sri": ["cdn.example.net"],
                        "libs": [{"name": "jquery", "version": "1.12.4"}, {"name": "bootstrap", "version": "5.3.0"}]},
               "exposed": [{"kind": "env", "path": "/.env"}, {"kind": "repo", "path": "/.git/HEAD"}, {"kind": "listing", "path": "/files/"}]}}}
    res = evaluate(raw, rules)
    by = {f["id"]: f for f in res["findings"]}
    for fid in ("sensitive_hosts", "mx_no_ptr", "ns_same_network", "zone_transfer", "smtp_no_starttls", "smtp_tls_old", "smtp_cert_invalid",
                "csp_weak", "cors_reflect", "mixed_content", "sri_missing", "cms_version", "js_lib_outdated", "robots_sensitive",
                "securitytxt_expired", "http_trace", "exposed_env", "exposed_repo", "dir_listing", "eol_product"):
        assert fid in by, fid
    assert [a["asset"] for a in by["sensitive_hosts"]["assets"]] == ["jenkins-01.dev.example.ch"]        # shop und detest sind keine Treffer
    assert "unsafe-inline" in by["csp_weak"]["assets"][0]["evidence"] and "Wildcard" in by["csp_weak"]["assets"][0]["evidence"]
    assert "jQuery 1.12.4" in by["js_lib_outdated"]["assets"][0]["evidence"] and "Bootstrap" not in by["js_lib_outdated"]["assets"][0]["evidence"]
    assert [a["asset"] for a in by["eol_product"]["assets"]] == ["203.0.113.10"] and "PHP bis 8.1" in by["eol_product"]["assets"][0]["evidence"]
    assert by["eol_product"]["confirmed"] is False
    assert "[aktiv bestätigt]" in by["port_22"]["assets"][0]["evidence"] and "OpenSSH_7.4" in by["port_22"]["assets"][0]["evidence"]
    assert [a["asset"] for a in by["smtp_no_starttls"]["assets"]] == ["mx9.example.ch"]
    assert by["exposed_env"]["severity"] == "critical" and res["score"]["overall"] <= 64 and by["exposed_env"]["sla_days"] == 2
    assert any("Zugangsdaten" in s["label"] for s in res["score"]["ransomware"]["signals"])
    # Ohne die Befunde aus der Tiefenprüfung bleibt nichts davon stehen
    for k in ("axfr", "smtp"):
        raw.pop(k)
    raw["web"]["example.ch"].pop("exposed"); raw["web"]["example.ch"].pop("trace")
    raw.pop("findings"); raw.pop("score")
    ids = {f["id"] for f in evaluate(raw, rules)["findings"]}
    assert not ids & {"zone_transfer", "smtp_no_starttls", "exposed_env", "exposed_repo", "dir_listing", "http_trace"}
