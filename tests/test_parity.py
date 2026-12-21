"""Python- und JavaScript-Bewertung müssen identische Ergebnisse liefern."""
import copy
import json
import shutil
import subprocess

import pytest

from exposure_check import WEB_DIR
from exposure_check.evaluate import evaluate

NODE = shutil.which("node")


def deep_extras():
    """Daten aus der Tiefenprüfung des lokalen Sammlers: Zonentransfer und SMTP."""
    return {"axfr": {"ns1.example.ch": {"allowed": True, "records": 214}, "ns2.example.ch": {"allowed": False, "records": 0}},
            "smtp": {"mx1.example.ch": {"starttls": False}, "mx2.example.ch": {"starttls": True, "version": "TLSv1.1", "verified": False, "verify_error": "self-signed certificate"},
                     "mx3.example.ch": {"starttls": True, "version": "TLSv1.3", "verified": True}}}

SCRIPT = r"""
const fs = require('fs');
const engine = require(process.argv[process.argv.length - 1] + '/engine.js');
const rules = JSON.parse(fs.readFileSync(process.argv[process.argv.length - 1] + '/rules.json', 'utf8'));
const data = JSON.parse(fs.readFileSync(0, 'utf8'));
const r = engine.evaluate(data, rules);
process.stdout.write(JSON.stringify({findings: r.findings, score: r.score, hosting: r.hosting}));
"""


def run_js(raw):
    proc = subprocess.run([NODE, "-e", SCRIPT, str(WEB_DIR)], input=json.dumps(raw), capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


@pytest.mark.skipif(NODE is None, reason="node nicht installiert")
def test_parity_sample(sample_raw, rules):
    js = run_js(copy.deepcopy(sample_raw))
    py = evaluate(copy.deepcopy(sample_raw), rules)
    assert js["findings"] == py["findings"]
    assert js["score"] == py["score"]


@pytest.mark.skipif(NODE is None, reason="node nicht installiert")
@pytest.mark.parametrize("mutation", ["no_mail", "browser_mode", "good_mail", "spf_variants", "v2_extras", "no_data", "deep_checks", "shared_hosting"])
def test_parity_variants(sample_raw, rules, mutation):
    raw = copy.deepcopy(sample_raw)
    if mutation == "no_mail":
        raw["mail"] = None
    elif mutation == "browser_mode":
        raw["meta"]["checks"].update(tls=False, web=False, active=False)
        raw["tls"], raw["web"], raw["active"] = {}, {}, None
    elif mutation == "good_mail":
        raw["mail"]["spf"] = {"records": ["v=spf1 -all"], "all": "-all", "lookups": 0}
        raw["mail"]["dmarc"] = {"records": ["v=DMARC1; p=reject; pct=+100; rua=mailto:a@b.ch"], "tags": {"p": "reject", "pct": "+100", "rua": "mailto:a@b.ch"}}
        raw["mail"]["mx"] = []
    elif mutation == "spf_variants":
        raw["mail"]["spf"] = {"records": ["v=spf1 +all", "v=spf1 -all"], "all": None, "lookups": 0}
        raw["mail"]["dmarc"] = {"records": ["v=DMARC1; p=bogus"], "tags": {"p": "bogus"}}
    elif mutation == "v2_extras":
        raw["triage"] = {"port_3306": {"status": "accepted", "note": "nur intern genutzt"}, "hsts_missing": {"status": "false_positive"}}
        raw["dangling"] = [{"name": "old.example.ch", "cname": "x.azurewebsites.net", "provider": "Azure App Service", "takeover": True},
                           {"name": "tmp.example.ch", "cname": "weg.partner.ch", "provider": None, "takeover": False}]
        raw["lookalikes"] = {"checked": 50, "found": [{"domain": "exarnple.ch", "ips": ["192.0.2.7"], "mx": True, "same_ns": False},
                                                       {"domain": "example.li", "ips": [], "mx": False, "same_ns": True}]}
        raw["mail"]["errors"] = ["caa", "mx"]
        raw["mail"]["spf"]["ptr"] = True
        raw["mail"]["dkim"] = {"found": ["s1"], "checked": ["s1"], "keys": [{"selector": "s1", "bits": 1024}, {"selector": "s2", "bits": 2048}]}
        raw["mail"]["dmarc"] = {"records": ["v=DMARC1; p=quarantine; sp=none"], "tags": {"p": "quarantine", "sp": "none"}}
        raw["ips"]["203.0.113.20"]["shared"] = True
        raw["ips"]["203.0.113.30"]["blocklisted"] = True
        raw["ips"]["192.0.2.200"] = {"ports": [5900], "vulns": [], "tags": [], "source": "internetdb", "manual": True, "shared": True}
        raw["hosts"][0]["provider"] = "Hostpoint"
        raw["cves"]["CVE-2021-41773"]["ransomware"] = True
    elif mutation == "deep_checks":
        raw.update(deep_extras())
        raw["mail"]["mx_ptr"] = [{"host": "mx1.example.ch", "ip": "203.0.113.25", "ptr": False}, {"host": "mx2.example.ch", "ip": "203.0.113.26", "ptr": True},
                                 {"host": "mx3.example.ch", "ip": "203.0.113.27", "ptr": None}]
        raw["mail"]["ns_ips"] = {"ns2.example.ch": ["203.0.113.54"], "ns1.example.ch": ["203.0.113.53"], "ns3.example.ch": []}
        raw["hosts"].append({"name": "jenkins-01.dev.example.ch", "ips": ["203.0.113.10"], "cname": [], "provider": None})
        raw["hosts"].append({"name": "produktion.example.ch", "ips": ["203.0.113.10"], "cname": [], "provider": None})
        raw["ips"]["203.0.113.10"]["cpes"] = ["cpe:/a:apache:http_server:2.4.49", "cpe:/a:php:php:7.4.3", "cpe:/a:openssl:openssl:1.0.2k"]
        raw["ips"]["203.0.113.20"]["cpes"] = ["cpe:/a:microsoft:internet_information_services:10.0", "cpe:/a:php:php:8.3.1"]
        raw["active"]["hosts"]["203.0.113.10"] = [{"port": 3306, "service": "mysql", "product": "MySQL 5.7.31", "version": None, "source": "connect"},
                                                   {"port": 22, "service": "ssh", "product": "OpenSSH_7.4", "version": None, "source": "connect"}]
        w = raw["web"]["example.ch"]
        w["headers"]["content-security-policy"] = "default-src 'self'; SCRIPT-SRC 'self' 'unsafe-inline'  'unsafe-eval' https:;  script-src 'none'"
        w.update(cors={"origin": "https://exposure-check.invalid", "credentials": True}, trace=True, security_txt_expired=True,
                 robots=["/admin/", "/backup/"],
                 page={"generator": "WordPress 6.2.1", "mixed": ["script http://cdn.example.net/a.js", "form http://example.ch/login"],
                       "no_sri": ["cdn.example.net", "code.jquery.com"],
                       "libs": [{"name": "jquery", "version": "1.12.4"}, {"name": "bootstrap", "version": "4.1.3"}, {"name": "lodash", "version": "4.17.21"},
                                {"name": "angularjs", "version": "1.8.2"}, {"name": "unbekannt", "version": "1.0"}]},
                 exposed=[{"kind": "repo", "path": "/.git/HEAD"}, {"kind": "env", "path": "/.env"}, {"kind": "debug", "path": "/server-status"},
                          {"kind": "debug", "path": "/phpinfo.php"}, {"kind": "listing", "path": "/uploads/"}, {"kind": "admin", "path": "/wp-login.php"},
                          {"kind": "backup", "path": "/backup.zip"}, {"kind": "fremd", "path": "/x"}])
        raw["web"]["www.example.ch"]["cors"] = {"origin": "*", "credentials": False}
        raw["web"]["www.example.ch"]["page"] = {"generator": "Hugo", "mixed": [], "no_sri": [], "libs": [{"name": "jquery", "version": "3.7.1"}]}
    elif mutation == "shared_hosting":
        cpanel = [21, 22, 110, 443, 2082, 2083, 2086, 2087, 2095, 2096, 3306, 5432]
        raw["ips"]["203.0.113.10"]["ports"] = [443, 3306]
        for i, extra in enumerate([{}, {"shared": True}, {"manual": True}, {"manual": True, "shared": True}, {"cdn": True},
                                   {"shared": True, "ports": [3306, 3389]}, {"ports": [2083, 5432]}]):
            raw["ips"]["192.0.2.%d" % (i + 1)] = {"ports": cpanel, "vulns": [], "tags": [], "source": "internetdb", **extra}
        raw["active"]["hosts"]["192.0.2.9"] = [{"port": p, "product": None, "version": None, "source": "connect"} for p in (2082, 2083, 3306)]
        only = copy.deepcopy(raw)                       # ohne eigene Server: milder bewertet
        only["ips"] = {ip: only["ips"][ip] for ip in ("192.0.2.1", "192.0.2.2", "192.0.2.4")}
        only["active"] = None
        js, py = run_js(copy.deepcopy(only)), evaluate(only, rules)
        assert js["findings"] == py["findings"] and js["score"] == py["score"] and js["hosting"] == py["hosting"]
        assert {f["severity"] for f in py["findings"] if f["id"] in ("port_3306", "port_5432", "port_21")} == {"medium"}
    elif mutation == "no_data":
        for rec in raw["ips"].values():
            rec["source"] = "Fehler"
            rec["ports"], rec["vulns"], rec["tags"] = [], [], []
        raw["active"] = None
        raw["tls"], raw["web"] = {}, {}
    js = run_js(copy.deepcopy(raw))
    py = evaluate(copy.deepcopy(raw), rules)
    assert js["findings"] == py["findings"]
    assert js["score"] == py["score"] and js["hosting"] == py["hosting"]


@pytest.mark.skipif(NODE is None, reason="node nicht installiert")
def test_parity_powershell_proxy_file(rules):
    from pathlib import Path
    data = json.loads((Path(__file__).parent / "fixtures" / "proxy_inspection.json").read_text(encoding="utf-8-sig"))
    raw = {"meta": {"domain": "example.ch", "checks": {"dns_mail": True, "intel": True, "tls": True, "web": True}},
           "hosts": [], "ips": {}, "tls": data["tls"], "web": data["web"]}
    js = run_js(copy.deepcopy(raw))
    py = evaluate(copy.deepcopy(raw), rules)
    assert js["findings"] == py["findings"] and js["score"] == py["score"]


@pytest.mark.skipif(NODE is None, reason="node nicht installiert")
def test_diff_does_not_call_unchecked_findings_resolved(rules):
    """Fällt die Datenquelle aus, sind verschwundene Findings «nicht prüfbar», nicht «behoben»."""
    script = r"""
const fs = require('fs');
const dir = process.argv[process.argv.length - 1];
const engine = require(dir + '/engine.js');
const rules = JSON.parse(fs.readFileSync(dir + '/rules.json', 'utf8'));
const base = {meta: {domain: 'x.ch', checks: {intel: true}}, hosts: [{name: 'x.ch', ips: ['192.0.2.1']}], cves: {}};
const before = engine.evaluate(Object.assign({}, base, {ips: {'192.0.2.1': {ports: [3389], vulns: [], tags: [], source: 'internetdb'}}}), rules);
const failed = engine.evaluate(Object.assign({}, base, {ips: {'192.0.2.1': {ports: [], vulns: [], tags: [], source: 'Fehler'}}}), rules);
const fixed = engine.evaluate(Object.assign({}, base, {ips: {'192.0.2.1': {ports: [], vulns: [], tags: [], source: 'internetdb'}}}), rules);
const keys = engine.findingKeys(before);
const gone = engine.evaluate(Object.assign({}, base, {hosts: [{name: 'x.ch', ips: ['192.0.2.9']}], ips: {'192.0.2.9': {ports: [], vulns: [], tags: [], source: 'internetdb'}}}), rules);
process.stdout.write(JSON.stringify({a: engine.diff(keys, before.score.overall, failed, rules), b: engine.diff(keys, before.score.overall, fixed, rules),
                                     c: engine.diff(keys, before.score.overall, gone, rules),
                                     ck: engine.cookieIssues('=; Path=/', []), ok: engine.cookieIssues('sid=1; Path=/', [])}));
"""
    out = json.loads(subprocess.run([NODE, "-e", script, str(WEB_DIR)], capture_output=True, text=True, check=True).stdout)
    assert out["a"]["resolved"] == [] and len(out["a"]["unknown"]) == 1 and out["a"]["delta"] is None
    assert len(out["b"]["resolved"]) == 1 and out["b"]["unknown"] == []
    assert out["ck"] is None and "fehlt" in out["ok"]
    # Das System wurde diesmal gar nicht gefunden: nicht behoben, sondern nicht prüfbar
    assert out["c"]["resolved"] == [] and len(out["c"]["unknown"]) == 1


@pytest.mark.skipif(NODE is None, reason="node nicht installiert")
def test_shared_address_heuristic_matches():
    from exposure_check.extras import is_shared
    cases = [(["a.x.ch", "x.io", "www.x.io", "mail.x.io", "shop.x.io", "host1.static.hoster.com"], False),   # eigene Zweitdomain + rDNS
             (["a.ch", "b.de", "c.com", "d.org"], True), (["a.ch", "b.de", "c.com"], False), ([], False)]
    script = "const x = require(process.argv[process.argv.length - 1] + '/extras.js');" \
             "const c = JSON.parse(require('fs').readFileSync(0, 'utf8'));" \
             "process.stdout.write(JSON.stringify(c.map(h => x.isShared(h, 'x.ch'))));"
    js = json.loads(subprocess.run([NODE, "-e", script, str(WEB_DIR)], input=json.dumps([c[0] for c in cases]),
                                   capture_output=True, text=True, check=True).stdout)
    assert js == [c[1] for c in cases] == [is_shared(c[0], "x.ch") for c in cases]
