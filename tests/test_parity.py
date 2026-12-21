"""Python- und JavaScript-Bewertung müssen identische Ergebnisse liefern."""
import copy
import json
import shutil
import subprocess

import pytest

from exposure_check import WEB_DIR
from exposure_check.evaluate import evaluate

NODE = shutil.which("node")

SCRIPT = r"""
const fs = require('fs');
const engine = require(process.argv[process.argv.length - 1] + '/engine.js');
const rules = JSON.parse(fs.readFileSync(process.argv[process.argv.length - 1] + '/rules.json', 'utf8'));
const data = JSON.parse(fs.readFileSync(0, 'utf8'));
const r = engine.evaluate(data, rules);
process.stdout.write(JSON.stringify({findings: r.findings, score: r.score}));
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
@pytest.mark.parametrize("mutation", ["no_mail", "browser_mode", "good_mail", "spf_variants", "v2_extras", "no_data"])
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
    elif mutation == "no_data":
        for rec in raw["ips"].values():
            rec["source"] = "Fehler"
            rec["ports"], rec["vulns"], rec["tags"] = [], [], []
        raw["active"] = None
        raw["tls"], raw["web"] = {}, {}
    js = run_js(copy.deepcopy(raw))
    py = evaluate(copy.deepcopy(raw), rules)
    assert js["findings"] == py["findings"]
    assert js["score"] == py["score"]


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
