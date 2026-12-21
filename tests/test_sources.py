"""Weitere Quellen: Datenlecks, Mail-Blacklists, Schadsoftware-Liste und Cloud-Speicher."""
import copy
import json
import shutil
import subprocess

import pytest

import mockdata as M
from exposure_check import WEB_DIR, sources as S
from exposure_check.evaluate import evaluate
from test_history import compare, labels
from test_parity import run_js

NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node nicht installiert")
HOSTS = [{"name": "files.x.ch", "ips": ["192.0.2.5"], "cname": ["c.storage.googleapis.com"], "provider": "Google"},
         {"name": "a.x.ch", "ips": ["192.0.2.6"], "cname": ["x-web.s3-website.eu-central-1.amazonaws.com"], "provider": None},
         {"name": "b.x.ch", "ips": ["192.0.2.7"], "cname": ["my.cdn.s3.eu-west-1.amazonaws.com"], "provider": None},
         {"name": "c.x.ch", "ips": ["192.0.2.8"], "cname": ["xspeicher.blob.core.windows.net"], "provider": None}]
MAIL = {"mx_ptr": [{"host": "mail.x.ch", "ip": "192.0.2.1", "ptr": True}, {"host": "mx.provider.net", "ip": "198.51.100.1", "ptr": True}],
        "spf": {"records": ["v=spf1 ip4:192.0.2.2 +ip4:192.0.2.3/32 ip4:203.0.113.0/24 -ip4:192.0.2.4 ip4:999.1.1.1 include:x.net -all"]}}
IPS = {"192.0.2.5": {"ports": [25]}, "192.0.2.6": {"ports": [587]}, "192.0.2.7": {"ports": [25], "shared": True}, "192.0.2.8": {"ports": [443]},
       "192.0.2.9": {"ports": [465], "cdn": True}}


def rep(**kw):
    base = {"breaches": {"ok": True, "list": []}, "mail": {"ok": True, "ips": [], "zones": ["SpamCop"], "dead": []},
            "domains": {"ok": True, "own": [], "lookalikes": []}, "buckets": {"ok": True, "checked": 1, "errors": 0, "found": []}}
    return {**base, **kw}


@needs_node
def test_helpers_match_in_browser_and_python(rules):
    cfg = rules["sources"]
    text = "# Kopf\nx.ch\r\nshop.x.ch\nboese.y.ch\nch\n"
    names = {"www.shop.x.ch": S.wanted_names("www.shop.x.ch", "x.ch"), "y.ch": ["y.ch"], "constructor": ["constructor"]}
    cn = [["s3-r-w.eu-west-1.amazonaws.com"], ["s3-1-w.amazonaws.com", "s3-w.us-east-1.amazonaws.com"], ["s3-r-w.us-east-1.amazonaws.com"], [],
          ["s3-w.eu-central-1.amazonaws.com"], ["s3-us-west-2-w.amazonaws.com"], ["s3-3-w.amazonaws.com"]]
    breaches = M.BREACHES + [{"Title": "Alt", "Domain": "EXAMPLE.ch", "BreachDate": "2012-01-01", "PwnCount": 5, "IsVerified": False}, {"Title": "Andere", "Domain": "other.ch"}]
    py = [S.mail_ips("x.ch", MAIL, HOSTS, IPS), S.bucket_names("x.ch", "x", HOSTS, cfg), S.listed_domains(text, names), [S.s3_region(c) for c in cn],
          S.parse_breaches(breaches, "example.ch"), [S.is_listed([ip]) for ip in ("127.0.0.2", "127.0.0.1", "127.255.255.254", "192.0.2.1", "127.0.1.4")]]
    script = r"""
const dir = process.argv[process.argv.length - 1]; globalThis.ECExtras = require(dir + '/extras.js');
const s = require(dir + '/sources.js')._internal, i = JSON.parse(require('fs').readFileSync(0, 'utf8'));
process.stdout.write(JSON.stringify([s.mailIps('x.ch', i.mail, i.hosts, i.ips), s.bucketNames('x.ch', 'x', i.hosts, i.cfg), s.listedDomains(i.text, i.names), i.cn.map(s.s3Region),
  s.parseBreaches(i.breaches, 'example.ch'), ['127.0.0.2', '127.0.0.1', '127.255.255.254', '192.0.2.1', '127.0.1.4'].map(x => s.isListed([x]))]));"""
    proc = subprocess.run([NODE, "-e", script, str(WEB_DIR)], capture_output=True, text=True, check=True,
                          input=json.dumps({"mail": MAIL, "hosts": HOSTS, "ips": IPS, "cfg": cfg, "text": text, "names": names, "cn": cn, "breaches": breaches}))
    assert json.loads(proc.stdout) == py
    # Fremde Mailserver, ganze Netze, CDN, geteilte und Anbieter-Adressen werden nicht angelastet
    assert [x["ip"] for x in py[0]] == ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.6"]
    own = {(b["kind"], b["name"]) for b in py[1] if b["own"]}
    assert own == {("gcs", "files.x.ch"), ("s3", "x-web"), ("s3", "my.cdn"), ("azure", "xspeicher"), ("gcs", "x.ch"), ("gcs", "www.x.ch")}
    assert py[2] == ["www.shop.x.ch"] and py[3] == ["eu-west-1", None, None, None, "eu-central-1", "us-west-2", "eu-west-1"]
    assert [b["name"] for b in py[4]] == ["Example Shop", "Alt"] and py[4][1]["verified"] is False
    assert py[5] == [True, False, False, False, True]


@needs_node
def test_evaluation_parity_and_severity(sample_raw, rules):
    raw = copy.deepcopy(sample_raw)
    leaks = [{"name": f"Leck {i}", "date": "2020-01-0%d" % i if i else "", "count": i, "classes": [], "verified": True} for i in range(8)]
    before = evaluate(copy.deepcopy(raw), rules)
    raw["reputation"] = rep(
        breaches={"ok": True, "list": leaks},
        mail={"ok": True, "zones": ["A", "B"], "dead": [], "ips": [{"ip": "192.0.2.1", "why": "im SPF-Eintrag", "lists": ["A", "B"]}, {"ip": "192.0.2.2", "why": "x", "lists": ["A"]},
                                                                   {"ip": "192.0.2.3", "why": "x", "lists": []}]},
        domains={"ok": True, "own": ["shop.example.ch"], "lookalikes": ["exarnple.ch"]},
        buckets={"ok": True, "checked": 9, "errors": 0, "found": [
            {"kind": "gcs", "name": "example.ch", "own": True, "access": ["list"]}, {"kind": "s3", "name": "web", "own": True, "access": ["list", "write"]},
            {"kind": "gcs", "name": "example-dev", "own": False, "access": ["write"]}, {"kind": "azure", "name": "example", "own": False, "access": None},
            {"kind": "gcs", "name": "example-zu", "own": True, "access": []}]})
    js, py = run_js(copy.deepcopy(raw)), evaluate(copy.deepcopy(raw), rules)
    assert js["findings"] == py["findings"] and js["score"] == py["score"]
    f = {x["id"]: x for x in py["findings"]}
    assert {k: f[k]["severity"] for k in ("breach_known", "mail_ip_blocklisted", "mail_ip_listed_once", "domain_blocklisted", "lookalike_blocklisted", "bucket_public_write",
                                          "bucket_public_list", "bucket_guess_open")} == {
        "breach_known": "info", "mail_ip_blocklisted": "medium", "mail_ip_listed_once": "info", "domain_blocklisted": "high", "lookalike_blocklisted": "info",
        "bucket_public_write": "critical", "bucket_public_list": "medium", "bucket_guess_open": "info"}
    assert "und 2 weitere" in f["breach_known"]["assets"][0]["evidence"] and f["bucket_public_write"]["sla_days"] == 2
    assert not f["domain_blocklisted"]["confirmed"] and f["bucket_public_write"]["confirmed"]
    assert [a["asset"] for a in f["bucket_public_list"]["assets"]] == ["gs://example.ch/"]
    # Was die Firma nicht zu verantworten hat oder nur geraten ist, ändert die Note nicht
    raw["reputation"].update(domains=rep()["domains"], buckets={"ok": True, "checked": 1, "errors": 0, "found": [{"kind": "gcs", "name": "example-dev", "own": False, "access": ["write"]}]},
                             mail=rep()["mail"])
    assert evaluate(raw, rules)["score"]["overall"] == before["score"]["overall"]


@needs_node
def test_history_counts_only_comparable_sources(sample_raw):
    def scan(mail):
        raw = copy.deepcopy(sample_raw)
        raw["meta"].setdefault("sources", {})
        raw["reputation"] = rep(mail=mail) if mail else None
        return raw
    hit = {"ok": True, "zones": ["A", "B"], "dead": [], "ips": [{"ip": "192.0.2.1", "why": "x", "lists": ["A", "B"]}]}
    clean = {**hit, "ips": [{"ip": "192.0.2.1", "why": "x", "lists": []}]}
    title = "Mailserver steht auf mehreren Spam-Blacklists"
    d = compare(scan(clean), scan(hit))["groups"]["findings"]
    assert title in labels(d["added"])
    d = compare(scan(hit), scan(clean))["groups"]["findings"]
    assert title in labels(d["removed"])
    d = compare(scan(None), scan(hit))["groups"]["findings"]                       # alter Scan kannte die Quelle nicht
    assert title in labels(d["first"]) and title not in labels(d["added"])
    d = compare(scan(hit), scan({**clean, "zones": ["A"], "dead": ["B"]}))["groups"]["findings"]      # eine Liste ausgefallen
    assert title in labels(d["lost"]) and title not in labels(d["removed"])


class Headers(M.Resp):
    def __init__(self, status, region=None):
        super().__init__(status, {})
        self.headers = {"x-amz-bucket-region": region} if region else {}


def test_s3_access_follows_region_and_reads_no_names():
    calls = []

    class Session:
        def get(self, url, **kw):
            calls.append(url)
            if "eu-west-1" in url:
                return Headers(200)
            return {"weg": Headers(404), "zu": Headers(403, "us-east-1"), "offen": Headers(301, "eu-west-1")}[url.split("/")[3]]
    assert S.s3_access(Session(), "weg") is None and S.s3_access(Session(), "zu") == {"access": []} and S.s3_access(Session(), "offen") == {"access": ["list"]}
    assert all("max-keys=0" in u for u in calls)


def test_failed_sources_are_no_all_clear(rules):
    class Down:
        def get(self, *a, **kw):
            return M.Resp(503, {})

    class NoDns(M.ZoneDNS):
        def _ans(self, name, t):
            return []

        def is_err(self, name, rtype):
            return True
    ips = {"203.0.113.10": {"ports": [25]}}
    out, status = S.collect_sources("example.ch", rules, NoDns(), Down(), mail={}, hosts=[{"name": "example.ch", "ips": ["203.0.113.10"]}], ips=ips, lookalikes=None)
    assert [out[k]["ok"] for k in ("breaches", "mail", "domains", "buckets")] == [False] * 4
    assert all(v.startswith("Fehler") for v in status.values())
