"""Gemeinsame Testdaten für Browser-E2E (gemockte APIs) und Python-Scanner (Fake-DNS, Fake-Session).

Beide Sammler müssen aus denselben Daten dieselben Findings und Noten ableiten.
"""
import json

DKIM_1024 = "A" * 216
ZONE = {
    ("example.ch", 1): [(1, "203.0.113.10")],
    ("www.example.ch", 1): [(1, "203.0.113.10")],
    ("vpn.example.ch", 1): [(1, "203.0.113.20")],
    ("scada.example.ch", 1): [(1, "203.0.113.30")],
    ("cdn.example.ch", 1): [(5, "d111.cloudfront.net."), (1, "198.51.100.5")],
    ("shop.example.ch", 1): [(5, "shops.myshopify.com."), (1, "198.51.100.77")],
    ("intern.example.ch", 1): [(1, "10.0.0.5")],
    ("mail.example.ch", 1): [(1, "203.0.113.10")],
    ("old.example.ch", 1): [(5, "gone-app.azurewebsites.net.")],
    ("notexample.ch", 1): [(1, "192.0.2.99")],
    ("example.ch", 15): [(15, "10 mx1.provider.net."), (15, "20 notexample.ch."), (15, "30 mail.example.ch.")],
    ("example.ch", 2): [(2, "ns1.provider.net.")],
    ("example.ch", 16): [(16, '"v=spf1 include:_spf.provider.net include:spf.protection.outlook.com ~all"'),
                         (16, '"google-site-verification=abc"'), (16, '"MS=ms12345678"')],
    ("_spf.provider.net", 16): [(16, '"v=spf1 ip4:192.0.2.0/24 include:a.provider.net include:b.provider.net -all"')],
    ("_dmarc.example.ch", 16): [(16, '"v=DMARC1; p=none; rua=mailto:dmarc@example.ch"')],
    ("selector1._domainkey.example.ch", 16): [(5, "selector1-example-ch._domainkey.x.onmicrosoft.com."),
                                               (16, '"v=DKIM1; k=rsa; " "p=%s"' % DKIM_1024)],
    ("example.ch", 257): [(257, "\\# 22 00 05 69 73 73 75 65 6c 65 74 73 65 6e 63 72 79 70 74 2e 6f 72 67")],
    ("10.113.0.203.origin.asn.cymru.com", 16): [(16, '"64500 | 203.0.113.0/24 | CH | ripencc | 2020-01-01"')],
    ("20.113.0.203.origin.asn.cymru.com", 16): [(16, '"64500 | 203.0.113.0/24 | CH | ripencc | 2020-01-01"')],
    ("as64500.asn.cymru.com", 16): [(16, '"64500 | CH | ripencc | 2020-01-01 | EXAMPLE-NET, CH"')],
    # ähnliche Domains: eine fremde mit Mailserver, eine eigene (gleiche Nameserver)
    ("exarnple.ch", 2): [(2, "ns1.fremd.net.")], ("exarnple.ch", 1): [(1, "192.0.2.50")], ("exarnple.ch", 15): [(15, "10 mx.exarnple.ch.")],
    ("example.com", 2): [(2, "ns1.provider.net.")],
    # Mail-Blacklists: SpamCop und DroneBL antworten richtig, PSBL lehnt die Abfrage ab, die übrigen fehlen
    ("2.0.0.127.bl.spamcop.net", 1): [(1, "127.0.0.2")], ("2.0.0.127.dnsbl.dronebl.org", 1): [(1, "127.0.0.1")],
    ("2.0.0.127.psbl.surriel.com", 1): [(1, "127.255.255.254")], ("10.113.0.203.psbl.surriel.com", 1): [(1, "127.255.255.254")],
    ("10.113.0.203.bl.spamcop.net", 1): [(1, "127.0.0.2")], ("10.113.0.203.dnsbl.dronebl.org", 1): [(1, "127.0.0.3")],
    # Cloud-Speicher: ein S3-Bucket ausserhalb von us-east-1 und ein Azure-Konto, erfundene Namen landen auf s3-1-w
    ("example-backup.s3.amazonaws.com", 1): [(5, "s3-w.eu-central-1.amazonaws.com."), (1, "192.0.2.77")],
    ("example-dev.s3.amazonaws.com", 1): [(5, "s3-1-w.amazonaws.com."), (1, "192.0.2.78")],
    ("exampledata.blob.core.windows.net", 1): [(5, "blob.zrh20.store.core.windows.net."), (1, "192.0.2.79")],
    # zweite Domain für den Vergleich
    ("other.ch", 1): [(1, "203.0.113.99")], ("other.ch", 2): [(2, "ns1.x.net."), (2, "ns2.x.net.")],
    ("other.ch", 16): [(16, '"v=spf1 -all"')], ("_dmarc.other.ch", 16): [(16, '"v=DMARC1; p=reject; rua=mailto:a@other.ch"')],
}
NXDOMAIN = {"old.example.ch"}        # CNAME vorhanden, Ziel existiert nicht
INTERNETDB = {
    "203.0.113.10": {"ip": "203.0.113.10", "ports": [22, 80, 443, 3306], "tags": ["eol-product"], "hostnames": ["example.ch"], "cpes": [], "vulns": ["CVE-2021-41773", "CVE-2023-0001"]},
    "203.0.113.20": {"ip": "203.0.113.20", "ports": [443, 3389], "tags": ["self-signed"], "hostnames": [], "cpes": [], "vulns": []},
    "203.0.113.30": {"ip": "203.0.113.30", "ports": [502], "tags": ["ics"], "hostnames": [], "cpes": [], "vulns": []},
    "198.51.100.5": {"ip": "198.51.100.5", "ports": [80, 443], "tags": ["cdn"], "hostnames": [], "cpes": [], "vulns": []},
    "198.51.100.77": {"ip": "198.51.100.77", "ports": [80, 443, 8080, 2083], "tags": [], "hostnames": [], "cpes": [], "vulns": ["CVE-2023-0001"]},
    "203.0.113.99": {"ip": "203.0.113.99", "ports": [80, 443], "tags": [], "hostnames": ["other.ch"], "cpes": [], "vulns": []},
}
CVES = {
    "CVE-2021-41773": {"cvss": 7.5, "epss": 0.97, "kev": True, "ransomware": True, "summary": "Path traversal"},
    "CVE-2023-0001": {"cvss": 9.8, "epss": 0.1, "kev": False, "ransomware": False, "summary": "x"},
}
KEV = {"catalogVersion": "2026.12.18", "vulnerabilities": [
    {"cveID": c, "vendorProject": "Apache", "product": "HTTP Server", "dateAdded": "2021-11-03", "knownRansomwareCampaignUse": "Known" if d["ransomware"] else "Unknown"} for c, d in CVES.items() if d["kev"]]}
CRT = [{"name_value": "example.ch\nwww.example.ch", "common_name": "example.ch"},
       {"name_value": "*.example.ch\nvpn.example.ch", "common_name": "vpn.example.ch"},
       {"name_value": "cdn.example.ch\nshop.example.ch\nintern.example.ch", "common_name": "cdn.example.ch"},
       {"name_value": "old.example.ch\nweg.example.ch", "common_name": "old.example.ch"}]
CERTSPOTTER = [{"dns_names": ["example.ch", "status.example.ch", "other.com"]}]
IPSUM = "# ipsum\n203.0.113.30\t5\n192.0.2.200\t3\n"
BREACHES = [{"Name": "Example", "Title": "Example Shop", "Domain": "example.ch", "BreachDate": "2024-05-01", "PwnCount": 152445,
             "DataClasses": ["Email addresses", "Passwords", "Pet names"], "IsVerified": True, "IsFabricated": False, "IsSpamList": False, "IsRetired": False},
            {"Name": "Fake", "Title": "Fake", "Domain": "example.ch", "BreachDate": "2020-01-01", "PwnCount": 1, "DataClasses": [], "IsFabricated": True}]
TIF = "# Title: HaGeZi\nexarnple.ch\nmalware.example.net\n"
GCS = {"www.example.ch": ["storage.objects.list"], "example-public": ["storage.objects.list", "storage.objects.create"], "example-data": 403}


def gcs(path):
    """Antwort von storage.googleapis.com auf testPermissions: (Status, Daten)."""
    got = GCS.get(path.split("/b/")[1].split("/")[0], 404)
    return (got, {"error": {"code": got}}) if isinstance(got, int) else (200, {"kind": "storage#testIamPermissionsResponse", "permissions": got})


def cve_record(cve):
    d = CVES[cve]
    return {"dataType": "CVE_RECORD", "cveMetadata": {"datePublished": "2021-10-05T00:00:00"}, "containers": {
        "cna": {"descriptions": [{"lang": "en", "value": d["summary"]}], "metrics": [{"other": {}}]},
        "adp": [{"metrics": [{"cvssV3_1": {"baseScore": d["cvss"], "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}]}]}}


def epss(cves):
    return {"status": "OK", "data": [{"cve": c, "epss": str(CVES[c]["epss"])} for c in cves if c in CVES]}


def unquote(data):
    import re
    if not data.startswith('"'):
        return data
    return "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', data))


class ZoneDNS:
    """Fake für exposure_check.dnsutil.DNS auf Basis von ZONE."""
    def __init__(self, **_):
        self.failed = set()
        self.queries = 0

    def _ans(self, name, t):
        self.queries += 1
        return ZONE.get((name.lower().rstrip("."), t), [])

    def is_err(self, name, rtype):
        return False

    def txt(self, name):
        return [unquote(d) for a, d in self._ans(name, 16) if a == 16]

    def a_with_cname(self, name):
        ans = self._ans(name, 1)
        return sorted({d for a, d in ans if a == 1}), [d.rstrip(".").lower() for a, d in ans if a == 5]

    def dangling_cname(self, name):
        cn = [d.rstrip(".").lower() for a, d in self._ans(name, 1) if a == 5]
        return cn[-1] if name in NXDOMAIN and cn else None

    def aaaa(self, name):
        return []

    def mx(self, name):
        return sorted((int(d.split()[0]), d.split()[1].rstrip(".").lower()) for a, d in self._ans(name, 15))

    def ns(self, name):
        return sorted(d.rstrip(".").lower() for a, d in self._ans(name, 2))

    def caa(self, name):
        return ['0 issue "letsencrypt.org"'] if self._ans(name, 257) else []

    def has_ds(self, name):
        return False

    def has_ptr(self, ip):
        return bool(self._ans(".".join(reversed(ip.split("."))) + ".in-addr.arpa", 12))

    def is_wildcard(self, domain):
        return []


class Resp:
    def __init__(self, status, data=None, text=None):
        self.status_code = status
        self._data = data
        self.text = text if text is not None else json.dumps(data)

    def json(self):
        return self._data

    def raise_for_status(self):
        import requests
        if self.status_code >= 400:
            err = requests.HTTPError(f"HTTP {self.status_code}")
            err.response = self
            raise err


class MockSession:
    """Fake für requests.Session mit denselben Antworten wie die Browser-Mocks."""
    headers = {}

    def get(self, url, params=None, timeout=None, **_):
        if url.startswith("https://crt.sh/"):
            return Resp(200, CRT)
        if url.startswith("https://api.certspotter.com/"):
            return Resp(200, CERTSPOTTER)
        if url.startswith("https://internetdb.shodan.io/"):
            ip = url.rsplit("/", 1)[-1]
            return Resp(200, INTERNETDB[ip]) if ip in INTERNETDB else Resp(404, {"detail": "No information available"})
        if "kev-data" in url:
            return Resp(200, KEV)
        if url.startswith("https://api.first.org/"):
            return Resp(200, epss(params["cve"].split(",")))
        if "cvelistV5" in url:
            cve = url.rsplit("/", 1)[-1].replace(".json", "")
            return Resp(200, cve_record(cve)) if cve in CVES else Resp(404, {})
        if "ipsum" in url:
            return Resp(200, text=IPSUM)
        if "hagezi" in url:
            return Resp(200, text=TIF)
        if url.startswith("https://haveibeenpwned.com/"):
            return Resp(200, [b for b in BREACHES if b["Domain"] == params["Domain"]])
        if url.startswith("https://storage.googleapis.com/"):
            return Resp(*gcs(url))
        return Resp(404, {})
