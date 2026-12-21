"""Weitere Quellen: Datenlecks (Have I Been Pwned), Mail-Blacklists (DNSBL), Schadsoftware-Liste für Domains
(HaGeZi TIF) und Cloud-Speicher (Google, AWS, Azure). Alles gratis und ohne Schlüssel.

Entspricht docs/sources.js. Bewertet wird in evaluate.py.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional
from urllib.parse import quote

import requests

from .extras import registrable

IP4 = re.compile(r"(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}", re.A)
BUCKET = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")
AZURE = re.compile(r"[a-z0-9]{3,24}")
S3_CNAME = re.compile(r"(.+?)\.s3(?:[.-](?:website|dualstack))?(?:[.-][a-z0-9-]+)?\.amazonaws\.com")
AZURE_CNAME = re.compile(r"([a-z0-9]{3,24})\.blob\.core\.windows\.net")
GCS_URL = "https://storage.googleapis.com/storage/v1/b/{}/iam/testPermissions?permissions=storage.objects.list&permissions=storage.objects.create"


def _under(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


# ---------------------------------------------------------------- Datenlecks

def parse_breaches(data, name: str) -> List[dict]:
    out = []
    for b in data if isinstance(data, list) else []:
        if str(b.get("Domain") or "").lower() != name or b.get("IsFabricated") or b.get("IsSpamList") or b.get("IsRetired"):
            continue
        out.append({"name": str(b.get("Title") or b.get("Name") or "")[:80], "date": str(b.get("BreachDate") or "")[:10],
                    "count": int(b.get("PwnCount") or 0), "classes": [str(c)[:60] for c in (b.get("DataClasses") or [])[:12]],
                    "verified": b.get("IsVerified") is not False})
    out.sort(key=lambda b: b["name"])
    out.sort(key=lambda b: b["date"], reverse=True)
    return out[:20]


# ---------------------------------------------------------------- Mail-Blacklists

def mail_ips(domain: str, mail: Optional[dict], hosts: List[dict], ipdata: Dict[str, dict]) -> List[dict]:
    """Adressen, die für diese Domain Mails verschicken: eigene Mailserver und einzelne Adressen aus dem SPF-Eintrag."""
    found: Dict[str, str] = {}
    mail = mail or {}

    def add(ip: str, why: str) -> None:
        if IP4.fullmatch(ip):
            found.setdefault(ip, why)

    for m in mail.get("mx_ptr") or []:
        if _under(m["host"], domain):
            add(m["ip"], "Mailserver " + m["host"])
    for rec in (mail.get("spf") or {}).get("records") or []:
        for t in rec.lower().split():
            m = re.fullmatch(r"\+?ip4:([\d.]+)(/32)?", t, re.A)
            if m:
                add(m.group(1), "im SPF-Eintrag")
    provider = {ip for h in hosts or [] if h.get("provider") for ip in h["ips"]}
    own = {ip for h in hosts or [] if not h.get("provider") for ip in h["ips"]}
    for ip in sorted(ipdata or {}):
        rec = ipdata[ip]
        if rec.get("cdn") or rec.get("shared") or (ip in provider and ip not in own):
            continue
        if any(p in (25, 465, 587) for p in rec.get("ports") or []):
            add(ip, "Mail-Port offen")
    return [{"ip": ip, "why": found[ip], "lists": []} for ip in sorted(list(found)[:15])]


def is_listed(ips: List[str]) -> bool:
    """127.255.255.x heisst «Abfrage abgelehnt», nicht «gelistet»."""
    return any(re.fullmatch(r"127\.0\.\d+\.\d+", ip, re.A) and ip != "127.0.0.1" for ip in ips)


def answered(ips: List[str]) -> bool:
    """DroneBL meldet für den Testeintrag 127.0.0.1, darum zählt im Selbsttest jede Antwort ausser einer Ablehnung."""
    return any(re.fullmatch(r"127\.0\.\d+\.\d+", ip, re.A) for ip in ips)


def mail_blacklists(dns, ips: List[dict], zones: List[list]) -> dict:
    """RFC 5782: 127.0.0.2 steht auf jeder Liste, 127.0.0.1 auf keiner. Nur Listen, die das bestehen, werden benutzt."""
    if not ips:
        return {"ok": True, "ips": [], "zones": [], "dead": []}

    def test(z) -> bool:
        pos, neg = "2.0.0.127." + z[0], "1.0.0.127." + z[0]
        a, b = dns.a_with_cname(pos)[0], dns.a_with_cname(neg)[0]
        return answered(a) and not b and not dns.is_err(pos, "A") and not dns.is_err(neg, "A")

    def query(job):
        name = ".".join(reversed(job[1]["ip"].split("."))) + "." + job[0][0]
        listed = is_listed(dns.a_with_cname(name)[0])
        return listed, dns.is_err(name, "A")

    with ThreadPoolExecutor(max_workers=6) as pool:
        usable = [z for z, good in zip(zones, pool.map(test, zones)) if good]
        jobs = [(z, x) for z in usable for x in ips]
        failed = set()
        for (z, x), (listed, err) in zip(jobs, pool.map(query, jobs)):
            if listed:
                x["lists"].append(z[1])
            if err:
                failed.add(z[0])
    good = [z[1] for z in zones if z in usable and z[0] not in failed]
    return {"ok": bool(good), "ips": ips, "zones": good, "dead": [z[1] for z in zones if z[1] not in good]}


# ---------------------------------------------------------------- Domains auf Schadsoftware- und Phishing-Listen

def wanted_names(name: str, base: str) -> List[str]:
    labels = name.split(".")
    return [n for n in (".".join(labels[i:]) for i in range(len(labels))) if _under(n, base)]


def listed_domains(text: str, names: Dict[str, List[str]]) -> List[str]:
    want: Dict[str, List[str]] = {}
    for n, variants in names.items():
        for v in variants:
            want.setdefault(v, []).append(n)
    hits = set()
    for line in text.split("\n"):
        hits.update(want.get(line.strip(), ()))
    return sorted(hits)


# ---------------------------------------------------------------- Cloud-Speicher

def bucket_names(domain: str, label: str, hosts: List[dict], cfg: dict) -> List[dict]:
    """own: der Name gehört nachweislich zur Domain (CNAME oder von Google geprüfte Domain). Übrige Namen sind geraten."""
    out, seen = [], set()

    def add(kind: str, name: str, own: bool) -> None:
        if (kind, name) in seen or not (AZURE if kind == "azure" else BUCKET).fullmatch(name):
            return
        seen.add((kind, name))
        out.append({"kind": kind, "name": name, "own": own})

    for h in hosts or []:
        for c in h.get("cname") or []:
            s3, az = S3_CNAME.fullmatch(c), AZURE_CNAME.fullmatch(c)
            if c == "c.storage.googleapis.com":
                add("gcs", h["name"], True)
            if s3:
                add("s3", s3.group(1), True)
            if az:
                add("azure", az.group(1), True)
    add("gcs", domain, True)
    add("gcs", "www." + domain, True)
    add("s3", domain, False)
    add("s3", "www." + domain, False)
    for s in cfg.get("suffixes") or []:
        add("gcs", label + s, False)
        add("s3", label + s, False)
        add("azure", (label + s).replace("-", ""), False)
    return out


def s3_region(cnames: List[str]) -> Optional[str]:
    """Namen ausserhalb von us-east-1 verraten im DNS ihre Region, erfundene nicht."""
    for c in cnames:
        # je nach Region: s3-w.eu-central-1, s3-r-w.…, s3-us-west-2-w oder s3-3-w (eu-west-1)
        m = re.fullmatch(r"s3-(?:(?:r-)?w\.([a-z]+(?:-[a-z]+)+-\d)|([a-z]+(?:-[a-z]+)+-\d|3)-w)\.amazonaws\.com", c, re.A)
        region = m and (m.group(1) or m.group(2))
        if region and region != "us-east-1":
            return "eu-west-1" if region == "3" else region
    return None


def s3_access(session: requests.Session, name: str) -> Optional[dict]:
    """Direkte Anfrage an AWS (nicht im OSINT-Modus). max-keys=0: es werden keine Dateinamen abgerufen."""
    url = f"https://s3.amazonaws.com/{name}/?list-type=2&max-keys=0"
    r = session.get(url, timeout=15, allow_redirects=False)
    region = r.headers.get("x-amz-bucket-region") or ""
    if r.status_code in (301, 307, 400) and re.fullmatch(r"[a-z0-9-]{4,30}", region):
        r = session.get(f"https://s3.{region}.amazonaws.com/{name}/?list-type=2&max-keys=0", timeout=15, allow_redirects=False)
    if r.status_code == 404:
        return None
    if r.status_code in (200, 403):
        return {"access": ["list"] if r.status_code == 200 else []}
    r.raise_for_status()
    raise requests.HTTPError(f"HTTP {r.status_code}")


def check_buckets(names: List[dict], dns, session: requests.Session, touch: bool) -> dict:
    def one(b: dict):
        try:
            if b["kind"] == "gcs":        # fragt nur, was ein anonymer Besucher dürfte, und liest keine Dateien
                r = session.get(GCS_URL.format(quote(b["name"], safe="")), timeout=15)
                if r.status_code == 404:
                    return None
                if r.status_code in (401, 403):
                    return {**b, "access": []}
                r.raise_for_status()
                p = r.json().get("permissions") or []
                return {**b, "access": [a for a, full in (("list", "storage.objects.list"), ("write", "storage.objects.create")) if full in p]}
            if b["kind"] == "s3" and touch:
                got = s3_access(session, b["name"])
                return {**b, **got} if got else None
        except (requests.RequestException, ValueError, AttributeError):
            return "Fehler"
        host = b["name"] + (".s3.amazonaws.com" if b["kind"] == "s3" else ".blob.core.windows.net")
        ips, cnames = dns.a_with_cname(host)
        if dns.is_err(host, "A"):
            return "Fehler"
        return {**b, "access": None} if (s3_region(cnames) if b["kind"] == "s3" else ips) else None

    with ThreadPoolExecutor(max_workers=6) as pool:
        res = list(pool.map(one, names))
    errors = res.count("Fehler")
    return {"ok": errors * 5 <= len(names), "checked": len(names), "errors": errors, "found": [x for x in res if x and x != "Fehler"]}


# ---------------------------------------------------------------- Ablauf

def collect_sources(domain: str, rules: dict, dns, session: requests.Session, *, mail: Optional[dict], hosts: List[dict],
                    ips: Dict[str, dict], lookalikes: Optional[dict], touch: bool = False) -> tuple:
    """Gibt (reputation, status) zurück."""
    cfg, reg = rules.get("sources") or {}, registrable(domain)
    out: dict = {}
    status: Dict[str, str] = {}
    failed = (requests.RequestException, ValueError, TypeError, AttributeError)

    try:
        r = session.get("https://haveibeenpwned.com/api/v3/breaches", params={"Domain": reg["name"]}, timeout=20)
        r.raise_for_status()
        found = parse_breaches(r.json(), reg["name"])
        out["breaches"] = {"ok": True, "list": found}
        status["Have I Been Pwned"] = f"ok ({len(found)} {'Datenleck' if len(found) == 1 else 'Datenlecks'})"
    except failed:
        out["breaches"] = {"ok": False, "list": []}
        status["Have I Been Pwned"] = "Fehler: nicht erreichbar"

    m = out["mail"] = mail_blacklists(dns, mail_ips(domain, mail, hosts, ips), cfg.get("dnsbl") or [])
    n = len(m["ips"])
    status["Mail-Blacklists"] = ("ok (keine eigenen Mail-Adressen)" if not n else
                                 f"ok ({n} {'Adresse' if n == 1 else 'Adressen'} auf {', '.join(m['zones'])})" if m["ok"] else "Fehler: keine Liste nutzbar")
    if m["dead"]:
        status["Mail-Blacklists ohne Antwort"] = "Fehler: " + ", ".join(m["dead"])

    others = [x["domain"] for x in (lookalikes or {}).get("found") or [] if not x.get("same_ns")]
    try:
        r = session.get(cfg["domain_list"], timeout=45)
        r.raise_for_status()
        own = {domain: wanted_names(domain, reg["name"])}
        for h in hosts or []:
            own.setdefault(h["name"], [h["name"]])
        out["domains"] = {"ok": True, "own": listed_domains(r.text, own),
                          "lookalikes": listed_domains(r.text, {d: [d, "www." + d] for d in others})}
        status["Schadsoftware-Liste HaGeZi TIF"] = f"ok ({len(own) + len(others)} Namen verglichen)"
    except failed + (KeyError,):
        out["domains"] = {"ok": False, "own": [], "lookalikes": []}
        status["Schadsoftware-Liste HaGeZi TIF"] = "Fehler: nicht erreichbar"

    b = out["buckets"] = check_buckets(bucket_names(domain, reg["label"], hosts, cfg), dns, session, touch)
    status["Cloud-Speicher (Google, AWS, Azure)"] = (f"ok ({b['checked']} Namen, {len(b['found'])} vorhanden)" if b["ok"] else
                                                      f"Fehler: {b['errors']} von {b['checked']} Abfragen fehlgeschlagen")
    return out, status
