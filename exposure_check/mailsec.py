"""DNS- und E-Mail-Sicherheit: SPF, DMARC, DKIM, MTA-STS, TLS-RPT, CAA, DNSSEC, NS. Entspricht collectMail in docs/collect.js."""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from .intel import is_public_ip
from .extras import dkim_key_bits, registrable


def spf_records(dns, name: str) -> list:
    return [t for t in dns.txt(name) if re.match(r"^v=spf1(\s|$)", t, re.I)]


def parse_spf(record: str) -> dict:
    all_q = redirect = None
    includes = []
    lookups = 0
    ptr = False
    for t in record.split()[1:]:
        tl = t.lower()
        q = tl[0] if tl[:1] in "+-~?" else "+"
        body = tl[1:] if tl[:1] in "+-~?" else tl
        if body == "all":
            all_q = q + "all"
        elif body.startswith("redirect="):
            redirect = body.split("=", 1)[1]
            lookups += 1
        elif body.startswith("include:"):
            includes.append(body.split(":", 1)[1])
            lookups += 1
        elif body in ("a", "mx", "ptr") or body.startswith(("a:", "a/", "mx:", "mx/", "ptr:", "exists:")):
            lookups += 1
            if body == "ptr" or body.startswith("ptr:"):
                ptr = True
    return {"all": all_q, "redirect": redirect, "includes": includes, "lookups": lookups, "ptr": ptr}


def count_spf_lookups(dns, record: str, depth: int = 0, seen: Optional[set] = None) -> int:
    """Zählt DNS-Lookups rekursiv gemäss RFC 7208 (Limit 10)."""
    seen = seen if seen is not None else set()
    p = parse_spf(record)
    total = p["lookups"]
    if depth >= 8:
        return total
    for target in p["includes"] + ([p["redirect"]] if p["redirect"] else []):
        if target in seen:
            continue
        seen.add(target)
        recs = spf_records(dns, target)
        if recs:
            total += count_spf_lookups(dns, recs[0], depth + 1, seen)
    return total


def parse_dmarc(record: str) -> dict:
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def _is_dmarc(t: str) -> bool:
    return bool(re.match(r"^v=dmarc1(\s|;|$)", t, re.I))


def collect_mail(domain: str, dns, rules: dict) -> dict:
    out: dict = {}
    errors = []
    reg = registrable(domain)
    is_err = getattr(dns, "is_err", lambda n, t: False)
    mx = dns.mx(domain)
    if is_err(domain, "MX"):
        errors.append("mx")
    out["mx"] = [h for _, h in mx]
    out["null_mx"] = len(mx) == 1 and mx[0][1] in ("", ".")
    out["ns"] = dns.ns(domain)
    if is_err(domain, "NS"):
        errors.append("ns")

    spf = spf_records(dns, domain)
    if is_err(domain, "TXT"):
        errors.append("spf")
    spf_info = {"records": spf, "all": None, "redirect": None, "lookups": 0, "ptr": False}
    if len(spf) == 1:
        p = parse_spf(spf[0])
        spf_info.update(all=p["all"], redirect=p["redirect"], ptr=p["ptr"], lookups=count_spf_lookups(dns, spf[0]))
        if p["all"] is None and p["redirect"]:
            rec = spf_records(dns, p["redirect"])
            if rec:
                spf_info["all"] = parse_spf(rec[0])["all"]
    out["spf"] = spf_info

    dmarc = [t for t in dns.txt(f"_dmarc.{domain}") if _is_dmarc(t)]
    inherited = None
    if is_err(f"_dmarc.{domain}", "TXT"):
        errors.append("dmarc")
    elif not dmarc and reg["name"] != domain:
        org = [t for t in dns.txt(f"_dmarc.{reg['name']}") if _is_dmarc(t)]
        if is_err(f"_dmarc.{reg['name']}", "TXT"):
            errors.append("dmarc")
        elif org:
            dmarc, inherited = org, reg["name"]
    tags = parse_dmarc(dmarc[0]) if len(dmarc) == 1 else {}
    if inherited and tags.get("p"):
        tags["p"] = tags.get("sp") or tags["p"]
        tags.pop("sp", None)
    out["dmarc"] = {"records": dmarc, "tags": tags, "inherited_from": inherited}

    selectors = rules.get("dkim_selectors", [])
    dkim_err = []

    def dkim(sel: str):
        name = f"{sel}._domainkey.{domain}"
        recs = [t for t in dns.txt(name) if re.search(r"(^|;)\s*p=", t, re.I)]
        if is_err(name, "TXT"):
            dkim_err.append(sel)
        bits = dkim_key_bits(recs[0]) if recs else 0
        kind = "ed25519" if recs and re.search(r"(^|;)\s*k=ed25519", recs[0], re.I) else "rsa"
        return {"selector": sel, "bits": bits, "type": kind} if bits else None

    with ThreadPoolExecutor(max_workers=8) as pool:
        keys = [k for k in pool.map(dkim, selectors) if k]
    out["dkim"] = {"found": [k["selector"] for k in keys], "checked": selectors, "keys": keys}
    if not keys and dkim_err:
        errors.append("dkim")

    sts = [t for t in dns.txt(f"_mta-sts.{domain}") if t.lower().startswith("v=stsv1")]
    if is_err(f"_mta-sts.{domain}", "TXT"):
        errors.append("mta_sts")
    out["mta_sts"] = {"txt": sts[0] if sts else None, "mode": None}
    rpt = [t for t in dns.txt(f"_smtp._tls.{domain}") if t.lower().startswith("v=tlsrptv1")]
    if is_err(f"_smtp._tls.{domain}", "TXT"):
        errors.append("tlsrpt")
    out["tlsrpt"] = rpt[0] if rpt else None

    caa: list = []
    labels = domain.split(".")
    for n in range(len(labels), len(reg["name"].split(".")) - 1, -1):
        name = ".".join(labels[len(labels) - n:])
        caa = dns.caa(name)
        if is_err(name, "CAA"):
            errors.append("caa")
            break
        if caa:
            break
    out["caa"] = caa
    # Reverse-DNS der Mailserver und Verteilung der Nameserver auf Netze
    mx_ptr = []
    for h in [h for h in out["mx"] if h and h != "."][:5]:
        ips = [ip for ip in dns.a_with_cname(h)[0] if is_public_ip(ip)]
        if ips:
            has_ptr = getattr(dns, "has_ptr", None)
            mx_ptr.append({"host": h, "ip": ips[0], "ptr": has_ptr(ips[0]) if has_ptr else None})
    out["mx_ptr"] = mx_ptr
    out["ns_ips"] = {n: [ip for ip in dns.a_with_cname(n)[0] if is_public_ip(ip)][:4] for n in out["ns"][:8]}
    ds = getattr(dns, "has_ds")(reg["name"])
    out["dnssec"] = ds
    out["errors"] = errors
    return out
