"""Bewertungslogik: Rohdaten -> Findings -> Score.

Muss mit docs/engine.js übereinstimmen (wird in tests/test_parity.py geprüft).
"""
from __future__ import annotations

import math
import re
from decimal import ROUND_HALF_UP, Decimal
from typing import Dict, List, Optional

DATA_SOURCES = ("internetdb", "shodan")


def js_round(x: float) -> int:
    """Rundet wie JavaScript Math.round (Python rundet .5 zur geraden Zahl)."""
    return int(math.floor(x + 0.5))


def js_fixed(x: float, digits: int) -> str:
    """Wie JavaScript toFixed: exakter Binärwert, bei Gleichstand aufrunden."""
    q = Decimal(1).scaleb(-digits)
    return str(Decimal(float(x)).quantize(q, rounding=ROUND_HALF_UP))


def lookup(mapping: list, key: str, default):
    for pattern, value in mapping or []:
        if re.search(pattern, key):
            return value
    return default


class Collector:
    def __init__(self, rules: dict):
        self.rules = rules
        self.items: Dict[str, dict] = {}

    def add(self, fid: str, asset: str, evidence: str = "", cves: Optional[List[str]] = None) -> None:
        if fid not in self.items:
            rules = self.rules
            group = None
            if fid.startswith("port_"):
                port = fid[5:]
                pr = rules["ports"][port]
                group = pr["group"]
                grp = rules["port_groups"][group]
                f = {"id": fid, "severity": pr["severity"], "category": grp["category"],
                     "title": f"{pr['service']} (Port {port}) öffentlich erreichbar",
                     "description": grp["description"], "recommendation": grp["recommendation"]}
            else:
                d = rules["findings"][fid]
                f = {"id": fid, "severity": d["severity"], "category": d["category"], "title": d["title"],
                     "description": d["description"], "recommendation": d["recommendation"]}
            key = "port:" + group if group else fid
            refs = rules.get("refs") or {}
            f["group"] = group
            f["refs"] = (refs.get("sets") or {}).get(lookup(refs.get("map"), key, ""), {})
            f["effort"] = lookup((rules.get("effort") or {}).get("map"), key, "M")
            f["confirmed"] = not any(re.search(p, fid) for p in rules.get("unconfirmed", []))
            sla = rules.get("sla") or {}
            f["sla_days"] = lookup(sla.get("map"), key, (sla.get("default") or {}).get(f["severity"]))
            f["triage"] = None
            f["note"] = ""
            f["assets"] = []
            self.items[fid] = f
        f = self.items[fid]
        if not any(a["asset"] == asset for a in f["assets"]):
            entry = {"asset": asset, "evidence": evidence}
            if cves:
                entry["cves"] = list(cves)
            f["assets"].append(entry)

    def soften(self, fid: str, severity: str) -> None:
        """Mildere Einstufung und eigene Texte für Dienste auf Shared Hosting."""
        f = self.items[fid]
        sla = self.rules.get("sla") or {}
        f.update((self.rules["hosting"].get("texts") or {}).get(f["group"]) or {})
        f["severity"] = severity
        f["sla_days"] = lookup(sla.get("map"), "port:" + f["group"], (sla.get("default") or {}).get(severity))

    def findings(self) -> List[dict]:
        order = {s: i for i, s in enumerate(self.rules["severity_order"])}
        return sorted(self.items.values(), key=lambda f: (order[f["severity"]], -len(f["assets"]), f["title"]))


# ---------------------------------------------------------------- DNS & Mail

def eval_mail(mail: Optional[dict], domain: str, c: Collector) -> None:
    if not mail:
        return
    errs = set(mail.get("errors") or [])
    has_mx = bool(mail.get("mx")) and not mail.get("null_mx") and "mx" not in errs
    spf = mail.get("spf") or {}
    recs = spf.get("records") or []
    if "spf" in errs:
        pass
    elif len(recs) == 0:
        c.add("spf_missing", domain, "Kein TXT-Record mit v=spf1" + ("" if has_mx else ", Domain ohne MX: \"v=spf1 -all\" empfohlen"))
    elif len(recs) > 1:
        c.add("spf_multiple", domain, f"{len(recs)} SPF-Records gefunden")
    else:
        q = spf.get("all")
        ev = recs[0][:300]
        if q == "+all":
            c.add("spf_pass_all", domain, ev)
        elif q == "?all":
            c.add("spf_neutral_all", domain, ev)
        elif q == "~all":
            c.add("spf_softfail", domain, ev)
        elif q is None:
            c.add("spf_no_all", domain, ev)
        if (spf.get("lookups") or 0) > 10:
            c.add("spf_too_many_lookups", domain, f"{spf['lookups']} DNS-Lookups (Limit 10)")
        if spf.get("ptr"):
            c.add("spf_ptr", domain, ev)

    dmarc = mail.get("dmarc") or {}
    drecs = dmarc.get("records") or []
    tags = dmarc.get("tags") or {}
    if "dmarc" in errs:
        pass
    elif len(drecs) == 0:
        c.add("dmarc_missing", domain, f"Kein TXT-Record unter _dmarc.{domain}")
    elif len(drecs) > 1:
        c.add("dmarc_invalid", domain, f"{len(drecs)} DMARC-Records gefunden")
    else:
        p = (tags.get("p") or "").lower()
        if p not in ("none", "quarantine", "reject"):
            c.add("dmarc_invalid", domain, drecs[0][:300])
        else:
            if p == "none":
                c.add("dmarc_p_none", domain, drecs[0][:300])
            elif (tags.get("sp") or "").lower() == "none":
                c.add("dmarc_sp_none", domain, drecs[0][:300])
            pct = tags.get("pct")
            if pct is not None:
                if re.match(r"^[+-]?\d+$", str(pct).strip()) and int(pct) < 100:
                    c.add("dmarc_pct", domain, f"pct={pct}")
            if not tags.get("rua"):
                c.add("dmarc_no_rua", domain, drecs[0][:300])

    if has_mx:
        dkim = mail.get("dkim") or {}
        if "dkim" not in errs:
            if not dkim.get("found"):
                c.add("dkim_not_found", domain, f"{len(dkim.get('checked') or [])} Selektoren geprüft")
            for k in dkim.get("keys") or []:
                if k.get("bits") is not None and k.get("type") != "ed25519" and k["bits"] < 2048:
                    c.add("dkim_weak_key", f"{k['selector']}._domainkey.{domain}", f"{k['bits']} Bit")
        sts = mail.get("mta_sts") or {}
        if "mta_sts" not in errs:
            if not sts.get("txt"):
                c.add("mta_sts_missing", domain, f"Kein TXT-Record unter _mta-sts.{domain}")
            elif sts.get("mode") == "testing":
                c.add("mta_sts_testing", domain, "mode: testing")
            elif sts.get("mode") == "none":
                c.add("mta_sts_missing", domain, "mode: none")
        if "tlsrpt" not in errs and not mail.get("tlsrpt"):
            c.add("tlsrpt_missing", domain, f"Kein TXT-Record unter _smtp._tls.{domain}")

    if "caa" not in errs and not mail.get("caa"):
        c.add("caa_missing", domain, "Kein CAA-Record")
    if mail.get("dnssec") is False:
        c.add("dnssec_missing", domain, "Kein DS-Record in der übergeordneten Zone")
    if "ns" not in errs and len(mail.get("ns") or []) == 1:
        c.add("ns_single", domain, mail["ns"][0])
    if mail.get("wildcard"):
        c.add("wildcard_dns", domain, f"*.{domain} löst auf")
    for m in mail.get("mx_ptr") or []:
        if m and m.get("ptr") is False:
            c.add("mx_no_ptr", m["host"], f"Kein PTR-Eintrag für {m.get('ip')}")
    ns_ips = mail.get("ns_ips") or {}
    nets, with_ip = [], 0
    for n in sorted(ns_ips):
        lst = ns_ips[n] or []
        if lst:
            with_ip += 1
        for ip in lst:
            net = ".".join(str(ip).split(".")[:3])
            if net not in nets:
                nets.append(net)
    if with_ip >= 2 and len(nets) == 1:
        c.add("ns_same_network", domain, f"Alle {with_ip} Nameserver in {nets[0]}.0/24")


def eval_dns_extras(result: dict, c: Collector) -> None:
    for d in result.get("dangling") or []:
        ev = f"CNAME zeigt auf {d.get('cname')}" + (f" ({d['provider']})" if d.get("provider") else "") + ", Ziel existiert nicht"
        c.add("subdomain_takeover" if d.get("takeover") else "dangling_cname", d["name"], ev)
    for la in (result.get("lookalikes") or {}).get("found") or []:
        ev = "Mailserver (MX) vorhanden" if la.get("mx") else "kein Mailserver"
        if la.get("same_ns"):
            ev += ", identische Nameserver (evtl. eigene Domain)"
        if la.get("ips"):
            ev += f"; IP: {la['ips'][0]}"
        c.add("lookalike_domains", la["domain"], ev)
    domain = result["meta"]["domain"]
    sens = re.compile(c.rules["sensitive_hosts"], re.I) if c.rules.get("sensitive_hosts") else None
    for h in sorted(result.get("hosts") or [], key=lambda x: x["name"]):
        if not sens or not h["name"].endswith("." + domain):
            continue
        if sens.search(h["name"][:-len(domain) - 1]):
            c.add("sensitive_hosts", h["name"], ", ".join((h.get("ips") or [])[:3]))
    axfr = result.get("axfr") or {}
    for ns in sorted(axfr):
        if axfr[ns] and axfr[ns].get("allowed"):
            c.add("zone_transfer", ns, f"Zonentransfer erlaubt, {axfr[ns].get('records') or 0} Einträge geliefert")
    smtp = result.get("smtp") or {}
    for mx in sorted(smtp):
        s = smtp[mx] or {}
        if not s.get("starttls"):
            c.add("smtp_no_starttls", mx, "Antwort auf EHLO ohne STARTTLS")
            continue
        if s.get("version") in ("SSLv3", "TLSv1", "TLSv1.1"):
            c.add("smtp_tls_old", mx, f"Ausgehandelt: {s['version']}")
        if s.get("verified") is False:
            c.add("smtp_cert_invalid", mx, str(s.get("verify_error") or "Zertifikat nicht gültig")[:200])


# ---------------------------------------------------------------- Weitere Quellen: Datenlecks, Blacklists, Cloud-Speicher

BUCKET_URI = {"gcs": "gs://", "s3": "s3://", "azure": "azure://"}


def eval_sources(result: dict, c: Collector) -> None:
    rep, domain = result.get("reputation"), result["meta"]["domain"]
    if not rep:
        return
    leaks = (rep.get("breaches") or {}).get("list") or []
    if leaks:
        c.add("breach_known", domain, "; ".join(f"{b['name']} ({b['date'] or 'Datum unbekannt'}, {b['count']} Konten)" for b in leaks[:6])
              + (f" und {len(leaks) - 6} weitere" if len(leaks) > 6 else ""))
    for x in (rep.get("mail") or {}).get("ips") or []:       # eine einzelne Liste kann sich irren, zwei sind ein Muster
        if x["lists"]:
            c.add("mail_ip_blocklisted" if len(x["lists"]) >= 2 else "mail_ip_listed_once", x["ip"], f"Gelistet bei: {', '.join(x['lists'])}; {x['why']}")
    dom = rep.get("domains") or {}
    for d in dom.get("own") or []:
        c.add("domain_blocklisted", d, "Geführt in der Liste HaGeZi Threat Intelligence Feeds")
    for d in dom.get("lookalikes") or []:
        c.add("lookalike_blocklisted", d, "Geführt in der Liste HaGeZi Threat Intelligence Feeds")
    for b in (rep.get("buckets") or {}).get("found") or []:
        a = b.get("access") or []
        if not a:
            continue
        ev = ", ".join("jeder darf Dateien hochladen" if x == "write" else "jeder darf die Dateiliste abrufen" for x in a)
        fid = "bucket_guess_open" if not b.get("own") else "bucket_public_write" if "write" in a else "bucket_public_list"
        c.add(fid, BUCKET_URI[b["kind"]] + b["name"] + "/", ev)


# ---------------------------------------------------------------- Netzwerk & Schwachstellen

def cve_bucket(info: Optional[dict]) -> str:
    if not info:
        return "vuln_high"
    if info.get("kev"):
        return "vuln_kev"
    cvss = info.get("cvss")
    if cvss is None:
        return "vuln_high"
    if cvss >= 9:
        return "vuln_critical"
    if cvss >= 7:
        return "vuln_high"
    return "vuln_other"


def fmt_cve(cve: str, info: Optional[dict]) -> str:
    if not info:
        return f"{cve} (CVSS unbekannt)"
    parts = []
    parts.append(f"CVSS {js_fixed(info['cvss'], 1)}" if info.get("cvss") is not None else "CVSS unbekannt")
    if info.get("epss") is not None:
        parts.append(f"EPSS {js_fixed(info['epss'], 2)}")
    if info.get("kev"):
        parts.append("KEV")
    if info.get("ransomware"):
        parts.append("Ransomware")
    return f"{cve} ({', '.join(parts)})"


def cve_sort_key(cve: str, info: Optional[dict]):
    info = info or {}
    cvss = info.get("cvss")
    epss = info.get("epss")
    return (0 if info.get("kev") else 1, -(cvss if cvss is not None else -1),
            -(epss if epss is not None else -1), cve)


def ip_context(result: dict) -> dict:
    """Gemeinsame Sicht auf IPs: Hostnamen, aktive Ergebnisse, Drittanbieter-Erkennung."""
    ip_hosts: Dict[str, List[str]] = {}
    ip_own: Dict[str, bool] = {}
    for h in result.get("hosts") or []:
        for ip in h.get("ips") or []:
            ip_hosts.setdefault(ip, []).append(h["name"])
            if not h.get("provider"):
                ip_own[ip] = True
    active = ((result.get("active") or {}).get("hosts")) or {}
    ips = dict(result.get("ips") or {})
    for ip in active:
        ips.setdefault(ip, {"hostnames": [], "ports": [], "tags": [], "cpes": [], "vulns": [],
                            "services": [], "cdn": False})
    third = {}
    for ip, rec in ips.items():
        via_provider = ip in ip_hosts and not ip_own.get(ip)
        third[ip] = bool(rec.get("shared") or via_provider) and not rec.get("manual") and ip not in active
    return {"ip_hosts": ip_hosts, "active": active, "ips": ips, "third": third}


def hosting_panel(ports, rules: dict) -> str:
    """Hosting-Panel (cPanel), erkannt an mehreren seiner Ports. Liefert den Namen oder ""."""
    h = rules.get("hosting") or {}
    own = {int(p) for p in ports or []}
    hits = sum(p in own for p in h.get("panel_ports") or [])
    return h["panel"] if hits > 0 and hits >= h["panel_min"] else ""


def hosting_ips(result: dict, rules: dict) -> Dict[str, str]:
    """Adressen auf Shared Hosting: Panel-Ports oder viele fremde Domains auf derselben IP. Manuell ergänzte und
    aktiv geprüfte Adressen gelten als eigene Server, ausser beide Merkmale treffen zu."""
    ctx = ip_context(result)
    out = {}
    for ip in sorted(ctx["ips"]):
        rec, act = ctx["ips"][ip], ctx["active"].get(ip)
        if rec.get("cdn"):
            continue
        panel = hosting_panel(list(rec.get("ports") or []) + [s["port"] for s in act or []], rules)
        shared = bool(rec.get("shared"))
        if (panel and shared) or ((panel or shared) and not rec.get("manual") and ip not in ctx["active"]):
            out[ip] = "Shared Hosting" + (f" ({panel})" if panel else "")
    return out


def eval_ips(result: dict, c: Collector) -> None:
    rules = c.rules
    ctx = ip_context(result)
    hosting = hosting_ips(result, rules)
    hosting_ports = (rules.get("hosting") or {}).get("ports") or {}
    soft, hard = set(), set()
    ip_hosts, active, ips = ctx["ip_hosts"], ctx["active"], ctx["ips"]
    cves = result.get("cves") or {}

    for ip in sorted(ips):
        rec = ips[ip]
        if rec.get("cdn"):
            continue
        names = ip_hosts.get(ip) or rec.get("hostnames") or []
        host_txt = f"; Hosts: {', '.join(names[:3])}" + (f" (+{len(names) - 3})" if len(names) > 3 else "") if names else ""
        products: Dict[int, str] = {}
        sources: Dict[int, str] = {}
        for s in (rec.get("services") or []) + (active.get(ip) or []):
            if s.get("port") is None:
                continue
            label = " ".join(x for x in (s.get("product"), s.get("version")) if x)
            if label:
                products[int(s["port"])] = label
            if s.get("source") in ("nmap", "connect"):
                sources[int(s["port"])] = s["source"]
        ports = set(int(p) for p in rec.get("ports") or []) | set(int(s["port"]) for s in active.get(ip) or [])
        relevant = []
        for port in sorted(ports):
            pr = rules["ports"].get(str(port))
            if not pr or (pr["severity"] == "info" and pr["group"] in ("web", "mail")):
                continue
            relevant.append(port)
        vulns = rec.get("vulns") or []

        def add_port(port: int) -> None:
            ev = f"Port {port}/tcp"
            if port in products:
                ev += f"; Dienst: {products[port]}"
            ev += host_txt
            if ip in hosting and str(port) in hosting_ports:
                ev += f"; vermutlich {hosting[ip]}"
                soft.add(port)
            else:
                hard.add(port)
            if port in sources:
                ev += " [nmap]" if sources[port] == "nmap" else " [aktiv bestätigt]"
            c.add(f"port_{port}", ip, ev)

        if ctx["third"][ip]:
            parts, alarm = [], []
            crit = [p for p in relevant if rules["ports"][str(p)]["severity"] == "critical"]
            if ip in hosting:
                # Offene Datenbank auf Shared Hosting: eigenes, milderes Finding statt Alarmzeichen
                for p in [p for p in crit if str(p) in hosting_ports]:
                    add_port(p)
                    crit.remove(p)
                    relevant.remove(p)
            if crit:
                alarm.append("kritische Ports: " + ", ".join(str(p) for p in crit))
            if any(rules["tags"].get(t) == "host_compromised" for t in rec.get("tags") or []):
                alarm.append("Hinweis auf Kompromittierung")
            if rec.get("blocklisted"):
                alarm.append("auf Bedrohungsliste")
            if any((cves.get(v) or {}).get("kev") for v in vulns):
                alarm.append("aktiv ausgenutzte Schwachstelle (KEV)")
            if relevant:
                parts.append("Ports: " + ", ".join(str(p) for p in relevant))
            if vulns:
                parts.append(f"{len(vulns)} mögliche CVE(s)")
            # Alarmzeichen werden trotz unklarer Zuordnung gemeldet, alles andere bleibt ohne Bewertung
            if alarm:
                c.add("third_party_exposed", ip, ", ".join(alarm) + "; " + "; ".join(parts) + host_txt)
            elif parts:
                c.add("shared_infra", ip, "; ".join(parts) + host_txt)
            continue
        for port in relevant:
            add_port(port)
        for tag in rec.get("tags") or []:
            fid = rules["tags"].get(tag)
            if fid:
                c.add(fid, ip, f"Shodan-Tag: {tag}{host_txt}")
        # Software ohne Herstellersupport, erkannt an der Kennung (CPE), die Shodan liefert
        hit = next(((cpe, e[1]) for cpe in rec.get("cpes") or [] for e in rules.get("eol_cpes") or []
                    if re.search(e[0], cpe, re.I)), None)
        if hit:
            c.add("eol_product", ip, f"Erkannte Software: {hit[0]} ({hit[1]}){host_txt}")
        if rec.get("blocklisted"):
            c.add("ip_blocklisted", ip, f"Geführt in der Liste ipsum (mindestens 3 Blocklisten){host_txt}")
        buckets: Dict[str, List[str]] = {}
        for cve in vulns:
            buckets.setdefault(cve_bucket(cves.get(cve)), []).append(cve)
        for fid, lst in buckets.items():
            lst.sort(key=lambda x: cve_sort_key(x, cves.get(x)))
            shown = ", ".join(fmt_cve(x, cves.get(x)) for x in lst[:6])
            more = f" und {len(lst) - 6} weitere" if len(lst) > 6 else ""
            c.add(fid, ip, f"{len(lst)} CVE(s): {shown}{more}{host_txt}", lst)
    # Milder bewertet wird nur, wenn alle betroffenen Adressen Shared Hosting sind
    for port in soft - hard:
        c.soften(f"port_{port}", hosting_ports[str(port)])


# ---------------------------------------------------------------- TLS

def issuer_matches(issuer: str, rules: dict) -> bool:
    return bool(issuer) and any(re.search(p, issuer, re.I) for p in rules.get("interception_patterns", []))


def cert_covers(cert: dict, host: str) -> bool:
    for name in list(cert.get("sans") or []) + [cert.get("subject") or ""]:
        n = name.lower()
        if n == host or (n.startswith("*.") and host.endswith(n[1:]) and host.count(".") == n.count(".")):
            return True
    return False


def is_intercepted(host: str, t: dict, issuer_hosts: int, rules: dict) -> bool:
    """SSL-Inspection: Proxy-Aussteller, Zertifikat imitiert den Host, und der Client vertraut ihm
    oder derselbe Proxy-Aussteller signiert mehrere Hosts. Ein selbstsigniertes FortiGate-VPN-Portal
    (Subject = Seriennummer, nicht vertrauenswürdig, einzeln) gilt damit nicht als Inspection."""
    cert = t.get("cert") or {}
    return (issuer_matches(cert.get("issuer") or "", rules) and cert_covers(cert, host)
            and (t.get("verified") is True or issuer_hosts >= 2))


def intercepted_hosts(result: dict, rules: dict) -> List[str]:
    tls = result.get("tls") or {}
    per_issuer: Dict[str, int] = {}
    for t in tls.values():
        iss = (t.get("cert") or {}).get("issuer") or ""
        per_issuer[iss] = per_issuer.get(iss, 0) + 1
    return sorted(h for h, t in tls.items()
                  if is_intercepted(h, t, per_issuer.get((t.get("cert") or {}).get("issuer") or "", 0), rules))


def eval_tls(result: dict, c: Collector) -> None:
    tls = result.get("tls") or {}
    proxied = set(intercepted_hosts(result, c.rules))
    for host in sorted(tls):
        t = tls[host]
        cert = t.get("cert") or {}
        if host in proxied:
            c.add("tls_interception", host, f"Aussteller: {cert.get('issuer')}")
            continue
        issuer = f"; Aussteller: {cert['issuer']}" if cert.get("issuer") else ""
        kind = t.get("verify_kind")
        if t.get("verified") is False:
            fid = {"expired": "tls_cert_expired", "hostname": "tls_cert_hostname"}.get(kind, "tls_cert_untrusted")
            c.add(fid, host, f"{t.get('verify_error', '')}{issuer}")
        days = cert.get("days_left")
        if days is not None:
            if days < 0 and kind != "expired":
                c.add("tls_cert_expired", host, f"Abgelaufen am {cert.get('not_after', '')[:10]}")
            elif 0 <= days < 30:
                c.add("tls_cert_expiring", host, f"Läuft ab am {cert.get('not_after', '')[:10]} (in {days} Tagen)")
        if cert.get("key_type") == "RSA" and (cert.get("key_bits") or 0) and cert["key_bits"] < 2048:
            c.add("tls_weak_key", host, f"RSA {cert['key_bits']} Bit")
        if (cert.get("sig_hash") or "").lower() in ("sha1", "md5"):
            c.add("tls_weak_sig", host, f"Signatur: {cert['sig_hash']}")
        protos = t.get("protocols") or {}
        if protos.get("TLSv1.0") is True:
            c.add("tls_10", host, "Handshake mit TLS 1.0 erfolgreich")
        if protos.get("TLSv1.1") is True:
            c.add("tls_11", host, "Handshake mit TLS 1.1 erfolgreich")
        if protos.get("TLSv1.3") is False:
            c.add("tls_no_13", host, f"Ausgehandelt: {t.get('version') or 'unbekannt'}")


# ---------------------------------------------------------------- Web

HSTS_MIN = 15552000
VERSION_RE = re.compile(r"\d+\.\d+")


def cookie_issues(cookie: str, ignore: frozenset = frozenset()) -> Optional[str]:
    parts = [p.strip() for p in cookie.split(";")]
    name = parts[0].split("=", 1)[0] if parts and parts[0] else "?"
    if not name.strip() or name.strip().lower() in ignore:
        return None  # Bruchstück eines falsch getrennten Cookies, kein eigenes Cookie
    attrs = {p.split("=", 1)[0].strip().lower() for p in parts[1:]}
    missing = [label for key, label in (("secure", "Secure"), ("httponly", "HttpOnly"), ("samesite", "SameSite"))
               if key not in attrs]
    return f"{name} (fehlt: {', '.join(missing)})" if missing else None


CORS_PROBE = "https://exposure-check.invalid"


def csp_weak(csp: str) -> List[str]:
    """Schwächen einer CSP: Ausnahmen in script-src (ersatzweise default-src), die den Schutz vor XSS aushebeln."""
    dirs: Dict[str, List[str]] = {}
    for part in str(csp or "").split(";"):
        toks = [t for t in re.split(r"\s+", part.strip().lower()) if t]
        if toks and toks[0] not in dirs:
            dirs[toks[0]] = toks[1:]
    src = dirs["script-src"] if "script-src" in dirs else dirs.get("default-src")
    weak: List[str] = []
    if not src:
        return weak
    strict = any(t.startswith("'nonce-") or t.startswith("'sha") or t == "'strict-dynamic'" for t in src)
    if "'unsafe-inline'" in src and not strict:
        weak.append("unsafe-inline")
    if "'unsafe-eval'" in src:
        weak.append("unsafe-eval")
    if any(t in ("*", "http:", "https:", "data:") for t in src):
        weak.append("Wildcard-Quelle")
    return weak


def ver_parts(v) -> List[int]:
    out = []
    for x in str(v).split(".")[:4]:
        m = re.match(r"\d+", x, re.A)
        out.append(int(m.group(0)) if m else 0)
    return out + [0] * (4 - len(out))


def in_ranges(v, ranges) -> bool:
    return any(ver_parts(r[0]) <= ver_parts(v) < ver_parts(r[1]) for r in ranges or [])


def eval_web(result: dict, c: Collector, domain: str) -> None:
    web = result.get("web") or {}
    rules = c.rules
    ignore = frozenset(c.rules.get("cookie_attributes", []))
    for host in sorted(web):
        w = web[host]
        http = w.get("http")
        # Offen liegende Dateien und Seiten (nur aus der aktiven Tiefenprüfung)
        by_kind: Dict[str, List[str]] = {}
        for x in w.get("exposed") or []:
            if x and x.get("kind") and x.get("path"):
                by_kind.setdefault(x["kind"], []).append(str(x["path"]))
        for kind in sorted(by_kind):
            fid = (rules.get("exposed_kinds") or {}).get(kind)
            if fid:
                c.add(fid, host, ", ".join(by_kind[kind][:4]))
        if w.get("trace"):
            c.add("http_trace", host, "TRACE wird mit Status 200 beantwortet")
        if not w.get("https"):
            if http and not http.get("redirects_https"):
                c.add("http_no_https", host, f"HTTP-Status {http.get('status')}, kein HTTPS")
            continue
        if http and not http.get("redirects_https") and (http.get("status") or 0) < 400:
            c.add("http_no_redirect", host, f"HTTP-Status {http.get('status')}")
        if not w.get("same_site"):
            continue
        h = w.get("headers") or {}
        hsts = h.get("strict-transport-security")
        if not hsts:
            c.add("hsts_missing", host, w.get("final_url", ""))
        else:
            m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
            if m and int(m.group(1)) < HSTS_MIN:
                c.add("hsts_short", host, hsts[:200])
        csp = h.get("content-security-policy") or ""
        if not csp:
            c.add("csp_missing", host, w.get("final_url", ""))
        if not h.get("x-frame-options") and "frame-ancestors" not in csp.lower():
            c.add("xfo_missing", host, w.get("final_url", ""))
        if (h.get("x-content-type-options") or "").lower().strip() != "nosniff":
            c.add("xcto_missing", host, w.get("final_url", ""))
        if not h.get("referrer-policy"):
            c.add("referrer_missing", host, w.get("final_url", ""))
        server = h.get("server") or ""
        if VERSION_RE.search(server):
            c.add("server_version", host, f"Server: {server[:120]}")
        if h.get("x-powered-by"):
            c.add("powered_by", host, f"X-Powered-By: {h['x-powered-by'][:120]}")
        bad = [x for x in (cookie_issues(ck, ignore) for ck in w.get("cookies") or []) if x]
        if bad:
            c.add("cookie_insecure", host, "; ".join(sorted(set(bad))[:6]))
        weak = csp_weak(csp)
        if weak:
            c.add("csp_weak", host, ", ".join(weak))
        cors = w.get("cors") or {}
        if cors.get("credentials") and cors.get("origin") == CORS_PROBE:
            c.add("cors_reflect", host, "Fremde Herkunft wird in Access-Control-Allow-Origin übernommen, Allow-Credentials: true")
        page = w.get("page") or {}
        if page.get("mixed"):
            c.add("mixed_content", host, "; ".join(page["mixed"][:4]))
        if page.get("no_sri"):
            c.add("sri_missing", host, "Skripte von: " + ", ".join(page["no_sri"][:6]))
        if page.get("generator") and re.search(r"\d+\.\d+", page["generator"], re.A):
            c.add("cms_version", host, "generator: " + str(page["generator"])[:80])
        old = []
        for lib in page.get("libs") or []:
            d = (rules.get("js_libs") or {}).get(lib.get("name"))
            if d and in_ranges(lib.get("version"), d["ranges"]):
                old.append(f"{d['label']} {lib['version']} ({d['note']})")
        if old:
            c.add("js_lib_outdated", host, "; ".join(old[:4]))
        if w.get("robots"):
            c.add("robots_sensitive", host, ", ".join(w["robots"][:6]))
        if w.get("security_txt_expired"):
            c.add("securitytxt_expired", host, "Expires liegt in der Vergangenheit")
    checked = [web[h] for h in (domain, "www." + domain) if h in web and "security_txt" in web[h]]
    if checked and not any(w["security_txt"] for w in checked):
        c.add("securitytxt_missing", domain, f"https://{domain}/.well-known/security.txt nicht gefunden")


# ---------------------------------------------------------------- Score

def grade_for(score: int, rules: dict) -> str:
    for threshold, grade in rules["grade_thresholds"]:
        if score >= threshold:
            return grade
    return "F"


def compute_score(findings: List[dict], result: dict, rules: dict) -> dict:
    checks = (result.get("meta") or {}).get("checks") or {}
    ctx = ip_context(result)
    ips_total = ips_data = ips_scored = 0
    ips_err = 0
    for ip in sorted(ctx["ips"]):
        rec = ctx["ips"][ip]
        if rec.get("cdn"):
            continue
        ips_total += 1
        if not ctx["third"][ip]:
            ips_scored += 1
            if rec.get("source") == "Fehler" and ip not in ctx["active"]:
                ips_err += 1
        if not ctx["third"][ip] and (rec.get("source") in DATA_SOURCES or ip in ctx["active"]):
            ips_data += 1                      # nur eigene IPs zählen als Abdeckung
    tls = result.get("tls") or {}
    web = result.get("web") or {}
    tls_ok = len(tls) - len(intercepted_hosts(result, rules))
    # Ausfälle sind keine Entwarnung: schlägt mehr als ein Fünftel der Abfragen fehl oder sind SPF/DMARC
    # nicht abfragbar, gilt die Kategorie als nicht geprüft.
    ips_ok = ips_data > 0 and ips_err * 5 <= ips_scored
    third_alarm = any(f["id"] == "third_party_exposed" and not f.get("triage") for f in findings)
    mail_err = (result.get("mail") or {}).get("errors") or []
    checked = {
        "netzwerk": bool(checks.get("intel") and (ips_ok or third_alarm)) or bool(checks.get("active") and ctx["active"]),
        "schwachstellen": bool(checks.get("intel") and ips_ok),
        "dns_mail": bool(checks.get("dns_mail")) and result.get("mail") is not None and "spf" not in mail_err and "dmarc" not in mail_err,
        "tls": bool(checks.get("tls")) and tls_ok > 0,
        "web": bool(checks.get("web")) and len(web) > 0,
    }
    totals = {"netzwerk": ips_scored, "schwachstellen": ips_scored, "tls": len(tls), "web": len(web)}
    caps = rules["caps"]
    pen = rules["severity_penalty"]
    sums = {k: 0.0 for k in rules["categories"]}
    counts = {k: 0 for k in rules["categories"]}
    scored = {k: 0 for k in rules["categories"]}
    sev_counts = {s: 0 for s in rules["severity_order"]}
    confirmed = {s: 0 for s in rules["severity_order"]}
    exposed = False
    kev = False
    triaged = 0
    for f in findings:
        if f.get("triage"):
            triaged += 1
            continue
        cat = f["category"]
        n = len(f["assets"])
        if cat == "dns_mail":
            factor = 1.0
        else:
            total = totals.get(cat, 0)
            factor = 0.5 + (min(1.0, n / total) if total > 0 else 1.0)
            if f["severity"] in ("critical", "high"):
                factor = max(1.0, factor)      # Schweres wird durch viele unauffällige Systeme nicht verdünnt
        sums[cat] += pen[f["severity"]] * factor
        counts[cat] += 1
        if f["severity"] != "info":
            scored[cat] += 1
        sev_counts[f["severity"]] += 1
        if f["id"] == "vuln_kev":
            kev = True
        if f.get("confirmed", True):
            confirmed[f["severity"]] += 1
            if f["severity"] == "critical" and f.get("group") in caps.get("exposed_groups", []):
                exposed = True
    cats = {}
    wsum = 0.0
    total_score = 0.0
    n_checked = 0
    for key, meta in rules["categories"].items():
        is_checked = checked.get(key, False) or scored[key] > 0
        entry = {"label": meta["label"], "weight": meta["weight"], "checked": is_checked, "findings": counts[key],
                 "score": None, "grade": None}
        if is_checked:
            n_checked += 1
            s = js_round(100 * math.exp(-sums[key] / 100))
            entry.update(score=s, grade=grade_for(s, rules))
            wsum += meta["weight"]
            total_score += meta["weight"] * s
        cats[key] = entry
    overall = js_round(total_score / wsum) if wsum else 0
    capped = None
    limits = []
    if exposed or confirmed["critical"] >= 3:
        limits.append((caps["exposed"], "exposed"))
    if confirmed["critical"]:
        limits.append((caps["critical"], "critical"))
    if kev:
        limits.append((caps["kev"], "kev"))
    if confirmed["high"]:
        limits.append((caps["high"], "high"))
    for limit, label in sorted(limits):
        if overall > limit:
            overall = limit
            capped = label
            break
    gradable = wsum > 0 and (n_checked >= caps.get("min_categories", 1) or bool(limits))
    return {"overall": overall, "grade": grade_for(overall, rules) if gradable else None, "capped_by": capped,
            "categories": cats, "counts": sev_counts, "triaged": triaged, "preliminary": n_checked < len(cats),
            "coverage": {"checked": n_checked, "total": len(cats), "ips_data": ips_data, "ips_total": ips_scored, "ips_third": ips_total - ips_scored}}


def evaluate(result: dict, rules: dict) -> dict:
    domain = result["meta"]["domain"]
    c = Collector(rules)
    eval_mail(result.get("mail"), domain, c)
    eval_dns_extras(result, c)
    eval_sources(result, c)
    eval_ips(result, c)
    eval_tls(result, c)
    eval_web(result, c, domain)
    findings = c.findings()
    triage = result.get("triage") or {}
    for f in findings:
        t = triage.get(f["id"])
        # Markierung gilt nur für die damals betroffenen Assets: kommt ein neues dazu, ist das Finding wieder offen
        known = t.get("assets") if t else None
        if t and t.get("status") and (not known or all(a["asset"] in known for a in f["assets"])):
            f["triage"] = t["status"]
            f["note"] = t.get("note") or ""
    result["findings"] = findings
    result["hosting"] = hosting_ips(result, rules)
    result["score"] = compute_score(findings, result, rules)
    prioritize(findings, result, rules)
    plan_gains(findings, result, rules)
    result["score"]["ransomware"] = ransomware(findings, result, rules)
    return result


# ------------------------------------------------------------- Asset-Wert und Priorität

def asset_value(names: List[str], rules: dict) -> str:
    """Ein Befund auf einem wichtigen System (VPN, Mail, Portal, OT) kommt vor demselben Befund auf einem Testsystem."""
    av = rules.get("asset_value")
    if not av or not names:
        return "medium"
    hi, lo = re.compile(av["high"], re.I), re.compile(av["low"], re.I)
    if any(hi.search(n) for n in names):
        return "high"
    if all(lo.search(n) for n in names):
        return "low"
    return "medium"


def prioritize(findings: List[dict], result: dict, rules: dict) -> None:
    ctx = ip_context(result)
    rank = {"high": 0, "medium": 1, "low": 2}
    order = rules["severity_order"]
    for f in findings:
        best = "low"
        for a in f["assets"]:
            names = ctx["ip_hosts"].get(a["asset"]) or (ctx["ips"].get(a["asset"]) or {}).get("hostnames") or []
            if not names:
                names = [a["asset"]]
            a["value"] = asset_value(list(names), rules)
            if rank[a["value"]] < rank[best]:
                best = a["value"]
        f["asset_value"] = best
        sev = order.index(f["severity"]) if f["severity"] in order else -1
        f["priority"] = None if f["severity"] == "info" or sev < 0 else min(6, 1 + sev + rank[best])


# ------------------------------------------------------------- Massnahmen-Planer

def plan_gains(findings: List[dict], result: dict, rules: dict) -> None:
    """Wirkung je Massnahme: um wie viele Punkte steigt der Score, wenn genau dieses Finding behoben ist."""
    base = result["score"]
    for f in findings:
        f["gain"] = 0
        if f.get("triage") or f["severity"] == "info":
            continue
        s = compute_score([x for x in findings if x is not f], result, rules)
        f["gain"] = max(0, s["overall"] - base["overall"])
        if s["grade"] and base["grade"] and s["grade"] != base["grade"] and f["gain"] > 0:
            f["gain_grade"] = s["grade"]


# ------------------------------------------------------------- Ransomware-Anfälligkeit

def ransomware(findings: List[dict], result: dict, rules: dict) -> Optional[dict]:
    """Eigene, offene Heuristik aus von aussen sichtbaren Einfallstoren. Ganzzahlig, damit Web und CLI gleich rechnen."""
    cfg = rules.get("ransomware")
    cats = result["score"]["categories"]
    if not cfg or not (cats["netzwerk"]["checked"] or cats["dns_mail"]["checked"]):
        return None
    open_f = [f for f in findings if not f.get("triage")]
    look_mx = any(l.get("mx") and not l.get("same_ns") for l in ((result.get("lookalikes") or {}).get("found") or []))
    remaining, signals = 1000, []
    for sg in cfg["signals"]:
        hit = any((sg.get("ids") and re.search(sg["ids"], f["id"]))
                  or (sg.get("group") and f.get("group") == sg["group"] and f["severity"] in ("critical", "high"))
                  for f in open_f) or (sg.get("lookalike_mx") is True and look_mx)
        if not hit:
            continue
        remaining = remaining * (100 - sg["weight"]) // 100
        signals.append({"label": sg["label"], "weight": sg["weight"]})
    index = (1000 - remaining) // 10
    level = next((lab for lim, lab in cfg["levels"] if index >= lim), "")
    return {"index": index, "level": level, "signals": signals,
            "partial": not (cats["netzwerk"]["checked"] and cats["dns_mail"]["checked"])}
