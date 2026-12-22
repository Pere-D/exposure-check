"""Orchestrierung eines vollständigen Scans."""
from __future__ import annotations

import datetime as dt
import importlib.util
import ipaddress
import re
from typing import Callable, List, Optional

import requests

from . import USER_AGENT, WEB_DIR, __version__
from .active import in_scope, load_scope, parse_nmap_xml, run_nmap
from .discovery import discover_hosts
from .dnsutil import DNS
from .evaluate import evaluate, hosting_ips
from .extras import asn_lookup, detect_vendors, is_shared, lookalikes as find_lookalikes
from .intel import apply_blocklist, enrich_cves, is_public_ip, lookup_ips
from .mailsec import collect_mail
from .sources import collect_sources


def load_collector():
    path = WEB_DIR / "collector" / "collect.py"
    spec = importlib.util.spec_from_file_location("exposure_collector", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _session() -> requests.Session:
    s = requests.Session()
    s.headers["User-Agent"] = USER_AGENT
    return s


def run_scan(domain: str, rules: dict, *, mode: str = "standard", use_ct: bool = True,
             use_common: bool = True, extra_hosts: Optional[List[str]] = None, extra_ips: Optional[List[str]] = None,
             max_hosts: int = 150, max_web: int = 60, shodan_key: Optional[str] = None, system_dns: bool = False,
             enrich: bool = True, lookalikes: bool = True, sources: bool = True, scope_file: Optional[str] = None, top_ports: int = 1000,
             auth_ref: Optional[str] = None, allow_foreign_scope: bool = False, confirm=None,
             log: Callable[[str], None] = print) -> dict:
    """mode: 'osint' (keine Verbindung zum Ziel), 'standard' (+TLS/HTTP), 'active' (+nmap)."""
    started = dt.datetime.now(dt.timezone.utc)
    touch = mode in ("standard", "active")
    dns = DNS(system=system_dns)
    session = _session()
    result: dict = {"meta": {"tool": "exposure-check", "version": __version__, "domain": domain,
                             "started": started.isoformat(timespec="seconds"), "mode": mode,
                             "checks": {"dns_mail": True, "intel": True, "tls": touch, "web": touch,
                                        "active": mode == "active", "lookalikes": lookalikes},
                             "sources": {}, "notes": []}}
    meta = result["meta"]

    hosts, dinfo = discover_hosts(domain, dns, rules, session, use_ct=use_ct, use_common=use_common,
                                  extra=extra_hosts, max_hosts=max_hosts, log=log)
    apex_ns = dns.ns(domain)
    if not hosts and not apex_ns and not dns.mx(domain):
        raise ValueError("DNS-Abfragen sind fehlgeschlagen." if dns.failed else
                         "Für diese Domain wurden keine DNS-Einträge gefunden. Bitte Schreibweise prüfen.")
    meta["sources"].update(dinfo["sources"])
    if dinfo["truncated"]:
        meta["notes"].append(f"{dinfo['truncated']} weitere Hostnamen wurden wegen des Limits nicht geprüft.")
    result["hosts"] = hosts
    result["dangling"] = dinfo["dangling"]
    result["related"] = dinfo.get("related") or []

    log("DNS- und E-Mail-Sicherheit prüfen ...")
    mail = collect_mail(domain, dns, rules)
    mail["wildcard"] = dinfo["wildcard"]
    result["mail"] = mail

    manual = {ip for ip in extra_ips or [] if is_public_ip(ip)}
    all_ips = sorted({ip for h in hosts for ip in h["ips"]} | manual)
    private = [ip for ip in all_ips if not is_public_ip(ip)]
    ips = [ip for ip in all_ips if is_public_ip(ip)]
    if private:
        meta["notes"].append(f"{len(private)} Hosts zeigen im öffentlichen DNS auf private IP-Adressen ({', '.join(private[:3])}). Diese wurden nicht abgefragt.")
    log(f"Shodan-Daten für {len(ips)} IPs abrufen ...")
    ipdata, istatus = lookup_ips(ips, session, shodan_key=shodan_key, log=log)
    meta["sources"].update(istatus)
    for ip, rec in ipdata.items():
        rec["shared"] = is_shared(rec["hostnames"], domain)
        if ip in manual:
            rec["manual"] = True
    result["ips"] = ipdata

    log("Hosting, Reputation und Drittanbieter ermitteln ...")
    cdn_re = re.compile("|".join(rules.get("cdn_asn_patterns") or ["^$"]), re.I)
    for ip, info in asn_lookup(dns, ips).items():
        ipdata[ip]["asn"] = info
        if cdn_re.search(info.get("name") or ""):
            ipdata[ip]["cdn"] = True           # CDN auch ohne Shodan-Tag erkennen
    meta["sources"]["Blockliste ipsum"] = apply_blocklist(ipdata, rules, session)
    result["vendors"] = detect_vendors(rules, mail, hosts, dns.txt(domain))

    all_cves = sorted({c for rec in ipdata.values() if not rec["cdn"] for c in rec["vulns"]})
    result["cves"] = {}
    if enrich and all_cves:
        log(f"{len(all_cves)} CVEs anreichern (CVSS, EPSS, KEV) ...")
        result["cves"], cstatus = enrich_cves(all_cves, session, log=log)
        meta["sources"].update(cstatus)

    result["lookalikes"] = None
    if lookalikes:
        log("Ähnliche Domains suchen ...")
        result["lookalikes"] = find_lookalikes(domain, dns, rules, apex_ns, log=log)

    result["reputation"] = None
    if sources:
        log("Datenlecks, Blacklists und Cloud-Speicher prüfen ...")
        # Eigener Resolver: ein Ausfall einer Blacklist ist kein DNS-Fehler der geprüften Domain
        result["reputation"], rstatus = collect_sources(domain, rules, DNS(system=system_dns), session, mail=mail, hosts=hosts, ips=ipdata,
                                                        lookalikes=result["lookalikes"], touch=touch)
        meta["sources"].update(rstatus)

    result["tls"], result["web"] = {}, {}
    if touch:
        targets = [h["name"] for h in hosts][:max_web]
        if len(hosts) > max_web:
            meta["notes"].append(f"TLS/HTTP nur für die ersten {max_web} von {len(hosts)} Hosts geprüft.")
        log(f"TLS und HTTP für {len(targets)} Hosts prüfen ...")
        # Im aktiven Modus zusätzlich die Tiefenprüfung des Sammlers (Dateien, TRACE, Zonentransfer). Ports übernimmt nmap.
        col = load_collector().collect(domain, targets, log=lambda m: log("  " + m), mx=mail.get("mx") or [],
                                       ns=mail.get("ns") or [], deep=mode == "active")
        result["tls"], result["web"] = col["tls"], col["web"]
        result["smtp"] = col.get("smtp") or {}
        if col.get("axfr"):
            result["axfr"] = col["axfr"]
        if col.get("mta_sts_mode"):
            mail["mta_sts"]["mode"] = col["mta_sts_mode"]
        if not col["trust_store"]:
            meta["notes"].append("Keine Wurzelzertifikate gefunden, Zertifikatsvertrauen nicht bewertet.")

    result["active"] = None
    if mode == "active":
        nets, notes = load_scope(scope_file, dns)
        known = {ipaddress.ip_address(ip) for ip in ips}
        foreign = [str(n) for n in nets if not all(a in known for a in n)]
        if foreign and not allow_foreign_scope:
            raise SystemExit("Scope enthält Adressen, die nicht zu den gefundenen IPs der Domain gehören: "
                             + ", ".join(foreign[:5]) + ". Mit --extra-ips ergänzen oder --allow-foreign-scope setzen.")
        # IPs von CDN, Shared Hosting oder SaaS-Anbietern gehören Dritten: nie aktiv scannen
        provider_ips = {ip for h in hosts if h.get("provider") for ip in h["ips"]}
        hosting = hosting_ips(result, rules)
        third = sorted(ip for ip, rec in ipdata.items() if in_scope(ip, nets)
                       and (rec.get("cdn") or rec.get("shared") or ip in provider_ips or ip in hosting))
        if third:
            raise SystemExit("Scope enthält Adressen, die zu CDN, Shared Hosting oder einem Drittanbieter gehören "
                             "und nicht aktiv gescannt werden: " + ", ".join(third[:5])
                             + ". Diese Adressen aus dem Scope entfernen."
                             + (" Eigene Server mit Hosting-Panel zusätzlich mit --extra-ips angeben." if any(not ipdata[ip].get("shared") for ip in set(third) & set(hosting)) else ""))
        if confirm is not None:
            lines = []
            for n in nets:
                a = (ipdata.get(str(n.network_address)) or {}).get("asn") or {}
                lines.append(f"  {n}  {a.get('name') or 'Netzbetreiber unbekannt'}")
            if not confirm("Aktiver nmap-Scan dieser Ziele (Autorisierung: %s):\n%s" % (auth_ref, "\n".join(lines))):
                raise SystemExit("Abgebrochen.")
        meta["notes"].extend(notes)
        meta["auth_ref"] = auth_ref
        meta["notes"].append(f"Aktiver Scan mit Autorisierung: {auth_ref}")
        log(f"nmap-Scan für {len(nets)} Scope-Einträge (Top {top_ports} Ports) ...")
        parsed = parse_nmap_xml(run_nmap(nets, top_ports=top_ports))
        parsed = {ip: ports for ip, ports in parsed.items() if in_scope(ip, nets)}
        result["active"] = {"scope": [str(n) for n in nets], "top_ports": top_ports, "hosts": parsed}
        meta["sources"]["nmap"] = f"ok ({sum(len(p) for p in parsed.values())} offene Ports)"

    meta["sources"]["DNS"] = f"{len(dns.failed)} von {dns.queries} Abfragen fehlgeschlagen" if dns.failed else f"ok ({dns.queries} Abfragen)"
    if mail["errors"]:
        meta["notes"].append("Nicht prüfbar wegen DNS-Fehlern: " + ", ".join(mail["errors"]) + ".")
    result["triage"] = {}
    meta["finished"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    return evaluate(result, rules)
