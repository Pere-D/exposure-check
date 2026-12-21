"""Asset Discovery: Certificate-Transparency-Logs, gängige Subdomains, DNS-Auflösung."""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional, Set, Tuple

import requests

from .dnsutil import DNS

HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")


def normalize_domain(value: str) -> str:
    v = value.strip().lower()
    v = re.sub(r"^[a-z]+://", "", v)
    v = v.split("/")[0].split(":")[0].strip(".")
    if v.startswith("www."):
        v = v[4:]
    if not HOST_RE.match(v):
        raise ValueError(f"Ungültige Domain: {value!r}")
    return v


def _clean_names(raw: List[str], domain: str) -> Set[str]:
    out = set()
    for entry in raw:
        for name in str(entry).split("\n"):
            n = name.strip().lower().lstrip("*.").rstrip(".")
            if n and (n == domain or n.endswith("." + domain)) and HOST_RE.match(n):
                out.add(n)
    return out


def related_domains(certs: List[List[str]], domain: str, rules: dict) -> List[dict]:
    """Andere registrierbare Domains, die im selben Zertifikat stehen wie die geprüfte (ohne Sammelzertifikate von Anbietern)."""
    from .extras import registrable, suffix_match
    own = registrable(domain)["name"]
    skip = list((rules.get("cname_providers") or {}).keys()) + list(rules.get("related_skip") or [])
    hits: Dict[str, int] = {}
    for names in certs:
        seen = set()
        for entry in names or []:
            for name in str(entry or "").split("\n"):
                n = name.strip().lower()
                n = n[2:] if n.startswith("*.") else n
                n = n.rstrip(".")
                if not n or not HOST_RE.match(n) or n == domain or n.endswith("." + domain):
                    continue
                reg = registrable(n)["name"]
                if reg == own or any(suffix_match(n, s) for s in skip) or len(names) > 40:
                    continue
                seen.add(reg)
        for reg in seen:
            hits[reg] = hits.get(reg, 0) + 1
    return [{"domain": d, "certs": c} for d, c in sorted(hits.items(), key=lambda kv: (-kv[1], kv[0]))][:25]


def ct_subdomains(domain: str, session: requests.Session, timeout: int = 30, certs: Optional[list] = None) -> Tuple[Set[str], Dict[str, str]]:
    """Fragt crt.sh und Cert Spotter ab und vereinigt die Namen (crt.sh ist oft überlastet)."""
    status: Dict[str, str] = {}
    names: Set[str] = set()
    try:
        r = session.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=timeout)
        r.raise_for_status()
        data = r.json()
        found = _clean_names([row.get("name_value", "") for row in data] + [row.get("common_name", "") for row in data], domain)
        status["crt.sh"] = f"ok ({len(found)} Namen)"
        names |= found
    except Exception as exc:  # noqa: BLE001 - jede Fehlerart soll nur diese Quelle betreffen
        status["crt.sh"] = f"Fehler: {type(exc).__name__}"
    try:
        r = session.get("https://api.certspotter.com/v1/issuances",
                        params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"}, timeout=timeout)
        r.raise_for_status()
        rows = r.json()
        if certs is not None:
            certs.extend(row.get("dns_names", []) for row in rows)
        found = _clean_names([n for row in rows for n in row.get("dns_names", [])], domain)
        status["certspotter"] = f"ok ({len(found)} Namen)"
        names |= found
    except Exception as exc:  # noqa: BLE001
        status["certspotter"] = f"Fehler: {type(exc).__name__}"
    return names, status


def _priority(name: str, domain: str, mx_hosts: Set[str], common: Set[str]) -> Tuple[int, int, str]:
    if name == domain:
        rank = 0
    elif name == "www." + domain:
        rank = 1
    elif name in mx_hosts:
        rank = 2
    elif name in common:
        rank = 3
    else:
        rank = 4
    return (rank, name.count("."), name)


def discover_hosts(domain: str, dns: DNS, rules: dict, session: requests.Session,
                   use_ct: bool = True, use_common: bool = True, extra: Optional[List[str]] = None,
                   max_hosts: int = 150, workers: int = 16,
                   log: Callable[[str], None] = print) -> Tuple[List[dict], dict]:
    info: dict = {"sources": {}, "wildcard": False, "ct_total": 0, "truncated": 0, "dangling": [], "related": []}
    candidates: Dict[str, Set[str]] = {domain: {"eingabe"}, "www." + domain: {"standard"}}

    for h in extra or []:
        try:
            name = normalize_domain(h) if "." in h else f"{h}.{domain}"
            if name != domain and not name.endswith("." + domain):
                log(f"  Ignoriere {h!r}: gehört nicht zu {domain}")       # sonst gingen TLS/HTTP-Prüfungen an Dritte
                continue
            candidates.setdefault(name, set()).add("eingabe")
        except ValueError:
            log(f"  Ignoriere ungültigen Host {h!r}")

    mx_hosts = {h for _, h in dns.mx(domain)}
    for h in mx_hosts:
        if (h == domain or h.endswith("." + domain)) and HOST_RE.match(h):
            candidates.setdefault(h, set()).add("mx")

    if use_ct:
        log("CT-Logs abfragen (crt.sh, Cert Spotter) ...")
        certs: list = []
        names, status = ct_subdomains(domain, session, certs=certs)
        info["related"] = related_domains(certs, domain, rules)
        info["sources"].update(status)
        info["ct_total"] = len(names)
        for n in names:
            candidates.setdefault(n, set()).add("ct")
        log(f"  {len(names)} Namen aus Zertifikaten gefunden")

    wildcard_ips = set(dns.is_wildcard(domain))
    info["wildcard"] = bool(wildcard_ips)
    common = {f"{s}.{domain}" for s in rules.get("common_subdomains", [])}
    if use_common:
        for n in common:
            candidates.setdefault(n, set()).add("gängig")

    ordered = sorted(candidates, key=lambda n: _priority(n, domain, mx_hosts, common))
    if len(ordered) > max_hosts * 3:
        info["truncated"] = len(ordered) - max_hosts * 3
        ordered = ordered[: max_hosts * 3]

    log(f"DNS-Auflösung für {len(ordered)} Kandidaten ...")

    takeover = rules.get("takeover_providers", [])

    def resolve(name: str) -> Optional[dict]:
        ips, cnames = dns.a_with_cname(name)
        srcs = candidates[name]
        if not ips:
            # CNAME vorhanden, Ziel existiert nicht (NXDOMAIN): verwaister Eintrag
            target = dns.dangling_cname(name) if hasattr(dns, "dangling_cname") else None
            if target and not (wildcard_ips and srcs <= {"gängig"}):
                info["dangling"].append({"name": name, "cname": target, "provider": provider_from_cname([target], rules),
                                         "takeover": any(target == s or target.endswith("." + s) for s in takeover)})
            return None
        if wildcard_ips and set(ips) <= wildcard_ips and srcs <= {"gängig"}:
            return None  # Treffer nur wegen Wildcard
        return {"name": name, "ips": ips, "ipv6": dns.aaaa(name), "cname": cnames,
                "provider": provider_from_cname(cnames, rules), "sources": sorted(srcs)}

    with ThreadPoolExecutor(max_workers=workers) as pool:
        resolved = [h for h in pool.map(resolve, ordered) if h]

    resolved.sort(key=lambda h: _priority(h["name"], domain, mx_hosts, common))
    info["dangling"].sort(key=lambda d: d["name"])
    if len(resolved) > max_hosts:
        info["truncated"] += len(resolved) - max_hosts
        resolved = resolved[:max_hosts]
    log(f"  {len(resolved)} Hosts mit öffentlicher IPv4-Adresse")
    return resolved, info


def provider_from_cname(cnames: List[str], rules: dict) -> Optional[str]:
    providers = rules.get("cname_providers", {})
    for c in cnames:
        for suffix in sorted(providers, key=len, reverse=True):
            if c == suffix or c.endswith("." + suffix):
                return providers[suffix]
    return None
