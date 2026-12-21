"""Zusatzmodule: Hosting/ASN, Drittanbieter, ähnliche Domains, DKIM-Schlüssellänge.

Entspricht docs/extras.js. Bewertet wird in evaluate.py.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional

SLD2 = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br", "com.tr",
        "com.mx", "co.za", "co.in", "com.sg", "com.hk", "co.at", "or.at", "ac.at", "gv.at", "com.cn", "com.pl",
        "co.il", "com.ar"}
HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
GLYPH = {"o": ["0"], "0": ["o"], "l": ["1", "i"], "i": ["1", "l"], "1": ["l", "i"], "e": ["3"], "a": ["4"],
         "s": ["5", "z"], "z": ["s"], "m": ["rn", "n"], "n": ["m"], "w": ["vv"], "u": ["v"], "v": ["u"], "c": ["k"],
         "k": ["c"], "g": ["q"], "q": ["g"], "b": ["d"], "d": ["b"]}


def registrable(domain: str) -> dict:
    labels = domain.split(".")
    n = 3 if len(labels) >= 3 and ".".join(labels[-2:]) in SLD2 else 2
    return {"label": labels[-n], "tld": ".".join(labels[len(labels) - n + 1:]), "name": ".".join(labels[-n:])}


def is_shared(hostnames, domain: str) -> bool:
    """Geteilt heisst: mehr als drei fremde Organisationen auf derselben Adresse (nicht: viele Hostnamen)."""
    orgs = set()
    for n in hostnames or []:
        n = str(n).lower()
        if not (n == domain or n.endswith("." + domain)):
            orgs.add(registrable(n)["name"])
    return len(orgs) > 3


def suffix_match(host: str, suffix: str) -> bool:
    return host == suffix or host.endswith("." + suffix)


# ---------------------------------------------------------------- ASN (Team Cymru über DNS)

def parse_origin(txt: str) -> Optional[dict]:
    p = [x.strip() for x in txt.split("|")]
    if len(p) < 3 or not re.match(r"^\d+", p[0]):
        return None
    return {"asn": p[0].split()[0], "prefix": p[1], "cc": p[2]}


def parse_as_name(txt: str) -> str:
    p = [x.strip() for x in txt.split("|")]
    return p[4] if len(p) >= 5 else ""


def asn_lookup(dns, ips: List[str]) -> Dict[str, dict]:
    def origin(ip: str):
        if not re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
            return ip, None
        t = dns.txt(".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com")
        return ip, parse_origin(t[0]) if t else None

    with ThreadPoolExecutor(max_workers=8) as pool:
        info = {ip: o for ip, o in pool.map(origin, ips) if o}
    names = {}
    for asn in sorted({o["asn"] for o in info.values()}):
        t = dns.txt(f"AS{asn}.asn.cymru.com")
        names[asn] = parse_as_name(t[0]) if t else ""
    for o in info.values():
        o["name"] = names.get(o["asn"], "")
    return info


# ---------------------------------------------------------------- Drittanbieter

def spf_includes(record: str) -> List[str]:
    out = []
    for t in (record or "").split():
        t = re.sub(r"^[+~?-]", "", t.lower())
        if t.startswith("include:") or t.startswith("redirect="):
            out.append(re.split(r"[:=]", t, maxsplit=1)[1])
    return out


def detect_vendors(rules: dict, mail: Optional[dict], hosts: List[dict], apex_txt: List[str]) -> List[dict]:
    v = rules.get("vendors", {})
    out: Dict[str, dict] = {}

    def add(name, cat, ev):
        e = out.setdefault(name, {"name": name, "category": cat, "evidence": []})
        if ev not in e["evidence"] and len(e["evidence"]) < 4:
            e["evidence"].append(ev)

    def by_suffix(lst, host, label):
        for suffix, name, cat in lst or []:
            if suffix_match(host, suffix):
                add(name, cat, label + host)

    mail = mail or {}
    for h in mail.get("mx") or []:
        by_suffix(v.get("mx"), h, "MX: ")
    for rec in (mail.get("spf") or {}).get("records") or []:
        for inc in spf_includes(rec):
            by_suffix(v.get("spf"), inc, "SPF: ")
    for h in mail.get("ns") or []:
        for pattern, name, cat in v.get("ns") or []:
            if re.search(pattern, "." + h, re.I):
                add(name, cat, "NS: " + h)
    for t in apex_txt or []:
        for pattern, name, cat in v.get("txt") or []:
            if re.search(pattern, t, re.I):
                add(name, cat, "TXT-Verifikation")
    for h in hosts or []:
        if h.get("provider"):
            add(h["provider"], "Hosting / CDN", "CNAME: " + h["name"])
    return sorted(out.values(), key=lambda e: (e["category"], e["name"]))


# ---------------------------------------------------------------- Ähnliche Domains

def permutations(label: str, tld: str, cfg: Optional[dict] = None) -> List[str]:
    cfg = cfg or {}
    found = set()

    def add(lbl, t=None):
        d = f"{lbl}.{t or tld}"
        if ((lbl and lbl != label) or (t and t != tld)) and HOST_RE.match(d):
            found.add(d)

    if len(label) >= 3:
        for i in range(len(label)):
            add(label[:i] + label[i + 1:])
        for i in range(len(label) - 1):
            add(label[:i] + label[i + 1] + label[i] + label[i + 2:])
        for i in range(len(label)):
            add(label[:i] + label[i] + label[i:])
        for i in range(len(label)):
            for g in GLYPH.get(label[i], []):
                add(label[:i] + g + label[i + 1:])
        for i in range(1, len(label)):
            add(label[:i] + "-" + label[i:])
    for t in cfg.get("tlds", []):
        if t != tld:
            add(label, t)
    for k in cfg.get("keywords", []):
        add(label + "-" + k)
        add(label + k)
    return sorted(found)[: cfg.get("max", 150)]


def lookalikes(domain: str, dns, rules: dict, own_ns: List[str], log: Callable[[str], None] = print) -> dict:
    reg = registrable(domain)
    cands = [d for d in permutations(reg["label"], reg["tld"], rules.get("lookalike")) if d != reg["name"]]
    log(f"  {len(cands)} Varianten von {reg['name']} prüfen")
    own = sorted(own_ns or [])

    def check(d: str):
        ns = dns.ns(d)
        if not ns:
            return None
        ips, _ = dns.a_with_cname(d)
        mx = dns.mx(d)
        return {"domain": d, "ips": ips[:3], "mx": bool(mx) and not (len(mx) == 1 and not mx[0][1]),
                "same_ns": bool(own) and sorted(ns) == own}

    with ThreadPoolExecutor(max_workers=12) as pool:
        found = [x for x in pool.map(check, cands) if x]
    return {"checked": len(cands), "found": found}


def dkim_key_bits(txt: str) -> Optional[int]:
    m = re.search(r"(?:^|;)\s*p=([A-Za-z0-9+/=\s]*)", txt)
    if not m:
        return None
    if re.search(r"(?:^|;)\s*k=ed25519", txt, re.I):
        return 256
    b64 = re.sub(r"\s+", "", m.group(1))
    if not b64:
        return 0
    size = len(b64) * 3 // 4 - (2 if b64.endswith("==") else 1 if b64.endswith("=") else 0)
    return 4096 if size >= 520 else 3072 if size >= 380 else 2048 if size >= 260 else 1024 if size >= 130 else 512
