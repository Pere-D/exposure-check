"""Threat Intelligence: Shodan InternetDB (ohne Key), Shodan Host-API (optional), Blockliste,
CVE-Anreicherung über CISA KEV, FIRST EPSS und die CVE-Liste (gleiche Quellen wie die Web-Version)."""
from __future__ import annotations

import ipaddress
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional

import requests

KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,})$")


class RateLimiter:
    def __init__(self, per_second: float):
        self.interval = 1.0 / per_second
        self.lock = threading.Lock()
        self.next = 0.0

    def wait(self) -> None:
        with self.lock:
            now = time.monotonic()
            if self.next > now:
                time.sleep(self.next - now)
            self.next = max(now, self.next) + self.interval


def _get(session: requests.Session, url: str, limiter: Optional[RateLimiter] = None, params=None, retries: int = 2,
         not_found_ok: bool = False, timeout: int = 20):
    """Gibt die Response zurück, None bei erlaubtem 404. Wirft bei allen anderen Fehlern."""
    for attempt in range(retries + 1):
        if limiter:
            limiter.wait()
        try:
            r = session.get(url, params=params, timeout=timeout)
        except requests.RequestException:
            if attempt == retries:
                raise
            continue
        if r.status_code == 404 and not_found_ok:
            return None
        if r.status_code == 429 and attempt < retries:
            time.sleep(2 + attempt * 2)
            continue
        r.raise_for_status()
        return r
    return None


def is_public_ip(ip: str) -> bool:
    """Gleiche Regel wie isPublicIp in docs/collect.js: nur IPv4, ohne private, lokale und reservierte Bereiche."""
    try:
        p = ipaddress.IPv4Address(ip).packed
    except ValueError:
        return False
    return not (p[0] in (0, 10, 127) or p[0] >= 224 or (p[0] == 100 and 64 <= p[1] <= 127) or (p[0] == 169 and p[1] == 254)
                or (p[0] == 172 and 16 <= p[1] <= 31) or (p[0] == 192 and p[1] == 168))


def empty_ip_record() -> dict:
    return {"hostnames": [], "ports": [], "tags": [], "cpes": [], "vulns": [], "services": [],
            "cdn": False, "shared": False, "source": "keine Daten"}


def lookup_ips(ips: List[str], session: requests.Session, shodan_key: Optional[str] = None,
               log: Callable[[str], None] = print) -> tuple:
    """Gibt (ips_dict, status) zurück."""
    limiter = RateLimiter(4)
    status = {"internetdb": "ok"}
    errors = {"internetdb": 0, "shodan": 0}
    key_ok = [bool(shodan_key)]

    def one(ip: str) -> tuple:
        rec = empty_ip_record()
        if key_ok[0]:
            try:
                r = _get(session, f"https://api.shodan.io/shodan/host/{ip}", limiter, params={"key": shodan_key}, not_found_ok=True)
                if r is None:
                    raise LookupError          # Shodan hat keinen Eintrag: InternetDB fragen statt «sauber» melden
                d = r.json()
                vulns = d.get("vulns") or []
                rec.update(source="shodan", hostnames=d.get("hostnames", []), ports=sorted(set(d.get("ports", []))),
                           tags=list(d.get("tags", [])), vulns=sorted(vulns if isinstance(vulns, list) else vulns.keys()))
                for item in d.get("data", []):
                    rec["services"].append({"port": item.get("port"), "transport": item.get("transport", "tcp"),
                                            "product": item.get("product"), "version": item.get("version"), "source": "shodan"})
                    rec["cpes"].extend(item.get("cpe23", []) or item.get("cpe", []) or [])
                    for t in item.get("tags", []) or []:
                        if t not in rec["tags"]:
                            rec["tags"].append(t)
                rec["cpes"] = sorted(set(rec["cpes"]))
                return ip, rec
            except requests.HTTPError as exc:
                if exc.response is not None and exc.response.status_code in (401, 403):
                    key_ok[0] = False
                    log("  Shodan-API-Key ohne Zugriff auf Host-Lookups, nutze InternetDB")
                errors["shodan"] += 1
            except LookupError:
                pass
            except (requests.RequestException, ValueError):
                errors["shodan"] += 1
        try:
            r = _get(session, f"https://internetdb.shodan.io/{ip}", limiter, not_found_ok=True)
            d = r.json() if r is not None else None
            if d and d.get("ip"):
                rec.update(source="internetdb", hostnames=d.get("hostnames", []), ports=sorted(d.get("ports", [])),
                           tags=d.get("tags", []), cpes=d.get("cpes", []), vulns=sorted(d.get("vulns", [])))
        except (requests.RequestException, ValueError):
            errors["internetdb"] += 1
            rec["source"] = "Fehler"
        return ip, rec

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = dict(pool.map(one, ips))
    for rec in results.values():
        rec["cdn"] = "cdn" in rec["tags"]
    if errors["internetdb"]:
        status["internetdb"] = f"{errors['internetdb']} von {len(ips)} Abfragen fehlgeschlagen"
    if shodan_key:
        status["shodan-api"] = "ok" if key_ok[0] and not errors["shodan"] else (
            f"{errors['shodan']} Fehler" if key_ok[0] else "kein Zugriff, InternetDB genutzt")
    return results, status


def apply_blocklist(ipdata: Dict[str, dict], rules: dict, session: requests.Session) -> str:
    url = rules.get("blocklist_url")
    if not url:
        return "nicht konfiguriert"
    try:
        text = _get(session, url, timeout=30).text
    except (requests.RequestException, AttributeError):
        return "Fehler: nicht erreichbar"
    listed = {line.split()[0] for line in text.splitlines() if line and not line.startswith("#") and line.split()}
    for ip, rec in ipdata.items():
        rec["blocklisted"] = ip in listed
    return f"ok ({len(listed)} Adressen)"


def cvss_from_record(d: dict) -> Optional[float]:
    c = (d or {}).get("containers") or {}
    groups = [(c.get("cna") or {}).get("metrics") or []] + [a.get("metrics") or [] for a in c.get("adp") or []]
    for key in ("cvssV3_1", "cvssV3_0", "cvssV4_0", "cvssV2_0"):
        for g in groups:
            for m in g:
                score = (m.get(key) or {}).get("baseScore")
                if isinstance(score, (int, float)):
                    return score
    return None


def details_from_record(d: dict) -> dict:
    """Zusatzangaben aus dem CVE-Eintrag: Art der Schwachstelle, bestritten, von Red Hat behobene Paketversionen."""
    c = (d or {}).get("containers") or {}
    cna = c.get("cna") or {}
    out = {"cwe": "", "disputed": "disputed" in (cna.get("tags") or []), "fixed": []}
    for x in [cna] + (c.get("adp") or []):
        for p in x.get("problemTypes") or []:
            for t in p.get("descriptions") or []:
                if not out["cwe"] and re.match(r"CWE-\d+$", t.get("cweId") or "", re.A):
                    out["cwe"] = t["cweId"]
        for a in x.get("affected") or []:
            if not re.match(r"Red Hat Enterprise Linux \d+$", a.get("product") or "", re.A):
                continue
            for v in a.get("versions") or []:
                if v.get("versionType") != "rpm" or v.get("status") != "unaffected":
                    continue
                t = a["product"] + ": " + re.sub(r"^\d+:", "", str(v.get("version") or ""))[:60]
                if t not in out["fixed"] and len(out["fixed"]) < 10:
                    out["fixed"].append(t)
    return out


def cvelist_url(cve: str) -> Optional[str]:
    m = CVE_RE.match(cve)
    if not m:
        return None
    return f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{m.group(1)}/{int(m.group(2)) // 1000}xxx/{cve}.json"


def _recency(cve: str):
    m = CVE_RE.match(cve)
    return (-int(m.group(1)), -int(m.group(2))) if m else (0, 0)


def enrich_cves(cves: List[str], session: requests.Session, limit: int = 150,
                log: Callable[[str], None] = print) -> tuple:
    """Gibt (cves_dict, status_dict) zurück. KEV wird über alle CVEs geprüft, CVSS/EPSS für KEV und die neuesten."""
    out = {c: {"cvss": None, "epss": None, "kev": False, "ransomware": False, "summary": "",
               "cwe": "", "disputed": False, "fixed": []} for c in set(cves)}
    status: Dict[str, str] = {}
    try:
        kev = _get(session, KEV_URL, timeout=45).json()
        for v in kev["vulnerabilities"]:
            if v.get("cveID") in out:
                out[v["cveID"]].update(kev=True, ransomware=v.get("knownRansomwareCampaignUse") == "Known")
        status["CISA KEV"] = f"ok (Katalog {kev.get('catalogVersion', '?')})"
    except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError):
        status["CISA KEV"] = "Fehler: nicht erreichbar"
    todo = sorted(out, key=lambda c: (not out[c]["kev"],) + _recency(c))[:limit]
    try:
        for i in range(0, len(todo), 100):
            d = _get(session, "https://api.first.org/data/v1/epss", params={"cve": ",".join(todo[i:i + 100])}).json()
            for row in d.get("data", []):
                if row.get("cve") in out:
                    out[row["cve"]]["epss"] = float(row["epss"])
        status["FIRST EPSS"] = "ok"
    except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError):
        status["FIRST EPSS"] = "Fehler: nicht erreichbar"
    limiter = RateLimiter(8)
    errors = [0]

    def one(cve: str):
        url = cvelist_url(cve)
        if not url:
            return
        try:
            r = _get(session, url, limiter, not_found_ok=True)
            if r is not None:
                rec = r.json()
                out[cve]["cvss"] = cvss_from_record(rec)
                desc = ((rec.get("containers") or {}).get("cna") or {}).get("descriptions") or []
                en = next((x for x in desc if str(x.get("lang", "")).lower().startswith("en")), desc[0] if desc else None)
                out[cve]["summary"] = str((en or {}).get("value", ""))[:300]
                out[cve].update(details_from_record(rec))
        except (requests.RequestException, ValueError, TypeError, AttributeError):
            errors[0] += 1

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(one, todo))
    missing = sum(1 for c in todo if out[c]["cvss"] is None)
    st = f"{errors[0]} Fehler" if errors[0] else "ok"
    if missing:
        st += f", {missing} ohne CVSS"
    if len(out) > limit:
        st += f", {len(out) - limit} ältere CVEs ohne CVSS/EPSS (Limit)"
    status["CVE-Liste (CVSS)"] = st
    return out, status
