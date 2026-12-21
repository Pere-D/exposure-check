#!/usr/bin/env python3
"""exposure-check Collector

Prüft TLS (Zertifikat, Protokollversionen) und HTTP (Security-Header, Cookies,
Weiterleitungen) für eine Liste von Hosts einer Domain und schreibt das Ergebnis
als JSON. Die Datei wird anschliessend in die Weboberfläche gezogen.

Nur Python-Standardbibliothek (ab Python 3.9). Es werden ausschliesslich normale
Client-Verbindungen zu öffentlichen Adressen aufgebaut, wie ein Browser sie macht. Kein Port-Scan.
Gespeichert werden nur die bewerteten Header und Cookie-Namen mit Attributen, keine Cookie-Werte.

Beispiel:
    python3 -I collect.py --domain example.ch --hosts example.ch,www.example.ch
"""
from __future__ import annotations

import argparse
import datetime as dt
import http.client
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import sys
import urllib.parse
import warnings
from concurrent.futures import ThreadPoolExecutor

# TLS 1.0/1.1 werden bewusst getestet, Python warnt dabei vor veralteten Versionen
warnings.filterwarnings("ignore", category=DeprecationWarning)

VERSION = "1.1.2"
USER_AGENT = f"exposure-check-collector/{VERSION} (+https://github.com/Pere-D/exposure-check)"
HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
VERIFY_KIND = {10: "expired", 62: "hostname", 18: "untrusted", 19: "untrusted", 20: "untrusted", 21: "untrusted"}
# Aussteller typischer SSL-Inspection-Proxys (gleiche Liste wie interception_patterns in rules.json)
INTERCEPT_RE = re.compile(
    r"^FGT?[0-9A-Z]{8,}$|fortinet|fortigate|zscaler|netskope|palo ?alto|sophos|check ?point|forcepoint|websense|"
    r"blue ?coat|mcafee web gateway|skyhigh|barracuda|watchguard|sonicwall|cato networks|iboss|cisco umbrella|"
    r"kaspersky|eset ssl|avast|bitdefender|untangle|smoothwall|lightspeed|securly|menlo security", re.I)


# --------------------------------------------------------------------------- Trust Store

def trusted_context() -> tuple:
    """SSL-Kontext mit vertrauenswürdigen Wurzelzertifikaten. Gibt (ctx, ok) zurück.

    Python von python.org auf macOS bringt keine CA-Zertifikate mit. Dann werden
    certifi oder die macOS-Systemwurzeln (security-Tool) geladen.
    """
    ctx = ssl.create_default_context()
    if ctx.cert_store_stats().get("x509_ca", 0) > 0:
        return ctx, True
    try:
        import certifi  # type: ignore
        ctx.load_verify_locations(certifi.where())
        return ctx, True
    except Exception:  # noqa: BLE001
        pass
    if sys.platform == "darwin":
        try:
            pem = subprocess.run(
                ["security", "find-certificate", "-a", "-p",
                 "/System/Library/Keychains/SystemRootCertificates.keychain"],
                capture_output=True, text=True, timeout=30).stdout
            if "BEGIN CERTIFICATE" in pem:
                ctx.load_verify_locations(cadata=pem)
                return ctx, True
        except Exception:  # noqa: BLE001
            pass
    return ctx, ctx.cert_store_stats().get("x509_ca", 0) > 0


def unverified_context(legacy: bool = False) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if legacy:
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            pass
    return ctx


# --------------------------------------------------------------------------- Minimaler DER-Parser

OID_NAMES = {
    "1.2.840.113549.1.1.4": "md5", "1.2.840.113549.1.1.5": "sha1", "1.2.840.113549.1.1.11": "sha256",
    "1.2.840.113549.1.1.12": "sha384", "1.2.840.113549.1.1.13": "sha512", "1.2.840.113549.1.1.10": "rsassa-pss",
    "1.2.840.10045.4.1": "sha1", "1.2.840.10045.4.3.2": "sha256", "1.2.840.10045.4.3.3": "sha384",
    "1.2.840.10045.4.3.4": "sha512", "1.3.101.112": "ed25519", "1.3.101.113": "ed448",
}
EC_CURVES = {"1.2.840.10045.3.1.7": 256, "1.3.132.0.34": 384, "1.3.132.0.35": 521, "1.3.132.0.10": 256}


def _der(data: bytes, i: int) -> tuple:
    tag = data[i]
    length = data[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[i:i + n], "big")
        i += n
    return tag, data[i:i + length], i + length


def _children(value: bytes) -> list:
    out, i = [], 0
    while i < len(value):
        tag, v, i = _der(value, i)
        out.append((tag, v))
    return out


def _oid(v: bytes) -> str:
    parts = [v[0] // 40, v[0] % 40]
    n = 0
    for b in v[1:]:
        n = (n << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(n)
            n = 0
    return ".".join(str(p) for p in parts)


def _string(tag: int, v: bytes) -> str:
    if tag == 0x1E:
        return v.decode("utf-16-be", "replace")
    return v.decode("utf-8", "replace")


def _name_attr(name_value: bytes, oid: str) -> str:
    for _, rdn in _children(name_value):
        for _, atv in _children(rdn):
            kids = _children(atv)
            if len(kids) == 2 and kids[0][0] == 0x06 and _oid(kids[0][1]) == oid:
                return _string(*kids[1])
    return ""


def _time(tag: int, v: bytes) -> dt.datetime:
    s = v.decode("ascii").rstrip("Z")
    if tag == 0x17:  # UTCTime
        year = int(s[:2])
        s = ("19" if year >= 50 else "20") + s
    return dt.datetime.strptime(s[:14], "%Y%m%d%H%M%S").replace(tzinfo=dt.timezone.utc)


def parse_cert(der: bytes) -> dict:
    try:
        tbs, sigalg, _ = [v for _, v in _children(_children(der)[0][1])][:3]
        tbs_kids = _children(tbs)
        idx = 1 if tbs_kids[0][0] == 0xA0 else 0
        issuer = tbs_kids[idx + 2][1]
        validity = _children(tbs_kids[idx + 3][1])
        subject = tbs_kids[idx + 4][1]
        spki = _children(tbs_kids[idx + 5][1])
        not_after = _time(*validity[1])
        alg = _children(spki[0][1])
        alg_oid = _oid(alg[0][1])
        key_type, key_bits = "unbekannt", None
        if alg_oid == "1.2.840.113549.1.1.1":
            key_type = "RSA"
            modulus = _children(_children(spki[1][1][1:])[0][1])[0][1].lstrip(b"\x00")
            key_bits = len(modulus) * 8 - (8 - modulus[0].bit_length()) if modulus else None
        elif alg_oid == "1.2.840.10045.2.1":
            key_type = "EC"
            key_bits = EC_CURVES.get(_oid(alg[1][1])) if len(alg) > 1 and alg[1][0] == 0x06 else None
        elif alg_oid in ("1.3.101.112", "1.3.101.113"):
            key_type, key_bits = "EdDSA", 256 if alg_oid.endswith("112") else 456
        sans = []
        for tag, v in tbs_kids:
            if tag == 0xA3:
                for _, ext in _children(_children(v)[0][1]):
                    ek = _children(ext)
                    if _oid(ek[0][1]) == "2.5.29.17":
                        for t, n in _children(_children(ek[-1][1])[0][1]):
                            if t == 0x82:
                                sans.append(n.decode("ascii", "replace"))
        now = dt.datetime.now(dt.timezone.utc)
        return {
            "subject": _name_attr(subject, "2.5.4.3"),
            "issuer": _name_attr(issuer, "2.5.4.3") or _name_attr(issuer, "2.5.4.10"),
            "not_after": not_after.isoformat(), "days_left": (not_after - now).days,
            "sans": sans[:50], "key_type": key_type, "key_bits": key_bits,
            "sig_hash": OID_NAMES.get(_oid(_children(sigalg)[0][1]), "unbekannt"),
        }
    except Exception:  # noqa: BLE001 - defekte Zertifikate sollen den Lauf nicht abbrechen
        return {}


# --------------------------------------------------------------------------- TLS

def _handshake(host: str, port: int, ctx: ssl.SSLContext, timeout: float, ip: str = "") -> tuple:
    with socket.create_connection((ip or host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ss:
            return ss.version(), ss.getpeercert(binary_form=True)


def _try_version(host: str, port: int, version: "ssl.TLSVersion", timeout: float, ip: str = ""):
    """True = akzeptiert, False = abgelehnt, None = lokal nicht prüfbar."""
    try:
        ctx = unverified_context()
        ctx.minimum_version = version
        ctx.maximum_version = version
        if version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
            ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError, AttributeError):
        return None
    try:
        _handshake(host, port, ctx, timeout, ip)
        return True
    except ssl.SSLError as exc:
        msg = str(exc).upper()
        if "NO_PROTOCOLS_AVAILABLE" in msg or "NO PROTOCOLS AVAILABLE" in msg or "NO_CIPHERS_AVAILABLE" in msg:
            return None
        return False
    except (OSError, ValueError):
        return False


def probe_tls(host: str, port: int = 443, timeout: float = 8.0, trusted=None, ip: str = ""):
    """ip: vorab geprüfte Adresse (siehe resolve_public). Alle Handshakes gehen an diese Adresse, SNI bleibt der Name."""
    trusted = trusted or trusted_context()
    ctx, trust_ok = trusted
    res: dict = {"host": host, "port": port}
    der = None
    try:
        res["version"], der = _handshake(host, port, ctx, timeout, ip)
        res["verified"] = True
    except ssl.SSLCertVerificationError as exc:
        res["verified"] = False if trust_ok else None
        res["verify_error"] = exc.verify_message or str(exc)
        res["verify_kind"] = VERIFY_KIND.get(exc.verify_code, "untrusted")
    except ssl.SSLError:
        res["verified"] = None  # z. B. nur Legacy-Protokolle, siehe protocols
    except (OSError, ValueError):
        return None  # kein TLS auf diesem Port
    if der is None:
        for legacy in (False, True):
            try:
                res["version"], der = _handshake(host, port, unverified_context(legacy), timeout, ip)
                break
            except (OSError, ssl.SSLError, ValueError):
                continue
        if der is None and res.get("verified") is None and "verify_error" not in res:
            return None
    res["cert"] = parse_cert(der) if der else {}
    res["protocols"] = {
        "TLSv1.0": _try_version(host, port, ssl.TLSVersion.TLSv1, timeout, ip),
        "TLSv1.1": _try_version(host, port, ssl.TLSVersion.TLSv1_1, timeout, ip),
        "TLSv1.3": _try_version(host, port, ssl.TLSVersion.TLSv1_3, timeout, ip),
    }
    return res


# --------------------------------------------------------------------------- HTTP

HEADER_ALLOW = ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options",
                "referrer-policy", "permissions-policy", "server", "x-powered-by")
REDIRECTS = (301, 302, 303, 307, 308)


def resolve_public(host: str, allow_private: bool = False):
    """Löst den Namen einmal auf und gibt eine Adresse zurück, zu der verbunden werden darf, sonst None.

    Verbunden wird danach mit genau dieser Adresse (nicht erneut mit dem Namen). So kann weder ein
    DNS-Eintrag noch DNS-Rebinding den Collector ins interne Netz lenken.
    """
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return None
    addrs = [i[4][0].split("%")[0] for i in infos]
    if not addrs:
        return None
    if allow_private:
        return addrs[0]
    try:
        if not all(ipaddress.ip_address(a).is_global for a in addrs):
            return None
    except ValueError:
        return None
    v4 = [a for a in addrs if ":" not in a]
    return (v4 or addrs)[0]


def is_public_host(host: str) -> bool:
    return resolve_public(host) is not None


class _PinnedHTTP(http.client.HTTPConnection):
    """HTTP-Verbindung zu einer vorab geprüften Adresse. Der Host-Header bleibt der Name."""
    pinned_ip = ""

    def connect(self):
        self.sock = socket.create_connection((self.pinned_ip, self.port), self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS-Verbindung zu einer vorab geprüften Adresse. SNI und Host-Header bleiben der Name."""
    pinned_ip = ""
    pinned_ctx = None

    def connect(self):
        sock = socket.create_connection((self.pinned_ip, self.port), self.timeout)
        self.sock = self.pinned_ctx.wrap_socket(sock, server_hostname=self.host)


def in_domain(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def strip_query(url: str) -> str:
    return re.split(r"[?#;]", url or "", maxsplit=1)[0][:300]


def redact_cookie(cookie: str) -> str:
    """Cookie-Werte (Session-IDs, Tokens) werden nie gespeichert, nur Name und Attribute."""
    parts = cookie.split(";")
    name, sep, _ = parts[0].partition("=")
    if sep and name.strip().lower() not in ("path", "domain", "expires", "max-age", "samesite"):
        parts[0] = name + "=<entfernt>"
    return ";".join(parts)[:300]


def _request(url: str, timeout: float, read_body: bool = False, allow_private: bool = False) -> dict:
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("nur http und https")
    ip = resolve_public(u.hostname, allow_private)
    if ip is None:
        raise OSError("keine öffentliche Adresse")
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    if u.scheme == "https":
        conn = _PinnedHTTPS(u.hostname, u.port or 443, timeout=timeout)
        conn.pinned_ctx = unverified_context()
    else:
        conn = _PinnedHTTP(u.hostname, u.port or 80, timeout=timeout)
    conn.pinned_ip = ip
    try:
        conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"})
        resp = conn.getresponse()
        headers: dict = {}
        for k, v in resp.getheaders():
            k = k.lower()
            if k in HEADER_ALLOW:
                headers[k] = (f"{headers[k]}, {v}" if k in headers else v)[:2000]
        body = resp.read(65536).decode("utf-8", "replace") if read_body else ""
        return {"url": url, "status": resp.status, "headers": headers,
                "cookies": [redact_cookie(c) for c in (resp.msg.get_all("Set-Cookie") or [])[:40]],
                "location": resp.getheader("Location") or "", "body": body, "offsite": False}
    finally:
        conn.close()


def fetch(url: str, timeout: float = 10.0, follow: bool = True, read_body: bool = False, max_hops: int = 5,
          domain: str = "", allow_private: bool = False) -> list:
    """Folgt Weiterleitungen nur innerhalb der Domain und nur zu öffentlichen Adressen. Sonst wird nur das Ziel notiert."""
    hops = []
    for _ in range(max_hops + 1):
        hop = _request(url, timeout, read_body, allow_private)
        hops.append(hop)
        if follow and hop["status"] in REDIRECTS and hop["location"]:
            nxt = urllib.parse.urljoin(url, hop["location"])
            nu = urllib.parse.urlsplit(nxt)
            nhost = (nu.hostname or "").lower()
            try:
                std_port = allow_private or nu.port in (None, 80, 443)
            except ValueError:
                std_port = False
            # nur http/https, Standard-Ports, innerhalb der Domain und zu öffentlichen Adressen
            if (nu.scheme not in ("http", "https") or not std_port or (domain and not in_domain(nhost, domain))
                    or resolve_public(nhost, allow_private) is None):
                hops.append({"url": nxt, "status": hop["status"], "headers": {}, "cookies": [], "location": "", "body": "", "offsite": True})
                break
            url = nxt
            continue
        break
    return hops


def probe_http(host: str, domain: str, timeout: float = 10.0, check_securitytxt: bool = False,
               https_port: int = 443, http_port: int = 80, allow_private: bool = False):
    res: dict = {"host": host}
    https_base = f"https://{host}" + ("" if https_port == 443 else f":{https_port}")
    http_base = f"http://{host}" + ("" if http_port == 80 else f":{http_port}")
    try:
        hops = fetch(f"{https_base}/", timeout, domain=domain, allow_private=allow_private)
        final = hops[-1]
        final_host = (urllib.parse.urlsplit(final["url"]).hostname or host).lower()
        res.update(https=True, status=final["status"], final_url=strip_query(final["url"]),
                   same_site=not final["offsite"] and in_domain(final_host, domain),
                   headers=final["headers"], cookies=[c for h in hops for c in h["cookies"]][:40])
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
        res["https"] = False
    try:
        hop = fetch(f"{http_base}/", timeout, follow=False, allow_private=allow_private)[0]
        loc = hop["location"]
        res["http"] = {"status": hop["status"], "location": strip_query(loc),
                       "redirects_https": hop["status"] in REDIRECTS and loc.lower().startswith("https://")}
    except (OSError, http.client.HTTPException, ValueError):
        res["http"] = None
    if not res.get("https") and res.get("http") is None:
        return None
    if check_securitytxt and res.get("https"):
        try:
            hop = fetch(f"{https_base}/.well-known/security.txt", timeout, read_body=True, domain=domain, allow_private=allow_private)[-1]
            res["security_txt"] = hop["status"] == 200 and "contact:" in hop["body"].lower()
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
            res["security_txt"] = False
    return res


def mta_sts_mode(domain: str, timeout: float = 8.0, allow_private: bool = False):
    """Liest den Modus der MTA-STS-Policy (enforce, testing, none). None, wenn keine Policy abrufbar ist."""
    host = "mta-sts." + domain
    try:
        hop = fetch(f"https://{host}/.well-known/mta-sts.txt", timeout, follow=False, read_body=True, allow_private=allow_private)[0]
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
        return None
    m = re.search(r"^mode:\s*(enforce|testing|none)\s*$", hop["body"], re.M | re.I) if hop["status"] == 200 else None
    return m.group(1).lower() if m else None


# --------------------------------------------------------------------------- Ablauf

def collect(domain: str, hosts: list, workers: int = 12, log=lambda m: print(m, file=sys.stderr),
            allow_private: bool = False) -> dict:
    trusted = trusted_context()
    if not trusted[1]:
        log("Warnung: keine vertrauenswürdigen Wurzelzertifikate gefunden, Zertifikatsprüfung wird übersprungen.")
    tls: dict = {}
    web: dict = {}
    skipped: list = []

    def one(host: str):
        ip = resolve_public(host, allow_private)
        if ip is None:
            return host, None, None, True
        t = probe_tls(host, trusted=trusted, ip=ip)
        w = probe_http(host, domain, check_securitytxt=host in (domain, "www." + domain), allow_private=allow_private)
        return host, t, w, False

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for i, (host, t, w, skip) in enumerate(pool.map(one, hosts), 1):
            if skip:
                skipped.append(host)
                log(f"[{i}/{len(hosts)}] {host}: übersprungen (keine öffentliche Adresse)")
                continue
            if t:
                tls[host] = t
            if w:
                web[host] = w
            log(f"[{i}/{len(hosts)}] {host}: TLS {'ja' if t else 'nein'}, HTTP {'ja' if w else 'nein'}")
    hits = [t for t in tls.values() if (t.get("cert") or {}).get("issuer") and INTERCEPT_RE.search(t["cert"]["issuer"])]
    proxied = sorted({t["cert"]["issuer"] for t in hits}) if (len(hits) >= 2 or any(t.get("verified") for t in hits)) else []
    if proxied:
        log(f"\nWARNUNG: SSL-Inspection erkannt (Aussteller: {', '.join(proxied)}). Die TLS-Werte zeigen den Proxy, "
            "nicht die Server. Für echte Werte ausserhalb des Firmennetzes ohne VPN ausführen, z. B. über einen Handy-Hotspot.")
    return {"collector": "exposure-check", "version": VERSION, "domain": domain,
            "generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "platform": f"python {sys.version.split()[0]} / {sys.platform}", "trust_store": trusted[1],
            "hosts": hosts, "skipped": skipped, "mta_sts_mode": mta_sts_mode(domain, allow_private=allow_private),
            "tls": tls, "web": web}


def parse_hosts(domain: str, raw: list) -> list:
    out = []
    for item in raw:
        for h in item.replace(";", ",").replace(" ", ",").split(","):
            h = h.strip().lower().rstrip(".")
            if not h:
                continue
            if not HOST_RE.match(h) or not (h == domain or h.endswith("." + domain)):
                raise SystemExit(f"Host {h!r} gehört nicht zur Domain {domain}. Abbruch.")
            if h not in out:
                out.append(h)
    return out


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="exposure-check Collector: TLS- und HTTP-Prüfung für Hosts einer Domain")
    ap.add_argument("--domain", required=True, help="Hauptdomain, z. B. example.ch")
    ap.add_argument("--hosts", action="append", default=[], help="Hosts, kommagetrennt (Standard: Domain und www)")
    ap.add_argument("--hosts-file", help="Datei mit einem Host pro Zeile")
    ap.add_argument("--out", help="Ausgabedatei (Standard: exposure-<domain>-lokal.json)")
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--allow-private", action="store_true",
                    help="Auch private/interne Adressen prüfen (nur für eigene Testsysteme)")
    args = ap.parse_args(argv)
    domain = args.domain.strip().lower().rstrip(".")
    if not HOST_RE.match(domain):
        raise SystemExit(f"Ungültige Domain: {domain}")
    raw = list(args.hosts)
    if args.hosts_file:
        with open(args.hosts_file, encoding="utf-8") as fh:
            raw.extend(line.strip() for line in fh if line.strip() and not line.startswith("#"))
    hosts = parse_hosts(domain, raw) or [domain, "www." + domain]
    print(f"exposure-check Collector {VERSION}: {len(hosts)} Hosts von {domain}", file=sys.stderr)
    data = collect(domain, hosts, workers=max(1, min(args.workers, 32)), allow_private=args.allow_private)
    out = args.out or f"exposure-{domain}-lokal.json"
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1)
    print(f"\nFertig. Datei jetzt in die Weboberfläche ziehen: {out}", file=sys.stderr)


if __name__ == "__main__":
    main()
