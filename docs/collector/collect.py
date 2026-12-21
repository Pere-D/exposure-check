#!/usr/bin/env python3
"""exposure-check Collector

Prüft für eine Liste von Hosts einer Domain TLS (Zertifikat, Protokollversionen), HTTP (Security-Header,
Cookies, Weiterleitungen, CORS, eingebundene Skripte, robots.txt, security.txt) und den Mail-Transport
(STARTTLS der Mailserver) und schreibt das Ergebnis als JSON. Die Datei wird anschliessend in die
Weboberfläche gezogen.

Nur Python-Standardbibliothek (ab Python 3.9).

Standard: ausschliesslich normale Client-Verbindungen zu öffentlichen Adressen, wie ein Browser oder ein
sendender Mailserver sie aufbaut. Kein Port-Scan, keine Testanfragen.

Tiefenprüfung (--deep, --scan-ips): sucht zusätzlich nach offen liegenden Dateien (.git, .env, Backups),
Status- und Verwaltungsseiten, prüft TRACE und den DNS-Zonentransfer und testet eine feste Liste von Ports.
Das sind aktive Testanfragen. Nur mit Erlaubnis des Betreibers ausführen.

Gespeichert werden nur die bewerteten Header, Cookie-Namen mit Attributen und Fundstellen (Pfad und Art),
nie Cookie-Werte und nie der Inhalt gefundener Dateien.

Beispiel:
    python3 -I collect.py --domain example.ch --hosts example.ch,www.example.ch --mx mail.example.ch
"""
from __future__ import annotations

import argparse
import datetime as dt
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.parse
import warnings
from concurrent.futures import ThreadPoolExecutor

# TLS 1.0/1.1 werden bewusst getestet, Python warnt dabei vor veralteten Versionen
warnings.filterwarnings("ignore", category=DeprecationWarning)

VERSION = "1.2.1"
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
    except TimeoutError:
        return None          # keine Antwort ist keine Ablehnung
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
    if name.strip().lower() not in ("path", "domain", "expires", "max-age", "secure", "httponly", "samesite", "priority", "partitioned"):
        parts[0] = (name if sep else "") + "=<entfernt>"      # ohne "=" ist der ganze Text der Wert eines namenlosen Cookies
    return ";".join(parts)[:300]


def _request(url: str, timeout: float, read_body: bool = False, allow_private: bool = False, method: str = "GET",
             extra: dict = None, max_body: int = 65536, raw: bool = False) -> dict:
    """raw: Antwort byteweise (latin-1) lesen, damit sich Dateitypen an ihren ersten Bytes erkennen lassen."""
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
        hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"}
        hdrs.update(extra or {})
        conn.request(method, path, headers=hdrs)
        resp = conn.getresponse()
        headers: dict = {}
        for k, v in resp.getheaders():
            k = k.lower()
            if k in HEADER_ALLOW:
                headers[k] = (f"{headers[k]}, {v}" if k in headers else v)[:2000]
        body = resp.read(max_body).decode("latin-1" if raw else "utf-8", "replace") if read_body else ""
        return {"url": url, "status": resp.status, "headers": headers,
                "cookies": [redact_cookie(c) for c in (resp.msg.get_all("Set-Cookie") or [])[:40]],
                "location": resp.getheader("Location") or "", "body": body, "offsite": False,
                "acao": (resp.getheader("Access-Control-Allow-Origin") or "")[:200],
                "acac": (resp.getheader("Access-Control-Allow-Credentials") or "").strip().lower() == "true",
                "ctype": (resp.getheader("Content-Type") or "").lower()[:100],
                "auth": (resp.getheader("WWW-Authenticate") or "")[:200]}
    finally:
        conn.close()


def fetch(url: str, timeout: float = 10.0, follow: bool = True, read_body: bool = False, max_hops: int = 5,
          domain: str = "", allow_private: bool = False, **kw) -> list:
    """Folgt Weiterleitungen nur innerhalb der Domain und nur zu öffentlichen Adressen. Sonst wird nur das Ziel notiert."""
    hops = []
    for _ in range(max_hops + 1):
        hop = _request(url, timeout, read_body, allow_private, **kw)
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
                hops.append({"url": nxt, "status": hop["status"], "headers": {}, "cookies": [], "location": "", "body": "", "offsite": True,
                             "acao": "", "acac": False, "ctype": "", "auth": ""})
                break
            url = nxt
            continue
        break
    return hops


CORS_PROBE = "https://exposure-check.invalid"
SCRIPT_RE = re.compile(r"<script\b[^>]*?\bsrc\s*=\s*[\"']?([^\"'\s>]+)[^>]*>", re.I)
GENERATOR_RE = re.compile(r"<meta\b[^>]*?\bname\s*=\s*[\"']generator[\"'][^>]*?\bcontent\s*=\s*[\"']([^\"'<>]{1,100})[\"']"
                          r"|<meta\b[^>]*?\bcontent\s*=\s*[\"']([^\"'<>]{1,100})[\"'][^>]*?\bname\s*=\s*[\"']generator[\"']", re.I)
MIXED_RE = re.compile(r"<(form|iframe)\b[^>]*?\b(?:action|src)\s*=\s*[\"']?(http://[^\"'\s>]+)", re.I)
# Version aus dem Pfad eingebundener Skripte, z. B. /jquery-1.12.4.min.js, /jquery/3.3.1/, jquery@3.3.1, jquery.min.js?ver=3.7.1
LIB_PATTERNS = (
    ("jquery", r"/jquery[@/-]v?(\d+(?:\.\d+){1,3})|/jquery(?:\.slim)?(?:\.min)?\.js\?ver=(\d+(?:\.\d+){1,3})"),
    ("jquery-ui", r"/(?:jquery-?ui|jqueryui)[@/-]v?(\d+(?:\.\d+){1,3})|/ui/(\d+(?:\.\d+){1,3})/jquery-ui"),
    ("bootstrap", r"/bootstrap[@/-]v?(\d+(?:\.\d+){1,3})|/bootstrap(?:\.bundle)?(?:\.min)?\.js\?ver=(\d+(?:\.\d+){1,3})"),
    ("lodash", r"/lodash(?:\.js)?[@/-]v?(\d+(?:\.\d+){1,3})"),
    ("angularjs", r"/angular(?:\.js|js)?[@/-]v?(1\.\d+(?:\.\d+)?)"),
)
ROBOTS_RE = re.compile(r"backup|\bbak\b|private|intern|secret|geheim|vertraulich|confidential|config|\.git|\.env|dump|\.sql|database|"
                       r"phpmyadmin|staging|passw|/old|/tmp|/dev/|/test", re.I)


def analyze_page(body: str, domain: str) -> dict:
    """Liest aus dem HTML der Startseite, was sich ohne weitere Anfragen bewerten lässt."""
    gen = GENERATOR_RE.search(body)
    mixed, no_sri, libs = [], [], []
    for m in SCRIPT_RE.finditer(body):
        tag, src = m.group(0), m.group(1).strip()
        low = src.lower()
        if low.startswith("http://"):
            mixed.append("script " + strip_query(src)[:120])
        ext = urllib.parse.urlsplit(("https:" + src) if low.startswith("//") else src).hostname if low.startswith(("http://", "https://", "//")) else None
        if ext and not in_domain(ext.lower(), domain) and "integrity=" not in tag.lower() and ext.lower() not in no_sri:
            no_sri.append(ext.lower())
        for name, pattern in LIB_PATTERNS:
            v = re.search(pattern, low)
            if v:
                entry = {"name": name, "version": next(g for g in v.groups() if g)}
                if entry not in libs:
                    libs.append(entry)
    for m in MIXED_RE.finditer(body):
        mixed.append(m.group(1).lower() + " " + strip_query(m.group(2))[:120])
    return {"generator": (gen.group(1) or gen.group(2)).strip() if gen else None,
            "mixed": mixed[:5], "no_sri": sorted(no_sri)[:10], "libs": libs[:10]}


def securitytxt_expired(body: str):
    m = re.search(r"^expires:\s*(\S+)", body, re.I | re.M)
    if not m:
        return False
    try:
        when = dt.datetime.fromisoformat(m.group(1).replace("Z", "+00:00").replace("z", "+00:00"))
    except ValueError:
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=dt.timezone.utc)
    return when < dt.datetime.now(dt.timezone.utc)


def probe_http(host: str, domain: str, timeout: float = 10.0, check_securitytxt: bool = False,
               https_port: int = 443, http_port: int = 80, allow_private: bool = False):
    res: dict = {"host": host}
    https_base = f"https://{host}" + ("" if https_port == 443 else f":{https_port}")
    http_base = f"http://{host}" + ("" if http_port == 80 else f":{http_port}")
    try:
        # Die Anfrage nennt eine fremde Herkunft. Übernimmt der Server sie samt Anmeldedaten, ist CORS falsch eingestellt.
        hops = fetch(f"{https_base}/", timeout, domain=domain, allow_private=allow_private, read_body=True,
                     max_body=262144, extra={"Origin": CORS_PROBE})
        final = hops[-1]
        final_host = (urllib.parse.urlsplit(final["url"]).hostname or host).lower()
        res.update(https=True, status=final["status"], final_url=strip_query(final["url"]),
                   same_site=not final["offsite"] and in_domain(final_host, domain),
                   headers=final["headers"], cookies=[c for h in hops for c in h["cookies"]][:40])
        if res["same_site"]:
            if final["acao"]:
                res["cors"] = {"origin": final["acao"], "credentials": final["acac"]}
            res["page"] = analyze_page(final["body"], domain)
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
            if res["security_txt"] and securitytxt_expired(hop["body"]):
                res["security_txt_expired"] = True
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
            res["security_txt"] = False
        try:
            hop = fetch(f"{https_base}/robots.txt", timeout, read_body=True, domain=domain, allow_private=allow_private)[-1]
            if hop["status"] == 200 and "<html" not in hop["body"][:500].lower():
                paths = []
                for line in hop["body"].splitlines():
                    m = re.match(r"\s*disallow:\s*(/\S*)", line, re.I)
                    if m and ROBOTS_RE.search(m.group(1)) and strip_query(m.group(1))[:80] not in paths:
                        paths.append(strip_query(m.group(1))[:80])
                if paths:
                    res["robots"] = paths[:8]
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
            pass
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


# --------------------------------------------------------------------------- Mail-Transport (Standard)

def _smtp_lines(f) -> tuple:
    """Liest eine (mehrzeilige) SMTP-Antwort. Gibt (Code, Zeilen) zurück."""
    lines = []
    while True:
        line = f.readline(1024).decode("latin-1", "replace").rstrip("\r\n")
        if not line:
            break
        lines.append(line)
        if len(line) < 4 or line[3] != "-":
            break
    code = int(lines[-1][:3]) if lines and lines[-1][:3].isdigit() else 0
    return code, lines


def probe_smtp(mx: str, timeout: float = 8.0, trusted=None, allow_private: bool = False, port: int = 25):
    """Verhält sich wie ein sendender Mailserver: EHLO, STARTTLS, Handshake, QUIT. Es wird keine Mail verschickt.

    None, wenn Port 25 nicht erreichbar ist (bei Heimanschlüssen ist er ausgehend oft gesperrt).
    """
    ip = resolve_public(mx, allow_private)
    if ip is None:
        return None
    trusted = trusted or trusted_context()

    def session(ctx):
        sock = socket.create_connection((ip, port), timeout=timeout)
        f = sock.makefile("rb")
        try:
            code, banner = _smtp_lines(f)
            if code != 220:
                return {"banner": False}
            sock.sendall(b"EHLO exposure-check.invalid\r\n")
            code, ehlo = _smtp_lines(f)
            if code != 250:
                return {"banner": True, "ehlo": False}
            info = {"banner": True, "ehlo": True, "starttls": any(l[4:].strip().upper().startswith("STARTTLS") for l in ehlo)}
            if not info["starttls"] or ctx is None:
                return info
            sock.sendall(b"STARTTLS\r\n")
            code, _ = _smtp_lines(f)
            if code != 220:
                info["starttls"] = False
                return info
            with ctx.wrap_socket(sock, server_hostname=mx) as ss:
                info["version"] = ss.version()
                try:
                    ss.sendall(b"QUIT\r\n")
                except OSError:
                    pass
            return info
        finally:
            try:
                f.close()
                sock.close()
            except OSError:
                pass

    try:
        ctx = trusted[0] if trusted[1] else unverified_context()
        info = session(ctx)
        if not info.get("ehlo"):
            return None
        if info.get("starttls") and trusted[1]:
            info["verified"] = True
    except ssl.SSLCertVerificationError as exc:
        info = {"ehlo": True, "starttls": True, "verified": False, "verify_error": (exc.verify_message or str(exc))[:200]}
        try:
            again = session(unverified_context(legacy=True))
            info["version"] = again.get("version")
        except (OSError, ssl.SSLError, ValueError):
            pass
    except ssl.SSLError:
        info = {"ehlo": True, "starttls": True}
        try:
            info["version"] = session(unverified_context(legacy=True)).get("version")
        except (OSError, ssl.SSLError, ValueError):
            pass
    except (OSError, ValueError):
        return None
    return {k: info[k] for k in ("starttls", "version", "verified", "verify_error") if k in info and info[k] is not None}


# --------------------------------------------------------------------------- Tiefenprüfung (nur mit --deep)

# Offen liegende Dateien und Seiten. Ein Treffer zählt nur, wenn die Antwort das typische Merkmal der Datei trägt,
# damit Seiten, die auf jede Adresse mit 200 antworten (Soft-404), keinen Fehlalarm auslösen.
EXPOSED = (
    ("repo", "/.git/HEAD", lambda b, r: re.match(r"ref: refs/|[0-9a-f]{40}\s*$", b) is not None),
    ("repo", "/.git/config", lambda b, r: "[core]" in b and "<html" not in b.lower()),
    ("repo", "/.svn/wc.db", lambda b, r: b.startswith("SQLite format 3")),
    ("repo", "/.hg/requires", lambda b, r: re.match(r"(revlogv1|store|fncache|dotencode)\s", b) is not None),
    ("env", "/.env", lambda b, r: _looks_env(b)),
    ("env", "/.env.production", lambda b, r: _looks_env(b)),
    ("env", "/.env.local", lambda b, r: _looks_env(b)),
    ("env", "/config.json", lambda b, r: "json" in r["ctype"] and re.search(r'"(db_?pass(word)?|secret|api_?key|private_?key|client_secret)"\s*:', b, re.I) is not None),
    ("backup", "/backup.zip", lambda b, r: b.startswith("PK\x03\x04")),
    ("backup", "/backup.tar.gz", lambda b, r: b.startswith("\x1f\x8b")),
    ("backup", "/backup.sql", lambda b, r: _looks_sql(b)),
    ("backup", "/dump.sql", lambda b, r: _looks_sql(b)),
    ("backup", "/database.sql", lambda b, r: _looks_sql(b)),
    ("backup", "/db.sql", lambda b, r: _looks_sql(b)),
    ("backup", "/wp-config.php.bak", lambda b, r: "<?php" in b and "DB_" in b),
    ("backup", "/wp-config.php~", lambda b, r: "<?php" in b and "DB_" in b),
    ("backup", "/config.php.bak", lambda b, r: "<?php" in b),
    ("backup", "/web.config.bak", lambda b, r: "<configuration" in b),
    ("listing", "/.DS_Store", lambda b, r: b.startswith("\x00\x00\x00\x01Bud1")),
    ("debug", "/server-status", lambda b, r: "Apache Server Status" in b),
    ("debug", "/server-info", lambda b, r: "Apache Server Information" in b),
    ("debug", "/phpinfo.php", lambda b, r: "phpinfo()" in b or ("PHP Version" in b and "PHP License" in b)),
    ("debug", "/info.php", lambda b, r: "phpinfo()" in b or ("PHP Version" in b and "PHP License" in b)),
    ("debug", "/actuator/env", lambda b, r: '"propertySources"' in b or '"activeProfiles"' in b),
    ("debug", "/actuator/heapdump", lambda b, r: b.startswith("JAVA PROFILE")),
    ("debug", "/elmah.axd", lambda b, r: "Error Log for" in b),
    ("debug", "/trace.axd", lambda b, r: "Application Trace" in b),
    ("debug", "/_profiler/", lambda b, r: "Symfony Profiler" in b),
    ("debug", "/swagger-ui.html", lambda b, r: "swagger-ui" in b.lower()),
    ("debug", "/v2/api-docs", lambda b, r: '"swagger"' in b and '"paths"' in b),
    ("admin", "/wp-login.php", lambda b, r: "user_login" in b or "wp-submit" in b),
    ("admin", "/administrator/", lambda b, r: "com_login" in b or "mod-login" in b),
    ("admin", "/typo3/", lambda b, r: "TYPO3" in b and ("login" in b.lower() or "Backend" in b)),
    ("admin", "/phpmyadmin/", lambda b, r: "phpMyAdmin" in b),
    ("admin", "/manager/html", lambda b, r: "Tomcat Manager" in r["auth"] or "Tomcat Web Application Manager" in b),
    ("admin", "/user/login", lambda b, r: "Drupal" in b and "user-login" in b),
    ("admin", "/admin/login/", lambda b, r: "Django" in b and "csrfmiddlewaretoken" in b),
    ("admin", "/jenkins/login", lambda b, r: "Jenkins" in b and "j_username" in b),
    ("admin", "/login", lambda b, r: ("Jenkins" in b and "j_username" in b) or ("Grafana" in b and "grafana" in b.lower())),
)
LISTING_DIRS = ("/", "/uploads/", "/files/", "/backup/", "/backups/", "/data/", "/images/", "/download/", "/temp/", "/tmp/")
LISTING_RE = re.compile(r"<title>\s*(Index of /|Directory listing for /)|\[To Parent Directory\]", re.I)


def _looks_env(b: str) -> bool:
    if "<html" in b[:500].lower():
        return False
    keys = re.findall(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,40})\s*=", b, re.M)
    return len(keys) >= 2 and any(re.search(r"PASS|SECRET|KEY|TOKEN|DB_|DATABASE|APP_|AWS_|SMTP|MAIL_", k) for k in keys)


def _looks_sql(b: str) -> bool:
    return "<html" not in b[:500].lower() and re.search(r"CREATE TABLE|INSERT INTO|-- MySQL dump|-- PostgreSQL database dump", b, re.I) is not None


def probe_exposed(host: str, domain: str, timeout: float = 8.0, allow_private: bool = False,
                  https_port: int = 443, http_port: int = 80) -> dict:
    """Sucht offen liegende Dateien, Status- und Verwaltungsseiten. Gespeichert werden nur Art und Pfad, nie der Inhalt."""
    base = f"https://{host}" + ("" if https_port == 443 else f":{https_port}")
    found, seen = [], set()
    try:
        fetch(f"{base}/", timeout, follow=False, allow_private=allow_private)
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
        base = f"http://{host}" + ("" if http_port == 80 else f":{http_port}")
    for kind, path, check in EXPOSED:
        if (kind, path) in seen:
            continue
        try:
            hop = fetch(base + path, timeout, follow=False, read_body=True, max_body=8192, raw=True, allow_private=allow_private)[0]
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
            continue
        ok = hop["status"] == 200 or (kind == "admin" and hop["status"] == 401)
        if ok and check(hop["body"], hop):
            found.append({"kind": kind, "path": path})
            seen.add((kind, path))
        time.sleep(0.05)
    for path in LISTING_DIRS:
        try:
            hop = fetch(base + path, timeout, follow=False, read_body=True, max_body=16384, allow_private=allow_private)[0]
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
            continue
        if hop["status"] == 200 and LISTING_RE.search(hop["body"]):
            found.append({"kind": "listing", "path": path})
    trace = False
    try:
        hop = _request(base + "/", timeout, True, allow_private, method="TRACE", max_body=4096)
        trace = hop["status"] == 200 and "TRACE / HTTP" in hop["body"]
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
        pass
    return {"exposed": found, "trace": trace}


def axfr(domain: str, ns: str, timeout: float = 8.0, allow_private: bool = False, port: int = 53):
    """Fragt einen Nameserver nach der kompletten Zone. Gezählt werden nur die gelieferten Einträge, gespeichert wird nichts davon."""
    ip = resolve_public(ns, allow_private)
    if ip is None:
        return None
    qname = b"".join(bytes([len(p)]) + p.encode("idna") for p in domain.split(".")) + b"\x00"
    msg = struct.pack(">HHHHHH", int.from_bytes(os.urandom(2), "big"), 0, 1, 0, 0, 0) + qname + struct.pack(">HH", 252, 1)

    def read(sock, n):
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise OSError("Verbindung beendet")
            buf += chunk
        return buf

    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.sendall(struct.pack(">H", len(msg)) + msg)
            records, end = 0, time.time() + 20
            for _ in range(400):
                try:
                    size = struct.unpack(">H", read(sock, 2))[0]
                    data = read(sock, size)
                except (OSError, socket.timeout):
                    break
                flags, ancount = struct.unpack(">H", data[2:4])[0], struct.unpack(">H", data[6:8])[0]
                if flags & 0xF or not ancount:
                    break
                records += ancount
                if time.time() > end:
                    break
            return {"allowed": records > 0, "records": records}
    except (OSError, socket.timeout, struct.error):
        return {"allowed": False, "records": 0, "error": True}


# Ports, die von aussen nicht offen sein sollten. Nur TCP, Web- und Mail-Standardports ausgenommen.
SCAN_PORTS = (21, 22, 23, 102, 110, 111, 135, 139, 143, 389, 445, 502, 636, 789, 873, 1433, 1521, 1723, 1883, 1911, 1962, 2049, 2082,
              2083, 2086, 2087, 2375, 2376, 2379, 2404, 2455, 3306, 3389, 4840, 4911, 5000, 5001, 5432, 5601, 5672, 5900, 5901, 5984,
              5985, 5986, 6379, 6443, 8000, 8080, 8086, 8291, 8443, 8883, 8888, 9042, 9100, 9200, 9600, 10000, 10250, 10443, 11211,
              15672, 18245, 20000, 27017, 44818)
BANNER_PORTS = {21: "ftp", 22: "ssh", 110: "pop3", 143: "imap"}


def probe_port(ip: str, port: int, timeout: float = 2.0):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            entry = {"port": port, "transport": "tcp", "service": BANNER_PORTS.get(port), "product": None, "version": None, "source": "connect"}
            if port in BANNER_PORTS:
                sock.settimeout(3)
                try:
                    banner = sock.recv(200).decode("latin-1", "replace").strip().splitlines()
                except (OSError, socket.timeout):
                    banner = []
                if banner:
                    line = re.sub(r"[^\x20-\x7e]", "", banner[0])
                    m = re.match(r"SSH-[\d.]+-(\S+)", line)
                    entry["product"] = (m.group(1) if m else re.sub(r"^\d{3}[- ]", "", line))[:60] or None
            return entry
    except (OSError, socket.timeout):
        return None


def scan_ips(ips: list, workers: int = 48, log=lambda m: None, allow_private: bool = False) -> dict:
    """TCP-Verbindungsaufbau zu einer festen Liste von Ports. Kein SYN-Scan, keine Exploits, kein Login."""
    targets = []
    for ip in ips:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.version == 4 and (a.is_global or allow_private) and ip not in targets:
            targets.append(ip)
    targets = targets[:32]
    jobs = [(ip, p) for ip in targets for p in SCAN_PORTS]
    hosts: dict = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for n, res in enumerate(pool.map(lambda j: (j[0], probe_port(j[0], j[1])), jobs), 1):
            if res[1]:
                hosts.setdefault(res[0], []).append(res[1])
            if n % 200 == 0:
                log(f"  Ports: {n}/{len(jobs)} Verbindungen geprüft")
    for ip in hosts:
        hosts[ip].sort(key=lambda e: e["port"])
    return {"scope": targets, "top_ports": f"feste Liste ({len(SCAN_PORTS)} Ports)", "hosts": hosts}


# --------------------------------------------------------------------------- Ablauf

def collect(domain: str, hosts: list, workers: int = 12, log=lambda m: print(m, file=sys.stderr),
            allow_private: bool = False, mx: list = None, ns: list = None, deep: bool = False, scan: list = None) -> dict:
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
    smtp: dict = {}
    mx = [m for m in (mx or []) if HOST_RE.match(m)][:5]
    if mx:
        log(f"\nMailserver prüfen (STARTTLS auf Port 25): {', '.join(mx)}")
        with ThreadPoolExecutor(max_workers=5) as pool:
            for host, res in zip(mx, pool.map(lambda m: probe_smtp(m, trusted=trusted, allow_private=allow_private), mx)):
                if res:
                    smtp[host] = res
                log(f"  {host}: " + (("STARTTLS " + (res.get("version") or "ja")) if res and res.get("starttls") else
                                     "kein STARTTLS" if res else "nicht erreichbar (Port 25 ausgehend evtl. gesperrt)"))
    extra: dict = {}
    if deep:
        log("\nTiefenprüfung: offen liegende Dateien, Verwaltungsseiten, TRACE")
        deep_hosts = [h for h in hosts if h in web][:15]
        with ThreadPoolExecutor(max_workers=4) as pool:
            for host, res in zip(deep_hosts, pool.map(lambda h: probe_exposed(h, domain, allow_private=allow_private), deep_hosts)):
                web[host].update(res)
                log(f"  {host}: {len(res['exposed'])} Fundstellen" + (", TRACE aktiv" if res["trace"] else ""))
        ns = [n for n in (ns or []) if HOST_RE.match(n)][:6]
        if ns:
            log("Zonentransfer (AXFR) prüfen: " + ", ".join(ns))
            extra["axfr"] = {}
            for n in ns:
                res = axfr(domain, n, allow_private=allow_private)
                if res is not None:
                    extra["axfr"][n] = res
                    log(f"  {n}: " + (f"ERLAUBT, {res['records']} Einträge" if res["allowed"] else "verweigert"))
        if scan:
            log(f"Ports prüfen: {len(scan)} Adressen, {len(SCAN_PORTS)} Ports je Adresse")
            extra["active"] = scan_ips(scan, log=log, allow_private=allow_private)
            for ip, ports in sorted(extra["active"]["hosts"].items()):
                log(f"  {ip}: offen " + ", ".join(str(p["port"]) for p in ports))
    hits = [t for t in tls.values() if (t.get("cert") or {}).get("issuer") and INTERCEPT_RE.search(t["cert"]["issuer"])]
    proxied = sorted({t["cert"]["issuer"] for t in hits}) if (len(hits) >= 2 or any(t.get("verified") for t in hits)) else []
    if proxied:
        log(f"\nWARNUNG: SSL-Inspection erkannt (Aussteller: {', '.join(proxied)}). Die TLS-Werte zeigen den Proxy, "
            "nicht die Server. Für echte Werte ausserhalb des Firmennetzes ohne VPN ausführen, z. B. über einen Handy-Hotspot.")
    out = {"collector": "exposure-check", "version": VERSION, "domain": domain,
           "generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
           "platform": f"python {sys.version.split()[0]} / {sys.platform}", "trust_store": trusted[1], "deep": bool(deep),
           "hosts": hosts, "skipped": skipped, "mta_sts_mode": mta_sts_mode(domain, allow_private=allow_private),
           "tls": tls, "web": web, "smtp": smtp}
    out.update(extra)
    return out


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
    ap.add_argument("--mx", default="", help="Mailserver der Domain, kommagetrennt (STARTTLS-Prüfung)")
    ap.add_argument("--ns", default="", help="Nameserver der Domain, kommagetrennt (Zonentransfer, nur mit --deep)")
    ap.add_argument("--deep", action="store_true",
                    help="Tiefenprüfung mit aktiven Testanfragen (offen liegende Dateien, TRACE, Zonentransfer). Nur mit Erlaubnis des Betreibers.")
    ap.add_argument("--scan-ips", default="", help="Mit --deep: diese Adressen auf eine feste Liste kritischer Ports prüfen")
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
    def names(raw):
        return [n.strip().lower().rstrip(".") for n in re.split(r"[,; ]+", raw or "") if n.strip()]
    scan = names(args.scan_ips) if args.deep else []
    if args.scan_ips and not args.deep:
        print("Hinweis: --scan-ips wirkt nur zusammen mit --deep.", file=sys.stderr)
    if args.deep:
        print("Tiefenprüfung: aktive Testanfragen an die Systeme der Domain. Nur mit Erlaubnis des Betreibers.", file=sys.stderr)
    data = collect(domain, hosts, workers=max(1, min(args.workers, 32)), allow_private=args.allow_private,
                   mx=names(args.mx), ns=names(args.ns), deep=args.deep, scan=scan)
    out = args.out or f"exposure-{domain}-lokal.json"
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1)
    print(f"\nFertig. Datei jetzt in die Weboberfläche ziehen: {out}", file=sys.stderr)


if __name__ == "__main__":
    main()
