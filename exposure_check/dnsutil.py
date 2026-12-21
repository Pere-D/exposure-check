"""Kleiner Wrapper um dnspython mit öffentlichen Resolvern als Standard.

Öffentliche Resolver sind Absicht: Auf einem Firmen-Mac würde der System-Resolver
bei Split-DNS interne Adressen liefern, die nicht der Aussensicht entsprechen.

Drei Zustände je Abfrage: Werte, leer (NXDOMAIN/NODATA) oder Fehler (Timeout, SERVFAIL).
Fehler landen in self.failed und gelten nicht als "Record fehlt".
"""
from __future__ import annotations

import random
import string
import threading
from typing import List, Optional, Tuple

import dns.exception
import dns.name
import dns.rdatatype
import dns.resolver

PUBLIC_RESOLVERS = ["1.1.1.1", "9.9.9.9", "8.8.8.8"]


class DNS:
    def __init__(self, nameservers: Optional[List[str]] = None, system: bool = False,
                 timeout: float = 4.0, lifetime: float = 10.0):
        if system:
            self.r = dns.resolver.Resolver()
        else:
            self.r = dns.resolver.Resolver(configure=False)
            self.r.nameservers = nameservers or PUBLIC_RESOLVERS
        self.r.timeout = timeout
        self.r.lifetime = lifetime
        self.failed: set = set()
        self.queries = 0
        self._lock = threading.Lock()

    def is_err(self, name: str, rtype: str) -> bool:
        return (name, rtype) in self.failed

    def _resolve(self, name: str, rtype: str):
        with self._lock:
            self.queries += 1
        try:
            return self.r.resolve(name, rtype, raise_on_no_answer=False)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return None
        except (dns.name.EmptyLabel, dns.name.LabelTooLong, dns.resolver.YXDOMAIN, ValueError):
            return None
        except (dns.resolver.NoNameservers, dns.exception.Timeout, dns.exception.DNSException, OSError):
            with self._lock:
                self.failed.add((name, rtype))
            return None

    def records(self, name: str, rtype: str) -> list:
        ans = self._resolve(name, rtype)
        if ans is None or ans.rrset is None:
            return []
        return list(ans.rrset)

    def txt(self, name: str) -> List[str]:
        return ["".join(p.decode("utf-8", "replace") for p in rr.strings) for rr in self.records(name, "TXT")]

    def a_with_cname(self, name: str) -> Tuple[List[str], List[str]]:
        """Gibt (A-Adressen, CNAME-Kette) zurück."""
        ans = self._resolve(name, "A")
        if ans is None:
            return [], []
        cnames = []
        for rrset in ans.response.answer:
            if rrset.rdtype == dns.rdatatype.CNAME:
                for rr in rrset:
                    cnames.append(str(rr.target).rstrip(".").lower())
        ips = [rr.address for rr in ans.rrset] if ans.rrset is not None else []
        return sorted(set(ips)), cnames

    def dangling_cname(self, name: str) -> Optional[str]:
        """CNAME-Ziel, falls der Name per CNAME auf ein nicht existierendes Ziel (NXDOMAIN) zeigt."""
        try:
            self.r.resolve(name, "A", raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN as exc:
            try:
                target = str(exc.canonical_name).rstrip(".").lower()
            except Exception:  # noqa: BLE001
                return None
            return target if target and target != name else None
        except (dns.exception.DNSException, OSError, ValueError):
            return None
        return None

    def aaaa(self, name: str) -> List[str]:
        return sorted({rr.address for rr in self.records(name, "AAAA")})

    def mx(self, name: str) -> List[Tuple[int, str]]:
        return sorted((rr.preference, str(rr.exchange).rstrip(".").lower()) for rr in self.records(name, "MX"))

    def ns(self, name: str) -> List[str]:
        return sorted(str(rr.target).rstrip(".").lower() for rr in self.records(name, "NS"))

    def caa(self, name: str) -> List[str]:
        return [f'{rr.flags} {rr.tag.decode()} "{rr.value.decode()}"' for rr in self.records(name, "CAA")]

    def has_ptr(self, ip: str) -> Optional[bool]:
        name = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
        found = bool(self.records(name, "PTR"))
        return None if self.is_err(name, "PTR") else found

    def has_ds(self, name: str) -> Optional[bool]:
        found = bool(self.records(name, "DS"))
        return None if self.is_err(name, "DS") else found

    def is_wildcard(self, domain: str) -> List[str]:
        label = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(20))
        ips, _ = self.a_with_cname(f"{label}.{domain}")
        return ips
