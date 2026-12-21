"""Aktiver Modus: nmap-Service-Scan, ausschliesslich für Ziele aus einer Scope-Datei.

Nur mit schriftlicher Autorisierung des Eigentümers verwenden. Aktive Scans fremder
Systeme ohne Auftrag sind rechtlich heikel (CH: Art. 143bis StGB als Versuch denkbar)
und verstossen meist gegen Nutzungsbedingungen.
"""
from __future__ import annotations

import ipaddress
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Tuple

from .dnsutil import DNS

MAX_ADDRESSES = 1024


def load_scope(path: str, dns: DNS) -> Tuple[List[ipaddress.IPv4Network], List[str]]:
    """Liest IPs und CIDR-Netze (keine Hostnamen). Gibt (Netze, Hinweise) zurück."""
    nets: List[ipaddress.IPv4Network] = []
    notes: List[str] = []
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            nets.append(ipaddress.ip_network(line, strict=False))
            continue
        except ValueError:
            pass
        # Hostnamen werden bewusst nicht aufgelöst: sonst bestimmt der DNS-Eintrag des Geprüften das Scan-Ziel
        raise SystemExit(f"Scope-Eintrag {line!r} ist keine IP-Adresse und kein CIDR-Netz. "
                         "Im Scope sind nur schriftlich freigegebene Adressen erlaubt.")
    total = sum(n.num_addresses for n in nets)
    if total > MAX_ADDRESSES:
        raise SystemExit(f"Scope umfasst {total} Adressen (Maximum {MAX_ADDRESSES}). Bitte Scope verkleinern.")
    return nets, notes


def in_scope(ip: str, nets: List[ipaddress.IPv4Network]) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr in n for n in nets)


def nmap_available() -> bool:
    return shutil.which("nmap") is not None


def run_nmap(nets: List[ipaddress.IPv4Network], top_ports: int = 1000, timeout: int = 3600) -> str:
    if not nmap_available():
        raise SystemExit("nmap nicht gefunden. Installation auf dem Mac: brew install nmap")
    targets = [str(n) if n.num_addresses > 1 else str(n.network_address) for n in nets]
    cmd = ["nmap", "-sV", "-Pn", "-T3", "--open", "--top-ports", str(top_ports), "-oX", "-"] + targets
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0 and not proc.stdout:
        raise SystemExit(f"nmap fehlgeschlagen: {proc.stderr.strip()[:500]}")
    return proc.stdout


def parse_nmap_xml(xml: str) -> Dict[str, List[dict]]:
    out: Dict[str, List[dict]] = {}
    root = ET.fromstring(xml)
    for host in root.findall("host"):
        addr_el = host.find("address[@addrtype='ipv4']")
        if addr_el is None:
            continue
        ip = addr_el.get("addr")
        ports = []
        for p in host.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            ports.append({
                "port": int(p.get("portid")), "transport": p.get("protocol", "tcp"),
                "service": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
                "source": "nmap",
            })
        out[ip] = ports
    return out
