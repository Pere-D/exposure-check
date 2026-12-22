"""Kommandozeile: exposure-check scan <domain> [<domain> ...]"""
from __future__ import annotations

import argparse
import datetime as dt
import os
import sys
import webbrowser
from pathlib import Path

from . import __version__, load_rules
from .discovery import normalize_domain

SEV_COLORS = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
RESET = "\033[0m"


def _c(text: str, sev: str) -> str:
    if not sys.stdout.isatty():
        return text
    return f"{SEV_COLORS.get(sev, '')}{text}{RESET}"


def _log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="exposure-check",
                                description="Externe Angriffsflächen-Analyse (TPRM-Rating) für eine oder mehrere Domains.")
    p.add_argument("--version", action="version", version=f"exposure-check {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="Domains analysieren und Reports erzeugen")
    s.add_argument("domains", nargs="*", help="Eine oder mehrere Domains, z. B. example.ch")
    s.add_argument("--list", dest="list_file", help="Datei mit einer Domain pro Zeile (Lieferantenliste)")
    s.add_argument("--osint", action="store_true",
                   help="Nur öffentliche Quellen, keine Verbindung zu Systemen des Ziels (ohne TLS/HTTP-Prüfung)")
    s.add_argument("--no-ct", action="store_true", help="Keine Certificate-Transparency-Abfrage")
    s.add_argument("--no-common", action="store_true", help="Keine gängigen Subdomains ausprobieren")
    s.add_argument("--no-cve", action="store_true", help="CVEs nicht anreichern")
    s.add_argument("--no-lookalikes", action="store_true", help="Keine ähnlichen Domains suchen")
    s.add_argument("--no-sources", action="store_true", help="Datenlecks, Mail-Blacklists, Schadsoftware-Liste und Cloud-Speicher nicht abfragen")
    s.add_argument("--extra-hosts", default="", help="Zusätzliche Hosts der Domain, kommagetrennt")
    s.add_argument("--extra-ips", default="", help="Zusätzliche öffentliche IPv4-Adressen, kommagetrennt (z. B. Firewall, VPN-Gateway)")
    s.add_argument("--max-hosts", type=int, default=150, help="Maximale Anzahl Hosts (Standard 150)")
    s.add_argument("--max-web", type=int, default=60, help="Maximale Anzahl Hosts für TLS/HTTP (Standard 60)")
    s.add_argument("--shodan-key", default=os.environ.get("SHODAN_API_KEY"),
                   help="Shodan-API-Key (oder Umgebungsvariable SHODAN_API_KEY), optional")
    s.add_argument("--system-dns", action="store_true",
                   help="System-Resolver statt öffentlicher Resolver verwenden (Achtung bei Split-DNS)")
    s.add_argument("--out", default="reports", help="Ausgabeordner (Standard: ./reports)")
    s.add_argument("--csv", action="store_true", help="Findings zusätzlich als CSV speichern")
    s.add_argument("--fail-under", type=int, metavar="SCORE",
                   help="Exit-Code 3, wenn eine Domain unter diesem Score liegt (für automatisierte Prüfungen)")
    s.add_argument("--open", action="store_true", help="HTML-Report danach im Browser öffnen")
    act = s.add_argument_group("Aktiver Modus (nur mit schriftlicher Autorisierung)")
    act.add_argument("--active", action="store_true", help="Zusätzlich nmap-Service-Scan der Scope-Ziele")
    act.add_argument("--scope", help="Scope-Datei: IPs, CIDRs oder Hostnamen, einer pro Zeile")
    act.add_argument("--i-have-authorization", action="store_true",
                     help="Bestätigt die schriftliche Autorisierung des Eigentümers")
    act.add_argument("--auth-ref", help="Referenz der Autorisierung (Auftrag, Ticket, Datum und Name), wird im Report vermerkt")
    act.add_argument("--allow-foreign-scope", action="store_true",
                     help="Scope-Adressen zulassen, die nicht zu den gefundenen IPs der Domain gehören")
    act.add_argument("--top-ports", type=int, default=1000)
    act.add_argument("--yes", action="store_true", help="Keine interaktive Rückfrage vor dem aktiven Scan")
    return p


def print_summary(result: dict, rules: dict, paths: dict) -> None:
    sc = result["score"]
    labels = rules["severity_labels"]
    print()
    head = f"Score {sc['overall']}/100  Note {sc['grade']}" if sc["grade"] else "keine Note (zu wenig Daten)"
    print(f"  {result['meta']['domain']}:  {head}" + ("  (vorläufig)" if sc["preliminary"] else ""))
    for cat in sc["categories"].values():
        val = f"{cat['score']:>3} ({cat['grade']})" if cat["score"] is not None else "nicht geprüft"
        print(f"    {cat['label']:<28} {val}")
    print("  Findings: " + (", ".join(f"{labels[s]} {n}" for s, n in sc["counts"].items() if n) or "keine"))
    print()
    for f in result["findings"]:
        if f["severity"] == "info" or f.get("triage"):
            continue
        mark = "" if f.get("confirmed", True) else " [nicht verifiziert]"
        print(f"  {_c(labels[f['severity']].upper().ljust(8), f['severity'])} {f['title']} ({len(f['assets'])}){mark}")
    print()
    for kind in ("html", "json", "csv"):
        if kind in paths:
            print(f"  {kind.upper()}: {paths[kind]}")


def cmd_scan(args) -> int:
    from .report import portfolio_csv, write_reports
    from .scanner import run_scan

    raw = list(args.domains)
    if args.list_file:
        if not Path(args.list_file).is_file():
            _log(f"Datei nicht gefunden: {args.list_file}")
            return 2
        raw += [ln.split("#", 1)[0].strip() for ln in Path(args.list_file).read_text(encoding="utf-8").splitlines()]
    domains = []
    for d in raw:
        if not d:
            continue
        try:
            d = normalize_domain(d)
        except ValueError as exc:
            _log(str(exc))
            return 2
        if d not in domains:
            domains.append(d)
    if not domains:
        _log("Bitte mindestens eine Domain angeben.")
        return 2

    mode = "osint" if args.osint else "standard"
    if args.active:
        if args.osint or len(domains) != 1:
            _log("--active geht nur mit genau einer Domain und nicht zusammen mit --osint.")
            return 2
        if not args.scope or not args.i_have_authorization or not (args.auth_ref or "").strip():
            _log("Aktiver Modus braucht --scope <datei>, --i-have-authorization und --auth-ref \"<Auftrag/Ticket>\".\n"
                 "Aktive Scans nur mit schriftlicher Autorisierung des Eigentümers durchführen.")
            return 2
        if not Path(args.scope).is_file():
            _log(f"Scope-Datei nicht gefunden: {args.scope}")
            return 2
        mode = "active"

    def confirm(text: str) -> bool:
        """Zeigt die aufgelösten Ziele mit Netzbetreiber und fragt erst dann."""
        _log(text)
        return args.yes or input("Zum Fortfahren JA eingeben: ").strip() == "JA"

    rules = load_rules()
    single = len(domains) == 1
    extra_hosts = [h.strip() for h in args.extra_hosts.split(",") if h.strip()] if single else []
    extra_ips = [h.strip() for h in args.extra_ips.split(",") if h.strip()] if single else []
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M")
    results, last_paths, failed = [], None, []
    for i, domain in enumerate(domains, 1):
        _log(f"exposure-check {__version__}: {domain} (Modus: {mode})" + ("" if single else f" [{i}/{len(domains)}]"))
        try:
            result = run_scan(domain, rules, mode=mode, use_ct=not args.no_ct, use_common=not args.no_common,
                              extra_hosts=extra_hosts, extra_ips=extra_ips, max_hosts=args.max_hosts, max_web=args.max_web,
                              shodan_key=args.shodan_key, system_dns=args.system_dns, enrich=not args.no_cve,
                              lookalikes=not args.no_lookalikes and single, sources=not args.no_sources,
                              scope_file=args.scope, top_ports=args.top_ports,
                              auth_ref=args.auth_ref, allow_foreign_scope=args.allow_foreign_scope, confirm=confirm, log=_log)
        except ValueError as exc:
            _log(f"{domain}: {exc}")
            failed.append(domain)
            continue
        last_paths = write_reports(result, rules, args.out, f"exposure-{domain}-{stamp}", csv_export=args.csv)
        print_summary(result, rules, last_paths)
        results.append(result)
    if len(results) > 1:
        path = Path(args.out) / f"exposure-portfolio-{stamp}.csv"
        path.write_text(portfolio_csv(sorted(results, key=lambda r: r["score"]["overall"])), encoding="utf-8")
        print(f"\n  Vergleich aller Domains: {path}")
    if args.open and last_paths:
        webbrowser.open(Path(last_paths["html"]).resolve().as_uri())
    if not results:
        return 1
    if args.fail_under is not None and any(r["score"]["grade"] is None or r["score"]["overall"] < args.fail_under for r in results):
        return 3
    return 1 if failed else 0


def main(argv=None) -> None:
    args = build_parser().parse_args(argv)
    if args.cmd == "scan":
        try:
            sys.exit(cmd_scan(args))
        except KeyboardInterrupt:
            _log("\nAbgebrochen.")
            sys.exit(130)


if __name__ == "__main__":
    main()
