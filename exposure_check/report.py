"""Report-Ausgabe: JSON, CSV und eigenständiges HTML (nutzt denselben Renderer wie die Weboberfläche)."""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from . import WEB_DIR

CSP = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; "
       "base-uri 'none'; form-action 'none'")
TRIAGE = {"accepted": "Akzeptiertes Risiko", "false_positive": "Fehlalarm"}


def _embed(obj) -> str:
    # "<" maskieren, damit weder "</script>" noch "<!--" den Script-Block aufbrechen kann
    return json.dumps(obj, ensure_ascii=False).replace("<", "\\u003c")


def build_html(result: dict, rules: dict) -> str:
    css = (WEB_DIR / "style.css").read_text(encoding="utf-8")
    render = (WEB_DIR / "render.js").read_text(encoding="utf-8")
    domain = result["meta"]["domain"]
    return f"""<!doctype html>
<html lang="de"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Exposure-Report {domain}</title>
<style>{css}</style></head>
<body class="standalone"><main class="wrap"><div id="report"></div></main>
<script type="application/json" id="ec-rules">{_embed(rules)}</script>
<script type="application/json" id="ec-data">{_embed(result)}</script>
<script>{render}</script>
<script>ECRender.render(JSON.parse(document.getElementById('ec-data').textContent),
JSON.parse(document.getElementById('ec-rules').textContent), document.getElementById('report'), {{standalone: true}});</script>
</body></html>
"""


def _safe(value) -> str:
    v = "" if value is None else str(value)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v   # keine Formelausführung in Excel


def _refs(f: dict, rules: dict) -> str:
    labels = (rules.get("refs") or {}).get("labels") or {}
    return "; ".join(f"{labels.get(k, k)}: {', '.join(f['refs'][k])}" for k in ("ikt", "csf", "iso", "iec") if (f.get("refs") or {}).get(k))


def findings_csv(result: dict, rules: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";", quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    w.writerow(["Domain", "Schweregrad", "Kategorie", "Finding", "Asset", "Nachweis", "Empfehlung", "Aufwand", "Frist",
                "Status", "Begründung", "Verifiziert", "Bezug", "Priorität", "Asset-Wert", "Wirkung"])
    av = (rules.get("asset_value") or {}).get("labels") or {}
    effort = (rules.get("effort") or {}).get("labels") or {}
    for f in result["findings"]:
        days = f.get("sla_days")
        for a in f["assets"]:
            w.writerow([_safe(x) for x in (
                result["meta"]["domain"], rules["severity_labels"][f["severity"]], rules["categories"][f["category"]]["label"],
                f["title"], a["asset"], a["evidence"], f["recommendation"], effort.get(f.get("effort"), f.get("effort", "")),
                f"{days} Tage" if days else "", TRIAGE.get(f.get("triage"), "Offen"), f.get("note", ""),
                "nein" if f.get("confirmed") is False else "ja", _refs(f, rules),
                f"P{f['priority']}" if f.get("priority") else "", av.get(a.get("value"), ""), f.get("gain", 0))])
    return "\ufeff" + buf.getvalue()


def portfolio_csv(results: list) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";", quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    w.writerow(["Domain", "Note", "Score", "Netzwerk", "Schwachstellen", "DNS & E-Mail", "TLS", "Web", "Kritisch", "Hoch",
                "Mittel", "Tief", "Vorläufig", "Stand"])
    for r in results:
        s, k = r["score"], r["score"]["categories"]
        w.writerow([_safe(x) for x in (
            r["meta"]["domain"], s["grade"] or "", s["overall"] if s["grade"] else "", k["netzwerk"]["score"],
            k["schwachstellen"]["score"], k["dns_mail"]["score"], k["tls"]["score"], k["web"]["score"], s["counts"]["critical"],
            s["counts"]["high"], s["counts"]["medium"], s["counts"]["low"], "ja" if s["preliminary"] else "nein",
            r["meta"].get("finished", ""))])
    return "\ufeff" + buf.getvalue()


def write_reports(result: dict, rules: dict, out_dir: str, stem: str, csv_export: bool = False) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = {"json": out / f"{stem}.json", "html": out / f"{stem}.html"}
    paths["json"].write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    paths["html"].write_text(build_html(result, rules), encoding="utf-8")
    if csv_export:
        paths["csv"] = out / f"{stem}.csv"
        paths["csv"].write_text(findings_csv(result, rules), encoding="utf-8")
    return {k: str(v) for k, v in paths.items()}
