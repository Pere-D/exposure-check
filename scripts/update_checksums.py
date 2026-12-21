#!/usr/bin/env python3
"""Schreibt docs/collector/checksums.json (SHA-256 der Collector-Skripte). Nach jeder Änderung an den Skripten ausführen."""
import hashlib
import json
from pathlib import Path

DIR = Path(__file__).resolve().parent.parent / "docs" / "collector"


def sums() -> dict:
    return {name: hashlib.sha256((DIR / name).read_bytes()).hexdigest() for name in ("collect.py", "collect.ps1")}


if __name__ == "__main__":
    (DIR / "checksums.json").write_text(json.dumps(sums(), indent=1) + "\n", encoding="utf-8")
    print(json.dumps(sums(), indent=1))
