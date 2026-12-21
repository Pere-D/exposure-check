"""exposure-check: externe Angriffsflächen-Analyse im Stil eines TPRM-Ratings."""
from __future__ import annotations

import json
from pathlib import Path

__version__ = "1.5.0"

PACKAGE_DIR = Path(__file__).resolve().parent
WEB_DIR = PACKAGE_DIR.parent / "docs"
USER_AGENT = f"exposure-check/{__version__} (+https://github.com/Pere-D/exposure-check)"


def load_rules() -> dict:
    path = WEB_DIR / "rules.json"
    if not path.exists():
        raise SystemExit(
            f"rules.json nicht gefunden unter {path}. Bitte das Tool aus dem geklonten Repo "
            "starten (pip install -e .)."
        )
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)
