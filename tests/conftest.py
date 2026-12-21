import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from exposure_check import load_rules  # noqa: E402


@pytest.fixture(scope="session")
def rules():
    return load_rules()


@pytest.fixture()
def sample_raw():
    with (ROOT / "tests" / "fixtures" / "sample_raw.json").open(encoding="utf-8") as fh:
        return copy.deepcopy(json.load(fh))


@pytest.fixture(scope="session")
def collector():
    from exposure_check.scanner import load_collector
    return load_collector()
