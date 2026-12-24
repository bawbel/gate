"""The mitigations map validates against its own schema (#376, GATE-102).

`mitigations/ave-mitigations.json` was added without `generated_against_ave_schema` and without
`derives_from` in its entries, both of which `schemas/bawbel-ave-mitigations-v1.json` requires, and
no test validated the file: `tests/test_schemas.py` validates samples that it builds. `harden` does
not validate the file when it loads it either. These tests validate the file in the repository and
the copy of it inside the built wheel. They were committed failing, before the file was changed.
"""

from __future__ import annotations

import json
import os
import re
import zipfile
from datetime import datetime
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parent.parent
REPO_FILE = REPO_ROOT / "mitigations" / "ave-mitigations.json"
FILE_IN_WHEEL = "bawbel_gate/mitigations/ave-mitigations.json"
SCHEMA_IN_WHEEL = "bawbel_gate/schemas/bawbel-ave-mitigations-v1.json"
UTC_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _problems(schema: dict, data: object) -> list[str]:
    """Every schema error as `path: message`, in a stable order."""
    errors = Draft202012Validator(schema).iter_errors(data)
    return sorted(
        f"{'/'.join(str(p) for p in e.absolute_path) or '(root)'}: {e.message}" for e in errors
    )


class TestTheMitigationsFileInTheRepository:
    def test_it_has_no_schema_errors(self, ave_mitigations_schema):
        data = json.loads(REPO_FILE.read_text(encoding="utf-8"))
        assert _problems(ave_mitigations_schema, data) == []

    def test_every_review_time_is_a_utc_time(self):
        # The schema says `format: date-time`, which the validator does not check unless asked to.
        entries = json.loads(REPO_FILE.read_text(encoding="utf-8"))["mitigations"]
        times = {k: v["reviewed_at"] for k, v in entries.items() if "reviewed_at" in v}
        assert times, "the file has no reviewed entry"
        for ave_id, when in times.items():
            assert UTC_TIME.match(when), f"{ave_id}: {when!r}"
            datetime.strptime(when, "%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory) -> Path:
    from hatchling.build import build_wheel

    out = tmp_path_factory.mktemp("wheel")
    cwd = os.getcwd()
    os.chdir(REPO_ROOT)  # hatchling builds the project in the working directory
    try:
        name = build_wheel(str(out))
    finally:
        os.chdir(cwd)
    return out / name


class TestTheMitigationsFileInTheBuiltWheel:
    def test_the_copy_has_no_schema_errors_against_the_schema_in_the_wheel(self, built_wheel):
        with zipfile.ZipFile(built_wheel) as wheel:
            data = json.loads(wheel.read(FILE_IN_WHEEL).decode("utf-8"))
            schema = json.loads(wheel.read(SCHEMA_IN_WHEEL).decode("utf-8"))
        assert _problems(schema, data) == []
