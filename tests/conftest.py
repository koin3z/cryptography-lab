from __future__ import annotations

import json
from pathlib import Path

import pytest


@pytest.fixture(scope="session")
def vectors() -> dict[str, object]:
    path = Path(__file__).parents[1] / "test_vectors" / "vectors.json"
    return json.loads(path.read_text(encoding="utf-8"))


def unhex(value: str) -> bytes:
    return bytes.fromhex(value)
