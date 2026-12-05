"""pytest 公共夹具：每个用例一套全新的内存靶场 + 独立日志目录。"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sai_security.app.main import create_app  # noqa: E402

TOKENS = {
    "rep_a": "tok_rep_a",
    "rep_b": "tok_rep_b",
    "rep_c": "tok_rep_c",
    "sup": "tok_sup",
    "fin": "tok_fin",
    "emp": "tok_emp",
    "sup_y": "tok_sup_y",
    "rep_y": "tok_rep_y",
}
MATRIX_ROLES = ["rep_a", "rep_b", "sup", "fin", "emp"]


def auth(role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {TOKENS[role]}"}


@pytest.fixture()
def log_dir(tmp_path: Path) -> Path:
    path = tmp_path / "logs"
    path.mkdir(parents=True, exist_ok=True)
    return path


@pytest.fixture()
def app(log_dir: Path):
    return create_app(log_dir=log_dir)


@pytest.fixture()
def client(app) -> TestClient:
    return TestClient(app)


@pytest.fixture()
def store(app):
    return app.state.store
