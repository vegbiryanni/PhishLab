"""Shared pytest fixtures.

Environment variables are configured before any ``app`` module is imported so
the settings singleton and SQLAlchemy engine point at an isolated SQLite file.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

import pytest

_TMP_ROOT = Path(tempfile.mkdtemp(prefix="phishlab-tests-"))
_ARTIFACTS = _TMP_ROOT / "artifacts"
_REPORTS = _TMP_ROOT / "reports"
_SECRET = _TMP_ROOT / "secret_key"

os.environ["APP_ENV"] = "test"
os.environ["DATABASE_URL"] = f"sqlite:///{(_TMP_ROOT / 'test.db').as_posix()}"
os.environ["SECRET_KEY"] = "test-secret-key-for-pytest-only-not-production-0123456789"
os.environ["TASK_ALWAYS_EAGER"] = "true"
os.environ["RATE_LIMIT_ENABLED"] = "false"
os.environ["PASSWORD_HASH_TIME_COST"] = "1"
os.environ["COOKIE_SECURE"] = "false"
os.environ["ARTIFACT_DIR"] = str(_ARTIFACTS)
os.environ["REPORT_DIR"] = str(_REPORTS)
os.environ["SECRET_FILE"] = str(_SECRET)
os.environ["BOOTSTRAP_ADMIN_ENABLED"] = "false"
os.environ["DOCS_ENABLED"] = "true"
os.environ["ALLOWED_HOSTS"] = "*"
os.environ["CORS_ORIGINS"] = ""
os.environ["VIRUSTOTAL_API_KEY"] = ""
os.environ["ABUSEIPDB_API_KEY"] = ""

from fastapi.testclient import TestClient  # noqa: E402

from app.core.database import SessionLocal, engine  # noqa: E402
from app.core.rate_limit import limiter  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Base, User  # noqa: E402
from app.services.artifacts import reset_storage  # noqa: E402

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"

ADMIN_PASSWORD = "Vault-Guardian!2026#Xy7"
ANALYST_PASSWORD = "River-Cipher!2026#Qw4"
VIEWER_PASSWORD = "Cedar-Lantern!2026#Zp9"


@pytest.fixture(scope="session")
def samples_dir() -> Path:
    return SAMPLES_DIR


@pytest.fixture(autouse=True)
def clean_state():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    limiter.reset()
    for directory in (_ARTIFACTS, _REPORTS):
        shutil.rmtree(directory, ignore_errors=True)
    reset_storage()
    yield


@pytest.fixture
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def make_user(username: str, role: str, password: str, email: str | None = None) -> User:
    session = SessionLocal()
    try:
        user = User(
            username=username,
            email=email or f"{username}@phishlab.example",
            password_hash=hash_password(password),
            role=role,
            is_active=True,
        )
        session.add(user)
        session.commit()
        session.refresh(user)
        session.expunge(user)
        return user
    finally:
        session.close()


@pytest.fixture
def users() -> dict[str, User]:
    return {
        "admin": make_user("phishadmin", "admin", ADMIN_PASSWORD),
        "analyst": make_user("phishanalyst", "analyst", ANALYST_PASSWORD),
        "viewer": make_user("phishviewer", "viewer", VIEWER_PASSWORD),
    }


def login_client(username: str, password: str, *, with_csrf: bool = True) -> tuple[TestClient, dict]:
    client = TestClient(app, raise_server_exceptions=False)
    response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    data = response.json()
    if with_csrf:
        client.headers["X-CSRF-Token"] = data["csrf_token"]
    return client, data


@pytest.fixture
def admin_client(users: dict[str, User]) -> TestClient:
    client, _ = login_client("phishadmin", ADMIN_PASSWORD)
    return client


@pytest.fixture
def analyst_client(users: dict[str, User]) -> TestClient:
    client, _ = login_client("phishanalyst", ANALYST_PASSWORD)
    return client


@pytest.fixture
def viewer_client(users: dict[str, User]) -> TestClient:
    client, _ = login_client("phishviewer", VIEWER_PASSWORD)
    return client


def upload_sample(client: TestClient, filename: str, *, duplicate_action: str = "reject"):
    path = SAMPLES_DIR / "eml" / filename
    raw = path.read_bytes()
    return client.post(
        "/api/v1/analysis/upload",
        files={"file": (filename, raw, "message/rfc822")},
        data={"duplicate_action": duplicate_action},
    )
