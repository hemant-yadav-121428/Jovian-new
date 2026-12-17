"""Test setup: a dedicated jovian_test database (migrated with Alembic), Redis db 15,
and Celery in eager mode so scans run inline."""
import os
import uuid
from urllib.parse import urlsplit, urlunsplit

_base_db = os.environ.get("JOVIAN_DATABASE_URL", "postgresql+psycopg://jovian:jovian@localhost:5432/jovian")
_parts = urlsplit(_base_db)
TEST_DB_URL = urlunsplit(_parts._replace(path="/jovian_test"))
_base_redis = os.environ.get("JOVIAN_REDIS_URL", "redis://localhost:6379/0")
TEST_REDIS_URL = urlunsplit(urlsplit(_base_redis)._replace(path="/15"))

os.environ["JOVIAN_DATABASE_URL"] = TEST_DB_URL
os.environ["JOVIAN_REDIS_URL"] = TEST_REDIS_URL
os.environ["JOVIAN_CELERY_EAGER"] = "true"
os.environ["JOVIAN_ENABLE_DEMO_SCANNER"] = "true"
# Never call a real model from tests (cost, quota, data leaving the machine): AI tests use fakes.
os.environ["JOVIAN_AI_API_KEY"] = ""
os.environ["JOVIAN_JWT_SECRET"] = "test-secret-" + "x" * 40
os.environ["JOVIAN_WORKSPACE_DIR"] = "/tmp/jovian-test-workspaces"  # noqa: S108

import psycopg  # noqa: E402
import pytest  # noqa: E402
import redis  # noqa: E402
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

PLATFORM_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _ensure_database() -> None:
    admin = urlunsplit(_parts._replace(scheme="postgresql", path="/postgres"))
    with psycopg.connect(admin, autocommit=True) as conn:
        exists = conn.execute("SELECT 1 FROM pg_database WHERE datname = 'jovian_test'").fetchone()
        if not exists:
            conn.execute("CREATE DATABASE jovian_test")


@pytest.fixture(scope="session", autouse=True)
def _database():
    _ensure_database()
    cfg = Config(os.path.join(PLATFORM_DIR, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(PLATFORM_DIR, "migrations"))
    command.downgrade(cfg, "base")  # prove the migration is reversible...
    command.upgrade(cfg, "head")  # ...and applies cleanly
    yield


@pytest.fixture(autouse=True)
def _clean(_database):
    from jovian.db import Base, engine

    tables = ", ".join(f'"{t.name}"' for t in Base.metadata.sorted_tables)
    with engine.begin() as conn:
        conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
    redis.Redis.from_url(TEST_REDIS_URL).flushdb()
    yield


@pytest.fixture
def db():
    from jovian.db import SessionLocal

    with SessionLocal() as session:
        yield session


def new_client() -> TestClient:
    from jovian.api.main import app

    return TestClient(app)


def register(email: str | None = None, password: str = "correct-horse-battery") -> tuple[TestClient, dict]:
    """A client signed in as a fresh user. Returns (client, register response body)."""
    client = new_client()
    email = email or f"user-{uuid.uuid4().hex[:8]}@example.com"
    r = client.post("/api/v1/auth/register", json={"email": email, "password": password})
    assert r.status_code == 201, r.text
    return client, r.json()


def org_id_of(client: TestClient) -> str:
    me = client.get("/api/v1/auth/me").json()
    return me["memberships"][0]["organization_id"]


def make_project(client: TestClient, name: str = "Demo project") -> dict:
    r = client.post("/api/v1/projects", json={"organization_id": org_id_of(client), "name": name})
    assert r.status_code == 201, r.text
    return r.json()


def run_demo_scan(client: TestClient, project_id: str, **config) -> dict:
    r = client.post(f"/api/v1/projects/{project_id}/scans", json={"engine": "demo", "config": config})
    assert r.status_code == 202, r.text
    # Eager mode: the scan already ran; fetch the final state.
    return client.get(f"/api/v1/scans/{r.json()['id']}").json()
