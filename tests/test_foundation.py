from fastapi.testclient import TestClient

from backend import main

client = TestClient(main.app)


def test_health():
    r = client.get("/api/v1/health")
    assert r.json()["status"] == "ok"
    assert r.headers["x-request-id"]
    assert r.headers["x-frame-options"] == "DENY"


def test_version():
    assert client.get("/api/v1/version").json()["version"] == "0.10.0-dev"


def test_gate():
    s = client.get("/api/v1/status").json()
    assert (
        s["phase_0"] == "approved"
        and s["phase_1"] == "approved"
        and s["phase_2"] == "approved"
        and s["phase_3"] == "approved"
        and s["phase_4"] == "approved"
        and s["phase_5"] == "approved"
        and s["phase_6"] == "approved"
        and s["live_cloud_validation"] == "deferred"
        and s["phase_7"] == "approved"
        and s["phase_8"] == "approved"
        and s["phase_9"] == "approved"
        and all(s[f"phase_{n}"] == "development_authorized" for n in range(10, 26))
        and not s["operations_enabled"]
    )


def test_no_database(monkeypatch):
    monkeypatch.setattr(main, "URL", "")
    assert client.get("/api/v1/ready").status_code == 503


def test_no_privileged_endpoints():
    for path in ["scan", "rebuild", "deploy", "users", "connections"]:
        assert client.post("/api/v1/" + path).status_code in (404, 405)


def test_frontend():
    assert "AQIL" in client.get("/").text
    assert "/_next/static/" in client.get("/").text


def test_openapi():
    assert "/api/v1/health" in client.get("/openapi.json").json()["paths"]


def test_migration(tmp_path, monkeypatch):
    import secrets

    monkeypatch.setenv("IDENTITY_KEY", secrets.token_hex(32))
    from alembic import command
    from alembic.config import Config

    url = "sqlite:///" + str(tmp_path / "test.db")
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setattr(main, "URL", url)
    assert client.get("/api/v1/ready").status_code == 503
    command.upgrade(Config("alembic.ini"), "head")
    response = client.get("/api/v1/ready")
    assert response.status_code == 503
    assert response.json()["database"] == "postgresql_required"
    command.downgrade(Config("alembic.ini"), "base")
    assert client.get("/api/v1/ready").status_code == 503


def test_unexpected_revision(tmp_path, monkeypatch):
    import sqlite3
    db = tmp_path / 'unexpected.db'
    with sqlite3.connect(db) as conn:
        conn.executescript("""
            CREATE TABLE alembic_version(version_num TEXT);
            INSERT INTO alembic_version VALUES ('unexpected');
            CREATE TABLE app_metadata(id TEXT PRIMARY KEY, value TEXT);
        """)
    monkeypatch.setattr(main, 'URL', f'sqlite:///{db}')
    response = client.get('/api/v1/ready')
    assert response.status_code == 503
    assert response.json()['database'] == 'schema_mismatch'


def test_source_files_not_public():
    for path in ("/.env", "/package.json", "/pages/index.jsx", "/backend/main.py"):
        assert client.get(path).status_code == 404
