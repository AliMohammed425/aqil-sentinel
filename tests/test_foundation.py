from fastapi.testclient import TestClient
from backend import main
client=TestClient(main.app)
def test_health():
    r=client.get('/api/v1/health'); assert r.json()['status']=='ok'; assert r.headers['x-request-id']; assert r.headers['x-frame-options']=='DENY'
def test_version(): assert client.get('/api/v1/version').json()['version']=='0.1.0'
def test_gate():
    s=client.get('/api/v1/status').json(); assert s['phase_0']=='approved' and s['phase_1']=='approved' and s['phase_2']=='locked' and not s['operations_enabled']
def test_no_database(monkeypatch):
    monkeypatch.setattr(main,'URL',''); assert client.get('/api/v1/ready').status_code==503
def test_no_privileged_endpoints():
    for path in ['scan','rebuild','deploy','users','connections']:
        assert client.post('/api/v1/'+path).status_code in (404,405)
def test_frontend():
    assert 'AQIL' in client.get('/').text; assert client.get('/app.js').status_code==200; assert client.get('/style.css').status_code==200
def test_openapi(): assert '/api/v1/health' in client.get('/openapi.json').json()['paths']
def test_migration(tmp_path,monkeypatch):
    from alembic.config import Config
    from alembic import command
    url='sqlite:///'+str(tmp_path/'test.db'); monkeypatch.setenv('DATABASE_URL',url); monkeypatch.setattr(main,'URL',url)
    assert client.get('/api/v1/ready').status_code==503
    command.upgrade(Config('alembic.ini'),'head'); assert client.get('/api/v1/ready').status_code==200
    command.downgrade(Config('alembic.ini'),'base'); assert client.get('/api/v1/ready').status_code==503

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

def test_only_public_assets_served(tmp_path, monkeypatch):
    monkeypatch.setattr(main, 'FRONTEND', tmp_path)
    (tmp_path / 'extra.txt').write_text('fixture')
    assert client.get('/extra.txt').status_code == 404
