import logging, os, time, uuid
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import create_engine, text

VERSION = '0.1.0'
logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
log = logging.getLogger('aqil')
app = FastAPI(docs_url=None, redoc_url=None, title='AQIL Sentinel', version=VERSION, description='Phase 1 foundation; no operational security actions.')
URL = os.getenv('DATABASE_URL', '')

@app.middleware('http')
async def audit(request: Request, call_next):
    start = time.monotonic(); rid = str(uuid.uuid4())
    response = await call_next(request)
    response.headers['X-Request-ID'] = rid
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Content-Security-Policy'] = "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    log.info('request_id=%s method=%s status=%s duration_ms=%d', rid, request.method, response.status_code, (time.monotonic()-start)*1000)
    return response

@app.get('/api/v1/health')
def health():
    return {'status':'ok','service':'aqil-sentinel'}

@app.get('/api/v1/version')
def version():
    return {'version':VERSION,'phase':1,'baseline':'2.5','mode':'development'}

@app.get('/api/v1/status')
def status():
    return {'phase_0':'approved','phase_1':'awaiting_review','phase_2':'locked','operations_enabled':False,'database_configured':bool(URL)}

@app.get('/api/v1/ready')
def ready():
    if not URL:
        return JSONResponse(status_code=503,content={'status':'not_ready','database':'not_configured'})
    engine = None
    try:
        engine = create_engine(URL, pool_pre_ping=True, connect_args={'connect_timeout':3} if URL.startswith('postgresql') else {})
        with engine.connect() as conn:
            conn.execute(text('SELECT 1'))
            conn.execute(text('SELECT version_num FROM alembic_version')).scalar_one()
            conn.execute(text('SELECT id FROM app_metadata WHERE 1=0'))
        return {'status':'ready','database':'reachable_and_initialized'}
    except Exception:
        return JSONResponse(status_code=503,content={'status':'not_ready','database':'unavailable_or_not_initialized'})
    finally:
        if engine is not None: engine.dispose()

app.mount('/',StaticFiles(directory=Path(__file__).resolve().parents[1]/'frontend',html=True),name='frontend')
