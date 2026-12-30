FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10001 -m sentinel
COPY backend backend
COPY frontend frontend
COPY migrations migrations
COPY alembic.ini .
USER sentinel
EXPOSE 8000
CMD ["uvicorn","backend.main:app","--host","0.0.0.0","--port","8000"]
