FROM node:24-slim AS ui
WORKDIR /ui
ENV NEXT_TELEMETRY_DISABLED=1
COPY frontend/package*.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN apt-get update && apt-get install -y --no-install-recommends libseccomp2 && apt-get clean
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10001 -m sentinel
COPY backend backend
COPY --from=ui /ui/out frontend/out
COPY migrations migrations
COPY alembic.ini .
USER sentinel
EXPOSE 8000
CMD ["uvicorn","backend.main:app","--no-access-log","--no-proxy-headers","--host","0.0.0.0","--port","8000"]
