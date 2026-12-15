# orchestrator image (API + React dashboard at /ui). Build from the repository root:
#   docker build -f services/orchestrator/Dockerfile -t orchestrator .

# --- stage 1: build the dashboard (frontend/) ---------------------------------
FROM node:22-alpine AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# --- stage 2: the API ------------------------------------------------------------
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8000 SERVICE_NAME=orchestrator CHECKPOINT_DB=/data/checkpoints.sqlite LOCAL_DATA_DIR=/data
WORKDIR /app
COPY docker/requirements-*.txt /tmp/req/
RUN pip install --no-cache-dir -r /tmp/req/requirements-orchestrator.txt
COPY common/ common/
COPY services/__init__.py services/__init__.py
COPY services/orchestrator/ services/orchestrator/
COPY --from=ui /ui/dist /app/frontend/dist
RUN useradd -m -u 10001 appuser && mkdir -p /work /data && chown -R appuser /app /work /data
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["uvicorn", "services.orchestrator.main:app", "--host", "0.0.0.0", "--port", "8000"]
