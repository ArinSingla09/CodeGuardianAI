# report-validator-agent image. Build from the repository root:
#   docker build -f services/report_validator_agent/Dockerfile -t report-validator-agent .
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8000 SERVICE_NAME=report-validator-agent LOCAL_DATA_DIR=/data
WORKDIR /app
COPY docker/requirements-*.txt /tmp/req/
RUN pip install --no-cache-dir -r /tmp/req/requirements-report-validator.txt
COPY common/ common/
COPY services/__init__.py services/__init__.py
COPY services/report_validator_agent/ services/report_validator_agent/
RUN useradd -m -u 10001 appuser && mkdir -p /work /data && chown -R appuser /app /work /data
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["uvicorn", "services.report_validator_agent.main:app", "--host", "0.0.0.0", "--port", "8000"]
