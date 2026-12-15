# analysis-mcp image. Build from the repository root:
#   docker build -f mcp_servers/analysis_mcp/Dockerfile -t analysis-mcp .
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8000 SERVICE_NAME=analysis-mcp WORK_DIR=/work LOCAL_DATA_DIR=/data
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends git curl ca-certificates && rm -rf /var/lib/apt/lists/*
# Gitleaks (pinned release) for secret scanning
ARG GITLEAKS_VERSION=8.21.2
RUN curl -sSfL https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz \
    | tar -xz -C /usr/local/bin gitleaks && gitleaks version
COPY docker/requirements-*.txt /tmp/req/
RUN pip install --no-cache-dir -r /tmp/req/requirements-analysis.txt
COPY common/ common/
COPY mcp_servers/__init__.py mcp_servers/__init__.py
COPY mcp_servers/repo_mcp/ mcp_servers/repo_mcp/
COPY mcp_servers/analysis_mcp/ mcp_servers/analysis_mcp/
RUN useradd -m -u 10001 appuser && mkdir -p /work /data && chown -R appuser /app /work /data
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["python", "-m", "mcp_servers.analysis_mcp.server"]
