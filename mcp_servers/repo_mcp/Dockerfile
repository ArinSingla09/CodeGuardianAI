# repo-mcp image. Build from the repository root:
#   docker build -f mcp_servers/repo_mcp/Dockerfile -t repo-mcp .
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8000 SERVICE_NAME=repo-mcp WORK_DIR=/work LOCAL_DATA_DIR=/data
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
COPY docker/requirements-*.txt /tmp/req/
RUN pip install --no-cache-dir -r /tmp/req/requirements-common.txt
COPY common/ common/
COPY mcp_servers/__init__.py mcp_servers/__init__.py
COPY mcp_servers/repo_mcp/ mcp_servers/repo_mcp/
RUN useradd -m -u 10001 appuser && mkdir -p /work /data && chown -R appuser /app /work /data
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["python", "-m", "mcp_servers.repo_mcp.server"]
