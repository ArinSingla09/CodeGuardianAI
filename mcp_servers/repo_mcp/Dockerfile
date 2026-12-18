# repo-mcp. Build from the repository root: docker build -f mcp_servers/repo_mcp/Dockerfile .
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 DATA_DIR=/data WORK_DIR=/work HOME=/tmp
WORKDIR /app
COPY constraints.txt mcp_servers/repo_mcp/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt -c constraints.txt
COPY common common
COPY evaluation/seeded_repo evaluation/seeded_repo
COPY evaluation/holdout_repo evaluation/holdout_repo
COPY evaluation/test_prs evaluation/test_prs
COPY mcp_servers/repo_mcp mcp_servers/repo_mcp
RUN useradd --system --uid 10001 app && mkdir -p /data /work && chown app /data /work
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=4s --start-period=40s --retries=4 \
  CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health', timeout=3)"]
CMD ["uvicorn", "mcp_servers.repo_mcp.server:app", "--host", "0.0.0.0", "--port", "8000", "--log-level", "warning"]
