# analysis-mcp. Build from the repository root: docker build -f mcp_servers/analysis_mcp/Dockerfile .
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34
ARG GITLEAKS=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
# python instead of ADD --checksum, which Azure Container Registry builds do not support
RUN python -c "import urllib.request as u; u.urlretrieve('https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS}/gitleaks_${GITLEAKS}_linux_x64.tar.gz', '/tmp/g.tgz')" \
  && echo "${GITLEAKS_SHA256}  /tmp/g.tgz" | sha256sum -c - && tar -xzf /tmp/g.tgz -C /usr/local/bin gitleaks && rm /tmp/g.tgz
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 DATA_DIR=/data WORK_DIR=/work HOME=/tmp
WORKDIR /app
COPY constraints.txt mcp_servers/analysis_mcp/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt -c constraints.txt
COPY common common
COPY mcp_servers/analysis_mcp mcp_servers/analysis_mcp
RUN useradd --system --uid 10001 app && mkdir -p /data /work && chown app /data /work
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=4s --start-period=40s --retries=4 \
  CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health', timeout=3)"]
CMD ["uvicorn", "mcp_servers.analysis_mcp.server:app", "--host", "0.0.0.0", "--port", "8000", "--log-level", "warning"]
