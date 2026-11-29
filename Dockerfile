# pocketid-mcp – slim Python image, runs as 1000:1000, works with a read-only root filesystem
FROM python:3.13-slim AS build
WORKDIR /src
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes --prefix=/install -r requirements.txt

FROM python:3.13-slim
LABEL org.opencontainers.image.title="pocketid-mcp" \
      org.opencontainers.image.description="Remote MCP server for administering Pocket ID with human approval" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/EliasMET/pocketid-mcp"
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIDMCP_DATA_DIR=/data \
    FASTMCP_HOME=/data/fastmcp \
    PORT=8000
COPY --from=build /install /usr/local
WORKDIR /app
COPY app ./app
USER 1000:1000
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status == 200 else 1)"]
CMD ["python", "-m", "app.main"]
