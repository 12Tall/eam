FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY --from=ghcr.io/astral-sh/uv:0.9.17 /uv /usr/local/bin/uv

WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY eam_server ./eam_server
RUN uv sync --frozen --no-dev && chmod -R a+rX /app && mkdir -p /data

ENV PATH="/app/.venv/bin:$PATH" EAM_DATA_DIR=/data EAM_HTTP_HOST=0.0.0.0 EAM_HTTP_PORT=8080
VOLUME /data
EXPOSE 8080 8443
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz')" || exit 1
CMD ["python", "-m", "eam_server", "serve"]
