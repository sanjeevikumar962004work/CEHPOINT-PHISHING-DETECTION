FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    CEHPOINT_DB_PATH=/app/data/phishing_detection.db \
    CEHPOINT_MODEL_DIR=/app/models \
    CEHPOINT_REQUIRE_PRODUCTION_MODEL=true

WORKDIR /app

# Create unprivileged runtime account and persistent/mount directories.
RUN groupadd --system cehpoint \
    && useradd --system --gid cehpoint --home-dir /app --shell /usr/sbin/nologin cehpoint \
    && mkdir -p /app/data /app/models \
    && chown -R cehpoint:cehpoint /app

# Install exact pinned Python dependencies.
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# Copy backend runtime application code only (datasets, venv, tests, git excluded via .dockerignore).
COPY --chown=cehpoint:cehpoint backend/app /app/backend/app

USER cehpoint

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).read()"

# Single Uvicorn worker required for SQLite WAL single-writer safety and in-memory rate limiters.
CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
