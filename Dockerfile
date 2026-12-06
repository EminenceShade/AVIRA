# Stage 1: Build the React + TypeScript operational console deterministically
FROM node:20-slim AS frontend-builder

WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./frontend/
RUN npm --prefix frontend ci --no-audit --no-fund

COPY frontend ./frontend
RUN npm --prefix frontend run build


# Stage 2: Pinned Python runtime for API, worker, evaluation, and dashboard
FROM python:3.14-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AVIRA_DB_PATH=/app/data/avira.db \
    AVIRA_POLICY_PATH=/app/config/policies.yaml \
    AVIRA_SQLITE_SYNCHRONOUS=FULL

WORKDIR /app

COPY requirements.txt pyproject.toml README.md ./
RUN pip install --no-cache-dir -r requirements.txt

COPY config ./config
COPY data/eval ./data/eval
COPY src ./src
COPY tests ./tests
COPY frontend/index.html ./frontend/index.html
COPY frontend/src ./frontend/src
COPY --from=frontend-builder /build/src/avira/dashboard ./src/avira/dashboard

RUN mkdir -p /app/data && \
    pip install --no-cache-dir -e . --no-deps && \
    python -c "from avira.ml_normalizer import ensure_models_downloaded; ensure_models_downloaded()"

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)" || exit 1

CMD ["python", "-m", "avira.demo", "--verify-all", "--serve", "--host", "0.0.0.0", "--port", "8000"]
