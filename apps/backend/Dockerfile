# Multi-stage build to keep the final image small and dependency-clean.
# Stage 1 builds wheels; stage 2 ships only what the runtime needs.

ARG PYTHON_VERSION=3.12
FROM python:${PYTHON_VERSION}-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

# argon2-cffi and psycopg2-binary need a build toolchain on slim.
RUN apt-get update \
    && apt-get install --no-install-recommends -y build-essential libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /build/requirements.txt
RUN python -m pip install --upgrade pip \
    && pip wheel --wheel-dir /wheels -r /build/requirements.txt

# ---------------------------------------------------------------------------

FROM python:${PYTHON_VERSION}-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# tini for proper PID 1 / signal forwarding; libpq5 is the runtime half of
# psycopg2-binary's build-time libpq-dev.
RUN apt-get update \
    && apt-get install --no-install-recommends -y tini libpq5 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 solen \
    && useradd --system --uid 10001 --gid solen --home-dir /app --shell /usr/sbin/nologin solen

WORKDIR /app

COPY --from=builder /wheels /wheels
COPY requirements.txt /app/requirements.txt
RUN pip install --no-index --find-links=/wheels -r /app/requirements.txt \
    && rm -rf /wheels

COPY --chown=solen:solen . /app

USER solen

EXPOSE 8000

# Container-level healthcheck so docker-compose / Kubernetes can probe the
# service without an external client. Uses the dedicated /healthz endpoint
# that doesn't touch the database.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request,sys; \
sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3).status == 200 else 1)"

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
