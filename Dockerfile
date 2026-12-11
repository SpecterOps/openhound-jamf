# syntax=docker/dockerfile:1
FROM ghcr.io/astral-sh/uv:0.13.14@sha256:c27ad011934a5ce853963fef628d402706dac38f6621bf9ccdae416e8fb225e8 AS uv

# CPython 3.14.11 bundles Expat 2.11.0. Share the base so the virtual environment can be copied as built.
FROM python:3.14.11-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e AS python-base

FROM python-base AS builder
COPY --from=uv /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=0
ARG COLLECTOR_VERSION
ENV SETUPTOOLS_SCM_PRETEND_VERSION=${COLLECTOR_VERSION}
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE.md extension.yaml ./
COPY src ./src
RUN test -n "$COLLECTOR_VERSION"
# Upstream Expat 2.10.0 fixes CVE-2026-118370 and CVE-2026-117610.
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-editable --no-dev --group container \
    && .venv/bin/python -c 'import pyexpat; assert pyexpat.version_info >= (2, 10, 0), pyexpat.EXPAT_VERSION'

FROM python-base AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:${PATH}" \
    HOME=/home/nonroot \
    LOG_CONTAINER=true \
    RUNTIME__LOG_PATH=/app/logs \
    DESTINATION__BLOODHOUNDENTERPRISE__COLLECTOR_NAME=jamf
RUN groupadd --gid 65532 nonroot \
    && useradd --uid 65532 --gid 65532 --home-dir /home/nonroot \
        --create-home --no-log-init --shell /usr/sbin/nologin nonroot
COPY --from=builder --chown=65532:65532 /app /app
WORKDIR /app
USER 65532:65532

FROM base AS cli
ENTRYPOINT ["python", "-m", "openhound"]
CMD ["--help"]

FROM base AS enterprise
ENTRYPOINT ["python", "src/scheduler.py"]
