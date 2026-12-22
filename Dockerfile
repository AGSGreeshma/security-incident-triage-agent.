# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Dependency layer first so source edits do not reinstall the world.
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .

COPY replay.py ./
COPY tools ./tools
COPY data ./data
# Recorded intel responses. The API resolves evidence citations against what
# enrichment cached; without these a citation in the console cannot be opened.
COPY fixtures ./fixtures

# Non-root: the worker needs no write access to anything it ships with.
RUN useradd --create-home --uid 10001 triage && chown -R triage:triage /app
USER triage

CMD ["python", "-m", "triage.ingest"]
