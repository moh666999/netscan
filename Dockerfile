# syntax=docker/dockerfile:1
# Small image, non-root user, the CLI as the entrypoint:
#   docker run --rm --network host netscan scan 127.0.0.1

FROM python:3.11-slim AS build

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build
COPY pyproject.toml README.md ./
COPY netscan ./netscan
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --upgrade pip \
 && /opt/venv/bin/pip install .


FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

RUN groupadd --system scan \
 && useradd --system --gid scan --create-home scan

COPY --from=build /opt/venv /opt/venv

USER scan
WORKDIR /home/scan

ENTRYPOINT ["netscan"]
CMD ["--help"]
