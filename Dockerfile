FROM python:3.14-slim

LABEL org.opencontainers.image.title="vulnreach" \
      org.opencontainers.image.description="Reachability-aware vulnerability triage for Python repositories"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    VULNREACH_CACHE=/tmp/vulnreach-cache

RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/vulnreach
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install . && vulnreach --version

ENTRYPOINT ["python", "-m", "vulnreach.github.action"]
